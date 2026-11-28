//! Provisioning for an explicitly selected local payment client.

use super::{
    INCOMPLETE_SETUP, Layout, Owner, Result, connection, create_layout_with, embedded,
    first_run::{OFFLINE, emit, object, string},
    lifecycle, unlock_with,
};
use crate::{
    contextual::Profile,
    hash::sha256,
    json::Value,
    local_client::read_unlock_stdin,
    local_protocol::{Command, ProcessState, UnlockMaterial},
    wallet::Wallet,
    wallet_state::hex,
};
use std::{fs, io, net::SocketAddr, path::PathBuf};

const BINDING: &str = "dedicated-client-v1";
const WRONG_TARGET: &str = "This directory is not bound to the requested dedicated wallet, network and client. Preserve it and choose an unused path for a new dedicated wallet.";
const PRIVATE_INPUT: &str = "Provide the dedicated wallet's vault passphrase through a protected FIFO on stdin. Use 16–1024 bytes.";

pub(super) struct Options {
    pub(super) profile: Profile,
    pub(super) client: String,
    pub(super) peer: Option<SocketAddr>,
    pub(super) embedded: Option<embedded::Options>,
    pub(super) fast_start: bool,
}

pub(super) fn provision(directory: PathBuf, options: &Options) -> Result<()> {
    if !super::MANAGED_SETUP_AVAILABLE {
        return Err("Dedicated setup requires macOS or Linux.");
    }
    if let Some(embedded) = &options.embedded {
        embedded.check(options.profile)?;
    }
    let client_digest = sha256(options.client.as_bytes());
    let mut material = None;
    let (mut layout, wallet_state) = match fs::symlink_metadata(&directory) {
        Ok(_) => (Layout::open(directory)?, "existing"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let phrase = read_unlock_stdin().map_err(|_| PRIVATE_INPUT)?;
            let request_key = connection::enrollment_key()?;
            let layout = create_layout_with(directory, options.profile, false, |layout| {
                let (wallet_id, generation) = Wallet::create_dedicated(
                    &layout.wallet(),
                    options.profile,
                    phrase.as_bytes(),
                    options.fast_start,
                )
                .map_err(|_| INCOMPLETE_SETUP)?;
                let mut binding = [0; 96];
                binding[..32].copy_from_slice(&client_digest);
                binding[32..48].copy_from_slice(&wallet_id);
                binding[48..64].copy_from_slice(&generation);
                // The original enrollment survives loss of the client directory.
                binding[64..].copy_from_slice(&request_key);
                layout
                    .root
                    .publish(BINDING, &binding)
                    .map_err(|_| INCOMPLETE_SETUP)
            })?;
            material = Some(phrase);
            (layout, "created")
        }
        Err(_) => {
            return Err("Cannot inspect the dedicated setup path. Preserve any existing files.");
        }
    };
    layout.check_existing()?;
    let binding = layout.root.read::<96>(BINDING).map_err(|_| WRONG_TARGET)?;
    let binding = binding
        .filter(|record| layout.profile == options.profile && record[..32] == client_digest)
        .ok_or(WRONG_TARGET)?;
    if binding[64..] == [0; 32] {
        return Err(WRONG_TARGET);
    }
    let network = match layout.profile {
        Profile::Mainnet => "mainnet",
        Profile::Chipnet => "chipnet",
    };
    let mut fields = vec![
        ("schema_version", Value::Number("1".into())),
        ("runtime_version", string(env!("CARGO_PKG_VERSION"))),
        ("wallet_state", string(wallet_state)),
        ("network_profile", string(network)),
        ("client", string(&options.client)),
    ];
    if let Some(settings) = &options.embedded {
        // The registered launcher owns the first scan. A fresh setup can
        // finish while its HTTPS block is still awaiting scan publication.
        let local_setup = (options.fast_start
            && material.is_some()
            && matches!(settings.source, embedded::Source::Https(..)))
        .then(|| embedded::Options {
            unlock_fifo: settings.unlock_fifo.clone(),
            source: embedded::Source::Peer(OFFLINE),
        });
        let settings = local_setup.as_ref().unwrap_or(settings);
        let report = embedded::with_authority(&mut layout, settings, |layout| {
            connect(
                layout,
                options,
                binding,
                ProcessState::Locked,
                material,
                fields,
            )
        })?;
        return emit(report);
    }
    let state = match options.peer {
        Some(peer) => match lifecycle::ensure(&layout, peer)? {
            lifecycle::Selection::Started(state) | lifecycle::Selection::Reused(state) => state,
        },
        None if layout.endpoints_absent() => {
            fields.extend([
                ("status", string("authorityRequired")),
                ("next_action", string("startAuthority")),
            ]);
            return emit(object(fields));
        }
        None => lifecycle::check_running(&layout)?,
    };
    emit(connect(&layout, options, binding, state, material, fields)?)
}

fn connect(
    layout: &Layout,
    options: &Options,
    binding: [u8; 96],
    mut state: ProcessState,
    material: Option<UnlockMaterial>,
    mut fields: Vec<(&'static str, Value)>,
) -> Result<Value> {
    if state == ProcessState::Locked {
        state = unlock(layout, material)?;
    }
    if state != ProcessState::Unlocked {
        return Err(lifecycle::AUTHORITY_BUSY);
    }
    let owner = Owner::unlocked(layout, layout.status()?)?;
    if binding[32..48] != owner.wallet_id || binding[48..64] != owner.recovery_generation {
        return Err(WRONG_TARGET);
    }
    let recovery = owner.recovery()?;
    if recovery.blocker().is_some() {
        return Err("This wallet is restricted. Inspect the owner recovery status.");
    }
    if !owner
        .call(Command::GetClockStatus)?
        .into_clock_accepted()
        .unwrap_or(false)
    {
        return Err(
            "The wallet authority cannot accept the clock. Inspect the system clock and authority status.",
        );
    }
    let account = owner.account(recovery.account_id)?;
    let receive_only = options
        .embedded
        .as_ref()
        .is_some_and(|settings| !settings.can_pay());
    let (scope, grant) = if receive_only {
        (connection::Scope::Receive, "activeReadReceive")
    } else {
        (connection::Scope::Payments, "activePayments")
    };
    connection::ensure_grant(
        &owner,
        recovery.account_id,
        &options.client,
        Some(scope),
        Some(account.policy),
        Some(binding[64..].try_into().expect("fixed binding")),
    )?;
    fields.extend([
        ("status", string("hostRegistrationRequired")),
        ("next_action", string("registerHost")),
        (
            "authority_state",
            string(if options.embedded.is_some() {
                "offline"
            } else {
                "unlocked"
            }),
        ),
        (
            "sync_coverage",
            string(if account.scan_complete {
                "complete"
            } else {
                "incomplete"
            }),
        ),
        ("spend_ready", Value::Bool(account.spend_ready)),
        (
            "spend_blocker",
            account
                .blocker
                .map_or(Value::Null, |reason| string(reason.as_str())),
        ),
        ("payment_policy", string(account.policy.as_str())),
        ("local_grant", string(grant)),
        ("mcp_authentication", string("unverified")),
        (
            "expected_identity",
            object([
                ("wallet_id", string(hex(&owner.wallet_id))),
                ("account_id", string(hex(&recovery.account_id))),
            ]),
        ),
        (
            "host_launcher",
            connection::host_entry(layout, &options.client, options.embedded.as_ref())?
                .into_value(),
        ),
    ]);
    Ok(object(fields))
}

fn unlock(layout: &Layout, material: Option<UnlockMaterial>) -> Result<ProcessState> {
    let material = match material {
        Some(material) => material,
        None => read_unlock_stdin().map_err(|_| PRIVATE_INPUT)?,
    };
    Ok(unlock_with(layout, material)?.process_state)
}
