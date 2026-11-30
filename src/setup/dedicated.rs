//! Provisioning for an explicitly selected local payment client.

use super::{
    INCOMPLETE_SETUP, Layout, Owner, Result, connection, create_layout_with, embedded,
    first_run::{OFFLINE, emit, object, string},
    lifecycle, peer_discovery, unlock_with,
};
use crate::{
    contextual::Profile,
    hash::sha256,
    json::Value,
    local_client::read_unlock_stdin,
    local_protocol::{Command, ProcessState, UnlockMaterial},
    wallet::{ReadRequest, Wallet},
    wallet_disk::PrivateStateFile,
    wallet_state::hex,
};
use std::{
    fs, io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::PathBuf,
};

const BINDING: &str = "dedicated-client-v1";
const DISCOVERED_PEER: &str = "discovered-mainnet-peer-v1";
const NO_DISCOVERED_PEER: &str =
    "This wallet has no saved discovered peer. Use its original numeric peer and launcher.";
const WRONG_TARGET: &str = "This directory is not bound to the requested dedicated wallet, network and client. Preserve it and choose an unused path for a new dedicated wallet.";
const PRIVATE_INPUT: &str = "Provide the dedicated wallet's vault passphrase through a protected FIFO on stdin. Use 16–1024 bytes.";
const ROUTE_CHANGED: &str = "The previously registered peer does not match the saved public Mainnet peer. Use setup launcher --discover-peers to read the current registration.";
const ROUTE_UPDATE: &str = "Could not save the replacement peer. Use setup launcher --discover-peers to check the saved route before retrying.";

fn peer_bytes(peer: SocketAddr) -> [u8; 16] {
    match peer.ip() {
        IpAddr::V4(address) => address.to_ipv6_mapped(),
        IpAddr::V6(address) => address,
    }
    .octets()
}

pub(super) fn discovered_mainnet_peer(layout: &Layout) -> Result<SocketAddr> {
    saved_discovered_mainnet_peer(layout)?.ok_or(NO_DISCOVERED_PEER)
}

pub(super) fn saved_discovered_mainnet_peer(layout: &Layout) -> Result<Option<SocketAddr>> {
    if layout.profile != Profile::Mainnet {
        return Err(NO_DISCOVERED_PEER);
    }
    let Some(address) = layout
        .root
        .read::<16>(DISCOVERED_PEER)
        .map_err(|_| NO_DISCOVERED_PEER)?
    else {
        return Ok(None);
    };
    let peer = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::from(address)).to_canonical(),
        peer_discovery::PORT,
    );
    if !peer_discovery::is_public_peer(peer) {
        return Err(NO_DISCOVERED_PEER);
    }
    Ok(Some(peer))
}

pub(super) fn read_binding(layout: &Layout, profile: Profile, client: &str) -> Result<[u8; 96]> {
    let client_digest = sha256(client.as_bytes());
    layout
        .root
        .read::<96>(BINDING)
        .map_err(|_| WRONG_TARGET)?
        .filter(|record| {
            layout.profile == profile && record[..32] == client_digest && record[64..] != [0; 32]
        })
        .ok_or(WRONG_TARGET)
}

pub(super) fn check_owner_binding(owner: &Owner<'_>, binding: &[u8; 96]) -> Result<()> {
    if binding[32..48] != owner.wallet_id || binding[48..64] != owner.recovery_generation {
        return Err(WRONG_TARGET);
    }
    Ok(())
}

pub(super) struct Options {
    pub(super) profile: Profile,
    pub(super) client: String,
    pub(super) peer: Option<SocketAddr>,
    pub(super) embedded: Option<embedded::Options>,
    pub(super) discovery_fifo: Option<PathBuf>,
    pub(super) retry_peer: Option<SocketAddr>,
    pub(super) fast_start: bool,
}

pub(super) fn provision(directory: PathBuf, mut options: Options) -> Result<()> {
    if !super::MANAGED_SETUP_AVAILABLE {
        return Err("Dedicated setup requires macOS or Linux.");
    }
    if let Some(embedded) = &options.embedded {
        embedded.check(options.profile)?;
    }
    if let Some(fifo) = &options.discovery_fifo {
        embedded::check_unlock_fifo(fifo)?;
    }
    let client_digest = sha256(options.client.as_bytes());
    let mut material = None;
    let (mut layout, wallet_state) = match fs::symlink_metadata(&directory) {
        Ok(_) => (Layout::open(directory)?, "existing"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if options.retry_peer.is_some() {
                return Err(NO_DISCOVERED_PEER);
            }
            let phrase = read_unlock_stdin().map_err(|_| PRIVATE_INPUT)?;
            let request_key = connection::enrollment_key()?;
            let discovered = options
                .discovery_fifo
                .as_ref()
                .map(|_| peer_discovery::select())
                .transpose()?;
            let layout = create_layout_with(directory, options.profile, false, |layout| {
                if let Some(peer) = discovered {
                    layout
                        .root
                        .publish(DISCOVERED_PEER, &peer_bytes(peer))
                        .map_err(|_| INCOMPLETE_SETUP)?;
                }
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
    let binding = read_binding(&layout, options.profile, &options.client)?;
    if let Some(unlock_fifo) = options.discovery_fifo.take() {
        let saved = discovered_mainnet_peer(&layout)?;
        if options.retry_peer.is_some_and(|peer| peer != saved) {
            return Err(ROUTE_CHANGED);
        }
        options.embedded = Some(embedded::Options {
            unlock_fifo,
            source: embedded::Source::Peer(saved),
        });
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
        if options.retry_peer.is_some() {
            let offline = embedded::Options {
                unlock_fifo: settings.unlock_fifo.clone(),
                source: embedded::Source::Peer(OFFLINE),
            };
            let report = embedded::with_funding_owner(&mut layout, Some(&offline), |layout| {
                connect(
                    layout,
                    &options,
                    binding,
                    ProcessState::Unlocked,
                    None,
                    fields,
                )
            })?;
            return emit(report);
        }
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
                &options,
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
    emit(connect(
        &layout, &options, binding, state, material, fields,
    )?)
}

fn verify_payment_client(owner: &Owner<'_>, account_id: [u8; 16], name: &str) -> Result<()> {
    let client = connection::FundingClient::open(owner, account_id, name)?;
    if !client.payment_granted(owner)? {
        return Err(
            "The original client needs an active payment grant for the discovery launcher.",
        );
    }
    client
        .read(ReadRequest::ListAccounts {
            wallet_id: owner.wallet_id,
        })?
        .into_data()
        .map_err(|_| "Could not authenticate the original payment client.")?;
    Ok(())
}

pub(super) fn show_discovered_launcher(
    layout: &mut Layout,
    name: &str,
    fifo: PathBuf,
) -> Result<()> {
    layout.check_existing()?;
    let binding = read_binding(layout, Profile::Mainnet, name)?;
    discovered_mainnet_peer(layout)?;
    let offline = embedded::Options {
        unlock_fifo: fifo.clone(),
        source: embedded::Source::Peer(OFFLINE),
    };
    let launcher = embedded::with_funding_owner(layout, Some(&offline), |layout| {
        let owner = Owner::unlocked(layout, layout.status()?)?;
        check_owner_binding(&owner, &binding)?;
        let account_id = active_account(&owner)?;
        verify_payment_client(&owner, account_id, name)?;
        let settings = embedded::Options {
            unlock_fifo: fifo,
            source: embedded::Source::Peer(discovered_mainnet_peer(layout)?),
        };
        connection::host_entry(layout, name, Some(&settings))
    })?;
    emit(launcher.into_value())
}

fn replace_route(
    owner: &Owner<'_>,
    account_id: [u8; 16],
    options: &Options,
    previous: SocketAddr,
) -> Result<connection::HostEntry> {
    let layout = owner.layout;
    verify_payment_client(owner, account_id, &options.client)?;
    let mut file =
        PrivateStateFile::open(&layout.root.child(DISCOVERED_PEER)).map_err(|_| ROUTE_UPDATE)?;
    if file.read_bounded(16).map_err(|_| ROUTE_UPDATE)?.as_deref()
        != Some(peer_bytes(previous).as_slice())
    {
        return Err(ROUTE_CHANGED);
    }
    let peer = peer_discovery::select_replacement(previous)?;
    let settings = embedded::Options {
        unlock_fifo: options
            .embedded
            .as_ref()
            .ok_or(NO_DISCOVERED_PEER)?
            .unlock_fifo
            .clone(),
        source: embedded::Source::Peer(peer),
    };
    let entry = connection::host_entry(layout, &options.client, Some(&settings))?;
    file.publish(&peer_bytes(peer)).map_err(|_| ROUTE_UPDATE)?;
    Ok(entry)
}

fn active_account(owner: &Owner<'_>) -> Result<[u8; 16]> {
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
    Ok(recovery.account_id)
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
    check_owner_binding(&owner, &binding)?;
    let account_id = active_account(&owner)?;
    let account = owner.account(account_id)?;
    let receive_only = options
        .embedded
        .as_ref()
        .is_some_and(|settings| !settings.can_pay());
    let (scope, grant) = if receive_only {
        (connection::Scope::Receive, "activeReadReceive")
    } else {
        (connection::Scope::Payments, "activePayments")
    };
    let launcher = if let Some(previous) = options.retry_peer {
        replace_route(&owner, account_id, options, previous)?
    } else {
        connection::ensure_grant(
            &owner,
            account_id,
            &options.client,
            Some(scope),
            Some(account.policy),
            Some(binding[64..].try_into().expect("fixed binding")),
        )?;
        connection::host_entry(layout, &options.client, options.embedded.as_ref())?
    };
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
                ("account_id", string(hex(&account_id))),
            ]),
        ),
        ("host_launcher", launcher.into_value()),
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
