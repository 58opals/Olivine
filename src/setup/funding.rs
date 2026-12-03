//! Local funding address checks over the named client and paired owner evidence.

use super::{
    Flags, Layout, Owner, Result, USAGE, checkpoint,
    connection::{self, FundingClient},
    dedicated, embedded,
    first_run::emit,
    output, parse_peer, payment,
};
use crate::{
    backup_handoff, cashaddr,
    contextual::Profile,
    funding::FundingStatus,
    json::{self, Limits, Value},
    local_protocol::Command,
    runtime_client::CredentialName,
    wallet::{OperationSelector, ReadRequest},
    wallet_state::address_network,
};
use std::{
    ffi::OsStr,
    io::{self, IsTerminal, Read},
    net::SocketAddr,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

pub(super) struct Options {
    profile: Profile,
    client: String,
    pairing: PathBuf,
    operation: [u8; 16],
    retain_evidence: bool,
    pub(super) embedded: Option<embedded::Options>,
}

impl Options {
    pub(super) fn take(values: &mut Flags) -> Result<Self> {
        let profile = match values.take("--profile").as_deref().and_then(OsStr::to_str) {
            Some("mainnet") => Profile::Mainnet,
            Some("chipnet") => Profile::Chipnet,
            _ => return Err(USAGE),
        };
        let client = values
            .take("--client")
            .and_then(|name| name.into_string().ok())
            .ok_or(USAGE)?;
        CredentialName::new(client.clone()).map_err(|_| USAGE)?;
        let pairing = checkpoint::absolute_file(values.take("--pairing-directory"))?;
        let operation = payment::operation_id(values.required("--operation-id")?)?;
        let retain_evidence = match values.take("--retain-evidence") {
            None => false,
            Some(value) if value == "yes" => true,
            Some(_) => return Err(USAGE),
        };
        let embedded = if profile == Profile::Mainnet {
            let embedded = embedded::Options::take_live(values)?;
            if let Some(settings) = &embedded {
                settings.check_profile(profile)?;
            }
            embedded
        } else {
            embedded::Options::take_peer(values)?
        };
        Ok(Self {
            profile,
            client,
            pairing,
            operation,
            retain_evidence,
            embedded,
        })
    }
}

pub(super) fn show(layout: &mut Layout, options: &Options) -> Result<()> {
    if layout.profile != options.profile {
        return emit(FundingStatus::default().reply(
            options.profile,
            Some(options.operation),
            Err("wrongNetwork"),
        ));
    }
    if options
        .embedded
        .as_ref()
        .is_some_and(embedded::Options::is_receive_only_https)
    {
        return emit(FundingStatus::default().reply(
            options.profile,
            Some(options.operation),
            Err("paymentRouteUnavailable"),
        ));
    }
    let input = io::stdin().lock();
    let mut evidence = Vec::new();
    if !input.is_terminal() {
        input
            .take((backup_handoff::MAX_VERIFICATION_INPUT + 1) as u64)
            .read_to_end(&mut evidence)
            .map_err(|_| "Could not read paired recovery evidence.")?;
    }
    let (status, address, evidence_retained) =
        embedded::with_funding_owner(layout, options.embedded.as_ref(), |layout| {
            layout.check_existing()?;
            let owner = Owner::unlocked(layout, layout.status()?)?;
            let recovery = owner.recovery()?;
            let receipt_fallback = options
                .embedded
                .as_ref()
                .is_some_and(|source| source.allows_public_receipt_fallback(layout));
            Ok(inspect(
                &owner,
                recovery.account_id,
                options,
                &evidence,
                receipt_fallback,
            ))
        })
        .unwrap_or_else(|_| (FundingStatus::default(), Err("walletUnavailable"), false));
    let mut reply = status.reply(options.profile, Some(options.operation), address);
    if evidence_retained && let Value::Object(fields) = &mut reply {
        fields.push(("evidence_retained".into(), Value::Bool(true)));
    }
    emit(reply)
}

fn inspect(
    owner: &Owner<'_>,
    account: [u8; 16],
    options: &Options,
    evidence: &[u8],
    receipt_fallback: bool,
) -> (FundingStatus, Result<String>, bool) {
    let wallet = owner.wallet_id;
    let profile = options.profile;
    let Ok(client) = FundingClient::open(owner, account, &options.client) else {
        return (
            FundingStatus::default(),
            Err("paymentGrantUnavailable"),
            false,
        );
    };
    let address = client
        .read(ReadRequest::GetOperation {
            wallet_id: wallet,
            selector: OperationSelector::ById(options.operation),
        })
        .and_then(|reply| {
            let bytes = reply
                .into_public_json()
                .map_err(|_| "receiveRequestUnavailable")?;
            let value =
                json::parse(&bytes, Limits::WIRE).map_err(|_| "receiveRequestUnavailable")?;
            backup_handoff::operation_address_from_reply(
                &value,
                profile,
                account,
                options.operation,
            )
            .map_err(|_| "receiveRequestUnavailable")
        })
        .map_err(|_| "receiveRequestUnavailable")
        .and_then(|address| {
            if options.retain_evidence {
                if !client.payment_granted(owner).unwrap_or(false) {
                    return Err("paymentGrantUnavailable");
                }
                backup_handoff::retain_funding_evidence(
                    &owner.layout.wallet(),
                    &options.pairing,
                    backup_handoff::FundingTarget {
                        profile,
                        wallet_id: wallet,
                        account_id: account,
                        recovery_generation: owner.recovery_generation,
                        operation_id: options.operation,
                        address_hash: address,
                    },
                    evidence,
                )
            } else {
                backup_handoff::verify_funding_evidence(
                    &options.pairing,
                    profile,
                    wallet,
                    account,
                    options.operation,
                    address,
                    evidence,
                )
            }
            .map_err(|_| "ownerEvidenceUnverified")?;
            Ok(cashaddr::encode(address_network(profile), &address))
        });
    let evidence_retained = options.retain_evidence && address.is_ok();

    // Leave time for a saved public route to qualify a distinct receipt peer.
    let deadline = Instant::now() + Duration::from_secs(if receipt_fallback { 25 } else { 15 });
    loop {
        let status = FundingStatus {
            monitor: owner
                .call(Command::Read(ReadRequest::ListIncomingPayments {
                    wallet_id: wallet,
                    account_id: account,
                    receive_operation_id: None,
                    cursor: None,
                }))
                .ok()
                .and_then(|reply| reply.into_receipts(profile, wallet, account, None).ok())
                .map(|page| page.monitor),
            grant: client.payment_granted(owner).ok(),
            sync: client
                .read(ReadRequest::GetSyncStatus {
                    wallet_id: wallet,
                    account_id: account,
                })
                .ok()
                .and_then(|reply| reply.into_funding_sync(wallet, account, profile).ok()),
        };
        let readiness = status.check(profile);
        if address.is_err()
            || !matches!(
                readiness,
                Err("walletNotCurrent" | "paymentRouteUnavailable")
            )
            || options.embedded.is_none()
            || !receipt_fallback
                && status
                    .sync
                    .as_ref()
                    .is_some_and(|sync| sync.peer_error.is_some())
            || Instant::now() >= deadline
        {
            let evidence_retained = evidence_retained && status.grant == Some(true);
            return (
                status,
                address.and_then(|address| readiness.map(|()| address)),
                evidence_retained,
            );
        }
        thread::sleep(Duration::from_millis(250));
    }
}

/// Owner-facing check of the first allocation held by the registered client.
pub(super) struct AddressOptions {
    client: String,
    embedded: Option<AddressSource>,
}

enum AddressSource {
    Peer(PathBuf, Option<SocketAddr>),
    Https(embedded::Options),
}

impl AddressOptions {
    pub(super) fn take(values: &mut Flags) -> Result<Self> {
        let client = values
            .take("--client")
            .and_then(|name| name.into_string().ok())
            .ok_or(USAGE)?;
        CredentialName::new(client.clone()).map_err(|_| USAGE)?;
        if let Some(https) = embedded::Options::take_https(values)? {
            return Ok(Self {
                client,
                embedded: Some(AddressSource::Https(https)),
            });
        }
        let peer = values.parse_optional("--peer", |value| parse_peer(&value))?;
        let fifo = values.take("--stdio-unlock-fifo");
        let embedded = match (fifo, peer) {
            (None, None) => None,
            (Some(fifo), peer) => Some(AddressSource::Peer(
                checkpoint::absolute_file(Some(fifo))?,
                peer,
            )),
            (None, Some(_)) => return Err("Use the existing protected unlock FIFO with --peer."),
        };
        Ok(Self { client, embedded })
    }

    pub(super) fn uses_embedded_authority(&self) -> bool {
        self.embedded.is_some()
    }

    fn selected_source(&self, layout: &Layout) -> Result<Option<embedded::Options>> {
        let (unlock_fifo, requested) = match &self.embedded {
            None => return Ok(None),
            Some(AddressSource::Https(source)) => return Ok(Some(source.clone())),
            Some(AddressSource::Peer(unlock_fifo, requested)) => (unlock_fifo, requested),
        };
        let saved = dedicated::saved_discovered_mainnet_peer(layout)?;
        if saved.is_some() && requested.is_some() && *requested != saved {
            return Err("Use the Mainnet peer saved by the original setup.");
        }
        let peer = saved.or(*requested).ok_or(
            "Use the numeric Mainnet peer from the original launcher with the protected unlock FIFO.",
        )?;
        Ok(Some(embedded::Options {
            unlock_fifo: unlock_fifo.clone(),
            source: embedded::Source::Peer(peer),
        }))
    }
}

pub(super) fn show_first(layout: &mut Layout, options: &AddressOptions) -> Result<()> {
    const PROFILE: Profile = Profile::Mainnet;
    layout.check_existing()?;
    if layout.profile != PROFILE {
        return Err("Select the directory of the dedicated Mainnet payment wallet.");
    }
    let binding = dedicated::read_binding(layout, PROFILE, &options.client)?;
    if connection::configured_scope(layout, &options.client)? != connection::Scope::Payments {
        return show_pending("paymentGrantUnavailable");
    }
    let source = options.selected_source(layout)?;
    if source
        .as_ref()
        .is_some_and(embedded::Options::is_receive_only_https)
    {
        return show_pending("paymentRouteUnavailable");
    }
    let wait = source.as_ref().map_or(Duration::ZERO, |source| {
        Duration::from_secs(if source.allows_public_receipt_fallback(layout) {
            25
        } else {
            15
        })
    });
    let readiness = embedded::with_funding_owner(layout, source.as_ref(), |layout| {
        let owner = Owner::unlocked(layout, layout.status()?)?;
        dedicated::check_owner_binding(&owner, &binding)?;
        let account = owner.recovery()?.account_id;
        let client = FundingClient::open(&owner, account, &options.client)?;
        if !client.payment_granted(&owner)? {
            return Ok(Err("paymentGrantUnavailable"));
        }
        let deadline = Instant::now() + wait;
        let read = ReadRequest::FirstFundingAddress {
            wallet_id: owner.wallet_id,
            account_id: account,
        };
        loop {
            let readiness = client
                .read(read.clone())
                .and_then(|reply| reply.into_data().map_err(|_| "walletUnavailable"))
                .and_then(first_funding_result);
            let can_retry = matches!(
                readiness,
                Err("walletNotCurrent" | "paymentRouteUnavailable" | "walletUnavailable")
            );
            if !can_retry || Instant::now() >= deadline {
                return Ok(readiness);
            }
            thread::sleep(Duration::from_millis(250));
        }
    })?;
    match readiness {
        Ok((address, height)) => output(
            format!("First funding address\n{address}\nVerified Mainnet block {height}.\n")
                .as_bytes(),
        ),
        Err(reason) => show_pending(reason),
    }
}

fn first_funding_result(value: Value) -> Result<(String, u32)> {
    const UNAVAILABLE: &str = "walletUnavailable";
    fn field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
        let Value::Object(fields) = value else {
            return None;
        };
        fields
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, field)| field)
    }
    let Some(Value::String(network)) = field(&value, "network") else {
        return Err(UNAVAILABLE);
    };
    if network != Profile::Mainnet.name() {
        return Err(UNAVAILABLE);
    }
    let Some(Value::String(status)) = field(&value, "status") else {
        return Err(UNAVAILABLE);
    };
    if status == "fundingNotReady" {
        return Err(match field(&value, "reason") {
            Some(Value::String(reason)) => match reason.as_str() {
                "ownerEvidenceUnverified" => "ownerEvidenceUnverified",
                "paymentRouteUnavailable" => "paymentRouteUnavailable",
                "walletNotCurrent" => "walletNotCurrent",
                "paymentGrantUnavailable" => "paymentGrantUnavailable",
                "receiveRequestUnavailable" => "receiveRequestUnavailable",
                _ => UNAVAILABLE,
            },
            _ => UNAVAILABLE,
        });
    }
    if status != "fundingReady" {
        return Err(UNAVAILABLE);
    }
    let Some(Value::String(address)) = field(&value, "address") else {
        return Err(UNAVAILABLE);
    };
    let Some(Value::String(height)) =
        field(&value, "selected_tip").and_then(|tip| field(tip, "height"))
    else {
        return Err(UNAVAILABLE);
    };
    let network = address_network(Profile::Mainnet);
    let hash = cashaddr::decode(network, address).map_err(|_| UNAVAILABLE)?;
    let height = height.parse::<u32>().map_err(|_| UNAVAILABLE)?;
    Ok((cashaddr::encode(network, &hash), height))
}

fn show_pending(reason: &str) -> Result<()> {
    let detail = match reason {
        "ownerEvidenceUnverified" => {
            "Complete recovery verification for this receive request with the paired owner device."
        }
        "paymentRouteUnavailable" => {
            "The registered Mainnet payment connection is unavailable. Check the configured BCH peer or HTTPS relay."
        }
        "walletNotCurrent" => "Wait for Olivine to verify and scan the current Mainnet block.",
        "paymentGrantUnavailable" => "The selected client needs an active payment grant.",
        "receiveRequestUnavailable" => {
            "The registered client has yet to issue its first receive request."
        }
        _ => {
            "Olivine could not verify the selected wallet and client. Check the wallet status and try again."
        }
    };
    output(format!("Funding address pending. {detail}\n").as_bytes())
}
