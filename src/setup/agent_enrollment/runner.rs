//! Process entry points for the trusted installation launcher.

use super::*;
use crate::setup::{
    Layout, Owner, connection, create_layout_with, embedded, first_run, payment, setup_path,
};
use crate::{
    authority::Policy,
    backup_handoff::monitor::{Offer, delegated_offer, delegated_receipt},
    funding::FundingStatus,
    hmac::HmacSha256,
    json::{object, string},
    local_protocol::{Command, UnlockMaterial},
    wallet::{ReadRequest, ReceiveRequest, Wallet, monitor::ReviewPreference, system_clock},
    wallet_scan::ChainPoint,
};
use std::{
    ffi::OsString,
    fs,
    io::{BufReader, Read, stdin},
    os::unix::fs::FileTypeExt,
    time::{Duration, Instant},
};

const REQUEST_FILE: &str = "pairing-request";
const ACTIVATION_FILE: &str = "activation";
const INITIAL_FILE: &str = "initial-session";
const READY_FILE: &str = "ready";
const MONITOR_OFFER: &str = "monitor-offer";
const REVIEWS: &str = "payment-reviews";
const WAIT: &str = "The dedicated wallet is pending. Wait for current verified blocks and a permitted payment route, then resume.";
const FIRST_ACTIVITY: &str =
    "The first receive request already has activity. Keep the wallet pending.";
const RECEIPT_POSITION: &str =
    "The original incoming payment position could not be verified. Keep the wallet pending.";

struct Approved {
    reservation: Reservation,
    account: Option<crate::bip32::DelegatedAccount>,
    proof: [u8; 32],
    review: bool,
}

impl Approved {
    fn policy(&self) -> Policy {
        if self.review {
            Policy::ApprovalRequired
        } else {
            Policy::Autonomous
        }
    }
}

#[derive(PartialEq, Eq)]
struct InitialSession {
    nonce: [u8; 32],
    operation: [u8; 16],
    connection: [u8; 32],
    position: Option<[u8; 41]>,
}

impl InitialSession {
    fn encode(&self) -> Vec<u8> {
        let mut record = self.nonce.to_vec();
        record.extend_from_slice(&self.operation);
        record.extend_from_slice(&self.connection);
        if let Some(position) = self.position {
            record.extend_from_slice(&position);
        }
        record
    }

    fn decode(mut record: &[u8]) -> Result<Self> {
        let nonce = *take(&mut record)?;
        let operation = *take(&mut record)?;
        let connection = *take(&mut record)?;
        let position = if record.is_empty() {
            None
        } else {
            Some(*take(&mut record)?)
        };
        if !record.is_empty() || operation == [0; 16] || nonce == [0; 32] || connection == [0; 32] {
            return Err(BAD_RECORD);
        }
        Ok(Self {
            nonce,
            operation,
            connection,
            position,
        })
    }
}

#[cfg(target_os = "macos")]
pub(super) fn reply_initial(bytes: &[u8]) -> Result<([u8; 32], [u8; 16])> {
    let initial = InitialSession::decode(bytes)?;
    Ok((initial.nonce, initial.operation))
}

fn approval(
    trust: &Trust,
    request: [u8; 32],
    activation: &[u8],
    recipient: &[u8; 32],
) -> Result<Approved> {
    let opened = wire::open(
        wire::ACTIVATION,
        request,
        activation,
        &trust.mac_signing,
        recipient,
    )?;
    let mut bytes = opened.0.as_slice();
    let proof = *take(&mut bytes)?;
    let backup = *take(&mut bytes)?;
    let review = match take::<1>(&mut bytes)?[0] {
        0 => false,
        1 => true,
        _ => return Err(BAD_RECORD),
    };
    if review && trust.review_signing.is_none() {
        return Err(NO_TRUST);
    }
    let key = take(&mut bytes)?;
    let reservation = Reservation::decode(bytes)?;
    let account = crate::bip32::DelegatedAccount::new(reservation.path.clone(), key)
        .map_err(|_| BAD_RECORD)?;
    let seed = Seed::Delegated(Box::new(account.clone()));
    if reservation != Reservation::derive(trust.profile, reservation.ids, &seed)?
        || reservation.proof(request, backup) != proof
    {
        return Err(BAD_RECORD);
    }
    Ok(Approved {
        reservation,
        account: Some(account),
        proof,
        review,
    })
}

fn verify_executable(trust: &Trust, directory: &PrivateDirectory) -> Result<()> {
    if directory.owner() != trust.uid {
        return Err(NO_TRUST);
    }
    let path = std::env::current_exe().map_err(|_| NO_TRUST)?;
    let mut file = BufReader::new(fs::File::open(path).map_err(|_| NO_TRUST)?);
    let mut sha = crate::hash::Sha256::new();
    let mut bytes = [0; 64 * 1024];
    loop {
        let count = file.read(&mut bytes).map_err(|_| NO_TRUST)?;
        if count == 0 {
            break;
        }
        sha.update(&bytes[..count]);
    }
    if sha.finalize() != trust.launcher {
        return Err(NO_TRUST);
    }
    Ok(())
}

fn material(recipient: &[u8; 32], request: [u8; 32]) -> Result<UnlockMaterial> {
    let mut mac = HmacSha256::new(recipient);
    mac.update(b"olivine/dedicated-installation/vault/v1\0");
    mac.update(&request);
    UnlockMaterial::from_raw(mac.finalize().to_vec()).map_err(|_| BAD_RECORD)
}

fn derived_request(domain: &[u8], id: [u8; 32]) -> [u8; 32] {
    let mut hash = crate::hash::Sha256::new();
    hash.update(domain);
    hash.update(&id);
    hash.finalize()
}

fn private_input() -> Result<Vec<u8>> {
    let stdin = stdin();
    let descriptor = std::os::fd::AsFd::as_fd(&stdin)
        .try_clone_to_owned()
        .map_err(|_| BAD_RECORD)?;
    let file = fs::File::from(descriptor);
    if !file
        .metadata()
        .map_err(|_| BAD_RECORD)?
        .file_type()
        .is_fifo()
    {
        return Err("Deliver the activation record through the trusted installation’s input pipe.");
    }
    let mut bytes = Vec::new();
    file.take((2 * wire::MAX_RECORD + 64) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| BAD_RECORD)?;
    wire::parse_text(std::str::from_utf8(&bytes).map_err(|_| BAD_RECORD)?)
}

pub(in crate::setup) fn run(
    action: &str,
    directory: OsString,
    operation: Option<[u8; 16]>,
) -> Result<()> {
    let profile = setup_path(&directory)?;
    let mut directory = PrivateDirectory::open(profile).map_err(|_| NO_TRUST)?;
    directory.lock()?;
    let trust = Trust::read(&directory)?;
    verify_executable(&trust, &directory)?;
    let (signing, recipient) = trust.keys(&directory, false)?;
    let time = now()?;
    let saved_request = read(&directory, REQUEST_FILE, wire::MAX_RECORD)?;
    let saved_activation = read(&directory, ACTIVATION_FILE, wire::MAX_RECORD)?;
    if action == "agent-enrollment-request" {
        let bytes = installation_request(
            &directory,
            &trust,
            signing.as_bytes(),
            time,
            saved_request,
            saved_activation.is_some(),
        )?;
        return first_run::emit(object([("pairing_request", string(wire::text(&bytes)))]));
    }
    let request = wire::verify_request(
        &saved_request.ok_or(BAD_RECORD)?,
        &trust.id,
        &trust.runner_signing,
        time,
        saved_activation.is_some(),
    )?;
    let activation = if action == "agent-enrollment-activate" {
        let bytes = private_input()?;
        if saved_activation
            .as_ref()
            .is_some_and(|saved| *saved != bytes)
        {
            return Err(BAD_RECORD);
        }
        bytes
    } else {
        saved_activation.ok_or(BAD_RECORD)?
    };
    let mut approved = approval(&trust, request, &activation, recipient.as_bytes())?;
    retain(&directory, ACTIVATION_FILE, &activation)?;
    let activation_id = sha256(&activation);
    let unlock = || material(recipient.as_bytes(), request);
    let mut layout = open_wallet(&directory, &trust, &mut approved, &unlock()?)?;
    let prior = read(&directory, INITIAL_FILE, 121)?
        .as_deref()
        .map(InitialSession::decode)
        .transpose()?;
    if prior.is_none() {
        if action != "agent-enrollment-activate" {
            return Err("Resend the original activation before resuming.");
        }
        let began = embedded::with_enrollment_owner(
            &mut layout,
            trust.runner_peer,
            unlock()?,
            |layout, owner| {
                let [wallet, _, account] = approved.reservation.ids;
                check_owner(&owner, &approved)?;
                connection::ensure_grant(
                    &owner,
                    account,
                    &trust.client,
                    Some(connection::Scope::Payments),
                    Some(approved.policy()),
                    Some(derived_request(b"olivine/dedicated/grant", request)),
                )?;
                let client = connection::FundingClient::open(&owner, account, &trust.client)?;
                let (_, connection) =
                    connection::monitor_connection(layout, &trust.client)?.ok_or(BAD_RECORD)?;
                let operation = reserve(&client, &trust, &approved, request)?;
                let receipts = owner
                    .call(Command::Read(ReadRequest::ListIncomingPayments {
                        wallet_id: wallet,
                        account_id: account,
                        receive_operation_id: Some(operation),
                        cursor: None,
                    }))?
                    .into_receipts(trust.profile, wallet, account, Some(operation))
                    .map_err(|_| BAD_RECORD)?;
                if !receipts.payments.is_empty() {
                    return Err(FIRST_ACTIVITY);
                }
                let position = receipts.change_position.ok_or(RECEIPT_POSITION)?;
                Ok(InitialSession {
                    nonce: nonce()?,
                    operation,
                    connection,
                    position: Some(position),
                })
            },
        )?;
        retain(&directory, INITIAL_FILE, &began.encode())?;
        return first_run::emit(object([("status", string("activationAccepted"))]));
    }
    let prior = prior.ok_or(BAD_RECORD)?;
    if action == "agent-enrollment-activate" {
        return first_run::emit(object([("status", string("activationAccepted"))]));
    }
    let ready = read(&directory, READY_FILE, 32)?;
    if action == "agent-enrollment-report" {
        if ready.as_deref() != Some(activation_id.as_slice()) {
            return Err(WAIT);
        }
        let (client, pin) =
            connection::monitor_connection(&layout, &trust.client)?.ok_or(BAD_RECORD)?;
        if pin != prior.connection {
            return Err(BAD_RECORD);
        }
        let base = read(&directory, MONITOR_OFFER, 4_096)?.ok_or(STORAGE)?;
        let original = Offer::verify(&base, &trust.runner_signing).map_err(|_| BAD_RECORD)?;
        let password = unlock()?;
        let report = if let Some(operation) = operation {
            let [wallet, generation, account] = approved.reservation.ids;
            let payment = Wallet::monitor_payment(
                &layout.wallet(),
                trust.profile,
                password.as_bytes(),
                (wallet, account, generation),
                original.principal().map_err(|_| BAD_RECORD)?,
                operation,
            )
            .map_err(|_| "No authenticated payment matches that operation.")?;
            delegated_receipt(signing, &original, operation, &payment)
                .map_err(|_| BAD_RECORD)?
                .bytes()
                .to_vec()
        } else {
            let offer = monitor_offer(
                &layout, &trust, &approved, &prior, signing, &password, client,
            )?;
            if !original.same_account(&offer) {
                return Err(BAD_RECORD);
            }
            offer.bytes().to_vec()
        };
        return first_run::emit(object([("monitor_report", string(wire::text(&report)))]));
    }
    if action == "agent-enrollment-review" {
        let signing = trust
            .review_signing
            .filter(|_| approved.review)
            .ok_or(NO_TRUST)?;
        if ready.as_deref() != Some(activation_id.as_slice()) {
            return Err(WAIT);
        }
        let bytes = private_input()?;
        let decision = review_record(&bytes, &signing, activation_id)?;
        let queue =
            PrivateDirectory::open_or_create(directory.child(REVIEWS)).map_err(|_| STORAGE)?;
        retain(&queue, &hex(&decision.operation), &bytes)?;
        return first_run::emit(object([("status", string("reviewRecorded"))]));
    }
    if action == "agent-enrollment-mcp" {
        if ready.as_deref() != Some(activation_id.as_slice()) {
            return Err(WAIT);
        }
        let reviews = if let Some(signing) = trust.review_signing.filter(|_| approved.review) {
            let queue =
                PrivateDirectory::open_or_create(directory.child(REVIEWS)).map_err(|_| STORAGE)?;
            Some((queue, signing))
        } else {
            None
        };
        drop(directory);
        return embedded::with_enrollment_owner(
            &mut layout,
            trust.runner_peer,
            unlock()?,
            |layout, owner| {
                check_owner(&owner, &approved)?;
                let (_, pin) =
                    connection::monitor_connection(layout, &trust.client)?.ok_or(BAD_RECORD)?;
                if pin != prior.connection {
                    return Err(BAD_RECORD);
                }
                std::thread::scope(|scope| {
                    let (stop, stopped) = std::sync::mpsc::channel();
                    if let Some((queue, signing)) = reviews {
                        let owner = &owner;
                        std::thread::Builder::new()
                            .name("olivine-payment-reviews".into())
                            .spawn_scoped(scope, move || {
                                follow_reviews(owner, queue, signing, activation_id, stopped)
                            })
                            .map_err(|_| STORAGE)?;
                    }
                    let result =
                        connection::serve_enrollment_mcp(layout, &owner, &trust.client, pin);
                    drop(stop);
                    result
                })
            },
        );
    }
    let first_readiness = ready.is_none();
    if ready.as_deref().is_some_and(|saved| saved != activation_id) {
        return Err(BAD_RECORD);
    }
    if action == "agent-enrollment-funding" && first_readiness {
        return Err(WAIT);
    }
    let point = embedded::with_enrollment_owner(
        &mut layout,
        trust.runner_peer,
        unlock()?,
        |layout, owner| {
            check_owner(&owner, &approved)?;
            let [wallet, _, account] = approved.reservation.ids;
            let (_, connection) =
                connection::monitor_connection(layout, &trust.client)?.ok_or(BAD_RECORD)?;
            if connection != prior.connection {
                return Err(BAD_RECORD);
            }
            let client = connection::FundingClient::open(&owner, account, &trust.client)?;
            if reserve(&client, &trust, &approved, request)? != prior.operation {
                return Err(BAD_RECORD);
            }
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                if let Some(point) = current(
                    &owner,
                    &client,
                    &trust,
                    &prior,
                    wallet,
                    account,
                    first_readiness,
                )? {
                    return Ok(point);
                }
                if Instant::now() >= deadline {
                    return Err(WAIT);
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        },
    )?;
    crate::setup::peer_discovery::verify_pinned_tip(trust.profile, trust.mac_peer, point)
    .map_err(|_| "The independent BCH peer has yet to verify the same current block. Keep the wallet pending and retry.")?;
    if action == "agent-enrollment-funding" {
        return first_run::emit(object([
            ("status", string("fundingReady")),
            ("network", string(trust.profile.name())),
            ("operation_id", string(hex(&prior.operation))),
            (
                "address",
                string(cashaddr::encode(
                    crate::wallet_state::address_network(trust.profile),
                    &approved.reservation.receive,
                )),
            ),
        ]));
    }
    let (client, _) = connection::monitor_connection(&layout, &trust.client)?.ok_or(BAD_RECORD)?;
    let offer = monitor_offer(
        &layout,
        &trust,
        &approved,
        &prior,
        signing,
        &unlock()?,
        client,
    )?;
    let base = if let Some(base) = read(&directory, MONITOR_OFFER, 4_096)? {
        let original = Offer::verify(&base, &trust.runner_signing).map_err(|_| BAD_RECORD)?;
        if !original.same_account(&offer) {
            return Err(BAD_RECORD);
        }
        base
    } else {
        retain(&directory, MONITOR_OFFER, offer.bytes())?;
        offer.bytes().to_vec()
    };
    let encoded_initial = prior.encode();
    let mut reply = Vec::new();
    reply.extend_from_slice(&approved.proof);
    reply.extend_from_slice(&nonce()?);
    reply.extend_from_slice(&now()?.to_be_bytes());
    reply.extend_from_slice(&point.height.to_be_bytes());
    reply.extend_from_slice(&point.hash);
    reply.push(encoded_initial.len().try_into().map_err(|_| BAD_RECORD)?);
    reply.extend_from_slice(&encoded_initial);
    reply.extend_from_slice(&base);
    let (signing, _) = trust.keys(&directory, false)?;
    let reply = wire::seal(
        wire::REPLY,
        activation_id,
        &reply,
        signing.as_bytes(),
        &trust.mac_recipient,
    )?;
    retain(&directory, READY_FILE, &activation_id)?;
    first_run::emit(object([
        ("status", string("verifiedSession")),
        ("signed_reply", string(wire::text(&reply))),
    ]))
}

fn monitor_offer(
    layout: &Layout,
    trust: &Trust,
    approved: &Approved,
    prior: &InitialSession,
    signing: Secret<32>,
    password: &UnlockMaterial,
    client: crate::wallet::monitor::Client,
) -> Result<Offer> {
    let bounds = crate::wallet_scan::RECOVERY_BRANCH_LIMIT;
    let mut account = Wallet::monitor_account(
        &layout.wallet(),
        trust.profile,
        password.as_bytes(),
        prior.operation,
        (bounds, bounds),
        Some(client),
        system_clock(),
    )
    .map_err(|_| BAD_RECORD)?;
    let report = account.permissions.as_mut().ok_or(BAD_RECORD)?;
    report.review = Some(if approved.review {
        ReviewPreference::Ask
    } else {
        ReviewPreference::Default
    });
    if account.child_index != 0 || account.address_hash != approved.reservation.receive {
        return Err(BAD_RECORD);
    }
    delegated_offer(
        signing,
        trust.profile,
        &trust.installation,
        &trust.client,
        &account,
    )
    .map_err(|_| BAD_RECORD)
}

pub(super) fn installation_request(
    directory: &PrivateDirectory,
    trust: &Trust,
    signing: &[u8; 32],
    time: u64,
    saved: Option<Vec<u8>>,
    activated: bool,
) -> Result<Vec<u8>> {
    if let Some(request) = saved {
        wire::verify_request(&request, &trust.id, &trust.runner_signing, time, true)?;
        if activated
            || wire::verify_request(&request, &trust.id, &trust.runner_signing, time, false).is_ok()
        {
            return Ok(request);
        }
        let request = wire::request(&trust.id, signing, time)?;
        replace(directory, REQUEST_FILE, &request)?;
        return Ok(request);
    }
    if activated {
        return Err(STORAGE);
    }
    let request = wire::request(&trust.id, signing, time)?;
    retain(directory, REQUEST_FILE, &request)?;
    Ok(request)
}

fn open_wallet(
    directory: &PrivateDirectory,
    trust: &Trust,
    approved: &mut Approved,
    unlock: &UnlockMaterial,
) -> Result<Layout> {
    let path = directory.child("dedicated");
    if directory.present("dedicated").map_err(|_| STORAGE)? {
        return Layout::open(path);
    }
    let staging = directory.child("dedicated-staging");
    if directory
        .present("dedicated-staging")
        .map_err(|_| STORAGE)?
    {
        let layout = Layout::open(staging.clone())?;
        layout.check_existing()?;
    } else {
        let account = approved.account.take().ok_or(BAD_RECORD)?;
        create_layout_with(staging.clone(), trust.profile, false, |layout| {
            Wallet::create_delegated(
                &layout.wallet(),
                trust.profile,
                unlock.as_bytes(),
                account,
                approved.reservation.ids,
                approved.policy(),
            )
            .map(drop)
            .map_err(|_| STORAGE)
        })?;
    }
    directory.verify().map_err(|_| STORAGE)?;
    fs::rename(staging, &path).map_err(|_| STORAGE)?;
    directory.sync().map_err(|_| STORAGE)?;
    Layout::open(path)
}

fn check_owner(owner: &Owner<'_>, approved: &Approved) -> Result<()> {
    let [wallet, generation, account] = approved.reservation.ids;
    if owner.wallet_id != wallet
        || owner.recovery_generation != generation
        || owner.recovery()?.account_id != account
        || owner.account(account)?.policy != approved.policy()
    {
        return Err(BAD_RECORD);
    }
    Ok(())
}

struct Review {
    operation: [u8; 16],
    digest: [u8; 32],
    decision: payment::Decision,
}

fn review_record(bytes: &[u8], signing: &[u8; 33], activation: [u8; 32]) -> Result<Review> {
    let mut body = wire::authenticate(bytes, signing)?;
    if *take::<4>(&mut body)? != *b"OLC1" || *take(&mut body)? != activation {
        return Err(BAD_RECORD);
    }
    let operation = *take(&mut body)?;
    let digest = *take(&mut body)?;
    let expires = u64::from_be_bytes(*take(&mut body)?);
    let decision = match take::<1>(&mut body)?[0] {
        1 => payment::Decision::Approve,
        2 => payment::Decision::Reject,
        _ => return Err(BAD_RECORD),
    };
    let time = now()?;
    if operation == [0; 16]
        || digest == [0; 32]
        || !body.is_empty()
        || expires <= time
        || expires - time > 600
    {
        return Err(BAD_RECORD);
    }
    Ok(Review {
        operation,
        digest,
        decision,
    })
}

fn follow_reviews(
    owner: &Owner<'_>,
    queue: PrivateDirectory,
    signing: [u8; 33],
    activation: [u8; 32],
    stopped: std::sync::mpsc::Receiver<()>,
) {
    let mut applied = std::collections::BTreeSet::new();
    loop {
        if queue.verify().is_err() {
            return;
        }
        if let Ok(entries) = fs::read_dir(queue.path()) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                let Ok(operation) = unhex::<16>(name) else {
                    continue;
                };
                if applied.contains(&operation) {
                    continue;
                }
                let Ok(Some(bytes)) = read(&queue, name, 256) else {
                    continue;
                };
                let Ok(review) = review_record(&bytes, &signing, activation) else {
                    continue;
                };
                if review.operation != operation {
                    continue;
                }
                if payment::decide_with(
                    owner.layout.profile,
                    owner.context(),
                    review.decision,
                    review.operation,
                    review.digest,
                    sha256(&bytes),
                    |command| owner.call(command),
                )
                .is_ok()
                {
                    applied.insert(operation);
                }
            }
        }
        if !matches!(
            stopped.recv_timeout(Duration::from_millis(300)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ) {
            return;
        }
    }
}

fn reserve(
    client: &connection::FundingClient<'_>,
    trust: &Trust,
    approved: &Approved,
    request: [u8; 32],
) -> Result<[u8; 16]> {
    let [wallet, _, account] = approved.reservation.ids;
    let request_key = derived_request(b"olivine/dedicated/first-receive", request);
    let response = client
        .request(Command::Receive(ReceiveRequest {
            wallet_id: wallet,
            account_id: account,
            profile: trust.profile,
            request_key,
        }))?
        .into_data()
        .map_err(|_| BAD_RECORD)?;
    let projection = field(&response, "operation").ok_or(BAD_RECORD)?;
    let operation = string_field(projection, "operation_id")
        .and_then(|id| unhex(id).ok())
        .ok_or(BAD_RECORD)?;
    if string_field(projection, "request_key").and_then(|key| unhex(key).ok()) != Some(request_key)
        || crate::backup_handoff::operation_address_from_reply(
            &object([("data", response)]),
            trust.profile,
            account,
            operation,
        )
        .ok()
            != Some(approved.reservation.receive)
    {
        return Err(BAD_RECORD);
    }
    Ok(operation)
}

fn current(
    owner: &Owner<'_>,
    client: &connection::FundingClient<'_>,
    trust: &Trust,
    prior: &InitialSession,
    wallet: [u8; 16],
    account: [u8; 16],
    first: bool,
) -> Result<Option<ChainPoint>> {
    let receipts = owner
        .call(Command::Read(ReadRequest::ListIncomingPayments {
            wallet_id: wallet,
            account_id: account,
            receive_operation_id: Some(prior.operation),
            cursor: None,
        }))?
        .into_receipts(trust.profile, wallet, account, Some(prior.operation))
        .map_err(|_| BAD_RECORD)?;
    if first && !receipts.payments.is_empty() {
        return Err(FIRST_ACTIVITY);
    }
    let position = receipts.change_position;
    let gap = receipts.monitor.observation_gap;
    let sync = client
        .read(ReadRequest::GetSyncStatus {
            wallet_id: wallet,
            account_id: account,
        })?
        .into_funding_sync(wallet, account, trust.profile)
        .map_err(|_| BAD_RECORD)?;
    let (height, hash) = sync.selected;
    let status = FundingStatus {
        grant: Some(client.payment_granted(owner)?),
        monitor: Some(receipts.monitor),
        sync: Some(sync),
    };
    if status.check(trust.profile).is_err() {
        return Ok(None);
    }
    if first {
        if position != prior.position {
            // The feed also advances once when an observation gap is recorded.
            // A verified scan and an empty account-wide feed can establish that
            // this one advance did not come from a retained payment.
            if !gap || !gap_only_position(prior.position, position) {
                return Err(RECEIPT_POSITION);
            }
            let account_receipts = owner
                .call(Command::Read(ReadRequest::ListIncomingPayments {
                    wallet_id: wallet,
                    account_id: account,
                    receive_operation_id: None,
                    cursor: None,
                }))?
                .into_receipts(trust.profile, wallet, account, None)
                .map_err(|_| BAD_RECORD)?;
            if !account_receipts.payments.is_empty() {
                return Err(FIRST_ACTIVITY);
            }
            if receipt_revision(account_receipts.change_position) != receipt_revision(position) {
                return Ok(None);
            }
        }
        let balance = client
            .read(ReadRequest::GetBalance {
                wallet_id: wallet,
                account_id: account,
            })?
            .into_data()
            .map_err(|_| BAD_RECORD)?;
        if string_field(&balance, "confirmed_sat") != Some("0")
            || string_field(&balance, "spendable_sat") != Some("0")
        {
            return Err("The dedicated wallet must be unfunded before its first verification.");
        }
    }
    Ok(Some(ChainPoint { height, hash }))
}

fn receipt_revision(cursor: Option<[u8; 41]>) -> Option<u64> {
    let cursor = cursor?;
    let [1, ..] = cursor else {
        return None;
    };
    Some(u64::from_be_bytes(
        cursor[33..].try_into().expect("receipt revision"),
    ))
}

fn gap_only_position(before: Option<[u8; 41]>, after: Option<[u8; 41]>) -> bool {
    before
        .zip(after)
        .is_some_and(|(before, after)| before[..33] == after[..33])
        && receipt_revision(before)
            .and_then(|revision| revision.checked_add(1))
            .is_some_and(|revision| Some(revision) == receipt_revision(after))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_scan::ReceiptBook;

    #[test]
    fn one_receipt_gap_preserves_the_original_scope_and_revision() {
        let cursor = |revision: u64| {
            let mut token = [3_u8; 41];
            token[0] = 1;
            token[33..].copy_from_slice(&revision.to_be_bytes());
            token
        };
        let mut book = ReceiptBook::default();
        let original = cursor(book.position);
        book.note_gap().unwrap();
        book.note_gap().unwrap();
        assert!(book.rows.is_empty());
        let after_gap = cursor(book.position);
        assert!(gap_only_position(Some(original), Some(after_gap)));
        assert!(!gap_only_position(Some(after_gap), Some(original)));
        assert!(!gap_only_position(
            Some(original),
            Some(cursor(book.position + 1))
        ));
        let mut other = after_gap;
        other[1] ^= 1;
        assert!(!gap_only_position(Some(original), Some(other)));
        let mut page = after_gap;
        page[0] = 0;
        assert!(!gap_only_position(Some(original), Some(page)));
        assert!(!gap_only_position(Some(original), None));
    }
}
