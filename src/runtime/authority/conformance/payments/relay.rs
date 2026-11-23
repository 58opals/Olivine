//! Actual owned-loopback egress after durable admission. Accepted private clock
//! samples qualify policy; they are not real-host freshness or funded custody.
use super::*;
use crate::{
    authority::{AttemptPhase, PaymentDetail, PaymentState, TransportOutcome},
    peer,
    runtime::authority::relay::RelaySlot,
};
use std::{
    io::Read,
    net::{TcpListener, TcpStream},
    path::Path,
    thread,
};

struct Fixture {
    _scratch: pc::Scratch,
    runtime: Runtime,
    monitor: ClockMonitor,
    instant: Instant,
    utc: u64,
    entropy: RelayEntropy,
}

/// Continue B1's exact nonce stream and add only the sealed B2 attempt ID.
struct RelayEntropy {
    inner: pc::FixedEntropy,
    attempt_pending: bool,
}
impl Entropy for RelayEntropy {
    fn fill(&mut self, output: &mut [u8]) -> io::Result<()> {
        if output.len() == 16 && self.attempt_pending {
            output.fill(0xb2);
            self.attempt_pending = false;
            Ok(())
        } else {
            self.inner.fill(output)
        }
    }
}
impl Fixture {
    fn new(profile: Profile) -> Self {
        let (scratch, mut runtime) = submission_runtime(profile, 63);
        let a = &mut runtime.authority;
        let utc = a.wallet.effect_floor().unwrap();
        let (mut monitor, instant) = clock(a, utc);
        let initial = sample(&mut monitor, a, utc, instant, 0);
        a.wallet
            .sync_reconcile(a.headers.as_ref().unwrap().chain(), &initial)
            .unwrap();
        a.wallet
            .complete_sync(a.headers.as_ref().unwrap().chain(), &initial, &initial)
            .unwrap();
        let before = sample(&mut monitor, a, utc, instant, 1_000_000_000);
        let actor = agent_session(a, &before);
        let mut entropy = pc::FixedEntropy::new();
        let prepare = pc::request(profile, "change");
        let admission = a
            .start_prepare_with(&actor, prepare, Some(&before), &mut entropy)
            .unwrap();
        let prepared = sample(&mut monitor, a, utc, instant, 2_000_000_000);
        ok(a.prepare_reply_with(
            &actor,
            wire::CorrelationId::new("r").unwrap(),
            prepare,
            admission,
            Some(&prepared),
            &mut entropy,
        ));
        let submitted = sample(&mut monitor, a, utc, instant, 3_000_000_000);
        ok(a.dispatch_with(
            &actor,
            rrequest(Command::SubmitPayment(OperationRequest {
                wallet_id: prepare.wallet_id,
                operation_id: pc::OP,
                request_key: std::array::from_fn(|i| 0xc0 + i as u8),
            })),
            Some(&submitted),
            &mut entropy,
        ));
        let work = a
            .wallet
            .runtime_sign_ready_start(a.headers.as_ref().unwrap(), &submitted)
            .unwrap()
            .unwrap();
        let signed = sample(&mut monitor, a, utc, instant, 4_000_000_000);
        a.wallet
            .runtime_sign_ready_finish(work, a.headers.as_ref().unwrap(), &signed, &mut entropy)
            .unwrap();
        Self {
            _scratch: scratch,
            runtime,
            monitor,
            instant,
            utc,
            entropy: RelayEntropy {
                inner: entropy,
                attempt_pending: true,
            },
        }
    }
    fn at(&mut self, ns: u64) -> Sample {
        sample(
            &mut self.monitor,
            &self.runtime.authority,
            self.utc,
            self.instant,
            ns,
        )
    }
    fn attach(&mut self) -> TcpStream {
        self.attach_with_timeout(Duration::from_secs(3))
    }
    fn attach_with_timeout(&mut self, timeout: Duration) -> TcpStream {
        let now = self.at(5_000_000_000);
        let a = &mut self.runtime.authority;
        let candidate = a
            .wallet
            .runtime_relay_candidate(a.headers.as_ref().unwrap(), &now)
            .unwrap()
            .unwrap();
        let frame = a.wallet.runtime_relay_frame(&candidate).unwrap();
        let context = a.wallet.capture_runtime_context().unwrap();
        let (address, server) = handshake_peer(a.profile());
        let connection =
            peer::Connection::open(address, a.profile(), timeout, 2 * 1024 * 1024).unwrap();
        let remote = server.join().unwrap();
        a.relay = Some(RelaySlot::Ready {
            candidate,
            context,
            sender: connection.into_relay(frame).unwrap(),
        });
        remote
    }
    fn admit(&mut self) {
        let now = self.at(5_000_000_000);
        let a = &mut self.runtime.authority;
        ok(a.sources());
        assert!(a.admit_relay_with(Some(&now), &mut self.entropy).unwrap());
        assert!(matches!(a.relay, Some(RelaySlot::Sending { .. })));
    }
    fn payment(&self) -> PaymentDetail {
        let state = saved(&self.runtime.authority);
        state
            .authority
            .operations
            .iter()
            .find_map(|operation| match &operation.detail {
                crate::authority::OperationDetail::Payment(payment)
                    if operation.operation_id == pc::OP =>
                {
                    Some(payment.clone())
                }
                _ => None,
            })
            .unwrap()
    }
}

pub(super) fn handshake_peer(
    profile: Profile,
) -> (std::net::SocketAddr, thread::JoinHandle<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut budget = 2 * 1024 * 1024;
        let header = peer::wire::read_header(&mut stream, profile, &mut budget).unwrap();
        assert_eq!(header.command(), "version");
        let local = peer::wire::read_control_payload(&mut stream, &header).unwrap();
        let nonce = u64::from_le_bytes(local[72..80].try_into().unwrap());
        let mut version = peer::wire::encode_version(!nonce, 0);
        version[4..12].copy_from_slice(&1u64.to_le_bytes());
        peer::wire::write_message(&mut stream, profile, "version", &version).unwrap();
        let header = peer::wire::read_header(&mut stream, profile, &mut budget).unwrap();
        assert_eq!(header.command(), "verack");
        assert!(
            peer::wire::read_control_payload(&mut stream, &header)
                .unwrap()
                .is_empty()
        );
        peer::wire::write_message(&mut stream, profile, "verack", &[]).unwrap();
        stream
    });
    (address, server)
}
pub(super) fn no_bytes(remote: &mut TcpStream) {
    remote.set_nonblocking(true).unwrap();
    assert_eq!(
        remote.read(&mut [0u8; 1]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    remote.set_nonblocking(false).unwrap();
}
pub(super) fn eof(remote: &mut TcpStream) {
    assert_eq!(remote.read(&mut [0u8; 1]).unwrap(), 0);
}
/// Capture the original transaction frame, including any prefix the caller
/// already observed, then complete the public ping exchange on the same socket.
pub(super) fn finish_relay(
    authority: &mut Authority,
    now: &Sample,
    entropy: &mut dyn Entropy,
    remote: &mut TcpStream,
    prefix: &[u8],
) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(3);
    while matches!(authority.relay, Some(RelaySlot::Sending { .. })) {
        assert!(Instant::now() < deadline);
        ok(authority.sources());
        authority.pump_relay_with(Some(now), entropy).unwrap();
    }
    assert!(matches!(authority.relay, Some(RelaySlot::Retiring { .. })));
    assert!(prefix.len() <= 24);
    let mut frame = prefix.to_vec();
    frame.resize(24, 0);
    remote.read_exact(&mut frame[prefix.len()..]).unwrap();
    assert_eq!(&frame[4..16], b"tx\0\0\0\0\0\0\0\0\0\0");
    let length = u32::from_le_bytes(frame[16..20].try_into().unwrap()) as usize;
    assert!(length <= 2 * 1024 * 1024);
    frame.resize(24 + length, 0);
    remote.read_exact(&mut frame[24..]).unwrap();
    let profile = authority.profile();
    let ping = peer::wire::read_header(remote, profile, &mut 32).unwrap();
    assert_eq!(ping.command(), "ping");
    let nonce = peer::wire::read_control_payload(remote, &ping).unwrap();
    assert_eq!(nonce.len(), 8);
    peer::wire::write_message(remote, profile, "pong", &nonce).unwrap();
    eof(remote);
    while !authority.drain_retiring_relay().unwrap() {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    frame
}
fn frame(profile: Profile) -> Vec<u8> {
    let data = json::parse(
        include_bytes!("../../../../../tests/fixtures/relay-tx-frames-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let r = row(&data, &format!("{}-change", pc::name(profile)));
    pc::bytes(text(r, "frame_hex"))
}

#[test]
fn exact_loopback_frame_starts_only_after_durable_admission_and_never_rearms() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::new(profile);
        assert_eq!(f.payment().state, PaymentState::Ready);
        assert!(f.payment().attempts.is_empty());
        let mut remote = f.attach();
        no_bytes(&mut remote);
        f.admit();
        let admitted_snapshot = fs::read(f.runtime.authority.spool.join("wallet.oliv")).unwrap();
        no_bytes(&mut remote);
        let now = f.at(6_000_000_000);
        let actual = finish_relay(
            &mut f.runtime.authority,
            &now,
            &mut f.entropy,
            &mut remote,
            &[],
        );
        assert!(f.runtime.authority.relay.is_none());
        let ended = f.payment();
        // Decode the exact pre-pump read after the original bounded handoff.
        let admitted = decode_saved(profile, &admitted_snapshot);
        let admitted = admitted
            .authority
            .operations
            .iter()
            .find_map(|operation| match &operation.detail {
                crate::authority::OperationDetail::Payment(payment)
                    if operation.operation_id == pc::OP =>
                {
                    Some(payment.clone())
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(admitted.state, PaymentState::Submitting);
        assert_eq!(admitted.attempts.len(), 1);
        assert_eq!(admitted.attempts[0].phase, AttemptPhase::Admitted);
        assert_eq!(ended.state, PaymentState::Uncertain);
        assert_eq!(ended.attempts.len(), 1);
        assert_eq!(ended.attempts[0].phase, AttemptPhase::Ended);
        assert_eq!(
            ended.attempts[0].transport_outcome,
            TransportOutcome::LocalWriteComplete
        );
        assert_eq!(actual, frame(profile));
        assert!(
            !f.runtime
                .authority
                .pump_relay_with(None, &mut f.entropy)
                .unwrap()
        );
        assert_eq!(f.payment(), ended);
    }
}

#[test]
fn https_loopback_launch_and_retirement_preserve_the_admitted_liability() {
    const LOOPBACK_ONLY: &str = "OLIVINE_HTTPS_RELAY_LOOPBACK_ONLY";
    if std::env::var_os(LOOPBACK_ONLY).is_none() {
        if !Path::new("/usr/bin/curl").is_file() {
            eprintln!("Skipping HTTPS helper conformance: /usr/bin/curl is unavailable.");
            return;
        }
        // The product preserves the managed host's proxy settings. Run this
        // disposable witness without inherited proxies so it can only touch
        // its own loopback listener.
        assert!(
            std::process::Command::new(std::env::current_exe().unwrap())
                .env_clear()
                .env(LOOPBACK_ONLY, "1")
                .args([
                    "--exact",
                    "runtime::authority::conformance::payments::relay::https_loopback_launch_and_retirement_preserve_the_admitted_liability",
                ])
                .status()
                .unwrap()
                .success()
        );
        return;
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = crate::https::Endpoint::parse(&format!(
        "https://{}/broadcast",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    for launch in [false, true] {
        let mut f = Fixture::new(Profile::Chipnet);
        let original = f.payment();
        let now = f.at(5_000_000_000);
        let a = &mut f.runtime.authority;
        let candidate = a
            .wallet
            .runtime_relay_candidate(a.headers.as_ref().unwrap(), &now)
            .unwrap()
            .unwrap();
        let frame = a.wallet.runtime_relay_frame(&candidate).unwrap();
        a.relay = Some(RelaySlot::Ready {
            candidate,
            context: a.wallet.capture_runtime_context().unwrap(),
            sender: frame.into_https_relay(endpoint.clone()).unwrap(),
        });
        f.admit();
        let before_launch = f.payment();
        assert_eq!(before_launch.attempts[0].phase, AttemptPhase::Admitted);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let a = &mut f.runtime.authority;
        let remote = if launch {
            assert!(a.pump_relay_with(Some(&now), &mut f.entropy).unwrap());
            let deadline = Instant::now() + Duration::from_secs(5);
            Some(loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "HTTPS helper did not connect");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("loopback accept: {error}"),
                }
            })
        } else {
            None
        };
        if launch {
            assert_eq!(f.payment().attempts[0].phase, AttemptPhase::HandedOff);
        }
        let a = &mut f.runtime.authority;
        // The test listener never responds to the TLS handshake. At this
        // point a started helper already owns the signed request.
        ok(a.stop_relay_with(None, &mut f.entropy));
        if launch {
            assert!(matches!(a.relay, Some(RelaySlot::RetiringHttps { .. })));
            let deadline = Instant::now() + Duration::from_secs(5);
            while !a.drain_retiring_relay().unwrap() {
                assert!(Instant::now() < deadline, "HTTPS helper did not retire");
                thread::sleep(Duration::from_millis(5));
            }
        }
        drop(remote);
        assert!(a.relay.is_none());
        assert!(!a.pump_relay_with(Some(&now), &mut f.entropy).unwrap());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let ended = f.payment();
        assert_eq!(ended.state, PaymentState::Uncertain);
        assert!(ended.liability_held());
        assert_eq!(ended.attempts.len(), 1);
        assert_eq!(ended.attempts[0].phase, AttemptPhase::Ended);
        assert_eq!(
            ended.attempts[0].transport_outcome,
            if launch {
                TransportOutcome::TransportError
            } else {
                TransportOutcome::NoHandoffProven
            }
        );
        assert_eq!(ended.signed, original.signed);
    }
}

#[test]
fn passphrase_rotation_keeps_sessions_but_disarms_old_proof_and_invalidates_ack_after_end() {
    let profile = Profile::Mainnet;
    let mut f = Fixture::new(profile);
    let now = f.at(5_000_000_000);
    let owner = owner_session(&mut f.runtime.authority, Some(&now));
    let integration = agent_session(&mut f.runtime.authority, &now);
    let context = f
        .runtime
        .authority
        .wallet
        .capture_runtime_context()
        .unwrap();
    let original_payment = f.payment();
    let mut remote = f.attach();
    no_bytes(&mut remote);
    f.admit();
    let a = &mut f.runtime.authority;
    let Some(RelaySlot::Sending { ticket, sender }) = &a.relay else {
        panic!("admitted fixture")
    };
    a.wallet
        .runtime_relay_guard(
            ticket,
            &sender.identity(),
            a.headers.as_ref().unwrap().chain(),
            &now,
            crate::wallet::payments::RelayWriteStage::FirstByte,
        )
        .unwrap();
    let new_phrase = b"olivine public relay rotation phrase";
    let mut entropy = FixtureEntropy::new();
    let (_, mut recipe) = ok(a.dispatch_with(
        &owner,
        rrequest(Command::RotatePassphrase {
            passphrase: wire::UnlockMaterial::from_raw(new_phrase.to_vec()).unwrap(),
        }),
        Some(&now),
        &mut entropy,
    ));
    let rotated = fs::read(a.spool.join("wallet.oliv")).unwrap();
    let rotated_header = Header::parse(&rotated, profile, Kind::Snapshot).unwrap();
    a.wallet.validate_runtime_context(&context).unwrap();
    a.wallet
        .runtime_session_time(owner.actor(), Some(&now))
        .unwrap();
    a.wallet
        .runtime_session_time(integration.actor(), Some(&now))
        .unwrap();
    let Some(RelaySlot::Sending { ticket, sender }) = &a.relay else {
        panic!("rotation preserves the existing sender until ordinary currentness handling")
    };
    // This SDK guard has no transport deadline: rekey's proof loss itself
    // invalidates the handoff despite surviving identity/session/context.
    assert!(
        a.wallet
            .runtime_relay_guard(
                ticket,
                &sender.identity(),
                a.headers.as_ref().unwrap().chain(),
                &now,
                crate::wallet::payments::RelayWriteStage::FirstByte,
            )
            .is_err()
    );
    ok(a.stop_invalid_relay_with(Some(&now), &mut entropy));
    assert!(a.relay.is_none());
    eof(&mut remote);
    let ended = fs::read(a.spool.join("wallet.oliv")).unwrap();
    let ended_header = Header::parse(&ended, profile, Kind::Snapshot).unwrap();
    assert_eq!(ended_header.sequence, rotated_header.sequence + 1);
    assert!(
        a.check_reply_with(&owner, &mut recipe, Some(&now), &mut entropy)
            .is_err()
    );
    assert!(
        a.check_reply_time_with(&owner, &recipe, Some(&now), &mut entropy)
            .is_err()
    );
    // Expensive authentication is after sender retirement, outside its original
    // three-second window. End keeps the signed liability and immutable bytes.
    let key = crate::custody::Key::derive(new_phrase, &ended_header.salt).unwrap();
    let state = State::decode(&key.open(&ended_header, &ended).unwrap(), &ended_header).unwrap();
    let payment = state
        .authority
        .operations
        .iter()
        .find_map(|operation| match &operation.detail {
            crate::authority::OperationDetail::Payment(payment)
                if operation.operation_id == pc::OP =>
            {
                Some(payment)
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(payment.state, PaymentState::Uncertain);
    assert!(payment.liability_held());
    assert_eq!(payment.attempts.len(), 1);
    assert_eq!(payment.attempts[0].phase, AttemptPhase::Ended);
    assert_eq!(
        payment.attempts[0].transport_outcome,
        TransportOutcome::NoHandoffProven
    );
    assert_eq!(payment.signed, original_payment.signed);
    assert_eq!(payment.preview, original_payment.preview);
}

#[test]
fn admitted_cancel_refuses_without_disarming_then_clock_loss_ends_conservatively() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::new(profile);
        let mut remote = f.attach();
        let owner = owner_session(&mut f.runtime.authority, None);
        f.admit();
        let admitted = f.payment();
        let (reply, recipe) = ok(f.runtime.authority.dispatch_with(
            &owner,
            rrequest(Command::CancelOperation(OperationRequest {
                wallet_id: pc::request(profile, "change").wallet_id,
                operation_id: pc::OP,
                request_key: [0xee; 32],
            })),
            None,
            &mut f.entropy,
        ));
        assert_eq!(error(&reply), RefusalCode::StaleState);
        assert!(matches!(recipe.kind, ReplyKind::Cancellation { .. }));
        assert!(matches!(
            f.runtime.authority.relay,
            Some(RelaySlot::Sending { .. })
        ));
        assert_eq!(f.payment().attempts, admitted.attempts);
        no_bytes(&mut remote);
        let a = &mut f.runtime.authority;
        ok(a.sources());
        a.pump_relay_with(None, &mut f.entropy).unwrap();
        eof(&mut remote);
        let ended = f.payment();
        assert_eq!(ended.state, PaymentState::Uncertain);
        assert_eq!(ended.attempts.len(), 1);
        assert_eq!(
            ended.attempts[0].transport_outcome,
            TransportOutcome::NoHandoffProven
        );
    }
}

#[test]
fn lock_and_shutdown_close_sender_before_their_successful_acknowledgment() {
    for (profile, command) in [
        (Profile::Mainnet, Command::Lock),
        (Profile::Chipnet, Command::Shutdown),
    ] {
        let mut f = Fixture::new(profile);
        let mut remote = f.attach();
        let owner = owner_session(&mut f.runtime.authority, None);
        f.admit();
        let (reply, recipe) =
            ok(f.runtime
                .authority
                .dispatch_with(&owner, rrequest(command), None, &mut f.entropy));
        assert!(
            wire::decode_reply(reply.as_bytes())
                .unwrap()
                .error()
                .is_none()
        );
        assert!(f.runtime.authority.relay.is_none());
        eof(&mut remote);
        assert_eq!(f.payment().attempts.len(), 1);
        assert_eq!(
            f.payment().attempts[0].transport_outcome,
            TransportOutcome::NoHandoffProven
        );
        ok(f.runtime
            .authority
            .check_reply_time_with(&owner, &recipe, None, &mut f.entropy));
    }
}

struct FailedEntropy;
impl Entropy for FailedEntropy {
    fn fill(&mut self, _: &mut [u8]) -> io::Result<()> {
        Err(io::Error::other("exposed fixture failure"))
    }
}
#[test]
fn result_publication_failure_is_fatal_and_retains_conservative_admission() {
    let mut f = Fixture::new(Profile::Mainnet);
    let mut remote = f.attach();
    f.admit();
    let now = f.at(6_000_000_000);
    let a = &mut f.runtime.authority;
    ok(a.sources());
    assert!(a.pump_relay_with(Some(&now), &mut FailedEntropy).is_err());
    assert!(a.failed());
    assert!(a.wallet.is_locked());
    assert!(a.relay.is_none());
    let conservative = f.payment();
    assert_eq!(conservative.attempts.len(), 1);
    assert_eq!(conservative.attempts[0].phase, AttemptPhase::Admitted);
    assert_eq!(
        conservative.attempts[0].transport_outcome,
        TransportOutcome::Pending
    );
    let mut actual = Vec::new();
    remote.read_to_end(&mut actual).unwrap();
    assert!(!actual.is_empty());
    assert!(frame(Profile::Mainnet).starts_with(&actual));
}

#[test]
fn actual_source_change_disarms_before_any_byte_and_keeps_durable_attempt() {
    let mut f = Fixture::new(Profile::Chipnet);
    let mut remote = f.attach();
    f.admit();
    fs::write(f.runtime.authority.spool.join("owner.bootstrap"), [0u8; 32]).unwrap();
    assert!(f.runtime.authority.relay_step(true).is_err());
    assert!(f.runtime.authority.failed());
    assert!(f.runtime.authority.wallet.is_locked());
    eof(&mut remote);
    assert_eq!(f.payment().attempts.len(), 1);
    assert_eq!(f.payment().attempts[0].phase, AttemptPhase::Admitted);
}

#[test]
fn expired_prepared_connection_closes_count_zero_before_admission() {
    let mut f = Fixture::new(Profile::Mainnet);
    let mut remote = f.attach_with_timeout(Duration::from_secs(1));
    no_bytes(&mut remote);
    thread::sleep(Duration::from_millis(1_100));
    let now = f.at(5_000_000_000);
    let a = &mut f.runtime.authority;
    ok(a.sources());
    assert!(a.admit_relay_with(Some(&now), &mut f.entropy).unwrap());
    assert!(a.relay.is_none());
    eof(&mut remote);
    let failed = f.payment();
    assert_eq!(failed.state, PaymentState::ClosedUnsubmitted);
    assert!(failed.attempts.is_empty());
    assert_eq!(
        failed.blocker,
        Some(crate::authority::BlockerCode::Error(
            RefusalCode::NetworkUnavailable
        ))
    );
}

#[test]
fn deadline_after_admission_keeps_the_attempt_and_liability() {
    let mut f = Fixture::new(Profile::Chipnet);
    let mut remote = f.attach_with_timeout(Duration::from_secs(1));
    f.admit();
    thread::sleep(Duration::from_millis(1_100));
    let now = f.at(6_000_000_000);
    let a = &mut f.runtime.authority;
    ok(a.sources());
    a.pump_relay_with(Some(&now), &mut f.entropy).unwrap();
    eof(&mut remote);
    let ended = f.payment();
    assert_eq!(ended.state, PaymentState::Uncertain);
    assert_eq!(ended.attempts.len(), 1);
    assert_eq!(
        ended.attempts[0].transport_outcome,
        TransportOutcome::NoHandoffProven
    );
}

#[test]
fn temporary_admission_guard_loss_retains_the_same_signed_ready_intention() {
    let mut f = Fixture::new(Profile::Chipnet);
    let mut remote = f.attach();
    let ready = f.payment();
    let a = &mut f.runtime.authority;
    ok(a.sources());
    assert!(a.admit_relay_with(None, &mut f.entropy).unwrap());
    assert!(a.relay.is_none());
    eof(&mut remote);
    assert_eq!(f.payment(), ready);
    assert!(f.payment().attempts.is_empty());
}

#[test]
fn lock_retires_public_preparation_and_discards_its_late_completion() {
    let mut f = Fixture::new(Profile::Mainnet);
    let now = f.at(5_000_000_000);
    let a = &mut f.runtime.authority;
    let owner = owner_session(a, None);
    let candidate = a
        .wallet
        .runtime_relay_candidate(a.headers.as_ref().unwrap(), &now)
        .unwrap()
        .unwrap();
    let context = a.wallet.capture_runtime_context().unwrap();
    let (address, server) = handshake_peer(a.profile());
    let profile = a.profile();
    let worker = thread::spawn(move || {
        peer::Connection::open(address, profile, Duration::from_secs(3), 2 * 1024 * 1024)
    });
    a.relay = Some(RelaySlot::Preparing {
        candidate,
        context,
        worker,
    });
    let (_, recipe) = ok(a.dispatch_with(&owner, rrequest(Command::Lock), None, &mut f.entropy));
    assert!(matches!(a.relay, Some(RelaySlot::Retiring { .. })));
    assert!(!a.drained());
    ok(a.check_reply_time_with(&owner, &recipe, None, &mut f.entropy));
    let mut remote = server.join().unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !matches!(&a.relay, Some(RelaySlot::Retiring { worker }) if worker.is_finished()) {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    assert!(a.drain_retiring_relay().unwrap());
    assert!(a.drained());
    eof(&mut remote);
    assert_eq!(f.payment().state, PaymentState::ClosedUnsubmitted);
    assert!(f.payment().attempts.is_empty());
}
