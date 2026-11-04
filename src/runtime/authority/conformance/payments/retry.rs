//! Real retry connection/admission/write ordering with independent frozen bytes.
//! Current and elapsed time are conditional private accepted-sample premises;
//! historical headers do not establish present OS Current or peer acceptance.
use super::relay::{eof, handshake_peer, no_bytes};
use super::*;
use crate::local_protocol::{PaymentPolicy, PolicyRequest};
mod owner;
mod policy;
use crate::{
    authority::{
        AttemptPhase, BlockerCode, OperationDetail, PaymentDetail, PaymentState, TransportOutcome,
    },
    runtime::authority::relay::RelaySlot,
    synchronization::{ReconciliationEvidence, conformance::retry::completion},
};
use std::{
    io::Read,
    net::{TcpListener, TcpStream},
    thread,
};

struct RetryEntropy {
    attempt: u8,
    nonce: u8,
    attempt_ids: std::collections::VecDeque<[u8; 16]>,
}
impl Entropy for RetryEntropy {
    fn fill(&mut self, output: &mut [u8]) -> io::Result<()> {
        match output.len() {
            16 => {
                if let Some(id) = self.attempt_ids.pop_front() {
                    output.copy_from_slice(&id);
                    return Ok(());
                }
                output.fill(self.attempt);
                self.attempt = self.attempt.checked_add(1).unwrap();
            }
            24 => {
                output.fill(self.nonce);
                self.nonce = self.nonce.checked_add(1).unwrap();
            }
            32 => output.fill(0x91),
            _ => panic!("unexpected retry entropy width"),
        }
        Ok(())
    }
}

struct Fixture {
    _scratch: pc::Scratch,
    runtime: Runtime,
    monitor: ClockMonitor,
    instant: Instant,
    utc: u64,
    entropy: RetryEntropy,
}

fn payment(state: &State) -> &PaymentDetail {
    state
        .authority
        .operations
        .iter()
        .find_map(|operation| match &operation.detail {
            OperationDetail::Payment(payment) if operation.operation_id == pc::OP => Some(payment),
            _ => None,
        })
        .unwrap()
}

fn reference(profile: Profile, stage: &str) -> State {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "tests/fixtures/retry-{}-{stage}-plaintext-v1.json",
        pc::name(profile),
    ));
    let plain = fs::read(path).unwrap();
    State::decode(
        plain.strip_suffix(b"\n").unwrap_or(&plain),
        &header(profile),
    )
    .unwrap()
}

fn header(profile: Profile) -> Header {
    Header {
        profile,
        wallet_id: WALLET,
        recovery_generation: RECOVERY,
        salt: std::array::from_fn(|i| i as u8),
        nonce: [0xf4; 24],
        sequence: 80,
        kind: Kind::Snapshot,
        plaintext_schema: 3,
    }
}

impl Fixture {
    fn new(profile: Profile) -> Self {
        let (scratch, store) = pc::directory(profile, false);
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "tests/fixtures/relay-admission-{}-ended-local-write-plaintext-v1.json",
            pc::name(profile),
        ));
        let plain = fs::read(path).unwrap();
        let plain = plain.strip_suffix(b"\n").unwrap_or(&plain);
        let header = header(profile);
        let input = State::decode(plain, &header).unwrap();
        let mut envelope = header.encode(plain.len()).unwrap().to_vec();
        envelope.extend(
            crate::chacha20poly1305::seal(&envelope_key(&header), &header.nonce, &envelope, plain)
                .unwrap(),
        );
        fs::write(scratch.0.join("w/wallet.oliv"), envelope).unwrap();
        let unused_peer = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut runtime = unlock_existing(
            Runtime::open(Config {
                profile,
                state_dir: scratch.0.join("w"),
                peer: unused_peer.local_addr().unwrap(),
                headers: Some(store),
            })
            .unwrap(),
        );
        // Independently frozen T is original preparation+301. Starting this
        // restart wait at T-30 reaches admission2 at that same literal T.
        let admitted2 = reference(profile, "after-lifetime-admitted2");
        let utc = payment(&admitted2).attempts[1].admitted_at_utc - 30;
        assert!(utc >= input.last_effect);
        let (monitor, instant) = clock(&runtime.authority, utc);
        // Install one historical monitor for this conditional fixture. Actual
        // OS refresh then rejects drift, so automatic result checkpoints use
        // conservative None rather than importing today's wall-clock floor.
        // The separate accepted monitor below never resets across admissions.
        runtime.authority.clock = Some(
            ClockMonitor::start_at(
                runtime.authority.wallet.effect_floor().unwrap(),
                Some(Duration::from_secs(utc)),
                instant,
            )
            .unwrap(),
        );
        let mut fixture = Self {
            _scratch: scratch,
            runtime,
            monitor,
            instant,
            utc,
            entropy: RetryEntropy {
                attempt: 0xd2,
                nonce: 0xd0,
                attempt_ids: std::collections::VecDeque::new(),
            },
        };
        let anchor = fixture.at(0);
        fixture
            .runtime
            .authority
            .wallet
            .runtime_relay_wait(Some(&anchor))
            .unwrap();
        fixture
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

    fn payment(&self) -> PaymentDetail {
        payment(&saved(&self.runtime.authority)).clone()
    }

    fn qualified(&mut self, ns: u64) -> (ReconciliationEvidence, Sample) {
        let now = self.at(ns);
        let a = &mut self.runtime.authority;
        ok(a.sources());
        a.wallet.runtime_relay_wait(Some(&now)).unwrap();
        let evidence = completion(&mut a.wallet, a.headers.as_mut().unwrap(), &now, &now, &now);
        (evidence, now)
    }

    fn begin(&mut self, ns: u64) -> (TcpStream, Sample) {
        let (evidence, now) = self.qualified(ns);
        let (address, peer) = handshake_peer(self.runtime.authority.profile());
        let a = &mut self.runtime.authority;
        a.peer = address;
        assert!(a.begin_retry(evidence, Some(&now)).unwrap());
        assert!(matches!(a.relay, Some(RelaySlot::Preparing { .. })));
        let remote = peer.join().unwrap();
        self.ready();
        (remote, now)
    }

    fn ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while matches!(&self.runtime.authority.relay, Some(RelaySlot::Preparing { worker, .. }) if !worker.is_finished())
        {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        self.runtime.authority.relay_step(false).unwrap();
    }

    fn admit(&mut self, now: &Sample, number: usize) {
        let a = &mut self.runtime.authority;
        ok(a.sources());
        assert!(a.admit_relay_with(Some(now), &mut self.entropy).unwrap());
        assert!(matches!(a.relay, Some(RelaySlot::Sending { .. })));
        let actual = self.payment();
        assert_eq!(actual.attempts.len(), number);
        assert_eq!(actual.attempts[number - 1].number as usize, number);
        assert_eq!(actual.attempts[number - 1].phase, AttemptPhase::Admitted);
        assert_eq!(actual.state, PaymentState::Submitting);
    }

    fn send(&mut self, now: &Sample, remote: &mut TcpStream, number: usize) {
        no_bytes(remote);
        self.admit(now, number);
        no_bytes(remote);
        self.finish(now, remote, number);
    }

    fn finish(&mut self, now: &Sample, remote: &mut TcpStream, number: usize) {
        for _ in 0..1_000 {
            let a = &mut self.runtime.authority;
            ok(a.sources());
            a.pump_relay_with(Some(now), &mut self.entropy).unwrap();
            if a.relay.is_none() {
                break;
            }
        }
        assert!(self.runtime.authority.relay.is_none());
        let ended = self.payment();
        assert_eq!(ended.state, PaymentState::Uncertain);
        assert_eq!(ended.attempts.len(), number);
        assert_eq!(ended.attempts[number - 1].phase, AttemptPhase::Ended);
        assert_eq!(
            ended.attempts[number - 1].transport_outcome,
            TransportOutcome::LocalWriteComplete
        );
        let mut actual = Vec::new();
        remote.read_to_end(&mut actual).unwrap();
        let wire = json::parse(
            include_bytes!("../../../../../tests/fixtures/retry-wire-v1.json"),
            Limits::SNAPSHOT,
        )
        .unwrap();
        let expected = row(
            &wire,
            &format!("{}-change", pc::name(self.runtime.authority.profile())),
        );
        assert_eq!(&actual[..24], pc::bytes(text(expected, "header_hex")));
        assert_eq!(
            sha256(&actual).as_slice(),
            pc::bytes(text(expected, "frame_sha256"))
        );
        assert_eq!(&actual[24..], ended.signed.as_ref().unwrap().bytes);
    }
}

#[test]
fn actual_successful_reconciliations_drive_same_byte_attempts_two_three_and_no_fourth() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::new(profile);
        let original = f.payment();
        let (mut remote, now) = f.begin(30_000_000_000);
        no_bytes(&mut remote);
        f.admit(&now, 2);
        let admitted = f.payment();
        let expected = reference(profile, "after-lifetime-admitted2");
        assert_eq!(admitted.attempts[1], payment(&expected).attempts[1]);
        assert_eq!(admitted.signed, original.signed);
        assert_eq!(admitted.preview, original.preview);
        assert_eq!(admitted.attempts[0], original.attempts[0]);
        no_bytes(&mut remote);
        f.finish(&now, &mut remote, 2);

        let (evidence, early) = f.qualified(149_999_999_999);
        assert!(
            !f.runtime
                .authority
                .begin_retry(evidence, Some(&early))
                .unwrap()
        );
        assert!(f.runtime.authority.relay.is_none());
        assert_eq!(f.payment().attempts.len(), 2);
        let (mut remote, now) = f.begin(150_000_000_000);
        f.send(&now, &mut remote, 3);
        let exhausted = f.payment();
        assert_eq!(exhausted.blocker, Some(BlockerCode::RelayBudgetExhausted));
        assert!(exhausted.liability_held());
        assert_eq!(exhausted.signed, original.signed);
        let unused = TcpListener::bind("127.0.0.1:0").unwrap();
        unused.set_nonblocking(true).unwrap();
        f.runtime.authority.peer = unused.local_addr().unwrap();
        let (evidence, now) = f.qualified(300_000_000_000);
        assert!(
            !f.runtime
                .authority
                .begin_retry(evidence, Some(&now))
                .unwrap()
        );
        let actor = agent_session(&mut f.runtime.authority, &now);
        for request_key in [std::array::from_fn(|i| 0xc0 + i as u8), [0xee; 32]] {
            ok(f.runtime.authority.dispatch_with(
                &actor,
                rrequest(Command::SubmitPayment(OperationRequest {
                    wallet_id: WALLET,
                    operation_id: pc::OP,
                    request_key,
                })),
                Some(&now),
                &mut f.entropy,
            ));
        }
        assert!(!f.runtime.authority.relay_step(true).unwrap());
        assert_eq!(
            unused.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(f.payment(), exhausted);
    }
}

#[test]
fn retry_connection_failure_consumes_only_the_offer_and_needs_a_new_successful_pass() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::new(profile);
        let (evidence, now) = f.qualified(30_000_000_000);
        let unused = TcpListener::bind("127.0.0.1:0").unwrap();
        f.runtime.authority.peer = unused.local_addr().unwrap();
        drop(unused);
        let held = f.payment();
        assert!(
            f.runtime
                .authority
                .begin_retry(evidence, Some(&now))
                .unwrap()
        );
        f.ready();
        assert!(f.runtime.authority.relay.is_none());
        assert_eq!(f.payment(), held);
        assert!(!f.runtime.authority.relay_step(true).unwrap());
        assert_eq!(f.payment(), held);
        let (mut remote, now) = f.begin(60_000_000_000);
        f.send(&now, &mut remote, 2);
        assert_eq!(f.payment().attempts[0], held.attempts[0]);
    }
}

#[test]
fn occupied_slot_drops_a_fresh_completion_without_saving_a_future_connection() {
    let mut f = Fixture::new(Profile::Mainnet);
    let (evidence, now) = f.qualified(30_000_000_000);
    let (address, peer) = handshake_peer(Profile::Mainnet);
    f.runtime.authority.peer = address;
    assert!(
        f.runtime
            .authority
            .begin_retry(evidence, Some(&now))
            .unwrap()
    );
    let (busy_evidence, now) = f.qualified(30_000_000_000);
    assert!(
        !f.runtime
            .authority
            .begin_retry(busy_evidence, Some(&now))
            .unwrap()
    );
    ok(f.runtime
        .authority
        .stop_relay_with(Some(&now), &mut f.entropy));
    let mut remote = peer.join().unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !matches!(&f.runtime.authority.relay, Some(RelaySlot::Retiring { worker }) if worker.is_finished())
    {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    assert!(f.runtime.authority.drain_retiring_relay().unwrap());
    eof(&mut remote);
    let held = f.payment();
    let unused = TcpListener::bind("127.0.0.1:0").unwrap();
    unused.set_nonblocking(true).unwrap();
    f.runtime.authority.peer = unused.local_addr().unwrap();
    assert!(!f.runtime.authority.relay_step(true).unwrap());
    assert_eq!(
        unused.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(f.payment(), held);
    assert_eq!(held.attempts.len(), 1);
}

#[test]
fn lost_current_before_retry_admission_discards_ready_without_closing_the_liability() {
    let mut f = Fixture::new(Profile::Chipnet);
    let (mut remote, _) = f.begin(30_000_000_000);
    let held = f.payment();
    no_bytes(&mut remote);
    let a = &mut f.runtime.authority;
    ok(a.sources());
    assert!(a.admit_relay_with(None, &mut f.entropy).unwrap());
    assert!(a.relay.is_none());
    eof(&mut remote);
    assert_eq!(f.payment(), held);
    assert_eq!(held.state, PaymentState::Uncertain);
    assert_eq!(held.attempts.len(), 1);
}

#[test]
fn retry_clock_loss_keeps_the_new_admission_without_any_byte() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::new(profile);
        let (mut remote, now) = f.begin(30_000_000_000);
        f.admit(&now, 2);
        no_bytes(&mut remote);
        let a = &mut f.runtime.authority;
        ok(a.sources());
        assert!(a.pump_relay_with(None, &mut f.entropy).unwrap());
        eof(&mut remote);
        let ended = f.payment();
        assert_eq!(ended.state, PaymentState::Uncertain);
        assert_eq!(ended.attempts.len(), 2);
        assert_eq!(ended.attempts[1].phase, AttemptPhase::Ended);
        assert_eq!(
            ended.attempts[1].transport_outcome,
            TransportOutcome::NoHandoffProven
        );
        assert!(ended.liability_held());
    }
}

struct FailedEntropy;
impl Entropy for FailedEntropy {
    fn fill(&mut self, _: &mut [u8]) -> io::Result<()> {
        Err(io::Error::other("exposed retry publication failure"))
    }
}

#[test]
fn actual_source_or_result_failure_keeps_the_second_durable_admission_conservatively() {
    for (profile, source_fault) in [(Profile::Mainnet, false), (Profile::Chipnet, true)] {
        let mut f = Fixture::new(profile);
        let (mut remote, now) = f.begin(30_000_000_000);
        f.admit(&now, 2);
        no_bytes(&mut remote);
        let a = &mut f.runtime.authority;
        if source_fault {
            fs::write(a.spool.join("owner.bootstrap"), [0u8; 32]).unwrap();
            assert!(a.relay_step(true).is_err());
            eof(&mut remote);
        } else {
            ok(a.sources());
            assert!(a.pump_relay_with(Some(&now), &mut FailedEntropy).is_err());
            let mut actual = Vec::new();
            remote.read_to_end(&mut actual).unwrap();
            assert!(!actual.is_empty());
            let wire = json::parse(
                include_bytes!("../../../../../tests/fixtures/retry-wire-v1.json"),
                Limits::SNAPSHOT,
            )
            .unwrap();
            let expected_wire = row(&wire, &format!("{}-change", pc::name(profile)));
            let mut expected = pc::bytes(text(expected_wire, "header_hex"));
            expected.extend(
                &payment(&reference(profile, "after-lifetime-admitted2"))
                    .signed
                    .as_ref()
                    .unwrap()
                    .bytes,
            );
            assert!(expected.starts_with(&actual));
        }
        assert!(f.runtime.authority.failed());
        assert!(f.runtime.authority.wallet.is_locked());
        assert!(f.runtime.authority.relay.is_none());
        let conservative = f.payment();
        assert_eq!(conservative.attempts.len(), 2);
        assert_eq!(conservative.attempts[1].phase, AttemptPhase::Admitted);
        assert_eq!(
            conservative.attempts[1].transport_outcome,
            TransportOutcome::Pending
        );
        assert!(conservative.liability_held());
    }
}

#[test]
fn owner_safety_disarms_each_retry_stage_before_ack_and_discards_old_generation_workers() {
    for stage in ["preparing", "ready", "sending"] {
        for control in ["rotate", "revoke", "policy", "lock", "shutdown"] {
            let profile = if control == "rotate" || control == "lock" {
                Profile::Mainnet
            } else {
                Profile::Chipnet
            };
            let mut f = Fixture::new(profile);
            let (evidence, now) = f.qualified(30_000_000_000);
            let (address, peer) = handshake_peer(profile);
            f.runtime.authority.peer = address;
            let owner = owner_session(&mut f.runtime.authority, Some(&now));
            assert!(
                f.runtime
                    .authority
                    .begin_retry(evidence, Some(&now))
                    .unwrap()
            );
            let mut peer = Some(peer);
            let mut remote = if stage == "preparing" {
                None
            } else {
                Some(peer.take().unwrap().join().unwrap())
            };
            // Keep the owned worker available for the Preparing case without
            // joining it before the safety effect acknowledges its retirement.
            if stage != "preparing" {
                f.ready();
            }
            if stage == "sending" {
                f.admit(&now, 2);
            }
            let held = f.payment();
            if let Some(remote) = &mut remote {
                no_bytes(remote);
            }
            let command = match control {
                "rotate" => Command::RotateIntegration(Rotation {
                    wallet_id: WALLET,
                    integration_id: [0x11; 16],
                    expected_credential_generation: 2,
                    request_key: [0xf1; 32],
                }),
                "revoke" => Command::RevokeIntegration(Revocation {
                    wallet_id: WALLET,
                    integration_id: [0x11; 16],
                    request_key: [0xf2; 32],
                }),
                "policy" => Command::SetPaymentPolicy(PolicyRequest {
                    wallet_id: WALLET,
                    request_key: [0xf5; 32],
                    expected_policy_revision: 1,
                    policy: PaymentPolicy::ApprovalRequired,
                }),
                "lock" => Command::Lock,
                "shutdown" => Command::Shutdown,
                _ => unreachable!(),
            };
            let a = &mut f.runtime.authority;
            let (reply, recipe) =
                ok(a.dispatch_with(&owner, rrequest(command), Some(&now), &mut f.entropy));
            assert!(
                wire::decode_reply(reply.as_bytes())
                    .unwrap()
                    .error()
                    .is_none(),
                "{stage}/{control}"
            );
            if control == "policy" {
                let acknowledgment = wire::decode_reply(reply.as_bytes())
                    .unwrap()
                    .into_owner_acknowledged()
                    .unwrap();
                assert_eq!(acknowledgment.target_id, None);
                assert_eq!(acknowledgment.resulting_revision, 2);
                assert_eq!(
                    saved(a).default_policy,
                    crate::authority::Policy::ApprovalRequired
                );
                assert_eq!(saved(a).policy_revision, 2);
            }
            if stage == "preparing" {
                assert!(matches!(a.relay, Some(RelaySlot::Retiring { .. })));
            } else {
                assert!(a.relay.is_none());
                eof(remote.as_mut().unwrap());
            }
            ok(a.check_reply_time_with(&owner, &recipe, Some(&now), &mut f.entropy));
            if let Some(peer) = peer {
                let mut remote = peer.join().unwrap();
                let deadline = Instant::now() + Duration::from_secs(3);
                while !matches!(&a.relay, Some(RelaySlot::Retiring { worker }) if worker.is_finished())
                {
                    assert!(Instant::now() < deadline);
                    thread::yield_now();
                }
                assert!(a.drain_retiring_relay().unwrap());
                assert!(a.relay.is_none());
                eof(&mut remote);
            }
            let ended = f.payment();
            assert_eq!(ended.attempts.len(), held.attempts.len());
            assert_eq!(ended.signed, held.signed);
            assert!(ended.liability_held());
            assert_eq!(ended.attempts.last().unwrap().phase, AttemptPhase::Ended);
            if stage == "sending" {
                assert_eq!(
                    ended.attempts[1].transport_outcome,
                    TransportOutcome::NoHandoffProven
                );
            } else {
                assert_eq!(ended.attempts, held.attempts);
            }
            if control == "rotate" && stage == "sending" {
                let (mut remote, now) = f.begin(150_000_000_000);
                f.admit(&now, 3);
                let actual = f.payment();
                assert_eq!(actual.attempts[2].authority.credential_generation, 3);
                let state = saved(&f.runtime.authority);
                assert_eq!(
                    state
                        .authority
                        .operations
                        .iter()
                        .find(|operation| operation.operation_id == pc::OP)
                        .unwrap()
                        .origin_credential_generation,
                    2
                );
                no_bytes(&mut remote);
                ok(f.runtime
                    .authority
                    .stop_relay_with(Some(&now), &mut f.entropy));
                eof(&mut remote);
            }
        }
    }
}
