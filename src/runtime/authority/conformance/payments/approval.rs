//! Exact owner decisions through the real runtime and owned local sockets.
//! Accepted samples are conditional clocks; no public peer or valuable state.
use super::relay::{eof, handshake_peer, no_bytes};
use super::*;
use crate::{
    authority::{
        ApprovalStatus, AttemptPhase, OperationDetail, PaymentDetail, PaymentState,
        TransportOutcome,
    },
    local_protocol::{PaymentPolicy, PolicyRequest},
    peer::{self, relay::Step},
    runtime::authority::relay::RelaySlot,
    synchronization::conformance::retry::completion,
    wallet::payments::{RelayCheckpoint, RelayWriteStage},
    wallet_state::{approval_conformance::reference_case, fixture_support::reference_blob},
};
use std::{io::Read, net::TcpStream};
mod owner;

fn catalog(name: &str) -> Value {
    json::parse(
        &fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(name),
        )
        .unwrap(),
        Limits::SNAPSHOT,
    )
    .unwrap()
}
fn named<'a>(data: &'a Value, collection: &str, profile: Profile, name: &str) -> &'a Value {
    let id = format!("{}/{name}", pc::name(profile));
    array(field(data, collection))
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap()
}
fn action(profile: Profile, name: &str) -> Request {
    let data = catalog("approval-transcripts-v1.json");
    let row = named(&data, "actions", profile, name);
    let params = reference_blob(field(row, "canonical_params_bytes")).unwrap();
    wire::request_from_params(
        wire::CorrelationId::new("r").unwrap(),
        text(row, "method"),
        &params,
        profile,
    )
    .unwrap()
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
fn expected(profile: Profile, cut: &str) -> Vec<u8> {
    let data = catalog("approval-states-v1.json");
    reference_blob(field(named(&data, "cases", profile, cut), "plaintext")).unwrap()
}
fn operation_data(profile: Profile, cut: &str) -> Value {
    let data = catalog("approval-states-v1.json");
    field(named(&data, "cases", profile, cut), "operation_DATA").clone()
}

struct ApprovalEntropy {
    inner: pc::FixedEntropy,
    attempt: u8,
    attempt_ids: std::collections::VecDeque<[u8; 16]>,
}
impl Entropy for ApprovalEntropy {
    fn fill(&mut self, output: &mut [u8]) -> io::Result<()> {
        if output.len() == 16 {
            if let Some(id) = self.attempt_ids.pop_front() {
                output.copy_from_slice(&id);
                return Ok(());
            }
            output.fill(self.attempt);
            self.attempt = self.attempt.checked_add(1).unwrap();
            Ok(())
        } else {
            self.inner.fill(output)
        }
    }
}
struct Fixture {
    scratch: pc::Scratch,
    runtime: Runtime,
    monitor: ClockMonitor,
    instant: Instant,
    utc: u64,
    entropy: ApprovalEntropy,
}
impl Fixture {
    /// The marker/proof originate in actual synchronization and preparation.
    /// No static ready/admitted record is used to manufacture a live marker.
    fn pending(profile: Profile) -> Self {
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
        let owner = owner_session(a, Some(&initial));
        let mut entropy = pc::FixedEntropy::new();
        let mut policy_key = [0xd0; 32];
        policy_key[31] = 1;
        ok(a.dispatch_with(
            &owner,
            rrequest(Command::SetPaymentPolicy(PolicyRequest {
                wallet_id: WALLET,
                request_key: policy_key,
                expected_policy_revision: 1,
                policy: PaymentPolicy::ApprovalRequired,
            })),
            Some(&initial),
            &mut entropy,
        ));
        let before = sample(&mut monitor, a, utc, instant, 1_000_000_000);
        let actor = agent_session(a, &before);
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
                wallet_id: WALLET,
                operation_id: pc::OP,
                request_key: std::array::from_fn(|i| 0xc0 + i as u8),
            })),
            Some(&submitted),
            &mut entropy,
        ));
        Self {
            scratch,
            runtime,
            monitor,
            instant,
            utc,
            entropy: ApprovalEntropy {
                inner: entropy,
                attempt: 0xb2,
                attempt_ids: std::collections::VecDeque::new(),
            },
        }
    }
    /// Reopened admitted history supplies no preparation marker. A retry must
    /// establish a new healthy wait and a genuine due-time reconciliation.
    fn reopened(profile: Profile, cut: &str) -> Self {
        let (_, header) = reference_case(&format!("{}/{cut}", pc::name(profile)));
        Self::from_plain(profile, expected(profile, cut), header)
    }
    fn from_plain(profile: Profile, plain: Vec<u8>, mut header: Header) -> Self {
        let (scratch, store) = pc::directory(profile, false);
        header.salt = std::array::from_fn(|i| i as u8);
        let mut encoded = header.encode(plain.len()).unwrap().to_vec();
        encoded.extend(
            crate::chacha20poly1305::seal(&envelope_key(&header), &header.nonce, &encoded, &plain)
                .unwrap(),
        );
        fs::write(scratch.0.join("w/wallet.oliv"), encoded).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut runtime = unlock_existing(
            Runtime::open(Config {
                profile,
                state_dir: scratch.0.join("w"),
                peer: listener.local_addr().unwrap(),
                headers: Some(store),
            })
            .unwrap(),
        );
        let utc = runtime.authority.wallet.effect_floor().unwrap();
        let (monitor, instant) = clock(&runtime.authority, utc);
        // Keep automatic post-write samples conservative under this historical
        // accepted-clock premise instead of importing current host wall time.
        runtime.authority.clock =
            Some(ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), instant).unwrap());
        let mut fixture = Self {
            scratch,
            runtime,
            monitor,
            instant,
            utc,
            entropy: ApprovalEntropy {
                inner: pc::FixedEntropy::new(),
                attempt: 0xb4,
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
    fn at(&mut self, seconds: u64) -> Sample {
        sample(
            &mut self.monitor,
            &self.runtime.authority,
            self.utc,
            self.instant,
            seconds * 1_000_000_000,
        )
    }
    fn owner_action(&mut self, name: &str, sample: Option<&Sample>) -> (Frame, ReplyRecipe) {
        let a = &mut self.runtime.authority;
        let owner = owner_session(a, sample);
        ok(a.dispatch_with(&owner, action(a.profile(), name), sample, &mut self.entropy))
    }
    fn assert_case(&self, cut: &str) {
        assert_eq!(
            pc::disk(&self.scratch, self.runtime.authority.profile()).1,
            expected(self.runtime.authority.profile(), cut),
            "{cut}"
        );
    }
    fn signed(&mut self) {
        let approved = self.at(4);
        let (reply, recipe) = self.owner_action("A", Some(&approved));
        assert_eq!(
            data(&reply),
            operation_data(self.runtime.authority.profile(), "R1")
        );
        assert!(recipe.defers_signing());
        self.assert_case("R1");
        let alias = self.at(5);
        self.owner_action("A_alias", Some(&alias));
        let now = self.at(6);
        let a = &mut self.runtime.authority;
        let work = a
            .wallet
            .runtime_sign_ready_start(a.headers.as_ref().unwrap(), &now)
            .unwrap()
            .unwrap();
        a.wallet
            .runtime_sign_ready_finish(work, a.headers.as_ref().unwrap(), &now, &mut self.entropy)
            .unwrap();
        self.assert_case("R3");
    }
    fn attach(&mut self, now: &Sample) -> TcpStream {
        let a = &mut self.runtime.authority;
        let candidate = a
            .wallet
            .runtime_relay_candidate(a.headers.as_ref().unwrap(), now)
            .unwrap()
            .unwrap();
        let frame = a.wallet.runtime_relay_frame(&candidate).unwrap();
        let context = a.wallet.capture_runtime_context().unwrap();
        let (address, server) = handshake_peer(a.profile());
        let connection = peer::Connection::open(
            address,
            a.profile(),
            Duration::from_secs(3),
            2 * 1024 * 1024,
        )
        .unwrap();
        let remote = server.join().unwrap();
        a.relay = Some(RelaySlot::Ready {
            candidate,
            context,
            sender: connection.into_relay(frame).unwrap(),
        });
        remote
    }
    fn admitted(&mut self) -> (TcpStream, Sample) {
        self.signed();
        let now = self.at(7);
        let mut remote = self.attach(&now);
        no_bytes(&mut remote);
        assert!(
            self.runtime
                .authority
                .admit_relay_with(Some(&now), &mut self.entropy)
                .unwrap()
        );
        assert!(matches!(
            self.runtime.authority.relay,
            Some(RelaySlot::Sending { .. })
        ));
        no_bytes(&mut remote);
        self.assert_case("R4");
        (remote, now)
    }
}

#[test]
fn approval_typed_frames_keep_exact_72_byte_owner_namespace_and_independent_digests() {
    let catalog = catalog("approval-transcripts-v1.json");
    for row in array(field(&catalog, "actions")) {
        if !matches!(text(row, "method"), "approve_payment" | "reject_payment") {
            continue;
        }
        let profile = if text(row, "profile") == "mainnet" {
            Profile::Mainnet
        } else {
            Profile::Chipnet
        };
        let params = reference_blob(field(row, "canonical_params_bytes")).unwrap();
        let request = wire::request_from_params(
            wire::CorrelationId::new("r").unwrap(),
            text(row, "method"),
            &params,
            profile,
        )
        .unwrap();
        let normalized = request.command.normalized().unwrap().unwrap();
        assert_eq!(normalized.payload().len(), 72);
        assert_eq!(
            normalized.payload(),
            reference_blob(field(row, "canonical_payload")).unwrap()
        );
        assert_eq!(
            normalized.binding_digest(&[0; 16]).unwrap().as_slice(),
            pc::bytes(text(row, "binding_digest"))
        );
        assert_eq!(
            normalized.effect_tag(),
            if text(row, "method") == "approve_payment" {
                32773
            } else {
                32774
            }
        );
        let encoded = wire::encode_request(&request, profile).unwrap();
        let decoded = wire::decode_request(encoded.as_bytes(), profile).unwrap();
        assert_eq!(
            decoded.command.normalized().unwrap().unwrap().payload(),
            normalized.payload()
        );
    }
}

#[test]
fn required_first_ticket_rejection_commits_then_zero_write_end_before_operation_data() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::pending(profile);
        let (mut remote, _) = f.admitted();
        let before = saved(&f.runtime.authority);
        let reject = f.at(8);
        let (reply, recipe) = f.owner_action("J", Some(&reject));
        assert!(!recipe.defers_signing());
        assert!(f.runtime.authority.relay.is_none());
        eof(&mut remote);
        f.assert_case("R6");
        assert_eq!(data(&reply), operation_data(profile, "R6"));
        let after = saved(&f.runtime.authority);
        assert_eq!(
            after.sequence,
            before.sequence + 2,
            "one effect and one mandatory End"
        );
        assert_eq!(
            payment(&after).attempts[0].transport_outcome,
            TransportOutcome::NoHandoffProven
        );
        assert_eq!(
            payment(&after).approval.as_ref().unwrap().status,
            ApprovalStatus::Invalidated
        );
        assert_eq!(
            payment(&after).attempts[0]
                .authority
                .approval_binding_digest,
            payment(&before).attempts[0]
                .authority
                .approval_binding_digest
        );
        assert!(payment(&after).liability_held());
        let replay_bytes = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let (replay, _) = f.owner_action("A", Some(&reject));
        assert_eq!(data(&replay), operation_data(profile, "R6"));
        assert_eq!(
            fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
            replay_bytes
        );
    }
}

#[test]
fn required_continuation_rejection_preserves_actual_prefix_and_one_transport_error_end() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::pending(profile);
        let (mut remote, now) = f.admitted();
        let a = &mut f.runtime.authority;
        let Some(RelaySlot::Sending { ticket, mut sender }) = a.relay.take() else {
            panic!("admitted sender")
        };
        a.wallet
            .runtime_relay_guard(
                &ticket,
                &sender.identity(),
                a.headers.as_ref().unwrap().chain(),
                &now,
                RelayWriteStage::FirstByte,
            )
            .unwrap();
        assert!(matches!(
            sender.write_prefix_once_for_conformance(1),
            Step::Progress
        ));
        assert!(sender.has_emitted());
        let mut prefix = [0; 1];
        remote.read_exact(&mut prefix).unwrap();
        a.wallet
            .runtime_relay_checkpoint(
                &ticket,
                RelayCheckpoint::HandedOff,
                Some(&now),
                &mut f.entropy,
            )
            .unwrap();
        a.wallet
            .runtime_relay_guard(
                &ticket,
                &sender.identity(),
                a.headers.as_ref().unwrap().chain(),
                &now,
                RelayWriteStage::Continuation,
            )
            .unwrap();
        a.relay = Some(RelaySlot::Sending { ticket, sender });
        let before = saved(a);
        assert_eq!(payment(&before).attempts[0].phase, AttemptPhase::HandedOff);
        let reject = f.at(8);
        let (reply, _) = f.owner_action("J", Some(&reject));
        assert!(
            wire::decode_reply(reply.as_bytes())
                .unwrap()
                .error()
                .is_none()
        );
        let mut remainder = Vec::new();
        remote.read_to_end(&mut remainder).unwrap();
        assert!(
            remainder.is_empty(),
            "Reject disarms before any remaining frame byte"
        );
        let after = saved(&f.runtime.authority);
        assert_eq!(after.sequence, before.sequence + 2);
        let ended = payment(&after);
        assert_eq!(ended.attempts[0].phase, AttemptPhase::Ended);
        assert_eq!(
            ended.attempts[0].transport_outcome,
            TransportOutcome::TransportError
        );
        assert_eq!(ended.signed, payment(&before).signed);
        assert_eq!(
            ended.attempts[0].authority,
            payment(&before).attempts[0].authority
        );
        assert!(ended.liability_held());
        let wire = catalog("retry-wire-v1.json");
        let literal = row(&wire, &format!("{}-change", pc::name(profile)));
        assert_eq!(prefix[0], pc::bytes(text(literal, "header_hex"))[0]);
        assert!(ended.signed.as_ref().unwrap().bytes.len() + 24 > prefix.len());
    }
}

struct FailEnd {
    nonces: usize,
}
impl Entropy for FailEnd {
    fn fill(&mut self, output: &mut [u8]) -> io::Result<()> {
        assert_eq!(output.len(), 24);
        self.nonces += 1;
        if self.nonces == 1 {
            output.fill(0xe9);
            Ok(())
        } else {
            Err(io::Error::other("exposed post-rejection End failure"))
        }
    }
}

#[test]
fn clock_safe_reject_effect_survives_failed_end_without_ack_and_reopens_unknown() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::pending(profile);
        let (mut remote, _) = f.admitted();
        let a = &mut f.runtime.authority;
        let before = saved(a);
        let owner = owner_session(a, None);
        let mut failure = FailEnd { nonces: 0 };
        assert!(matches!(
            a.dispatch_with(&owner, action(profile, "J"), None, &mut failure),
            Err(BoundaryError::Fatal(_))
        ));
        assert_eq!(failure.nonces, 2);
        assert!(a.failed() && a.wallet.is_locked() && a.relay.is_none());
        eof(&mut remote);
        let committed = saved(a);
        assert_eq!(committed.sequence, before.sequence + 1);
        assert_eq!(committed.last_effect, before.last_effect);
        assert_eq!(
            payment(&committed).approval.as_ref().unwrap().status,
            ApprovalStatus::Invalidated
        );
        assert_eq!(payment(&committed).attempts, payment(&before).attempts);
        let normalized = action(profile, "J").command.normalized().unwrap().unwrap();
        assert!(
            matches!(committed.authority.find_binding(&[0; 16], EffectTag::RejectPayment, &normalized.request_key()).unwrap().result,
            BindingResult::Operation { operation_id } if operation_id == pc::OP)
        );
        let headers = a.headers.take();
        let peer = a.peer;
        let state_dir = a.spool.clone();
        drop(f.runtime);
        let mut reopened = unlock_existing(
            Runtime::open(Config {
                profile,
                state_dir,
                peer,
                headers,
            })
            .unwrap(),
        );
        let a = &mut reopened.authority;
        let reopened_state = saved(a);
        assert_eq!(
            payment(&reopened_state).attempts[0].transport_outcome,
            TransportOutcome::Unknown
        );
        assert_eq!(
            payment(&reopened_state).attempts[0].phase,
            AttemptPhase::Ended
        );
        assert_eq!(
            payment(&reopened_state).approval,
            payment(&committed).approval
        );
        let owner = owner_session(a, None);
        let (reply, recipe) =
            ok(a.dispatch_with(&owner, action(profile, "J"), None, &mut f.entropy));
        assert!(
            wire::decode_reply(reply.as_bytes())
                .unwrap()
                .error()
                .is_none()
        );
        ok(a.check_reply_time_with(&owner, &recipe, None, &mut f.entropy));
        assert_eq!(saved(a).sequence, reopened_state.sequence);
    }
}

#[test]
fn approval_aba_invalidates_only_the_captured_unadmitted_opportunity_without_new_wait_or_material()
{
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::reopened(profile, "R11");
        let now = f.at(120);
        let a = &mut f.runtime.authority;
        let evidence = completion(&mut a.wallet, a.headers.as_mut().unwrap(), &now, &now, &now);
        let old = a
            .wallet
            .runtime_retry_relay_candidate(evidence, a.headers.as_ref().unwrap(), &now)
            .unwrap()
            .unwrap();
        assert!(a.wallet.runtime_relay_candidate_current(&old));
        let before = saved(a);
        let old_approval = payment(&before)
            .approval
            .as_ref()
            .unwrap()
            .owner_request_binding_digest;
        f.owner_action("ABA-reject", Some(&now));
        f.owner_action("ABA-approve", Some(&now));
        let a = &mut f.runtime.authority;
        let after = saved(a);
        assert_eq!(after.restriction_revision, before.restriction_revision);
        assert_eq!(after.policy_revision, before.policy_revision);
        assert_eq!(after.authority.integrations, before.authority.integrations);
        assert_eq!(payment(&after).attempts, payment(&before).attempts);
        assert_ne!(
            payment(&after)
                .approval
                .as_ref()
                .unwrap()
                .owner_request_binding_digest,
            old_approval
        );
        assert!(!a.wallet.runtime_relay_candidate_current(&old));
        assert!(a.wallet.runtime_relay_frame(&old).is_err());
        assert!(
            a.relay.is_none(),
            "this cut never claimed an admitted ticket or socket effect"
        );
        let evidence = completion(&mut a.wallet, a.headers.as_mut().unwrap(), &now, &now, &now);
        let fresh = a
            .wallet
            .runtime_retry_relay_candidate(evidence, a.headers.as_ref().unwrap(), &now)
            .unwrap();
        assert!(
            fresh.is_some(),
            "metadata replacement preserves the already-due wait"
        );
        assert_eq!(payment(&saved(a)).ordinary_admissions(), 2);
    }
}

#[test]
fn required_retry_uses_current_generation_or_policy_and_auto_captures_none_without_fourth_admission()
 {
    for (profile, cut, generation, revision, reference_cut) in [
        (Profile::Mainnet, "R11", 3, 2, "R12"),
        (Profile::Chipnet, "C5", 2, 4, "C7"),
        (Profile::Mainnet, "C2", 2, 3, "C7"),
    ] {
        let mut f = Fixture::reopened(profile, cut);
        let now = f.at(120);
        let a = &mut f.runtime.authority;
        let before = saved(a);
        let evidence = completion(&mut a.wallet, a.headers.as_mut().unwrap(), &now, &now, &now);
        let candidate = a
            .wallet
            .runtime_retry_relay_candidate(evidence, a.headers.as_ref().unwrap(), &now)
            .unwrap()
            .unwrap();
        let frame = a.wallet.runtime_relay_frame(&candidate).unwrap();
        let context = a.wallet.capture_runtime_context().unwrap();
        let (address, server) = handshake_peer(profile);
        let connection =
            peer::Connection::open(address, profile, Duration::from_secs(3), 2 * 1024 * 1024)
                .unwrap();
        let mut remote = server.join().unwrap();
        a.relay = Some(RelaySlot::Ready {
            candidate,
            context,
            sender: connection.into_relay(frame).unwrap(),
        });
        no_bytes(&mut remote);
        a.admit_relay_with(Some(&now), &mut f.entropy).unwrap();
        no_bytes(&mut remote);
        let admitted_snapshot = fs::read(a.spool.join("wallet.oliv")).unwrap();
        for _ in 0..1000 {
            a.pump_relay_with(Some(&now), &mut f.entropy).unwrap();
            if a.relay.is_none() {
                break;
            }
        }
        assert!(a.relay.is_none());
        let ended = saved(a);
        // Decode the exact pre-pump read after the original bounded handoff.
        let admitted = decode_saved(profile, &admitted_snapshot);
        let attempt = payment(&admitted).attempts.last().unwrap();
        assert_eq!(attempt.number, 3);
        assert_eq!(attempt.authority.credential_generation, generation);
        assert_eq!(attempt.authority.policy_revision, revision);
        assert_eq!(
            payment(&admitted)
                .preview
                .as_ref()
                .unwrap()
                .origin_credential_generation,
            2
        );
        assert_eq!(
            payment(&admitted).preview.as_ref().unwrap().policy_revision,
            2
        );
        assert_eq!(
            &payment(&admitted).attempts[..2],
            &payment(&before).attempts[..2]
        );
        if cut == "C2" {
            assert!(payment(&admitted).approval.is_some());
            assert_eq!(
                attempt.authority.approval_binding_digest, None,
                "autonomous success has an exact null capture"
            );
        } else {
            let (reference, _) = reference_case(&format!("{}/{reference_cut}", pc::name(profile)));
            assert_eq!(attempt.authority, payment(&reference).attempts[2].authority);
        }
        assert_eq!(payment(&ended).state, PaymentState::Uncertain);
        assert_eq!(
            payment(&ended).attempts[2].transport_outcome,
            TransportOutcome::LocalWriteComplete
        );
        let mut bytes = Vec::new();
        remote.read_to_end(&mut bytes).unwrap();
        let wire = catalog("retry-wire-v1.json");
        let literal = row(&wire, &format!("{}-change", pc::name(profile)));
        assert_eq!(&bytes[..24], pc::bytes(text(literal, "header_hex")));
        assert_eq!(
            sha256(&bytes).as_slice(),
            pc::bytes(text(literal, "frame_sha256"))
        );
        let later = f.at(250);
        let a = &mut f.runtime.authority;
        let evidence = completion(
            &mut a.wallet,
            a.headers.as_mut().unwrap(),
            &later,
            &later,
            &later,
        );
        assert!(
            a.wallet
                .runtime_retry_relay_candidate(evidence, a.headers.as_ref().unwrap(), &later)
                .unwrap()
                .is_none()
        );
        assert_eq!(payment(&saved(a)).ordinary_admissions(), 3);
    }
}

#[test]
fn exact_legacy_unsupported_approval_tombstones_remain_permanent_in_supported_runtime_dispatch() {
    let transcript = catalog("approval-transcripts-v1.json");
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (mut state, header) = reference_case(&format!("{}/R11", pc::name(profile)));
        let mut commands = Vec::new();
        for method in ["approve_payment", "reject_payment"] {
            let old = named(
                &transcript,
                "old_unsupported_controls",
                profile,
                &format!("{method}-current2"),
            );
            let payload = reference_blob(field(old, "canonical_payload")).unwrap();
            let approval = wire::ApprovalRequest {
                wallet_id: state.wallet_id,
                request_key: pc::bytes(text(old, "request_key")).try_into().unwrap(),
                operation_id: payload[..16].try_into().unwrap(),
                preview_digest: payload[16..48].try_into().unwrap(),
                expected_policy_revision: u64::from_le_bytes(payload[48..56].try_into().unwrap()),
                expected_recovery_generation: payload[56..72].try_into().unwrap(),
            };
            let command = if method == "approve_payment" {
                Command::ApprovePayment(approval)
            } else {
                Command::RejectPayment(approval)
            };
            let normalized = command.normalized().unwrap().unwrap();
            let digest = pc::bytes(text(old, "binding_digest")).try_into().unwrap();
            assert_eq!(normalized.binding_digest(&[0; 16]).unwrap(), digest);
            // A conditional old persisted input retains the exact sealed D2A
            // refusal. The supported D2B handler never creates this tombstone.
            state
                .authority
                .request_bindings
                .push(crate::authority::RequestBinding {
                    principal_id: [0; 16],
                    effect_tag: EffectTag::try_from(normalized.effect_tag()).unwrap(),
                    request_key: normalized.request_key(),
                    request_format: normalized.request_format(),
                    canonical_payload: payload,
                    payload_digest: digest,
                    result: BindingResult::Refused {
                        code: RefusalCode::UnsupportedData,
                    },
                });
            commands.push((command, approval));
        }
        let mut f = Fixture::from_plain(profile, state.encode().unwrap(), header);
        let before = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let a = &mut f.runtime.authority;
        let owner = owner_session(a, None);
        for (command, approval) in commands {
            let approve = matches!(command, Command::ApprovePayment(_));
            let (reply, recipe) =
                ok(a.dispatch_with(&owner, rrequest(command), None, &mut f.entropy));
            assert_eq!(error(&reply), RefusalCode::UnsupportedData);
            assert!(!recipe.defers_signing());
            ok(a.check_reply_time_with(&owner, &recipe, None, &mut f.entropy));
            let changed = wire::ApprovalRequest {
                expected_policy_revision: 4,
                ..approval
            };
            let changed = if approve {
                Command::ApprovePayment(changed)
            } else {
                Command::RejectPayment(changed)
            };
            let (conflict, _) =
                ok(a.dispatch_with(&owner, rrequest(changed), None, &mut f.entropy));
            assert_eq!(error(&conflict), RefusalCode::RequestConflict);
        }
        assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), before);
        assert_eq!(payment(&saved(a)).approval, payment(&state).approval);
    }
}

#[test]
fn integration_session_owner_approval_methods_are_denied_without_receipt_or_signing_deferral() {
    let mut f = Fixture::pending(Profile::Chipnet);
    let now = f.at(4);
    let a = &mut f.runtime.authority;
    let actor = agent_session(a, &now);
    let before = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    for name in ["A", "J"] {
        let (reply, recipe) = ok(a.dispatch_with(
            &actor,
            action(Profile::Chipnet, name),
            Some(&now),
            &mut f.entropy,
        ));
        assert_eq!(error(&reply), RefusalCode::Unavailable);
        assert!(!recipe.defers_signing());
    }
    assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), before);
}
