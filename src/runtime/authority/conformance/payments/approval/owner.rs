//! The ordinary Approval is not the authority of an admitted owner sender.
use super::*;
use crate::{
    authority::AttemptKind,
    local_protocol::{ApprovalRequest, OwnerRelayRequest},
    synchronization::conformance::retry::completion_for_operation,
};

#[test]
fn required_generation_three_history_owner_generation_one_survives_ordinary_approval_reduction_at_continuation()
 {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::reopened(profile, "R11");
        let before = saved(&f.runtime.authority);
        assert_eq!(
            payment(&before).approval.as_ref().unwrap().status,
            ApprovalStatus::Active
        );
        assert_eq!(
            payment(&before)
                .approval
                .as_ref()
                .unwrap()
                .origin_credential_generation,
            3
        );
        let current_origin = before
            .authority
            .integrations
            .iter()
            .find(|origin| {
                origin.integration_id
                    == payment(&before)
                        .approval
                        .as_ref()
                        .unwrap()
                        .origin_principal_id
            })
            .unwrap();
        assert_eq!(
            current_origin.status,
            crate::authority::IntegrationStatus::Active
        );
        assert_eq!(current_origin.credential_generation, 3);
        assert_eq!(
            before.default_policy,
            crate::authority::Policy::ApprovalRequired
        );
        assert!(payment(&before).attempts.iter().all(|attempt| {
            attempt.kind == AttemptKind::Ordinary && attempt.authority.credential_generation == 2
        }));
        let rows = catalog("owner-relay-results-v1.json");
        let Value::Array(rows) = rows else {
            panic!("owner results")
        };
        let literal = rows
            .iter()
            .find(|r| text(r, "id") == format!("{}/required_active", pc::name(profile)))
            .unwrap();
        let request = OwnerRelayRequest {
            wallet_id: WALLET,
            request_key: pc::bytes(text(literal, "request_key")).try_into().unwrap(),
            operation_id: pc::OP,
            transaction_digest: payment(&before).signed.as_ref().unwrap().digest,
            expected_policy_revision: before.policy_revision,
            expected_recovery_generation: before.generation,
            expected_account_restriction_revision: before.restriction_revision,
        };
        assert_eq!(
            Command::AuthorizePaymentRelay(request)
                .normalized()
                .unwrap()
                .unwrap()
                .payload(),
            pc::bytes(text(literal, "canonical_payload_hex"))
        );
        // R11's independent required_active transcript observes at floor+31s
        // and consumes at floor+32s; the older ordinary captures stay gen2.
        let started = f.at(31);
        let terminal = sample(
            &mut f.monitor,
            &f.runtime.authority,
            f.utc,
            f.instant,
            31_250_000_000,
        );
        let finished = sample(
            &mut f.monitor,
            &f.runtime.authority,
            f.utc,
            f.instant,
            31_500_000_000,
        );
        let a = &mut f.runtime.authority;
        let evidence = completion_for_operation(
            &mut a.wallet,
            a.headers.as_mut().unwrap(),
            &started,
            &terminal,
            &finished,
            pc::OP,
        );
        let candidate = a
            .wallet
            .runtime_owner_relay_candidate(evidence, a.headers.as_ref().unwrap(), &finished)
            .unwrap()
            .unwrap();
        let frame = a.wallet.runtime_relay_frame(&candidate).unwrap();
        let context = a.wallet.capture_runtime_context().unwrap();
        let (address, server) = handshake_peer(profile);
        let connection =
            peer::Connection::open(address, profile, Duration::from_secs(3), 2 * 1024 * 1024)
                .unwrap();
        let original_deadline = connection.deadline();
        let mut remote = server.join().unwrap();
        a.relay = Some(RelaySlot::Ready {
            candidate,
            context,
            sender: connection.into_relay(frame).unwrap(),
        });
        let admitted_at = f.at(32);
        let a = &mut f.runtime.authority;
        let owner = owner_session(a, Some(&admitted_at));
        let id = pc::bytes(text(literal, "consumed_attempt_id"))
            .try_into()
            .unwrap();
        f.entropy.attempt_ids.push_back(id);
        let (reply, recipe) = ok(a.dispatch_with(
            &owner,
            rrequest(Command::AuthorizePaymentRelay(request)),
            Some(&admitted_at),
            &mut f.entropy,
        ));
        assert_eq!(data(&reply), *field(literal, "owner_result_DATA"));
        assert!(!recipe.defers_signing());
        let admitted_snapshot = fs::read(a.spool.join("wallet.oliv")).unwrap();
        no_bytes(&mut remote);
        let Some(RelaySlot::Sending { ticket, mut sender }) = a.relay.take() else {
            panic!("owner sender")
        };
        a.wallet
            .runtime_relay_guard(
                &ticket,
                &sender.identity(),
                a.headers.as_ref().unwrap().chain(),
                &admitted_at,
                RelayWriteStage::FirstByte,
            )
            .unwrap();
        assert!(matches!(
            sender.write_prefix_once_for_conformance(1),
            Step::Progress
        ));
        let mut prefix = [0];
        remote.read_exact(&mut prefix).unwrap();
        a.wallet
            .runtime_relay_checkpoint(
                &ticket,
                RelayCheckpoint::HandedOff,
                Some(&admitted_at),
                &mut f.entropy,
            )
            .unwrap();
        a.relay = Some(RelaySlot::Sending { ticket, sender });
        let reduce_at = f.at(33);
        let a = &mut f.runtime.authority;
        let before_reduction_snapshot = fs::read(a.spool.join("wallet.oliv")).unwrap();
        let owner = owner_session(a, Some(&reduce_at));
        let (reduced, _) = ok(a.dispatch_with(
            &owner,
            rrequest(Command::RejectPayment(ApprovalRequest {
                wallet_id: WALLET,
                request_key: [0xf2; 32],
                operation_id: pc::OP,
                preview_digest: payment(&before).preview_digest.unwrap(),
                expected_policy_revision: before.policy_revision,
                expected_recovery_generation: before.generation,
            })),
            Some(&reduce_at),
            &mut f.entropy,
        ));
        assert!(
            wire::decode_reply(reduced.as_bytes())
                .unwrap()
                .error()
                .is_none()
        );
        assert!(matches!(a.relay, Some(RelaySlot::Sending { .. })));
        let reduced_snapshot = fs::read(a.spool.join("wallet.oliv")).unwrap();
        // This SDK guard is pure current-memory evaluation. Capture its exact
        // disposition without changing the sender or the original time budget.
        let continuation_guard = match &a.relay {
            Some(RelaySlot::Sending { ticket, sender }) => a.wallet.runtime_relay_guard(
                ticket,
                &sender.identity(),
                a.headers.as_ref().unwrap().chain(),
                &reduce_at,
                RelayWriteStage::Continuation,
            ),
            _ => unreachable!("owner sender was checked immediately above"),
        };
        let remaining_at_pump = original_deadline.checked_duration_since(Instant::now());
        for _ in 0..1000 {
            a.pump_relay_with(Some(&reduce_at), &mut f.entropy).unwrap();
            if a.relay.is_none() {
                break;
            }
        }
        let deadline_expired_at_pump_return = Instant::now() >= original_deadline;
        assert!(a.relay.is_none());
        let ended = saved(a);
        // Validate each exact captured version after the bounded relay work.
        let admitted = decode_saved(profile, &admitted_snapshot);
        let before_reduction = decode_saved(profile, &before_reduction_snapshot);
        let reduced_state = decode_saved(profile, &reduced_snapshot);
        let last = payment(&admitted).attempts.last().unwrap();
        assert_eq!(last.kind, AttemptKind::Owner);
        assert_eq!(last.authority.credential_generation, 1);
        assert_eq!(last.authority.grant_id, None);
        assert_eq!(last.authority.approval_binding_digest, None);
        assert_eq!(payment(&admitted).attempts[..2], payment(&before).attempts);
        assert_eq!(
            reduced_state.restriction_revision,
            before_reduction.restriction_revision
        );
        assert_eq!(
            payment(&reduced_state).attempts,
            payment(&before_reduction).attempts,
            "ordinary Approval reduction must not retire an independently authorized owner"
        );
        assert_ne!(
            payment(&reduced_state).approval.as_ref().unwrap().status,
            ApprovalStatus::Active
        );
        let mut actual = prefix.to_vec();
        remote.read_to_end(&mut actual).unwrap();
        let expected = catalog("relay-tx-frames-v1.json");
        let expected = row(&expected, &format!("{}-change", pc::name(profile)));
        assert_eq!(
            actual,
            pc::bytes(text(expected, "frame_hex")),
            "profile={} continuation_guard={continuation_guard:?} remaining_at_pump={remaining_at_pump:?} durable_outcome={:?} deadline_expired_at_pump_return={deadline_expired_at_pump_return}",
            pc::name(profile),
            payment(&ended)
                .attempts
                .last()
                .map(|attempt| attempt.transport_outcome),
        );
        assert_eq!(ended.sequence, before_reduction.sequence + 2);
        assert_eq!(payment(&ended).attempts.len(), 3);
        assert_eq!(payment(&ended).attempts[2].phase, AttemptPhase::Ended);
        assert_eq!(
            payment(&ended).attempts[2].transport_outcome,
            TransportOutcome::LocalWriteComplete
        );
    }
}
