//! Protected C2 history, prior producer and recovery barriers over sealed inputs.
//! These conditional accounting claims do not establish mined ownership/forks.
use super::*;
use crate::authority::ResolutionKind;

const SNAPSHOT_NONCE: u8 = 0xf2;

fn case(id: &str) -> Value {
    find_case(&metadata("reconciliation-states-v1.json"), id)
        .unwrap()
        .clone()
}
fn state(id: &str) -> State {
    let entry = case(id);
    let raw = snapshot_bytes(&entry);
    State::decode(&raw, &resolution_header(&entry, &raw, SNAPSHOT_NONCE)).unwrap()
}
fn opened(id: &str) -> Fixture {
    let entry = case(id);
    let raw = snapshot_bytes(&entry);
    open_snapshot(&raw, resolution_header(&entry, &raw, SNAPSHOT_NONCE))
}
fn expect(f: &Fixture, id: &str) {
    expect_snapshot(f, &case(id), id);
}
fn body(id: &str) -> Vec<u8> {
    let index = metadata("reconciliation-bodies-v1.json");
    let row = find_case(&index, id).unwrap();
    let raw = read_fixture_path(text(row, "body_path"));
    bytes(std::str::from_utf8(&raw).unwrap().trim())
}
#[test]
fn reconciliation_protected_publisher_rejects_all_eight_standalone_valid_rewrites() {
    let index = metadata("reconciliation-negatives-v1.json");
    let entries = rows(field(
        &index,
        "standalone_decode_valid_common_publication_rejections",
    ));
    assert_eq!(entries.len(), 8);
    for entry in entries {
        let mut f = opened(text(entry, "source_case"));
        let mut h = f.wallet.authority().unwrap().header.clone();
        h.sequence = number(entry, "candidate_sequence");
        let candidate =
            State::decode(&read_fixture_path(text(entry, "candidate_path")), &h).unwrap();
        assert_publication_rejected(
            &mut f,
            candidate,
            &mut FixedEntropy::new(),
            text(entry, "id"),
        );
    }
}
#[test]
fn reconciliation_real_preblock_capture_and_exact_spent_witness_attach_all_kinds_and_overlap() {
    for network in ["mainnet", "chipnet"] {
        for (before, after, body_id, count) in [
            (
                "one-input-later-selected",
                "one-input-later-conflict-prior",
                "one-input-later-spend",
                1,
            ),
            (
                "zero-later-later-selected",
                "zero-later-later-conflict-prior",
                "zero-later-later-spend",
                1,
            ),
            (
                "confirmed-later-selected",
                "confirmed-later-prior",
                "confirmed-later-spend",
                1,
            ),
            (
                "overlap-later-selected",
                "overlap-two-priors",
                "overlap-later-spend",
                2,
            ),
        ] {
            let mut f = opened(&format!("{network}-{before}"));
            let initial = f.wallet.authority().unwrap().state.clone();
            let bytes = body(&format!("{network}-{body_id}"));
            let parsed = Block::parse(
                &bytes,
                bytes[..80].try_into().unwrap(),
                crate::block::Limits::default(),
            )
            .unwrap();
            let captured = capture_block_priors(&initial, &parsed).unwrap();
            assert_eq!(captured.len(), count);
            let mut candidate = state(&format!("{network}-{after}"));
            let expected = candidate
                .scan
                .undo
                .last()
                .unwrap()
                .operation_observations
                .clone();
            assert_eq!(captured, expected);
            let point = candidate.scan.undo.last().unwrap().block;
            candidate
                .scan
                .undo
                .last_mut()
                .unwrap()
                .operation_observations
                .clear();
            attach_block_priors(&mut candidate, point, captured).unwrap();
            assert_eq!(candidate.restriction_revision, initial.restriction_revision);
            assert_eq!(
                candidate.scan.undo.last().unwrap().operation_observations,
                expected
            );
            f.wallet
                .commit_payment_candidate(
                    candidate,
                    None,
                    &mut FixedEntropy::new(),
                    ordinary_publish,
                )
                .unwrap();
            expect(&f, &format!("{network}-{after}"));
            assert!(resolution_supported(
                &f.wallet.authority().unwrap().state,
                OP
            ));
        }
    }
}
#[test]
fn reconciliation_detached_later_priors_preserve_support_and_actual_anchor_loss_reopens_once() {
    for network in ["mainnet", "chipnet"] {
        for (before, after) in [
            ("one-input-later-conflict-prior", "one-input-later-undo"),
            ("zero-later-later-conflict-prior", "zero-later-later-undo"),
            ("confirmed-later-prior", "confirmed-later-undo"),
        ] {
            let mut f = opened(&format!("{network}-{before}"));
            let initial = f.wallet.authority().unwrap().state.clone();
            let removed = initial
                .scan
                .undo
                .last()
                .unwrap()
                .operation_observations
                .clone();
            let mut candidate = state(&format!("{network}-{after}"));
            let original_history = detail_mut(&mut candidate, OP)
                .unwrap()
                .resolution_history
                .clone();
            assert!(!reconcile_detached_observations(&mut candidate, removed).unwrap());
            assert_eq!(
                detail_mut(&mut candidate, OP).unwrap().resolution_history,
                original_history
            );
            f.wallet
                .commit_payment_candidate(
                    candidate,
                    None,
                    &mut FixedEntropy::new(),
                    ordinary_publish,
                )
                .unwrap();
            expect(&f, &format!("{network}-{after}"));
        }
        for variant in ["one-input", "max100"] {
            let mut f = opened(&format!("{network}-{variant}-conflicted"));
            let expected = state(&format!("{network}-{variant}-support-lost"));
            let mut candidate = f.wallet.authority().unwrap().state.clone();
            let removed = candidate
                .scan
                .undo
                .last()
                .unwrap()
                .operation_observations
                .clone();
            candidate.scan = expected.scan.clone();
            candidate.observation = expected.observation;
            candidate.availability = expected.availability;
            candidate.last_effect = expected.last_effect;
            assert!(reconcile_detached_observations(&mut candidate, removed.clone()).unwrap());
            assert!(!reconcile_detached_observations(&mut candidate, removed).unwrap());
            let detail = detail_mut(&mut candidate, OP).unwrap();
            assert_eq!(
                detail.blocker,
                Some(crate::wallet::payments::confirmation::liability_blocker(
                    detail
                ))
            );
            f.wallet
                .commit_payment_candidate(
                    candidate,
                    None,
                    &mut FixedEntropy::new(),
                    ordinary_publish,
                )
                .unwrap();
            expect(&f, &format!("{network}-{variant}-support-lost"));
            assert!(payment(&f.wallet).liability_held());
            assert!(payment(&f.wallet).ordinary_eligibility_retired());
        }
    }
}
#[test]
fn reconciliation_pending_startup_preserves_supported_conflicts_without_rearming() {
    for network in ["mainnet", "chipnet"] {
        for phase in ["admitted", "handedoff"] {
            let f = opened(&format!("{network}-pending-{phase}-conflicted"));
            expect(&f, &format!("{network}-pending-{phase}-normalized"));
            assert_eq!(payment(&f.wallet).state, PaymentState::Conflicted);
            assert!(matches!(
                payment(&f.wallet).valid_resolution().unwrap().kind,
                ResolutionKind::Conflicted(_)
            ));
            assert!(resolution_supported(
                &f.wallet.authority().unwrap().state,
                OP
            ));
            assert_eq!(payment(&f.wallet).attempts[0].phase, AttemptPhase::Ended);
            assert_eq!(
                payment(&f.wallet).attempts[0].transport_outcome,
                TransportOutcome::Unknown
            );
            assert!(
                payment(&f.wallet)
                    .next_ordinary_relay_at_utc()
                    .unwrap()
                    .is_none()
            );
        }
    }
}
#[test]
fn reconciliation_historical_populated_priors_remain_metadata_after_invalidation() {
    for network in ["mainnet", "chipnet"] {
        for suffix in ["one-input-later-conflict-prior", "confirmed-later-prior"] {
            let mut candidate = state(&format!("{network}-{suffix}"));
            let undo = candidate.scan.undo.last().unwrap().clone();
            let observations = undo.operation_observations.clone();
            assert!(!observations.is_empty());
            // Invalidate under a real held-state transition, retaining the
            // historical accounting facts solely as immutable metadata.
            invalidate_watch(&mut candidate).unwrap();
            let payment = detail_mut(&mut candidate, OP).unwrap();
            assert!(!payment.resolution_history.last().unwrap().valid());
            assert!(observation_matches(
                payment,
                payment.resolution_history.last().unwrap(),
                &undo,
                &observations[0]
            ));
            let raw = candidate.encode().unwrap();
            let entry = case(&format!("{network}-{suffix}"));
            State::decode(&raw, &resolution_header(&entry, &raw, SNAPSHOT_NONCE)).unwrap();
        }
    }
}

#[test]
fn reconciliation_conflicted_fresh_owner_cancel_is_stale_after_retained_lookup() {
    for network in ["mainnet", "chipnet"] {
        let mut f = opened(&format!("{network}-one-input-conflicted"));
        let signed = payment(&f.wallet).signed.clone();
        let history = payment(&f.wallet).resolution_history.clone();
        let revision = f.wallet.authority().unwrap().state.restriction_revision;
        let owner = owner(&mut f.wallet);
        let request = OperationRequest {
            wallet_id: f.wallet.authority().unwrap().state.wallet_id,
            operation_id: OP,
            request_key: [0x72; 32],
        };
        let mut entropy = FixedEntropy::new();
        assert!(matches!(
            f.wallet.cancel_with(
                ReadSession::Owner(&owner),
                request,
                None,
                None,
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::RetainedRefusal(PublicErrorCode::StaleState))
        ));
        let sequence = f.wallet.info().unwrap().sequence;
        assert!(matches!(
            f.wallet.cancel_with(
                ReadSession::Owner(&owner),
                request,
                None,
                None,
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::RetainedRefusal(PublicErrorCode::StaleState))
        ));
        assert_eq!(f.wallet.info().unwrap().sequence, sequence);
        assert!(matches!(
            f.wallet.cancel_with(
                ReadSession::Owner(&owner),
                OperationRequest {
                    operation_id: [0x73; 16],
                    ..request
                },
                None,
                None,
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::RequestConflict)
        ));
        assert_eq!(payment(&f.wallet).signed, signed);
        assert_eq!(payment(&f.wallet).resolution_history, history);
        assert_eq!(
            f.wallet.authority().unwrap().state.restriction_revision,
            revision
        );
    }
}
