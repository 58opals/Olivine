//! Actual owner decisions and signing against independently sealed logical
//! bodies. Samples and local encryption are premises, not live-peer evidence.
use super::*;
use crate::authority::{ApprovalStatus, Policy};
use crate::local_protocol::{self as wire, NormalizedEffect};
use crate::wallet_state::{
    approval_conformance::reference_case,
    fixture_support::{assert_exact_bytes, reference_blob},
};
use std::sync::OnceLock;

fn states() -> &'static Value {
    static STATES: OnceLock<Value> = OnceLock::new();
    STATES.get_or_init(|| data("approval-states-v1.json"))
}
fn actions() -> &'static Value {
    static ACTIONS: OnceLock<Value> = OnceLock::new();
    ACTIONS.get_or_init(|| data("approval-transcripts-v1.json"))
}
fn action_row(profile: Profile, action: &str) -> &'static Value {
    let id = format!("{}/{action}", name(profile));
    rows(field(actions(), "actions"))
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap()
}
fn command(profile: Profile, action: &str) -> wire::Command {
    let row = action_row(profile, action);
    let mut request = format!(
        "{{\"version\":1,\"id\":\"a\",\"method\":\"{}\",\"params\":",
        text(row, "method")
    )
    .into_bytes();
    request.extend(reference_blob(field(row, "canonical_params_bytes")).unwrap());
    request.push(b'}');
    wire::decode_request(&request, profile).unwrap().command
}
pub(crate) fn action(profile: Profile, action: &str) -> NormalizedEffect {
    let row = action_row(profile, action);
    let normalized = command(profile, action).normalized().unwrap().unwrap();
    assert_eq!(
        normalized.payload(),
        reference_blob(field(row, "canonical_payload")).unwrap()
    );
    assert_eq!(
        normalized.binding_digest(&[0; 16]).unwrap().as_slice(),
        bytes(text(row, "binding_digest"))
    );
    normalized
}
fn expected_row(profile: Profile, cut: &str) -> &'static Value {
    let id = format!("{}/{cut}", name(profile));
    ["cases", "other_effects"]
        .into_iter()
        .flat_map(|key| rows(field(states(), key)))
        .find(|row| text(row, "id") == id)
        .unwrap()
}
fn number(row: &Value, key: &str) -> u64 {
    match field(row, key) {
        Value::String(value) | Value::Number(value) => value.parse().unwrap(),
        _ => panic!("number"),
    }
}
struct PublicationRoot {
    actual: u64,
    reference: u64,
}
impl PublicationRoot {
    fn capture(f: &Fixture, reference: u64) -> Self {
        Self {
            actual: disk(&f.scratch, f.profile).0.sequence,
            reference,
        }
    }
}
fn assert_cut(
    f: &mut Fixture,
    owner: &OwnerSession,
    root: &PublicationRoot,
    cut: &str,
    now: Option<&Sample>,
    entropy: &mut FixedEntropy,
) {
    let row = expected_row(f.profile, cut);
    let (header, plain) = disk(&f.scratch, f.profile);
    if let Value::Object(entries) = row {
        let reference_sequence = if entries.iter().any(|(key, _)| key == "plaintext") {
            assert_exact_bytes(
                &plain,
                &reference_blob(field(row, "plaintext")).unwrap(),
                cut,
            );
            number(field(row, "logical_header"), "snapshot_sequence")
        } else {
            let after = field(row, "after");
            assert_eq!(plain.len() as u64, number(after, "bytes"), "{cut}");
            assert_eq!(
                sha256(&plain).as_slice(),
                bytes(text(after, "sha256")),
                "{cut}"
            );
            number(field(row, "header_after"), "snapshot_sequence")
        };
        // Reference headers use declared conditional branch anchors, not a
        // reconstruction of this warm process's earlier publications. Every
        // checked edge must retain its exact delta from the captured root.
        assert_eq!(
            header.sequence.checked_sub(root.actual).unwrap(),
            reference_sequence.checked_sub(root.reference).unwrap(),
            "{cut} publications since branch root"
        );
    }
    let actor = ReadSession::Owner(owner);
    let context = f
        .wallet
        .read_barrier_with(actor, Some(&f.store), now, entropy, ordinary_publish)
        .unwrap();
    let request = ReadRequest::GetOperation {
        wallet_id: submit(f.profile).wallet_id,
        selector: OperationSelector::ById(OP),
    };
    let response = f
        .wallet
        .project_read(actor, Some(&f.store), &context, &request)
        .unwrap();
    let response = f
        .wallet
        .finish_read_with(
            actor,
            Some(&f.store),
            (&context, response),
            now,
            entropy,
            ordinary_publish,
        )
        .unwrap();
    let frame = wire::encode_read_reply(&wire::CorrelationId::new("a").unwrap(), response).unwrap();
    let output = json::parse(frame.as_bytes(), Limits::WIRE).unwrap();
    assert_eq!(
        field(&output, "result"),
        field(row, "operation_DATA"),
        "{cut} public DATA"
    );
}
fn pending(profile: Profile) -> (Fixture, OwnerSession, FixedEntropy) {
    let mut f = scoped(profile);
    let owner = owner(&mut f.wallet);
    let mut entropy = FixedEntropy::new();
    let now = f.sample(0);
    f.wallet
        .policy_command_with(
            &owner,
            &policy::command(profile, 1, 1, Policy::ApprovalRequired),
            Some(&now),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    let session = prepare(&mut f, true, &mut entropy);
    let now = f.sample(3_000_000_000);
    f.wallet
        .submit_intent_with(
            &session,
            submit(profile),
            &f.store,
            &now,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    assert_eq!(payment(&f.wallet).state, PaymentState::PendingApproval);
    (f, owner, entropy)
}
fn decide(
    f: &mut Fixture,
    owner: &OwnerSession,
    name: &str,
    at: u64,
    entropy: &mut FixedEntropy,
) -> Sample {
    let now = f.sample(at);
    f.wallet
        .approval_command_with(
            owner,
            &action(f.profile, name),
            Some(&now),
            entropy,
            ordinary_publish,
        )
        .unwrap();
    now
}
fn signed(profile: Profile) -> (Fixture, OwnerSession, FixedEntropy, PublicationRoot) {
    let (mut f, owner, mut entropy) = pending(profile);
    // R0's reference sequence 50 is a conditional branch anchor. Capture the
    // actual warm header before A without assigning it that reference value.
    let root = PublicationRoot::capture(&f, 50);
    let now = decide(&mut f, &owner, "A", 4_000_000_000, &mut entropy);
    assert_cut(&mut f, &owner, &root, "R1", Some(&now), &mut entropy);
    let original = payment(&f.wallet).approval.clone();
    let material = f.wallet.authority().unwrap().state.restriction_revision;
    let marker = f
        .wallet
        .authority()
        .unwrap()
        .live_preparation
        .as_ref()
        .unwrap()
        .1
        .clone();
    let now = decide(&mut f, &owner, "A_alias", 5_000_000_000, &mut entropy);
    assert_cut(&mut f, &owner, &root, "R2", Some(&now), &mut entropy);
    assert_eq!(payment(&f.wallet).approval, original);
    assert_eq!(
        f.wallet.authority().unwrap().state.restriction_revision,
        material
    );
    assert_eq!(
        f.wallet
            .authority()
            .unwrap()
            .live_preparation
            .as_ref()
            .unwrap()
            .1
            .elapsed_since(&marker),
        Some((Duration::ZERO, Duration::ZERO))
    );
    let now = f.sample(6_000_000_000);
    let work = f.wallet.sign_ready_start(&f.store, &now).unwrap().unwrap();
    assert_eq!(
        work.approval_binding_digest,
        original
            .as_ref()
            .map(|approval| approval.owner_request_binding_digest)
    );
    f.wallet
        .finish_sign_ready_with(work, &f.store, &now, &mut entropy, ordinary_publish)
        .unwrap();
    assert_cut(&mut f, &owner, &root, "R3", Some(&now), &mut entropy);
    (f, owner, entropy, root)
}
pub(super) fn opened(profile: Profile, cut: &str) -> Fixture {
    // Conditional admitted history has no preparation marker. Seal the
    // independently supplied body with the existing qualified envelope owner.
    let (state, mut header) = reference_case(&format!("{}/{cut}", name(profile)));
    header.salt = std::array::from_fn(|i| i as u8);
    let plain = reference_blob(field(expected_row(profile, cut), "plaintext")).unwrap();
    let (scratch, store) = directory(profile, false);
    let mut encoded = header.encode(plain.len()).unwrap().to_vec();
    encoded.extend(
        crate::chacha20poly1305::seal(&key(&header), &header.nonce, &encoded, &plain).unwrap(),
    );
    file(&scratch.0.join("w/wallet.oliv"), &encoded);
    let mut wallet = Wallet::open(&scratch.0.join("w"), profile).unwrap();
    wallet
        .unlock_with(PASS, &mut FixedEntropy::new(), ordinary_publish)
        .unwrap();
    let utc = state.last_effect;
    let instant = Instant::now();
    let clock = ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), instant).unwrap();
    Fixture {
        wallet,
        store,
        clock,
        scratch,
        instant,
        utc,
        profile,
    }
}

#[test]
fn approval_actual_pending_alias_sign_and_reject_match_both_profile_seals() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (mut f, owner, mut entropy, root) = signed(profile);
        let original = payment(&f.wallet).clone();
        let now = decide(&mut f, &owner, "Z_signed", 7_000_000_000, &mut entropy);
        assert_cut(&mut f, &owner, &root, "Z_signed", Some(&now), &mut entropy);
        let closed = payment(&f.wallet);
        assert_eq!(
            closed.approval.as_ref().unwrap().status,
            ApprovalStatus::Invalidated
        );
        assert_eq!(closed.signed, original.signed);
        assert!(closed.attempts.is_empty() && !closed.liability_held());
        let now = decide(&mut f, &owner, "Z_alias", 8_000_000_000, &mut entropy);
        assert_cut(&mut f, &owner, &root, "Z_alias", Some(&now), &mut entropy);
        let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        f.wallet
            .approval_command_with(
                &owner,
                &action(profile, "A"),
                None,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert_eq!(
            fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
            raw,
            "old approval cannot reopen rejected work"
        );
    }
}

#[test]
fn approval_actual_admitted_reject_end_replace_and_old_replays_preserve_liability() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (mut f, owner, mut entropy, root) = signed(profile);
        let now = f.sample(7_000_000_000);
        let candidate = f
            .wallet
            .first_relay_candidate(&f.store, &now)
            .unwrap()
            .unwrap();
        let frame = f.wallet.prepare_relay_frame(&candidate).unwrap();
        entropy.ids = VecDeque::from([[0xb2; 16]]);
        let ticket = f
            .wallet
            .admit_first_relay_with(
                &candidate,
                &frame.identity(),
                &f.store,
                &now,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert_cut(&mut f, &owner, &root, "R4", Some(&now), &mut entropy);
        let admitted = payment(&f.wallet).clone();
        let material = f.wallet.authority().unwrap().state.restriction_revision;
        let now = decide(&mut f, &owner, "J", 8_000_000_000, &mut entropy);
        assert_cut(&mut f, &owner, &root, "R5", Some(&now), &mut entropy);
        assert_eq!(payment(&f.wallet).attempts, admitted.attempts);
        assert_eq!(payment(&f.wallet).signed, admitted.signed);
        assert_eq!(
            f.wallet.authority().unwrap().state.restriction_revision,
            material
        );
        assert!(
            payment(&f.wallet).liability_held()
                && !spending_gate_clear(&f.wallet.authority().unwrap().state)
        );
        assert!(
            f.wallet
                .check_relay_handoff_at(
                    &ticket,
                    &frame.identity(),
                    f.store.chain(),
                    &now,
                    RelayWriteStage::FirstByte
                )
                .is_err()
        );
        // Current permission is gone; the one historical End must still work.
        f.wallet
            .checkpoint_relay_with(
                &ticket,
                RelayCheckpoint::Ended(TransportOutcome::NoHandoffProven),
                None,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert_cut(&mut f, &owner, &root, "R6", Some(&now), &mut entropy);
        let now = decide(&mut f, &owner, "B", 9_000_000_000, &mut entropy);
        assert_cut(&mut f, &owner, &root, "R7", Some(&now), &mut entropy);
        assert_eq!(payment(&f.wallet).attempts.len(), 1);
        assert_eq!(
            f.wallet.authority().unwrap().state.restriction_revision,
            material
        );
        let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let replacement = payment(&f.wallet).approval.clone();
        for old in ["A", "A_alias", "J"] {
            f.wallet
                .approval_command_with(
                    &owner,
                    &action(profile, old),
                    None,
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            assert_eq!(payment(&f.wallet).approval, replacement, "{old} replay");
            assert_eq!(
                fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
                raw,
                "{old} replay"
            );
        }
        let now = decide(
            &mut f,
            &owner,
            "admitted-alias",
            10_000_000_000,
            &mut entropy,
        );
        assert_cut(
            &mut f,
            &owner,
            &root,
            "O_admitted_alias",
            Some(&now),
            &mut entropy,
        );
        assert_eq!(payment(&f.wallet).approval, replacement);
    }
}

#[test]
fn approval_current_generation_replaces_without_rewriting_origin_or_older_attempts() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = opened(profile, "R10");
        let owner = owner(&mut f.wallet);
        let mut entropy = FixedEntropy::new();
        let original = payment(&f.wallet).clone();
        let material = f.wallet.authority().unwrap().state.restriction_revision;
        let root = PublicationRoot::capture(&f, 61);
        let now = decide(&mut f, &owner, "C", 1_000_000_000, &mut entropy);
        assert_cut(&mut f, &owner, &root, "R11", Some(&now), &mut entropy);
        let current = payment(&f.wallet);
        assert_eq!(
            current
                .approval
                .as_ref()
                .unwrap()
                .origin_credential_generation,
            3
        );
        assert_eq!(
            current
                .preview
                .as_ref()
                .unwrap()
                .origin_credential_generation,
            2
        );
        assert_eq!(current.attempts, original.attempts);
        assert_eq!(current.signed, original.signed);
        assert_eq!(
            f.wallet.authority().unwrap().state.restriction_revision,
            material
        );
        let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        for old in ["A", "A_alias", "J"] {
            f.wallet
                .approval_command_with(
                    &owner,
                    &action(profile, old),
                    None,
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
        }
        assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
    }
}

#[test]
fn approval_permission_distinguishes_exact_required_capture_from_autonomous_history() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for (cut, generation, revision, allowed) in [
            ("R7", 2, 2, true),
            ("R5", 2, 2, false),
            ("R11", 3, 2, true),
            ("R11", 2, 2, false),
            ("C5", 2, 4, true),
            ("C5", 2, 2, false),
        ] {
            let (state, _) = reference_case(&format!("{}/{cut}", name(profile)));
            let operation = state
                .authority
                .operations
                .iter()
                .find(|operation| operation.operation_id == OP)
                .unwrap();
            let result = payment_authorization(&state, operation, generation, revision);
            if allowed {
                let OperationDetail::Payment(payment) = &operation.detail else {
                    unreachable!()
                };
                assert_eq!(
                    result.unwrap(),
                    Some(
                        payment
                            .approval
                            .as_ref()
                            .unwrap()
                            .owner_request_binding_digest
                    )
                );
            } else {
                assert!(matches!(result, Err(Error::AuthorityUnavailable)), "{cut}");
            }
        }
        let (state, _) = reference_case(&format!("{}/C2", name(profile)));
        let operation = state
            .authority
            .operations
            .iter()
            .find(|operation| operation.operation_id == OP)
            .unwrap();
        let OperationDetail::Payment(payment) = &operation.detail else {
            unreachable!()
        };
        assert_eq!(
            payment.approval.as_ref().unwrap().status,
            ApprovalStatus::Invalidated
        );
        assert_eq!(
            payment_authorization(&state, operation, 2, 3).unwrap(),
            None
        );
        assert_eq!(
            payment
                .attempts
                .last()
                .unwrap()
                .authority
                .approval_binding_digest,
            None
        );
    }
}

#[test]
fn approval_original_utc_monotonic_lifetime_and_real_restart_cannot_be_renewed() {
    for boundary in ["before", "equality", "restart"] {
        let (mut f, mut owner, mut entropy) = pending(Profile::Mainnet);
        if boundary == "restart" {
            drop(f.wallet);
            f.wallet = Wallet::open(&f.scratch.0.join("w"), f.profile).unwrap();
            f.wallet
                .unlock_with(PASS, &mut entropy, ordinary_publish)
                .unwrap();
            owner = super::super::owner(&mut f.wallet);
            assert!(f.wallet.authority().unwrap().live_preparation.is_none());
        }
        let now = f.sample(if boundary == "before" {
            300_999_999_999
        } else {
            301_000_000_000
        });
        let original = payment(&f.wallet).clone();
        let result = f.wallet.approval_command_with(
            &owner,
            &action(f.profile, "original-lifetime-input-control"),
            Some(&now),
            &mut entropy,
            ordinary_publish,
        );
        if boundary == "before" {
            assert_eq!(
                result.unwrap(),
                OP,
                "peer proof age is not metadata decision authority"
            );
            assert_eq!(payment(&f.wallet).state, PaymentState::Ready);
        } else {
            assert!(matches!(
                result,
                Err(Error::RetainedRefusal(PublicErrorCode::StaleState))
            ));
            assert_eq!(
                payment(&f.wallet).closure_reason,
                Some(if boundary == "restart" {
                    ClosureReason::RestartInvalidated
                } else {
                    ClosureReason::Expired
                })
            );
            assert!(payment(&f.wallet).approval.is_none());
        }
        assert_eq!(payment(&f.wallet).preview, original.preview);
        assert_eq!(
            payment(&f.wallet).preparation_expires_at_utc,
            original.preparation_expires_at_utc
        );
    }
}

#[test]
fn approval_rejection_is_clock_safe_and_exhaustion_is_stale_before_alias() {
    let (mut f, owner, mut entropy) = pending(Profile::Mainnet);
    let floor = f.wallet.effect_floor().unwrap();
    f.wallet
        .approval_command_with(
            &owner,
            &action(f.profile, "Z_pending"),
            None,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    assert_eq!(f.wallet.effect_floor().unwrap(), floor);
    assert_eq!(
        payment(&f.wallet).closure_reason,
        Some(ClosureReason::Rejected)
    );
    assert!(payment(&f.wallet).approval.is_none());
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = opened(profile, "R13");
        let owner = super::super::owner(&mut f.wallet);
        let mut entropy = FixedEntropy::new();
        let original = payment(&f.wallet).clone();
        let now = f.sample(1_000_000_000);
        assert!(matches!(
            f.wallet.approval_command_with(
                &owner,
                &action(profile, "count3-fresh-approve-control"),
                Some(&now),
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::RetainedRefusal(PublicErrorCode::StaleState))
        ));
        assert_eq!(payment(&f.wallet), &original);
        assert_eq!(payment(&f.wallet).ordinary_admissions(), 3);
    }
}

#[test]
fn approval_publication_failure_cuts_preserve_complete_before_or_after_tuple() {
    for rejecting in [false, true] {
        for uncertain in [false, true] {
            let (mut f, owner, mut entropy) = pending(Profile::Mainnet);
            let original = f.wallet.authority().unwrap().state.encode().unwrap();
            let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
            let now = f.sample(4_000_000_000);
            let command = action(f.profile, if rejecting { "Z_pending" } else { "A" });
            let result = f.wallet.approval_command_with(
                &owner,
                &command,
                Some(&now),
                &mut entropy,
                if uncertain { after } else { before },
            );
            if uncertain {
                assert!(matches!(result, Err(Error::DurabilityUncertain(_))));
                assert!(f.wallet.is_locked() && f.wallet.durability_uncertain());
                let expected = reference_blob(field(
                    expected_row(f.profile, if rejecting { "Z_pending" } else { "R1" }),
                    "plaintext",
                ))
                .unwrap();
                assert_exact_bytes(
                    &disk(&f.scratch, f.profile).1,
                    &expected,
                    "durable complete decision",
                );
            } else {
                assert!(matches!(result, Err(Error::Storage(_))));
                assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
                assert_eq!(
                    f.wallet.authority().unwrap().state.encode().unwrap(),
                    original
                );
            }
            drop(f.wallet);
            f.wallet = Wallet::open(&f.scratch.0.join("w"), f.profile).unwrap();
            f.wallet
                .unlock_with(PASS, &mut entropy, ordinary_publish)
                .unwrap();
            let owner = super::super::owner(&mut f.wallet);
            let retained = f.wallet.authority().unwrap().state.authority.find_binding(
                &[0; 16],
                if rejecting {
                    EffectTag::RejectPayment
                } else {
                    EffectTag::ApprovePayment
                },
                &command.request_key(),
            );
            assert_eq!(retained.is_some(), uncertain);
            if uncertain {
                let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
                assert_eq!(
                    f.wallet
                        .approval_command_with(
                            &owner,
                            &command,
                            None,
                            &mut entropy,
                            ordinary_publish
                        )
                        .unwrap(),
                    OP
                );
                assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
            }
        }
    }
}

#[test]
fn approval_retained_refusals_conflicts_and_missing_target_do_not_reactivate_work() {
    let (mut f, owner, mut entropy) = pending(Profile::Mainnet);
    let now = decide(&mut f, &owner, "A", 4_000_000_000, &mut entropy);
    let original = payment(&f.wallet).clone();
    let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    assert!(matches!(
        f.wallet.approval_command_with(
            &owner,
            &action(f.profile, "changed-payload-A-conflict-input"),
            None,
            &mut entropy,
            ordinary_publish
        ),
        Err(Error::RequestConflict)
    ));
    assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
    let stale = action(f.profile, "fresh-stale");
    assert!(matches!(
        f.wallet
            .approval_command_with(&owner, &stale, Some(&now), &mut entropy, ordinary_publish),
        Err(Error::RetainedRefusal(PublicErrorCode::StaleState))
    ));
    let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    assert!(matches!(
        f.wallet
            .approval_command_with(&owner, &stale, None, &mut entropy, ordinary_publish),
        Err(Error::RetainedRefusal(PublicErrorCode::StaleState))
    ));
    assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
    assert_eq!(payment(&f.wallet), &original);

    for name in ["A", "J"] {
        let (mut f, owner, mut entropy) = pending(Profile::Mainnet);
        let now = f.sample(4_000_000_000);
        let request = command(f.profile, name);
        assert!(matches!(
            f.wallet.runtime_unsupported(
                ReadSession::Owner(&owner),
                &request,
                Some(&f.store),
                Some(&now),
                &mut entropy,
                true
            ),
            Err(Error::RetainedRefusal(PublicErrorCode::UnsupportedData))
        ));
        let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        assert!(matches!(
            f.wallet.approval_command_with(
                &owner,
                &request.normalized().unwrap().unwrap(),
                None,
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::RetainedRefusal(PublicErrorCode::UnsupportedData))
        ));
        assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
        assert_eq!(payment(&f.wallet).state, PaymentState::PendingApproval);
    }
    let (mut f, owner, mut entropy) = pending(Profile::Mainnet);
    let mut missing = match command(f.profile, "A") {
        wire::Command::ApprovePayment(request) => request,
        _ => unreachable!(),
    };
    missing.operation_id = [0x76; 16];
    let missing = wire::Command::ApprovePayment(missing)
        .normalized()
        .unwrap()
        .unwrap();
    let now = f.sample(4_000_000_000);
    let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    assert!(matches!(
        f.wallet.approval_command_with(
            &owner,
            &missing,
            Some(&now),
            &mut entropy,
            ordinary_publish
        ),
        Err(Error::AuthorityUnavailable)
    ));
    assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
}

#[test]
fn approval_policy_and_credential_reductions_preserve_admitted_bytes_and_wait_origin() {
    for reduction in ["policy", "rotate", "revoke"] {
        let mut f = opened(Profile::Mainnet, "R7");
        let owner = owner(&mut f.wallet);
        let mut entropy = FixedEntropy::new();
        let before = f.wallet.authority().unwrap().state.clone();
        let original = payment(&f.wallet).clone();
        let now = f.sample(1_000_000_000);
        f.wallet.maintain_relay_wait(Some(&now)).unwrap();
        match reduction {
            "policy" => {
                f.wallet
                    .policy_command_with(
                        &owner,
                        &policy::command(f.profile, 3, 2, Policy::Autonomous),
                        Some(&now),
                        &mut entropy,
                        ordinary_publish,
                    )
                    .unwrap();
            }
            "rotate" => {
                f.wallet
                    .rotate_integration_with(
                        &owner,
                        Rotation {
                            wallet_id: before.wallet_id,
                            request_key: [0x77; 32],
                            integration_id: [0x11; 16],
                            expected_credential_generation: 2,
                        },
                        Some(&now),
                        &mut entropy,
                        ordinary_publish,
                    )
                    .unwrap();
            }
            "revoke" => {
                f.wallet
                    .revoke_integration_with(
                        &owner,
                        Revocation {
                            wallet_id: before.wallet_id,
                            request_key: [0x78; 32],
                            integration_id: [0x11; 16],
                        },
                        None,
                        &mut entropy,
                        ordinary_publish,
                    )
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let state = &f.wallet.authority().unwrap().state;
        let current = payment(&f.wallet);
        assert_eq!(
            current.approval.as_ref().unwrap().status,
            ApprovalStatus::Invalidated,
            "{reduction}"
        );
        assert_eq!(current.attempts, original.attempts);
        assert_eq!(current.signed, original.signed);
        assert_eq!(current.preview, original.preview);
        assert_eq!(
            current.next_ordinary_relay_at_utc(),
            original.next_ordinary_relay_at_utc()
        );
        assert_eq!(state.restriction_revision, before.restriction_revision);
        assert!(current.liability_held() && !spending_gate_clear(state));
        assert!(before.authority.request_bindings.iter().all(
            |binding| state.authority.find_binding(
                &binding.principal_id,
                binding.effect_tag,
                &binding.request_key
            ) == Some(binding)
        ));
        if reduction == "policy" {
            let operation = state
                .authority
                .operations
                .iter()
                .find(|operation| operation.operation_id == OP)
                .unwrap();
            assert_eq!(payment_authorization(state, operation, 2, 3).unwrap(), None);
            let now = f.sample(2_000_000_000);
            f.wallet
                .policy_command_with(
                    &owner,
                    &action(f.profile, "policy4"),
                    Some(&now),
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            let now = decide(&mut f, &owner, "D", 3_000_000_000, &mut entropy);
            let state = &f.wallet.authority().unwrap().state;
            let operation = state
                .authority
                .operations
                .iter()
                .find(|operation| operation.operation_id == OP)
                .unwrap();
            assert!(
                payment_authorization(state, operation, 2, 4)
                    .unwrap()
                    .is_some()
            );
            assert_eq!(payment(&f.wallet).attempts, original.attempts);
            assert_eq!(payment(&f.wallet).preview, original.preview);
            assert_eq!(
                payment(&f.wallet)
                    .approval
                    .as_ref()
                    .unwrap()
                    .approved_at_utc,
                now.utc()
            );
        } else {
            // Rejection reduces metadata even with no current origin grant.
            f.wallet
                .approval_command_with(
                    &owner,
                    &action(f.profile, "repeat-reject-invalid"),
                    None,
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            assert_eq!(payment(&f.wallet).attempts, original.attempts);
        }
    }
}

#[test]
fn approval_actual_owner_preserves_ready_future_slots_at_sequence_boundary() {
    let policy_catalog = data("policy-states-v1.json");
    let pending_row = rows(field(&policy_catalog, "cases"))
        .iter()
        .find(|row| text(row, "id") == "mainnet/required-pending")
        .unwrap();
    let pending_reference = reference_blob(field(pending_row, "plaintext")).unwrap();
    for (source_sequence, fits) in [(u64::MAX - 3, true), (u64::MAX - 2, false)] {
        let mut f = scoped(Profile::Mainnet);
        let owner = owner(&mut f.wallet);
        let mut entropy = FixedEntropy::new();
        let now = f.sample(0);
        f.wallet
            .policy_command_with(
                &owner,
                &policy::command(f.profile, 1, 1, Policy::ApprovalRequired),
                Some(&now),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();

        // Only the counter premise is projected. This happens before the real
        // preparation/submit flow creates its original live marker, not after
        // an effect or by reconstructing permission. Three genuine protected
        // publications below reach the selected valid pending source.
        assert!(f.wallet.authority().unwrap().live_preparation.is_none());
        let mut projected = f.wallet.authority().unwrap().state.clone();
        projected.sequence = source_sequence.checked_sub(3).unwrap();
        let mut header = f.wallet.authority().unwrap().header.clone();
        header.sequence = projected.sequence;
        header.nonce = f.wallet.next_nonce(&mut entropy).unwrap();
        let encoded = projected.encode().unwrap();
        State::decode(&encoded, &header).unwrap();
        f.wallet
            .commit(projected, header, None, ordinary_publish)
            .unwrap();
        assert!(f.wallet.authority().unwrap().proof.is_none());
        // The general writer clears process-local proof. Re-establish it
        // through the existing selected-chain completion owner at the same
        // accepted sample; no persisted observation or counter changes.
        f.wallet
            .complete_sync_with(f.store.chain(), &now, &now, &mut entropy, ordinary_publish)
            .unwrap();
        assert_eq!(
            f.wallet.authority().unwrap().state.sequence,
            source_sequence - 3
        );
        assert!(f.wallet.authority().unwrap().proof.is_some());

        let session = prepare(&mut f, true, &mut entropy);
        let marker = f
            .wallet
            .authority()
            .unwrap()
            .live_preparation
            .as_ref()
            .unwrap()
            .1
            .clone();
        let now = f.sample(3_000_000_000);
        f.wallet
            .submit_intent_with(
                &session,
                submit(f.profile),
                &f.store,
                &now,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let before = f.wallet.authority().unwrap().state.clone();
        let (header, plain) = disk(&f.scratch, f.profile);
        assert_eq!(header.sequence, source_sequence);
        assert_eq!(before.sequence, source_sequence);
        assert_exact_bytes(&plain, &pending_reference, "valid pending capacity source");
        State::decode(&plain, &header).unwrap();
        let before_header = header.encode(plain.len()).unwrap();
        let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let root = PublicationRoot::capture(&f, 50);
        let request = action(f.profile, "A");
        assert!(
            before
                .authority
                .find_binding(&[0; 16], EffectTag::ApprovePayment, &request.request_key())
                .is_none()
        );
        let now = f.sample(4_000_000_000);
        let result = f.wallet.approval_command_with(
            &owner,
            &request,
            Some(&now),
            &mut entropy,
            ordinary_publish,
        );
        if fits {
            assert_eq!(result.unwrap(), OP);
            assert_cut(&mut f, &owner, &root, "R1", Some(&now), &mut entropy);
            let current = &f.wallet.authority().unwrap().state;
            assert_eq!(current.sequence, u64::MAX - 2);
            assert_eq!(
                current.restriction_revision,
                before.restriction_revision + 1
            );
            assert_eq!(payment(&f.wallet).state, PaymentState::Ready);
            assert!(payment(&f.wallet).signed.is_none());
            assert!(matches!(current.authority.find_binding(
                &[0; 16], EffectTag::ApprovePayment, &request.request_key()
            ).map(|binding| &binding.result), Some(BindingResult::Operation { operation_id }) if *operation_id == OP));
        } else {
            assert!(matches!(result, Err(Error::ResourceUnavailable)));
            assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
            let current = &f.wallet.authority().unwrap().state;
            assert_eq!(current.encode().unwrap(), before.encode().unwrap());
            assert_eq!(current.sequence, before.sequence);
            assert_eq!(current.restriction_revision, before.restriction_revision);
            assert_eq!(current.last_effect, before.last_effect);
            assert_eq!(current.authority, before.authority);
            assert_eq!(
                f.wallet
                    .authority()
                    .unwrap()
                    .header
                    .encode(plain.len())
                    .unwrap(),
                before_header
            );
            assert!(
                current
                    .authority
                    .find_binding(&[0; 16], EffectTag::ApprovePayment, &request.request_key())
                    .is_none()
            );
            assert_eq!(payment(&f.wallet).state, PaymentState::PendingApproval);
            assert!(payment(&f.wallet).approval.is_none());
        }
        assert_eq!(
            f.wallet
                .authority()
                .unwrap()
                .live_preparation
                .as_ref()
                .unwrap()
                .1
                .elapsed_since(&marker),
            Some((Duration::ZERO, Duration::ZERO))
        );
    }
}
