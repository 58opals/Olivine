//! Policy consumers use independent frozen plaintext and real wallet publications.
use super::*;
use crate::authority::Policy;
use crate::local_protocol::{Command, NormalizedEffect, PaymentPolicy, PolicyRequest};
use crate::wallet_state::fixture_support::reference_blob;

pub(super) fn command(
    profile: Profile,
    key: u8,
    expected: u64,
    policy: Policy,
) -> NormalizedEffect {
    let mut request_key = [0xd0; 32];
    request_key[31] = key;
    Command::SetPaymentPolicy(PolicyRequest {
        wallet_id: submit(profile).wallet_id,
        request_key,
        expected_policy_revision: expected,
        policy: match policy {
            Policy::Autonomous => PaymentPolicy::Autonomous,
            Policy::ApprovalRequired => PaymentPolicy::ApprovalRequired,
        },
    })
    .normalized()
    .unwrap()
    .unwrap()
}

fn expected_plain(f: &Fixture, stage: &str) {
    let cases = data("policy-states-v1.json");
    let id = format!("{}/{stage}", name(f.profile));
    let row = rows(field(&cases, "cases"))
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap();
    assert_eq!(
        disk(&f.scratch, f.profile).1,
        reference_blob(field(row, "plaintext")).unwrap(),
        "{id}"
    );
}

fn pending(profile: Profile) -> (Fixture, OwnerSession, IntegrationSession, FixedEntropy) {
    let mut f = scoped(profile);
    let owner = owner(&mut f.wallet);
    let mut entropy = FixedEntropy::new();
    let now = f.sample(0);
    assert_eq!(
        f.wallet
            .policy_command_with(
                &owner,
                &command(profile, 1, 1, Policy::ApprovalRequired),
                Some(&now),
                &mut entropy,
                ordinary_publish
            )
            .unwrap(),
        OwnerAcknowledged {
            target_id: None,
            resulting_revision: 2
        }
    );
    let session = prepare(&mut f, true, &mut entropy);
    expected_plain(&f, "required-prepared");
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
    expected_plain(&f, "required-pending");
    (f, owner, session, entropy)
}

#[test]
fn policy_pending_and_real_change_match_frozen_bytes_without_signing_or_history_rewrite() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (mut f, owner, _, mut entropy) = pending(profile);
        let original = payment(&f.wallet).clone();
        assert_eq!(original.state, PaymentState::PendingApproval);
        assert_eq!(original.blocker, Some(BlockerCode::ApprovalNeeded));
        assert!(original.submission_requested && original.signed.is_none());
        assert!(original.attempts.is_empty() && original.resolution_history.is_empty());
        assert!(!original.liability_held());
        assert_eq!(original.ordinary_admissions(), 0);
        assert_eq!(original.next_ordinary_relay_at_utc().unwrap(), None);
        let now = f.sample(3_000_000_000);
        assert!(
            f.wallet
                .first_relay_candidate(&f.store, &now)
                .unwrap()
                .is_none()
        );
        assert!(f.wallet.sign_ready_start(&f.store, &now).unwrap().is_none());
        assert_eq!(payment(&f.wallet), &original);
        let now = f.sample(4_000_000_000);
        f.wallet
            .policy_command_with(
                &owner,
                &command(profile, 3, 2, Policy::Autonomous),
                Some(&now),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        expected_plain(&f, "pending-closed-policy3");
        let closed = payment(&f.wallet);
        assert_eq!(
            closed.closure_reason,
            Some(ClosureReason::AuthorizationInvalidated)
        );
        assert_eq!(closed.policy_revision, 2);
        assert_eq!(closed.preview, original.preview);
        assert_eq!(closed.preview_digest, original.preview_digest);
        assert!(closed.signed.is_none() && closed.attempts.is_empty());

        // The next genuine preparation captures current policy, while the
        // completed historical preview remains at its original revision.
        entropy.ids.extend([[0x73; 16], [0x74; 16]]);
        let now = f.sample(5_000_000_000);
        let session = agent(&mut f.wallet, &f.store, &now);
        let PrepareAdmission::Planned(work) = f
            .wallet
            .prepare_start_with(
                &session,
                PrepareRequest {
                    request_key: [0x73; 32],
                    ..request(profile, "change")
                },
                &f.store,
                &now,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap()
        else {
            panic!("new preparation")
        };
        let now = f.sample(6_000_000_000);
        f.wallet
            .finish_prepare_with(
                &session,
                work,
                &f.store,
                &now,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let state = &f.wallet.authority().unwrap().state;
        let next = state
            .authority
            .operations
            .iter()
            .find(|op| op.operation_id == [0x73; 16])
            .unwrap();
        let OperationDetail::Payment(next) = &next.detail else {
            panic!("payment")
        };
        assert_eq!(next.policy_revision, 3);
        assert_eq!(next.preview.as_ref().unwrap().policy_revision, 3);
        assert_eq!(payment(&f.wallet).preview, original.preview);
    }
}

#[test]
fn policy_noop_stale_replay_and_conflict_preserve_the_original_pending_marker() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (mut f, owner, _, mut entropy) = pending(profile);
        let before = f.wallet.authority().unwrap().state.clone();
        let original = payment(&f.wallet).clone();
        let marker = f
            .wallet
            .authority()
            .unwrap()
            .live_preparation
            .as_ref()
            .unwrap()
            .1
            .clone();
        let noop = command(profile, 2, 2, Policy::ApprovalRequired);
        // A reduction/no-op is valid without a new healthy clock sample.
        let ack = f
            .wallet
            .policy_command_with(&owner, &noop, None, &mut entropy, ordinary_publish)
            .unwrap();
        assert_eq!(
            ack,
            OwnerAcknowledged {
                target_id: None,
                resulting_revision: 2
            }
        );
        let current = &f.wallet.authority().unwrap().state;
        assert_eq!(current.sequence, before.sequence + 1);
        assert_eq!(current.restriction_revision, before.restriction_revision);
        assert_eq!(current.last_effect, before.last_effect);
        assert_eq!(current.observation, before.observation);
        assert_eq!(payment(&f.wallet), &original);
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
        let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        assert_eq!(
            f.wallet
                .policy_command_with(&owner, &noop, None, &mut entropy, ordinary_publish)
                .unwrap(),
            ack
        );
        assert!(matches!(
            f.wallet.policy_command_with(
                &owner,
                &command(profile, 2, 2, Policy::Autonomous),
                None,
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::RequestConflict)
        ));
        assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
        let stale = command(profile, 4, 1, Policy::Autonomous);
        assert!(matches!(
            f.wallet
                .policy_command_with(&owner, &stale, None, &mut entropy, ordinary_publish),
            Err(Error::RetainedRefusal(RefusalCode::StaleState))
        ));
        let stale_raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        assert!(matches!(
            f.wallet
                .policy_command_with(&owner, &stale, None, &mut entropy, ordinary_publish),
            Err(Error::RetainedRefusal(RefusalCode::StaleState))
        ));
        assert_eq!(
            fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
            stale_raw
        );
        assert_eq!(payment(&f.wallet), &original);
        let increase = command(profile, 3, 2, Policy::Autonomous);
        assert!(matches!(
            f.wallet
                .policy_command_with(&owner, &increase, None, &mut entropy, ordinary_publish),
            Err(Error::ClockUnavailable)
        ));
        assert_eq!(
            fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
            stale_raw
        );
        let now = f.sample(4_000_000_000);
        f.wallet
            .policy_command_with(
                &owner,
                &increase,
                Some(&now),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        assert_eq!(
            f.wallet
                .policy_command_with(
                    &owner,
                    &command(profile, 1, 1, Policy::ApprovalRequired),
                    None,
                    &mut entropy,
                    ordinary_publish
                )
                .unwrap()
                .resulting_revision,
            2
        );
        assert_eq!(
            f.wallet
                .policy_command_with(&owner, &noop, None, &mut entropy, ordinary_publish)
                .unwrap()
                .resulting_revision,
            2
        );
        assert!(matches!(
            f.wallet
                .policy_command_with(&owner, &stale, None, &mut entropy, ordinary_publish),
            Err(Error::RetainedRefusal(RefusalCode::StaleState))
        ));
        assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
    }
}

#[test]
fn pending_uses_the_original_lifetime_and_existing_cancel_rotation_lock_and_restart_closures() {
    for event in ["expire", "cancel", "rotate", "lock", "restart", "scan"] {
        let (mut f, owner, session, mut entropy) = pending(Profile::Mainnet);
        let original = payment(&f.wallet).clone();
        let now = f.sample(if event == "expire" {
            301_000_000_000
        } else {
            4_000_000_000
        });
        let expected = match event {
            "expire" => {
                f.wallet
                    .maintain_preparation_with(Some(&now), &mut entropy, ordinary_publish)
                    .unwrap();
                ClosureReason::Expired
            }
            "cancel" => {
                f.wallet
                    .cancel_with(
                        ReadSession::Integration(&session),
                        OperationRequest {
                            request_key: [0x62; 32],
                            ..submit(f.profile)
                        },
                        Some(&f.store),
                        None,
                        &mut entropy,
                        ordinary_publish,
                    )
                    .unwrap();
                ClosureReason::Cancelled
            }
            "rotate" => {
                f.wallet
                    .rotate_integration_with(
                        &owner,
                        Rotation {
                            wallet_id: submit(f.profile).wallet_id,
                            request_key: [0x62; 32],
                            integration_id: [0x11; 16],
                            expected_credential_generation: 2,
                        },
                        Some(&now),
                        &mut entropy,
                        ordinary_publish,
                    )
                    .unwrap();
                ClosureReason::AuthorizationInvalidated
            }
            "lock" => {
                f.wallet
                    .close_preparations_for_lock_with(Some(&now), &mut entropy, ordinary_publish)
                    .unwrap();
                f.wallet.lock();
                f.wallet
                    .unlock_with(PASS, &mut entropy, ordinary_publish)
                    .unwrap();
                ClosureReason::AuthorizationInvalidated
            }
            "restart" => {
                drop(f.wallet);
                f.wallet = Wallet::open(&f.scratch.0.join("w"), f.profile).unwrap();
                f.wallet
                    .unlock_with(PASS, &mut entropy, ordinary_publish)
                    .unwrap();
                ClosureReason::RestartInvalidated
            }
            "scan" => {
                // The existing positive chain reconciliation may clear scan
                // blockers, while this pending decision remains explicit.
                f.wallet
                    .reconcile_with(f.store.chain(), &mut entropy, ordinary_publish)
                    .unwrap();
                assert_eq!(payment(&f.wallet), &original);
                continue;
            }
            _ => unreachable!(),
        };
        let closed = payment(&f.wallet);
        assert_eq!(closed.state, PaymentState::ClosedUnsubmitted);
        assert_eq!(closed.closure_reason, Some(expected), "{event}");
        assert_eq!(closed.preview, original.preview);
        assert_eq!(
            closed.preparation_created_at_utc,
            original.preparation_created_at_utc
        );
        assert_eq!(
            closed.preparation_expires_at_utc,
            original.preparation_expires_at_utc
        );
        assert!(closed.signed.is_none() && closed.attempts.is_empty());
    }
}

#[test]
fn preexisting_unsupported_policy_binding_remains_a_tombstone_after_activation() {
    let mut f = scoped(Profile::Mainnet);
    let owner = owner(&mut f.wallet);
    let mut entropy = FixedEntropy::new();
    let now = f.sample(0);
    let mut request_key = [0xd0; 32];
    request_key[31] = 1;
    let request = Command::SetPaymentPolicy(PolicyRequest {
        wallet_id: submit(f.profile).wallet_id,
        request_key,
        expected_policy_revision: 1,
        policy: PaymentPolicy::ApprovalRequired,
    });
    assert!(matches!(
        f.wallet.runtime_unsupported(
            ReadSession::Owner(&owner),
            &request,
            Some(&f.store),
            Some(&now),
            &mut entropy,
            true
        ),
        Err(Error::RetainedRefusal(RefusalCode::UnsupportedData))
    ));
    let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    assert!(matches!(
        f.wallet.policy_command_with(
            &owner,
            &request.normalized().unwrap().unwrap(),
            None,
            &mut entropy,
            ordinary_publish
        ),
        Err(Error::RetainedRefusal(RefusalCode::UnsupportedData))
    ));
    assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
    assert_eq!(f.wallet.authority().unwrap().state.policy_revision, 1);
    assert!(matches!(
        f.wallet.policy_command_with(
            &owner,
            &command(f.profile, 1, 1, Policy::Autonomous),
            None,
            &mut entropy,
            ordinary_publish
        ),
        Err(Error::RequestConflict)
    ));
}

#[test]
fn a_new_grant_records_the_current_required_policy_without_enabling_signing() {
    let mut f = scoped(Profile::Mainnet);
    let owner = owner(&mut f.wallet);
    let mut entropy = FixedEntropy::new();
    let now = f.sample(0);
    f.wallet
        .policy_command_with(
            &owner,
            &command(f.profile, 1, 1, Policy::ApprovalRequired),
            Some(&now),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    let issue = f
        .wallet
        .enroll_integration_with(
            &owner,
            Enrollment {
                wallet_id: submit(f.profile).wallet_id,
                account_id: request(f.profile, "change").account_id,
                profile: f.profile,
                request_key: [0x75; 32],
                capabilities: 31,
                expires_at: None,
            },
            Some(&now),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    let grant = f
        .wallet
        .authority()
        .unwrap()
        .state
        .authority
        .grants
        .iter()
        .find(|grant| grant.integration_id == issue.integration_id)
        .unwrap();
    assert_eq!(grant.policy_revision_at_issue, 2);
}

#[test]
fn actual_policy_candidates_match_sealed_growth_and_consume_only_available_closure_capacity() {
    let capacity = data("policy-capacity-v1.json");
    for action in ["change", "noop", "stale", "noop-refused", "stale-refused"] {
        let (mut f, owner, _, mut entropy) = pending(Profile::Mainnet);
        let kind = action.split('-').next().unwrap();
        let id = format!("mainnet/pending/watch-1/{kind}");
        let recipe = rows(field(&capacity, "policy_candidates"))
            .iter()
            .find(|row| text(row, "id") == id)
            .unwrap();
        let number = |object: &Value, key: &str| -> u64 {
            match field(object, key) {
                Value::String(v) | Value::Number(v) => v.parse().unwrap(),
                _ => panic!("number"),
            }
        };
        assert_eq!(
            disk(&f.scratch, f.profile).1.len() as u64,
            number(field(recipe, "before"), "bytes")
        );
        // This is an explicit conditional counter projection published through
        // the real protected writer, not a performed u64 publication history.
        let mut projected = f.wallet.authority().unwrap().state.clone();
        projected.sequence = number(field(recipe, "capacity"), "source_sequence_max")
            + u64::from(action.ends_with("refused"));
        projected.restriction_revision = number(field(recipe, "capacity"), "source_material_max");
        assert!(
            projected.encode().is_ok(),
            "the prior source itself retains its mandatory closure reserve"
        );
        let mut header = f.wallet.authority().unwrap().header.clone();
        header.sequence = projected.sequence;
        header.nonce = f.wallet.next_nonce(&mut entropy).unwrap();
        f.wallet
            .commit(projected, header, None, ordinary_publish)
            .unwrap();
        let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let before = f.wallet.authority().unwrap().state.clone();
        let plaintext_len = disk(&f.scratch, f.profile).1.len();
        let now = f.sample(4_000_000_000);
        let request = match kind {
            "change" => command(f.profile, 3, 2, Policy::Autonomous),
            "noop" => command(f.profile, 2, 2, Policy::ApprovalRequired),
            "stale" => command(f.profile, 4, 1, Policy::Autonomous),
            _ => unreachable!(),
        };
        let result = f.wallet.policy_command_with(
            &owner,
            &request,
            Some(&now),
            &mut entropy,
            ordinary_publish,
        );
        if action.ends_with("refused") {
            assert!(
                matches!(result, Err(Error::ResourceUnavailable)),
                "{action}"
            );
            assert_eq!(
                f.wallet.authority().unwrap().state.encode().unwrap(),
                before.encode().unwrap()
            );
            assert_eq!(
                f.wallet.authority().unwrap().state.sequence,
                before.sequence
            );
            assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
            continue;
        }
        if kind == "stale" {
            assert!(matches!(
                result,
                Err(Error::RetainedRefusal(RefusalCode::StaleState))
            ));
        } else {
            assert_eq!(
                result.unwrap().resulting_revision,
                if kind == "change" { 3 } else { 2 }
            );
        }
        assert_eq!(
            disk(&f.scratch, f.profile).1.len() - plaintext_len,
            number(recipe, "growth_bytes") as usize
        );
        let after = &f.wallet.authority().unwrap().state;
        assert_eq!(after.sequence, before.sequence + 1);
        assert_eq!(
            after.restriction_revision,
            before.restriction_revision + number(field(recipe, "capacity"), "material_in_effect")
        );
        if kind == "change" {
            assert_eq!(after.sequence, u64::MAX);
            assert_eq!(after.restriction_revision, u64::MAX);
            assert_eq!(
                payment(&f.wallet).closure_reason,
                Some(ClosureReason::AuthorizationInvalidated)
            );
        } else {
            assert_eq!(payment(&f.wallet).state, PaymentState::PendingApproval);
            // Both successful no-op and retained stale refusal leave the final
            // actual cancellation publication available.
            f.wallet
                .cancel_with(
                    ReadSession::Owner(&owner),
                    OperationRequest {
                        request_key: [0x62; 32],
                        ..submit(f.profile)
                    },
                    None,
                    None,
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            assert_eq!(f.wallet.authority().unwrap().state.sequence, u64::MAX);
            assert_eq!(
                payment(&f.wallet).closure_reason,
                Some(ClosureReason::Cancelled)
            );
        }
    }
}

#[test]
fn actual_policy_growth_preserves_the_last_binding_slot_for_pending_cancellation() {
    let capacity = data("policy-capacity-v1.json");
    for (kind, over) in [("change", false), ("noop", false), ("noop", true)] {
        let (mut f, owner, _, mut entropy) = pending(Profile::Mainnet);
        let id = format!("mainnet/pending/watch-1/{kind}");
        let recipe = rows(field(&capacity, "policy_candidates"))
            .iter()
            .find(|row| text(row, "id") == id)
            .unwrap();
        let Value::Number(limit) = field(field(recipe, "capacity"), "source_binding_count_max")
        else {
            panic!("count")
        };
        let count = limit.parse::<usize>().unwrap() + usize::from(over);
        let mut projected = f.wallet.authority().unwrap().state.clone();
        let payload = command(f.profile, 1, 1, Policy::ApprovalRequired)
            .payload()
            .to_vec();
        // These conditional, distinct legacy UnsupportedData bindings are
        // explicit protected source data, not simulated successful effects.
        while projected.authority.request_bindings.len() < count {
            let index = projected.authority.request_bindings.len() as u64;
            let mut key = [0xe7; 32];
            key[..8].copy_from_slice(&index.to_le_bytes());
            projected.authority.request_bindings.push(RequestBinding {
                principal_id: [0; 16],
                effect_tag: EffectTag::SetPaymentPolicy,
                request_key: key,
                request_format: 1,
                payload_digest: authority::binding_digest(
                    &projected.wallet_id,
                    &[0; 16],
                    EffectTag::SetPaymentPolicy,
                    &key,
                    1,
                    &payload,
                )
                .unwrap(),
                canonical_payload: payload.clone(),
                result: BindingResult::Refused {
                    code: RefusalCode::UnsupportedData,
                },
            });
        }
        projected.sequence += count as u64;
        assert!(projected.encode().is_ok());
        let mut header = f.wallet.authority().unwrap().header.clone();
        header.sequence = projected.sequence;
        header.nonce = f.wallet.next_nonce(&mut entropy).unwrap();
        f.wallet
            .commit(projected, header, None, ordinary_publish)
            .unwrap();
        let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let before = f.wallet.authority().unwrap().state.clone();
        let now = f.sample(4_000_000_000);
        let request = if kind == "change" {
            command(f.profile, 3, 2, Policy::Autonomous)
        } else {
            command(f.profile, 2, 2, Policy::ApprovalRequired)
        };
        let result = f.wallet.policy_command_with(
            &owner,
            &request,
            Some(&now),
            &mut entropy,
            ordinary_publish,
        );
        if over {
            assert!(matches!(result, Err(Error::ResourceUnavailable)));
            assert_eq!(
                f.wallet.authority().unwrap().state.encode().unwrap(),
                before.encode().unwrap()
            );
            assert_eq!(
                f.wallet.authority().unwrap().state.sequence,
                before.sequence
            );
            assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
        } else if kind == "change" {
            result.unwrap();
            assert_eq!(
                f.wallet
                    .authority()
                    .unwrap()
                    .state
                    .authority
                    .request_bindings
                    .len(),
                65_536
            );
            assert_eq!(
                payment(&f.wallet).closure_reason,
                Some(ClosureReason::AuthorizationInvalidated)
            );
        } else {
            result.unwrap();
            assert_eq!(
                f.wallet
                    .authority()
                    .unwrap()
                    .state
                    .authority
                    .request_bindings
                    .len(),
                65_535
            );
            f.wallet
                .cancel_with(
                    ReadSession::Owner(&owner),
                    OperationRequest {
                        request_key: [0x62; 32],
                        ..submit(f.profile)
                    },
                    None,
                    None,
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            assert_eq!(
                f.wallet
                    .authority()
                    .unwrap()
                    .state
                    .authority
                    .request_bindings
                    .len(),
                65_536
            );
        }
    }
}

#[test]
fn policy_source_mismatch_cannot_publish_or_close_pending() {
    let (mut f, owner, _, mut entropy) = pending(Profile::Mainnet);
    let before = f.wallet.authority().unwrap().state.clone();
    let now = f.sample(4_000_000_000);
    let path = f.scratch.0.join("w/wallet.oliv");
    let mut changed = fs::read(&path).unwrap();
    *changed.last_mut().unwrap() ^= 1;
    file(&path, &changed);
    assert!(matches!(
        f.wallet.policy_command_with(
            &owner,
            &command(f.profile, 3, 2, Policy::Autonomous),
            Some(&now),
            &mut entropy,
            ordinary_publish
        ),
        // Owner authentication masks changed-source details before the
        // policy core can reach its explicit unmasked source barrier.
        Err(Error::AuthorityUnavailable)
    ));
    assert_eq!(
        f.wallet.authority().unwrap().state.encode().unwrap(),
        before.encode().unwrap()
    );
    assert_eq!(
        f.wallet.authority().unwrap().state.sequence,
        before.sequence
    );
    assert_eq!(fs::read(path).unwrap(), changed);
}

#[test]
fn policy_pending_closure_is_atomic_at_existing_publisher_failure_cuts() {
    for uncertain in [false, true] {
        let (mut f, original_owner, _, mut entropy) = pending(Profile::Mainnet);
        let original = f.wallet.authority().unwrap().state.clone();
        let original_payment = payment(&f.wallet).clone();
        let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let request = command(f.profile, 3, 2, Policy::Autonomous);
        let now = f.sample(4_000_000_000);
        // Canonical pending is Required2. The healthy2->3 policy change
        // closes it atomically together with the new policy and receipt.
        let result = f.wallet.policy_command_with(
            &original_owner,
            &request,
            Some(&now),
            &mut entropy,
            if uncertain { after } else { before },
        );
        if uncertain {
            assert!(matches!(result, Err(Error::DurabilityUncertain(_))));
            assert!(f.wallet.is_locked() && f.wallet.durability_uncertain());
            expected_plain(&f, "pending-closed-policy3");
        } else {
            assert!(matches!(result, Err(Error::Storage(_))));
            assert!(!f.wallet.is_locked() && !f.wallet.durability_uncertain());
            assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
            assert_eq!(
                f.wallet.authority().unwrap().state.encode().unwrap(),
                original.encode().unwrap()
            );
            assert_eq!(
                f.wallet.authority().unwrap().state.sequence,
                original.sequence
            );
            assert_eq!(payment(&f.wallet), &original_payment);
        }
        // Inspect the persisted pre-reopen side first. A later startup
        // normalization must not be mistaken for a partially published effect.
        let (header, plain) = disk(&f.scratch, f.profile);
        let persisted = State::decode(&plain, &header).unwrap();
        let receipt = persisted.authority.find_binding(
            &[0; 16],
            EffectTag::SetPaymentPolicy,
            &request.request_key(),
        );
        let OperationDetail::Payment(persisted_payment) = &persisted
            .authority
            .operations
            .iter()
            .find(|op| op.operation_id == OP)
            .unwrap()
            .detail
        else {
            panic!("payment")
        };
        if uncertain {
            assert_eq!(
                (persisted.default_policy, persisted.policy_revision),
                (Policy::Autonomous, 3)
            );
            assert_eq!(persisted.sequence, original.sequence + 1);
            assert_eq!(
                persisted.restriction_revision,
                original.restriction_revision + 1
            );
            assert!(matches!(
                receipt.map(|binding| &binding.result),
                Some(BindingResult::Acknowledged {
                    target_id: None,
                    resulting_revision: Some(3)
                })
            ));
            assert_eq!(
                persisted_payment.closure_reason,
                Some(ClosureReason::AuthorizationInvalidated)
            );
        } else {
            assert_eq!(
                (persisted.default_policy, persisted.policy_revision),
                (Policy::ApprovalRequired, 2)
            );
            assert!(receipt.is_none());
            assert_eq!(persisted_payment, &original_payment);
        }
        drop(f.wallet);
        f.wallet = Wallet::open(&f.scratch.0.join("w"), f.profile).unwrap();
        f.wallet
            .unlock_with(PASS, &mut entropy, ordinary_publish)
            .unwrap();
        if uncertain {
            assert_eq!(payment(&f.wallet), persisted_payment);
            let owner = owner(&mut f.wallet);
            let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
            assert_eq!(
                f.wallet
                    .policy_command_with(&owner, &request, None, &mut entropy, ordinary_publish,)
                    .unwrap(),
                OwnerAcknowledged {
                    target_id: None,
                    resulting_revision: 3
                }
            );
            assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
            assert_eq!(f.wallet.info().unwrap().sequence, persisted.sequence);
        } else {
            assert_eq!(
                (
                    f.wallet.authority().unwrap().state.default_policy,
                    f.wallet.authority().unwrap().state.policy_revision
                ),
                (Policy::ApprovalRequired, 2)
            );
            assert_eq!(
                payment(&f.wallet).closure_reason,
                Some(ClosureReason::RestartInvalidated)
            );
            assert_eq!(payment(&f.wallet).preview, original_payment.preview);
            assert!(
                f.wallet
                    .authority()
                    .unwrap()
                    .state
                    .authority
                    .find_binding(
                        &[0; 16],
                        EffectTag::SetPaymentPolicy,
                        &request.request_key(),
                    )
                    .is_none()
            );
            assert_eq!(f.wallet.info().unwrap().sequence, persisted.sequence + 1);
        }
    }
}

#[test]
fn actual_rekey_export_and_recovery_preserve_policy_and_watch_but_restore_no_authority() {
    const REKEY: &[u8] = b"olivine synthetic rotated passphrase";
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = scoped(profile);
        let owner = owner(&mut f.wallet);
        let mut entropy = FixedEntropy::new();
        let now = f.sample(0);
        f.wallet
            .policy_command_with(
                &owner,
                &command(profile, 1, 1, Policy::ApprovalRequired),
                Some(&now),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let before = f.wallet.authority().unwrap().state.clone();
        f.wallet
            .rotate_with(
                REKEY,
                Clock::Healthy(f.utc + 1),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        drop(f.wallet);
        f.wallet = Wallet::open(&f.scratch.0.join("w"), profile).unwrap();
        f.wallet
            .unlock_with(REKEY, &mut entropy, ordinary_publish)
            .unwrap();
        let intact = &f.wallet.authority().unwrap().state;
        assert_eq!(
            (intact.default_policy, intact.policy_revision),
            (Policy::ApprovalRequired, 2)
        );
        assert_eq!(intact.authority.integrations, before.authority.integrations);
        assert_eq!(intact.authority.grants, before.authority.grants);
        assert_eq!(intact.authority.operations, before.authority.operations);
        assert_eq!(
            intact.authority.request_bindings.len(),
            before.authority.request_bindings.len()
        );
        assert!(
            before
                .authority
                .request_bindings
                .iter()
                .all(|old| intact.authority.find_binding(
                    &old.principal_id,
                    old.effect_tag,
                    &old.request_key
                ) == Some(old))
        );
        assert_eq!(intact.change_watch_next, before.change_watch_next);
        let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        f.wallet
            .export_with(
                "policy.recovery",
                PASS,
                Clock::Healthy(f.utc + 2),
                &mut entropy,
            )
            .unwrap();
        assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
        let package = fs::read(f.scratch.0.join("w/policy.recovery")).unwrap();
        assert_eq!(
            Header::parse(&package, profile, Kind::Recovery)
                .unwrap()
                .plaintext_schema,
            3
        );
        let mut restore_entropy = FixedEntropy::new();
        restore_entropy.ids = VecDeque::from([[0x7b; 16], [0x7c; 16]]);
        restore_entropy.nonce = 0xf0;
        let mut restored = Wallet::recover_with(
            &f.scratch.0.join("restored"),
            profile,
            &package,
            PASS,
            PASS,
            &mut restore_entropy,
            Clock::Healthy(f.utc + 3),
        )
        .unwrap();
        restored
            .unlock_with(PASS, &mut restore_entropy, ordinary_publish)
            .unwrap();
        let state = &restored.authority().unwrap().state;
        assert_eq!(
            (state.default_policy, state.policy_revision),
            (Policy::ApprovalRequired, 2)
        );
        assert_eq!(
            (
                state.receive_next,
                state.change_next,
                state.change_watch_next
            ),
            (
                before.receive_next,
                before.change_next,
                before.change_watch_next
            )
        );
        assert_eq!(state.discovery_complete, before.discovery_complete);
        assert!(state.restricted && !state.authority_complete);
        assert_eq!(state.authority, AuthorityState::default());
        assert!(state.scan.utxos.is_empty() && state.scan.transaction_history.is_empty());
        assert!(state.observation.is_none() && restored.authority().unwrap().proof.is_none());
    }

    // This independent authenticated package covers the other restore branch:
    // Autonomous3, an explicit None watch and incomplete frontiers.
    let catalog = data("policy-recovery3-v1.json");
    let row = rows(field(&catalog, "cases"))
        .iter()
        .find(|row| text(row, "id") == "mainnet-autonomous-none")
        .unwrap();
    let package = reference_blob(field(row, "recovery_file")).unwrap();
    let source_header = Header::parse(&package, Profile::Mainnet, Kind::Recovery).unwrap();
    let recovery_passphrase = bytes(text(
        field(row, "source_context"),
        "recovery_passphrase_hex",
    ));
    let (scratch, _) = directory(Profile::Mainnet, false);
    let mut entropy = FixedEntropy::new();
    entropy.ids = VecDeque::from([[0x7b; 16], [0x7c; 16]]);
    entropy.nonce = 0xf0;
    let mut restored = Wallet::recover_with(
        &scratch.0.join("incomplete-restored"),
        Profile::Mainnet,
        &package,
        &recovery_passphrase,
        PASS,
        &mut entropy,
        Clock::Healthy(1),
    )
    .unwrap();
    assert!(restored.is_locked());
    restored
        .unlock_with(PASS, &mut entropy, ordinary_publish)
        .unwrap();
    let unlocked = restored.authority().unwrap();
    let state = &unlocked.state;
    assert_eq!(
        (state.default_policy, state.policy_revision),
        (Policy::Autonomous, 3)
    );
    assert_eq!(
        (
            state.receive_next,
            state.change_next,
            state.change_watch_next
        ),
        (0, 0, None)
    );
    assert!(!state.discovery_complete && !state.authority_complete && state.restricted);
    assert_eq!(state.wallet_id, source_header.wallet_id);
    assert_ne!(state.generation, source_header.recovery_generation);
    assert_eq!(state.generation, [0x7b; 16]);
    assert_eq!(state.authority, AuthorityState::default());
    assert!(state.allocations.is_empty());
    assert!(
        state.scan.scan_tip.is_none()
            && state.scan.utxos.is_empty()
            && state.scan.transaction_history.is_empty()
    );
    assert!(state.observation.is_none() && state.availability == Availability::Unavailable);
    assert!(
        unlocked.proof.is_none()
            && unlocked.live_preparation.is_none()
            && unlocked.relay_wait.is_none()
            && unlocked.watch_cache.is_none()
    );
}
