//! Retained controller policy at its real private transition boundary. The
//! hypothetical ledgers are sealed fixture states, not historical body funding.
use super::*;
use crate::{test_fixture::ScratchDirectory, wallet::read_sync_conformance as fixtures};
use std::fs;
mod owner_relay;
mod receive;
mod reconciliation;
mod retry;

fn command(wallet: &Wallet, key: u8) -> SynchronizeRequest {
    let (wallet_id, account_id) = fixtures::scope(wallet);
    SynchronizeRequest {
        wallet_id,
        account_id,
        profile: wallet.profile,
        request_key: [key; 32],
    }
}
fn controller(wallet: &mut Wallet, scratch: &ScratchDirectory) -> RetainedSynchronizer {
    RetainedSynchronizer::open(
        wallet,
        "127.0.0.1:1".parse().unwrap(),
        scratch.path("spool"),
        SyncLimits::default(),
    )
    .unwrap()
}
fn sync_details(wallet: &Wallet) -> Vec<([u8; 16], OperationDetail)> {
    wallet
        .authority()
        .unwrap()
        .state
        .authority
        .operations
        .iter()
        .filter(|o| matches!(o.detail, OperationDetail::Synchronize { .. }))
        .map(|o| (o.operation_id, o.detail.clone()))
        .collect()
}
#[test]
fn ordinary_open_is_read_only_and_explicit_startup_preserves_admission_provenance() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let scratch = fixtures::scratch_directory();
        let path = scratch.path("wallet");
        let (mut wallet, utc) = fixtures::protected_fixture(&path, profile, false);
        let store = fixtures::store(&scratch.path("headers"), profile);
        let initial = sync_details(&wallet);
        let bytes = fs::read(path.join("wallet.oliv")).unwrap();
        wallet.lock();
        drop(wallet);
        let mut wallet = Wallet::open(&path, profile).unwrap();
        assert!(wallet.info().is_err());
        wallet.unlock(fixtures::PASS).unwrap();
        assert_eq!(sync_details(&wallet), initial);
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), bytes);
        let mut entropy = fixtures::FixtureEntropy::new();
        let mut ae = fixtures::auth_entropy();
        let owner = fixtures::owner_session(&mut wallet, &mut ae);
        let (mut clock, start) = fixtures::monitor(utc);
        let at = fixtures::sample(&mut clock, start, utc, 0, utc);
        let mut coordinator = controller(&mut wallet, &scratch);
        for (id, detail) in &initial {
            let view = wallet.synchronization_view(*id).unwrap();
            if let OperationDetail::Synchronize {
                state,
                requested_from,
                target_tip,
                completed_tip,
                blocker,
            } = detail
            {
                assert_eq!(view.requested_from, *requested_from);
                assert_eq!(view.target_tip, *target_tip);
                if matches!(state, SyncState::Queued | SyncState::Running) {
                    assert_eq!(view.state, SyncState::Failed);
                    assert_eq!(view.completed_tip, None);
                    assert_eq!(
                        view.blocker,
                        Some(BlockerCode::Error(PublicErrorCode::Unavailable))
                    );
                } else {
                    assert_eq!(view.state, *state);
                    assert_eq!(view.completed_tip, *completed_tip);
                    assert_eq!(view.blocker, *blocker);
                }
            }
        }
        let req = command(&wallet, 0xa1);
        let queued = wallet
            .synchronize_owner_with(
                &owner,
                req,
                &store,
                Some(&at),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert_eq!(queued.state, SyncState::Queued);
        assert_eq!(
            queued.requested_from,
            wallet.authority().unwrap().state.scan.scan_tip
        );
        assert!(
            queued.target_tip.is_none()
                && queued.completed_tip.is_none()
                && queued.blocker.is_none()
        );
        let sequence = wallet.info().unwrap().sequence;
        let retained = fs::read(path.join("wallet.oliv")).unwrap();
        assert_eq!(
            wallet
                .synchronize_owner_with(&owner, req, &store, None, &mut entropy, ordinary_publish)
                .unwrap(),
            queued
        );
        assert_eq!(wallet.info().unwrap().sequence, sequence);
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), retained);
        let mut outside = req;
        outside.account_id = [0xfe; 16];
        assert!(matches!(
            wallet.synchronize_owner_with(
                &owner,
                outside,
                &store,
                Some(&at),
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::AuthorityUnavailable)
        ));
        assert_eq!(wallet.info().unwrap().sequence, sequence);
        // The one-account public scope has no second authorized tag-1 payload.
        // Exercise only the real binding kernel with an explicitly hypothetical
        // prior, correctly hashed other-account payload. The closed decoder
        // must still refuse this state; it is never published or called valid.
        let saved = wallet.authority().unwrap().state.clone();
        let digest: [u8; 32] = fixtures::bytes(if profile == Profile::Mainnet {
            "063c4944232e737328ebd658a2dcf1748e55a3ae1156f04325dd6c0a41a099f1"
        } else {
            "86aed5981220ba7cc0bb1b2d1fa346edcdce6459b1fb2cf461f9073b31785203"
        })
        .try_into()
        .unwrap();
        {
            let state = &mut wallet.unlocked.as_mut().unwrap().state;
            let binding = state
                .authority
                .request_bindings
                .iter_mut()
                .find(|b| {
                    b.principal_id == [0; 16]
                        && b.effect_tag == EffectTag::Synchronize
                        && b.request_key == req.request_key
                })
                .unwrap();
            binding.canonical_payload[..16].fill(0xfe);
            binding.payload_digest = digest;
            state
                .authority
                .operations
                .iter_mut()
                .find(|o| o.operation_id == queued.operation_id)
                .unwrap()
                .request_binding_digest = digest;
        }
        let hypothetical = wallet.authority().unwrap();
        assert!(
            State::decode(&hypothetical.state.encode().unwrap(), &hypothetical.header).is_err()
        );
        assert!(matches!(
            wallet.request_sync_with(
                EffectOrigin::Owner,
                req,
                Some(&at),
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::RequestConflict)
        ));
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), retained);
        wallet.unlocked.as_mut().unwrap().state = saved;
        // A real running label retains admission and target across a locked
        // ordinary reopen. Explicit controller startup alone records failure.
        let target = point(&store);
        wallet
            .sync_transition_with(
                queued.operation_id,
                SyncState::Running,
                Some(target),
                None,
                Some(&at),
            )
            .unwrap();
        coordinator.active = Some(Active {
            purpose: RunPurpose::Requested(Some(queued.operation_id)),
            run: None,
        });
        drop(coordinator);
        let running = fs::read(path.join("wallet.oliv")).unwrap();
        wallet.lock();
        drop(wallet);
        let mut wallet = Wallet::open(&path, profile).unwrap();
        wallet.unlock(fixtures::PASS).unwrap();
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), running);
        assert_eq!(
            wallet
                .synchronization_view(queued.operation_id)
                .unwrap()
                .state,
            SyncState::Running
        );
        let owner = fixtures::owner_session(&mut wallet, &mut ae);
        let reopened = controller(&mut wallet, &scratch);
        let failure = wallet
            .synchronize_owner_with(&owner, req, &store, None, &mut entropy, ordinary_publish)
            .unwrap();
        assert_eq!(failure.operation_id, queued.operation_id);
        assert_eq!(failure.state, SyncState::Failed);
        assert_eq!(failure.requested_from, queued.requested_from);
        assert_eq!(failure.target_tip, Some(target));
        assert_eq!(
            failure.blocker,
            Some(BlockerCode::Error(PublicErrorCode::Unavailable))
        );
        let next = wallet
            .synchronize_owner_with(
                &owner,
                command(&wallet, 0xa2),
                &store,
                Some(&at),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert_ne!(next.operation_id, failure.operation_id);
        assert_eq!(next.state, SyncState::Queued);
        drop(reopened);
    }
}
#[test]
fn requested_sync_retains_profile_boundary_refusal_and_delivers_it_on_replay() {
    let scratch = fixtures::scratch_directory();
    let profile = Profile::Chipnet;
    let path = scratch.path("wallet");
    let (mut wallet, utc) = fixtures::protected_fixture(&path, profile, false);
    let headers = scratch.path("headers");
    let store = fixtures::store(&headers, profile);
    let stored_headers = fs::read(&headers).unwrap();
    let old_scan = wallet.scan_view().unwrap();
    let mut coordinator = controller(&mut wallet, &scratch);
    let (mut clock, start) = fixtures::monitor(utc);
    let at = fixtures::sample(&mut clock, start, utc, 0, utc);
    let mut auth = fixtures::auth_entropy();
    let owner = fixtures::owner_session(&mut wallet, &mut auth);
    let mut entropy = fixtures::FixtureEntropy::new();
    let cutoff = 1_826_280_000;
    let height = store.chain().selected_tip().height + 1;
    let mut failures = Vec::new();
    for (key, failure, expected) in [
        (
            0xaa,
            crate::contextual::Error::UnsupportedInterval {
                height,
                parent_mtp: cutoff,
                cutoff,
            },
            PublicErrorCode::UnsupportedData,
        ),
        (
            0xab,
            crate::contextual::Error::Linkage { height },
            PublicErrorCode::StaleState,
        ),
    ] {
        let request = command(&wallet, key);
        let queued = wallet
            .synchronize_owner_with(
                &owner,
                request,
                &store,
                Some(&at),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let target = Some(point(&store));
        wallet
            .sync_transition_with(
                queued.operation_id,
                SyncState::Running,
                target,
                None,
                Some(&at),
            )
            .unwrap();
        coordinator.active = Some(Active {
            purpose: RunPurpose::Requested(Some(queued.operation_id)),
            run: None,
        });
        // This is the store error observed by the controller when contextual
        // admission rejects a header. A future mined block is not required to
        // exercise the durable failure and replay path.
        coordinator.failed(
            &mut wallet,
            crate::chain_store::Error::Chain(crate::chain::Error::Validation(failure)).into(),
        );
        let failed = wallet.synchronization_view(queued.operation_id).unwrap();
        assert_eq!(failed.state, SyncState::Failed);
        assert_eq!(failed.blocker, Some(BlockerCode::Error(expected)));
        assert_eq!(failed.requested_from, queued.requested_from);
        assert_eq!(failed.target_tip, target);
        assert!(failed.completed_tip.is_none());
        assert!(coordinator.active.is_none());
        failures.push((request, failed));
    }
    assert_eq!(fs::read(&headers).unwrap(), stored_headers);
    let scan = wallet.scan_view().unwrap();
    assert_eq!(scan.scan_tip, old_scan.scan_tip);
    assert_eq!(scan.observed_at_utc, old_scan.observed_at_utc);
    assert!(!scan.spend_ready);

    drop(coordinator);
    drop(wallet);
    let mut reopened = Wallet::open(&path, profile).unwrap();
    reopened.unlock(fixtures::PASS).unwrap();
    let owner = fixtures::owner_session(&mut reopened, &mut auth);
    let snapshot = fs::read(path.join("wallet.oliv")).unwrap();
    for (request, failed) in failures {
        assert_eq!(
            reopened
                .synchronize_owner_with(
                    &owner,
                    request,
                    &store,
                    None,
                    &mut entropy,
                    ordinary_publish
                )
                .unwrap(),
            failed
        );
    }
    assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), snapshot);
}

#[test]
fn complete_requires_fresh_actual_view_zero_funds_succeed_and_partial_stays_running() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for scenario in ["current-zero", "stale", "partial"] {
            let scratch = fixtures::scratch_directory();
            let (mut wallet, utc) = if scenario == "current-zero" {
                fixtures::protected_extra(&scratch.path("wallet"), profile, "zero")
            } else {
                fixtures::protected_fixture(&scratch.path("wallet"), profile, scenario == "partial")
            };
            let store = fixtures::store(&scratch.path("headers"), profile);
            let mut coordinator = controller(&mut wallet, &scratch);
            let (mut clock, start) = fixtures::monitor(utc);
            let at = fixtures::sample(&mut clock, start, utc, 0, utc);
            let mut ae = fixtures::auth_entropy();
            let owner = fixtures::owner_session(&mut wallet, &mut ae);
            let mut entropy = fixtures::FixtureEntropy::new();
            let req = command(&wallet, 0xb0);
            let q = wallet
                .synchronize_owner_with(
                    &owner,
                    req,
                    &store,
                    Some(&at),
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            wallet
                .sync_transition_with(
                    q.operation_id,
                    SyncState::Running,
                    Some(point(&store)),
                    None,
                    Some(&at),
                )
                .unwrap();
            coordinator.active = Some(Active {
                purpose: RunPurpose::Requested(Some(q.operation_id)),
                run: None,
            });
            if scenario != "partial" {
                wallet
                    .complete_sync_with(store.chain(), &at, &at, &mut entropy, ordinary_publish)
                    .unwrap();
            }
            let now = if scenario == "stale" {
                fixtures::sample(&mut clock, start, utc, 61_000_000_000, utc)
            } else {
                at.clone()
            };
            let view = wallet.sync_view_sampled(&store, &now).unwrap();
            let progress = synchronization::SyncProgress {
                admitted_headers: 0,
                scanned_blocks: 0,
                header_complete: scenario != "partial",
                view,
            };
            let RetainedSyncStep::Progress(done) = coordinator
                .finish_progress(q.operation_id, progress, &mut wallet, &store, &now)
                .unwrap()
            else {
                panic!("expected real controller policy projection")
            };
            assert_eq!(done.operation_id, q.operation_id);
            assert_eq!(done.requested_from, q.requested_from);
            match scenario {
                "current-zero" => {
                    assert_eq!(done.state, SyncState::Completed);
                    assert_eq!(done.target_tip, done.completed_tip);
                    let view = wallet.sync_view_sampled(&store, &now).unwrap();
                    assert_eq!(view.availability, ChainAvailability::Current);
                    assert_eq!(view.confirmed_sat, Some(0));
                    assert!(!view.spend_ready);
                    assert_eq!(view.blocker, Some(Blocker::InsufficientFunds));
                }
                "stale" => {
                    assert_eq!(done.state, SyncState::Failed);
                    assert_eq!(
                        done.blocker,
                        Some(BlockerCode::Error(PublicErrorCode::StaleState))
                    );
                    assert!(done.completed_tip.is_none());
                }
                "partial" => {
                    assert_eq!(done.state, SyncState::Running);
                    assert!(done.completed_tip.is_none() && done.blocker.is_none());
                    assert!(coordinator.active.is_some());
                }
                _ => unreachable!(),
            }
            // Completion/failure is metadata only: original observation stays
            // at T, rather than being renewed by a status publication.
            if scenario != "partial" {
                assert_eq!(wallet.scan_view().unwrap().observed_at_utc, Some(utc));
            }
        }
    }
}
#[test]
fn credential_rotation_and_expiry_invalidate_queued_origin_before_dispatch() {
    for event in ["rotation", "expiry"] {
        let scratch = fixtures::scratch_directory();
        let (mut wallet, utc) =
            fixtures::protected_fixture(&scratch.path("wallet"), Profile::Mainnet, false);
        let store = fixtures::store(&scratch.path("headers"), Profile::Mainnet);
        let mut coordinator = controller(&mut wallet, &scratch);
        let (mut clock, start) = fixtures::monitor(utc);
        let at = fixtures::sample(&mut clock, start, utc, 0, utc);
        let mut ae = fixtures::auth_entropy();
        let owner = fixtures::owner_session(&mut wallet, &mut ae);
        let mut entropy = fixtures::FixtureEntropy::new();
        let (w, account) = fixtures::scope(&wallet);
        let issue = wallet
            .enroll_integration_with(
                &owner,
                Enrollment {
                    wallet_id: w,
                    account_id: account,
                    profile: Profile::Mainnet,
                    request_key: [0xc0; 32],
                    capabilities: 2,
                    expires_at: (event == "expiry").then_some(utc + 1),
                },
                Some(&at),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let id = issue.integration_id;
        drop(wallet.final_issue(&owner, issue, Some(&at)).unwrap());
        let session = fixtures::integration(&mut wallet, &store, id, 1, &[0x44; 32], &at, &mut ae);
        let req = command(&wallet, 0xc1);
        let q = wallet
            .synchronize_authenticated_with(
                &session,
                req,
                &store,
                &at,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let next = fixtures::sample(&mut clock, start, utc, 1_000_000_000, utc);
        if event == "rotation" {
            drop(
                wallet
                    .rotate_integration_with(
                        &owner,
                        Rotation {
                            wallet_id: w,
                            request_key: [0xc2; 32],
                            integration_id: id,
                            expected_credential_generation: 1,
                        },
                        Some(&next),
                        &mut entropy,
                        ordinary_publish,
                    )
                    .unwrap(),
            );
        }
        assert!(
            !coordinator
                .authorized(&mut wallet, q.operation_id, &next)
                .unwrap()
        );
        let failed = wallet.synchronization_view(q.operation_id).unwrap();
        assert_eq!(failed.state, SyncState::Failed);
        assert_eq!(
            failed.blocker,
            Some(BlockerCode::Error(
                PublicErrorCode::AuthorizationInvalidated
            ))
        );
        assert!(coordinator.active.is_none());
        assert_eq!(store.chain().header_count(), 8);
        assert!(matches!(
            wallet.finish_sync_disclosure(&session, &store, &next, &mut entropy, ordinary_publish),
            Err(Error::AuthorityUnavailable)
        ));
    }
}
