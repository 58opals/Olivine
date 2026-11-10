//! Controller transfer under accepted historical-time premises; actual
//! next/accept failure/resume is extended in the existing reconciliation trace.
use super::*;
use crate::synchronization::conformance::retry as producer;

fn ended(profile: Profile) -> (fixtures::Scratch, Wallet, ChainStore) {
    let network = if profile == Profile::Mainnet {
        "mainnet"
    } else {
        "chipnet"
    };
    super::reconciliation::protected_receive_covered_source(
        profile,
        &format!("relay-admission-{network}-ended-local-write-plaintext-v1.json"),
        3,
    )
}

#[test]
fn completion_transfer_waits_for_requested_or_passive_bookkeeping_and_is_take_once() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for passive in [false, true] {
            let (scratch, mut wallet, mut store) = ended(profile);
            let mut coordinator = controller(&mut wallet, &scratch);
            let (a, b) = super::reconciliation::two_owner_requests(&mut wallet, &store);
            let purpose = if passive {
                RunPurpose::Passive { resume: Some(a) }
            } else {
                RunPurpose::Requested(Some(a))
            };
            let utc = wallet.effect_floor().unwrap();
            let (mut clock, anchor) = fixtures::monitor(utc);
            let started = fixtures::sample(&mut clock, anchor, utc, 0, utc);
            let terminal = fixtures::sample(&mut clock, anchor, utc, 1_000_000_000, utc);
            let finish = fixtures::sample(&mut clock, anchor, utc, 2_000_000_000, utc);
            let (run, progress) = producer::finished_run(
                &mut wallet,
                &mut store,
                &started,
                &terminal,
                &finish,
                purpose,
            );
            coordinator.active = Some(Active {
                purpose,
                run: Some(run),
            });
            assert!(coordinator.take_reconciliation().is_none());
            let evidence = coordinator.completed_reconciliation();
            assert!(coordinator.active.as_ref().unwrap().run.is_none());
            assert!(wallet.sync_work_lease.upgrade().is_none());
            assert!(
                coordinator.take_reconciliation().is_none(),
                "dropping a completed run is not bookkeeping"
            );
            coordinator.passive_due = Instant::now()
                + Duration::from_secs(producer::contract_seconds(
                    "passive_backoff_after_run_end_seconds",
                ));
            let before = Instant::now();
            let step = coordinator
                .bookkeep_completion(purpose, progress, evidence, &mut wallet, &store, &finish)
                .unwrap();
            if passive {
                assert!(matches!(step, RetainedSyncStep::Idle));
                assert!(
                    matches!(coordinator.active.as_ref().unwrap().purpose, RunPurpose::Requested(Some(id)) if id == a)
                );
                assert!(
                    coordinator.passive_due
                        >= before
                            + Duration::from_secs(producer::contract_seconds(
                                "passive_backoff_after_run_end_seconds"
                            ))
                );
                assert_eq!(
                    wallet.synchronization_view(a).unwrap().state,
                    SyncState::Running
                );
            } else {
                assert!(
                    matches!(step, RetainedSyncStep::Progress(view) if view.state == SyncState::Completed)
                );
                assert_eq!(
                    wallet.synchronization_view(a).unwrap().state,
                    SyncState::Completed
                );
            }
            assert_eq!(
                wallet.synchronization_view(b).unwrap().state,
                SyncState::Queued
            );
            let (actual_start, selected, original) =
                coordinator.take_reconciliation().unwrap().into_parts();
            assert_eq!(
                actual_start.elapsed_since(&started),
                Some((Duration::ZERO, Duration::ZERO))
            );
            assert_eq!(selected, point(&store));
            assert_eq!(
                original.elapsed_since(&terminal),
                Some((Duration::ZERO, Duration::ZERO))
            );
            assert!(coordinator.take_reconciliation().is_none());
        }
    }
}

#[test]
fn failed_bookkeeping_or_next_turn_cannot_retain_a_genuine_completion() {
    for scenario in ["bookkeeping-failure", "next", "accept"] {
        let (scratch, mut wallet, mut store) = ended(Profile::Mainnet);
        let mut coordinator = controller(&mut wallet, &scratch);
        let (a, _) = super::reconciliation::two_owner_requests(&mut wallet, &store);
        let purpose = RunPurpose::Requested(Some(a));
        let utc = wallet.effect_floor().unwrap();
        let (mut accepted, anchor) = fixtures::monitor(utc);
        let at = fixtures::sample(&mut accepted, anchor, utc, 0, utc);
        let (run, progress) =
            producer::finished_run(&mut wallet, &mut store, &at, &at, &at, purpose);
        coordinator.active = Some(Active {
            purpose,
            run: Some(run),
        });
        let evidence = coordinator.completed_reconciliation();
        coordinator.passive_due = Instant::now()
            + Duration::from_secs(producer::contract_seconds(
                "passive_backoff_after_run_end_seconds",
            ));
        if scenario == "bookkeeping-failure" {
            wallet.lock();
            assert!(
                coordinator
                    .bookkeep_completion(purpose, progress, evidence, &mut wallet, &store, &at)
                    .is_err()
            );
        } else {
            coordinator
                .bookkeep_completion(purpose, progress, evidence, &mut wallet, &store, &at)
                .unwrap();
            // The old receipt is real, but a later controller action consumes
            // its opportunity even when that action fails before acquisition.
            let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
            if scenario == "next" {
                let _ = coordinator.next(&mut wallet, &mut store, &mut clock);
            } else {
                let (peer, server) = producer::terminal_peer(Profile::Mainnet);
                let mut other =
                    SyncRun::new(peer, scratch.path("spool"), SyncLimits::default()).unwrap();
                let Step::Acquire(work) = other.next(&mut store, &mut wallet, &mut clock).unwrap()
                else {
                    unreachable!()
                };
                let completion = work.execute();
                server.join().unwrap();
                assert!(matches!(
                    coordinator.accept(completion, &mut wallet, &mut store, &mut clock),
                    Err(synchronization::Error::InvalidWork)
                ));
            }
        }
        assert!(coordinator.take_reconciliation().is_none(), "{scenario}");
    }
}
