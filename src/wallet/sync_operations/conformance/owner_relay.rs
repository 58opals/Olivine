//! Exact controller-D traces under one explicit accepted historical monitor.
//! No passive_due is rewritten and these are not measured OS30/120s waits.
//! finished_run_for_operation preserves the existing qualified apply_sampled
//! historical-receipt premise: packets/parse are real, the caller-qualified
//! original terminal Sample is >= scoped Start, and OS received_at chronology
//! remains outside this proof.
use super::*;
use crate::{
    authority::{AttemptKind, AttemptPhase, OperationDetail, PaymentDetail, TransportOutcome},
    local_protocol::{Command, OwnerRelayRequest},
    synchronization::{ReconciliationEvidence, conformance::retry as producer},
    wallet::payments::{OwnerRelayOutcome, RelayCandidate, RelayCheckpoint, conformance as pc},
};

const OP: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
fn payment(wallet: &Wallet) -> &PaymentDetail {
    let operation = wallet
        .authority()
        .unwrap()
        .state
        .authority
        .operations
        .iter()
        .find(|o| o.operation_id == OP)
        .unwrap();
    let OperationDetail::Payment(detail) = &operation.detail else {
        panic!("payment")
    };
    detail
}
struct Trace {
    _scratch: Option<fixtures::Scratch>,
    _ready_scratch: Option<pc::Scratch>,
    wallet: Wallet,
    store: ChainStore,
    controller: RetainedSynchronizer,
    clock: ClockMonitor,
    anchor: Instant,
    utc: u64,
    entropy: fixtures::FixtureEntropy,
}
impl Trace {
    fn new(profile: Profile, scenario: &str) -> Self {
        if scenario == "warm2" {
            // Reuse the actual prepare/intent/sign fixture and its one monitor
            // intact. A reopened signed record deliberately has no live marker.
            // Its qualified initial CoreCurrent is only a preparation premise;
            // the requested engine run below establishes the admission view.
            // The accepted timeline reaches 5.9 seconds before bookkeeping.
            // Start this conditional monitor in the past so actual scheduler
            // bookkeeping cannot precede that premise on fast Release builds.
            let start = Instant::now().checked_sub(Duration::from_secs(6)).unwrap();
            let (mut ready, _, _, _, _) = pc::relay_ready_with_start(profile, Some(start));
            let coordinator = RetainedSynchronizer::open(
                &mut ready.wallet,
                "127.0.0.1:1".parse().unwrap(),
                ready.scratch.0.join("spool"),
                SyncLimits::default(),
            )
            .unwrap();
            return Self {
                _scratch: None,
                _ready_scratch: Some(ready.scratch),
                wallet: ready.wallet,
                store: ready.store,
                controller: coordinator,
                clock: ready.clock,
                anchor: ready.instant,
                utc: ready.utc,
                entropy: fixtures::FixtureEntropy::new(),
            };
        }
        let name = if profile == Profile::Mainnet {
            "mainnet"
        } else {
            "chipnet"
        };
        let source = match scenario {
            "warm3" => format!("relay-admission-{name}-ended-local-write-plaintext-v1.json"),
            "reopen2" => format!("retry-{name}-restart-ended2-unknown-plaintext-v1.json"),
            _ => unreachable!(),
        };
        let (scratch, mut wallet, store) =
            super::reconciliation::protected_source(profile, &source, 3);
        let coordinator = controller(&mut wallet, &scratch);
        let floor = wallet.effect_floor().unwrap();
        let utc = floor;
        // Initialize once. Backdated accepted monotonic premises let the real
        // bookkeeping Instant produce D near the intended ordinary boundary;
        // they do not assert that this process waited that wall-clock interval.
        let offset = match scenario {
            "warm3" => 120,
            "reopen2" => 90,
            _ => unreachable!(),
        };
        let anchor = Instant::now()
            .checked_sub(Duration::from_secs(offset))
            .unwrap();
        let clock = ClockMonitor::start_at(floor, Some(Duration::from_secs(utc)), anchor).unwrap();
        Self {
            _scratch: Some(scratch),
            _ready_scratch: None,
            wallet,
            store,
            controller: coordinator,
            clock,
            anchor,
            utc,
            entropy: fixtures::FixtureEntropy::new(),
        }
    }
    fn at(&mut self, ns: u64) -> Sample {
        let utc = self.utc + ns / 1_000_000_000;
        let floor = self.wallet.effect_floor().unwrap();
        self.clock
            .sample_at(
                floor,
                Some(Duration::from_secs(utc)),
                self.anchor + Duration::from_nanos(ns),
            )
            .unwrap_or_else(|error| {
                panic!(
                    "accepted timeline ns={ns}, utc={utc}, floor={floor}, monitor={:?}: {error:?}",
                    self.clock
                )
            })
    }
    fn admit_ordinary(&mut self, candidate: RelayCandidate, now: &Sample, count: u32) {
        let frame = self.wallet.runtime_relay_frame(&candidate).unwrap();
        let ticket = self
            .wallet
            .runtime_relay_admit(
                &candidate,
                &frame.identity(),
                &self.store,
                now,
                &mut self.entropy,
            )
            .unwrap();
        assert_eq!(payment(&self.wallet).ordinary_admissions(), count);
        assert_eq!(
            payment(&self.wallet).attempts.last().unwrap().kind,
            AttemptKind::Ordinary
        );
        self.wallet
            .runtime_relay_checkpoint(
                &ticket,
                RelayCheckpoint::Ended(TransportOutcome::Unknown),
                Some(now),
                &mut self.entropy,
            )
            .unwrap();
        assert_eq!(
            payment(&self.wallet).attempts.last().unwrap().phase,
            AttemptPhase::Ended
        );
    }
    fn bookkept_run(
        &mut self,
        start: u64,
        terminal: u64,
        finish: u64,
        operation: Option<[u8; 16]>,
    ) -> (ReconciliationEvidence, Sample, Instant) {
        let started = self.at(start);
        let terminal = self.at(terminal);
        let finished = self.at(finish);
        let purpose = self
            .controller
            .active
            .as_ref()
            .expect("owning selector selected run")
            .purpose;
        assert!(matches!(purpose, RunPurpose::Passive { .. }));
        let (run, progress) = producer::finished_run_for_operation(
            &mut self.wallet,
            &mut self.store,
            &started,
            &terminal,
            &finished,
            purpose,
            operation,
        );
        self.controller.active.as_mut().unwrap().run = Some(run);
        let evidence = self.controller.completed_reconciliation();
        assert!(self.controller.take_reconciliation().is_none());
        self.controller
            .bookkeep_completion(
                purpose,
                progress,
                evidence,
                &mut self.wallet,
                &self.store,
                &finished,
            )
            .unwrap();
        self.wallet.current_bytes().unwrap();
        self.store.verify_current().unwrap();
        let evidence = self
            .controller
            .take_reconciliation()
            .expect("same successful run after bookkeeping");
        assert!(self.controller.take_reconciliation().is_none());
        let due = self.controller.passive_due;
        (evidence, finished, due)
    }
}

#[test]
fn real_controller_due_after_interposed_owner_keeps_warm_and_reopened_ordinary_anchors() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for scenario in ["warm2", "warm3", "reopen2"] {
            let mut f = Trace::new(profile, scenario);
            let initial = f.at(if scenario == "warm2" {
                4_000_000_000
            } else {
                0
            });
            f.wallet.runtime_relay_wait(Some(&initial)).unwrap();
            let (ordinary_anchor, next_delay, owner_run) = match scenario {
                "warm2" => {
                    // A genuine requested run before ACTUAL first admission.
                    // Passive work correctly refuses an unadmitted payment.
                    let (mut run, progress) = producer::finished_run(
                        &mut f.wallet,
                        &mut f.store,
                        &initial,
                        &initial,
                        &initial,
                        RunPurpose::Requested(None),
                    );
                    assert!(progress.header_complete);
                    assert_eq!(progress.view.availability, ChainAvailability::Current);
                    assert!(run.take_reconciliation().unwrap().relay_target().is_none());
                    drop(run);
                    let candidate = f
                        .wallet
                        .runtime_relay_candidate(&f.store, &initial)
                        .unwrap()
                        .unwrap();
                    let frame = f.wallet.runtime_relay_frame(&candidate).unwrap();
                    let ticket = f
                        .wallet
                        .runtime_relay_admit(
                            &candidate,
                            &frame.identity(),
                            &f.store,
                            &initial,
                            &mut f.entropy,
                        )
                        .unwrap();
                    assert_eq!(payment(&f.wallet).ordinary_admissions(), 1);
                    let ended = f.at(5_000_000_000);
                    f.wallet
                        .runtime_relay_checkpoint(
                            &ticket,
                            RelayCheckpoint::Ended(TransportOutcome::Unknown),
                            Some(&ended),
                            &mut f.entropy,
                        )
                        .unwrap();
                    (4_000_000_000, 30, 5_500_000_000)
                }
                "warm3" => {
                    let at2 = f.at(30_000_000_000);
                    let evidence =
                        producer::completion(&mut f.wallet, &mut f.store, &at2, &at2, &at2);
                    let candidate = f
                        .wallet
                        .runtime_retry_relay_candidate(evidence, &f.store, &at2)
                        .unwrap()
                        .unwrap();
                    f.admit_ordinary(candidate, &at2, 2);
                    (30_000_000_000, 120, 120_000_000_000)
                }
                "reopen2" => {
                    assert_eq!(payment(&f.wallet).ordinary_admissions(), 2);
                    assert_eq!(
                        payment(&f.wallet)
                            .attempts
                            .last()
                            .unwrap()
                            .transport_outcome,
                        TransportOutcome::Unknown
                    );
                    (0, 120, 90_000_000_000)
                }
                _ => unreachable!(),
            };
            let ordinary_due = ordinary_anchor + next_delay * 1_000_000_000;
            f.controller.nudge_owner_relay(OP);
            f.controller.select(&f.wallet, Instant::now()).unwrap();
            assert!(matches!(
                f.controller.active.as_ref().unwrap().purpose,
                RunPurpose::Passive { .. }
            ));
            let selected = f.controller.owner_relay_nudge;
            assert_eq!(selected, Some(OP));
            let (evidence, ready, due) = f.bookkept_run(
                owner_run,
                owner_run + 250_000_000,
                owner_run + 400_000_000,
                selected,
            );
            assert!(evidence.relay_target().is_some());
            assert_eq!(f.controller.take_owner_relay_nudge(), Some(OP));
            assert_eq!(f.controller.take_owner_relay_nudge(), None);
            let candidate = f
                .wallet
                .runtime_owner_relay_candidate(evidence, &f.store, &ready)
                .unwrap()
                .unwrap();
            assert!(candidate.is_owner());
            assert_eq!(candidate.operation_id(), OP);
            let frame = f.wallet.runtime_relay_frame(&candidate).unwrap();
            let consume_ns = ordinary_due - 1;
            let consume_at = f.at(consume_ns);
            let state = &f.wallet.authority().unwrap().state;
            let request = OwnerRelayRequest {
                wallet_id: state.wallet_id,
                request_key: [0xf8; 32],
                operation_id: OP,
                transaction_digest: payment(&f.wallet).signed.as_ref().unwrap().digest,
                expected_policy_revision: state.policy_revision,
                expected_recovery_generation: state.generation,
                expected_account_restriction_revision: state.restriction_revision,
            };
            let mut auth_entropy = fixtures::auth_entropy();
            let owner = fixtures::owner_session(&mut f.wallet, &mut auth_entropy);
            let before_count = payment(&f.wallet).ordinary_admissions();
            let OwnerRelayOutcome::Admitted { ticket, .. } = f
                .wallet
                .runtime_owner_relay(
                    &owner,
                    &Command::AuthorizePaymentRelay(request),
                    Some((&candidate, &frame.identity())),
                    Some(&f.store),
                    Some(&consume_at),
                    &mut f.entropy,
                )
                .unwrap()
            else {
                panic!("owner consumed prepared factual scope")
            };
            f.wallet
                .runtime_relay_checkpoint(
                    &ticket,
                    RelayCheckpoint::Ended(TransportOutcome::Unknown),
                    Some(&consume_at),
                    &mut f.entropy,
                )
                .unwrap();
            assert_eq!(payment(&f.wallet).ordinary_admissions(), before_count);
            assert_eq!(payment(&f.wallet).owner_admissions(), 1);
            let due_ns = u64::try_from(due.duration_since(f.anchor).as_nanos()).unwrap();
            assert!(
                due_ns >= ordinary_due,
                "actual computed D must follow ordinary boundary: {scenario}"
            );
            assert!(
                due_ns < consume_ns + next_delay * 1_000_000_000,
                "D must be before a wrongly reset owner anchor: {scenario}"
            );
            let stored_due = payment(&f.wallet)
                .next_ordinary_relay_at_utc()
                .unwrap()
                .unwrap();
            assert!(f.utc + due_ns / 1_000_000_000 >= stored_due);
            assert!(f.controller.active.is_none());
            f.controller
                .select(&f.wallet, due.checked_sub(Duration::from_nanos(1)).unwrap())
                .unwrap();
            assert!(
                f.controller.active.is_none(),
                "the real selector remains not-due at D-1ns"
            );
            f.controller.select(&f.wallet, due).unwrap();
            assert!(matches!(
                f.controller.active.as_ref().unwrap().purpose,
                RunPurpose::Passive { .. }
            ));
            let (evidence, eligible, _) = f.bookkept_run(due_ns, due_ns, due_ns, None);
            let candidate = f
                .wallet
                .runtime_retry_relay_candidate(evidence, &f.store, &eligible)
                .unwrap()
                .expect(
                    "genuine due-time completion permits ordinary successor before owner delay",
                );
            f.admit_ordinary(candidate, &eligible, before_count + 1);
            assert_eq!(payment(&f.wallet).owner_admissions(), 1);
            assert_eq!(
                payment(&f.wallet).attempts.last().unwrap().number as usize,
                payment(&f.wallet).attempts.len()
            );
            assert_eq!(f.controller.owner_relay_nudge, None);
        }
    }
}
