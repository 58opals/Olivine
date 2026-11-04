//! Retry owner checks under exposed selected-chain and accepted-clock premises.
//! Positive opportunities traverse actual producer Start/packet/finish/extraction;
//! these tests do not assert present OS timing, peer acceptance or real funds.
use super::*;
use crate::authority::{AttemptPhase, TransportOutcome};
use crate::wallet::payments::{AdmissionTicket, RelayCandidate, RelayCheckpoint, RelayWriteStage};
mod owner;

fn opened(profile: Profile, filename: &str, sequence: u64) -> Fixture {
    let (scratch, store) = directory(profile, false);
    let plain = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(filename),
    )
    .unwrap();
    let root = json::parse(&plain, Limits::SNAPSHOT).unwrap();
    let Value::Number(schema) = field(&root, "schema_version") else {
        panic!("schema");
    };
    let header = Header {
        profile,
        wallet_id: std::array::from_fn(|i| 16 + i as u8),
        recovery_generation: std::array::from_fn(|i| 48 + i as u8),
        salt: std::array::from_fn(|i| i as u8),
        nonce: [0xf7; 24],
        sequence,
        kind: Kind::Snapshot,
        plaintext_schema: schema.parse().unwrap(),
    };
    let mut encoded = header.encode(plain.len()).unwrap().to_vec();
    encoded.extend(
        crate::chacha20poly1305::seal(&key(&header), &header.nonce, &encoded, &plain).unwrap(),
    );
    file(&scratch.0.join("w/wallet.oliv"), &encoded);
    let mut wallet = Wallet::open(&scratch.0.join("w"), profile).unwrap();
    wallet
        .unlock_with(PASS, &mut FixedEntropy::new(), ordinary_publish)
        .unwrap();
    let utc = wallet.effect_floor().unwrap();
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
fn fresh_entropy(f: &Fixture) -> FixedEntropy {
    let mut entropy = FixedEntropy::new();
    // Separate protected calls still need distinct fixture nonces.
    entropy.nonce = if disk(&f.scratch, f.profile).0.nonce == [0xc0; 24] {
        0xc1
    } else {
        0xc0
    };
    entropy
}
fn checkpoint(
    f: &mut Fixture,
    ticket: &AdmissionTicket,
    checkpoint: RelayCheckpoint,
    now: Option<&Sample>,
) {
    let mut entropy = fresh_entropy(f);
    f.wallet
        .checkpoint_relay_with(ticket, checkpoint, now, &mut entropy, ordinary_publish)
        .unwrap();
}
fn held(profile: Profile, count: u32) -> Fixture {
    opened(
        profile,
        &format!(
            "relay-admission-{}-{}-plaintext-v1.json",
            name(profile),
            if count == 1 {
                "ended-local-write"
            } else {
                "passive2-ended"
            }
        ),
        80,
    )
}
fn anchor(f: &mut Fixture) -> Sample {
    let now = f.sample(0);
    f.wallet.runtime_relay_wait(Some(&now)).unwrap();
    now
}
fn completion(
    f: &mut Fixture,
    started: &Sample,
    terminal: &Sample,
    finish: &Sample,
) -> crate::synchronization::ReconciliationEvidence {
    crate::synchronization::conformance::retry::completion(
        &mut f.wallet,
        &mut f.store,
        started,
        terminal,
        finish,
    )
}
fn opportunity(f: &mut Fixture, now: &Sample) -> Option<RelayCandidate> {
    let evidence = completion(f, now, now, now);
    f.wallet
        .runtime_retry_relay_candidate(evidence, &f.store, now)
        .unwrap()
}
fn admit(
    f: &mut Fixture,
    candidate: &RelayCandidate,
    now: &Sample,
    id: u8,
    publish: Publisher,
) -> Result<AdmissionTicket> {
    let frame = f.wallet.prepare_relay_frame(candidate)?;
    let mut entropy = fresh_entropy(f);
    entropy.ids = VecDeque::from([[id; 16]]);
    f.wallet.admit_first_relay_with(
        candidate,
        &frame.identity(),
        &f.store,
        now,
        &mut entropy,
        publish,
    )
}
fn literal_retry(f: &Fixture, suffix: &str) {
    let expected = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "tests/fixtures/retry-{}-{suffix}-plaintext-v1.json",
        name(f.profile)
    )))
    .unwrap();
    // Frozen logical sequence labels are header-only, not a claim about the
    // number of publications in this actual producer/process lifecycle.
    assert_eq!(disk(&f.scratch, f.profile).1, expected);
}

#[test]
fn policy_roundtrip_invalidates_admitted_first_byte_and_handed_off_continuation_tickets() {
    use crate::authority::Policy;
    for stage in [RelayWriteStage::FirstByte, RelayWriteStage::Continuation] {
        let (mut f, _, mut entropy, candidate, frame) = super::relay::ready(Profile::Mainnet);
        let now = f.sample(5_000_000_000);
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
        f.wallet
            .check_relay_handoff_at(
                &ticket,
                &frame.identity(),
                f.store.chain(),
                &now,
                RelayWriteStage::FirstByte,
            )
            .unwrap();
        if stage == RelayWriteStage::Continuation {
            // This is a real protected phase checkpoint under the conditional
            // accepted clock, not measured partial socket egress.
            checkpoint(&mut f, &ticket, RelayCheckpoint::HandedOff, Some(&now));
        }
        f.wallet
            .check_relay_handoff_at(&ticket, &frame.identity(), f.store.chain(), &now, stage)
            .unwrap();
        let original = payment(&f.wallet).clone();
        let material = f.wallet.authority().unwrap().state.restriction_revision;
        let context = f.wallet.capture_runtime_context().unwrap();
        let owner = owner(&mut f.wallet);
        assert_eq!(
            f.wallet
                .sync_view_sampled(&f.store, &now)
                .unwrap()
                .availability,
            Availability::Current
        );
        for (key, expected, policy) in
            [(1, 1, Policy::ApprovalRequired), (3, 2, Policy::Autonomous)]
        {
            let mut entropy = fresh_entropy(&f);
            assert_eq!(
                f.wallet
                    .policy_command_with(
                        &owner,
                        &super::policy::command(f.profile, key, expected, policy),
                        Some(&now),
                        &mut entropy,
                        ordinary_publish,
                    )
                    .unwrap()
                    .resulting_revision,
                expected + 1
            );
            // Authentication context and the still-fresh accepted sample
            // remain valid; exact policy revision invalidates this ticket.
            let current_context = f.wallet.capture_runtime_context().unwrap();
            f.wallet.validate_runtime_context(&context).unwrap();
            f.wallet.validate_runtime_context(&current_context).unwrap();
            assert_eq!(
                f.wallet
                    .sync_view_sampled(&f.store, &now)
                    .unwrap()
                    .availability,
                Availability::Current
            );
            assert!(matches!(
                f.wallet.check_relay_handoff_at(
                    &ticket,
                    &frame.identity(),
                    f.store.chain(),
                    &now,
                    stage,
                ),
                Err(Error::StaleState)
            ));
            assert_eq!(payment(&f.wallet), &original);
            assert_eq!(
                f.wallet.authority().unwrap().state.restriction_revision,
                material
            );
        }
        assert_eq!(payment(&f.wallet).ordinary_admissions(), 1);
        assert_eq!(payment(&f.wallet).attempts[0].authority.policy_revision, 1);
        assert!(payment(&f.wallet).liability_held());
    }
}

#[test]
fn policy_roundtrip_invalidates_old_opportunity_and_new_completion_captures_three() {
    use crate::authority::Policy;
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = held(profile, 1);
        anchor(&mut f);
        let before_due = f.sample(30_000_000_000 - 1);
        assert!(opportunity(&mut f, &before_due).is_none());
        let due = f.sample(30_000_000_000);
        let old = opportunity(&mut f, &due).expect("genuine due completion");
        assert!(f.wallet.relay_candidate_is_current(&old));
        let original = payment(&f.wallet).clone();
        let material = f.wallet.authority().unwrap().state.restriction_revision;
        let context = f.wallet.capture_runtime_context().unwrap();
        let owner = owner(&mut f.wallet);
        let mut entropy = fresh_entropy(&f);
        f.wallet
            .policy_command_with(
                &owner,
                &super::policy::command(profile, 1, 1, Policy::ApprovalRequired),
                Some(&due),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert!(!f.wallet.relay_candidate_is_current(&old));
        assert!(opportunity(&mut f, &due).is_none());
        let mut entropy = fresh_entropy(&f);
        f.wallet
            .policy_command_with(
                &owner,
                &super::policy::command(profile, 3, 2, Policy::Autonomous),
                Some(&due),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert!(f.wallet.validate_runtime_context(&context).is_ok());
        assert_eq!(
            f.wallet.authority().unwrap().state.restriction_revision,
            material
        );
        assert_eq!(payment(&f.wallet), &original);
        assert!(!f.wallet.relay_candidate_is_current(&old));
        assert!(matches!(
            f.wallet.prepare_relay_frame(&old),
            Err(Error::StaleState)
        ));
        // Returning to autonomous does not resurrect the old completion. A
        // separate consuming completion is required; its original wait is due.
        let current = opportunity(&mut f, &due).expect("existing 30-second anchor retained");
        let frame = f.wallet.prepare_relay_frame(&current).unwrap();
        let ticket = admit(&mut f, &current, &due, 0xd2, ordinary_publish).unwrap();
        f.wallet
            .check_relay_handoff_at(
                &ticket,
                &frame.identity(),
                f.store.chain(),
                &due,
                RelayWriteStage::FirstByte,
            )
            .unwrap();
        let after = payment(&f.wallet);
        assert_eq!(after.policy_revision, 1);
        assert_eq!(after.preview, original.preview);
        assert_eq!(after.preview_digest, original.preview_digest);
        assert_eq!(after.signed, original.signed);
        assert_eq!(after.attempts[..1], original.attempts);
        assert_eq!(after.attempts[1].authority.policy_revision, 3);
        assert_eq!(after.ordinary_admissions(), 2);
        assert!(after.liability_held());
        checkpoint(
            &mut f,
            &ticket,
            RelayCheckpoint::Ended(TransportOutcome::NoHandoffProven),
            Some(&due),
        );
        let before = f.sample(150_000_000_000 - 1);
        assert!(
            opportunity(&mut f, &before).is_none(),
            "second admission still requires the full120-second delay"
        );
        let final_due = f.sample(150_000_000_000);
        let third = opportunity(&mut f, &final_due).unwrap();
        let third_ticket = admit(&mut f, &third, &final_due, 0xd3, ordinary_publish).unwrap();
        checkpoint(
            &mut f,
            &third_ticket,
            RelayCheckpoint::Ended(TransportOutcome::NoHandoffProven),
            Some(&final_due),
        );
        let later = f.sample(300_000_000_000);
        assert!(opportunity(&mut f, &later).is_none());
        assert_eq!(payment(&f.wallet).ordinary_admissions(), 3);
        assert_eq!(payment(&f.wallet).attempts[2].authority.policy_revision, 3);
        assert_eq!(payment(&f.wallet).attempts[0].authority.policy_revision, 1);
    }
}

#[test]
fn retry_actual_completion_admits_after_original_lifetime_and_restarts_without_refund() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = held(profile, 1);
        anchor(&mut f);
        let original = payment(&f.wallet).clone();
        let origin = f
            .wallet
            .authority()
            .unwrap()
            .state
            .authority
            .operations
            .iter()
            .find(|op| op.operation_id == OP)
            .unwrap()
            .clone();
        let target = original.preparation_created_at_utc + 301;
        let now = f.sample((target - f.utc) * 1_000_000_000);
        let candidate = opportunity(&mut f, &now).expect("actual due successful completion");
        let frame = f.wallet.prepare_relay_frame(&candidate).unwrap();
        let ticket = admit(&mut f, &candidate, &now, 0xd2, ordinary_publish).unwrap();
        literal_retry(&f, "after-lifetime-admitted2");
        f.wallet
            .check_relay_handoff_at(
                &ticket,
                &frame.identity(),
                f.store.chain(),
                &now,
                RelayWriteStage::FirstByte,
            )
            .unwrap();
        assert_eq!(payment(&f.wallet).attempts[..1], original.attempts);
        assert_eq!(payment(&f.wallet).signed, original.signed);
        assert_eq!(payment(&f.wallet).preview, original.preview);
        assert!(f.wallet.authority().unwrap().live_preparation.is_none());
        assert_eq!(
            f.wallet
                .authority()
                .unwrap()
                .state
                .authority
                .operations
                .iter()
                .find(|op| op.operation_id == OP)
                .unwrap()
                .origin_credential_generation,
            origin.origin_credential_generation
        );
        let mut reopen_entropy = fresh_entropy(&f);
        drop(f.wallet);
        f.wallet = Wallet::open(&f.scratch.0.join("w"), profile).unwrap();
        f.wallet
            .unlock_with(PASS, &mut reopen_entropy, ordinary_publish)
            .unwrap();
        literal_retry(&f, "restart-ended2-unknown");
        assert!(f.wallet.authority().unwrap().relay_wait.is_none());
        let new_anchor = f.sample((target + 1 - f.utc) * 1_000_000_000);
        f.wallet.runtime_relay_wait(Some(&new_anchor)).unwrap();
        let before = f.sample((target + 121 - f.utc) * 1_000_000_000 - 1);
        assert!(
            opportunity(&mut f, &before).is_none(),
            "new full120s wait is mandatory"
        );
        let now = f.sample((target + 121 - f.utc) * 1_000_000_000);
        let candidate = opportunity(&mut f, &now).unwrap();
        let frame = f.wallet.prepare_relay_frame(&candidate).unwrap();
        let ticket = admit(&mut f, &candidate, &now, 0xd3, ordinary_publish).unwrap();
        literal_retry(&f, "restart-requalified-admitted3");
        f.wallet
            .check_relay_handoff_at(
                &ticket,
                &frame.identity(),
                f.store.chain(),
                &now,
                RelayWriteStage::FirstByte,
            )
            .unwrap();
        checkpoint(
            &mut f,
            &ticket,
            RelayCheckpoint::Ended(TransportOutcome::Unknown),
            None,
        );
        literal_retry(&f, "restart-ended3-unknown");
        let later = f.sample((target + 300 - f.utc) * 1_000_000_000);
        assert!(opportunity(&mut f, &later).is_none());
        assert_eq!(payment(&f.wallet).ordinary_admissions(), 3);
        assert_eq!(
            payment(&f.wallet).blocker,
            Some(BlockerCode::RelayBudgetExhausted)
        );
        assert!(payment(&f.wallet).liability_held());
    }
}

#[test]
fn retry_captures_current_generation_without_rewriting_immutable_origin() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = opened(
            profile,
            &format!(
                "relay-passive-{}-higher-generation-plaintext-v1.json",
                name(profile)
            ),
            90,
        );
        anchor(&mut f);
        let before = payment(&f.wallet).clone();
        let now = f.sample((before.preparation_created_at_utc + 301 - f.utc) * 1_000_000_000);
        let candidate = opportunity(&mut f, &now).unwrap();
        let frame = f.wallet.prepare_relay_frame(&candidate).unwrap();
        let ticket = admit(&mut f, &candidate, &now, 0xe3, ordinary_publish).unwrap();
        literal_retry(&f, "current-generation-admitted3");
        assert_eq!(
            payment(&f.wallet)
                .attempts
                .last()
                .unwrap()
                .authority
                .credential_generation,
            3
        );
        assert_eq!(payment(&f.wallet).attempts[..2], before.attempts);
        f.wallet
            .check_relay_handoff_at(
                &ticket,
                &frame.identity(),
                f.store.chain(),
                &now,
                RelayWriteStage::FirstByte,
            )
            .unwrap();
    }
}

#[test]
fn retry_wait_requires_both_clocks_at_due_run_start_and_recovers_only_full_healthy_wait() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for count in [1, 2] {
            let delay = if count == 1 { 30 } else { 120 };
            for (boundary, mono, expected) in [
                ("mono-before", delay * 1_000_000_000 - 1, false),
                ("UTC-before", delay * 1_000_000_000, false),
                ("exact", delay * 1_000_000_000, true),
            ] {
                let mut f = held(profile, count);
                anchor(&mut f);
                let stored_minimum = payment(&f.wallet)
                    .next_ordinary_relay_at_utc()
                    .unwrap()
                    .unwrap();
                let wall = if boundary == "UTC-before" {
                    stored_minimum - f.utc - 1
                } else {
                    delay
                };
                let now = f
                    .clock
                    .sample_at(
                        f.wallet.effect_floor().unwrap(),
                        Some(Duration::from_secs(f.utc + wall)),
                        f.instant + Duration::from_nanos(mono),
                    )
                    .unwrap();
                let answer = opportunity(&mut f, &now);
                assert_eq!(
                    answer.is_some(),
                    expected,
                    "{} count{count} wall{wall} mono{mono}",
                    name(profile)
                );
            }
            let mut f = held(profile, count);
            anchor(&mut f);
            let at = delay * 1_000_000_000;
            let started = f.sample(at - 1);
            let due = f.sample(at);
            let before = payment(&f.wallet).clone();
            // Finishing at the boundary cannot qualify a run begun before it.
            let evidence = completion(&mut f, &started, &due, &due);
            assert!(
                f.wallet
                    .runtime_retry_relay_candidate(evidence, &f.store, &due)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(payment(&f.wallet), &before);
            let started_at_due = f.sample(at);
            let evidence = completion(&mut f, &started_at_due, &started_at_due, &started_at_due);
            assert!(
                f.wallet
                    .runtime_retry_relay_candidate(evidence, &f.store, &started_at_due)
                    .unwrap()
                    .is_some()
            );
            assert_eq!(payment(&f.wallet), &before);

            let mut f = held(profile, count);
            anchor(&mut f);
            let at = delay * 1_000_000_000;
            let now = f.sample(at);
            f.wallet.runtime_relay_wait(None).unwrap();
            assert!(opportunity(&mut f, &now).is_none());
            // A replacement monitor cannot supply elapsed time from the lost
            // anchor; only its own accepted full delay can qualify.
            f.clock = ClockMonitor::start_at(
                now.utc(),
                Some(Duration::from_secs(now.utc())),
                f.instant + Duration::from_nanos(at),
            )
            .unwrap();
            let now = f.sample(at);
            assert!(opportunity(&mut f, &now).is_none());
            let later = f.sample(at * 2);
            assert!(opportunity(&mut f, &later).is_some());
        }
    }
}

#[test]
fn retry_anchor_is_actual_admission_and_new_admission_prevents_sleep_burst() {
    let (mut f, _, mut entropy, candidate, frame) = super::relay::ready(Profile::Mainnet);
    let first = f.sample(29_000_000_000);
    let ticket = f
        .wallet
        .admit_first_relay_with(
            &candidate,
            &frame.identity(),
            &f.store,
            &first,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    // Polling while admitted/handedOff must preserve the actual admission anchor.
    let poll = f.sample(31_000_000_000);
    f.wallet.runtime_relay_wait(Some(&poll)).unwrap();
    f.wallet
        .checkpoint_relay_with(
            &ticket,
            RelayCheckpoint::HandedOff,
            Some(&poll),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    f.wallet.runtime_relay_wait(Some(&poll)).unwrap();
    f.wallet
        .checkpoint_relay_with(
            &ticket,
            RelayCheckpoint::Ended(TransportOutcome::LocalWriteComplete),
            Some(&poll),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    assert!(
        opportunity(&mut f, &poll).is_none(),
        "preparation +30 is only admission +2"
    );
    let later = f.sample(1_000_000_000_000);
    let candidate = opportunity(&mut f, &later).unwrap();
    let ticket = admit(&mut f, &candidate, &later, 0xd2, ordinary_publish).unwrap();
    f.wallet
        .checkpoint_relay_with(
            &ticket,
            RelayCheckpoint::Ended(TransportOutcome::Unknown),
            None,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    assert!(
        opportunity(&mut f, &later).is_none(),
        "long prior sleep never admits3 immediately"
    );
    let before = f.sample(1_119_999_999_999);
    assert!(opportunity(&mut f, &before).is_none());
    let due = f.sample(1_120_000_000_000);
    assert!(opportunity(&mut f, &due).is_some());
}

#[test]
fn retry_original_receipt_and_intervening_context_guard_every_handoff() {
    for scenario in [
        "age60",
        "age60+1ns",
        "new-proof-same-second",
        "watch",
        "authority",
    ] {
        let mut f = held(Profile::Mainnet, 1);
        anchor(&mut f);
        let now = f.sample(30_000_000_000);
        let candidate = opportunity(&mut f, &now).unwrap();
        let frame = f.wallet.prepare_relay_frame(&candidate).unwrap();
        let ticket = admit(&mut f, &candidate, &now, 0xd2, ordinary_publish).unwrap();
        let check = match scenario {
            "age60" => f.sample(90_000_000_000),
            "age60+1ns" => f.sample(90_000_000_001),
            "new-proof-same-second" => {
                let next = f.sample(30_000_000_001);
                // Actual synchronization clears and replaces the active Proof,
                // even when selected tip and persisted observation UTC match.
                let _ = completion(&mut f, &next, &next, &next);
                next
            }
            "watch" => {
                f.wallet
                    .unlocked
                    .as_mut()
                    .unwrap()
                    .watch_cache
                    .as_mut()
                    .unwrap()
                    .watches[0]
                    .script[0] ^= 1;
                now.clone()
            }
            _ => {
                f.wallet
                    .unlocked
                    .as_mut()
                    .unwrap()
                    .state
                    .authority
                    .integrations[0]
                    .credential_generation += 1;
                now.clone()
            }
        };
        assert_eq!(
            f.wallet
                .check_relay_handoff_at(
                    &ticket,
                    &frame.identity(),
                    f.store.chain(),
                    &check,
                    RelayWriteStage::FirstByte
                )
                .is_ok(),
            scenario == "age60",
            "{scenario}"
        );
        assert_eq!(payment(&f.wallet).ordinary_admissions(), 2);
        assert!(payment(&f.wallet).liability_held());
    }
}

#[test]
fn retry_publication_faults_and_preparation_failures_keep_the_actual_held_side() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for count in [1, 2] {
            for ambiguous in [false, true] {
                let mut f = held(profile, count);
                anchor(&mut f);
                let now = f.sample(if count == 1 { 30 } else { 120 } * 1_000_000_000);
                let candidate = opportunity(&mut f, &now).unwrap();
                let before_bytes = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
                let before_payment = payment(&f.wallet).clone();
                f.wallet
                    .fail_relay_preparation_with(
                        &candidate,
                        PublicErrorCode::NetworkUnavailable,
                        Some(&now),
                        &mut FixedEntropy::new(),
                        ordinary_publish,
                    )
                    .unwrap();
                assert_eq!(
                    fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
                    before_bytes
                );
                // The owner drops this consumed opportunity after preparation
                // failure. A later connection needs a new actual successful run.
                drop(candidate);
                let now = f.sample(if count == 1 { 30 } else { 120 } * 1_000_000_000 + 1);
                let candidate = opportunity(&mut f, &now).unwrap();
                let before_bytes = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
                let result = admit(
                    &mut f,
                    &candidate,
                    &now,
                    0xd0 + count as u8,
                    if ambiguous { after } else { before },
                );
                if ambiguous {
                    assert!(matches!(result, Err(Error::DurabilityUncertain(_))));
                    assert!(f.wallet.is_locked());
                    let mut reopen_entropy = fresh_entropy(&f);
                    drop(f.wallet);
                    f.wallet = Wallet::open(&f.scratch.0.join("w"), profile).unwrap();
                    f.wallet
                        .unlock_with(PASS, &mut reopen_entropy, ordinary_publish)
                        .unwrap();
                    assert_eq!(payment(&f.wallet).ordinary_admissions(), count + 1);
                    assert_eq!(
                        payment(&f.wallet).attempts[..count as usize],
                        before_payment.attempts
                    );
                    assert_eq!(
                        payment(&f.wallet).attempts.last().unwrap().phase,
                        AttemptPhase::Ended
                    );
                    assert_eq!(
                        payment(&f.wallet)
                            .attempts
                            .last()
                            .unwrap()
                            .transport_outcome,
                        TransportOutcome::Unknown
                    );
                    assert!(f.wallet.authority().unwrap().relay_wait.is_none());
                } else {
                    assert!(matches!(result, Err(Error::Storage(_))));
                    assert_eq!(
                        fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
                        before_bytes
                    );
                    assert_eq!(payment(&f.wallet), &before_payment);
                }
                assert!(payment(&f.wallet).liability_held());
                assert_eq!(payment(&f.wallet).closure_reason, None);
            }
        }
    }
}

#[test]
fn retry_capacity_refusal_at_actual_protected_admission_preserves_accepted_ended_hold() {
    for count in [1, 2] {
        let mut f = opened(
            Profile::Mainnet,
            &format!(
                "relay-admission-mainnet-{}-plaintext-v1.json",
                if count == 1 {
                    "ended-local-write"
                } else {
                    "passive2-ended"
                }
            ),
            u64::MAX - 7,
        );
        anchor(&mut f);
        let now = f.sample(if count == 1 { 30 } else { 120 } * 1_000_000_000);
        let candidate = opportunity(&mut f, &now).unwrap();
        assert_eq!(f.wallet.info().unwrap().sequence, u64::MAX - 5);
        let session = agent(&mut f.wallet, &f.store, &now);
        f.wallet
            .submit_intent_with(
                &session,
                OperationRequest {
                    request_key: [0x75; 32],
                    ..submit(f.profile)
                },
                &f.store,
                &now,
                &mut FixedEntropy::new(),
                ordinary_publish,
            )
            .unwrap();
        assert_eq!(f.wallet.info().unwrap().sequence, u64::MAX - 4);
        let bytes = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let state = payment(&f.wallet).clone();
        assert!(matches!(
            admit(
                &mut f,
                &candidate,
                &now,
                0xd0 + count as u8,
                ordinary_publish
            ),
            Err(Error::ResourceUnavailable)
        ));
        assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), bytes);
        assert_eq!(payment(&f.wallet), &state);
        assert_eq!(payment(&f.wallet).ordinary_admissions(), count);
        assert!(payment(&f.wallet).liability_held());
    }
}

#[test]
fn retry_fractional_utc_uses_stored_integer_minimum_and_full_monotonic_delay() {
    // Independent timing rows define persisted UTC seconds and a nanosecond
    // monotonic boundary. Accepted subsecond wall lag within ClockMonitor's
    // drift budget must not silently add another full-duration UTC condition.
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (mut f, _, mut entropy, candidate, frame) = super::relay::ready(profile);
        let admitted = f.sample(5_900_000_000);
        let ticket = f
            .wallet
            .admit_first_relay_with(
                &candidate,
                &frame.identity(),
                &f.store,
                &admitted,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        f.wallet
            .checkpoint_relay_with(
                &ticket,
                RelayCheckpoint::Ended(TransportOutcome::Unknown),
                Some(&admitted),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let now = f
            .clock
            .sample_at(
                f.wallet.effect_floor().unwrap(),
                Some(Duration::from_secs(f.utc) + Duration::from_nanos(35_100_000_000)),
                f.instant + Duration::from_nanos(35_900_000_000),
            )
            .unwrap();
        assert_eq!(now.utc(), admitted.utc() + 30);
        assert_eq!(
            now.elapsed_since(&admitted),
            Some((Duration::from_millis(29_200), Duration::from_secs(30)))
        );
        assert!(opportunity(&mut f, &now).is_some());
    }
}

#[test]
fn retry_owner_credential_changes_invalidate_prepared_opportunity_without_a_clock() {
    for rotate in [false, true] {
        let mut f = held(Profile::Mainnet, 1);
        anchor(&mut f);
        let now = f.sample(30_000_000_000);
        let candidate = opportunity(&mut f, &now).unwrap();
        let before = payment(&f.wallet).clone();
        let material = f.wallet.authority().unwrap().state.restriction_revision;
        let owner = owner(&mut f.wallet);
        let mut entropy = fresh_entropy(&f);
        if rotate {
            f.wallet
                .rotate_integration_with(
                    &owner,
                    Rotation {
                        wallet_id: submit(f.profile).wallet_id,
                        request_key: [0x69; 32],
                        integration_id: [0x11; 16],
                        expected_credential_generation: 2,
                    },
                    Some(&now),
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
        } else {
            f.wallet
                .revoke_integration_with(
                    &owner,
                    Revocation {
                        wallet_id: submit(f.profile).wallet_id,
                        request_key: [0x68; 32],
                        integration_id: [0x11; 16],
                    },
                    Some(&now),
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
        }
        // Held rows do not use active-preparation invalidation/material bumps.
        // The pure slot lifecycle must nevertheless see the changed authority.
        assert_eq!(
            f.wallet.authority().unwrap().state.restriction_revision,
            material
        );
        assert!(
            f.wallet
                .authority()
                .unwrap()
                .proof
                .as_ref()
                .unwrap()
                .matches_sample(&now)
        );
        assert!(!f.wallet.runtime_relay_candidate_current(&candidate));
        assert_eq!(payment(&f.wallet), &before);
        let next = f.sample(30_000_000_001);
        assert_eq!(
            opportunity(&mut f, &next).is_some(),
            rotate,
            "only intact current generation rotation can qualify anew"
        );
    }
}

#[test]
fn retry_unresolved_own_transaction_row_blocks_actual_completion_without_releasing_hold() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = held(profile, 1);
        anchor(&mut f);
        let before = payment(&f.wallet).clone();
        let mut conditional = f.wallet.authority().unwrap().state.clone();
        conditional
            .scan
            .transaction_history
            .push(TransactionRecord {
                txid: before.signed.as_ref().unwrap().txid,
                chain_point: conditional.scan.selected_tip,
                incoming_sat: 0,
                outgoing_sat: 0,
                fee_sat: None,
            });
        conditional.scan.transaction_history.sort_by(|a, b| {
            b.chain_point
                .height
                .cmp(&a.chain_point.height)
                .then(a.txid.cmp(&b.txid))
        });
        // This exposed zero-net contradictory row preserves the complete normal
        // accounting graph and exact live inputs; it cannot establish payment
        // confirmation, nor may it be interpreted as absence for a retry.
        State::decode(
            &conditional.encode().unwrap(),
            &f.wallet.authority().unwrap().header,
        )
        .unwrap();
        let mut entropy = fresh_entropy(&f);
        f.wallet
            .commit_payment_candidate(conditional, None, &mut entropy, ordinary_publish)
            .unwrap();
        let now = f.sample(30_000_000_000);
        let evidence = completion(&mut f, &now, &now, &now);
        assert_eq!(
            f.wallet
                .sync_view_sampled(&f.store, &now)
                .unwrap()
                .availability,
            Availability::Current
        );
        assert!(payment(&f.wallet).resolution_history.is_empty());
        assert!(
            f.wallet
                .runtime_retry_relay_candidate(evidence, &f.store, &now)
                .unwrap()
                .is_none()
        );
        assert_eq!(payment(&f.wallet), &before);
        assert!(payment(&f.wallet).liability_held());
    }
}

#[test]
fn retry_wait_loss_permanently_invalidates_older_opportunity_even_after_new_delay() {
    let mut f = held(Profile::Mainnet, 1);
    anchor(&mut f);
    let now = f.sample(30_000_000_000);
    let candidate = opportunity(&mut f, &now).unwrap();
    let frame = f.wallet.prepare_relay_frame(&candidate).unwrap();
    f.wallet.runtime_relay_wait(None).unwrap();
    let new_anchor = f.sample(31_000_000_000);
    f.wallet.runtime_relay_wait(Some(&new_anchor)).unwrap();
    let later = f.sample(61_000_000_000);
    assert!(
        f.wallet
            .scan_view_at(f.store.chain(), Some(&later), Some(OP))
            .unwrap()
            .spend_ready,
        "old receipt remains fresh, so stale opportunity refusal must be anchor binding"
    );
    assert!(!f.wallet.runtime_relay_candidate_current(&candidate));
    let before = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    let mut entropy = fresh_entropy(&f);
    assert!(matches!(
        f.wallet.admit_first_relay_with(
            &candidate,
            &frame.identity(),
            &f.store,
            &later,
            &mut entropy,
            ordinary_publish
        ),
        Err(Error::StaleState)
    ));
    assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), before);
    assert_eq!(payment(&f.wallet).ordinary_admissions(), 1);
    assert!(payment(&f.wallet).liability_held());
    assert!(
        opportunity(&mut f, &later).is_some(),
        "a new actual due run can qualify anew"
    );
}

#[test]
fn retry_positive_confirmation_and_fresh_reopened_view_never_restore_ordinary_eligibility() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = opened(
            profile,
            &format!(
                "confirmation-{}-inclusion-held-plaintext-v1.json",
                name(profile)
            ),
            80,
        );
        anchor(&mut f);
        let original = payment(&f.wallet).clone();
        let due = f.sample(30_000_000_000);
        let evidence = completion(&mut f, &due, &due, &due);
        let confirmed = payment(&f.wallet).clone();
        let expected_bytes = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "tests/fixtures/confirmation-{}-confirmed-plaintext-v1.json",
            name(profile)
        )))
        .unwrap();
        let expected =
            State::decode(&expected_bytes, &f.wallet.authority().unwrap().header).unwrap();
        let OperationDetail::Payment(expected_payment) = &expected
            .authority
            .operations
            .iter()
            .find(|operation| operation.operation_id == OP)
            .unwrap()
            .detail
        else {
            unreachable!()
        };
        let mut expected_resolution = expected_payment.resolution_history[0].clone();
        // The existing sealed positive row is unchanged except its explicit
        // accepted observation time in this due-time producer lifecycle.
        expected_resolution.observed_at_utc = due.utc();
        assert_eq!(confirmed.state, PaymentState::Confirmed);
        assert_eq!(confirmed.resolution_history, vec![expected_resolution]);
        assert_eq!(confirmed.signed, original.signed);
        assert_eq!(confirmed.attempts, original.attempts);
        assert!(
            f.wallet
                .runtime_retry_relay_candidate(evidence, &f.store, &due)
                .unwrap()
                .is_none()
        );
        assert_eq!(payment(&f.wallet), &confirmed);

        // This is a conditional accounting projection, not a mined fork or
        // direct scan-undo claim: reuse the sealed rollback ledger/undo through
        // the authentic penultimate header, changing only its selected point to
        // that retained prefix. The existing C1/C2 tests own rollback provenance.
        let path = f.store.chain().selected_path();
        let headers: Vec<_> = path[1..path.len() - 1]
            .iter()
            .map(|hash| *f.store.chain().header(hash).unwrap())
            .collect();
        let mut prefix = ChainStore::create(
            &f.scratch.0.join("headers-prefix"),
            profile,
            f.store.chain().context(),
        )
        .unwrap();
        prefix.replay_batch(&headers).unwrap();
        let rollback_bytes = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "tests/fixtures/confirmation-{}-support-lost-plaintext-v1.json",
            name(profile)
        )))
        .unwrap();
        let rollback =
            State::decode(&rollback_bytes, &f.wallet.authority().unwrap().header).unwrap();
        let mut candidate = f.wallet.authority().unwrap().state.clone();
        let removed = candidate
            .scan
            .undo
            .last()
            .unwrap()
            .operation_observations
            .clone();
        candidate.scan = rollback.scan.clone();
        candidate.scan.selected_tip = candidate.scan.scan_tip.unwrap();
        let tip = prefix.chain().selected_tip();
        assert_eq!(
            candidate.scan.selected_tip,
            ChainPoint {
                height: tip.height,
                hash: tip.hash
            }
        );
        candidate.observation = None;
        candidate.availability = Availability::Unavailable;
        assert!(reconcile_detached_observations(&mut candidate, removed).unwrap());
        State::decode(
            &candidate.encode().unwrap(),
            &f.wallet.authority().unwrap().header,
        )
        .unwrap();
        let mut entropy = fresh_entropy(&f);
        f.wallet
            .commit_payment_candidate(candidate, None, &mut entropy, ordinary_publish)
            .unwrap();
        f.store = prefix;
        let reopened = payment(&f.wallet).clone();
        assert_eq!(reopened.state, PaymentState::Uncertain);
        assert_eq!(reopened.signed, original.signed);
        assert_eq!(reopened.attempts, original.attempts);
        let mut invalidated = confirmed.resolution_history[0].clone();
        invalidated.invalidated_at_view =
            Some(f.wallet.authority().unwrap().state.scan.selected_tip);
        assert_eq!(reopened.resolution_history, vec![invalidated]);
        assert!(reopened.liability_held() && reopened.ordinary_eligibility_retired());
        assert!(reopened.next_ordinary_relay_at_utc().unwrap().is_none());
        let healthy = f.sample(31_000_000_000);
        f.wallet.runtime_relay_wait(Some(&healthy)).unwrap();
        let fresh = f.sample(61_000_000_000);
        let evidence = completion(&mut f, &fresh, &fresh, &fresh);
        let state = &f.wallet.authority().unwrap().state;
        auth::validate_current_integration(state, [0x11; 16], 2, &fresh, 16).unwrap();
        selected_inputs_current(state, OP, f.store.chain()).unwrap();
        assert!(
            f.wallet
                .scan_view_at(f.store.chain(), Some(&fresh), Some(OP))
                .unwrap()
                .spend_ready,
            "fresh proof, complete exact inputs, eligible authority and sole hold must all pass"
        );
        assert!(
            f.wallet
                .runtime_retry_relay_candidate(evidence, &f.store, &fresh)
                .unwrap()
                .is_none()
        );
        assert_eq!(payment(&f.wallet), &reopened);
    }
}
