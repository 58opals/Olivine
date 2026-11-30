//! Distinct owning lifecycle proofs over the independently frozen transition
//! table. Historical ledger/clock inputs are private policy evidence, not live
//! funding, block admission, or deployment qualification.
use super::*;

const TRANSITIONS: &str = include_str!("../../../../tests/fixtures/payment-transitions-v1.tsv");

fn transition(id: &str) -> Vec<&'static str> {
    TRANSITIONS
        .lines()
        .find(|line| line.split('\t').next() == Some(id))
        .unwrap_or_else(|| panic!("missing frozen transition {id}"))
        .split('\t')
        .collect()
}

fn payment(state: &State, id: [u8; 16]) -> &PaymentDetail {
    match &state
        .authority
        .operations
        .iter()
        .find(|op| op.operation_id == id)
        .unwrap()
        .detail
    {
        OperationDetail::Payment(detail) => detail,
        _ => panic!("payment operation"),
    }
}

struct Prior {
    state: PaymentState,
    sequence: u64,
    revision: u64,
    change_next: u32,
    allocations: Vec<[u8; 16]>,
    preview: Option<Vec<u8>>,
    binding: RequestBinding,
}
impl Prior {
    fn capture(wallet: &Wallet, id: [u8; 16]) -> Self {
        let state = &wallet.authority().unwrap().state;
        let op = state
            .authority
            .operations
            .iter()
            .find(|op| op.operation_id == id)
            .unwrap();
        Self {
            state: payment(state, id).state,
            sequence: state.sequence,
            revision: state.restriction_revision,
            change_next: state.change_next,
            allocations: state.allocations.iter().map(|a| a.id).collect(),
            preview: payment(state, id)
                .preview
                .as_ref()
                .map(|p| p.canonical_bytes().unwrap()),
            binding: state
                .authority
                .request_bindings
                .iter()
                .find(|b| b.payload_digest == op.request_binding_digest)
                .unwrap()
                .clone(),
        }
    }

    fn assert_row(&self, state: &State, id: [u8; 16], row_id: &str) {
        let row = transition(row_id);
        let p = payment(state, id);
        assert_eq!(
            p.state.as_str(),
            if row[3] == "unchanged" {
                self.state.as_str()
            } else {
                row[3]
            },
            "{row_id}"
        );
        assert_eq!(
            p.closure_reason.map(|r| r.as_str()).unwrap_or("-"),
            row[4],
            "{row_id}"
        );
        assert_eq!(
            p.blocker.map(|r| r.as_str()).unwrap_or("-"),
            row[5],
            "{row_id}"
        );
        assert_eq!(
            state.sequence - self.sequence,
            row[6].parse::<u64>().unwrap(),
            "{row_id} publications"
        );
        assert_eq!(
            state.restriction_revision - self.revision,
            row[7].parse::<u64>().unwrap(),
            "{row_id} restriction"
        );
        assert_eq!(
            state.change_next, self.change_next,
            "{row_id} cannot reuse burned change"
        );
        assert!(
            self.allocations
                .iter()
                .all(|id| state.allocations.iter().any(|a| a.id == *id)),
            "{row_id} retained allocations"
        );
        assert_eq!(
            p.preview.as_ref().map(|p| p.canonical_bytes().unwrap()),
            self.preview,
            "{row_id} immutable preview"
        );
        assert!(
            state.authority.request_bindings.contains(&self.binding),
            "{row_id} original prepare binding"
        );
        match row[9] {
            "release" => assert!(active_id(state).is_none(), "{row_id}"),
            "retain" => assert_eq!(active_id(state), Some(id), "{row_id}"),
            _ => panic!("unsupported lifecycle table action"),
        }
    }
}

fn persisted(f: &Fixture) -> State {
    let (header, plain) = disk(&f.scratch, f.profile);
    State::decode(&plain, &header).unwrap()
}

fn start(f: &mut Fixture, prepared: bool, case: &str) -> (IntegrationSession, FixedEntropy) {
    let now = f.sample(1_000_000_000);
    let session = agent(&mut f.wallet, &f.store, &now);
    let mut entropy = FixedEntropy::new();
    let PrepareAdmission::Planned(work) = f
        .wallet
        .prepare_start_with(
            &session,
            request(f.profile, case),
            &f.store,
            &now,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap()
    else {
        panic!("new preparation")
    };
    if prepared {
        let after = f.sample(2_000_000_000);
        f.wallet
            .finish_prepare_with(
                &session,
                work,
                &f.store,
                &after,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
    }
    (session, entropy)
}

#[test]
fn payment_limits_close_an_over_budget_quote_and_survive_reopen() {
    // The independent Mainnet change fixture quotes 360 satoshis for a
    // 1,000-satoshi recipient output. Test each ceiling independently.
    for (max_fee_sat, max_total_debit_sat, quoted) in
        [(360, 1_360, true), (359, 1_360, false), (360, 1_359, false)]
    {
        let mut f = Fixture::new(Profile::Mainnet);
        let limits = authority::PaymentLimits {
            max_fee_sat: Some(max_fee_sat),
            max_total_debit_sat: Some(max_total_debit_sat),
        };
        let command = PrepareRequest {
            limits,
            ..request(f.profile, "change")
        };
        let now = f.sample(1_000_000_000);
        let session = agent(&mut f.wallet, &f.store, &now);
        let mut entropy = FixedEntropy::new();
        let PrepareAdmission::Planned(work) = f
            .wallet
            .prepare_start_with(
                &session,
                command,
                &f.store,
                &now,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap()
        else {
            panic!("new bounded preparation")
        };
        let prior = Prior::capture(&f.wallet, OP);
        let now = f.sample(2_000_000_000);
        assert_eq!(
            f.wallet
                .finish_prepare_with(
                    &session,
                    work,
                    &f.store,
                    &now,
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap(),
            OP
        );
        let state = persisted(&f);
        let detail = payment(&state, OP);
        assert!(state.authority.request_bindings.contains(&prior.binding));
        assert!(detail.signed.is_none() && detail.attempts.is_empty());
        if quoted {
            assert_eq!(detail.state, PaymentState::Prepared);
            let preview = detail.preview.as_ref().unwrap();
            assert_eq!((preview.amount_sat, preview.fee_sat), (1_000, 360));
            assert_eq!(active_id(&state), Some(OP));
        } else {
            assert_eq!(detail.state, PaymentState::ClosedUnsubmitted);
            assert_eq!(
                detail.closure_reason,
                Some(ClosureReason::FailedUnsubmitted)
            );
            assert_eq!(
                detail.blocker,
                Some(BlockerCode::Error(PublicErrorCode::PaymentLimitExceeded))
            );
            assert!(detail.preview.is_none() && detail.preview_digest.is_none());
            assert_eq!(state.change_next, prior.change_next);
            assert_eq!(
                state.allocations.iter().map(|a| a.id).collect::<Vec<_>>(),
                prior.allocations
            );
            assert_eq!(active_id(&state), None);
        }

        let Fixture {
            wallet,
            store,
            scratch,
            profile,
            ..
        } = f;
        drop(wallet);
        let path = scratch.0.join("w");
        let mut wallet = Wallet::open(&path, profile).unwrap();
        wallet
            .unlock_with(PASS, &mut entropy, ordinary_publish)
            .unwrap();
        let floor = wallet.effect_floor().unwrap();
        let anchor = Instant::now();
        let wall_time = Some(Duration::from_secs(floor));
        let mut clock = ClockMonitor::start_at(floor, wall_time, anchor).unwrap();
        let now = clock.sample_at(floor, wall_time, anchor).unwrap();
        let session = agent(&mut wallet, &store, &now);
        let before = fs::read(path.join("wallet.oliv")).unwrap();
        assert!(matches!(
            wallet.prepare_start_with(&session, command, &store, &now, &mut entropy, ordinary_publish),
            Ok(PrepareAdmission::Retained(id)) if id == OP
        ));
        for widened in [
            authority::PaymentLimits {
                max_fee_sat: None,
                ..limits
            },
            authority::PaymentLimits {
                max_total_debit_sat: None,
                ..limits
            },
        ] {
            assert!(matches!(
                wallet.prepare_start_with(
                    &session,
                    PrepareRequest {
                        limits: widened,
                        ..command
                    },
                    &store,
                    &now,
                    &mut entropy,
                    ordinary_publish,
                ),
                Err(Error::RequestConflict)
            ));
        }
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), before);
    }
}

pub(super) fn secondary(
    f: &mut Fixture,
    capabilities: u32,
    expiry: Option<u64>,
    at_ns: u64,
    id: [u8; 16],
) -> IntegrationSession {
    let now = f.sample(at_ns);
    let own = owner(&mut f.wallet);
    let mut entropy = SecondaryEntropy {
        inner: FixedEntropy::new(),
        key: [id[0]; 32],
    };
    entropy.inner.ids = VecDeque::from([id]);
    entropy.inner.nonce = id[0];
    f.wallet
        .enroll_integration_with(
            &own,
            Enrollment {
                wallet_id: std::array::from_fn(|i| 16 + i as u8),
                account_id: std::array::from_fn(|i| 32 + i as u8),
                profile: f.profile,
                request_key: [id[0]; 32],
                capabilities,
                expires_at: expiry,
            },
            Some(&now),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    let attempt = f
        .wallet
        .auth_attempt_with(AuthRole::Integration, &mut entropy, Instant::now())
        .unwrap();
    let pending = f
        .wallet
        .integration_challenge_with(
            attempt,
            &f.store,
            IntegrationHello {
                principal_id: id,
                credential_generation: 1,
                client_nonce: [0x49; 32],
            },
            &now,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    // The client knows the fixed input entropy, never the stored/output key.
    let answer = proof(pending.challenge(), &[id[0]; 32]);
    f.wallet
        .authenticate_integration_with(
            pending,
            answer,
            &f.store,
            &now,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap()
}

// Separate fixed public key inputs let multiple real enrollments exercise
// collision checks instead of accidentally requesting the same active key.
struct SecondaryEntropy {
    inner: FixedEntropy,
    key: [u8; 32],
}
impl Entropy for SecondaryEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> io::Result<()> {
        if bytes.len() == 32 {
            bytes.copy_from_slice(&self.key);
            Ok(())
        } else {
            self.inner.fill(bytes)
        }
    }
}

#[test]
fn grant_and_lock_reductions_close_preparing_and_prepared_without_reusing_change() {
    for prepared in [false, true] {
        for event in ["rotate", "revoke", "observedGrantExpiry", "lock"] {
            // Lock has one frozen prepared row. Its runtime shutdown routing
            // is separately tested by the descriptor owner, not inferred here.
            if !prepared && event == "lock" {
                continue;
            }
            let mut f = Fixture::new(Profile::Mainnet);
            let mut entropy = FixedEntropy::new();
            let (session, principal, generation) = if event == "observedGrantExpiry" {
                let expiry = f.utc + 10;
                let session = secondary(&mut f, 63, Some(expiry), 1_000_000_000, [0x55; 16]);
                (session, [0x55; 16], 1)
            } else {
                let now = f.sample(1_000_000_000);
                (agent(&mut f.wallet, &f.store, &now), [0x11; 16], 2)
            };
            let first = f.sample(1_000_000_000);
            let PrepareAdmission::Planned(work) = f
                .wallet
                .prepare_start_with(
                    &session,
                    request(f.profile, "change"),
                    &f.store,
                    &first,
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap()
            else {
                panic!("new preparation")
            };
            if prepared {
                let after = f.sample(2_000_000_000);
                f.wallet
                    .finish_prepare_with(
                        &session,
                        work,
                        &f.store,
                        &after,
                        &mut entropy,
                        ordinary_publish,
                    )
                    .unwrap();
            }
            let before = Prior::capture(&f.wallet, OP);
            let now = f.sample(if event == "observedGrantExpiry" {
                10_000_000_000
            } else {
                3_000_000_000
            });
            let own = owner(&mut f.wallet);
            match event {
                "rotate" => {
                    f.wallet
                        .rotate_integration_with(
                            &own,
                            Rotation {
                                wallet_id: request(f.profile, "change").wallet_id,
                                request_key: [0x62; 32],
                                integration_id: principal,
                                expected_credential_generation: generation,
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
                            &own,
                            Revocation {
                                wallet_id: request(f.profile, "change").wallet_id,
                                request_key: [0x63; 32],
                                integration_id: principal,
                            },
                            Some(&now),
                            &mut entropy,
                            ordinary_publish,
                        )
                        .unwrap();
                }
                "observedGrantExpiry" => {
                    f.wallet
                        .maintain_expiry_with(&now, &mut entropy, ordinary_publish)
                        .unwrap();
                }
                "lock" => {
                    f.wallet
                        .close_preparations_for_lock_with(
                            Some(&now),
                            &mut entropy,
                            ordinary_publish,
                        )
                        .unwrap();
                    f.wallet.lock();
                }
                _ => unreachable!(),
            }
            let state = persisted(&f);
            let row = if event == "lock" {
                "lock-active".to_owned()
            } else {
                format!(
                    "{}-{event}",
                    if prepared { "prepared" } else { "preparing" }
                )
            };
            before.assert_row(&state, OP, &row);
            if event != "lock" {
                assert!(
                    auth::validate_cancellation(
                        &f.wallet,
                        Some(&f.store),
                        ReadSession::Integration(&session),
                        None
                    )
                    .is_err(),
                    "{row} old session"
                );
                assert!(f.wallet.authority().unwrap().live_preparation.is_none());
            }
        }
    }

    // A rekey must keep the original lifetime (or close it), never reanchor at
    // its own publication. This uses the real KDF/publisher, not a key mock.
    let mut f = Fixture::new(Profile::Mainnet);
    let (_session, mut entropy) = start(&mut f, true, "change");
    let original = f
        .wallet
        .authority()
        .unwrap()
        .live_preparation
        .as_ref()
        .unwrap()
        .1
        .clone();
    entropy.ids = VecDeque::from([[0x7d; 16]]);
    let new_pass = b"olivine public rotated payment passphrase";
    f.wallet
        .rotate_with(
            new_pass,
            Clock::Healthy(f.utc + 5),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    let active_after_rekey = active_id(&f.wallet.authority().unwrap().state).is_some();
    if active_after_rekey {
        let retained = &f
            .wallet
            .authority()
            .unwrap()
            .live_preparation
            .as_ref()
            .unwrap()
            .1;
        assert_eq!(
            retained.elapsed_since(&original),
            Some((Duration::ZERO, Duration::ZERO)),
            "rekey must retain the original UTC/monotonic marker"
        );
    }
    let reason_after_rekey = payment(&f.wallet.authority().unwrap().state, OP).closure_reason;
    // UTC is still below expiry: only the original monotonic cap can win.
    let at_original_deadline = f
        .clock
        .sample_at(
            f.wallet.effect_floor().unwrap(),
            Some(Duration::from_secs(f.utc) + Duration::from_nanos(300_999_999_999)),
            f.instant + Duration::from_secs(301),
        )
        .unwrap();
    f.wallet
        .maintain_preparation_with(Some(&at_original_deadline), &mut entropy, ordinary_publish)
        .unwrap();
    let state = &f.wallet.authority().unwrap().state;
    assert_eq!(payment(state, OP).state, PaymentState::ClosedUnsubmitted);
    assert_eq!(
        payment(state, OP).closure_reason,
        if active_after_rekey {
            Some(ClosureReason::Expired)
        } else {
            reason_after_rekey
        }
    );
    assert!(f.wallet.authority().unwrap().live_preparation.is_none());
}

#[test]
fn exact_independent_lifetime_caps_and_existing_session_cancel_scope() {
    for utc_wins in [false, true] {
        let mut f = Fixture::new(Profile::Mainnet);
        let (_session, mut entropy) = start(&mut f, true, "no-change");
        if !utc_wins {
            let just_before = f.sample(300_999_999_999);
            let before = Prior::capture(&f.wallet, OP);
            let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
            f.wallet
                .maintain_preparation_with(Some(&just_before), &mut entropy, ordinary_publish)
                .unwrap();
            before.assert_row(&persisted(&f), OP, "lifetime-299999999999ns");
            assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
        }
        let (wall, mono) = if utc_wins {
            (301_000_000_000, 300_000_000_000)
        } else {
            (300_999_999_999, 301_000_000_000)
        };
        let now = f
            .clock
            .sample_at(
                f.wallet.effect_floor().unwrap(),
                Some(Duration::from_secs(f.utc) + Duration::from_nanos(wall)),
                f.instant + Duration::from_nanos(mono),
            )
            .unwrap();
        let before = Prior::capture(&f.wallet, OP);
        f.wallet
            .maintain_preparation_with(Some(&now), &mut entropy, ordinary_publish)
            .unwrap();
        before.assert_row(&persisted(&f), OP, "prepared-expiry");
    }
    for (backwards, prepared) in [(false, false), (false, true), (true, true)] {
        let mut f = Fixture::new(Profile::Mainnet);
        let (session, mut entropy) = start(&mut f, prepared, "change");
        if backwards {
            assert!(
                f.clock
                    .sample_at(
                        f.wallet.effect_floor().unwrap(),
                        Some(Duration::from_secs(f.utc + 1)),
                        f.instant + Duration::from_secs(3)
                    )
                    .is_err()
            );
        }
        let before = Prior::capture(&f.wallet, OP);
        let floor = f.wallet.effect_floor().unwrap();
        let cmd = OperationRequest {
            wallet_id: request(f.profile, "change").wallet_id,
            operation_id: OP,
            request_key: [0x66; 32],
        };
        f.wallet
            .cancel_with(
                ReadSession::Integration(&session),
                cmd,
                Some(&f.store),
                None,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let state = persisted(&f);
        before.assert_row(
            &state,
            OP,
            if !prepared {
                "preparing-cancel"
            } else if backwards {
                "clockBackwardCancel"
            } else {
                "clockUnavailableCancel"
            },
        );
        assert_eq!(state.last_effect, floor);
    }

    let mut f = Fixture::new(Profile::Mainnet);
    let (origin, mut entropy) = start(&mut f, true, "no-change");
    let foreign = secondary(&mut f, 32, None, 3_000_000_000, [0x56; 16]);
    let now = f.sample(4_000_000_000);
    let cmd = OperationRequest {
        wallet_id: request(f.profile, "change").wallet_id,
        operation_id: OP,
        request_key: [0x67; 32],
    };
    let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    let prior = Prior::capture(&f.wallet, OP);
    assert!(
        f.wallet
            .cancel_with(
                ReadSession::Integration(&foreign),
                cmd,
                Some(&f.store),
                Some(&now),
                &mut entropy,
                ordinary_publish
            )
            .is_err()
    );
    let mut next = request(f.profile, "no-change");
    prior.assert_row(&persisted(&f), OP, "refuse-foreignCancel");
    next.request_key = [0x68; 32];
    assert!(matches!(
        f.wallet.prepare_start_with(
            &origin,
            next,
            &f.store,
            &now,
            &mut entropy,
            ordinary_publish
        ),
        Err(Error::Busy)
    ));
    prior.assert_row(&persisted(&f), OP, "refuse-newPrepareSameAccountGate");
    let wrong = OperationRequest {
        wallet_id: [0x7f; 16],
        ..cmd
    };
    assert!(
        f.wallet
            .cancel_with(
                ReadSession::Integration(&origin),
                wrong,
                Some(&f.store),
                Some(&now),
                &mut entropy,
                ordinary_publish
            )
            .is_err()
    );
    prior.assert_row(&persisted(&f), OP, "refuse-wrongWallet");
    let wrong = PrepareRequest {
        profile: Profile::Chipnet,
        ..next
    };
    assert!(
        f.wallet
            .prepare_start_with(
                &origin,
                wrong,
                &f.store,
                &now,
                &mut entropy,
                ordinary_publish
            )
            .is_err()
    );
    prior.assert_row(&persisted(&f), OP, "refuse-wrongNetwork");
    assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
    let own = owner(&mut f.wallet);
    f.wallet
        .cancel_with(
            ReadSession::Owner(&own),
            cmd,
            None,
            None,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    let no_cancel = secondary(&mut f, 8, None, 5_000_000_000, [0x57; 16]);
    entropy.ids = VecDeque::from([[0xaa; 16], [0xbb; 16]]);
    let now = f.sample(6_000_000_000);
    let PrepareAdmission::Planned(work) = f
        .wallet
        .prepare_start_with(
            &no_cancel,
            next,
            &f.store,
            &now,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap()
    else {
        panic!("new scoped operation")
    };
    let after = f.sample(7_000_000_000);
    f.wallet
        .finish_prepare_with(
            &no_cancel,
            work,
            &f.store,
            &after,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    let second = OperationRequest {
        operation_id: [0xaa; 16],
        request_key: [0x69; 32],
        ..cmd
    };
    let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    let prior = Prior::capture(&f.wallet, [0xaa; 16]);
    assert!(
        f.wallet
            .cancel_with(
                ReadSession::Integration(&no_cancel),
                second,
                Some(&f.store),
                None,
                &mut entropy,
                ordinary_publish
            )
            .is_err()
    );
    assert_eq!(
        fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
        raw,
        "missing cancel capability writes nothing"
    );
    prior.assert_row(&persisted(&f), [0xaa; 16], "refuse-missingCancel32");
    f.wallet
        .cancel_with(
            ReadSession::Owner(&own),
            second,
            None,
            None,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    assert_eq!(
        payment(&persisted(&f), [0xaa; 16]).closure_reason,
        Some(ClosureReason::Cancelled)
    );
}

#[test]
fn watch_and_selected_evidence_reducers_preserve_immutable_history_and_gate_truth() {
    for prepared in [false, true] {
        let mut f = Fixture::new(Profile::Mainnet);
        let (_session, mut entropy) = start(&mut f, prepared, "change");
        let before = Prior::capture(&f.wallet, OP);
        entropy.ids = VecDeque::from([[0x76; 16], [0x77; 16]]);
        f.wallet
            .receive_with(
                request(f.profile, "change").account_id,
                f.profile,
                [0x78; 32],
                Clock::Healthy(f.utc + 3),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        before.assert_row(
            &persisted(&f),
            OP,
            if prepared {
                "prepared-otherWatchExpansion"
            } else {
                "preparing-otherWatchExpansion"
            },
        );
    }
    let mut f = Fixture::new(Profile::Mainnet);
    let (_session, mut entropy) = start(&mut f, true, "change");
    let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    let before = Prior::capture(&f.wallet, OP);
    f.wallet
        .reconcile_with(f.store.chain(), &mut entropy, ordinary_publish)
        .unwrap();
    before.assert_row(&persisted(&f), OP, "own-reset-incomplete");
    assert_eq!(
        fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
        raw,
        "unknown missing rows cannot release a reservation"
    );

    // This independently specified ledger is a private replay-accounting input;
    // it does not assert membership of its hypothetical funds in real blocks.
    let mut header = f.wallet.authority().unwrap().header.clone();
    header.sequence = 44;
    let base = State::decode(&literal(f.profile, "current-base"), &header).unwrap();
    let before = Prior::capture(&f.wallet, OP);
    let mut replayed = f.wallet.authority().unwrap().state.clone();
    replayed.scan = base.scan.clone();
    assert!(invalidate_chain(&mut replayed, f.store.chain()).unwrap());
    f.wallet
        .commit_scan(replayed, &mut entropy, ordinary_publish)
        .unwrap();
    let replayed = persisted(&f);
    before.assert_row(&replayed, OP, "rescan-exact-complete");
    assert_eq!(reserved_sat(&replayed).unwrap(), 2002);
    assert_eq!(
        replayed
            .scan
            .utxos
            .iter()
            .filter(|u| reserved_outpoint(&replayed, &u.outpoint) == Some(OP))
            .count(),
        2
    );
    assert!(
        f.wallet.authority().unwrap().proof.is_none(),
        "replayed metadata never mints live evidence"
    );

    // The frozen body is unmined and carries no valid wallet signature. It
    // proves parser/reducer composition only, never Chain admission or funding.
    let body = bytes(
        include_str!("../../../../tests/fixtures/payment-selected-spend-v1.block.hex").trim(),
    );
    let expected: &[u8; 80] = body[..80].try_into().unwrap();
    let block =
        crate::block::Block::parse(&body, expected, crate::block::Limits::default()).unwrap();
    let before = Prior::capture(&f.wallet, OP);
    let mut spent = f.wallet.authority().unwrap().state.clone();
    assert!(invalidate_spent(&mut spent, &block).unwrap());
    f.wallet
        .commit_payment_candidate(spent, None, &mut entropy, ordinary_publish)
        .unwrap();
    before.assert_row(&persisted(&f), OP, "prepared-positiveSelectedSpend");

    let mut f = Fixture::new(Profile::Mainnet);
    let (_session, mut entropy) = start(&mut f, true, "change");
    let context = *f.store.chain().context();
    let checkpoint = Chain::new(f.profile, &context).unwrap();
    let before = Prior::capture(&f.wallet, OP);
    let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    assert!(matches!(
        f.wallet
            .reconcile_with(&checkpoint, &mut entropy, ordinary_publish),
        Err(Error::Scan(ScanError::MissingHeader))
    ));
    assert_eq!(
        fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
        raw,
        "a source missing retained headers supplies no positive orphan evidence"
    );
    assert_eq!(active_id(&f.wallet.authority().unwrap().state), Some(OP));
    assert_eq!(f.wallet.info().unwrap().sequence, before.sequence);
    assert_eq!(
        f.wallet.authority().unwrap().state.restriction_revision,
        before.revision
    );

    // Conditional policy kernel only: IF a genuinely authenticated selected
    // path excludes the creation point, the frozen closure rule applies. This
    // checkpoint-only source cannot establish that fact for the actual API.
    // Do not publish this conditional candidate or count a chain publication;
    // a real winning-fork integration proof remains qualification work.
    let mut conditional = f.wallet.authority().unwrap().state.clone();
    assert!(invalidate_chain(&mut conditional, &checkpoint).unwrap());
    let row = transition("prepared-positiveSelectedOrphan");
    let closed = payment(&conditional, OP);
    assert_eq!(closed.state.as_str(), row[3]);
    assert_eq!(
        closed.closure_reason.map(|r| r.as_str()).unwrap_or("-"),
        row[4]
    );
    assert_eq!(closed.blocker.map(|b| b.as_str()).unwrap_or("-"), row[5]);
    assert_eq!(
        conditional.restriction_revision - before.revision,
        row[7].parse::<u64>().unwrap()
    );
    assert_eq!(
        conditional.sequence, before.sequence,
        "pure reduction publishes nothing"
    );
    assert!(active_id(&conditional).is_none());
    assert_eq!(conditional.change_next, before.change_next);
    assert_eq!(
        closed
            .preview
            .as_ref()
            .map(|p| p.canonical_bytes().unwrap()),
        before.preview
    );
    assert!(
        conditional
            .authority
            .request_bindings
            .contains(&before.binding)
    );

    let mut f = Fixture::new(Profile::Mainnet);
    let now = f.sample(1_000_000_000);
    let session = agent(&mut f.wallet, &f.store, &now);
    let mut entropy = FixedEntropy::new();
    let mut command = request(f.profile, "change");
    command.amount_sat = transaction::MAX_MONEY;
    let PrepareAdmission::Planned(work) = f
        .wallet
        .prepare_start_with(
            &session,
            command,
            &f.store,
            &now,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap()
    else {
        panic!("admitted planning failure")
    };
    let before = Prior::capture(&f.wallet, OP);
    let after = f.sample(2_000_000_000);
    f.wallet
        .finish_prepare_with(
            &session,
            work,
            &f.store,
            &after,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    before.assert_row(&persisted(&f), OP, "planning-insufficientFunds");
}
