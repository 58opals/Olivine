//! Actual protected publisher/admission/checkpoint kernels. The peer owner
//! separately proves real writes; accepted fixture clocks never claim funds.
use super::*;
use crate::authority::{AttemptPhase, TransportOutcome};
use crate::wallet::payments::{AdmissionTicket, RelayCandidate, RelayCheckpoint, RelayWriteStage};

const INDEX: &str = "relay-admission-states-v1.json";
fn case(id: &str) -> Value {
    let index = data(INDEX);
    rows(field(&index, "cases"))
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap()
        .clone()
}
fn raw_fixture(row: &Value) -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(text(row, "snapshot_path"))).unwrap()
}
fn expect_record(f: &Fixture, id: &str) {
    let row = case(id);
    let (header, plain) = disk(&f.scratch, f.profile);
    assert_eq!(header.sequence.to_string(), text(&row, "sequence"));
    assert_eq!(plain, raw_fixture(&row), "{id}");
}
pub(crate) fn ready(
    profile: Profile,
) -> (
    Fixture,
    IntegrationSession,
    FixedEntropy,
    RelayCandidate,
    crate::peer::relay::TxFrame,
) {
    ready_with_start(profile, None)
}

pub(crate) fn ready_with_start(
    profile: Profile,
    start: Option<Instant>,
) -> (
    Fixture,
    IntegrationSession,
    FixedEntropy,
    RelayCandidate,
    crate::peer::relay::TxFrame,
) {
    let mut f = scoped_with_start(profile, start);
    let mut entropy = FixedEntropy::new();
    let session = prepare(&mut f, true, &mut entropy);
    intent(&mut f, &session, &mut entropy);
    let now = f.sample(4_000_000_000);
    let work = f.wallet.sign_ready_start(&f.store, &now).unwrap().unwrap();
    f.wallet
        .finish_sign_ready_with(work, &f.store, &now, &mut entropy, ordinary_publish)
        .unwrap();
    let candidate = f
        .wallet
        .first_relay_candidate(&f.store, &now)
        .unwrap()
        .unwrap();
    let frame = f.wallet.prepare_relay_frame(&candidate).unwrap();
    entropy.ids = VecDeque::from([[0xb2; 16]]);
    (f, session, entropy, candidate, frame)
}
fn admit(
    f: &mut Fixture,
    candidate: &RelayCandidate,
    frame: &crate::peer::relay::TxFrame,
    entropy: &mut FixedEntropy,
    at: u64,
) -> AdmissionTicket {
    let now = f.sample(at);
    f.wallet
        .admit_first_relay_with(
            candidate,
            &frame.identity(),
            &f.store,
            &now,
            entropy,
            ordinary_publish,
        )
        .unwrap()
}
fn expect_projection(
    f: &mut Fixture,
    session: &IntegrationSession,
    id: &str,
    now: &Sample,
    entropy: &mut FixedEntropy,
) {
    let row = case(id);
    let actor = ReadSession::Integration(session);
    let context = f
        .wallet
        .read_barrier_with(actor, Some(&f.store), Some(now), entropy, ordinary_publish)
        .unwrap();
    let request = ReadRequest::GetOperation {
        wallet_id: submit(f.profile).wallet_id,
        selector: OperationSelector::ByRequest {
            effect_kind: EffectKind::SubmitPayment,
            request_key: submit(f.profile).request_key,
        },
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
            Some(now),
            entropy,
            ordinary_publish,
        )
        .unwrap();
    let frame = crate::local_protocol::encode_read_reply(
        &crate::local_protocol::CorrelationId::new("r").unwrap(),
        response,
    )
    .unwrap();
    assert_eq!(frame.as_bytes(), text(&row, "local_reply_json").as_bytes());
}
fn reject_valid_candidate(f: &mut Fixture, candidate: State, entropy: &mut FixedEntropy) {
    let before = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    let sequence = f.wallet.info().unwrap().sequence;
    State::decode(
        &candidate.encode().unwrap(),
        &f.wallet.authority().unwrap().header,
    )
    .unwrap();
    assert!(matches!(
        f.wallet
            .commit_payment_candidate(candidate, None, entropy, ordinary_publish),
        Err(Error::InvalidState)
    ));
    assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), before);
    assert_eq!(f.wallet.info().unwrap().sequence, sequence);
}

#[test]
fn relay_admission_actual_owner_matches_both_profiles_and_guards_progress_history() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (mut f, session, mut entropy, candidate, frame) = ready(profile);
        let ticket = admit(&mut f, &candidate, &frame, &mut entropy, 5_000_000_000);
        let now = f.sample(5_000_000_000);
        expect_record(&f, &format!("{}-admitted", name(profile)));
        expect_projection(
            &mut f,
            &session,
            &format!("{}-admitted", name(profile)),
            &now,
            &mut entropy,
        );
        assert_eq!(format!("{ticket:?}"), "AdmissionTicket(..)");
        assert_eq!(format!("{candidate:?}"), "RelayCandidate(..)");
        assert!(f.wallet.authority().unwrap().live_preparation.is_none());
        assert!(!spending_gate_clear(&f.wallet.authority().unwrap().state));
        assert_eq!(
            liability_ids(&f.wallet.authority().unwrap().state),
            vec![OP]
        );
        assert_eq!(
            reserved_sat(&f.wallet.authority().unwrap().state).unwrap(),
            2_002
        );
        f.wallet
            .check_relay_handoff_at(
                &ticket,
                &frame.identity(),
                f.store.chain(),
                &now,
                RelayWriteStage::FirstByte,
            )
            .unwrap();
        assert!(
            f.wallet
                .check_relay_handoff_at(
                    &ticket,
                    &frame.identity(),
                    f.store.chain(),
                    &now,
                    RelayWriteStage::Continuation
                )
                .is_err()
        );
        let wrong_frame = crate::peer::relay::TxFrame::new(
            if profile == Profile::Mainnet {
                Profile::Chipnet
            } else {
                Profile::Mainnet
            },
            &[1],
        )
        .unwrap();
        assert!(
            f.wallet
                .check_relay_handoff_at(
                    &ticket,
                    &wrong_frame.identity(),
                    f.store.chain(),
                    &now,
                    RelayWriteStage::FirstByte
                )
                .is_err()
        );
        assert!(
            f.wallet
                .first_relay_candidate(&f.store, &now)
                .unwrap()
                .is_none()
        );
        let now = f.sample(6_000_000_000);
        // This is the owning progress reducer given positive transport input;
        // real prefix writes and their ordering are tested by the peer/runtime.
        f.wallet
            .checkpoint_relay_with(
                &ticket,
                RelayCheckpoint::HandedOff,
                Some(&now),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        expect_record(&f, &format!("{}-handedoff", name(profile)));
        expect_projection(
            &mut f,
            &session,
            &format!("{}-handedoff", name(profile)),
            &now,
            &mut entropy,
        );
        f.wallet
            .check_relay_handoff_at(
                &ticket,
                &frame.identity(),
                f.store.chain(),
                &now,
                RelayWriteStage::Continuation,
            )
            .unwrap();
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
        let mut backward = f.wallet.authority().unwrap().state.clone();
        detail_mut(&mut backward, OP).unwrap().attempts[0].phase = AttemptPhase::Admitted;
        reject_valid_candidate(&mut f, backward, &mut entropy);
        let mut changed_time = f.wallet.authority().unwrap().state.clone();
        detail_mut(&mut changed_time, OP).unwrap().attempts[0].admitted_at_utc += 1;
        reject_valid_candidate(&mut f, changed_time, &mut entropy);
        let before = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        assert!(
            f.wallet
                .checkpoint_relay_with(
                    &ticket,
                    RelayCheckpoint::Ended(TransportOutcome::NoHandoffProven),
                    Some(&now),
                    &mut entropy,
                    ordinary_publish
                )
                .is_err()
        );
        assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), before);
        let now = f.sample(7_000_000_000);
        f.wallet
            .checkpoint_relay_with(
                &ticket,
                RelayCheckpoint::Ended(TransportOutcome::LocalWriteComplete),
                Some(&now),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        expect_record(&f, &format!("{}-ended-local-write", name(profile)));
        expect_projection(
            &mut f,
            &session,
            &format!("{}-ended-local-write", name(profile)),
            &now,
            &mut entropy,
        );
        assert!(payment(&f.wallet).liability_held());
        assert_eq!(payment(&f.wallet).ordinary_admissions(), 1);
        assert!(
            f.wallet
                .check_relay_handoff_at(
                    &ticket,
                    &frame.identity(),
                    f.store.chain(),
                    &now,
                    RelayWriteStage::Continuation
                )
                .is_err()
        );
        let mut rewritten = f.wallet.authority().unwrap().state.clone();
        detail_mut(&mut rewritten, OP).unwrap().attempts[0].transport_outcome =
            TransportOutcome::Unknown;
        reject_valid_candidate(&mut f, rewritten, &mut entropy);
        let revision = f.wallet.authority().unwrap().state.restriction_revision;
        let fixed = payment(&f.wallet).signed.clone();
        let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        assert_eq!(
            f.wallet
                .submit_intent_with(
                    &session,
                    submit(profile),
                    &f.store,
                    &now,
                    &mut entropy,
                    ordinary_publish
                )
                .unwrap(),
            OP
        );
        assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
        f.wallet
            .submit_intent_with(
                &session,
                OperationRequest {
                    request_key: [0x75; 32],
                    ..submit(profile)
                },
                &f.store,
                &now,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let cancel = OperationRequest {
            request_key: [0x74; 32],
            ..submit(profile)
        };
        assert!(matches!(
            f.wallet.cancel_with(
                ReadSession::Integration(&session),
                cancel,
                Some(&f.store),
                Some(&now),
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::RetainedRefusal(PublicErrorCode::StaleState))
        ));
        assert_eq!(payment(&f.wallet).signed, fixed);
        assert_eq!(payment(&f.wallet).ordinary_admissions(), 1);
        assert_eq!(
            f.wallet.authority().unwrap().state.restriction_revision,
            revision
        );
        assert!(
            f.wallet
                .first_relay_candidate(&f.store, &now)
                .unwrap()
                .is_none()
        );
    }
}

fn opened_record(id: &str) -> Fixture {
    let row = case(id);
    let profile = if id.starts_with("mainnet") {
        Profile::Mainnet
    } else {
        Profile::Chipnet
    };
    let (scratch, store) = directory(profile, false);
    let plain = raw_fixture(&row);
    let root = json::parse(&plain, Limits::SNAPSHOT).unwrap();
    let Value::Number(schema) = field(&root, "schema_version") else {
        panic!("schema")
    };
    let header = Header {
        profile,
        wallet_id: std::array::from_fn(|i| 16 + i as u8),
        recovery_generation: std::array::from_fn(|i| 48 + i as u8),
        salt: std::array::from_fn(|i| i as u8),
        nonce: [0xf7; 24],
        sequence: text(&row, "sequence").parse().unwrap(),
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

#[test]
fn relay_admission_protected_reopen_preserves_all_restart_cuts_and_rejects_count_reset() {
    let restarts = data("relay-admission-restarts-v1.json");
    let cases = rows(field(&restarts, "cases"));
    assert_eq!(cases.len(), 12);
    for row in cases {
        let mut f = opened_record(text(row, "input_id"));
        expect_record(&f, text(row, "expected_id"));
        let now = f.sample(0);
        assert!(
            f.wallet
                .first_relay_candidate(&f.store, &now)
                .unwrap()
                .is_none()
        );
        assert!(f.wallet.authority().unwrap().live_preparation.is_none());
        assert!(payment(&f.wallet).liability_held());
    }
    let mut f = opened_record("mainnet-passive2-ended");
    let mut entropy = FixedEntropy::new();
    let mut reset = f.wallet.authority().unwrap().state.clone();
    detail_mut(&mut reset, OP).unwrap().attempts.truncate(1);
    assert!(detail_mut(&mut reset, OP).unwrap().liability_held());
    reject_valid_candidate(&mut f, reset, &mut entropy);
    let mut cleared = f.wallet.authority().unwrap().state.clone();
    let payment = detail_mut(&mut cleared, OP).unwrap();
    payment.attempts.clear();
    payment.state = PaymentState::Ready;
    payment.blocker = None;
    reject_valid_candidate(&mut f, cleared, &mut entropy);
}

#[test]
fn relay_admission_original_first_byte_deadline_and_revocation_keep_consumed_liability() {
    for expired in [false, true] {
        let (mut f, _session, mut entropy, candidate, frame) = ready(Profile::Mainnet);
        let at = if expired {
            300_999_999_999
        } else {
            5_000_000_000
        };
        if expired {
            let before = f.sample(at);
            f.wallet
                .complete_sync(f.store.chain(), &before, &before)
                .unwrap();
        }
        let ticket = admit(&mut f, &candidate, &frame, &mut entropy, at);
        let now = f.sample(if expired {
            301_000_000_000
        } else {
            6_000_000_000
        });
        if !expired {
            let own = owner(&mut f.wallet);
            f.wallet
                .revoke_integration_with(
                    &own,
                    Revocation {
                        wallet_id: submit(f.profile).wallet_id,
                        request_key: [0x63; 32],
                        integration_id: [0x11; 16],
                    },
                    Some(&now),
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
        }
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
        f.wallet
            .checkpoint_relay_with(
                &ticket,
                RelayCheckpoint::Ended(TransportOutcome::NoHandoffProven),
                None,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert!(payment(&f.wallet).liability_held());
        assert_eq!(payment(&f.wallet).ordinary_admissions(), 1);
        assert_eq!(payment(&f.wallet).state, PaymentState::Uncertain);
        assert_eq!(payment(&f.wallet).closure_reason, None);
        assert_eq!(
            payment(&f.wallet).attempts[0].transport_outcome,
            TransportOutcome::NoHandoffProven
        );
        assert!(!spending_gate_clear(&f.wallet.authority().unwrap().state));
    }
}

#[test]
fn relay_admission_publication_faults_return_no_ticket_and_reopen_the_actual_recorded_side() {
    for uncertain in [false, true] {
        let (mut f, session, mut entropy, candidate, frame) = ready(Profile::Mainnet);
        let original = f
            .wallet
            .authority()
            .unwrap()
            .live_preparation
            .as_ref()
            .unwrap()
            .1
            .clone();
        let now = f.sample(5_000_000_000);
        let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let result = f.wallet.admit_first_relay_with(
            &candidate,
            &frame.identity(),
            &f.store,
            &now,
            &mut entropy,
            if uncertain { after } else { before },
        );
        if uncertain {
            assert!(matches!(result, Err(Error::DurabilityUncertain(_))));
            assert!(f.wallet.is_locked());
            assert!(f.wallet.durability_uncertain());
            let (header, plain) = disk(&f.scratch, f.profile);
            assert_eq!(header.sequence, 49);
            assert_eq!(plain, raw_fixture(&case("mainnet-admitted")));
            drop(f.wallet);
            f.wallet = Wallet::open(&f.scratch.0.join("w"), f.profile).unwrap();
            f.wallet
                .unlock_with(PASS, &mut entropy, ordinary_publish)
                .unwrap();
            expect_record(&f, "mainnet-restart-admitted-unknown");
            assert_eq!(payment(&f.wallet).ordinary_admissions(), 1);
            assert!(payment(&f.wallet).liability_held());
            assert!(
                f.wallet
                    .first_relay_candidate(&f.store, &now)
                    .unwrap()
                    .is_none()
            );
        } else {
            assert!(matches!(result, Err(Error::Storage(_))));
            assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
            assert_eq!(f.wallet.info().unwrap().sequence, 48);
            assert_eq!(payment(&f.wallet).ordinary_admissions(), 0);
            assert!(!payment(&f.wallet).liability_held());
            assert_eq!(
                f.wallet
                    .authority()
                    .unwrap()
                    .live_preparation
                    .as_ref()
                    .unwrap()
                    .1
                    .elapsed_since(&original),
                Some((Duration::ZERO, Duration::ZERO))
            );
            assert!(f.wallet.authority().unwrap().proof.is_none());
            f.wallet
                .cancel_with(
                    ReadSession::Integration(&session),
                    OperationRequest {
                        request_key: [0x74; 32],
                        ..submit(f.profile)
                    },
                    Some(&f.store),
                    None,
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            assert_eq!(
                payment(&f.wallet).closure_reason,
                Some(ClosureReason::Cancelled)
            );
            assert_eq!(payment(&f.wallet).ordinary_admissions(), 0);
        }
    }
}
