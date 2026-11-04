//! Protected C1 transitions over explicitly conditional complete accounting.
//! These exposed ledgers are not claims of actual mined transaction inclusion.
use super::*;
use crate::authority::{AttemptPhase, BindingResult, TransportOutcome};
use crate::wallet::payments::{RelayCheckpoint, RelayWriteStage};
use crate::wallet_state::fixture_support::{assert_exact_bytes, reference_metadata};
fn number(value: &Value, key: &str) -> u64 {
    match field(value, key) {
        Value::String(n) | Value::Number(n) => n.parse().unwrap(),
        _ => panic!(),
    }
}
fn case(id: &str) -> Value {
    for index in [
        "confirmation-states-v1.json",
        "confirmation-accounting-states-v1.json",
        "confirmation-max100-corrected-states-v1.json",
        "confirmation-watched-recipient-states-v1.json",
        "confirmation-legacy-scope-states-v1.json",
    ] {
        let raw = fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(index),
        )
        .unwrap();
        let data = reference_metadata(&raw).unwrap();
        if let Some(row) = rows(field(&data, "cases"))
            .iter()
            .find(|row| text(row, "id") == id)
        {
            return row.clone();
        }
    }
    panic!("unknown {id}")
}
fn plain(row: &Value) -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(text(row, "snapshot_path"))).unwrap()
}
fn state(id: &str) -> State {
    let row = case(id);
    let raw = plain(&row);
    let root = json::parse(&raw, Limits::SNAPSHOT).unwrap();
    State::decode(&raw, &header(&row, &root)).unwrap()
}
fn header(row: &Value, root: &Value) -> Header {
    Header {
        profile: if number(row, "network") == 1 {
            Profile::Mainnet
        } else {
            Profile::Chipnet
        },
        wallet_id: std::array::from_fn(|i| 16 + i as u8),
        recovery_generation: std::array::from_fn(|i| 48 + i as u8),
        salt: std::array::from_fn(|i| i as u8),
        nonce: [0xf1; 24],
        sequence: number(row, "sequence"),
        kind: Kind::Snapshot,
        plaintext_schema: number(root, "schema_version") as u32,
    }
}
fn opened(id: &str) -> Fixture {
    let row = case(id);
    let raw = plain(&row);
    let root = json::parse(&raw, Limits::SNAPSHOT).unwrap();
    let h = header(&row, &root);
    opened_plain(&raw, h)
}
fn opened_plain(raw: &[u8], h: Header) -> Fixture {
    let profile = h.profile;
    let (scratch, store) = directory(profile, false);
    let mut wrapped = h.encode(raw.len()).unwrap().to_vec();
    wrapped.extend(crate::chacha20poly1305::seal(&key(&h), &h.nonce, &wrapped, raw).unwrap());
    file(&scratch.0.join("w/wallet.oliv"), &wrapped);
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

fn expect(f: &Fixture, id: &str) {
    let row = case(id);
    let (h, p) = disk(&f.scratch, f.profile);
    assert_eq!(h.sequence, number(&row, "sequence"));
    assert_exact_bytes(&p, &plain(&row), id);
}
fn complete(
    f: &mut Fixture,
    seconds: u64,
    entropy: &mut FixedEntropy,
    publish: Publisher,
) -> Result<()> {
    let current = f.wallet.authority()?.state.clone();
    let source = current.observation.ok_or(Error::StaleState)?;
    let offset = f
        .utc
        .checked_sub(source.observed_utc)
        .ok_or(Error::StaleState)?;
    let anchor = f
        .instant
        .checked_sub(Duration::from_secs(offset))
        .ok_or(Error::StaleState)?;
    let mut clock = ClockMonitor::start_at(
        source.observed_utc,
        Some(Duration::from_secs(source.observed_utc)),
        anchor,
    )
    .unwrap();
    // Capture the original accepted peer observation before the later effect
    // sample, using one compatible process clock. Its UTC is never renewed.
    let observed = clock
        .sample_at(
            source.observed_utc,
            Some(Duration::from_secs(source.observed_utc)),
            anchor,
        )
        .unwrap();
    f.clock = clock;
    let now = f.sample(seconds * 1_000_000_000);
    f.wallet.ensure_watch_cache(&current)?;
    f.wallet
        .complete_sync_with(f.store.chain(), &observed, &now, entropy, publish)
}
fn assert_projection(f: &mut Fixture, id: &str, entropy: &mut FixedEntropy) {
    let now = f.sample(0);
    let owner = owner(&mut f.wallet);
    let actor = ReadSession::Owner(&owner);
    let context = f
        .wallet
        .read_barrier_with(actor, Some(&f.store), Some(&now), entropy, ordinary_publish)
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
            Some(&now),
            entropy,
            ordinary_publish,
        )
        .unwrap();
    let output = crate::local_protocol::encode_read_reply(
        &crate::local_protocol::CorrelationId::new("r").unwrap(),
        response,
    )
    .unwrap();
    assert_exact_bytes(
        output.as_bytes(),
        text(&case(id), "local_reply_json").as_bytes(),
        id,
    );
}
#[test]
fn confirmation_actual_current_barrier_matches_conditional_accounting_and_public_answers() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for (before, after, seconds) in [
            ("inclusion-held", "confirmed", 1),
            ("replayed-held", "reconfirmed", 0),
            ("nochange-zero-held", "nochange-zero-confirmed", 3),
            ("restricted-held", "restricted-confirmed", 1),
            ("overlap-held", "overlap-confirmed", 1),
            ("self-held", "self-confirmed", 1),
            (
                "sameblock-spent-change-held",
                "sameblock-spent-change-confirmed",
                1,
            ),
            ("max100-corrected-held", "max100-corrected-confirmed", 1),
            (
                "watched-unallocated-recipient-held",
                "watched-unallocated-recipient-confirmed",
                1,
            ),
            (
                "repeated-owned-output-script-held",
                "repeated-owned-output-script-confirmed",
                1,
            ),
        ] {
            let before = format!("{}-{before}", name(profile));
            let after = format!("{}-{after}", name(profile));
            let mut f = opened(&before);
            let mut entropy = FixedEntropy::new();
            let old = payment(&f.wallet).clone();
            let flags = f.wallet.info().unwrap();
            complete(&mut f, seconds, &mut entropy, ordinary_publish).unwrap();
            expect(&f, &after);
            assert_eq!(payment(&f.wallet).signed, old.signed);
            assert_eq!(payment(&f.wallet).attempts, old.attempts);
            assert!(payment(&f.wallet).ordinary_eligibility_retired());
            assert!(!payment(&f.wallet).liability_held());
            let current = f.wallet.info().unwrap();
            assert_eq!(
                current.authority_history_complete,
                flags.authority_history_complete
            );
            assert_eq!(current.discovery_complete, flags.discovery_complete);
            assert_eq!(current.restricted, flags.restricted);
            // Advance the fixture origin while retaining the original monitor/proof anchor.
            let floor = f.wallet.effect_floor().unwrap();
            f.instant += Duration::from_secs(floor - f.utc);
            f.utc = floor;
            assert_projection(&mut f, &after, &mut entropy);
            let owner = owner(&mut f.wallet);
            let now = f.sample(0);
            let oldbytes = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
            let revision = f.wallet.authority().unwrap().state.restriction_revision;
            if !before.contains("restricted") {
                let session = agent(&mut f.wallet, &f.store, &now);
                let prior=f.wallet.authority().unwrap().state.authority.request_bindings.iter().find(|binding|
                    binding.effect_tag == EffectTag::Submit && matches!(binding.result, BindingResult::Operation{operation_id} if operation_id==OP)).unwrap().request_key;
                let replay = OperationRequest {
                    request_key: prior,
                    ..submit(profile)
                };
                assert_eq!(
                    f.wallet
                        .submit_intent_with(
                            &session,
                            replay,
                            &f.store,
                            &now,
                            &mut entropy,
                            ordinary_publish
                        )
                        .unwrap(),
                    OP
                );
                assert_exact_bytes(
                    &fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
                    &oldbytes,
                    "protected publication bytes unchanged",
                );
                assert!(matches!(
                    f.wallet.submit_intent_with(
                        &session,
                        OperationRequest {
                            request_key: [0x73; 32],
                            ..submit(profile)
                        },
                        &f.store,
                        &now,
                        &mut entropy,
                        ordinary_publish
                    ),
                    Err(Error::RetainedRefusal(PublicErrorCode::StaleState))
                ));
            }
            assert!(matches!(
                f.wallet.cancel_with(
                    ReadSession::Owner(&owner),
                    OperationRequest {
                        request_key: [0x72; 32],
                        ..submit(profile)
                    },
                    Some(&f.store),
                    Some(&now),
                    &mut entropy,
                    ordinary_publish
                ),
                Err(Error::RetainedRefusal(PublicErrorCode::StaleState))
            ));
            assert_eq!(
                f.wallet.authority().unwrap().state.restriction_revision,
                revision
            );
            assert_eq!(
                payment(&f.wallet).ordinary_admissions(),
                old.ordinary_admissions()
            );
        }
    }
}
fn reject_history(f: &mut Fixture, candidate: State, entropy: &mut FixedEntropy) {
    let header = f.wallet.authority().unwrap().header.clone();
    State::decode(&candidate.encode().unwrap(), &header).unwrap();
    let disk_before = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    let sequence = f.wallet.info().unwrap().sequence;
    assert!(matches!(
        f.wallet
            .commit_payment_candidate(candidate, None, entropy, ordinary_publish),
        Err(Error::InvalidState)
    ));
    assert_exact_bytes(
        &fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
        &disk_before,
        "protected publication bytes unchanged",
    );
    assert_eq!(f.wallet.info().unwrap().sequence, sequence);
}
#[test]
fn confirmation_protected_reset_reconfirmation_and_decode_valid_history_rejections() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = opened(&format!("{}-confirmed", name(profile)));
        let mut entropy = FixedEntropy::new();
        let mut candidate = f.wallet.authority().unwrap().state.clone();
        assert!(invalidate_watch(&mut candidate).unwrap());
        candidate.scan.reset();
        candidate.availability = Availability::Unavailable;
        f.wallet
            .commit_payment_candidate(candidate, None, &mut entropy, ordinary_publish)
            .unwrap();
        expect(&f, &format!("{}-reset", name(profile)));
        assert!(payment(&f.wallet).liability_held());
        assert!(payment(&f.wallet).ordinary_eligibility_retired());
        assert!(
            payment(&f.wallet)
                .next_ordinary_relay_at_utc()
                .unwrap()
                .is_none()
        );
        let mut f = opened(&format!("{}-reconfirmed", name(profile)));
        let mut candidate = f.wallet.authority().unwrap().state.clone();
        detail_mut(&mut candidate, OP)
            .unwrap()
            .resolution_history
            .remove(0);
        reject_history(&mut f, candidate, &mut entropy);
        let mut candidate = f.wallet.authority().unwrap().state.clone();
        detail_mut(&mut candidate, OP).unwrap().resolution_history[0].observed_at_utc -= 1;
        reject_history(&mut f, candidate, &mut entropy);
        let mut candidate = f.wallet.authority().unwrap().state.clone();
        let point = candidate.scan.undo[0].block;
        detail_mut(&mut candidate, OP).unwrap().resolution_history[0].invalidated_at_view =
            Some(point);
        reject_history(&mut f, candidate, &mut entropy);
        let mut candidate = f.wallet.authority().unwrap().state.clone();
        detail_mut(&mut candidate, OP).unwrap().attempts[0].transport_outcome =
            TransportOutcome::TransportError;
        reject_history(&mut f, candidate, &mut entropy);
        let mut f = opened(&format!("{}-earlier-support-confirmed", name(profile)));
        let mut candidate = f.wallet.authority().unwrap().state.clone();
        let n = candidate
            .scan
            .undo
            .iter()
            .rposition(|undo| !undo.operation_observations.is_empty())
            .unwrap();
        let observation = candidate.scan.undo[n].operation_observations.remove(0);
        candidate.scan.undo[n - 1]
            .operation_observations
            .push(observation);
        let point = candidate.scan.undo[n - 1].block;
        detail_mut(&mut candidate, OP)
            .unwrap()
            .resolution_history
            .last_mut()
            .unwrap()
            .account_scan_tip = point;
        reject_history(&mut f, candidate, &mut entropy);
        let mut f = opened(&format!("{}-replayed-held", name(profile)));
        let mut candidate = f.wallet.authority().unwrap().state.clone();
        let payment = detail_mut(&mut candidate, OP).unwrap();
        payment
            .resolution_history
            .last_mut()
            .unwrap()
            .invalidated_at_view = None;
        payment.state = PaymentState::Confirmed;
        payment.blocker = None;
        let view = payment.resolution_history.last().unwrap().account_scan_tip;
        candidate
            .scan
            .undo
            .iter_mut()
            .find(|undo| undo.block == view)
            .unwrap()
            .operation_observations
            .push(crate::wallet_scan::OperationObservation {
                operation_id: OP,
                prior: None,
            });
        reject_history(&mut f, candidate, &mut entropy);
    }
}
#[test]
fn confirmation_intact_no_chain_startup_keeps_support_and_normalizes_pending_once() {
    for network in ["mainnet", "chipnet"] {
        for phase in ["admitted", "handedoff"] {
            let f = opened(&format!("{network}-confirmed-pending-{phase}"));
            expect(&f, &format!("{network}-normalized-pending-{phase}"));
            assert_eq!(payment(&f.wallet).state, PaymentState::Confirmed);
            assert_eq!(
                payment(&f.wallet).attempts[0].transport_outcome,
                TransportOutcome::Unknown
            );
            assert!(resolution_supported(
                &f.wallet.authority().unwrap().state,
                OP
            ));
        }
    }
}
#[test]
fn confirmation_publication_faults_reopen_exact_old_or_supported_new_record() {
    for publish in [before as Publisher, after as Publisher] {
        let mut f = opened("mainnet-inclusion-held");
        let mut entropy = FixedEntropy::new();
        let disk_before = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let result = complete(&mut f, 1, &mut entropy, publish);
        if std::ptr::fn_addr_eq(publish, before as Publisher) {
            assert!(matches!(result, Err(Error::Storage(_))));
            assert_exact_bytes(
                &fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
                &disk_before,
                "protected publication bytes unchanged",
            );
            assert!(payment(&f.wallet).liability_held());
        } else {
            assert!(matches!(result, Err(Error::DurabilityUncertain(_))));
            assert!(matches!(
                f.wallet.info(),
                Err(Error::DurabilityUncertain(_))
            ));
            assert!(f.wallet.unlocked.is_none());
            // Retire the original directory lock as well as its decrypted
            // authority before the explicit new Wallet instance reopens it.
            drop(f.wallet);
            f.wallet = Wallet::open(&f.scratch.0.join("w"), f.profile).unwrap();
            f.wallet
                .unlock_with(PASS, &mut entropy, ordinary_publish)
                .unwrap();
            assert_eq!(payment(&f.wallet).state, PaymentState::Confirmed);
            assert!(resolution_supported(
                &f.wallet.authority().unwrap().state,
                OP
            ));
            assert_exact_bytes(
                &disk(&f.scratch, f.profile).1,
                &plain(&case("mainnet-confirmed")),
                "uncertain settlement recorded side",
            );
        }
    }
}

fn prepared_sender(
    profile: Profile,
    frame: crate::peer::relay::TxFrame,
) -> (crate::peer::relay::Sender, std::net::TcpStream) {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut budget = 2 * 1024 * 1024;
        let header = crate::peer::wire::read_header(&mut stream, profile, &mut budget).unwrap();
        assert_eq!(header.command(), "version");
        let local = crate::peer::wire::read_control_payload(&mut stream, &header).unwrap();
        let nonce = u64::from_le_bytes(local[72..80].try_into().unwrap());
        let mut version = crate::peer::wire::encode_version(!nonce, 0);
        version[4..12].copy_from_slice(&1u64.to_le_bytes());
        crate::peer::wire::write_message(&mut stream, profile, "version", &version).unwrap();
        let header = crate::peer::wire::read_header(&mut stream, profile, &mut budget).unwrap();
        assert_eq!(header.command(), "verack");
        assert!(
            crate::peer::wire::read_control_payload(&mut stream, &header)
                .unwrap()
                .is_empty()
        );
        crate::peer::wire::write_message(&mut stream, profile, "verack", &[]).unwrap();
        stream
    });
    let connection =
        crate::peer::Connection::open(address, profile, Duration::from_secs(30), 2 * 1024 * 1024)
            .unwrap();
    (
        connection.into_relay(frame).unwrap(),
        worker.join().unwrap(),
    )
}
#[test]
fn confirmation_real_admission_ticket_and_owned_descriptor_stop_before_tx_egress() {
    use std::io::Read;
    for publish in [ordinary_publish as Publisher, before as Publisher] {
        let (mut f, _session, mut entropy, candidate, frame) =
            super::relay::ready(Profile::Mainnet);
        let (sender, mut remote) = prepared_sender(f.profile, frame);
        let now = f.sample(5_000_000_000);
        let ticket = f
            .wallet
            .admit_first_relay_with(
                &candidate,
                &sender.identity(),
                &f.store,
                &now,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        // Explicit conditional premise: stage only the independently authored
        // complete accounting view. The actual ticket/attempt/bytes remain the
        // real producer's; this does not claim a mined block or actor replay.
        let sealed = state("mainnet-inclusion-held");
        let mut conditional = f.wallet.authority().unwrap().state.clone();
        conditional.scan = sealed.scan.clone();
        conditional.observation = sealed.observation;
        conditional.availability = sealed.availability;
        conditional.last_effect = sealed.last_effect;
        f.wallet
            .commit_payment_candidate(conditional, None, &mut entropy, ordinary_publish)
            .unwrap();
        complete(&mut f, 8, &mut entropy, ordinary_publish).unwrap();
        assert_exact_bytes(
            &disk(&f.scratch, f.profile).1,
            &plain(&case("mainnet-confirmed-pending-admitted")),
            "live pending confirmation",
        );
        let now = f.sample(8_000_000_000);
        assert!(
            f.wallet
                .check_relay_handoff_at(
                    &ticket,
                    &sender.identity(),
                    f.store.chain(),
                    &now,
                    RelayWriteStage::FirstByte
                )
                .is_err()
        );
        let outcome = sender.disarm();
        assert_eq!(outcome, TransportOutcome::NoHandoffProven);
        assert_eq!(
            remote.read(&mut [0u8; 1]).unwrap(),
            0,
            "closed owned descriptor emitted no transaction bytes"
        );
        let history = payment(&f.wallet).resolution_history.clone();
        let disk_before = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let result = f.wallet.checkpoint_relay_with(
            &ticket,
            RelayCheckpoint::Ended(outcome),
            Some(&now),
            &mut entropy,
            publish,
        );
        if std::ptr::fn_addr_eq(publish, before as Publisher) {
            assert!(matches!(result, Err(Error::Storage(_))));
            assert_exact_bytes(
                &fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
                &disk_before,
                "protected publication bytes unchanged",
            );
            assert_eq!(payment(&f.wallet).attempts[0].phase, AttemptPhase::Admitted);
        } else {
            result.unwrap();
            assert_eq!(
                payment(&f.wallet).attempts[0].transport_outcome,
                TransportOutcome::NoHandoffProven
            );
        }
        assert_eq!(payment(&f.wallet).state, PaymentState::Confirmed);
        assert_eq!(payment(&f.wallet).resolution_history, history);
        assert!(payment(&f.wallet).ordinary_eligibility_retired());
        assert!(!payment(&f.wallet).liability_held());
    }
}

#[test]
fn confirmation_common_publisher_requires_initial_invalidation_view_and_material_increments() {
    for network in ["mainnet", "chipnet"] {
        let mut entropy = FixedEntropy::new();
        let mut f = opened(&format!("{network}-confirmed"));
        let original_revision = f.wallet.authority().unwrap().state.restriction_revision;
        let mut candidate = f.wallet.authority().unwrap().state.clone();
        invalidate_watch(&mut candidate).unwrap();
        let different_retained_point = candidate.scan.undo[0].block;
        detail_mut(&mut candidate, OP)
            .unwrap()
            .resolution_history
            .last_mut()
            .unwrap()
            .invalidated_at_view = Some(different_retained_point);
        reject_history(&mut f, candidate, &mut entropy);
        let mut candidate = f.wallet.authority().unwrap().state.clone();
        invalidate_watch(&mut candidate).unwrap();
        candidate.restriction_revision = original_revision;
        reject_history(&mut f, candidate, &mut entropy);
        let mut f = opened(&format!("{network}-inclusion-held"));
        let mut candidate = state(&format!("{network}-confirmed"));
        candidate.restriction_revision = f.wallet.authority().unwrap().state.restriction_revision;
        reject_history(&mut f, candidate, &mut entropy);
    }
}
#[test]
fn confirmation_mandatory_reset_publishes_at_final_counters_without_optional_resettlement_capacity()
{
    let row = case("mainnet-confirmed");
    let root = json::parse(&plain(&row), Limits::SNAPSHOT).unwrap();
    let mut h = header(&row, &root);
    h.sequence = u64::MAX - 1;
    let mut initial = state("mainnet-confirmed");
    initial.sequence = h.sequence;
    initial.restriction_revision = u64::MAX - 1;
    // Only capacity scalars change in this synthetic protected input. It uses
    // the sealed supported graph, not an invented expected transition payload.
    let mut f = opened_plain(&initial.encode().unwrap(), h);
    let fixed = payment(&f.wallet).signed.clone();
    let mut candidate = f.wallet.authority().unwrap().state.clone();
    invalidate_watch(&mut candidate).unwrap();
    candidate.scan.reset();
    candidate.availability = Availability::Unavailable;
    let mut entropy = FixedEntropy::new();
    f.wallet
        .commit_payment_candidate(candidate, None, &mut entropy, ordinary_publish)
        .unwrap();
    assert_eq!(f.wallet.info().unwrap().sequence, u64::MAX);
    assert_eq!(
        f.wallet.authority().unwrap().state.restriction_revision,
        u64::MAX
    );
    assert_eq!(payment(&f.wallet).signed, fixed);
    assert!(payment(&f.wallet).liability_held());
    assert!(payment(&f.wallet).ordinary_eligibility_retired());
    assert_eq!(
        liability_ids(&f.wallet.authority().unwrap().state),
        vec![OP]
    );
    assert_eq!(payment(&f.wallet).resolution_history.len(), 1);
    assert!(!payment(&f.wallet).resolution_history[0].valid());
    for (sequence, revision) in [(u64::MAX, u64::MAX - 1), (u64::MAX - 1, u64::MAX)] {
        let mut held = state("mainnet-replayed-held");
        held.sequence = sequence;
        held.restriction_revision = revision;
        let before = held.encode().unwrap();
        let watches = watch_scripts(&held).unwrap();
        let now = f.sample(0);
        assert!(!settle_confirmed_at(&mut held, f.store.chain(), &watches, &now).unwrap());
        assert_exact_bytes(
            &held.encode().unwrap(),
            &before,
            "optional settlement leaves held state",
        );
        assert!(
            matches!(&held.authority.operations.iter().find(|operation| operation.operation_id == OP).unwrap().detail,
            OperationDetail::Payment(payment) if payment.liability_held())
        );
    }
}

#[test]
fn confirmation_legacy_change_reset_restores_old_liability_and_keeps_new_preparation() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let id = format!("{}-legacy-confirmed", name(profile));
        let mut f = opened(&id);
        let mut entropy = FixedEntropy::new();
        let original_disk = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        complete(&mut f, 0, &mut entropy, ordinary_publish).unwrap();
        assert_exact_bytes(
            &fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
            &original_disk,
            "legacy original-observation proof setup is not a publication",
        );
        expect(&f, &id);
        let now = f.sample(1_000_000_000);
        let session = agent(&mut f.wallet, &f.store, &now);
        let new_id = [0xa1; 16];
        entropy.ids = VecDeque::from([new_id, [0xb4; 16]]);
        let command = PrepareRequest {
            request_key: [0x68; 32],
            amount_sat: 1000,
            ..request(profile, "change")
        };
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
            panic!("new preparation")
        };
        expect(&f, &format!("{}-legacy-new-preparing", name(profile)));
        let original = f
            .wallet
            .authority()
            .unwrap()
            .live_preparation
            .as_ref()
            .unwrap()
            .1
            .clone();
        let created = f
            .wallet
            .authority()
            .unwrap()
            .state
            .authority
            .operations
            .iter()
            .find_map(|operation| match &operation.detail {
                OperationDetail::Payment(payment) if operation.operation_id == new_id => Some((
                    payment.preparation_created_at_utc,
                    payment.preparation_expires_at_utc,
                )),
                _ => None,
            })
            .unwrap();
        let prior_revision = f.wallet.authority().unwrap().state.restriction_revision;
        let now = f.sample(2_000_000_000);
        assert_eq!(
            f.wallet
                .finish_prepare_with(
                    &session,
                    work,
                    &f.store,
                    &now,
                    &mut entropy,
                    ordinary_publish
                )
                .unwrap(),
            new_id
        );
        expect(
            &f,
            &format!("{}-legacy-new-prepared-old-restored", name(profile)),
        );
        let committed = &f.wallet.authority().unwrap().state;
        assert_eq!(committed.restriction_revision, prior_revision + 2);
        assert!(payment(&f.wallet).liability_held());
        assert!(payment(&f.wallet).ordinary_eligibility_retired());
        assert_eq!(active_id(committed), Some(new_id));
        assert!(committed.scan.scan_tip.is_none());
        let OperationDetail::Payment(prepared) = &committed
            .authority
            .operations
            .iter()
            .find(|operation| operation.operation_id == new_id)
            .unwrap()
            .detail
        else {
            panic!()
        };
        assert_eq!(prepared.state, PaymentState::Prepared);
        assert_eq!(
            (
                prepared.preparation_created_at_utc,
                prepared.preparation_expires_at_utc
            ),
            created
        );
        let change = prepared.preview.as_ref().unwrap().change.as_ref().unwrap();
        assert_eq!(change.child_index + 1, committed.change_next);
        assert_eq!(change.amount_sat, 648);
        assert_eq!(prepared.preview.as_ref().unwrap().fee_sat, 360);
        assert!(
            committed
                .allocations
                .iter()
                .any(|allocation| allocation.id == change.allocation_id)
        );
        let (live_id, live) = f
            .wallet
            .authority()
            .unwrap()
            .live_preparation
            .as_ref()
            .unwrap();
        assert_eq!(*live_id, new_id);
        assert_eq!(
            live.elapsed_since(&original).unwrap(),
            (Duration::ZERO, Duration::ZERO)
        );
        assert_eq!(liability_ids(committed), vec![OP]);
    }
}
#[test]
fn confirmation_freshness_and_exact_accounting_block_release_without_inventing_negative_evidence() {
    for contradiction in ["unknown-fee", "gross-outgoing", "old-proof"] {
        let mut f = opened("mainnet-inclusion-held");
        let mut entropy = FixedEntropy::new();
        if contradiction != "old-proof" {
            let mut conditional = f.wallet.authority().unwrap().state.clone();
            let txid = payment(&f.wallet).signed.as_ref().unwrap().txid;
            let n = conditional
                .scan
                .transaction_history
                .iter()
                .position(|row| row.txid == txid)
                .unwrap();
            if contradiction == "unknown-fee" {
                conditional.scan.transaction_history[n].fee_sat = None;
            } else {
                conditional.scan.transaction_history[n].outgoing_sat += 1;
                let point = conditional.scan.transaction_history[n].chain_point;
                conditional
                    .scan
                    .transaction_history
                    .push(wallet_scan::TransactionRecord {
                        txid: [0xfb; 32],
                        chain_point: point,
                        incoming_sat: 1,
                        outgoing_sat: 0,
                        fee_sat: None,
                    });
                conditional.scan.transaction_history.sort_by(|a, b| {
                    b.chain_point
                        .height
                        .cmp(&a.chain_point.height)
                        .then(a.txid.cmp(&b.txid))
                });
            }
            // Both symbolic negative ledgers are independently specified in the
            // sealed rejection inventory. They remain structurally valid inputs.
            State::decode(
                &conditional.encode().unwrap(),
                &f.wallet.authority().unwrap().header,
            )
            .unwrap();
            f.wallet
                .commit_payment_candidate(conditional, None, &mut entropy, ordinary_publish)
                .unwrap();
            complete(&mut f, 1, &mut entropy, ordinary_publish).unwrap();
            let after = f.sample(1_000_000_000);
            assert_eq!(
                f.wallet
                    .sync_view_sampled(&f.store, &after)
                    .unwrap()
                    .availability,
                Availability::Current
            );
        } else {
            let current = f.wallet.authority().unwrap().state.clone();
            f.wallet.ensure_watch_cache(&current).unwrap();
            let observed = f.sample(0);
            let after = f.sample(60_000_000_001);
            f.wallet
                .complete_sync_with(
                    f.store.chain(),
                    &observed,
                    &after,
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            assert_eq!(
                f.wallet
                    .sync_view_sampled(&f.store, &after)
                    .unwrap()
                    .availability,
                Availability::Unavailable
            );
        }
        assert!(payment(&f.wallet).liability_held());
        assert!(payment(&f.wallet).resolution_history.is_empty());
        assert_eq!(payment(&f.wallet).ordinary_admissions(), 1);
    }
}

#[test]
fn conflict_actual_admission_ticket_checkpoints_without_releasing_resolution_or_rearming() {
    use std::io::Read;
    for publish in [ordinary_publish as Publisher, before as Publisher] {
        let (mut f, _session, mut entropy, candidate, frame) =
            super::relay::ready(Profile::Mainnet);
        let (sender, mut remote) = prepared_sender(f.profile, frame);
        let now = f.sample(5_000_000_000);
        let ticket = f
            .wallet
            .admit_first_relay_with(
                &candidate,
                &sender.identity(),
                &f.store,
                &now,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let index = reference_metadata(
            &fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/reconciliation-states-v1.json"),
            )
            .unwrap(),
        )
        .unwrap();
        let row = rows(field(&index, "cases"))
            .iter()
            .find(|row| text(row, "id") == "mainnet-pending-admitted-conflicted")
            .unwrap();
        let raw = plain(row);
        let root = json::parse(&raw, Limits::SNAPSHOT).unwrap();
        let conditional = State::decode(&raw, &header(row, &root)).unwrap();
        // The actual producer owns the ticket, original bytes and attempt. Only
        // independently sealed complete conflict accounting is conditional here;
        // this is not a body-admission or actually mined ownership assertion.
        assert_eq!(
            payment(&f.wallet).signed,
            conditional
                .authority
                .operations
                .iter()
                .find_map(|operation| match &operation.detail {
                    OperationDetail::Payment(payment) => Some(payment.signed.clone()),
                    _ => None,
                })
                .unwrap()
        );
        f.wallet
            .commit_payment_candidate(conditional, None, &mut entropy, ordinary_publish)
            .unwrap();
        assert_eq!(payment(&f.wallet).state, PaymentState::Conflicted);
        let now = f.sample(21_000_000_000);
        assert!(
            f.wallet
                .check_relay_handoff_at(
                    &ticket,
                    &sender.identity(),
                    f.store.chain(),
                    &now,
                    RelayWriteStage::FirstByte
                )
                .is_err()
        );
        let outcome = sender.disarm();
        assert_eq!(outcome, TransportOutcome::NoHandoffProven);
        assert_eq!(remote.read(&mut [0u8; 1]).unwrap(), 0);
        let history = payment(&f.wallet).resolution_history.clone();
        let disk_before = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let result = f.wallet.checkpoint_relay_with(
            &ticket,
            RelayCheckpoint::Ended(outcome),
            Some(&now),
            &mut entropy,
            publish,
        );
        if std::ptr::fn_addr_eq(publish, before as Publisher) {
            assert!(matches!(result, Err(Error::Storage(_))));
            assert_exact_bytes(
                &fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
                &disk_before,
                "failed conflict checkpoint preserves protected file",
            );
            assert_eq!(payment(&f.wallet).attempts[0].phase, AttemptPhase::Admitted);
        } else {
            result.unwrap();
            assert_eq!(payment(&f.wallet).attempts[0].transport_outcome, outcome);
            assert_eq!(payment(&f.wallet).attempts[0].phase, AttemptPhase::Ended);
        }
        assert_eq!(payment(&f.wallet).state, PaymentState::Conflicted);
        assert_eq!(payment(&f.wallet).resolution_history, history);
        assert!(!payment(&f.wallet).liability_held());
        assert!(
            payment(&f.wallet)
                .next_ordinary_relay_at_utc()
                .unwrap()
                .is_none()
        );
    }
}
