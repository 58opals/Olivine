//! Actual intent/sign/publication ownership over independent exposed fixtures.
use super::*;
use crate::wallet_state::fixture_support::{assert_exact_bytes, reference_metadata};
pub(crate) mod approval;
mod confirmation;
mod policy;
mod reconciliation;
mod relay;
mod retry;
pub(crate) use relay::ready_with_start as relay_ready_with_start;

fn data(name: &str) -> Value {
    json::parse(&fixture_bytes(name), Limits::SNAPSHOT).unwrap()
}
fn metadata(name: &str) -> Value {
    reference_metadata(&fixture_bytes(name)).unwrap()
}
fn fixture_bytes(name: &str) -> Vec<u8> {
    read_fixture_path(Path::new("tests/fixtures").join(name))
}
fn read_fixture_path(path: impl AsRef<Path>) -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap()
}
fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    let Value::Object(rows) = value else {
        panic!("object")
    };
    &rows.iter().find(|(name, _)| name == key).unwrap().1
}
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    let Value::String(value) = field(value, key) else {
        panic!("string")
    };
    value
}
fn rows(value: &Value) -> &[Value] {
    let Value::Array(rows) = value else {
        panic!("array")
    };
    rows
}
fn number(value: &Value, key: &str) -> u64 {
    match field(value, key) {
        Value::Number(number) | Value::String(number) => number.parse().unwrap(),
        _ => panic!("numeric fixture field {key}"),
    }
}
fn find_case<'a>(index: &'a Value, id: &str) -> Option<&'a Value> {
    rows(field(index, "cases"))
        .iter()
        .find(|row| text(row, "id") == id)
}
fn snapshot_bytes(row: &Value) -> Vec<u8> {
    read_fixture_path(text(row, "snapshot_path"))
}
fn snapshot_header(profile: Profile, sequence: u64, schema: u32, nonce: u8) -> Header {
    Header {
        profile,
        wallet_id: std::array::from_fn(|i| 16 + i as u8),
        recovery_generation: std::array::from_fn(|i| 48 + i as u8),
        salt: std::array::from_fn(|i| i as u8),
        nonce: [nonce; 24],
        sequence,
        kind: Kind::Snapshot,
        plaintext_schema: schema,
    }
}
fn resolution_header(row: &Value, raw: &[u8], nonce: u8) -> Header {
    let root = json::parse(raw, Limits::SNAPSHOT).unwrap();
    let profile = if number(row, "network") == 1 {
        Profile::Mainnet
    } else {
        Profile::Chipnet
    };
    snapshot_header(
        profile,
        number(row, "sequence"),
        number(&root, "schema_version") as u32,
        nonce,
    )
}
fn relay_header(profile: Profile, sequence: u64, raw: &[u8]) -> Header {
    let root = json::parse(raw, Limits::SNAPSHOT).unwrap();
    let Value::Number(schema) = field(&root, "schema_version") else {
        panic!("schema");
    };
    snapshot_header(profile, sequence, schema.parse().unwrap(), 0xf7)
}
fn open_snapshot(raw: &[u8], header: Header) -> Fixture {
    open_snapshot_with(raw, header, |wallet| {
        (wallet.effect_floor().unwrap(), Instant::now())
    })
}
fn open_snapshot_with(
    raw: &[u8],
    header: Header,
    clock_anchor: impl FnOnce(&Wallet) -> (u64, Instant),
) -> Fixture {
    let profile = header.profile;
    let (scratch, store) = directory(profile, false);
    let mut encoded = header.encode(raw.len()).unwrap().to_vec();
    encoded.extend(
        crate::chacha20poly1305::seal(&key(&header), &header.nonce, &encoded, raw).unwrap(),
    );
    file(&scratch.0.join("w/wallet.oliv"), &encoded);
    let mut wallet = Wallet::open(&scratch.0.join("w"), profile).unwrap();
    wallet
        .unlock_with(PASS, &mut FixedEntropy::new(), ordinary_publish)
        .unwrap();
    let (utc, instant) = clock_anchor(&wallet);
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
fn expect_snapshot(f: &Fixture, row: &Value, id: &str) {
    let (header, plaintext) = disk(&f.scratch, f.profile);
    assert_eq!(header.sequence, number(row, "sequence"), "{id}");
    assert_exact_bytes(&plaintext, &snapshot_bytes(row), id);
}
fn reject_valid_rewrite(f: &mut Fixture, candidate: State, entropy: &mut FixedEntropy) {
    State::decode(
        &candidate.encode().unwrap(),
        &f.wallet.authority().unwrap().header,
    )
    .unwrap();
    assert_publication_rejected(f, candidate, entropy, "decoded rewrite");
}
fn assert_publication_rejected(
    f: &mut Fixture,
    candidate: State,
    entropy: &mut FixedEntropy,
    id: &str,
) {
    let path = f.scratch.0.join("w/wallet.oliv");
    let before = fs::read(&path).unwrap();
    let sequence = f.wallet.info().unwrap().sequence;
    assert!(
        matches!(
            f.wallet
                .commit_payment_candidate(candidate, None, entropy, ordinary_publish),
            Err(Error::InvalidState)
        ),
        "{id}"
    );
    assert_exact_bytes(&fs::read(&path).unwrap(), &before, id);
    assert_eq!(f.wallet.info().unwrap().sequence, sequence, "{id}");
}
fn payment(wallet: &Wallet) -> &PaymentDetail {
    wallet
        .authority()
        .unwrap()
        .state
        .authority
        .operations
        .iter()
        .find_map(|operation| match &operation.detail {
            OperationDetail::Payment(payment) if operation.operation_id == OP => Some(payment),
            _ => None,
        })
        .unwrap()
}
fn scoped(profile: Profile) -> Fixture {
    scoped_with_start(profile, None)
}

fn scoped_with_start(profile: Profile, start: Option<Instant>) -> Fixture {
    let plaintext = fixture_bytes(&format!(
        "coverage-{}-input-plaintext-v1.json",
        name(profile)
    ));
    let plaintext = plaintext.strip_suffix(b"\n").unwrap();
    let header = snapshot_header(profile, 43, 3, 0xf4);
    let mut fixture = open_snapshot_with(plaintext, header, |wallet| {
        (
            wallet.effect_floor().unwrap(),
            start.unwrap_or_else(Instant::now),
        )
    });
    let zero = fixture
        .clock
        .sample_at(
            fixture.utc,
            Some(Duration::from_secs(fixture.utc)),
            fixture.instant,
        )
        .unwrap();
    let state = fixture.wallet.authority().unwrap().state.clone();
    fixture.wallet.ensure_watch_cache(&state).unwrap();
    fixture
        .wallet
        .complete_sync(fixture.store.chain(), &zero, &zero)
        .unwrap();
    fixture
}
fn submit(profile: Profile) -> OperationRequest {
    OperationRequest {
        wallet_id: request(profile, "change").wallet_id,
        operation_id: OP,
        request_key: std::array::from_fn(|i| 0xc0 + i as u8),
    }
}
fn prepare(f: &mut Fixture, change: bool, entropy: &mut FixedEntropy) -> IntegrationSession {
    let before = f.sample(1_000_000_000);
    let session = agent(&mut f.wallet, &f.store, &before);
    let PrepareAdmission::Planned(work) = f
        .wallet
        .prepare_start_with(
            &session,
            request(f.profile, if change { "change" } else { "no-change" }),
            &f.store,
            &before,
            entropy,
            ordinary_publish,
        )
        .unwrap()
    else {
        panic!("new preparation")
    };
    let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    assert!(matches!(
        f.wallet.submit_intent_with(
            &session,
            submit(f.profile),
            &f.store,
            &before,
            entropy,
            ordinary_publish
        ),
        Err(Error::Busy)
    ));
    assert_eq!(
        fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
        raw,
        "preparing busy cannot consume submit key"
    );
    let after = f.sample(2_000_000_000);
    f.wallet
        .finish_prepare_with(&session, work, &f.store, &after, entropy, ordinary_publish)
        .unwrap();
    session
}
fn intent(f: &mut Fixture, session: &IntegrationSession, entropy: &mut FixedEntropy) {
    let now = f.sample(3_000_000_000);
    assert_eq!(
        f.wallet
            .submit_intent_with(
                session,
                submit(f.profile),
                &f.store,
                &now,
                entropy,
                ordinary_publish
            )
            .unwrap(),
        OP
    );
    assert_eq!(payment(&f.wallet).state, PaymentState::Ready);
    assert!(payment(&f.wallet).submission_requested);
    assert!(payment(&f.wallet).signed.is_none());
    assert!(
        !f.wallet
            .sync_view_sampled(&f.store, &now)
            .unwrap()
            .spend_ready,
        "another preparation still sees the own hold"
    );
}
fn expected(f: &Fixture, change: bool, stage: &str) -> Value {
    let cases = data("submission-states-v1.json");
    let id = format!(
        "{}-{}-{stage}",
        name(f.profile),
        if change { "change" } else { "nochange" }
    );
    find_case(&cases, &id).unwrap().clone()
}
fn operation_reply(
    f: &mut Fixture,
    actor: ReadSession<'_>,
    selector: OperationSelector,
    now: &Sample,
    entropy: &mut FixedEntropy,
) -> crate::local_protocol::Frame {
    let context = f
        .wallet
        .read_barrier_with(actor, Some(&f.store), Some(now), entropy, ordinary_publish)
        .unwrap();
    let request = ReadRequest::GetOperation {
        wallet_id: submit(f.profile).wallet_id,
        selector,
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
    crate::local_protocol::encode_read_reply(
        &crate::local_protocol::CorrelationId::new("r").unwrap(),
        response,
    )
    .unwrap()
}
fn submitted_operation_reply(
    f: &mut Fixture,
    session: &IntegrationSession,
    now: &Sample,
    entropy: &mut FixedEntropy,
) -> crate::local_protocol::Frame {
    let request_key = submit(f.profile).request_key;
    operation_reply(
        f,
        ReadSession::Integration(session),
        OperationSelector::ByRequest {
            effect_kind: EffectKind::SubmitPayment,
            request_key,
        },
        now,
        entropy,
    )
}
fn expect(
    f: &mut Fixture,
    session: &IntegrationSession,
    change: bool,
    stage: &str,
    now: &Sample,
    entropy: &mut FixedEntropy,
) {
    let row = expected(f, change, stage);
    let literal = snapshot_bytes(&row);
    assert_eq!(
        disk(&f.scratch, f.profile).1,
        literal.strip_suffix(b"\n").unwrap_or(&literal),
        "{}-{stage}",
        name(f.profile)
    );
    let frame = submitted_operation_reply(f, session, now, entropy);
    assert_eq!(frame.as_bytes(), text(&row, "local_reply_json").as_bytes());
    let mut framed = (frame.as_bytes().len() as u32).to_be_bytes().to_vec();
    framed.extend(frame.as_bytes());
    assert_eq!(framed, bytes(text(&row, "local_frame_hex")));
}

#[test]
fn independent_submit_sign_cancel_bytes_replay_and_history_are_owned_end_to_end() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for change in [false, true] {
            let mut f = if change {
                scoped(profile)
            } else {
                Fixture::new(profile)
            };
            let mut entropy = FixedEntropy::new();
            let session = prepare(&mut f, change, &mut entropy);
            let original = payment(&f.wallet).preview.clone();
            let original_marker = f
                .wallet
                .authority()
                .unwrap()
                .live_preparation
                .as_ref()
                .unwrap()
                .1
                .clone();
            intent(&mut f, &session, &mut entropy);
            let now = f.sample(3_000_000_000);
            expect(
                &mut f,
                &session,
                change,
                "ready-unsigned",
                &now,
                &mut entropy,
            );
            // Persisted intent, not the live descriptor/session, owns signing.
            {
                let _retired_session = session;
            }
            let work = f.wallet.sign_ready_start(&f.store, &now).unwrap().unwrap();
            assert_eq!(format!("{work:?}"), "SignWork(..)");
            assert!(payment(&f.wallet).signed.is_none());
            let after_work = f.sample(4_000_000_000);
            f.wallet
                .finish_sign_ready_with(work, &f.store, &after_work, &mut entropy, ordinary_publish)
                .unwrap();
            let session = agent(&mut f.wallet, &f.store, &after_work);
            expect(
                &mut f,
                &session,
                change,
                "ready-signed",
                &after_work,
                &mut entropy,
            );
            let fixed = payment(&f.wallet).signed.clone().unwrap();
            assert_eq!(format!("{fixed:?}"), "SignedEvidence(..)");
            assert_eq!(payment(&f.wallet).preview, original);
            assert_eq!(
                after_work.elapsed_since(&original_marker).unwrap().1,
                Duration::from_secs(3)
            );
            assert!(
                f.wallet
                    .sign_ready_start(&f.store, &after_work)
                    .unwrap()
                    .is_none()
            );
            let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
            assert_eq!(
                f.wallet
                    .submit_intent_with(
                        &session,
                        submit(profile),
                        &f.store,
                        &after_work,
                        &mut entropy,
                        ordinary_publish
                    )
                    .unwrap(),
                OP
            );
            assert_eq!(
                fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
                raw,
                "replay does not publish or sign again"
            );
            // The common publisher must reject even a structurally valid
            // unsigned Ready candidate that strips already fixed bytes.
            let mut candidate = f.wallet.authority().unwrap().state.clone();
            detail_mut(&mut candidate, OP).unwrap().signed = None;
            assert!(candidate.encode().is_ok());
            assert!(matches!(
                f.wallet.commit_payment_candidate(
                    candidate,
                    Some(after_work.utc()),
                    &mut entropy,
                    ordinary_publish
                ),
                Err(Error::InvalidState)
            ));
            let mut candidate = f.wallet.authority().unwrap().state.clone();
            let detail = detail_mut(&mut candidate, OP).unwrap();
            detail.signed = None;
            detail.submission_requested = false;
            detail.state = PaymentState::Prepared;
            candidate
                .authority
                .request_bindings
                .retain(|binding| binding.effect_tag != EffectTag::Submit);
            assert!(candidate.encode().is_ok());
            assert!(matches!(
                f.wallet.commit_payment_candidate(
                    candidate,
                    Some(after_work.utc()),
                    &mut entropy,
                    ordinary_publish
                ),
                Err(Error::InvalidState)
            ));
            if change {
                let mut candidate = f.wallet.authority().unwrap().state.clone();
                let replacement = [0x7c; 16];
                assert!(
                    candidate
                        .allocations
                        .iter()
                        .all(|allocation| allocation.id != replacement)
                );
                let detail = detail_mut(&mut candidate, OP).unwrap();
                let preview = detail.preview.as_mut().unwrap();
                let change = preview.change.as_mut().unwrap();
                let original_allocation = change.allocation_id;
                change.allocation_id = replacement;
                detail.preview_digest = Some(preview.digest().unwrap());
                candidate
                    .allocations
                    .iter_mut()
                    .find(|allocation| allocation.id == original_allocation)
                    .unwrap()
                    .id = replacement;
                // Only authority allocation identity/preview bytes changed;
                // transaction scripts, amounts and every signature stay valid.
                State::decode(
                    &candidate.encode().unwrap(),
                    &f.wallet.authority().unwrap().header,
                )
                .unwrap();
                assert!(matches!(
                    f.wallet.commit_payment_candidate(
                        candidate,
                        Some(after_work.utc()),
                        &mut entropy,
                        ordinary_publish
                    ),
                    Err(Error::InvalidState)
                ));
            }
            assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
            assert_eq!(payment(&f.wallet).signed.as_ref(), Some(&fixed));
            let own = owner(&mut f.wallet);
            let cancel_time = f.sample(5_000_000_000);
            f.wallet
                .cancel_with(
                    ReadSession::Owner(&own),
                    OperationRequest {
                        request_key: std::array::from_fn(|i| 0xe0 + i as u8),
                        ..submit(profile)
                    },
                    Some(&f.store),
                    Some(&cancel_time),
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            expect(
                &mut f,
                &session,
                change,
                "closed-signed",
                &cancel_time,
                &mut entropy,
            );
            assert_eq!(payment(&f.wallet).signed.as_ref(), Some(&fixed));
            let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
            let mut candidate = f.wallet.authority().unwrap().state.clone();
            let resurrected = detail_mut(&mut candidate, OP).unwrap();
            resurrected.state = PaymentState::Ready;
            resurrected.closure_reason = None;
            candidate
                .authority
                .request_bindings
                .retain(|binding| binding.effect_tag != EffectTag::Cancel);
            assert!(candidate.encode().is_ok());
            State::decode(
                &candidate.encode().unwrap(),
                &f.wallet.authority().unwrap().header,
            )
            .unwrap();
            assert!(matches!(
                f.wallet.commit_payment_candidate(
                    candidate,
                    Some(cancel_time.utc()),
                    &mut entropy,
                    ordinary_publish
                ),
                Err(Error::InvalidState)
            ));
            assert_eq!(
                fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
                raw,
                "closed history cannot regain its hold"
            );
            assert_eq!(
                f.wallet
                    .submit_intent_with(
                        &session,
                        submit(profile),
                        &f.store,
                        &cancel_time,
                        &mut entropy,
                        ordinary_publish
                    )
                    .unwrap(),
                OP
            );
            assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
            let fresh = OperationRequest {
                request_key: [0x73; 32],
                ..submit(profile)
            };
            assert!(matches!(
                f.wallet.submit_intent_with(
                    &session,
                    fresh,
                    &f.store,
                    &cancel_time,
                    &mut entropy,
                    ordinary_publish
                ),
                Err(Error::RetainedRefusal(PublicErrorCode::StaleState))
            ));
            let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
            assert!(matches!(
                f.wallet.submit_intent_with(
                    &session,
                    fresh,
                    &f.store,
                    &cancel_time,
                    &mut entropy,
                    ordinary_publish
                ),
                Err(Error::RetainedRefusal(PublicErrorCode::StaleState))
            ));
            assert!(matches!(
                f.wallet.submit_intent_with(
                    &session,
                    OperationRequest {
                        operation_id: [0xab; 16],
                        ..submit(profile)
                    },
                    &f.store,
                    &cancel_time,
                    &mut entropy,
                    ordinary_publish
                ),
                Err(Error::RequestConflict)
            ));
            assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
        }
    }
}

#[test]
fn post_work_peer_and_original_preparation_lifetimes_cannot_be_renewed_by_submit() {
    let mut f = scoped(Profile::Mainnet);
    let mut entropy = FixedEntropy::new();
    let session = prepare(&mut f, true, &mut entropy);
    intent(&mut f, &session, &mut entropy);
    let before = f.sample(4_000_000_000);
    let work = f
        .wallet
        .sign_ready_start(&f.store, &before)
        .unwrap()
        .unwrap();
    let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    let exact_peer_limit = f.sample(60_000_000_000);
    f.wallet
        .payment_current_with(&f.store, OP, &exact_peer_limit)
        .unwrap();
    // The frozen policy permits exactly60seconds; the first extra monotonic
    // nanosecond must discard already-computed bytes without a publication.
    let stale_peer = f.sample(60_000_000_001);
    f.wallet
        .finish_sign_ready_with(work, &f.store, &stale_peer, &mut entropy, ordinary_publish)
        .unwrap();
    assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
    assert_eq!(payment(&f.wallet).state, PaymentState::Ready);
    assert!(payment(&f.wallet).signed.is_none());
    assert!(
        f.wallet
            .sign_ready_start(&f.store, &stale_peer)
            .unwrap()
            .is_none()
    );
    let just_before = f.sample(300_999_999_999);
    f.wallet
        .complete_sync(f.store.chain(), &just_before, &just_before)
        .unwrap();
    let work = f
        .wallet
        .sign_ready_start(&f.store, &just_before)
        .unwrap()
        .unwrap();
    let due = f.sample(301_000_000_000);
    f.wallet
        .finish_sign_ready_with(work, &f.store, &due, &mut entropy, ordinary_publish)
        .unwrap();
    assert_eq!(
        payment(&f.wallet).closure_reason,
        Some(ClosureReason::Expired)
    );
    assert!(payment(&f.wallet).signed.is_none());
    assert!(f.wallet.authority().unwrap().live_preparation.is_none());
}

#[test]
fn fixation_publication_failure_and_uncertainty_keep_intent_and_never_resume_on_reopen() {
    let mut f = scoped(Profile::Mainnet);
    let mut entropy = FixedEntropy::new();
    let session = prepare(&mut f, true, &mut entropy);
    intent(&mut f, &session, &mut entropy);
    let now = f.sample(4_000_000_000);
    let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    let work = f.wallet.sign_ready_start(&f.store, &now).unwrap().unwrap();
    assert!(matches!(
        f.wallet
            .finish_sign_ready_with(work, &f.store, &now, &mut entropy, before),
        Err(Error::Storage(_))
    ));
    assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
    assert!(payment(&f.wallet).signed.is_none());
    // An ordinary failed publisher conservatively retires live peer proof.
    // Only actual synchronization may supply it again; retained intent alone
    // must not make another signing attempt eligible.
    assert!(f.wallet.authority().unwrap().proof.is_none());
    assert!(f.wallet.sign_ready_start(&f.store, &now).unwrap().is_none());
    f.wallet.complete_sync(f.store.chain(), &now, &now).unwrap();
    let work = f.wallet.sign_ready_start(&f.store, &now).unwrap().unwrap();
    assert!(matches!(
        f.wallet
            .finish_sign_ready_with(work, &f.store, &now, &mut entropy, after),
        Err(Error::DurabilityUncertain(_))
    ));
    assert!(f.wallet.is_locked());
    assert!(f.wallet.durability_uncertain());
    let (header, plain) = disk(&f.scratch, f.profile);
    let published = State::decode(&plain, &header).unwrap();
    let published = published
        .authority
        .operations
        .iter()
        .find_map(|op| match &op.detail {
            OperationDetail::Payment(p) => p.signed.clone(),
            _ => None,
        })
        .unwrap();
    drop(f.wallet);
    let mut wallet = Wallet::open(&f.scratch.0.join("w"), f.profile).unwrap();
    wallet
        .unlock_with(PASS, &mut entropy, ordinary_publish)
        .unwrap();
    assert_eq!(
        payment(&wallet).closure_reason,
        Some(ClosureReason::RestartInvalidated)
    );
    assert_eq!(payment(&wallet).signed.as_ref(), Some(&published));
    assert!(wallet.authority().unwrap().live_preparation.is_none());
    assert!(wallet.sign_ready_start(&f.store, &now).unwrap().is_none());
}

#[test]
fn retained_submit_refusals_extra_ready_keys_and_temporary_loss_preserve_one_intention() {
    let mut f = Fixture::new(Profile::Mainnet);
    let mut entropy = FixedEntropy::new();
    let session = prepare(&mut f, false, &mut entropy);
    let references = data("submission-retained-bindings-v1.json");
    let cases = rows(field(&references, "cases"));
    let binding = field(&cases[0], "binding");
    let mut candidate = f.wallet.authority().unwrap().state.clone();
    candidate.authority.request_bindings.push(RequestBinding {
        principal_id: bytes(text(binding, "principal_id")).try_into().unwrap(),
        effect_tag: EffectTag::Submit,
        request_key: bytes(text(binding, "request_key")).try_into().unwrap(),
        request_format: 1,
        canonical_payload: bytes(text(binding, "canonical_payload_hex")),
        payload_digest: bytes(text(binding, "payload_digest")).try_into().unwrap(),
        result: BindingResult::Refused {
            code: PublicErrorCode::UnsupportedData,
        },
    });
    let now = f.sample(2_000_000_000);
    f.wallet
        .commit_payment_candidate(candidate, Some(now.utc()), &mut entropy, ordinary_publish)
        .unwrap();
    let refused = OperationRequest {
        request_key: [0x76; 32],
        ..submit(f.profile)
    };
    let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    assert!(matches!(
        f.wallet.submit_intent_with(
            &session,
            refused,
            &f.store,
            &now,
            &mut entropy,
            ordinary_publish
        ),
        Err(Error::RetainedRefusal(PublicErrorCode::UnsupportedData))
    ));
    assert!(matches!(
        f.wallet.submit_intent_with(
            &session,
            OperationRequest {
                operation_id: [0x7a; 16],
                ..refused
            },
            &f.store,
            &now,
            &mut entropy,
            ordinary_publish
        ),
        Err(Error::RequestConflict)
    ));
    assert!(matches!(
        f.wallet.submit_intent_with(
            &session,
            OperationRequest {
                operation_id: [0x7a; 16],
                request_key: [0x7b; 32],
                ..refused
            },
            &f.store,
            &now,
            &mut entropy,
            ordinary_publish
        ),
        Err(Error::AuthorityUnavailable)
    ));
    assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
    intent(&mut f, &session, &mut entropy);
    let marker = f
        .wallet
        .authority()
        .unwrap()
        .live_preparation
        .as_ref()
        .unwrap()
        .1
        .clone();
    let deadline = payment(&f.wallet).preparation_expires_at_utc;
    let revision = f.wallet.authority().unwrap().state.restriction_revision;
    let next = OperationRequest {
        request_key: [0x75; 32],
        ..submit(f.profile)
    };
    let now = f.sample(4_000_000_000);
    f.wallet
        .submit_intent_with(
            &session,
            next,
            &f.store,
            &now,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    assert_eq!(
        f.wallet.authority().unwrap().state.restriction_revision,
        revision
    );
    assert_eq!(payment(&f.wallet).preparation_expires_at_utc, deadline);
    let (_, plain) = disk(&f.scratch, f.profile);
    let root = json::parse(&plain, Limits::SNAPSHOT).unwrap();
    let actual = rows(field(&root, "request_bindings"))
        .iter()
        .find(|binding| {
            text(binding, "effect_tag") == "4" && text(binding, "request_key") == "75".repeat(32)
        })
        .unwrap();
    assert_eq!(actual, field(&cases[2], "binding"));
    let work = f.wallet.sign_ready_start(&f.store, &now).unwrap().unwrap();
    f.wallet.interrupt_sync(Availability::Unavailable).unwrap();
    let raw = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    let after = f.sample(5_000_000_000);
    f.wallet
        .finish_sign_ready_with(work, &f.store, &after, &mut entropy, ordinary_publish)
        .unwrap();
    assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), raw);
    assert!(payment(&f.wallet).signed.is_none());
    assert_eq!(payment(&f.wallet).state, PaymentState::Ready);
    assert!(
        f.wallet
            .sign_ready_start(&f.store, &after)
            .unwrap()
            .is_none()
    );
    f.wallet
        .complete_sync(f.store.chain(), &after, &after)
        .unwrap();
    assert_eq!(
        after.elapsed_since(&marker).unwrap().1,
        Duration::from_secs(4)
    );
    let work = f
        .wallet
        .sign_ready_start(&f.store, &after)
        .unwrap()
        .unwrap();
    f.wallet
        .finish_sign_ready_with(work, &f.store, &after, &mut entropy, ordinary_publish)
        .unwrap();
    assert!(payment(&f.wallet).signed.is_some());
    let own = owner(&mut f.wallet);
    f.wallet
        .cancel_with(
            ReadSession::Owner(&own),
            OperationRequest {
                request_key: [0x77; 32],
                ..submit(f.profile)
            },
            Some(&f.store),
            Some(&after),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    let closed = OperationRequest {
        request_key: [0x74; 32],
        ..submit(f.profile)
    };
    assert!(matches!(
        f.wallet.submit_intent_with(
            &session,
            closed,
            &f.store,
            &after,
            &mut entropy,
            ordinary_publish
        ),
        Err(Error::RetainedRefusal(PublicErrorCode::StaleState))
    ));
    let (_, plain) = disk(&f.scratch, f.profile);
    let root = json::parse(&plain, Limits::SNAPSHOT).unwrap();
    let actual = rows(field(&root, "request_bindings"))
        .iter()
        .find(|binding| {
            text(binding, "effect_tag") == "4" && text(binding, "request_key") == "74".repeat(32)
        })
        .unwrap();
    assert_eq!(actual, field(&cases[3], "binding"));
}

#[test]
fn ready_custody_authority_watch_spend_and_restart_reducers_retain_fixed_history() {
    for event in [
        "rotate",
        "revoke",
        "grant-expiry",
        "lock",
        "watch",
        "spent",
        "restart-unsigned",
        "rekey",
    ] {
        let mut f = Fixture::new(Profile::Mainnet);
        let mut entropy = FixedEntropy::new();
        let (session, principal, generation) = if event == "grant-expiry" {
            let expiry = f.utc + 10;
            (
                super::lifecycle::secondary(&mut f, 63, Some(expiry), 1_000_000_000, [0x55; 16]),
                [0x55; 16],
                1,
            )
        } else {
            let now = f.sample(1_000_000_000);
            (agent(&mut f.wallet, &f.store, &now), [0x11; 16], 2)
        };
        let now = f.sample(1_000_000_000);
        let PrepareAdmission::Planned(work) = f
            .wallet
            .prepare_start_with(
                &session,
                request(f.profile, "no-change"),
                &f.store,
                &now,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap()
        else {
            panic!("new preparation")
        };
        let now = f.sample(2_000_000_000);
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
        intent(&mut f, &session, &mut entropy);
        let marker = f
            .wallet
            .authority()
            .unwrap()
            .live_preparation
            .as_ref()
            .unwrap()
            .1
            .clone();
        if event != "restart-unsigned" {
            let now = f.sample(4_000_000_000);
            let work = f.wallet.sign_ready_start(&f.store, &now).unwrap().unwrap();
            f.wallet
                .finish_sign_ready_with(work, &f.store, &now, &mut entropy, ordinary_publish)
                .unwrap();
        }
        let prior = payment(&f.wallet).clone();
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
        let own = owner(&mut f.wallet);
        let now = f.sample(if event == "grant-expiry" {
            10_000_000_000
        } else {
            5_000_000_000
        });
        let expected_reason = match event {
            "rotate" => {
                f.wallet
                    .rotate_integration_with(
                        &own,
                        Rotation {
                            wallet_id: submit(f.profile).wallet_id,
                            request_key: [0x62; 32],
                            integration_id: principal,
                            expected_credential_generation: generation,
                        },
                        Some(&now),
                        &mut entropy,
                        ordinary_publish,
                    )
                    .unwrap();
                ClosureReason::AuthorizationInvalidated
            }
            "revoke" => {
                f.wallet
                    .revoke_integration_with(
                        &own,
                        Revocation {
                            wallet_id: submit(f.profile).wallet_id,
                            request_key: [0x63; 32],
                            integration_id: principal,
                        },
                        Some(&now),
                        &mut entropy,
                        ordinary_publish,
                    )
                    .unwrap();
                ClosureReason::AuthorizationInvalidated
            }
            "grant-expiry" => {
                f.wallet
                    .maintain_expiry_with(&now, &mut entropy, ordinary_publish)
                    .unwrap();
                ClosureReason::AuthorizationInvalidated
            }
            "lock" => {
                f.wallet
                    .close_preparations_for_lock_with(Some(&now), &mut entropy, ordinary_publish)
                    .unwrap();
                f.wallet.lock();
                ClosureReason::AuthorizationInvalidated
            }
            "watch" => {
                entropy.ids = VecDeque::from([[0x76; 16], [0x77; 16]]);
                f.wallet
                    .receive_with(
                        request(f.profile, "change").account_id,
                        f.profile,
                        [0x78; 32],
                        Clock::Healthy(now.utc()),
                        &mut entropy,
                        ordinary_publish,
                    )
                    .unwrap();
                ClosureReason::FailedUnsubmitted
            }
            "spent" => {
                // Parser/reducer composition only: this exposed body is
                // unmined and does not establish real-chain spending.
                let body = bytes(
                    include_str!("../../../../tests/fixtures/payment-selected-spend-v1.block.hex")
                        .trim(),
                );
                let expected: &[u8; 80] = body[..80].try_into().unwrap();
                let block =
                    crate::block::Block::parse(&body, expected, crate::block::Limits::default())
                        .unwrap();
                let mut candidate = f.wallet.authority().unwrap().state.clone();
                assert!(invalidate_spent(&mut candidate, &block).unwrap());
                f.wallet
                    .commit_payment_candidate(
                        candidate,
                        Some(now.utc()),
                        &mut entropy,
                        ordinary_publish,
                    )
                    .unwrap();
                ClosureReason::FailedUnsubmitted
            }
            "restart-unsigned" => {
                f.wallet.lock();
                f.wallet
                    .unlock_with(PASS, &mut entropy, ordinary_publish)
                    .unwrap();
                ClosureReason::RestartInvalidated
            }
            "rekey" => {
                f.wallet
                    .rotate_with(
                        PASS,
                        Clock::Healthy(now.utc()),
                        &mut entropy,
                        ordinary_publish,
                    )
                    .unwrap();
                assert_eq!(payment(&f.wallet), &prior, "rekey retains the fixed record");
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
                let due = f.sample(301_000_000_000);
                f.wallet
                    .maintain_expiry_with(&due, &mut entropy, ordinary_publish)
                    .unwrap();
                let closed = payment(&f.wallet);
                assert_eq!(closed.closure_reason, Some(ClosureReason::Expired));
                assert_eq!(closed.signed, prior.signed);
                assert_eq!(closed.preview, prior.preview);
                continue;
            }
            _ => unreachable!(),
        };
        let (header, plain) = disk(&f.scratch, f.profile);
        let state = State::decode(&plain, &header).unwrap();
        let operation = state
            .authority
            .operations
            .iter()
            .find(|op| op.operation_id == OP)
            .unwrap();
        let OperationDetail::Payment(closed) = &operation.detail else {
            panic!("payment")
        };
        assert_eq!(closed.state, PaymentState::ClosedUnsubmitted, "{event}");
        assert_eq!(closed.closure_reason, Some(expected_reason), "{event}");
        assert!(closed.submission_requested);
        assert_eq!(closed.signed, prior.signed, "{event} fixed bytes");
        assert_eq!(closed.preview, prior.preview, "{event} fixed preview");
        assert_eq!(
            operation.request_binding_digest,
            origin.request_binding_digest
        );
        assert_eq!(operation.origin_principal_id, origin.origin_principal_id);
        assert_eq!(active_id(&state), None);
        assert!(state.authority.request_bindings.iter().any(|binding| binding.effect_tag == EffectTag::Submit
            && matches!(binding.result, BindingResult::Operation { operation_id } if operation_id == OP)));
    }
}

#[test]
fn owned_signing_uses_fixed_mixed_inputs_including_an_unallocated_watched_change_path() {
    let mut f = scoped(Profile::Mainnet);
    let mut entropy = FixedEntropy::new();
    let answers = data("submission-signing-v1.json");
    let answer = rows(field(&answers, "cases"))
        .iter()
        .find(|row| text(row, "id") == "mainnet-mixed-watched-input")
        .unwrap();
    let now = f.sample(1_000_000_000);
    let session = agent(&mut f.wallet, &f.store, &now);
    let command = PrepareRequest {
        amount_sat: 73_670,
        ..request(f.profile, "change")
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
        panic!("new mixed-input plan")
    };
    let now = f.sample(2_000_000_000);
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
    let preview = payment(&f.wallet).preview.as_ref().unwrap();
    assert_eq!(
        preview.canonical_bytes().unwrap(),
        text(answer, "preview_json").as_bytes()
    );
    assert_eq!(preview.inputs.len(), 81);
    assert!(
        preview
            .inputs
            .iter()
            .any(|input| input.chain == DerivationChain::Change && input.child_index == 1)
    );
    assert!(
        !preview
            .inputs
            .iter()
            .any(|input| input.chain == DerivationChain::Change && input.child_index == 63)
    );
    assert_eq!(f.wallet.authority().unwrap().state.change_next, 1);
    intent(&mut f, &session, &mut entropy);
    {
        let _retired_session = session;
    }
    let now = f.sample(3_000_000_000);
    let work = f.wallet.sign_ready_start(&f.store, &now).unwrap().unwrap();
    let after_work = f.sample(4_000_000_000);
    f.wallet
        .finish_sign_ready_with(work, &f.store, &after_work, &mut entropy, ordinary_publish)
        .unwrap();
    let signed = payment(&f.wallet).signed.as_ref().unwrap();
    assert_eq!(signed.bytes, bytes(text(answer, "signed_transaction_hex")));
    assert_eq!(
        signed.digest.as_slice(),
        bytes(text(answer, "signed_transaction_digest"))
    );
    assert_eq!(signed.txid.as_slice(), bytes(text(answer, "txid_wire")));
    assert_eq!(f.wallet.authority().unwrap().state.change_next, 1);
    assert_eq!(
        f.wallet.authority().unwrap().state.change_watch_next,
        Some(64)
    );
    assert!(f.wallet.authority().unwrap().state.scan.complete());
    assert_eq!(
        reserved_outpoint(
            &f.wallet.authority().unwrap().state,
            &payment(&f.wallet)
                .preview
                .as_ref()
                .unwrap()
                .inputs
                .iter()
                .find(|input| input.chain == DerivationChain::Change)
                .unwrap()
                .outpoint
        ),
        Some(OP)
    );
}
