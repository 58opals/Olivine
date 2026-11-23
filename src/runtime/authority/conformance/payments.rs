//! Private accepted-time production dispatch, not a real-clock positive payment.
use super::*;
use crate::runtime::conformance::array;
use crate::wallet::OperationRequest;
use crate::wallet::payments::conformance as pc;

mod approval;
mod cli;
mod confirmation;
mod m4e;
mod relay;
mod retry;

fn row<'a>(data: &'a Value, id: &str) -> &'a Value {
    array(field(data, "cases"))
        .iter()
        .find(|r| text(r, "id") == id)
        .unwrap()
}
fn rrequest(command: Command) -> Request {
    Request {
        id: wire::CorrelationId::new("r").unwrap(),
        command,
    }
}

#[test]
fn mainnet_https_refuses_payment_grants_and_existing_client_effects() {
    use crate::local_protocol::{PaymentPolicy, PolicyRequest};
    let profile = Profile::Mainnet;
    let (scratch, store) = pc::directory(profile, true);
    let source = crate::chain_https::ChainSource::new(
        "https://tip.example/info/",
        "https://headers.example/headers/",
        "https://bodies.example/block/{hash}/block.bin",
    )
    .unwrap();
    let dir = scratch.0.join("w");
    let mut runtime = unlock_existing(
        Runtime::open_https(
            Config {
                profile,
                state_dir: dir.clone(),
                peer: "127.0.0.1:0".parse().unwrap(),
                headers: Some(store),
            },
            source,
            None,
        )
        .unwrap(),
    );
    let a = &mut runtime.authority;
    let utc = a.wallet.effect_floor().unwrap();
    let (mut clock, instant) = clock(a, utc);
    let now = sample(&mut clock, a, utc, instant, 0);
    let owner = owner_session(a, Some(&now));
    let actor = agent_session(a, &now);
    let info = a.wallet.info().unwrap();
    let before = saved(a);
    let snapshot = fs::read(dir.join("wallet.oliv")).unwrap();
    let mut entropy = pc::FixedEntropy::new();
    for (session, command) in [
        (
            &owner,
            Command::EnrollIntegration(wallet::Enrollment {
                wallet_id: info.wallet_id,
                account_id: info.account_id,
                profile,
                request_key: [0xd0; 32],
                capabilities: 63,
                expires_at: None,
            }),
        ),
        (
            &owner,
            Command::SetPaymentPolicy(PolicyRequest {
                wallet_id: info.wallet_id,
                request_key: [0xd1; 32],
                expected_policy_revision: before.policy_revision,
                policy: PaymentPolicy::ApprovalRequired,
            }),
        ),
        (
            &actor,
            Command::PreparePayment(pc::request(profile, "change")),
        ),
        (
            &actor,
            Command::SubmitPayment(OperationRequest {
                wallet_id: info.wallet_id,
                operation_id: pc::OP,
                request_key: [0xd2; 32],
            }),
        ),
    ] {
        let (reply, recipe) =
            ok(a.dispatch_with(session, rrequest(command), Some(&now), &mut entropy));
        assert_eq!(error(&reply), RefusalCode::Unavailable);
        assert!(!recipe.defers_signing());
    }
    assert!(a.relay.is_none());
    assert_eq!(fs::read(dir.join("wallet.oliv")).unwrap(), snapshot);
}

#[test]
fn exact_prepared_and_clock_safe_cancel_use_real_dispatch_and_original_key() {
    let previews = json::parse(
        include_bytes!("../../../../tests/fixtures/payment-previews-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let states = json::parse(
        include_bytes!("../../../../tests/fixtures/payment-states-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (scratch, store) = pc::directory(profile, false);
        let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut runtime = unlock_existing(
            Runtime::open(Config {
                profile,
                state_dir: scratch.0.join("w"),
                peer: peer.local_addr().unwrap(),
                headers: Some(store),
            })
            .unwrap(),
        );
        let a = &mut runtime.authority;
        let utc = a.wallet.effect_floor().unwrap();
        let (mut monitor, instant) = clock(a, utc);
        let initial = sample(&mut monitor, a, utc, instant, 0);
        a.wallet
            .complete_sync(a.headers.as_ref().unwrap().chain(), &initial, &initial)
            .unwrap();
        assert_eq!(
            pc::disk(&scratch, profile).1,
            pc::literal(profile, "current-base")
        );
        let before = sample(&mut monitor, a, utc, instant, 1_000_000_000);
        let actor = agent_session(a, &before);
        let mut entropy = pc::FixedEntropy::new();
        let command = pc::request(profile, "change");
        let admission = a
            .start_prepare_with(&actor, command, Some(&before), &mut entropy)
            .unwrap();
        assert_eq!(
            pc::disk(&scratch, profile).1,
            pc::literal(profile, "preparing")
        );
        let after = sample(&mut monitor, a, utc, instant, 2_000_000_000);
        let (frame, recipe) = ok(a.prepare_reply_with(
            &actor,
            wire::CorrelationId::new("r").unwrap(),
            command,
            admission,
            Some(&after),
            &mut entropy,
        ));
        let expected = row(&previews, &format!("{}-change", pc::name(profile)));
        assert_eq!(
            frame.as_bytes(),
            text(expected, "local_reply_json").as_bytes()
        );
        assert!(
            a.check_reply_time_with(&actor, &recipe, Some(&after), &mut entropy)
                .is_ok()
        );
        assert_eq!(
            pc::disk(&scratch, profile).1,
            pc::literal(profile, "prepared")
        );
        let owner = owner_session(a, None);
        let after = sample(&mut monitor, a, utc, instant, 3_000_000_000);
        let cancel = OperationRequest {
            wallet_id: command.wallet_id,
            operation_id: pc::OP,
            request_key: std::array::from_fn(|i| 0xe0 + i as u8),
        };
        let (frame, recipe) = ok(a.dispatch_with(
            &owner,
            rrequest(Command::CancelOperation(cancel)),
            Some(&after),
            &mut entropy,
        ));
        let expected = row(&states, &format!("{}-cancelled", pc::name(profile)));
        assert_eq!(
            frame.as_bytes(),
            text(expected, "local_reply_json").as_bytes()
        );
        assert!(
            a.check_reply_time_with(&owner, &recipe, None, &mut entropy)
                .is_ok()
        );
        assert_eq!(
            pc::disk(&scratch, profile).1,
            pc::literal(profile, "cancelled")
        );
        let secret_free = std::str::from_utf8(frame.as_bytes()).unwrap();
        for forbidden in ["seed", "child_index", "public_key", "signed_transaction"] {
            assert!(!secret_free.contains(forbidden));
        }
        let before_bytes = std::fs::read(scratch.0.join("w/wallet.oliv")).unwrap();
        let (replay, recipe) = ok(a.dispatch_with(
            &owner,
            rrequest(Command::CancelOperation(cancel)),
            None,
            &mut entropy,
        ));
        assert_eq!(replay.as_bytes(), frame.as_bytes());
        assert!(
            a.check_reply_time_with(&owner, &recipe, None, &mut entropy)
                .is_ok()
        );
        assert_eq!(
            std::fs::read(scratch.0.join("w/wallet.oliv")).unwrap(),
            before_bytes
        );
    }
}

#[test]
fn active_payment_runtime_lock_and_shutdown_close_before_specific_acknowledgment() {
    for line in include_str!("../../../../tests/fixtures/payment-control-closures-v1.tsv")
        .lines()
        .filter(|s| !s.starts_with('#'))
        .skip(1)
    {
        let r = line.split('\t').collect::<Vec<_>>();
        assert_eq!(r.len(), 6);
        let profile = if r[0] == "1" {
            Profile::Mainnet
        } else {
            Profile::Chipnet
        };
        let (scratch, store) = pc::directory(profile, false);
        let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut runtime = unlock_existing(
            Runtime::open(Config {
                profile,
                state_dir: scratch.0.join("w"),
                peer: peer.local_addr().unwrap(),
                headers: Some(store),
            })
            .unwrap(),
        );
        let a = &mut runtime.authority;
        let utc = a.wallet.effect_floor().unwrap();
        let (mut monitor, instant) = clock(a, utc);
        let initial = sample(&mut monitor, a, utc, instant, 0);
        a.wallet
            .complete_sync(a.headers.as_ref().unwrap().chain(), &initial, &initial)
            .unwrap();
        let before = sample(&mut monitor, a, utc, instant, 1_000_000_000);
        let actor = agent_session(a, &before);
        let mut entropy = pc::FixedEntropy::new();
        let command = pc::request(profile, "change");
        let admission = a
            .start_prepare_with(&actor, command, Some(&before), &mut entropy)
            .unwrap();
        let after = sample(&mut monitor, a, utc, instant, 2_000_000_000);
        let _ = ok(a.prepare_reply_with(
            &actor,
            wire::CorrelationId::new("r").unwrap(),
            command,
            admission,
            Some(&after),
            &mut entropy,
        ));
        let owner = owner_session(a, None);
        let command = if r[1] == "lock" {
            Command::Lock
        } else {
            Command::Shutdown
        };
        let (frame, recipe) = ok(a.dispatch_with(&owner, rrequest(command), None, &mut entropy));
        assert_eq!(frame.as_bytes(), pc::bytes(r[5]));
        assert!(a.wallet.is_locked());
        assert!(recipe.retires_connection() && recipe.retires_others());
        let (header, actual) = pc::disk(&scratch, profile);
        assert_eq!(header.sequence, r[3].parse::<u64>().unwrap());
        let expected =
            std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(r[2])).unwrap();
        assert_eq!(
            actual,
            expected.strip_suffix(b"\n").unwrap(),
            "closure is durable before ack"
        );
        assert!(
            a.check_reply_time_with(&owner, &recipe, None, &mut entropy)
                .is_ok(),
            "specific post-transition ack survives only its private exception"
        );
        assert_eq!(
            a.phase(),
            if r[1] == "lock" {
                ProcessState::Locked
            } else {
                ProcessState::Stopping
            }
        );
    }
}

fn submission_literal(profile: Profile, stage: &str) -> Vec<u8> {
    fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "tests/fixtures/submission-{}-change-{stage}-plaintext-v1.json",
            pc::name(profile)
        )),
    )
    .unwrap()
}

// These conditional kernels retain the frozen legacy watch scope. Warm-up
// reconciles that scope; refilling receive coverage would require real backfill
// and invalidate their independent exact-state vectors.
fn submission_runtime(profile: Profile, capabilities: u32) -> (pc::Scratch, Runtime) {
    let (scratch, store) = pc::directory(profile, false);
    let prefix = format!("{}-schema3-input\t", pc::name(profile));
    let input = include_str!("../../../../tests/fixtures/coverage-input-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap()
        .split('\t')
        .collect::<Vec<_>>();
    let mut envelope = pc::bytes(input[11]);
    if capabilities != 63 {
        // A separate valid pre-payment grant input, not a capability-edit
        // handler or an invalid rewrite of accepted submit history.
        let mut header = Header::parse(&envelope, profile, Kind::Snapshot).unwrap();
        let mut state = State::decode(&pc::bytes(input[10]), &header).unwrap();
        state.authority.grants[0].capabilities = capabilities;
        let enrollment = state
            .authority
            .request_bindings
            .iter_mut()
            .find(|binding| {
                binding.effect_tag == EffectTag::EnrollIntegration
                    && matches!(
                        &binding.result,
                        BindingResult::CredentialIssued {
                            integration_id,
                            credential_generation: 1,
                            ..
                        } if *integration_id == [0x11; 16]
                    )
            })
            .unwrap();
        // Construct a coherent alternative input, not an independent mask-47
        // fixture or a runtime mutation of an immutable historical grant.
        // Its original enrollment must declare the same capabilities.
        assert_eq!(enrollment.canonical_payload.len(), 33);
        assert_eq!(&enrollment.canonical_payload[20..24], &63u32.to_le_bytes());
        enrollment.canonical_payload[20..24].copy_from_slice(&capabilities.to_le_bytes());
        enrollment.payload_digest = crate::authority::binding_digest(
            &state.wallet_id,
            &enrollment.principal_id,
            enrollment.effect_tag,
            &enrollment.request_key,
            enrollment.request_format,
            &enrollment.canonical_payload,
        )
        .unwrap();
        let plain = state.encode().unwrap();
        State::decode(&plain, &header).expect("conditional input preserves the authority graph");
        header.nonce = [0xf4; 24];
        envelope = header.encode(plain.len()).unwrap().to_vec();
        envelope.extend(
            crate::chacha20poly1305::seal(&envelope_key(&header), &header.nonce, &envelope, &plain)
                .unwrap(),
        );
    }
    fs::write(scratch.0.join("w/wallet.oliv"), envelope).unwrap();
    let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let runtime = unlock_existing(
        Runtime::open(Config {
            profile,
            state_dir: scratch.0.join("w"),
            peer: peer.local_addr().unwrap(),
            headers: Some(store),
        })
        .unwrap(),
    );
    (scratch, runtime)
}

#[test]
fn owner_rotation_expires_unsubmitted_preparation_in_its_single_snapshot() {
    use crate::authority::OperationDetail;
    let profile = Profile::Mainnet;
    let (_scratch, mut runtime) = submission_runtime(profile, 63);
    let a = &mut runtime.authority;
    let utc = a.wallet.effect_floor().unwrap();
    let (mut monitor, instant) = clock(a, utc);
    let initial = sample(&mut monitor, a, utc, instant, 0);
    a.wallet
        .sync_reconcile(a.headers.as_ref().unwrap().chain(), &initial)
        .unwrap();
    a.wallet
        .complete_sync(a.headers.as_ref().unwrap().chain(), &initial, &initial)
        .unwrap();
    let before = sample(&mut monitor, a, utc, instant, 1_000_000_000);
    let actor = agent_session(a, &before);
    let mut prepare_entropy = pc::FixedEntropy::new();
    let command = pc::request(profile, "change");
    let admission = a
        .start_prepare_with(&actor, command, Some(&before), &mut prepare_entropy)
        .unwrap();
    let prepared = sample(&mut monitor, a, utc, instant, 2_000_000_000);
    ok(a.prepare_reply_with(
        &actor,
        wire::CorrelationId::new("r").unwrap(),
        command,
        admission,
        Some(&prepared),
        &mut prepare_entropy,
    ));
    let prior = saved(a);
    let payment = prior
        .authority
        .operations
        .iter()
        .find_map(|operation| match &operation.detail {
            OperationDetail::Payment(payment) if operation.operation_id == pc::OP => Some(payment),
            _ => None,
        })
        .unwrap();
    let point = payment.preview.as_ref().unwrap().inputs[0].outpoint;
    assert_eq!(
        crate::wallet::payments::reserved_outpoint(&prior, &point),
        Some(pc::OP)
    );
    let expiry = payment.preparation_expires_at_utc;
    let expired = sample(
        &mut monitor,
        a,
        utc,
        instant,
        (expiry - utc) * 1_000_000_000,
    );
    let owner = owner_session(a, Some(&expired));
    let new_phrase = b"olivine public expired-preparation rotation";
    let mut entropy = FixtureEntropy::new();
    let (_, recipe) = ok(a.dispatch_with(
        &owner,
        rrequest(Command::RotatePassphrase {
            passphrase: wire::UnlockMaterial::from_raw(new_phrase.to_vec()).unwrap(),
        }),
        Some(&expired),
        &mut entropy,
    ));
    ok(a.check_reply_time_with(&owner, &recipe, Some(&expired), &mut entropy));
    let envelope = fs::read(a.spool.join("wallet.oliv")).unwrap();
    let header = Header::parse(&envelope, profile, Kind::Snapshot).unwrap();
    let key = crate::custody::Key::derive(new_phrase, &header.salt).unwrap();
    let state = State::decode(&key.open(&header, &envelope).unwrap(), &header).unwrap();
    let payment = state
        .authority
        .operations
        .iter()
        .find_map(|operation| match &operation.detail {
            OperationDetail::Payment(payment) if operation.operation_id == pc::OP => Some(payment),
            _ => None,
        })
        .unwrap();
    let expected = include_str!("../../../../tests/fixtures/payment-transitions-v1.tsv")
        .lines()
        .find(|line| line.split('\t').next() == Some("prepared-expiry"))
        .unwrap()
        .split('\t')
        .collect::<Vec<_>>();
    assert_eq!(payment.state.as_str(), expected[3]);
    assert_eq!(payment.closure_reason.unwrap().as_str(), expected[4]);
    assert_eq!(payment.blocker.unwrap().as_str(), expected[5]);
    assert_eq!(
        state.sequence - prior.sequence,
        expected[6].parse::<u64>().unwrap()
    );
    assert_eq!(
        state.restriction_revision - prior.restriction_revision,
        expected[7].parse::<u64>().unwrap()
    );
    assert_eq!(state.last_effect, expiry);
    assert_eq!(state.change_next, prior.change_next);
    assert_eq!(
        state
            .allocations
            .iter()
            .map(|allocation| allocation.id)
            .collect::<Vec<_>>(),
        prior
            .allocations
            .iter()
            .map(|allocation| allocation.id)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        state.authority.request_bindings,
        prior.authority.request_bindings
    );
    assert!(payment.attempts.is_empty() && payment.signed.is_none());
    assert!(crate::wallet::payments::active_id(&state).is_none());
    assert!(crate::wallet::payments::reserved_outpoint(&state, &point).is_none());
    assert_eq!(expected[9], "release");
}

#[test]
fn submit_dispatch_is_prompt_intent_and_owned_signing_has_no_caller_session() {
    let states = json::parse(
        include_bytes!("../../../../tests/fixtures/submission-states-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (scratch, mut runtime) = submission_runtime(profile, 63);
        let a = &mut runtime.authority;
        let utc = a.wallet.effect_floor().unwrap();
        let (mut monitor, instant) = clock(a, utc);
        let initial = sample(&mut monitor, a, utc, instant, 0);
        // Reconcile the exact legacy scope, then complete its accepted-time
        // observation. Refilling receive scope would require block backfill;
        // these frozen vectors intentionally retain their original coverage.
        a.wallet
            .sync_reconcile(a.headers.as_ref().unwrap().chain(), &initial)
            .unwrap();
        a.wallet
            .complete_sync(a.headers.as_ref().unwrap().chain(), &initial, &initial)
            .unwrap();
        let before = sample(&mut monitor, a, utc, instant, 1_000_000_000);
        let actor = agent_session(a, &before);
        let mut entropy = pc::FixedEntropy::new();
        let prepare = pc::request(profile, "change");
        let admission = a
            .start_prepare_with(&actor, prepare, Some(&before), &mut entropy)
            .unwrap();
        let prepared = sample(&mut monitor, a, utc, instant, 2_000_000_000);
        let (_, prepare_recipe) = ok(a.prepare_reply_with(
            &actor,
            wire::CorrelationId::new("r").unwrap(),
            prepare,
            admission,
            Some(&prepared),
            &mut entropy,
        ));
        assert!(!prepare_recipe.defers_signing());
        let submit = OperationRequest {
            wallet_id: prepare.wallet_id,
            operation_id: pc::OP,
            request_key: std::array::from_fn(|i| 0xc0 + i as u8),
        };
        let submitted = sample(&mut monitor, a, utc, instant, 3_000_000_000);
        let (frame, mut recipe) = ok(a.dispatch_with(
            &actor,
            rrequest(Command::SubmitPayment(submit)),
            Some(&submitted),
            &mut entropy,
        ));
        let expected = row(
            &states,
            &format!("{}-change-ready-unsigned", pc::name(profile)),
        );
        assert_eq!(
            frame.as_bytes(),
            text(expected, "local_reply_json").as_bytes()
        );
        assert_eq!(
            pc::disk(&scratch, profile).1,
            submission_literal(profile, "ready-unsigned")
        );
        assert_eq!(pc::disk(&scratch, profile).0.sequence, 48);
        assert!(recipe.defers_signing());
        assert!(matches!(
            &recipe.kind,
            ReplyKind::Submission {
                request: ReadRequest::GetOperation {
                    selector: OperationSelector::ByRequest {
                        effect_kind: EffectKind::SubmitPayment,
                        request_key
                    },
                    ..
                },
                ..
            } if *request_key == submit.request_key
        ));
        ok(a.check_reply_with(&actor, &mut recipe, Some(&submitted), &mut entropy));
        ok(a.check_reply_time_with(&actor, &recipe, Some(&submitted), &mut entropy));
        let (read, read_recipe) = ok(a.dispatch_with(
            &actor,
            rrequest(Command::Read(ReadRequest::GetOperation {
                wallet_id: prepare.wallet_id,
                selector: OperationSelector::ByRequest {
                    effect_kind: EffectKind::SubmitPayment,
                    request_key: submit.request_key,
                },
            })),
            Some(&submitted),
            &mut entropy,
        ));
        assert_eq!(read.as_bytes(), frame.as_bytes());
        assert!(
            !read_recipe.defers_signing(),
            "inspection never stalls owned signing"
        );

        // The actual internal signer consumes canonical persisted origin. It
        // neither stores nor receives the descriptor's opaque session.
        {
            let _retired_actor = actor;
        }
        let work = a
            .wallet
            .runtime_sign_ready_start(a.headers.as_ref().unwrap(), &submitted)
            .unwrap()
            .expect("eligible retained intent produces owned signing work");
        let signed = sample(&mut monitor, a, utc, instant, 4_000_000_000);
        a.wallet
            .runtime_sign_ready_finish(work, a.headers.as_ref().unwrap(), &signed, &mut entropy)
            .unwrap();
        assert_eq!(
            pc::disk(&scratch, profile).1,
            submission_literal(profile, "ready-signed")
        );
        assert_eq!(pc::disk(&scratch, profile).0.sequence, 49);
        let actor = agent_session(a, &signed);
        assert!(
            a.check_reply_with(&actor, &mut recipe, Some(&signed), &mut entropy)
                .is_err(),
            "changed projection cannot resume an old protected frame"
        );
        let original = fs::read(scratch.0.join("w/wallet.oliv")).unwrap();
        let (replay, mut recipe) = ok(a.dispatch_with(
            &actor,
            rrequest(Command::SubmitPayment(submit)),
            Some(&signed),
            &mut entropy,
        ));
        let expected = row(
            &states,
            &format!("{}-change-ready-signed", pc::name(profile)),
        );
        assert_eq!(
            replay.as_bytes(),
            text(expected, "local_reply_json").as_bytes()
        );
        ok(a.check_reply_with(&actor, &mut recipe, Some(&signed), &mut entropy));
        ok(a.check_reply_time_with(&actor, &recipe, Some(&signed), &mut entropy));
        assert_eq!(fs::read(scratch.0.join("w/wallet.oliv")).unwrap(), original);
        assert!(
            a.wallet
                .runtime_sign_ready_start(a.headers.as_ref().unwrap(), &signed)
                .unwrap()
                .is_none(),
            "fixed signed replay never signs again"
        );
        let public = std::str::from_utf8(replay.as_bytes()).unwrap();
        for forbidden in [
            "seed",
            "child_index",
            "public_key",
            "signed_transaction",
            "signature",
        ] {
            assert!(!public.contains(forbidden));
        }
        let owner = owner_session(a, Some(&signed));
        let (inspection, owner_recipe) = ok(a.dispatch_with(
            &owner,
            rrequest(Command::Read(ReadRequest::GetOperation {
                wallet_id: prepare.wallet_id,
                selector: OperationSelector::ById(pc::OP),
            })),
            Some(&signed),
            &mut entropy,
        ));
        assert_eq!(inspection.as_bytes(), replay.as_bytes());
        assert!(!owner_recipe.defers_signing());
        let boundary = sample(&mut monitor, a, utc, instant, 60_000_000_000);
        ok(a.check_reply_time_with(&actor, &recipe, Some(&boundary), &mut entropy));
        ok(a.check_reply_time_with(&owner, &owner_recipe, Some(&boundary), &mut entropy));
        let beyond = sample(&mut monitor, a, utc, instant, 60_000_000_001);
        assert!(
            a.check_reply_time_with(&actor, &recipe, Some(&beyond), &mut entropy)
                .is_err(),
            "submit output cannot retain a fresh blocker past peer-proof age"
        );
        assert!(
            a.check_reply_time_with(&owner, &owner_recipe, Some(&beyond), &mut entropy)
                .is_err(),
            "owner inspection of ready has the same dynamic final-time guard"
        );
        assert_eq!(fs::read(scratch.0.join("w/wallet.oliv")).unwrap(), original);
    }
}

#[test]
fn submit_dispatch_requires_submit_capability_while_prepare_remains_authorized() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (scratch, mut runtime) = submission_runtime(profile, 63 & !16);
        let a = &mut runtime.authority;
        let utc = a.wallet.effect_floor().unwrap();
        let (mut monitor, instant) = clock(a, utc);
        let initial = sample(&mut monitor, a, utc, instant, 0);
        a.wallet
            .sync_reconcile(a.headers.as_ref().unwrap().chain(), &initial)
            .unwrap();
        a.wallet
            .complete_sync(a.headers.as_ref().unwrap().chain(), &initial, &initial)
            .unwrap();
        let before = sample(&mut monitor, a, utc, instant, 1_000_000_000);
        let actor = agent_session(a, &before);
        let mut entropy = pc::FixedEntropy::new();
        let command = pc::request(profile, "change");
        let admission = a
            .start_prepare_with(&actor, command, Some(&before), &mut entropy)
            .unwrap();
        let after = sample(&mut monitor, a, utc, instant, 2_000_000_000);
        let (prepared, mut recipe) = ok(a.prepare_reply_with(
            &actor,
            wire::CorrelationId::new("r").unwrap(),
            command,
            admission,
            Some(&after),
            &mut entropy,
        ));
        assert_eq!(
            text(field(&data(&prepared), "operation"), "state"),
            "prepared"
        );
        ok(a.check_reply_with(&actor, &mut recipe, Some(&after), &mut entropy));
        let original = fs::read(scratch.0.join("w/wallet.oliv")).unwrap();
        let submit = OperationRequest {
            wallet_id: command.wallet_id,
            operation_id: pc::OP,
            request_key: std::array::from_fn(|i| 0xc0 + i as u8),
        };
        let after = sample(&mut monitor, a, utc, instant, 3_000_000_000);
        let (denied, recipe) = ok(a.dispatch_with(
            &actor,
            rrequest(Command::SubmitPayment(submit)),
            Some(&after),
            &mut entropy,
        ));
        assert_eq!(error(&denied), RefusalCode::Unavailable);
        assert!(!recipe.defers_signing());
        assert_eq!(fs::read(scratch.0.join("w/wallet.oliv")).unwrap(), original);
        assert!(
            saved(a)
                .authority
                .find_binding(&[0x11; 16], EffectTag::Submit, &submit.request_key)
                .is_none(),
            "scope failure consumes no submit namespace"
        );
    }
}
