//! Actual owner executable effects over frozen, permanently exposed inputs.
//! Accepted samples are conditional kernel witnesses, not OS-time or host proof.
use super::*;
use crate::{
    authority::{
        ApprovalStatus, AttemptKind, AttemptPhase, OperationDetail, PaymentDetail, Policy,
        TransportOutcome,
    },
    local_protocol::{PaymentPolicy, PolicyRequest},
    peer,
    runtime::authority::relay::RelaySlot,
    runtime_client::OwnerContext,
    setup::payment::{Decision, decide_with},
    synchronization::conformance::retry::{completion, completion_for_operation},
    wallet_state::{approval_conformance::reference_case, fixture_support::reference_blob},
};
use std::net::{TcpListener, TcpStream};

const REFERENCES: &[u8] =
    include_bytes!("../../../../../../tests/fixtures/runtime-cli-owner-effects-v1.json");

fn references() -> Value {
    assert_eq!(
        sha256(REFERENCES).as_slice(),
        pc::bytes("3f944822b3cb5cc52c04002dfceb70f2c8bd76fb803a46767e7747bf6617f5c1")
    );
    json::parse(REFERENCES, Limits::WIRE).unwrap()
}

fn selected<'a>(references: &'a Value, profile: Profile, method: &str) -> &'a Value {
    array(field(references, "positive_cases"))
        .iter()
        .find(|r| text(r, "profile") == pc::name(profile) && text(r, "method") == method)
        .unwrap()
}

fn optional<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    let Value::Object(fields) = value else {
        panic!("object")
    };
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn integer(value: &Value) -> u64 {
    let Value::Number(value) = value else {
        panic!("integer")
    };
    value.parse().unwrap()
}

fn assert_output(output: &Output, expected: &Value) {
    assert_eq!(
        output.status.code(),
        Some(integer(field(expected, "exit_code")) as i32)
    );
    assert_eq!(output.stdout, text(expected, "stdout").as_bytes());
    assert_eq!(output.stderr, text(expected, "stderr").as_bytes());
    let _ = public(output, output.status.code().unwrap());
    assert!(
        !std::str::from_utf8(&output.stdout)
            .unwrap()
            .contains("credential_key")
    );
}

fn queue_owner(driver: &mut Driver, case: &Value) -> Queued {
    let params = text(case, "params_json");
    let expected = [
        "runtime",
        "owner",
        "--profile",
        pc::name(driver.runtime.authority.profile()),
        "--state-dir",
        "$STATE",
        "--wallet-id",
        WALLET_HEX,
        "--recovery-generation",
        GENERATION_HEX,
        "--method",
        text(case, "method"),
        "--params",
        params,
    ];
    assert_eq!(
        array(field(case, "argv"))
            .iter()
            .map(|v| {
                let Value::String(v) = v else {
                    panic!("argument")
                };
                v.as_str()
            })
            .collect::<Vec<_>>(),
        expected,
    );
    queue_owner_params(driver, text(case, "method"), params)
}

fn queue_owner_params(driver: &mut Driver, method: &str, params: &str) -> Queued {
    let client = Client::spawn_role(
        AuthRole::Owner,
        &driver.scratch.0.join("w"),
        driver.runtime.authority.profile(),
        method,
        params,
    );
    driver.queue_client(client)
}

fn assert_wire(response: &Response, case: &Value) {
    let key = if optional(case, "wire_reply_json").is_some() {
        "wire_reply_json"
    } else {
        "expected_local_reply_json"
    };
    assert_eq!(response.frame.as_bytes(), text(case, key).as_bytes());
}

fn call_owner(driver: &mut Driver, case: &Value, entropy: &mut dyn Entropy) -> Output {
    let queued = queue_owner(driver, case);
    let response = driver.dispatch(queued, entropy);
    assert_wire(&response, case);
    let output = driver.deliver(response, entropy);
    assert_output(&output, field(case, "expected"));
    output
}

fn assert_binding(driver: &Driver, case: &Value) {
    let command = wire::request_from_params(
        wire::CorrelationId::new("cli").unwrap(),
        text(case, "method"),
        text(case, "params_json").as_bytes(),
        driver.runtime.authority.profile(),
    )
    .unwrap()
    .command;
    let normalized = command.normalized().unwrap().unwrap();
    let state = saved(&driver.runtime.authority);
    let binding = state
        .authority
        .request_bindings
        .iter()
        .find(|binding| {
            binding.principal_id == [0; 16]
                && binding.effect_tag.as_u16() == normalized.effect_tag()
                && binding.request_key == normalized.request_key()
        })
        .unwrap();
    let expected_digest = if let Some(expected) = optional(case, "expected_binding") {
        assert_eq!(
            binding.canonical_payload,
            pc::bytes(text(expected, "canonical_payload_hex"))
        );
        text(expected, "payload_digest")
    } else {
        text(field(case, "reference"), "binding_digest")
    };
    assert_eq!(binding.request_format, 1);
    assert_eq!(binding.canonical_payload, normalized.payload());
    assert_eq!(
        binding.payload_digest.as_slice(),
        pc::bytes(expected_digest)
    );
    assert_eq!(
        normalized.binding_digest(&[0; 16]).unwrap(),
        binding.payload_digest
    );
}

fn observe(driver: &mut Driver, ns: u64) -> Sample {
    assert!(ns >= driver.ns);
    driver.ns = ns;
    sample(
        &mut driver.monitor,
        &driver.runtime.authority,
        driver.utc,
        driver.instant,
        ns,
    )
}

fn catalog(name: &str) -> Value {
    json::parse(
        &fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(name),
        )
        .unwrap(),
        Limits::SNAPSHOT,
    )
    .unwrap()
}

fn named<'a>(data: &'a Value, collection: &str, profile: Profile, name: &str) -> &'a Value {
    array(field(data, collection))
        .iter()
        .find(|r| text(r, "id") == format!("{}/{name}", pc::name(profile)))
        .unwrap()
}

fn payment(state: &State) -> &PaymentDetail {
    state
        .authority
        .operations
        .iter()
        .find_map(|operation| match &operation.detail {
            OperationDetail::Payment(payment) if operation.operation_id == pc::OP => Some(payment),
            _ => None,
        })
        .unwrap()
}

fn prepare(driver: &mut Driver, entropy: &mut pc::FixedEntropy) {
    let before = observe(driver, 1_000_000_000);
    let a = &mut driver.runtime.authority;
    let actor = agent_session(a, &before);
    let command = pc::request(a.profile(), "change");
    let admission = a
        .start_prepare_with(&actor, command, Some(&before), entropy)
        .unwrap();
    let after = observe(driver, 2_000_000_000);
    ok(driver.runtime.authority.prepare_reply_with(
        &actor,
        wire::CorrelationId::new("r").unwrap(),
        command,
        admission,
        Some(&after),
        entropy,
    ));
}

#[test]
fn actual_owner_cli_receive_sync_cancel_and_revoke_use_exact_public_results() {
    let refs = references();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for (method, id, nonce, offset) in [
            ("create_receive_request", 0x50, 0xd0, 5),
            ("synchronize_account", 0x40, 0xd1, 6),
            ("revoke_integration", 0x33, 0xd2, 3),
        ] {
            // A receive resets scan progress. Synchronize deliberately uses
            // its own original-current world, not the post-receive world.
            let mut driver = Driver::new(profile);
            let case = selected(&refs, profile, method);
            let before = saved(&driver.runtime.authority);
            let mut entropy = FixtureEntropy {
                id,
                key: 0x44,
                nonce,
            };
            driver.advance(offset);
            let pending_agent = if method == "revoke_integration" {
                Some(driver.queue("create_receive_request", &account_params(0xc7)))
            } else {
                None
            };
            call_owner(&mut driver, case, &mut entropy);
            assert_binding(&driver, case);
            let after = saved(&driver.runtime.authority);
            assert_eq!(after.sequence, before.sequence + 1);
            assert_eq!(
                driver.utc + driver.ns / 1_000_000_000,
                text(case, "effect_utc").parse::<u64>().unwrap()
            );
            if method == "create_receive_request" {
                assert_eq!(after.receive_next, 4);
                let binding = after
                    .authority
                    .find_binding(&[0; 16], EffectTag::Receive, &[0x71; 32])
                    .unwrap();
                assert!(
                    matches!(binding.result, BindingResult::Operation { operation_id } if operation_id == [0x51; 16])
                );
                assert!(
                    after
                        .authority
                        .find_binding(&[0x11; 16], EffectTag::Receive, &[0x71; 32])
                        .is_none()
                );
            } else if method == "synchronize_account" {
                assert_eq!((after.receive_next, after.change_next), (3, 0));
                assert!(
                    matches!(after.authority.find_binding(&[0; 16], EffectTag::Synchronize, &[0x70; 32]).unwrap().result, BindingResult::Operation { operation_id } if operation_id == [0x40; 16])
                );
            } else {
                let integration = after
                    .authority
                    .integrations
                    .iter()
                    .find(|r| r.integration_id == [0x11; 16])
                    .unwrap();
                assert_eq!(integration.status, IntegrationStatus::Retired);
                assert!(integration.mac_key.is_none());
                let grant = after
                    .authority
                    .grants
                    .iter()
                    .find(|r| r.integration_id == [0x11; 16])
                    .unwrap();
                assert!(grant.revoked);
                assert_eq!(grant.revision, 2);
            }
            if let Some(Queued {
                client,
                stream,
                session,
                request,
            }) = pending_agent
            {
                let disk = fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap();
                assert!(matches!(
                    driver.evaluate(&session, request, &mut entropy),
                    Err(BoundaryError::Unavailable)
                ));
                drop(stream);
                let denied = client.finish();
                assert_eq!(denied.stdout, UNAVAILABLE);
                assert_error(&denied, "unavailable");
                assert_eq!(
                    fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
                    disk
                );
            }
            if method != "synchronize_account" {
                let bytes = fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap();
                call_owner(&mut driver, case, &mut entropy);
                assert_eq!(
                    fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
                    bytes
                );
            }
        }
        let mut driver = Driver::new(profile);
        let mut entropy = pc::FixedEntropy::new();
        prepare(&mut driver, &mut entropy);
        let before = saved(&driver.runtime.authority);
        driver.advance(3);
        let case = selected(&refs, profile, "cancel_operation");
        call_owner(&mut driver, case, &mut entropy);
        assert_binding(&driver, case);
        let after = saved(&driver.runtime.authority);
        assert_eq!(after.sequence, before.sequence + 1);
        assert_eq!(after.change_next, 1);
        assert!(crate::wallet::payments::active_id(&after).is_none());
        assert!(crate::wallet::payments::liability_ids(&after).is_empty());
        assert_eq!(
            payment(&after).state,
            crate::authority::PaymentState::ClosedUnsubmitted
        );
    }
}

#[test]
fn actual_owner_cli_policy_lost_reply_reconnect_and_conflict_keep_original_receipt() {
    let refs = references();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let case = selected(&refs, profile, "set_payment_policy");
        let control = array(field(&refs, "selected_policy_loss_replay_conflict"))
            .iter()
            .find(|r| text(r, "profile") == pc::name(profile))
            .unwrap();
        // Fresh success stdout is a separate cell from the deliberately lost
        // reply below; a retained replay cannot substitute for that boundary.
        let mut fresh = Driver::new(profile);
        let initial = saved(&fresh.runtime.authority);
        let mut fresh_entropy = FixtureEntropy {
            id: 0x33,
            key: 0x44,
            nonce: 0xd3,
        };
        fresh.advance(3);
        call_owner(&mut fresh, case, &mut fresh_entropy);
        assert_binding(&fresh, case);
        let changed = saved(&fresh.runtime.authority);
        assert_eq!(changed.sequence, initial.sequence + 1);
        assert_eq!(changed.policy_revision, 2);
        assert_eq!(changed.default_policy, Policy::ApprovalRequired);
        drop(fresh);
        let mut driver = Driver::new(profile);
        let before = saved(&driver.runtime.authority);
        let mut entropy = FixtureEntropy {
            id: 0x33,
            key: 0x44,
            nonce: 0xd3,
        };
        driver.advance(3);
        let queued = queue_owner(&mut driver, case);
        let response = driver.dispatch(queued, &mut entropy);
        assert_wire(&response, case);
        assert_binding(&driver, case);
        let committed = saved(&driver.runtime.authority);
        assert_eq!(committed.sequence, before.sequence + 1);
        assert_eq!(committed.policy_revision, 2);
        assert_eq!(committed.default_policy, Policy::ApprovalRequired);
        let disk = fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap();
        let Response { client, stream, .. } = response;
        drop(stream);
        assert_output(&client.finish(), field(control, "lost_reply"));
        driver.advance(4);
        call_owner(&mut driver, case, &mut entropy);
        assert_eq!(
            fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
            disk
        );
        driver.advance(5);
        let conflict = field(control, "conflict");
        let queued = queue_owner_params(
            &mut driver,
            "set_payment_policy",
            text(conflict, "params_json"),
        );
        let response = driver.dispatch(queued, &mut entropy);
        let output = driver.deliver(response, &mut entropy);
        assert_output(&output, conflict);
        assert_eq!(
            fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
            disk
        );
    }
}

fn pending(profile: Profile) -> (Driver, pc::FixedEntropy) {
    let (scratch, runtime) = submission_runtime(profile, 63);
    let utc = runtime.authority.wallet.effect_floor().unwrap();
    let mut driver = Driver::from_runtime(runtime, scratch, utc);
    let initial = observe(&mut driver, 0);
    let a = &mut driver.runtime.authority;
    a.wallet
        .sync_reconcile(a.headers.as_ref().unwrap().chain(), &initial)
        .unwrap();
    a.wallet
        .complete_sync(a.headers.as_ref().unwrap().chain(), &initial, &initial)
        .unwrap();
    let owner = owner_session(a, Some(&initial));
    let mut key = [0xd0; 32];
    key[31] = 1;
    let mut entropy = pc::FixedEntropy::new();
    ok(a.dispatch_with(
        &owner,
        rrequest(Command::SetPaymentPolicy(PolicyRequest {
            wallet_id: WALLET,
            request_key: key,
            expected_policy_revision: 1,
            policy: PaymentPolicy::ApprovalRequired,
        })),
        Some(&initial),
        &mut entropy,
    ));
    prepare(&mut driver, &mut entropy);
    let submitted = observe(&mut driver, 3_000_000_000);
    let a = &mut driver.runtime.authority;
    let actor = agent_session(a, &submitted);
    ok(a.dispatch_with(
        &actor,
        rrequest(Command::SubmitPayment(OperationRequest {
            wallet_id: WALLET,
            operation_id: pc::OP,
            request_key: std::array::from_fn(|i| 0xc0 + i as u8),
        })),
        Some(&submitted),
        &mut entropy,
    ));
    driver.ns = 3_500_000_000;
    (driver, entropy)
}

#[test]
fn actual_owner_cli_approve_and_reject_use_live_pending_preparation() {
    let refs = references();
    let before = catalog("policy-states-v1.json");
    let after = catalog("approval-states-v1.json");
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for (method, cut) in [("approve_payment", "R1"), ("reject_payment", "Z_pending")] {
            let (mut driver, mut entropy) = pending(profile);
            assert_eq!(
                pc::disk(&driver.scratch, profile).1,
                reference_blob(field(
                    named(&before, "cases", profile, "required-pending"),
                    "plaintext"
                ))
                .unwrap(),
            );
            let original = saved(&driver.runtime.authority);
            let case = selected(&refs, profile, method);
            let queued = queue_owner(&mut driver, case);
            assert!(driver.ns < 4_000_000_000);
            driver.advance(4);
            let response = driver.dispatch(queued, &mut entropy);
            assert_eq!(
                response.recipe.defers_signing(),
                method == "approve_payment"
            );
            assert_wire(&response, case);
            assert_binding(&driver, case);
            let decided = saved(&driver.runtime.authority);
            assert_eq!(decided.sequence, original.sequence + 1);
            assert_eq!(
                decided.restriction_revision,
                original.restriction_revision + 1
            );
            assert_eq!(
                decided.authority.request_bindings.len(),
                original.authority.request_bindings.len() + 1
            );
            assert_eq!(
                pc::disk(&driver.scratch, profile).1,
                reference_blob(field(named(&after, "cases", profile, cut), "plaintext")).unwrap(),
            );
            assert!(payment(&decided).signed.is_none());
            assert!(payment(&decided).attempts.is_empty());
            assert!(!payment(&decided).liability_held());
            if method == "approve_payment" {
                assert_eq!(
                    payment(&decided).approval.as_ref().unwrap().status,
                    ApprovalStatus::Active
                );
            } else {
                assert_eq!(
                    payment(&decided).state,
                    crate::authority::PaymentState::ClosedUnsubmitted
                );
            }
            assert_output(
                &driver.deliver(response, &mut entropy),
                field(case, "expected"),
            );
        }
    }
}

#[test]
fn guided_owner_decision_preserves_the_reviewed_preview_and_replay() {
    use crate::authority::PaymentState;

    let profile = Profile::Mainnet;
    let refs = references();
    for (method, decision, expected) in [
        ("approve_payment", Decision::Approve, PaymentState::Ready),
        (
            "reject_payment",
            Decision::Reject,
            PaymentState::ClosedUnsubmitted,
        ),
    ] {
        let (mut driver, mut entropy) = pending(profile);
        let fixture = selected(&refs, profile, method);
        let expected_json = json::parse(
            text(field(fixture, "expected"), "stdout").as_bytes(),
            Limits::WIRE,
        )
        .unwrap();
        let operation = field(field(&expected_json, "data"), "operation");
        let preview = field(operation, "preview");
        let digest: [u8; 32] = pc::bytes(text(operation, "preview_digest"))
            .try_into()
            .unwrap();
        let request = wire::request_from_params(
            wire::CorrelationId::new("review").unwrap(),
            method,
            text(fixture, "params_json").as_bytes(),
            profile,
        )
        .unwrap();
        let key = request.command.normalized().unwrap().unwrap().request_key();
        let original = saved(&driver.runtime.authority);
        let list = || {
            Command::Read(ReadRequest::ListPayments {
                wallet_id: WALLET,
                cursor: None,
            })
        };
        if method == "approve_payment" {
            let sample = driver.tick();
            let a = &mut driver.runtime.authority;
            let agent = agent_session(a, &sample);
            let (frame, _) =
                ok(a.dispatch_with(&agent, rrequest(list()), Some(&sample), &mut entropy));
            let denial = wire::decode_reply(frame.as_bytes())
                .unwrap()
                .error()
                .unwrap();
            assert_eq!(denial.code, RefusalCode::Unavailable);
            assert!(denial.operation_id.is_none());
            assert_eq!(saved(a).sequence, original.sequence);
        }
        let context = OwnerContext::Unlocked {
            wallet_id: WALLET,
            recovery_generation: RECOVERY,
        };
        let mut call = |command| {
            let sample = driver.tick();
            let authority = &mut driver.runtime.authority;
            let owner = owner_session(authority, Some(&sample));
            let (frame, _) =
                ok(authority.dispatch_with(&owner, rrequest(command), Some(&sample), &mut entropy));
            Ok(wire::decode_reply(frame.as_bytes()).unwrap())
        };
        let attention = call(list())
            .unwrap()
            .into_setup_payment_list(profile, WALLET)
            .unwrap();
        let [pending] = attention.payments.as_slice() else {
            panic!("expected one pending payment");
        };
        assert_eq!(pending.operation_id, pc::OP);
        assert_eq!(pending.state, PaymentState::PendingApproval);
        assert_eq!(
            pending.original_expiry_utc.unwrap().to_string(),
            text(preview, "expires_at_utc")
        );
        assert!(attention.next_cursor.is_none());

        let mut changed = digest;
        changed[0] ^= 1;
        let result = decide_with(
            profile,
            context,
            decision,
            pc::OP,
            changed,
            key,
            |command| {
                assert!(matches!(command, Command::Read(_)));
                call(command)
            },
        );
        assert!(matches!(result, Err(message) if message.contains("preview digest differs")));
        let decided =
            decide_with(profile, context, decision, pc::OP, digest, key, &mut call).unwrap();
        assert_eq!(decided.state, expected);
        assert!(!decided.liability_held);
        let displayed = decided.preview.unwrap();
        assert_eq!(displayed.digest, digest);
        assert_eq!(displayed.recipient, text(preview, "recipient"));
        assert_eq!(
            displayed.amount_sat.to_string(),
            text(preview, "amount_sat")
        );
        assert_eq!(displayed.fee_sat.to_string(), text(preview, "fee_sat"));
        assert_eq!(
            displayed.expires_at_utc.to_string(),
            text(preview, "expires_at_utc")
        );

        assert!(
            call(Command::SetPaymentPolicy(PolicyRequest {
                wallet_id: WALLET,
                request_key: [0x6a; 32],
                expected_policy_revision: 2,
                policy: PaymentPolicy::Autonomous,
            }))
            .unwrap()
            .error()
            .is_none()
        );
        let replay =
            decide_with(profile, context, decision, pc::OP, digest, key, &mut call).unwrap();
        assert_eq!(replay.state, PaymentState::ClosedUnsubmitted);
        assert!(
            call(list())
                .unwrap()
                .into_setup_payment_list(profile, WALLET)
                .unwrap()
                .payments
                .is_empty()
        );
        let state = saved(&driver.runtime.authority);
        assert_eq!(state.policy_revision, 3);
        assert_eq!(
            state.authority.request_bindings.len(),
            original.authority.request_bindings.len() + 2
        );
        assert!(payment(&state).signed.is_none());
        assert!(payment(&state).attempts.is_empty());
    }
}

#[test]
fn browser_owner_review_requires_the_exact_live_view_and_records_one_approval() {
    use crate::{authority::PaymentState, wallet_state::hex};
    use std::{
        io::{BufRead, BufReader, Write},
        process::Child,
        sync::mpsc,
    };

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn setup(directory: &Path, args: &[&str]) -> ProcessCommand {
        let binary = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("olivine");
        let mut command = ProcessCommand::new(binary);
        command
            .arg("setup")
            .args(args)
            .arg("--directory")
            .arg(directory)
            .stdin(Stdio::null());
        command
    }

    fn with_phrase(directory: &Path, args: &[&str]) {
        let mut child = setup(directory, args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(pc::PASS).unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success(), "{result:?}");
    }

    fn http(url: &str, post: Option<(&str, &str)>) -> String {
        let (host, route) = url
            .strip_prefix("http://")
            .unwrap()
            .split_once('/')
            .unwrap();
        assert!(host.starts_with("127.0.0.1:"));
        let mut stream = TcpStream::connect(host).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        let request = match post {
            Some((origin, body)) => format!(
                "POST /{route} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n\
                 Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len(),
            ),
            None => format!("GET /{route} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        };
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        stream.take(65_537).read_to_string(&mut response).unwrap();
        assert!(response.len() <= 65_536);
        response
    }

    fn check_facts(page: &str, refs: &Value, profile: Profile) {
        assert!(page.starts_with("HTTP/1.1 200 "));
        let expected = selected(refs, profile, "approve_payment");
        let reply = json::parse(
            text(field(expected, "expected"), "stdout").as_bytes(),
            Limits::WIRE,
        )
        .unwrap();
        let preview = field(field(field(&reply, "data"), "operation"), "preview");
        let amount = text(preview, "amount_sat").parse::<u64>().unwrap();
        let fee = text(preview, "fee_sat").parse::<u64>().unwrap();
        for (label, value) in [
            ("Network", profile.name().to_owned()),
            ("Recipient", text(preview, "recipient").to_owned()),
            ("Amount", format!("{amount} sat")),
            ("Miner fee", format!("{fee} sat")),
            ("Total debit", format!("{} sat", amount + fee)),
        ] {
            assert!(page.contains(&format!("<dt>{label}</dt><dd>{value}</dd>")));
        }
    }

    let refs = references();
    let wrong = format!("decision={}", "0".repeat(64));
    for (profile, expire_after_get) in [
        (Profile::Mainnet, false),
        (Profile::Chipnet, false),
        (Profile::Chipnet, true),
    ] {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        let (mut driver, mut entropy) = pending(profile);
        let original = saved(&driver.runtime.authority);
        let detail = payment(&original);
        let digest = detail.preview_digest.unwrap();
        let expires = detail.preparation_expires_at_utc;
        let snapshot = driver.runtime.authority.spool.join("wallet.oliv");
        let before = fs::read(&snapshot).unwrap();
        let clock = AtomicU64::new(driver.utc + driver.ns / 1_000_000_000);
        let done = AtomicBool::new(false);
        let (tx, rx) = mpsc::channel();
        let owner = OwnerContext::Unlocked {
            wallet_id: WALLET,
            recovery_generation: RECOVERY,
        };

        // Keep the original pending preparation live on its accepted clock.
        // The production loopback handler must ask this authority to decide.
        let approval_requests = thread::scope(|scope| {
            let server = scope.spawn(|| {
                let mut approvals = 0;
                crate::setup::test_serve_payment(
                    profile,
                    owner,
                    pc::OP,
                    || clock.load(Ordering::SeqCst),
                    |command| {
                        if let Command::ApprovePayment(request) = &command {
                            assert_eq!(request.operation_id, pc::OP);
                            assert_eq!(request.preview_digest, digest);
                            approvals += 1;
                        }
                        let sample = driver.tick();
                        let authority = &mut driver.runtime.authority;
                        let session = owner_session(authority, Some(&sample));
                        let (frame, _) = ok(authority.dispatch_with(
                            &session,
                            rrequest(command),
                            Some(&sample),
                            &mut entropy,
                        ));
                        Ok(wire::decode_reply(frame.as_bytes()).unwrap())
                    },
                    tx,
                    || done.load(Ordering::SeqCst),
                )
                .unwrap();
                approvals
            });

            let url = rx.recv_timeout(Duration::from_secs(8)).unwrap();
            let origin = url.rsplit_once('/').unwrap().0;
            let page = http(&url, None);
            check_facts(&page, &refs, profile);
            assert!(page.contains(">Approve payment</button>"));
            assert_eq!(
                fs::read(&snapshot).unwrap(),
                before,
                "GET records no decision"
            );
            let (_, field) = page.split_once("name=\"decision\" value=\"").unwrap();
            let (token, _) = field.split_once('"').unwrap();
            assert_eq!(token.len(), 64);
            let exact = format!("decision={token}");
            assert!(http(&url, Some(("http://foreign.test", &exact))).starts_with("HTTP/1.1 404 "));
            assert!(http(&url, Some((origin, &wrong))).contains("Open the review page first"));
            assert!(
                http(&url, Some((origin, &format!("{exact}&amount_sat=1"))))
                    .starts_with("HTTP/1.1 404 ")
            );
            assert_eq!(fs::read(&snapshot).unwrap(), before);
            if expire_after_get {
                clock.store(expires, Ordering::SeqCst);
                assert!(http(&url, Some((origin, &exact))).contains("This preview has expired"));
                assert_eq!(fs::read(&snapshot).unwrap(), before);
            } else {
                assert!(http(&url, Some((origin, &exact))).contains("Approval recorded"));
                let approved = fs::read(&snapshot).unwrap();
                assert!(http(&url, Some((origin, &exact))).contains("Approval recorded"));
                assert_eq!(fs::read(&snapshot).unwrap(), approved);
            }
            done.store(true, Ordering::SeqCst);
            assert!(http(&url, None).starts_with("HTTP/1.1 200 "));
            server.join().unwrap()
        });
        assert_eq!(approval_requests, usize::from(!expire_after_get));
        let retained = saved(&driver.runtime.authority);
        let detail = payment(&retained);
        assert!(detail.signed.is_none() && detail.attempts.is_empty());
        if !expire_after_get {
            assert_eq!(detail.state, PaymentState::Ready);
            assert_eq!(detail.approval.as_ref().unwrap().preview_digest, digest);
            assert_eq!(
                retained.authority.request_bindings.len(),
                original.authority.request_bindings.len() + 1
            );
        }
    }

    // The installed executable uses wall time. A reopened historical preview
    // remains readable for review, but can no longer offer a confirmation.
    let profile = Profile::Chipnet;
    let (driver, _) = pending(profile);
    let Driver {
        runtime, scratch, ..
    } = driver;
    drop(runtime);
    let directory = scratch.0.join("browser");
    with_phrase(&directory, &["init", "--profile", profile.name()]);
    let wallet = directory.join("wallet");
    let snapshot = wallet.join("wallet.oliv");
    fs::copy(scratch.0.join("w/wallet.oliv"), &snapshot).unwrap();
    fs::copy(
        scratch.0.join("w/owner.bootstrap"),
        wallet.join("owner.bootstrap"),
    )
    .unwrap();
    fs::copy(scratch.0.join("headers"), directory.join("headers.dat")).unwrap();

    let mut authority = ChildGuard(
        setup(&directory, &["serve", "--peer", "127.0.0.1:0"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(8);
    while !wallet.join("owner.sock").exists() {
        assert!(
            authority.0.try_wait().unwrap().is_none(),
            "authority exited"
        );
        assert!(
            Instant::now() < deadline,
            "authority did not open owner socket"
        );
        thread::sleep(Duration::from_millis(5));
    }
    with_phrase(&directory, &["unlock"]);

    let operation_id = hex(&pc::OP);
    let mut review = ChildGuard(
        setup(
            &directory,
            &[
                "owner-review",
                "--operation-id",
                &operation_id,
                "--print-url",
                "yes",
            ],
        )
        .stdout(Stdio::piped())
        .spawn()
        .unwrap(),
    );
    let stdout = review.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let read_url = thread::spawn(move || {
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).unwrap();
        let _ = tx.send(line);
    });
    let url = rx.recv_timeout(Duration::from_secs(8)).unwrap();
    read_url.join().unwrap();
    let url = url.trim_end();
    let origin = url.rsplit_once('/').unwrap().0;
    let before = fs::read(&snapshot).unwrap();
    let page = http(url, None);
    check_facts(&page, &refs, profile);
    assert!(page.contains("This preview expired"));
    assert!(!page.contains(">Approve payment</button>"));
    assert!(http(url, Some((origin, &wrong))).contains("Open the review page first"));
    assert_eq!(fs::read(&snapshot).unwrap(), before);
    assert!(payment(&decode_saved(profile, &before)).approval.is_none());

    drop(review);
    assert!(
        setup(&directory, &["stop"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(authority.0.wait().unwrap().success());
}

fn enable_blob(name: &str) -> Vec<u8> {
    let index = catalog("enable-wallet-v1/blobs.json");
    let entry = field(&index, name);
    let raw = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/enable-wallet-v1")
            .join(text(entry, "path")),
    )
    .unwrap();
    assert_eq!(sha256(&raw).as_slice(), pc::bytes(text(entry, "sha256")));
    raw
}

fn enable_driver(profile: Profile, case: &Value) -> (Driver, TcpListener) {
    let (scratch, store) = pc::directory(profile, false);
    drop(store);
    fs::write(
        scratch.0.join("w/wallet.oliv"),
        enable_blob(text(field(case, "source"), "envelope_blob")),
    )
    .unwrap();
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let runtime = unlock_existing(
        Runtime::open(Config {
            profile,
            state_dir: scratch.0.join("w"),
            peer: peer.local_addr().unwrap(),
            headers: None,
        })
        .unwrap(),
    );
    let utc = text(field(case, "candidate"), "last_effect_utc")
        .parse()
        .unwrap();
    (Driver::from_runtime(runtime, scratch, utc), peer)
}

#[test]
fn actual_owner_cli_enable_clears_complete_restriction_once() {
    let refs = references();
    let enable_cases = catalog("enable-wallet-v1/cases.json");
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let case = selected(&refs, profile, "enable_wallet");
        let old = field(
            field(&enable_cases, "cases"),
            &format!("{}/empty_clear", pc::name(profile)),
        );
        let (mut driver, peer) = enable_driver(profile, old);
        let before = saved(&driver.runtime.authority);
        assert_eq!((before.sequence, before.restriction_revision), (1, 0));
        assert!(before.restricted && before.authority_complete && before.discovery_complete);
        let mut entropy = FixtureEntropy::new();
        call_owner(&mut driver, case, &mut entropy);
        assert_binding(&driver, case);
        let after = saved(&driver.runtime.authority);
        assert_eq!((after.sequence, after.restriction_revision), (2, 1));
        assert!(!after.restricted && after.authority_complete && after.discovery_complete);
        assert_eq!(after.policy_revision, 1);
        assert_eq!(after.authority.request_bindings.len(), 1);
        assert!(after.authority.integrations.is_empty() && after.authority.grants.is_empty());
        assert!(after.authority.operations.is_empty() && after.allocations.is_empty());
        assert!(
            driver.runtime.authority.worker.is_none() && driver.runtime.authority.relay.is_none()
        );
        assert_eq!(
            pc::disk(&driver.scratch, profile).1,
            enable_blob(text(field(old, "candidate"), "body_blob"))
        );
        let disk = fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap();
        call_owner(&mut driver, case, &mut entropy);
        assert_eq!(
            fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
            disk
        );
        assert!(matches!(peer.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
        drop(driver);
        drop(peer);

        // A different old request is evaluated in a fresh restricted ER world.
        // Its stale refusal is retained and therefore publishes one Snapshot.
        let stale = field(
            field(&enable_cases, "cases"),
            &format!("{}/wrong_commitment", pc::name(profile)),
        );
        let (mut driver, peer) = enable_driver(profile, stale);
        let request = field(stale, "request");
        let params = format!(
            "{{\"wallet_id\":\"{WALLET_HEX}\",\"request_key\":\"{}\",\"expected_recovery_generation\":\"{}\",\"expected_state_commitment\":\"{}\"}}",
            text(request, "request_key_hex"),
            text(request, "expected_generation_hex"),
            text(request, "expected_commitment_hex"),
        );
        let candidate = enable_blob(text(field(stale, "candidate"), "envelope_blob"));
        let candidate_header = Header::parse(&candidate, profile, Kind::Snapshot).unwrap();
        let nonce = if profile == Profile::Mainnet {
            "d40401040100000000000000000000000000000000000000"
        } else {
            "d40402040100000000000000000000000000000000000000"
        };
        assert_eq!(candidate_header.nonce.as_slice(), pc::bytes(nonce));
        let mut entropy = EnableControlNonce(Some(candidate_header.nonce));
        let queued = queue_owner_params(&mut driver, "enable_wallet", &params);
        let response = driver.dispatch(queued, &mut entropy);
        let output = driver.deliver(response, &mut entropy);
        assert_eq!(output.stdout, b"{\"ok\":false,\"error\":{\"code\":\"staleState\",\"message\":\"State has changed.\",\"operation_id\":null}}\n");
        assert_error(&output, "staleState");
        assert!(entropy.0.is_none());
        let refused = saved(&driver.runtime.authority);
        assert_eq!((refused.sequence, refused.restriction_revision), (2, 0));
        assert!(refused.restricted && refused.authority_complete && refused.discovery_complete);
        let key = pc::bytes(text(request, "request_key_hex"))
            .try_into()
            .unwrap();
        let binding = refused
            .authority
            .find_binding(&[0; 16], EffectTag::EnableWallet, &key)
            .unwrap();
        assert_eq!(
            binding.payload_digest.as_slice(),
            pc::bytes(text(request, "digest_hex"))
        );
        assert!(matches!(
            binding.result,
            BindingResult::Refused {
                code: crate::authority::PublicErrorCode::StaleState
            }
        ));
        assert_eq!(
            pc::disk(&driver.scratch, profile).1,
            enable_blob(text(field(stale, "candidate"), "body_blob"))
        );
        assert!(matches!(peer.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    }
}

struct EnableControlNonce(Option<[u8; 24]>);
impl Entropy for EnableControlNonce {
    fn fill(&mut self, output: &mut [u8]) -> io::Result<()> {
        assert_eq!(output.len(), 24);
        output.copy_from_slice(&self.0.take().expect("one retained stale refusal"));
        Ok(())
    }
}

struct OwnerAttemptEntropy {
    attempt: Option<[u8; 16]>,
    inner: pc::FixedEntropy,
}
impl Entropy for OwnerAttemptEntropy {
    fn fill(&mut self, output: &mut [u8]) -> io::Result<()> {
        if output.len() == 16 {
            output.copy_from_slice(&self.attempt.take().expect("one owner invocation"));
            Ok(())
        } else {
            self.inner.fill(output)
        }
    }
}

fn reopened_owner(profile: Profile) -> Driver {
    let states = catalog("approval-states-v1.json");
    let plain =
        reference_blob(field(named(&states, "cases", profile, "R11"), "plaintext")).unwrap();
    let (_, mut header) = reference_case(&format!("{}/R11", pc::name(profile)));
    assert_eq!(header.sequence, 62);
    let current = b"\"availability\":\"current\"";
    let mut positions = plain
        .windows(current.len())
        .enumerate()
        .filter_map(|(index, bytes)| (bytes == current).then_some(index));
    let position = positions.next().unwrap();
    assert!(positions.next().is_none());
    let mut startup_plain = plain.clone();
    startup_plain.splice(
        position..position + current.len(),
        b"\"availability\":\"unavailable\"".iter().copied(),
    );
    let (length, digest) = match profile {
        Profile::Mainnet => (
            88_526,
            "5c4a1a166cac34c32ae3688f9db269e78e53a3cc129dc40d70bf2eb269a63c92",
        ),
        Profile::Chipnet => (
            88_522,
            "4d13f360ba2f13d03f31fe4c2eb1492bc768683f99263686b36fab1cb6a1e513",
        ),
    };
    assert_eq!(startup_plain.len(), length);
    assert_eq!(sha256(&startup_plain).as_slice(), pc::bytes(digest));
    let (scratch, store) = pc::directory(profile, false);
    header.salt = std::array::from_fn(|i| i as u8);
    let mut envelope = header.encode(plain.len()).unwrap().to_vec();
    envelope.extend(
        crate::chacha20poly1305::seal(&envelope_key(&header), &header.nonce, &envelope, &plain)
            .unwrap(),
    );
    fs::write(scratch.0.join("w/wallet.oliv"), envelope).unwrap();
    let unused = TcpListener::bind("127.0.0.1:0").unwrap();
    let runtime = unlock_existing(
        Runtime::open(Config {
            profile,
            state_dir: scratch.0.join("w"),
            peer: unused.local_addr().unwrap(),
            headers: Some(store),
        })
        .unwrap(),
    );
    // Startup's availability publication precedes the operation-scoped run.
    let (startup_header, persisted) = pc::disk(&scratch, profile);
    assert_eq!(persisted, startup_plain);
    assert_eq!(startup_header.profile, header.profile);
    assert_eq!(startup_header.wallet_id, header.wallet_id);
    assert_eq!(
        startup_header.recovery_generation,
        header.recovery_generation
    );
    assert_eq!(startup_header.salt, header.salt);
    assert!(startup_header.kind == header.kind);
    assert_eq!(startup_header.plaintext_schema, header.plaintext_schema);
    assert_eq!(
        startup_header.sequence,
        header.sequence.checked_add(1).unwrap()
    );
    let startup_envelope = fs::read(scratch.0.join("w/wallet.oliv")).unwrap();
    let utc = runtime.authority.wallet.effect_floor().unwrap();
    let mut driver = Driver::from_runtime(runtime, scratch, utc);
    // Automatic post-write observations stay conservative for this historical
    // fixture; the separately accepted monitor is never reset during the run.
    driver.runtime.authority.clock =
        Some(ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), driver.instant).unwrap());
    let anchor = observe(&mut driver, 0);
    driver
        .runtime
        .authority
        .wallet
        .runtime_relay_wait(Some(&anchor))
        .unwrap();
    assert_eq!(
        fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
        startup_envelope
    );
    driver
}

#[test]
fn actual_owner_cli_consumes_fresh_run_bound_ready_once_with_original_history() {
    let refs = references();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let case = selected(&refs, profile, "authorize_payment_relay");
        let mut driver = reopened_owner(profile);
        let original = saved(&driver.runtime.authority);
        assert_eq!(original.restriction_revision, 7);
        assert_eq!(original.policy_revision, 2);
        assert_eq!(payment(&original).attempts.len(), 2);
        assert!(
            payment(&original)
                .attempts
                .iter()
                .all(|attempt| attempt.kind == AttemptKind::Ordinary
                    && attempt.authority.credential_generation == 2)
        );
        assert_eq!(
            payment(&original)
                .approval
                .as_ref()
                .unwrap()
                .origin_credential_generation,
            3
        );
        driver.advance(30);
        let queued = queue_owner(&mut driver, case);
        let replay = queue_owner(&mut driver, case);
        assert!(driver.ns < 31_000_000_000);
        let started = observe(&mut driver, 31_000_000_000);
        let terminal = observe(&mut driver, 31_250_000_000);
        let finished = observe(&mut driver, 31_500_000_000);
        let a = &mut driver.runtime.authority;
        let evidence = completion_for_operation(
            &mut a.wallet,
            a.headers.as_mut().unwrap(),
            &started,
            &terminal,
            &finished,
            pc::OP,
        );
        let candidate = a
            .wallet
            .runtime_owner_relay_candidate(evidence, a.headers.as_ref().unwrap(), &finished)
            .unwrap()
            .unwrap();
        let frame = a.wallet.runtime_relay_frame(&candidate).unwrap();
        let context = a.wallet.capture_runtime_context().unwrap();
        let (address, server) = super::super::relay::handshake_peer(profile);
        let connection =
            peer::Connection::open(address, profile, Duration::from_secs(3), 2 * 1024 * 1024)
                .unwrap();
        let original_deadline = connection.deadline();
        let mut remote = server.join().unwrap();
        a.relay = Some(RelaySlot::Ready {
            candidate,
            context,
            sender: connection.into_relay(frame).unwrap(),
        });
        super::super::relay::no_bytes(&mut remote);
        assert!(original_deadline > Instant::now());
        let prepared = saved(a);
        assert_eq!(prepared.sequence, original.sequence.checked_add(2).unwrap());
        assert_eq!(prepared.restriction_revision, 7);
        driver.advance(32);
        let mut entropy = OwnerAttemptEntropy {
            attempt: Some(
                pc::bytes(text(field(case, "effect_entropy"), "attempt_id"))
                    .try_into()
                    .unwrap(),
            ),
            inner: pc::FixedEntropy::new(),
        };
        let response = driver.dispatch(queued, &mut entropy);
        assert_wire(&response, case);
        assert!(!response.recipe.defers_signing());
        assert!(entropy.attempt.is_none());
        assert_binding(&driver, case);
        let consumed = saved(&driver.runtime.authority);
        assert_eq!(consumed.sequence, prepared.sequence.checked_add(1).unwrap());
        assert_eq!(consumed.restriction_revision, 8);
        let current = payment(&consumed);
        assert_eq!(current.attempts.len(), 3);
        assert_eq!(current.attempts[..2], payment(&original).attempts);
        let owner = &current.attempts[2];
        assert_eq!(owner.kind, AttemptKind::Owner);
        assert_eq!(owner.phase, AttemptPhase::Admitted);
        assert_eq!(owner.authority.principal_id, [0; 16]);
        assert_eq!(owner.authority.credential_generation, 1);
        assert_eq!(owner.authority.grant_id, None);
        assert_eq!(owner.authority.approval_binding_digest, None);
        assert_eq!(
            owner.attempt_id.as_slice(),
            pc::bytes(text(field(case, "effect_entropy"), "attempt_id"))
        );
        assert!(matches!(
            driver.runtime.authority.relay,
            Some(RelaySlot::Sending { .. })
        ));
        let expected = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(text(
            field(field(case, "reference"), "expected_consumed_body"),
            "path",
        )))
        .unwrap();
        assert_eq!(pc::disk(&driver.scratch, profile).1, expected);
        super::super::relay::no_bytes(&mut remote);
        assert_output(
            &driver.deliver(response, &mut entropy),
            field(case, "expected"),
        );
        let disk = fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap();
        let response = driver.dispatch(replay, &mut entropy);
        assert_wire(&response, case);
        assert_output(
            &driver.deliver(response, &mut entropy),
            field(case, "expected"),
        );
        assert_eq!(
            fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
            disk
        );
        assert_eq!(
            payment(&saved(&driver.runtime.authority)).attempts,
            current.attempts
        );
        super::super::relay::no_bytes(&mut remote);
    }
}

struct RetryEntropy {
    attempt: u8,
    nonce: u8,
}
impl Entropy for RetryEntropy {
    fn fill(&mut self, output: &mut [u8]) -> io::Result<()> {
        match output.len() {
            16 => {
                output.fill(self.attempt);
                self.attempt = self.attempt.checked_add(1).unwrap();
            }
            24 => {
                output.fill(self.nonce);
                self.nonce = self.nonce.checked_add(1).unwrap();
            }
            32 => output.fill(0x91),
            _ => panic!("retry entropy width"),
        }
        Ok(())
    }
}

fn retry_driver(profile: Profile) -> Driver {
    let header = Header {
        profile,
        wallet_id: WALLET,
        recovery_generation: RECOVERY,
        salt: std::array::from_fn(|i| i as u8),
        nonce: [0xf4; 24],
        sequence: 80,
        kind: Kind::Snapshot,
        plaintext_schema: 3,
    };
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let plain = fs::read(path.join(format!(
        "relay-admission-{}-ended-local-write-plaintext-v1.json",
        pc::name(profile)
    )))
    .unwrap();
    let plain = plain.strip_suffix(b"\n").unwrap_or(&plain);
    let input = State::decode(plain, &header).unwrap();
    let admitted = fs::read(path.join(format!(
        "retry-{}-after-lifetime-admitted2-plaintext-v1.json",
        pc::name(profile)
    )))
    .unwrap();
    let admitted =
        State::decode(admitted.strip_suffix(b"\n").unwrap_or(&admitted), &header).unwrap();
    let utc = payment(&admitted).attempts[1].admitted_at_utc - 30;
    assert!(utc >= input.last_effect);
    let (scratch, store) = pc::directory(profile, false);
    let mut envelope = header.encode(plain.len()).unwrap().to_vec();
    envelope.extend(
        crate::chacha20poly1305::seal(&envelope_key(&header), &header.nonce, &envelope, plain)
            .unwrap(),
    );
    fs::write(scratch.0.join("w/wallet.oliv"), envelope).unwrap();
    let unused = TcpListener::bind("127.0.0.1:0").unwrap();
    let runtime = unlock_existing(
        Runtime::open(Config {
            profile,
            state_dir: scratch.0.join("w"),
            peer: unused.local_addr().unwrap(),
            headers: Some(store),
        })
        .unwrap(),
    );
    let mut driver = Driver::from_runtime(runtime, scratch, utc);
    driver.runtime.authority.clock = Some(
        ClockMonitor::start_at(
            driver.runtime.authority.wallet.effect_floor().unwrap(),
            Some(Duration::from_secs(utc)),
            driver.instant,
        )
        .unwrap(),
    );
    let anchor = observe(&mut driver, 0);
    driver
        .runtime
        .authority
        .wallet
        .runtime_relay_wait(Some(&anchor))
        .unwrap();
    driver.advance(29);
    driver
}

fn admit_retry(driver: &mut Driver, entropy: &mut RetryEntropy) -> TcpStream {
    let now = observe(driver, 30_000_000_000);
    let a = &mut driver.runtime.authority;
    ok(a.sources());
    a.wallet.runtime_relay_wait(Some(&now)).unwrap();
    let evidence = completion(&mut a.wallet, a.headers.as_mut().unwrap(), &now, &now, &now);
    let (address, peer) = super::super::relay::handshake_peer(a.profile());
    a.peer = address;
    assert!(a.begin_retry(evidence, Some(&now)).unwrap());
    let mut remote = peer.join().unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while matches!(&a.relay, Some(RelaySlot::Preparing { worker, .. }) if !worker.is_finished()) {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    a.relay_step(false).unwrap();
    assert!(matches!(a.relay, Some(RelaySlot::Ready { .. })));
    super::super::relay::no_bytes(&mut remote);
    assert!(a.admit_relay_with(Some(&now), entropy).unwrap());
    assert!(matches!(a.relay, Some(RelaySlot::Sending { .. })));
    let admitted = saved(a);
    assert_eq!(payment(&admitted).attempts.len(), 2);
    assert_eq!(payment(&admitted).attempts[1].phase, AttemptPhase::Admitted);
    super::super::relay::no_bytes(&mut remote);
    remote
}

fn encoded(value: &Value) -> String {
    // These are frozen input params, never implementation-produced answers.
    String::from_utf8(json::encode(value, Limits::WIRE).unwrap()).unwrap()
}

fn support<'a>(refs: &'a Value, profile: Profile, suffix: &str) -> &'a Value {
    array(field(refs, "selected_sender_reduction_cases"))
        .iter()
        .find(|r| text(r, "id") == format!("{}/{suffix}", pc::name(profile)))
        .unwrap()
}

#[test]
fn actual_owner_cli_admitted_cancel_keeps_sender_then_policy_ends_before_ack() {
    let refs = references();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let case = support(
            &refs,
            profile,
            "active-sender-cancel-then-policy-end-before-ack",
        );
        let mut driver = retry_driver(profile);
        // Both real children finish authentication before the original peer
        // transport is created. This never refreshes that transport's budget.
        let cancellation = queue_owner_params(
            &mut driver,
            "cancel_operation",
            &encoded(field(case, "cancel_params")),
        );
        let policy = queue_owner_params(
            &mut driver,
            "set_payment_policy",
            &encoded(field(case, "policy_params")),
        );
        assert!(driver.ns < 30_000_000_000);
        let mut entropy = RetryEntropy {
            attempt: 0xd2,
            nonce: 0xd0,
        };
        let mut remote = admit_retry(&mut driver, &mut entropy);
        let admitted = payment(&saved(&driver.runtime.authority)).clone();
        let Queued {
            client,
            stream,
            session,
            request,
        } = cancellation;
        // A refused cancellation intentionally enters the special path with no
        // sample; a generic pre-guard here would incorrectly retire Sending.
        let (frame, recipe) =
            ok(driver
                .runtime
                .authority
                .dispatch_with(&session, request, None, &mut entropy));
        assert!(matches!(
            driver.runtime.authority.relay,
            Some(RelaySlot::Sending { .. })
        ));
        assert_eq!(payment(&saved(&driver.runtime.authority)), &admitted);
        super::super::relay::no_bytes(&mut remote);
        let response = Response {
            client,
            stream,
            session,
            frame,
            recipe,
        };
        assert_output(
            &driver.deliver(response, &mut entropy),
            field(case, "cancel_expected"),
        );
        let baseline = saved(&driver.runtime.authority);
        let response = driver.dispatch(policy, &mut entropy);
        // No response write has happened. Receipt and required End must both
        // already be durable before deliver can write the first ACK byte.
        let reduced = saved(&driver.runtime.authority);
        assert_eq!(reduced.sequence, baseline.sequence + 2);
        assert_eq!(reduced.policy_revision, 2);
        assert_eq!(reduced.default_policy, Policy::ApprovalRequired);
        assert!(matches!(
            reduced
                .authority
                .find_binding(&[0; 16], EffectTag::SetPaymentPolicy, &[0xf6; 32])
                .unwrap()
                .result,
            BindingResult::Acknowledged {
                target_id: None,
                resulting_revision: Some(2)
            }
        ));
        assert!(driver.runtime.authority.relay.is_none());
        assert_eq!(payment(&reduced).attempts.len(), 2);
        assert_eq!(payment(&reduced).attempts[0], admitted.attempts[0]);
        assert_eq!(payment(&reduced).attempts[1].phase, AttemptPhase::Ended);
        assert_eq!(
            payment(&reduced).attempts[1].transport_outcome,
            TransportOutcome::NoHandoffProven
        );
        assert_eq!(payment(&reduced).signed, admitted.signed);
        assert!(payment(&reduced).liability_held());
        super::super::relay::eof(&mut remote);
        assert_output(
            &driver.deliver(response, &mut entropy),
            field(case, "policy_expected"),
        );
    }
}

struct EndCheckpointFailure {
    calls: usize,
}
impl Entropy for EndCheckpointFailure {
    fn fill(&mut self, output: &mut [u8]) -> io::Result<()> {
        assert_eq!(output.len(), 24);
        self.calls += 1;
        if self.calls == 1 {
            output.fill(0xec);
            Ok(())
        } else {
            Err(io::Error::other(
                "exposed post-policy End checkpoint failure",
            ))
        }
    }
}

#[test]
fn actual_owner_cli_end_failure_suppresses_ack_and_reopens_unknown_receipt() {
    let refs = references();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let case = support(&refs, profile, "policy-end-failure-conservative-reopen");
        let params = encoded(field(case, "policy_params"));
        let mut driver = retry_driver(profile);
        let queued = queue_owner_params(&mut driver, "set_payment_policy", &params);
        assert!(driver.ns < 30_000_000_000);
        let mut entropy = RetryEntropy {
            attempt: 0xd2,
            nonce: 0xd0,
        };
        let mut remote = admit_retry(&mut driver, &mut entropy);
        let admitted = payment(&saved(&driver.runtime.authority)).clone();
        let Queued {
            client,
            stream,
            session,
            request,
        } = queued;
        let accepted = driver.tick();
        let mut failure = EndCheckpointFailure { calls: 0 };
        assert!(matches!(
            driver.runtime.authority.dispatch_with(
                &session,
                request,
                Some(&accepted),
                &mut failure
            ),
            Err(BoundaryError::Fatal(_))
        ));
        assert_eq!(failure.calls, 2);
        assert!(driver.runtime.authority.failed());
        assert!(driver.runtime.authority.wallet.is_locked());
        assert!(driver.runtime.authority.relay.is_none());
        drop(stream);
        assert_output(&client.finish(), field(case, "failed_child_expected"));
        super::super::relay::eof(&mut remote);
        let committed = saved(&driver.runtime.authority);
        assert_eq!(committed.policy_revision, 2);
        assert_eq!(committed.default_policy, Policy::ApprovalRequired);
        assert_eq!(payment(&committed), &admitted);
        assert!(matches!(
            committed
                .authority
                .find_binding(&[0; 16], EffectTag::SetPaymentPolicy, &[0xf9; 32])
                .unwrap()
                .result,
            BindingResult::Acknowledged {
                target_id: None,
                resulting_revision: Some(2)
            }
        ));
        assert_eq!(
            payment(&committed).attempts[1].phase,
            AttemptPhase::Admitted
        );
        assert_eq!(
            payment(&committed).attempts[1].transport_outcome,
            TransportOutcome::Pending
        );
        let Driver {
            mut runtime,
            scratch,
            ..
        } = driver;
        let headers = runtime.authority.headers.take();
        let path = runtime.authority.spool.clone();
        let peer = runtime.authority.peer;
        drop(runtime);
        let reopened = unlock_existing(
            Runtime::open(Config {
                profile,
                state_dir: path,
                peer,
                headers,
            })
            .unwrap(),
        );
        let normalized = saved(&reopened.authority);
        let recovered = payment(&normalized);
        assert_eq!(normalized.policy_revision, 2);
        assert_eq!(normalized.default_policy, Policy::ApprovalRequired);
        assert_eq!(recovered.attempts.len(), 2);
        assert_eq!(recovered.attempts[0], admitted.attempts[0]);
        assert_eq!(recovered.attempts[1].phase, AttemptPhase::Ended);
        assert_eq!(
            recovered.attempts[1].transport_outcome,
            TransportOutcome::Unknown
        );
        assert_eq!(recovered.signed, admitted.signed);
        assert!(recovered.liability_held());
        let utc = reopened.authority.wallet.effect_floor().unwrap();
        let mut driver = Driver::from_runtime(reopened, scratch, utc);
        let disk = fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap();
        let queued = queue_owner_params(&mut driver, "set_payment_policy", &params);
        let response = driver.dispatch(queued, &mut entropy);
        assert_output(
            &driver.deliver(response, &mut entropy),
            field(case, "replay_expected"),
        );
        assert_eq!(
            fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
            disk
        );
        assert_eq!(payment(&saved(&driver.runtime.authority)), recovered);
    }
}
