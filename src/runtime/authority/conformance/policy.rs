//! Conditional accepted-clock policy dispatch over real wallet publication.
//! Frozen frames are independent bytes; no clock or provider is fabricated.
use super::*;
use crate::authority::Policy;
use crate::local_protocol::{ClientSpendingRequest, PaymentPolicy, PolicyRequest};
use crate::runtime::conformance::array;
use crate::wallet_state::fixture_support::reference_blob;

pub(super) fn legacy_key() -> [u8; 32] {
    let mut key = [0xd0; 32];
    key[31] = 5;
    key
}

#[test]
fn checked_client_spending_activates_only_the_reviewed_sole_grant_and_replays_once() {
    use crate::{
        authority::{OperationDetail, PaymentState},
        wallet::{OperationRequest, payments::conformance as pc},
    };

    let profile = Profile::Mainnet;
    let (scratch, store) = pc::directory(profile, false);
    // Use the same already watched change scope as the relay conformance.
    let funded = include_str!("../../../../tests/fixtures/coverage-input-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with("mainnet-schema3-input\t"))
        .and_then(|line| line.split('\t').nth(11))
        .unwrap();
    fs::write(scratch.0.join("w/wallet.oliv"), bytes(funded)).unwrap();
    let mut runtime = unlock_existing(
        Runtime::open(Config {
            profile,
            state_dir: scratch.0.join("w"),
            peer: "127.0.0.1:0".parse().unwrap(),
            headers: Some(store),
        })
        .unwrap(),
    );
    let a = &mut runtime.authority;
    let utc = a.wallet.effect_floor().unwrap();
    let (mut clock, instant) = clock(a, utc);
    let now = sample(&mut clock, a, utc, instant, 0);
    let owner = owner_session(a, Some(&now));
    let actor = agent_session(a, &now);
    let mut entropy = FixtureEntropy::new();
    let baseline = saved(a);
    let approval = |revision, request_key| {
        request(Command::SetPaymentPolicy(PolicyRequest {
            wallet_id: WALLET,
            request_key: [request_key; 32],
            expected_policy_revision: revision,
            policy: PaymentPolicy::ApprovalRequired,
        }))
    };
    ok(a.dispatch_with(
        &owner,
        approval(baseline.policy_revision, 0xa1),
        Some(&now),
        &mut entropy,
    ));
    let (selected, _) = enroll(a, &owner, &now, &mut entropy, 0xa0, None);
    let reviewed = saved(a);
    assert_eq!(reviewed.default_policy, Policy::ApprovalRequired);
    let reviewed_revision = reviewed.policy_revision;
    let selection = ClientSpendingRequest {
        wallet_id: WALLET,
        request_key: [0xa2; 32],
        expected_policy_revision: reviewed_revision,
        integration_id: selected.integration_id,
        expected_credential_generation: selected.credential_generation,
    };
    let wire_request = |selection| {
        let message =
            wire::encode_request(&request(Command::EnableClientSpending(selection)), profile)
                .unwrap();
        wire::decode_request(message.as_bytes(), profile).unwrap()
    };
    let (unauthorized, _) =
        ok(a.dispatch_with(&actor, wire_request(selection), Some(&now), &mut entropy));
    assert_eq!(error(&unauthorized), RefusalCode::Unavailable);
    assert_eq!(saved(a).sequence, reviewed.sequence);

    let rival = [0x11; 16];
    assert!(reviewed.authority.grants.iter().any(|grant| {
        grant.integration_id == rival && grant.capabilities & (8 | 16) == (8 | 16)
    }));
    let (refusal, _) =
        ok(a.dispatch_with(&owner, wire_request(selection), Some(&now), &mut entropy));
    assert_eq!(error(&refusal), RefusalCode::StaleState);
    assert_eq!(saved(a).policy_revision, reviewed_revision);
    ok(a.dispatch_with(
        &owner,
        request(Command::RevokeIntegration(Revocation {
            wallet_id: WALLET,
            request_key: [0xa4; 32],
            integration_id: rival,
        })),
        Some(&now),
        &mut entropy,
    ));
    let (replayed_refusal, _) =
        ok(a.dispatch_with(&owner, wire_request(selection), Some(&now), &mut entropy));
    assert_eq!(error(&replayed_refusal), RefusalCode::StaleState);

    let (wrong_generation, _) = ok(a.dispatch_with(
        &owner,
        wire_request(ClientSpendingRequest {
            request_key: [0xa5; 32],
            expected_credential_generation: selected.credential_generation + 1,
            ..selection
        }),
        Some(&now),
        &mut entropy,
    ));
    assert_eq!(error(&wrong_generation), RefusalCode::StaleState);
    let activated = ClientSpendingRequest {
        request_key: [0xa6; 32],
        ..selection
    };
    let (receipt, recipe) =
        ok(a.dispatch_with(&owner, wire_request(activated), Some(&now), &mut entropy));
    ok(a.check_reply_time_with(&owner, &recipe, Some(&now), &mut entropy));
    let after = saved(a);
    assert_eq!(after.default_policy, Policy::Autonomous);
    assert_eq!(after.policy_revision, reviewed_revision + 1);
    assert_eq!(
        wire::decode_reply(receipt.as_bytes())
            .unwrap()
            .into_owner_acknowledged()
            .unwrap()
            .resulting_revision,
        after.policy_revision
    );

    // Refresh coverage using the funded fixture's accepted chain time. The
    // newly granted client's own credential drives the entire payment intent.
    let current = sample(&mut clock, a, utc, instant, 1_000_000_000);
    let store = a.headers.as_ref().unwrap();
    a.wallet.sync_reconcile(store.chain(), &current).unwrap();
    a.wallet
        .complete_sync(store.chain(), &current, &current)
        .unwrap();
    let client = session(
        a,
        Some(&current),
        selected.integration_id,
        selected.credential_generation,
        *selected.credential_key.as_ref().unwrap().as_bytes(),
    );
    let mut payment_entropy = pc::FixedEntropy::new();
    let prepare = pc::request(profile, "change");
    let work = a
        .start_prepare_with(&client, prepare, Some(&current), &mut payment_entropy)
        .unwrap();
    let prepared_at = sample(&mut clock, a, utc, instant, 2_000_000_000);
    let (preview, _) = ok(a.prepare_reply_with(
        &client,
        CorrelationId::new("prepare").unwrap(),
        prepare,
        work,
        Some(&prepared_at),
        &mut payment_entropy,
    ));
    assert_eq!(
        text(field(&data(&preview), "operation"), "state"),
        "prepared"
    );
    let submitted_at = sample(&mut clock, a, utc, instant, 3_000_000_000);
    let (submit, recipe) = ok(a.dispatch_with(
        &client,
        request(Command::SubmitPayment(OperationRequest {
            wallet_id: WALLET,
            operation_id: pc::OP,
            request_key: [0xa8; 32],
        })),
        Some(&submitted_at),
        &mut payment_entropy,
    ));
    assert!(
        wire::decode_reply(submit.as_bytes())
            .unwrap()
            .error()
            .is_none()
    );
    let submit = data(&submit);
    let operation = field(&submit, "operation");
    assert_eq!(text(operation, "state"), "ready");
    assert_eq!(field(operation, "txid"), &Value::Null);
    ok(a.check_reply_time_with(&client, &recipe, Some(&submitted_at), &mut payment_entropy));

    let store = a.headers.as_ref().unwrap();
    let work = a
        .wallet
        .runtime_sign_ready_start(store, &submitted_at)
        .unwrap()
        .unwrap();
    let signed_at = sample(&mut clock, a, utc, instant, 4_000_000_000);
    a.wallet
        .runtime_sign_ready_finish(
            work,
            a.headers.as_ref().unwrap(),
            &signed_at,
            &mut payment_entropy,
        )
        .unwrap();
    let signed_state = saved(a);
    let operation = signed_state
        .authority
        .operations
        .iter()
        .find(|op| op.operation_id == pc::OP)
        .unwrap();
    assert_eq!(operation.origin_principal_id, selected.integration_id);
    assert_eq!(
        operation.origin_credential_generation,
        selected.credential_generation
    );
    let OperationDetail::Payment(payment) = &operation.detail else {
        panic!("expected the selected client's disposable payment");
    };
    assert_eq!(payment.state, PaymentState::Ready);
    assert!(payment.approval.is_none() && payment.attempts.is_empty());
    let signed = payment.signed.as_ref().expect("verified signed bytes");
    let reference = json::parse(
        include_bytes!("../../../../tests/fixtures/relay-tx-frames-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let row = array(field(&reference, "cases"))
        .iter()
        .find(|row| text(row, "id") == "mainnet-change")
        .unwrap();
    assert_eq!(signed.bytes, bytes(text(row, "frame_hex"))[24..]);

    ok(a.dispatch_with(
        &owner,
        approval(after.policy_revision, 0xa7),
        None,
        &mut entropy,
    ));
    let after_reduction = saved(a);
    let (replay, _) = ok(a.dispatch_with(&owner, wire_request(activated), None, &mut entropy));
    assert_eq!(replay.as_bytes(), receipt.as_bytes());
    let (retarget, _) = ok(a.dispatch_with(
        &owner,
        wire_request(ClientSpendingRequest {
            integration_id: rival,
            ..activated
        }),
        Some(&signed_at),
        &mut entropy,
    ));
    assert_eq!(error(&retarget), RefusalCode::RequestConflict);
    let current = saved(a);
    assert_eq!(current.sequence, after_reduction.sequence);
    assert_eq!(current.default_policy, Policy::ApprovalRequired);
}

#[test]
fn frozen_policy_frames_dispatch_with_lost_reply_replay_and_permanent_tombstones() {
    let data = json::parse(
        include_bytes!("../../../../tests/fixtures/policy-transcripts-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let scratch = Scratch::new();
        let mut runtime = with_historical_refusals(&scratch, profile);
        let a = &mut runtime.authority;
        let utc = a.wallet.effect_floor().unwrap();
        let (mut monitor, instant) = clock(a, utc);
        let accepted = sample(&mut monitor, a, utc, instant, 0);
        let owner = owner_session(a, Some(&accepted));
        let mut entropy = FixtureEntropy::new();
        let sequence = a.wallet.info().unwrap().sequence;
        let prefix = if profile == Profile::Mainnet {
            "mainnet"
        } else {
            "chipnet"
        };
        for (index, suffix) in ["change1-to2", "noop2", "stale1-at2", "change2-to3"]
            .into_iter()
            .enumerate()
        {
            let row = array(field(&data, "cases"))
                .iter()
                .find(|row| text(row, "id") == format!("{prefix}/{suffix}"))
                .unwrap();
            let raw = reference_blob(field(row, "request")).unwrap();
            assert_eq!(
                u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize,
                raw.len() - 4
            );
            let command = wire::decode_request(&raw[4..], profile).unwrap();
            let (frame, recipe) =
                ok(a.dispatch_with(&owner, command, Some(&accepted), &mut entropy));
            let expected = reference_blob(field(row, "response")).unwrap();
            assert_eq!(frame.as_bytes(), &expected[4..]);
            ok(a.check_reply_time_with(&owner, &recipe, Some(&accepted), &mut entropy));
            let state = saved(a);
            assert_eq!(
                state.policy_revision.to_string(),
                text(row, "expected_revision_after")
            );
            assert_eq!(
                state.default_policy,
                if suffix == "change2-to3" {
                    Policy::Autonomous
                } else {
                    Policy::ApprovalRequired
                }
            );
            assert_eq!(state.sequence, sequence + index as u64 + 1);
        }

        // The first successful reply was discarded. Its retained result remains
        // revision 2 after current revision 3, even without a healthy clock.
        let first = array(field(&data, "cases"))
            .iter()
            .find(|row| text(row, "id") == format!("{prefix}/change1-to2"))
            .unwrap();
        let raw = reference_blob(field(first, "request")).unwrap();
        let (frame, recipe) = ok(a.dispatch_with(
            &owner,
            wire::decode_request(&raw[4..], profile).unwrap(),
            None,
            &mut entropy,
        ));
        assert_eq!(
            frame.as_bytes(),
            &reference_blob(field(first, "response")).unwrap()[4..]
        );
        ok(a.check_reply_time_with(&owner, &recipe, None, &mut entropy));
        assert_eq!(saved(a).sequence, sequence + 4);
        assert_eq!(saved(a).policy_revision, 3);

        let (legacy, _) = ok(a.dispatch_with(
            &owner,
            request(Command::SetPaymentPolicy(PolicyRequest {
                wallet_id: WALLET,
                request_key: legacy_key(),
                expected_policy_revision: 1,
                policy: PaymentPolicy::ApprovalRequired,
            })),
            None,
            &mut entropy,
        ));
        assert_eq!(error(&legacy), RefusalCode::UnsupportedData);
        let (conflict, _) = ok(a.dispatch_with(
            &owner,
            request(Command::SetPaymentPolicy(PolicyRequest {
                wallet_id: WALLET,
                request_key: legacy_key(),
                expected_policy_revision: 3,
                policy: PaymentPolicy::ApprovalRequired,
            })),
            None,
            &mut entropy,
        ));
        assert_eq!(error(&conflict), RefusalCode::RequestConflict);
        assert_eq!(saved(a).sequence, sequence + 4);

        // Increasing without time authority fails; reducing and no-opting use
        // the owner safety path and publish exactly one retained intention.
        let (reduced, _) = ok(a.dispatch_with(
            &owner,
            request(Command::SetPaymentPolicy(PolicyRequest {
                wallet_id: WALLET,
                request_key: [0xf1; 32],
                expected_policy_revision: 3,
                policy: PaymentPolicy::ApprovalRequired,
            })),
            None,
            &mut entropy,
        ));
        assert_eq!(
            wire::decode_reply(reduced.as_bytes())
                .unwrap()
                .into_owner_acknowledged()
                .unwrap()
                .resulting_revision,
            4
        );
        let (noop, _) = ok(a.dispatch_with(
            &owner,
            request(Command::SetPaymentPolicy(PolicyRequest {
                wallet_id: WALLET,
                request_key: [0xf2; 32],
                expected_policy_revision: 4,
                policy: PaymentPolicy::ApprovalRequired,
            })),
            None,
            &mut entropy,
        ));
        assert_eq!(
            wire::decode_reply(noop.as_bytes())
                .unwrap()
                .into_owner_acknowledged()
                .unwrap()
                .resulting_revision,
            4
        );
        let (increase, _) = ok(a.dispatch_with(
            &owner,
            request(Command::SetPaymentPolicy(PolicyRequest {
                wallet_id: WALLET,
                request_key: [0xf3; 32],
                expected_policy_revision: 4,
                policy: PaymentPolicy::Autonomous,
            })),
            None,
            &mut entropy,
        ));
        assert_eq!(error(&increase), RefusalCode::ClockUncertain);
        assert_eq!(saved(a).sequence, sequence + 6);
        assert_eq!(saved(a).policy_revision, 4);
    }
}
