//! Conditional accepted-clock policy dispatch over real wallet publication.
//! Frozen frames are independent bytes; no clock or provider is fabricated.
use super::*;
use crate::authority::Policy;
use crate::local_protocol::{PaymentPolicy, PolicyRequest};
use crate::runtime::conformance::array;
use crate::wallet_state::fixture_support::reference_blob;

pub(super) fn legacy_key() -> [u8; 32] {
    let mut key = [0xd0; 32];
    key[31] = 5;
    key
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
