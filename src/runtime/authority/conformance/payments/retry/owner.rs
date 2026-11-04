//! Owner-only additions to the existing real retry/socket fixture. Accepted
//! historical Samples qualify these kernels, not present OS clock or network.
use super::*;
use crate::{
    authority::{AttemptKind, EffectTag},
    local_protocol::OwnerRelayRequest,
    synchronization::conformance::retry::completion_for_operation,
    wallet::{Revocation, Rotation},
};

fn catalog(file: &str) -> Value {
    json::parse(
        &fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(file),
        )
        .unwrap(),
        Limits::SNAPSHOT,
    )
    .unwrap()
}
fn named(file: &str, profile: Profile, suffix: &str) -> Value {
    let values = catalog(file);
    let Value::Array(rows) = values else {
        panic!("owner literal index")
    };
    rows.into_iter()
        .find(|row| text(row, "id") == format!("{}/{suffix}", pc::name(profile)))
        .unwrap()
}
fn command(f: &Fixture, key: [u8; 32]) -> OwnerRelayRequest {
    let state = saved(&f.runtime.authority);
    OwnerRelayRequest {
        wallet_id: state.wallet_id,
        request_key: key,
        operation_id: pc::OP,
        transaction_digest: payment(&state).signed.as_ref().unwrap().digest,
        expected_policy_revision: state.policy_revision,
        expected_recovery_generation: state.generation,
        expected_account_restriction_revision: state.restriction_revision,
    }
}
fn literal_command(f: &Fixture, name: &str) -> OwnerRelayRequest {
    let row = named(
        "owner-relay-results-v1.json",
        f.runtime.authority.profile(),
        name,
    );
    let request = command(f, pc::bytes(text(&row, "request_key")).try_into().unwrap());
    let normalized = Command::AuthorizePaymentRelay(request)
        .normalized()
        .unwrap()
        .unwrap();
    assert_eq!(
        normalized.payload(),
        pc::bytes(text(&row, "canonical_payload_hex"))
    );
    assert_eq!(
        normalized.binding_digest(&[0; 16]).unwrap().as_slice(),
        pc::bytes(text(&row, "binding_digest"))
    );
    request
}
fn expected_frame(profile: Profile) -> Vec<u8> {
    let values = catalog("relay-tx-frames-v1.json");
    pc::bytes(text(
        row(&values, &format!("{}-change", pc::name(profile))),
        "frame_hex",
    ))
}
fn owner_ready(f: &mut Fixture, name: &str, ns: u64) -> (TcpStream, Sample, OwnerRelayRequest) {
    let request = literal_command(f, name);
    let before = fs::read(f._scratch.0.join("w/wallet.oliv")).unwrap();
    let now = f.at(ns);
    let a = &mut f.runtime.authority;
    let owner = owner_session(a, Some(&now));
    let (pending, recipe) = ok(a.dispatch_with(
        &owner,
        rrequest(Command::AuthorizePaymentRelay(request)),
        Some(&now),
        &mut f.entropy,
    ));
    assert_eq!(error(&pending), RefusalCode::Busy);
    assert!(!recipe.defers_signing());
    assert!(a.relay.is_none());
    assert_eq!(
        fs::read(f._scratch.0.join("w/wallet.oliv")).unwrap(),
        before,
        "no key/Attempt/publication is consumed by missing facts/transport"
    );
    let started = f.at(ns + 1);
    let terminal = f.at(ns + 250_000_000);
    let finish = f.at(ns + 500_000_000);
    let a = &mut f.runtime.authority;
    let evidence = completion_for_operation(
        &mut a.wallet,
        a.headers.as_mut().unwrap(),
        &started,
        &terminal,
        &finish,
        pc::OP,
    );
    let (address, server) = handshake_peer(a.profile());
    a.peer = address;
    assert!(
        a.begin_owner_relay(pc::OP, evidence, Some(&finish))
            .unwrap()
    );
    let mut remote = server.join().unwrap();
    f.ready();
    let ready_at = f.at(ns + 750_000_000);
    let a = &mut f.runtime.authority;
    assert!(matches!(&a.relay, Some(RelaySlot::Ready { candidate, .. }) if candidate.is_owner()));
    let prepared = fs::read(f._scratch.0.join("w/wallet.oliv")).unwrap();
    assert!(
        !a.admit_relay_with(Some(&ready_at), &mut f.entropy).unwrap(),
        "the ordinary automatic admission kernel cannot consume owner Ready"
    );
    assert!(!a.relay_step(true).unwrap());
    assert!(matches!(&a.relay, Some(RelaySlot::Ready { candidate, .. }) if candidate.is_owner()));
    assert_eq!(
        fs::read(f._scratch.0.join("w/wallet.oliv")).unwrap(),
        prepared
    );
    no_bytes(&mut remote);
    (remote, ready_at, request)
}
fn consume(
    f: &mut Fixture,
    name: &str,
    request: OwnerRelayRequest,
    now: &Sample,
    next_due: Option<u64>,
) -> (Frame, ReplyRecipe) {
    let expected = named(
        "owner-relay-results-v1.json",
        f.runtime.authority.profile(),
        name,
    );
    let id = pc::bytes(text(&expected, "consumed_attempt_id"))
        .try_into()
        .unwrap();
    f.entropy.attempt_ids.push_back(id);
    let a = &mut f.runtime.authority;
    let before = saved(a);
    let owner = owner_session(a, Some(now));
    let (reply, recipe) = ok(a.dispatch_with(
        &owner,
        rrequest(Command::AuthorizePaymentRelay(request)),
        Some(now),
        &mut f.entropy,
    ));
    assert!(!recipe.defers_signing());
    assert!(matches!(a.relay, Some(RelaySlot::Sending { .. })));
    let mut expected_data = field(&expected, "owner_result_DATA").clone();
    // The mixed runtime trace has a deliberately different ordinary2 UTC
    // premise. Only its independently specified +120 ordinary due is projected.
    if let Some(due) = next_due {
        let Value::Object(fields) = &mut expected_data else {
            unreachable!()
        };
        let Value::Object(operation) =
            &mut fields.iter_mut().find(|(k, _)| k == "operation").unwrap().1
        else {
            unreachable!()
        };
        operation
            .iter_mut()
            .find(|(k, _)| k == "next_ordinary_relay_at_utc")
            .unwrap()
            .1 = Value::String(due.to_string());
    }
    assert_eq!(data(&reply), expected_data);
    let after = saved(a);
    assert_eq!(after.sequence, before.sequence + 1);
    assert_eq!(after.restriction_revision, before.restriction_revision + 1);
    assert_eq!(
        payment(&after).ordinary_admissions(),
        payment(&before).ordinary_admissions()
    );
    assert_eq!(
        payment(&after).owner_admissions(),
        payment(&before).owner_admissions() + 1
    );
    assert_eq!(
        &payment(&after).attempts[..payment(&before).attempts.len()],
        &payment(&before).attempts[..]
    );
    let attempt = payment(&after).attempts.last().unwrap();
    assert_eq!(attempt.attempt_id, id);
    assert_eq!(attempt.kind, AttemptKind::Owner);
    assert_eq!(attempt.authority.principal_id, [0; 16]);
    assert_eq!(attempt.authority.credential_generation, 1);
    assert_eq!(attempt.authority.grant_id, None);
    assert_eq!(attempt.authority.approval_binding_digest, None);
    assert!(f.entropy.attempt_ids.is_empty());
    (reply, recipe)
}

#[test]
fn actual_owner_ready_requires_live_consumption_and_lost_reply_replays_without_another_invocation()
{
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::new(profile);
        let (mut remote, _, request) = owner_ready(&mut f, "ownerA", 10_000_000_000);
        let now = f.at(11_000_000_000);
        let (reply, recipe) = consume(&mut f, "ownerA", request, &now, None);
        drop(recipe); // Simulated lost output after the actual atomic consume.
        no_bytes(&mut remote);
        let a = &mut f.runtime.authority;
        let owner = owner_session(a, Some(&now));
        let bytes = fs::read(f._scratch.0.join("w/wallet.oliv")).unwrap();
        let (replay, _) = ok(a.dispatch_with(
            &owner,
            rrequest(Command::AuthorizePaymentRelay(request)),
            Some(&now),
            &mut f.entropy,
        ));
        assert_eq!(replay.as_bytes(), reply.as_bytes());
        assert_eq!(fs::read(f._scratch.0.join("w/wallet.oliv")).unwrap(), bytes);
        let mut changed = request;
        changed.expected_policy_revision += 1;
        let (conflict, _) = ok(a.dispatch_with(
            &owner,
            rrequest(Command::AuthorizePaymentRelay(changed)),
            Some(&now),
            &mut f.entropy,
        ));
        assert_eq!(error(&conflict), RefusalCode::RequestConflict);
        no_bytes(&mut remote);
        f.finish(&now, &mut remote, 2);
        let after = f.at(12_000_000_000);
        let a = &mut f.runtime.authority;
        let owner = owner_session(a, Some(&after));
        let before = fs::read(f._scratch.0.join("w/wallet.oliv")).unwrap();
        let (replay, mut recipe) = ok(a.dispatch_with(
            &owner,
            rrequest(Command::AuthorizePaymentRelay(request)),
            Some(&after),
            &mut f.entropy,
        ));
        let expected = named("owner-relay-states-v1.json", profile, "ownerA/ended");
        assert_eq!(data(&replay), *field(&expected, "owner_result_DATA"));
        ok(a.check_reply_with(&owner, &mut recipe, Some(&after), &mut f.entropy));
        assert_eq!(
            fs::read(f._scratch.0.join("w/wallet.oliv")).unwrap(),
            before
        );
        assert!(a.relay.is_none());
        assert_eq!(payment(&saved(a)).attempts.len(), 2);
    }
}

#[test]
fn actual_mixed_spine_keeps_three_ordinary_and_allows_four_deliberate_owner_invocations() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::new(profile);
        let original = f.payment();
        let (mut remote, _, request) = owner_ready(&mut f, "ownerA", 10_000_000_000);
        let original_request = request;
        let at = f.at(11_000_000_000);
        consume(&mut f, "ownerA", request, &at, None);
        f.finish(&at, &mut remote, 2);
        let (mut ordinary2, at2) = f.begin(30_000_000_000);
        f.send(&at2, &mut ordinary2, 3);
        assert_eq!(f.payment().ordinary_admissions(), 2);
        let (mut remote, _, request) = owner_ready(&mut f, "ownerB", 80_000_000_000);
        let at = f.at(81_000_000_000);
        consume(&mut f, "ownerB", request, &at, Some(at2.utc() + 120));
        f.finish(&at, &mut remote, 4);
        let (early, before) = f.qualified(149_999_999_999);
        assert!(
            !f.runtime
                .authority
                .begin_retry(early, Some(&before))
                .unwrap()
        );
        let (mut ordinary3, at3) = f.begin(150_000_000_000);
        f.send(&at3, &mut ordinary3, 5);
        for (name, start, admitted, count) in [
            ("ownerC", 210_000_000_000, 211_000_000_000, 6),
            ("ownerD", 245_000_000_000, 246_000_000_000, 7),
        ] {
            let (mut remote, _, request) = owner_ready(&mut f, name, start);
            let at = f.at(admitted);
            consume(&mut f, name, request, &at, None);
            f.finish(&at, &mut remote, count);
        }
        let final_payment = f.payment();
        assert_eq!(final_payment.ordinary_admissions(), 3);
        assert_eq!(final_payment.owner_admissions(), 4);
        assert_eq!(final_payment.attempts.len(), 7);
        assert_eq!(
            final_payment
                .attempts
                .iter()
                .map(|a| a.number)
                .collect::<Vec<_>>(),
            (1..=7).collect::<Vec<_>>()
        );
        assert_eq!(final_payment.attempts[0], original.attempts[0]);
        assert_eq!(final_payment.signed, original.signed);
        assert_eq!(final_payment.next_ordinary_relay_at_utc().unwrap(), None);
        let now = f.at(400_000_000_000);
        assert!(
            f.runtime
                .authority
                .wallet
                .runtime_relay_run_target(None)
                .unwrap()
                .is_none()
        );
        assert!(!f.runtime.authority.relay_step(true).unwrap());
        assert!(f.runtime.authority.relay.is_none());
        assert_eq!(f.payment(), final_payment);
        let a = &mut f.runtime.authority;
        let owner = owner_session(a, Some(&now));
        let (reply, _) = ok(a.dispatch_with(
            &owner,
            rrequest(Command::AuthorizePaymentRelay(original_request)),
            Some(&now),
            &mut f.entropy,
        ));
        let expected = named(
            "owner-relay-results-v1.json",
            profile,
            "replay/ownerD/ended",
        );
        assert_eq!(data(&reply), *field(&expected, "owner_result_DATA"));
        assert_eq!(payment(&saved(a)), &final_payment);
    }
}

#[test]
fn origin_only_rotation_preserves_owner_ready_and_revocation_preserves_zero_or_positive_prefix_sender()
 {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for prefix in [false, true] {
            let mut f = Fixture::new(profile);
            let (mut remote, _, request) = owner_ready(&mut f, "ownerA", 10_000_000_000);
            let rotate_at = f.at(10_900_000_000);
            let a = &mut f.runtime.authority;
            let before = saved(a);
            let owner = owner_session(a, Some(&rotate_at));
            ok(a.dispatch_with(
                &owner,
                rrequest(Command::RotateIntegration(Rotation {
                    wallet_id: WALLET,
                    integration_id: [0x11; 16],
                    expected_credential_generation: 2,
                    request_key: [0xed; 32],
                })),
                Some(&rotate_at),
                &mut f.entropy,
            ));
            assert_eq!(saved(a).restriction_revision, before.restriction_revision);
            assert!(
                matches!(&a.relay, Some(RelaySlot::Ready { candidate, .. }) if candidate.is_owner())
            );
            no_bytes(&mut remote);
            let now = f.at(11_000_000_000);
            consume(&mut f, "ownerA", request, &now, None);
            let mut actual = Vec::new();
            if prefix {
                let a = &mut f.runtime.authority;
                let Some(RelaySlot::Sending { ticket, mut sender }) = a.relay.take() else {
                    panic!("owner sender")
                };
                a.wallet
                    .runtime_relay_guard(
                        &ticket,
                        &sender.identity(),
                        a.headers.as_ref().unwrap().chain(),
                        &now,
                        crate::wallet::payments::RelayWriteStage::FirstByte,
                    )
                    .unwrap();
                assert!(matches!(
                    sender.write_prefix_once_for_conformance(1),
                    crate::peer::relay::Step::Progress
                ));
                let mut byte = [0];
                remote.read_exact(&mut byte).unwrap();
                actual.extend(byte);
                a.wallet
                    .runtime_relay_checkpoint(
                        &ticket,
                        crate::wallet::payments::RelayCheckpoint::HandedOff,
                        Some(&now),
                        &mut f.entropy,
                    )
                    .unwrap();
                a.relay = Some(RelaySlot::Sending { ticket, sender });
            }
            let revoke_at = f.at(12_000_000_000);
            let a = &mut f.runtime.authority;
            let before = saved(a);
            let owner = owner_session(a, Some(&revoke_at));
            ok(a.dispatch_with(
                &owner,
                rrequest(Command::RevokeIntegration(Revocation {
                    wallet_id: WALLET,
                    integration_id: [0x11; 16],
                    request_key: [0xee; 32],
                })),
                Some(&revoke_at),
                &mut f.entropy,
            ));
            assert!(matches!(a.relay, Some(RelaySlot::Sending { .. })));
            assert_eq!(
                payment(&saved(a)).attempts,
                payment(&before).attempts,
                "origin-only loss cannot invent a retirement End"
            );
            for _ in 0..1000 {
                a.pump_relay_with(Some(&revoke_at), &mut f.entropy).unwrap();
                if a.relay.is_none() {
                    break;
                }
            }
            assert!(a.relay.is_none());
            remote.read_to_end(&mut actual).unwrap();
            assert_eq!(actual, expected_frame(profile));
            let ended = saved(a);
            assert_eq!(payment(&ended).attempts.len(), 2);
            assert_eq!(
                payment(&ended).attempts[1].transport_outcome,
                TransportOutcome::LocalWriteComplete
            );
            assert_eq!(payment(&ended).attempts[1].phase, AttemptPhase::Ended);
            assert_eq!(
                ended.sequence,
                before.sequence + 2,
                "one revoke plus one mandatory End"
            );
            assert!(
                ended
                    .authority
                    .find_binding(
                        &[0; 16],
                        EffectTag::AuthorizePaymentRelay,
                        &request.request_key
                    )
                    .is_some()
            );
        }
    }
}

#[test]
fn real_owner_policy_invalidation_stops_zero_or_positive_prefix_and_keeps_one_historical_end() {
    for prefix in [false, true] {
        let mut f = Fixture::new(Profile::Mainnet);
        let (mut remote, _, request) = owner_ready(&mut f, "ownerA", 10_000_000_000);
        let now = f.at(11_000_000_000);
        consume(&mut f, "ownerA", request, &now, None);
        let mut observed = Vec::new();
        let a = &mut f.runtime.authority;
        if prefix {
            let Some(RelaySlot::Sending { ticket, mut sender }) = a.relay.take() else {
                panic!("owner sender")
            };
            a.wallet
                .runtime_relay_guard(
                    &ticket,
                    &sender.identity(),
                    a.headers.as_ref().unwrap().chain(),
                    &now,
                    crate::wallet::payments::RelayWriteStage::FirstByte,
                )
                .unwrap();
            assert!(matches!(
                sender.write_prefix_once_for_conformance(1),
                crate::peer::relay::Step::Progress
            ));
            let mut byte = [0];
            remote.read_exact(&mut byte).unwrap();
            observed.extend(byte);
            a.wallet
                .runtime_relay_checkpoint(
                    &ticket,
                    crate::wallet::payments::RelayCheckpoint::HandedOff,
                    Some(&now),
                    &mut f.entropy,
                )
                .unwrap();
            a.relay = Some(RelaySlot::Sending { ticket, sender });
        }
        let reduce_at = f.at(12_000_000_000);
        let a = &mut f.runtime.authority;
        let before = saved(a);
        let owner = owner_session(a, Some(&reduce_at));
        let (reply, _) = ok(a.dispatch_with(
            &owner,
            rrequest(Command::SetPaymentPolicy(PolicyRequest {
                wallet_id: WALLET,
                request_key: [0xef; 32],
                expected_policy_revision: 1,
                policy: PaymentPolicy::ApprovalRequired,
            })),
            Some(&reduce_at),
            &mut f.entropy,
        ));
        assert!(
            wire::decode_reply(reply.as_bytes())
                .unwrap()
                .error()
                .is_none()
        );
        assert!(a.relay.is_none());
        remote.read_to_end(&mut observed).unwrap();
        assert_eq!(
            observed,
            expected_frame(Profile::Mainnet)[..usize::from(prefix)]
        );
        let ended = saved(a);
        assert_eq!(ended.sequence, before.sequence + 2);
        assert_eq!(payment(&ended).attempts.len(), 2);
        let old = payment(&before).attempts.last().unwrap();
        let last = payment(&ended).attempts.last().unwrap();
        assert_eq!(last.authority, old.authority);
        assert_eq!(
            last.owner_request_binding_digest,
            old.owner_request_binding_digest
        );
        assert_eq!(last.phase, AttemptPhase::Ended);
        assert_eq!(
            last.transport_outcome,
            if prefix {
                TransportOutcome::TransportError
            } else {
                TransportOutcome::NoHandoffProven
            }
        );
        let bytes = fs::read(f._scratch.0.join("w/wallet.oliv")).unwrap();
        assert!(!a.pump_relay_with(Some(&reduce_at), &mut f.entropy).unwrap());
        assert_eq!(
            fs::read(f._scratch.0.join("w/wallet.oliv")).unwrap(),
            bytes,
            "a consumed owner invocation has exactly one historical End"
        );
        assert!(payment(&ended).liability_held());
    }
}

struct NoEndNonce;
impl Entropy for NoEndNonce {
    fn fill(&mut self, output: &mut [u8]) -> io::Result<()> {
        assert_eq!(
            output.len(),
            24,
            "the existing End publisher needs a snapshot nonce"
        );
        Err(io::Error::other("exposed owner End nonce failure"))
    }
}
#[test]
fn failed_owner_end_has_no_ack_and_reopens_unknown_without_rearming_the_receipt() {
    let profile = Profile::Mainnet;
    let mut f = Fixture::new(profile);
    let (mut remote, _, request) = owner_ready(&mut f, "ownerA", 10_000_000_000);
    let now = f.at(11_000_000_000);
    consume(&mut f, "ownerA", request, &now, None);
    let at = f.at(12_000_000_000);
    let a = &mut f.runtime.authority;
    let before = saved(a);
    let owner = owner_session(a, Some(&at));
    assert!(matches!(
        a.dispatch_with(&owner, rrequest(Command::Lock), Some(&at), &mut NoEndNonce),
        Err(BoundaryError::Fatal(_))
    ));
    assert!(a.failed() && a.wallet.is_locked() && a.relay.is_none());
    eof(&mut remote);
    assert_eq!(saved(a).sequence, before.sequence);
    assert_eq!(payment(&saved(a)), payment(&before));
    let headers = a.headers.take();
    let peer = a.peer;
    let state_dir = a.spool.clone();
    drop(f.runtime);
    let mut reopened = unlock_existing(
        Runtime::open(Config {
            profile,
            state_dir,
            peer,
            headers,
        })
        .unwrap(),
    );
    let a = &mut reopened.authority;
    let state = saved(a);
    let attempt = payment(&state).attempts.last().unwrap();
    assert_eq!(attempt.kind, AttemptKind::Owner);
    assert_eq!(attempt.phase, AttemptPhase::Ended);
    assert_eq!(attempt.transport_outcome, TransportOutcome::Unknown);
    assert_eq!(
        attempt.authority,
        payment(&before).attempts.last().unwrap().authority
    );
    assert_eq!(
        attempt.owner_request_binding_digest,
        payment(&before)
            .attempts
            .last()
            .unwrap()
            .owner_request_binding_digest
    );
    assert!(a.relay.is_none());
    let owner = owner_session(a, None);
    let before_replay = fs::read(f._scratch.0.join("w/wallet.oliv")).unwrap();
    let (reply, recipe) = ok(a.dispatch_with(
        &owner,
        rrequest(Command::AuthorizePaymentRelay(request)),
        None,
        &mut f.entropy,
    ));
    assert!(!recipe.defers_signing());
    let literal = named("owner-relay-results-v1.json", profile, "ownerA");
    assert_eq!(
        text(&data(&reply), "attempt_id"),
        text(&literal, "consumed_attempt_id")
    );
    assert_eq!(
        fs::read(f._scratch.0.join("w/wallet.oliv")).unwrap(),
        before_replay
    );
    assert!(a.relay.is_none());
    assert_eq!(payment(&saved(a)).attempts.len(), 2);
}
