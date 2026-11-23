//! Wallet-owned owner admission kernels over real acquired reconciliation.
//! Historical accepted Samples and local rewraps remain explicit premises;
//! controller scheduling, socket prefixes and reply loss belong to runtime.
use super::*;
use crate::authority::AttemptKind;
use crate::local_protocol::{Command, NormalizedEffect, OwnerRelayRequest};
use crate::wallet::payments::{OwnerRelayOutcome, OwnerRelayReceipt};

fn request(f: &Fixture, key: [u8; 32]) -> OwnerRelayRequest {
    let state = &f.wallet.authority().unwrap().state;
    OwnerRelayRequest {
        wallet_id: state.wallet_id,
        request_key: key,
        operation_id: OP,
        transaction_digest: payment(&f.wallet).signed.as_ref().unwrap().digest,
        expected_policy_revision: state.policy_revision,
        expected_recovery_generation: state.generation,
        expected_account_restriction_revision: state.restriction_revision,
    }
}
fn normalized(request: OwnerRelayRequest) -> NormalizedEffect {
    Command::AuthorizePaymentRelay(request)
        .normalized()
        .unwrap()
        .unwrap()
}

#[test]
fn owner_can_obtain_the_exact_relay_command_context_for_a_retained_payment() {
    use crate::local_protocol::{CorrelationId, request_from_params};
    let mut f = held(Profile::Chipnet, 1);
    let wallet_id = submit(f.profile).wallet_id;
    let read = ReadRequest::GetPaymentRelayContext {
        wallet_id,
        operation_id: OP,
    };
    let owner = owner(&mut f.wallet);
    let result = f
        .wallet
        .read(ReadSession::Owner(&owner), Some(&f.store), None, &read)
        .unwrap()
        .into_data();
    let mut displayed = crate::hash::sha256(&bytes(text(&result, "transaction_digest")));
    displayed.reverse();
    assert_eq!(bytes(text(&result, "txid")), displayed);
    let attempt = field(&result, "last_attempt");
    assert_eq!(text(attempt, "number"), "1");
    assert_eq!(text(attempt, "kind"), "ordinary");
    assert_eq!(text(attempt, "phase"), "ended");
    assert_eq!(text(attempt, "transport_outcome"), "localWriteComplete");
    let expected = result_row(f.profile, "ownerA");
    let Value::Object(mut params) = result else {
        panic!("missing owner relay context")
    };
    params.retain(|(key, _)| !matches!(key.as_str(), "txid" | "network" | "last_attempt"));
    params.push((
        "request_key".into(),
        field(&expected, "request_key").clone(),
    ));
    let request = request_from_params(
        CorrelationId::new("relay").unwrap(),
        "authorize_payment_relay",
        &json::encode(&Value::Object(params), Limits::WIRE).unwrap(),
        f.profile,
    )
    .unwrap();
    let effect = request.command.normalized().unwrap().unwrap();
    assert_eq!(
        effect.payload(),
        bytes(text(&expected, "canonical_payload_hex"))
    );

    // The originating payment client can inspect its own operation but cannot
    // obtain the extra owner command context, even with its payment grant.
    let now = f.sample(0);
    let integration = agent(&mut f.wallet, &f.store, &now);
    let session = ReadSession::Integration(&integration);
    let context = f
        .wallet
        .read_barrier_with(
            session,
            Some(&f.store),
            Some(&now),
            &mut FixedEntropy::new(),
            ordinary_publish,
        )
        .unwrap();
    let own_operation = ReadRequest::GetOperation {
        wallet_id,
        selector: OperationSelector::ById(OP),
    };
    assert!(
        f.wallet
            .project_read(session, Some(&f.store), &context, &own_operation)
            .is_ok()
    );
    assert!(matches!(
        f.wallet
            .project_read(session, Some(&f.store), &context, &read),
        Err(Error::AuthorityUnavailable)
    ));
}
fn result_row(profile: Profile, suffix: &str) -> Value {
    let values = data("owner-relay-results-v1.json");
    let id = format!("{}/{suffix}", name(profile));
    rows(&values)
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap()
        .clone()
}
fn literal_command(f: &Fixture, suffix: &str) -> (NormalizedEffect, [u8; 16]) {
    let expected = result_row(f.profile, suffix);
    let command = normalized(request(
        f,
        bytes(text(&expected, "request_key")).try_into().unwrap(),
    ));
    assert_eq!(
        command.payload(),
        bytes(text(&expected, "canonical_payload_hex"))
    );
    assert_eq!(
        command.binding_digest(&[0; 16]).unwrap().as_slice(),
        bytes(text(&expected, "binding_digest"))
    );
    (
        command,
        bytes(text(&expected, "consumed_attempt_id"))
            .try_into()
            .unwrap(),
    )
}
fn assert_linked_cut(f: &Fixture, role: &str) {
    let expected = data("owner-relay-states-v1.json");
    let id = format!("{}/{role}", name(f.profile));
    let row = rows(&expected)
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap();
    let Value::Number(length) = field(row, "bytes") else {
        panic!("canonical byte count");
    };
    let plain = disk(&f.scratch, f.profile).1;
    assert_eq!(plain.len(), length.parse::<usize>().unwrap(), "{id}");
    assert_eq!(
        sha256(&plain).as_slice(),
        bytes(text(row, "sha256")),
        "{id}"
    );
}
fn owner_opportunity(f: &mut Fixture, start: u64) -> (RelayCandidate, Sample) {
    let started = f.sample(start);
    let terminal = f.sample(start + 250_000_000);
    let finished = f.sample(start + 500_000_000);
    let evidence = crate::synchronization::conformance::retry::completion_for_operation(
        &mut f.wallet,
        &mut f.store,
        &started,
        &terminal,
        &finished,
        OP,
    );
    let candidate = f
        .wallet
        .runtime_owner_relay_candidate(evidence, &f.store, &finished)
        .unwrap()
        .expect("genuine owner factual opportunity");
    assert!(candidate.is_owner());
    assert_eq!(candidate.operation_id(), OP);
    (candidate, finished)
}
fn consume(
    f: &mut Fixture,
    owner: &OwnerSession,
    command: &NormalizedEffect,
    candidate: &RelayCandidate,
    now: &Sample,
    id: [u8; 16],
    publish: Publisher,
) -> Result<OwnerRelayOutcome> {
    let frame = f.wallet.prepare_relay_frame(candidate)?;
    let mut entropy = fresh_entropy(f);
    entropy.ids = VecDeque::from([id]);
    f.wallet.owner_relay_with(
        owner,
        command,
        Some((candidate, &frame.identity())),
        Some(&f.store),
        Some(now),
        &mut entropy,
        publish,
    )
}
fn admitted(result: OwnerRelayOutcome) -> (OwnerRelayReceipt, Box<AdmissionTicket>) {
    match result {
        OwnerRelayOutcome::Admitted { receipt, ticket } => (receipt, ticket),
        _ => panic!("owner command did not consume"),
    }
}

#[test]
fn owner_kernel_consumes_exact_literal_cause_and_replays_original_context_after_end() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = held(profile, 1);
        anchor(&mut f);
        let (candidate, _) = owner_opportunity(&mut f, 4_000_000_000);
        let owner = owner(&mut f.wallet);
        let (command, id) = literal_command(&f, "ownerA");
        let now = f.sample(5_000_000_000);
        let before = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let original = payment(&f.wallet).clone();
        let mut entropy = fresh_entropy(&f);
        assert!(matches!(
            f.wallet
                .owner_relay_with(
                    &owner,
                    &command,
                    None,
                    Some(&f.store),
                    Some(&now),
                    &mut entropy,
                    ordinary_publish
                )
                .unwrap(),
            OwnerRelayOutcome::Pending { operation_id: OP }
        ));
        assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), before);
        let identity = f.wallet.prepare_relay_frame(&candidate).unwrap().identity();
        let (receipt, ticket) = admitted(
            consume(
                &mut f,
                &owner,
                &command,
                &candidate,
                &now,
                id,
                ordinary_publish,
            )
            .unwrap(),
        );
        assert_eq!(receipt.operation_id, OP);
        assert_eq!(receipt.attempt_id, id);
        let current = payment(&f.wallet);
        assert_eq!(
            current.attempts[..original.attempts.len()],
            original.attempts
        );
        assert_eq!(current.ordinary_admissions(), 1);
        assert_eq!(current.owner_admissions(), 1);
        assert_eq!(current.attempts.last().unwrap().number, 2);
        assert_eq!(current.attempts.last().unwrap().kind, AttemptKind::Owner);
        assert_eq!(current.attempts.last().unwrap().authority.grant_id, None);
        assert_eq!(
            current
                .attempts
                .last()
                .unwrap()
                .authority
                .approval_binding_digest,
            None
        );
        assert_eq!(
            current.next_ordinary_relay_at_utc(),
            original.next_ordinary_relay_at_utc()
        );
        let expected = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "tests/fixtures/owner-relay-{}-ownerA-admitted-plaintext-v1.json",
            name(profile)
        )))
        .unwrap();
        crate::wallet_state::fixture_support::assert_exact_bytes(
            &disk(&f.scratch, profile).1,
            &expected,
            "actual wallet owner admission",
        );
        // The full source barrier belongs before the final accepted Sample.
        // Removing its files then isolates this pure final guard: repeating
        // either source read here would fail instead of allowing the check.
        f.wallet.runtime_owner_commitment().unwrap();
        let handoff = f.sample(5_000_000_001);
        let root = f.scratch.0.join("w");
        for file in ["wallet.oliv", "owner.bootstrap"] {
            fs::rename(root.join(file), root.join(format!("{file}.guard"))).unwrap();
        }
        assert!(f.wallet.runtime_owner_commitment().is_err());
        f.wallet
            .check_relay_handoff_at(
                &ticket,
                &identity,
                f.store.chain(),
                &handoff,
                RelayWriteStage::FirstByte,
            )
            .unwrap();
        let commitment = f.wallet.authority().unwrap().state.owner_commitment;
        f.wallet.unlocked.as_mut().unwrap().state.owner_commitment[0] ^= 1;
        assert!(matches!(
            f.wallet.check_relay_handoff_at(
                &ticket,
                &identity,
                f.store.chain(),
                &handoff,
                RelayWriteStage::FirstByte
            ),
            Err(Error::AuthorityUnavailable)
        ));
        f.wallet.unlocked.as_mut().unwrap().state.owner_commitment = commitment;
        f.wallet
            .check_relay_handoff_at(
                &ticket,
                &identity,
                f.store.chain(),
                &handoff,
                RelayWriteStage::FirstByte,
            )
            .unwrap();
        for file in ["wallet.oliv", "owner.bootstrap"] {
            fs::rename(root.join(format!("{file}.guard")), root.join(file)).unwrap();
        }
        let frame = f.wallet.prepare_relay_frame(&candidate);
        assert!(matches!(frame, Err(Error::StaleState)));
        // No sender is manufactured by this kernel test. Unknown is the
        // conservative End; actual socket outcome/prefix proofs stay in C.
        let ended = f.sample(7_000_000_000);
        checkpoint(
            &mut f,
            &ticket,
            RelayCheckpoint::Ended(TransportOutcome::Unknown),
            Some(&ended),
        );
        let unchanged = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let mut entropy = fresh_entropy(&f);
        let replay = f
            .wallet
            .owner_relay_with(
                &owner,
                &command,
                None,
                None,
                None,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let OwnerRelayOutcome::Retained(replay) = replay else {
            panic!("retained owner result");
        };
        assert_eq!(replay.attempt_id, id);
        assert_eq!(payment(&f.wallet).state, PaymentState::Uncertain);
        assert_eq!(
            fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
            unchanged
        );
        let changed = normalized(OwnerRelayRequest {
            expected_policy_revision: 2,
            ..request(&f, command.request_key())
        });
        assert!(matches!(
            f.wallet.owner_relay_with(
                &owner,
                &changed,
                None,
                None,
                None,
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::RequestConflict)
        ));
        let before = f
            .wallet
            .runtime_read_begin(
                ReadSession::Owner(&owner),
                Some(&f.store),
                Some(&ended),
                &mut entropy,
            )
            .unwrap();
        let response = f
            .wallet
            .runtime_owner_relay_result(
                &owner,
                Some(&f.store),
                &before,
                replay,
                Some(&ended),
                &mut entropy,
            )
            .unwrap()
            .into_data();
        let expected = data("owner-relay-states-v1.json");
        let cut = format!("{}/ownerA/ended", name(profile));
        let expected = rows(&expected)
            .iter()
            .find(|row| text(row, "id") == cut)
            .unwrap();
        assert_eq!(&response, field(expected, "owner_result_DATA"));
    }
}

#[test]
fn owner_fresh_admission_after_real_origin_revocation_preserves_complete_history() {
    for (profile, revoke_key) in [
        (
            Profile::Mainnet,
            "d301041000000000000000000000000000000000000000000000000000000001",
        ),
        (
            Profile::Chipnet,
            "d302041000000000000000000000000000000000000000000000000000000001",
        ),
    ] {
        let mut f = held(profile, 1);
        let state = &f.wallet.authority().unwrap().state;
        assert!(state.authority_complete && state.discovery_complete && !state.restricted);
        let before = state.authority.clone();
        let material = state.restriction_revision;
        let session = owner(&mut f.wallet);
        let revoke_at = f.sample(2_000_000_000);
        let mut entropy = fresh_entropy(&f);
        let revoked = f
            .wallet
            .revoke_integration_with(
                &session,
                Revocation {
                    wallet_id: submit(profile).wallet_id,
                    request_key: bytes(revoke_key).try_into().unwrap(),
                    integration_id: [0x11; 16],
                },
                Some(&revoke_at),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert_eq!(revoked.resulting_revision, 2);
        let state = &f.wallet.authority().unwrap().state;
        assert!(state.authority_complete && state.discovery_complete && !state.restricted);
        assert_eq!(state.restriction_revision, material);
        assert_eq!(state.authority.operations, before.operations);
        for binding in &before.request_bindings {
            assert!(state.authority.request_bindings.contains(binding));
        }
        let grant = state
            .authority
            .grants
            .iter()
            .find(|g| g.grant_id == [0x11; 16])
            .unwrap();
        assert!(grant.revoked);
        let integration = state
            .authority
            .integrations
            .iter()
            .find(|i| i.integration_id == [0x11; 16])
            .unwrap();
        assert_eq!(integration.status, authority::IntegrationStatus::Retired);
        assert!(integration.mac_key.is_none());
        assert!(auth::validate_current_integration(state, [0x11; 16], 2, &revoke_at, 16).is_err());

        // This new named run occurs after the real revocation publication.
        // No current origin grant or earlier completion supplies owner facts.
        let (candidate, _) = owner_opportunity(&mut f, 4_000_000_000);
        let (command, id) = literal_command(&f, "revoked");
        let now = f.sample(5_000_000_000);
        let (receipt, ticket) = admitted(
            consume(
                &mut f,
                &session,
                &command,
                &candidate,
                &now,
                id,
                ordinary_publish,
            )
            .unwrap(),
        );
        assert_eq!(receipt.attempt_id, id);
        assert_linked_cut(&f, "revoked/owner_consumed");
        let current = payment(&f.wallet);
        assert_eq!(current.ordinary_admissions(), 1);
        assert_eq!(current.owner_admissions(), 1);
        assert_eq!(current.attempts.last().unwrap().kind, AttemptKind::Owner);
        assert_eq!(current.attempts.last().unwrap().authority.grant_id, None);
        let mut entropy = fresh_entropy(&f);
        let context = f
            .wallet
            .runtime_read_begin(
                ReadSession::Owner(&session),
                Some(&f.store),
                Some(&now),
                &mut entropy,
            )
            .unwrap();
        let response = f
            .wallet
            .runtime_owner_relay_result(
                &session,
                Some(&f.store),
                &context,
                receipt,
                Some(&now),
                &mut entropy,
            )
            .unwrap()
            .into_data();
        assert_eq!(
            &response,
            field(&result_row(profile, "revoked"), "owner_result_DATA")
        );
        let ended = f.sample(6_000_000_000);
        checkpoint(
            &mut f,
            &ticket,
            RelayCheckpoint::Ended(TransportOutcome::Unknown),
            Some(&ended),
        );
    }
}

#[test]
fn owner_interposition_preserves_cold_ordinary_wait_and_requires_new_global_facts() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = held(profile, 1);
        anchor(&mut f);
        let (candidate, _) = owner_opportunity(&mut f, 5_000_000_000);
        let owner = owner(&mut f.wallet);
        let (command, id) = literal_command(&f, "ownerA");
        let now = f.sample(6_000_000_000);
        let (_, ticket) = admitted(
            consume(
                &mut f,
                &owner,
                &command,
                &candidate,
                &now,
                id,
                ordinary_publish,
            )
            .unwrap(),
        );
        let ended = f.sample(7_000_000_000);
        checkpoint(
            &mut f,
            &ticket,
            RelayCheckpoint::Ended(TransportOutcome::Unknown),
            Some(&ended),
        );
        assert!(!f.wallet.runtime_relay_candidate_current(&candidate));
        let early = f.sample(29_999_999_999);
        assert!(opportunity(&mut f, &early).is_none());
        // The original cold30s anchor is due before owner-admission+30s.
        // This is the wallet kernel, not a controller passive_due/OS wait claim.
        let due = f.sample(30_000_000_000);
        let ordinary = opportunity(&mut f, &due).expect("original ordinary anchor is unchanged");
        assert!(!ordinary.is_owner());
        let next = f.sample(31_000_000_000);
        let ticket = admit(&mut f, &ordinary, &next, 0xe7, ordinary_publish).unwrap();
        assert_eq!(payment(&f.wallet).ordinary_admissions(), 2);
        assert_eq!(payment(&f.wallet).owner_admissions(), 1);
        assert_eq!(payment(&f.wallet).attempts.last().unwrap().number, 3);
        assert_eq!(
            payment(&f.wallet).attempts.last().unwrap().kind,
            AttemptKind::Ordinary
        );
        let now = f.sample(32_000_000_000);
        checkpoint(
            &mut f,
            &ticket,
            RelayCheckpoint::Ended(TransportOutcome::Unknown),
            Some(&now),
        );
        assert!(!f.wallet.runtime_relay_candidate_current(&ordinary));
    }
}

#[test]
fn owner_atomic_failure_preserves_key_or_reopens_exactly_one_unknown_owner_attempt() {
    for uncertain in [false, true] {
        let mut f = held(Profile::Mainnet, 1);
        let (candidate, _) = owner_opportunity(&mut f, 5_000_000_000);
        let owner = owner(&mut f.wallet);
        let (command, id) = literal_command(&f, "ownerA");
        let now = f.sample(6_000_000_000);
        let before_bytes = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let before_payment = payment(&f.wallet).clone();
        let result = consume(
            &mut f,
            &owner,
            &command,
            &candidate,
            &now,
            id,
            if uncertain { after } else { before },
        );
        if uncertain {
            assert!(matches!(result, Err(Error::DurabilityUncertain(_))));
            assert!(f.wallet.is_locked());
            drop(f.wallet);
            f.wallet = Wallet::open(&f.scratch.0.join("w"), f.profile).unwrap();
            // Startup must publish the conservative Unknown End with a nonce
            // distinct from the admitted snapshot that survived publication.
            let mut reopen_entropy = fresh_entropy(&f);
            f.wallet
                .unlock_with(PASS, &mut reopen_entropy, ordinary_publish)
                .unwrap();
            let retained = payment(&f.wallet);
            assert_eq!(retained.ordinary_admissions(), 1);
            assert_eq!(retained.owner_admissions(), 1);
            assert_eq!(retained.attempts.last().unwrap().attempt_id, id);
            assert_eq!(retained.attempts.last().unwrap().phase, AttemptPhase::Ended);
            assert_eq!(
                retained.attempts.last().unwrap().transport_outcome,
                TransportOutcome::Unknown
            );
            let reopened_owner = crate::wallet::payments::conformance::owner(&mut f.wallet);
            let mut entropy = fresh_entropy(&f);
            assert!(matches!(
                f.wallet
                    .owner_relay_with(
                        &reopened_owner,
                        &command,
                        None,
                        None,
                        None,
                        &mut entropy,
                        ordinary_publish
                    )
                    .unwrap(),
                OwnerRelayOutcome::Retained(_)
            ));
        } else {
            assert!(matches!(result, Err(Error::Storage(_))));
            assert_eq!(
                fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
                before_bytes
            );
            assert_eq!(payment(&f.wallet), &before_payment);
            assert!(
                f.wallet
                    .authority()
                    .unwrap()
                    .state
                    .authority
                    .find_binding(
                        &[0; 16],
                        EffectTag::AuthorizePaymentRelay,
                        &command.request_key()
                    )
                    .is_none()
            );
        }
    }
}

#[test]
fn owner_actual_protected_capacity_intersection_uses_ended_mixed_source_before_new_run() {
    for fitting in [true, false] {
        let mut f = opened(
            Profile::Mainnet,
            "owner-relay-mainnet-ownerB-ended-plaintext-v1.json",
            if fitting { u64::MAX - 7 } else { u64::MAX - 6 },
        );
        let (candidate, _) = owner_opportunity(&mut f, 33_000_000_000);
        assert_eq!(
            f.wallet.info().unwrap().sequence,
            if fitting { u64::MAX - 5 } else { u64::MAX - 4 }
        );
        let owner = owner(&mut f.wallet);
        let command = normalized(request(&f, [0xe8; 32]));
        let now = f.sample(34_000_000_000);
        let before_bytes = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let before_payment = payment(&f.wallet).clone();
        let result = consume(
            &mut f,
            &owner,
            &command,
            &candidate,
            &now,
            [0xe9; 16],
            ordinary_publish,
        )
        .unwrap();
        if fitting {
            let (_, ticket) = admitted(result);
            assert_eq!(f.wallet.info().unwrap().sequence, u64::MAX - 4);
            assert_eq!(payment(&f.wallet).ordinary_admissions(), 2);
            assert_eq!(payment(&f.wallet).owner_admissions(), 3);
            assert_eq!(payment(&f.wallet).attempts.last().unwrap().number, 5);
            let ended = f.sample(35_000_000_000);
            checkpoint(
                &mut f,
                &ticket,
                RelayCheckpoint::Ended(TransportOutcome::Unknown),
                Some(&ended),
            );
        } else {
            assert!(matches!(
                result,
                OwnerRelayOutcome::Pending { operation_id: OP }
            ));
            assert_eq!(
                fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
                before_bytes
            );
            assert_eq!(payment(&f.wallet), &before_payment);
            assert!(
                f.wallet
                    .authority()
                    .unwrap()
                    .state
                    .authority
                    .find_binding(
                        &[0; 16],
                        EffectTag::AuthorizePaymentRelay,
                        &command.request_key()
                    )
                    .is_none()
            );
        }
    }
}

#[test]
fn owner_missing_targets_consume_nothing_and_visible_wrong_context_retains_only_refusal() {
    let mut f = held(Profile::Mainnet, 1);
    let session = owner(&mut f.wallet);
    let now = f.sample(0);
    let before_bytes = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
    for (index, operation_id) in [[0xf1; 16], std::array::from_fn(|i| 0x70 + i as u8)]
        .into_iter()
        .enumerate()
    {
        let command = normalized(OwnerRelayRequest {
            operation_id,
            ..request(&f, [0xf2 + index as u8; 32])
        });
        let mut entropy = fresh_entropy(&f);
        assert!(matches!(
            f.wallet.owner_relay_with(
                &session,
                &command,
                None,
                None,
                None,
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::AuthorityUnavailable)
        ));
        assert_eq!(
            fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
            before_bytes
        );
    }
    let original = payment(&f.wallet).clone();
    for index in 0..4 {
        let mut request = request(&f, [0xf4 + index; 32]);
        match index {
            0 => request.transaction_digest[0] ^= 1,
            1 => request.expected_policy_revision += 1,
            2 => request.expected_recovery_generation[0] ^= 1,
            3 => request.expected_account_restriction_revision += 1,
            _ => unreachable!(),
        }
        let command = normalized(request);
        let sequence = f.wallet.info().unwrap().sequence;
        let material = f.wallet.authority().unwrap().state.restriction_revision;
        let mut entropy = fresh_entropy(&f);
        assert!(matches!(
            f.wallet.owner_relay_with(
                &session,
                &command,
                None,
                Some(&f.store),
                Some(&now),
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::RetainedRefusal(PublicErrorCode::StaleState))
        ));
        assert_eq!(f.wallet.info().unwrap().sequence, sequence + 1);
        assert_eq!(
            f.wallet.authority().unwrap().state.restriction_revision,
            material
        );
        assert_eq!(payment(&f.wallet), &original);
        let unchanged = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        assert!(matches!(
            f.wallet.owner_relay_with(
                &session,
                &command,
                None,
                None,
                None,
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::RetainedRefusal(PublicErrorCode::StaleState))
        ));
        assert_eq!(
            fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
            unchanged
        );
    }
}

#[test]
fn owner_required_generation_one_ignores_ordinary_active_or_invalidated_approval() {
    // Accepted root-relative Samples: R11 floor 1790796716 -> Start 1790796747;
    // R6 floor 1790796419 -> Start 1790796452. Admission follows Start by 1s.
    for (cut, started_ns) in [("R11", 31_000_000_000), ("R6", 33_000_000_000)] {
        let mut f = super::super::approval::opened(Profile::Mainnet, cut);
        let original = payment(&f.wallet).clone();
        assert_eq!(
            f.wallet.authority().unwrap().state.default_policy,
            authority::Policy::ApprovalRequired
        );
        let approval = original.approval.as_ref().unwrap().clone();
        if cut == "R11" {
            assert_eq!(approval.status, authority::ApprovalStatus::Active);
            assert_eq!(approval.origin_credential_generation, 3);
        } else {
            assert_eq!(approval.status, authority::ApprovalStatus::Invalidated);
        }
        let (candidate, _) = owner_opportunity(&mut f, started_ns);
        let session = owner(&mut f.wallet);
        let (command, id) = literal_command(
            &f,
            if cut == "R11" {
                "required_active"
            } else {
                "required_invalid"
            },
        );
        let now = f.sample(started_ns + 1_000_000_000);
        let (_, ticket) = admitted(
            consume(
                &mut f,
                &session,
                &command,
                &candidate,
                &now,
                id,
                ordinary_publish,
            )
            .unwrap(),
        );
        assert_linked_cut(
            &f,
            if cut == "R11" {
                "required_active/owner_consumed"
            } else {
                "required_invalid/owner_consumed"
            },
        );
        let current = payment(&f.wallet);
        assert_eq!(current.approval, original.approval);
        assert_eq!(
            current.attempts[..original.attempts.len()],
            original.attempts
        );
        let attempt = current.attempts.last().unwrap();
        assert_eq!(attempt.authority.principal_id, [0; 16]);
        assert_eq!(attempt.authority.credential_generation, 1);
        assert_eq!(attempt.authority.grant_id, None);
        assert_eq!(attempt.authority.approval_binding_digest, None);
        let ended = f.sample(started_ns + 2_000_000_000);
        checkpoint(
            &mut f,
            &ticket,
            RelayCheckpoint::Ended(TransportOutcome::Unknown),
            Some(&ended),
        );
        assert_eq!(payment(&f.wallet).approval, original.approval);
        assert!(payment(&f.wallet).liability_held());
    }
}

fn selected_prefix_store(f: &Fixture) -> ChainStore {
    let (context, descendants) = if f.profile == Profile::Mainnet {
        (
            include_str!("../../../../../../tests/fixtures/mainnet-970882-970892.headers.hex"),
            include_str!("../../../../../../tests/fixtures/mainnet-970893-970900.hex"),
        )
    } else {
        (
            include_str!("../../../../../../tests/fixtures/chipnet-325617-325627.headers.hex"),
            include_str!("../../../../../../tests/fixtures/chipnet-325628-325635.headers.hex"),
        )
    };
    let parse = |text: &str| {
        text.lines()
            .map(|line| bytes(line).try_into().unwrap())
            .collect::<Vec<[u8; 80]>>()
    };
    let mut store = ChainStore::create(
        &f.scratch.0.join("headers-prefix"),
        f.profile,
        &parse(context),
    )
    .unwrap();
    let mut descendants = parse(descendants);
    descendants.pop().unwrap();
    store.replay_batch(&descendants).unwrap();
    store
}

#[test]
fn owner_retired_conditional_prefix_requires_real_new_run_and_preserves_retirement() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = opened(
            profile,
            &format!(
                "owner-relay-{}-retired-prefix-unavailable-plaintext-v1.json",
                name(profile)
            ),
            80,
        );
        // This exact authenticated penultimate path and complete support-lost
        // ledger are the declared conditional premise, not a winning fork.
        f.store = selected_prefix_store(&f);
        let original = payment(&f.wallet).clone();
        assert!(original.ordinary_eligibility_retired());
        assert_eq!(original.next_ordinary_relay_at_utc().unwrap(), None);
        let session = owner(&mut f.wallet);
        let command = normalized(request(&f, [0xed; 32]));
        let before = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let now = f.sample(0);
        let mut entropy = fresh_entropy(&f);
        assert!(matches!(
            f.wallet
                .owner_relay_with(
                    &session,
                    &command,
                    None,
                    Some(&f.store),
                    Some(&now),
                    &mut entropy,
                    ordinary_publish
                )
                .unwrap(),
            OwnerRelayOutcome::Pending { operation_id: OP }
        ));
        assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), before);
        let (candidate, _) = owner_opportunity(&mut f, 34_000_000_000);
        let (command, id) = literal_command(&f, "retired_owner");
        let now = f.sample(35_000_000_000);
        let (_, ticket) = admitted(
            consume(
                &mut f,
                &session,
                &command,
                &candidate,
                &now,
                id,
                ordinary_publish,
            )
            .unwrap(),
        );
        assert_linked_cut(&f, "retired/owner_consumed");
        let current = payment(&f.wallet);
        assert_eq!(current.resolution_history, original.resolution_history);
        assert_eq!(
            current.attempts[..original.attempts.len()],
            original.attempts
        );
        assert!(current.ordinary_eligibility_retired());
        assert_eq!(
            current.ordinary_admissions(),
            original.ordinary_admissions()
        );
        assert_eq!(current.owner_admissions(), 1);
        assert_eq!(current.next_ordinary_relay_at_utc().unwrap(), None);
        let ended = f.sample(36_000_000_000);
        checkpoint(
            &mut f,
            &ticket,
            RelayCheckpoint::Ended(TransportOutcome::Unknown),
            Some(&ended),
        );
        assert!(payment(&f.wallet).liability_held());
        let now = f.sample(37_000_000_000);
        assert!(opportunity(&mut f, &now).is_none());
    }
}
