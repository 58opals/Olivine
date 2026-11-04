//! Exact static policy/recovery records are conditional codec oracles, not
//! evidence of live chain state, process timing or performed owner commands.
use super::fixture_support::{assert_exact_bytes, field, reference_blob};
use super::*;
use crate::authority::{OperationDetail, PaymentState, binding_digest};
use std::{fs, path::Path};

fn data(name: &str) -> Value {
    let raw = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap();
    json::parse(&raw, Limits::SNAPSHOT).unwrap()
}
fn rows(value: &Value) -> &[Value] {
    let Value::Array(rows) = value else {
        panic!("fixture array")
    };
    rows
}
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    let Value::String(text) = field(value, key).unwrap() else {
        panic!("fixture text")
    };
    text
}
fn number(value: &Value, key: &str) -> u64 {
    match field(value, key).unwrap() {
        Value::String(n) | Value::Number(n) => n.parse().unwrap(),
        _ => panic!("fixture integer"),
    }
}
fn profile(row: &Value) -> Profile {
    match number(row, "network") {
        1 => Profile::Mainnet,
        2 => Profile::Chipnet,
        _ => panic!("fixture profile"),
    }
}
fn at<'a>(value: &'a mut Value, key: &str) -> &'a mut Value {
    let Value::Object(rows) = value else {
        panic!("fixture object")
    };
    &mut rows.iter_mut().find(|(name, _)| name == key).unwrap().1
}
fn list(value: &mut Value) -> &mut Vec<Value> {
    let Value::Array(rows) = value else {
        panic!("fixture array")
    };
    rows
}
fn encoded(value: &Value) -> Vec<u8> {
    json::encode(value, Limits::SNAPSHOT).unwrap()
}
fn case<'a>(catalog: &'a Value, id: &str) -> &'a Value {
    rows(field(catalog, "cases").unwrap())
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap()
}
fn snapshot(row: &Value) -> (Vec<u8>, Header) {
    let raw = reference_blob(field(row, "plaintext").unwrap()).unwrap();
    let value = json::parse(&raw, Limits::SNAPSHOT).unwrap();
    let header = Header {
        profile: profile(row),
        wallet_id: std::array::from_fn(|i| 16 + i as u8),
        recovery_generation: std::array::from_fn(|i| 48 + i as u8),
        salt: [0; 16],
        nonce: [0x6d; 24],
        sequence: 50,
        kind: Kind::Snapshot,
        plaintext_schema: number(&value, "schema_version").try_into().unwrap(),
    };
    (raw, header)
}
fn payment(state: &State) -> &crate::authority::PaymentDetail {
    state
        .authority
        .operations
        .iter()
        .find_map(|op| match &op.detail {
            OperationDetail::Payment(p) => Some(p),
            _ => None,
        })
        .unwrap()
}
fn payment_value(root: &mut Value) -> &mut Value {
    let op = list(at(root, "operations"))
        .iter_mut()
        .find(|op| text(op, "kind") == "payment")
        .unwrap();
    at(op, "detail")
}
fn stored_payment(name: &str) -> crate::authority::PaymentDetail {
    let mut value = data(name);
    let mut row = Object::new(payment_value(&mut value).clone()).unwrap();
    let payment = super::payment::decode_detail(&mut row).unwrap();
    row.finish().unwrap();
    payment
}
fn refresh_binding(root: &mut Value, index: usize, header: &Header) {
    let row = &mut list(at(root, "request_bindings"))[index];
    let principal = unhex(text(row, "principal_id")).unwrap();
    let tag = EffectTag::try_from(number(row, "effect_tag") as u16).unwrap();
    let key = unhex(text(row, "request_key")).unwrap();
    let payload = decode_script(text(row, "canonical_payload_hex")).unwrap();
    let digest = binding_digest(&header.wallet_id, &principal, tag, &key, 1, &payload).unwrap();
    *at(row, "payload_digest") = hx(&digest);
}

#[test]
fn policy_sealed_snapshots_preserve_pending_and_every_historical_capture() {
    let catalog = data("policy-states-v1.json");
    let mut count = 0;
    for row in rows(field(&catalog, "cases").unwrap()) {
        let id = text(row, "id");
        let (raw, header) = snapshot(row);
        let state = State::decode(&raw, &header).unwrap_or_else(|_| panic!("{id}"));
        assert_exact_bytes(&state.encode().unwrap(), &raw, id);
        let expected = field(row, "expected").unwrap();
        assert_eq!(
            state.default_policy.as_str(),
            text(expected, "policy"),
            "{id}"
        );
        assert_eq!(
            state.policy_revision,
            number(expected, "current_policy_revision"),
            "{id}"
        );
        let p = payment(&state);
        assert_eq!(p.state.as_str(), text(expected, "state"), "{id}");
        assert_eq!(
            p.policy_revision,
            number(expected, "captured_policy_revision"),
            "{id}"
        );
        assert_eq!(
            p.preview.as_ref().unwrap().policy_revision,
            p.policy_revision
        );
        if p.state == PaymentState::PendingApproval {
            assert!(p.submission_requested && p.signed.is_none());
            assert_eq!(
                p.blocker,
                Some(crate::authority::BlockerCode::ApprovalNeeded)
            );
            assert!(p.attempts.is_empty() && p.resolution_history.is_empty());
            assert!(!p.liability_held());
        }
        if id.ends_with("autonomous3-retried2") {
            assert_eq!(p.policy_revision, 1);
            assert_eq!(p.attempts[0].authority.policy_revision, 1);
            assert_eq!(p.attempts[1].authority.policy_revision, 3);
            assert_eq!(
                state.observation.as_ref().unwrap().observed_utc,
                p.attempts[1].admitted_at_utc
            );
        }
        count += 1;
    }
    assert_eq!(count, 16);
}

#[test]
fn policy_history_requires_real_adjacent_changes_not_noops_forks_or_parity() {
    let catalog = data("policy-states-v1.json");
    for name in ["mainnet", "chipnet"] {
        let (raw, header) = snapshot(case(&catalog, &format!("{name}/required-pending")));
        let value = json::parse(&raw, Limits::SNAPSHOT).unwrap();
        let policy_index = rows(field(&value, "request_bindings").unwrap())
            .iter()
            .position(|r| number(r, "effect_tag") == 32772)
            .unwrap();

        let mut missing = value.clone();
        list(at(&mut missing, "request_bindings")).remove(policy_index);
        assert!(State::decode(&encoded(&missing), &header).is_err());

        let mut noop = value.clone();
        let binding = &mut list(at(&mut noop, "request_bindings"))[policy_index];
        let mut payload = 2u64.to_le_bytes().to_vec();
        payload.push(1);
        *at(binding, "canonical_payload_hex") = hx(&payload);
        refresh_binding(&mut noop, policy_index, &header);
        assert!(
            State::decode(&encoded(&noop), &header).is_err(),
            "a no-op at2 cannot prove1->2"
        );

        let mut fork = value.clone();
        let mut duplicate = rows(field(&fork, "request_bindings").unwrap())[policy_index].clone();
        *at(&mut duplicate, "request_key") = hx(&[0xe7; 32]);
        list(at(&mut fork, "request_bindings")).push(duplicate);
        let index = rows(field(&fork, "request_bindings").unwrap()).len() - 1;
        refresh_binding(&mut fork, index, &header);
        list(at(&mut fork, "request_bindings")).sort_by_key(|r| {
            (
                text(r, "principal_id").to_owned(),
                number(r, "effect_tag"),
                text(r, "request_key").to_owned(),
            )
        });
        assert!(
            State::decode(&encoded(&fork), &header).is_err(),
            "two fresh keys cannot both change1->2"
        );

        let (raw, header) = snapshot(case(&catalog, &format!("{name}/autonomous3-ended")));
        let mut historical_noop = json::parse(&raw, Limits::SNAPSHOT).unwrap();
        let mut noop = rows(field(&historical_noop, "request_bindings").unwrap())
            .iter()
            .find(|r| {
                number(r, "effect_tag") == 32772
                    && number(field(r, "result").unwrap(), "resulting_revision") == 2
            })
            .unwrap()
            .clone();
        *at(&mut noop, "request_key") = hx(&[0xe6; 32]);
        *at(&mut noop, "canonical_payload_hex") = hx(&payload);
        list(at(&mut historical_noop, "request_bindings")).push(noop);
        let index = rows(field(&historical_noop, "request_bindings").unwrap()).len() - 1;
        refresh_binding(&mut historical_noop, index, &header);
        list(at(&mut historical_noop, "request_bindings")).sort_by_key(|r| {
            (
                text(r, "principal_id").to_owned(),
                number(r, "effect_tag"),
                text(r, "request_key").to_owned(),
            )
        });
        assert!(
            State::decode(&encoded(&historical_noop), &header).is_ok(),
            "historical no-op at2 survives current3"
        );
        let mut gap = json::parse(&raw, Limits::SNAPSHOT).unwrap();
        *at(at(&mut gap, "wallet"), "policy_revision") = uint(5u64);
        assert!(
            State::decode(&encoded(&gap), &header).is_err(),
            "odd parity cannot supply missing3->4->5"
        );
    }
}

#[test]
fn policy_pending_tuple_and_old_captures_reject_authentication_independent_mutations() {
    let catalog = data("policy-states-v1.json");
    for name in ["mainnet", "chipnet"] {
        let (raw, header) = snapshot(case(&catalog, &format!("{name}/required-pending")));
        let value = json::parse(&raw, Limits::SNAPSHOT).unwrap();
        for (key, replacement) in [
            ("blocker", Value::Null),
            ("blocker", string("scanIncomplete")),
            ("submission_requested", Value::Bool(false)),
            ("state", string("ready")),
        ] {
            let mut bad = value.clone();
            *at(payment_value(&mut bad), key) = replacement;
            assert!(
                State::decode(&encoded(&bad), &header).is_err(),
                "{name}/{key}"
            );
        }
        let (raw, header) = snapshot(case(&catalog, &format!("{name}/autonomous3-retried2")));
        let value = json::parse(&raw, Limits::SNAPSHOT).unwrap();
        for revision in [0u64, 2, 5] {
            let mut bad = value.clone();
            let attempts = list(at(payment_value(&mut bad), "attempts"));
            *at(at(&mut attempts[1], "authority"), "policy_revision") = uint(revision);
            assert!(
                State::decode(&encoded(&bad), &header).is_err(),
                "unsupported capture {revision}"
            );
        }
        let mut bad = value.clone();
        *at(
            &mut list(at(&mut bad, "grants"))[0],
            "policy_revision_at_issue",
        ) = uint(2u64);
        assert!(
            State::decode(&encoded(&bad), &header).is_err(),
            "payment cannot predate its grant's captured policy"
        );
    }
}

#[test]
fn policy_pending_counter_capacity_preserves_its_closure_without_optional_approval_reserve() {
    let catalog = data("policy-states-v1.json");
    for name in ["mainnet", "chipnet"] {
        let (raw, header) = snapshot(case(&catalog, &format!("{name}/required-pending")));
        let mut pending = State::decode(&raw, &header).unwrap();
        // Scalar fold boundaries do not construct an impossible full State
        // with u64-wide history or allocate a limit-sized receipt array.
        let p = payment(&pending);
        let limit = crate::custody::MAX_PLAINTEXT;
        let fold = |sequence, material, bindings, bytes| {
            super::payment::publication_headroom([p], sequence, material, bindings, bytes)
        };
        assert!(fold(
            u64::MAX - 1,
            u64::MAX - 1,
            Limits::SNAPSHOT.array - 1,
            limit - 1_024
        ));
        assert!(!fold(
            u64::MAX,
            u64::MAX - 1,
            Limits::SNAPSHOT.array - 1,
            limit - 1_024
        ));
        assert!(!fold(
            u64::MAX - 1,
            u64::MAX,
            Limits::SNAPSHOT.array - 1,
            limit - 1_024
        ));
        assert!(!fold(
            u64::MAX - 1,
            u64::MAX - 1,
            Limits::SNAPSHOT.array,
            limit - 1_024
        ));
        assert!(!fold(
            u64::MAX - 1,
            u64::MAX - 1,
            Limits::SNAPSHOT.array - 1,
            limit - 1_023
        ));
        let (admitted_raw, admitted_header) =
            snapshot(case(&catalog, &format!("{name}/admitted-policy2-pre-end")));
        let admitted = State::decode(&admitted_raw, &admitted_header).unwrap();
        // Two admitted publications are its possible handoff and one End.
        // An aggregate numerical fold is not a claim of a reachable graph.
        assert!(super::payment::publication_headroom(
            [p, payment(&admitted)],
            u64::MAX - 3,
            u64::MAX - 1,
            Limits::SNAPSHOT.array - 1,
            limit - 1_152
        ));
        assert!(!super::payment::publication_headroom(
            [p, payment(&admitted)],
            u64::MAX - 2,
            u64::MAX - 1,
            Limits::SNAPSHOT.array - 1,
            limit - 1_152
        ));
        pending.sequence = u64::MAX - 1;
        pending.restriction_revision = u64::MAX - 1;
        assert!(pending.encode().is_ok());
        assert!(
            !pending.payment_publication_fits(),
            "no-op plus remaining closure cannot fit"
        );
        pending.sequence = u64::MAX;
        assert!(pending.encode().is_err());
        pending.sequence = u64::MAX - 1;
        pending.restriction_revision = u64::MAX;
        assert!(pending.encode().is_err());

        let (raw, header) = snapshot(case(&catalog, &format!("{name}/pending-closed-policy3")));
        let mut closed = State::decode(&raw, &header).unwrap();
        closed.sequence = u64::MAX - 1;
        closed.restriction_revision = u64::MAX;
        assert!(
            closed.payment_publication_fits(),
            "actual changed-policy closure consumes existing obligation"
        );
    }
}

#[test]
fn policy_aggregate_fold_matches_sealed_held_resolved_and_single_end_recipes() {
    use crate::authority::{AttemptPhase, TransportOutcome};
    let catalog = data("policy-states-v1.json");
    let (raw, header) = snapshot(case(&catalog, "mainnet/required-pending"));
    let state = State::decode(&raw, &header).unwrap();
    let pending = payment(&state);
    let (raw, header) = snapshot(case(&catalog, "mainnet/admitted-policy2-pre-end"));
    let held_state = State::decode(&raw, &header).unwrap();
    let admitted = payment(&held_state);
    let mut handed_off = admitted.clone();
    handed_off.attempts.last_mut().unwrap().phase = AttemptPhase::HandedOff;
    let resolved2 = stored_payment("confirmation-mainnet-confirmed-plaintext-v1.json");
    let mut resolved100 =
        stored_payment("confirmation-mainnet-max100-corrected-confirmed-plaintext-v1.json");
    assert_eq!(resolved2.preview.as_ref().unwrap().inputs.len(), 2);
    assert_eq!(resolved100.preview.as_ref().unwrap().inputs.len(), 100);
    let last = resolved100.attempts.last_mut().unwrap();
    last.phase = AttemptPhase::HandedOff;
    last.transport_outcome = TransportOutcome::Pending;
    let references = data("policy-capacity-v1.json");
    let aggregate = rows(field(&references, "aggregate_boundaries").unwrap());
    // These are explicitly conditional scalar recipes. The overlapping
    // selected inputs and projected pending End do not assert a live graph.
    let others: [(&str, Vec<&crate::authority::PaymentDetail>); 6] = [
        ("none", vec![]),
        ("other-held-admitted", vec![admitted]),
        ("other-held-handedOff", vec![&handed_off]),
        ("other-resolved2-ended", vec![&resolved2]),
        ("other-resolved100-pending", vec![&resolved100]),
        ("two-overlapping-resolved", vec![&resolved2, &resolved100]),
    ];
    let mut count = 0;
    for command in ["change", "noop", "stale"] {
        for (label, others) in &others {
            let id = format!("pending-null/{command}/{label}");
            let row = aggregate.iter().find(|r| text(r, "id") == id).unwrap();
            let cap = field(row, "capacity").unwrap();
            let mut future = others.clone();
            if command != "change" {
                future.push(pending);
            }
            let publications = number(cap, "effect_publications");
            let material_effect = number(cap, "material_in_effect");
            let check = |sequence: u64, material: u64, bindings: u64, bytes: u64| {
                sequence
                    .checked_add(publications)
                    .zip(material.checked_add(material_effect))
                    .is_some_and(|(sequence, material)| {
                        super::payment::publication_headroom(
                            future.iter().copied(),
                            sequence,
                            material,
                            bindings as usize + 1,
                            bytes as usize,
                        )
                    })
            };
            let sequence = number(cap, "source_sequence_max");
            let material = number(cap, "source_material_max");
            let bindings = number(cap, "source_binding_count_max");
            let bytes = number(cap, "candidate_bytes_max");
            assert!(check(sequence, material, bindings, bytes), "{id}/exact");
            assert!(
                !check(sequence + 1, material, bindings, bytes),
                "{id}/sequence"
            );
            assert!(
                !material
                    .checked_add(1)
                    .is_some_and(|m| check(sequence, m, bindings, bytes)),
                "{id}/material"
            );
            assert!(
                !check(sequence, material, bindings + 1, bytes),
                "{id}/binding"
            );
            assert!(
                !check(sequence, material, bindings, bytes + 1),
                "{id}/bytes"
            );
            count += 1;
        }
    }
    assert_eq!(count, 18);
}

#[test]
fn policy_pending_candidate_capacity_and_already_valid_writer_intersect_separately() {
    let catalog = data("policy-states-v1.json");
    let references = data("policy-capacity-v1.json");
    let mut count = 0;
    for name in ["mainnet", "chipnet"] {
        let (raw, header) = snapshot(case(&catalog, &format!("{name}/required-pending")));
        let state = State::decode(&raw, &header).unwrap();
        let p = payment(&state);
        for row in rows(field(&references, "policy_candidates").unwrap())
            .iter()
            .filter(|r| text(r, "id").starts_with(&format!("{name}/pending/")))
        {
            let source = field(row, "accepted_writer_source_intersection").unwrap();
            let sequence = number(source, "source_sequence_max");
            let material = number(source, "source_material_max");
            let bindings = number(source, "source_binding_count_max") as usize;
            let before_bytes =
                number(source, "source_canonical_bytes_max_for_this_growth") as usize;
            let after_bytes =
                number(source, "candidate_canonical_bytes_max_for_this_growth") as usize;
            let growth = number(row, "growth_bytes") as usize;
            assert_eq!(before_bytes + growth, after_bytes);
            assert!(super::payment::publication_headroom(
                [p],
                sequence,
                material,
                bindings,
                before_bytes
            ));
            let changed = text(row, "command") == "change";
            let future = if changed { None } else { Some(p) };
            assert!(super::payment::publication_headroom(
                future,
                sequence + 1,
                material + u64::from(changed),
                bindings + 1,
                after_bytes
            ));
            if changed {
                let cap = field(row, "capacity").unwrap();
                let candidate_only_bytes = number(cap, "candidate_bytes_max") as usize;
                assert!(!super::payment::publication_headroom(
                    [p],
                    sequence,
                    material,
                    bindings,
                    candidate_only_bytes - growth
                ));
                assert!(super::payment::publication_headroom(
                    [],
                    sequence + 1,
                    material + 1,
                    bindings + 1,
                    candidate_only_bytes
                ));
            }
            count += 1;
        }
    }
    assert_eq!(count, 12);
}

#[test]
fn policy_recovery3_codec_preserves_policy_watch_and_authenticated_source_pair() {
    let catalog = data("policy-recovery3-v1.json");
    let mut count = 0;
    for row in rows(field(&catalog, "cases").unwrap()) {
        let profile = profile(row);
        let source_file = reference_blob(field(row, "source_file").unwrap()).unwrap();
        let source_header = Header::parse(&source_file, profile, Kind::Snapshot).unwrap();
        let source_raw = reference_blob(field(row, "source_plaintext").unwrap()).unwrap();
        let source = State::decode(&source_raw, &source_header).unwrap();
        assert_exact_bytes(&source.encode().unwrap(), &source_raw, text(row, "id"));
        let recovery_file = reference_blob(field(row, "recovery_file").unwrap()).unwrap();
        let header = Header::parse(&recovery_file, profile, Kind::Recovery).unwrap();
        assert_eq!(header.plaintext_schema, 3);
        let raw = reference_blob(field(row, "recovery_plaintext").unwrap()).unwrap();
        let recovery = Recovery::decode(&raw, &header).unwrap();
        assert_exact_bytes(&recovery.encode(profile).unwrap(), &raw, text(row, "id"));
        assert_eq!(recovery.default_policy, source.default_policy);
        assert_eq!(recovery.policy_revision, source.policy_revision);
        assert_eq!(recovery.change_watch_next, source.change_watch_next);
        assert_eq!(recovery.frontiers_complete, source.discovery_complete);
        assert_eq!(recovery.source_hash, sha256(&source_file));
        assert_eq!(recovery.source_sequence, source_header.sequence);
        let mut value = json::parse(&raw, Limits::SNAPSHOT).unwrap();
        for (key, replacement) in [
            ("policy_revision", uint(0u64)),
            ("change_watch_next", Value::Number("64".to_owned())),
            ("change_watch_next", uint(bip32::EXHAUSTED as u64 + 1)),
        ] {
            let mut bad = value.clone();
            *at(&mut bad, key) = replacement;
            assert!(Recovery::decode(&encoded(&bad), &header).is_err());
        }
        *at(&mut value, "default_policy") = string("autonomous");
        *at(&mut value, "policy_revision") = uint(1u64);
        assert!(
            Recovery::decode(&encoded(&value), &header).is_err(),
            "redundant schema3 must not change re-encoding form"
        );
        count += 1;
    }
    assert_eq!(count, 4);
}
