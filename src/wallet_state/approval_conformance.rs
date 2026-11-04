//! Independently sealed approval bodies are codec/history oracles. They do
//! not assert that a runtime command, clock sample or network effect occurred.
use super::fixture_support::{assert_exact_bytes, field, reference_blob};
use super::*;
use crate::authority::{ApprovalStatus, OperationDetail, PaymentDetail};

fn catalog() -> Value {
    let raw = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/approval-states-v1.json"),
    )
    .unwrap();
    json::parse(&raw, Limits::SNAPSHOT).unwrap()
}
fn rows(value: &Value) -> &[Value] {
    let Value::Array(rows) = value else {
        panic!("reference array")
    };
    rows
}
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    let Value::String(text) = field(value, key).unwrap() else {
        panic!("reference text")
    };
    text
}
fn number(value: &Value, key: &str) -> u64 {
    match field(value, key).unwrap() {
        Value::String(number) | Value::Number(number) => number.parse().unwrap(),
        _ => panic!("reference integer"),
    }
}
fn snapshot(row: &Value) -> (Vec<u8>, Header) {
    let raw = reference_blob(field(row, "plaintext").unwrap()).unwrap();
    let logical = field(row, "logical_header").unwrap();
    let profile = match number(logical, "network") {
        1 => Profile::Mainnet,
        2 => Profile::Chipnet,
        _ => panic!("reference profile"),
    };
    let header = Header {
        profile,
        wallet_id: unhex(text(logical, "wallet_id")).unwrap(),
        recovery_generation: unhex(text(logical, "recovery_generation")).unwrap(),
        salt: [0; 16],
        nonce: [0x6d; 24],
        sequence: number(logical, "snapshot_sequence"),
        kind: Kind::Snapshot,
        plaintext_schema: number(logical, "plaintext_schema").try_into().unwrap(),
    };
    (raw, header)
}
pub(crate) fn reference_case(id: &str) -> (State, Header) {
    let catalog = catalog();
    let row = rows(field(&catalog, "cases").unwrap())
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap();
    let (raw, header) = snapshot(row);
    (
        State::decode(&raw, &header).unwrap_or_else(|_| panic!("{id}")),
        header,
    )
}
fn payment(state: &State) -> &PaymentDetail {
    state
        .authority
        .operations
        .iter()
        .find_map(|operation| match &operation.detail {
            OperationDetail::Payment(payment) => Some(payment),
            _ => None,
        })
        .unwrap()
}
fn at<'a>(value: &'a mut Value, key: &str) -> &'a mut Value {
    let Value::Object(rows) = value else {
        panic!("reference object")
    };
    &mut rows.iter_mut().find(|(name, _)| name == key).unwrap().1
}
fn list(value: &mut Value) -> &mut Vec<Value> {
    let Value::Array(rows) = value else {
        panic!("reference array")
    };
    rows
}
fn payment_value(value: &mut Value) -> &mut Value {
    let operation = list(at(value, "operations"))
        .iter_mut()
        .find(|operation| text(operation, "kind") == "payment")
        .unwrap();
    at(operation, "detail")
}
fn encoded(value: &Value) -> Vec<u8> {
    json::encode(value, Limits::SNAPSHOT).unwrap()
}

#[test]
fn approval_sealed_full_cuts_roundtrip_exact_canonical_bodies_and_logical_headers() {
    let catalog = catalog();
    let mut profiles = [0; 2];
    for row in rows(field(&catalog, "cases").unwrap()) {
        let id = text(row, "id");
        let (raw, header) = snapshot(row);
        let state = State::decode(&raw, &header).unwrap_or_else(|_| panic!("{id}"));
        assert_exact_bytes(&state.encode().unwrap(), &raw, id);
        assert_eq!(state.wallet_id, header.wallet_id, "{id}");
        assert_eq!(state.generation, header.recovery_generation, "{id}");
        assert_eq!(state.sequence, header.sequence, "{id}");
        assert_eq!(state.snapshot_schema(), header.plaintext_schema, "{id}");
        profiles[usize::from(header.profile == Profile::Chipnet)] += 1;
    }
    assert_eq!(profiles, [17, 17]);
}

#[test]
fn approval_closed_grammar_and_required_attempt_permission_reject_malformed_captures() {
    for profile in ["mainnet", "chipnet"] {
        let (state, header) = reference_case(&format!("{profile}/R12"));
        let value = json::parse(&state.encode().unwrap(), Limits::SNAPSHOT).unwrap();
        for case in 0..8 {
            let mut bad = value.clone();
            let payment = payment_value(&mut bad);
            match case {
                0 => *at(payment, "approval") = Value::Null,
                1 => *at(at(payment, "approval"), "status") = string("revoked"),
                2 => *at(at(payment, "approval"), "policy_revision") = string("02"),
                3 => *at(at(payment, "approval"), "preview_digest") = hx(&[0x33; 32]),
                4 => {
                    let Value::Object(rows) = at(payment, "approval") else {
                        unreachable!()
                    };
                    rows.push(("material_revision".into(), uint(4u64)));
                }
                5 => {
                    let attempt = &mut list(at(payment, "attempts"))[0];
                    *at(at(attempt, "authority"), "approval_binding_digest") = Value::Null;
                }
                6 => {
                    let attempt = &mut list(at(payment, "attempts"))[0];
                    *at(at(attempt, "authority"), "approval_binding_digest") = hx(&[0x33; 32]);
                }
                _ => *at(at(payment, "approval"), "origin_credential_generation") = uint(4u64),
            }
            assert!(
                State::decode(&encoded(&bad), &header).is_err(),
                "{profile}/{case}"
            );
        }
        let (state, header) = reference_case(&format!("{profile}/C2"));
        let mut bad = json::parse(&state.encode().unwrap(), Limits::SNAPSHOT).unwrap();
        let digest = payment(&state).attempts[0]
            .authority
            .approval_binding_digest
            .unwrap();
        let attempt = &mut list(at(payment_value(&mut bad), "attempts"))[1];
        *at(at(attempt, "authority"), "approval_binding_digest") = hx(&digest);
        assert!(
            State::decode(&encoded(&bad), &header).is_err(),
            "Autonomous capture is exactly null"
        );
    }
}

#[test]
fn approval_history_resolves_each_attempt_own_success_and_reject_needs_its_own_receipt() {
    let old_catalog = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/payment-states-v1.json"),
    )
    .unwrap();
    let old_catalog = json::parse(&old_catalog, Limits::SNAPSHOT).unwrap();
    for profile in ["mainnet", "chipnet"] {
        let (state, header) = reference_case(&format!("{profile}/R12"));
        let p = payment(&state);
        let current = p.approval.as_ref().unwrap();
        assert_eq!(current.origin_credential_generation, 3);
        assert_ne!(
            p.attempts[0].authority.approval_binding_digest,
            Some(current.owner_request_binding_digest)
        );
        let old = p.attempts[0].authority.approval_binding_digest.unwrap();
        let mut missing = state.clone();
        missing
            .authority
            .request_bindings
            .retain(|binding| binding.payload_digest != old);
        assert!(
            State::decode(&missing.encode().unwrap(), &header).is_err(),
            "earlier decision is still required"
        );

        let (state, header) = reference_case(&format!("{profile}/Z_pending"));
        assert_eq!(
            payment(&state).closure_reason,
            Some(crate::authority::ClosureReason::Rejected)
        );
        let mut missing = state.clone();
        missing
            .authority
            .request_bindings
            .retain(|binding| binding.effect_tag != EffectTag::RejectPayment);
        assert!(
            State::decode(&missing.encode().unwrap(), &header).is_err(),
            "32774 provenance is required"
        );
        let mut wrong_reason = json::parse(&state.encode().unwrap(), Limits::SNAPSHOT).unwrap();
        *at(payment_value(&mut wrong_reason), "closure_reason") = string("cancelled");
        assert!(
            State::decode(&encoded(&wrong_reason), &header).is_err(),
            "Reject is not a Cancel receipt"
        );

        let old_cancelled = rows(field(&old_catalog, "cases").unwrap())
            .iter()
            .find(|row| text(row, "id") == format!("{profile}-cancelled"))
            .unwrap();
        let raw = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(text(old_cancelled, "plaintext_path")),
        )
        .unwrap();
        let raw = raw.strip_suffix(b"\n").unwrap();
        let mut old_header = header.clone();
        old_header.sequence = number(old_cancelled, "snapshot_sequence");
        old_header.plaintext_schema = 2;
        let cancelled = State::decode(raw, &old_header).expect("old cancelled graph remains valid");
        assert_eq!(
            payment(&cancelled).closure_reason,
            Some(crate::authority::ClosureReason::Cancelled)
        );
        assert!(cancelled.authority.request_bindings.iter().any(|binding| {
            binding.effect_tag == EffectTag::Cancel
                && matches!(
                    binding.result,
                    crate::authority::BindingResult::Operation { .. }
                )
        }));
        assert!(!cancelled.authority.request_bindings.iter().any(|binding| {
            binding.effect_tag == EffectTag::RejectPayment
                && matches!(
                    binding.result,
                    crate::authority::BindingResult::Operation { .. }
                )
        }));
        let mut wrong_reason = json::parse(raw, Limits::SNAPSHOT).unwrap();
        let retained_bindings = field(&wrong_reason, "request_bindings").unwrap().clone();
        *at(payment_value(&mut wrong_reason), "closure_reason") = string("rejected");
        assert_eq!(
            field(&wrong_reason, "request_bindings").unwrap(),
            &retained_bindings
        );
        assert!(
            State::decode(&encoded(&wrong_reason), &old_header).is_err(),
            "an intact successful Cancel receipt cannot prove rejected closure"
        );
    }
}

#[test]
fn approval_active_unresolved_fold_reserves_only_five_status_bytes_through_count_three() {
    let limit = crate::custody::MAX_PLAINTEXT;
    for (id, remaining, phase_bytes) in
        [("R4", 2, 128), ("R7", 0, 0), ("R12", 2, 128), ("R13", 0, 0)]
    {
        let (state, _) = reference_case(&format!("mainnet/{id}"));
        let active = payment(&state);
        let fold = |payment, bytes| {
            super::payment::publication_headroom(
                [payment],
                u64::MAX - remaining,
                u64::MAX,
                Limits::SNAPSHOT.array,
                bytes,
            )
        };
        assert!(fold(active, limit - phase_bytes - 5), "{id}/exact");
        assert!(!fold(active, limit - phase_bytes - 4), "{id}/status growth");
        let mut invalidated = active.clone();
        invalidated.approval.as_mut().unwrap().status = ApprovalStatus::Invalidated;
        assert!(
            fold(&invalidated, limit - phase_bytes),
            "{id}/no duplicate reserve"
        );
    }
    let (state, _) = reference_case("mainnet/R4");
    let mut handed_off = payment(&state).clone();
    handed_off.attempts[0].phase = crate::authority::AttemptPhase::HandedOff;
    assert!(super::payment::publication_headroom(
        [&handed_off],
        u64::MAX - 1,
        u64::MAX,
        Limits::SNAPSHOT.array,
        limit - 133
    ));
    assert!(!super::payment::publication_headroom(
        [&handed_off],
        u64::MAX - 1,
        u64::MAX,
        Limits::SNAPSHOT.array,
        limit - 132
    ));
}
