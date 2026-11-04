//! Independently sealed submit/signing records and closed codec boundaries.
use super::*;
use crate::authority::{BindingResult, OperationDetail, PaymentDetail};
use std::{fs, path::Path};
mod confirmation;
mod reconciliation;
mod relay;

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    let Value::Object(rows) = value else {
        panic!("object")
    };
    &rows.iter().find(|(name, _)| name == key).unwrap().1
}
fn at<'a>(value: &'a mut Value, key: &str) -> &'a mut Value {
    let Value::Object(rows) = value else {
        panic!("object")
    };
    &mut rows.iter_mut().find(|(name, _)| name == key).unwrap().1
}
fn rows(value: &Value) -> &[Value] {
    let Value::Array(rows) = value else {
        panic!("array")
    };
    rows
}
fn list(value: &mut Value) -> &mut Vec<Value> {
    let Value::Array(rows) = value else {
        panic!("array")
    };
    rows
}
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    let Value::String(text) = field(value, key) else {
        panic!("string")
    };
    text
}
fn number(value: &Value, key: &str) -> u64 {
    match field(value, key) {
        Value::String(n) | Value::Number(n) => n.parse().unwrap(),
        _ => panic!("integer"),
    }
}
fn fixture(path: &str) -> Vec<u8> {
    let mut bytes = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap();
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    bytes
}
fn data(path: &str) -> Value {
    super::fixture_support::reference_metadata(&fixture(path)).unwrap()
}
fn snapshot(id: &str) -> (Value, Header) {
    let states = data("tests/fixtures/submission-states-v1.json");
    let row = rows(field(&states, "cases"))
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap();
    let root = data(text(row, "snapshot_path"));
    let header = Header {
        profile: if number(row, "network") == 1 {
            Profile::Mainnet
        } else {
            Profile::Chipnet
        },
        wallet_id: std::array::from_fn(|i| 16 + i as u8),
        recovery_generation: std::array::from_fn(|i| 48 + i as u8),
        salt: std::array::from_fn(|i| i as u8),
        nonce: [0xe4; 24],
        sequence: number(row, "sequence"),
        kind: Kind::Snapshot,
        plaintext_schema: number(&root, "schema_version").try_into().unwrap(),
    };
    (root, header)
}
fn payment(root: &mut Value) -> &mut Value {
    let operation = list(at(root, "operations"))
        .iter_mut()
        .find(|operation| text(operation, "kind") == "payment")
        .unwrap();
    at(operation, "detail")
}
fn detail(state: &State) -> &PaymentDetail {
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

#[test]
fn independent_unsigned_signed_closed_records_and_all_rejecting_mutations() {
    let states = data("tests/fixtures/submission-states-v1.json");
    let cases = rows(field(&states, "cases"));
    assert_eq!(cases.len(), 12);
    for row in cases {
        let (root, header) = snapshot(text(row, "id"));
        let bytes = json::encode(&root, Limits::SNAPSHOT).unwrap();
        assert_eq!(bytes, fixture(text(row, "snapshot_path")));
        let state = State::decode(&bytes, &header).unwrap();
        assert_eq!(state.encode().unwrap(), bytes, "{}", text(row, "id"));
        assert!(detail(&state).submission_requested);
        assert_eq!(
            detail(&state).signed.is_some(),
            !text(row, "id").ends_with("ready-unsigned")
        );
        assert!(state.authority.request_bindings.iter().any(|binding| {
            binding.effect_tag == EffectTag::Submit
                && matches!(binding.result, BindingResult::Operation { .. })
        }));
    }
    let negatives = data("tests/fixtures/submission-negatives-v1.json");
    let cases = rows(field(&negatives, "cases"));
    assert_eq!(cases.len(), 29);
    for row in cases {
        let (mut root, header) = snapshot(text(row, "base"));
        // Each rejecting case starts from an independently accepted positive.
        State::decode(&json::encode(&root, Limits::SNAPSHOT).unwrap(), &header).unwrap();
        let mutation = field(row, "mutation");
        let path = text(mutation, "path");
        let value = field(mutation, "value").clone();
        if let Some(key) = path.strip_prefix("detail.") {
            let value =
                if path == "detail.txid" && value == Value::String("reverse-original".into()) {
                    let mut txid: [u8; 32] = unhex(text(payment(&mut root), "txid")).unwrap();
                    txid.reverse();
                    Value::String(hex(&txid))
                } else {
                    value
                };
            *at(payment(&mut root), key) = value;
            for (extra, target) in [
                (
                    "also_signed_transaction_digest",
                    "signed_transaction_digest",
                ),
                ("also_txid", "txid"),
            ] {
                if let Value::Object(fields) = mutation
                    && let Some((_, value)) = fields.iter().find(|(key, _)| key == extra)
                {
                    *at(payment(&mut root), target) = value.clone();
                }
            }
        } else if path == "request_bindings" {
            list(at(&mut root, path)).retain(|binding| text(binding, "effect_tag") != "4");
        } else if let Some(key) = path.strip_prefix("submit.") {
            let binding = list(at(&mut root, "request_bindings"))
                .iter_mut()
                .find(|binding| text(binding, "effect_tag") == "4")
                .unwrap();
            *at(binding, key) = value;
            let principal: [u8; 16] = unhex(text(binding, "principal_id")).unwrap();
            let request_key: [u8; 32] = unhex(text(binding, "request_key")).unwrap();
            let payload: [u8; 16] = unhex(text(binding, "canonical_payload_hex")).unwrap();
            let digest = crate::authority::binding_digest(
                &header.wallet_id,
                &principal,
                EffectTag::Submit,
                &request_key,
                1,
                &payload,
            )
            .unwrap();
            *at(binding, "payload_digest") = Value::String(hex(&digest));
        } else {
            panic!("unsupported mutation {path}")
        }
        assert!(
            State::decode(&json::encode(&root, Limits::SNAPSHOT).unwrap(), &header).is_err(),
            "{}",
            text(row, "id")
        );
    }
}

#[test]
fn unsigned_signing_and_terminal_headroom_preserve_exact_independent_bounds() {
    let (unsigned, header) = snapshot("mainnet-change-ready-unsigned");
    let unsigned =
        State::decode(&json::encode(&unsigned, Limits::SNAPSHOT).unwrap(), &header).unwrap();
    let (signed, header) = snapshot("mainnet-change-ready-signed");
    let signed = State::decode(&json::encode(&signed, Limits::SNAPSHOT).unwrap(), &header).unwrap();
    let data = data("tests/fixtures/submission-headroom-v1.json");
    assert_eq!(number(&data, "closure_bound_bytes"), 521);
    let cases = rows(field(&data, "cases"));
    assert_eq!(cases.len(), 30);
    for row in cases {
        let has_signed = field(row, "signed") == &Value::Bool(true);
        let mut payment = detail(if has_signed { &signed } else { &unsigned }).clone();
        payment.preview.as_mut().unwrap().serialized_size =
            number(row, "signed_size").try_into().unwrap();
        assert_eq!(
            super::payment::publication_headroom(
                Some(&payment),
                number(row, "sequence"),
                number(row, "restriction_revision"),
                number(row, "request_bindings") as usize,
                number(row, "canonical_plaintext_bytes") as usize
            ),
            field(row, "expected_valid") == &Value::Bool(true),
            "{}",
            text(row, "id")
        );
    }
    // Also exercise the actual writer, not only the scalar kernel.
    for mut state in [unsigned, signed] {
        let remaining = if detail(&state).signed.is_some() {
            1
        } else {
            2
        };
        state.sequence = u64::MAX - remaining;
        state.restriction_revision = u64::MAX - remaining;
        assert!(state.encode().is_ok());
        state.sequence += 1;
        assert!(state.encode().is_err());
    }
}
