//! Pure fresh-input predicate against independently sealed bodies and states.
//! Synthetic headers remain conditional kernels, never admitted PoW evidence.
use super::*;
use crate::{
    custody::{Header, Kind},
    json::{self, Limits, Value},
    wallet_state,
};
use std::{fs, path::Path};
fn read(path: &str) -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap()
}
fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    let Value::Object(fields) = value else {
        panic!()
    };
    &fields.iter().find(|(name, _)| name == key).unwrap().1
}
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    let Value::String(value) = field(value, key) else {
        panic!()
    };
    value
}
fn number(value: &Value, key: &str) -> u64 {
    match field(value, key) {
        Value::String(n) | Value::Number(n) => n.parse().unwrap(),
        _ => panic!(),
    }
}
fn rows(value: &Value) -> &[Value] {
    let Value::Array(rows) = value else { panic!() };
    rows
}
fn data(path: &str) -> Value {
    wallet_state::fixture_support::reference_metadata(&read(path)).unwrap()
}
fn state(index: &Value, id: &str) -> State {
    let row = rows(field(index, "cases"))
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap();
    let bytes = read(text(row, "snapshot_path"));
    let root = json::parse(&bytes, Limits::SNAPSHOT).unwrap();
    State::decode(
        &bytes,
        &Header {
            profile: if number(row, "network") == 1 {
                Profile::Mainnet
            } else {
                Profile::Chipnet
            },
            wallet_id: std::array::from_fn(|i| 16 + i as u8),
            recovery_generation: std::array::from_fn(|i| 48 + i as u8),
            salt: [0; 16],
            nonce: [0; 24],
            sequence: number(row, "sequence"),
            kind: Kind::Snapshot,
            plaintext_schema: number(&root, "schema_version") as u32,
        },
    )
    .unwrap()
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
fn body<'a>(index: &'a Value, id: &str) -> (&'a Value, Vec<u8>) {
    let row = rows(field(index, "cases"))
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap();
    let bytes = read(text(row, "body_path"));
    let hex = std::str::from_utf8(&bytes).unwrap().trim();
    let bytes = hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    (row, bytes)
}
#[test]
fn sealed_body_choices_use_raw_txid_then_preview_ordinal_and_exact_original_facts() {
    let states = data("tests/fixtures/reconciliation-states-v1.json");
    let bodies = data("tests/fixtures/reconciliation-bodies-v1.json");
    for network in ["mainnet", "chipnet"] {
        for variant in [
            "one-input",
            "two-conflicts",
            "one-tx-two-inputs",
            "zero-chosen",
            "zero-later",
            "max100",
        ] {
            let held = state(&states, &format!("{network}-{variant}-current-held"));
            let expected = state(&states, &format!("{network}-{variant}-conflicted"));
            let resolution = payment(&expected).valid_resolution().unwrap();
            let (row, bytes) = body(&bodies, &format!("{network}-{variant}-evidence"));
            let header = wallet_state::unhex(text(row, "header_hex")).unwrap();
            let parsed = Block::parse(&bytes, &header, crate::block::Limits::default()).unwrap();
            let chosen =
                choose_conflict(&held, payment(&held), &parsed, resolution.supporting_point)
                    .unwrap();
            assert_eq!(chosen.0, resolution.transaction_id, "{network}-{variant}");
            assert_eq!(
                ResolutionKind::Conflicted(chosen.2),
                resolution.kind,
                "{network}-{variant}"
            );
            let chosen_ordinal = payment(&held)
                .preview
                .as_ref()
                .unwrap()
                .inputs
                .iter()
                .position(|input| input.outpoint == chosen.2)
                .unwrap();
            assert_eq!(chosen.1, chosen_ordinal);
        }
    }
    // Authentic expected-header/Merkle/body matching, with an explicitly
    // conditional private owned-coin claim at a really spent mainnet outpoint.
    let held = state(&states, "mainnet-authentic-current-held");
    let expected = state(&states, "mainnet-authentic-conflicted");
    let resolution = payment(&expected).valid_resolution().unwrap();
    let (row, bytes) = body(&bodies, "authentic-mainnet-970892");
    let header = wallet_state::unhex(text(row, "header_hex")).unwrap();
    let parsed = Block::parse(&bytes, &header, crate::block::Limits::default()).unwrap();
    let chosen =
        choose_conflict(&held, payment(&held), &parsed, resolution.supporting_point).unwrap();
    assert_eq!(chosen.0, resolution.transaction_id);
    assert_eq!(ResolutionKind::Conflicted(chosen.2), resolution.kind);
}
#[test]
fn contradictory_own_row_coinbase_and_immutable_surviving_facts_refuse_fresh_choice() {
    let states = data("tests/fixtures/reconciliation-states-v1.json");
    let bodies = data("tests/fixtures/reconciliation-bodies-v1.json");
    for network in ["mainnet", "chipnet"] {
        let held = state(&states, &format!("{network}-one-input-current-held"));
        let expected = state(&states, &format!("{network}-one-input-conflicted"));
        let point = payment(&expected)
            .valid_resolution()
            .unwrap()
            .supporting_point;
        let (row, bytes) = body(&bodies, &format!("{network}-one-input-evidence"));
        let header = wallet_state::unhex(text(row, "header_hex")).unwrap();
        let parsed = Block::parse(&bytes, &header, crate::block::Limits::default()).unwrap();
        assert!(choose_conflict(&held, payment(&held), &parsed, point).is_some());
        let contradictory = state(
            &states,
            &format!("{network}-contradictory-own-current-held"),
        );
        assert!(choose_conflict(&contradictory, payment(&contradictory), &parsed, point).is_none());
        for variant in 0..6 {
            let mut candidate = held.clone();
            let inputs = payment(&candidate).preview.as_ref().unwrap().inputs.clone();
            if variant == 0 {
                let origin = state(&states, &format!("{network}-one-input-origin-held"));
                let chosen = payment(&expected).valid_resolution().unwrap();
                let ResolutionKind::Conflicted(chosen) = chosen.kind else {
                    panic!()
                };
                candidate.scan.utxos.push(
                    origin
                        .scan
                        .utxos
                        .iter()
                        .find(|coin| coin.outpoint == chosen)
                        .unwrap()
                        .clone(),
                );
            } else {
                let coin = candidate
                    .scan
                    .utxos
                    .iter_mut()
                    .find(|coin| inputs.iter().any(|input| input.outpoint == coin.outpoint))
                    .unwrap();
                match variant {
                    1 => coin.amount_sat += 1,
                    2 => coin.script[0] ^= 1,
                    3 => coin.child_index += 1,
                    4 => coin.asset_kind = AssetKind::TokenBearing,
                    5 => coin.coinbase = !coin.coinbase,
                    _ => unreachable!(),
                }
            }
            assert!(
                choose_conflict(&candidate, payment(&candidate), &parsed, point).is_none(),
                "{network} mutation {variant}"
            );
        }
        for variant in ["reminted", "immature"] {
            let candidate = state(&states, &format!("{network}-{variant}-current-held"));
            assert!(
                choose_conflict(&candidate, payment(&candidate), &parsed, point).is_some(),
                "{network}-{variant}"
            );
        }
        let (row, bytes) = body(&bodies, &format!("{network}-coinbase-only"));
        let header = wallet_state::unhex(text(row, "header_hex")).unwrap();
        let parsed = Block::parse(&bytes, &header, crate::block::Limits::default()).unwrap();
        assert!(choose_conflict(&held, payment(&held), &parsed, point).is_none());
    }
}
