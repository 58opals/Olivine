//! Independently sealed known-key bytes exercise the private derivation bridge
//! and the exact retained-byte verifier. No production result supplies answers.
use super::*;
use crate::{
    bip32,
    hash::sha256,
    json::{self, Limits, Value},
};

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    let Value::Object(rows) = value else {
        panic!("expected object")
    };
    &rows.iter().find(|(name, _)| name == key).unwrap().1
}
fn text(value: &Value) -> &str {
    let Value::String(s) = value else {
        panic!("expected string")
    };
    s
}
fn list(value: &Value) -> &[Value] {
    let Value::Array(rows) = value else {
        panic!("expected array")
    };
    rows
}
fn bytes(value: &Value) -> Vec<u8> {
    text(value)
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn number(value: &Value) -> u64 {
    text(value).parse().unwrap()
}

#[test]
fn owned_signing_and_retained_bytes_match_six_independent_cases() {
    let corpus = json::parse(
        include_bytes!("../../../tests/fixtures/submission-signing-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let mut cases = 0;
    let mut inputs_seen = 0;
    let mut saw_watched_change = false;
    for case in list(field(&corpus, "cases")) {
        let preview = field(case, "preview");
        let rows = list(field(preview, "inputs"));
        let inputs = rows
            .iter()
            .map(|row| Input {
                previous_output: Outpoint {
                    txid: bytes(field(field(row, "outpoint"), "txid"))
                        .try_into()
                        .unwrap(),
                    index: number(field(field(row, "outpoint"), "index"))
                        .try_into()
                        .unwrap(),
                },
                amount_sat: number(field(row, "amount_sat")),
                script_pubkey: bytes(field(row, "script_hex")),
                asset: AssetKind::PlainBch,
            })
            .collect();
        let mut outputs = vec![Output {
            amount_sat: number(field(preview, "amount_sat")),
            script_pubkey: bytes(field(preview, "recipient_script_hex")),
        }];
        if field(preview, "change") != &Value::Null {
            let change = field(preview, "change");
            outputs.push(Output {
                amount_sat: number(field(change, "amount_sat")),
                script_pubkey: bytes(field(change, "script_hex")),
            });
        }
        let transaction = Transaction::new(inputs, outputs).unwrap();
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let mut keys = Vec::new();
        for (index, row) in rows.iter().enumerate() {
            let change = text(field(row, "chain")) == "change";
            saw_watched_change |= change;
            let chipnet = field(case, "network") == &Value::Number("2".into());
            let key = bip32::account(&seed, chipnet, change)
                .unwrap()
                .child(number(field(row, "child_index")).try_into().unwrap())
                .unwrap();
            let public = key.public_key();
            assert_eq!(
                public.as_slice(),
                bytes(&list(field(case, "compressed_public_keys33"))[index])
            );
            assert_eq!(
                transaction.signature_preimage(index).unwrap(),
                bytes(&list(field(case, "preimages"))[index])
            );
            let digest = transaction.signature_digest(index).unwrap();
            assert_eq!(
                digest.as_slice(),
                bytes(&list(field(case, "sighash_digests"))[index])
            );
            assert_eq!(
                key.sign_digest(&digest).unwrap().as_slice(),
                bytes(&list(field(case, "signatures64"))[index])
            );
            keys.push(public);
        }
        let fixed = bytes(field(case, "signed_transaction_hex"));
        let verified = transaction.validate_signed_bytes(&fixed, &keys).unwrap();
        assert_eq!(verified.bytes(), fixed);
        assert_eq!(
            transaction.unsigned_bytes(),
            bytes(field(case, "unsigned_transaction_hex"))
        );
        assert_eq!(verified.txid().as_slice(), bytes(field(case, "txid_wire")));
        let mut displayed = verified.txid();
        displayed.reverse();
        assert_eq!(displayed.as_slice(), bytes(field(case, "txid_display")));
        assert_eq!(
            sha256(&fixed).as_slice(),
            bytes(field(case, "signed_transaction_digest"))
        );
        assert_eq!(
            transaction.signed_size() as u64,
            number(field(case, "signed_size"))
        );
        assert_eq!(verified.fee_sat(), number(field(case, "fee_sat")));
        if cases == 0 {
            // These must fail after a known valid control: canonical body,
            // count/script markers, BCH hash type, actual signature and key.
            for offset in [0, 4, 5, 41, 43, 107, 109, fixed.len() - 1] {
                let mut altered = fixed.clone();
                altered[offset] ^= 1;
                assert!(
                    transaction.validate_signed_bytes(&altered, &keys).is_err(),
                    "offset {offset}"
                );
            }
            assert!(
                transaction
                    .validate_signed_bytes(&fixed[..fixed.len() - 1], &keys)
                    .is_err()
            );
            let mut extended = fixed.clone();
            extended.push(0);
            assert!(transaction.validate_signed_bytes(&extended, &keys).is_err());
            let mut other_keys = keys.clone();
            // The first two selected outputs share a path; use the unrelated
            // change branch to make exact-derived-key validation observable.
            other_keys[0] = bip32::account(&seed, false, true)
                .unwrap()
                .child(0)
                .unwrap()
                .public_key();
            assert!(
                transaction
                    .validate_signed_bytes(&fixed, &other_keys)
                    .is_err()
            );
        }
        inputs_seen += rows.len();
        cases += 1;
    }
    assert_eq!(cases, 6);
    assert_eq!(inputs_seen, 170);
    assert!(saw_watched_change);
}
