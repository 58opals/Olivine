//! Independent M4-A logical snapshots/preview bytes. Literal preparation is
//! external to the production codec; hypothetical rows prove no mined funding.
use super::*;
use crate::authority::{PaymentChange, PaymentPreview, SelectedInput};
use std::{fs, path::Path};

fn field<'a>(v: &'a Value, key: &str) -> &'a Value {
    let Value::Object(rows) = v else {
        panic!("fixture object")
    };
    &rows.iter().find(|(k, _)| k == key).unwrap().1
}
fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    let Value::String(s) = field(v, key) else {
        panic!("fixture string")
    };
    s
}
fn number(v: &Value, key: &str) -> u64 {
    text(v, key).parse().unwrap()
}
fn array(v: &Value) -> &[Value] {
    let Value::Array(rows) = v else {
        panic!("fixture array")
    };
    rows
}
fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}
fn fixed<const N: usize>(v: &Value, key: &str) -> [u8; N] {
    unhex(text(v, key)).try_into().unwrap()
}
fn fixture(name: &str) -> Value {
    let bytes = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap();
    json::parse(&bytes, Limits::SNAPSHOT).unwrap()
}
fn point(v: &Value) -> ChainPoint {
    ChainPoint {
        height: number(v, "height").try_into().unwrap(),
        hash: fixed(v, "hash"),
    }
}
fn profile(v: &Value) -> Profile {
    match field(v, "network") {
        Value::Number(s) if s == "1" => Profile::Mainnet,
        Value::Number(s) if s == "2" => Profile::Chipnet,
        _ => panic!("fixture profile"),
    }
}
fn preview(v: &Value) -> PaymentPreview {
    let inputs = array(field(v, "inputs"))
        .iter()
        .map(|r| SelectedInput {
            outpoint: crate::transaction::Outpoint {
                txid: fixed(field(r, "outpoint"), "txid"),
                index: number(field(r, "outpoint"), "index").try_into().unwrap(),
            },
            amount_sat: number(r, "amount_sat"),
            script: fixed(r, "script_hex"),
            chain: match text(r, "chain") {
                "receive" => DerivationChain::Receive,
                "change" => DerivationChain::Change,
                _ => panic!("fixture chain"),
            },
            child_index: number(r, "child_index").try_into().unwrap(),
            creation_point: point(field(r, "creation_point")),
            coinbase: match field(r, "coinbase") {
                Value::Bool(b) => *b,
                _ => panic!("fixture boolean"),
            },
        })
        .collect();
    let change = match field(v, "change") {
        Value::Null => None,
        r => Some(PaymentChange {
            allocation_id: fixed(r, "allocation_id"),
            child_index: number(r, "child_index").try_into().unwrap(),
            public_key: fixed(r, "public_key"),
            script: fixed(r, "script_hex"),
            amount_sat: number(r, "amount_sat"),
        }),
    };
    PaymentPreview {
        wallet_id: fixed(v, "wallet_id"),
        account_id: fixed(v, "account_id"),
        operation_id: fixed(v, "operation_id"),
        network: profile(v),
        origin_principal_id: fixed(v, "origin_principal_id"),
        origin_credential_generation: number(v, "origin_credential_generation"),
        recovery_generation: fixed(v, "recovery_generation"),
        recipient: text(v, "recipient").into(),
        recipient_script: fixed(v, "recipient_script_hex"),
        amount_sat: number(v, "amount_sat"),
        inputs,
        change,
        fee_sat: number(v, "fee_sat"),
        serialized_size: number(v, "serialized_size").try_into().unwrap(),
        created_at_utc: number(v, "created_at_utc"),
        expires_at_utc: number(v, "expires_at_utc"),
        policy_revision: number(v, "policy_revision"),
    }
}
fn header(row: &Value) -> Header {
    Header {
        profile: profile(row),
        wallet_id: std::array::from_fn(|i| 16 + i as u8),
        recovery_generation: std::array::from_fn(|i| 48 + i as u8),
        salt: std::array::from_fn(|i| i as u8),
        nonce: [0xe3; 24],
        sequence: number(row, "snapshot_sequence"),
        kind: Kind::Snapshot,
        plaintext_schema: 2,
    }
}
fn plaintext(row: &Value) -> Vec<u8> {
    let raw =
        fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(text(row, "plaintext_path"))).unwrap();
    raw.strip_suffix(b"\n").unwrap().to_vec()
}

fn member<'a>(v: &'a mut Value, key: &str) -> &'a mut Value {
    let Value::Object(rows) = v else {
        panic!("fixture object")
    };
    &mut rows.iter_mut().find(|(k, _)| k == key).unwrap().1
}
fn list(v: &mut Value) -> &mut Vec<Value> {
    let Value::Array(rows) = v else {
        panic!("fixture array")
    };
    rows
}
fn payment(v: &mut Value) -> &mut Value {
    let operation = list(member(v, "operations"))
        .iter_mut()
        .find(|r| text(r, "kind") == "payment")
        .unwrap();
    member(operation, "detail")
}
fn source_binding(v: &mut Value) -> &mut Value {
    list(member(v, "request_bindings"))
        .iter_mut()
        .find(|r| text(r, "effect_tag") == "3")
        .unwrap()
}
fn string(s: impl Into<String>) -> Value {
    Value::String(s.into())
}
fn rehash(v: &mut Value) {
    let p = field(payment(v), "preview");
    if matches!(p, Value::Null) {
        return;
    }
    let mut transcript = b"OLIVINE-PREVIEW-V1\0".to_vec();
    transcript.extend(json::encode(p, Limits::SNAPSHOT).unwrap());
    *member(payment(v), "preview_digest") = string(super::hex(&crate::hash::sha256(&transcript)));
}
fn mutation(root: &mut Value, id: &str) {
    let s = |v: &mut Value, key: &str, x: &str| *member(v, key) = string(x);
    match id {
        "preview-digest" => s(payment(root), "preview_digest", &"55".repeat(32)),
        "request-digest" => s(source_binding(root), "payload_digest", &"55".repeat(32)),
        "gate-orphan" => s(
            member(member(root, "wallet"), "spending_gate"),
            "unsubmitted_operation_id",
            &"cc".repeat(16),
        ),
        "double-gate" => {
            let mut op = list(member(root, "operations"))
                .iter()
                .find(|r| text(r, "kind") == "payment")
                .unwrap()
                .clone();
            let mut binding = source_binding(root).clone();
            s(&mut op, "operation_id", &"cc".repeat(16));
            s(&mut binding, "request_key", &"dd".repeat(32));
            s(
                member(&mut binding, "result"),
                "operation_id",
                &"cc".repeat(16),
            );
            let mut transcript = b"OLIVINE-REQUEST-V1\0".to_vec();
            transcript.extend(16u8..32);
            transcript.extend([0x11; 16]);
            transcript.extend(3u16.to_le_bytes());
            transcript.extend([0xdd; 32]);
            transcript.extend(1u16.to_le_bytes());
            let payload = unhex(text(&binding, "canonical_payload_hex"));
            transcript.extend((payload.len() as u32).to_le_bytes());
            transcript.extend(payload);
            let digest = super::hex(&crate::hash::sha256(&transcript));
            s(&mut binding, "payload_digest", &digest);
            s(&mut op, "request_binding_digest", &digest);
            list(member(root, "operations")).push(op);
            list(member(root, "request_bindings")).push(binding);
        }
        "owner-prepare" => {
            let binding = source_binding(root);
            s(binding, "principal_id", &"00".repeat(16));
            let mut transcript = b"OLIVINE-REQUEST-V1\0".to_vec();
            transcript.extend(16u8..32);
            transcript.extend([0; 16]);
            transcript.extend(3u16.to_le_bytes());
            transcript.extend(unhex(text(binding, "request_key")));
            transcript.extend(1u16.to_le_bytes());
            let payload = unhex(text(binding, "canonical_payload_hex"));
            transcript.extend((payload.len() as u32).to_le_bytes());
            transcript.extend(payload);
            let digest = super::hex(&crate::hash::sha256(&transcript));
            s(binding, "payload_digest", &digest);
            let op = list(member(root, "operations"))
                .iter_mut()
                .find(|r| text(r, "kind") == "payment")
                .unwrap();
            s(op, "origin_principal_id", &"00".repeat(16));
            *member(op, "origin_grant_id") = Value::Null;
            s(op, "origin_credential_generation", "1");
            s(op, "request_binding_digest", &digest);
            let p = member(payment(root), "preview");
            s(p, "origin_principal_id", &"00".repeat(16));
            s(p, "origin_credential_generation", "1");
            for a in list(member(root, "address_allocations")) {
                if text(a, "chain") == "change" {
                    s(a, "request_binding_digest", &digest)
                }
            }
        }
        "wrong-origin" => s(
            member(payment(root), "preview"),
            "origin_principal_id",
            &"22".repeat(16),
        ),
        "wrong-generation" => s(
            member(payment(root), "preview"),
            "origin_credential_generation",
            "3",
        ),
        "wrong-network" => {
            let p = member(payment(root), "preview");
            let n = if profile(p) == Profile::Mainnet {
                "2"
            } else {
                "1"
            };
            *member(p, "network") = Value::Number(n.into())
        }
        "amount-intention" => {
            let p = member(payment(root), "preview");
            s(p, "amount_sat", "1001");
            s(member(p, "change"), "amount_sat", "641")
        }
        "input-duplicate" => {
            let p = member(payment(root), "preview");
            let a = list(member(p, "inputs"));
            a[1] = a[0].clone();
            s(member(p, "change"), "amount_sat", "640")
        }
        "input-order" => list(member(member(payment(root), "preview"), "inputs")).swap(0, 1),
        "input-script" => {
            let a = list(member(member(payment(root), "preview"), "inputs"));
            s(
                &mut a[0],
                "script_hex",
                &format!("76a914{}88ac", "55".repeat(20)),
            )
        }
        "change-key" => {
            let old = list(member(root, "address_allocations"))[0].clone();
            let c = member(member(payment(root), "preview"), "change");
            s(c, "public_key", text(&old, "public_key"));
            s(c, "script_hex", text(&old, "script_hex"));
            for a in list(member(root, "address_allocations")) {
                if text(a, "chain") == "change" {
                    s(a, "public_key", text(&old, "public_key"));
                    s(a, "script_hex", text(&old, "script_hex"))
                }
            }
        }
        "change-link" => {
            let a = list(member(root, "address_allocations"))
                .iter_mut()
                .find(|a| text(a, "chain") == "change")
                .unwrap();
            s(a, "request_binding_digest", &"55".repeat(32))
        }
        "change-frontier" => s(member(root, "wallet"), "change_next", "0"),
        "reservation-missing" => {
            let u = list(member(root, "utxos"))
                .iter_mut()
                .find(|u| !matches!(field(u, "reserving_operation_id"), Value::Null))
                .unwrap();
            *member(u, "reserving_operation_id") = Value::Null
        }
        "reservation-foreign" => {
            let u = list(member(root, "utxos"))
                .iter_mut()
                .find(|u| !matches!(field(u, "reserving_operation_id"), Value::Null))
                .unwrap();
            s(u, "reserving_operation_id", &"cc".repeat(16))
        }
        "input-missing-complete" => {
            let rows = list(member(root, "utxos"));
            let i = rows
                .iter()
                .position(|u| !matches!(field(u, "reserving_operation_id"), Value::Null))
                .unwrap();
            rows.remove(i);
        }
        "future-signed" => s(payment(root), "signed_transaction_hex", "00"),
        "future-submit" => *member(payment(root), "submission_requested") = Value::Bool(true),
        "future-attempt" => {
            // Complete future record syntax; refusal must not rely on an empty
            // malformed object standing in for retained attempt evidence.
            let a = format!(
                "{{\"attempt_id\":\"{}\",\"number\":\"1\",\"kind\":\"ordinary\",\"owner_request_binding_digest\":null,\"signed_transaction_digest\":\"{}\",\"admitted_at_utc\":\"1\",\"authority\":{{\"principal_id\":\"{}\",\"credential_generation\":\"2\",\"grant_id\":\"{}\",\"policy_revision\":\"1\",\"recovery_generation\":\"{}\",\"approval_binding_digest\":null}},\"phase\":\"admitted\",\"transport_outcome\":\"pending\"}}",
                "cc".repeat(16),
                "55".repeat(32),
                "11".repeat(16),
                "11".repeat(16),
                super::hex(&(48u8..64).collect::<Vec<_>>())
            );
            *member(payment(root), "attempts") =
                Value::Array(vec![json::parse(a.as_bytes(), Limits::SNAPSHOT).unwrap()]);
        }
        "future-liability" => *member(payment(root), "liability_held") = Value::Bool(true),
        "future-approval" => {
            let a = format!(
                "{{\"owner_request_binding_digest\":\"{}\",\"preview_digest\":\"{}\",\"policy_revision\":\"1\",\"recovery_generation\":\"{}\",\"origin_principal_id\":\"{}\",\"origin_credential_generation\":\"2\",\"approved_at_utc\":\"1\",\"status\":\"active\"}}",
                "55".repeat(32),
                text(payment(root), "preview_digest"),
                super::hex(&(48u8..64).collect::<Vec<_>>()),
                "11".repeat(16)
            );
            *member(payment(root), "approval") =
                json::parse(a.as_bytes(), Limits::SNAPSHOT).unwrap();
        }
        "counter" => s(payment(root), "ordinary_admissions", "1"),
        "lifetime" => {
            let n = number(payment(root), "preparation_expires_at_utc") + 1;
            s(payment(root), "preparation_expires_at_utc", &n.to_string())
        }
        "partial-preview" => *member(payment(root), "preview") = Value::Null,
        "closed-reason" => *member(payment(root), "closure_reason") = Value::Null,
        "closed-gate" => s(
            member(member(root, "wallet"), "spending_gate"),
            "unsubmitted_operation_id",
            &super::hex(&(0xa0u8..0xb0).collect::<Vec<_>>()),
        ),
        "cancel-link" => {
            let binding = list(member(root, "request_bindings"))
                .iter_mut()
                .find(|r| text(r, "effect_tag") == "5")
                .unwrap();
            s(
                member(binding, "result"),
                "operation_id",
                &super::hex(&(0x70u8..0x80).collect::<Vec<_>>()),
            )
        }
        "root-extra" => {
            let Value::Object(rows) = payment(root) else {
                unreachable!()
            };
            rows.push(("unexpected".into(), Value::Null))
        }
        _ => panic!("unmapped independent negative recipe {id}"),
    }
    if id != "preview-digest" {
        rehash(root)
    }
    list(member(root, "operations")).sort_by_key(|r| text(r, "operation_id").to_owned());
    list(member(root, "request_bindings")).sort_by_key(|r| {
        (
            text(r, "principal_id").to_owned(),
            number(r, "effect_tag"),
            text(r, "request_key").to_owned(),
        )
    });
}

#[test]
fn all_structurally_plausible_record_mutations_are_refused_both_profiles() {
    let data = fixture("payment-states-v1.json");
    let recipes = fixture("payment-record-negatives-v1.json");
    assert_eq!(array(field(&recipes, "cases")).len(), 30);
    let mut count = 0;
    for name in ["mainnet", "chipnet"] {
        for recipe in array(field(&recipes, "cases")) {
            let id = text(recipe, "id");
            let suffix = match id {
                "double-gate" => "preparing",
                "closed-reason" | "closed-gate" | "cancel-link" => "cancelled",
                "reservation-missing" | "reservation-foreign" | "input-missing-complete" => {
                    "prepared-nochange"
                }
                _ => "prepared",
            };
            let row = array(field(&data, "cases"))
                .iter()
                .find(|r| text(r, "id") == format!("{name}-{suffix}"))
                .unwrap();
            let mut root = json::parse(&plaintext(row), Limits::SNAPSHOT).unwrap();
            mutation(&mut root, id);
            let bytes = json::encode(&root, Limits::SNAPSHOT).unwrap();
            assert!(State::decode(&bytes, &header(row)).is_err(), "{name}-{id}");
            count += 1;
        }
    }
    assert_eq!(count, 60);
}

#[test]
fn successful_cancellation_history_is_causal_and_complete() {
    let cases = include_str!("../../tests/fixtures/payment-history-negatives-v1.tsv");
    assert_eq!(cases.lines().filter(|s| !s.starts_with('#')).count(), 3);
    let data = fixture("payment-states-v1.json");
    for name in ["mainnet", "chipnet"] {
        let active = array(field(&data, "cases"))
            .iter()
            .find(|r| text(r, "id") == format!("{name}-prepared"))
            .unwrap();
        let closed = array(field(&data, "cases"))
            .iter()
            .find(|r| text(r, "id") == format!("{name}-cancelled"))
            .unwrap();
        let closed_value = json::parse(&plaintext(closed), Limits::SNAPSHOT).unwrap();
        let receipt = array(field(&closed_value, "request_bindings"))
            .iter()
            .find(|r| text(r, "effect_tag") == "5")
            .unwrap()
            .clone();
        let mut invalid = json::parse(&plaintext(active), Limits::SNAPSHOT).unwrap();
        list(member(&mut invalid, "request_bindings")).push(receipt);
        list(member(&mut invalid, "request_bindings")).sort_by_key(|r| {
            (
                text(r, "principal_id").to_owned(),
                number(r, "effect_tag"),
                text(r, "request_key").to_owned(),
            )
        });
        assert!(
            State::decode(
                &json::encode(&invalid, Limits::SNAPSHOT).unwrap(),
                &header(active)
            )
            .is_err(),
            "{name}: active successful-cancel receipt"
        );
        let mut invalid = closed_value;
        list(member(&mut invalid, "request_bindings")).retain(|r| text(r, "effect_tag") != "5");
        assert!(
            State::decode(
                &json::encode(&invalid, Limits::SNAPSHOT).unwrap(),
                &header(closed)
            )
            .is_err(),
            "{name}: complete cancelled history lacks its cause"
        );
    }
}

#[test]
fn mandatory_close_and_cancel_headroom_uses_exact_scalar_bounds_without_big_allocations() {
    use crate::authority::PaymentState;
    let data = fixture("payment-states-v1.json");
    let details = ["preparing", "prepared"].map(|suffix| {
        let row = array(field(&data, "cases"))
            .iter()
            .find(|row| text(row, "id") == format!("mainnet-{suffix}"))
            .unwrap();
        let state = State::decode(&plaintext(row), &header(row)).unwrap();
        state
            .authority
            .operations
            .iter()
            .find_map(|operation| match &operation.detail {
                crate::authority::OperationDetail::Payment(payment) => Some(payment.clone()),
                _ => None,
            })
            .unwrap()
    });
    let mut count = 0;
    for line in include_str!("../../tests/fixtures/payment-headroom-v1.tsv")
        .lines()
        .filter(|s| !s.starts_with('#'))
        .skip(1)
    {
        let r = line.split('\t').collect::<Vec<_>>();
        assert_eq!(r.len(), 7);
        let active_state = match r[1] {
            "preparing" => Some(PaymentState::Preparing),
            "prepared" => Some(PaymentState::Prepared),
            "none" => None,
            _ => panic!("fixture phase"),
        };
        let active =
            active_state.and_then(|state| details.iter().find(|payment| payment.state == state));
        assert_eq!(
            super::payment::publication_headroom(
                active,
                r[2].parse().unwrap(),
                r[3].parse().unwrap(),
                r[4].parse().unwrap(),
                r[5].parse().unwrap()
            ),
            r[6] == "true",
            "{}",
            r[0]
        );
        count += 1;
    }
    assert_eq!(count, 13);
    // Actual encode must call the production kernel; a passing unused scalar
    // helper alone would not protect authoritative publication.
    for (suffix, remaining) in [("preparing", 2), ("prepared", 1), ("cancelled", 0)] {
        let r = array(field(&data, "cases"))
            .iter()
            .find(|r| text(r, "id") == format!("mainnet-{suffix}"))
            .unwrap();
        let mut s = State::decode(&plaintext(r), &header(r)).unwrap();
        s.sequence = u64::MAX - remaining;
        s.restriction_revision = u64::MAX - remaining;
        assert!(s.encode().is_ok(), "exact {suffix} remaining budget");
        if remaining != 0 {
            s.sequence += 1;
            assert!(
                s.encode().is_err(),
                "insufficient {suffix} budget must reject publication"
            )
        }
    }
}

#[test]
fn positive_spent_undo_evidence_invalidates_active_even_during_incomplete_replay() {
    let cases = fixture("payment-spent-undo-v1.json");
    let mut count = 0;
    for r in array(field(&cases, "cases")) {
        let read = |key: &str| {
            let b = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(text(r, key))).unwrap();
            b.strip_suffix(b"\n").unwrap().to_vec()
        };
        let mut h = header(&Value::Object(vec![
            ("network".into(), field(r, "network").clone()),
            (
                "snapshot_sequence".into(),
                field(r, "closed_sequence").clone(),
            ),
        ]));
        let closed = read("closed_control_path");
        assert_eq!(
            State::decode(&closed, &h).unwrap().encode().unwrap(),
            closed,
            "closed control preserves coherent synthetic scan metadata"
        );
        h.sequence = number(r, "active_sequence");
        let active = read("active_path");
        assert!(
            State::decode(&active, &h).is_err(),
            "active input already spent in retained undo is positive evidence, not mere absent replay"
        );
        count += 1;
    }
    assert_eq!(count, 2);
}

#[test]
fn current_closed_reason_blocker_pairs_follow_the_independent_table() {
    let data = fixture("payment-states-v1.json");
    let mut count = 0;
    for name in ["mainnet", "chipnet"] {
        for line in include_str!("../../tests/fixtures/payment-closure-pairs-v1.tsv")
            .lines()
            .filter(|s| !s.starts_with('#'))
            .skip(1)
        {
            let r = line.split('\t').collect::<Vec<_>>();
            assert_eq!(r.len(), 4);
            let failed = r[1] == "failedUnsubmitted";
            let suffix = if failed { "preparing" } else { "cancelled" };
            let source = array(field(&data, "cases"))
                .iter()
                .find(|v| text(v, "id") == format!("{name}-{suffix}"))
                .unwrap();
            let mut root = json::parse(&plaintext(source), Limits::SNAPSHOT).unwrap();
            *member(payment(&mut root), "state") = string("closedUnsubmitted");
            *member(payment(&mut root), "closure_reason") = string(r[1]);
            *member(payment(&mut root), "blocker") = if r[2] == "-" {
                Value::Null
            } else {
                string(r[2])
            };
            if failed {
                *member(
                    member(member(&mut root, "wallet"), "spending_gate"),
                    "unsubmitted_operation_id",
                ) = Value::Null;
                *member(member(&mut root, "wallet"), "account_restriction_revision") = string("2");
            }
            if r[1] == "expired" {
                let expiry = number(payment(&mut root), "preparation_expires_at_utc");
                *member(member(&mut root, "wallet"), "last_effect_utc") =
                    string(expiry.to_string());
            }
            let mut h = header(source);
            if failed {
                h.sequence = 46
            }
            let bytes = json::encode(&root, Limits::SNAPSHOT).unwrap();
            let decoded = State::decode(&bytes, &h);
            assert_eq!(decoded.is_ok(), r[3] == "true", "{name}-{}", r[0]);
            if let Ok(s) = decoded {
                assert_eq!(s.encode().unwrap(), bytes)
            }
            count += 1;
        }
    }
    assert_eq!(count, 40);
}

#[test]
fn all_independent_preview_bytes_digests_and_zero_input_cost_are_literal() {
    let data = fixture("payment-previews-v1.json");
    let rows = array(field(&data, "cases"));
    assert_eq!(rows.len(), 10);
    for row in rows {
        let model = preview(field(row, "preview"));
        assert_eq!(
            model.canonical_bytes().unwrap(),
            text(row, "preview_json").as_bytes(),
            "{}",
            text(row, "id")
        );
        assert_eq!(
            model.digest().unwrap(),
            fixed::<32>(row, "preview_digest"),
            "{}",
            text(row, "id")
        );
        if text(row, "id").ends_with("zero-prefix") {
            assert_eq!(model.inputs.len(), 3);
            assert_eq!(model.inputs[0].amount_sat, 0);
            assert_eq!(model.serialized_size, 467);
            assert_eq!(model.fee_sat, 1002);
        }
    }
}

#[test]
fn exact_both_profile_snapshots_preserve_graph_and_reservation_annotations() {
    let data = fixture("payment-states-v1.json");
    let rows = array(field(&data, "cases"));
    assert_eq!(rows.len(), 10);
    for row in rows {
        let bytes = plaintext(row);
        assert_eq!(
            crate::hash::sha256(&bytes),
            fixed::<32>(row, "plaintext_sha256")
        );
        let state = State::decode(&bytes, &header(row)).unwrap();
        assert_eq!(state.encode().unwrap(), bytes, "{}", text(row, "id"));
        assert_eq!(state.sequence, number(row, "snapshot_sequence"));
        assert_eq!(
            state.restriction_revision,
            number(row, "restriction_revision")
        );
        if text(row, "id").ends_with("prepared-nochange") {
            let value = json::parse(&bytes, Limits::SNAPSHOT).unwrap();
            assert_eq!(
                array(field(&value, "utxos"))
                    .iter()
                    .filter(|u| !matches!(field(u, "reserving_operation_id"), Value::Null))
                    .count(),
                2
            );
            assert!(state.scan.complete());
        }
        if text(row, "id").ends_with("prepared") || text(row, "id").ends_with("cancelled") {
            assert!(state.scan.scan_tip.is_none());
            assert!(state.scan.utxos.is_empty());
            assert_eq!(state.change_next, 1);
        }
    }
}
