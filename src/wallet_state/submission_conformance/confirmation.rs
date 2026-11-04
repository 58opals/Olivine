//! Sealed C1 canonical states, boundary mutations and independent capacity math.
//! Conditional ledgers do not claim their synthetic transaction was mined.
use super::*;
use crate::authority::{AttemptPhase, PaymentState, TransportOutcome};
use crate::wallet_state::fixture_support::assert_exact_bytes;
const INDEX: &str = "tests/fixtures/confirmation-states-v1.json";
fn literal(path: &str) -> (Value, Header) {
    let entry = [
        INDEX,
        "tests/fixtures/confirmation-accounting-states-v1.json",
        "tests/fixtures/confirmation-max100-corrected-states-v1.json",
        "tests/fixtures/confirmation-watched-recipient-states-v1.json",
        "tests/fixtures/confirmation-legacy-scope-states-v1.json",
    ]
    .into_iter()
    .find_map(|index| {
        let data = data(index);
        rows(field(&data, "cases"))
            .iter()
            .find(|row| text(row, "snapshot_path") == path)
            .cloned()
    })
    .unwrap();
    let root = data(path);
    let header = Header {
        profile: if number(&entry, "network") == 1 {
            Profile::Mainnet
        } else {
            Profile::Chipnet
        },
        wallet_id: std::array::from_fn(|i| 16 + i as u8),
        recovery_generation: std::array::from_fn(|i| 48 + i as u8),
        salt: std::array::from_fn(|i| i as u8),
        nonce: [0xf0; 24],
        sequence: number(&entry, "sequence"),
        kind: Kind::Snapshot,
        plaintext_schema: number(&root, "schema_version") as u32,
    };
    (root, header)
}
fn latest(root: &mut Value) -> &mut Value {
    list(at(payment(root), "resolution_history"))
        .last_mut()
        .unwrap()
}
fn owner(root: &Value) -> usize {
    rows(field(root, "block_undo"))
        .iter()
        .rposition(|row| !rows(field(row, "operation_observations")).is_empty())
        .unwrap()
}
fn mutation(root: &mut Value, id: &str) {
    let tag = id.split_once('-').unwrap().1;
    let selected = field(field(root, "chain_view"), "selected_tip").clone();
    let inputs = rows(field(field(payment(root), "preview"), "inputs")).to_vec();
    let input = inputs[0].clone();
    let txid = text(payment(root), "txid").to_owned();
    match tag {
        "confirmed-without-resolution" => {
            *at(payment(root), "resolution_history") = Value::Array(vec![])
        }
        "confirmed-liability-held" => {
            *at(payment(root), "liability_held") = Value::Bool(true);
            let id = hx(&std::array::from_fn::<_, 16, _>(|i| 0xa0 + i as u8));
            *at(
                at(at(root, "wallet"), "spending_gate"),
                "liability_operation_ids",
            ) = Value::Array(vec![id.clone()]);
            for coin in list(at(root, "utxos")) {
                if inputs
                    .iter()
                    .any(|input| field(input, "outpoint") == field(coin, "outpoint"))
                {
                    *at(coin, "reserving_operation_id") = id.clone();
                }
            }
            for undo in list(at(root, "block_undo")) {
                for coin in list(at(undo, "spent_utxos")) {
                    if inputs
                        .iter()
                        .any(|input| field(input, "outpoint") == field(coin, "outpoint"))
                    {
                        *at(coin, "reserving_operation_id") = id.clone();
                    }
                }
            }
        }
        "confirmed-not-retired" | "unretire-invalidated-history" => {
            *at(payment(root), "ordinary_eligibility_retired") = Value::Bool(false);
            if tag == "confirmed-not-retired" {
                let next = number(
                    &rows(field(payment(root), "attempts"))[0],
                    "admitted_at_utc",
                ) + 30;
                *at(payment(root), "next_ordinary_relay_at_utc") = uint(next);
            }
        }
        "retired-next-relay-present" => {
            let next = number(
                &rows(field(payment(root), "attempts"))[0],
                "admitted_at_utc",
            ) + 30;
            *at(payment(root), "next_ordinary_relay_at_utc") = uint(next);
        }
        "confirmed-uncertain-state" => *at(payment(root), "state") = string("uncertain"),
        "valid-with-invalidation-view" => *at(latest(root), "invalidated_at_view") = selected,
        "invalid-without-invalidation-view" => {
            *at(latest(root), "invalidated_at_view") = Value::Null
        }
        "two-valid-resolutions" | "valid-row-not-latest" => {
            let first = &mut list(at(payment(root), "resolution_history"))[0];
            *at(first, "valid") = Value::Bool(true);
            *at(first, "invalidated_at_view") = Value::Null;
            if tag == "valid-row-not-latest" {
                *at(latest(root), "valid") = Value::Bool(false);
                *at(latest(root), "invalidated_at_view") = selected;
            }
        }
        "conflict-kind-unsupported" | "confirmed-conflicting-input" => {
            if tag == "conflict-kind-unsupported" {
                *at(latest(root), "kind") = string("conflicted");
            }
            *at(latest(root), "conflicting_input") = field(&input, "outpoint").clone();
        }
        "wrong-resolution-txid" => *at(latest(root), "transaction_id") = hx(&[0xfc; 32]),
        "wrong-support-history-point" => {
            let undo = rows(field(root, "block_undo"));
            let point = field(&undo[undo.len() - 2], "block").clone();
            *at(latest(root), "supporting_point") = point;
        }
        "observation-future-UTC" => {
            let n = number(field(root, "wallet"), "last_effect_utc") + 1;
            *at(latest(root), "observed_at_utc") = uint(n);
        }
        "missing-owning-undo-entry" => {
            let n = owner(root);
            *at(
                &mut list(at(root, "block_undo"))[n],
                "operation_observations",
            ) = Value::Array(vec![]);
        }
        "duplicate-owning-undo-entry" => {
            let n = owner(root);
            let rows = list(at(
                &mut list(at(root, "block_undo"))[n],
                "operation_observations",
            ));
            rows.push(rows[0].clone());
        }
        "unknown-undo-operation" => {
            let n = owner(root);
            *at(
                &mut list(at(
                    &mut list(at(root, "block_undo"))[n],
                    "operation_observations",
                ))[0],
                "operation_id",
            ) = hx(&[0xfd; 16]);
        }
        "wrong-undo-accounting-owner" | "rewrite-accounting-view" => {
            let n = owner(root);
            let entry = list(at(
                &mut list(at(root, "block_undo"))[n],
                "operation_observations",
            ))
            .remove(0);
            list(at(
                &mut list(at(root, "block_undo"))[n - 1],
                "operation_observations",
            ))
            .push(entry);
            if tag == "rewrite-accounting-view" {
                let point = field(&rows(field(root, "block_undo"))[n - 1], "block").clone();
                *at(latest(root), "account_scan_tip") = point;
            }
        }
        "populated-previous-confirmation-unsupported"
        | "populated-previous-conflict-unsupported" => {
            let point = field(
                &rows(field(payment(root), "resolution_history"))[0],
                "supporting_point",
            )
            .clone();
            let prior = obj([("point", point), ("transaction_id", string(txid))]);
            let n = owner(root);
            let key = if tag.contains("confirmation") {
                "previous_confirmation"
            } else {
                "previous_conflict"
            };
            *at(
                &mut list(at(
                    &mut list(at(root, "block_undo"))[n],
                    "operation_observations",
                ))[0],
                key,
            ) = prior;
        }
        "fee-unknown-no-release" | "gross-outgoing-no-release" => {
            let histories = list(at(root, "transaction_history"));
            let n = histories
                .iter()
                .position(|row| text(row, "txid") == txid)
                .unwrap();
            if tag == "fee-unknown-no-release" {
                *at(&mut histories[n], "fee_sat") = Value::Null;
            } else {
                let amount = number(&histories[n], "outgoing_sat") + 1;
                *at(&mut histories[n], "outgoing_sat") = uint(amount);
                let mut extra = histories[n].clone();
                *at(&mut extra, "txid") = hx(&[0xfb; 32]);
                *at(&mut extra, "incoming_sat") = uint(1u64);
                *at(&mut extra, "outgoing_sat") = uint(0u64);
                *at(&mut extra, "fee_sat") = Value::Null;
                histories.push(extra);
                histories.sort_by(|a, b| {
                    number(field(b, "chain_point"), "height")
                        .cmp(&number(field(a, "chain_point"), "height"))
                        .then_with(|| text(a, "txid").cmp(text(b, "txid")))
                });
            }
        }
        "drop-invalidated-history" => {
            list(at(payment(root), "resolution_history")).remove(0);
        }
        "rewrite-observed-UTC" => {
            let n = number(latest(root), "observed_at_utc") - 1;
            *at(latest(root), "observed_at_utc") = uint(n);
        }
        "rewrite-invalidation-view" => {
            let point = field(&rows(field(root, "block_undo"))[0], "block").clone();
            *at(latest(root), "invalidated_at_view") = point;
        }
        "retained-terminal-outcome-rewrite" => {
            *at(
                list(at(payment(root), "attempts")).last_mut().unwrap(),
                "transport_outcome",
            ) = string("transportError")
        }
        _ => panic!("unhandled {id}"),
    }
}
#[test]
fn confirmation_sealed_snapshots_and_independent_decoding_mutations() {
    for (index, count) in [
        (INDEX, 42),
        ("tests/fixtures/confirmation-accounting-states-v1.json", 14),
        (
            "tests/fixtures/confirmation-max100-corrected-states-v1.json",
            6,
        ),
        (
            "tests/fixtures/confirmation-watched-recipient-states-v1.json",
            8,
        ),
        ("tests/fixtures/confirmation-legacy-scope-states-v1.json", 6),
    ] {
        let index = data(index);
        let cases = rows(field(&index, "cases"));
        assert_eq!(cases.len(), count);
        for row in cases {
            let path = text(row, "snapshot_path");
            let (root, header) = literal(path);
            let raw = fixture(path);
            let erratum = data("tests/fixtures/confirmation-max100-order-erratum-v1.json");
            if rows(field(&erratum, "mapping"))
                .iter()
                .any(|mapping| text(mapping, "old_snapshot_path") == path)
            {
                assert!(
                    State::decode(&raw, &header).is_err(),
                    "preserved max100 ordering rejection: {path}"
                );
                continue;
            }
            let state = State::decode(&raw, &header).unwrap();
            assert_exact_bytes(&state.encode().unwrap(), &raw, text(row, "id"));
            assert_exact_bytes(
                &json::encode(&root, Limits::SNAPSHOT).unwrap(),
                &raw,
                "reference canonical bytes",
            );
        }
    }
    let negatives = data("tests/fixtures/confirmation-negatives-v1.json");
    let cases = rows(field(&negatives, "cases"));
    assert_eq!(cases.len(), 56);
    for row in cases {
        let (mut root, header) = literal(text(row, "base_path"));
        State::decode(&json::encode(&root, Limits::SNAPSHOT).unwrap(), &header).unwrap();
        mutation(&mut root, text(row, "id"));
        let raw = json::encode(&root, Limits::SNAPSHOT).unwrap();
        assert_eq!(
            State::decode(&raw, &header).is_err(),
            text(row, "expected_decode") == "reject",
            "{}",
            text(row, "id")
        );
    }
}
fn scalar_payments(
    recipe: &Value,
    admitted: &PaymentDetail,
    confirmed: &PaymentDetail,
    signed: &PaymentDetail,
) -> Vec<PaymentDetail> {
    let mut payments = Vec::new();
    for operation in rows(field(recipe, "operations")) {
        let mut payment = if text(operation, "kind") == "confirmed" {
            confirmed.clone()
        } else {
            admitted.clone()
        };
        if text(operation, "kind") == "confirmed" {
            let count = number(operation, "inputs") as usize;
            let input = payment.preview.as_ref().unwrap().inputs[0].clone();
            payment.preview.as_mut().unwrap().inputs = vec![input; count];
        }
        let phase = if let Value::Object(fields) = operation {
            fields
                .iter()
                .find(|(key, _)| key == "phase")
                .map(|(_, v)| match v {
                    Value::String(s) => s.as_str(),
                    _ => panic!(),
                })
                .unwrap_or("ended")
        } else {
            panic!()
        };
        payment.attempts[0].phase = AttemptPhase::try_from(phase).unwrap();
        payment.attempts[0].transport_outcome = if phase == "ended" {
            TransportOutcome::Unknown
        } else {
            TransportOutcome::Pending
        };
        if text(operation, "kind") != "confirmed" {
            payment.state = if phase == "ended" {
                PaymentState::Uncertain
            } else {
                PaymentState::Submitting
            };
        }
        payments.push(payment);
    }
    if field(recipe, "unsubmitted") != &Value::Null {
        let source = field(recipe, "unsubmitted");
        let mut payment = signed.clone();
        payment.state = match text(source, "state") {
            "preparing" => PaymentState::Preparing,
            "prepared" => PaymentState::Prepared,
            _ => PaymentState::Ready,
        };
        if text(source, "state") != "ready-signed" {
            payment.signed = None;
        }
        payment.preview.as_mut().unwrap().serialized_size = number(source, "signed_size") as u32;
        payments.push(payment);
    }
    payments
}
#[test]
fn confirmation_current_mandatory_capacity_boundaries_are_independently_sealed() {
    let (root, header) = literal("tests/fixtures/confirmation-mainnet-confirmed-plaintext-v1.json");
    let confirmed =
        State::decode(&json::encode(&root, Limits::SNAPSHOT).unwrap(), &header).unwrap();
    let (root, header) =
        literal("tests/fixtures/confirmation-mainnet-inclusion-held-plaintext-v1.json");
    let held = State::decode(&json::encode(&root, Limits::SNAPSHOT).unwrap(), &header).unwrap();
    let (root, header) = snapshot("mainnet-change-ready-signed");
    let signed = State::decode(&json::encode(&root, Limits::SNAPSHOT).unwrap(), &header).unwrap();
    let answers = data("tests/fixtures/confirmation-headroom-v1.json");
    let cases = rows(field(&answers, "current_scalar_boundaries"));
    assert_eq!(cases.len(), 64);
    for row in cases {
        // Scalar obligation recipes deliberately do not claim valid wallet graphs
        // or allocate giant snapshots. Full canonical states are checked above.
        let payments = scalar_payments(row, detail(&held), detail(&confirmed), detail(&signed));
        assert_eq!(
            super::super::payment::publication_headroom(
                payments.iter(),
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
}

#[test]
fn confirmation_first_admission_uses_actual_candidate_width_and_extra_future_allowance() {
    let index = data("tests/fixtures/relay-admission-states-v1.json");
    let answers = data("tests/fixtures/confirmation-headroom-v1.json");
    let cases = rows(field(&answers, "preconnection_exact_candidate_cases"));
    assert_eq!(cases.len(), 2);
    for row in cases {
        let before = fixture(text(row, "before_path"));
        let admitted = fixture(text(row, "admitted_path"));
        assert_eq!(
            admitted.len() - before.len(),
            number(row, "measured_exact_admission_delta") as usize
        );
        let entry = rows(field(&index, "cases"))
            .iter()
            .find(|entry| text(entry, "snapshot_path") == text(row, "admitted_path"))
            .unwrap();
        let root = data(text(row, "admitted_path"));
        let header = Header {
            profile: if number(row, "network") == 1 {
                Profile::Mainnet
            } else {
                Profile::Chipnet
            },
            wallet_id: std::array::from_fn(|i| 16 + i as u8),
            recovery_generation: std::array::from_fn(|i| 48 + i as u8),
            salt: [0; 16],
            nonce: [1; 24],
            sequence: number(entry, "sequence"),
            kind: Kind::Snapshot,
            plaintext_schema: number(&root, "schema_version") as u32,
        };
        let state = State::decode(&admitted, &header).unwrap();
        let payment = detail(&state);
        let measured = number(row, "old_canonical_plaintext_bytes")
            + number(row, "measured_exact_admission_delta");
        assert!(super::super::payment::first_admission_headroom(
            [payment],
            state.sequence,
            payment.policy_revision,
            0,
            measured as usize,
            payment.preview.as_ref().unwrap().inputs.len()
        ));
        assert!(!super::super::payment::first_admission_headroom(
            [payment],
            state.sequence,
            payment.policy_revision,
            0,
            measured as usize + 1,
            payment.preview.as_ref().unwrap().inputs.len()
        ));
        let mut candidate = state.clone();
        candidate.sequence = u64::MAX - 5;
        candidate.restriction_revision = u64::MAX - 2;
        assert!(candidate.first_admission_fits(std::array::from_fn(|i| 0xa0 + i as u8)));
        candidate.sequence += 1;
        assert!(!candidate.first_admission_fits(std::array::from_fn(|i| 0xa0 + i as u8)));
        candidate.sequence -= 1;
        candidate.restriction_revision += 1;
        assert!(!candidate.first_admission_fits(std::array::from_fn(|i| 0xa0 + i as u8)));
    }
}
