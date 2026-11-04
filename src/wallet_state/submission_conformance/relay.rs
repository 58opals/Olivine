//! Admission grammar, historical compatibility and aggregate writer capacity.
use super::*;
use crate::authority::{AttemptPhase, PaymentState, TransportOutcome};

fn indexed_snapshot(index: &str, id: &str) -> (Value, Header) {
    let index = data(index);
    let row = rows(field(&index, "cases"))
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
        nonce: [0xe5; 24],
        sequence: number(row, "sequence"),
        kind: Kind::Snapshot,
        plaintext_schema: number(&root, "schema_version").try_into().unwrap(),
    };
    (root, header)
}
fn original(root: &mut Value) -> &mut Value {
    let operation = list(at(root, "operations"))
        .iter_mut()
        .find(|operation| text(operation, "operation_id") == "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
        .unwrap();
    at(operation, "detail")
}
fn replace_path(root: &mut Value, path: &str, value: Value) {
    let mut current = root;
    for part in path.split('.') {
        current = at(current, part);
    }
    *current = value;
}
fn attempt(root: &mut Value, index: usize) -> &mut Value {
    &mut list(at(original(root), "attempts"))[index]
}
fn numeric(root: &mut Value, expression: &str) -> Value {
    let first = number(attempt(root, 0), "admitted_at_utc");
    let result = match expression {
        "admitted_at+29" => first + 29,
        "admitted_at+31" => first + 31,
        "admitted_at-1" => first - 1,
        "last_admitted_at+120" => {
            number(
                rows(field(original(root), "attempts")).last().unwrap(),
                "admitted_at_utc",
            ) + 120
        }
        "preview.created_at-1" => number(field(original(root), "preview"), "created_at_utc") - 1,
        "preview.expires_at" => number(field(original(root), "preview"), "expires_at_utc"),
        "attempt0.admitted_at+29" => first + 29,
        "attempt1.admitted_at+119" => number(attempt(root, 1), "admitted_at_utc") + 119,
        _ => return Value::String(expression.into()),
    };
    Value::String(result.to_string())
}
fn mutate(root: &mut Value, row: &Value, index: &str) {
    let mutation = field(row, "mutation");
    let path = text(mutation, "path");
    let mut value = field(mutation, "value").clone();
    if let Value::String(expression) = &value {
        value = numeric(root, expression);
    }
    if let Some(path) = path.strip_prefix("detail.") {
        replace_path(original(root), path, value);
    } else if let Some(path) = path.strip_prefix("gate.") {
        replace_path(at(at(root, "wallet"), "spending_gate"), path, value);
    } else if let Some(path) = path.strip_prefix("wallet.") {
        replace_path(at(root, "wallet"), path, value);
    } else if path.starts_with("attempt") {
        let (head, tail) = path.split_once('.').unwrap();
        let index: usize = head.trim_start_matches("attempt").parse().unwrap();
        replace_path(attempt(root, index), tail, value);
        // Keep derived companions valid so each timestamp seed reaches its
        // intended lifetime/delay invariant rather than a stale next-time.
        match text(row, "id") {
            "before-prepare" | "at-original-deadline" => {
                let timestamp = number(attempt(root, 0), "admitted_at_utc");
                *at(original(root), "next_ordinary_relay_at_utc") =
                    Value::String((timestamp + 30).to_string());
                if text(row, "id") == "at-original-deadline" {
                    *at(at(root, "wallet"), "last_effect_utc") =
                        Value::String(timestamp.to_string());
                }
            }
            "second-too-early" => {
                let timestamp = number(attempt(root, 1), "admitted_at_utc");
                *at(original(root), "next_ordinary_relay_at_utc") =
                    Value::String((timestamp + 120).to_string());
            }
            "earlier-not-ended" => {
                *at(attempt(root, 0), "transport_outcome") = Value::String("pending".into())
            }
            _ => {}
        }
    } else if path == "bindings" {
        let bindings = list(at(root, "request_bindings"));
        let before = bindings.len();
        bindings.retain(|binding| {
            !(text(binding, "effect_tag") == "32770"
                && text(field(binding, "result"), "kind") == "credentialIssued"
                && text(field(binding, "result"), "integration_id") == "11".repeat(16)
                && text(field(binding, "result"), "credential_generation") == "2")
        });
        assert_eq!(bindings.len() + 1, before);
    } else if path == "integration11" {
        let network = if text(row, "base").starts_with("mainnet") {
            "mainnet"
        } else {
            "chipnet"
        };
        let (positive, _) = indexed_snapshot(index, &format!("{network}-higher-generation"));
        for (collection, key) in [("integrations", "integration_id"), ("grants", "grant_id")] {
            let replacement = rows(field(&positive, collection))
                .iter()
                .find(|row| text(row, key) == "11".repeat(16))
                .unwrap()
                .clone();
            *list(at(root, collection))
                .iter_mut()
                .find(|row| text(row, key) == "11".repeat(16))
                .unwrap() = replacement;
        }
    } else if path == "representative" {
        for owned in list(at(root, "utxos")) {
            if field(owned, "reserving_operation_id") != &Value::Null {
                *at(owned, "reserving_operation_id") = value.clone();
            }
        }
    } else {
        panic!("unknown mutation {path}");
    }
}

#[test]
fn relay_admission_and_passive_snapshots_roundtrip_all_frozen_graphs_and_reject_mutations() {
    for (index, negatives, expected) in [
        (
            "tests/fixtures/relay-admission-states-v1.json",
            "tests/fixtures/relay-admission-negatives-v1.json",
            (28, 44),
        ),
        (
            "tests/fixtures/relay-passive-states-v1.json",
            "tests/fixtures/relay-passive-negatives-v1.json",
            (14, 10),
        ),
    ] {
        let indexed = data(index);
        let cases = rows(field(&indexed, "cases"));
        assert_eq!(cases.len(), expected.0);
        for row in cases {
            let (root, header) = indexed_snapshot(index, text(row, "id"));
            let bytes = json::encode(&root, Limits::SNAPSHOT).unwrap();
            assert_eq!(bytes, fixture(text(row, "snapshot_path")));
            let state =
                State::decode(&bytes, &header).unwrap_or_else(|_| panic!("{}", text(row, "id")));
            assert_eq!(state.encode().unwrap(), bytes, "{}", text(row, "id"));
            let gate = field(field(&root, "wallet"), "spending_gate");
            let expected_clear = field(gate, "unsubmitted_operation_id") == &Value::Null
                && rows(field(gate, "liability_operation_ids")).is_empty();
            assert_eq!(
                crate::wallet::payments::spending_gate_clear(&state),
                expected_clear
            );
            let mut reordered = state.clone();
            reordered.authority.operations.reverse();
            assert_eq!(
                reordered.encode().unwrap(),
                bytes,
                "{} reordered claim owners",
                text(row, "id")
            );
            for operation in rows(field(&root, "operations")) {
                if text(operation, "kind") != "payment" {
                    continue;
                }
                let detail = field(operation, "detail");
                let holds = field(detail, "liability_held") == &Value::Bool(true)
                    || matches!(text(detail, "state"), "preparing" | "prepared" | "ready");
                if !holds || field(detail, "preview") == &Value::Null {
                    continue;
                }
                let id = unhex(text(operation, "operation_id")).unwrap();
                for input in rows(field(field(detail, "preview"), "inputs")) {
                    let point = field(input, "outpoint");
                    let point = crate::transaction::Outpoint {
                        txid: unhex(text(point, "txid")).unwrap(),
                        index: number(point, "index").try_into().unwrap(),
                    };
                    assert!(
                        crate::wallet::payments::claims_input(&reordered, id, &point),
                        "{} full non-representative claim",
                        text(row, "id")
                    );
                }
            }
            if let Value::Object(fields) = row
                && let Some((_, count)) = fields
                    .iter()
                    .find(|(key, _)| key == "reserved_owned_row_count")
            {
                let count = match count {
                    Value::Number(n) | Value::String(n) => n.parse::<usize>().unwrap(),
                    _ => panic!("count"),
                };
                assert_eq!(
                    state
                        .scan
                        .utxos
                        .iter()
                        .filter(|owned| crate::wallet::payments::reserved_outpoint(
                            &state,
                            &owned.outpoint
                        )
                        .is_some())
                        .count(),
                    count
                );
            }
            if let Value::Object(fields) = row
                && let Some((_, amount)) = fields.iter().find(|(key, _)| {
                    key == "reserved_owned_native_sat" || key == "reserved_owned_sat"
                })
            {
                let amount = match amount {
                    Value::String(n) | Value::Number(n) => n.parse::<u64>().unwrap(),
                    _ => panic!("reserved native amount"),
                };
                assert_eq!(
                    crate::wallet::payments::reserved_sat(&state).unwrap(),
                    amount,
                    "{} unique-row accounting",
                    text(row, "id")
                );
                assert_eq!(
                    crate::wallet::payments::reserved_sat(&reordered).unwrap(),
                    amount
                );
            }
        }
        let rejected = data(negatives);
        let cases = rows(field(&rejected, "cases"));
        assert_eq!(cases.len(), expected.1);
        for row in cases {
            let (mut root, header) = indexed_snapshot(index, text(row, "base"));
            State::decode(&json::encode(&root, Limits::SNAPSHOT).unwrap(), &header).unwrap();
            mutate(&mut root, row, index);
            assert!(
                State::decode(&json::encode(&root, Limits::SNAPSHOT).unwrap(), &header).is_err(),
                "{}",
                text(row, "id")
            );
        }
    }
}

#[test]
fn relay_admission_headroom_aggregates_every_liability_and_unsubmitted_obligation() {
    let (root, header) = indexed_snapshot(
        "tests/fixtures/relay-admission-states-v1.json",
        "mainnet-admitted",
    );
    let state = State::decode(&json::encode(&root, Limits::SNAPSHOT).unwrap(), &header).unwrap();
    let admitted = detail(&state).clone();
    let (root, header) = snapshot("mainnet-change-ready-signed");
    let signed = State::decode(&json::encode(&root, Limits::SNAPSHOT).unwrap(), &header).unwrap();
    let signed = detail(&signed).clone();
    let answers = data("tests/fixtures/relay-admission-headroom-v1.json");
    assert_eq!(number(&answers, "max_one_settlement_growth_bytes"), 691);
    assert_eq!(
        number(&answers, "max_phase_scalar_growth_with_blocker_bytes"),
        65
    );
    let cases = rows(field(&answers, "cases"));
    assert_eq!(cases.len(), 40);
    // B2's literals remain immutable. C1 independently supersedes optional
    // settlement reserves with mandatory-only current writer obligations.
    let current = data("tests/fixtures/confirmation-headroom-v1.json");
    let current = rows(field(
        field(&current, "historical_B2_supersession"),
        "cases",
    ));
    assert_eq!(current.len(), 40);
    for row in cases {
        let mut payments = Vec::new();
        for phase in rows(field(row, "liabilities")) {
            let Value::String(phase) = phase else {
                panic!("phase")
            };
            let mut payment = admitted.clone();
            let phase = AttemptPhase::try_from(phase.as_str()).unwrap();
            payment.attempts[0].phase = phase;
            if phase == AttemptPhase::Ended {
                payment.state = PaymentState::Uncertain;
                payment.attempts[0].transport_outcome = TransportOutcome::Unknown;
            }
            payments.push(payment);
        }
        if field(row, "unsubmitted") != &Value::Null {
            let recipe = field(row, "unsubmitted");
            let mut payment = signed.clone();
            payment.state = match text(recipe, "state") {
                "preparing" => PaymentState::Preparing,
                "prepared" => PaymentState::Prepared,
                _ => PaymentState::Ready,
            };
            if text(recipe, "state") != "ready-signed" {
                payment.signed = None;
            }
            payment.preview.as_mut().unwrap().serialized_size =
                number(recipe, "signed_size").try_into().unwrap();
            payments.push(payment);
        }
        assert_eq!(
            super::super::payment::publication_headroom(
                payments.iter(),
                number(row, "sequence"),
                number(row, "restriction_revision"),
                number(row, "request_bindings") as usize,
                number(row, "canonical_plaintext_bytes") as usize
            ),
            field(
                current
                    .iter()
                    .find(|answer| text(answer, "id") == text(row, "id"))
                    .unwrap(),
                "C1_mandatory_expected_valid"
            ) == &Value::Bool(true),
            "{}",
            text(row, "id")
        );
    }
    let (root, header) = indexed_snapshot(
        "tests/fixtures/relay-passive-states-v1.json",
        "mainnet-two-liabilities",
    );
    let mut state =
        State::decode(&json::encode(&root, Limits::SNAPSHOT).unwrap(), &header).unwrap();
    assert!(
        state
            .authority
            .operations
            .iter()
            .filter_map(|operation| match &operation.detail {
                OperationDetail::Payment(payment) => Some(payment),
                _ => None,
            })
            .all(|payment| payment.attempts.last().unwrap().phase == AttemptPhase::Ended)
    );
    state.sequence = u64::MAX;
    state.restriction_revision = u64::MAX;
    assert!(
        state.encode().is_ok(),
        "ended liability remains representable without optional re-settlement reserve"
    );
}

#[test]
fn retry_actual_candidates_keep_frozen_widths_and_every_mandatory_counter_boundary() {
    let index = data("tests/fixtures/retry-states-v1.json");
    for row in rows(field(&index, "cases")) {
        let root = data(text(row, "snapshot_path"));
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
            sequence: number(row, "sequence"),
            kind: Kind::Snapshot,
            plaintext_schema: number(&root, "schema_version") as u32,
        };
        let raw = fixture(text(row, "snapshot_path"));
        let mut state = State::decode(&raw, &header).unwrap();
        assert_eq!(state.encode().unwrap(), raw);
        assert_eq!(raw.len(), number(row, "canonical_plaintext_bytes") as usize);
        // Every added Attempt's 16 values require at least527bytes: the
        // independent byte/value dominance excludes a separate valid value-only
        // overflow before the supported whole-snapshot byte limit.
        assert!(raw.len() >= 16 * number(row, "JSON_values") as usize);
        let operation_id = std::array::from_fn(|i| 0xa0 + i as u8);
        if detail(&state).attempts.last().unwrap().phase != AttemptPhase::Admitted {
            continue;
        }
        state.sequence = u64::MAX - 5;
        state.restriction_revision = u64::MAX - 2; // candidate already bumped
        assert!(
            state.first_admission_fits(operation_id),
            "{}",
            text(row, "id")
        );
        state.sequence += 1;
        assert!(!state.first_admission_fits(operation_id));
        state.sequence -= 1;
        state.restriction_revision += 1;
        assert!(!state.first_admission_fits(operation_id));
    }
}

#[test]
fn retry_frozen_aggregate_byte_answers_apply_to_actual_latest_candidate_phases() {
    let answers = data("tests/fixtures/retry-capacity-v1.json");
    let (root, header) = indexed_snapshot(
        "tests/fixtures/relay-admission-states-v1.json",
        "mainnet-passive2-admitted",
    );
    let state = State::decode(&json::encode(&root, Limits::SNAPSHOT).unwrap(), &header).unwrap();
    let admitted = detail(&state).clone();
    let max_root =
        data("tests/fixtures/confirmation-mainnet-max100-corrected-held-plaintext-v1.json");
    let max_header = Header {
        sequence: 60,
        ..header
    };
    let max_state = State::decode(
        &json::encode(&max_root, Limits::SNAPSHOT).unwrap(),
        &max_header,
    )
    .unwrap();
    let mut checked = 0;
    for row in rows(field(&answers, "cases")) {
        if !text(row, "id").contains("-admit") {
            continue;
        }
        let n = number(row, "inputs") as usize;
        let mut own = if n == 2 {
            admitted.clone()
        } else {
            detail(&max_state).clone()
        };
        own.attempts.last_mut().unwrap().phase = AttemptPhase::Admitted;
        own.attempts.last_mut().unwrap().transport_outcome = TransportOutcome::Pending;
        own.state = PaymentState::Submitting;
        // This private fold consumes canonical numeric fragments, not a new
        // fabricated whole-state authority or selected-graph permission.
        let mut payments = vec![own];
        if text(row, "id").ends_with("resolved100-pending") {
            let mut other = detail(&max_state).clone();
            other.state = PaymentState::Conflicted;
            other.attempts.last_mut().unwrap().phase = AttemptPhase::Admitted;
            payments.push(other);
        }
        let source_sequence = number(row, "source_sequence_max");
        let candidate_material = number(row, "source_material_max") + 1;
        let actual_bytes = number(row, "actual_candidate_bytes_max") as usize;
        let fits = |sequence, revision, bytes| {
            super::super::payment::first_admission_headroom(
                payments.iter(),
                sequence,
                revision,
                0,
                bytes,
                n,
            )
        };
        assert!(
            fits(source_sequence, candidate_material, actual_bytes),
            "{}",
            text(row, "id")
        );
        assert!(!fits(source_sequence + 1, candidate_material, actual_bytes));
        assert!(!fits(source_sequence, candidate_material + 1, actual_bytes));
        assert!(!fits(source_sequence, candidate_material, actual_bytes + 1));
        checked += 1;
    }
    assert_eq!(checked, 16);
}
