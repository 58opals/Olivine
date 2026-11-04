//! Independent C2 codec and graph controls; conditional snapshots are not mined ownership.
use super::*;
use crate::authority::{AttemptPhase, PaymentState, TransportOutcome};
use crate::wallet_state::fixture_support::assert_exact_bytes;

fn literal(entry: &Value) -> (Vec<u8>, Header) {
    let bytes = fixture(text(entry, "snapshot_path"));
    let root = json::parse(&bytes, Limits::SNAPSHOT).unwrap();
    let header = Header {
        profile: if number(entry, "network") == 1 {
            Profile::Mainnet
        } else {
            Profile::Chipnet
        },
        wallet_id: std::array::from_fn(|i| 16 + i as u8),
        recovery_generation: std::array::from_fn(|i| 48 + i as u8),
        salt: [0; 16],
        nonce: [0; 24],
        sequence: number(entry, "sequence"),
        kind: Kind::Snapshot,
        plaintext_schema: number(&root, "schema_version") as u32,
    };
    (bytes, header)
}
fn latest(root: &mut Value) -> &mut Value {
    list(at(payment(root), "resolution_history"))
        .last_mut()
        .unwrap()
}
fn latest_undo(root: &mut Value) -> &mut Value {
    list(at(root, "block_undo")).last_mut().unwrap()
}
fn observation(root: &mut Value) -> &mut Value {
    &mut list(at(latest_undo(root), "operation_observations"))[0]
}
fn mutate(root: &mut Value, id: &str) {
    let selected = field(field(root, "chain_view"), "selected_tip").clone();
    let own_txid = field(payment(root), "txid").clone();
    match id {
        "conflict-kind-with-null-input" => *at(latest(root), "conflicting_input") = Value::Null,
        "conflict-own-txid" => *at(latest(root), "transaction_id") = own_txid,
        "conflict-nonmember-input" => {
            *at(latest(root), "conflicting_input") =
                obj([("txid", hx(&[0x77; 32])), ("index", uint(0u64))])
        }
        "wrong-support-point" => {
            *at(at(latest(root), "supporting_point"), "hash") = hx(&[0x77; 32])
        }
        "wrong-accounting-anchor" => {
            let point = field(&rows(field(root, "block_undo"))[0], "block").clone();
            *at(latest(root), "account_scan_tip") = point;
        }
        "two-valid-resolutions" => {
            let row = latest(root).clone();
            list(at(payment(root), "resolution_history")).push(row);
        }
        "valid-with-invalidated-view" => *at(latest(root), "invalidated_at_view") = selected,
        "own-public-txid-replaced" => {
            let txid = field(latest(root), "transaction_id").clone();
            *at(payment(root), "txid") = txid;
        }
        "released-history-retirement-false" => {
            *at(payment(root), "ordinary_eligibility_retired") = Value::Bool(false)
        }
        "retired-next-time-populated" => {
            let next = number(
                &rows(field(payment(root), "attempts"))[0],
                "admitted_at_utc",
            ) + 30;
            *at(payment(root), "next_ordinary_relay_at_utc") = uint(next);
        }
        "prior-wrong-kind" | "prior-both-kinds" => {
            let prior = field(observation(root), "previous_conflict").clone();
            *at(observation(root), "previous_confirmation") = prior;
            if id == "prior-wrong-kind" {
                *at(observation(root), "previous_conflict") = Value::Null;
            }
        }
        "prior-wrong-txid" => {
            *at(at(observation(root), "previous_conflict"), "transaction_id") = hx(&[0x88; 32])
        }
        "prior-wrong-point" => {
            let point = field(&rows(field(root, "block_undo"))[0], "block").clone();
            *at(at(observation(root), "previous_conflict"), "point") = point;
        }
        "prior-no-preblock-spent-witness" => {
            *at(latest_undo(root), "spent_utxos") = Value::Array(vec![])
        }
        "prior-chosen-conflicting-input" => {
            let chosen = field(latest(root), "conflicting_input").clone();
            *at(
                &mut list(at(latest_undo(root), "spent_utxos"))[0],
                "outpoint",
            ) = chosen;
        }
        "prior-duplicate-operation" => {
            let entry = observation(root).clone();
            list(at(latest_undo(root), "operation_observations")).push(entry);
        }
        "prior-not-later-than-anchor" => {
            let entry = observation(root).clone();
            let anchor = field(latest(root), "account_scan_tip").clone();
            let undo = list(at(root, "block_undo"))
                .iter_mut()
                .find(|undo| field(undo, "block") == &anchor)
                .unwrap();
            list(at(undo, "operation_observations"))[0] = entry;
        }
        "prior-unsorted-overlap" => list(at(latest_undo(root), "operation_observations")).reverse(),
        _ => panic!("non-codec recipe {id}"),
    }
}
#[test]
fn reconciliation_all_132_sealed_canonical_controls_and_19_codec_graph_negatives() {
    let index = data("tests/fixtures/reconciliation-states-v1.json");
    let cases = rows(field(&index, "cases"));
    assert_eq!(cases.len(), 132);
    for row in cases {
        let (bytes, header) = literal(row);
        let state =
            State::decode(&bytes, &header).unwrap_or_else(|_| panic!("{} decode", text(row, "id")));
        assert_exact_bytes(&state.encode().unwrap(), &bytes, text(row, "id"));
    }
    let negatives = data("tests/fixtures/reconciliation-negatives-v1.json");
    let mut count = 0;
    for recipe in rows(field(&negatives, "cases")) {
        if !matches!(
            text(recipe, "expected"),
            "strict-decode-reject" | "strict-graph-reject"
        ) {
            continue;
        }
        let entry = cases
            .iter()
            .find(|entry| text(entry, "id") == text(recipe, "source_case"))
            .unwrap();
        let (bytes, header) = literal(entry);
        State::decode(&bytes, &header).unwrap();
        let mut root = json::parse(&bytes, Limits::SNAPSHOT).unwrap();
        mutate(&mut root, text(recipe, "id"));
        let changed = json::encode(&root, Limits::SNAPSHOT).unwrap();
        assert!(
            State::decode(&changed, &header).is_err(),
            "{}",
            text(recipe, "id")
        );
        count += 1;
    }
    assert_eq!(count, 19);
}

#[test]
fn reconciliation_both_resolution_kinds_follow_all_117_independent_mandatory_boundaries() {
    let states = data("tests/fixtures/reconciliation-states-v1.json");
    let cases = rows(field(&states, "cases"));
    let decode = |id| {
        let row = cases.iter().find(|entry| text(entry, "id") == id).unwrap();
        let (bytes, header) = literal(row);
        State::decode(&bytes, &header).unwrap()
    };
    let confirmed = decode("mainnet-own-confirmed");
    let conflicted = decode("mainnet-one-input-conflicted");
    let held = decode("mainnet-one-input-current-held");
    let (root, header) = snapshot("mainnet-change-ready-signed");
    let signed = State::decode(&json::encode(&root, Limits::SNAPSHOT).unwrap(), &header).unwrap();
    let reference = data("tests/fixtures/reconciliation-growth-v1.json");
    let boundaries = rows(field(&reference, "mandatory_boundaries"));
    assert_eq!(boundaries.len(), 117);
    for row in boundaries {
        let mut payments = Vec::new();
        for operation in rows(field(row, "operations")) {
            let kind = text(operation, "kind");
            let mut payment = detail(match kind {
                "confirmed" => &confirmed,
                "conflicted" => &conflicted,
                _ => &held,
            })
            .clone();
            if kind != "held" {
                let count = number(operation, "inputs") as usize;
                let input = payment.preview.as_ref().unwrap().inputs[0].clone();
                payment.preview.as_mut().unwrap().inputs = vec![input; count];
            }
            let phase = match operation {
                Value::Object(fields) => fields
                    .iter()
                    .find(|(key, _)| key == "phase")
                    .map(|(_, value)| match value {
                        Value::String(value) => value.as_str(),
                        _ => panic!(),
                    })
                    .unwrap_or("ended"),
                _ => panic!(),
            };
            payment.attempts[0].phase = AttemptPhase::try_from(phase).unwrap();
            payment.attempts[0].transport_outcome = if phase == "ended" {
                TransportOutcome::Unknown
            } else {
                TransportOutcome::Pending
            };
            if kind == "held" {
                payment.state = if phase == "ended" {
                    PaymentState::Uncertain
                } else {
                    PaymentState::Submitting
                };
            }
            payments.push(payment);
        }
        let unsubmitted = field(row, "unsubmitted");
        if unsubmitted != &Value::Null {
            let mut payment = detail(&signed).clone();
            payment.state = match text(unsubmitted, "state") {
                "preparing" => PaymentState::Preparing,
                "prepared" => PaymentState::Prepared,
                _ => PaymentState::Ready,
            };
            if text(unsubmitted, "state") != "ready-signed" {
                payment.signed = None;
            }
            // Prepared obligations are fixed-width; their sealed recipes omit
            // the size used only by unsigned Ready signing obligations.
            if text(unsubmitted, "state") == "ready-unsigned" {
                payment.preview.as_mut().unwrap().serialized_size =
                    number(unsubmitted, "signed_size") as u32;
            }
            payments.push(payment);
        }
        assert_eq!(
            super::super::payment::publication_headroom(
                payments.iter(),
                number(row, "sequence"),
                number(row, "material_revision"),
                number(row, "bindings") as usize,
                number(row, "canonical_bytes") as usize
            ),
            field(row, "expected_valid") == &Value::Bool(true),
            "{}",
            text(row, "id")
        );
    }
}
