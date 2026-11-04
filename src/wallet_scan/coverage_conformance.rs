//! Watched ownership is separate from allocation. The checkpoint proof is real;
//! synthetic descendant transitions are conditional accounting, never Chain/PoW.
use super::*;
use crate::{
    bip32, cashaddr,
    hash::sha256,
    json::{self, Limits, Value},
};

fn bytes(s: &str) -> Vec<u8> {
    let s: String = s.split_ascii_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn fixed<const N: usize>(s: &str) -> [u8; N] {
    bytes(s).try_into().unwrap()
}
fn field<'a>(v: &'a Value, k: &str) -> &'a Value {
    let Value::Object(rows) = v else {
        panic!("object")
    };
    &rows
        .iter()
        .find(|(name, _)| name == k)
        .unwrap_or_else(|| panic!("missing {k}"))
        .1
}
fn rows(v: &Value) -> &[Value] {
    let Value::Array(rows) = v else {
        panic!("array")
    };
    rows
}
fn text(v: &Value) -> &str {
    let Value::String(s) = v else {
        panic!("string")
    };
    s
}
fn integer(v: &Value) -> u64 {
    match v {
        Value::String(s) | Value::Number(s) => s.parse().unwrap(),
        _ => panic!("integer"),
    }
}
fn corpus() -> Value {
    json::parse(
        include_bytes!("../../tests/fixtures/coverage-synthetic-blocks-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap()
}
fn scope() -> Value {
    json::parse(
        include_bytes!("../../tests/fixtures/coverage-watch-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap()
}
fn row(data: &Value, profile: Profile) -> &Value {
    rows(field(data, "rows"))
        .iter()
        .find(|v| integer(field(v, "network")) == if profile == Profile::Mainnet { 1 } else { 2 })
        .unwrap()
}
fn chain(profile: Profile) -> Chain {
    let source = if profile == Profile::Mainnet {
        include_str!("../../tests/fixtures/mainnet-970882-970892.headers.hex")
    } else {
        include_str!("../../tests/fixtures/chipnet-325617-325627.headers.hex")
    };
    Chain::new(
        profile,
        &source
            .split_ascii_whitespace()
            .map(fixed)
            .collect::<Vec<[u8; 80]>>(),
    )
    .unwrap()
}
fn watches(profile: Profile) -> Vec<Watch> {
    let seed = std::array::from_fn(|i| i as u8);
    let mut watches = Vec::new();
    for (change, end) in [(false, 3), (true, 64)] {
        let root = bip32::account(&seed, profile == Profile::Chipnet, change).unwrap();
        for index in 0..end {
            let key = root.child(index).unwrap();
            watches.push(Watch {
                chain: if change {
                    DerivationChain::Change
                } else {
                    DerivationChain::Receive
                },
                child_index: index,
                script: cashaddr::p2pkh_script(&cashaddr::hash160(&key.public_key())),
            });
        }
    }
    watches
}
fn base(profile: Profile, watches: &[Watch]) -> ScanState {
    let mut state = ScanState::new(profile);
    if profile == Profile::Mainnet {
        let raw = bytes(include_str!(
            "../../tests/fixtures/mainnet-970892.block.hex"
        ));
        let cp = chain(profile);
        let expected = cp.header(&profile.checkpoint_hash()).unwrap();
        let parsed = Block::parse(&raw, expected, crate::block::Limits::default()).unwrap();
        state.apply(&cp, &parsed, watches).unwrap();
    } else {
        // No packaged chipnet birthday body exists. This branch explicitly
        // assumes an empty birthday ledger solely for private descendant proof.
        let point = birthday(profile);
        state.scan_tip = Some(point);
        state.undo.push(Undo {
            block: point,
            created_outpoints: Vec::new(),
            spent_utxos: Vec::new(),
            operation_observations: Vec::new(),
        });
        state.validate_structural(profile).unwrap();
    }
    state
}

#[test]
fn actual_birthday_body_covers_the_independent_67_script_scope_without_funds() {
    let profile = Profile::Mainnet;
    let data = scope();
    let row = row(&data, profile);
    let watches = watches(profile);
    let mut canonical = watches.clone();
    canonical.sort_by_key(|w| (w.chain, w.child_index));
    let mut encoding = Vec::new();
    for w in canonical {
        encoding.push(u8::from(w.chain == DerivationChain::Change));
        encoding.extend_from_slice(&w.child_index.to_le_bytes());
        encoding.extend_from_slice(&w.script);
    }
    let expected = field(row, "complete_receive3_change64_scope");
    assert_eq!(
        watches.len(),
        integer(field(expected, "valid_scripts")) as usize
    );
    assert_eq!(encoding.len(), integer(field(expected, "bytes")) as usize);
    assert_eq!(sha256(&encoding), fixed(text(field(expected, "sha256"))));
    let state = base(profile, &watches);
    let cp = field(row, "actual_checkpoint_body");
    assert_eq!(
        state.utxos.len(),
        integer(field(cp, "expected_owned_utxos")) as usize
    );
    assert_eq!(
        state.transaction_history.len(),
        integer(field(cp, "expected_owned_history")) as usize
    );
    assert_eq!(
        state.undo.len(),
        integer(field(cp, "expected_undo_rows")) as usize
    );
    assert!(state.complete());
    assert_eq!(state.totals().unwrap().confirmed_sat, 0);
}

#[test]
fn conditional_unmined_descendants_credit_unallocated_scope_spend_undo_and_reapply() {
    let data = corpus();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let row = row(&data, profile);
        let answers = rows(field(row, "blocks"));
        let watches = watches(profile);
        let raw: Vec<_> = answers
            .iter()
            .map(|v| bytes(text(field(v, "body_hex"))))
            .collect();
        let parsed: Vec<_> = raw
            .iter()
            .zip(answers)
            .map(|(raw, answer)| {
                assert_eq!(sha256(raw), fixed(text(field(answer, "body_sha256"))));
                assert_eq!(raw.len(), integer(field(answer, "body_bytes")) as usize);
                Block::parse(
                    raw,
                    &fixed(text(field(answer, "header_hex"))),
                    crate::block::Limits::default(),
                )
                .unwrap()
            })
            .collect();
        let mut state = base(profile, &watches);
        let baseline = state.clone();
        // The public boundary cannot admit these unmined/unknown headers.
        assert_eq!(
            state.apply(&chain(profile), &parsed[0], &watches),
            Err(Error::MissingHeader)
        );
        assert_eq!(state, baseline);
        let mut path = vec![birthday(profile)];
        path.extend(answers.iter().map(|v| ChainPoint {
            height: integer(field(v, "height")) as u32,
            hash: fixed(text(field(v, "hash"))),
        }));
        // This private selected-path premise is conditional, not a winning-fork
        // or live synchronization claim. Raw parser/accounting are real code.
        state.reconcile_validated(&path).unwrap();
        state
            .apply_validated(path[1], &parsed[0], &watches)
            .unwrap();
        assert_eq!(state.utxos.len(), 2);
        let mut indices: Vec<_> = state.utxos.iter().map(|u| u.child_index).collect();
        indices.sort_unstable();
        assert_eq!(indices, [0, 63]);
        assert!(
            state
                .utxos
                .iter()
                .all(|u| u.chain == DerivationChain::Change && !u.coinbase)
        );
        assert!(state.utxos.iter().all(|u| u.outpoint.txid
            == fixed::<32>(text(field(&answers[0], "txid")))
            && u.outpoint.index != integer(field(&answers[0], "outside_index")) as u32));
        assert_eq!(state.transaction_history.len(), 1);
        assert_eq!(
            state.transaction_history[0].incoming_sat,
            integer(field(&answers[0], "incoming_sat"))
        );
        assert_eq!(
            state.transaction_history[0].outgoing_sat,
            integer(field(&answers[0], "outgoing_sat"))
        );
        assert_eq!(state.transaction_history[0].fee_sat, None);
        let after_first = state.clone();
        state
            .apply_validated(path[2], &parsed[1], &watches)
            .unwrap();
        state.validate_structural(profile).unwrap();
        assert_eq!(
            state.totals().unwrap().confirmed_sat,
            integer(field(&answers[1], "net_sat"))
        );
        assert_eq!(state.totals().unwrap().eligible_plain_sat, 5500);
        let txid = fixed(text(field(&answers[1], "txid")));
        let history = state
            .transaction_history
            .iter()
            .find(|tx| tx.txid == txid)
            .unwrap();
        assert_eq!(
            history.incoming_sat,
            integer(field(&answers[1], "incoming_sat"))
        );
        assert_eq!(
            history.outgoing_sat,
            integer(field(&answers[1], "outgoing_sat"))
        );
        assert_eq!(
            history.fee_sat,
            Some(integer(field(&answers[1], "fee_sat")))
        );
        let undo = state.undo.last().unwrap();
        assert_eq!(undo.spent_utxos.len(), 1);
        assert_eq!(
            (
                undo.spent_utxos[0].child_index,
                undo.spent_utxos[0].amount_sat
            ),
            (0, 2000)
        );
        let after_second = state.clone();
        state.reconcile_validated(&path[..2]).unwrap();
        let mut expected_first = after_first;
        expected_first.selected_tip = path[1];
        assert_eq!(state, expected_first);
        assert_eq!(
            state.totals().unwrap().confirmed_sat,
            integer(field(&answers[1], "undo_net_sat"))
        );
        state.reconcile_validated(&path).unwrap();
        state
            .apply_validated(path[2], &parsed[1], &watches)
            .unwrap();
        assert_eq!(state, after_second);
        assert_eq!(
            state.totals().unwrap().confirmed_sat,
            integer(field(&answers[1], "reapply_net_sat"))
        );
    }
}
