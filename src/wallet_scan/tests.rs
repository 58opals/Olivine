//! Private production-transition proof. Historical watches are explicit public
//! test assumptions, not derivation/private-key ownership evidence.
use super::*;
use crate::{
    block::Block,
    chain::Chain,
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
    if let Value::Object(rows) = v {
        &rows
            .iter()
            .find(|(name, _)| name == k)
            .unwrap_or_else(|| panic!("missing {k}"))
            .1
    } else {
        panic!("expected object")
    }
}
fn array(v: &Value) -> &[Value] {
    if let Value::Array(a) = v {
        a
    } else {
        panic!("expected array")
    }
}
fn text(v: &Value) -> &str {
    if let Value::String(s) = v {
        s
    } else {
        panic!("expected string")
    }
}
fn integer(v: &Value) -> u64 {
    match v {
        Value::Number(s) | Value::String(s) => s.parse().unwrap(),
        _ => panic!("expected integer"),
    }
}
fn boolean(v: &Value) -> bool {
    if let Value::Bool(b) = v {
        *b
    } else {
        panic!("expected bool")
    }
}
fn historical_bytes() -> Vec<u8> {
    bytes(include_str!(
        "../../tests/fixtures/mainnet-970892.block.hex"
    ))
}
fn mainnet_chain() -> Chain {
    let context: Vec<[u8; 80]> =
        include_str!("../../tests/fixtures/mainnet-970882-970892.headers.hex")
            .split_ascii_whitespace()
            .map(fixed)
            .collect();
    Chain::new(Profile::Mainnet, &context).unwrap()
}
fn point_from_record(v: &Value) -> ChainPoint {
    let mut hash = fixed::<32>(text(field(v, "block_hash_display")));
    hash.reverse();
    ChainPoint {
        height: integer(field(v, "height")) as u32,
        hash,
    }
}
fn watch(v: &Value) -> Watch {
    let label = text(field(v, "path_label"));
    Watch {
        chain: if label.contains("/change/") {
            DerivationChain::Change
        } else {
            DerivationChain::Receive
        },
        child_index: label.rsplit('/').next().unwrap().parse().unwrap(),
        script: fixed(text(field(v, "locking_script_hex"))),
    }
}
fn outpoint(v: &Value) -> Outpoint {
    Outpoint {
        txid: fixed(text(field(v, "txid_wire"))),
        index: integer(field(v, "output_index")) as u32,
    }
}
fn utxo(v: &Value, watches: &[Value]) -> Utxo {
    let w = watch(
        watches
            .iter()
            .find(|w| text(field(w, "id")) == text(field(v, "watch_id")))
            .unwrap(),
    );
    Utxo {
        outpoint: outpoint(v),
        amount_sat: integer(field(v, "amount_sat")),
        asset_kind: if field(v, "token") == &Value::Null {
            AssetKind::PlainBch
        } else {
            AssetKind::TokenBearing
        },
        script: bytes(text(field(v, "serialized_script_hex"))),
        chain: w.chain,
        child_index: w.child_index,
        creation_point: point_from_record(v),
        coinbase: boolean(field(v, "coinbase")),
    }
}

#[test]
fn authenticated_checkpoint_matches_independent_ctor_token_history_and_fee_facts() {
    let fixture = json::parse(
        include_bytes!("../../tests/fixtures/scanner-historical-effects-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    assert_eq!(
        sha256(&historical_bytes()),
        fixed("7dcffde1f6a679cf405a24cdd97ecdc457919b399260da3afcf2c18ae87da46f")
    );
    let all_watches = array(field(&fixture, "watches"));
    let chain = mainnet_chain();
    let raw = historical_bytes();
    let header = raw[..80].try_into().unwrap();
    let block = Block::parse(&raw, &header, crate::block::Limits::default()).unwrap();
    let cp = ChainPoint {
        height: 970892,
        hash: chain.selected_tip().hash,
    };
    let mut cases = 0;
    for scenario in array(field(&fixture, "scenarios")) {
        assert!(array(field(scenario, "before")).is_empty());
        let watches: Vec<_> = array(field(scenario, "watch_ids"))
            .iter()
            .map(|id| watch(all_watches.iter().find(|w| field(w, "id") == id).unwrap()))
            .collect();
        let mut state = ScanState::new(Profile::Mainnet);
        state.apply(&chain, &block, &watches).unwrap();
        let mut expected: Vec<_> = array(field(scenario, "after"))
            .iter()
            .map(|r| utxo(r, all_watches))
            .collect();
        expected.sort_by_key(|r| r.outpoint);
        assert_eq!(
            state.utxos,
            expected,
            "{} owned outputs",
            text(field(scenario, "id"))
        );
        let mut history: Vec<_> = array(field(scenario, "history_facts"))
            .iter()
            .map(|r| TransactionRecord {
                txid: fixed(text(field(r, "txid_wire"))),
                chain_point: cp,
                incoming_sat: integer(field(field(r, "received"), "native_total_sat")),
                outgoing_sat: integer(field(field(r, "spent"), "native_total_sat")),
                fee_sat: if field(r, "native_fee_sat") == &Value::Null {
                    None
                } else {
                    Some(integer(field(r, "native_fee_sat")))
                },
            })
            .collect();
        history.sort_by_key(|r| r.txid);
        assert_eq!(
            state.transaction_history,
            history,
            "{} gross history",
            text(field(scenario, "id"))
        );
        assert_eq!(state.scan_tip, Some(cp));
        assert!(state.complete());
        assert_eq!(state.undo.len(), 1);
        assert_eq!(state.undo[0].block, cp);
        assert!(
            state.undo[0].spent_utxos.is_empty(),
            "same-block spent outputs are never preblock undo rows"
        );
        state.validate_structural(Profile::Mainnet).unwrap();
        let unchanged = state.clone();
        state.apply(&chain, &block, &watches).unwrap();
        assert_eq!(
            state, unchanged,
            "retained replay cannot duplicate credits/history"
        );
        cases += 1;
    }
    assert_eq!(cases, 3);
}

#[test]
fn applied_block_reports_both_branches_and_includes_same_block_spends_once() {
    let chain = mainnet_chain();
    let raw = historical_bytes();
    let block = Block::parse(&raw, raw[..80].try_into().unwrap(), Default::default()).unwrap();
    for (spent, unspent, expected) in [
        (DerivationChain::Receive, DerivationChain::Change, (1, 71)),
        (DerivationChain::Change, DerivationChain::Receive, (71, 1)),
    ] {
        let watches = [
            Watch {
                chain: spent,
                child_index: 1,
                script: fixed("76a9144f0051452278eb5622c6b0172b369b03a145c81788ac"),
            },
            Watch {
                chain: unspent,
                child_index: 71,
                script: fixed("76a9145c06fd04e637a6b0cd77da184ffb795bd243c50688ac"),
            },
        ];
        let mut state = ScanState::new(Profile::Mainnet);
        let applied = state.apply(&chain, &block, &watches).unwrap();
        assert_eq!(applied.address_use.receive, Some(expected.0));
        assert_eq!(applied.address_use.change, Some(expected.1));
        assert!(applied.detached.is_empty());
        assert_eq!(state.utxos.len(), 1);
        assert_eq!(state.utxos[0].chain, unspent);
        assert!(state.undo[0].spent_utxos.is_empty());

        let replayed = state.apply(&chain, &block, &watches).unwrap();
        assert_eq!(replayed.address_use, AddressUse::default());
        assert!(replayed.detached.is_empty());
    }
}

fn synthetic() -> Value {
    json::parse(
        include_bytes!("../../tests/fixtures/scanner-synthetic-effects-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap()
}
fn point(v: &Value) -> ChainPoint {
    ChainPoint {
        height: integer(field(v, "height")) as u32,
        hash: fixed(text(field(v, "hash_wire"))),
    }
}
fn synthetic_watches(v: &Value) -> Vec<Watch> {
    array(field(v, "watches")).iter().map(watch).collect()
}
fn checkpoint_state(watches: &[Watch]) -> ScanState {
    let raw = historical_bytes();
    let block = Block::parse(
        &raw,
        &raw[..80].try_into().unwrap(),
        crate::block::Limits::default(),
    )
    .unwrap();
    let mut state = ScanState::new(Profile::Mainnet);
    state.apply(&mainnet_chain(), &block, watches).unwrap();
    assert!(state.utxos.is_empty());
    assert!(state.transaction_history.is_empty());
    state
}
fn parse_step(v: &Value) -> Vec<u8> {
    let raw = bytes(text(field(v, "body_hex")));
    assert_eq!(raw.len() as u64, integer(field(v, "body_bytes")));
    assert_eq!(sha256(&raw), fixed(text(field(v, "body_sha256"))));
    assert_eq!(raw[..80], bytes(text(field(v, "header_hex"))));
    raw
}
fn apply_step(state: &mut ScanState, v: &Value, watches: &[Watch]) {
    let raw = parse_step(v);
    let block = Block::parse(
        &raw,
        &fixed(text(field(v, "header_hex"))),
        crate::block::Limits::default(),
    )
    .unwrap();
    assert_eq!(block.hash(), point(v).hash);
    state.apply_validated(point(v), &block, watches).unwrap();
}
fn assert_totals(state: &ScanState, v: &Value) {
    assert_eq!(
        state.totals().unwrap(),
        Totals {
            confirmed_sat: integer(field(v, "confirmed_sat")),
            immature_sat: integer(field(v, "immature_sat")),
            eligible_plain_sat: integer(field(v, "eligible_plain_sat")),
            unsupported_token_sat: integer(field(v, "unsupported_token_sat")),
            unsupported_token_output_count: integer(field(v, "unsupported_token_output_count"))
                as u32
        }
    );
}
fn assert_step(state: &ScanState, v: &Value, watches: &[Value]) {
    let coins: Vec<_> = array(field(v, "after"))
        .iter()
        .map(|r| utxo(r, watches))
        .collect();
    assert_eq!(state.utxos, coins);
    let history: Vec<_> = array(field(v, "history"))
        .iter()
        .map(|r| TransactionRecord {
            txid: fixed(text(field(r, "txid_wire"))),
            chain_point: point_from_record(r),
            incoming_sat: integer(field(r, "incoming_sat")),
            outgoing_sat: integer(field(r, "outgoing_sat")),
            fee_sat: if field(r, "fee_sat") == &Value::Null {
                None
            } else {
                Some(integer(field(r, "fee_sat")))
            },
        })
        .collect();
    assert_eq!(state.transaction_history, history);
    let last = state.undo.last().unwrap();
    assert_eq!(last.block, point(v));
    assert_eq!(
        last.created_outpoints,
        array(field(v, "undo_created"))
            .iter()
            .map(outpoint)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        last.spent_utxos,
        array(field(v, "undo_spent"))
            .iter()
            .map(|r| utxo(r, watches))
            .collect::<Vec<_>>()
    );
    assert_eq!(state.scan_tip, Some(point(v)));
    assert!(state.complete());
    assert_totals(state, field(v, "totals"));
    state.validate_structural(Profile::Mainnet).unwrap();
}

#[test]
fn synthetic_descendants_prove_prior_spends_mixed_fees_zero_history_exact_undo_and_reapply() {
    let fixture = synthetic();
    let watches = synthetic_watches(&fixture);
    let steps = array(field(&fixture, "normal_steps"));
    let mut state = checkpoint_state(&watches);
    let mut path = vec![point(field(&fixture, "checkpoint"))];
    let mut first = None;
    for (index, step) in steps.iter().enumerate() {
        path.push(point(step));
        state.reconcile_validated(&path).unwrap();
        assert!(!state.complete());
        assert_eq!(state.totals(), Err(Error::InvalidState));
        apply_step(&mut state, step, &watches);
        assert_step(&state, step, array(field(&fixture, "watches")));
        if index == 0 {
            first = Some(state.clone());
        }
    }
    let original = state.clone();
    let alt = field(&fixture, "alternate_second");
    state
        .reconcile_validated(&[path[0], path[1], point(alt)])
        .unwrap();
    let mut expected = first.unwrap();
    expected.selected_tip = point(alt);
    assert_eq!(
        state, expected,
        "detach restores only prior coins and removes each detached point's history/undo"
    );
    apply_step(&mut state, alt, &watches);
    assert_step(&state, alt, array(field(&fixture, "watches")));
    state.reconcile_validated(&path).unwrap();
    for step in &steps[1..] {
        apply_step(&mut state, step, &watches);
    }
    assert_eq!(
        state, original,
        "alternate branch undo then original reapply is exact"
    );
    let replay = state.clone();
    apply_step(&mut state, steps.last().unwrap(), &watches);
    assert_eq!(state, replay);
    let selected = state.selected_tip;
    state.reset();
    assert_eq!(state.selected_tip, selected);
    assert!(!state.complete());
    assert_eq!(state.scan_tip, None);
    assert!(
        state.utxos.is_empty() && state.transaction_history.is_empty() && state.undo.is_empty()
    );
    state.validate_structural(Profile::Mainnet).unwrap();
}

#[test]
fn max_money_recycling_is_per_transaction_bounded_without_capping_block_gross_flow() {
    let fixture = synthetic();
    let watches = synthetic_watches(&fixture);
    let steps = array(field(&fixture, "recycling_steps"));
    let mut state = checkpoint_state(&watches);
    let mut path = vec![point(field(&fixture, "checkpoint"))];
    let mut before = None;
    for (index, step) in steps.iter().enumerate() {
        path.push(point(step));
        state.reconcile_validated(&path).unwrap();
        apply_step(&mut state, step, &watches);
        assert_step(&state, step, array(field(&fixture, "watches")));
        if index == 0 {
            before = Some(state.clone());
        }
    }
    let rows: Vec<_> = state
        .transaction_history
        .iter()
        .filter(|r| r.chain_point == point(&steps[1]))
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.iter()
            .map(|r| u128::from(r.incoming_sat))
            .sum::<u128>(),
        4_200_000_000_000_000
    );
    assert_eq!(
        rows.iter()
            .map(|r| u128::from(r.outgoing_sat))
            .sum::<u128>(),
        4_200_000_000_000_000
    );
    assert!(rows.iter().all(|r| r.fee_sat == Some(0)));
    let after = state.clone();
    state.reconcile_validated(&path[..2]).unwrap();
    assert_eq!(state, before.unwrap());
    state.reconcile_validated(&path).unwrap();
    apply_step(&mut state, &steps[1], &watches);
    assert_eq!(state, after);
}

#[test]
fn synthetic_coinbase_is_immature_at99_and_next_block_eligible_at100_confirmations() {
    let fixture = synthetic();
    let watches = synthetic_watches(&fixture);
    let steps = array(field(&fixture, "maturity_steps"));
    let mut state = checkpoint_state(&watches);
    let mut path = vec![point(field(&fixture, "checkpoint"))];
    for (index, step) in steps.iter().enumerate() {
        path.push(point(step));
        state.reconcile_validated(&path).unwrap();
        apply_step(&mut state, step, &watches);
        state.validate_structural(Profile::Mainnet).unwrap();
        let totals = state.totals().unwrap();
        assert_eq!(totals.confirmed_sat, 5000);
        assert_eq!(
            totals.immature_sat,
            integer(field(step, "expected_immature_sat"))
        );
        assert_eq!(
            totals.eligible_plain_sat,
            integer(field(step, "expected_eligible_plain_sat"))
        );
        assert_eq!(totals.unsupported_token_sat, 0);
        assert_eq!(totals.unsupported_token_output_count, 0);
        assert_eq!(
            integer(field(step, "expected_confirmations")),
            index as u64 + 1
        );
        assert_eq!(state.utxos.len(), 1);
        assert!(state.utxos[0].coinbase);
        assert_eq!(state.transaction_history.len(), 1);
        assert_eq!(state.transaction_history[0].fee_sat, None);
    }
    assert_eq!(steps.len(), 100);
    assert_eq!(state.undo.len(), 101);
}

#[test]
fn straddling_chipnet_coinbase_balance_uses_the_next_block_schedule() {
    // CHIP maturity is 60,000 ticks. This coin has 99 old intervals
    // (59,400 ticks), then needs ten 60-tick intervals instead of one.
    let profile = Profile::Chipnet;
    let mut state = ScanState::new(profile);
    let outpoint = Outpoint {
        txid: [1; 32],
        index: 0,
    };
    let creation_height = 325_628;
    let activation = 325_727;
    for height in profile.checkpoint_height()..=325_736 {
        let point = if height == profile.checkpoint_height() {
            birthday(profile)
        } else {
            let mut hash = [2; 32];
            hash[..4].copy_from_slice(&height.to_le_bytes());
            ChainPoint { height, hash }
        };
        let created_outpoints = if height == creation_height {
            state.utxos.push(Utxo {
                outpoint,
                amount_sat: 5_000,
                asset_kind: AssetKind::PlainBch,
                script: vec![0x51],
                chain: DerivationChain::Receive,
                child_index: 0,
                creation_point: point,
                coinbase: true,
            });
            state.transaction_history.push(TransactionRecord {
                txid: outpoint.txid,
                chain_point: point,
                incoming_sat: 5_000,
                outgoing_sat: 0,
                fee_sat: None,
            });
            vec![outpoint]
        } else {
            Vec::new()
        };
        state.undo.push(Undo {
            block: point,
            created_outpoints,
            spent_utxos: Vec::new(),
            operation_observations: Vec::new(),
        });
        state.selected_tip = point;
        state.scan_tip = Some(point);
        let expected = match height {
            325_726 => (5_000, 0), // Last legacy candidate is 59,400 ticks old.
            325_727 => {
                assert_eq!(state.totals().unwrap().eligible_plain_sat, 5_000);
                state.chipnet_activation_height = Some(activation);
                (5_000, 0) // Same depth with the faster next candidate is 59,460.
            }
            325_735 => (5_000, 0), // 59,940 ticks.
            325_736 => (0, 5_000), // 60,000 ticks.
            _ => continue,
        };
        state.validate_structural(profile).unwrap();
        let totals = state.totals().unwrap();
        assert_eq!(totals.confirmed_sat, 5_000);
        assert_eq!((totals.immature_sat, totals.eligible_plain_sat), expected);
    }
}

#[test]
fn retained_chipnet_marker_cannot_override_the_authenticated_header_graph() {
    let profile = Profile::Chipnet;
    let context = include_str!("../../tests/fixtures/chipnet-325617-325627.headers.hex")
        .split_ascii_whitespace()
        .map(fixed)
        .collect::<Vec<_>>();
    let extension = include_str!("../../tests/fixtures/chipnet-325628-325635.headers.hex")
        .split_ascii_whitespace()
        .map(fixed)
        .collect::<Vec<_>>();
    let mut chain = Chain::new(profile, &context).unwrap();
    chain.replay_batch(&extension).unwrap();
    let mut state = ScanState::new(profile);
    state.reconcile(&chain).unwrap();
    assert!(state.matches_selected_chain(&chain));

    state.chipnet_activation_height = Some(profile.checkpoint_height() + 1);
    state.validate_structural(profile).unwrap();
    assert!(!state.matches_selected_chain(&chain));
    let before = state.clone();
    assert_eq!(state.reconcile(&chain), Err(Error::ChainMismatch));
    assert_eq!(state, before);
}

#[test]
fn canonical_models_refuse_missing_undo_inconsistent_values_gaps_wrong_header_and_null_sentinel() {
    let fixture = synthetic();
    let watches = synthetic_watches(&fixture);
    let steps = array(field(&fixture, "normal_steps"));
    let cp = point(field(&fixture, "checkpoint"));
    let mut state = checkpoint_state(&watches);
    let path = [cp, point(&steps[0]), point(&steps[1])];
    state.reconcile_validated(&path).unwrap();
    let raw = parse_step(&steps[1]);
    let block = Block::parse(
        &raw,
        &fixed(text(field(&steps[1], "header_hex"))),
        crate::block::Limits::default(),
    )
    .unwrap();
    assert_eq!(
        state.apply_validated(point(&steps[1]), &block, &watches),
        Err(Error::OutOfOrder)
    );
    apply_step(&mut state, &steps[0], &watches);
    let mut wrong = point(&steps[1]);
    wrong.hash[0] ^= 1;
    assert_eq!(
        state.apply_validated(wrong, &block, &watches),
        Err(Error::ChainMismatch)
    );
    let mut missing = state.clone();
    missing.undo.pop();
    assert_eq!(
        missing.validate_structural(Profile::Mainnet),
        Err(Error::MissingUndo)
    );
    assert_eq!(missing.reconcile_validated(&path), Err(Error::MissingUndo));
    let mut inconsistent = state.clone();
    inconsistent.transaction_history[0].incoming_sat += 1;
    assert_eq!(
        inconsistent.validate_structural(Profile::Mainnet),
        Err(Error::InvalidValue)
    );
    let mut duplicate = state.clone();
    duplicate.utxos.insert(0, duplicate.utxos[0].clone());
    assert_eq!(
        duplicate.validate_structural(Profile::Mainnet),
        Err(Error::InvalidState)
    );
    assert_eq!(
        state.reconcile(&mainnet_chain()),
        Err(Error::MissingHeader),
        "synthetic steps never obtain concrete Chain evidence"
    );
    let mut one = checkpoint_state(&watches);
    let step = &array(field(&fixture, "maturity_steps"))[0];
    one.reconcile_validated(&[cp, point(step)]).unwrap();
    apply_step(&mut one, step, &watches);
    assert_eq!(one.utxos.len(), 1);
    one.utxos[0].outpoint.txid = [0; 32];
    one.utxos[0].outpoint.index = 0;
    one.transaction_history[0].txid = [0; 32];
    one.undo.last_mut().unwrap().created_outpoints[0] = one.utxos[0].outpoint;
    one.validate_structural(Profile::Mainnet).unwrap(); // Metadata proof: zero raw txid alone is not null.
    one.utxos[0].outpoint.index = u32::MAX;
    one.undo.last_mut().unwrap().created_outpoints[0] = one.utxos[0].outpoint;
    assert_eq!(
        one.validate_structural(Profile::Mainnet),
        Err(Error::InvalidState)
    );
}

fn compact(n: usize, out: &mut Vec<u8>) {
    if n < 253 {
        out.push(n as u8)
    } else if n <= 65535 {
        out.push(253);
        out.extend_from_slice(&(n as u16).to_le_bytes())
    } else {
        out.push(254);
        out.extend_from_slice(&(n as u32).to_le_bytes())
    }
}
fn resource_body(v: &Value) -> Vec<u8> {
    let recipe = field(v, "recipe");
    let counts = array(field(recipe, "outputs_per_tx"));
    let tags = array(field(recipe, "external_tags"));
    let script = bytes(text(field(recipe, "script_hex")));
    let amount = integer(field(recipe, "amount_sat"));
    let height = integer(field(v, "height")) as u32;
    let mut coinbase = 1_i32.to_le_bytes().to_vec();
    coinbase.push(1);
    coinbase.extend_from_slice(&[0; 32]);
    coinbase.extend_from_slice(&u32::MAX.to_le_bytes());
    coinbase.extend_from_slice(&[4, 3]);
    coinbase.extend_from_slice(&height.to_le_bytes()[..3]);
    coinbase.extend_from_slice(&u32::MAX.to_le_bytes());
    coinbase.push(1);
    coinbase.extend_from_slice(&0_u64.to_le_bytes());
    coinbase.extend_from_slice(&[1, 0x6a]);
    coinbase.extend_from_slice(&0_u32.to_le_bytes());
    let mut txs: Vec<_> = counts
        .iter()
        .zip(tags)
        .map(|(count, tag)| {
            let mut tx = 2_i32.to_le_bytes().to_vec();
            tx.push(1);
            tx.extend_from_slice(&[integer(tag) as u8; 32]);
            tx.extend_from_slice(&0_u32.to_le_bytes());
            tx.push(0);
            tx.extend_from_slice(&u32::MAX.to_le_bytes());
            compact(integer(count) as usize, &mut tx);
            for _ in 0..integer(count) {
                tx.extend_from_slice(&amount.to_le_bytes());
                compact(script.len(), &mut tx);
                tx.extend_from_slice(&script);
            }
            tx.extend_from_slice(&0_u32.to_le_bytes());
            let mut numeric = crate::hash::sha256d(&tx);
            numeric.reverse();
            (numeric, tx)
        })
        .collect();
    txs.sort_by_key(|(id, _)| *id);
    let mut body = bytes(text(field(v, "header_hex")));
    compact(txs.len() + 1, &mut body);
    body.extend_from_slice(&coinbase);
    for (_, tx) in txs {
        body.extend_from_slice(&tx);
    }
    assert_eq!(body.len() as u64, integer(field(v, "body_bytes")));
    assert_eq!(sha256(&body), fixed(text(field(v, "body_sha256"))));
    body
}

#[test]
fn scanner_bounds_accept_exact_retained_budget_and_refuse_empty_progress_or_excess_transient_records()
 {
    let fixture = synthetic();
    let watches = synthetic_watches(&fixture);
    let cp = point(field(&fixture, "checkpoint"));
    let resources = array(field(&fixture, "resources"));
    let fund = &resources[0];
    let follow = field(fund, "follow_empty");
    let mut state = checkpoint_state(&watches);
    state.reconcile_validated(&[cp, point(fund)]).unwrap();
    let raw = resource_body(fund);
    let block = Block::parse(
        &raw,
        &fixed(text(field(fund, "header_hex"))),
        crate::block::Limits::default(),
    )
    .unwrap();
    state
        .apply_validated(point(fund), &block, &watches)
        .unwrap();
    assert_eq!(state.record_count().unwrap(), 65_536);
    assert_eq!(state.utxos.len(), 32_766);
    assert_eq!(state.totals().unwrap().confirmed_sat, 32_766);
    state.validate_structural(Profile::Mainnet).unwrap();
    state
        .reconcile_validated(&[cp, point(fund), point(follow)])
        .unwrap();
    let raw = parse_step(follow);
    let block = Block::parse(
        &raw,
        &fixed(text(field(follow, "header_hex"))),
        crate::block::Limits::default(),
    )
    .unwrap();
    assert_eq!(
        state.apply_validated(point(follow), &block, &watches),
        Err(Error::ResourceUnavailable)
    );
    let many = &resources[1];
    let raw = resource_body(many);
    let records = integer(field(many, "records")) as usize;
    assert_eq!(records, 262_145);
    let block = Block::parse(
        &raw,
        &fixed(text(field(many, "header_hex"))),
        crate::block::Limits {
            max_records: records,
            ..crate::block::Limits::default()
        },
    )
    .unwrap();
    let mut state = checkpoint_state(&watches);
    state.reconcile_validated(&[cp, point(many)]).unwrap();
    assert_eq!(
        state.apply_validated(point(many), &block, &watches),
        Err(Error::ResourceUnavailable)
    );
}

#[test]
fn watch_budget_duplicate_scripts_and_profile_boundaries_are_refused_without_pruning() {
    let raw = historical_bytes();
    let block = Block::parse(
        &raw,
        &raw[..80].try_into().unwrap(),
        crate::block::Limits::default(),
    )
    .unwrap();
    let chain = mainnet_chain();
    let mut watches = Vec::new();
    for ordinal in 0..2 * RECOVERY_BRANCH_LIMIT {
        let mut script = [0; 25];
        script[..3].copy_from_slice(&[0x76, 0xa9, 0x14]);
        script[3..7].copy_from_slice(&ordinal.to_le_bytes());
        script[23..].copy_from_slice(&[0x88, 0xac]);
        watches.push(Watch {
            chain: if ordinal < RECOVERY_BRANCH_LIMIT {
                DerivationChain::Receive
            } else {
                DerivationChain::Change
            },
            child_index: ordinal % RECOVERY_BRANCH_LIMIT,
            script,
        });
    }
    let mut exact = ScanState::new(Profile::Mainnet);
    exact
        .apply(&chain, &block, &watches[..MAX_WATCHES])
        .unwrap();
    assert!(exact.utxos.is_empty() && exact.transaction_history.is_empty());
    assert_eq!(
        ScanState::new(Profile::Mainnet).apply(&chain, &block, &watches[..=MAX_WATCHES]),
        Err(Error::ResourceUnavailable)
    );
    assert_eq!(
        ScanState::new(Profile::Mainnet).apply(
            &chain,
            &block,
            &[watches[0].clone(), watches[0].clone()]
        ),
        Err(Error::InvalidState)
    );
    watches.last_mut().unwrap().script =
        fixed("76a9145c06fd04e637a6b0cd77da184ffb795bd243c50688ac");
    watches.sort_unstable_by_key(|watch| watch.script);
    let mut recovered = ScanState::new(Profile::Mainnet);
    recovered.apply_recovery(&chain, &block, &watches).unwrap();
    let [coin] = recovered.utxos.as_slice() else {
        panic!("recovery matches the known checkpoint output");
    };
    assert_eq!(coin.chain, DerivationChain::Change);
    assert_eq!(coin.child_index, RECOVERY_BRANCH_LIMIT - 1);
    watches.push(Watch {
        chain: DerivationChain::Change,
        child_index: RECOVERY_BRANCH_LIMIT,
        script: [0xff; 25],
    });
    assert_eq!(
        ScanState::new(Profile::Mainnet).apply_recovery(&chain, &block, &watches),
        Err(Error::ResourceUnavailable)
    );

    let mut wrong_profile = ScanState::new(Profile::Chipnet);
    assert_eq!(
        wrong_profile.validate_structural(Profile::Mainnet),
        Err(Error::ProfileMismatch)
    );
    assert!(wrong_profile.reconcile(&chain).is_err());
}

#[test]
fn incoming_receipts_outlive_intrablock_spends_and_reconfirm_under_same_outpoints() {
    let fixture = synthetic();
    let watches = synthetic_watches(&fixture);
    let steps = array(field(&fixture, "normal_steps"));
    let first_raw = parse_step(&steps[0]);
    let first = Block::parse(
        &first_raw,
        first_raw[..80].try_into().unwrap(),
        Default::default(),
    )
    .unwrap();
    let later_raw = parse_step(&steps[2]);
    let later = Block::parse(
        &later_raw,
        later_raw[..80].try_into().unwrap(),
        Default::default(),
    )
    .unwrap();
    let deposit = &first.transactions()[1];
    let self_transfer = &later.transactions()[1];
    let mut state = checkpoint_state(&watches);
    let checkpoint = state.selected_tip;
    assert!(state.enable_receipts());
    let mut premature = state.clone();
    assert!(premature.observe_receipts(self_transfer, &watches).unwrap());
    assert!(state.observe_receipts(deposit, &watches).unwrap());
    let observed = state.clone();
    assert!(!state.observe_receipts(deposit, &watches).unwrap());
    assert!(!state.observe_receipts(self_transfer, &watches).unwrap());
    assert_eq!(state, observed);
    assert_eq!(state.totals().unwrap().confirmed_sat, 0);

    // Combine the creation and self-transfer in one body. The transfer
    // spends the second incoming output before it can enter the UTXO set.
    let mut others = [deposit, self_transfer];
    others.sort_by(|a, b| a.txid().iter().rev().cmp(b.txid().iter().rev()));
    let transactions = [&first.transactions()[0], others[0], others[1]];
    let mut header = *first.header();
    let merkle = |left: [u8; 32], right: [u8; 32]| crate::hash::sha256d(&[left, right].concat());
    let [a, b, c] = transactions.map(ParsedTransaction::txid);
    header[36..68].copy_from_slice(&merkle(merkle(a, b), merkle(c, c)));
    let mut raw = header.to_vec();
    raw.push(3);
    for tx in transactions {
        raw.extend_from_slice(tx.raw_bytes());
    }
    let block = Block::parse(&raw, &header, Default::default()).unwrap();
    let confirmed = ChainPoint {
        height: checkpoint.height + 1,
        hash: block.hash(),
    };
    state.reconcile_validated(&[checkpoint, confirmed]).unwrap();
    state.apply_validated(confirmed, &block, &watches).unwrap();
    state.validate_structural(Profile::Mainnet).unwrap();

    let rows: Vec<_> = state
        .receipts
        .as_ref()
        .unwrap()
        .rows
        .values()
        .copied()
        .collect();
    assert_eq!(
        rows.iter()
            .map(|row| (row.outpoint.index, row.amount_sat, row.asset_kind))
            .collect::<Vec<_>>(),
        [
            (0, 5_000_000, AssetKind::PlainBch),
            (1, 2_000_000, AssetKind::PlainBch),
            (2, 800, AssetKind::TokenBearing),
        ]
    );
    assert!(rows.iter().all(|row| row.outpoint.txid == deposit.txid()
        && row.chain == DerivationChain::Change
        && row.evidence == ReceiptEvidence::Confirmed(confirmed)));
    assert!(
        !state
            .utxos
            .iter()
            .any(|coin| coin.outpoint == rows[1].outpoint)
    );
    let confirmed_position = state.receipts.as_ref().unwrap().position;
    assert_eq!(
        state.receipts.as_ref().unwrap().floor,
        observed.receipts.as_ref().unwrap().position
    );
    state.apply_validated(confirmed, &block, &watches).unwrap();
    assert_eq!(
        state.receipts.as_ref().unwrap().position,
        confirmed_position
    );

    state.reconcile_validated(&[checkpoint]).unwrap();
    assert!(state.receipts.as_ref().unwrap().rows.values().all(|row| {
        row.evidence == ReceiptEvidence::ConfirmationRemoved && row.revision > confirmed_position
    }));
    assert!(state.utxos.is_empty());
    state.reconcile_validated(&[checkpoint, confirmed]).unwrap();
    state.apply_validated(confirmed, &block, &watches).unwrap();
    let book = state.receipts.as_ref().unwrap();
    assert_eq!(book.rows.len(), rows.len());
    for previous in rows {
        let current = book.rows.get(&previous.outpoint).unwrap();
        assert!(current.revision > previous.revision);
        assert_eq!(current.amount_sat, previous.amount_sat);
        assert_eq!(current.evidence, ReceiptEvidence::Confirmed(confirmed));
    }

    // A transfer observed before its owned input was known retains its
    // verified ownership classification even if that block is detached.
    premature
        .reconcile_validated(&[checkpoint, confirmed])
        .unwrap();
    premature
        .apply_validated(confirmed, &block, &watches)
        .unwrap();
    let misobserved = Outpoint {
        txid: self_transfer.txid(),
        index: 0,
    };
    let reclassified = premature.receipts.as_ref().unwrap().rows[&misobserved];
    assert_eq!(
        reclassified.evidence,
        ReceiptEvidence::WalletTransfer { point: confirmed }
    );
    premature.reconcile_validated(&[checkpoint]).unwrap();
    assert_eq!(
        premature.receipts.as_ref().unwrap().rows[&misobserved],
        reclassified
    );
    assert!(!premature.observe_receipts(self_transfer, &watches).unwrap());
    premature.validate_structural(Profile::Mainnet).unwrap();
}

#[test]
fn verified_competing_block_conflicts_an_observation_until_chain_undo() {
    let fixture = synthetic();
    let watches = synthetic_watches(&fixture);
    let step = &array(field(&fixture, "normal_steps"))[0];
    let raw = parse_step(step);
    let block = Block::parse(&raw, raw[..80].try_into().unwrap(), Default::default()).unwrap();
    let confirmed_tx = &block.transactions()[1];
    let mut candidate = confirmed_tx.raw_bytes().to_vec();
    candidate[0] = if candidate[0] == 1 { 2 } else { 1 };
    let candidate = ParsedTransaction::parse(&candidate, 128).unwrap();
    assert_ne!(candidate.txid(), confirmed_tx.txid());

    let mut state = checkpoint_state(&watches);
    let checkpoint = state.selected_tip;
    state.enable_receipts();
    assert!(state.observe_receipts(&candidate, &watches).unwrap());
    state.receipts.as_mut().unwrap().note_gap().unwrap();
    let outpoint = Outpoint {
        txid: candidate.txid(),
        index: 0,
    };
    assert_eq!(
        state.receipts.as_ref().unwrap().rows[&outpoint].evidence,
        ReceiptEvidence::Unconfirmed
    );
    let confirmed = point(step);
    state.reconcile_validated(&[checkpoint, confirmed]).unwrap();
    state.apply_validated(confirmed, &block, &watches).unwrap();
    assert_eq!(
        state.receipts.as_ref().unwrap().rows[&outpoint].evidence,
        ReceiptEvidence::Conflicted {
            point: confirmed,
            transaction_id: confirmed_tx.txid(),
            confirmation_removed: false
        }
    );
    state.reconcile_validated(&[checkpoint]).unwrap();
    assert_eq!(
        state.receipts.as_ref().unwrap().rows[&outpoint].evidence,
        ReceiptEvidence::Unconfirmed
    );
    let block_first = Outpoint {
        txid: confirmed_tx.txid(),
        index: 0,
    };
    assert_eq!(
        state.receipts.as_ref().unwrap().rows[&block_first].evidence,
        ReceiptEvidence::ConfirmationRemoved
    );

    let coinbase = &block.transactions()[0];
    let mut header = *block.header();
    header[36..68].copy_from_slice(&crate::hash::sha256d(
        &[coinbase.txid(), candidate.txid()].concat(),
    ));
    let mut body = header.to_vec();
    body.push(2);
    body.extend_from_slice(coinbase.raw_bytes());
    body.extend_from_slice(candidate.raw_bytes());
    let alternate = Block::parse(&body, &header, Default::default()).unwrap();
    let alternate_point = ChainPoint {
        height: confirmed.height,
        hash: alternate.hash(),
    };
    state
        .reconcile_validated(&[checkpoint, alternate_point])
        .unwrap();
    state
        .apply_validated(alternate_point, &alternate, &watches)
        .unwrap();
    assert_eq!(
        state.receipts.as_ref().unwrap().rows[&block_first].evidence,
        ReceiptEvidence::Conflicted {
            point: alternate_point,
            transaction_id: candidate.txid(),
            confirmation_removed: true
        }
    );
    state.reconcile_validated(&[checkpoint]).unwrap();
    assert_eq!(
        state.receipts.as_ref().unwrap().rows[&block_first].evidence,
        ReceiptEvidence::ConfirmationRemoved
    );
    state.validate_structural(Profile::Mainnet).unwrap();
}

#[test]
fn legacy_history_keeps_existing_accounting_until_replay_and_rebuilds_exact_outputs() {
    let fixture = synthetic();
    let watches = synthetic_watches(&fixture);
    let steps = array(field(&fixture, "normal_steps"));
    let mut legacy = checkpoint_state(&watches);
    let checkpoint = legacy.selected_tip;
    let path = [checkpoint, point(&steps[0]), point(&steps[1])];
    legacy.reconcile_validated(&path).unwrap();
    for step in &steps[..2] {
        apply_step(&mut legacy, step, &watches);
    }
    assert!(legacy.receipts.is_none());

    let mut migrated = legacy.clone();
    assert!(migrated.enable_receipts());
    assert!(migrated.same_accounting(&legacy));
    assert!(migrated.receipts.as_ref().unwrap().rebuilding);
    migrated.validate_structural(Profile::Mainnet).unwrap();
    migrated.reset();
    let mut replay = checkpoint_state(&watches);
    replay.enable_receipts();
    let raw = historical_bytes();
    let block = Block::parse(&raw, raw[..80].try_into().unwrap(), Default::default()).unwrap();
    migrated
        .apply_validated(checkpoint, &block, &watches)
        .unwrap();
    replay.reconcile_validated(&path).unwrap();
    for step in &steps[..2] {
        apply_step(&mut migrated, step, &watches);
        apply_step(&mut replay, step, &watches);
    }
    assert!(migrated.same_accounting(&legacy));
    assert_eq!(migrated, replay);
    let book = migrated.receipts.as_ref().unwrap();
    assert!(!book.rebuilding);
    assert_eq!(
        book.rows.len(),
        3,
        "replay retains the already spent output"
    );
}
