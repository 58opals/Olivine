//! Frozen complete-body and limit expectations for immutable discovery.
use super::*;
use crate::{
    hash::{sha256, sha256d},
    json::{self, Value},
    local_protocol::conformance::{array, field, text_field},
    wallet::payments::conformance::bytes,
    wallet_state::unhex,
};

pub(super) fn reference() -> Value {
    let raw = include_bytes!("../../../tests/fixtures/recovery-discovery-block-v1.json");
    assert_eq!(
        sha256(raw),
        unhex::<32>("27a5246e233b7a0bd0fcad1f64cb2d5f726d901b688103ec2df311fd48affc84").unwrap()
    );
    json::parse(raw, json::Limits::WIRE).unwrap()
}

pub(super) fn number(value: &Value) -> u64 {
    let Value::Number(value) = value else {
        panic!("expected frozen numeric operand");
    };
    value.parse().unwrap()
}

pub(super) fn uint(value: &Value, key: &str) -> u64 {
    number(field(value, key))
}

pub(super) fn children(row: &Value) -> Range<u32> {
    u32::try_from(uint(row, "start")).unwrap()..u32::try_from(uint(row, "end")).unwrap()
}

pub(super) fn profile(row: &Value) -> Profile {
    match text_field(row, "profile") {
        "mainnet" => Profile::Mainnet,
        "chipnet" => Profile::Chipnet,
        _ => panic!("unknown profile operand"),
    }
}

pub(super) fn branch(row: &Value) -> DerivationChain {
    match text_field(row, "branch") {
        "receive" => DerivationChain::Receive,
        "change" => DerivationChain::Change,
        _ => panic!("unknown branch operand"),
    }
}

pub(super) fn synthetic<'a>(row: &Value, body: &'a [u8]) -> Block<'a> {
    assert_eq!(
        body.len(),
        usize::try_from(uint(row, "block_bytes")).unwrap()
    );
    assert_eq!(
        sha256(body),
        unhex::<32>(text_field(row, "block_sha256")).unwrap()
    );
    let header = unhex::<80>(text_field(row, "header_hex")).unwrap();
    Block::parse(body, &header, Limits::default()).unwrap()
}

pub(super) fn expected_outputs(case: &Value) -> Vec<DiscoveryOutputObservation> {
    array(field(case, "matches"))
        .iter()
        .map(|row| {
            let Value::Bool(coinbase) = field(row, "coinbase") else {
                panic!("expected frozen coinbase flag");
            };
            DiscoveryOutputObservation {
                outpoint: Outpoint {
                    txid: unhex(text_field(row, "txid_raw_hex")).unwrap(),
                    index: u32::try_from(uint(row, "output_index")).unwrap(),
                },
                child_index: u32::try_from(uint(row, "child_index")).unwrap(),
                amount_sat: uint(row, "amount_sat"),
                asset_kind: match text_field(row, "asset_kind") {
                    "plain-bch" => AssetKind::PlainBch,
                    "token-bearing" => AssetKind::TokenBearing,
                    _ => panic!("unknown asset operand"),
                },
                coinbase: *coinbase,
            }
        })
        .collect()
}

#[test]
fn synthetic_discovery_preserves_creation_order_amount_token_and_coinbase() {
    let reference = reference();
    let seed = unhex::<32>(text_field(
        field(&reference, "derivation"),
        "disposable_seed_hex",
    ))
    .unwrap();
    let row = field(&reference, "synthetic_block");
    let body = bytes(text_field(row, "body_hex"));
    let block = synthetic(row, &body);
    let cases = array(field(row, "match_cases"));
    assert_eq!(cases.len(), 8);
    for case in cases {
        let mut watches = Vec::new();
        append_watch_scripts(
            &bip32::Seed::Raw(seed),
            profile(case),
            branch(case),
            children(case),
            &mut watches,
        )
        .unwrap();
        prepare_watches(&mut watches).unwrap();
        let mut matched = 0;
        assert_eq!(
            match_creations(&block, &watches, &mut matched, None).unwrap(),
            expected_outputs(case),
            "{}",
            text_field(case, "id")
        );
    }
}

#[test]
fn recovery_spends_match_exact_prevouts_and_include_same_block_creations() {
    let reference = reference();
    let row = field(&reference, "synthetic_block");
    let body = bytes(text_field(row, "body_hex"));
    let block = synthetic(row, &body);
    let txids = array(field(row, "serialized_txids_raw_hex"));
    let Value::String(parent) = &txids[2] else {
        panic!("expected the frozen same-block parent transaction");
    };
    let txid = unhex(parent).unwrap();
    let first = Outpoint { txid, index: 0 };
    let second = Outpoint { txid, index: 1 };
    let other = Outpoint { txid, index: 99 };
    assert_eq!(
        match_spends(&block, &[first, other], &[], 64).unwrap(),
        [first]
    );
    assert!(match_spends(&block, &[other], &[], 64).unwrap().is_empty());

    // The independent fixture lists both watched creations after their spender
    // in serialized CTOR order.
    let watches: Vec<_> = array(field(row, "match_cases"))
        .iter()
        .flat_map(expected_outputs)
        .collect();
    assert!(watches.iter().any(|row| row.outpoint == first));
    assert!(watches.iter().any(|row| row.outpoint == second));
    assert_eq!(
        match_spends(&block, &[], &watches, 64).unwrap(),
        [first, second]
    );
    assert!(matches!(
        match_spends(&block, &[], &watches, 1),
        Err(Error::UnsupportedData)
    ));
}

#[test]
fn duplicate_watch_script_refuses_without_observations() {
    let reference = reference();
    let ambiguity = field(&reference, "ambiguity");
    let script = unhex(text_field(ambiguity, "shared_locking_script_hex")).unwrap();
    let mut watches = array(field(ambiguity, "child_indices"))
        .iter()
        .map(|child| Watch {
            chain: branch(ambiguity),
            child_index: u32::try_from(number(child)).unwrap(),
            script,
        })
        .collect::<Vec<_>>();
    assert!(matches!(
        prepare_watches(&mut watches),
        Err(Error::Scan(wallet_scan::Error::InvalidState))
    ));
}

#[test]
fn raw_interval_body_and_match_budgets_follow_frozen_boundaries() {
    let reference = reference();
    let intervals = array(field(&reference, "raw_interval_cases"));
    assert_eq!(intervals.len(), 7);
    for row in intervals {
        let interval = children(row);
        let actual = candidate_count(&interval);
        let id = text_field(row, "id");
        match text_field(row, "expected") {
            "admit" => assert_eq!(
                actual.unwrap(),
                usize::try_from(interval.end - interval.start).unwrap(),
                "{id}"
            ),
            "invalid-arguments" => assert!(matches!(actual, Err(Error::InvalidArguments)), "{id}"),
            "resource-unavailable" => {
                assert!(matches!(actual, Err(Error::ResourceUnavailable)), "{id}")
            }
            _ => panic!("unknown interval verdict"),
        }
    }
    let budgets = array(field(&reference, "budget_cases"));
    assert_eq!(budgets.len(), 5);
    for row in budgets {
        let id = text_field(row, "id");
        let actual = if id.starts_with("match-count-") {
            check_match_budget(usize::try_from(uint(row, "matching_outputs")).unwrap())
        } else {
            check_body_budget(
                usize::try_from(uint(row, "block_bytes")).unwrap(),
                usize::try_from(uint(row, "records")).unwrap(),
            )
        };
        match text_field(row, "expected") {
            "admit" => assert!(actual.is_ok(), "{id}"),
            "resource-unavailable" => {
                assert!(matches!(actual, Err(Error::ResourceUnavailable)), "{id}")
            }
            _ => panic!("unknown budget verdict"),
        }
    }
}

fn dense_transaction(marker: Option<u8>, outputs: usize) -> Vec<u8> {
    let mut tx = vec![2, 0, 0, 0, 1]; // version 2, one input
    tx.extend([marker.unwrap_or(0); 32]);
    if marker.is_none() {
        tx.extend([0xff; 4]);
        tx.extend([2, 1, 1]); // coinbase unlocking bytes 0101
    } else {
        tx.extend([0; 5]); // index zero, empty unlocking script
    }
    tx.extend([0xff; 4]);
    assert!(outputs > usize::from(u16::MAX));
    tx.push(0xfe); // canonical CompactSize for the frozen counts
    tx.extend(u32::try_from(outputs).unwrap().to_le_bytes());
    tx.resize(tx.len() + outputs * 9, 0); // each output has zero value and empty script
    tx.extend([0; 4]); // locktime zero
    tx
}

#[test]
fn parsed_wider_block_cannot_bypass_discovery_record_budget() {
    let reference = reference();
    let recipe = field(field(&reference, "wider_parse_recipes"), "records-over-cap");
    let counts = array(field(recipe, "output_counts_by_input"));
    let markers = array(field(recipe, "ordinary_prev_txid_marker_bytes"));
    assert_eq!((counts.len(), markers.len()), (3, 2));
    assert_eq!(text_field(recipe, "locking_script_hex"), "");
    let outputs = |row| usize::try_from(number(row)).unwrap();
    let coinbase = dense_transaction(None, outputs(&counts[0]));
    let mut ordinary = [0, 1].map(|i| {
        let marker = u8::try_from(number(&markers[i])).unwrap();
        dense_transaction(Some(marker), outputs(&counts[i + 1]))
    });
    ordinary.sort_unstable_by_key(|tx| {
        let mut displayed = sha256d(tx);
        displayed.reverse();
        displayed
    });
    let header = unhex::<80>(text_field(recipe, "header_hex")).unwrap();
    let mut body = header.to_vec();
    body.push(3);
    body.extend(coinbase);
    for tx in ordinary {
        body.extend(tx);
    }
    assert_eq!(
        body.len(),
        usize::try_from(uint(recipe, "block_bytes")).unwrap()
    );
    assert_eq!(
        sha256(&body),
        unhex::<32>(text_field(recipe, "block_sha256")).unwrap()
    );
    let block = Block::parse(
        &body,
        &header,
        Limits {
            max_block_bytes: usize::try_from(uint(recipe, "max_parser_block_bytes")).unwrap(),
            max_records: usize::try_from(uint(recipe, "max_parser_records")).unwrap(),
        },
    )
    .unwrap();
    let records = wallet_scan::block_record_count(&block).unwrap();
    assert_eq!(records, usize::try_from(uint(recipe, "records")).unwrap());
    assert!(matches!(
        check_body_budget(block.raw_bytes().len(), records),
        Err(Error::ResourceUnavailable)
    ));
}
