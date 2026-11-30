//! Recovery window evidence at the immutable matcher and budget boundaries.

use super::{
    conformance::{
        branch, children, expected_outputs, number, profile, reference, synthetic, uint,
    },
    *,
};
use crate::{
    hash::{sha256, sha256d},
    json::{self, Value},
    local_protocol::conformance::{array, field, text_field},
    wallet::payments::conformance::bytes,
    wallet_state::unhex,
};

fn window_reference() -> Value {
    let raw = include_bytes!("../../../tests/fixtures/recovery-discovery-window-v1.json");
    assert_eq!(
        sha256(raw),
        unhex::<32>("f2592e7823766c8a2000fc241f4495b740c5dc7fe291b361955291ad30c84a4a").unwrap()
    );
    json::parse(raw, json::Limits::WIRE).unwrap()
}

fn counts(value: &Value) -> Vec<usize> {
    array(value)
        .iter()
        .map(|value| usize::try_from(number(value)).unwrap())
        .collect()
}

#[test]
fn matcher_composes_two_distinct_nonempty_groups_in_input_order() {
    let window = window_reference();
    let scope = field(&window, "scope");
    let composition = field(&window, "synthetic_composition");
    let [first_group, second_group] = array(field(composition, "groups")) else {
        panic!("expected two frozen synthetic groups");
    };
    let reference = reference();
    let first = field(&reference, "synthetic_block");
    let first_case = array(field(first, "match_cases"))
        .iter()
        .find(|case| text_field(case, "id") == text_field(first_group, "b9a_case_id"))
        .unwrap();
    assert_eq!(profile(first_case), profile(scope));
    assert_eq!(branch(first_case), branch(scope));
    assert_eq!(children(first_case), children(scope));
    let first_body = bytes(text_field(first, "body_hex"));
    let second_body = bytes(text_field(second_group, "body_hex"));
    assert_eq!(
        second_body.len(),
        usize::try_from(uint(second_group, "decoded_bytes")).unwrap()
    );
    assert_eq!(
        sha256(&second_body),
        unhex::<32>(text_field(second_group, "decoded_sha256")).unwrap()
    );
    let blocks = [synthetic(first, &first_body), parse_body(&second_body)];
    // Synthetic headers qualify only for this matcher seam. Selected admission
    // and actual heights are covered by the authentic held-wallet cases.
    let points = [(11, first_group), (12, second_group)].map(|(height, row)| ChainPoint {
        height,
        hash: unhex(text_field(row, "block_hash_raw_hex")).unwrap(),
    });
    for (point, block) in points.iter().zip(&blocks) {
        assert_eq!(point.hash, sha256d(block.header()));
    }
    assert_ne!(points[0].hash, points[1].hash);
    let seed = unhex(text_field(
        field(&reference, "derivation"),
        "disposable_seed_hex",
    ))
    .unwrap();
    let (profile, branch, children) = (profile(scope), branch(scope), children(scope));
    let mut watches = Vec::new();
    append_watch_scripts(
        &bip32::Seed::Raw(seed),
        profile,
        branch,
        children.clone(),
        &mut watches,
    )
    .unwrap();
    prepare_watches(&mut watches).unwrap();
    let actual =
        observe_window(profile, branch, &children, &blocks, &points, &watches, None).unwrap();
    assert_eq!(
        actual
            .iter()
            .map(|group| group.outputs.len())
            .collect::<Vec<_>>(),
        counts(field(composition, "group_match_counts"))
    );
    assert_eq!(
        actual,
        [first_case, second_group]
            .into_iter()
            .zip(points)
            .map(|(row, point)| {
                DiscoveryBlockObservation {
                    profile,
                    point,
                    branch,
                    children: children.clone(),
                    outputs: expected_outputs(row),
                }
            })
            .collect::<Vec<_>>()
    );
}

#[test]
fn preflight_uses_aggregate_count_bytes_and_records() {
    let window = window_reference();
    for case in array(field(&window, "aggregate_cases")) {
        let id = text_field(case, "id");
        let contributions = counts(field(case, "contributions"));
        let dimension = text_field(case, "dimension");
        let actual = match dimension {
            "blocks" => check_window_count(contributions.iter().sum()),
            "decoded_bytes" | "records" => {
                let units = |amount| {
                    if dimension == "decoded_bytes" {
                        (amount, 0)
                    } else {
                        (0, amount)
                    }
                };
                contributions
                    .iter()
                    .copied()
                    .try_fold((0, 0), |total, amount| {
                        accumulate_body_budget(total, units(amount))
                    })
                    .map(|total| assert_eq!(total, units(contributions.iter().sum()), "{id}"))
            }
            "matches" => continue,
            _ => panic!("unknown aggregate dimension {dimension}"),
        };
        match field(case, "error") {
            Value::Null => assert!(actual.is_ok(), "{id}: {actual:?}"),
            Value::String(error) => {
                match error.as_str() {
                    "InvalidArguments" => assert!(
                        matches!(actual, Err(Error::InvalidArguments)),
                        "{id}: {actual:?}"
                    ),
                    "ResourceUnavailable" => assert!(
                        matches!(actual, Err(Error::ResourceUnavailable)),
                        "{id}: {actual:?}"
                    ),
                    _ => panic!("unknown aggregate refusal {error}"),
                }
                assert_eq!(field(case, "observations"), &Value::Null, "{id}");
            }
            _ => panic!("expected aggregate verdict {id}"),
        }
    }
}

fn output_transaction(marker: u8, coinbase: bool, count: usize, script: &[u8]) -> Vec<u8> {
    let mut tx = vec![2, 0, 0, 0, 1]; // version 2, one input
    if coinbase {
        tx.extend([0; 32]);
        tx.extend([0xff; 4]);
        tx.extend([2, 1, marker]);
    } else {
        tx.extend([marker; 32]);
        tx.extend([0; 5]); // index zero, empty unlocking script
    }
    tx.extend([0xff; 4]);
    if count < 253 {
        tx.push(u8::try_from(count).unwrap());
    } else {
        tx.push(0xfd);
        tx.extend(u16::try_from(count).unwrap().to_le_bytes());
    }
    let mut output = vec![0; 8];
    output.push(u8::try_from(script.len()).unwrap());
    output.extend(script);
    tx.reserve(count * output.len() + 4);
    for _ in 0..count {
        tx.extend(&output);
    }
    tx.extend([0; 4]);
    tx
}

fn body_with_matches(marker: u8, count: usize, script: &[u8; 25]) -> Vec<u8> {
    // Split dense groups across two transactions to respect the per-tx limit.
    let transactions = match count {
        0 => vec![output_transaction(marker, true, 1, &[0x51; 3])],
        1 => vec![output_transaction(marker, true, 1, script)],
        _ => vec![
            output_transaction(marker, true, count / 2, script),
            output_transaction(marker, false, count - count / 2, script),
        ],
    };
    let txids = transactions
        .iter()
        .flat_map(|tx| sha256d(tx))
        .collect::<Vec<_>>();
    let root = if transactions.len() == 1 {
        txids.try_into().unwrap()
    } else {
        sha256d(&txids)
    };
    let mut body = vec![0; 80];
    body[36..68].copy_from_slice(&root);
    body.push(u8::try_from(transactions.len()).unwrap());
    body.extend(transactions.into_iter().flatten());
    body
}

fn parse_body(body: &[u8]) -> Block<'_> {
    Block::parse(body, body[..80].try_into().unwrap(), Limits::default()).unwrap()
}

#[test]
fn shared_match_cap_keeps_later_empty_group_and_refuses_late_extra_output() {
    let window = window_reference();
    let scope = field(&window, "scope");
    let scripts = array(field(scope, "locking_script_hex_by_child"));
    let (profile, branch, children) = (profile(scope), branch(scope), children(scope));
    let mut watches = children
        .clone()
        .zip(scripts)
        .map(|(child_index, script)| {
            let Value::String(script) = script else {
                panic!("expected frozen locking script");
            };
            Watch {
                chain: branch,
                child_index,
                script: unhex(script).unwrap(),
            }
        })
        .collect::<Vec<_>>();
    let script = watches[0].script;
    prepare_watches(&mut watches).unwrap();
    let case = |id| {
        array(field(&window, "aggregate_cases"))
            .iter()
            .find(|row| text_field(row, "id") == id)
            .unwrap()
    };
    let exact = case("match-total-exact-with-later-empty");
    let over = case("match-total-over-in-later-group");
    let accepted = counts(field(exact, "contributions"));
    let refused = counts(field(over, "contributions"));
    assert_eq!(accepted[..2], refused[..2]);
    let left = body_with_matches(1, accepted[0], &script);
    let right = body_with_matches(2, accepted[1], &script);
    let empty = body_with_matches(3, accepted[2], &script);
    let extra = body_with_matches(3, refused[2], &script);
    let mut blocks = [parse_body(&left), parse_body(&right), parse_body(&empty)];
    let points = |blocks: &[Block<'_>; 3]| {
        [0, 1, 2].map(|index| ChainPoint {
            height: 20 + u32::try_from(index).unwrap(),
            hash: sha256d(blocks[index].header()),
        })
    };
    let observe = |blocks: &[Block<'_>; 3]| {
        observe_window(
            profile,
            branch,
            &children,
            blocks,
            &points(blocks),
            &watches,
            None,
        )
    };
    let result = observe(&blocks).unwrap();
    assert_eq!(
        result
            .iter()
            .map(|group| group.outputs.len())
            .collect::<Vec<_>>(),
        counts(field(exact, "observation_match_counts"))
    );
    assert_eq!(result[2].point, points(&blocks)[2]);
    blocks[2] = parse_body(&extra);
    assert_eq!(text_field(over, "error"), "ResourceUnavailable");
    assert_eq!(field(over, "observations"), &Value::Null);
    assert!(matches!(observe(&blocks), Err(Error::ResourceUnavailable)));
}

#[test]
fn operator_match_cap_refuses_the_first_extra_creation_without_changing_sdk_limit() {
    let branch = DerivationChain::Receive;
    let watches = [Watch {
        chain: branch,
        child_index: 0,
        script: unhex("76a914a5ef72f023487561f3611a3e8d002689547e7c7388ac").unwrap(),
    }];
    let mut output = 1_u64.to_le_bytes().to_vec();
    output.push(25);
    output.extend(watches[0].script);

    for (count, body_hash) in [
        (
            1024_u16,
            "88c19ccbb05340ebe875d0abf885d29ad24742c29f46014db97b5dd1ec251a0c",
        ),
        (
            1025,
            "bae6e66b888b8cf74882a0cbb208a8599d1d5834794025b1e190adcec1e61702",
        ),
    ] {
        // These complete synthetic bodies exercise only the matcher. Their
        // frozen identities carry no contextual admission or proof of work.
        let mut tx = vec![1, 0, 0, 0, 1]; // version 1, one coinbase input
        tx.extend([0; 32]);
        tx.extend([0xff; 4]);
        tx.extend([4, 1, 1, 1, 0]);
        tx.extend([0xff; 4]);
        tx.push(0xfd);
        tx.extend(count.to_le_bytes());
        tx.extend(output.repeat(usize::from(count)));
        tx.extend([0; 4]);
        let txid = sha256d(&tx);
        let mut body = vec![0; 81];
        body[0] = 1;
        body[36..68].copy_from_slice(&txid);
        body[80] = 1;
        body.extend(tx);
        assert_eq!(sha256(&body), unhex::<32>(body_hash).unwrap());
        let block = parse_body(&body);
        let points = [ChainPoint {
            height: 1,
            hash: block.hash(),
        }];
        let blocks = [block];
        let observe = |limit| {
            observe_window(
                Profile::Chipnet,
                branch,
                &(0..1),
                &blocks,
                &points,
                &watches,
                limit,
            )
        };
        let sdk = observe(None).unwrap();
        assert_eq!(sdk.len(), 1);
        assert_eq!(sdk[0].outputs.len(), usize::from(count));
        for (index, actual) in (0..u32::from(count)).zip(&sdk[0].outputs) {
            assert_eq!(
                *actual,
                DiscoveryOutputObservation {
                    outpoint: Outpoint { txid, index },
                    child_index: 0,
                    amount_sat: 1,
                    asset_kind: AssetKind::PlainBch,
                    coinbase: true,
                }
            );
        }
        if count == 1024 {
            assert_eq!(observe(Some(1024)).unwrap(), sdk);
        } else {
            assert!(matches!(observe(Some(1024)), Err(Error::UnsupportedData)));
        }
    }
}
