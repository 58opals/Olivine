//! Independent historical and synthetic body-integrity proof. Synthetic headers
//! are unmined and never admitted to a chain; no Script/funding proof follows.
use olivine::{
    block::{Block, Error, Limits, NftCapability},
    hash::sha256,
};
use std::collections::BTreeMap;

const MONEY: u64 = 2_100_000_000_000_000;
fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_ascii_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn fixed<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}
fn rows(s: &str) -> impl Iterator<Item = Vec<&str>> {
    s.lines()
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(|s| s.split('\t').collect())
}
fn number(s: &str) -> usize {
    s.parse().unwrap()
}
fn empty_hex(s: &str) -> Vec<u8> {
    if s == "-" { Vec::new() } else { hex(s) }
}
fn span(source: &[u8], part: &[u8]) -> (usize, usize) {
    let start = (part.as_ptr() as usize)
        .checked_sub(source.as_ptr() as usize)
        .unwrap();
    let end = start.checked_add(part.len()).unwrap();
    assert!(end <= source.len());
    (start, end)
}
fn historical() -> Vec<u8> {
    hex(include_str!("fixtures/mainnet-970892.block.hex"))
}

#[test]
fn historical_block_matches_every_independent_transaction_input_output_and_token_row() {
    assert_eq!(
        sha256(include_bytes!("fixtures/mainnet-970892.block.hex")),
        fixed("fda3a7f3d3d02da69e242c8939eadba9e9c8b0b838c49159049ddf17d8b322e8")
    );
    assert_eq!(
        sha256(include_bytes!("fixtures/mainnet-970892-parser-v1.tsv")),
        fixed("4e5bdac4a6f415f431044c2f3908c46967a030472a1638f5898f686bdc719526")
    );
    let raw = historical();
    assert_eq!(raw.len(), 18755);
    assert_eq!(
        sha256(&raw),
        fixed("7dcffde1f6a679cf405a24cdd97ecdc457919b399260da3afcf2c18ae87da46f")
    );
    let header: [u8; 80] = raw[..80].try_into().unwrap();
    let block = Block::parse(&raw, &header, Limits::default()).unwrap();
    assert_eq!(block.header(), &header);
    assert_eq!(span(&raw, block.raw_bytes()), (0, 18755));
    let mut displayed = block.hash();
    displayed.reverse();
    assert_eq!(
        displayed,
        fixed("000000000000000000e76270e57f4ebbd2b282db46a1695984935126c0a68cd8")
    );
    assert_eq!(block.transactions().len(), 29);
    let mut counts = [0; 4];
    let mut commitment100 = 0;
    let mut token_p2pkh = 0;
    for c in rows(include_str!("fixtures/mainnet-970892-parser-v1.tsv")) {
        let tx = &block.transactions()[number(c[1])];
        match c[0] {
            "T" => {
                assert_eq!(span(&raw, tx.raw_bytes()), (number(c[2]), number(c[3])));
                assert_eq!(tx.version(), c[4].parse::<i32>().unwrap());
                assert_eq!(tx.lock_time(), c[5].parse::<u32>().unwrap());
                assert_eq!(tx.inputs().len(), number(c[6]));
                assert_eq!(tx.outputs().len(), number(c[7]));
                assert_eq!(tx.txid(), fixed::<32>(c[8]));
                let mut display = tx.txid();
                display.reverse();
                assert_eq!(display, fixed::<32>(c[9]));
                assert_eq!(tx.is_coinbase(), c[10] == "1");
                assert_eq!(
                    tx.outputs()
                        .iter()
                        .map(|o| u128::from(o.amount_sat))
                        .sum::<u128>(),
                    c[11].parse::<u128>().unwrap()
                );
                counts[0] += 1;
            }
            "I" => {
                let input = &tx.inputs()[number(c[2])];
                assert_eq!(input.previous_output.txid, fixed::<32>(c[5]));
                assert_eq!(input.previous_output.index, c[6].parse::<u32>().unwrap());
                assert_eq!(
                    span(&raw, input.unlocking_script),
                    (number(c[7]), number(c[8]))
                );
                assert_eq!(input.unlocking_script.len(), number(c[9]));
                assert_eq!(sha256(input.unlocking_script), fixed::<32>(c[10]));
                assert_eq!(input.sequence, c[11].parse::<u32>().unwrap());
                assert_eq!(
                    &raw[number(c[3])..number(c[3]) + 32],
                    &input.previous_output.txid
                );
                assert_eq!(number(c[4]), number(c[8]) + 4);
                counts[1] += 1;
            }
            "O" => {
                let output = &tx.outputs()[number(c[2])];
                assert_eq!(output.amount_sat, c[5].parse::<u64>().unwrap());
                assert_eq!(
                    &raw[number(c[3])..number(c[3]) + 8],
                    &output.amount_sat.to_le_bytes()
                );
                assert_eq!(
                    span(&raw, output.serialized_script),
                    (number(c[6]), number(c[7]))
                );
                assert_eq!(number(c[4]), number(c[7]));
                assert_eq!(output.serialized_script.len(), number(c[8]));
                assert_eq!(sha256(output.serialized_script), fixed::<32>(c[9]));
                assert_eq!(output.token.is_some(), c[10] == "1");
                if output.token.is_none() {
                    assert_eq!(output.locking_script, output.serialized_script);
                }
                counts[2] += 1;
            }
            "K" => {
                let output = &tx.outputs()[number(c[2])];
                let token = output.token.as_ref().unwrap();
                assert_eq!(span(&raw, output.serialized_script).0, number(c[3]));
                assert_eq!(output.serialized_script[33], c[5].parse::<u8>().unwrap());
                assert_eq!(token.category, fixed::<32>(c[6]));
                let mut display = token.category;
                display.reverse();
                assert_eq!(display, fixed::<32>(c[7]));
                assert_eq!(
                    token.amount,
                    if c[8] == "-" {
                        0
                    } else {
                        c[8].parse().unwrap()
                    }
                );
                assert_eq!(token.commitment, empty_hex(c[9]));
                let flags = c[5].parse::<u8>().unwrap();
                let expected = if flags & 0x20 == 0 {
                    None
                } else {
                    Some(match flags & 15 {
                        0 => NftCapability::Immutable,
                        1 => NftCapability::Mutable,
                        2 => NftCapability::Minting,
                        _ => unreachable!(),
                    })
                };
                assert_eq!(token.nft, expected);
                assert_eq!(number(c[4]), number(c[10]));
                assert_eq!(
                    span(&raw, output.locking_script),
                    (number(c[10]), number(c[11]))
                );
                assert_eq!(sha256(output.locking_script), fixed::<32>(c[12]));
                commitment100 += usize::from(token.commitment.len() == 100);
                token_p2pkh += usize::from(
                    output.locking_script.len() == 25
                        && output.locking_script[..3] == [0x76, 0xa9, 0x14]
                        && output.locking_script[23..] == [0x88, 0xac],
                );
                counts[3] += 1;
            }
            _ => panic!("unknown golden row"),
        }
    }
    assert_eq!(counts, [29, 85, 91, 47]);
    assert_eq!(commitment100, 2);
    assert_eq!(token_p2pkh, 5);
    let index: BTreeMap<_, _> = block
        .transactions()
        .iter()
        .enumerate()
        .map(|(i, t)| (t.txid(), i))
        .collect();
    let mut edges = Vec::new();
    for (child, tx) in block.transactions().iter().enumerate() {
        for (input_index, input) in tx.inputs().iter().enumerate() {
            if let Some(&parent) = index.get(&input.previous_output.txid) {
                let n = input.previous_output.index as usize;
                let output = &block.transactions()[parent].outputs()[n];
                edges.push((
                    child,
                    input_index,
                    parent,
                    n,
                    output.amount_sat,
                    output.token.is_some(),
                ));
            }
        }
    }
    assert_eq!(
        edges,
        [
            (5, 0, 1, 0, 10722370, true),
            (5, 1, 1, 1, 700, true),
            (17, 1, 27, 1, 44491097, false),
            (23, 1, 24, 1, 44492603, false),
            (27, 1, 23, 1, 44491850, false),
            (28, 1, 17, 1, 44490344, false)
        ]
    );
}

// Fixture construction serializes plain fields only. Expected hashes, headers,
// token data and acceptance come from the independent static Python table.
fn compact(n: u64) -> Vec<u8> {
    match n {
        0..=252 => vec![n as u8],
        253..=65535 => [vec![0xfd], (n as u16).to_le_bytes().to_vec()].concat(),
        65536..=0xffff_ffff => [vec![0xfe], (n as u32).to_le_bytes().to_vec()].concat(),
        _ => [vec![0xff], n.to_le_bytes().to_vec()].concat(),
    }
}
#[derive(Clone)]
struct WireInput {
    txid: [u8; 32],
    index: u32,
    script: Vec<u8>,
    sequence: u32,
}
struct WireTx {
    version: i32,
    inputs: Vec<WireInput>,
    outputs: Vec<(u64, Vec<u8>)>,
    locktime: u32,
}
impl WireTx {
    fn ordinary() -> Self {
        Self {
            version: 2,
            inputs: vec![WireInput {
                txid: [0x11; 32],
                index: 0,
                script: Vec::new(),
                sequence: u32::MAX,
            }],
            outputs: vec![(1, vec![0x51; 5])],
            locktime: 0,
        }
    }
    fn bytes(&self) -> Vec<u8> {
        let mut b = self.version.to_le_bytes().to_vec();
        b.extend(compact(self.inputs.len() as u64));
        for i in &self.inputs {
            b.extend(i.txid);
            b.extend(i.index.to_le_bytes());
            b.extend(compact(i.script.len() as u64));
            b.extend(&i.script);
            b.extend(i.sequence.to_le_bytes());
        }
        b.extend(compact(self.outputs.len() as u64));
        for (a, s) in &self.outputs {
            b.extend(a.to_le_bytes());
            b.extend(compact(s.len() as u64));
            b.extend(s);
        }
        b.extend(self.locktime.to_le_bytes());
        b
    }
}
fn coinbase(script: Vec<u8>, output: Vec<u8>, inputs: usize) -> Vec<u8> {
    let mut t = WireTx::ordinary();
    let input = t.inputs[0].clone();
    t.inputs = (0..inputs)
        .map(|i| WireInput {
            txid: if i == 0 { [0; 32] } else { input.txid },
            index: if i == 0 { u32::MAX } else { i as u32 },
            script: script.clone(),
            sequence: u32::MAX,
        })
        .collect();
    t.outputs[0].1 = output;
    t.bytes()
}
fn token_script(
    flag: u8,
    quantity: Vec<u8>,
    commitment: Vec<u8>,
    category: [u8; 32],
    locking: Vec<u8>,
    commit_length: Option<Vec<u8>>,
) -> Vec<u8> {
    let mut b = vec![0xef];
    b.extend(category);
    b.push(flag);
    if flag & 0x40 != 0 {
        b.extend(commit_length.unwrap_or_else(|| compact(commitment.len() as u64)));
        b.extend(commitment);
    }
    if flag & 0x10 != 0 {
        b.extend(quantity);
    }
    b.extend(locking);
    b
}
fn ordinary_token(flag: u8) -> Vec<u8> {
    token_script(flag, vec![1], vec![0xab], [0x22; 32], vec![0x51], None)
}
type RecipeBytes = (Vec<u8>, Vec<u8>);
fn recipe(c: &[&str]) -> RecipeBytes {
    let kind = c[1];
    let arg = c[2];
    let n = || arg.parse::<usize>().unwrap();
    let mut t = WireTx::ordinary();
    let default_cb = || coinbase(vec![1; 2], vec![0x51; 3], 1);
    let mut special = None;
    let mut block_count = None;
    let mut suffix = Vec::new();
    match kind {
        "base" | "header_mismatch" | "merkle_bad" => {}
        "version" => t.version = arg.parse().unwrap(),
        "tx_bytes" => t.outputs[0].1 = vec![0x51; n() - if n() > 65599 { 64 } else { 60 }],
        "inputs" => {
            let input = t.inputs[0].clone();
            t.inputs = (0..n())
                .map(|i| WireInput {
                    index: i as u32,
                    ..input.clone()
                })
                .collect();
            if n() == 0 {
                t.outputs[0].1 = vec![0x51; 46];
            }
        }
        "outputs" => {
            t.outputs = vec![(1, vec![0x51; 5]); n()];
            if n() == 0 {
                t.inputs[0].script = vec![0x51; 14];
            }
        }
        "input_script" => t.inputs[0].script = vec![0x51; n()],
        "output_script" => t.outputs[0].1 = vec![0x51; n()],
        "arbitrary" => {
            t.version = 1;
            t.inputs[0].sequence = 0x12345678;
            t.locktime = 0xfedcba98;
        }
        "amount" => t.outputs[0].0 = arg.parse().unwrap(),
        "amount_sum" => {
            t.outputs = vec![
                (MONEY, vec![0x51; 5]),
                (arg.parse().unwrap(), vec![0x51; 5]),
            ]
        }
        "duplicate_input" => t.inputs.push(t.inputs[0].clone()),
        "null_input" => {
            t.inputs[0].txid = [0; 32];
            t.inputs[0].index = u32::MAX;
        }
        "zero_hash" => t.inputs[0].txid = [0; 32],
        "max_index" => t.inputs[0].index = u32::MAX,
        "coinbase_script" => {
            special = Some(vec![coinbase(vec![1; n()], vec![0x51; 5], 1), t.bytes()])
        }
        "coinbase_inputs" => {
            special = Some(vec![coinbase(vec![1; 2], vec![0x51; 3], 2), t.bytes()])
        }
        "coinbase_missing" => special = Some(vec![t.bytes()]),
        "coinbase_extra" => {
            special = Some(vec![
                default_cb(),
                coinbase(vec![1; 2], vec![0x51; 5], 1),
                t.bytes(),
            ])
        }
        "coinbase_token" => {
            special = Some(vec![
                coinbase(vec![1; 2], ordinary_token(0x10), 1),
                t.bytes(),
            ])
        }
        "coinbase_position" => special = Some(vec![t.bytes(), default_cb()]),
        "block_count" => {
            block_count = Some(hex(arg));
            if arg == "00" {
                special = Some(Vec::new());
            }
        }
        "trailing" => suffix = hex(arg),
        "truncate" => {}
        "input_count" | "output_count" | "input_length" | "output_length" => {}
        "ctor" | "block_money" => {
            let mut txs = vec![default_cb()];
            for i in arg.split(',') {
                let mut x = WireTx::ordinary();
                x.inputs[0].index = i.parse().unwrap();
                x.locktime = i.parse().unwrap();
                if kind == "block_money" {
                    x.outputs[0].0 = MONEY;
                }
                txs.push(x.bytes());
            }
            special = Some(txs);
        }
        "duplicate_transaction" => special = Some(vec![default_cb(), t.bytes(), t.bytes()]),
        "flag" => t.outputs[0].1 = ordinary_token(arg.parse().unwrap()),
        "quantity" => {
            t.outputs[0].1 = token_script(
                0x10,
                compact(arg.parse().unwrap()),
                vec![0xab],
                [0x22; 32],
                vec![0x51],
                None,
            )
        }
        "quantity_encoding" => {
            t.outputs[0].1 = token_script(0x10, hex(arg), vec![0xab], [0x22; 32], Vec::new(), None)
        }
        "commitment" => {
            t.outputs[0].1 =
                token_script(0x60, vec![1], vec![0xab; n()], [0x22; 32], vec![0x51], None)
        }
        "commitment_encoding" => {
            t.outputs[0].1 = token_script(
                0x60,
                vec![1],
                vec![0xab],
                [0x22; 32],
                Vec::new(),
                Some(hex(arg)),
            )
        }
        "prefix_hex" => {
            t.inputs[0].script = vec![0x51; 10];
            t.outputs[0].1 = hex(arg);
        }
        "zero_category" => {
            t.outputs[0].1 = token_script(0x10, vec![1], vec![0xab], [0; 32], vec![0x51], None)
        }
        "empty_locking" => {
            t.outputs[0].1 = token_script(0x10, vec![1], vec![0xab], [0x22; 32], Vec::new(), None)
        }
        "nonleading" => t.outputs[0].1 = hex("51ef010203"),
        _ => panic!("unknown recipe {kind}"),
    }
    let mut target = t.bytes();
    if let Some(offset) = match kind {
        "input_count" => Some(4),
        "output_count" => Some(46),
        "input_length" => Some(41),
        "output_length" => Some(55),
        _ => None,
    } {
        target.splice(offset..offset + 1, hex(arg));
    }
    let transactions = special.unwrap_or_else(|| vec![default_cb(), target.clone()]);
    let mut raw = hex(c[5]);
    raw.extend(block_count.unwrap_or_else(|| compact(transactions.len() as u64)));
    for tx in transactions {
        raw.extend(tx);
    }
    raw.extend(suffix);
    if kind == "header_mismatch" {
        raw[0] ^= 1;
    }
    if kind == "truncate" {
        let cut = arg.parse::<isize>().unwrap();
        raw.truncate(if cut < 0 {
            raw.len() - cut.unsigned_abs()
        } else {
            cut as usize
        });
    }
    (raw, target)
}
fn expected_error(name: &str) -> Error {
    match name {
        "Coinbase" => Error::Coinbase,
        "DuplicateInput" => Error::DuplicateInput,
        "HeaderMismatch" => Error::HeaderMismatch,
        "InputCount" => Error::InputCount,
        "MerkleRoot" => Error::MerkleRoot,
        "MoneyRange" => Error::MoneyRange,
        "NoncanonicalCompactSize" => Error::NoncanonicalCompactSize,
        "NullOutpoint" => Error::NullOutpoint,
        "OutputCount" => Error::OutputCount,
        "TokenPrefix" => Error::TokenPrefix,
        "TrailingData" => Error::TrailingData,
        "TransactionCount" => Error::TransactionCount,
        "TransactionOrder" => Error::TransactionOrder,
        "TransactionSize" => Error::TransactionSize,
        "TransactionVersion" => Error::TransactionVersion,
        "Truncated" => Error::Truncated,
        _ => panic!("unknown verdict {name}"),
    }
}

#[test]
fn independent_boundary_recipes_enforce_syntax_and_preserve_general_data() {
    assert_eq!(
        sha256(include_bytes!("fixtures/block-boundaries-v1.tsv")),
        fixed("932590e3b0c461ff56df761a7931a75dff34d3765bfb7034bbea5b62ce0cb2cf")
    );
    let mut total = 0;
    let mut accepted = 0;
    let mut valid_flags = 0;
    let mut mismatches = Vec::new();
    for c in rows(include_str!("fixtures/block-boundaries-v1.tsv")) {
        assert_eq!(c.len(), 11);
        let (raw, target) = recipe(&c);
        let header = fixed::<80>(c[5]);
        assert_eq!(sha256(&raw), fixed::<32>(c[4]), "{} recipe block", c[0]);
        assert_eq!(sha256(&target), fixed::<32>(c[6]), "{} recipe target", c[0]);
        assert_eq!(raw.len(), number(c[7]));
        assert_eq!(target.len(), number(c[8]));
        let result = Block::parse(&raw, &header, Limits::default());
        if c[3] == "ok" {
            let block = result.unwrap_or_else(|e| panic!("{}: {e}", c[0]));
            assert_eq!(block.transactions().len(), number(c[9]));
            assert_eq!(block.raw_bytes(), raw);
            let parsed = block.transactions().last().unwrap();
            if !matches!(c[1], "ctor" | "block_money") {
                assert_eq!(parsed.raw_bytes(), target, "{} exact consumed target", c[0]);
            }
            if c[10] != "-" {
                let fields: Vec<_> = c[10].split(':').collect();
                let o = &parsed.outputs()[0];
                let token = o.token.as_ref().unwrap();
                assert_eq!(token.category, fixed::<32>(fields[0]));
                assert_eq!(token.amount, fields[1].parse::<u64>().unwrap());
                let nft = match fields[2] {
                    "-" => None,
                    "0" => Some(NftCapability::Immutable),
                    "1" => Some(NftCapability::Mutable),
                    "2" => Some(NftCapability::Minting),
                    _ => unreachable!(),
                };
                assert_eq!(token.nft, nft);
                assert_eq!(token.commitment, empty_hex(fields[3]));
                assert_eq!(o.locking_script, empty_hex(fields[4]));
                assert_eq!(o.serialized_script[0], 0xef);
            } else {
                assert!(parsed.outputs().iter().all(|o| o.token.is_none()));
            }
            if c[1] == "arbitrary" {
                assert_eq!(parsed.version(), 1);
                assert_eq!(parsed.lock_time(), 0xfedcba98);
                assert_eq!(parsed.inputs()[0].sequence, 0x12345678);
            }
            if c[1] == "flag" {
                valid_flags += 1;
            }
            accepted += 1;
        } else if c[3] == "invalid" {
            assert!(result.is_err(), "{} must refuse", c[0]);
        } else {
            let actual = result.err();
            if actual != Some(expected_error(c[3])) {
                mismatches.push(format!("{} expected {}, actual {:?}", c[0], c[3], actual));
            }
        }
        total += 1;
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    assert_eq!((total, accepted, valid_flags), (348, 47, 13));
}

#[test]
fn authentic_odd_leaf_duplicate_is_refused_despite_unchanged_header_commitment() {
    let original = historical();
    let header = original[..80].try_into().unwrap();
    let mut duplicate = original.clone();
    duplicate[80] = 30;
    duplicate.extend_from_slice(&original[18128..18755]);
    assert_eq!(duplicate.len(), 19382);
    assert_eq!(
        sha256(&duplicate),
        fixed("e04d52ac7d400fd979887be4d18391b3953abf1e7ad5565c1e3b963d0dc34797")
    );
    assert_eq!(&duplicate[..80], &original[..80]);
    assert!(Block::parse(&duplicate, &header, Limits::default()).is_err());
    assert!(Block::parse(&original, &header, Limits::default()).is_ok());
}

#[test]
fn local_byte_and_record_budgets_are_resource_refusals_and_leave_header_unchanged() {
    let raw = historical();
    let header: [u8; 80] = raw[..80].try_into().unwrap();
    let unchanged = header;
    assert!(
        Block::parse(
            &raw,
            &header,
            Limits {
                max_block_bytes: 18755,
                max_records: 205
            }
        )
        .is_ok()
    );
    for limits in [
        Limits {
            max_block_bytes: 18754,
            max_records: 205,
        },
        Limits {
            max_block_bytes: 18755,
            max_records: 204,
        },
        Limits {
            max_block_bytes: 18755,
            max_records: 0,
        },
    ] {
        assert_eq!(
            Block::parse(&raw, &header, limits).err(),
            Some(Error::ResourceLimit)
        );
    }
    assert_eq!(header, unchanged);
    assert!(Block::parse(&raw, &header, Limits::default()).is_ok());
}
