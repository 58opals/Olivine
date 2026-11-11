//! Replay capacity proof with real block bytes and synthetic prior accounting.

use super::*;
use crate::{
    transaction::{AssetKind, Outpoint},
    watch_only::decode_hex,
};
use std::os::unix::fs::DirBuilderExt;

const PROFILE: Profile = Profile::Chipnet;
const WATCHED: &str = "76a914a5ef72f023487561f3611a3e8d002689547e7c7388ac";
const SEEDED_UTXOS: u32 = 4_092;
const SEEDED_TXID: Hash = [0x22; 32];

struct ScratchDirectory(PathBuf);

impl ScratchDirectory {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("olivine-watch-retained-cap-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for ScratchDirectory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn block_bytes(hex: &str) -> Vec<u8> {
    let hex = hex.trim();
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn body_record(complete: bool, bodies: &[&[u8]]) -> Vec<u8> {
    let mut record = vec![
        b'B',
        u8::from(complete),
        u8::try_from(bodies.len()).unwrap(),
    ];
    for body in bodies {
        record.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        record.extend_from_slice(body);
    }
    record
}

fn seed_prior_accounting(scan: &mut ScanState, script: [u8; 25], recycled: u8) {
    let point = scan.scan_tip.unwrap();
    assert_eq!(point.height, 325_628);
    // These are synthetic effects on the shared prefix. The first history
    // row funds the synthetic outputs; the others have zero net effect.
    scan.utxos = (0..SEEDED_UTXOS)
        .map(|index| Utxo {
            outpoint: Outpoint {
                txid: SEEDED_TXID,
                index,
            },
            amount_sat: 1,
            asset_kind: AssetKind::PlainBch,
            script: script.to_vec(),
            chain: DerivationChain::Receive,
            child_index: 0,
            creation_point: point,
            coinbase: false,
        })
        .collect();
    scan.undo.last_mut().unwrap().created_outpoints =
        scan.utxos.iter().map(|coin| coin.outpoint).collect();
    scan.transaction_history.push(TransactionRecord {
        txid: SEEDED_TXID,
        chain_point: point,
        incoming_sat: u64::from(SEEDED_UTXOS),
        outgoing_sat: 0,
        fee_sat: None,
    });
    for index in 0..recycled {
        scan.transaction_history.push(TransactionRecord {
            txid: [0x33 + index; 32],
            chain_point: point,
            incoming_sat: 1,
            outgoing_sat: 1,
            fee_sat: None,
        });
    }
    scan.validate_structural(PROFILE).unwrap();
}

#[test]
fn durable_replay_refuses_a_selected_body_beyond_retained_capacity() {
    let scratch = ScratchDirectory::new();
    let context: Vec<[u8; 80]> =
        include_str!("../../../../tests/fixtures/chipnet-325617-325627.headers.hex")
            .lines()
            .map(|line| decode_hex(line).unwrap())
            .collect();
    let checkpoint = block_bytes(include_str!(
        "../../../../tests/fixtures/chipnet-325627.block.hex"
    ));
    let shared = block_bytes(include_str!(
        "../../../../tests/fixtures/chipnet-325628.block.hex"
    ));
    let next = block_bytes(include_str!(
        "../../../../tests/fixtures/chipnet-325629-a.block.hex"
    ));
    let script = decode_hex::<25>(WATCHED).unwrap();
    let mut scope = vec![b'S', 1];
    scope.extend_from_slice(&script);
    let mut headers = vec![b'H', 0, 2];
    headers.extend_from_slice(&shared[..80]);
    headers.extend_from_slice(&next[..80]);
    let prefix = body_record(false, &[&checkpoint, &shared]);
    let completion = body_record(true, &[&next]);

    for (recycled, before, after) in [(0, 8_187, 8_191), (1, 8_188, 8_192), (2, 8_189, 8_193)] {
        let mut state = State::new(
            PROFILE,
            "127.0.0.1:1".parse().unwrap(),
            &context,
            scratch.0.clone(),
        )
        .unwrap();
        let mut ready = false;
        for record in [&scope, &headers, &prefix] {
            state.replay_record(record, &mut ready).unwrap();
        }
        assert!(!ready);
        assert_eq!(state.scan.record_count(), Ok(2));
        assert!(state.scan.utxos.is_empty());
        assert!(state.scan.transaction_history.is_empty());
        seed_prior_accounting(&mut state.scan, script, recycled);
        assert_eq!(state.scan.record_count(), Ok(before));

        // The known 1,001-satoshi coinbase in the selected body adds one
        // history row, one UTXO, one undo row and one created-outpoint entry.
        let result = state.replay_record(&completion, &mut ready);
        if after == 8_193 {
            assert!(matches!(result, Err(StoreError::Corrupt)));
            assert!(!ready);
        } else {
            result.unwrap();
            assert!(ready && state.scan.complete());
            assert_eq!(state.scan.record_count(), Ok(after));
            let totals = state.scan.totals().unwrap();
            assert_eq!(totals.confirmed_sat, 5_093);
            assert_eq!(totals.immature_sat, 1_001);
            state.scan.validate_structural(PROFILE).unwrap();
        }
    }
}
