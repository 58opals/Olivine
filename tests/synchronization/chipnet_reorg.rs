use super::{Fixture, Step, bytes, fixed, limit, not_current, row, run, server};
use olivine::{
    block::{Block, Limits},
    chain::{Tip, Update},
    chain_store::ChainStore,
    chainwork::Work,
    contextual::Profile,
    hash::sha256,
    runtime_clock::ClockMonitor,
    synchronization::{self, SyncLimits, SyncRun},
    transaction::{AssetKind, Outpoint},
    wallet::{ChainPoint, DerivationChain, ScanView, TransactionRecord, Utxo, Wallet},
};
use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

const MANIFEST: &str = include_str!("../fixtures/chipnet-reorg-m2d3-v1.json");
const CHIPNET: Profile = Profile::Chipnet;

// These literals come from a pinned manifest, so only its exact string-field
// representation is needed here.
fn literals<const N: usize>(field: &str) -> [&'static str; N] {
    let prefix = format!("\"{field}\": \"");
    MANIFEST
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix(&prefix))
        .map(|value| value.split_once('"').unwrap().0)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

fn exact(request: &str, reply: &str) -> Step {
    Step::Exact {
        request: bytes(request),
        reply: bytes(reply),
    }
}

fn recover_fixture() -> Fixture {
    let package = row(
        include_str!("../fixtures/coverage-custody-envelope-v1.tsv"),
        "coverage-chipnet-recovery2",
    );
    let sealed = bytes(package[11]);
    assert_eq!(
        sha256(&sealed),
        fixed("8aa691108581da054e61b5a888eb5f397526fbbcf69222036a40c31c8a0541a0")
    );
    let fixture = Fixture::scratch(CHIPNET, b"public Chipnet reorg test phrase".to_vec());
    assert!(!fixture.wallet.exists());
    let restored = Wallet::recover(
        &fixture.wallet,
        CHIPNET,
        &sealed,
        &bytes(package[3]),
        &fixture.phrase,
    )
    .unwrap();
    assert!(restored.is_locked());
    drop(restored);
    fixture
}

fn assert_scope(fixture: &Fixture, wallet: &Wallet, checkpoint: ChainPoint, schema: u32) {
    let raw = fs::read(fixture.wallet.join("wallet.oliv")).unwrap();
    assert_eq!(&raw[120..124], &schema.to_le_bytes());
    let info = wallet.info().unwrap();
    assert_eq!(info.profile, CHIPNET);
    assert_eq!(info.birthday_height, checkpoint.height);
    assert_eq!(info.birthday_hash, checkpoint.hash);
    assert_eq!((info.receive_next, info.change_next), (3, 1));
    assert!(info.discovery_complete && info.restricted && !info.authority_history_complete);
}

fn establish_receive_scope(fixture: &Fixture, wallet: &mut Wallet, store: &mut ChainStore) {
    // Establish the expanded requested scope before the actual inclusive body
    // scan below. An empty peer response alone must not establish coverage.
    let data = include_str!("../fixtures/headers-wire-v1.tsv");
    let progress = run(
        fixture,
        store,
        wallet,
        &mut ClockMonitor::new(0).unwrap(),
        SyncLimits {
            max_header_batches: 1,
            ..limit(0)
        },
        vec![exact(
            row(data, "chipnet-getheaders-checkpoint")[5],
            row(data, "chipnet-headers-empty")[5],
        )],
    )
    .unwrap();
    assert!(!progress.view.scan_complete);
    assert_eq!(progress.scanned_blocks, 0);
}

fn tip(point: ChainPoint, work: u64) -> Tip {
    let mut work_bytes = [0; 32];
    work_bytes[..8].copy_from_slice(&work.to_le_bytes());
    Tip {
        height: point.height,
        hash: point.hash,
        work: Work::from_le_bytes(work_bytes),
    }
}

fn coin(point: ChainPoint, txid: &str, amount_sat: u64, script: &[u8]) -> Utxo {
    Utxo {
        outpoint: Outpoint {
            txid: fixed(txid),
            index: 0,
        },
        amount_sat,
        asset_kind: AssetKind::PlainBch,
        script: script.to_vec(),
        chain: DerivationChain::Receive,
        child_index: 0,
        creation_point: point,
        coinbase: true,
    }
}

fn history(coin: &Utxo) -> TransactionRecord {
    TransactionRecord {
        txid: coin.outpoint.txid,
        chain_point: coin.creation_point,
        incoming_sat: coin.amount_sat,
        outgoing_sat: 0,
        fee_sat: None,
    }
}

fn assert_accounting(
    wallet: &Wallet,
    view: &ScanView,
    selected: ChainPoint,
    scan: ChainPoint,
    immature: Option<u64>,
    coins: &[Utxo],
    records: &[TransactionRecord],
) {
    assert_eq!((view.selected_tip, view.scan_tip), (selected, Some(scan)));
    assert_eq!(view.scan_complete, immature.is_some());
    assert!(view.discovery_complete);
    assert_eq!(view.confirmed_sat, immature);
    assert_eq!(view.immature_sat, immature);
    assert_eq!(view.eligible_plain_sat, immature.map(|_| 0));
    assert_eq!(view.unsupported_token_sat, immature.map(|_| 0));
    assert_eq!(view.unsupported_token_output_count, immature.map(|_| 0));
    assert_eq!(view.utxo_count, coins.len());
    assert_eq!(view.transaction_count, records.len());
    assert_eq!(wallet.scanned_utxos().unwrap(), coins);
    assert_eq!(wallet.scanned_transactions().unwrap(), records);
    not_current(view);
}

fn accept_next(
    run: &mut SyncRun,
    store: &mut ChainStore,
    wallet: &mut Wallet,
    clock: &mut ClockMonitor,
) {
    let synchronization::Step::Acquire(work) = run.next(store, wallet, clock).unwrap() else {
        panic!("expected one acquisition");
    };
    run.accept(work.execute(), store, wallet, clock).unwrap();
}

#[test]
fn mined_chipnet_tie_reopens_at_download_cursor_and_winner_reconciles_before_bodies() {
    assert_eq!(
        sha256(MANIFEST.as_bytes()),
        fixed("580df57e74c0df87c65686e8978c25e8ab2d1ee7f87b6b285447077d075db7b3")
    );
    let hashes = literals::<5>("hash_raw_hex").map(fixed);
    let heights = [325_627, 325_628, 325_629, 325_629, 325_630];
    let [checkpoint, shared, a, b, b2] = std::array::from_fn(|i| ChainPoint {
        height: heights[i],
        hash: hashes[i],
    });
    let headers: [[u8; 80]; 5] = literals::<5>("header_hex").map(fixed);
    let [_, shared_header, a_header, b_header, b2_header] = headers;
    let bodies = [
        include_str!("../fixtures/chipnet-325627.block.hex"),
        include_str!("../fixtures/chipnet-325628.block.hex"),
        include_str!("../fixtures/chipnet-325629-a.block.hex"),
        include_str!("../fixtures/chipnet-325629-b.block.hex"),
        include_str!("../fixtures/chipnet-325630-b2.block.hex"),
    ]
    .map(bytes);
    let [checkpoint_body, shared_body, a_body, b_body, b2_body] =
        std::array::from_fn(|i| Block::parse(&bodies[i], &headers[i], Limits::default()).unwrap());

    let [script] = literals::<1>("receive_child_0_locking_script_hex").map(bytes);
    let losing_coin = coin(
        a,
        "f2162ac3f6d693495641a6a3399e412f61a523b5736e01c10b6dfcb4ce6c29d7",
        1_001,
        &script,
    );
    let losing_history = [history(&losing_coin)];
    let losing = [losing_coin];
    let winning = [
        coin(
            b,
            "4220959ea4e405c6edb871a2fd92131c5511aedd8bb6ae32c99959062ca35067",
            2_002,
            &script,
        ),
        coin(
            b2,
            "7b4b17fed4254c046d5f726626c6716d08f0f17f497b2f371151d4fdb0984720",
            3_003,
            &script,
        ),
    ];
    let winning_history = [history(&winning[1]), history(&winning[0])];
    let assert_losing = |wallet: &Wallet, view: &ScanView| {
        assert_accounting(wallet, view, a, a, Some(1_001), &losing, &losing_history);
    };
    let assert_winner = |wallet: &Wallet, view: &ScanView| {
        assert_accounting(
            wallet,
            view,
            b2,
            b2,
            Some(5_005),
            &winning,
            &winning_history,
        );
    };

    let f = recover_fixture();
    let mut wallet = f.unlock();
    assert_scope(&f, &wallet, checkpoint, 3);
    let mut store = f.store();
    establish_receive_scope(&f, &mut wallet, &mut store);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    store.admit_batch(&[shared_header], now).unwrap();
    wallet.scan_block(store.chain(), &checkpoint_body).unwrap();
    let common_view = wallet.scan_block(store.chain(), &shared_body).unwrap();
    assert_accounting(&wallet, &common_view, shared, shared, Some(0), &[], &[]);
    store.admit_batch(&[a_header], now).unwrap();
    let losing_view = wallet.scan_block(store.chain(), &a_body).unwrap();
    assert_losing(&wallet, &losing_view);
    assert_eq!(
        store.chain().selected_path(),
        [checkpoint.hash, shared.hash, a.hash]
    );

    // The run returns progress, while the same production graph exposes the
    // exact selected transition and cumulative work.
    let shared_tip = tip(shared, 0x0004_55ec_9b48);
    let a_tip = tip(a, 0x0005_55ed_9b49);
    let b_tip = tip(b, 0x0005_55ed_9b49);
    let winner_tip = tip(b2, 0x0006_55ee_9b4a);
    let mut graph = store.chain().clone();
    assert_eq!(graph.tip(&shared.hash), Some(shared_tip));
    assert_eq!(
        graph.admit_batch(&[b_header], now).unwrap(),
        Update {
            added: 1,
            previous: a_tip,
            selected: a_tip,
            common_ancestor: a_tip,
            detached: vec![],
            attached: vec![],
        }
    );
    assert_eq!(graph.tip(&b.hash), Some(b_tip));
    assert_eq!(
        graph.admit_batch(&[b2_header], now).unwrap(),
        Update {
            added: 1,
            previous: a_tip,
            selected: winner_tip,
            common_ancestor: shared_tip,
            detached: vec![a.hash],
            attached: vec![b.hash, b2.hash],
        }
    );

    let [tie_getheaders, reopen_getheaders] = literals::<2>("getheaders_frame_hex");
    let [tie_headers, reopen_headers] = literals::<2>("headers_frame_hex");
    let sequence = store.sequence();
    let tie = run(
        &f,
        &mut store,
        &mut wallet,
        &mut ClockMonitor::new(0).unwrap(),
        SyncLimits {
            max_header_batches: 1,
            ..limit(0)
        },
        vec![exact(tie_getheaders, tie_headers)],
    )
    .unwrap();
    assert_eq!(
        (
            tie.admitted_headers,
            tie.scanned_blocks,
            tie.header_complete
        ),
        (1, 0, false)
    );
    assert_eq!(store.sequence(), sequence + 1);
    assert_eq!(store.chain().header_count(), 3);
    assert_eq!(store.chain().tip(&b.hash), Some(b_tip));
    assert_eq!(store.chain().selected_tip(), a_tip);
    assert_losing(&wallet, &tie.view);

    drop(wallet);
    drop(store);
    let mut wallet = f.unlock();
    let mut store = f.reopen_store();
    assert_scope(&f, &wallet, checkpoint, 4);
    assert_eq!(store.chain().tip(&b.hash), Some(b_tip));
    assert_eq!(store.chain().selected_tip(), a_tip);
    assert_losing(&wallet, &wallet.sync_view(&store).unwrap());

    // The exact resumed getheaders frame starts at B, although A won the tie.
    let [get_b, get_b2] = literals::<2>("getdata_frame_hex");
    let [reply_b, reply_b2] = literals::<2>("block_frame_hex");
    let (peer, server) = server(
        CHIPNET,
        vec![
            exact(reopen_getheaders, reopen_headers),
            exact(get_b, reply_b),
            exact(get_b2, reply_b2),
        ],
    );
    let mut sync = SyncRun::new(
        peer,
        f.spool.clone(),
        SyncLimits {
            max_header_batches: 1,
            ..limit(2)
        },
    )
    .unwrap();
    let mut clock = ClockMonitor::new(0).unwrap();
    accept_next(&mut sync, &mut store, &mut wallet, &mut clock);
    assert_eq!(store.chain().selected_tip(), winner_tip);
    let winner_path = [checkpoint.hash, shared.hash, b.hash, b2.hash];
    assert_eq!(store.chain().selected_path(), winner_path);
    assert_accounting(
        &wallet,
        &wallet.sync_view(&store).unwrap(),
        b2,
        shared,
        None,
        &[],
        &[],
    );
    accept_next(&mut sync, &mut store, &mut wallet, &mut clock);
    accept_next(&mut sync, &mut store, &mut wallet, &mut clock);
    let synchronization::Step::Complete(progress) =
        sync.next(&mut store, &mut wallet, &mut clock).unwrap()
    else {
        panic!("expected the one-header/two-body run to finish");
    };
    server.join().unwrap();
    f.no_spool();
    assert_eq!(
        (
            progress.admitted_headers,
            progress.scanned_blocks,
            progress.header_complete
        ),
        (1, 2, false)
    );
    assert_winner(&wallet, &progress.view);

    drop(wallet);
    drop(store);
    let reopened_wallet = f.unlock();
    let reopened_store = f.reopen_store();
    assert_scope(&f, &reopened_wallet, checkpoint, 4);
    assert_eq!(reopened_store.chain().selected_path(), winner_path);
    assert_eq!(reopened_store.chain().selected_tip(), winner_tip);
    assert_eq!(reopened_store.chain().tip(&a.hash), Some(a_tip));
    assert_winner(
        &reopened_wallet,
        &reopened_wallet.sync_view(&reopened_store).unwrap(),
    );

    let control = recover_fixture();
    let mut direct_wallet = control.unlock();
    let mut direct_store = control.store();
    assert_scope(&control, &direct_wallet, checkpoint, 3);
    establish_receive_scope(&control, &mut direct_wallet, &mut direct_store);
    direct_store
        .replay_batch(&[shared_header, b_header, b2_header])
        .unwrap();
    for block in [&checkpoint_body, &shared_body, &b_body, &b2_body] {
        direct_wallet
            .scan_block(direct_store.chain(), block)
            .unwrap();
    }
    assert_eq!(direct_store.chain().selected_path(), winner_path);
    assert_winner(
        &direct_wallet,
        &direct_wallet.sync_view(&direct_store).unwrap(),
    );
}
