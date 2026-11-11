//! Historical checkpoint, durable batch continuation and reorg evidence.
#[path = "durable/dense.rs"]
mod dense;

#[path = "history.rs"]
mod history;

use super::{
    B, B2, Coin, FLOOR, FLOOR_SCRIPT, FORK_SCRIPT, Fixture, Limits, Value, array, assert_point,
    assert_utxo, assert_view, field, number, parse, register, request, string,
};
use crate::{
    common::{CHECKPOINT_HEIGHT, CHECKPOINT_TEXT, fixture_bytes},
    support::{Block, Plan, assert_idle, idle_listener, scripted_peer},
};
use std::{fs, sync::mpsc, thread, time::Duration};

const MATURE_HEIGHT: u32 = 325_728;
const MATURE_HASH: &str = "0000000023c87625211a07bdbead4fba5e8b2fe23a969df42160005832cad6a1";
const INCLUSION_HASH: &str = "000000009bc3d0cc50c1359040b0e0b3848cd433c674755ba55e4c55653c7bf3";
const WINNER_HASH: &str = "00000000cdde12fa57224a72ec9086ad31ee3d3d639d76e9198388a087b9496b";
const PAYOUT: Coin = Coin {
    txid: "1e09f474874e033a6d86a1dde05ccbeb28f68e7f79c6bf09cd83840f4f5b92e6",
    height: 325_729,
    index: 0,
    sats: 1_700,
    script: "76a9142c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c88ac",
    coinbase: false,
};

#[test]
fn durable_watch_refuses_uninitialized_wrong_profile_and_corrupt_store() {
    let fixture = Fixture::new();
    let store = fixture.create_store_directory();
    let idle = idle_listener();
    let address = idle.local_addr().unwrap();

    fixture
        .launch_durable(address, &store, false)
        .assert_exit(false);
    assert!(fs::read_dir(&store).unwrap().next().is_none());

    let mut chipnet = fixture.launch_durable(address, &store, true);
    request(&mut chipnet, 1, "snapshot", "incomplete");
    let log = store.join("watch.log");
    let initial_size = fs::metadata(&log).unwrap().len();
    register(&mut chipnet, 2, FLOOR, &[FORK_SCRIPT], "incomplete");
    request(&mut chipnet, 3, "shutdown", "stopped");
    chipnet.assert_exit(true);
    let committed = fs::read(&log).unwrap();
    assert!(committed.len() as u64 > initial_size);

    let mut mainnet = fixture.launch_mainnet(address, None);
    let response = mainnet.exchange(r#"{"version":1,"id":1,"method":"snapshot"}"#);
    let reply = parse(&response, Limits::WIRE).unwrap();
    assert_eq!(string(field(&reply, "network")), "mainnet");
    assert_eq!(string(field(&reply, "state")), "incomplete");
    assert_point(
        field(&reply, "checkpoint"),
        CHECKPOINT_HEIGHT,
        CHECKPOINT_TEXT,
    );
    mainnet.close_input();
    mainnet.assert_exit(true);

    fixture
        .launch_mainnet(address, Some(&store))
        .assert_exit(false);
    assert_eq!(fs::read(&log).unwrap(), committed);

    let mut corrupted = committed;
    *corrupted.last_mut().unwrap() ^= 0x80;
    fs::write(&log, &corrupted).unwrap();
    fixture
        .launch_durable(address, &store, false)
        .assert_exit(false);
    assert_eq!(fs::read(&log).unwrap(), corrupted);
    assert_idle(&idle);
    fixture.assert_spool_empty();
}

#[test]
fn durable_watch_resumes_committed_batches_and_rewinds_a_mature_spend() {
    let fixture = Fixture::new();
    let store = fixture.create_store_directory();
    let idle = idle_listener();
    let idle_address = idle.local_addr().unwrap();
    let funding = funding_blocks();
    let mature: Vec<_> = funding.iter().collect();
    let paid = Block::new(
        325_729,
        include_str!("../fixtures/chipnet-325729-m4e-inclusion.block.hex"),
    );
    let alternate = Block::new(
        325_729,
        include_str!("../fixtures/chipnet-325729-m4e-alternate.block.hex"),
    );
    let extension = winning_extension();
    let inclusion: Vec<_> = mature.iter().copied().chain([&paid]).collect();
    let winner: Vec<_> = mature
        .iter()
        .copied()
        .chain([&alternate, &extension])
        .collect();
    let outside = fixture_bytes(
        include_str!("../fixtures/chipnet-325617-325627.headers.hex")
            .lines()
            .nth(9)
            .unwrap(),
    )
    .try_into()
    .unwrap();
    let (sent_partial, partial_witness) = mpsc::channel();
    let plans = [
        Plan::complete(&mature),
        Plan::hold_partial(&mature, 325_708, &sent_partial),
        Plan::complete(&mature),
        Plan::complete(&inclusion),
        Plan::interrupted(&winner, 325_730),
        Plan::complete(&winner),
        Plan::outside_checkpoint(&outside),
    ];
    let scripts = [PAYOUT.script, FORK_SCRIPT];
    thread::scope(|scope| {
        let (address, peer) = scripted_peer(scope, &plans);
        let mut first = fixture.launch_durable(address, &store, true);
        request(&mut first, 1, "snapshot", "incomplete");
        let mut contender = fixture.launch_durable(idle_address, &store, false);
        contender.assert_exit(false);
        register(&mut first, 2, FLOOR, &scripts, "incomplete");
        request(&mut first, 3, "refresh", "incomplete");
        request(&mut first, 4, "snapshot", "incomplete");
        first.crash();
        fixture.assert_spool_empty();

        let mut interrupted = fixture.launch_durable(address, &store, false);
        register(&mut interrupted, 1, FLOOR, &scripts, "incomplete");
        interrupted.send_request(r#"{"version":1,"id":2,"method":"refresh"}"#);
        partial_witness
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        interrupted.crash();
        fixture.assert_spool_empty();

        let mut resumed = fixture.launch_durable(address, &store, false);
        register(&mut resumed, 1, FLOOR, &scripts, "incomplete");
        let ready = request(&mut resumed, 2, "refresh", "stale");
        assert_view(
            &ready,
            MATURE_HEIGHT,
            MATURE_HASH,
            &scripts,
            5_005,
            3_003,
            &[B, B2],
        );
        request(&mut resumed, 3, "shutdown", "stopped");
        resumed.assert_exit(true);

        // Recover from disk without even a peer handshake. A different
        // non-superset must never make the retained accounting visible.
        let mut offline = fixture.launch_durable(idle_address, &store, false);
        request(&mut offline, 1, "snapshot", "incomplete");
        register(&mut offline, 2, FLOOR, &[FLOOR_SCRIPT], "unsupported");
        request(&mut offline, 3, "snapshot", "incomplete");
        let restored = register(&mut offline, 4, FLOOR, &scripts, "stale");
        assert_view(
            &restored,
            MATURE_HEIGHT,
            MATURE_HASH,
            &scripts,
            5_005,
            3_003,
            &[B, B2],
        );
        request(&mut offline, 5, "shutdown", "stopped");
        offline.assert_exit(true);
        assert_idle(&idle);

        let mut reorganizing = fixture.launch_durable(address, &store, false);
        register(&mut reorganizing, 1, FLOOR, &scripts, "stale");
        let inclusion = request(&mut reorganizing, 2, "refresh", "stale");
        assert_mature_spend(&inclusion);
        request(&mut reorganizing, 3, "refresh", "unavailable");
        request(&mut reorganizing, 4, "snapshot", "unavailable");
        reorganizing.crash();

        let mut recovering = fixture.launch_durable(address, &store, false);
        request(&mut recovering, 1, "snapshot", "incomplete");
        register(&mut recovering, 2, FLOOR, &scripts, "incomplete");
        let selected = request(&mut recovering, 3, "refresh", "stale");
        assert_view(
            &selected,
            325_730,
            WINNER_HASH,
            &scripts,
            5_005,
            0,
            &[B, B2],
        );
        // The next reply is the real mined header at 325626, which is
        // authenticated context but cannot extend a checkpoint-rooted path.
        request(&mut recovering, 4, "refresh", "unavailable");
        request(&mut recovering, 5, "snapshot", "unavailable");
        request(&mut recovering, 6, "shutdown", "stopped");
        recovering.assert_exit(true);

        let mut unchanged = fixture.launch_durable(idle_address, &store, false);
        let winner = register(&mut unchanged, 1, FLOOR, &scripts, "stale");
        assert_view(&winner, 325_730, WINNER_HASH, &scripts, 5_005, 0, &[B, B2]);
        request(&mut unchanged, 2, "shutdown", "stopped");
        unchanged.assert_exit(true);
        assert_idle(&idle);

        assert_eq!(
            peer.join().unwrap(),
            [
                (325_627..=325_690).collect::<Vec<_>>(),
                (325_691..=325_708).collect(),
                (325_707..=325_728).collect(),
                vec![325_729],
                vec![325_729, 325_730],
                vec![325_729, 325_730],
                vec![],
            ],
            "resume requests only the uncommitted suffix of the selected path"
        );
    });
    fixture.assert_spool_empty();
}

fn assert_mature_spend(reply: &Value) {
    let view = field(reply, "view");
    assert_point(field(view, "tip"), 325_729, INCLUSION_HASH);
    assert_eq!(number(view, "satoshis"), 4_703);
    assert_eq!(number(view, "immatureSatoshis"), 0);
    let history = array(field(view, "history"));
    assert_eq!(history.len(), 3);
    for (coin, spent) in [(&B, 0), (&B2, 0), (&PAYOUT, 2_002)] {
        let row = by_txid(history, coin.txid);
        assert_eq!(number(row, "height"), u64::from(coin.height));
        assert_eq!(number(row, "receivedSatoshis"), coin.sats);
        assert_eq!(number(row, "spentSatoshis"), spent);
    }
    let utxos = array(field(view, "utxos"));
    assert_eq!(utxos.len(), 2);
    assert_utxo(by_txid(utxos, PAYOUT.txid), &PAYOUT);
    assert_utxo(by_txid(utxos, B2.txid), &B2);
}

fn by_txid<'a>(rows: &'a [Value], txid: &str) -> &'a Value {
    rows.iter()
        .find(|row| string(field(row, "transactionID")) == txid)
        .unwrap_or_else(|| panic!("missing transaction {txid}"))
}

fn funding_blocks() -> Vec<Block> {
    [
        include_str!("../fixtures/chipnet-325627.block.hex"),
        include_str!("../fixtures/chipnet-325628.block.hex"),
        include_str!("../fixtures/chipnet-325629-b.block.hex"),
        include_str!("../fixtures/chipnet-325630-b2.block.hex"),
    ]
    .into_iter()
    .chain(include_str!("../fixtures/chipnet-m4e-maturity-prefix-v1.block.hex").lines())
    .enumerate()
    .map(|(offset, text)| Block::new(FLOOR + offset as u32, text))
    .collect()
}

fn winning_extension() -> Block {
    Block::new(
        325_730,
        include_str!("../fixtures/chipnet-325730-m4e-extension.block.hex"),
    )
}
