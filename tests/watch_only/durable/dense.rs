//! Verified deep and dense watch history survives restart and scope expansion.
use super::{
    B, B2, Block, Coin, FLOOR, FLOOR_SCRIPT, FORK_SCRIPT, Fixture, Plan, Value, array, assert_idle,
    assert_point, assert_utxo, by_txid, field, funding_blocks, idle_listener, number, register,
    request, scripted_peer, string, winning_extension,
};
use crate::FLOOR_OUTPUT;
use std::thread;

const HEIGHT: u32 = 325_731;
const TIP: &str = "0000000077beeccb1e347cd03299505f4ddfa9cf08384958964b8c2efb1dc683";
const TXID: &str = "8add7e13f7916908b643582400b980b2c4253e6dc62b7f0c48659147fc56a133";
const MINTED_SATS: u64 = 779_700;
const OUTPUTS: usize = 600;

#[test]
fn durable_watch_reopens_dense_view_and_backfills_an_additive_scope() {
    let fixture = Fixture::new();
    let store = fixture.create_store_directory();
    let idle = idle_listener();
    let idle_address = idle.local_addr().unwrap();
    let funding = funding_blocks();
    let alternate = Block::new(
        325_729,
        include_str!("../../fixtures/chipnet-325729-m4e-alternate.block.hex"),
    );
    let extension = winning_extension();
    let dense = Block::new(
        HEIGHT,
        include_str!("../../fixtures/chipnet-325731-watch-density-v2.block.hex"),
    );
    let path: Vec<_> = funding
        .iter()
        .chain([&alternate, &extension, &dense])
        .collect();
    let plans = [
        Plan::complete(&path),
        Plan::complete(&path),
        Plan::complete(&path),
        Plan::complete(&path),
    ];
    let initial = [FORK_SCRIPT];
    let expanded = [FLOOR_SCRIPT, FORK_SCRIPT];

    thread::scope(|scope| {
        let (address, peer) = scripted_peer(scope, &plans);
        let mut first = fixture.launch_durable(address, &store, true);
        register(&mut first, 1, FLOOR, &initial, "incomplete");
        request(&mut first, 2, "refresh", "incomplete");
        let ready = request(&mut first, 3, "refresh", "stale");
        assert_dense(&ready, false);
        request(&mut first, 4, "shutdown", "stopped");
        first.assert_exit(true);

        let mut offline = fixture.launch_durable(idle_address, &store, false);
        request(&mut offline, 1, "snapshot", "incomplete");
        assert_dense(&register(&mut offline, 2, FLOOR, &initial, "stale"), false);
        register(&mut offline, 3, FLOOR, &expanded, "incomplete");
        request(&mut offline, 4, "snapshot", "incomplete");
        offline.crash();
        assert_idle(&idle);

        let mut backfill = fixture.launch_durable(address, &store, false);
        register(&mut backfill, 1, FLOOR, &initial, "unsupported");
        register(&mut backfill, 2, FLOOR, &expanded, "incomplete");
        request(&mut backfill, 3, "refresh", "incomplete");
        let backfilled = request(&mut backfill, 4, "refresh", "stale");
        assert_dense(&backfilled, true);
        request(&mut backfill, 5, "shutdown", "stopped");
        backfill.assert_exit(true);

        let mut restored = fixture.launch_durable(idle_address, &store, false);
        request(&mut restored, 1, "snapshot", "incomplete");
        assert_dense(&register(&mut restored, 2, FLOOR, &expanded, "stale"), true);
        request(&mut restored, 3, "shutdown", "stopped");
        restored.assert_exit(true);
        assert_idle(&idle);

        let prefix = (FLOOR..=325_690).collect::<Vec<_>>();
        let suffix = (325_691..=HEIGHT).collect::<Vec<_>>();
        assert_eq!(
            peer.join().unwrap(),
            [prefix.clone(), suffix.clone(), prefix, suffix]
        );
    });
    fixture.assert_spool_empty();
}

fn assert_dense(reply: &Value, expanded: bool) {
    let view = field(reply, "view");
    assert_point(field(view, "tip"), HEIGHT, TIP);
    let scripts = array(field(view, "scripts"))
        .iter()
        .map(string)
        .collect::<Vec<_>>();
    let expected_scope: &[&str] = if expanded {
        &[FLOOR_SCRIPT, FORK_SCRIPT]
    } else {
        &[FORK_SCRIPT]
    };
    assert_eq!(scripts, expected_scope);
    let floor_sats = if expanded { FLOOR_OUTPUT.sats } else { 0 };
    assert_eq!(number(view, "satoshis"), 784_705 + floor_sats);
    assert_eq!(number(view, "immatureSatoshis"), MINTED_SATS);

    let history = array(field(view, "history"));
    let utxos = array(field(view, "utxos"));
    assert_eq!(history.len(), 3 + usize::from(expanded));
    assert_eq!(utxos.len(), OUTPUTS + 2 + usize::from(expanded));
    let mut history_coins = vec![&B, &B2];
    if expanded {
        history_coins.push(&FLOOR_OUTPUT);
    }
    for coin in history_coins {
        assert_history(history, coin.txid, coin.height, coin.sats);
        assert_utxo(by_txid(utxos, coin.txid), coin);
    }
    assert_history(history, TXID, HEIGHT, MINTED_SATS);
    let mut indices = [false; OUTPUTS];
    for row in utxos
        .iter()
        .filter(|row| string(field(row, "transactionID")) == TXID)
    {
        let index = usize::try_from(number(row, "index")).unwrap();
        assert!(
            index < OUTPUTS && !indices[index],
            "unique minted outpoint {index}"
        );
        indices[index] = true;
        assert_utxo(
            row,
            &Coin {
                txid: TXID,
                height: HEIGHT,
                index: index as u32,
                sats: 1_000 + index as u64,
                script: FORK_SCRIPT,
                coinbase: true,
            },
        );
    }
    assert!(indices.into_iter().all(|present| present));
}

fn assert_history(rows: &[Value], txid: &str, height: u32, sats: u64) {
    let row = by_txid(rows, txid);
    assert_eq!(number(row, "height"), u64::from(height));
    assert_eq!(number(row, "receivedSatoshis"), sats);
    assert_eq!(number(row, "spentSatoshis"), 0);
}
