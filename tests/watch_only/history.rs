//! Exact history at the wire boundary for independently verified Chipnet spends.
use crate::{
    CHECKPOINT, FLOOR, Fixture, Limits, Service, Value, array, assert_point,
    common::fixture_bytes,
    durable::{funding_blocks, winning_extension},
    field, number, object, parse, register, request, string,
    support::{Block, Plan, assert_idle, idle_listener, scripted_peer},
};
use olivine::hash::Sha256;
use std::thread;

const FORK_HEIGHT: u32 = 325_731;
const WINNING_HEIGHT: u32 = 325_732;
const WATCH_SCRIPT: &str = "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac";
const MANIFEST: &[u8] = include_bytes!("../fixtures/chipnet-watch-history-v1.json");
const PAGE_ROWS: usize = 128;

#[test]
fn durable_watch_keeps_medium_history_distinct_from_utxo_density() {
    let fixture = Fixture::new();
    let store = fixture.create_store_directory();
    let common = common_path();
    let medium = medium_block();
    let path: Vec<_> = common.iter().chain([&medium]).collect();
    let plans = [Plan::complete(&path), Plan::complete(&path)];
    let manifest = parse(MANIFEST, Limits::WIRE).unwrap();
    let expected = field(field(&manifest, "stages"), "medium");

    thread::scope(|scope| {
        let (address, peer) = scripted_peer(scope, &plans);
        let mut service = fixture.launch_durable(address, &store, true);
        register(&mut service, 1, FLOOR, &[WATCH_SCRIPT], "incomplete");
        request(&mut service, 2, "refresh", "incomplete");
        let ready = request(&mut service, 3, "refresh", "stale");
        assert_history_view(&ready, expected);
        request(&mut service, 4, "shutdown", "stopped");
        service.assert_exit(true);
        assert_eq!(
            peer.join().unwrap(),
            [
                (FLOOR..=325_690).collect::<Vec<_>>(),
                (325_691..=FORK_HEIGHT).collect(),
            ]
        );
    });
    fixture.assert_spool_empty();
}

#[test]
fn durable_watch_reorg_pages_exact_history_across_offline_restart() {
    let fixture = Fixture::new();
    let store = fixture.create_store_directory();
    let idle = idle_listener();
    let idle_address = idle.local_addr().unwrap();
    let common = common_path();
    let small = Block::new(
        FORK_HEIGHT,
        include_str!("../fixtures/chipnet-watch-history-small-v1.block.hex"),
    );
    let medium = medium_block();
    let extension = Block::new(
        WINNING_HEIGHT,
        include_str!("../fixtures/chipnet-watch-history-extension-v1.block.hex"),
    );
    let losing: Vec<_> = common.iter().chain([&small]).collect();
    let winning: Vec<_> = common.iter().chain([&medium, &extension]).collect();
    let plans = [
        // Thirty-three descendants cross the selected-path bound while the
        // independent volatile header graph still has capacity.
        Plan::refused_headers(&winning[..34]),
        Plan::complete(&losing),
        Plan::complete(&losing),
        Plan::interrupted(&winning, WINNING_HEIGHT),
        Plan::complete(&winning),
        Plan::complete(&winning),
    ];
    let manifest = parse(MANIFEST, Limits::WIRE).unwrap();
    let stages = field(&manifest, "stages");
    let small_expected = field(stages, "small");
    let large_expected = field(stages, "large");

    thread::scope(|scope| {
        let (address, peer) = scripted_peer(scope, &plans);
        let mut volatile = fixture.launch(address);
        register(&mut volatile, 1, FLOOR, &[WATCH_SCRIPT], "incomplete");
        request(&mut volatile, 2, "refresh", "unsupported");
        request(&mut volatile, 3, "snapshot", "unsupported");
        request(&mut volatile, 4, "shutdown", "stopped");
        volatile.assert_exit(true);

        let mut service = fixture.launch_durable(address, &store, true);
        register(&mut service, 1, FLOOR, &[WATCH_SCRIPT], "incomplete");
        request(&mut service, 2, "refresh", "incomplete");
        let first = request(&mut service, 3, "refresh", "stale");
        assert_history_view(&first, small_expected);
        request(&mut service, 4, "refresh", "unavailable");
        request(&mut service, 5, "snapshot", "unavailable");
        snapshot_v2(&mut service, 6, "unavailable");
        request(&mut service, 7, "shutdown", "stopped");
        service.assert_exit(true);

        let mut recovering = fixture.launch_durable(address, &store, false);
        register(&mut recovering, 1, FLOOR, &[WATCH_SCRIPT], "incomplete");
        request(&mut recovering, 2, "refresh", "unsupported");
        request(&mut recovering, 3, "snapshot", "unsupported");
        let (first_generation, next_id) = assert_paged_history(&mut recovering, 4, large_expected);
        assert_eq!(
            page_generation(&snapshot_v2(&mut recovering, next_id, "page")),
            first_generation
        );
        register(
            &mut recovering,
            next_id + 1,
            FLOOR - 1,
            &[WATCH_SCRIPT],
            "unsupported",
        );
        request_page(
            &mut recovering,
            next_id + 2,
            &first_generation,
            PAGE_ROWS,
            "invalid",
        );
        let after_register = snapshot_v2(&mut recovering, next_id + 3, "page");
        let after_register = page_generation(&after_register);
        assert_ne!(after_register, first_generation);
        request(&mut recovering, next_id + 4, "refresh", "unsupported");
        request_page(
            &mut recovering,
            next_id + 5,
            after_register,
            PAGE_ROWS,
            "invalid",
        );
        let before_restart = snapshot_v2(&mut recovering, next_id + 6, "page");
        let before_restart = page_generation(&before_restart);
        assert_ne!(before_restart, after_register);
        request(&mut recovering, next_id + 7, "shutdown", "stopped");
        recovering.assert_exit(true);

        let mut offline = fixture.launch_durable(idle_address, &store, false);
        request(&mut offline, 1, "snapshot", "incomplete");
        snapshot_v2(&mut offline, 2, "incomplete");
        register(&mut offline, 3, FLOOR, &[WATCH_SCRIPT], "unsupported");
        request(&mut offline, 4, "snapshot", "unsupported");
        let (reopened_generation, next_id) = assert_paged_history(&mut offline, 5, large_expected);
        assert_ne!(reopened_generation, before_restart);
        request_page(&mut offline, next_id, before_restart, PAGE_ROWS, "invalid");
        request(&mut offline, next_id + 1, "shutdown", "stopped");
        offline.assert_exit(true);
        assert_idle(&idle);
        assert_eq!(
            peer.join().unwrap(),
            [
                vec![],
                (FLOOR..=325_690).collect(),
                (325_691..=FORK_HEIGHT).collect(),
                vec![FORK_HEIGHT, WINNING_HEIGHT],
                vec![FORK_HEIGHT, WINNING_HEIGHT],
                vec![],
            ]
        );
    });
    fixture.assert_spool_empty();
}

fn common_path() -> Vec<Block> {
    let mut common = funding_blocks();
    common.push(Block::new(
        325_729,
        include_str!("../fixtures/chipnet-325729-m4e-alternate.block.hex"),
    ));
    common.push(winning_extension());
    common
}

fn medium_block() -> Block {
    Block::new(
        FORK_HEIGHT,
        include_str!("../fixtures/chipnet-watch-history-medium-v1.block.hex"),
    )
}

fn assert_history_view(reply: &Value, expected: &Value) {
    let view = field(reply, "view");
    assert_history_summary(view, expected);
    assert_history_rows(array(field(view, "history")), expected);
    assert_history_utxos(array(field(view, "utxos")), expected);
}

fn assert_history_summary(view: &Value, expected: &Value) {
    let height = u32::try_from(number(expected, "height")).unwrap();
    assert_point(
        field(view, "tip"),
        height,
        string(field(expected, "display_hash")),
    );
    assert_eq!(
        array(field(view, "scripts")),
        [Value::String(WATCH_SCRIPT.into())]
    );
    assert_eq!(
        number(view, "satoshis"),
        number(expected, "watched_satoshis")
    );
    assert_eq!(
        number(view, "immatureSatoshis"),
        number(expected, "immature_watched_satoshis")
    );
}

fn assert_history_utxos(utxos: &[Value], expected: &Value) {
    assert_eq!(utxos.len(), 1);
    let outpoint = field(expected, "terminal_outpoint");
    let coin = &utxos[0];
    assert_eq!(field(coin, "transactionID"), field(outpoint, "txid"));
    assert_eq!(number(coin, "height"), number(expected, "height"));
    assert_eq!(number(coin, "index"), number(outpoint, "index"));
    assert_eq!(number(coin, "satoshis"), number(outpoint, "satoshis"));
    assert_eq!(string(field(coin, "script")), WATCH_SCRIPT);
    assert_eq!(field(coin, "coinbase"), &Value::Bool(false));
    assert_eq!(field(coin, "tokenBearing"), &Value::Bool(false));
}

fn assert_history_rows(history: &[Value], expected: &Value) {
    assert_eq!(history.len() as u64, number(expected, "history_rows"));
    let mut digest = Sha256::new();
    let (mut received, mut spent) = (0, 0);
    for row in history {
        let mut txid: [u8; 32] = fixture_bytes(string(field(row, "transactionID")))
            .try_into()
            .unwrap();
        txid.reverse();
        let height = u32::try_from(number(row, "height")).unwrap();
        let row_received = number(row, "receivedSatoshis");
        let row_spent = number(row, "spentSatoshis");
        digest.update(&txid);
        digest.update(&height.to_le_bytes());
        digest.update(&row_received.to_le_bytes());
        digest.update(&row_spent.to_le_bytes());
        received += row_received;
        spent += row_spent;
    }
    assert_eq!(received, number(expected, "received_satoshis"));
    assert_eq!(spent, number(expected, "spent_satoshis"));
    assert_eq!(
        digest.finalize().as_slice(),
        fixture_bytes(string(field(expected, "ordered_history_sha256")))
    );
}

fn assert_paged_history(service: &mut Service, first_id: u32, expected: &Value) -> (String, u32) {
    let first = snapshot_v2(service, first_id, "page");
    let generation = page_generation(&first);
    let history_count = usize::try_from(number(expected, "history_rows")).unwrap();
    let utxo_count = usize::try_from(number(expected, "utxos")).unwrap();
    let total = history_count + utxo_count;
    let mut history = Vec::new();
    let mut utxos = Vec::new();
    let mut next_id = first_id + 1;
    for offset in (0..total).step_by(PAGE_ROWS) {
        let continuation;
        let reply = if offset == 0 {
            &first
        } else {
            continuation = request_page(service, next_id, generation, offset, "page");
            next_id += 1;
            &continuation
        };
        assert_eq!(page_generation(reply), generation);
        let page = field(reply, "page");
        assert_eq!(number(page, "offset"), offset as u64);
        assert_eq!(number(page, "historyCount"), history_count as u64);
        assert_eq!(number(page, "utxoCount"), utxo_count as u64);
        let view = field(page, "view");
        assert_history_summary(view, expected);
        let page_history = array(field(view, "history"));
        let page_utxos = array(field(view, "utxos"));
        let expected_rows = (total - offset).min(PAGE_ROWS);
        let expected_history = history_count.saturating_sub(offset).min(PAGE_ROWS);
        assert_eq!(page_history.len(), expected_history);
        assert_eq!(page_utxos.len(), expected_rows - expected_history);
        history.extend_from_slice(page_history);
        utxos.extend_from_slice(page_utxos);
    }
    assert_history_rows(&history, expected);
    assert_history_utxos(&utxos, expected);
    (generation.to_owned(), next_id)
}

fn page_generation(reply: &Value) -> &str {
    string(field(field(reply, "page"), "generation"))
}

fn snapshot_v2(service: &mut Service, id: u32, state: &str) -> Value {
    exchange_v2(service, id, r#""method":"snapshot""#, state)
}

fn request_page(
    service: &mut Service,
    id: u32,
    generation: &str,
    offset: usize,
    state: &str,
) -> Value {
    exchange_v2(
        service,
        id,
        &format!(r#""method":"page","generation":"{generation}","offset":{offset}"#),
        state,
    )
}

fn exchange_v2(service: &mut Service, id: u32, members: &str, state: &str) -> Value {
    let bytes = service.exchange(&format!(r#"{{"version":2,"id":{id},{members}}}"#));
    let reply = parse(&bytes, Limits::WIRE).unwrap();
    assert_eq!(number(&reply, "version"), 2);
    assert_eq!(number(&reply, "id"), u64::from(id));
    assert_eq!(string(field(&reply, "network")), "chipnet");
    assert_point(field(&reply, "checkpoint"), FLOOR, CHECKPOINT);
    assert_eq!(string(field(&reply, "state")), state);
    let fields = object(&reply);
    assert_eq!(fields.len(), 5 + usize::from(state == "page"));
    assert!(!fields.iter().any(|(key, _)| key == "view"));
    assert_eq!(fields.iter().any(|(key, _)| key == "page"), state == "page");
    reply
}
