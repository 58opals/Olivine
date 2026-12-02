//! The public watch protocol through the real CLI, inherited pipes and loopback.
#![forbid(unsafe_code)]

#[allow(dead_code)]
mod common;
#[path = "watch_only/durable.rs"]
mod durable;
#[allow(dead_code)]
#[path = "../src/json.rs"]
mod fixture_json;
#[path = "watch_only/monitor.rs"]
mod monitor;
#[path = "watch_only/support.rs"]
mod support;

use fixture_json::{Limits, Value, parse};
use std::thread;
use support::{Block, Fixture, Plan, Service, assert_idle, idle_listener, scripted_peer};

const FLOOR: u32 = 325_627;
const CHECKPOINT: &str = "000000002bb8a32bd6b1022e5370b10e7dc139770d626e1a0911e6b596cf3069";
const LOSING_TIP: &str = "000000008166f0df3554caacc628f65740c09e2e4f7b9d1e5aa4b06c9be85b53";
const WINNING_TIP: &str = "00000000ba7415b7c51269c796e9e0713a1b3790544d446063cb180ab284115d";
const FORK_SCRIPT: &str = "76a914a5ef72f023487561f3611a3e8d002689547e7c7388ac";
const FLOOR_SCRIPT: &str = "76a9149c901377e13a4485529d54a7e7dfe19bd151eed588ac";

struct Coin {
    txid: &'static str,
    height: u32,
    index: u32,
    sats: u64,
    script: &'static str,
    coinbase: bool,
}

// The three fork outputs are identified in chipnet-reorg-m2d3-v1.json.
// The checkpoint output was independently decoded from the same pinned block
// bytes, including its transaction ID, script and unspent outpoint.
const A: Coin = Coin {
    txid: "d7296cceb4fc6d0bc1016e73b523a5612f419e39a3a641564993d6f6c32a16f2",
    height: 325_629,
    index: 0,
    sats: 1_001,
    script: FORK_SCRIPT,
    coinbase: true,
};
const B: Coin = Coin {
    txid: "6750a32c065999c932aeb68bddae11551c1392fda271b8edc605e4a49e952042",
    height: 325_629,
    index: 0,
    sats: 2_002,
    script: FORK_SCRIPT,
    coinbase: true,
};
const B2: Coin = Coin {
    txid: "204798b0fdd45111372f7b497ff1f0086d71c62666725f6d044c25d4fe174b7b",
    height: 325_630,
    index: 0,
    sats: 3_003,
    script: FORK_SCRIPT,
    coinbase: true,
};
const FLOOR_OUTPUT: Coin = Coin {
    txid: "14e37caa8a09fe6d5d2fee971503043de127f8b0c22b79dfd3dc159f1c214773",
    height: FLOOR,
    index: 517,
    sats: 589_820,
    script: FLOOR_SCRIPT,
    coinbase: false,
};

#[test]
fn watch_process_withholds_interrupted_reorg_and_restarts_without_state() {
    let fixture = Fixture::new();
    let checkpoint = Block::new(FLOOR, include_str!("fixtures/chipnet-325627.block.hex"));
    let shared = Block::new(325_628, include_str!("fixtures/chipnet-325628.block.hex"));
    let losing = Block::new(325_629, include_str!("fixtures/chipnet-325629-a.block.hex"));
    let winning = Block::new(325_629, include_str!("fixtures/chipnet-325629-b.block.hex"));
    let extension = Block::new(
        325_630,
        include_str!("fixtures/chipnet-325630-b2.block.hex"),
    );
    let a = [&checkpoint, &shared, &losing];
    let b = [&checkpoint, &shared, &winning, &extension];
    let plans = [
        Plan::complete(&a),
        Plan::interrupted(&b, 325_630),
        Plan::complete(&b),
        Plan::complete(&b),
        Plan::complete(&b),
    ];
    thread::scope(|scope| {
        let (address, peer) = scripted_peer(scope, &plans);
        let mut service = fixture.launch(address);
        request(&mut service, 1, "snapshot", "incomplete");
        request(&mut service, 2, "refresh", "incomplete");
        register(&mut service, 3, FLOOR, &[FORK_SCRIPT], "incomplete");

        let assert_losing = |reply: &Value| {
            assert_view(
                reply,
                325_629,
                LOSING_TIP,
                &[FORK_SCRIPT],
                1_001,
                1_001,
                &[A],
            );
        };
        assert_losing(&request(&mut service, 4, "refresh", "stale"));
        assert_losing(&request(&mut service, 5, "snapshot", "stale"));
        assert_losing(&register(
            &mut service,
            6,
            FLOOR,
            &[FORK_SCRIPT, FORK_SCRIPT],
            "stale",
        ));

        // The peer admits the winning headers and first winning body, then
        // disconnects midway through the second body.
        request(&mut service, 7, "refresh", "unavailable");
        request(&mut service, 8, "snapshot", "unavailable");
        fixture.assert_clean();
        let assert_winning = |reply: &Value| {
            assert_view(
                reply,
                325_630,
                WINNING_TIP,
                &[FORK_SCRIPT],
                5_005,
                5_005,
                &[B, B2],
            );
        };
        assert_winning(&request(&mut service, 9, "refresh", "stale"));
        assert_winning(&request(&mut service, 10, "snapshot", "stale"));

        let scripts = [FORK_SCRIPT, FLOOR_SCRIPT, FORK_SCRIPT];
        register(&mut service, 11, FLOOR, &scripts, "incomplete");
        request(&mut service, 12, "snapshot", "incomplete");
        let assert_expanded = |reply: &Value| {
            assert_view(
                reply,
                325_630,
                WINNING_TIP,
                &[FLOOR_SCRIPT, FORK_SCRIPT],
                594_825,
                5_005,
                &[B, B2, FLOOR_OUTPUT],
            );
        };
        assert_expanded(&request(&mut service, 13, "refresh", "stale"));
        request(&mut service, 14, "shutdown", "stopped");
        service.assert_exit(true);
        drop(service);
        fixture.assert_clean();

        let mut restarted = fixture.launch(address);
        request(&mut restarted, 1, "snapshot", "incomplete");
        request(&mut restarted, 2, "refresh", "incomplete");
        register(&mut restarted, 3, FLOOR, &scripts, "incomplete");
        assert_expanded(&request(&mut restarted, 4, "refresh", "stale"));
        request(&mut restarted, 5, "shutdown", "stopped");
        restarted.assert_exit(true);
        assert!(peer.join().unwrap()[1].ends_with(&[325_629, 325_630]));
    });
    fixture.assert_clean();
}

#[test]
fn watch_protocol_distinguishes_request_refusal_from_terminal_framing() {
    let fixture = Fixture::new();
    let idle_peer = idle_listener();
    let address = idle_peer.local_addr().unwrap();
    let mut service = fixture.launch(address);
    exchange(&mut service, "{", 0, "invalid");
    exchange(
        &mut service,
        r#"{"version":3,"id":1,"method":"snapshot"}"#,
        1,
        "invalid",
    );
    request(&mut service, 2, "broadcast", "unsupported");
    register(&mut service, 3, FLOOR - 1, &[FORK_SCRIPT], "unsupported");
    register(&mut service, 4, FLOOR, &[], "invalid");
    request(&mut service, 5, "snapshot", "incomplete");
    service.close_input();
    service.assert_exit(true);

    for size in [0u32, 4_097] {
        let mut service = fixture.launch(address);
        service.send(&size.to_be_bytes());
        service.assert_exit(false);
    }
    for truncated in [&[0, 0][..], &[0, 0, 0, 2, b'{'][..]] {
        let mut service = fixture.launch(address);
        service.send(truncated);
        service.close_input();
        service.assert_exit(false);
    }
    assert_idle(&idle_peer);
    fixture.assert_clean();
}

fn request(service: &mut Service, id: u32, method: &str, state: &str) -> Value {
    exchange(
        service,
        &format!(r#"{{"version":1,"id":{id},"method":"{method}"}}"#),
        id,
        state,
    )
}

fn register(service: &mut Service, id: u32, floor: u32, scripts: &[&str], state: &str) -> Value {
    // Fixed lowercase hex script operands require no JSON escaping.
    let scripts = scripts
        .iter()
        .map(|s| format!(r#""{s}""#))
        .collect::<Vec<_>>()
        .join(",");
    exchange(
        service,
        &format!(
            r#"{{"version":1,"id":{id},"method":"register","fromHeight":{floor},"scripts":[{scripts}]}}"#
        ),
        id,
        state,
    )
}

fn exchange(service: &mut Service, input: &str, id: u32, state: &str) -> Value {
    let response = service.exchange(input);
    let reply = parse(&response, Limits::WIRE).unwrap();
    assert_eq!(number(&reply, "version"), 1);
    assert_eq!(number(&reply, "id"), u64::from(id));
    assert_eq!(string(field(&reply, "state")), state);
    assert_eq!(string(field(&reply, "network")), "chipnet");
    assert_point(field(&reply, "checkpoint"), FLOOR, CHECKPOINT);
    assert_eq!(
        object(&reply).iter().any(|(k, _)| k == "view"),
        state == "stale"
    );
    reply
}

fn assert_view(
    reply: &Value,
    height: u32,
    hash: &str,
    scripts: &[&str],
    total: u64,
    immature: u64,
    expected: &[Coin],
) {
    let view = field(reply, "view");
    assert_point(field(view, "tip"), height, hash);
    assert_eq!(
        array(field(view, "scripts"))
            .iter()
            .map(string)
            .collect::<Vec<_>>(),
        scripts
    );
    assert_eq!(number(view, "satoshis"), total);
    assert_eq!(number(view, "immatureSatoshis"), immature);
    let history = array(field(view, "history"));
    let utxos = array(field(view, "utxos"));
    assert_eq!(history.len(), expected.len());
    assert_eq!(utxos.len(), expected.len());
    for coin in expected {
        let transaction = |rows: &[Value]| {
            rows.iter()
                .position(|row| string(field(row, "transactionID")) == coin.txid)
                .unwrap_or_else(|| panic!("expected transaction {}", coin.txid))
        };
        let row = &history[transaction(history)];
        assert_eq!(number(row, "height"), u64::from(coin.height));
        assert_eq!(number(row, "receivedSatoshis"), coin.sats);
        assert_eq!(number(row, "spentSatoshis"), 0);
        assert_utxo(&utxos[transaction(utxos)], coin);
    }
}

fn assert_utxo(row: &Value, coin: &Coin) {
    assert_eq!(string(field(row, "transactionID")), coin.txid);
    assert_eq!(number(row, "height"), u64::from(coin.height));
    assert_eq!(number(row, "index"), u64::from(coin.index));
    assert_eq!(number(row, "satoshis"), coin.sats);
    assert_eq!(string(field(row, "script")), coin.script);
    assert_eq!(field(row, "coinbase"), &Value::Bool(coin.coinbase));
    assert_eq!(field(row, "tokenBearing"), &Value::Bool(false));
}

fn assert_point(point: &Value, height: u32, hash: &str) {
    assert_eq!(number(point, "height"), u64::from(height));
    assert_eq!(string(field(point, "hash")), hash);
}

fn object(value: &Value) -> &[(String, Value)] {
    let Value::Object(fields) = value else {
        panic!("expected object, got {value:?}")
    };
    fields
}

fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
    &object(value)
        .iter()
        .find(|(key, _)| key == name)
        .unwrap_or_else(|| panic!("missing {name}"))
        .1
}

fn number(value: &Value, name: &str) -> u64 {
    let Value::Number(number) = field(value, name) else {
        panic!("expected numeric field {name}")
    };
    number.parse().unwrap()
}

fn string(value: &Value) -> &str {
    let Value::String(text) = value else {
        panic!("expected string, got {value:?}")
    };
    text
}

fn array(value: &Value) -> &[Value] {
    let Value::Array(rows) = value else {
        panic!("expected array, got {value:?}")
    };
    rows
}
