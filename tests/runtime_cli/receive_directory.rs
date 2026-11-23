//! The foreground authority scans local blocks through the same receipt feed.

use super::{
    initialize::Temporary,
    mcp::{Bridge, Value, call_tool, fixture, member, string},
    setup::{invoke, setup, success},
    *,
};
use std::{
    io::{BufRead, BufReader},
    sync::mpsc::{self, Receiver},
};

const CHECKPOINT: &str = "000000002bb8a32bd6b1022e5370b10e7dc139770d626e1a0911e6b596cf3069";
const COMMON: &str = "00000000312c30c0e75f77982519b715bce72023fb5a2a28a3b1f8c737ef917e";
const WAIT: Duration = Duration::from_secs(20);

// Selected blocks and outpoints pinned in chipnet-reorg-m2d3-v1.json.
const LOSING: Deposit = Deposit {
    height: "325629",
    hash: "000000008166f0df3554caacc628f65740c09e2e4f7b9d1e5aa4b06c9be85b53",
    txid: "d7296cceb4fc6d0bc1016e73b523a5612f419e39a3a641564993d6f6c32a16f2",
    amount: "1001",
};
const WINNER: Deposit = Deposit {
    height: "325629",
    hash: "000000007a6a6734f997416daf3916813ae2fa3188c9c4beca39a355b7a2f61e",
    txid: "6750a32c065999c932aeb68bddae11551c1392fda271b8edc605e4a49e952042",
    amount: "2002",
};
const EXTENSION: Deposit = Deposit {
    height: "325630",
    hash: "00000000ba7415b7c51269c796e9e0713a1b3790544d446063cb180ab284115d",
    txid: "204798b0fdd45111372f7b497ff1f0086d71c62666725f6d044c25d4fe174b7b",
    amount: "3003",
};

struct Deposit {
    height: &'static str,
    hash: &'static str,
    txid: &'static str,
    amount: &'static str,
}

impl Deposit {
    fn check(&self, row: &Value, request: &str, confirmations: &str) {
        assert_eq!(string(row, "txid"), self.txid);
        assert_eq!(string(row, "output_index"), "0");
        assert_eq!(string(row, "amount_sat"), self.amount);
        assert_eq!(member(row, "token_bearing"), &Value::Bool(false));
        assert_eq!(string(row, "receive_operation_id"), request);
        assert_eq!(string(row, "confirmations"), confirmations);
        if confirmations == "0" {
            assert_eq!(string(row, "evidence"), "confirmationRemoved");
            assert_eq!(member(row, "block"), &Value::Null);
        } else {
            assert_eq!(string(row, "evidence"), "confirmed");
            assert_eq!(string(member(row, "block"), "hash"), self.hash);
            assert_eq!(string(member(row, "block"), "height"), self.height);
        }
    }

    fn confirmed(&self, count: u8) -> String {
        format!(
            "{} sat  {}:0  confirmed  confirmations {count}  block {} {}",
            self.amount, self.txid, self.height, self.hash
        )
    }
}

fn publish(directory: &Path, name: &str, bytes: &[u8]) {
    let staging = directory.with_extension("next");
    private_file(&staging, bytes);
    fs::rename(staging, directory.join(name)).unwrap();
}

fn publish_body(directory: &Path, hash: &str, bytes: &[u8]) {
    publish(directory, &format!("{hash}.bin"), bytes);
}

fn start_directory(state: &Path, directory: &Path) -> Process {
    let mut authority = Process::spawn(setup(
        state,
        "serve",
        &["--receive-directory", directory.to_str().unwrap()],
    ));
    let deadline = Instant::now() + WAIT;
    while !state.join("wallet/agent.sock").exists() {
        if authority.child.try_wait().unwrap().is_some() {
            panic!(
                "block-directory authority exited early: {}",
                String::from_utf8_lossy(&authority.finish().stderr)
            );
        }
        assert!(
            Instant::now() < deadline,
            "block-directory authority did not bind"
        );
        thread::sleep(Duration::from_millis(10));
    }
    success(invoke(state, "unlock", &[], Some(PASS)));
    authority
}

fn mcp(state: &Path) -> Bridge {
    let mut command = setup(state, "mcp", &[]);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut bridge = Bridge::spawn(command);
    bridge.initialize(member(&fixture(), "frames"));
    bridge
}

fn tool(bridge: &mut Bridge, method: &str, arguments: &str) -> Value {
    let reply = call_tool(bridge, method, method, arguments);
    let response = member(member(&reply, "result"), "structuredContent");
    assert_eq!(member(response, "ok"), &Value::Bool(true), "{reply:?}");
    member(response, "data").clone()
}

fn array(value: &Value) -> &[Value] {
    let Value::Array(values) = value else {
        panic!("expected array: {value:?}");
    };
    values
}

fn page(bridge: &mut Bridge, filter: &str, cursor: Option<&str>) -> Value {
    let args = cursor.map_or_else(
        || format!("{{{filter}}}"),
        |cursor| format!(r#"{{{filter},"cursor":"{cursor}"}}"#),
    );
    let result = tool(bridge, "list_incoming_payments", &args);
    let monitor = member(&result, "monitor");
    assert_eq!(string(monitor, "source"), "directory");
    assert_eq!(member(monitor, "observation_gap"), &Value::Bool(true));
    result
}

fn wait_page(
    bridge: &mut Bridge,
    filter: &str,
    cursor: Option<&str>,
    ready: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = Instant::now() + WAIT;
    loop {
        let result = page(bridge, filter, cursor);
        if ready(&result) {
            return result;
        }
        assert!(
            Instant::now() < deadline,
            "unexpected final receipt page: {result:?}"
        );
        thread::sleep(Duration::from_millis(75));
    }
}

fn scan_at(page: &Value, field: &str, hash: &str) -> bool {
    let point = member(member(page, "monitor"), field);
    point != &Value::Null && string(point, "hash") == hash
}

fn rows(page: &Value) -> &[Value] {
    array(member(page, "payments"))
}

struct Follower {
    child: Child,
    stdout: Receiver<String>,
    reader: Option<JoinHandle<()>>,
}

impl Follower {
    fn start(state: &Path, request: &str) -> Self {
        let mut child = setup(
            state,
            "receipts",
            &["--follow", "--receive-operation-id", request],
        )
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, receiver) = mpsc::channel();
        let reader = thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if sender.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            stdout: receiver,
            reader: Some(reader),
        }
    }

    fn expect(&self, expected: &str) -> String {
        self.expect_without(expected, None)
    }

    fn expect_without(&self, expected: &str, duplicate: Option<&str>) -> String {
        let deadline = Instant::now() + WAIT;
        let mut seen = Vec::new();
        loop {
            let line = self
                .stdout
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|error| panic!("waiting for {expected:?}: {error}; saw {seen:?}"));
            if line == expected {
                return line;
            }
            assert_ne!(Some(line.as_str()), duplicate, "duplicate terminal receipt");
            assert!(
                !line.contains("awaiting confirmation"),
                "directory source emitted a provisional observation: {line}"
            );
            seen.push(line);
        }
    }
}

impl Drop for Follower {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.reader.take().unwrap().join().unwrap();
    }
}

#[test]
fn directory_block_receipts_survive_reorg_and_restart_in_terminal_and_mcp() {
    let root = Temporary::new();
    let state = root.0.join("state");
    let source = root.0.join("blocks");
    fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
    let source = source.canonicalize().unwrap();
    success(invoke(
        &state,
        "init",
        &["--profile", "chipnet"],
        Some(PASS),
    ));
    // This published empty vault derives the fork fixture's matching script
    // when its real receive grant allocates the first child.
    fs::write(
        state.join("wallet/wallet.oliv"),
        include_bytes!("../fixtures/enable-wallet-v1/data/chipnet--E--envelope.bin"),
    )
    .unwrap();
    fs::write(state.join("wallet/owner.bootstrap"), OWNER).unwrap();

    let [checkpoint, common, losing, winner, extension] = [
        include_str!("../fixtures/chipnet-325627.block.hex"),
        include_str!("../fixtures/chipnet-325628.block.hex"),
        include_str!("../fixtures/chipnet-325629-a.block.hex"),
        include_str!("../fixtures/chipnet-325629-b.block.hex"),
        include_str!("../fixtures/chipnet-325630-b2.block.hex"),
    ]
    .map(bytes);
    publish_body(&source, CHECKPOINT, &checkpoint);
    publish_body(&source, COMMON, &common);
    publish(&source, "headers.bin", &common[..80]);
    let authority = start_directory(&state, &source);
    success(invoke(&state, "connect", &[], None));
    let mut bridge = mcp(&state);
    let wallets = tool(&mut bridge, "list_wallets", "{}");
    let wallet = string(&array(member(&wallets, "wallets"))[0], "wallet_id");
    let accounts = tool(
        &mut bridge,
        "list_accounts",
        &format!(r#"{{"wallet_id":"{wallet}"}}"#),
    );
    let account = string(&array(member(&accounts, "accounts"))[0], "account_id");
    let scope = format!(r#""wallet_id":"{wallet}","account_id":"{account}""#);
    let receive = tool(
        &mut bridge,
        "create_receive_request",
        &format!(r#"{{{scope},"request_key":"{}"}}"#, "bb".repeat(32)),
    );
    let request = string(member(&receive, "operation"), "operation_id");
    let filter = format!(r#"{scope},"receive_operation_id":"{request}""#);
    let terminal = Follower::start(&state, request);
    terminal.expect("Waiting for payment.");
    let empty = wait_page(&mut bridge, &filter, None, |page| {
        scan_at(page, "scan_tip", COMMON)
    });
    assert!(rows(&empty).is_empty());
    let initial_cursor = string(&empty, "change_position");

    let refused = invoke(
        &state,
        "set-payment-mode",
        &[
            "--mode",
            "owner-approval",
            "--expected-policy-revision",
            "1",
            "--request-key",
            &"bc".repeat(32),
        ],
        None,
    );
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(refused.stderr).unwrap().trim(),
        "Unavailable."
    );
    let after_refusal = tool(
        &mut bridge,
        "list_accounts",
        &format!(r#"{{"wallet_id":"{wallet}"}}"#),
    );
    assert_eq!(
        string(&array(member(&after_refusal, "accounts"))[0], "policy"),
        "autonomous"
    );

    let new_headers = [&common[..80], &losing[..80]].concat();
    publish(&source, "headers.bin", &new_headers);
    let missing = wait_page(&mut bridge, &filter, Some(initial_cursor), |page| {
        scan_at(page, "verified_tip", LOSING.hash)
            && string(member(page, "monitor"), "peer") == "offline"
    });
    assert!(scan_at(&missing, "scan_tip", COMMON));
    assert!(rows(&missing).is_empty());

    // A syntactically intact body with the right header but the wrong Merkle
    // commitment must not publish the otherwise matching transaction output.
    let mut corrupt = losing.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    publish_body(&source, LOSING.hash, &corrupt);
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let invalid = page(&mut bridge, &filter, Some(initial_cursor));
        assert!(rows(&invalid).is_empty());
        assert!(scan_at(&invalid, "scan_tip", COMMON));
        thread::sleep(Duration::from_millis(75));
    }

    publish_body(&source, LOSING.hash, &losing);
    let first = wait_page(&mut bridge, &filter, Some(initial_cursor), |page| {
        scan_at(page, "scan_tip", LOSING.hash)
            && string(member(page, "monitor"), "peer") == "online"
    });
    let [deposit] = rows(&first) else {
        panic!("expected one block-first receipt: {first:?}");
    };
    LOSING.check(deposit, request, "1");
    println!("Terminal: {}", terminal.expect(&LOSING.confirmed(1)));
    let saved_cursor = string(&first, "change_position");
    publish_body(&source, LOSING.hash, &losing);
    publish(&source, "headers.bin", &new_headers);
    let duplicate = wait_page(&mut bridge, &filter, Some(saved_cursor), |page| {
        member(member(page, "monitor"), "last_checked_utc")
            .ne(member(member(&first, "monitor"), "last_checked_utc"))
    });
    assert!(rows(&duplicate).is_empty());
    assert_eq!(string(&duplicate, "change_position"), saved_cursor);

    publish_body(&source, WINNER.hash, &winner);
    publish_body(&source, EXTENSION.hash, &extension);
    publish(
        &source,
        "headers.bin",
        &[&common[..80], &winner[..80], &extension[..80]].concat(),
    );
    let replaced = wait_page(&mut bridge, &filter, Some(saved_cursor), |page| {
        scan_at(page, "scan_tip", EXTENSION.hash)
    });
    let sync = tool(&mut bridge, "get_sync_status", &format!("{{{scope}}}"));
    let view = member(&sync, "view");
    assert_eq!(member(view, "scan_complete"), &Value::Bool(true));
    assert_eq!(member(view, "spend_ready"), &Value::Bool(false));
    let [detached, admitted, extended] = rows(&replaced) else {
        panic!("expected one detachment and two confirmed receipts: {replaced:?}");
    };
    LOSING.check(detached, request, "0");
    WINNER.check(admitted, request, "2");
    EXTENSION.check(extended, request, "1");
    let removal = format!(
        "{} sat  {}:0  confirmation removed  confirmations 0",
        LOSING.amount, LOSING.txid
    );
    let removed = terminal.expect_without(&removal, Some(&LOSING.confirmed(1)));
    println!("Terminal: {removed}");
    println!("Terminal: {}", terminal.expect(&WINNER.confirmed(2)));
    println!("Terminal: {}", terminal.expect(&EXTENSION.confirmed(1)));

    bridge.close_input();
    bridge.finish(0, b"");
    drop(terminal);
    success(invoke(&state, "stop", &[], None));
    assert!(authority.finish().status.success());
    let authority = start_directory(&state, &source);
    let mut bridge = mcp(&state);
    let resumed = page(&mut bridge, &filter, Some(saved_cursor));
    assert_eq!(rows(&resumed), rows(&replaced));
    assert_eq!(
        string(&resumed, "change_position"),
        string(&replaced, "change_position")
    );
    for row in rows(&resumed) {
        println!(
            "MCP after restart: {}:{} {} sat {} ({} confirmations)",
            string(row, "txid"),
            string(row, "output_index"),
            string(row, "amount_sat"),
            string(row, "evidence"),
            string(row, "confirmations")
        );
    }
    let terminal = Follower::start(&state, request);
    terminal.expect(&removal);
    terminal.expect(&WINNER.confirmed(2));
    terminal.expect(&EXTENSION.confirmed(1));
    drop(terminal);
    bridge.close_input();
    bridge.finish(0, b"");
    success(invoke(&state, "stop", &[], None));
    assert!(authority.finish().status.success());
}
