//! The foreground authority scans local blocks through the same receipt feed.

use super::{
    initialize::Temporary,
    mcp::{Bridge, Value, call_tool, fixture, member, object, string},
    setup::{
        assert_no_shell_launcher, check_native_launcher, invoke, registration_arg,
        registration_args, setup, success,
    },
    *,
};
use std::{
    io::{BufRead, BufReader},
    sync::mpsc::{self, Receiver},
};

const CHECKPOINT: &str = "000000002bb8a32bd6b1022e5370b10e7dc139770d626e1a0911e6b596cf3069";
const COMMON: &str = "00000000312c30c0e75f77982519b715bce72023fb5a2a28a3b1f8c737ef917e";
const CHECKPOINT_BODY: &str = include_str!("../fixtures/chipnet-325627.block.hex");
const COMMON_BODY: &str = include_str!("../fixtures/chipnet-325628.block.hex");
const WAIT: Duration = Duration::from_secs(20);
const POLL_INTERVAL: Duration = Duration::from_millis(125);
const HTTPS_READ_ROUTES: [&str; 6] = [
    "--https-tip",
    "https://127.0.0.1:1/info",
    "--https-headers",
    "https://127.0.0.2:1/headers",
    "--https-block",
    "https://127.0.0.1:1/block/{hash}",
];
const HTTPS_BROADCAST_ROUTE: [&str; 2] = ["--https-broadcast", "https://127.0.0.1:1/broadcast"];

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

#[track_caller]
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
        thread::sleep(POLL_INTERVAL);
    }
}

fn scan_at(page: &Value, field: &str, hash: &str) -> bool {
    let point = member(member(page, "monitor"), field);
    point != &Value::Null && string(point, "hash") == hash
}

fn rows(page: &Value) -> &[Value] {
    array(member(page, "payments"))
}

fn unlock_fifo(fifo: &Path) {
    success(
        Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(fifo)
            .output()
            .unwrap(),
    );
}

fn write_unlock_fifo(fifo: &Path, phrase: &[u8]) -> Process {
    // Use a reaped writer so a failure cannot leave a thread blocked on the
    // FIFO. The phrase goes only over stdin.
    let mut writer = Command::new("/bin/sh");
    writer
        .args(["-c", r#"exec /bin/cat > "$1""#, "unlock-fifo"])
        .arg(fifo)
        .stdin(Stdio::piped());
    let mut writer = Process::spawn(writer);
    writer
        .child
        .stdin
        .take()
        .unwrap()
        .write_all(phrase)
        .unwrap();
    writer
}

#[track_caller]
fn launch_stdio(mut launch: Command, fifo: &Path, frames: &Value) -> (Bridge, Process) {
    let writer = write_unlock_fifo(fifo, PASS);
    launch
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut bridge = Bridge::spawn(launch);
    bridge.initialize(frames);
    (bridge, writer)
}

const CHIPNET_MAGIC: [u8; 4] = [0xe2, 0xb7, 0xda, 0xaf];

fn read_peer_message(peer: &mut std::net::TcpStream) -> io::Result<(String, Vec<u8>)> {
    use olivine::hash::sha256d;

    let mut header = [0; 24];
    peer.read_exact(&mut header)?;
    assert_eq!(header[..4], CHIPNET_MAGIC);
    let length = u32::from_le_bytes(header[16..20].try_into().unwrap());
    assert!(length <= 4096, "bounded native fixture request");
    let mut body = vec![0; length as usize];
    peer.read_exact(&mut body)?;
    assert_eq!(header[20..24], sha256d(&body)[..4]);
    let command = std::str::from_utf8(&header[4..16])
        .unwrap()
        .trim_end_matches('\0');
    Ok((command.to_owned(), body))
}

fn write_peer_message(
    peer: &mut std::net::TcpStream,
    command: &str,
    body: &[u8],
) -> io::Result<()> {
    use olivine::hash::sha256d;

    let mut header = [0; 24];
    header[..4].copy_from_slice(&CHIPNET_MAGIC);
    header[4..4 + command.len()].copy_from_slice(command.as_bytes());
    header[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
    header[20..24].copy_from_slice(&sha256d(body)[..4]);
    peer.write_all(&header)?;
    peer.write_all(body)
}

fn serve_chipnet_peer(mut peer: std::net::TcpStream) -> io::Result<()> {
    use olivine::hash::sha256d;

    peer.set_nonblocking(false)?;
    peer.set_read_timeout(Some(WAIT))?;
    peer.set_write_timeout(Some(WAIT))?;
    let (command, version) = read_peer_message(&mut peer)?;
    assert_eq!(command, "version");
    let mut reply = [0; 86];
    reply[..4].copy_from_slice(&70_016_i32.to_le_bytes());
    reply[4..12].copy_from_slice(&1_u64.to_le_bytes());
    for (target, source) in reply[72..80].iter_mut().zip(&version[72..80]) {
        *target = !*source;
    }
    write_peer_message(&mut peer, "version", &reply)?;
    write_peer_message(&mut peer, "verack", &[])?;
    assert_eq!(read_peer_message(&mut peer)?, ("verack".into(), vec![]));

    let checkpoint = bytes(CHECKPOINT_BODY);
    let common = bytes(COMMON_BODY);
    let checkpoint_hash = sha256d(&checkpoint[..80]);
    let common_hash = sha256d(&common[..80]);
    let headers = [&[1], &common[..80], &[0]].concat();
    loop {
        let (command, body) = read_peer_message(&mut peer)?;
        match command.as_str() {
            "getheaders" if body.get(5..37) == Some(&checkpoint_hash) => {
                write_peer_message(&mut peer, "headers", &headers)?;
            }
            "getheaders" if body.get(5..37) == Some(&common_hash) => {
                write_peer_message(&mut peer, "headers", &[0])?;
            }
            "getdata" => {
                assert_eq!(body.len(), 37);
                assert_eq!(body[..5], [1, 2, 0, 0, 0]);
                let block = match &body[5..] {
                    hash if hash == checkpoint_hash => &checkpoint,
                    hash if hash == common_hash => &common,
                    _ => panic!("unexpected Chipnet block request"),
                };
                write_peer_message(&mut peer, "block", block)?;
            }
            "ping" => write_peer_message(&mut peer, "pong", &body)?,
            "pong" => {}
            _ => panic!("unexpected Chipnet peer request {command}"),
        }
    }
}

#[test]
fn dedicated_stdio_peer_launcher_scans_and_reopens_with_exact_argv() {
    use olivine::{
        cashaddr::{Network, decode},
        hash::sha256,
    };

    let root = Temporary::new();
    let root_path = root.0.canonicalize().unwrap();
    let parent = root_path.join("managed-project").join("wallet-state");
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&parent)
        .unwrap();
    let state = parent.join("w".repeat(181 - parent.as_os_str().as_encoded_bytes().len() - 1));
    assert_eq!(state.as_os_str().as_encoded_bytes().len(), 181);
    let refused = invoke(&state, "prepare", &[], None);
    assert_eq!(refused.status.code(), Some(1));
    let response = object(&refused.stdout);
    assert_eq!(string(&response, "code"), "prepareRefused");
    assert_eq!(
        string(&response, "message"),
        "The setup path is too long for the local socket. Choose a shorter --directory path."
    );
    assert!(!state.exists());

    let fifo = root_path.join("unlock.fifo");
    unlock_fifo(&fifo);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let (stop, stopped) = mpsc::channel::<()>();
    let peer = thread::spawn(move || {
        let mut connections = Vec::new();
        loop {
            if !matches!(stopped.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                break;
            }
            match listener.accept() {
                Ok((stream, _)) => connections.push(thread::spawn(|| serve_chipnet_peer(stream))),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("native peer fixture accept: {error}"),
            }
        }
        for connection in connections {
            if let Err(error) = connection.join().unwrap() {
                assert!(
                    matches!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ),
                    "native peer fixture connection: {error}"
                );
            }
        }
    });

    let prepared = object(&success(invoke(
        &state,
        "dedicated",
        &[
            "--profile",
            "chipnet",
            "--client",
            "checkout",
            "--peer",
            &address,
            "--stdio-unlock-fifo",
            fifo.to_str().unwrap(),
        ],
        Some(PASS),
    )));
    assert_eq!(string(&prepared, "status"), "hostRegistrationRequired");
    assert_eq!(string(&prepared, "local_grant"), "activePayments");
    assert_eq!(string(&prepared, "network_profile"), "chipnet");
    let identity = member(&prepared, "expected_identity");
    let wallet_id = string(identity, "wallet_id");
    let account_id = string(identity, "account_id");
    let launch = member(&prepared, "host_launcher");
    let command = string(launch, "command");
    let argv = registration_args(launch, &state, "checkout");
    assert_eq!(argv.len(), 12);
    assert_eq!(registration_arg(&argv, "--peer"), address);
    assert_eq!(
        registration_arg(&argv, "--stdio-unlock-fifo"),
        fifo.to_str().unwrap()
    );
    let peer_launcher = [
        "--client",
        "checkout",
        "--peer",
        &address,
        "--stdio-unlock-fifo",
        fifo.to_str().unwrap(),
    ];
    for format in [&[][..], &["--format", "json"][..]] {
        assert_eq!(
            object(&success(invoke(
                &state,
                "launcher",
                &[peer_launcher.as_slice(), format].concat(),
                None,
            ))),
            *launch
        );
    }
    assert_no_shell_launcher(&state, "checkout");
    let grants = state.join("clients");
    let grant_files = || {
        ["enrollment", "connection", "credential"]
            .map(|name| sha256(&fs::read(grants.join("checkout").join(name)).unwrap()))
    };
    let original_grant = grant_files();
    let no_sockets = || {
        for socket in ["owner.sock", "agent.sock"] {
            assert!(
                fs::symlink_metadata(state.join("wallet").join(socket))
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            );
        }
    };
    no_sockets();

    let account_query = format!(r#"{{"wallet_id":"{wallet_id}"}}"#);
    let scope = format!(r#""wallet_id":"{wallet_id}","account_id":"{account_id}""#);
    let query = format!("{{{scope}}}");
    let receive_args = format!(r#"{{{scope},"request_key":"{}"}}"#, "b4".repeat(32));
    let mut wire_tip = bytes(COMMON);
    wire_tip.reverse();
    let wire_tip = super::initialize::hex(&wire_tip);
    let mut original_request = None;
    let mut saved_cursor: Option<String> = None;
    for _ in 0..2 {
        let mut launch = Command::new(command);
        launch.args(&argv).arg("--follow-receipts");
        let (mut bridge, writer) = launch_stdio(launch, &fifo, member(&fixture(), "frames"));
        success(writer.finish());
        let accounts = tool(&mut bridge, "list_accounts", &account_query);
        let [account] = array(member(&accounts, "accounts")) else {
            panic!("expected one authenticated account");
        };
        assert_eq!(string(account, "wallet_id"), wallet_id);
        assert_eq!(string(account, "account_id"), account_id);
        assert_eq!(string(account, "policy"), "autonomous");
        assert_eq!(member(account, "network"), &Value::Number("2".into()));

        let deadline = Instant::now() + WAIT;
        loop {
            let sync = tool(&mut bridge, "get_sync_status", &query);
            let view = member(&sync, "view");
            let matches_tip = |field| {
                let point = member(view, field);
                point != &Value::Null
                    && string(point, "height") == "325628"
                    && string(point, "hash") == wire_tip
            };
            if member(view, "scan_complete") == &Value::Bool(true)
                && matches_tip("selected_tip")
                && matches_tip("scan_tip")
                && member(view, "observed_at_utc") != &Value::Null
            {
                assert_eq!(member(view, "spend_ready"), &Value::Bool(false));
                // A fresh observation of this historical header cannot make
                // the wallet current enough to spend.
                assert_eq!(string(view, "blocker"), "staleState");
                break;
            }
            assert!(Instant::now() < deadline, "native scan stalled: {sync:?}");
            thread::sleep(POLL_INTERVAL);
        }

        let reply = call_tool(
            &mut bridge,
            "receive",
            "create_receive_request",
            &receive_args,
        );
        let result = member(&reply, "result");
        let response = member(result, "structuredContent");
        assert_eq!(member(result, "isError"), &Value::Bool(false), "{reply:?}");
        assert_eq!(member(response, "ok"), &Value::Bool(true), "{reply:?}");
        let receive = member(response, "data").clone();
        let operation = member(&receive, "operation");
        assert_eq!(string(operation, "account_id"), account_id);
        assert_eq!(string(operation, "state"), "published");
        let address = string(operation, "address");
        assert!(address.starts_with("bchtest:"));
        decode(Network::Chipnet, address).unwrap();
        let request = string(operation, "operation_id");
        let filter = format!(r#"{scope},"receive_operation_id":"{request}""#);
        if let Some(original) = &original_request {
            assert_eq!(&receive, original, "exact receive request replay");
        } else {
            original_request = Some(receive);
        }

        let balance = tool(&mut bridge, "get_balance", &query);
        assert_eq!(string(&balance, "confirmed_sat"), "0");
        assert_eq!(member(&balance, "spendable_sat"), &Value::Null);
        let receipt_args = saved_cursor.as_deref().map_or_else(
            || format!("{{{filter}}}"),
            |cursor| format!(r#"{{{filter},"cursor":"{cursor}"}}"#),
        );
        let receipts = tool(&mut bridge, "list_incoming_payments", &receipt_args);
        assert!(rows(&receipts).is_empty());
        assert_eq!(member(&receipts, "next_cursor"), &Value::Null);
        let position = string(&receipts, "change_position");
        assert_eq!(position.len(), 82);
        if let Some(saved) = &saved_cursor {
            assert_eq!(position, saved);
        } else {
            saved_cursor = Some(position.to_owned());
        }
        no_sockets();
        bridge.close_input();
        let terminal = String::from_utf8(bridge.finish_with_stderr(0)).unwrap();
        assert!(
            terminal.starts_with("Incoming payments\nPeer "),
            "{terminal}"
        );
        assert!(grant_files() == original_grant, "original grant changed");
        no_sockets();
    }

    let request = string(
        member(original_request.as_ref().unwrap(), "operation"),
        "operation_id",
    );
    let journal = root_path.join("native-receipts.json");
    let writer = write_unlock_fifo(&fifo, PASS);
    success(invoke(
        &state,
        "receipt-client",
        &[
            "--client",
            "checkout",
            "--wallet-id",
            wallet_id,
            "--account-id",
            account_id,
            "--receive-operation-id",
            request,
            "--state",
            journal.to_str().unwrap(),
            "--new",
            "--once",
            "--stdio-unlock-fifo",
            fifo.to_str().unwrap(),
            "--peer",
            &address,
        ],
        None,
    ));
    success(writer.finish());
    let journal = object(&fs::read(journal).unwrap());
    assert!(array(member(&journal, "fulfillment_intents")).is_empty());
    assert_eq!(string(&journal, "cursor"), saved_cursor.as_deref().unwrap());
    assert_eq!(fs::read_dir(&grants).unwrap().count(), 1);
    assert!(grant_files() == original_grant, "original grant changed");
    no_sockets();
    stop.send(()).unwrap();
    peer.join().unwrap();
}

#[test]
fn dedicated_mainnet_stdio_preserves_profile_and_pending_scan_on_reopen() {
    let root = Temporary::new();
    let root_path = root.0.canonicalize().unwrap();
    let fifo = root_path.join("unlock.fifo");
    unlock_fifo(&fifo);
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = peer.local_addr().unwrap().to_string();
    drop(peer); // No terminal header evidence or block bodies are available.
    let route = [
        "--client",
        "checkout",
        "--peer",
        &address,
        "--stdio-unlock-fifo",
        fifo.to_str().unwrap(),
    ];
    let frames = fixture();
    for (name, fast_start) in [("checkpoint", false), ("pending", true)] {
        let state = root_path.join(name);
        let mut args = [&["--profile", "mainnet"][..], &route].concat();
        if fast_start {
            args.extend(["--scan-start", "current"]);
        }
        let output = invoke(&state, "dedicated", &args, Some(PASS));
        assert!(output.status.success(), "Mainnet {name} setup failed");
        let prepared = object(&success(output));
        assert_eq!(string(&prepared, "network_profile"), "mainnet");
        assert_eq!(string(&prepared, "local_grant"), "activePayments");
        let identity = member(&prepared, "expected_identity");
        let wallet_id = string(identity, "wallet_id");
        let account_id = string(identity, "account_id");
        let entry = member(&prepared, "host_launcher");
        let argv = registration_args(entry, &state, "checkout");
        assert_eq!(registration_arg(&argv, "--peer"), address);
        assert_eq!(
            object(&success(invoke(&state, "launcher", &route, None))),
            *entry
        );
        let no_sockets = || {
            for name in ["owner.sock", "agent.sock"] {
                assert!(
                    fs::symlink_metadata(state.join("wallet").join(name))
                        .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
                );
            }
        };
        for _ in 0..2 {
            let mut launch = Command::new(string(entry, "command"));
            launch.args(&argv);
            let (mut bridge, writer) = launch_stdio(launch, &fifo, member(&frames, "frames"));
            success(writer.finish());
            let wallets = tool(&mut bridge, "list_wallets", "{}");
            let [wallet] = array(member(&wallets, "wallets")) else {
                panic!("expected one authenticated Mainnet wallet");
            };
            assert_eq!(string(wallet, "wallet_id"), wallet_id);
            assert_eq!(member(wallet, "network"), &Value::Number("1".into()));
            assert_eq!(string(wallet, "policy"), "autonomous");
            if fast_start {
                let query = format!(r#"{{"wallet_id":"{wallet_id}","account_id":"{account_id}"}}"#);
                let balance = tool(&mut bridge, "get_balance", &query);
                assert_eq!(member(&balance, "confirmed_sat"), &Value::Null);
                assert_eq!(member(&balance, "spendable_sat"), &Value::Null);
                let query = format!(
                    r#"{{"wallet_id":"{wallet_id}","account_id":"{account_id}","request_key":"{}"}}"#,
                    "b4".repeat(32)
                );
                let reply = call_tool(&mut bridge, "receive", "create_receive_request", &query);
                let result = member(member(&reply, "result"), "structuredContent");
                let error = member(result, "error");
                assert_eq!(string(error, "code"), "staleState");
                assert_eq!(member(error, "operation_id"), &Value::Null);
            }
            no_sockets();
            bridge.close_input();
            bridge.finish(0, b"");
            no_sockets();
        }
        let snapshot = state.join("wallet/wallet.oliv");
        let before = fs::read(&snapshot).unwrap();
        let wrong = [&["--profile", "chipnet"][..], &route].concat();
        let refused = invoke(&state, "dedicated", &wrong, None);
        assert_eq!(refused.status.code(), Some(1));
        assert!(string(&object(&refused.stdout), "message").contains("not bound"));
        assert!(
            fs::read(&snapshot).unwrap() == before,
            "wrong profile changed wallet"
        );
        let retry = [
            "--profile",
            "mainnet",
            "--client",
            "checkout",
            "--stdio-unlock-fifo",
            fifo.to_str().unwrap(),
            "--discover-peers",
            "--retry-discovered-peer",
            &address,
        ];
        let refused = invoke(&state, "dedicated", &retry, None);
        assert_eq!(refused.status.code(), Some(1));
        assert!(string(&object(&refused.stdout), "message").contains("no saved discovered peer"));
        assert_eq!(fs::read(&snapshot).unwrap(), before);
        let absent = root_path.join("retry-cannot-create");
        let refused = invoke(&absent, "dedicated", &retry, None);
        assert_eq!(refused.status.code(), Some(1));
        assert!(!absent.exists());
        let witness = invoke(
            &state,
            "corroborate-tip",
            &[
                "--peer",
                &address,
                "--height",
                "970893",
                "--hash",
                "0000000000000000002d7e2e530101deda516d7e0d85e0c3df7e28dac7b858ca",
            ],
            None,
        );
        assert_eq!(witness.status.code(), Some(1));
        assert_eq!(
            string(&object(&witness.stdout), "code"),
            "publicDiscoveryNotConfigured"
        );
        no_sockets();
    }
}

#[test]
fn discovered_launcher_recovers_saved_route_without_reenrolling() {
    let root = Temporary::new();
    let directory = root.0.canonicalize().unwrap();
    let state = directory.join("wallet");
    let fifo = directory.join("unlock.fifo");
    unlock_fifo(&fifo);
    let fifo_arg = fifo.to_str().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = listener.local_addr().unwrap().to_string();
    drop(listener);
    let named = ["--client", "checkout", "--stdio-unlock-fifo", fifo_arg];
    let explicit = [&named[..], &["--peer", &peer]].concat();
    let provision = [&explicit[..], &["--profile", "mainnet"]].concat();
    let entry = object(&success(invoke(
        &state,
        "dedicated",
        &provision,
        Some(PASS),
    )));
    let entry = member(&entry, "host_launcher");
    let discover = [&named[..], &["--discover-peers"]].concat();
    for absent in [&state, &directory.join("missing")] {
        let refused = invoke(absent, "launcher", &discover, None);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
    }
    assert!(!directory.join("missing").exists());

    // The fixture models the route record after replacement, with the reply
    // discarded. Looking it up must use the existing offline authority.
    let selected = std::net::Ipv4Addr::new(8, 8, 8, 8);
    let saved = state.join("discovered-mainnet-peer-v1");
    let address = selected.to_ipv6_mapped().octets();
    private_file(&saved, &address);
    let client = state.join("clients/checkout");
    let client_records = || {
        let mut rows: Vec<_> = fs::read_dir(&client)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), fs::read(entry.path()).unwrap())
            })
            .collect();
        rows.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        rows
    };
    let before = client_records();
    let writer = write_unlock_fifo(&fifo, PASS);
    let recovered = object(&success(invoke(&state, "launcher", &discover, None)));
    success(writer.finish());
    assert_eq!(member(&recovered, "command"), member(entry, "command"));
    let old = registration_args(entry, &state, "checkout");
    let new = registration_args(&recovered, &state, "checkout");
    assert_eq!(registration_arg(&new, "--peer"), format!("{selected}:8333"));
    assert_eq!(registration_arg(&new, "--stdio-unlock-fifo"), fifo_arg);
    assert_eq!(
        registration_arg(&new, "--expected-connection"),
        registration_arg(&old, "--expected-connection")
    );
    assert!(
        client_records() == before,
        "lookup changed enrollment files"
    );

    let writer = write_unlock_fifo(&fifo, PASS);
    success(invoke(&state, "revoke", &explicit, None));
    success(writer.finish());
    let after_revocation = client_records();
    let writer = write_unlock_fifo(&fifo, PASS);
    let revoked = invoke(&state, "launcher", &discover, None);
    assert_eq!(revoked.status.code(), Some(1));
    assert!(revoked.stdout.is_empty());
    success(writer.finish());
    assert!(
        client_records() == after_revocation,
        "revoked lookup changed client files"
    );
    assert_eq!(fs::read(&saved).unwrap(), address);
}

#[test]
fn dedicated_stdio_launcher_reopens_and_scans_without_socket_endpoints() {
    let root = Temporary::new();
    let root_path = root.0.canonicalize().unwrap();
    let state = root_path.join("state");
    let source = root_path.join("blocks");
    let fifo = root_path.join("unlock.fifo");
    fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
    unlock_fifo(&fifo);
    let checkpoint = bytes(CHECKPOINT_BODY);
    let common = bytes(COMMON_BODY);
    publish_body(&source, CHECKPOINT, &checkpoint);
    publish_body(&source, COMMON, &common);
    publish(&source, "headers.bin", &common[..80]);

    let options = [
        "--profile",
        "chipnet",
        "--client",
        "checkout",
        "--stdio-unlock-fifo",
        fifo.to_str().unwrap(),
        "--receive-directory",
        source.to_str().unwrap(),
    ];
    let refused = invoke(
        &state,
        "dedicated",
        &[options.as_slice(), &["--scan-start", "current"]].concat(),
        None,
    );
    assert_eq!(refused.status.code(), Some(2));
    assert!(
        String::from_utf8(refused.stderr)
            .unwrap()
            .contains("--scan-start current")
    );
    assert!(!state.exists());

    let prepared = invoke(&state, "dedicated", &options, Some(PASS));
    assert!(
        prepared.status.success(),
        "dedicated setup failed: {}{}",
        String::from_utf8_lossy(&prepared.stdout),
        String::from_utf8_lossy(&prepared.stderr)
    );
    let prepared = object(&success(prepared));
    assert_eq!(string(&prepared, "status"), "hostRegistrationRequired");
    assert_eq!(string(&prepared, "local_grant"), "activeReadReceive");
    assert_eq!(string(&prepared, "network_profile"), "chipnet");
    let identity = member(&prepared, "expected_identity");
    let wallet_id = string(identity, "wallet_id");
    let account_id = string(identity, "account_id");
    let policy = string(&prepared, "payment_policy");
    let launcher = member(&prepared, "host_launcher");
    let argv = registration_args(launcher, &state, "checkout");
    assert_eq!(argv.len(), 12);
    assert_eq!(
        registration_arg(&argv, "--stdio-unlock-fifo"),
        fifo.to_str().unwrap()
    );
    assert_eq!(
        registration_arg(&argv, "--receive-directory"),
        source.to_str().unwrap()
    );
    let launcher_args = [
        "--client",
        "checkout",
        "--stdio-unlock-fifo",
        fifo.to_str().unwrap(),
        "--receive-directory",
        source.to_str().unwrap(),
    ];
    assert_eq!(
        object(&success(invoke(
            &state,
            "launcher",
            &[launcher_args.as_slice(), &["--format", "json"]].concat(),
            None,
        ))),
        *launcher
    );
    let native = check_native_launcher(
        &success(invoke(&state, "launcher", &launcher_args, None)),
        &state,
        "checkout",
        launcher,
    );
    assert_no_shell_launcher(&state, "checkout");
    let no_socket_endpoints = || {
        for endpoint in ["wallet/owner.sock", "wallet/agent.sock"] {
            assert_eq!(
                fs::symlink_metadata(state.join(endpoint))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
        }
    };
    no_socket_endpoints();

    let filter = format!(r#""wallet_id":"{wallet_id}","account_id":"{account_id}""#);
    let frames = fixture();
    for _ in 0..2 {
        let (mut bridge, writer) =
            launch_stdio(Command::new(&native), &fifo, member(&frames, "frames"));
        let accounts = tool(
            &mut bridge,
            "list_accounts",
            &format!(r#"{{"wallet_id":"{wallet_id}"}}"#),
        );
        success(writer.finish());
        let [account] = array(member(&accounts, "accounts")) else {
            panic!("expected one authenticated account");
        };
        assert_eq!(string(account, "wallet_id"), wallet_id);
        assert_eq!(string(account, "account_id"), account_id);
        assert_eq!(member(account, "network"), &Value::Number("2".into()));
        assert_eq!(string(account, "policy"), policy);

        let receipts = wait_page(&mut bridge, &filter, None, |page| {
            scan_at(page, "scan_tip", COMMON)
        });
        assert!(rows(&receipts).is_empty());
        let balance = tool(&mut bridge, "get_balance", &format!("{{{filter}}}"));
        assert_eq!(string(&balance, "confirmed_sat"), "0");
        assert_eq!(
            member(member(&balance, "view"), "spend_ready"),
            &Value::Bool(false)
        );
        no_socket_endpoints();

        bridge.close_input();
        bridge.finish(0, b"");
        no_socket_endpoints();
    }
}

#[test]
fn dedicated_stdio_https_launcher_keeps_the_existing_read_receive_grant() {
    use olivine::cashaddr::{Network, encode};

    let root = Temporary::new();
    let root_path = root.0.canonicalize().unwrap();
    let state = root_path.join("state");
    let source = root_path.join("blocks");
    let fifo = root_path.join("unlock.fifo");
    fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
    unlock_fifo(&fifo);
    let binding = [
        "--client",
        "checkout",
        "--stdio-unlock-fifo",
        fifo.to_str().unwrap(),
    ];
    let directory = ["--receive-directory", source.to_str().unwrap()];
    let enrolled = object(&success(invoke(
        &state,
        "dedicated",
        &[&["--profile", "chipnet"][..], &binding, &directory].concat(),
        Some(PASS),
    )));
    assert_eq!(string(&enrolled, "local_grant"), "activeReadReceive");
    let identity = member(&enrolled, "expected_identity");
    let wallet_id = string(identity, "wallet_id");
    let account_id = string(identity, "account_id");
    let original = registration_args(member(&enrolled, "host_launcher"), &state, "checkout");
    let original_pin = registration_arg(&original, "--expected-connection");
    assert_no_shell_launcher(&state, "checkout");
    let snapshot = || {
        ["connection", "credential"]
            .map(|name| fs::read(state.join("clients/checkout").join(name)).unwrap())
    };
    let stored_binding = snapshot();
    let launcher_args = [&binding[..], &HTTPS_READ_ROUTES, &HTTPS_BROADCAST_ROUTE].concat();
    let repeated = invoke(
        &state,
        "dedicated",
        &[&["--profile", "chipnet"][..], &launcher_args].concat(),
        Some(PASS),
    );
    assert_eq!(repeated.status.code(), Some(1));
    assert!(string(&object(&repeated.stdout), "message").contains("different scope"));
    assert!(
        snapshot() == stored_binding,
        "original receive credential changed"
    );
    let refuse = |state, arguments: &[&str], reason| {
        let result = invoke(state, "launcher", arguments, None);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        let error = String::from_utf8(result.stderr).unwrap();
        assert!(error.contains(reason), "{error}");
    };
    refuse(
        &state,
        &[&binding[..], &HTTPS_READ_ROUTES].concat(),
        "--https-broadcast",
    );
    refuse(
        &state,
        &[launcher_args.as_slice(), &directory].concat(),
        "Invalid setup arguments",
    );
    let mainnet = root_path.join("mainnet");
    success(invoke(
        &mainnet,
        "init",
        &["--profile", "mainnet"],
        Some(PASS),
    ));
    refuse(
        &mainnet,
        &launcher_args,
        "Mainnet HTTPS is receive-only. Omit --https-broadcast.",
    );
    assert!(!mainnet.join("clients/checkout").exists());

    let entry = object(&success(invoke(
        &state,
        "launcher",
        &[launcher_args.as_slice(), &["--format", "json"]].concat(),
        None,
    )));
    let argv = registration_args(&entry, &state, "checkout");
    assert_eq!(argv.len(), 18);
    assert_eq!(
        registration_arg(&argv, "--expected-connection"),
        original_pin
    );
    assert_eq!(
        registration_arg(&argv, "--stdio-unlock-fifo"),
        fifo.to_str().unwrap()
    );
    for [flag, url] in HTTPS_READ_ROUTES.as_chunks::<2>().0 {
        assert_eq!(registration_arg(&argv, flag), *url);
    }
    assert_eq!(
        registration_arg(&argv, "--https-broadcast"),
        HTTPS_BROADCAST_ROUTE[1]
    );
    let native = check_native_launcher(
        &success(invoke(&state, "launcher", &launcher_args, None)),
        &state,
        "checkout",
        &entry,
    );
    assert_no_shell_launcher(&state, "checkout");
    assert_eq!(snapshot(), stored_binding);

    // Offline transport: the authenticated account and grant must remain usable
    // when the configured loopback HTTPS endpoint cannot provide chain data.
    let (mut bridge, writer) =
        launch_stdio(Command::new(&native), &fifo, member(&fixture(), "frames"));
    let accounts = tool(
        &mut bridge,
        "list_accounts",
        &format!(r#"{{"wallet_id":"{wallet_id}"}}"#),
    );
    success(writer.finish());
    let [account] = array(member(&accounts, "accounts")) else {
        panic!("expected one authenticated account");
    };
    assert_eq!(string(account, "wallet_id"), wallet_id);
    assert_eq!(string(account, "account_id"), account_id);
    assert_eq!(member(account, "network"), &Value::Number("2".into()));
    let scope = format!(r#""wallet_id":"{wallet_id}","account_id":"{account_id}""#);
    let receive = tool(
        &mut bridge,
        "create_receive_request",
        &format!(r#"{{{scope},"request_key":"{}"}}"#, "b1".repeat(32)),
    );
    let request = string(member(&receive, "operation"), "operation_id");
    let receipts = tool(
        &mut bridge,
        "list_incoming_payments",
        &format!(r#"{{{scope},"receive_operation_id":"{request}"}}"#),
    );
    let monitor = member(&receipts, "monitor");
    assert_eq!(string(monitor, "source"), "https");
    assert_eq!(member(monitor, "observation_gap"), &Value::Bool(true));
    assert!(rows(&receipts).is_empty());

    let recipient = encode(Network::Chipnet, &[0x31; 20]);
    let reply = call_tool(
        &mut bridge,
        "payment-refused",
        "prepare_payment",
        &format!(
            r#"{{{scope},"request_key":"{}","recipient":"{recipient}","amount_sat":"546"}}"#,
            "b2".repeat(32),
        ),
    );
    let result = member(member(&reply, "result"), "structuredContent");
    assert_eq!(string(member(result, "error"), "code"), "unavailable");
    assert!(!state.join("wallet/owner.sock").exists());
    assert!(!state.join("wallet/agent.sock").exists());
    bridge.close_input();
    bridge.finish(0, b"");
    let switched_routes = [
        &binding[..],
        &HTTPS_READ_ROUTES,
        &["--https-broadcast", "https://127.0.0.1:1/alternate"],
    ]
    .concat();
    let switched_entry = object(&success(invoke(
        &state,
        "launcher",
        &[switched_routes.as_slice(), &["--format", "json"]].concat(),
        None,
    )));
    let switched = check_native_launcher(
        &success(invoke(&state, "launcher", &switched_routes, None)),
        &state,
        "checkout",
        &switched_entry,
    );
    assert_ne!(native, switched);
    assert_eq!(
        registration_arg(
            &registration_args(&switched_entry, &state, "checkout"),
            "--expected-connection"
        ),
        original_pin
    );
    assert_eq!(
        object(&fs::read(native.with_extension("json")).unwrap()),
        entry
    );
    assert_eq!(snapshot(), stored_binding);
}

#[test]
fn dedicated_mainnet_stdio_https_registers_receive_only() {
    let root = Temporary::new();
    let root_path = root.0.canonicalize().unwrap();
    let state = root_path.join("state");
    let fifo = root_path.join("unlock.fifo");
    unlock_fifo(&fifo);
    let source = [
        &[
            "--client",
            "checkout",
            "--stdio-unlock-fifo",
            fifo.to_str().unwrap(),
        ][..],
        &HTTPS_READ_ROUTES,
    ]
    .concat();
    let dedicated = [&["--profile", "mainnet"][..], &source].concat();
    let refused = invoke(
        &state,
        "dedicated",
        &[dedicated.as_slice(), &HTTPS_BROADCAST_ROUTE].concat(),
        None,
    );
    assert_eq!(refused.status.code(), Some(2));
    assert!(refused.stdout.is_empty());
    assert!(
        String::from_utf8(refused.stderr)
            .unwrap()
            .contains("Mainnet HTTPS is receive-only. Omit --https-broadcast.")
    );
    assert!(!state.exists());

    let fast_start = [dedicated.as_slice(), &["--scan-start", "current"]].concat();
    let initial = object(&success(invoke(
        &state,
        "dedicated",
        &fast_start,
        Some(PASS),
    )));
    assert_eq!(string(&initial, "network_profile"), "mainnet");
    assert_eq!(string(&initial, "local_grant"), "activeReadReceive");
    assert_eq!(member(&initial, "spend_ready"), &Value::Bool(false));
    let launcher = member(&initial, "host_launcher");
    let argv = registration_args(launcher, &state, "checkout");
    for [flag, value] in source.as_chunks::<2>().0 {
        assert_eq!(registration_arg(&argv, flag), *value);
    }
    assert!(!argv.contains(&"--https-broadcast"));
    let repeated = object(&success(invoke(
        &state,
        "dedicated",
        &fast_start,
        Some(PASS),
    )));
    assert_eq!(string(&repeated, "local_grant"), "activeReadReceive");
    assert_eq!(member(&repeated, "host_launcher"), launcher);
    assert_eq!(
        member(&repeated, "expected_identity"),
        member(&initial, "expected_identity")
    );
    assert_eq!(
        &object(&success(invoke(
            &state,
            "launcher",
            &[&source[..], &["--format", "json"]].concat(),
            None,
        ))),
        launcher
    );

    let pairing = root_path.join("unused-pairing");
    let funding = [
        "--pairing-directory",
        pairing.to_str().unwrap(),
        "--operation-id",
        "00000000000000000000000000000001",
    ];
    let reply = object(&success(invoke(
        &state,
        "funding-readiness",
        &[dedicated.as_slice(), &funding].concat(),
        None,
    )));
    assert_eq!(string(&reply, "status"), "fundingNotReady");
    assert_eq!(string(&reply, "reason"), "paymentRouteUnavailable");
    let Value::Object(fields) = reply else {
        panic!("expected funding result");
    };
    assert!(!fields.iter().any(|(field, _)| field == "address"));

    let identity = member(&initial, "expected_identity");
    let wallet_id = string(identity, "wallet_id");
    let account_id = string(identity, "account_id");
    let scope = format!(r#"{{"wallet_id":"{wallet_id}","account_id":"{account_id}"}}"#);
    let mut command = Command::new(string(launcher, "command"));
    command.args(&argv);
    let (mut bridge, writer) = launch_stdio(command, &fifo, member(&fixture(), "frames"));
    success(writer.finish());
    let receipts = tool(&mut bridge, "list_incoming_payments", &scope);
    assert_eq!(string(member(&receipts, "monitor"), "source"), "https");
    assert!(rows(&receipts).is_empty());
    let sync = tool(&mut bridge, "get_sync_status", &scope);
    assert_eq!(
        member(member(&sync, "view"), "spend_ready"),
        &Value::Bool(false)
    );
    let balance = tool(&mut bridge, "get_balance", &scope);
    assert_eq!(member(&balance, "confirmed_sat"), &Value::Null);
    assert_eq!(member(&balance, "spendable_sat"), &Value::Null);
    let receive = format!(
        r#"{{"wallet_id":"{wallet_id}","account_id":"{account_id}","request_key":"{}"}}"#,
        "b4".repeat(32)
    );
    let reply = call_tool(&mut bridge, "receive", "create_receive_request", &receive);
    let result = member(member(&reply, "result"), "structuredContent");
    let error = member(result, "error");
    assert_eq!(string(error, "code"), "staleState");
    assert_eq!(member(error, "operation_id"), &Value::Null);
    for name in ["owner.sock", "agent.sock"] {
        assert!(!state.join("wallet").join(name).exists());
    }
    bridge.close_input();
    bridge.finish(0, b"");
}

#[test]
fn dedicated_stdio_https_enrolls_once_and_reopens_the_original_grant() {
    let root = Temporary::new();
    let root_path = root.0.canonicalize().unwrap();
    let state = root_path.join("state");
    let fifo = root_path.join("unlock.fifo");
    unlock_fifo(&fifo);
    let binding = [
        "--client",
        "checkout",
        "--stdio-unlock-fifo",
        fifo.to_str().unwrap(),
    ];
    let without_relay = [&binding[..], &HTTPS_READ_ROUTES].concat();
    let https = [&without_relay[..], &HTTPS_BROADCAST_ROUTE].concat();
    let mixed = [&https[..], &["--peer", "127.0.0.1:1"]].concat();
    for (profile, options, reason) in [
        ("chipnet", mixed.as_slice(), "Invalid setup arguments"),
        ("chipnet", without_relay.as_slice(), "--https-broadcast"),
    ] {
        let args = [&["--profile", profile][..], options].concat();
        let refused = invoke(&state, "dedicated", &args, None);
        assert_eq!(refused.status.code(), Some(2));
        assert!(refused.stdout.is_empty());
        let error = String::from_utf8(refused.stderr).unwrap();
        assert!(error.contains(reason), "{error}");
        assert!(!state.exists());
    }

    let args = [&["--profile", "chipnet"][..], &https].concat();
    let provision = || invoke(&state, "dedicated", &args, Some(PASS));
    let initial = object(&success(provision()));
    assert_eq!(string(&initial, "wallet_state"), "created");
    assert_eq!(string(&initial, "status"), "hostRegistrationRequired");
    assert_eq!(string(&initial, "local_grant"), "activePayments");
    let identity = member(&initial, "expected_identity");
    let wallet_id = string(identity, "wallet_id");
    let account_id = string(identity, "account_id");
    let launcher = member(&initial, "host_launcher");
    let argv = registration_args(launcher, &state, "checkout");
    for [flag, value] in https.as_chunks::<2>().0 {
        assert_eq!(registration_arg(&argv, flag), *value);
    }
    assert_no_shell_launcher(&state, "checkout");

    let clients = state.join("clients");
    let grant_record = || {
        assert_eq!(fs::read_dir(&clients).unwrap().count(), 1);
        ["enrollment", "connection", "credential"]
            .map(|leaf| fs::read(clients.join("checkout").join(leaf)).unwrap())
    };
    let original_grant = grant_record();
    let account_query = format!(r#"{{"wallet_id":"{wallet_id}"}}"#);
    let balance_query = format!(r#"{{"wallet_id":"{wallet_id}","account_id":"{account_id}"}}"#);
    for reopen in [false, true] {
        if reopen {
            let repeated = object(&success(provision()));
            assert_eq!(string(&repeated, "wallet_state"), "existing");
            assert_eq!(string(&repeated, "local_grant"), "activePayments");
            assert_eq!(member(&repeated, "expected_identity"), identity);
            assert_eq!(member(&repeated, "host_launcher"), launcher);
            assert!(grant_record() == original_grant, "original grant changed");
        }
        let mut command = Command::new(string(launcher, "command"));
        command.args(&argv);
        let (mut bridge, writer) = launch_stdio(command, &fifo, member(&fixture(), "frames"));
        success(writer.finish());
        let accounts = tool(&mut bridge, "list_accounts", &account_query);
        let [account] = array(member(&accounts, "accounts")) else {
            panic!("expected one authenticated account");
        };
        assert_eq!(string(account, "wallet_id"), wallet_id);
        assert_eq!(string(account, "account_id"), account_id);
        assert_eq!(string(account, "policy"), "autonomous");
        assert_eq!(member(account, "network"), &Value::Number("2".into()));
        let balance = tool(&mut bridge, "get_balance", &balance_query);
        assert_eq!(member(&balance, "spendable_sat"), &Value::Null);
        assert!(!state.join("wallet/owner.sock").exists());
        assert!(!state.join("wallet/agent.sock").exists());
        bridge.close_input();
        bridge.finish(0, b"");
    }

    let writer = write_unlock_fifo(&fifo, PASS);
    success(invoke(&state, "revoke", &https, None));
    success(writer.finish());
    let refused = provision();
    assert_eq!(refused.status.code(), Some(1));
    assert!(string(&object(&refused.stdout), "message").contains("This client is revoked"));
    assert!(
        grant_record() == original_grant,
        "revoked grant was replaced"
    );
}

#[test]
fn dedicated_stdio_https_payment_grant_reopens_and_revokes() {
    use olivine::cashaddr::{Network, encode};

    let root = Temporary::new();
    let root_path = root.0.canonicalize().unwrap();
    let state = root_path.join("state");
    let source = root_path.join("blocks");
    let fifo = root_path.join("unlock.fifo");
    fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
    unlock_fifo(&fifo);
    let fifo_option = ["--stdio-unlock-fifo", fifo.to_str().unwrap()];
    let directory_options = ["--receive-directory", source.to_str().unwrap()];
    let read_client = ["--client", "checkout"];
    let payment_client = ["--client", "payments"];
    let original = object(&success(invoke(
        &state,
        "dedicated",
        &[
            &["--profile", "chipnet"][..],
            &read_client,
            &fifo_option,
            &directory_options,
        ]
        .concat(),
        Some(PASS),
    )));
    let identity = member(&original, "expected_identity");
    let wallet_id = string(identity, "wallet_id");
    let account_id = string(identity, "account_id");
    let scope = ["--scope", "payments", "--payment-mode", "yolo"];
    let https = [&fifo_option[..], &HTTPS_READ_ROUTES, &HTTPS_BROADCAST_ROUTE].concat();
    let run = |action, client: &[&str], args: &[&str], phrase: &[u8]| {
        let writer = write_unlock_fifo(&fifo, phrase);
        let result = invoke(&state, action, &[client, &https, args].concat(), None);
        if result.status.success() {
            success(writer.finish());
        }
        result
    };
    let fail = |output: Output, cause: &str| {
        assert!(!output.status.success() && output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains(cause), "{error}");
    };
    let status =
        |client: &[&str]| String::from_utf8(success(run("status", client, &[], PASS))).unwrap();
    let record = |name: &str| {
        let client = state.join("clients").join(name);
        ["enrollment", "connection", "credential"]
            .map(|entry| fs::read(client.join(entry)).unwrap())
    };
    let before_policy = status(&read_client);
    let revision = before_policy
        .lines()
        .find(|line| line.starts_with("Payment policy revision: "))
        .unwrap();
    let read_record = record("checkout");
    fail(
        run("connect", &payment_client, &["--scope", "payments"], PASS),
        "--payment-mode yolo",
    );
    fail(
        run("connect", &payment_client, &scope, b"wrong test passphrase"),
        "Unlock could not be confirmed",
    );
    assert!(!state.join("clients/payments").exists());
    fail(
        run("connect", &read_client, &scope, PASS),
        "different scope",
    );

    let launch = success(run("connect", &payment_client, &scope, PASS));
    let connection = object(&launch);
    let argv = registration_args(&connection, &state, "payments");
    assert_eq!(argv.len(), 18);
    let launcher = string(&connection, "command");
    let paid_record = record("payments");
    assert_eq!(
        success(run("connect", &payment_client, &scope, PASS)),
        launch
    );
    assert!(
        record("payments") == paid_record,
        "original payment credential changed"
    );
    assert_no_shell_launcher(&state, "payments");
    let granted = status(&payment_client);
    for expected in [
        "Payment policy: autonomous.",
        revision,
        "Client payments: active recorded grant. Permissions: read, receive, prepare, submit, cancel.",
    ] {
        assert!(granted.contains(expected), "{granted}");
    }

    fail(
        invoke(
            &state,
            "mcp",
            &[
                &payment_client[..],
                &[
                    "--expected-connection",
                    registration_arg(&argv, "--expected-connection"),
                ],
                &fifo_option,
                &directory_options,
            ]
            .concat(),
            None,
        ),
        "read-and-receive",
    );

    let recipient = encode(Network::Chipnet, &[0x32; 20]);
    let mut command = Command::new(launcher);
    command.args(&argv);
    let (mut bridge, writer) = launch_stdio(command, &fifo, member(&fixture(), "frames"));
    let accounts = tool(
        &mut bridge,
        "list_accounts",
        &format!(r#"{{"wallet_id":"{wallet_id}"}}"#),
    );
    success(writer.finish());
    let [account] = array(member(&accounts, "accounts")) else {
        panic!("expected one authenticated account");
    };
    assert_eq!(string(account, "account_id"), account_id);
    assert_eq!(string(account, "policy"), "autonomous");
    assert_eq!(member(account, "network"), &Value::Number("2".into()));
    let quote = call_tool(
        &mut bridge,
        "payment-coverage",
        "prepare_payment",
        &format!(
            r#"{{"wallet_id":"{wallet_id}","account_id":"{account_id}","request_key":"{}","recipient":"{recipient}","amount_sat":"546"}}"#,
            "b3".repeat(32)
        ),
    );
    let result = member(member(&quote, "result"), "structuredContent");
    assert_eq!(string(member(result, "error"), "code"), "staleState");
    bridge.close_input();
    bridge.finish(0, b"");

    success(run("revoke", &payment_client, &[], PASS));
    let first = run("status", &payment_client, &[], PASS);
    let report = std::str::from_utf8(&first.stdout).unwrap_or("");
    let writer = write_unlock_fifo(&fifo, PASS);
    let mut revoked = Command::new(launcher);
    revoked.args(&argv).env_clear().stdin(Stdio::null());
    let reopened = Process::spawn(revoked).finish();
    let error = std::str::from_utf8(&reopened.stderr).unwrap_or("");
    let status_revoked = first.status.success()
        && first.stderr.is_empty()
        && report.contains("Client payments: revoked");
    let launcher_revoked = !reopened.status.success()
        && reopened.stdout.is_empty()
        && error.contains("This client is revoked");
    if !status_revoked || !launcher_revoked {
        let grant = report
            .lines()
            .find_map(|line| line.strip_prefix("Client payments: "));
        let status = match grant {
            Some("revoked") => "revoked",
            Some(label) if label.starts_with("active recorded grant.") => "active",
            Some(label) if label.starts_with("unavailable. Owner authority is unavailable.") => {
                "ownerRequestUnavailable"
            }
            Some(label)
                if label.starts_with("unavailable. Could not inspect the selected grant.") =>
            {
                "grantReplyRefused"
            }
            Some(label) if label.starts_with("unavailable") => "unavailable",
            None if report.starts_with("Wallet authority is offline.") => "offline",
            None if !first.status.success() => "commandFailed",
            None => "noGrantLine",
            Some(_) => "otherGrant",
        };
        let refusal = match launcher_revoked {
            true => "revoked",
            false if reopened.status.success() => "acceptedEof",
            false if error.starts_with("Owner authority is unavailable.") => {
                "ownerRequestUnavailable"
            }
            false if error.starts_with("Could not inspect the selected grant.") => {
                "grantReplyRefused"
            }
            false => "otherFailure",
        };
        eprintln!("REVOKED_CLIENT_DIAGNOSTIC first_status={status} old_launcher={refusal}");
    }
    assert!(
        status_revoked,
        "first status did not report the revoked grant"
    );
    assert!(
        launcher_revoked,
        "original launcher did not refuse the revoked client"
    );
    success(writer.finish());
    let original = status(&read_client);
    assert!(
        original.contains("Client checkout: active recorded grant. Permissions: read, receive.")
    );
    assert!(original.contains(revision));
    assert!(
        record("checkout") == read_record,
        "original receive credential changed"
    );
    assert!(!state.join("wallet/owner.sock").exists());
    assert!(!state.join("wallet/agent.sock").exists());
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
        CHECKPOINT_BODY,
        COMMON_BODY,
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

    check_receipt_client(&root.0, &state, &source, wallet, account, request);
}

fn check_receipt_client(
    root: &Path,
    state: &Path,
    source: &Path,
    wallet: &str,
    account: &str,
    request: &str,
) {
    let root = root.canonicalize().unwrap();
    let fifo = root.join("consumer-unlock");
    unlock_fifo(&fifo);
    let options = [
        "--stdio-unlock-fifo",
        fifo.to_str().unwrap(),
        "--receive-directory",
        source.to_str().unwrap(),
    ];
    let launcher = object(&success(invoke(
        state,
        "launcher",
        &[["--client", "mcp", "--format", "json"].as_slice(), &options].concat(),
        None,
    )));
    let argv = registration_args(&launcher, state, "mcp");
    for [flag, value] in options.as_chunks::<2>().0 {
        assert_eq!(registration_arg(&argv, flag), *value);
    }
    let request_args = [
        "--wallet-id",
        wallet,
        "--account-id",
        account,
        "--receive-operation-id",
        request,
        "--once",
    ];
    let consume = |file: &Path, extra: &[&str]| {
        let flags = [
            request_args.as_slice(),
            &options,
            &["--state", file.to_str().unwrap()],
            extra,
        ]
        .concat();
        invoke(state, "receipt-client", &flags, None)
    };

    let legacy = root.join("old.sqlite");
    let sqlite = b"SQLite format 3\0retained fulfillment state";
    let wal = legacy.with_file_name("old.sqlite-wal");
    private_file(&legacy, sqlite);
    private_file(&wal, b"retained pending data");
    let refusal = consume(&legacy, &["--new"]);
    assert_eq!(refusal.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refusal.stderr).contains("Legacy SQLite"));
    assert_eq!(fs::read(&legacy).unwrap(), sqlite);
    assert_eq!(fs::read(&wal).unwrap(), b"retained pending data");

    let journal = root.join("receipts.json");
    let poll = |extra: &[&str]| {
        let writer = write_unlock_fifo(&fifo, PASS);
        success(consume(&journal, extra));
        success(writer.finish());
        assert!(!state.join("wallet/agent.sock").exists());
        fs::read(&journal).unwrap()
    };
    let saved = poll(&["--new"]);
    let data = object(&saved);
    assert_eq!(string(&data, "wallet_id"), wallet);
    assert_eq!(string(&data, "account_id"), account);
    assert_eq!(string(&data, "receive_operation_id"), request);
    let intents = array(member(&data, "fulfillment_intents"));
    assert_eq!(intents.len(), 2);
    for deposit in [WINNER, EXTENSION] {
        let intent = intents
            .iter()
            .find(|intent| string(intent, "txid") == deposit.txid)
            .expect("confirmed outpoint must have a durable intent");
        assert_eq!(string(intent, "output_index"), "0");
        assert_eq!(string(intent, "amount_sat"), deposit.amount);
    }
    assert_eq!(poll(&[]), saved, "clean resume changed the state");
    let cursor = string(&data, "cursor");
    assert_eq!(cursor.len(), 82);
    let stale = String::from_utf8(saved.clone())
        .unwrap()
        .replace(cursor, &"ff".repeat(41));
    fs::write(&journal, stale).unwrap();
    assert_eq!(
        poll(&[]),
        saved,
        "snapshot fallback duplicated a saved intent"
    );
    println!(
        "Receipt client: two confirmed outpoints, durable stale-cursor recovery, SQLite preserved"
    );
}
