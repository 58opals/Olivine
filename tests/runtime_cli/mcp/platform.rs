//! Real bridge and authority processes with disposable, offline wallet state.

use super::*;
use crate::{
    initialize::hex,
    setup::{init_wallet, start, stop_runtime, success, unlock_wallet},
};
use olivine::{hash::Sha256, schnorr, secp256k1};
use std::time::SystemTime;

const MAC: [u8; 32] = [21; 32];
const RUNNER: [u8; 32] = [22; 32];
const ACCESS: [u8; 32] = [23; 32];
const CLIENT: &str = "platform";
const INTENT: &str = "abababababababababababababababababababababababababababababababab";

fn signed(mut bytes: Vec<u8>, key: &[u8; 32]) -> Vec<u8> {
    bytes.extend_from_slice(&schnorr::sign(key, &sha256(&bytes)).unwrap());
    bytes
}

fn time() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Platform {
    root: Temporary,
    state: PathBuf,
    ids: [String; 3],
    scope: [u8; 32],
}

impl Platform {
    fn new(installation: u8, lifetime: Option<u64>) -> (Self, Process) {
        Self::with_launcher(
            installation,
            lifetime,
            sha256(&fs::read(env!("CARGO_BIN_EXE_olivine")).unwrap()),
        )
    }

    fn with_launcher(
        installation: u8,
        lifetime: Option<u64>,
        launcher: [u8; 32],
    ) -> (Self, Process) {
        let root = Temporary::new();
        let state = root.0.join("dedicated");
        init_wallet(&state, Profile::Chipnet);
        let runtime = start(&state);
        unlock_wallet(&state);
        let status =
            olivine::runtime_client::inspect_owner(&state.join("wallet"), Profile::Chipnet)
                .unwrap()
                .into_owner_status()
                .unwrap();
        let wallet = hex(&status.wallet_id.unwrap());
        let generation = hex(&status.recovery_generation.unwrap());
        let owner = |method: &str, params: &str| {
            command(&runtime_client_arguments(
                &state.join("wallet"),
                Profile::Chipnet,
                "owner",
                Some((&wallet, &generation)),
                method,
                Some(params),
            ))
        };
        let response = success(
            owner("list_accounts", &format!(r#"{{"wallet_id":"{wallet}"}}"#))
                .output()
                .unwrap(),
        );
        let response = object(&response);
        let account = string(
            &array(member(member(&response, "data"), "accounts"))[0],
            "account_id",
        )
        .to_owned();
        let expiry = lifetime.map(|seconds| time() + seconds);
        let expires_at = expiry.map_or("null".into(), |time| format!("\"{time}\""));
        let enrollment = format!(
            r#"{{"wallet_id":"{wallet}","account_id":"{account}","request_key":"{INTENT}","network":2,"capabilities":["read","receive","prepare","submit","cancel"],"expires_at":{expires_at}}}"#
        );
        let client = state.join("clients").join(CLIENT);
        fs::DirBuilder::new().mode(0o700).create(&client).unwrap();
        let output = owner("enroll_integration", &enrollment)
            .arg("--credential-dir")
            .arg(&client)
            .args(["--credential-name", "credential"])
            .output()
            .unwrap();
        let enrolled = object(&success(output));
        let integration = string(member(&enrolled, "data"), "integration_id").to_owned();
        let ids = [wallet, generation, account];
        let raw_ids: Vec<u8> = ids.iter().flat_map(|id| bytes(id)).collect();
        let mut intent = raw_ids.clone();
        intent.extend_from_slice(&bytes(INTENT));
        intent.push(1);
        private_file(&client.join("enrollment"), &intent);
        let mut connection = bytes(&integration);
        connection.extend_from_slice(&1u64.to_le_bytes());
        connection.extend_from_slice(&bytes(INTENT));
        private_file(&client.join("connection"), &connection);

        let uid = fs::metadata(&root.0).unwrap().uid();
        assert_ne!(
            uid, 0,
            "the production enrollment rejects a root installation"
        );
        let key = |key| hex(&secp256k1::public_key(key).unwrap());
        let mut scope = format!(
            r#"{{"schema":"2","isolation":"dedicated-uid","isolated_uid":"{uid}","owner":"{}","chat":"{}","platform_id":"{}","installation_id":"{}","launcher_sha256":"{}","client":"{CLIENT}","installation":"Test installation","network":"chipnet","runner_peer":"127.0.0.1:51837","mac_peer":"127.0.0.1:51838","access_signing":"{}","mac_signing":"{}","runner_signing":"{}","mac_recipient":"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a","runner_recipient":"de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f""#,
            hex(&[1; 32]),
            hex(&[2; 32]),
            hex(&[3; 32]),
            hex(&[installation; 32]),
            hex(&launcher),
            key(&ACCESS),
            key(&MAC),
            key(&RUNNER),
        );
        if let Some(expiry) = expiry {
            scope.push_str(&format!(r#","grant_expires_at":"{expiry}""#));
        }
        scope.push('}');
        private_file(&root.0.join("scope.json"), scope.as_bytes());
        let scope = sha256(scope.as_bytes());
        // Readiness is supplied by the fixture. Chain corroboration belongs
        // to a separate test. All following requests cross the real boundary.
        let stamp = time();
        let mut request = b"OLR1".to_vec();
        request.extend_from_slice(&scope);
        request.extend_from_slice(&[17; 32]);
        request.extend_from_slice(&stamp.to_be_bytes());
        request.extend_from_slice(&(stamp + 86_400).to_be_bytes());
        let request = signed(request, &RUNNER);
        private_file(&root.0.join("pairing-request"), &request);
        let mut activation = b"OLA1".to_vec();
        activation.extend_from_slice(&sha256(&request));
        activation.extend_from_slice(&[18; 48]);
        let activation = signed(activation, &MAC);
        private_file(&root.0.join("activation"), &activation);
        let activation = sha256(&activation);
        private_file(&root.0.join("ready"), &activation);
        let mut pin = Sha256::new();
        pin.update(b"olivine-setup-connection-v1\0");
        pin.update(&raw_ids);
        pin.update(&61u32.to_le_bytes());
        pin.update(&connection[..24]);
        pin.update(CLIENT.as_bytes());
        let mut initial = vec![19; 48];
        initial.extend_from_slice(&pin.finalize());
        private_file(&root.0.join("initial-session"), &initial);
        let mut binding = b"OLB2".to_vec();
        for digest in [scope, activation, sha256(&initial)] {
            binding.extend_from_slice(&digest);
        }
        binding.extend_from_slice(&raw_ids);
        private_file(&root.0.join("platform-binding"), &signed(binding, &RUNNER));
        (
            Self {
                root,
                state,
                ids,
                scope,
            },
            runtime,
        )
    }

    fn bridge(&self, label: &str) -> (Bridge, UnixListener) {
        let (mut bridge, listener) = self.raw_bridge(label);
        Self::initialize(&mut bridge);
        (bridge, listener)
    }

    fn initialize(bridge: &mut Bridge) {
        let sample = fixture();
        let frames = member(&sample, "frames");
        bridge.send(string(frames, "initialize"));
        let hello = object(&bridge.line());
        let resources = member(
            member(member(&hello, "result"), "capabilities"),
            "resources",
        );
        assert_eq!(member(resources, "subscribe"), &Value::Bool(false));
        bridge.send(string(frames, "initialized"));
    }

    fn raw_bridge(&self, label: &str) -> (Bridge, UnixListener) {
        self.raw_bridge_for(label, Path::new(env!("CARGO_BIN_EXE_olivine")))
    }

    fn raw_bridge_for(&self, label: &str, executable: &Path) -> (Bridge, UnixListener) {
        let socket = self.root.0.join(label);
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let args: [OsString; 6] = [
            "setup".into(),
            "agent-enrollment-mcp".into(),
            "--directory".into(),
            self.root.0.as_os_str().into(),
            "--access-socket".into(),
            socket.into_os_string(),
        ];
        let mut cmd = Command::new(executable);
        cmd.env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        (Bridge::spawn(cmd), listener)
    }

    fn account(&self) -> String {
        format!(
            r#""wallet_id":"{}","account_id":"{}""#,
            self.ids[0], self.ids[2]
        )
    }
}

fn send(bridge: &mut Bridge, id: &str, method: &str, args: &str) -> [u8; 32] {
    let frame = format!(
        r#"{{"jsonrpc":"2.0","id":"{id}","method":"tools/call","params":{{"name":"{method}","arguments":{args}}}}}"#
    );
    bridge.send(&(frame.clone() + "\n"));
    sha256(frame.as_bytes())
}

fn attest(
    listener: &UnixListener,
    scope: [u8; 32],
    frame: [u8; 32],
    origin: Option<(u8, u8, u8)>,
    key: &[u8; 32],
) {
    let (stream, challenge) = access_challenge(listener, scope);
    assert_eq!(&challenge[260..292], &frame);
    if let Some(origin) = origin {
        respond(stream, challenge, origin, key);
    }
}

fn access_challenge(listener: &UnixListener, scope: [u8; 32]) -> (UnixStream, [u8; 308]) {
    let mut stream = accept_wait(listener);
    let mut challenge = [0; 308];
    stream.read_exact(&mut challenge).unwrap();
    assert_eq!(&challenge[..4], b"OLP2");
    assert_eq!(&challenge[4..36], &scope);
    (stream, challenge)
}

fn accept_wait(listener: &UnixListener) -> UnixStream {
    let deadline = Instant::now() + WAIT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => return timed(stream),
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(5))
            }
            Err(error) => panic!("broker did not receive a frame challenge: {error}"),
        }
    }
}

fn respond(
    mut stream: UnixStream,
    challenge: [u8; 308],
    (caller, channel, intent): (u8, u8, u8),
    key: &[u8; 32],
) {
    let mut body = challenge.to_vec();
    for field in [[caller; 32], [channel; 32], [intent; 32]] {
        body.extend_from_slice(&field);
    }
    body.extend_from_slice(&challenge[260..292]);
    stream.write_all(&signed(body, key)[308..]).unwrap();
}

fn answer(bridge: &Bridge) -> Value {
    member(
        member(&object(&bridge.line()), "result"),
        "structuredContent",
    )
    .clone()
}

fn denied(answer: &Value) {
    assert_eq!(string(member(answer, "error"), "code"), "unavailable");
}

#[test]
fn protected_executable_selection_preserves_the_shared_grant_and_receipt_position() {
    let executable = Path::new(env!("CARGO_BIN_EXE_olivine"));
    // An independent replay may also exercise the reviewed predecessor.
    let prior = option_env!("OLIVINE_UPGRADE_TEST_PRIOR").map(Path::new);
    let original = prior.map_or([29; 32], |path| sha256(&fs::read(path).unwrap()));
    let replacement = sha256(&fs::read(executable).unwrap());
    assert_ne!(original, replacement);
    let (wallet, authority) = Platform::with_launcher(7, None, original);
    let binding = fs::read(wallet.root.0.join("platform-binding")).unwrap();
    let binding = sha256(&binding[..binding.len() - 64]);
    let records = || {
        [
            "scope.json",
            "pairing-request",
            "activation",
            "ready",
            "initial-session",
            "platform-binding",
            "dedicated/clients/platform/connection",
            "dedicated/clients/platform/enrollment",
        ]
        .map(|leaf| sha256(&fs::read(wallet.root.0.join(leaf)).unwrap()))
    };
    let original_records = records();

    let receive_args = format!(
        r#"{{{},"request_key":"{}"}}"#,
        wallet.account(),
        "37".repeat(32)
    );
    let call = |bridge: &mut Bridge, listener: &UnixListener, method, args: &str| {
        let frame = send(bridge, "update-fixture", method, args);
        attest(listener, wallet.scope, frame, Some((1, 2, 3)), &ACCESS);
        answer(bridge)
    };
    let receive = |bridge: &mut Bridge, listener: &UnixListener| {
        let reply = call(bridge, listener, "create_receive_request", &receive_args);
        assert_eq!(member(&reply, "ok"), &Value::Bool(true));
        reply
    };
    let receipts = |bridge: &mut Bridge, listener: &UnixListener, cursor: Option<&str>| {
        let cursor = cursor.map_or(String::new(), |value| format!(r#","cursor":"{value}""#));
        let reply = call(
            bridge,
            listener,
            "list_incoming_payments",
            &format!("{{{}{cursor}}}", wallet.account()),
        );
        assert_eq!(member(&reply, "ok"), &Value::Bool(true));
        string(member(&reply, "data"), "change_position").to_owned()
    };

    let baseline = prior.map(|exe| {
        let (mut bridge, socket) = wallet.raw_bridge_for("u-old", exe);
        Platform::initialize(&mut bridge);
        let observed = receive(&mut bridge, &socket);
        let cursor = receipts(&mut bridge, &socket, None);
        bridge.finish_cleanly();
        (observed, cursor)
    });

    let challenge = |listener: &UnixListener| {
        let mut stream = accept_wait(listener);
        let mut challenge = [0; 132];
        stream.read_exact(&mut challenge).unwrap();
        assert_eq!(&challenge[..4], b"OLU1");
        assert_ne!(&challenge[4..36], &[0; 32]);
        assert_eq!(&challenge[36..68], &wallet.scope);
        assert_eq!(&challenge[68..100], &binding);
        assert_eq!(&challenge[100..], &replacement);
        (stream, challenge)
    };
    let mut approval = b"OLUA".to_vec();
    approval.extend_from_slice(&wallet.scope);
    approval.extend_from_slice(&binding);
    approval.extend_from_slice(&0u64.to_be_bytes());
    approval.extend_from_slice(&original);
    approval.extend_from_slice(&1u64.to_be_bytes());
    approval.extend_from_slice(&replacement);
    approval.extend_from_slice(&[69; 32]); // Staged request supplied by the isolated fixture.
    let approved = signed(approval, &MAC);
    let committed_response = |fresh: &[u8]| {
        let mut transcript = fresh.to_vec();
        transcript.extend_from_slice(&approved[68..]);
        signed(transcript, &ACCESS)[132..].to_vec()
    };
    let refuse = |bridge: Bridge| {
        let stderr = bridge.finish_with_stderr(1);
        assert!(String::from_utf8_lossy(&stderr).contains("could not verify this installation"));
    };

    // Staging is insufficient. Neither holding the original enrollment nor
    // having the owner's approval creates a current installer selection.
    let (pending, socket) = wallet.raw_bridge("u-pending");
    let (mut stream, _) = challenge(&socket);
    stream.write_all(&approved[68..]).unwrap();
    drop(stream);
    refuse(pending);
    assert_eq!(records(), original_records);
    stop_runtime(&wallet.state, authority);

    // A restart while still staged keeps the pre-selection behavior.
    let authority = start(&wallet.state);
    unlock_wallet(&wallet.state);
    if let (Some(exe), Some((operation, cursor))) = (prior, &baseline) {
        let (mut bridge, socket) = wallet.raw_bridge_for("u-retry-old", exe);
        Platform::initialize(&mut bridge);
        assert_eq!(&receive(&mut bridge, &socket), operation);
        assert_eq!(&receipts(&mut bridge, &socket, Some(cursor)), cursor);
        bridge.finish_cleanly();
    }

    let open = |label| {
        let (mut bridge, socket) = wallet.raw_bridge(label);
        let (mut stream, fresh) = challenge(&socket);
        let approval = committed_response(&fresh);
        stream.write_all(&approval).unwrap();
        Platform::initialize(&mut bridge);
        (bridge, socket, approval)
    };
    let (mut bridge, socket, first_proof) = open("u-committed");
    let operation = receive(&mut bridge, &socket);
    let position = receipts(&mut bridge, &socket, None);
    if let Some((prior_operation, prior_position)) = baseline {
        assert_eq!(operation, prior_operation);
        assert_eq!(position, prior_position);
    }
    bridge.finish_cleanly();
    stop_runtime(&wallet.state, authority);

    let authority = start(&wallet.state);
    unlock_wallet(&wallet.state);
    let (replay, socket) = wallet.raw_bridge("u-replayed");
    let (mut stream, _) = challenge(&socket);
    stream.write_all(&first_proof).unwrap();
    drop(stream);
    refuse(replay);
    let (mut bridge, socket, _) = open("u-restarted");
    assert_eq!(receive(&mut bridge, &socket), operation);
    assert_eq!(receipts(&mut bridge, &socket, Some(&position)), position);
    assert_eq!(records(), original_records);
    bridge.finish_cleanly();
    success(crate::setup::invoke(
        &wallet.state,
        "revoke",
        &["--client", CLIENT],
        None,
    ));
    let (mut revoked, socket, _) = open("u-revoked");
    denied(&call(
        &mut revoked,
        &socket,
        "get_balance",
        &format!("{{{}}}", wallet.account()),
    ));
    revoked.finish_cleanly();
    stop_runtime(&wallet.state, authority);
}

#[test]
fn modern_shared_bridge_bounds_parallel_calls_and_reopens_with_the_original_key() {
    let (wallet, authority) = Platform::new(4, None);
    let (mut first, one) = wallet.raw_bridge("parallel");
    let (mut second, two) = wallet.raw_bridge("independent");
    let account = format!("{{{}}}", wallet.account());
    let key = "7b".repeat(32);
    let receive_args = format!(r#"{{{},"request_key":"{key}"}}"#, wallet.account());
    let calls = [
        modern::call_frame("11", "create_receive_request", &receive_args),
        modern::call_frame("12", "get_balance", &account),
        modern::call_frame("13", "get_sync_status", &account),
        modern::call_frame("14", "list_wallets", "{}"),
    ];
    let origins = [(1, 2, 3), (4, 5, 6), (7, 8, 9), (1, 2, 3)];
    let expected = calls.each_ref().map(|frame| sha256(frame.as_bytes()));
    for frame in &calls {
        modern::send(&mut first, frame);
    }
    // All four real worker connections reach the broker before any frame is
    // allowed to touch the wallet. A fifth application gets a busy reply.
    let waiting: Vec<_> = (0..4)
        .map(|_| access_challenge(&one, wallet.scope))
        .collect();
    modern::send(&mut first, &modern::frame("11", "server/discover", ""));
    modern::send(&mut first, &modern::call_frame("99", "list_wallets", "{}"));
    let busy = object(&first.line());
    let result = modern::result(&busy, "99");
    assert_eq!(
        string(member(member(result, "structuredContent"), "error"), "code"),
        "busy"
    );

    let read = modern::call_frame("12", "get_balance", &account);
    modern::send(&mut second, &read);
    attest(
        &two,
        wallet.scope,
        sha256(read.as_bytes()),
        Some(origins[1]),
        &ACCESS,
    );
    for (stream, challenge) in waiting.into_iter().rev() {
        let index = expected
            .iter()
            .position(|digest| digest.as_slice() == &challenge[260..292])
            .unwrap();
        respond(stream, challenge, origins[index], &ACCESS);
    }
    let other = object(&second.line());
    let other = member(modern::result(&other, "12"), "structuredContent");
    assert_eq!(member(other, "ok"), &Value::Bool(true));
    let mut received = std::collections::BTreeMap::new();
    for _ in 0..4 {
        let response = object(&first.line());
        let id = integer(&response, "id");
        let data = member(
            modern::result(&response, &id.to_string()),
            "structuredContent",
        );
        assert_eq!(member(data, "ok"), &Value::Bool(true));
        assert!(received.insert(id, data.clone()).is_none());
    }
    assert_eq!(
        received.keys().copied().collect::<Vec<_>>(),
        [11, 12, 13, 14]
    );
    assert_eq!(&received[&12], other);
    let retained = &received[&11];
    let lookup = format!(
        r#"{{"wallet_id":"{}","effect_kind":"create_receive_request","request_key":"{key}"}}"#,
        wallet.ids[0]
    );
    first.finish_cleanly();
    second.finish_cleanly();
    stop_runtime(&wallet.state, authority);

    let authority = start(&wallet.state);
    unlock_wallet(&wallet.state);
    let (mut bridge, listener) = wallet.raw_bridge("resumed");
    for (id, tool, args, origin) in [
        (
            "21",
            "create_receive_request",
            receive_args.as_str(),
            origins[0],
        ),
        ("22", "get_operation", lookup.as_str(), origins[0]),
        ("23", "get_operation", lookup.as_str(), origins[1]),
    ] {
        let call = modern::call_frame(id, tool, args);
        modern::send(&mut bridge, &call);
        attest(
            &listener,
            wallet.scope,
            sha256(call.as_bytes()),
            Some(origin),
            &ACCESS,
        );
        let reply = object(&bridge.line());
        let data = member(modern::result(&reply, id), "structuredContent");
        if id == "23" {
            denied(data);
        } else {
            assert_eq!(data, retained);
        }
    }
    success(crate::setup::invoke(
        &wallet.state,
        "revoke",
        &["--client", CLIENT],
        None,
    ));
    let frame = modern::call_frame("24", "get_balance", &account);
    modern::send(&mut bridge, &frame);
    attest(
        &listener,
        wallet.scope,
        sha256(frame.as_bytes()),
        Some(origins[0]),
        &ACCESS,
    );
    let reply = object(&bridge.line());
    denied(member(modern::result(&reply, "24"), "structuredContent"));
    bridge.finish_cleanly();
    stop_runtime(&wallet.state, authority);
}

#[test]
fn scoped_cancellation_cannot_retire_another_callers_wait() {
    let (wallet, authority) = Platform::new(4, None);
    stop_runtime(&wallet.state, authority);
    // Hold the actual bridge after it has authenticated the origin and
    // connected locally, with no application bytes admitted to a wallet.
    let endpoint = wallet.state.join("wallet/agent.sock");
    let held = UnixListener::bind(&endpoint).unwrap();
    fs::set_permissions(endpoint, fs::Permissions::from_mode(0o600)).unwrap();
    held.set_nonblocking(true).unwrap();
    let (mut bridge, broker) = wallet.raw_bridge("cancel");
    let request = modern::call_frame("17", "list_wallets", "{}");
    modern::send(&mut bridge, &request);
    attest(
        &broker,
        wallet.scope,
        sha256(request.as_bytes()),
        Some((1, 2, 3)),
        &ACCESS,
    );
    let mut waiting = accept_wait(&held);
    assert_eq!(string(&object(&read_frame(&mut waiting)), "type"), "hello");

    let cancel =
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":17}}"#;
    modern::send(&mut bridge, cancel);
    attest(
        &broker,
        wallet.scope,
        sha256(cancel.as_bytes()),
        Some((4, 5, 6)),
        &ACCESS,
    );
    waiting
        .set_read_timeout(Some(Duration::from_millis(175)))
        .unwrap();
    let mut probe = [0; 1];
    assert!(
        matches!(waiting.read(&mut probe), Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut))
    );

    waiting.set_read_timeout(Some(WAIT)).unwrap();
    modern::send(&mut bridge, cancel);
    attest(
        &broker,
        wallet.scope,
        sha256(cancel.as_bytes()),
        Some((1, 2, 3)),
        &ACCESS,
    );
    assert_closed(&mut waiting);
    modern::send(&mut bridge, &modern::frame("18", "ping", ""));
    modern::result(&object(&bridge.line()), "18");
    bridge.finish_cleanly();
}

#[test]
fn shared_platform_authenticates_each_frame_and_keeps_one_writer_and_grant() {
    let (wallet, authority) = Platform::new(4, None);
    let (mut first, one) = wallet.bridge("one");
    let (mut second, two) = wallet.bridge("two");
    // Different callers can also use one stdin/stdout connection.
    let read = format!("{{{}}}", wallet.account());
    let frame = send(&mut first, "a", "get_balance", &read);
    attest(&one, wallet.scope, frame, Some((1, 2, 3)), &ACCESS);
    let balance = answer(&first);
    assert_eq!(member(&balance, "ok"), &Value::Bool(true));
    let frame = send(&mut first, "b", "get_balance", &read);
    attest(&one, wallet.scope, frame, Some((4, 5, 6)), &ACCESS);
    assert_eq!(answer(&first), balance);
    let frame = send(&mut second, "c", "get_balance", &read);
    attest(&two, wallet.scope, frame, Some((4, 5, 6)), &ACCESS);
    assert_eq!(answer(&second), balance);
    for (id, origin, key) in [
        ("bare", None, &ACCESS),
        ("foreign-key", Some((4, 5, 6)), &RUNNER),
    ] {
        let frame = send(&mut first, id, "get_balance", &read);
        attest(&one, wallet.scope, frame, origin, key);
        denied(&answer(&first));
    }
    let mut contender = crate::setup::setup(&wallet.state, "serve", &["--peer", "127.0.0.1:0"]);
    assert!(!contender.output().unwrap().status.success());
    let args = format!(
        r#"{{{},"request_key":"{}"}}"#,
        wallet.account(),
        "7a".repeat(32)
    );
    let f1 = send(&mut first, "receive-one", "create_receive_request", &args);
    let f2 = send(&mut second, "receive-two", "create_receive_request", &args);
    attest(&one, wallet.scope, f1, Some((1, 2, 3)), &ACCESS);
    attest(&two, wallet.scope, f2, Some((1, 2, 3)), &ACCESS);
    let retained = answer(&first);
    assert_eq!(member(&retained, "ok"), &Value::Bool(true));
    assert_eq!(retained, answer(&second));
    first.finish_cleanly();
    second.finish_cleanly();
    stop_runtime(&wallet.state, authority);

    let authority = start(&wallet.state);
    unlock_wallet(&wallet.state);
    let (mut restarted, broker) = wallet.bridge("three");
    let frame = send(&mut restarted, "retry", "create_receive_request", &args);
    attest(&broker, wallet.scope, frame, Some((1, 2, 3)), &ACCESS);
    assert_eq!(answer(&restarted), retained);
    let key_path = wallet.state.join("clients").join(CLIENT).join("credential");
    let credential = fs::read(&key_path).unwrap();
    fs::write(&key_path, [0x56; 32]).unwrap();
    let frame = send(&mut restarted, "wrong-wallet-key", "get_balance", &read);
    attest(&broker, wallet.scope, frame, Some((1, 2, 3)), &ACCESS);
    denied(&answer(&restarted));
    fs::write(&key_path, credential).unwrap();
    let (other, second_authority) = Platform::new(8, Some(20));
    assert_ne!(wallet.ids, other.ids);
    let (mut other_bridge, other_broker) = other.bridge("four");
    let own_args = format!("{{{}}}", other.account());
    let frame = send(&mut other_bridge, "own-balance", "get_balance", &own_args);
    attest(&other_broker, other.scope, frame, Some((1, 2, 3)), &ACCESS);
    assert_eq!(member(&answer(&other_bridge), "ok"), &Value::Bool(true));
    let other_receive = format!(
        r#"{{{},"request_key":"{}"}}"#,
        other.account(),
        "7a".repeat(32)
    );
    let frame = send(
        &mut other_bridge,
        "own-receive",
        "create_receive_request",
        &other_receive,
    );
    attest(&other_broker, other.scope, frame, Some((1, 2, 3)), &ACCESS);
    let other_receive = answer(&other_bridge);
    let address =
        |result: &Value| string(member(member(result, "data"), "operation"), "address").to_owned();
    assert_ne!(address(&retained), address(&other_receive));
    let frame = send(&mut other_bridge, "foreign-wallet", "get_balance", &read);
    attest(&other_broker, other.scope, frame, Some((1, 2, 3)), &ACCESS);
    denied(&answer(&other_bridge));
    let recipient = olivine::cashaddr::encode(olivine::cashaddr::Network::Chipnet, &[2; 20]);
    let payment = format!(
        r#"{{{},"recipient":"{recipient}","amount_sat":"1000","request_key":"{}"}}"#,
        wallet.account(),
        "a4".repeat(32)
    );
    let frame = send(
        &mut other_bridge,
        "foreign-payment",
        "prepare_payment",
        &payment,
    );
    attest(&other_broker, other.scope, frame, Some((1, 2, 3)), &ACCESS);
    denied(&answer(&other_bridge));
    send(
        &mut other_bridge,
        "owner-only",
        "get_recovery_status",
        &format!(r#"{{"wallet_id":"{}"}}"#, other.ids[0]),
    );
    assert_eq!(
        integer(member(&object(&other_bridge.line()), "error"), "code"),
        -32602
    );
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        let frame = send(&mut other_bridge, "expiry", "get_balance", &own_args);
        attest(&other_broker, other.scope, frame, Some((1, 2, 3)), &ACCESS);
        let result = answer(&other_bridge);
        if member(&result, "ok") == &Value::Bool(false) {
            denied(&result);
            break;
        }
        assert!(Instant::now() < deadline, "the authentic grant must expire");
        thread::sleep(Duration::from_millis(200));
    }
    other_bridge.finish_cleanly();
    stop_runtime(&other.state, second_authority);
    success(crate::setup::invoke(
        &wallet.state,
        "revoke",
        &["--client", CLIENT],
        None,
    ));
    let frame = send(&mut restarted, "revoked", "get_balance", &read);
    attest(&broker, wallet.scope, frame, Some((1, 2, 3)), &ACCESS);
    denied(&answer(&restarted));
    restarted.finish_cleanly();
    stop_runtime(&wallet.state, authority);
}
