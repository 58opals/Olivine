//! Real MCP executable pipes, checked Unix exchanges and isolated authority.
use super::{initialize::Temporary, *};
use olivine::{hash::sha256, hmac::hmac_sha256};
use std::{
    io::{BufRead, BufReader},
    process::ChildStdin,
    sync::mpsc::{self, Receiver},
};

#[path = "../../src/json.rs"]
mod fixture_json;
pub(super) use fixture_json::Value;
use fixture_json::{Limits, encode, parse};

const ARGV: &[u8] = include_bytes!("../fixtures/runtime-mcp-argv-v1.json");
const STDIO: &[u8] = include_bytes!("../fixtures/runtime-mcp-stdio-v2.json");
const HELP: &[u8] = include_bytes!("../fixtures/runtime-mcp-help-v1.txt");
const WAIT: Duration = Duration::from_secs(8);

pub(super) fn object(data: &[u8]) -> Value {
    parse(data, Limits::WIRE).unwrap()
}

pub(super) fn member<'a>(object: &'a Value, key: &str) -> &'a Value {
    let Value::Object(fields) = object else {
        panic!("expected object with {key}")
    };
    &fields.iter().find(|(name, _)| name == key).unwrap().1
}

fn array(value: &Value) -> &[Value] {
    let Value::Array(values) = value else {
        panic!("expected array")
    };
    values
}

fn text(value: &Value) -> &str {
    let Value::String(text) = value else {
        panic!("expected string")
    };
    text
}

pub(super) fn string<'a>(object: &'a Value, key: &str) -> &'a str {
    text(member(object, key))
}

fn integer(object: &Value, key: &str) -> i32 {
    let Value::Number(number) = member(object, key) else {
        panic!("expected integer {key}")
    };
    number.parse().unwrap()
}

fn named<'a>(rows: &'a Value, key: &str, name: &str) -> &'a Value {
    array(rows)
        .iter()
        .find(|row| string(row, key) == name)
        .unwrap()
}

pub(super) fn fixture() -> Value {
    assert_eq!(
        sha256(STDIO).as_slice(),
        bytes("937c2ea56f460e2a052d0f913911f21c9e39eaccab8c212b6116d39c6416f636"),
    );
    object(STDIO)
}

fn actual_argv(row: &Value, state: &Path) -> Vec<OsString> {
    bytes(string(row, "argv_hex"))
        .split(|byte| *byte == 0x1f)
        .map(|arg| {
            if arg == b"$STATE" {
                state.as_os_str().to_owned()
            } else {
                OsString::from_vec(arg.to_vec())
            }
        })
        .collect()
}

#[test]
fn exact_native_argv_and_help_expectations_run_before_input_or_authority() {
    assert_eq!(
        sha256(ARGV).as_slice(),
        bytes("9de5e2e8ef37e406755544705f2ac5a8f97e6da2d7a731a5396dcb43e2453fe9"),
    );
    let fixture = object(ARGV);
    let help = member(&fixture, "help");
    assert_eq!(
        sha256(HELP).as_slice(),
        bytes(string(member(help, "successor"), "sha256"))
    );
    let root = Temporary::new();
    let missing_state = root.0.join("absent");
    let cases = array(member(&fixture, "cases"));
    assert_eq!(cases.len(), 39);
    for row in cases {
        let mut cmd = command(&actual_argv(row, &missing_state));
        cmd.current_dir(&root.0);
        match string(row, "condition") {
            "unclosed-stdin-malformed-env-missing-state" => {
                cmd.stdin(Stdio::piped())
                    .env("OLIVINE_CREDENTIAL_KEY", "invalid");
            }
            "unclosed-stdin-no-credentials" => {
                cmd.stdin(Stdio::piped());
            }
            "empty-stdin-eof-no-credentials-missing-state" => {
                cmd.stdin(Stdio::null());
            }
            other => panic!("unknown argv fixture condition {other}"),
        }
        let stdout = match string(row, "stdout") {
            "@H8@" => super::inspect::cases::mcp_help(super::inspect::cases::HELP),
            literal => literal.as_bytes(),
        };
        assert_output(
            Process::spawn(cmd).finish(),
            integer(row, "exit"),
            stdout,
            string(row, "stderr").as_bytes(),
            string(row, "id"),
        );
        assert!(fs::read_dir(&root.0).unwrap().next().is_none());
    }
    let successors = array(member(help, "exact_prior_successors"));
    assert_eq!(successors.len(), 13);
    for row in successors {
        let mut cmd = command(&actual_argv(row, &missing_state));
        cmd.stdin(Stdio::piped());
        assert_output(
            Process::spawn(cmd).finish(),
            integer(help, "exit"),
            super::inspect::cases::mcp_help(super::inspect::cases::HELP),
            string(help, "stderr").as_bytes(),
            string(row, "id"),
        );
    }
}

fn bridge_command(directory: &Path, profile: Profile, wallet: &str, recovery: &str) -> Command {
    let mut cmd = command(&[
        "runtime".into(),
        "mcp".into(),
        "--profile".into(),
        name(profile).into(),
        "--state-dir".into(),
        directory.as_os_str().to_owned(),
        "--wallet-id".into(),
        wallet.into(),
        "--recovery-generation".into(),
        recovery.into(),
    ]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn read_line(reader: &mut impl BufRead) -> Vec<u8> {
    let mut frame = Vec::new();
    reader
        .take(wire::MAX_FRAME_BYTES as u64 + 2)
        .read_until(b'\n', &mut frame)
        .unwrap();
    if !frame.is_empty() {
        assert!(frame.len() <= wire::MAX_FRAME_BYTES + 1, "bounded stdout");
        assert_eq!(frame.last(), Some(&b'\n'), "complete stdout frame");
    }
    frame
}

pub(super) struct Bridge {
    child: Child,
    input: Option<ChildStdin>,
    frames: Option<(Receiver<Vec<u8>>, JoinHandle<()>)>,
    stderr: Option<JoinHandle<Vec<u8>>>,
}

impl Bridge {
    pub(super) fn spawn(mut cmd: Command) -> Self {
        let mut child = cmd.spawn().unwrap();
        let input = child.stdin.take();
        let stderr = Some(collect(child.stderr.take().unwrap()));
        let frames = child.stdout.take().map(|stdout| {
            let (tx, rx) = mpsc::sync_channel(32);
            let reader = thread::spawn(move || {
                let mut stdout = BufReader::new(stdout);
                loop {
                    let frame = read_line(&mut stdout);
                    if frame.is_empty() || tx.send(frame).is_err() {
                        break;
                    }
                }
            });
            (rx, reader)
        });
        Self {
            child,
            input,
            frames,
            stderr,
        }
    }

    fn send(&mut self, frame: &str) {
        self.input
            .as_mut()
            .unwrap()
            .write_all(frame.as_bytes())
            .unwrap();
    }

    #[track_caller]
    fn line(&self) -> Vec<u8> {
        self.reply("unspecified request")
    }

    #[track_caller]
    fn reply(&self, request: &str) -> Vec<u8> {
        let started = Instant::now();
        match self.frames.as_ref().unwrap().0.recv_timeout(WAIT) {
            Ok(frame) => frame,
            Err(error) => panic!(
                "MCP reply to {request} after {:?}: {error}",
                started.elapsed()
            ),
        }
    }

    #[track_caller]
    fn expect(&self, frame: &str) {
        assert_eq!(self.line(), frame.as_bytes(), "exact protocol stdout");
    }

    #[track_caller]
    pub(super) fn initialize(&mut self, frames: &Value) {
        self.send(string(frames, "initialize"));
        assert_eq!(
            self.reply("initialize"),
            initialize_reply(frames),
            "exact initialize stdout"
        );
        self.send(string(frames, "initialized"));
    }

    pub(super) fn close_input(&mut self) {
        drop(self.input.take());
    }

    pub(super) fn finish(self, code: i32, stderr: &[u8]) {
        assert_eq!(self.finish_with_stderr(code), stderr);
    }

    pub(super) fn finish_with_stderr(mut self, code: i32) -> Vec<u8> {
        let deadline = Instant::now() + WAIT;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "MCP child did not retire with actual pipes"
            );
            thread::sleep(Duration::from_millis(2));
        };
        assert_eq!(status.code(), Some(code));
        if let Some((frames, reader)) = self.frames.take() {
            assert!(
                matches!(
                    frames.recv_timeout(WAIT),
                    Err(mpsc::RecvTimeoutError::Disconnected)
                ),
                "unexpected trailing stdout frame or open output pipe"
            );
            reader.join().unwrap();
        }
        self.stderr.take().unwrap().join().unwrap()
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

struct LocalEndpoint {
    root: Temporary,
    listener: UnixListener,
}

impl LocalEndpoint {
    fn new() -> Self {
        let root = Temporary::new();
        let socket = root.0.join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(socket, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self { root, listener }
    }

    fn accept(&self) -> UnixStream {
        let deadline = Instant::now() + WAIT;
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => return timed(stream),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "bridge did not connect");
                    thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("fixture socket accept: {error}"),
            }
        }
    }

    fn assert_idle(&self) {
        assert!(
            matches!(self.listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
            "unexpected additional local connection"
        );
        assert!(!self.root.0.join("owner.sock").exists());
        assert!(!self.root.0.join("wallet.lock").exists());
    }
}

fn timed(stream: UnixStream) -> UnixStream {
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    stream
}

fn synthetic_command(endpoint: &LocalEndpoint, profile: Profile, auth: &Value) -> Command {
    let pins = member(auth, "pins");
    let mut cmd = bridge_command(
        &endpoint.root.0,
        profile,
        string(pins, "wallet_id"),
        string(pins, "recovery_generation"),
    );
    let Value::Object(env) = member(auth, "synthetic_env") else {
        panic!("fixture credential environment")
    };
    cmd.envs(env.iter().map(|(name, value)| (name, text(value))));
    cmd
}

fn replace_once(raw: &str, expected: &str, observed: &str) -> String {
    assert_eq!(raw.matches(expected).count(), 1, "{expected}");
    raw.replacen(expected, observed, 1)
}

fn frozen_frame(value: &Value) -> Vec<u8> {
    let raw = bytes(string(value, "framed_hex"));
    let payload = string(value, "payload").as_bytes();
    assert_eq!(&raw[..4], &(payload.len() as u32).to_be_bytes());
    assert_eq!(&raw[4..], payload);
    raw
}

fn proof(key: &[u8], label: &[u8], transcript: &[u8]) -> String {
    super::initialize::hex(&hmac_sha256(key, &[label, transcript].concat()))
}

// This peer does not use Olivine's client/server auth transcript or frame
// encoders. Frozen Python vectors pin the independent byte layout and MACs.
fn challenge(stream: &mut UnixStream, auth: &Value, id: &str, accepts: bool) {
    let static_hello = member(auth, "hello");
    let static_hello_payload = string(static_hello, "payload");
    let _ = frozen_frame(static_hello);
    let actual_hello = read_frame(stream);
    let actual_hello = std::str::from_utf8(&actual_hello).unwrap();
    let static_hello_value = object(static_hello_payload.as_bytes());
    let actual_hello_value = object(actual_hello.as_bytes());
    let original_nonce = string(&static_hello_value, "client_nonce");
    let actual_nonce = string(&actual_hello_value, "client_nonce");
    assert_eq!(bytes(actual_nonce).len(), 32);
    assert_eq!(
        actual_hello,
        replace_once(static_hello_payload, original_nonce, actual_nonce)
    );
    let row = named(member(auth, "vectors"), "id", id);
    let frozen = member(row, "challenge");
    let _ = frozen_frame(frozen);
    let challenge_payload = string(frozen, "payload");
    let challenge_value = object(challenge_payload.as_bytes());
    let static_server = string(&challenge_value, "server_proof");
    let mut transcript = bytes(string(row, "transcript_hex"));
    assert_eq!(transcript.len(), 179);
    assert_eq!(&transcript[115..147], bytes(original_nonce));
    let key = bytes(string(
        member(auth, "synthetic_env"),
        "OLIVINE_CREDENTIAL_KEY",
    ));
    let mut expected_static_server = proof(&key, b"server\0", &transcript);
    if id == "bad-server-mac" {
        let mut mac = bytes(&expected_static_server);
        mac[0] ^= 1;
        expected_static_server = super::initialize::hex(&mac);
    }
    assert_eq!(static_server, expected_static_server);
    let expected_auth = member(row, "authenticate");
    let static_client = proof(&key, b"client\0", &transcript);
    if expected_auth != &Value::Null {
        let _ = frozen_frame(expected_auth);
        assert_eq!(
            string(expected_auth, "payload"),
            format!(r#"{{"version":1,"type":"authenticate","client_proof":"{static_client}"}}"#)
        );
    }
    transcript[115..147].copy_from_slice(&bytes(actual_nonce));
    let mut server_proof = proof(&key, b"server\0", &transcript);
    if id == "bad-server-mac" {
        let mut mac = bytes(&server_proof);
        mac[0] ^= 1;
        server_proof = super::initialize::hex(&mac);
    }
    let actual_challenge = replace_once(challenge_payload, original_nonce, actual_nonce);
    let actual_challenge = replace_once(&actual_challenge, static_server, &server_proof);
    write_frame(stream, actual_challenge.as_bytes());
    if accepts {
        let actual_auth = read_frame(stream);
        let client_proof = proof(&key, b"client\0", &transcript);
        assert_eq!(
            actual_auth,
            replace_once(
                string(expected_auth, "payload"),
                &static_client,
                &client_proof
            )
            .as_bytes()
        );
    } else {
        assert_closed(stream);
    }
}

fn assert_closed(stream: &mut UnixStream) {
    match stream.read(&mut [0u8; 1]) {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => {
            panic!("expected retired local descriptor without an application prefix, got {other:?}")
        }
    }
}

fn assert_no_application(stream: &mut UnixStream) {
    stream.set_nonblocking(true).unwrap();
    assert!(
        matches!(stream.read(&mut [0u8; 1]), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );
    stream.set_nonblocking(false).unwrap();
}

fn application_request(stream: &mut UnixStream, auth: &Value) {
    stream
        .write_all(&frozen_frame(member(auth, "ready")))
        .unwrap();
    let expected = member(auth, "local_request");
    let _ = frozen_frame(expected);
    assert_eq!(read_frame(stream), string(expected, "payload").as_bytes());
}

fn canonical(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(canonical),
        Value::Object(fields) => {
            fields.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
            fields.iter_mut().for_each(|(_, value)| canonical(value));
        }
        _ => {}
    }
}

fn interface_inventory() -> Value {
    parse(
        include_bytes!("../../Documentation/References/interfaces.json"),
        Limits::SNAPSHOT,
    )
    .unwrap()
}

fn initialize_reply(frames: &Value) -> Vec<u8> {
    let inventory = interface_inventory();
    let instructions = encode(member(&inventory, "mcp_server_instructions"), Limits::WIRE)
        .expect("bounded server instructions");
    let retained = string(frames, "initialize_reply")
        .strip_suffix("}}\n")
        .expect("initialize result is the last object");
    let current = replace_once(
        retained,
        r#""version":"0.1.0""#,
        r#""version":"0.1.0-rc.5""#,
    );
    let current = replace_once(
        &current,
        r#""capabilities":{"tools":{"listChanged":false}}"#,
        r#""capabilities":{"tools":{"listChanged":false},"resources":{"subscribe":true}}"#,
    );
    [
        current.as_bytes(),
        b",\"instructions\":",
        &instructions,
        b"}}\n",
    ]
    .concat()
}

fn assert_catalogue(frame: &[u8], frames: &Value) {
    let inventory = interface_inventory();
    let reference = member(frames, "catalogue_reply_reference");
    let mut expected = member(&inventory, "tool_catalogue").clone();
    let Value::Array(descriptors) = &mut expected else {
        panic!("expected frozen tool catalogue")
    };
    assert_eq!(descriptors.len(), 14);
    for descriptor in descriptors {
        let Value::Object(fields) = descriptor else {
            panic!("expected tool descriptor")
        };
        let previous = fields.len();
        fields.retain(|(key, _)| key != string(reference, "remove_only"));
        assert_eq!(fields.len(), previous - 1);
    }
    let mut expected = Value::Object(vec![
        ("jsonrpc".into(), Value::String("2.0".into())),
        ("id".into(), member(reference, "id").clone()),
        (
            "result".into(),
            Value::Object(vec![("tools".into(), expected)]),
        ),
    ]);
    let mut actual = object(frame);
    canonical(&mut actual);
    canonical(&mut expected);
    assert_eq!(
        actual, expected,
        "one exact catalogue page, without next cursor"
    );
}

#[test]
fn discovery_and_refusals_have_only_protocol_stdout_without_a_local_connection() {
    let fixture = fixture();
    let frames = member(&fixture, "frames");
    let endpoint = LocalEndpoint::new();
    let auth = member(&fixture, "auth");
    // Valid synthetic credentials and a listening endpoint make an
    // unexpected connection observable even though none is needed.
    let mut bridge = Bridge::spawn(synthetic_command(&endpoint, Profile::Mainnet, auth));
    bridge.initialize(frames);
    bridge.send(string(frames, "catalogue"));
    let catalogue = bridge.line();
    assert_catalogue(&catalogue, frames);
    let catalogue = object(&catalogue);
    let tools = member(member(&catalogue, "result"), "tools");
    for name in [
        "synchronize_account",
        "create_receive_request",
        "request_funding_address",
        "prepare_payment",
        "submit_payment",
        "cancel_operation",
        "get_operation",
    ] {
        // Check the description independently of the schema, which a host may simplify.
        let description = string(named(tools, "name", name), "description");
        for fragment in [
            "request_key",
            "32 OS-random bytes",
            "64 lowercase hexadecimal",
            "original",
        ] {
            assert!(description.contains(fragment), "{name} lacks {fragment}");
        }
        if name != "get_operation" {
            assert!(
                description.contains("before sending"),
                "{name} must explain when to retain the request"
            );
        }
    }
    for (input, expected) in [
        ("before_cancel_ping", "before_cancel_pong"),
        ("malformed", "malformed_reply"),
        ("owner_call", "owner_call_reply"),
        ("bad_arguments", "bad_arguments_reply"),
    ] {
        bridge.send(string(frames, input));
        bridge.expect(string(frames, expected));
    }
    for (index, key) in [
        "\"readable-request-key\"".to_owned(),
        format!("\"{}\"", "a".repeat(63)),
        format!("\"{}\"", "a".repeat(65)),
        format!("\"{}\"", "A".repeat(64)),
        format!("\"{}\"", "g".repeat(64)),
        "123".to_owned(),
    ]
    .into_iter()
    .enumerate()
    {
        for (method, scope) in [
            (
                "create_receive_request",
                format!(r#""account_id":"{ACCOUNT}""#),
            ),
            (
                "request_funding_address",
                format!(r#""account_id":"{ACCOUNT}""#),
            ),
            (
                "get_operation",
                r#""effect_kind":"create_receive_request""#.to_owned(),
            ),
        ] {
            let arguments = format!(r#"{{"wallet_id":"{WALLET}",{scope},"request_key":{key}}}"#);
            let id = format!("invalid-key-{index}-{method}");
            let response = call_tool(&mut bridge, &id, method, &arguments);
            let error = member(&response, "error");
            assert_eq!(integer(error, "code"), -32602);
            assert_eq!(string(error, "message"), "Invalid params");
            endpoint.assert_idle();
        }
    }
    endpoint.assert_idle();
    bridge.close_input();
    bridge.finish(0, b"");
    endpoint.assert_idle();

    let pins = member(auth, "pins");
    let mut no_credential = Bridge::spawn(bridge_command(
        &endpoint.root.0,
        Profile::Mainnet,
        string(pins, "wallet_id"),
        string(pins, "recovery_generation"),
    ));
    no_credential.initialize(frames);
    no_credential.send(string(frames, "unavailable_call"));
    no_credential.expect(string(frames, "unavailable_reply"));
    no_credential.close_input();
    no_credential.finish(0, b"");
    endpoint.assert_idle();
}

#[test]
fn real_bridge_uses_both_pinned_profiles_and_refuses_unverified_context() {
    let fixture = fixture();
    let frames = member(&fixture, "frames");
    let auth = member(&fixture, "auth");
    for (profile, vector) in [
        (Profile::Mainnet, "accepted-mainnet"),
        (Profile::Chipnet, "accepted-chipnet"),
    ] {
        let endpoint = LocalEndpoint::new();
        let mut bridge = Bridge::spawn(synthetic_command(&endpoint, profile, auth));
        bridge.initialize(frames);
        bridge.send(string(frames, "positive_call"));
        let mut stream = endpoint.accept();
        challenge(&mut stream, auth, vector, true);
        assert_no_application(&mut stream);
        application_request(&mut stream, auth);
        stream
            .write_all(&frozen_frame(member(auth, "local_reply")))
            .unwrap();
        bridge.expect(string(frames, "positive_reply"));
        assert_closed(&mut stream);
        endpoint.assert_idle();
        bridge.close_input();
        bridge.finish(0, b"");
    }
    for vector in [
        "wrong-network-for-mainnet",
        "wrong-wallet",
        "wrong-recovery",
        "wrong-generation",
        "bad-server-mac",
        "wrong-client-key",
    ] {
        let endpoint = LocalEndpoint::new();
        let mut cmd = synthetic_command(&endpoint, Profile::Mainnet, auth);
        if vector == "wrong-client-key" {
            cmd.env("OLIVINE_CREDENTIAL_KEY", "ee".repeat(32));
        }
        let mut bridge = Bridge::spawn(cmd);
        bridge.initialize(frames);
        bridge.send(string(frames, "unavailable_call"));
        let mut stream = endpoint.accept();
        challenge(
            &mut stream,
            auth,
            if vector == "wrong-client-key" {
                "accepted-mainnet"
            } else {
                vector
            },
            false,
        );
        bridge.expect(string(frames, "unavailable_reply"));
        endpoint.assert_idle();
        bridge.close_input();
        bridge.finish(0, b"");
    }
}

#[test]
fn full_authenticated_bad_reply_differs_from_truncated_transport() {
    let fixture = fixture();
    let frames = member(&fixture, "frames");
    let auth = member(&fixture, "auth");
    for (wire_reply, full) in [
        (frozen_frame(member(auth, "wrong_correlation")), true),
        (
            bytes(string(auth, "complete_malformed_reply_framed_hex")),
            true,
        ),
        (bytes(string(auth, "incomplete_reply_framed_hex")), false),
    ] {
        let endpoint = LocalEndpoint::new();
        let mut bridge = Bridge::spawn(synthetic_command(&endpoint, Profile::Mainnet, auth));
        bridge.initialize(frames);
        let (input, expected) = if full {
            ("internal_call", "internal_reply")
        } else {
            ("unavailable_call", "unavailable_reply")
        };
        bridge.send(string(frames, input));
        let mut stream = endpoint.accept();
        challenge(&mut stream, auth, "accepted-mainnet", true);
        application_request(&mut stream, auth);
        stream.write_all(&wire_reply).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        bridge.expect(string(frames, expected));
        assert_closed(&mut stream);
        bridge.send(string(frames, "after_cancel_ping"));
        bridge.expect(string(frames, "after_cancel_pong"));
        bridge.close_input();
        bridge.finish(0, b"");
        endpoint.assert_idle();
    }
    for prefix in array(member(auth, "partial_ready_framed_hex")) {
        let endpoint = LocalEndpoint::new();
        let mut bridge = Bridge::spawn(synthetic_command(&endpoint, Profile::Mainnet, auth));
        bridge.initialize(frames);
        bridge.send(string(frames, "unavailable_call"));
        let mut stream = endpoint.accept();
        challenge(&mut stream, auth, "accepted-mainnet", true);
        stream.write_all(&bytes(text(prefix))).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        bridge.expect(string(frames, "unavailable_reply"));
        assert_closed(&mut stream);
        bridge.close_input();
        bridge.finish(0, b"");
        endpoint.assert_idle();
    }
}

fn held_exchange(
    bridge: &mut Bridge,
    endpoint: &LocalEndpoint,
    frames: &Value,
    auth: &Value,
) -> UnixStream {
    bridge.send(string(frames, "negative_zero_call"));
    let mut stream = endpoint.accept();
    challenge(&mut stream, auth, "accepted-mainnet", true);
    assert_no_application(&mut stream);
    stream
}

fn ping(bridge: &mut Bridge, frames: &Value, request: &str, result: &str) {
    bridge.send(string(frames, request));
    bridge.expect(string(frames, result));
}

fn next_read_after_cancel(
    bridge: &mut Bridge,
    endpoint: &LocalEndpoint,
    frames: &Value,
) -> (UnixStream, String) {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut attempt = 0;
    loop {
        let id = format!("after-retirement-{attempt}");
        let call = replace_once(
            string(frames, "positive_call"),
            r#""id":"ok""#,
            &format!(r#""id":"{id}""#),
        );
        bridge.send(&call);
        loop {
            assert!(
                Instant::now() < deadline,
                "retired worker did not release its slot"
            );
            match endpoint.listener.accept() {
                Ok((stream, _)) => {
                    let expected = replace_once(
                        string(frames, "positive_reply"),
                        r#""id":"ok""#,
                        &format!(r#""id":"{id}""#),
                    );
                    return (timed(stream), expected);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("fixture socket accept: {error}"),
            }
            match bridge.frames.as_ref().unwrap().0.try_recv() {
                Ok(frame) => {
                    let busy = replace_once(
                        string(frames, "busy_reply"),
                        r#""id":"busy""#,
                        &format!(r#""id":"{id}""#),
                    );
                    assert_eq!(
                        frame,
                        busy.as_bytes(),
                        "only safe Busy before retirement finishes"
                    );
                    attempt += 1;
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => thread::sleep(Duration::from_millis(2)),
                Err(mpsc::TryRecvError::Disconnected) => panic!("bridge retired unexpectedly"),
            }
        }
    }
}

#[test]
fn cancellation_and_overlap_are_ordered_while_local_ready_is_withheld() {
    let fixture = fixture();
    let frames = member(&fixture, "frames");
    let auth = member(&fixture, "auth");
    let endpoint = LocalEndpoint::new();
    let mut bridge = Bridge::spawn(synthetic_command(&endpoint, Profile::Mainnet, auth));
    bridge.initialize(frames);
    let mut stream = held_exchange(&mut bridge, &endpoint, frames, auth);
    bridge.send(string(frames, "string_zero_cancel"));
    ping(
        &mut bridge,
        frames,
        "before_cancel_ping",
        "before_cancel_pong",
    );
    assert_no_application(&mut stream);
    bridge.send(string(frames, "busy_call"));
    bridge.expect(string(frames, "busy_reply"));
    endpoint.assert_idle();

    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let cancelled = Instant::now();
    bridge.send(string(frames, "numeric_zero_cancel"));
    ping(
        &mut bridge,
        frames,
        "after_cancel_ping",
        "after_cancel_pong",
    );
    assert_closed(&mut stream);
    assert!(
        cancelled.elapsed() < Duration::from_secs(3),
        "cancellation must beat the auth timeout"
    );
    // Descriptor closure can precede the controller consuming the worker
    // event. An explicit read with a fresh ID may still receive safe Busy.
    let (mut stream, expected) = next_read_after_cancel(&mut bridge, &endpoint, frames);
    challenge(&mut stream, auth, "accepted-mainnet", true);
    application_request(&mut stream, auth);
    stream
        .write_all(&frozen_frame(member(auth, "local_reply")))
        .unwrap();
    bridge.expect(&expected);
    assert_closed(&mut stream);
    bridge.close_input();
    bridge.finish(0, b"");
    endpoint.assert_idle();
}

#[test]
fn live_duplicate_and_incomplete_eof_retire_a_held_exchange() {
    let fixture = fixture();
    let frames = member(&fixture, "frames");
    let auth = member(&fixture, "auth");
    let duplicate = string(frames, "positive_zero_duplicate_call");
    let unknown_tool = replace_once(duplicate, "list_wallets", "unknown_tool");
    for (input, exit, stderr) in [
        (duplicate, 1, FAILURE),
        (unknown_tool.as_str(), 1, FAILURE),
        (string(frames, "unterminated_tool"), 0, b"".as_slice()),
    ] {
        let endpoint = LocalEndpoint::new();
        let mut bridge = Bridge::spawn(synthetic_command(&endpoint, Profile::Mainnet, auth));
        bridge.initialize(frames);
        let mut stream = held_exchange(&mut bridge, &endpoint, frames, auth);
        bridge.send(input);
        if exit == 0 {
            bridge.close_input();
        }
        bridge.finish(exit, stderr);
        assert_closed(&mut stream);
        endpoint.assert_idle();
    }
}

#[test]
fn broken_stdout_retires_a_held_exchange_while_stdin_is_open() {
    let fixture = fixture();
    let frames = member(&fixture, "frames");
    let auth = member(&fixture, "auth");
    let endpoint = LocalEndpoint::new();
    let (reader, writer) = io::pipe().unwrap();
    let (frame_tx, frame_rx) = mpsc::sync_channel(1);
    let (close_tx, close_rx) = mpsc::sync_channel(1);
    let sink = thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        frame_tx.send(read_line(&mut reader)).unwrap();
        close_rx.recv_timeout(WAIT).unwrap();
        drop(reader);
    });
    let mut cmd = synthetic_command(&endpoint, Profile::Mainnet, auth);
    cmd.stdout(Stdio::from(writer));
    let mut bridge = Bridge::spawn(cmd);
    bridge.send(string(frames, "initialize"));
    assert_eq!(
        frame_rx.recv_timeout(WAIT).unwrap(),
        initialize_reply(frames),
    );
    bridge.send(string(frames, "initialized"));
    let mut stream = held_exchange(&mut bridge, &endpoint, frames, auth);
    close_tx.send(()).unwrap();
    sink.join().unwrap();
    bridge.send(string(frames, "after_cancel_ping"));
    bridge.finish(1, FAILURE);
    assert_closed(&mut stream);
    endpoint.assert_idle();
}

#[test]
fn oversized_input_retires_without_waiting_for_newline_or_touching_local_authority() {
    let fixture = fixture();
    let auth = member(&fixture, "auth");
    let endpoint = LocalEndpoint::new();
    let mut bridge = Bridge::spawn(synthetic_command(&endpoint, Profile::Mainnet, auth));
    let mut input = bridge.input.take().unwrap();
    let writer = thread::spawn(move || {
        let result = input.write_all(&vec![b'x'; wire::MAX_FRAME_BYTES + 1]);
        (input, result)
    });
    // The helper retains stdin even after writing, so only the input bound
    // can retire the bridge. Supervise the child before waiting on the writer.
    bridge.finish(1, FAILURE);
    let (_open_input, result) = writer.join().unwrap();
    result.unwrap();
    endpoint.assert_idle();
}

fn real_command(fixture: &Fixture, directory: &Path, credential_generation: &str) -> Command {
    let mut command = bridge_command(directory, fixture.profile, WALLET, RECOVERY);
    command
        .env("OLIVINE_INTEGRATION_ID", AGENT_ID)
        .env("OLIVINE_CREDENTIAL_GENERATION", credential_generation)
        .env("OLIVINE_CREDENTIAL_KEY", AGENT_KEY);
    command
}

fn real_bridge(fixture: &Fixture, frames: &Value, credential_generation: &str) -> Bridge {
    let mut bridge = Bridge::spawn(real_command(
        fixture,
        &fixture.directory,
        credential_generation,
    ));
    bridge.initialize(frames);
    bridge
}

fn unlock(fixture: &Fixture) {
    assert_output(
        fixture.client(true, true, "unlock", None, Some(PASS)),
        0,
        &status(fixture.profile, "unlocked", true),
        b"",
        "isolated C2 owner unlock",
    );
}

fn lock(fixture: &Fixture) {
    assert_output(
        fixture.client(true, false, "lock", None, None),
        0,
        &status(fixture.profile, "locked", false),
        b"",
        "isolated C2 owner lock",
    );
}

fn stop_locked(fixture: &Fixture, server: Process) {
    assert_output(
        fixture.client(true, true, "shutdown", None, None),
        0,
        &status(fixture.profile, "stopping", false),
        b"",
        "isolated C2 owner shutdown",
    );
    assert_output(server.finish(), 0, b"", b"", "isolated C2 authority exit");
    fixture.assert_no_peer_connection();
}

fn frontiers(fixture: &Fixture) -> (i32, i32) {
    let params = format!(r#"{{"wallet_id":"{WALLET}"}}"#);
    let answer = fixture.client(true, false, "get_allocation_frontiers", Some(&params), None);
    assert!(answer.status.success());
    assert!(answer.stderr.is_empty());
    let result = object(&answer.stdout);
    assert_eq!(member(&result, "ok"), &Value::Bool(true));
    let data = member(&result, "data");
    (
        string(data, "receive_next").parse().unwrap(),
        string(data, "change_next").parse().unwrap(),
    )
}

fn snapshot(fixture: &Fixture) -> Vec<u8> {
    fs::read(fixture.directory.join("wallet.oliv")).unwrap()
}

fn sequence(snapshot: &[u8]) -> u64 {
    // Same independently frozen envelope offset as the prepared-process test.
    u64::from_le_bytes(snapshot[104..112].try_into().unwrap())
}

fn pinned_proxy(front: &mut UnixStream, back: &mut UnixStream) {
    // Forward the actual challenge/proof without rewriting or retaining it.
    // Only the fully framed authority reply will be withheld from the bridge.
    let forward = |source: &mut UnixStream, target: &mut UnixStream, phase| {
        let message = read_frame(source);
        assert_eq!(string(&object(&message), "type"), phase);
        write_frame(target, &message);
    };
    forward(front, back, "hello");
    forward(back, front, "challenge");
    forward(front, back, "authenticate");
    forward(back, front, "ready");
}

fn generated_identity<'a>(operation: &'a Value, field: &str) -> &'a str {
    let id = string(operation, field);
    assert_eq!(id.len(), 32);
    assert!(
        id.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
    assert!(id.bytes().any(|byte| byte != b'0'));
    id
}

fn substitute_ids(template: &str, operation: &str, allocation: &str) -> String {
    assert_ne!(operation, allocation);
    assert!(template.contains("@OPERATION_ID@"));
    assert!(template.contains("@ALLOCATION_ID@"));
    template
        .replace("@OPERATION_ID@", operation)
        .replace("@ALLOCATION_ID@", allocation)
}

fn deny_tool(bridge: &mut Bridge, frames: &Value) {
    bridge.send(string(frames, "unavailable_call"));
    bridge.expect(string(frames, "unavailable_reply"));
}

#[track_caller]
pub(super) fn call_tool(bridge: &mut Bridge, id: &str, name: &str, arguments: &str) -> Value {
    bridge.send(&format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":\"{id}\",\"method\":\"tools/call\",\"params\":{{\"name\":\"{name}\",\"arguments\":{arguments}}}}}\n"
    ));
    let reply = object(&bridge.reply(name));
    assert_eq!(string(&reply, "id"), id);
    reply
}

#[test]
fn fresh_wallet_exposes_owner_approval_policy_through_real_mcp() {
    let root = Temporary::new();
    let profile = Profile::Mainnet;
    let state = root.0.join("fresh");
    let mut initialize = command(&[
        "runtime".into(),
        "initialize".into(),
        "--profile".into(),
        name(profile).into(),
        "--state-dir".into(),
        state.as_os_str().to_owned(),
    ]);
    initialize.stdin(Stdio::piped());
    let mut creator = Process::spawn(initialize);
    creator.child.stdin.take().unwrap().write_all(PASS).unwrap();
    assert_output(
        creator.finish(),
        0,
        b"{\"ok\":true,\"data\":{\"initialized\":true}}\n",
        b"",
        "fresh disposable MCP wallet",
    );

    let context = include_str!("../fixtures/mainnet-970882-970892.headers.hex");
    let descendants = include_str!("../fixtures/mainnet-970893-970900.hex");
    private_file(&state.join("context.hex"), context.as_bytes());
    let mut headers = ChainStore::create(
        &state.join("headers.dat"),
        profile,
        bytes(context).as_chunks::<80>().0,
    )
    .unwrap();
    headers
        .replay_batch(bytes(descendants).as_chunks::<80>().0)
        .unwrap();
    drop(headers);
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let runtime = Fixture {
        directory: state,
        profile,
        peer,
    };
    let authority = runtime.start();
    let status = super::initialize::control(
        runtime.client(true, true, "unlock", None, Some(PASS)),
        profile,
        wire::ProcessState::Unlocked,
    );
    let wallet = super::initialize::hex(&status.wallet_id.unwrap());
    let recovery = super::initialize::hex(&status.recovery_generation.unwrap());
    let owner = |method: &str, params: &str| {
        command(&[
            "runtime".into(),
            "owner".into(),
            "--profile".into(),
            name(profile).into(),
            "--state-dir".into(),
            runtime.directory.as_os_str().to_owned(),
            "--wallet-id".into(),
            wallet.as_str().into(),
            "--recovery-generation".into(),
            recovery.as_str().into(),
            "--method".into(),
            method.into(),
            "--params".into(),
            params.into(),
        ])
    };
    let wallet_params = format!(r#"{{"wallet_id":"{wallet}"}}"#);
    let owner_account = Process::spawn(owner("list_accounts", &wallet_params)).finish();
    assert!(owner_account.status.success() && owner_account.stderr.is_empty());
    let owner_account = object(&owner_account.stdout);
    let [owner_account] = array(member(member(&owner_account, "data"), "accounts")) else {
        panic!("one owner-visible account");
    };
    let account = generated_identity(owner_account, "account_id");
    let request_key = "a1".repeat(32);
    let enrollment = format!(
        r#"{{"wallet_id":"{wallet}","request_key":"{request_key}","account_id":"{account}","network":1,"capabilities":["read","prepare"],"expires_at":null}}"#
    );
    let mut enroll = owner("enroll_integration", &enrollment);
    enroll
        .arg("--credential-dir")
        .arg(&root.0)
        .args(["--credential-name", "mcp.key"]);
    let enrolled = Process::spawn(enroll).finish();
    assert!(enrolled.status.success() && enrolled.stderr.is_empty());
    let enrolled = object(&enrolled.stdout);
    let grant = member(&enrolled, "data");
    let integration = generated_identity(grant, "integration_id");
    let generation = string(grant, "credential_generation");
    assert_eq!(string(grant, "credential_delivery"), "written");
    let mut credential = fs::read(root.0.join("mcp.key")).unwrap();
    assert_eq!(credential.len(), 32);

    let reference = fixture();
    let frames = member(&reference, "frames");
    let connect = |key: &[u8]| {
        let mut cmd = bridge_command(&runtime.directory, profile, &wallet, &recovery);
        cmd.env("OLIVINE_INTEGRATION_ID", integration)
            .env("OLIVINE_CREDENTIAL_GENERATION", generation)
            .env("OLIVINE_CREDENTIAL_KEY", super::initialize::hex(key));
        let mut bridge = Bridge::spawn(cmd);
        bridge.initialize(frames);
        bridge
    };
    let accounts = |bridge: &mut Bridge| {
        let reply = call_tool(bridge, "accounts", "list_accounts", &wallet_params);
        let result = member(&reply, "result");
        assert_eq!(member(result, "isError"), &Value::Bool(false));
        let [account_view] = array(member(
            member(member(result, "structuredContent"), "data"),
            "accounts",
        )) else {
            panic!("one MCP-visible account");
        };
        assert_eq!(string(account_view, "wallet_id"), wallet);
        assert_eq!(string(account_view, "account_id"), account);
        assert_eq!(string(account_view, "policy"), "approvalRequired");
        let view = member(account_view, "view");
        assert_eq!(member(view, "scan_complete"), &Value::Bool(false));
        assert_eq!(member(view, "spend_ready"), &Value::Bool(false));
    };
    let before = snapshot(&runtime);
    let mut bridge = connect(&credential);
    bridge.send(string(frames, "catalogue"));
    assert_catalogue(&bridge.line(), frames);
    accounts(&mut bridge);
    let approval = format!(
        r#"{{"wallet_id":"{wallet}","request_key":"{}","operation_id":"{}","preview_digest":"{}","expected_policy_revision":"2","expected_recovery_generation":"{recovery}"}}"#,
        "b1".repeat(32),
        "b2".repeat(16),
        "b3".repeat(32),
    );
    let policy = format!(
        r#"{{"wallet_id":"{wallet}","request_key":"{}","expected_policy_revision":"2","policy":"autonomous"}}"#,
        "b4".repeat(32),
    );
    let export = format!(
        r#"{{"filename":"test-recovery.oliv","passphrase_hex":"{}"}}"#,
        super::initialize::hex(PASS),
    );
    for (method, params) in [
        ("approve_payment", approval.as_str()),
        ("set_payment_policy", policy.as_str()),
        ("export_recovery", export.as_str()),
        ("sign_transaction", r#"{"transaction":"00"}"#),
    ] {
        let reply = call_tool(&mut bridge, method, method, params);
        let error = member(&reply, "error");
        assert_eq!(integer(error, "code"), -32602);
        assert_eq!(string(error, "message"), "Invalid params");
    }
    let request_key = "a2".repeat(32);
    let payment = format!(
        r#"{{"wallet_id":"{wallet}","account_id":"{account}","request_key":"{request_key}","recipient":"bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a","amount_sat":"1000"}}"#
    );
    let reply = call_tool(&mut bridge, "payment", "prepare_payment", &payment);
    let result = member(&reply, "result");
    assert_eq!(member(result, "isError"), &Value::Bool(true));
    let error = member(member(result, "structuredContent"), "error");
    assert_eq!(string(error, "code"), "staleState");
    assert_eq!(member(error, "operation_id"), &Value::Null);
    bridge.close_input();
    bridge.finish(0, b"");

    credential[0] ^= 1;
    let mut wrong_key = connect(&credential);
    deny_tool(&mut wrong_key, frames);
    wrong_key.close_input();
    wrong_key.finish(0, b"");
    credential[0] ^= 1;
    let mut reconnected = connect(&credential);
    accounts(&mut reconnected);
    assert!(
        snapshot(&runtime) == before,
        "refusals and reconnect leave state unchanged"
    );
    runtime.assert_no_peer_connection();

    let request_key = "a3".repeat(32);
    let revoke = format!(
        r#"{{"wallet_id":"{wallet}","integration_id":"{integration}","request_key":"{request_key}"}}"#
    );
    let revoked = Process::spawn(owner("revoke_integration", &revoke)).finish();
    assert!(revoked.status.success() && revoked.stderr.is_empty());
    let revoked = object(&revoked.stdout);
    assert_eq!(string(member(&revoked, "data"), "target_id"), integration);
    deny_tool(&mut reconnected, frames);
    reconnected.close_input();
    reconnected.finish(0, b"");
    super::initialize::control(
        Process::spawn(owner("shutdown", "{}")).finish(),
        profile,
        wire::ProcessState::Stopping,
    );
    assert_output(authority.finish(), 0, b"", b"", "fresh MCP authority exit");
    runtime.assert_no_peer_connection();
}

#[test]
fn real_authority_keeps_a_cancelled_receive_after_commit_replay_and_restart() {
    let reference = fixture();
    let frames = member(&reference, "frames");
    let receive = member(&reference, "receive");
    let request = member(receive, "held_local_request");
    let _ = frozen_frame(request);
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let expected = named(member(receive, "profiles"), "profile", name(profile));
        let runtime = Fixture::new(profile);
        let server = runtime.start();
        unlock(&runtime);
        let initial_frontier = frontiers(&runtime);
        assert_eq!(initial_frontier.0, integer(expected, "initial_frontier"));
        let initial = snapshot(&runtime);

        let proxy = LocalEndpoint::new();
        let mut first = Bridge::spawn(real_command(&runtime, &proxy.root.0, "2"));
        first.initialize(frames);
        first.send(string(receive, "first_call"));
        let mut front = proxy.accept();
        let mut back = timed(UnixStream::connect(runtime.directory.join("agent.sock")).unwrap());
        pinned_proxy(&mut front, &mut back);
        let actual_request = read_frame(&mut front);
        assert_eq!(actual_request, string(request, "payload").as_bytes());
        write_frame(&mut back, &actual_request);
        let withheld = read_frame(&mut back);
        let local = object(&withheld);
        let operation = member(member(&local, "result"), "operation");
        let operation_id = generated_identity(operation, "operation_id");
        let allocation_id = generated_identity(operation, "allocation_id");
        let local_expected = substitute_ids(
            string(expected, "withheld_local_reply_payload"),
            operation_id,
            allocation_id,
        );
        assert_eq!(withheld, local_expected.as_bytes());
        let replay = substitute_ids(
            string(expected, "replay_stdout"),
            operation_id,
            allocation_id,
        );
        let committed = snapshot(&runtime);
        assert_eq!(sequence(&committed), sequence(&initial) + 1);
        assert_eq!(
            frontiers(&runtime),
            (integer(expected, "published_frontier"), initial_frontier.1)
        );

        let mut second = real_bridge(&runtime, frames, "2");
        assert_output(
            Process::spawn(command(&runtime.serve_args())).finish(),
            1,
            b"",
            FAILURE,
            "two MCP processes share one foreground writer",
        );
        // Darwin may reject socket options after cancellation retires the connection.
        front
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        first.send(string(receive, "cancel_first"));
        ping(&mut first, frames, "after_cancel_ping", "after_cancel_pong");
        assert_closed(&mut front);
        drop(back); // The held authority reply cannot follow another descriptor.
        proxy.assert_idle();
        second.send(string(receive, "replay_call"));
        second.expect(&replay);
        let request = object(string(receive, "replay_call").as_bytes());
        let arguments = member(member(&request, "params"), "arguments");
        let request_key = string(arguments, "request_key");
        let lookup = format!(
            r#"{{"wallet_id":"{WALLET}","effect_kind":"create_receive_request","request_key":"{request_key}"}}"#
        );
        let by_key = call_tool(
            &mut second,
            "lookup-receive-by-key",
            "get_operation",
            &lookup,
        );
        let lookup_data = member(member(&by_key, "result"), "structuredContent");
        let replay_frame = object(replay.as_bytes());
        let replay_data = member(member(&replay_frame, "result"), "structuredContent");
        assert_eq!(lookup_data, replay_data);
        assert_eq!(snapshot(&runtime), committed);
        assert_eq!(
            frontiers(&runtime),
            (integer(expected, "published_frontier"), initial_frontier.1)
        );

        first.close_input();
        first.finish(0, b"");
        let mut stale = real_bridge(&runtime, frames, "1");
        deny_tool(&mut stale, frames);
        stale.close_input();
        stale.finish(0, b"");
        assert_eq!(snapshot(&runtime), committed);
        lock(&runtime);
        deny_tool(&mut second, frames);
        second.close_input();
        second.finish(0, b"");
        stop_locked(&runtime, server);

        let reopened = runtime.start();
        let mut restarted = real_bridge(&runtime, frames, "2");
        deny_tool(&mut restarted, frames);
        unlock(&runtime);
        restarted.send(string(receive, "replay_call"));
        restarted.expect(&replay);
        assert_eq!(
            frontiers(&runtime),
            (integer(expected, "published_frontier"), initial_frontier.1)
        );
        restarted.close_input();
        restarted.finish(0, b"");

        let revoke_key = "d8".repeat(32);
        let revoke_args = format!(
            r#"{{"wallet_id":"{WALLET}","integration_id":"{AGENT_ID}","request_key":"{revoke_key}"}}"#
        );
        let revoked = runtime.client(true, false, "revoke_integration", Some(&revoke_args), None);
        assert!(revoked.status.success());
        assert!(revoked.stderr.is_empty());
        let revoked = object(&revoked.stdout);
        assert_eq!(member(&revoked, "ok"), &Value::Bool(true));
        assert_eq!(string(member(&revoked, "data"), "target_id"), AGENT_ID);
        let post_revoke = snapshot(&runtime);
        let mut rejected = real_bridge(&runtime, frames, "2");
        deny_tool(&mut rejected, frames);
        rejected.close_input();
        rejected.finish(0, b"");
        assert_eq!(snapshot(&runtime), post_revoke);
        lock(&runtime);
        stop_locked(&runtime, reopened);
    }
}

#[test]
fn retained_payment_is_projected_without_fresh_planning_signing_or_relay() {
    let reference = fixture();
    let frames = member(&reference, "frames");
    let profile = Profile::Mainnet;
    let runtime = Fixture::with_snapshot(
        profile,
        Some(include_str!(
            "../fixtures/payment-mainnet-prepared-envelope-v1.hex"
        )),
    );
    let server = runtime.start();
    unlock(&runtime);
    let before = snapshot(&runtime);
    let row = rows(PAYMENT_PROCESS)
        .find(|row| row[0] == network(profile))
        .unwrap();
    let expected = bytes(row[8]);
    let data = object(&expected);
    assert_eq!(member(&data, "ok"), &Value::Bool(true));
    let id = "retained-payment";
    let operation_id = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
    let input = format!(
        r#"{{"jsonrpc":"2.0","id":"{id}","method":"tools/call","params":{{"name":"get_operation","arguments":{{"wallet_id":"{WALLET}","operation_id":"{operation_id}"}}}}}}"#,
    ) + "\n";
    let expected = std::str::from_utf8(&expected).unwrap();
    let escaped = encode(&Value::String(expected.into()), Limits::WIRE).unwrap();
    let escaped = std::str::from_utf8(&escaped).unwrap();
    let output = format!(
        r#"{{"jsonrpc":"2.0","id":"{id}","result":{{"isError":false,"structuredContent":{expected},"content":[{{"type":"text","text":{escaped}}}]}}}}"#,
    ) + "\n";
    let mut bridge = real_bridge(&runtime, frames, "2");
    bridge.send(&input);
    bridge.expect(&output);
    assert_eq!(snapshot(&runtime), before);
    bridge.close_input();
    bridge.finish(0, b"");
    lock(&runtime);
    stop_locked(&runtime, server);
}

#[test]
fn receipt_views_authorize_request_filters_and_resume_on_new_bridges() {
    use super::setup::{invoke, setup, start, success};

    let root = Temporary::new();
    let state = root.0.join("receipt-test");
    success(invoke(
        &state,
        "init",
        &["--profile", "chipnet"],
        Some(PASS),
    ));
    let runtime = start(&state);
    success(invoke(&state, "unlock", &[], Some(PASS)));
    for name in ["receiver", "reader"] {
        success(invoke(&state, "connect", &["--client", name], None));
    }
    let reference = fixture();
    let frames = member(&reference, "frames");
    let open = |name| {
        let mut command = setup(&state, "mcp", &["--client", name]);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut bridge = Bridge::spawn(command);
        bridge.initialize(frames);
        bridge
    };
    let data = |reply: Value| member(member(&reply, "result"), "structuredContent").clone();
    let mut receiver = open("receiver");
    let first = call_tool(&mut receiver, "wallets", "list_wallets", "{}");
    let next = call_tool(&mut receiver, "wallets-again", "list_wallets", "{}");
    let wallets = data(first);
    assert_eq!(member(&wallets, "ok"), &Value::Bool(true));
    assert_eq!(data(next), wallets, "immediate sequential wallet read");
    let wallet = string(
        &array(member(member(&wallets, "data"), "wallets"))[0],
        "wallet_id",
    );
    let accounts = data(call_tool(
        &mut receiver,
        "accounts",
        "list_accounts",
        &format!(r#"{{"wallet_id":"{wallet}"}}"#),
    ));
    let account = string(
        &array(member(member(&accounts, "data"), "accounts"))[0],
        "account_id",
    );
    let receive = data(call_tool(
        &mut receiver,
        "receive",
        "create_receive_request",
        &format!(
            r#"{{"wallet_id":"{wallet}","account_id":"{account}","request_key":"{}"}}"#,
            "bc".repeat(32)
        ),
    ));
    let operation = string(
        member(member(&receive, "data"), "operation"),
        "operation_id",
    );
    let scope = format!(r#""wallet_id":"{wallet}","account_id":"{account}""#);
    let filter = format!(r#"{scope},"receive_operation_id":"{operation}""#);
    let initial = data(call_tool(
        &mut receiver,
        "initial",
        "list_incoming_payments",
        &format!("{{{filter}}}"),
    ));
    let page = member(&initial, "data");
    assert!(array(member(page, "payments")).is_empty());
    assert_eq!(string(member(page, "monitor"), "peer"), "unconfigured");
    let cursor = string(page, "change_position");
    assert_eq!(cursor.len(), 82);

    let view = success(invoke(
        &state,
        "receipts",
        &["--receive-operation-id", operation],
        None,
    ));
    let view = String::from_utf8(view).unwrap();
    assert!(view.contains(&format!("Receive request {operation}\n")));
    assert!(view.contains("Peer unconfigured."));
    assert!(view.contains("Waiting for payment."));

    let uri = format!("olivine://incoming-payments/{wallet}/{account}");
    let resource_request = |bridge: &mut Bridge, id: i32, action: &str| {
        bridge.send(&format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"resources/{action}","params":{{"uri":"{uri}"}}}}"#
        ));
        bridge.send("\n");
        let reply = object(&bridge.line());
        assert_eq!(integer(&reply, "id"), id);
        reply
    };
    let read = resource_request(&mut receiver, 2, "read");
    let contents = &array(member(member(&read, "result"), "contents"))[0];
    assert_eq!(string(contents, "uri"), uri);
    let unfiltered = object(string(contents, "text").as_bytes());
    assert_eq!(member(&unfiltered, "payments"), member(page, "payments"));
    assert_eq!(member(&unfiltered, "monitor"), member(page, "monitor"));
    let subscribed = resource_request(&mut receiver, 3, "subscribe");
    assert_eq!(member(&subscribed, "result"), &Value::Object(vec![]));

    let mut reader = open("reader");
    let denied = data(call_tool(
        &mut reader,
        "private-request",
        "list_incoming_payments",
        &format!("{{{filter}}}"),
    ));
    assert_eq!(string(member(&denied, "error"), "code"), "unavailable");
    let wrong_grant = data(call_tool(
        &mut reader,
        "private-cursor",
        "list_incoming_payments",
        &format!(
            r#"{{{scope},"cursor":"{}"}}"#,
            string(&unfiltered, "change_position")
        ),
    ));
    assert_eq!(string(member(&wrong_grant, "error"), "code"), "staleCursor");
    let reader_page = data(call_tool(
        &mut reader,
        "reader-snapshot",
        "list_incoming_payments",
        &format!("{{{scope}}}"),
    ));
    let reader_page = member(&reader_page, "data");

    receiver.close_input();
    receiver.finish(0, b"");
    let mut receiver = open("receiver");
    let resumed = data(call_tool(
        &mut receiver,
        "resume",
        "list_incoming_payments",
        &format!(r#"{{{filter},"cursor":"{cursor}"}}"#),
    ));
    assert_eq!(member(&resumed, "data"), page);
    resource_request(&mut receiver, 4, "subscribe");

    success(invoke(&state, "revoke", &["--client", "receiver"], None));
    let unavailable = resource_request(&mut receiver, 5, "read");
    assert_eq!(integer(member(&unavailable, "error"), "code"), -32002);
    let revoked = data(call_tool(
        &mut receiver,
        "revoked",
        "list_incoming_payments",
        &format!("{{{scope}}}"),
    ));
    assert_eq!(string(member(&revoked, "error"), "code"), "unavailable");

    let status = olivine::runtime_client::inspect_owner(&state.join("wallet"), Profile::Chipnet)
        .unwrap()
        .into_owner_status()
        .unwrap();
    olivine::runtime_client::owner_request(
        &state.join("wallet"),
        Profile::Chipnet,
        olivine::runtime_client::OwnerContext::Unlocked {
            wallet_id: status.wallet_id.unwrap(),
            recovery_generation: status.recovery_generation.unwrap(),
        },
        wire::Request {
            id: wire::CorrelationId::new("lock").unwrap(),
            command: wire::Command::Lock,
        },
    )
    .unwrap()
    .into_owner_status()
    .unwrap();
    let unavailable = resource_request(&mut reader, 6, "subscribe");
    assert_eq!(integer(member(&unavailable, "error"), "code"), -32002);
    let locked = invoke(&state, "receipts", &["--follow"], None);
    assert_eq!(locked.status.code(), Some(1));
    assert!(locked.stdout.is_empty());
    success(invoke(&state, "unlock", &[], Some(PASS)));
    let reopened = data(call_tool(
        &mut reader,
        "unlock-resume",
        "list_incoming_payments",
        &format!(
            r#"{{{scope},"cursor":"{}"}}"#,
            string(reader_page, "change_position")
        ),
    ));
    let reopened = member(&reopened, "data");
    assert_eq!(
        member(reopened, "payments"),
        member(reader_page, "payments")
    );
    assert_eq!(
        member(reopened, "change_position"),
        member(reader_page, "change_position")
    );
    assert_ne!(
        member(reopened, "subscription_scope"),
        member(reader_page, "subscription_scope")
    );
    receiver.close_input();
    receiver.finish(0, b"");
    reader.close_input();
    reader.finish(0, b"");
    success(invoke(&state, "stop", &[], None));
    assert!(runtime.finish().status.success());
}
