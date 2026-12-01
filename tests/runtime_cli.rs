//! Separate executable/authority processes over permanent public fixtures.
//! These hypothetical ledgers and exposed keys are never live custody evidence.
//! Exact answers come from the independent runtime/read TSVs, not this client.

use olivine::{
    chain_store::ChainStore,
    contextual::Profile,
    local_protocol::{self as wire, AuthMessage, AuthRole, ExpectedServer, Hello},
};
use std::{
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    net::TcpListener,
    os::unix::{
        ffi::OsStringExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const PASS: &[u8] = b"olivine synthetic passphrase";
const WALLET: &str = "101112131415161718191a1b1c1d1e1f";
const ACCOUNT: &str = "202122232425262728292a2b2c2d2e2f";
const RECOVERY: &str = "303132333435363738393a3b3c3d3e3f";
const OWNER: [u8; 32] = [
    0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
    0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
];
const AGENT_ID: &str = "11111111111111111111111111111111";
const AGENT_KEY: &str = "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
const UNAVAILABLE: &[u8] = b"{\"ok\":false,\"error\":{\"code\":\"unavailable\",\"message\":\"Unavailable.\",\"operation_id\":null}}\n";
const FAILURE: &[u8] = b"runtime unavailable\n";
const COLD: &[u8] = b"header store unavailable; owner inspection remains available\n";
const ENDPOINTS_RECOVERED: &[u8] = b"{\"ok\":true,\"data\":{\"endpoints_recovered\":true}}\n";
const POST_STARTUP: &str = include_str!("fixtures/runtime-post-startup-v1.tsv");
const CLI_CASES: &str = include_str!("fixtures/runtime-cli-cases-v1.tsv");
const CLI_EFFECT_CASES: &str = include_str!("fixtures/runtime-cli-agent-effects-v1.tsv");
const CLI_OWNER_EFFECT_CASES: &str = include_str!("fixtures/runtime-cli-owner-effects-v1.tsv");
const CLI_OWNER_QUALIFICATIONS: &str =
    include_str!("fixtures/runtime-cli-owner-current-qualifications-v1.tsv");
const CLI_CREDENTIAL_ARGV: &str = include_str!("fixtures/runtime-cli-credential-argv-v1.tsv");
const CLI_HELP_QUALIFICATIONS: &str =
    include_str!("fixtures/runtime-cli-credential-help-current-qualifications-v1.tsv");
const OWNER_READS: &str = include_str!("fixtures/reads-owner-inspection-v1.tsv");
const PAYMENT_PROCESS: &str = include_str!("fixtures/payment-process-v1.tsv");
static NEXT: AtomicU64 = AtomicU64::new(0);

#[path = "runtime_cli/initialize.rs"]
mod initialize;

#[path = "runtime_cli/export.rs"]
mod export;

#[path = "runtime_cli/passphrase.rs"]
mod passphrase;

#[path = "runtime_cli/recover.rs"]
mod recover;

#[path = "runtime_cli/inspect.rs"]
mod inspect;

#[path = "runtime_cli/frontiers.rs"]
mod frontiers;

#[path = "runtime_cli/discovery.rs"]
mod discovery;

#[path = "runtime_cli/mcp.rs"]
mod mcp;

#[path = "runtime_cli/chain_store.rs"]
mod chain_store;

#[path = "runtime_cli/setup.rs"]
mod setup;

#[path = "runtime_cli/receive_directory.rs"]
mod receive_directory;

#[path = "runtime_cli/checkpoint_recovery.rs"]
mod checkpoint_recovery;
#[path = "runtime_cli/setup_recovery.rs"]
mod setup_recovery;

fn bytes(text: &str) -> Vec<u8> {
    let text: String = text.split_ascii_whitespace().collect();
    assert!(text.len().is_multiple_of(2));
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn rows(table: &str) -> impl Iterator<Item = Vec<&str>> {
    table
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .skip(1)
        .map(|line| line.split('\t').collect())
}

fn current_help(historical: &[&str]) -> Vec<u8> {
    let qualifications = rows(CLI_HELP_QUALIFICATIONS).collect::<Vec<_>>();
    let ids = ["help-runtime", "help-serve", "help-owner", "help-agent"];
    assert_eq!(qualifications.len(), ids.len());
    for (qualification, expected) in qualifications.iter().zip(ids) {
        assert_eq!(qualification.len(), 6);
        assert_eq!(qualification[0], expected);
    }
    let current = qualifications
        .iter()
        .find(|row| row[0] == historical[0])
        .unwrap();
    assert_eq!(current[1], historical[2], "identical historical argv");
    assert_eq!(current[2], historical[3], "immutable historical HELP");
    assert_eq!(current[4], historical[4]);
    assert_eq!(current[5], historical[5]);
    let prior = initialize::current_help(
        "tests/fixtures/runtime-cli-cases-v1.tsv",
        historical,
        &bytes(current[3]),
    );
    export::current_help(
        "tests/fixtures/runtime-cli-cases-v1.tsv",
        historical,
        &prior,
    )
}

fn name(profile: Profile) -> &'static str {
    match profile {
        Profile::Mainnet => "mainnet",
        Profile::Chipnet => "chipnet",
    }
}

fn network(profile: Profile) -> &'static str {
    match profile {
        Profile::Mainnet => "1",
        Profile::Chipnet => "2",
    }
}

fn private_file(path: &Path, content: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(content).unwrap();
}

struct Fixture {
    directory: PathBuf,
    profile: Profile,
    peer: TcpListener,
}

impl Fixture {
    fn new(profile: Profile) -> Self {
        Self::with_snapshot(profile, None)
    }

    fn with_snapshot(profile: Profile, replacement: Option<&str>) -> Self {
        // Both selected Unix platforms provide /tmp. Short owned names stay
        // comfortably below their Unix socket pathname limits.
        let directory = loop {
            let path = PathBuf::from(format!(
                "/tmp/ov-e3-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => break path,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("private fixture directory: {error}"),
            }
        };
        let (snapshot, context, descendants) = match profile {
            Profile::Mainnet => (
                include_str!("fixtures/runtime-mainnet-snapshot-v1.hex"),
                include_str!("fixtures/mainnet-970882-970892.headers.hex"),
                include_str!("fixtures/mainnet-970893-970900.hex"),
            ),
            Profile::Chipnet => (
                include_str!("fixtures/runtime-chipnet-snapshot-v1.hex"),
                include_str!("fixtures/chipnet-325617-325627.headers.hex"),
                include_str!("fixtures/chipnet-325628-325635.headers.hex"),
            ),
        };
        private_file(
            &directory.join("wallet.oliv"),
            &bytes(replacement.unwrap_or(snapshot)),
        );
        private_file(&directory.join("wallet.lock"), b"");
        private_file(&directory.join("owner.bootstrap"), &OWNER);
        private_file(&directory.join("context.hex"), context.as_bytes());
        let context = bytes(context).as_chunks::<80>().0.to_vec();
        let descendants = bytes(descendants).as_chunks::<80>().0.to_vec();
        let mut store =
            ChainStore::create(&directory.join("headers.dat"), profile, &context).unwrap();
        store.replay_batch(&descendants).unwrap();
        drop(store);
        let peer = TcpListener::bind("127.0.0.1:0").unwrap();
        peer.set_nonblocking(true).unwrap();
        Self {
            directory,
            profile,
            peer,
        }
    }

    fn serve_args(&self) -> Vec<OsString> {
        self.serve_args_for_peer("127.0.0.1:0")
    }

    fn serve_args_for_peer(&self, peer: &str) -> Vec<OsString> {
        let mut args = runtime_arguments("serve", name(self.profile), &self.directory);
        args.extend([
            "--peer".into(),
            peer.into(),
            "--chain-store".into(),
            self.directory.join("headers.dat").into_os_string(),
            "--context".into(),
            self.directory.join("context.hex").into_os_string(),
        ]);
        args
    }

    fn recover_endpoints(&self) -> Output {
        let args = runtime_arguments("recover-endpoints", name(self.profile), &self.directory);
        Process::spawn(command(&args)).finish()
    }

    fn start(&self) -> Process {
        self.start_with_args(self.serve_args())
    }

    fn start_connected(&self) -> Process {
        self.start_with_args(self.serve_args_for_peer(&self.peer.local_addr().unwrap().to_string()))
    }

    fn start_with_args(&self, args: Vec<OsString>) -> Process {
        start_bound_runtime(&args, &self.directory, "foreground")
    }

    fn client_args(
        &self,
        owner: bool,
        locked: bool,
        method: &str,
        params: Option<&str>,
    ) -> Vec<OsString> {
        runtime_client_arguments(
            &self.directory,
            self.profile,
            if owner { "owner" } else { "agent" },
            (!locked).then_some((WALLET, RECOVERY)),
            method,
            params,
        )
    }

    fn client(
        &self,
        owner: bool,
        locked: bool,
        method: &str,
        params: Option<&str>,
        input: Option<&[u8]>,
    ) -> Output {
        let mut command = command(&self.client_args(owner, locked, method, params));
        if !owner {
            command
                .env("OLIVINE_INTEGRATION_ID", AGENT_ID)
                .env("OLIVINE_CREDENTIAL_GENERATION", "2")
                .env("OLIVINE_CREDENTIAL_KEY", AGENT_KEY);
        }
        run_with_input(command, input)
    }

    fn assert_no_peer_connection(&self) {
        assert!(
            matches!(self.peer.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.directory).unwrap();
    }
}

fn command(args: &[OsString]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_olivine"));
    command.args(args).env_clear().stdin(Stdio::null());
    command
}

fn runtime_arguments(action: &str, profile: &str, state: &Path) -> Vec<OsString> {
    vec![
        "runtime".into(),
        action.into(),
        "--profile".into(),
        profile.into(),
        "--state-dir".into(),
        state.as_os_str().to_owned(),
    ]
}

fn runtime_client_arguments(
    state: &Path,
    profile: Profile,
    role: &str,
    pins: Option<(&str, &str)>,
    method: &str,
    params: Option<&str>,
) -> Vec<OsString> {
    let mut args = runtime_arguments(role, name(profile), state);
    if let Some((wallet, recovery)) = pins {
        args.extend([
            "--wallet-id".into(),
            wallet.into(),
            "--recovery-generation".into(),
            recovery.into(),
        ]);
    } else {
        args.push("--locked".into());
    }
    args.extend(["--method".into(), method.into()]);
    if let Some(params) = params {
        args.extend(["--params".into(), params.into()]);
    }
    args
}

fn start_bound_runtime(args: &[OsString], state: &Path, label: &str) -> Process {
    let mut process = Process::spawn(command(args));
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(
            process.child.try_wait().unwrap().is_none(),
            "{label} exited before bind"
        );
        if state.join("owner.sock").exists() && state.join("agent.sock").exists() {
            return process;
        }
        assert!(Instant::now() < deadline, "{label} bind timed out");
        thread::sleep(Duration::from_millis(5));
    }
}

fn run_with_input(command: Command, input: Option<&[u8]>) -> Output {
    match input {
        Some(input) => initialize::protected_input::piped_input(command, input, true),
        None => Process::spawn(command).finish(),
    }
}

struct Process {
    child: Child,
    stdout: Option<JoinHandle<Vec<u8>>>,
    stderr: Option<JoinHandle<Vec<u8>>>,
    exited: bool,
}

fn collect(reader: impl Read + Send + 'static) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        reader.take(1_048_577).read_to_end(&mut bytes).unwrap();
        assert!(bytes.len() <= 1_048_576, "unbounded child output");
        bytes
    })
}

impl Process {
    fn spawn(mut command: Command) -> Self {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = collect(child.stdout.take().unwrap());
        let stderr = collect(child.stderr.take().unwrap());
        Self {
            child,
            stdout: Some(stdout),
            stderr: Some(stderr),
            exited: false,
        }
    }

    fn finish(mut self) -> Output {
        let deadline = Instant::now() + Duration::from_secs(120);
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "child process timed out");
            thread::sleep(Duration::from_millis(5));
        };
        self.exited = true;
        drop(self.child.stdin.take());
        Output {
            status,
            stdout: self.stdout.take().unwrap().join().unwrap(),
            stderr: self.stderr.take().unwrap().join().unwrap(),
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if !self.exited {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(reader) = self.stdout.take() {
            let _ = reader.join();
        }
        if let Some(reader) = self.stderr.take() {
            let _ = reader.join();
        }
    }
}

fn assert_output(output: Output, code: i32, stdout: &[u8], stderr: &[u8], context: &str) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "{context}: {:?}",
        output.stderr
    );
    assert_eq!(output.stdout, stdout, "{context} stdout");
    assert_eq!(output.stderr, stderr, "{context} stderr");
}

fn status(profile: Profile, phase: &str, validated: bool) -> Vec<u8> {
    // Exact ordered Data grammar frozen in runtime-cli-v1.json. These values
    // never come from the runtime's status/result encoder.
    let wallet = if validated {
        format!("\"{WALLET}\"")
    } else {
        "null".into()
    };
    let recovery = if validated {
        format!("\"{RECOVERY}\"")
    } else {
        "null".into()
    };
    format!("{{\"ok\":true,\"data\":{{\"process_state\":\"{phase}\",\"network\":{},\"wallet_id\":{wallet},\"recovery_generation\":{recovery}}}}}\n", network(profile)).into_bytes()
}

fn error(code: &str, message: &str) -> Vec<u8> {
    format!("{{\"ok\":false,\"error\":{{\"code\":\"{code}\",\"message\":\"{message}\",\"operation_id\":null}}}}\n").into_bytes()
}

fn metadata(profile: Profile, method: &str) -> Vec<u8> {
    let row = rows(OWNER_READS)
        .find(|row| row[0] == network(profile) && row[1] == "enabled" && row[2] == method)
        .unwrap();
    format!("{{\"ok\":true,\"data\":{}}}\n", row[3]).into_bytes()
}

fn params(method: &str, selector: &str, cursor: &str) -> String {
    match method {
        "list_wallets" => "{}".into(),
        "list_accounts" => format!("{{\"wallet_id\":\"{WALLET}\"}}"),
        "get_operation" => {
            format!("{{\"wallet_id\":\"{WALLET}\",\"operation_id\":\"{selector}\"}}")
        }
        _ if cursor.is_empty() => {
            format!("{{\"wallet_id\":\"{WALLET}\",\"account_id\":\"{ACCOUNT}\"}}")
        }
        _ => format!(
            "{{\"wallet_id\":\"{WALLET}\",\"account_id\":\"{ACCOUNT}\",\"cursor\":\"{cursor}\"}}"
        ),
    }
}

fn write_frame(stream: &mut UnixStream, payload: &[u8]) {
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(payload).unwrap();
}

fn read_frame(stream: &mut UnixStream) -> Vec<u8> {
    let mut length = [0; 4];
    stream.read_exact(&mut length).unwrap();
    let length = u32::from_be_bytes(length) as usize;
    assert!((1..=262_144).contains(&length));
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).unwrap();
    payload
}

fn raw_owner(fixture: &Fixture, locked: bool) -> UnixStream {
    let mut stream = UnixStream::connect(fixture.directory.join("owner.sock")).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let hello = Hello {
        principal_id: [0; 16],
        credential_generation: 1,
        client_nonce: [0x4b; 32],
    };
    write_frame(
        &mut stream,
        wire::encode_auth(&AuthMessage::Hello(hello.clone()))
            .unwrap()
            .as_bytes(),
    );
    let AuthMessage::Challenge(challenge) =
        wire::decode_auth(&read_frame(&mut stream), AuthRole::Owner).unwrap()
    else {
        panic!("owner challenge")
    };
    let expected = if locked {
        ExpectedServer::locked_owner(fixture.profile)
    } else {
        ExpectedServer::unlocked_owner(
            fixture.profile,
            bytes(WALLET).try_into().unwrap(),
            bytes(RECOVERY).try_into().unwrap(),
        )
        .unwrap()
    };
    let proof = wire::answer_challenge(&OWNER, &hello, &expected, &challenge).unwrap();
    write_frame(
        &mut stream,
        wire::encode_auth(&AuthMessage::Authenticate(proof))
            .unwrap()
            .as_bytes(),
    );
    assert_eq!(
        read_frame(&mut stream),
        b"{\"version\":1,\"type\":\"ready\"}"
    );
    stream
}

fn raw_agent(fixture: &Fixture) -> UnixStream {
    let mut stream = UnixStream::connect(fixture.directory.join("agent.sock")).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let hello = Hello {
        principal_id: bytes(AGENT_ID).try_into().unwrap(),
        credential_generation: 2,
        client_nonce: [0x59; 32],
    };
    write_frame(
        &mut stream,
        wire::encode_auth(&AuthMessage::Hello(hello.clone()))
            .unwrap()
            .as_bytes(),
    );
    let AuthMessage::Challenge(challenge) =
        wire::decode_auth(&read_frame(&mut stream), AuthRole::Integration).unwrap()
    else {
        panic!("integration challenge");
    };
    let expected = ExpectedServer::integration(
        fixture.profile,
        bytes(WALLET).try_into().unwrap(),
        bytes(RECOVERY).try_into().unwrap(),
    )
    .unwrap();
    let proof = wire::answer_challenge(
        &bytes(AGENT_KEY).try_into().unwrap(),
        &hello,
        &expected,
        &challenge,
    )
    .unwrap();
    write_frame(
        &mut stream,
        wire::encode_auth(&AuthMessage::Authenticate(proof))
            .unwrap()
            .as_bytes(),
    );
    assert_eq!(
        read_frame(&mut stream),
        b"{\"version\":1,\"type\":\"ready\"}"
    );
    stream
}

fn raw_call(stream: &mut UnixStream, method: &str, params: &str) -> Vec<u8> {
    let payload =
        format!("{{\"version\":1,\"id\":\"raw\",\"method\":\"{method}\",\"params\":{params}}}");
    write_frame(stream, payload.as_bytes());
    let mut output = wire::decode_reply(&read_frame(stream))
        .unwrap()
        .into_public_json()
        .unwrap();
    output.push(b'\n');
    output
}

fn assert_retired(stream: &mut UnixStream) {
    // raw_owner already installed the bounded read timeout before auth. Keep
    // that setting: changing options on a defunct Darwin UDS may return EINVAL.
    assert_eq!(
        stream.read(&mut [0; 1]).unwrap(),
        0,
        "control descriptor must retire"
    );
}

#[test]
fn prepared_process_restart_keeps_the_original_plan_and_cancellation_receipt() {
    const OPERATION: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
    const PREPARE_KEY: &str = "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef";
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let snapshot = match profile {
            Profile::Mainnet => include_str!("fixtures/payment-mainnet-prepared-envelope-v1.hex"),
            Profile::Chipnet => include_str!("fixtures/payment-chipnet-prepared-envelope-v1.hex"),
        };
        let row = rows(PAYMENT_PROCESS)
            .find(|row| row[0] == network(profile))
            .unwrap();
        let fixture = Fixture::with_snapshot(profile, Some(snapshot));
        // Frozen version-1 envelope header offset, checked against independent
        // fixture sequences; no ciphertext/nonce is treated as stable output.
        let sequence = |bytes: &[u8]| u64::from_le_bytes(bytes[104..112].try_into().unwrap());
        let original = fs::read(fixture.directory.join("wallet.oliv")).unwrap();
        assert_eq!(sequence(&original), row[2].parse::<u64>().unwrap());
        let server = fixture.start();
        assert_eq!(
            fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
            original
        );
        assert_output(
            fixture.client(true, true, "unlock", None, Some(PASS)),
            0,
            &status(profile, "unlocked", true),
            b"",
            "prepared fixture unlock",
        );
        let restarted = fs::read(fixture.directory.join("wallet.oliv")).unwrap();
        assert_eq!(sequence(&restarted), row[3].parse::<u64>().unwrap());
        let mut expected = bytes(row[8]);
        expected.push(b'\n');
        assert_output(
            fixture.client(
                false,
                false,
                "get_operation",
                Some(&params("get_operation", OPERATION, "")),
                None,
            ),
            0,
            &expected,
            b"",
            "restart retains closed original preview",
        );
        let mut args = fixture.client_args(
            false,
            false,
            "get_operation",
            Some(&params("get_operation", OPERATION, "")),
        );
        args.push("--show-fee-rate".into());
        let mut read_with_rate = command(&args);
        read_with_rate
            .env("OLIVINE_INTEGRATION_ID", AGENT_ID)
            .env("OLIVINE_CREDENTIAL_GENERATION", "2")
            .env("OLIVINE_CREDENTIAL_KEY", AGENT_KEY);
        assert_output(
            Process::spawn(read_with_rate).finish(),
            0,
            &expected,
            b"Effective fee rate is 360/360 sat/B\n",
            "opt-in fee rate on authenticated retained preview",
        );

        let mut integration = raw_agent(&fixture);
        let recipient = match profile {
            Profile::Mainnet => "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a",
            Profile::Chipnet => "bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvqcw003ap",
        };
        let preparation = |key: &str| {
            format!(
                "{{\"wallet_id\":\"{WALLET}\",\"request_key\":\"{key}\",\"account_id\":\"{ACCOUNT}\",\"recipient\":\"{recipient}\",\"amount_sat\":\"1000\"}}"
            )
        };
        assert_eq!(
            raw_call(
                &mut integration,
                "prepare_payment",
                &preparation(PREPARE_KEY)
            ),
            expected,
            "closed same-key prepare returns original plan, even without new readiness"
        );
        let refused = raw_call(
            &mut integration,
            "prepare_payment",
            &preparation(&"ab".repeat(32)),
        );
        assert!(
            row[9].split('|').any(|code| refused
                == error(
                    code,
                    match code {
                        "scanIncomplete" => "Scan is incomplete.",
                        "staleState" => "State has changed.",
                        _ => panic!("unexpected independent refusal code"),
                    }
                )),
            "historical tips cannot authorize new real-clock preparation: {}",
            String::from_utf8_lossy(&refused)
        );
        assert_eq!(
            fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
            restarted,
            "read, retained prepare and stale new prepare allocate/sign/publish nothing"
        );

        let mut owner = raw_owner(&fixture, false);
        let cancellation = format!(
            "{{\"wallet_id\":\"{WALLET}\",\"operation_id\":\"{OPERATION}\",\"request_key\":\"{}\"}}",
            "cc".repeat(32)
        );
        assert_eq!(
            raw_call(&mut owner, "cancel_operation", &cancellation),
            expected,
            "owner cancel keeps terminal reason, original preview and original prepare key"
        );
        let cancelled = fs::read(fixture.directory.join("wallet.oliv")).unwrap();
        assert_eq!(sequence(&cancelled), row[5].parse::<u64>().unwrap());
        assert_eq!(
            raw_call(&mut owner, "cancel_operation", &cancellation),
            expected,
            "same cancel key returns its retained operation without another effect"
        );
        assert_eq!(
            fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
            cancelled
        );
        assert_output(
            fixture.client(true, false, "shutdown", None, None),
            0,
            &status(profile, "stopping", false),
            b"",
            "prepared fixture shutdown",
        );
        assert_output(
            server.finish(),
            0,
            b"",
            b"",
            "prepared fixture foreground exit",
        );
        fixture.assert_no_peer_connection();
        assert_eq!(
            fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
            cancelled
        );
        // These frontier values are independently frozen in each restart
        // plaintext. Reopening a terminal plan cannot allocate its change again.
        let mut reopened = olivine::wallet::Wallet::open(&fixture.directory, profile).unwrap();
        reopened.unlock(PASS).unwrap();
        let info = reopened.info().unwrap();
        assert_eq!((info.receive_next, info.change_next), (3, 1));
        assert_eq!(info.sequence, row[5].parse::<u64>().unwrap());
    }
}

#[test]
fn executable_agent_effects_preserve_owner_scope_and_closed_schema_precedence() {
    assert_eq!(
        olivine::hash::sha256(include_bytes!("fixtures/runtime-cli-agent-effects-v1.json"))
            .as_slice(),
        bytes("011a61a4df4a5f085e55c1e8bfe3ff05a316456d8138ba067a3b71537d9f776c")
    );
    assert_eq!(
        olivine::hash::sha256(CLI_EFFECT_CASES.as_bytes()).as_slice(),
        bytes("8c7868890072cdb1226b7ef5ce5679e88ca4e6e0763b4cbd087dcbd4abdba6fc")
    );
    assert_eq!(
        olivine::hash::sha256(CLI_OWNER_QUALIFICATIONS.as_bytes()).as_slice(),
        bytes("81a60fdb22c72f7d4472edd6b5673e0475c15fc20fe192e34a905286aee7b34c")
    );
    let historical = rows(CLI_EFFECT_CASES).collect::<Vec<_>>();
    let qualifications = rows(CLI_OWNER_QUALIFICATIONS).collect::<Vec<_>>();
    let expected_qualifications = [
        ("owner-receive-still-disallowed", "create_receive_request"),
        ("owner-synchronize-still-disallowed", "synchronize_account"),
        ("owner-cancel-still-disallowed", "cancel_operation"),
    ];
    assert_eq!(qualifications.len(), expected_qualifications.len());
    for (qualification, (id, method)) in qualifications.iter().zip(expected_qualifications) {
        assert_eq!(qualification.len(), 6);
        assert_eq!((qualification[0], qualification[1]), (id, method));
        let original = historical.iter().find(|row| row[0] == id).unwrap();
        assert_eq!(original.len(), 6);
        assert_eq!(qualification[2], original[2], "{id}: identical argv");
        let arguments = String::from_utf8(bytes(original[2])).unwrap();
        let arguments = arguments.split('\u{1f}').collect::<Vec<_>>();
        let method_index = arguments.iter().position(|arg| *arg == "--method").unwrap();
        assert_eq!(arguments[method_index + 1], method);
        assert_eq!((original[1], original[5]), ("usage", "2"));
        assert_eq!(qualification[5], "1");
        assert_eq!(bytes(qualification[3]), UNAVAILABLE);
        assert!(qualification[4].is_empty());
    }
    let fixture = Fixture::new(Profile::Mainnet);
    let original = fs::read(fixture.directory.join("wallet.oliv")).unwrap();
    let mut count = 0;
    let mut qualified_count = 0;
    for row in historical {
        assert_eq!(row.len(), 6);
        // Retain every historical input. Only these three exact owner argv
        // captures intentionally reach protected input after admission expands.
        let expected = match qualifications.iter().find(|current| current[0] == row[0]) {
            Some(current) => {
                qualified_count += 1;
                current.as_slice()
            }
            None => row.as_slice(),
        };
        let arguments = String::from_utf8(bytes(row[2])).unwrap();
        let args = arguments
            .split('\u{1f}')
            .map(|arg| match arg {
                "$STATE" => fixture.directory.clone().into_os_string(),
                _ => arg.into(),
            })
            .collect::<Vec<_>>();
        // Cleared environment/null stdin: valid agent cases lack credentials;
        // qualified owner cases have a bootstrap but no endpoint.
        assert_output(
            Process::spawn(command(&args)).finish(),
            expected[5].parse().unwrap(),
            &bytes(expected[3]),
            &bytes(expected[4]),
            row[0],
        );
        count += 1;
    }
    assert_eq!(count, 16);
    assert_eq!(qualified_count, 3);
    assert_eq!(
        fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
        original
    );
    fixture.assert_no_peer_connection();
}

#[test]
fn executable_owner_effects_preserve_role_schema_and_protected_input_precedence() {
    assert_eq!(
        olivine::hash::sha256(include_bytes!("fixtures/runtime-cli-owner-effects-v1.json"))
            .as_slice(),
        bytes("3f944822b3cb5cc52c04002dfceb70f2c8bd76fb803a46767e7747bf6617f5c1")
    );
    assert_eq!(
        olivine::hash::sha256(CLI_OWNER_EFFECT_CASES.as_bytes()).as_slice(),
        bytes("c0c37bed64a147b9c1e1535de53b462d68b2258e6fee4d45a00c9dad20a931d9")
    );
    let fixture = Fixture::new(Profile::Mainnet);
    let original = fs::read(fixture.directory.join("wallet.oliv")).unwrap();
    let no_bootstrap = fixture.directory.join("no-bootstrap");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&no_bootstrap)
        .unwrap();
    let mut count = 0;
    for row in rows(CLI_OWNER_EFFECT_CASES) {
        assert_eq!(row.len(), 6);
        let arguments = String::from_utf8(bytes(row[2])).unwrap();
        let args = arguments
            .split('\u{1f}')
            .map(|arg| match arg {
                "$STATE" => fixture.directory.clone().into_os_string(),
                "$NO_BOOTSTRAP" => no_bootstrap.clone().into_os_string(),
                _ => arg.into(),
            })
            .collect::<Vec<_>>();
        // Valid schemas fail at protected input/absent endpoint; role, pin and
        // closed-schema refusals keep their earlier fixed usage diagnostic.
        assert_output(
            Process::spawn(command(&args)).finish(),
            row[5].parse().unwrap(),
            &bytes(row[3]),
            &bytes(row[4]),
            row[0],
        );
        count += 1;
    }
    assert_eq!(count, 37);
    assert_eq!(
        fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
        original
    );
    assert_eq!(
        fs::read(fixture.directory.join("owner.bootstrap")).unwrap(),
        OWNER
    );
    assert!(fs::read_dir(&no_bootstrap).unwrap().next().is_none());
    fixture.assert_no_peer_connection();
}

#[test]
fn executable_syntax_and_protected_inputs_follow_frozen_failure_precedence() {
    let fixture = Fixture::new(Profile::Mainnet);
    for row in rows(CLI_CASES).filter(|row| matches!(row[1], "usage" | "help")) {
        let arguments = String::from_utf8(bytes(row[2])).unwrap();
        let args = arguments
            .split('\u{1f}')
            .map(|arg| match arg {
                "$STATE" => fixture.directory.clone().into_os_string(),
                "$CHAIN" => fixture.directory.join("headers.dat").into_os_string(),
                "$CONTEXT" => fixture.directory.join("context.hex").into_os_string(),
                // These two syntax-only recipes have a valid numeric peer;
                // bind that placeholder to our own held loopback endpoint.
                "127.0.0.1:1" => fixture.peer.local_addr().unwrap().to_string().into(),
                _ => arg.into(),
            })
            .collect::<Vec<_>>();
        let stdout = if row[1] == "help" {
            current_help(&row)
        } else {
            bytes(row[3])
        };
        assert_output(
            Process::spawn(command(&args)).finish(),
            row[5].parse().unwrap(),
            &stdout,
            &bytes(row[4]),
            row[0],
        );
    }
    // Valid syntax reaches protected input, never an argv/env passphrase path.
    assert_output(
        fixture.client(true, true, "unlock", None, None),
        1,
        UNAVAILABLE,
        b"",
        "non-FIFO stdin",
    );
    assert_output(
        fixture.client(true, true, "unlock", None, Some(b"short")),
        1,
        UNAVAILABLE,
        b"",
        "short FIFO",
    );
    let mut cmd = command(&fixture.client_args(true, true, "unlock", None));
    cmd.stdin(Stdio::piped());
    let mut oversized = Process::spawn(cmd);
    oversized
        .child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&[b'x'; 1025])
        .unwrap();
    // Keep the writer open: the sentinel must terminate without waiting EOF.
    assert_output(
        oversized.finish(),
        1,
        UNAVAILABLE,
        b"",
        "oversize open FIFO",
    );
    let args = fixture.client_args(false, false, "list_wallets", None);
    assert_output(
        Process::spawn(command(&args)).finish(),
        1,
        UNAVAILABLE,
        b"",
        "empty integration environment",
    );
    fixture.assert_no_peer_connection();
}

#[test]
fn executable_credential_argv_preserves_syntax_and_output_preflight_order() {
    assert_eq!(
        olivine::hash::sha256(CLI_CREDENTIAL_ARGV.as_bytes()).as_slice(),
        bytes("ff703b97b19f1e2764d24c1567f6ae902590b45db866c0d5249d1c3d543e6fbc")
    );
    assert_eq!(
        olivine::hash::sha256(CLI_HELP_QUALIFICATIONS.as_bytes()).as_slice(),
        bytes("e5f4e6ad463e807ce20f0b3aa1a2fec98e4f2809c9694e0463dbfcc5a8773627")
    );
    let fixture = Fixture::new(Profile::Mainnet);
    let original = fs::read(fixture.directory.join("wallet.oliv")).unwrap();
    let state = fixture.directory.join("credential-state");
    let no_bootstrap = fixture.directory.join("credential-no-bootstrap");
    let no_endpoint = fixture.directory.join("credential-no-endpoint");
    let output = fixture.directory.join("credential-output");
    let missing_output = fixture.directory.join("credential-missing");
    let missing_nonutf8 = fixture
        .directory
        .join(OsString::from_vec(vec![b'o', b'u', b't', 0xff]));
    for directory in [&state, &no_bootstrap, &no_endpoint, &output] {
        fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
    }
    for directory in [&state, &no_endpoint] {
        private_file(&directory.join("owner.bootstrap"), &OWNER);
    }
    // This inert held endpoint makes any unexpected RPC observable. Valid
    // output cases use separate exact missing-bootstrap/endpoint roots.
    let owner = UnixListener::bind(state.join("owner.sock")).unwrap();
    fs::set_permissions(state.join("owner.sock"), fs::Permissions::from_mode(0o600)).unwrap();
    owner.set_nonblocking(true).unwrap();
    let mut counts = [0; 3];
    let mut condition_counts = [0; 3];
    for row in rows(CLI_CREDENTIAL_ARGV) {
        assert_eq!(row.len(), 6);
        let selected_state = match row[0] {
            "valid-preflight-missing-bootstrap" => {
                condition_counts[1] += 1;
                &no_bootstrap
            }
            "valid-preflight-no-owner-endpoint" => {
                condition_counts[2] += 1;
                &no_endpoint
            }
            _ => &state,
        };
        let raw = bytes(row[2]);
        let args = raw
            .split(|byte| *byte == 0x1f)
            .map(|arg| {
                let path = match arg {
                    b"$STATE" => Some(selected_state),
                    b"$OUT" => Some(&output),
                    b"$OUT_MISSING" => Some(&missing_output),
                    b"$OUT_MISSING_NONUTF8" => Some(&missing_nonutf8),
                    _ => None,
                };
                path.map_or_else(
                    || OsString::from_vec(arg.to_vec()),
                    |path| path.as_os_str().to_os_string(),
                )
            })
            .collect::<Vec<_>>();
        let stdout = if row[1] == "help" {
            let prior = initialize::current_help(
                "tests/fixtures/runtime-cli-credential-argv-v1.tsv",
                &row,
                &bytes(row[3]),
            );
            export::current_help(
                "tests/fixtures/runtime-cli-credential-argv-v1.tsv",
                &row,
                &prior,
            )
        } else {
            bytes(row[3])
        };
        assert_output(
            Process::spawn(command(&args)).finish(),
            row[5].parse().unwrap(),
            &stdout,
            &bytes(row[4]),
            row[0],
        );
        match row[1] {
            "usage" => counts[0] += 1,
            "help" => counts[1] += 1,
            "unavailable" => {
                counts[2] += 1;
                if selected_state == &state {
                    condition_counts[0] += 1;
                }
            }
            _ => panic!("closed argv outcome"),
        }
        assert!(
            matches!(owner.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
            "{}: no owner RPC",
            row[0]
        );
        assert!(
            fs::read_dir(&output).unwrap().next().is_none(),
            "{}: no output/temp",
            row[0]
        );
        assert!(!missing_output.exists());
        assert!(!missing_nonutf8.exists());
        assert_eq!(
            fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
            original
        );
    }
    assert_eq!(counts.iter().sum::<usize>(), 72);
    assert_eq!(counts[1], 4);
    assert_eq!(condition_counts[1..], [1, 1]);
    assert!(condition_counts[0] > 0);
    assert!(fs::read_dir(&no_bootstrap).unwrap().next().is_none());
    for directory in [&state, &no_endpoint] {
        assert_eq!(fs::read(directory.join("owner.bootstrap")).unwrap(), OWNER);
        assert!(!directory.join("wallet.oliv").exists());
        assert!(!directory.join("wallet.lock").exists());
        assert!(!directory.join("headers.dat").exists());
    }
    assert_eq!(fs::read_dir(&no_endpoint).unwrap().count(), 1);
    assert_eq!(fs::read_dir(&state).unwrap().count(), 2);
    fixture.assert_no_peer_connection();
}

#[test]
fn foreground_processes_publish_exact_reads_and_retire_control_descriptors() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let fixture = Fixture::new(profile);
        let original = fs::read(fixture.directory.join("wallet.oliv")).unwrap();
        let server = fixture.start();
        assert_eq!(
            fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
            original,
            "locked startup does not rewrite"
        );
        assert_output(
            Process::spawn(command(&fixture.serve_args())).finish(),
            1,
            b"",
            FAILURE,
            "second foreground writer",
        );
        assert_output(
            fixture.client(true, true, "get_owner_status", None, None),
            0,
            &status(profile, "locked", false),
            b"",
            "locked status",
        );

        let mut old_locked = raw_owner(&fixture, true);
        if profile == Profile::Mainnet {
            let wrong = "{\"passphrase_hex\":\"77726f6e67207075626c69632070617373706872617365\"}";
            assert_eq!(
                raw_call(&mut old_locked, "unlock", wrong),
                error("keyUnavailable", "Key is unavailable.")
            );
            assert_eq!(
                raw_call(&mut old_locked, "get_owner_status", "{}"),
                status(profile, "locked", false),
                "failed unlock keeps its session"
            );
        }
        assert_output(
            fixture.client(true, true, "unlock", None, Some(PASS)),
            0,
            &status(profile, "unlocked", true),
            b"",
            "piped owner unlock",
        );
        assert_retired(&mut old_locked);
        let after_startup = fs::read(fixture.directory.join("wallet.oliv")).unwrap();
        assert_ne!(
            after_startup, original,
            "startup reconciles old unfinished operations"
        );

        for row in rows(POST_STARTUP).filter(|row| row[1] == network(profile)) {
            let owner = row[2] == "get_operation" && row[3].starts_with("81");
            let input = params(row[2], row[3], row[4]);
            assert_output(
                fixture.client(owner, false, row[2], Some(&input), None),
                0,
                &bytes(row[5]),
                b"",
                row[0],
            );
        }
        for method in ["list_integrations", "get_recovery_status"] {
            let input = format!("{{\"wallet_id\":\"{WALLET}\"}}");
            assert_output(
                fixture.client(true, false, method, Some(&input), None),
                0,
                &metadata(profile, method),
                b"",
                method,
            );
        }
        let stale = format!(
            "{{\"wallet_id\":\"{WALLET}\",\"account_id\":\"{ACCOUNT}\",\"cursor\":\"{WALLET}{ACCOUNT}012a0000000000000028000000\"}}"
        );
        assert_output(
            fixture.client(false, false, "list_transactions", Some(&stale), None),
            1,
            &error("staleCursor", "Cursor is stale."),
            b"",
            "old sequence42 cursor",
        );
        let mut wrong_pins = fixture.client_args(true, false, "get_owner_status", None);
        let index = wrong_pins
            .iter()
            .position(|arg| arg == "--wallet-id")
            .unwrap();
        wrong_pins[index + 1] = "abababababababababababababababab".into();
        assert_output(
            Process::spawn(command(&wrong_pins)).finish(),
            1,
            UNAVAILABLE,
            b"",
            "wrong complete owner pins",
        );
        assert_eq!(
            fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
            after_startup,
            "reads, errors and pin refusals do not publish"
        );

        let mut idempotent = raw_owner(&fixture, false);
        assert_eq!(
            raw_call(
                &mut idempotent,
                "unlock",
                "{\"passphrase_hex\":\"77726f6e67207075626c69632070617373706872617365\"}"
            ),
            status(profile, "unlocked", true)
        );
        assert_retired(&mut idempotent);
        let mut locking = raw_owner(&fixture, false);
        assert_eq!(
            raw_call(&mut locking, "lock", "{}"),
            status(profile, "locked", false)
        );
        assert_retired(&mut locking);
        assert_output(
            fixture.client(false, false, "list_wallets", None, None),
            1,
            UNAVAILABLE,
            b"",
            "agent unavailable after lock",
        );
        assert_output(
            fixture.client(true, true, "shutdown", None, None),
            0,
            &status(profile, "stopping", false),
            b"",
            "locked shutdown",
        );
        assert_output(server.finish(), 0, b"", b"", "orderly foreground exit");
        assert!(!fixture.directory.join("owner.sock").exists());
        assert!(!fixture.directory.join("agent.sock").exists());
        assert_eq!(
            fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
            after_startup
        );

        let restarted = fixture.start();
        assert_output(
            fixture.client(true, true, "get_owner_status", None, None),
            0,
            &status(profile, "locked", false),
            b"",
            "restart is locked",
        );
        assert_output(
            fixture.client(true, true, "shutdown", None, None),
            0,
            &status(profile, "stopping", false),
            b"",
            "restart shutdown",
        );
        assert_output(restarted.finish(), 0, b"", b"", "restart foreground exit");
        fixture.assert_no_peer_connection();
    }
}

#[test]
fn cold_header_inspection_survives_and_recorded_stale_endpoints_recover_locked() {
    let fixture = Fixture::new(Profile::Mainnet);
    fs::write(
        fixture.directory.join("headers.dat"),
        b"exposed corrupt header fixture",
    )
    .unwrap();
    let mut server = fixture.start();
    // Socket names exist before their ownership record is durably published.
    // A handled request proves the foreground completed endpoint publication.
    assert_output(
        fixture.client(true, true, "get_owner_status", None, None),
        0,
        &status(fixture.profile, "locked", false),
        b"",
        "cold-header foreground ready",
    );
    let live_record = fs::read(fixture.directory.join("wallet.lock")).unwrap();
    assert_output(
        fixture.recover_endpoints(),
        1,
        UNAVAILABLE,
        b"",
        "active writer refuses recovery",
    );
    assert_eq!(
        fs::read(fixture.directory.join("wallet.lock")).unwrap(),
        live_record
    );
    assert_output(
        fixture.client(true, true, "unlock", None, Some(PASS)),
        0,
        &status(fixture.profile, "unlocked", true),
        b"",
        "cold-header owner unlock",
    );
    for method in ["list_integrations", "get_recovery_status"] {
        let input = format!("{{\"wallet_id\":\"{WALLET}\"}}");
        assert_output(
            fixture.client(true, false, method, Some(&input), None),
            0,
            &metadata(fixture.profile, method),
            b"",
            "cold-header metadata",
        );
    }
    let operation = params("get_operation", "81818181818181818181818181818181", "");
    let expected = rows(POST_STARTUP)
        .find(|row| row[0] == "mainnet-reconciled-81818181818181818181818181818181")
        .unwrap();
    assert_output(
        fixture.client(true, false, "get_operation", Some(&operation), None),
        0,
        &bytes(expected[5]),
        b"",
        "cold-header operation inspection",
    );
    assert_output(
        fixture.client(
            true,
            false,
            "get_balance",
            Some(&params("get_balance", "", "")),
            None,
        ),
        1,
        UNAVAILABLE,
        b"",
        "cold-header account view unavailable",
    );
    assert_output(
        fixture.client(false, false, "list_wallets", None, None),
        1,
        UNAVAILABLE,
        b"",
        "cold-header integration unavailable",
    );
    let owner = fs::symlink_metadata(fixture.directory.join("owner.sock")).unwrap();
    let agent = fs::symlink_metadata(fixture.directory.join("agent.sock")).unwrap();
    let snapshot = fs::read(fixture.directory.join("wallet.oliv")).unwrap();
    server.child.kill().unwrap();
    let stopped = server.finish();
    assert!(!stopped.status.success());
    assert!(stopped.stdout.is_empty());
    assert_eq!(stopped.stderr, COLD);
    assert_output(
        Process::spawn(command(&fixture.serve_args())).finish(),
        1,
        b"",
        FAILURE,
        "stale endpoints refuse restart",
    );
    for (basename, prior) in [("owner.sock", owner), ("agent.sock", agent)] {
        let current = fs::symlink_metadata(fixture.directory.join(basename)).unwrap();
        assert_eq!(
            (current.dev(), current.ino(), current.mode()),
            (prior.dev(), prior.ino(), prior.mode())
        );
    }
    assert_eq!(
        fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
        snapshot
    );
    let headers = fs::read(fixture.directory.join("headers.dat")).unwrap();
    let bootstrap = fs::read(fixture.directory.join("owner.bootstrap")).unwrap();
    assert_output(
        fixture.recover_endpoints(),
        0,
        ENDPOINTS_RECOVERED,
        b"",
        "recorded stale endpoints recovered",
    );
    assert!(!fixture.directory.join("owner.sock").exists());
    assert!(!fixture.directory.join("agent.sock").exists());
    assert!(
        fs::read(fixture.directory.join("wallet.lock"))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
        snapshot
    );
    assert_eq!(
        fs::read(fixture.directory.join("headers.dat")).unwrap(),
        headers
    );
    assert_eq!(
        fs::read(fixture.directory.join("owner.bootstrap")).unwrap(),
        bootstrap
    );
    let restarted = fixture.start();
    assert_output(
        fixture.client(true, true, "get_owner_status", None, None),
        0,
        &status(fixture.profile, "locked", false),
        b"",
        "recovered restart is locked",
    );
    assert_eq!(
        fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
        snapshot
    );
    assert_output(
        fixture.client(true, true, "shutdown", None, None),
        0,
        &status(fixture.profile, "stopping", false),
        b"",
        "recovered locked shutdown",
    );
    assert_output(
        restarted.finish(),
        0,
        b"",
        COLD,
        "recovered foreground exit",
    );
    fixture.assert_no_peer_connection();
}

#[test]
fn native_crash_recovery_retains_admitted_payment_bytes_counts_and_liability() {
    const OPERATION: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
    // Conditional, permanently exposed admitted ledger. This is preservation
    // evidence, not a real funding, signature-production or relay observation.
    let plain =
        include_bytes!("fixtures/relay-admission-mainnet-ended-local-write-plaintext-v1.json");
    let plain = plain.strip_suffix(b"\n").unwrap_or(plain);
    // Header/key assembly follows the frozen public envelope vector; no
    // private custody API or production test export is needed.
    let vector = include_str!("fixtures/custody-envelope-v1.tsv")
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .find(|row| row[0] == "mainnet-snapshot")
        .unwrap();
    let original = bytes(vector[11]);
    let mut header: [u8; 128] = original[..128].try_into().unwrap();
    header[104..112].copy_from_slice(&61_u64.to_le_bytes());
    header[112..120].copy_from_slice(&(plain.len() as u64).to_le_bytes());
    header[120..124].copy_from_slice(&3_u32.to_le_bytes());
    let mut nonce = [0; 24];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut nonce)
        .unwrap();
    header[80..104].copy_from_slice(&nonce);
    let prk = olivine::hkdf::hkdf_sha256_extract(&header[16..32], &bytes(vector[4]));
    let mut info = b"olivine/custody/v1/snapshot\0".to_vec();
    info.extend(&header[12..16]);
    info.extend(&header[32..48]);
    let mut key = [0; 32];
    olivine::hkdf::hkdf_sha256_expand(&prk, &info, &mut key).unwrap();
    let mut encoded = header.to_vec();
    encoded.extend(olivine::chacha20poly1305::seal(&key, &nonce, &header, plain).unwrap());
    let hex: String = encoded.iter().map(|byte| format!("{byte:02x}")).collect();
    let fixture = Fixture::with_snapshot(Profile::Mainnet, Some(&hex));
    fs::write(
        fixture.directory.join("headers.dat"),
        b"public cold header fixture",
    )
    .unwrap();
    let mut server = fixture.start();
    assert_output(
        fixture.client(true, true, "unlock", None, Some(PASS)),
        0,
        &status(fixture.profile, "unlocked", true),
        b"",
        "admitted fixture unlock",
    );
    let operation = params("get_operation", OPERATION, "");
    let before = fixture.client(true, false, "get_operation", Some(&operation), None);
    assert!(before.status.success());
    assert!(before.stderr.is_empty());
    let public = std::str::from_utf8(&before.stdout).unwrap();
    for field in [
        "\"state\":\"uncertain\"",
        "\"ordinary_admissions\":\"1\"",
        "\"owner_admissions\":\"0\"",
        "\"liability_held\":true",
        "\"preview_digest\":\"f5e46b64985ee15db9b33dcbdd6246872d9f8361d9dda4caf8d09b1de975df41\"",
    ] {
        assert!(public.contains(field), "{field}");
    }
    let snapshot = fs::read(fixture.directory.join("wallet.oliv")).unwrap();
    let nonce: [u8; 24] = snapshot[80..104].try_into().unwrap();
    let decoded =
        olivine::chacha20poly1305::open(&key, &nonce, &snapshot[..128], &snapshot[128..]).unwrap();
    let decoded = std::str::from_utf8(&decoded).unwrap();
    assert!(decoded.contains("\"signed_transaction_digest\":\"222bbb6a8bd64dae552740eccc41bb0e0c41dae27c3edc5552ef98345f29cb0e\""));
    assert!(decoded.contains("\"transport_outcome\":\"localWriteComplete\""));
    server.child.kill().unwrap();
    let killed = server.finish();
    assert!(!killed.status.success());
    assert_eq!(killed.stderr, COLD);
    assert_output(
        fixture.recover_endpoints(),
        0,
        ENDPOINTS_RECOVERED,
        b"",
        "admitted fixture endpoint recovery",
    );
    assert_eq!(
        fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
        snapshot
    );
    let restarted = fixture.start();
    assert_output(
        fixture.client(true, true, "get_owner_status", None, None),
        0,
        &status(fixture.profile, "locked", false),
        b"",
        "admitted fixture locked restart",
    );
    assert_eq!(
        fs::read(fixture.directory.join("wallet.oliv")).unwrap(),
        snapshot
    );
    assert_output(
        fixture.client(true, true, "unlock", None, Some(PASS)),
        0,
        &status(fixture.profile, "unlocked", true),
        b"",
        "admitted fixture explicit unlock",
    );
    assert_output(
        fixture.client(true, false, "get_operation", Some(&operation), None),
        0,
        &before.stdout,
        b"",
        "admitted payment remains the same operation",
    );
    assert_output(
        fixture.client(true, false, "shutdown", None, None),
        0,
        &status(fixture.profile, "stopping", false),
        b"",
        "admitted fixture shutdown",
    );
    assert_output(restarted.finish(), 0, b"", COLD, "admitted fixture retired");
    fixture.assert_no_peer_connection();
}
