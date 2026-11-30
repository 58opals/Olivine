//! Executable proof for guided setup's own durable enrollment boundary.

use super::*;
use super::{
    initialize::Temporary,
    mcp::{Value, member, string},
};

#[test]
fn request_key_prints_one_fresh_lowercase_key_without_wallet_access() {
    let generate = || success(command(&["request-key".into()]).output().unwrap());
    let first = generate();
    let second = generate();
    for line in [&first, &second] {
        assert_eq!(line.len(), 65);
        assert_eq!(line[64], b'\n');
        assert!(
            line[..64]
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        );
        assert!(line[..64].iter().any(|byte| *byte != b'0'));
    }
    assert_ne!(first, second);
    let extra = command(&["request-key".into(), "retry".into()])
        .output()
        .unwrap();
    assert_eq!(extra.status.code(), Some(2));
    assert!(extra.stdout.is_empty());
}
use std::os::unix::fs::FileTypeExt;

pub(super) fn setup(state: &Path, action: &str, args: &[&str]) -> Command {
    let mut child = command(&[
        "setup".into(),
        action.into(),
        "--directory".into(),
        state.as_os_str().to_owned(),
    ]);
    child.args(args);
    child
}

pub(super) fn invoke(state: &Path, action: &str, args: &[&str], input: Option<&[u8]>) -> Output {
    let mut command = setup(state, action, args);
    if input.is_some() {
        command.stdin(Stdio::piped());
    }
    let mut process = Process::spawn(command);
    if let Some(bytes) = input {
        process
            .child
            .stdin
            .take()
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }
    process.finish()
}

pub(super) fn success(output: Output) -> Vec<u8> {
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(output.stderr.is_empty());
    output.stdout
}

pub(super) fn registration_args<'a>(entry: &'a Value, state: &Path, client: &str) -> Vec<&'a str> {
    assert_eq!(
        fs::canonicalize(string(entry, "command")).unwrap(),
        fs::canonicalize(env!("CARGO_BIN_EXE_olivine")).unwrap()
    );
    let Value::Array(args) = member(entry, "args") else {
        panic!("expected direct registration arguments");
    };
    let args = args
        .iter()
        .map(|arg| match arg {
            Value::String(value) => value.as_str(),
            _ => panic!("launcher argument is not a string"),
        })
        .collect::<Vec<_>>();
    assert_eq!(&args[..2], ["setup", "mcp"]);
    assert_eq!((args.len() - 2) % 2, 0);
    assert_eq!(
        Path::new(registration_arg(&args, "--directory")),
        state.canonicalize().unwrap()
    );
    assert_eq!(registration_arg(&args, "--client"), client);
    let pin = registration_arg(&args, "--expected-connection");
    assert_eq!(pin.len(), 64);
    assert!(pin.bytes().all(|byte| byte.is_ascii_hexdigit()));
    args
}

pub(super) fn registration_arg<'a>(args: &[&'a str], flag: &str) -> &'a str {
    args[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .find(|pair| pair[0] == flag)
        .unwrap_or_else(|| panic!("no {flag} in pinned registration"))[1]
}

pub(super) fn assert_no_shell_launcher(state: &Path, client: &str) {
    assert!(
        fs::read_dir(state.join("clients").join(client))
            .unwrap()
            .all(|file| file
                .unwrap()
                .path()
                .extension()
                .is_none_or(|ext| ext != "sh")),
        "registration wrote a shell launcher"
    );
}

pub(super) fn check_native_launcher(
    output: &[u8],
    state: &Path,
    client: &str,
    entry: &Value,
) -> PathBuf {
    let text = std::str::from_utf8(output).unwrap();
    let launch = PathBuf::from(text.strip_suffix('\n').unwrap());
    let owner = state.canonicalize().unwrap().join("clients").join(client);
    assert_eq!(launch.parent(), Some(owner.as_path()));
    let stem = launch.file_name().unwrap().to_str().unwrap();
    let digest = stem.strip_prefix("mcp-native-").unwrap();
    assert_eq!(digest.len(), 32);
    assert!(
        digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
    assert_eq!(
        fs::read_link(&launch).unwrap(),
        fs::canonicalize(string(entry, "command")).unwrap()
    );
    let record = launch.with_extension("json");
    let metadata = fs::symlink_metadata(&record).unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    assert_eq!(metadata.uid(), fs::metadata(owner).unwrap().uid());
    assert_eq!(super::mcp::object(&fs::read(record).unwrap()), *entry);
    launch
}

pub(super) fn start(state: &Path) -> Process {
    let runtime = Process::spawn(setup(state, "serve", &["--peer", "127.0.0.1:0"]));
    let deadline = Instant::now() + Duration::from_secs(10);
    while !fs::symlink_metadata(state.join("wallet/agent.sock"))
        .is_ok_and(|meta| meta.file_type().is_socket())
    {
        assert!(Instant::now() < deadline, "guided authority did not start");
        thread::sleep(Duration::from_millis(5));
    }
    runtime
}

#[test]
fn dedicated_setup_reuses_the_bound_wallet_and_payment_client() {
    use super::mcp::{Bridge, Value, call_tool, fixture, member, object, string};

    let parent = Temporary::new();
    let state = parent.0.join("dedicated");
    let args = ["--profile", "chipnet", "--client", "checkout"];
    let provision = |input| invoke(&state, "dedicated", &args, input);
    let initial = object(&success(provision(Some(PASS))));
    assert_eq!(string(&initial, "status"), "authorityRequired");
    assert_eq!(string(&initial, "wallet_state"), "created");
    assert_eq!(string(&initial, "network_profile"), "chipnet");
    assert_eq!(string(&initial, "client"), "checkout");
    assert!(!state.join("clients/checkout").exists());

    let different_target = [
        ["--profile", "chipnet", "--client", "another"],
        ["--profile", "mainnet", "--client", "checkout"],
    ];
    for args in different_target {
        let refused = invoke(&state, "dedicated", &args, None);
        assert_eq!(refused.status.code(), Some(1));
        assert_eq!(
            string(&object(&refused.stdout), "code"),
            "dedicatedSetupRefused"
        );
        assert!(!state.join("wallet/owner.sock").exists());
    }

    let runtime = start(&state);
    let connected = object(&success(provision(Some(PASS))));
    assert_eq!(string(&connected, "status"), "hostRegistrationRequired");
    assert_eq!(string(&connected, "local_grant"), "activePayments");
    assert_eq!(string(&connected, "mcp_authentication"), "unverified");
    assert_eq!(member(&connected, "spend_ready"), &Value::Bool(false));
    assert_eq!(string(&connected, "payment_policy"), "autonomous");
    let identity = member(&connected, "expected_identity");
    let entry = member(&connected, "host_launcher");
    let argv = registration_args(entry, &state, "checkout");
    assert_eq!(argv.len(), 8);
    assert_no_shell_launcher(&state, "checkout");
    let mut command = Command::new(string(entry, "command"));
    command
        .args(&argv)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut bridge = Bridge::spawn(command);
    bridge.initialize(member(&fixture(), "frames"));
    let reply = call_tool(&mut bridge, "wallets", "list_wallets", "{}");
    let data = member(
        member(member(&reply, "result"), "structuredContent"),
        "data",
    );
    let Value::Array(wallets) = member(data, "wallets") else {
        panic!("expected authenticated wallet");
    };
    assert_eq!(wallets.len(), 1);
    let wallet_id = string(&wallets[0], "wallet_id");
    assert_eq!(wallet_id, string(identity, "wallet_id"));
    let reply = call_tool(
        &mut bridge,
        "accounts",
        "list_accounts",
        &format!(r#"{{"wallet_id":"{wallet_id}"}}"#),
    );
    let data = member(
        member(member(&reply, "result"), "structuredContent"),
        "data",
    );
    let Value::Array(accounts) = member(data, "accounts") else {
        panic!("expected authenticated account");
    };
    assert_eq!(accounts.len(), 1);
    assert_eq!(
        string(&accounts[0], "account_id"),
        string(identity, "account_id")
    );
    assert_eq!(string(&accounts[0], "policy"), "autonomous");
    bridge.close_input();
    bridge.finish(0, b"");

    let grant = fs::read(state.join("clients/checkout/connection")).unwrap();
    assert_eq!(object(&success(provision(None))), connected);
    assert_eq!(
        object(&success(invoke(
            &state,
            "launcher",
            &["--client", "checkout", "--format", "json"],
            None,
        ))),
        *entry
    );
    assert_no_shell_launcher(&state, "checkout");
    assert_eq!(fs::read_dir(state.join("clients")).unwrap().count(), 1);

    let request_key = "cc".repeat(32);
    success(invoke(
        &state,
        "set-payment-mode",
        &[
            "--mode",
            "owner-approval",
            "--expected-policy-revision",
            "1",
            "--request-key",
            &request_key,
        ],
        None,
    ));
    let repeated = object(&success(provision(None)));
    assert_eq!(string(&repeated, "payment_policy"), "approvalRequired");
    assert_eq!(member(&repeated, "expected_identity"), identity);
    assert_eq!(member(&repeated, "host_launcher"), entry);
    assert_eq!(
        fs::read(state.join("clients/checkout/connection")).unwrap(),
        grant
    );
    // Retire the client while the wallet is autonomous. Losing its local
    // records must not authorize another enrollment under the same name.
    let request_key = "dd".repeat(32);
    success(invoke(
        &state,
        "set-payment-mode",
        &[
            "--mode",
            "yolo",
            "--expected-policy-revision",
            "2",
            "--request-key",
            &request_key,
            "--acknowledge-wallet-wide-spending",
            "yes",
        ],
        None,
    ));
    success(invoke(&state, "revoke", &["--client", "checkout"], None));
    assert_eq!(provision(None).status.code(), Some(1));
    assert_eq!(
        fs::read(state.join("clients/checkout/connection")).unwrap(),
        grant
    );
    let client_dir = state.join("clients/checkout");
    fs::rename(&client_dir, parent.0.join("retired-client")).unwrap();
    assert_eq!(provision(None).status.code(), Some(1));
    assert!(!client_dir.join("credential").exists());
    success(invoke(&state, "stop", &[], None));
    assert!(runtime.finish().status.success());
}

#[test]
fn dedicated_setup_refuses_an_existing_ordinary_wallet_before_starting_it() {
    use super::mcp::{object, string};

    let parent = Temporary::new();
    let state = parent.0.join("ordinary");
    success(invoke(
        &state,
        "init",
        &["--profile", "chipnet"],
        Some(PASS),
    ));
    let wallet = state.join("wallet/wallet.oliv");
    let snapshot = fs::read(&wallet).unwrap();
    let args = [
        "--profile",
        "chipnet",
        "--client",
        "checkout",
        "--peer",
        "127.0.0.1:1",
    ];
    let refused = invoke(&state, "dedicated", &args, None);
    assert_eq!(refused.status.code(), Some(1));
    assert!(string(&object(&refused.stdout), "message").contains("not bound"));
    assert!(!state.join("wallet/owner.sock").exists());
    assert_eq!(fs::read_dir(state.join("clients")).unwrap().count(), 0);
    assert_eq!(fs::read(wallet).unwrap(), snapshot);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn guided_mainnet_https_requires_receive_only_and_a_single_source() {
    let parent = Temporary::new();
    let state = parent.0.join("mainnet");
    let common = [
        "--https-tip",
        "https://tip.example.test/status",
        "--https-block",
        "https://blocks.example.test/{hash}/raw",
    ];
    let json = ["--https-headers", "https://headers.example.test/headers"];
    let binary = ["--https-binary-headers", "https://headers.example.test"];
    let broadcast = [
        "--https-broadcast",
        "https://relay.example.test/transaction",
    ];
    success(invoke(
        &state,
        "init",
        &["--profile", "mainnet"],
        Some(PASS),
    ));
    let refuse = |source: &[&str], reason| {
        let refused = invoke(&state, "serve", source, None);
        assert!(!refused.status.success());
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(stderr.contains(reason), "{stderr}");
        assert!(refused.stdout.is_empty());
        assert!(!state.join("wallet/owner.sock").exists());
        assert!(!state.join("wallet/agent.sock").exists());
    };
    refuse(
        &[&common[..], &json, &binary].concat(),
        "Choose one HTTPS header source.",
    );
    refuse(
        &[
            &common[..],
            &["--https-binary-headers", "https://tip.example.test"],
        ]
        .concat(),
        "Choose valid HTTPS routes",
    );

    for headers in [json, binary] {
        let source = [&common[..], &headers].concat();
        refuse(
            &[source.as_slice(), &broadcast].concat(),
            "Omit --https-broadcast",
        );
        refuse(
            &[source.as_slice(), &["--peer", "127.0.0.1:0"]].concat(),
            "Invalid setup arguments",
        );

        let mut runtime = Process::spawn(setup(&state, "serve", &source));
        let deadline = Instant::now() + Duration::from_secs(10);
        while !fs::symlink_metadata(state.join("wallet/agent.sock"))
            .is_ok_and(|meta| meta.file_type().is_socket())
        {
            assert!(
                runtime.child.try_wait().unwrap().is_none() && Instant::now() < deadline,
                "Mainnet HTTPS authority did not start with {}",
                headers[0]
            );
            thread::sleep(Duration::from_millis(5));
        }
        success(invoke(&state, "stop", &[], None));
        assert_output(
            runtime.finish(),
            0,
            b"",
            b"Olivine authority started locked. Use setup unlock in the owner Terminal.\n",
            "receive-only Mainnet HTTPS authority",
        );
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
const MANAGED_OFFLINE_STATUS: &[u8] = b"Wallet authority is offline.";
#[cfg(any(target_os = "macos", target_os = "linux"))]
const MANAGED_STORE_BUSY_STATUS: &[u8] = b"Wallet stores are in use.";

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn wait_for_managed_offline(state: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(Instant::now() < deadline, "managed authority did not stop");
        if !state.join("wallet/owner.sock").exists() && !state.join("wallet/agent.sock").exists() {
            let status = invoke(state, "status", &[], None);
            assert!(
                status.status.success() && status.stderr.is_empty(),
                "managed shutdown status failed, exit={:?}",
                status.status.code(),
            );
            if status.stdout.starts_with(MANAGED_OFFLINE_STATUS) {
                return;
            }
            assert!(
                status.stdout.starts_with(MANAGED_STORE_BUSY_STATUS),
                "managed shutdown did not report offline or in-use stores",
            );
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn managed_setup_reports_held_writers_before_restarting_the_same_wallet() {
    use super::mcp::object;

    let parent = Temporary::new();
    let state = parent.0.join("managed writer handoff");
    success(invoke(
        &state,
        "init",
        &["--profile", "mainnet"],
        Some(PASS),
    ));
    let wallet = state.join("wallet/wallet.oliv");
    let headers = state.join("headers.dat");
    let saved_wallet = fs::read(&wallet).unwrap();
    let saved_headers = fs::read(&headers).unwrap();
    wait_for_managed_offline(&state);

    for (store, filename) in [
        ("headers", "headers.dat.lock"),
        ("wallet", "wallet/wallet.lock"),
    ] {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(state.join(filename))
            .unwrap();
        lock.try_lock().unwrap();
        let status = invoke(&state, "status", &[], None);
        assert!(
            status.status.success() && status.stderr.is_empty(),
            "held {store} writer status failed, exit={:?}",
            status.status.code(),
        );
        assert!(
            status.stdout.starts_with(MANAGED_STORE_BUSY_STATUS),
            "held {store} writer was not reported in use",
        );
        let refused = invoke(&state, "prepare", &[], None);
        drop(lock);
        assert_eq!(
            refused.status.code(),
            Some(1),
            "held {store} writer prepare exit"
        );
        assert!(
            refused.stderr.is_empty(),
            "held {store} writer prepare stderr"
        );
        let blocked = object(&refused.stdout);
        assert_eq!(string(&blocked, "status"), "blocked");
        assert_eq!(string(&blocked, "code"), "authorityPending");
        assert_eq!(string(&blocked, "next_action"), "retryPrepare");
        wait_for_managed_offline(&state);

        let restarted = success(invoke(&state, "prepare", &[], None));
        success(invoke(&state, "stop", &[], None));
        wait_for_managed_offline(&state);
        let ready = object(&restarted);
        assert_eq!(string(&ready, "status"), "ownerInputRequired");
        assert_eq!(string(&ready, "authority_state"), "locked");
        assert!(
            fs::read(&wallet).unwrap() == saved_wallet,
            "wallet snapshot changed"
        );
        assert!(
            fs::read(&headers).unwrap() == saved_headers,
            "header snapshot changed"
        );
        assert!(
            fs::read_dir(state.join("clients"))
                .unwrap()
                .next()
                .is_none()
        );
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn managed_setup_resumes_a_detached_locked_wallet_and_keeps_one_receive_grant() {
    use super::mcp::{Bridge, Value, call_tool, fixture, member, object, string};

    #[track_caller]
    fn checked(stage: &str, action: &str, output: Output, require_empty_stderr: bool) -> Vec<u8> {
        use std::os::unix::process::ExitStatusExt;
        fn refusal(output: &Output) -> &'static str {
            const PREFIX: &[u8] = b"{\"schema_version\":1,\"status\":\"blocked\",\"code\":\"";
            const PENDING: &[u8] =
                b"authorityPending\",\"next_action\":\"retryPrepare\",\"message\":\"";
            let stderr = output.stderr.strip_suffix(b"\n");
            if stderr == Some(b"Unlock could not be confirmed. Run setup status.") {
                return "unlockUnconfirmed";
            }
            if stderr == Some(b"Could not confirm shutdown. Run setup status for the selected wallet before restarting.") {
                return "shutdownUnconfirmed";
            }
            if let Some(reply) = output.stdout.strip_prefix(PREFIX) {
                if reply == b"prepareRefused\",\"next_action\":\"inspectSetup\",\"message\":\"Owner authority is unavailable. Check setup status for the selected wallet. If startup refuses stale endpoints, confirm the authority stopped before running setup recover-endpoints.\"}\n" {
                    return "prepareRefusedOwnerAuthorityUnavailable";
                }
                match reply.strip_prefix(PENDING) {
                    Some(b"The authority is changing state. Wait for the action to finish, then retry.\"}\n") => return "authorityStateBusy",
                    Some(b"Authority startup could not be confirmed. Check setup status before retrying. A starting authority may still finish.\"}\n") => return "authorityStartupPending",
                    _ => {}
                }
                for code in [
                    "authorityIncompatible",
                    "authorityPending",
                    "authorityUnverified",
                    "prepareRefused",
                    "startRefused",
                    "recoveryRequired",
                    "clockUnavailable",
                ] {
                    if reply
                        .strip_prefix(code.as_bytes())
                        .is_some_and(|tail| tail.starts_with(b"\","))
                    {
                        return code;
                    }
                }
            }
            "unclassified"
        }
        assert!(
            output.status.success() && (!require_empty_stderr || output.stderr.is_empty()),
            "MANAGED_SETUP_DIAGNOSTIC stage={stage} action={action} exit={:?} signal={:?} stdout_bytes={} stderr_bytes={} refusal={}",
            output.status.code(),
            output.status.signal(),
            output.stdout.len(),
            output.stderr.len(),
            refusal(&output),
        );
        output.stdout
    }

    struct StopOnDrop<'a>(&'a Path);
    impl Drop for StopOnDrop<'_> {
        fn drop(&mut self) {
            let stopped = setup(self.0, "stop", &[]).output();
            if !thread::panicking() {
                let output = stopped.unwrap_or_else(|error| {
                    panic!(
                        "MANAGED_SETUP_DIAGNOSTIC stage=cleanup-stop action=stop spawn_errno={:?}",
                        error.raw_os_error(),
                    )
                });
                checked("cleanup-stop", "stop", output, false);
                wait_for_managed_offline(self.0);
            }
        }
    }

    let parent = Temporary::new();
    let state = parent.0.join("first '$(false)");
    let invocation = |stage, action, args: &[&str], input| {
        checked(stage, action, invoke(&state, action, args, input), true)
    };
    let check = |stage, action, fields: &[&str]| {
        let text = String::from_utf8(invocation(stage, action, &[], None)).unwrap_or_else(|_| {
            panic!("MANAGED_SETUP_MARKER stage={stage} action={action} malformed_output")
        });
        for field in fields {
            assert!(
                text.contains(field),
                "MANAGED_SETUP_MARKER stage={stage} action={action} expected_marker_missing",
            );
        }
    };
    check(
        "initial-prepare",
        "prepare",
        &[
            r#""status":"ownerInputRequired""#,
            r#""wallet_state":"absent""#,
            r#""--expected-directory""#,
        ],
    );
    let other = parent.0.join("different wallet");
    let refused = invoke(
        &state,
        "authorize",
        &["--expected-directory", other.to_str().unwrap()],
        None,
    );
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&refused.stdout).contains("resolved a different wallet directory")
    );
    assert!(!state.exists() && !other.exists());
    let refused = invoke(&state, "authorize", &[], Some(PASS));
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stdout).contains(r#""code":"authorizationRefused""#));
    assert!(!state.exists());
    let refused = invoke(&state, "onboard", &[], Some(PASS));
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("in an interactive terminal"));
    assert!(refused.stdout.is_empty());
    assert!(!state.exists());
    invocation("init-wallet", "init", &["--profile", "mainnet"], Some(PASS));
    let guard = StopOnDrop(&state);
    check(
        "fresh-start",
        "start",
        &[
            r#""authority_selection":"started""#,
            r#""authority_state":"locked""#,
            r#""network_configuration":"unconfigured""#,
        ],
    );
    let socket = fs::symlink_metadata(state.join("wallet/owner.sock")).unwrap();
    check(
        "reused-start",
        "start",
        &[
            r#""authority_selection":"existing""#,
            r#""authority_state":"locked""#,
        ],
    );
    let same_socket = fs::symlink_metadata(state.join("wallet/owner.sock")).unwrap();
    assert_eq!(
        (socket.dev(), socket.ino()),
        (same_socket.dev(), same_socket.ino())
    );
    check(
        "prepare-locked",
        "prepare",
        &[
            r#""status":"ownerInputRequired""#,
            r#""authority_state":"locked""#,
        ],
    );
    invocation("unlock-wallet", "unlock", &[], Some(PASS));
    check(
        "prepare-enrollment",
        "prepare",
        &[
            r#""status":"hostRegistrationRequired""#,
            r#""payment_policy":"approvalRequired""#,
            r#""local_grant":"activeReadReceive""#,
            r#""mcp_authentication":"unverified""#,
            r#""expected_identity":{"wallet_id":"#,
            r#""spend_ready":false"#,
        ],
    );
    let snapshot = fs::read(state.join("wallet/wallet.oliv")).unwrap();
    let binding = fs::read(state.join("clients/mcp/connection")).unwrap();
    let prepared = object(&invocation("prepare-readback", "prepare", &[], None));
    let host = member(&prepared, "host_launcher");
    let argv = registration_args(host, &state, "mcp");
    assert_eq!(argv.len(), 8);
    assert_eq!(member(&prepared, "launcher"), host);
    assert_eq!(
        object(&invocation("connect-reuse", "connect", &[], None)),
        *host
    );
    let launcher_json = |stage| {
        object(&invocation(
            stage,
            "launcher",
            &["--client", "mcp", "--format", "json"],
            None,
        ))
    };
    assert_eq!(launcher_json("launcher-json"), *host);
    let reused = object(&invocation("prepare-reuse", "prepare", &[], None));
    assert_eq!(member(&reused, "host_launcher"), host);
    assert_no_shell_launcher(&state, "mcp");
    assert_eq!(
        fs::read(state.join("wallet/wallet.oliv")).unwrap(),
        snapshot
    );
    assert_eq!(
        fs::read(state.join("clients/mcp/connection")).unwrap(),
        binding
    );

    let launch_with_other_home = || {
        let mut cmd = Command::new(string(host, "command"));
        cmd.args(&argv)
            .env_clear()
            .current_dir(&parent.0)
            .env("HOME", &parent.0);
        cmd
    };
    let authenticate = |mut command: Command| {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut bridge = Bridge::spawn(command);
        bridge.initialize(member(&fixture(), "frames"));
        let reply = call_tool(&mut bridge, "wallets", "list_wallets", "{}");
        let response = member(member(&reply, "result"), "structuredContent");
        let Value::Array(wallets) = member(member(response, "data"), "wallets") else {
            panic!("expected authenticated wallets");
        };
        assert_eq!(wallets.len(), 1);
        assert_eq!(
            string(&wallets[0], "wallet_id"),
            string(member(&prepared, "expected_identity"), "wallet_id")
        );
        bridge.close_input();
        bridge.finish(0, b"");
    };
    authenticate(launch_with_other_home());
    authenticate(launch_with_other_home());

    let launcher_text = || invoke(&state, "launcher", &["--client", "mcp"], None);
    let launcher = checked("launcher-text", "launcher", launcher_text(), true);
    let launch = check_native_launcher(&launcher, &state, "mcp", host);
    let record = launch.with_extension("json");
    let source = fs::read_link(&launch).unwrap();
    let alias_inode = fs::symlink_metadata(&launch).unwrap().ino();
    let record_inode = fs::metadata(&record).unwrap().ino();
    assert_eq!(
        checked("launcher-text-reuse", "launcher", launcher_text(), true),
        launcher
    );
    assert_eq!(fs::symlink_metadata(&launch).unwrap().ino(), alias_inode);
    assert_eq!(fs::metadata(&record).unwrap().ino(), record_inode);
    assert_no_shell_launcher(&state, "mcp");
    let native = || {
        let mut command = Command::new(&launch);
        command.env_clear().current_dir(&parent.0);
        command
    };
    authenticate(native());
    authenticate(native());
    let extra = native().arg("--version").output().unwrap();
    assert_eq!(extra.status.code(), Some(2));
    assert!(extra.stdout.is_empty());

    // The selected connection does not follow another valid grant if its
    // local records are replaced underneath the registered launcher.
    invocation("connect-secondary", "connect", &["--client", "other"], None);
    let clients = state.join("clients");
    let records = ["enrollment", "connection", "credential"];
    let original = records.map(|leaf| fs::read(clients.join("mcp").join(leaf)).unwrap());
    for leaf in records {
        fs::copy(
            clients.join("other").join(leaf),
            clients.join("mcp").join(leaf),
        )
        .unwrap();
    }
    for mut command in [launch_with_other_home(), native()] {
        let wrong_target = command.output().unwrap();
        assert_eq!(wrong_target.status.code(), Some(1));
        assert!(wrong_target.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&wrong_target.stderr)
                .contains("different wallet or client grant")
        );
    }
    for (leaf, bytes) in records.into_iter().zip(original) {
        fs::write(clients.join("mcp").join(leaf), bytes).unwrap();
    }

    // The old on-disk wrapper still authenticates and is preserved by a new
    // launcher request. Quote the tested wallet path as the old wrapper did.
    let shell_quote = |value: &str| format!("'{}'", value.replace('\'', "'\\''"));
    let connection = registration_arg(&argv, "--expected-connection");
    let script = format!(
        r#"#!/bin/sh
if [ "$#" -ne 0 ]; then
    printf '%s\n' 'Olivine MCP launcher takes no arguments.' >&2
    exit 2
fi
exec {} setup mcp --directory {} --client 'mcp' --expected-connection {connection}
"#,
        shell_quote(string(host, "command")),
        shell_quote(registration_arg(&argv, "--directory")),
    );
    let legacy = launch.parent().unwrap().join(format!(
        "mcp-{}.sh",
        super::initialize::hex(&olivine::hash::sha256(script.as_bytes())[..16]),
    ));
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&legacy)
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let legacy_inode = fs::metadata(&legacy).unwrap().ino();
    assert_eq!(
        checked(
            "launcher-text-legacy-compat",
            "launcher",
            launcher_text(),
            true
        ),
        launcher
    );
    let mut legacy_command = Command::new(&legacy);
    legacy_command.env_clear().current_dir(&parent.0);
    authenticate(legacy_command);
    assert_eq!(fs::metadata(&legacy).unwrap().ino(), legacy_inode);
    assert_eq!(fs::read_to_string(&legacy).unwrap(), script);

    // A byte change that preserves the parsed binding still breaks the named
    // record; it cannot pass merely by authenticating the same wallet.
    let saved = fs::read_to_string(&record).unwrap();
    let edited = format!("{saved}\n");
    fs::write(&record, &edited).unwrap();
    let bad_launch = native().output().unwrap();
    assert_eq!(bad_launch.status.code(), Some(1));
    assert!(bad_launch.stdout.is_empty());
    assert!(String::from_utf8_lossy(&bad_launch.stderr).contains("private MCP launcher"));
    let refused = launcher_text();
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert_eq!(fs::read_to_string(&record).unwrap(), edited);
    fs::write(&record, saved).unwrap();

    // Refuse a substituted target even when it resolves to the same binary.
    let alternate = parent
        .0
        .canonicalize()
        .unwrap()
        .join("alternate executable");
    std::os::unix::fs::symlink(&source, &alternate).unwrap();
    fs::remove_file(&launch).unwrap();
    std::os::unix::fs::symlink(&alternate, &launch).unwrap();
    let bad_launch = native().output().unwrap();
    assert_eq!(bad_launch.status.code(), Some(1));
    assert!(bad_launch.stdout.is_empty());
    assert!(String::from_utf8_lossy(&bad_launch.stderr).contains("private MCP launcher"));
    let refused = launcher_text();
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert_eq!(fs::read_link(&launch).unwrap(), alternate);
    fs::remove_file(&launch).unwrap();
    std::os::unix::fs::symlink(source, &launch).unwrap();
    assert_eq!(
        checked(
            "launcher-text-after-controls",
            "launcher",
            launcher_text(),
            true
        ),
        launcher
    );

    assert_eq!(launcher_json("launcher-json-after-controls"), *host);
    assert_eq!(
        member(
            &object(&invocation("prepare-after-controls", "prepare", &[], None)),
            "host_launcher"
        ),
        host
    );
    assert_eq!(
        fs::read(state.join("clients/mcp/connection")).unwrap(),
        binding
    );

    check(
        "stop-before-restart",
        "stop",
        &["Wait for setup status to report offline before restarting."],
    );
    wait_for_managed_offline(&state);
    check(
        "prepare-after-restart",
        "prepare",
        &[
            r#""authority_state":"locked""#,
            r#""status":"ownerInputRequired""#,
        ],
    );
    drop(guard);
}

#[test]
fn guided_setup_recovers_consumed_enrollment_without_a_second_grant() {
    let parent = Temporary::new();
    let state = parent.0.join("managed state");
    let wallet = state.join("wallet/wallet.oliv");
    let client = state.join("clients/mcp");
    let credential = client.join("credential");
    let connection = client.join("connection");
    success(invoke(
        &state,
        "init",
        &["--profile", "mainnet"],
        Some(PASS),
    ));
    let initial = fs::read(&wallet).unwrap();
    success(invoke(&state, "init", &["--profile", "mainnet"], None));
    let wrong = invoke(&state, "init", &["--profile", "chipnet"], None);
    assert_eq!(wrong.status.code(), Some(1));
    assert_eq!(fs::read(&wallet).unwrap(), initial);

    let runtime = start(&state);
    success(invoke(&state, "unlock", &[], Some(PASS)));
    let launcher = success(invoke(&state, "connect", &[], None));
    assert!(launcher.starts_with(b"{\"command\":"));
    assert_eq!(success(invoke(&state, "connect", &[], None)), launcher);
    assert_eq!(
        fs::symlink_metadata(&credential).unwrap().mode() & 0o777,
        0o600
    );
    let enrolled = fs::read(&wallet).unwrap();
    let binding = fs::read(&connection).unwrap();
    let upgrade = invoke(&state, "connect", &["--scope", "payments"], None);
    assert_eq!(upgrade.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&upgrade.stderr).contains("different scope"));
    assert_eq!(fs::read(&wallet).unwrap(), enrolled);

    // Recreate the post-admission cut where delivery of local output failed.
    // These are disposable setup files created by this test.
    fs::remove_file(&credential).unwrap();
    fs::remove_file(&connection).unwrap();
    let replay = invoke(&state, "connect", &[], None);
    assert_eq!(replay.status.code(), Some(1));
    assert!(replay.stdout.is_empty());
    assert!(
        String::from_utf8(replay.stderr)
            .unwrap()
            .contains("setup revoke")
    );
    assert_eq!(fs::read(&wallet).unwrap(), enrolled);
    assert_eq!(fs::read(&connection).unwrap(), binding);
    assert!(!credential.exists());

    success(invoke(&state, "revoke", &[], None));
    let revoked = fs::read(&wallet).unwrap();
    assert_eq!(invoke(&state, "connect", &[], None).status.code(), Some(1));
    success(invoke(&state, "revoke", &[], None));
    assert_eq!(fs::read(&wallet).unwrap(), revoked);
    success(invoke(
        &state,
        "connect",
        &["--client", "replacement"],
        None,
    ));
    let replacement = fs::read(state.join("clients/replacement/connection")).unwrap();
    let two_grants = fs::read(&wallet).unwrap();
    fs::write(&connection, replacement).unwrap();
    let mismatched = invoke(&state, "revoke", &[], None);
    assert_eq!(mismatched.status.code(), Some(1));
    assert_eq!(fs::read(&wallet).unwrap(), two_grants);
    success(invoke(&state, "stop", &[], None));
    assert!(runtime.finish().status.success());
}

fn answer_locked_owner(
    listener: &UnixListener,
    wallet: &mut olivine::wallet::Wallet,
    expected_request: &str,
    response: &str,
) {
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "owner request did not arrive");
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("owner socket accept failed: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let AuthMessage::Hello(hello) =
        wire::decode_auth(&read_frame(&mut stream), AuthRole::Owner).unwrap()
    else {
        panic!("expected owner hello");
    };
    let attempt = wallet.owner_auth_attempt().unwrap();
    let pending = wallet.owner_challenge(attempt, hello.client_nonce).unwrap();
    let challenge = AuthMessage::Challenge(pending.challenge().into());
    write_frame(
        &mut stream,
        wire::encode_auth(&challenge).unwrap().as_bytes(),
    );
    let AuthMessage::Authenticate(proof) =
        wire::decode_auth(&read_frame(&mut stream), AuthRole::Owner).unwrap()
    else {
        panic!("expected owner proof");
    };
    wallet.authenticate_owner(pending, proof).unwrap();
    write_frame(&mut stream, br#"{"version":1,"type":"ready"}"#);
    assert_eq!(read_frame(&mut stream), expected_request.as_bytes());
    write_frame(&mut stream, response.as_bytes());
}

#[test]
fn guided_status_reports_only_a_supported_authority_version() {
    let parent = Temporary::new();
    let state = parent.0.join("version setup");
    success(invoke(
        &state,
        "init",
        &["--profile", "mainnet"],
        Some(PASS),
    ));
    assert_output(
        command(&["--version".into()]).output().unwrap(),
        0,
        b"olivine 0.1.0-rc.5\n",
        b"",
        "installed CLI version",
    );
    let wallet_path = state.join("wallet");
    let socket = wallet_path.join("owner.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let replies = [
        r#""error":{"code":"invalidArguments","message":"Invalid arguments.","operation_id":null}"#,
        r#""result":{"runtime_version":"9.8.7"}"#,
        r#""result":{"runtime_version":"9.8.7\nNext: impersonated"}"#,
        r#""result":{"runtime_version":"9.8.7","extra":true}"#,
    ];
    let peer = thread::spawn(move || {
        let mut wallet = olivine::wallet::Wallet::open(&wallet_path, Profile::Mainnet).unwrap();
        for reply in replies {
            answer_locked_owner(
                &listener,
                &mut wallet,
                r#"{"version":1,"id":"inspect-owner","method":"get_owner_status","params":{}}"#,
                concat!(
                    r#"{"version":1,"id":"inspect-owner","result":{"process_state":"locked","#,
                    r#""network":1,"wallet_id":null,"recovery_generation":null}}"#
                ),
            );
            answer_locked_owner(
                &listener,
                &mut wallet,
                r#"{"version":1,"id":"setup","method":"get_runtime_version","params":{}}"#,
                &format!(r#"{{"version":1,"id":"setup",{reply}}}"#),
            );
        }
    });

    for version in ["unknown", "9.8.7", "unknown", "unknown"] {
        let status = String::from_utf8(success(invoke(&state, "status", &[], None))).unwrap();
        assert!(status.starts_with("Wallet is locked."));
        assert!(status.contains(&format!("\nAuthority version: {version}.\n")));
        assert_eq!(
            status.contains("Version differs from this executable."),
            version != "unknown",
        );
        assert!(status.ends_with("Next: Run setup unlock from the owner Terminal.\n"));
        assert!(!status.contains("impersonated"));
    }
    peer.join().unwrap();
}

#[test]
fn guided_payment_scope_is_explicit_and_does_not_make_offline_funds_available() {
    use super::mcp::{Bridge, call_tool, fixture, member, string};

    let parent = Temporary::new();
    let state = parent.0.join("payment setup");
    success(invoke(
        &state,
        "init",
        &["--profile", "mainnet"],
        Some(PASS),
    ));
    let offline = String::from_utf8(success(invoke(&state, "status", &[], None))).unwrap();
    assert!(offline.contains("Wallet authority is offline"));
    assert!(offline.contains("Next: Run setup start"));
    assert!(!offline.contains("Wallet ID:"));
    let stopped = invoke(&state, "connect", &[], None);
    assert_eq!(stopped.status.code(), Some(1));
    assert!(stopped.stdout.is_empty());
    let stopped = String::from_utf8(stopped.stderr).unwrap();
    assert!(stopped.contains("Wallet authority is offline. Run setup start"));
    assert!(!stopped.contains("recover-endpoints"));
    let runtime = start(&state);
    let locked = String::from_utf8(success(invoke(&state, "status", &[], None))).unwrap();
    assert!(locked.contains("Wallet is locked"));
    assert!(!locked.contains("Wallet ID:"));
    assert!(locked.contains("\nAuthority version: 0.1.0-rc.5.\n"));
    let missing = invoke(&state, "payment", &["--operation-id", WALLET], None);
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("Wallet is locked"));
    success(invoke(&state, "unlock", &[], Some(PASS)));
    let unenrolled = String::from_utf8(success(invoke(&state, "status", &[], None))).unwrap();
    assert!(unenrolled.contains("\nAuthority version: 0.1.0-rc.5.\n"));
    assert!(unenrolled.contains("Payment readiness: blocked"));
    assert!(unenrolled.contains("Next: Run setup connect to enroll this client."));
    let wallet = state.join("wallet");
    let status = olivine::runtime_client::inspect_owner(&wallet, Profile::Mainnet)
        .unwrap()
        .into_owner_status()
        .unwrap();
    let wallet_id = super::initialize::hex(&status.wallet_id.unwrap());
    let request = |method: &str, params: &str| {
        olivine::runtime_client::owner_request(
            &wallet,
            Profile::Mainnet,
            olivine::runtime_client::OwnerContext::Unlocked {
                wallet_id: status.wallet_id.unwrap(),
                recovery_generation: status.recovery_generation.unwrap(),
            },
            wire::request_from_params(
                wire::CorrelationId::new("fixture").unwrap(),
                method,
                params.as_bytes(),
                Profile::Mainnet,
            )
            .unwrap(),
        )
        .unwrap()
    };
    let list = || {
        request(
            "list_integrations",
            &format!(r#"{{"wallet_id":"{wallet_id}"}}"#),
        )
        .into_public_json()
        .unwrap()
    };
    let launch = success(invoke(
        &state,
        "connect",
        &["--client", "payment-client", "--scope", "payments"],
        None,
    ));
    assert_eq!(
        launch,
        success(invoke(
            &state,
            "connect",
            &["--client", "payment-client"],
            None
        ))
    );
    let launcher = super::mcp::object(&launch);
    let argv = registration_args(&launcher, &state, "payment-client");
    assert_eq!(argv.len(), 8);
    assert_no_shell_launcher(&state, "payment-client");
    let grants = String::from_utf8(list()).unwrap();
    assert!(grants.contains(r#""capabilities":["read","receive","prepare","submit","cancel"]"#));
    assert_eq!(grants.matches(r#""integration_id""#).count(), 1);
    let before = fs::read(wallet.join("wallet.oliv")).unwrap();
    let status = String::from_utf8(success(invoke(
        &state,
        "status",
        &["--client", "payment-client"],
        None,
    )))
    .unwrap();
    for expected in [
        "Synchronization: scan incomplete",
        "Payment readiness: blocked",
        "Payment policy: approvalRequired",
        "Permissions: read, receive, prepare, submit, cancel",
        "Host access: verify with list_wallets",
    ] {
        assert!(status.contains(expected), "{status}");
    }
    assert_eq!(fs::read(wallet.join("wallet.oliv")).unwrap(), before);
    let reference = fixture();
    let mut bridge_command = Command::new(string(&launcher, "command"));
    bridge_command
        .args(&argv)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut bridge = Bridge::spawn(bridge_command);
    bridge.initialize(member(&reference, "frames"));
    let accounts = call_tool(
        &mut bridge,
        "account",
        "list_accounts",
        &format!(r#"{{"wallet_id":"{wallet_id}"}}"#),
    );
    let accounts = member(member(&accounts, "result"), "structuredContent");
    let super::mcp::Value::Array(accounts) = member(member(accounts, "data"), "accounts") else {
        panic!("one account");
    };
    let account_id = string(&accounts[0], "account_id");
    let payment = format!(
        r#"{{"wallet_id":"{wallet_id}","account_id":"{account_id}","request_key":"{}","recipient":"bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a","amount_sat":"1000"}}"#,
        "a2".repeat(32),
    );
    let reply = call_tool(&mut bridge, "offline-payment", "prepare_payment", &payment);
    let result = member(member(&reply, "result"), "structuredContent");
    let error = member(result, "error");
    assert_eq!(string(error, "code"), "staleState");
    assert_eq!(member(error, "operation_id"), &super::mcp::Value::Null);
    bridge.close_input();
    bridge.finish(0, b"");
    let missing = invoke(&state, "payment", &["--operation-id", WALLET], None);
    assert_eq!(missing.status.code(), Some(1));
    assert!(missing.stdout.is_empty());
    assert_eq!(fs::read(wallet.join("wallet.oliv")).unwrap(), before);
    let selected = ["--client", "payment-client"];
    success(invoke(&state, "revoke", &selected, None));
    let revoked = String::from_utf8(success(invoke(&state, "status", &selected, None))).unwrap();
    assert!(revoked.contains("Client payment-client: revoked"));
    assert!(revoked.contains("Next: Disconnect this client from the host."));
    assert!(!revoked.contains("Permissions:"));
    success(invoke(&state, "stop", &[], None));
    assert!(runtime.finish().status.success());
}

#[test]
fn guided_yolo_mode_requires_owner_opt_in_and_applies_to_existing_and_new_grants() {
    use super::mcp::{Bridge, call_tool, fixture, member, string};

    let parent = Temporary::new();
    let state = parent.0.join("dedicated payment setup");
    success(invoke(
        &state,
        "init",
        &["--profile", "mainnet"],
        Some(PASS),
    ));
    let runtime = start(&state);
    let set_mode = |mode: &str, revision: &str, key: &str, acknowledge| {
        let mut args = vec![
            "--mode",
            mode,
            "--expected-policy-revision",
            revision,
            "--request-key",
            key,
        ];
        if acknowledge {
            args.extend(["--acknowledge-wallet-wide-spending", "yes"]);
        }
        invoke(&state, "set-payment-mode", &args, None)
    };
    let status = |client| {
        String::from_utf8(success(invoke(
            &state,
            "status",
            &["--client", client],
            None,
        )))
        .unwrap()
    };
    let connect = |client, mode| {
        let mut args = vec!["--client", client, "--scope", "payments"];
        if let Some(mode) = mode {
            args.extend(["--payment-mode", mode]);
        }
        invoke(&state, "connect", &args, None)
    };
    let artifact = |client| {
        String::from_utf8(success(invoke(
            &state,
            "launcher",
            &["--client", client],
            None,
        )))
        .unwrap()
    };
    let refuse = |output: Output, code, message| {
        assert_eq!(output.status.code(), Some(code));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(message), "{stderr}");
    };
    let yolo_key = "82".repeat(32);
    let approval_key = "83".repeat(32);
    refuse(
        set_mode("yolo", "2", &yolo_key, true),
        1,
        "Wallet is locked",
    );
    success(invoke(&state, "unlock", &[], Some(PASS)));
    assert!(status("legacy").contains("Payment mode: Owner Approval (whole wallet)."));
    assert!(status("legacy").contains("Payment policy revision: 2."));
    refuse(
        connect("yolo", Some("yolo")),
        1,
        "This wallet is in Owner Approval mode.",
    );
    let snapshot = || fs::read(state.join("wallet/wallet.oliv")).unwrap();
    let without_grant = snapshot();
    refuse(invoke(&state, "launcher", &[], None), 2, "--client NAME");
    refuse(
        invoke(&state, "launcher", &["--client", "absent"], None),
        1,
        "enroll this client first",
    );
    assert_eq!(snapshot(), without_grant);
    assert!(!state.join("clients/absent").exists());
    let old_launcher = success(connect("legacy", None));
    let after_enrollment = snapshot();
    let legacy_artifact = artifact("legacy");
    assert_eq!(snapshot(), after_enrollment);
    let before_ack = snapshot();
    refuse(
        set_mode("yolo", "2", &yolo_key, false),
        2,
        "Every active client with payment access can spend its full eligible BCH",
    );
    assert_eq!(snapshot(), before_ack);
    let receipt = success(set_mode("yolo", "2", &yolo_key, true));
    assert!(
        String::from_utf8_lossy(&receipt).contains("Yolo Mode (whole wallet), policy revision 3")
    );
    let after_switch = snapshot();
    assert_eq!(success(set_mode("yolo", "2", &yolo_key, true)), receipt);
    assert_eq!(snapshot(), after_switch);
    let legacy_status = status("legacy");
    assert!(legacy_status.contains("Payment mode: Yolo Mode (whole wallet)."));
    assert!(legacy_status.contains("including later receipts"));
    assert!(legacy_status.contains("Permissions: read, receive, prepare, submit, cancel"));
    assert_eq!(
        success(invoke(&state, "connect", &["--client", "legacy"], None)),
        old_launcher
    );
    assert_eq!(artifact("legacy"), legacy_artifact);
    refuse(
        connect("yolo", None),
        1,
        "deliberately select --scope payments --payment-mode yolo",
    );
    assert_eq!(snapshot(), after_switch);
    let yolo_launcher = success(connect("yolo", Some("yolo")));
    let after_enrollment = snapshot();
    let yolo_artifact = artifact("yolo");
    assert_ne!(yolo_artifact, legacy_artifact);
    assert_eq!(snapshot(), after_enrollment);

    success(invoke(&state, "stop", &[], None));
    assert!(runtime.finish().status.success());
    let runtime = start(&state);
    let locked = status("yolo");
    assert!(locked.starts_with("Wallet is locked."));
    assert!(!locked.contains("Payment mode: Yolo Mode"));
    assert_eq!(artifact("yolo"), yolo_artifact);
    assert!(status("yolo").starts_with("Wallet is locked."));
    success(invoke(&state, "unlock", &[], Some(PASS)));
    assert!(status("yolo").contains("Payment policy revision: 3."));
    assert_eq!(success(connect("yolo", Some("yolo"))), yolo_launcher);

    let reference = fixture();
    let mut child = Command::new(yolo_artifact.strip_suffix('\n').unwrap());
    child
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut bridge = Bridge::spawn(child);
    bridge.initialize(member(&reference, "frames"));
    let tool = |bridge: &mut Bridge, method, params| {
        let reply = call_tool(bridge, "policy-lifecycle", method, params);
        member(member(&reply, "result"), "structuredContent").clone()
    };
    let identity = olivine::runtime_client::inspect_owner(&state.join("wallet"), Profile::Mainnet)
        .unwrap()
        .into_owner_status()
        .unwrap();
    let wallet_id = super::initialize::hex(&identity.wallet_id.unwrap());
    let params = format!(r#"{{"wallet_id":"{wallet_id}"}}"#);
    let assert_policy = |bridge: &mut Bridge, expected| {
        let reply = tool(bridge, "list_accounts", &params);
        let super::mcp::Value::Array(accounts) = member(member(&reply, "data"), "accounts") else {
            panic!("expected the dedicated account");
        };
        assert_eq!(accounts.len(), 1);
        assert_eq!(string(&accounts[0], "policy"), expected);
    };
    assert_policy(&mut bridge, "autonomous");
    refuse(
        set_mode("owner-approval", "2", &"84".repeat(32), false),
        1,
        "State has changed.",
    );
    assert_policy(&mut bridge, "autonomous");
    success(set_mode("owner-approval", "3", &approval_key, false));
    assert!(status("legacy").contains("Payment policy revision: 4."));
    assert_policy(&mut bridge, "approvalRequired");
    assert_eq!(success(set_mode("yolo", "2", &yolo_key, true)), receipt);
    assert_policy(&mut bridge, "approvalRequired");
    success(invoke(&state, "revoke", &["--client", "yolo"], None));
    assert!(status("yolo").contains("Client yolo: revoked"));
    let denied = tool(&mut bridge, "list_wallets", "{}");
    assert_eq!(string(member(&denied, "error"), "code"), "unavailable");
    bridge.close_input();
    bridge.finish(0, b"");
    success(invoke(&state, "revoke", &["--client", "legacy"], None));
    success(invoke(&state, "stop", &[], None));
    assert!(runtime.finish().status.success());
}

#[test]
fn guided_browser_grant_and_revoke_control_the_same_named_mcp_client() {
    use super::mcp::{Bridge, Value, call_tool, fixture, member, string};
    use std::{
        io::{BufRead, BufReader},
        net::{SocketAddr, TcpStream},
        sync::mpsc,
    };

    let parent = Temporary::new();
    let state = parent.0.join("owner review");
    let client = "checkout";
    success(invoke(
        &state,
        "init",
        &["--profile", "mainnet"],
        Some(PASS),
    ));
    let runtime = start(&state);
    success(invoke(&state, "unlock", &[], Some(PASS)));
    success(invoke(&state, "connect", &[], None));
    let snapshot = || fs::read(state.join("wallet/wallet.oliv")).unwrap();
    let start_review = |selection: &str| {
        let mut child = setup(
            &state,
            "owner-review",
            &[selection, client, "--print-url", "yes"],
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = collect(child.stderr.take().unwrap());
        let (send, receive) = mpsc::sync_channel(1);
        let stdout = thread::spawn(move || {
            let mut line = String::new();
            let result = BufReader::new(stdout).take(256).read_line(&mut line);
            let _ = send.send(result.map(|_| line));
            Vec::new()
        });
        let child = Process {
            child,
            stdout: Some(stdout),
            stderr: Some(stderr),
            exited: false,
        };
        let url = receive
            .recv_timeout(Duration::from_secs(15))
            .unwrap()
            .unwrap();
        let (host, path) = url
            .trim_end()
            .strip_prefix("http://")
            .and_then(|value| value.split_once('/'))
            .expect("local review URL");
        let address: SocketAddr = host.parse().unwrap();
        assert!(address.ip().is_loopback());
        (child, address, format!("/{path}"))
    };
    let exchange = |address, request: String| {
        let timeout = Duration::from_secs(15);
        let mut stream = TcpStream::connect_timeout(&address, timeout).unwrap();
        stream.set_read_timeout(Some(timeout)).unwrap();
        stream.set_write_timeout(Some(timeout)).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        stream.take(32_768).read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        response
    };
    let view = |address, path| {
        exchange(
            address,
            format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nSec-Fetch-Site: none\r\n\r\n"),
        )
    };
    let form = |address, path, review: &str| {
        let token = review
            .split_once("name=\"decision\" value=\"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(token, _)| token)
            .expect("owner form decision");
        let body = format!("decision={token}");
        format!(
            "POST {path} HTTP/1.1\r\nHost: {address}\r\nOrigin: http://{address}\r\n\
             Sec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };

    let before = snapshot();
    let (grant, address, path) = start_review("--grant-client");
    let review = view(address, path.as_str());
    assert!(review.contains("Grant spending") && review.contains(client));
    assert_eq!(snapshot(), before);
    let decision = form(address, path.as_str(), &review);
    let result = exchange(address, decision.clone());
    assert!(result.contains("Wallet spending granted"));
    let granted = snapshot();
    assert_ne!(granted, before);
    assert!(exchange(address, decision).contains("Wallet spending granted"));
    assert_eq!(snapshot(), granted);
    drop(grant);

    assert_no_shell_launcher(&state, client);
    let launcher = String::from_utf8(success(invoke(
        &state,
        "launcher",
        &["--client", client],
        None,
    )))
    .unwrap();
    let mut child = Command::new(launcher.trim_end());
    child
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut bridge = Bridge::spawn(child);
    bridge.initialize(member(&fixture(), "frames"));
    let tool = |bridge: &mut Bridge, method, params| {
        let reply = call_tool(bridge, "browser-grant", method, params);
        member(member(&reply, "result"), "structuredContent").clone()
    };
    let wallet = olivine::runtime_client::inspect_owner(&state.join("wallet"), Profile::Mainnet)
        .unwrap()
        .into_owner_status()
        .unwrap();
    let wallet_id = super::initialize::hex(&wallet.wallet_id.unwrap());
    let account_query = format!(r#"{{"wallet_id":"{wallet_id}"}}"#);
    let accounts = tool(&mut bridge, "list_accounts", account_query.as_str());
    let Value::Array(accounts) = member(member(&accounts, "data"), "accounts") else {
        panic!("expected the selected account");
    };
    assert_eq!(accounts.len(), 1);
    assert_eq!(string(&accounts[0], "policy"), "autonomous");
    let account_id = string(&accounts[0], "account_id");
    let recipient = "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a";
    let params = format!(
        r#"{{"wallet_id":"{wallet_id}","account_id":"{account_id}","request_key":"{}","recipient":"{recipient}","amount_sat":"546"}}"#,
        "a2".repeat(32)
    );
    let quote = tool(&mut bridge, "prepare_payment", params.as_str());
    assert_eq!(string(member(&quote, "error"), "code"), "staleState");

    let (revocation, address, path) = start_review("--revoke-client");
    let before = snapshot();
    let review = view(address, path.as_str());
    assert!(review.contains("Revoke client") && review.contains(client));
    assert_eq!(snapshot(), before);
    let result = exchange(address, form(address, path.as_str(), &review));
    assert!(result.contains("Client revoked"));
    drop(revocation);
    let revoked = tool(&mut bridge, "list_wallets", "{}");
    assert_eq!(string(member(&revoked, "error"), "code"), "unavailable");
    bridge.close_input();
    bridge.finish(0, b"");
    let status = success(invoke(&state, "status", &[], None));
    let status = String::from_utf8(status).unwrap();
    assert!(status.contains("Client mcp: active recorded grant"));
    assert!(status.contains("Payment policy revision: 3."));
    success(invoke(&state, "stop", &[], None));
    assert!(runtime.finish().status.success());
}
