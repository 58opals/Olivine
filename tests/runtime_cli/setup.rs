//! Executable proof for guided setup's own durable enrollment boundary.

use super::initialize::Temporary;
use super::*;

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
    assert!(!offline.contains("Wallet ID:"));
    let stopped = invoke(&state, "connect", &[], None);
    assert_eq!(stopped.status.code(), Some(1));
    assert!(stopped.stdout.is_empty());
    let stopped = String::from_utf8(stopped.stderr).unwrap();
    assert!(stopped.contains("Wallet authority is offline. Run setup serve"));
    assert!(!stopped.contains("recover-endpoints"));
    let runtime = start(&state);
    let locked = String::from_utf8(success(invoke(&state, "status", &[], None))).unwrap();
    assert!(locked.contains("Wallet is locked"));
    assert!(!locked.contains("Wallet ID:"));
    let missing = invoke(&state, "payment", &["--operation-id", WALLET], None);
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("Wallet is locked"));
    success(invoke(&state, "unlock", &[], Some(PASS)));
    let unenrolled = String::from_utf8(success(invoke(&state, "status", &[], None))).unwrap();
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
    let mut bridge_command = setup(&state, "mcp", &["--client", "payment-client"]);
    bridge_command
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
