//! Executable proof for guided setup's own durable enrollment boundary.

use super::initialize::Temporary;
use super::*;
use std::os::unix::fs::FileTypeExt;

fn setup(state: &Path, action: &str, args: &[&str]) -> Command {
    let mut child = command(&[
        "setup".into(),
        action.into(),
        "--directory".into(),
        state.as_os_str().to_owned(),
    ]);
    child.args(args);
    child
}

fn invoke(state: &Path, action: &str, args: &[&str], input: Option<&[u8]>) -> Output {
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

fn success(output: Output) -> Vec<u8> {
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(output.stderr.is_empty());
    output.stdout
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

    let runtime = Process::spawn(setup(&state, "serve", &["--peer", "127.0.0.1:0"]));
    let deadline = Instant::now() + Duration::from_secs(10);
    while !fs::symlink_metadata(state.join("wallet/agent.sock"))
        .is_ok_and(|meta| meta.file_type().is_socket())
    {
        assert!(Instant::now() < deadline, "guided authority did not start");
        thread::sleep(Duration::from_millis(5));
    }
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
