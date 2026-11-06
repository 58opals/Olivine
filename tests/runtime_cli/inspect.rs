//! Explicit no-prior-pin inspection with owned descriptors and exposed fixtures.
use super::*;
use std::os::fd::AsFd;
#[path = "inspect_cases.rs"]
#[allow(
    dead_code,
    reason = "Library parity and CLI unit tests check every shared carrier field."
)]
pub(super) mod cases;

fn inspect_args(fixture: &Fixture) -> Vec<OsString> {
    vec![
        "runtime".into(),
        "inspect-owner".into(),
        "--profile".into(),
        name(fixture.profile).into(),
        "--state-dir".into(),
        fixture.directory.as_os_str().to_owned(),
    ]
}
fn with_unread_stdin(mut cmd: Command) -> Output {
    let (reader, mut writer) = io::pipe().unwrap();
    let mut observer = fs::File::from(reader.as_fd().try_clone_to_owned().unwrap());
    cmd.stdin(Stdio::from(reader));
    // Malformed integration configuration must have no role in owner inspection.
    cmd.env("OLIVINE_INTEGRATION_ID", "invalid")
        .env("OLIVINE_CREDENTIAL_GENERATION", "invalid")
        .env("OLIVINE_CREDENTIAL_KEY", "invalid");
    let process = Process::spawn(cmd);
    let sentinel = b"owned unread inspection stdin";
    writer.write_all(sentinel).unwrap();
    // Keep EOF open until exit so a FIFO-reading regression cannot pass.
    let output = process.finish();
    drop(writer);
    let mut retained = Vec::new();
    observer.read_to_end(&mut retained).unwrap();
    assert_eq!(
        retained, sentinel,
        "inspection and usage never consume stdin"
    );
    output
}

#[test]
fn inspection_executable_argv_refuses_before_endpoint_io_and_never_consumes_stdin() {
    let root = initialize::Temporary::new();
    let state = root.0.join("selected");
    let no_key = root.0.join("missing-bootstrap");
    let opaque = root.0.join(OsString::from_vec(b"opaque-\xff".to_vec()));
    // Native argument admission does not require the filesystem to create the
    // opaque name. Keep that operand absent and preserve the whole parent.
    for path in [&state, &no_key] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    private_file(&state.join("owner.bootstrap"), &OWNER);
    let listener = UnixListener::bind(state.join("owner.sock")).unwrap();
    fs::set_permissions(state.join("owner.sock"), fs::Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let before = export::tree(&state);
    let parent_before = export::tree(&root.0);
    let mut counts = [0; 3];
    for case in cases::cases() {
        let selected = if case.parse_expected == "inspect-owner" {
            &no_key
        } else {
            &state
        };
        let arguments = case
            .arguments
            .iter()
            .map(|arg| match arg.as_slice() {
                b"$STATE" => selected.as_os_str().to_owned(),
                b"$STATE-\xff" => opaque.as_os_str().to_owned(),
                _ => OsString::from_vec(arg.clone()),
            })
            .collect::<Vec<_>>();
        let mut cmd = command(&arguments);
        cmd.current_dir(&root.0);
        let output = with_unread_stdin(cmd);
        match case.parse_expected {
            "inspect-owner" => {
                assert_output(output, 1, UNAVAILABLE, b"", &case.id);
                counts[0] += 1;
            }
            "help" => {
                assert_output(output, 0, cases::mcp_help(cases::HELP), b"", &case.id);
                counts[1] += 1;
            }
            "usage2" => {
                assert_output(output, 2, b"", cases::USAGE, &case.id);
                counts[2] += 1;
            }
            _ => panic!("closed native case"),
        }
        assert!(
            matches!(listener.accept(),Err(e) if e.kind() == io::ErrorKind::WouldBlock),
            "{}: no unexpected endpoint use",
            case.id
        );
        assert_eq!(
            export::tree(&state),
            before,
            "{}: preserve selected nodes",
            case.id
        );
        assert!(fs::read_dir(&no_key).unwrap().next().is_none());
        assert_eq!(
            export::tree(&root.0),
            parent_before,
            "{}: preserve parent",
            case.id
        );
    }
    assert_eq!(counts, [5, 2, 37]);
    let diagnostic = cases::diagnostic_help(
        "tests/fixtures/runtime-cli-v1.json#/diagnostics/3",
        "help",
        cases::PRIOR_HELP,
    );
    assert_output(
        with_unread_stdin(command(&["runtime".into(), "--help".into()])),
        0,
        cases::mcp_help(&diagnostic),
        b"",
        "exact historical diagnostic selector",
    );
}

fn public_status(output: &[u8]) -> wire::OwnerStatus {
    let data = output
        .strip_prefix(b"{\"ok\":true,\"data\":")
        .unwrap()
        .strip_suffix(b"}\n")
        .unwrap();
    let framed = [
        b"{\"version\":1,\"id\":\"inspect-owner\",\"result\":".as_slice(),
        data,
        b"}",
    ]
    .concat();
    wire::decode_reply(&framed)
        .unwrap()
        .into_owner_status()
        .unwrap()
}
fn pinned(fixture: &Fixture, status: wire::OwnerStatus, method: &str) -> Output {
    assert_eq!(status.profile, fixture.profile);
    let hex = |id: [u8; 16]| id.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let args = vec![
        "runtime".into(),
        "owner".into(),
        "--profile".into(),
        name(status.profile).into(),
        "--state-dir".into(),
        fixture.directory.as_os_str().to_owned(),
        "--wallet-id".into(),
        hex(status.wallet_id.unwrap()).into(),
        "--recovery-generation".into(),
        hex(status.recovery_generation.unwrap()).into(),
        "--method".into(),
        method.into(),
    ];
    Process::spawn(command(&args)).finish()
}
#[test]
fn both_profiles_inspect_locked_and_unknown_unlocked_identity_then_use_only_complete_result_pins() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let fixture = Fixture::new(profile);
        let foreground = fixture.start();
        let locked = with_unread_stdin(command(&inspect_args(&fixture)));
        assert_output(
            locked,
            0,
            &status(profile, "locked", false),
            b"",
            "explicit locked inspection",
        );
        assert_output(
            fixture.client(true, true, "unlock", None, Some(PASS)),
            0,
            &status(profile, "unlocked", true),
            b"",
            "ordinary unlock",
        );
        assert_output(
            fixture.client(true, true, "get_owner_status", None, None),
            1,
            UNAVAILABLE,
            b"",
            "old locked context has no inspection fallback",
        );
        let inspected = with_unread_stdin(command(&inspect_args(&fixture)));
        assert_eq!(inspected.status.code(), Some(0));
        assert_eq!(inspected.stdout, status(profile, "unlocked", true));
        assert!(inspected.stderr.is_empty());
        let context = public_status(&inspected.stdout);
        assert_output(
            pinned(&fixture, context, "get_owner_status"),
            0,
            &status(profile, "unlocked", true),
            b"",
            "ordinary control with authenticated inspection pins",
        );
        // Parse the complete delivered inspection again; no header/discarded ACK pins.
        let context = public_status(&inspected.stdout);
        assert_output(
            pinned(&fixture, context, "shutdown"),
            0,
            &status(profile, "stopping", false),
            b"",
            "pinned shutdown",
        );
        assert_output(
            foreground.finish(),
            0,
            b"",
            b"",
            "inspection foreground stop",
        );
        fixture.assert_no_peer_connection();
    }
}
