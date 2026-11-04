//! Real executable pre-input refusal ordering. No successful rotation is mocked.
use super::*;
#[path = "passphrase_cases.rs"]
mod cases;
const HELP: &[u8] = include_bytes!("../fixtures/runtime-owner-passphrase-help-v1.txt");
const QUALIFICATIONS: &str =
    include_str!("../fixtures/runtime-owner-passphrase-help-current-qualifications-v1.tsv");
const USAGE: &[u8] = b"invalid runtime arguments; use 'olivine runtime --help'\n";

pub(super) fn current_help(corpus: &str, historical: &[&str], prior: &[u8]) -> Vec<u8> {
    super::export::cases::legacy_help(
        corpus,
        historical,
        prior,
        QUALIFICATIONS,
        HELP,
        "tests/fixtures/runtime-owner-export-help-current-qualifications-v1.tsv",
    )
}
pub(super) fn initialize_help(historical: &[&str], prior: &[u8]) -> Vec<u8> {
    assert_eq!(historical.len(), 7);
    assert_eq!(&historical[..3], &["initialize-help", "help", "help-no-io"]);
    assert_eq!(
        historical[3],
        "72756e74696d651f696e697469616c697a651f2d2d68656c70"
    );
    assert_eq!(
        bytes(historical[4]),
        include_bytes!("../fixtures/runtime-cli-initialize-help-v1.txt")
    );
    assert_eq!((historical[5], historical[6]), ("", "0"));
    assert_eq!(
        prior,
        include_bytes!("../fixtures/runtime-owner-export-help-v1.txt")
    );
    HELP.to_vec()
}
fn arguments(case: &cases::Case, fixture: &Fixture) -> Vec<OsString> {
    case.arguments
        .iter()
        .map(|arg| match arg.as_slice() {
            b"$STATE" => fixture.directory.as_os_str().to_owned(),
            b"$STATE-\xff" => fixture
                .directory
                .join(OsString::from_vec(b"passphrase-\xff".to_vec()))
                .into_os_string(),
            b"$OUT" => fixture.directory.join("uncreated-output").into_os_string(),
            _ => OsString::from_vec(arg.clone()),
        })
        .collect()
}
#[test]
fn passphrase_executable_syntax_and_input_denials_precede_connection_and_preserve_nodes() {
    for (data, hash) in [
        (
            HELP,
            "651b961a05c1467958b9131d67e1de54c5e3568f7640c70d0cb6724074e085cc",
        ),
        (
            QUALIFICATIONS.as_bytes(),
            "74e3980241a3f6ab00c32c643e7f36a22582973fbd435723b43fde61fb682274",
        ),
    ] {
        assert_eq!(olivine::hash::sha256(data).as_slice(), bytes(hash));
    }
    let fixture = Fixture::new(Profile::Mainnet);
    let listener = UnixListener::bind(fixture.directory.join("owner.sock")).unwrap();
    fs::set_permissions(
        fixture.directory.join("owner.sock"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    listener.set_nonblocking(true).unwrap();
    let public_input = fixture.directory.join("public-phrase-input");
    private_file(&public_input, b"permanently exposed public phrase");
    let original = super::export::tree(&fixture.directory);
    let rows = cases::cases();
    assert_eq!(rows.len(), 36);
    let mut accepted = 0;
    for row in &rows {
        let mut cmd = command(&arguments(row, &fixture));
        if let Some(expected) = &row.expected {
            accepted += 1;
            assert_eq!(row.arguments[5], expected.directory);
            assert!(matches!(expected.profile, "mainnet" | "chipnet"));
            // Default null stdin is not FIFO; valid syntax must reach input denial.
        } else {
            // Hold EOF open. Reading protected input on a syntax error would stall.
            cmd.stdin(Stdio::piped());
        }
        let output = Process::spawn(cmd).finish();
        if row.expected.is_some() {
            assert_output(output, 1, UNAVAILABLE, b"", &row.id);
        } else {
            assert_output(output, 2, b"", USAGE, &row.id);
        }
        assert_eq!(
            super::export::tree(&fixture.directory),
            original,
            "{}",
            row.id
        );
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
    }
    assert_eq!(accepted, 5);
    let args = arguments(&rows[0], &fixture);
    let mut cmd = command(&args);
    cmd.stdin(Stdio::from(fs::File::open(&public_input).unwrap()));
    assert_output(
        Process::spawn(cmd).finish(),
        1,
        UNAVAILABLE,
        b"",
        "regular stdin",
    );
    for (length, eof) in [(0, true), (15, true), (1025, false)] {
        let mut cmd = command(&args);
        cmd.stdin(Stdio::piped());
        let mut process = Process::spawn(cmd);
        process
            .child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(&vec![0x41; length])
            .unwrap();
        if eof {
            drop(process.child.stdin.take());
        }
        assert_output(
            process.finish(),
            1,
            UNAVAILABLE,
            b"",
            "rotation raw input bound",
        );
        assert_eq!(super::export::tree(&fixture.directory), original);
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
    }
    fixture.assert_no_peer_connection();
}
