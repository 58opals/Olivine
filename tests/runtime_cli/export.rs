//! Export parser/input precedence and exact compatibility overlays. Actual
//! random publication has separately frozen state and independent-hash proof.
use super::*;

#[path = "export_cases.rs"]
pub(super) mod cases;
const HELP: &[u8] = include_bytes!("../fixtures/runtime-owner-export-help-v1.txt");
const QUALIFICATIONS: &str =
    include_str!("../fixtures/runtime-owner-export-help-current-qualifications-v1.tsv");
const USAGE: &[u8] = b"invalid runtime arguments; use 'olivine runtime --help'\n";

fn references() {
    for (data, hash) in [
        (
            HELP,
            "26cf9f58c84f19b9b83cf919d76060fac8505f8a812a4ff720315941aa3dc630",
        ),
        (
            QUALIFICATIONS.as_bytes(),
            "992f44b7b6395abbf3ca34a5da077d292d5d8dd00454fd35314bad63fa54d73b",
        ),
        (
            include_bytes!("../fixtures/runtime-owner-export-contract-v1.json").as_slice(),
            "fab44ceda051d4888b2d785da4f481d169e8a893fb41ca7d5f5fcd037bffd4a3",
        ),
        (
            include_bytes!("../fixtures/runtime-owner-export-argv-v1.json").as_slice(),
            "65b0eccd8fbca0b25e82bb3bc004a3851e25e5085f5fc532e994e976dac76090",
        ),
    ] {
        assert_eq!(olivine::hash::sha256(data).as_slice(), bytes(hash));
    }
    assert_eq!(HELP.len(), 844);
}
pub(super) fn current_help(corpus: &str, historical: &[&str], prior: &[u8]) -> Vec<u8> {
    references();
    let exported = cases::legacy_help(
        corpus,
        historical,
        prior,
        QUALIFICATIONS,
        HELP,
        "tests/fixtures/runtime-cli-initialize-help-current-qualifications-v1.tsv",
    );
    let rotated = super::passphrase::current_help(corpus, historical, &exported);
    let recovered = super::recover::cases::current_help(corpus, historical, &rotated);
    super::inspect::cases::current_help(corpus, historical, &recovered)
}
pub(super) fn initialize_help(historical: &[&str]) -> Vec<u8> {
    references();
    let exported = cases::initialize_help(
        historical,
        include_bytes!("../fixtures/runtime-cli-initialize-help-v1.txt"),
        HELP,
    );
    let rotated = super::passphrase::initialize_help(historical, &exported);
    let recovered = super::recover::cases::initialize_help(historical, &rotated);
    super::inspect::cases::initialize_help(historical, &recovered)
}

pub(super) type Entry = (OsString, u64, u64, u32, u32, Option<Vec<u8>>);
pub(super) fn tree(path: &Path) -> Vec<Entry> {
    let mut entries = fs::read_dir(path)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let metadata = fs::symlink_metadata(entry.path()).unwrap();
            (
                entry.file_name(),
                metadata.dev(),
                metadata.ino(),
                metadata.uid(),
                metadata.mode(),
                metadata.is_file().then(|| fs::read(entry.path()).unwrap()),
            )
        })
        .collect::<Vec<_>>();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}
fn bound_arguments(case: &cases::Case, fixture: &Fixture) -> Vec<OsString> {
    case.arguments
        .iter()
        .map(|arg| match arg.as_slice() {
            b"$STATE" => fixture.directory.as_os_str().to_owned(),
            b"/tmp/public-export-\xff" => fixture
                .directory
                .join(OsString::from_vec(b"export-\xff".to_vec()))
                .into_os_string(),
            b"$OUT" => fixture.directory.join("uncreated-output").into_os_string(),
            _ => OsString::from_vec(arg.clone()),
        })
        .collect()
}

#[test]
fn export_executable_syntax_precedes_fifo_and_all_pre_effect_failures_preserve_nodes() {
    references();
    let fixture = Fixture::new(Profile::Mainnet);
    let listener = UnixListener::bind(fixture.directory.join("owner.sock")).unwrap();
    fs::set_permissions(
        fixture.directory.join("owner.sock"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    listener.set_nonblocking(true).unwrap();
    let original = tree(&fixture.directory);
    let rows = cases::cases();
    assert_eq!(rows.len(), 52);
    let mut positive_syntax = 0;
    for case in &rows {
        let args = bound_arguments(case, &fixture);
        let mut cmd = command(&args);
        let label = if let Some(expected) = &case.expected {
            positive_syntax += 1;
            assert_eq!(case.arguments[5], expected.directory);
            format!("{}/{}/{}", case.id, expected.profile, expected.filename)
        } else {
            // Keep its FIFO writer open: a syntax path that reads stdin stalls.
            cmd.stdin(Stdio::piped());
            case.id.clone()
        };
        let output = Process::spawn(cmd).finish();
        if case.expected.is_some() {
            assert_output(output, 1, UNAVAILABLE, b"", &label);
        } else {
            assert_output(output, 2, b"", USAGE, &label);
        }
        assert_eq!(tree(&fixture.directory), original, "{label}");
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
    }
    assert_eq!(positive_syntax, 6);

    let args = bound_arguments(&rows[0], &fixture);
    for (length, eof) in [(15, true), (1025, false)] {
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
            "export protected input bound",
        );
        assert_eq!(tree(&fixture.directory), original);
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
    }
    fixture.assert_no_peer_connection();
}
