//! Real executable pre-input refusal ordering. No successful rotation is mocked.
use super::{
    initialize::protected_input::{
        assert_owner_syntax, assert_preserved_owner, owner_arguments, owner_listener, piped_input,
    },
    *,
};
#[path = "passphrase_cases.rs"]
mod cases;
const HELP: &[u8] = include_bytes!("../fixtures/runtime-owner-passphrase-help-v1.txt");
const QUALIFICATIONS: &str =
    include_str!("../fixtures/runtime-owner-passphrase-help-current-qualifications-v1.tsv");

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
    assert_eq!(
        prior,
        include_bytes!("../fixtures/runtime-owner-export-help-v1.txt")
    );
    super::export::cases::initialize_help(
        historical,
        include_bytes!("../fixtures/runtime-cli-initialize-help-v1.txt"),
        HELP,
    )
}
fn arguments(case: &cases::Case, fixture: &Fixture) -> Vec<OsString> {
    owner_arguments(
        &case.arguments,
        &fixture.directory,
        b"$STATE-\xff",
        b"passphrase-\xff",
    )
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
    let listener = owner_listener(&fixture.directory);
    let public_input = fixture.directory.join("public-phrase-input");
    private_file(&public_input, b"permanently exposed public phrase");
    let original = super::export::tree(&fixture.directory);
    let rows = cases::cases();
    assert_eq!(rows.len(), 36);
    let mut accepted = 0;
    for row in &rows {
        if let Some(expected) = &row.expected {
            accepted += 1;
            assert_eq!(row.arguments[5], expected.directory);
            assert!(matches!(expected.profile, "mainnet" | "chipnet"));
        }
        assert_owner_syntax(&arguments(row, &fixture), row.expected.is_some(), &row.id);
        assert_preserved_owner(&fixture.directory, &original, &listener, &row.id);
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
        let label = "rotation raw input bound";
        assert_output(
            piped_input(command(&args), &vec![0x41; length], eof),
            1,
            UNAVAILABLE,
            b"",
            label,
        );
        assert_preserved_owner(&fixture.directory, &original, &listener, label);
    }
    fixture.assert_no_peer_connection();
}
