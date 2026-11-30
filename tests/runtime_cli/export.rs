//! Export parser/input precedence and exact compatibility overlays. Actual
//! random publication has separately frozen state and independent-hash proof.
use super::{
    initialize::protected_input::{
        assert_owner_syntax, assert_preserved_owner, owner_arguments, owner_listener, piped_input,
    },
    *,
};

#[path = "export_cases.rs"]
pub(super) mod cases;
const HELP: &[u8] = include_bytes!("../fixtures/runtime-owner-export-help-v1.txt");
const QUALIFICATIONS: &str =
    include_str!("../fixtures/runtime-owner-export-help-current-qualifications-v1.tsv");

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
    owner_arguments(
        &case.arguments,
        &fixture.directory,
        b"/tmp/public-export-\xff",
        b"export-\xff",
    )
}

#[test]
fn export_executable_syntax_precedes_fifo_and_all_pre_effect_failures_preserve_nodes() {
    references();
    let fixture = Fixture::new(Profile::Mainnet);
    let listener = owner_listener(&fixture.directory);
    let original = tree(&fixture.directory);
    let rows = cases::cases();
    assert_eq!(rows.len(), 52);
    let mut positive_syntax = 0;
    for case in &rows {
        let args = bound_arguments(case, &fixture);
        let label = if let Some(expected) = &case.expected {
            positive_syntax += 1;
            assert_eq!(case.arguments[5], expected.directory);
            format!("{}/{}/{}", case.id, expected.profile, expected.filename)
        } else {
            case.id.clone()
        };
        assert_owner_syntax(&args, case.expected.is_some(), &label);
        assert_preserved_owner(&fixture.directory, &original, &listener, &label);
    }
    assert_eq!(positive_syntax, 6);

    let args = bound_arguments(&rows[0], &fixture);
    for (length, eof) in [(15, true), (1025, false)] {
        let label = "export protected input bound";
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
