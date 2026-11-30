//! Shape of the archived help qualifications, independent of the CLI parser.
#![allow(
    clippy::duplicate_mod,
    reason = "The library, binary, and executable integration tests load the shared fixture carriers by path."
)]

pub(super) const CLI_CORPUS: &str = "tests/fixtures/runtime-cli-cases-v1.tsv";
const CREDENTIAL_CORPUS: &str = "tests/fixtures/runtime-cli-credential-argv-v1.tsv";

pub(super) fn legacy_rows(qualifications: &str, columns: usize) -> Vec<Vec<&str>> {
    let rows = qualifications
        .lines()
        .skip(1)
        .map(|row| row.split('\t').collect::<Vec<_>>())
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 8);
    for (rows, (corpus, prefix)) in rows
        .as_chunks::<4>()
        .0
        .iter()
        .zip([(CLI_CORPUS, "help"), (CREDENTIAL_CORPUS, "current-help")])
    {
        for (row, command) in rows.iter().zip(["runtime", "serve", "owner", "agent"]) {
            assert_eq!(row.len(), columns);
            assert_eq!(row[0], corpus);
            assert_eq!(row[1], format!("{prefix}-{command}"));
        }
    }
    rows
}

#[allow(dead_code)] // The initial legacy overlay has no initialize-help row.
pub(super) fn assert_initialize_help(historical: &[&str], original: &[u8]) {
    assert_eq!(historical.len(), 7);
    assert_eq!(&historical[..3], ["initialize-help", "help", "help-no-io"]);
    assert_eq!(
        historical[3],
        "72756e74696d651f696e697469616c697a651f2d2d68656c70"
    );
    assert_eq!((historical[5], historical[6]), ("", "0"));
    assert_eq!(bytes(historical[4]), original);
}

pub(crate) fn bytes(text: &str) -> Vec<u8> {
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
