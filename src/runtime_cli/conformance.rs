//! Frozen argv/diagnostic grammar. Parsing performs no credential/stdin/file IO.
use super::*;
use std::os::unix::ffi::OsStringExt;
pub(super) fn bytes(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
const CREDENTIAL_ARGV: &str =
    include_str!("../../tests/fixtures/runtime-cli-credential-argv-v1.tsv");
const HELP_QUALIFICATIONS: &str =
    include_str!("../../tests/fixtures/runtime-cli-credential-help-current-qualifications-v1.tsv");
const INITIALIZE_ARGV: &str =
    include_str!("../../tests/fixtures/runtime-cli-initialize-argv-v1.tsv");
const INITIALIZE_HELP_QUALIFICATIONS: &str =
    include_str!("../../tests/fixtures/runtime-cli-initialize-help-current-qualifications-v1.tsv");
const LEGACY_CORPUS: &str = "tests/fixtures/runtime-cli-cases-v1.tsv";
const CREDENTIAL_CORPUS: &str = "tests/fixtures/runtime-cli-credential-argv-v1.tsv";

#[test]
fn endpoint_recovery_argv_is_explicit_closed_and_has_an_exact_help_successor() {
    let help = include_bytes!("../../tests/fixtures/runtime-initialize-chain-store-help-v1.txt");
    assert_eq!(HELP.as_bytes(), help);
    assert!(HELP.contains("runtime recover-endpoints --profile PROFILE --state-dir DIR"));
    for profile in ["mainnet", "chipnet"] {
        let base = [
            "recover-endpoints",
            "--profile",
            profile,
            "--state-dir",
            "/tmp/public-only",
        ];
        assert!(matches!(
            parse(base.into_iter().map(OsString::from)),
            Ok(Action::RecoverEndpoints { .. })
        ));
        for extra in [
            vec!["--peer", "127.0.0.1:9"],
            vec!["--locked"],
            vec!["--recovery-package", "package"],
            vec!["--state-dir", "other"],
            vec!["--help"],
        ] {
            assert!(parse(base.into_iter().chain(extra).map(OsString::from)).is_err());
        }
    }
    for args in [
        vec!["recover-endpoints"],
        vec!["recover-endpoints", "--profile", "mainnet"],
        vec!["recover-endpoints", "--state-dir", "dir"],
        vec![
            "recover-endpoints",
            "--profile",
            "testnet4",
            "--state-dir",
            "dir",
        ],
    ] {
        assert!(parse(args.into_iter().map(OsString::from)).is_err());
    }
    assert!(matches!(
        parse(
            ["recover-endpoints", "--help"]
                .into_iter()
                .map(OsString::from)
        ),
        Ok(Action::Help)
    ));
}

fn table_rows(table: &str) -> impl Iterator<Item = Vec<&str>> {
    table.lines().skip(1).map(|line| line.split('\t').collect())
}

fn initialized_help(corpus: &str, historical: &[&str], prior: &[u8]) -> Vec<u8> {
    let qualifications = table_rows(INITIALIZE_HELP_QUALIFICATIONS).collect::<Vec<_>>();
    let expected = [
        (LEGACY_CORPUS, "help-runtime"),
        (LEGACY_CORPUS, "help-serve"),
        (LEGACY_CORPUS, "help-owner"),
        (LEGACY_CORPUS, "help-agent"),
        (CREDENTIAL_CORPUS, "current-help-runtime"),
        (CREDENTIAL_CORPUS, "current-help-serve"),
        (CREDENTIAL_CORPUS, "current-help-owner"),
        (CREDENTIAL_CORPUS, "current-help-agent"),
    ];
    assert_eq!(qualifications.len(), expected.len());
    for (row, (corpus, id)) in qualifications.iter().zip(expected) {
        assert_eq!(row.len(), 9);
        assert_eq!((row[0], row[1]), (corpus, id));
    }
    let current = qualifications
        .iter()
        .find(|row| row[0] == corpus && row[1] == historical[0])
        .unwrap();
    assert_eq!(current[2], historical[2], "identical historical argv");
    assert_eq!(current[3], historical[3], "immutable captured HELP");
    assert_eq!(
        bytes(current[4]).as_slice(),
        prior,
        "exact effective predecessor"
    );
    assert_eq!(current[6], historical[4]);
    assert_eq!(current[7], historical[5]);
    if corpus == LEGACY_CORPUS {
        assert_eq!(
            current[8],
            format!(
                "tests/fixtures/runtime-cli-credential-help-current-qualifications-v1.tsv#{}",
                historical[0]
            )
        );
    } else {
        assert_eq!(corpus, CREDENTIAL_CORPUS);
        assert!(current[8].is_empty());
    }
    super::export_conformance::current_help(corpus, historical, &bytes(current[5]))
}

fn current_help(historical: &[&str]) -> Vec<u8> {
    let qualifications = table_rows(HELP_QUALIFICATIONS).collect::<Vec<_>>();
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
    assert_eq!(current[1], historical[2], "exact historical argv");
    assert_eq!(current[2], historical[3], "exact historical HELP");
    assert_eq!(current[4], historical[4]);
    assert_eq!(current[5], historical[5]);
    initialized_help(LEGACY_CORPUS, historical, &bytes(current[3]))
}
#[test]
fn independently_frozen_cli_grammar_and_full_diagnostic_bytes() {
    let table = include_str!("../../tests/fixtures/runtime-cli-cases-v1.tsv");
    let expected = table
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .last()
        .unwrap();
    assert_eq!(
        hex(&olivine::hash::sha256(include_bytes!(
            "../../tests/fixtures/runtime-cli-v1.json"
        ))),
        expected
    );
    let mut count = 0;
    for line in table.lines().skip(2) {
        let c: Vec<_> = line.split('\t').collect();
        assert_eq!(c.len(), 6);
        let raw = bytes(c[2]);
        let args = raw
            .split(|b| *b == 0x1f)
            .skip(1)
            .map(|p| OsString::from_vec(p.to_vec()));
        let result = parse(args);
        assert_eq!(result.is_ok(), c[1] != "usage", "{}", c[0]);
        if c[1] == "help" {
            assert!(matches!(result, Ok(Action::Help)));
            assert_eq!(HELP.as_bytes(), current_help(&c));
        }
        if c[1] == "usage" {
            assert_eq!(USAGE.as_bytes(), bytes(c[4]));
        }
        if c[1] == "local-client-unavailable" {
            assert_eq!(UNAVAILABLE, bytes(c[3]));
        }
        count += 1;
    }
    assert_eq!(count, 61);
}

#[test]
fn protected_credential_argv_preserves_exact_bytes_and_closed_schema_precedence() {
    assert_eq!(
        hex(&olivine::hash::sha256(CREDENTIAL_ARGV.as_bytes())),
        "ff703b97b19f1e2764d24c1567f6ae902590b45db866c0d5249d1c3d543e6fbc"
    );
    assert_eq!(
        hex(&olivine::hash::sha256(HELP_QUALIFICATIONS.as_bytes())),
        "e5f4e6ad463e807ce20f0b3aa1a2fec98e4f2809c9694e0463dbfcc5a8773627"
    );
    let frozen_help = include_bytes!("../../tests/fixtures/runtime-cli-credential-help-v1.txt");
    assert_eq!(frozen_help.len(), 664);
    assert_eq!(
        hex(&olivine::hash::sha256(frozen_help)),
        "ddc4da81c1d988f9e27d175a6055172c17423532864a3d7b7f9adf35e2c12ed4"
    );
    let mut count = 0;
    let mut help_count = 0;
    for row in table_rows(CREDENTIAL_ARGV) {
        assert_eq!(row.len(), 6);
        let raw = bytes(row[2]);
        let mut arguments = raw.split(|byte| *byte == 0x1f);
        assert_eq!(arguments.next(), Some(b"runtime".as_slice()));
        let result = parse(arguments.map(|argument| {
            if argument == b"$OUT_MISSING_NONUTF8" {
                OsString::from_vec(b"/tmp/olivine-missing-\xff".to_vec())
            } else {
                OsString::from_vec(argument.to_vec())
            }
        }));
        if row[0] == "opaque-nonutf8-output-directory" {
            let Ok(Action::Owner {
                body: OwnerBody::Credential { directory, .. },
                ..
            }) = &result
            else {
                panic!("opaque credential directory admitted")
            };
            assert_eq!(
                directory.as_os_str().as_encoded_bytes(),
                b"/tmp/olivine-missing-\xff"
            );
        }
        match row[1] {
            "usage" => {
                assert!(result.is_err(), "{}", row[0]);
                assert_eq!(USAGE.as_bytes(), bytes(row[4]));
                assert_eq!(row[5], "2");
            }
            "help" => {
                assert!(matches!(result, Ok(Action::Help)), "{}", row[0]);
                let prior = bytes(row[3]);
                assert_eq!(prior.as_slice(), frozen_help);
                assert_eq!(
                    HELP.as_bytes(),
                    initialized_help(CREDENTIAL_CORPUS, &row, &prior)
                );
                assert_eq!(row[5], "0");
                help_count += 1;
            }
            "unavailable" => {
                assert!(
                    matches!(
                        result,
                        Ok(Action::Owner {
                            body: OwnerBody::Credential { .. },
                            ..
                        })
                    ),
                    "{}",
                    row[0]
                );
                assert_eq!(UNAVAILABLE, bytes(row[3]));
                assert!(row[4].is_empty());
                assert_eq!(row[5], "1");
            }
            _ => panic!("closed reference outcome"),
        }
        count += 1;
    }
    assert_eq!((count, help_count), (72, 4));
}

#[test]
fn initialization_argv_has_closed_admission_and_independent_diagnostics() {
    assert_eq!(
        hex(&olivine::hash::sha256(INITIALIZE_ARGV.as_bytes())),
        "95af6e8d3484c15127a3d1336fd0353550144480d897e4467cf6a87026985e6b"
    );
    assert_eq!(
        hex(&olivine::hash::sha256(
            INITIALIZE_HELP_QUALIFICATIONS.as_bytes()
        )),
        "6e078f44f6f0f5bc48c88b078ba7c1db5656c33bc5271da0cb87dd15be8148ce"
    );
    let frozen_help = include_bytes!("../../tests/fixtures/runtime-cli-initialize-help-v1.txt");
    assert_eq!(frozen_help.len(), 825);
    assert_eq!(
        hex(&olivine::hash::sha256(frozen_help)),
        "756ce31f2c1407005bae6463a21035b985cbcf145b5d13f10a442d6315a1e58c"
    );
    assert_eq!(
        super::export_conformance::initialize_help(
            &table_rows(INITIALIZE_ARGV)
                .find(|row| row[0] == "initialize-help")
                .unwrap()
        ),
        HELP.as_bytes()
    );
    let mut counts = [0; 5];
    for row in table_rows(INITIALIZE_ARGV) {
        assert_eq!(row.len(), 7);
        let raw = bytes(row[3]);
        let mut arguments = raw.split(|byte| *byte == 0x1f);
        assert_eq!(arguments.next(), Some(b"runtime".as_slice()));
        let result = parse(arguments.map(|argument| {
            if argument == b"$STATE_NONUTF8" {
                OsString::from_vec(b"/tmp/init-\xff".to_vec())
            } else {
                OsString::from_vec(argument.to_vec())
            }
        }));
        match row[1] {
            "usage" => {
                assert!(result.is_err(), "{}", row[0]);
                assert!(row[4].is_empty());
                assert_eq!(USAGE.as_bytes(), bytes(row[5]));
                assert_eq!(row[6], "2");
                counts[0] += 1;
            }
            "help" => {
                assert!(matches!(result, Ok(Action::Help)), "{}", row[0]);
                assert_eq!(
                    HELP.as_bytes(),
                    super::export_conformance::initialize_help(&row)
                );
                assert!(row[5].is_empty());
                assert_eq!(row[6], "0");
                counts[1] += 1;
            }
            "unavailable" | "initialized" | "stdout-closed" => {
                let Ok(Action::Initialize { profile, directory }) = result else {
                    panic!("{} must parse as initialization", row[0]);
                };
                let expected_profile = if matches!(
                    row[0],
                    "initialize-chipnet-null-stdin" | "initialize-chipnet-success"
                ) {
                    Profile::Chipnet
                } else {
                    Profile::Mainnet
                };
                assert_eq!(profile, expected_profile, "{}", row[0]);
                let expected_directory: &[u8] = if raw
                    .split(|byte| *byte == 0x1f)
                    .any(|argument| argument == b"$STATE_NONUTF8")
                {
                    b"/tmp/init-\xff"
                } else {
                    b"$STATE"
                };
                assert_eq!(directory.as_os_str().as_encoded_bytes(), expected_directory);
                assert!(row[5].is_empty());
                match row[1] {
                    "unavailable" => {
                        assert_eq!(UNAVAILABLE, bytes(row[4]));
                        assert_eq!(row[6], "1");
                        counts[2] += 1;
                    }
                    "initialized" => {
                        assert_eq!(INITIALIZED, bytes(row[4]));
                        assert_eq!(row[6], "0");
                        counts[3] += 1;
                    }
                    "stdout-closed" => {
                        assert!(row[4].is_empty());
                        assert_eq!(row[6], "1");
                        counts[4] += 1;
                    }
                    _ => unreachable!(),
                }
            }
            _ => panic!("closed initialization outcome"),
        }
    }
    assert_eq!(counts, [37, 1, 6, 2, 1]);
}

#[test]
fn nonutf8_paths_are_opaque_but_nontext_protocol_flags_are_usage() {
    let base = || {
        vec![
            OsString::from("owner"),
            "--profile".into(),
            "mainnet".into(),
            "--state-dir".into(),
            OsString::from_vec(vec![b'/', b't', b'm', b'p', b'/', 0xff]),
            "--locked".into(),
            "--method".into(),
            "get_owner_status".into(),
        ]
    };
    let result = parse(base().into_iter()).unwrap();
    let Action::Owner { directory, .. } = result else {
        panic!("owner")
    };
    assert_eq!(
        directory.into_os_string().into_vec(),
        vec![b'/', b't', b'm', b'p', b'/', 0xff]
    );
    let mut args = base();
    args[2] = OsString::from_vec(vec![0xff]);
    assert!(parse(args.into_iter()).is_err());
}
