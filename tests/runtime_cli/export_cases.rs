//! Native transcription of the frozen export argv cases, shared only by tests.
//! Library conformance compares every byte/typed answer to the pinned JSON.

pub(super) const WALLET: &str = "101112131415161718191a1b1c1d1e1f";
pub(super) const GENERATION: &str = "303132333435363738393a3b3c3d3e3f";

pub(super) struct Expected {
    pub profile: &'static str,
    pub filename: String,
    pub directory: Vec<u8>,
}
pub(super) struct Case {
    pub id: String,
    pub arguments: Vec<Vec<u8>>,
    pub expected: Option<Expected>,
}
fn arguments(profile: &str, params: &str) -> Vec<Vec<u8>> {
    [
        "runtime",
        "owner",
        "--profile",
        profile,
        "--state-dir",
        "$STATE",
        "--wallet-id",
        WALLET,
        "--recovery-generation",
        GENERATION,
        "--method",
        "export_recovery",
        "--params",
        params,
    ]
    .into_iter()
    .map(|s| s.as_bytes().to_vec())
    .collect()
}
fn invalid(id: impl Into<String>, arguments: Vec<Vec<u8>>) -> Case {
    Case {
        id: id.into(),
        arguments,
        expected: None,
    }
}
pub(super) fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (id, profile, filename) in [
        ("mainnet", "mainnet", "backup.oliv".to_owned()),
        ("chipnet", "chipnet", "backup.oliv".to_owned()),
        ("filename128", "mainnet", "a".repeat(128)),
        ("filename-punctuation", "mainnet", "a._-9".to_owned()),
    ] {
        let params = format!("{{\"filename\":\"{filename}\"}}");
        cases.push(Case {
            id: id.into(),
            arguments: arguments(profile, &params),
            expected: Some(Expected {
                profile,
                filename,
                directory: b"$STATE".to_vec(),
            }),
        });
    }
    cases.push(Case {
        id: "escaped-ascii-filename".into(),
        arguments: arguments("mainnet", "{\"filename\":\"b\\u0061ckup.oliv\"}"),
        expected: Some(Expected {
            profile: "mainnet",
            filename: "backup.oliv".into(),
            directory: b"$STATE".to_vec(),
        }),
    });
    let base = || arguments("mainnet", "{\"filename\":\"backup.oliv\"}");
    let mut opaque = base();
    opaque[5] = b"/tmp/public-export-\xff".to_vec();
    cases.push(Case {
        id: "opaque-state-path".into(),
        arguments: opaque,
        expected: Some(Expected {
            profile: "mainnet",
            filename: "backup.oliv".into(),
            directory: b"/tmp/public-export-\xff".to_vec(),
        }),
    });
    let secret =
        "{\"filename\":\"backup.oliv\",\"passphrase_hex\":\"000a80ff0102030405060708090b0c0d\"}";
    let keyed = format!(
        "{{\"filename\":\"backup.oliv\",\"request_key\":\"{}\"}}",
        "00".repeat(32)
    );
    for (id, params) in [
        ("missing-object", None),
        ("empty-object", Some("{}")),
        ("null", Some("null")),
        ("array", Some("[]")),
        ("secret-in-argv", Some(secret)),
        ("request-key", Some(keyed.as_str())),
        (
            "duplicate-filename",
            Some("{\"filename\":\"backup.oliv\",\"filename\":\"backup.oliv\"}"),
        ),
        ("filename-number", Some("{\"filename\":1}")),
        ("invalid-json", Some("{")),
    ] {
        let mut args = base();
        if let Some(params) = params {
            args[13] = params.as_bytes().to_vec();
        } else {
            args.truncate(12);
        }
        cases.push(invalid(format!("params-{id}"), args));
    }
    let too_long = format!("{{\"filename\":\"{}\"}}", "A".repeat(129));
    for (index, params) in [
        "{\"filename\":\"\"}",
        too_long.as_str(),
        "{\"filename\":\".\"}",
        "{\"filename\":\"..\"}",
        "{\"filename\":\".backup\"}",
        "{\"filename\":\"-backup\"}",
        "{\"filename\":\"_backup\"}",
        "{\"filename\":\"a/b\"}",
        "{\"filename\":\"../a\"}",
        "{\"filename\":\"/a\"}",
        "{\"filename\":\"a\\\\b\"}",
        "{\"filename\":\"a b\"}",
        "{\"filename\":\"a:b\"}",
        "{\"filename\":\"é\"}",
        "{\"filename\":\"a\\n\"}",
        "{\"filename\":\"a\\u0000\"}",
        "{\"filename\":\"wallet.oliv\"}",
        "{\"filename\":\"owner.bootstrap\"}",
        "{\"filename\":\"wallet.lock\"}",
    ]
    .into_iter()
    .enumerate()
    {
        cases.push(invalid(
            format!("filename-invalid-{}", index + 1),
            arguments("mainnet", params),
        ));
    }
    let original = base();
    let mut locked = original[..6].to_vec();
    locked.push(b"--locked".to_vec());
    locked.extend_from_slice(&original[10..]);
    cases.push(invalid("locked-context", locked));
    for (flag, index) in [("wallet-id", 6), ("recovery-generation", 8)] {
        let mut args = base();
        drop(args.drain(index..index + 2));
        cases.push(invalid(format!("missing-{flag}"), args));
        let mut args = base();
        args[index + 1] = "00".repeat(16).into_bytes();
        cases.push(invalid(format!("zero-{flag}"), args));
    }
    for (id, extra) in [
        (
            "credential-pair",
            vec!["--credential-dir", "$OUT", "--credential-name", "key.bin"],
        ),
        ("credential-dir", vec!["--credential-dir", "$OUT"]),
        ("credential-name", vec!["--credential-name", "key.bin"]),
        ("phrase-flag", vec!["--passphrase", "public"]),
        ("clock-flag", vec!["--clock", "43"]),
        ("output-flag", vec!["--output", "$OUT"]),
        ("peer-flag", vec!["--peer", "127.0.0.1:8333"]),
        ("duplicate-method", vec!["--method", "export_recovery"]),
        ("extra-positional", vec!["extra"]),
    ] {
        let mut args = base();
        args.extend(extra.into_iter().map(|s| s.as_bytes().to_vec()));
        cases.push(invalid(id, args));
    }
    let mut args = base();
    args[1] = b"agent".to_vec();
    cases.push(invalid("agent-method-denied", args));
    let mut args = base();
    args[3] = b"testnet4".to_vec();
    cases.push(invalid("unsupported-profile", args));
    let mut args = base();
    args[11] = b"export_recovery\xff".to_vec();
    cases.push(invalid("nonutf8-method", args));
    let mut args = base();
    args[5] = Vec::new();
    cases.push(invalid("empty-state-path", args));
    cases
}

fn unhex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

pub(crate) fn legacy_help(
    corpus: &str,
    historical: &[&str],
    prior: &[u8],
    qualifications: &str,
    current: &[u8],
    predecessor: &str,
) -> Vec<u8> {
    assert_eq!(historical.len(), 6);
    assert_eq!(historical[1], "help");
    let rows = qualifications
        .lines()
        .skip(1)
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .collect::<Vec<_>>();
    let expected = [
        ("tests/fixtures/runtime-cli-cases-v1.tsv", "help-runtime"),
        ("tests/fixtures/runtime-cli-cases-v1.tsv", "help-serve"),
        ("tests/fixtures/runtime-cli-cases-v1.tsv", "help-owner"),
        ("tests/fixtures/runtime-cli-cases-v1.tsv", "help-agent"),
        (
            "tests/fixtures/runtime-cli-credential-argv-v1.tsv",
            "current-help-runtime",
        ),
        (
            "tests/fixtures/runtime-cli-credential-argv-v1.tsv",
            "current-help-serve",
        ),
        (
            "tests/fixtures/runtime-cli-credential-argv-v1.tsv",
            "current-help-owner",
        ),
        (
            "tests/fixtures/runtime-cli-credential-argv-v1.tsv",
            "current-help-agent",
        ),
    ];
    assert_eq!(rows.len(), expected.len());
    for (row, expected) in rows.iter().zip(expected) {
        assert_eq!(row.len(), 9);
        assert_eq!((row[0], row[1]), expected);
        assert_eq!(row[8], format!("{}#{}", predecessor, row[1]));
    }
    let row = rows
        .iter()
        .find(|r| (r[0], r[1]) == (corpus, historical[0]))
        .unwrap();
    assert_eq!(
        (row[2], row[3], row[6], row[7]),
        (historical[2], historical[3], historical[4], historical[5])
    );
    assert_eq!(unhex(row[4]), prior);
    assert_eq!(unhex(row[5]), current);
    current.to_vec()
}

pub(super) fn initialize_help(historical: &[&str], prior: &[u8], current: &[u8]) -> Vec<u8> {
    assert_eq!(historical.len(), 7);
    assert_eq!(&historical[..3], &["initialize-help", "help", "help-no-io"]);
    assert_eq!(
        historical[3],
        "72756e74696d651f696e697469616c697a651f2d2d68656c70"
    );
    assert_eq!(unhex(historical[4]), prior);
    assert_eq!((historical[5], historical[6]), ("", "0"));
    current.to_vec()
}
