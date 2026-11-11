//! Native test carriers; library conformance binds every field to frozen JSON.
pub(crate) const HELP: &[u8] = include_bytes!("../fixtures/runtime-owner-inspect-help-v1.txt");
pub(crate) const PRIOR_HELP: &[u8] = include_bytes!("../fixtures/runtime-recover-help-v1.txt");
pub(crate) const QUALIFICATIONS: &str =
    include_str!("../fixtures/runtime-owner-inspect-help-current-qualifications-v1.tsv");
pub(crate) const USAGE: &[u8] = b"invalid runtime arguments; use 'olivine runtime --help'\n";

pub(crate) struct Typed {
    pub profile: &'static str,
    pub state_dir: Vec<u8>,
}
pub(crate) struct Case {
    pub id: String,
    pub arguments: Vec<Vec<u8>>,
    pub parse_expected: &'static str,
    pub typed: Option<Typed>,
}
pub(crate) fn cases() -> Vec<Case> {
    let base = || {
        [
            "runtime",
            "inspect-owner",
            "--profile",
            "mainnet",
            "--state-dir",
            "$STATE",
        ]
        .map(|s| s.as_bytes().to_vec())
        .to_vec()
    };
    let mut cases = Vec::new();
    let mut add = |id: String,
                   arguments: Vec<Vec<u8>>,
                   expected: &'static str,
                   profile: Option<&'static str>| {
        let typed = profile.map(|profile| Typed {
            profile,
            state_dir: arguments
                .windows(2)
                .find(|p| p[0] == b"--state-dir")
                .unwrap()[1]
                .clone(),
        });
        cases.push(Case {
            id,
            arguments,
            parse_expected: expected,
            typed,
        });
    };
    add("mainnet".into(), base(), "inspect-owner", Some("mainnet"));
    let mut args = base();
    args[3] = b"chipnet".to_vec();
    add("chipnet".into(), args, "inspect-owner", Some("chipnet"));
    let args = base();
    add(
        "flags-reordered".into(),
        [&args[..2], &args[4..6], &args[2..4]].concat(),
        "inspect-owner",
        Some("mainnet"),
    );
    for (id, value) in [
        ("opaque-state", b"$STATE-\xff".as_slice()),
        ("flaglike-state", b"--wallet-id".as_slice()),
    ] {
        let mut args = base();
        args[5] = value.to_vec();
        add(id.into(), args, "inspect-owner", Some("mainnet"));
    }
    add(
        "inspect-owner-help".into(),
        vec![
            b"runtime".to_vec(),
            b"inspect-owner".to_vec(),
            b"--help".to_vec(),
        ],
        "help",
        None,
    );
    add(
        "global-help".into(),
        vec![b"runtime".to_vec(), b"--help".to_vec()],
        "help",
        None,
    );
    for (flag, position) in [("profile", 2), ("state-dir", 4)] {
        let original = base();
        let mut missing = original.clone();
        drop(missing.drain(position..position + 2));
        add(format!("missing-{flag}"), missing.clone(), "usage2", None);
        missing.push(original[position].clone());
        add(format!("missing-value-{flag}"), missing, "usage2", None);
        let mut duplicate = original.clone();
        duplicate.extend_from_slice(&original[position..position + 2]);
        if flag == "state-dir" {
            *duplicate.last_mut().unwrap() = b"$OTHER".to_vec();
        }
        add(format!("duplicate-{flag}"), duplicate, "usage2", None);
        let mut empty = original;
        empty[position + 1].clear();
        add(format!("empty-{flag}"), empty, "usage2", None);
    }
    for (id, value) in [
        ("profile-testnet4", b"testnet4".as_slice()),
        ("profile-uppercase", b"Mainnet".as_slice()),
        ("profile-nonutf8", b"\xff".as_slice()),
    ] {
        let mut args = base();
        args[3] = value.to_vec();
        add(id.into(), args, "usage2", None);
    }
    for (id, value) in [
        ("unknown-action", b"inspect_owner".as_slice()),
        ("nonutf8-action", b"inspect-ow\xffner".as_slice()),
    ] {
        let mut args = base();
        args[1] = value.to_vec();
        add(id.into(), args, "usage2", None);
    }
    for (id, extra) in [
        ("unknown-flag", vec![b"--future".to_vec(), b"x".to_vec()]),
        ("nonutf8-flag", vec![b"--\xff".to_vec(), b"x".to_vec()]),
        ("positional-extra", vec![b"extra".to_vec()]),
        ("flags-plus-help", vec![b"--help".to_vec()]),
    ] {
        let mut args = base();
        args.extend(extra);
        add(id.into(), args, "usage2", None);
    }
    add(
        "help-plus-flags".into(),
        ["runtime", "inspect-owner", "--help", "--profile", "mainnet"]
            .map(|s| s.as_bytes().to_vec())
            .to_vec(),
        "usage2",
        None,
    );
    for (flag, value) in [
        ("method", "get_owner_status"),
        ("params", "{}"),
        ("wallet-id", "11111111111111111111111111111111"),
        ("recovery-generation", "22222222222222222222222222222222"),
        ("peer", "127.0.0.1:9"),
        ("chain-store", "$CHAIN"),
        ("context", "$CONTEXT"),
        ("credential-dir", "$CREDENTIAL"),
        ("credential-name", "issue.key"),
        ("recovery-package", "$PACKAGE"),
        ("passphrase", "public-fixture-only"),
        ("unlock-stdin", "x"),
        ("seed", "public-fixture-only"),
        ("output", "$OUTPUT"),
        ("integration-id", "11111111111111111111111111111111"),
        ("stdin", "x"),
    ] {
        let mut args = base();
        args.extend([format!("--{flag}").into_bytes(), value.as_bytes().to_vec()]);
        add(format!("denied-{flag}"), args, "usage2", None);
    }
    let mut args = base();
    args.push(b"--locked".to_vec());
    add("denied-locked".into(), args, "usage2", None);
    for role in ["owner", "agent"] {
        let args = [
            "runtime",
            role,
            "--profile",
            "mainnet",
            "--state-dir",
            "$STATE",
            "--wallet-id",
            "11111111111111111111111111111111",
            "--recovery-generation",
            "22222222222222222222222222222222",
            "--method",
            "inspect-owner",
        ]
        .map(|s| s.as_bytes().to_vec())
        .to_vec();
        add(
            format!("{role}-method-inspect-denied"),
            args,
            "usage2",
            None,
        );
    }
    cases
}

pub(crate) fn bytes(text: &str) -> Vec<u8> {
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn successor(prior: &[u8]) -> &'static [u8] {
    assert_eq!(prior, PRIOR_HELP, "exact independently frozen predecessor");
    HELP
}
pub(crate) fn mcp_help(prior: &[u8]) -> &'static [u8] {
    assert_eq!(prior, HELP, "exact independently frozen inspection HELP");
    // Preserve the captured MCP successor as a separate historical input.
    include_bytes!("../fixtures/runtime-initialize-chain-store-help-v1.txt")
}
pub(crate) fn current_help(corpus: &str, historical: &[&str], prior: &[u8]) -> Vec<u8> {
    assert_eq!(historical.len(), 6);
    assert_eq!(historical[1], "help");
    let rows = QUALIFICATIONS
        .lines()
        .skip(1)
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .collect::<Vec<_>>();
    let expected = [
        (
            "tests/fixtures/runtime-cli-cases-v1.tsv",
            "help-runtime",
            "72756e74696d651f2d2d68656c70",
        ),
        (
            "tests/fixtures/runtime-cli-cases-v1.tsv",
            "help-serve",
            "72756e74696d651f73657276651f2d2d68656c70",
        ),
        (
            "tests/fixtures/runtime-cli-cases-v1.tsv",
            "help-owner",
            "72756e74696d651f6f776e65721f2d2d68656c70",
        ),
        (
            "tests/fixtures/runtime-cli-cases-v1.tsv",
            "help-agent",
            "72756e74696d651f6167656e741f2d2d68656c70",
        ),
        (
            "tests/fixtures/runtime-cli-credential-argv-v1.tsv",
            "current-help-runtime",
            "72756e74696d651f2d2d68656c70",
        ),
        (
            "tests/fixtures/runtime-cli-credential-argv-v1.tsv",
            "current-help-serve",
            "72756e74696d651f73657276651f2d2d68656c70",
        ),
        (
            "tests/fixtures/runtime-cli-credential-argv-v1.tsv",
            "current-help-owner",
            "72756e74696d651f6f776e65721f2d2d68656c70",
        ),
        (
            "tests/fixtures/runtime-cli-credential-argv-v1.tsv",
            "current-help-agent",
            "72756e74696d651f6167656e741f2d2d68656c70",
        ),
    ];
    assert_eq!(rows.len(), expected.len());
    for (row, expected) in rows.iter().zip(expected) {
        assert_eq!(row.len(), 8);
        assert_eq!((row[0], row[1], row[2]), expected);
        assert_eq!(
            row[3],
            format!(
                "tests/fixtures/runtime-recover-help-current-qualifications-v1.tsv#{}",
                row[1]
            )
        );
        assert_eq!(
            row[4],
            "16e3141ee4282f1af6f464f80eb0ff0f3145781d48cf9b11d0db8203327fd911"
        );
        assert_eq!(row[5], "tests/fixtures/runtime-owner-inspect-help-v1.txt");
        assert_eq!((row[6], row[7]), ("", "0"));
    }
    let row = rows
        .iter()
        .find(|r| (r[0], r[1], r[2]) == (corpus, historical[0], historical[2]))
        .unwrap();
    assert_eq!((row[6], row[7]), (historical[4], historical[5]));
    mcp_help(successor(prior)).to_vec()
}
pub(crate) fn initialize_help(historical: &[&str], prior: &[u8]) -> Vec<u8> {
    assert_eq!(historical.len(), 7);
    assert_eq!(
        &historical[..4],
        [
            "initialize-help",
            "help",
            "help-no-io",
            "72756e74696d651f696e697469616c697a651f2d2d68656c70"
        ]
    );
    assert_eq!(
        bytes(historical[4]),
        include_bytes!("../fixtures/runtime-cli-initialize-help-v1.txt")
    );
    assert_eq!((historical[5], historical[6]), ("", "0"));
    mcp_help(successor(prior)).to_vec()
}
pub(crate) fn recover_help(id: &str, arguments: &[Vec<u8>], prior: &[u8]) -> Vec<u8> {
    assert_eq!(id, "recover-help");
    assert_eq!(
        arguments,
        [b"runtime".to_vec(), b"recover".to_vec(), b"--help".to_vec()]
    );
    mcp_help(successor(prior)).to_vec()
}
pub(crate) fn diagnostic_help(record: &str, id: &str, prior: &[u8]) -> Vec<u8> {
    assert_eq!(
        (record, id),
        ("tests/fixtures/runtime-cli-v1.json#/diagnostics/3", "help")
    );
    successor(prior).to_vec()
}
