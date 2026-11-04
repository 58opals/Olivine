//! Native test transcription; library parity checks bind it to frozen JSON.
pub(crate) const HELP: &[u8] = include_bytes!("../fixtures/runtime-recover-help-v1.txt");
pub(crate) const QUALIFICATIONS: &str =
    include_str!("../fixtures/runtime-recover-help-current-qualifications-v1.tsv");
const USAGE: &[u8] = b"invalid runtime arguments; use 'olivine runtime --help'\n";

pub(crate) struct Typed {
    pub profile: &'static str,
    pub state_dir: Vec<u8>,
    pub package: Vec<u8>,
}
pub(crate) struct ExpectedOutput {
    pub stdout: Option<Vec<u8>>,
    pub stdout_file: Option<&'static str>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}
pub(crate) struct Case {
    pub id: String,
    pub arguments: Vec<Vec<u8>>,
    pub parse_expected: &'static str,
    pub typed: Option<Typed>,
    pub output: Option<ExpectedOutput>,
}

pub(crate) fn cases() -> Vec<Case> {
    let base = || {
        [
            "runtime",
            "recover",
            "--profile",
            "mainnet",
            "--state-dir",
            "$STATE",
            "--recovery-package",
            "$PACKAGE",
        ]
        .map(|s| s.as_bytes().to_vec())
        .to_vec()
    };
    let mut cases = Vec::new();
    let mut add = |id: String,
                   arguments: Vec<Vec<u8>>,
                   expected: &'static str,
                   profile: Option<&'static str>| {
        let operand = |flag: &[u8]| arguments.windows(2).find(|p| p[0] == flag).unwrap()[1].clone();
        let typed = profile.map(|profile| Typed {
            profile,
            state_dir: operand(b"--state-dir"),
            package: operand(b"--recovery-package"),
        });
        let output = match expected {
            "recover" => None,
            "help" => Some(ExpectedOutput {
                stdout: None,
                stdout_file: Some("tests/fixtures/runtime-recover-help-v1.txt"),
                stderr: Vec::new(),
                exit_code: 0,
            }),
            "usage2" => Some(ExpectedOutput {
                stdout: Some(Vec::new()),
                stdout_file: None,
                stderr: USAGE.to_vec(),
                exit_code: 2,
            }),
            _ => unreachable!(),
        };
        cases.push(Case {
            id,
            arguments,
            parse_expected: expected,
            typed,
            output,
        });
    };
    add("mainnet".into(), base(), "recover", Some("mainnet"));
    let mut args = base();
    args[3] = b"chipnet".to_vec();
    add("chipnet".into(), args, "recover", Some("chipnet"));
    let args = base();
    add(
        "flags-reordered".into(),
        [&args[..2], &args[6..8], &args[4..6], &args[2..4]].concat(),
        "recover",
        Some("mainnet"),
    );
    for (id, index, value) in [
        ("opaque-state", 5, b"$STATE-\xff".as_slice()),
        ("opaque-package", 7, b"$PACKAGE-\xff".as_slice()),
    ] {
        let mut args = base();
        args[index] = value.to_vec();
        add(id.into(), args, "recover", Some("mainnet"));
    }
    add(
        "recover-help".into(),
        vec![b"runtime".to_vec(), b"recover".to_vec(), b"--help".to_vec()],
        "help",
        None,
    );
    for (flag, position) in [("profile", 2), ("state-dir", 4), ("recovery-package", 6)] {
        let original = base();
        let mut missing = original.clone();
        drop(missing.drain(position..position + 2));
        add(format!("missing-{flag}"), missing.clone(), "usage2", None);
        missing.push(original[position].clone());
        add(format!("missing-value-{flag}"), missing, "usage2", None);
        let mut duplicate = original.clone();
        duplicate.extend_from_slice(&original[position..position + 2]);
        add(format!("duplicate-{flag}"), duplicate, "usage2", None);
        let mut empty = original;
        empty[position + 1].clear();
        add(format!("empty-{flag}"), empty, "usage2", None);
    }
    for (id, value) in [
        ("testnet4", b"testnet4".as_slice()),
        ("uppercase", b"Mainnet".as_slice()),
        ("nonutf8", b"\xff".as_slice()),
    ] {
        let mut args = base();
        args[3] = value.to_vec();
        add(format!("profile-{id}"), args, "usage2", None);
    }
    let mut args = base();
    args[1] = b"restore".to_vec();
    add("unknown-action-restore".into(), args, "usage2", None);
    for (id, extra) in [
        ("unknown-flag", vec![b"--future".as_slice(), b"x"]),
        ("positional-extra", vec![b"x".as_slice()]),
        ("flags-plus-help", vec![b"--help".as_slice()]),
    ] {
        let mut args = base();
        args.extend(extra.into_iter().map(<[u8]>::to_vec));
        add(id.into(), args, "usage2", None);
    }
    add(
        "help-plus-flags".into(),
        ["runtime", "recover", "--help", "--profile", "mainnet"]
            .map(|s| s.as_bytes().to_vec())
            .to_vec(),
        "usage2",
        None,
    );
    let mut args = base();
    args.extend([b"--\xff".to_vec(), b"x".to_vec()]);
    add("nonutf8-flag".into(), args, "usage2", None);
    let mut args = base();
    args[1] = b"recov\xffr".to_vec();
    add("nonutf8-action".into(), args, "usage2", None);
    for flag in [
        "--method",
        "--params",
        "--wallet-id",
        "--recovery-generation",
        "--credential-dir",
        "--credential-name",
        "--peer",
        "--chain-store",
        "--context",
        "--unlock-stdin",
        "--passphrase",
        "--recovery-passphrase",
        "--new-passphrase",
        "--locked",
    ] {
        let mut args = base();
        args.push(flag.as_bytes().to_vec());
        if flag != "--locked" {
            args.push(b"x".to_vec());
        }
        add(format!("denied-{}", &flag[2..]), args, "usage2", None);
    }
    for mode in ["owner", "agent"] {
        let mut args = base()[..6].to_vec();
        args[1] = mode.as_bytes().to_vec();
        args.extend(
            [
                "--wallet-id",
                "101112131415161718191a1b1c1d1e1f",
                "--recovery-generation",
                "303132333435363738393a3b3c3d3e3f",
                "--method",
                "recover",
            ]
            .map(|s| s.as_bytes().to_vec()),
        );
        add(
            format!("{mode}-method-recover-denied"),
            args,
            "usage2",
            None,
        );
    }
    let original = base();
    let mut args = original[..6].to_vec();
    args[1] = b"serve".to_vec();
    args.extend([b"--peer".to_vec(), b"127.0.0.1:9".to_vec()]);
    args.extend_from_slice(&original[6..]);
    add("serve-package-flag-denied".into(), args, "usage2", None);
    let mut args = base();
    args[1] = b"initialize".to_vec();
    add(
        "initialize-package-flag-denied".into(),
        args,
        "usage2",
        None,
    );
    cases
}

pub(crate) fn bytes(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
pub(crate) fn pair(recovery: &[u8], new: &[u8]) -> Vec<u8> {
    let mut out = (recovery.len() as u16).to_le_bytes().to_vec();
    out.extend(recovery);
    out.extend((new.len() as u16).to_le_bytes());
    out.extend(new);
    out
}
pub(crate) fn new_phrase(maximum: bool) -> Vec<u8> {
    if maximum {
        (0..=255).cycle().take(1024).collect()
    } else {
        bytes("000a80ff0102030405060708090b0c0d")
    }
}

pub(crate) struct StateCase {
    pub id: &'static str,
    pub profile: &'static str,
    pub package: Vec<u8>,
    pub recovery_phrase: Vec<u8>,
    pub wallet: &'static str,
    pub account: &'static str,
    pub seed: &'static str,
    pub source_generation: &'static str,
    pub birthday_height: u32,
    pub birthday_hash: &'static str,
    pub receive_next: u32,
    pub change_next: u32,
    pub watch: Option<u32>,
    pub policy: &'static str,
    pub policy_revision: u64,
    pub discovery: bool,
    pub source_sequence: u64,
    pub source_hash: &'static str,
    pub result_sequence: u64,
    pub snapshot_schema: u32,
}

fn selected_package(id: &str) -> Vec<u8> {
    let table = if id == "mainnet-recovery" {
        include_str!("../fixtures/custody-envelope-v1.tsv")
    } else {
        include_str!("../fixtures/coverage-custody-envelope-v1.tsv")
    };
    if let Some(row) = table
        .lines()
        .filter(|s| !s.starts_with('#'))
        .map(|s| s.split_ascii_whitespace().collect::<Vec<_>>())
        .find(|r| r.first().copied() == Some(id))
    {
        return bytes(row[11]);
    }
    // Test-only intake of one immutable reference blob. Library JSON parity
    // verifies this byte selection independently; this is not a JSON/SUT codec.
    let policy = include_str!("../fixtures/policy-recovery3-v1.json");
    let marker = format!("\"id\": \"{id}\"");
    let row = policy.split_once(&marker).unwrap().1;
    let chunks = row
        .split_once("\"recovery_file\": {")
        .unwrap()
        .1
        .split_once("\"hex_chunks\": [")
        .unwrap()
        .1
        .split_once(']')
        .unwrap()
        .0;
    chunks
        .split('"')
        .skip(1)
        .step_by(2)
        .flat_map(bytes)
        .collect()
}

pub(crate) fn state_cases() -> Vec<StateCase> {
    [
        (
            "mainnet-recovery",
            "mainnet",
            0,
            0,
            None,
            "autonomous",
            1,
            true,
            1,
            "33f497d826af09dbbfc5ae2d8fdffdc9ce2d514170aeef9150cff0769faa1a39",
        ),
        (
            "coverage-mainnet-recovery2",
            "mainnet",
            3,
            1,
            Some(64),
            "autonomous",
            1,
            true,
            46,
            "0684193db40b68edd858fa706e7a227933baae7d652920bd2c6a038bbe18870f",
        ),
        (
            "coverage-chipnet-recovery2",
            "chipnet",
            3,
            1,
            Some(64),
            "autonomous",
            1,
            true,
            46,
            "716b97bf294d87c1a1824c5b626dcbc6689b03896745c3d50ae2ec1160d724b8",
        ),
        (
            "mainnet-required-some",
            "mainnet",
            3,
            0,
            Some(64),
            "approvalRequired",
            2,
            true,
            44,
            "5e3341e60f085c2576c9f2cf46c341b22a9575161f4e985e69fe68e413afdc77",
        ),
        (
            "mainnet-autonomous-none",
            "mainnet",
            0,
            0,
            None,
            "autonomous",
            3,
            false,
            1,
            "bd5137abfbe1702dc573b2e528c1c9fe9c6c16b7b46acc6be45498ddf7f37d10",
        ),
        (
            "chipnet-required-some",
            "chipnet",
            3,
            0,
            Some(64),
            "approvalRequired",
            2,
            true,
            44,
            "4339e4db73ca86f7d649062a37b6697673be4f456588b114ff824eee47e439cc",
        ),
        (
            "chipnet-autonomous-none",
            "chipnet",
            0,
            0,
            None,
            "autonomous",
            3,
            false,
            1,
            "59eef09ce54ff2e9cdf4934050a60abbe413593175f3823cac3f8f725b1140f8",
        ),
    ]
    .into_iter()
    .map(
        |(
            id,
            profile,
            receive_next,
            change_next,
            watch,
            policy,
            policy_revision,
            discovery,
            source_sequence,
            source_hash,
        )| {
            let policy_case = id.contains("required") || id.contains("autonomous-none");
            let autonomous = id.contains("autonomous-none");
            StateCase {
                id,
                profile,
                package: selected_package(id),
                recovery_phrase: if policy_case {
                    b"olivine rotated passphrase".to_vec()
                } else {
                    b"olivine synthetic passphrase".to_vec()
                },
                wallet: if autonomous {
                    "505152535455565758595a5b5c5d5e5f"
                } else {
                    "101112131415161718191a1b1c1d1e1f"
                },
                account: "202122232425262728292a2b2c2d2e2f",
                seed: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                source_generation: if autonomous {
                    "606162636465666768696a6b6c6d6e6f"
                } else {
                    "303132333435363738393a3b3c3d3e3f"
                },
                birthday_height: if profile == "mainnet" { 970892 } else { 325627 },
                birthday_hash: if profile == "mainnet" {
                    "d88ca6c0265193845969a146db82b2d2bb4e7fe57062e7000000000000000000"
                } else {
                    "6930cf96b5e611091a6e620d7739c17d0eb170532e02b1d62ba3b82b00000000"
                },
                receive_next,
                change_next,
                watch,
                policy,
                policy_revision,
                discovery,
                source_sequence,
                source_hash,
                result_sequence: source_sequence + 1,
                snapshot_schema: if watch.is_some() { 3 } else { 2 },
            }
        },
    )
    .collect()
}

pub(crate) fn current_help(corpus: &str, historical: &[&str], prior: &[u8]) -> Vec<u8> {
    assert_eq!(historical.len(), 6);
    assert_eq!(historical[1], "help");
    let rows = QUALIFICATIONS
        .lines()
        .skip(1)
        .map(|s| s.split('\t').collect::<Vec<_>>())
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
        assert_eq!(row.len(), 8);
        assert_eq!((row[0], row[1]), expected);
        assert_eq!(
            row[3],
            format!(
                "tests/fixtures/runtime-owner-passphrase-help-current-qualifications-v1.tsv#{}",
                row[1]
            )
        );
    }
    let row = rows
        .iter()
        .find(|r| (r[0], r[1]) == (corpus, historical[0]))
        .unwrap();
    assert_eq!(
        (row[2], row[6], row[7]),
        (historical[2], historical[4], historical[5])
    );
    assert_eq!(
        row[4],
        "651b961a05c1467958b9131d67e1de54c5e3568f7640c70d0cb6724074e085cc"
    );
    assert_eq!(row[5], "tests/fixtures/runtime-recover-help-v1.txt");
    assert_eq!(
        prior,
        include_bytes!("../fixtures/runtime-owner-passphrase-help-v1.txt")
    );
    HELP.to_vec()
}

pub(crate) fn initialize_help(historical: &[&str], prior: &[u8]) -> Vec<u8> {
    assert_eq!(historical.len(), 7);
    assert_eq!(&historical[..3], ["initialize-help", "help", "help-no-io"]);
    assert_eq!(
        historical[3],
        "72756e74696d651f696e697469616c697a651f2d2d68656c70"
    );
    assert_eq!((historical[5], historical[6]), ("", "0"));
    assert_eq!(
        bytes(historical[4]),
        include_bytes!("../fixtures/runtime-cli-initialize-help-v1.txt")
    );
    assert_eq!(
        prior,
        include_bytes!("../fixtures/runtime-owner-passphrase-help-v1.txt")
    );
    HELP.to_vec()
}
