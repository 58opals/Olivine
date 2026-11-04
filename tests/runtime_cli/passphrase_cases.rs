//! Test-only native argv transcription, checked against every frozen JSON row.
pub(super) const WALLET: &str = "101112131415161718191a1b1c1d1e1f";
pub(super) const GENERATION: &str = "303132333435363738393a3b3c3d3e3f";
pub(super) struct Expected {
    pub profile: &'static str,
    pub directory: Vec<u8>,
}
pub(super) struct Case {
    pub id: String,
    pub arguments: Vec<Vec<u8>>,
    pub expected: Option<Expected>,
}
fn arguments() -> Vec<Vec<u8>> {
    [
        "runtime",
        "owner",
        "--profile",
        "mainnet",
        "--state-dir",
        "$STATE",
        "--wallet-id",
        WALLET,
        "--recovery-generation",
        GENERATION,
        "--method",
        "rotate_passphrase",
        "--params",
        "{}",
    ]
    .into_iter()
    .map(|s| s.as_bytes().to_vec())
    .collect()
}
fn add(
    cases: &mut Vec<Case>,
    id: impl Into<String>,
    arguments: Vec<Vec<u8>>,
    profile: Option<&'static str>,
) {
    let expected = profile.map(|profile| Expected {
        profile,
        directory: arguments[5].clone(),
    });
    cases.push(Case {
        id: id.into(),
        arguments,
        expected,
    });
}
pub(super) fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    add(&mut cases, "mainnet", arguments(), Some("mainnet"));
    let mut args = arguments();
    args[3] = b"chipnet".to_vec();
    add(&mut cases, "chipnet", args, Some("chipnet"));
    let mut args = arguments();
    args.truncate(12);
    add(
        &mut cases,
        "params-omitted-default-empty-object",
        args,
        Some("mainnet"),
    );
    let mut args = arguments();
    args[13] = b" { } ".to_vec();
    add(&mut cases, "params-empty-whitespace", args, Some("mainnet"));
    let mut args = arguments();
    args[5] = b"$STATE-\xff".to_vec();
    add(&mut cases, "opaque-state-argument", args, Some("mainnet"));
    for (id, params) in [
        ("null", b"null".as_slice()), ("array", b"[]"),
        ("secret-in-argv", b"{\"passphrase_hex\":\"000a80ff0102030405060708090b0c0d\"}"),
        ("old-phrase", b"{\"old_passphrase_hex\":\"000a80ff0102030405060708090b0c0d\"}"),
        ("request-key", b"{\"request_key\":\"0000000000000000000000000000000000000000000000000000000000000000\"}"),
        ("filename", b"{\"filename\":\"backup.oliv\"}"),
        ("invalid-json", b"{"), ("nonutf8", b"{\"x\":\"\xff\"}"),
    ] {
        let mut args = arguments(); args[13] = params.to_vec();
        add(&mut cases, format!("params-{id}"), args, None);
    }
    let original = arguments();
    let mut args = original[..6].to_vec();
    args.push(b"--locked".to_vec());
    args.extend_from_slice(&original[10..]);
    add(&mut cases, "locked-context", args, None);
    let mut args = arguments();
    args[1] = b"agent".to_vec();
    add(&mut cases, "agent-method-denied", args, None);
    for (flag, index) in [("wallet-id", 6), ("recovery-generation", 8)] {
        let mut args = arguments();
        drop(args.drain(index..index + 2));
        add(&mut cases, format!("missing-{flag}"), args, None);
        for (id, value) in [
            ("zero", b"0".repeat(32)),
            ("uppercase", original[index + 1].to_ascii_uppercase()),
            ("nonutf8", vec![0xff]),
            ("short", b"1".repeat(31)),
        ] {
            let mut args = arguments();
            args[index + 1] = value;
            add(&mut cases, format!("{id}-{flag}"), args, None);
        }
    }
    for (id, extra) in [
        (
            "credential-pair",
            vec!["--credential-dir", "$OUT", "--credential-name", "key.bin"],
        ),
        ("credential-dir", vec!["--credential-dir", "$OUT"]),
        ("credential-name", vec!["--credential-name", "key.bin"]),
        ("invented-unlock-stdin", vec!["--unlock-stdin"]),
        ("phrase-flag", vec!["--passphrase", "public"]),
        ("duplicate-method", vec!["--method", "rotate_passphrase"]),
        ("extra-positional", vec!["extra"]),
        ("help-with-operands", vec!["--help"]),
    ] {
        let mut args = arguments();
        args.extend(extra.into_iter().map(|s| s.as_bytes().to_vec()));
        add(&mut cases, id, args, None);
    }
    for (id, index, value) in [
        ("unsupported-profile", 3, b"testnet4".as_slice()),
        ("nonutf8-method", 11, b"rotate_passphrase\xff"),
        ("empty-state-path", 5, b""),
    ] {
        let mut args = arguments();
        args[index] = value.to_vec();
        add(&mut cases, id, args, None);
    }
    cases
}
