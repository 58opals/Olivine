//! Frozen inspection replies cross the checked endpoint and complete auth boundary.
use super::*;
use std::net::Shutdown;

#[path = "../../tests/runtime_cli/inspect_cases.rs"]
#[allow(
    dead_code,
    reason = "CLI crates exercise the shared native carriers and HELP selectors."
)]
mod native;

fn bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn number(value: &crate::json::Value) -> u64 {
    let crate::json::Value::Number(value) = value else {
        panic!("number")
    };
    value.parse().unwrap()
}
fn context(row: &crate::json::Value) -> (Profile, [u8; 16], [u8; 16]) {
    let owner = field(row, "authenticated_context");
    (
        if number(field(owner, "network")) == 1 {
            Profile::Mainnet
        } else {
            Profile::Chipnet
        },
        bytes(text_field(owner, "wallet_id")).try_into().unwrap(),
        bytes(text_field(owner, "recovery_generation"))
            .try_into()
            .unwrap(),
    )
}

fn challenge(
    s: &mut UnixStream,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    bad_proof: bool,
) -> (Hello, WireChallenge) {
    let AuthMessage::Hello(hello) = wire::decode_auth(&read_frame(s), AuthRole::Owner).unwrap()
    else {
        panic!("owner hello")
    };
    assert_eq!(hello.principal_id, [0; 16]);
    assert_eq!(hello.credential_generation, 1);
    let mut challenge = WireChallenge {
        role: AuthRole::Owner,
        profile,
        wallet_id,
        recovery_generation,
        credential_generation: 1,
        runtime_epoch: [0x40; 32],
        client_nonce: hello.client_nonce,
        server_nonce: [0x80; 32],
        server_proof: [0; 32],
    };
    let key = std::array::from_fn(|i| i as u8);
    challenge.server_proof = mac(&challenge, &hello.principal_id, &key, b"server\0");
    if bad_proof {
        challenge.server_proof[0] ^= 1;
    }
    let message = format!(
        "{{\"version\":1,\"type\":\"challenge\",\"role\":\"owner\",\"network\":{},\"wallet_id\":\"{}\",\"recovery_generation\":\"{}\",\"credential_generation\":\"1\",\"runtime_epoch\":\"{}\",\"client_nonce\":\"{}\",\"server_nonce\":\"{}\",\"server_proof\":\"{}\"}}",
        if profile == Profile::Mainnet { 1 } else { 2 },
        hex(&wallet_id),
        hex(&recovery_generation),
        hex(&challenge.runtime_epoch),
        hex(&challenge.client_nonce),
        hex(&challenge.server_nonce),
        hex(&challenge.server_proof)
    );
    write_frame(s, message.as_bytes());
    (hello, challenge)
}

fn authenticate(s: &mut UnixStream, hello: &Hello, challenge: &WireChallenge) {
    let AuthMessage::Authenticate(proof) =
        wire::decode_auth(&read_frame(s), AuthRole::Owner).unwrap()
    else {
        panic!("authenticate")
    };
    assert_eq!(
        proof,
        mac(
            challenge,
            &hello.principal_id,
            &std::array::from_fn(|i| i as u8),
            b"client\0"
        )
    );
    // No application bytes may precede a complete Ready, even after proof.
    s.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    assert!(
        matches!(s.read(&mut [0]), Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
}

#[test]
fn all_frozen_inspection_replies_require_auth_ready_fixed_request_and_complete_bound_status() {
    let raw = include_bytes!("../../tests/fixtures/runtime-owner-inspect-replies-v1.json");
    assert_eq!(
        crate::hash::sha256(raw).as_slice(),
        bytes("d866116d94fec5ffc0faadfb0b7ef0eab2ac10c8bb526c6c88f99250c1320634")
    );
    let fixture = json::parse(raw, Limits::SNAPSHOT).unwrap();
    let rows = array(field(&fixture, "cases"));
    assert_eq!(rows.len(), 33);
    let fixed = bytes(text_field(field(&fixture, "fixed_request"), "payload_hex"));
    let mut accepted = 0;
    for row in rows {
        let id = text_field(row, "id");
        let (profile, wallet, recovery) = context(row);
        let root = Root::new();
        let listener = listener(&root, AuthRole::Owner);
        let response = bytes(text_field(row, "stream_through_EOF_hex"));
        let expected_request = fixed.clone();
        let peer = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
            let (hello, c) = challenge(&mut s, profile, wallet, recovery, false);
            authenticate(&mut s, &hello, &c);
            write_frame(&mut s, b"{\"version\":1,\"type\":\"ready\"}");
            assert_eq!(read_frame(&mut s), expected_request);
            s.write_all(&response).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            assert_eq!(
                s.read(&mut [0]).unwrap(),
                0,
                "one-shot socket ends after reply"
            );
        });
        let result = inspect_owner(&root.0, profile);
        let ok = text_field(row, "expected") == "ok";
        assert_eq!(result.is_ok(), ok, "{id}");
        if let Ok(reply) = result {
            let mut public = reply.into_public_json().unwrap();
            public.push(b'\n');
            assert_eq!(public, bytes(text_field(row, "stdout_hex")), "{id}");
            accepted += 1;
        } else {
            assert_eq!(
                bytes(text_field(row, "stdout_hex")),
                bytes(text_field(&fixture, "generic_unavailable_stdout_hex"))
            );
        }
        assert_eq!(text_field(row, "stderr_hex"), "");
        assert_eq!(number(field(row, "exit_code")), if ok { 0 } else { 1 });
        peer.join().unwrap();
        assert_eq!(
            fs::read(root.0.join("owner.bootstrap")).unwrap(),
            (0u8..32).collect::<Vec<_>>()
        );
        assert!(!root.0.join("wallet.oliv").exists());
        assert!(!root.0.join("wallet.lock").exists());
    }
    assert_eq!(accepted, 14);
}

#[test]
fn inspection_never_sends_authenticate_for_bad_mac_or_application_before_complete_ready() {
    for disruption in ["bad-mac", "missing-ready", "partial-ready", "invalid-ready"] {
        let root = Root::new();
        let listener = listener(&root, AuthRole::Owner);
        let peer = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
            let (hello, c) = challenge(
                &mut s,
                Profile::Mainnet,
                [0x10; 16],
                [0x30; 16],
                disruption == "bad-mac",
            );
            if disruption != "bad-mac" {
                authenticate(&mut s, &hello, &c);
                match disruption {
                    "partial-ready" => s.write_all(b"\0\0\0\x1c{\"version\":1").unwrap(),
                    "invalid-ready" => {
                        write_frame(&mut s, b"{\"version\":1,\"type\":\"ready\",\"extra\":true}")
                    }
                    _ => {}
                }
            }
            s.shutdown(Shutdown::Write).unwrap();
            assert_eq!(
                s.read(&mut [0]).unwrap(),
                0,
                "no alternate request or retry"
            );
        });
        assert!(
            inspect_owner(&root.0, Profile::Mainnet).is_err(),
            "{disruption}"
        );
        peer.join().unwrap();
    }
}

#[test]
fn private_inspection_credentials_cannot_dispatch_other_purposes_or_correlations() {
    let root = Root::new();
    let listener = listener(&root, AuthRole::Owner);
    listener.set_nonblocking(true).unwrap();
    for request in [
        Request {
            id: wire::CorrelationId::new("cli").unwrap(),
            command: wire::Command::GetOwnerStatus,
        },
        Request {
            id: wire::CorrelationId::new("inspect-owner").unwrap(),
            command: wire::Command::Shutdown,
        },
    ] {
        let key = local_client::read_owner_bootstrap(&root.0).unwrap();
        assert!(
            exchange(
                ConnectionTarget::Socket(&root.0),
                Profile::Mainnet,
                Credentials::Inspection(key),
                request
            )
            .is_err()
        );
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }
}

#[test]
fn native_inspection_argv_and_exact_help_edges_match_every_frozen_reference_field() {
    let argv = include_bytes!("../../tests/fixtures/runtime-owner-inspect-argv-v1.json");
    let contract = include_bytes!("../../tests/fixtures/runtime-owner-inspect-contract-v1.json");
    for (raw, hash) in [
        (
            argv.as_slice(),
            "1f43f9b3b77c6583831587a5546d5fc35f5f17fda34f071a88bb2fb2e6fe28cd",
        ),
        (
            contract.as_slice(),
            "68f2223adb620f4807f83b6b2e03bb95f9b83f967ca45c82bb2b2a04bf321eab",
        ),
        (
            native::HELP,
            "9b208af228c6d46e1a0526f2b101fba3f058b270d38c8c01b654fe3e3b3e4f90",
        ),
        (
            native::QUALIFICATIONS.as_bytes(),
            "6ae403bae804ca0232d37f635012ac913c5d1e31f4ac294763fad1cb3a7baf88",
        ),
    ] {
        assert_eq!(crate::hash::sha256(raw).as_slice(), bytes(hash));
    }
    let fixture = json::parse(argv, Limits::WIRE).unwrap();
    let rows = array(field(&fixture, "cases"));
    let cases = native::cases();
    assert_eq!(cases.len(), 44);
    assert_eq!(cases.len(), rows.len());
    for (case, row) in cases.iter().zip(rows) {
        assert_eq!(case.id, text_field(row, "id"));
        assert_eq!(case.parse_expected, text_field(row, "parse_expected"));
        let raw = bytes(text_field(row, "argv_hex"));
        assert_eq!(
            case.arguments.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            raw.split(|b| *b == 0x1f).collect::<Vec<_>>(),
            "{}",
            case.id
        );
        if let Some(typed) = &case.typed {
            let expected = field(row, "typed");
            assert_eq!(text_field(expected, "action"), "InspectOwner");
            assert_eq!(typed.profile, text_field(expected, "profile"));
            assert_eq!(
                typed.state_dir,
                bytes(text_field(expected, "state_dir_argument_hex"))
            );
            assert_eq!(*field(row, "execution_output"), crate::json::Value::Null);
        } else {
            let expected = field(row, "execution_output");
            assert_eq!(
                text_field(expected, "stderr_hex"),
                if case.parse_expected == "help" {
                    String::new()
                } else {
                    hex(native::USAGE)
                }
            );
            assert_eq!(
                number(field(expected, "exit_code")),
                if case.parse_expected == "help" { 0 } else { 2 }
            );
            if case.parse_expected == "help" {
                assert_eq!(
                    text_field(expected, "stdout_file"),
                    "tests/fixtures/runtime-owner-inspect-help-v1.txt"
                );
            } else {
                assert_eq!(text_field(expected, "stdout_hex"), "");
            }
        }
    }
    let contract = json::parse(contract, Limits::WIRE).unwrap();
    let help = field(&contract, "help");
    let old = native::PRIOR_HELP;
    let before = bytes(text_field(help, "insert_before_hex"));
    let inserted = bytes(text_field(help, "inserted_line_hex"));
    let appended = bytes(text_field(help, "appended_line_hex"));
    let offset = old.windows(before.len()).position(|s| s == before).unwrap();
    let rebuilt = [
        &old[..offset],
        inserted.as_slice(),
        &old[offset..],
        appended.as_slice(),
    ]
    .concat();
    assert_eq!(rebuilt, native::HELP);
    assert_eq!(number(field(help, "current_bytes")), 1304);
    assert_eq!(
        text_field(help, "current_sha256"),
        hex(&crate::hash::sha256(native::HELP))
    );
    assert_eq!(number(field(help, "legacy_chain_rows")), 8);
    for (name, corpus, id, argv) in [
        (
            "initialize_help_successor",
            "tests/fixtures/runtime-cli-initialize-argv-v1.tsv",
            "initialize-help",
            "72756e74696d651f696e697469616c697a651f2d2d68656c70",
        ),
        (
            "recover_help_successor",
            "tests/fixtures/runtime-recover-argv-v1.json",
            "recover-help",
            "72756e74696d651f7265636f7665721f2d2d68656c70",
        ),
    ] {
        let edge = field(help, name);
        assert_eq!(text_field(edge, "corpus"), corpus);
        assert_eq!(text_field(edge, "case_id"), id);
        assert_eq!(text_field(edge, "argv_hex"), argv);
        assert_eq!(
            text_field(edge, "prior_current_stdout_sha256"),
            hex(&crate::hash::sha256(old))
        );
        assert_eq!(
            text_field(edge, "current_stdout_file"),
            "tests/fixtures/runtime-owner-inspect-help-v1.txt"
        );
        assert_eq!(text_field(edge, "stderr_hex"), "");
        assert_eq!(number(field(edge, "exit_code")), 0);
    }
    let edge = field(help, "diagnostic_successor");
    let record = text_field(edge, "record");
    let id = text_field(edge, "record_id");
    assert_eq!(
        text_field(edge, "prior_record"),
        "tests/fixtures/runtime-recover-contract-v1.json#/help/diagnostic_successor"
    );
    assert_eq!(
        text_field(edge, "prior_current_stdout_sha256"),
        hex(&crate::hash::sha256(old))
    );
    assert_eq!(
        text_field(edge, "current_stdout_file"),
        "tests/fixtures/runtime-owner-inspect-help-v1.txt"
    );
    assert_eq!(text_field(edge, "stderr_hex"), "");
    assert_eq!(number(field(edge, "exit_code")), 0);
    let original = json::parse(
        include_bytes!("../../tests/fixtures/runtime-cli-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let captured = &array(field(&original, "diagnostics"))[3];
    assert_eq!(text_field(captured, "id"), id);
    let previous = json::parse(
        include_bytes!("../../tests/fixtures/runtime-owner-passphrase-contract-v1.json"),
        Limits::WIRE,
    )
    .unwrap();
    let prior_diagnostic = field(field(&previous, "help"), "diagnostic_successor");
    assert_eq!(
        text_field(captured, "stdout").as_bytes(),
        bytes(text_field(prior_diagnostic, "captured_stdout_hex"))
    );
    assert_eq!(text_field(captured, "stderr"), "");
    assert_eq!(number(field(captured, "exit_code")), 0);
    assert_eq!(native::diagnostic_help(record, id, old), native::HELP);
}
