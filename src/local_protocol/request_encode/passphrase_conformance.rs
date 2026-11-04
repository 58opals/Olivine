//! Independently frozen request bytes and native CLI transcription.
use super::super::conformance::{array, bytes, field, text_field};
use super::*;
#[path = "../../../tests/runtime_cli/passphrase_cases.rs"]
mod cases;

fn fixture(data: &[u8], hash: &str) -> Value {
    assert_eq!(crate::hash::sha256(data).as_slice(), bytes(hash));
    json::parse(data, Limits::SNAPSHOT).unwrap()
}
#[test]
fn passphrase_requests_preserve_raw_bytes_and_have_no_retained_effect() {
    let data = fixture(
        include_bytes!("../../../tests/fixtures/runtime-owner-passphrase-requests-v1.json"),
        "d7485a4a2ad0f57214865cac27da6a926e39aea051661ca6365b8cb4eb306f72",
    );
    let rows = array(field(&data, "cases"));
    assert_eq!(rows.len(), 25);
    for row in rows {
        let raw = bytes(text_field(row, "payload_hex"));
        let profile = if text_field(row, "profile") == "mainnet" {
            Profile::Mainnet
        } else {
            Profile::Chipnet
        };
        let decoded = decode_request(&raw, profile);
        match text_field(row, "expected") {
            "ok" => {
                let request = decoded.unwrap();
                assert_eq!(request.command.method(), "rotate_passphrase");
                assert!(request.command.normalized().unwrap().is_none());
                let Command::RotatePassphrase { passphrase } = &request.command else {
                    panic!("rotation")
                };
                assert_eq!(
                    passphrase.as_bytes(),
                    bytes(text_field(field(row, "decoded"), "material_hex"))
                );
                assert_eq!(
                    encode_request(&request, profile).unwrap().as_bytes(),
                    bytes(text_field(row, "canonical_encoded_payload_hex"))
                );
            }
            "invalidArguments" => assert!(
                matches!(
                    decoded,
                    Err(RequestError::Reply {
                        code: RefusalCode::InvalidArguments,
                        ..
                    })
                ),
                "{}",
                text_field(row, "id")
            ),
            "close" => assert!(matches!(decoded, Err(RequestError::Close))),
            _ => panic!("closed fixture outcome"),
        }
        let mut framed = (raw.len() as u32).to_be_bytes().to_vec();
        framed.extend(raw);
        assert_eq!(framed, bytes(text_field(row, "frame_hex")));
    }
}
#[test]
fn native_passphrase_argv_matches_all_independent_frozen_rows() {
    let data = fixture(
        include_bytes!("../../../tests/fixtures/runtime-owner-passphrase-argv-v1.json"),
        "40de5e2819a15306ca59534884bde5e38eda651d683c0238859c0f6458444c89",
    );
    let rows = array(field(&data, "cases"));
    let native = cases::cases();
    assert_eq!((rows.len(), native.len()), (36, 36));
    for (row, case) in rows.iter().zip(native) {
        assert_eq!(text_field(row, "id"), case.id);
        let mut encoded = Vec::new();
        for (index, argument) in case.arguments.iter().enumerate() {
            if index != 0 {
                encoded.push(0x1f);
            }
            encoded.extend_from_slice(argument);
        }
        assert_eq!(bytes(text_field(row, "argv_hex")), encoded, "{}", case.id);
        if let Some(expected) = case.expected {
            assert_eq!(text_field(row, "parse_expected"), "owner_rotate_passphrase");
            let typed = field(row, "typed");
            assert_eq!(text_field(typed, "profile"), expected.profile);
            assert_eq!(text_field(typed, "wallet_id_hex"), cases::WALLET);
            assert_eq!(
                text_field(typed, "recovery_generation_hex"),
                cases::GENERATION
            );
            assert_eq!(
                bytes(text_field(typed, "state_dir_argument_hex")),
                expected.directory
            );
        } else {
            assert_eq!(text_field(row, "parse_expected"), "usage");
        }
    }
}

#[test]
fn recognized_request_catalog_matches_the_preserved_owner_agent_and_locked_sets() {
    use std::collections::BTreeSet;
    let contract = fixture(
        include_bytes!("../../../tests/fixtures/runtime-owner-passphrase-contract-v1.json"),
        "aceb718e1df749a35c5bf445218f0e584b899851db74580b8b19baff16fc0a05",
    );
    let roles = field(&contract, "roles");
    let mut expected = BTreeSet::new();
    for (key, count) in [
        ("ordinary_unlocked_owner", 24),
        ("conditional_credential_owner", 2),
        ("locked_owner", 3),
        ("agent_and_mcp", 12),
    ] {
        let methods = array(field(roles, key));
        assert_eq!(methods.len(), count);
        for method in methods {
            let Value::String(method) = method else {
                panic!("catalog method")
            };
            expected.insert(method.clone());
        }
    }
    let prior = fixture(
        include_bytes!("../../../tests/fixtures/runtime-requests-v1.json"),
        "11e52d12f287d8976838b5914a25327f9a1065f43b23eff78bcbb1ebee0d76de",
    );
    let mut actual = BTreeSet::new();
    for row in array(field(&prior, "rows")) {
        let profile = if super::super::conformance::number(row, "network") == 1 {
            Profile::Mainnet
        } else {
            Profile::Chipnet
        };
        let request = decode_request(text_field(row, "json").as_bytes(), profile).unwrap();
        actual.insert(request.command.method().to_owned());
    }
    for (raw, hash) in [
        (
            include_bytes!("../../../tests/fixtures/runtime-owner-export-requests-v1.json")
                .as_slice(),
            "1a2b8f45192c4c5032bcb6358238fa2bc45c4999c95018bbec737ea3019f15f1",
        ),
        (
            include_bytes!("../../../tests/fixtures/runtime-owner-passphrase-requests-v1.json")
                .as_slice(),
            "d7485a4a2ad0f57214865cac27da6a926e39aea051661ca6365b8cb4eb306f72",
        ),
    ] {
        let data = fixture(raw, hash);
        let row = &array(field(&data, "cases"))[0];
        let request =
            decode_request(&bytes(text_field(row, "payload_hex")), Profile::Mainnet).unwrap();
        actual.insert(request.command.method().to_owned());
    }
    assert_eq!(actual.len(), 28);
    assert_eq!(actual, expected);
    for key in ["locked_owner", "agent_and_mcp", "owner_safety_priority"] {
        assert!(!array(field(roles, key)).contains(&Value::String("rotate_passphrase".into())));
    }
}

#[test]
fn passphrase_help_qualifies_only_exact_eight_chains_initializer_and_diagnostic() {
    let contract = fixture(
        include_bytes!("../../../tests/fixtures/runtime-owner-passphrase-contract-v1.json"),
        "aceb718e1df749a35c5bf445218f0e584b899851db74580b8b19baff16fc0a05",
    );
    let help = field(&contract, "help");
    let current = include_bytes!("../../../tests/fixtures/runtime-owner-passphrase-help-v1.txt");
    let prior = include_bytes!("../../../tests/fixtures/runtime-owner-export-help-v1.txt");
    let qualifications = include_str!(
        "../../../tests/fixtures/runtime-owner-passphrase-help-current-qualifications-v1.tsv"
    );
    let old = include_str!(
        "../../../tests/fixtures/runtime-owner-export-help-current-qualifications-v1.tsv"
    );
    let rows = qualifications
        .lines()
        .skip(1)
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 8);
    for (row, historical) in rows.iter().zip(
        old.lines()
            .skip(1)
            .map(|line| line.split('\t').collect::<Vec<_>>()),
    ) {
        assert_eq!(row.len(), 9);
        for i in [0, 1, 2, 3, 6, 7] {
            assert_eq!(row[i], historical[i]);
        }
        assert_eq!(bytes(row[4]), prior);
        assert_eq!(bytes(row[5]), current);
        assert_eq!(
            row[8],
            format!(
                "tests/fixtures/runtime-owner-export-help-current-qualifications-v1.tsv#{}",
                row[1]
            )
        );
    }
    let initialized = field(help, "initialize_help_successor");
    assert_eq!(text_field(initialized, "case_id"), "initialize-help");
    assert_eq!(
        bytes(text_field(initialized, "captured_stdout_hex")),
        include_bytes!("../../../tests/fixtures/runtime-cli-initialize-help-v1.txt")
    );
    assert_eq!(
        bytes(text_field(initialized, "prior_effective_stdout_hex")),
        prior
    );
    assert_eq!(
        bytes(text_field(initialized, "current_stdout_hex")),
        current
    );
    let diagnostic = field(help, "diagnostic_successor");
    assert_eq!(
        text_field(diagnostic, "record"),
        "tests/fixtures/runtime-cli-v1.json#/diagnostics/3"
    );
    assert_eq!(text_field(diagnostic, "record_id"), "help");
    let old_cli = json::parse(
        include_bytes!("../../../tests/fixtures/runtime-cli-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    assert_eq!(
        bytes(text_field(diagnostic, "captured_stdout_hex")),
        text_field(&array(field(&old_cli, "diagnostics"))[3], "stdout").as_bytes()
    );
    assert_eq!(
        bytes(text_field(diagnostic, "prior_effective_stdout_hex")),
        prior
    );
    assert_eq!(bytes(text_field(diagnostic, "current_stdout_hex")), current);
}
