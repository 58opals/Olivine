//! Independent exact request bytes over every closed method and both profiles.
//! Static expected wire/payload/digest values precede this encoder's source.
use super::*;
use crate::local_protocol::conformance::{array, bytes, field, number, text_field};

#[test]
fn all_method_request_bytes_and_original_normalized_bindings() {
    let fixture = json::parse(
        include_bytes!("../../../tests/fixtures/runtime-requests-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let rows = array(field(&fixture, "rows"));
    assert_eq!(rows.len(), 52);
    let mut effects = 0;
    for row in rows {
        let profile = match number(row, "network") {
            1 => Profile::Mainnet,
            2 => Profile::Chipnet,
            _ => panic!("profile"),
        };
        let expected = text_field(row, "json");
        let request = decode_request(expected.as_bytes(), profile).unwrap();
        assert_eq!(request.id.as_str(), "cli");
        assert_eq!(request.command.method(), text_field(row, "method"));
        let encoded = encode_request(&request, profile).unwrap();
        assert_eq!(
            encoded.as_bytes(),
            expected.as_bytes(),
            "{}",
            text_field(row, "id")
        );
        let mut frame = (encoded.as_bytes().len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(encoded.as_bytes());
        assert_eq!(frame, bytes(text_field(row, "frame_hex")));
        assert_eq!(
            crate::hash::sha256(&frame).as_slice(),
            bytes(text_field(row, "frame_sha256"))
        );
        let Value::Object(fields) = row else {
            unreachable!()
        };
        if fields.iter().any(|(key, _)| key == "effect_tag") {
            effects += 1;
            let normalized = request
                .command
                .normalized()
                .unwrap()
                .expect("effect vector");
            assert_eq!(normalized.effect_tag(), number(row, "effect_tag") as u16);
            assert_eq!(
                normalized.payload(),
                bytes(text_field(row, "canonical_payload_hex"))
            );
            let principal: [u8; 16] = bytes(text_field(row, "principal_id")).try_into().unwrap();
            assert_eq!(
                normalized.binding_digest(&principal).unwrap().as_slice(),
                bytes(text_field(row, "binding_digest"))
            );
        } else {
            assert!(request.command.normalized().unwrap().is_none());
        }
    }
    assert_eq!(effects, 26);
}

fn export_fixture(data: &[u8], hash: &str) -> Value {
    assert_eq!(crate::hash::sha256(data).as_slice(), bytes(hash));
    json::parse(data, Limits::SNAPSHOT).unwrap()
}

#[test]
fn export_requests_preserve_exact_wire_raw_material_and_no_normalized_effect() {
    let data = export_fixture(
        include_bytes!("../../../tests/fixtures/runtime-owner-export-requests-v1.json"),
        "1a2b8f45192c4c5032bcb6358238fa2bc45c4999c95018bbec737ea3019f15f1",
    );
    let cases = array(field(&data, "cases"));
    assert_eq!(cases.len(), 60);
    let mut accepted = 0;
    for row in cases {
        let id = text_field(row, "id");
        let raw = bytes(text_field(row, "payload_hex"));
        let profile = match text_field(row, "profile") {
            "mainnet" => Profile::Mainnet,
            "chipnet" => Profile::Chipnet,
            _ => panic!("profile"),
        };
        let parsed = decode_request(&raw, profile);
        if text_field(row, "expected") != "ok" {
            assert!(parsed.is_err(), "{id}");
            continue;
        }
        accepted += 1;
        let request = parsed.unwrap();
        assert_eq!(request.command.method(), "export_recovery", "{id}");
        assert!(request.command.normalized().unwrap().is_none(), "{id}");
        let Command::ExportRecovery { filename, material } = &request.command else {
            panic!("{id}: typed export")
        };
        let expected = field(row, "decoded");
        assert_eq!(filename, text_field(expected, "filename"), "{id}");
        assert_eq!(
            material.as_bytes(),
            bytes(text_field(expected, "material_hex")),
            "{id}"
        );
        assert_eq!(
            encode_request(&request, profile).unwrap().as_bytes(),
            bytes(text_field(row, "canonical_encoded_payload_hex")),
            "{id}"
        );
        let mut framed = (raw.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&raw);
        assert_eq!(framed, bytes(text_field(row, "frame_hex")), "{id}");
        assert_eq!(
            crate::hash::sha256(&framed).as_slice(),
            bytes(text_field(row, "frame_sha256")),
            "{id}"
        );
    }
    assert_eq!(accepted, 8);
}

#[test]
fn export_filename_only_params_are_closed_and_share_the_sdk_basename_grammar() {
    let data = export_fixture(
        include_bytes!("../../../tests/fixtures/runtime-owner-export-filename-params-v1.json"),
        "0f0c0ac44d397c459786ae5b1aa60b3117a307a4a0c952b0b9a4411cdc7b1f71",
    );
    let cases = array(field(&data, "cases"));
    assert_eq!(cases.len(), 38);
    for row in cases {
        let result = export_filename_from_params(&bytes(text_field(row, "params_hex")));
        match field(row, "filename") {
            Value::String(filename) => assert_eq!(
                result.as_ref().unwrap(),
                filename,
                "{}",
                text_field(row, "id")
            ),
            Value::Null => assert_eq!(
                result,
                Err(CodecError::InvalidArguments),
                "{}",
                text_field(row, "id")
            ),
            _ => panic!("filename reference"),
        }
    }
}

#[path = "../../../tests/runtime_cli/export_cases.rs"]
mod export_cases;

#[test]
fn native_export_argv_transcription_is_exact_to_every_frozen_row() {
    let data = export_fixture(
        include_bytes!("../../../tests/fixtures/runtime-owner-export-argv-v1.json"),
        "65b0eccd8fbca0b25e82bb3bc004a3851e25e5085f5fc532e994e976dac76090",
    );
    let rows = array(field(&data, "cases"));
    let native = export_cases::cases();
    assert_eq!((rows.len(), native.len()), (52, 52));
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
        match case.expected {
            Some(expected) => {
                assert_eq!(text_field(row, "parse_expected"), "owner_export");
                let typed = field(row, "typed");
                assert_eq!(text_field(typed, "action"), "Owner");
                assert_eq!(text_field(typed, "body"), "Export");
                assert_eq!(text_field(typed, "profile"), expected.profile);
                assert_eq!(text_field(typed, "filename"), expected.filename);
                assert_eq!(text_field(typed, "wallet_id_hex"), export_cases::WALLET);
                assert_eq!(
                    text_field(typed, "recovery_generation_hex"),
                    export_cases::GENERATION
                );
                assert_eq!(
                    bytes(text_field(typed, "state_dir_argument_hex")),
                    expected.directory
                );
            }
            None => assert_eq!(text_field(row, "parse_expected"), "usage"),
        }
    }
}

#[test]
fn export_help_successors_bind_only_the_eight_legacy_one_initialize_and_one_diagnostic_records() {
    let contract = export_fixture(
        include_bytes!("../../../tests/fixtures/runtime-owner-export-contract-v1.json"),
        "fab44ceda051d4888b2d785da4f481d169e8a893fb41ca7d5f5fcd037bffd4a3",
    );
    let current = include_bytes!("../../../tests/fixtures/runtime-owner-export-help-v1.txt");
    assert_eq!(current.len(), 844);
    let qualifications = include_str!(
        "../../../tests/fixtures/runtime-owner-export-help-current-qualifications-v1.tsv"
    );
    assert_eq!(
        crate::hash::sha256(qualifications.as_bytes()).as_slice(),
        bytes("992f44b7b6395abbf3ca34a5da077d292d5d8dd00454fd35314bad63fa54d73b")
    );
    let rows = qualifications
        .lines()
        .skip(1)
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 8);
    let prior = include_bytes!("../../../tests/fixtures/runtime-cli-initialize-help-v1.txt");
    for row in rows {
        let historical = [row[1], "help", row[2], row[3], row[6], row[7]];
        assert_eq!(
            export_cases::legacy_help(
                row[0],
                &historical,
                prior,
                qualifications,
                current,
                "tests/fixtures/runtime-cli-initialize-help-current-qualifications-v1.tsv"
            ),
            current
        );
    }
    let help = field(&contract, "help");
    let initialized = field(help, "initialize_help_successor");
    assert_eq!(
        text_field(initialized, "corpus"),
        "tests/fixtures/runtime-cli-initialize-argv-v1.tsv"
    );
    let historical = [
        text_field(initialized, "case_id"),
        "help",
        text_field(initialized, "condition"),
        text_field(initialized, "argv_hex"),
        text_field(initialized, "captured_stdout_hex"),
        "",
        "0",
    ];
    assert_eq!(
        export_cases::initialize_help(&historical, prior, current),
        current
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
    let old = json::parse(
        include_bytes!("../../../tests/fixtures/runtime-cli-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let diagnostics = array(field(&old, "diagnostics"));
    assert_eq!(diagnostics.len(), 5);
    let captured = &diagnostics[3];
    assert_eq!(text_field(captured, "id"), "help");
    assert_eq!(
        text_field(captured, "stdout").as_bytes(),
        bytes(text_field(diagnostic, "captured_stdout_hex"))
    );
    assert_eq!(
        text_field(captured, "stderr"),
        text_field(diagnostic, "stderr_hex")
    );
    assert_eq!(number(captured, "exit_code"), 0);
    assert_eq!(
        bytes(text_field(diagnostic, "prior_effective_stdout_hex")),
        prior
    );
    assert_eq!(bytes(text_field(diagnostic, "current_stdout_hex")), current);
    let untouched = array(field(diagnostic, "unchanged_other_records"));
    assert_eq!(untouched.len(), 4);
    for row in untouched {
        let actual = &diagnostics[number(row, "array_index") as usize];
        assert_eq!(text_field(actual, "id"), text_field(row, "id"));
        assert_eq!(
            text_field(actual, "stdout").as_bytes(),
            bytes(text_field(row, "stdout_hex"))
        );
        assert_eq!(
            text_field(actual, "stderr").as_bytes(),
            bytes(text_field(row, "stderr_hex"))
        );
        assert_eq!(field(actual, "exit_code"), field(row, "exit_code"));
    }
}
