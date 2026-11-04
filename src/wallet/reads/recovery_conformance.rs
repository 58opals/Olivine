//! Independent recovery projection bytes and deliberately isolated field changes.
use super::*;
use crate::local_protocol::conformance::{field, text_field};

fn fixture(name: &str) -> Value {
    let data: &[u8] = match name {
        "cases" => include_bytes!("../../../tests/fixtures/enable-wallet-v1/cases.json"),
        "blobs" => include_bytes!("../../../tests/fixtures/enable-wallet-v1/blobs.json"),
        "controls" => include_bytes!("../../../tests/fixtures/enable-wallet-v1/controls.json"),
        _ => panic!("unknown independent fixture"),
    };
    json::parse(data, Limits::SNAPSHOT).unwrap()
}

fn bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn blob(blobs: &Value, name: &str) -> Vec<u8> {
    let path = text_field(field(blobs, name), "path");
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/enable-wallet-v1")
            .join(path),
    )
    .unwrap()
}

fn source(blobs: &Value, case: &Value, profile: Profile) -> State {
    let source = field(case, "source");
    let envelope = blob(blobs, text_field(source, "envelope_blob"));
    let header = Header::parse(&envelope, profile, Kind::Snapshot).unwrap();
    let body = blob(blobs, text_field(source, "body_blob"));
    State::decode(&body, &header).unwrap()
}

#[test]
fn distinct_recovery_projections_use_the_exact_independent_data_preimage_and_digest() {
    let cases = fixture("cases");
    let blobs = fixture("blobs");
    let Value::Object(cases) = field(&cases, "cases") else {
        panic!("cases")
    };
    let mut seen = std::collections::BTreeSet::new();
    for (name, case) in cases {
        let expected = field(case, "projection");
        if !seen.insert(text_field(expected, "data_hex")) {
            continue;
        }
        let profile = if name.starts_with("mainnet/") {
            Profile::Mainnet
        } else {
            Profile::Chipnet
        };
        let state = source(&blobs, case, profile);
        let projection = RecoveryProjection::from_state(&state);
        assert_eq!(
            json::encode(&recovery_json(&state), Limits::WIRE).unwrap(),
            bytes(text_field(expected, "data_hex")),
            "{name} DATA"
        );
        assert_eq!(
            projection.preimage().unwrap(),
            bytes(text_field(expected, "preimage_hex")),
            "{name} domain/length/DATA"
        );
        assert_eq!(
            recovery_commitment(&state).unwrap().as_slice(),
            bytes(text_field(expected, "digest_hex")),
            "{name} digest"
        );
    }
    assert_eq!(seen.len(), 8);
}

#[test]
fn excluded_snapshot_metadata_is_not_a_recovery_projection_commitment() {
    let cases = fixture("cases");
    let blobs = fixture("blobs");
    let controls = fixture("controls");
    for (name, profile) in [("mainnet", Profile::Mainnet), ("chipnet", Profile::Chipnet)] {
        let cases = field(&cases, "cases");
        let original = source(
            &blobs,
            field(cases, &format!("{name}/empty_clear")),
            profile,
        );
        let Value::Array(excluded) =
            field(field(field(&controls, "controls"), name), "excluded_fields")
        else {
            panic!("excluded fields")
        };
        for row in excluded {
            // These are isolated projector operands, not newly admitted Snapshots.
            let mut state = original.clone();
            match text_field(row, "field") {
                "last_effect_utc" => state.last_effect = text_field(row, "value").parse().unwrap(),
                "account_restriction_revision" => {
                    state.restriction_revision = text_field(row, "value").parse().unwrap()
                }
                "policy_revision" => {
                    state.policy_revision = text_field(row, "value").parse().unwrap()
                }
                "default_policy" => state.default_policy = authority::Policy::ApprovalRequired,
                "header.sequence" => state.sequence = text_field(row, "value").parse().unwrap(),
                "another retained metadata binding" => {
                    let request =
                        field(field(cases, &format!("{name}/wrong_commitment")), "request");
                    state.authority.request_bindings.push(RequestBinding {
                        principal_id: [0; 16],
                        effect_tag: EffectTag::EnableWallet,
                        request_key: wallet_state::unhex(text_field(request, "request_key_hex"))
                            .unwrap(),
                        request_format: authority::REQUEST_FORMAT,
                        canonical_payload: bytes(text_field(request, "payload_hex")),
                        payload_digest: wallet_state::unhex(text_field(request, "digest_hex"))
                            .unwrap(),
                        result: BindingResult::Refused {
                            code: RefusalCode::StaleState,
                        },
                    });
                }
                field => panic!("unhandled excluded field {field}"),
            }
            assert_eq!(
                recovery_commitment(&state).unwrap().as_slice(),
                bytes(text_field(row, "digest_hex")),
                "{name}/{}",
                text_field(row, "field")
            );
        }
        assert_eq!(excluded.len(), 6);
    }
}
