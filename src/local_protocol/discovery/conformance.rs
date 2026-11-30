//! The frozen discovery reference is data, independent of codec and authority.

use super::{
    super::conformance::{array, field, number, text_field},
    *,
};
use crate::{hash::sha256, transaction::Outpoint, wallet::DiscoveryOutputObservation};

fn fixture() -> Value {
    json::parse(
        include_bytes!("../../../tests/fixtures/runtime-recovery-discovery-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap()
}

fn request_from(row: &Value, profile: Profile) -> (CorrelationId, RecoveryDiscoveryRequest) {
    let payload = text_field(row, "payload_utf8").as_bytes();
    let RuntimeRequest::Discovery { id, request } =
        decode_runtime_request(payload, profile).unwrap()
    else {
        panic!("discovery request");
    };
    assert!(matches!(
        decode_request(payload, profile),
        Err(RequestError::Reply { id: actual, code: RefusalCode::InvalidArguments }) if actual == id
    ));
    assert_frame(
        row,
        &encode_recovery_discovery_request(&id, &request).unwrap(),
    );
    (id, request)
}

fn assert_frame(expected: &Value, actual: &Frame) {
    assert_eq!(
        actual.as_bytes(),
        text_field(expected, "payload_utf8").as_bytes()
    );
    assert_frame_pin(expected, actual);
}

fn assert_frame_pin(expected: &Value, actual: &Frame) {
    let prefix = u32::try_from(actual.as_bytes().len())
        .unwrap()
        .to_be_bytes();
    assert_eq!(
        wallet_state::hex(&prefix),
        text_field(expected, "length_prefix_hex")
    );
    let mut frame = prefix.to_vec();
    frame.extend_from_slice(actual.as_bytes());
    assert_eq!(
        wallet_state::hex(&sha256(&frame)),
        text_field(expected, "frame_sha256")
    );
}

fn expected_output(row: &Value) -> DiscoveryOutputObservation {
    let outpoint = field(row, "outpoint");
    DiscoveryOutputObservation {
        outpoint: Outpoint {
            txid: wallet_state::unhex(text_field(outpoint, "txid")).unwrap(),
            index: text_field(outpoint, "index").parse().unwrap(),
        },
        child_index: text_field(row, "child_index").parse().unwrap(),
        amount_sat: text_field(row, "amount_sat").parse().unwrap(),
        asset_kind: match text_field(row, "asset_kind") {
            "plain-bch" => AssetKind::PlainBch,
            "token-bearing" => AssetKind::TokenBearing,
            _ => panic!("asset kind"),
        },
        coinbase: matches!(field(row, "coinbase"), Value::Bool(true)),
    }
}

fn observation(
    profile: Profile,
    request: &RecoveryDiscoveryRequest,
    outputs: Vec<DiscoveryOutputObservation>,
) -> DiscoveryBlockObservation {
    DiscoveryBlockObservation {
        profile,
        point: request.point,
        branch: request.branch,
        children: request.children.clone(),
        outputs,
    }
}

#[test]
fn frozen_application_bytes_and_cli_projection_match_all_discovery_outcomes() {
    let data = fixture();
    let mut selection = None;
    for row in array(field(&data, "successes")) {
        let profile = match text_field(row, "profile") {
            "mainnet" => Profile::Mainnet,
            "chipnet" => Profile::Chipnet,
            _ => panic!("profile"),
        };
        let (id, request) = request_from(field(row, "request"), profile);
        let response = field(row, "response");
        let raw = text_field(response, "payload_utf8").as_bytes();
        let expected = json::parse(raw, Limits::WIRE).unwrap();
        let body = field(field(&expected, "result"), "recovery_discovery");
        let outputs = array(field(body, "outputs"))
            .iter()
            .map(expected_output)
            .collect();
        let actual =
            encode_recovery_discovery_reply(&id, observation(profile, &request, outputs)).unwrap();
        assert_frame(response, &actual);
        let reply = decode_reply(actual.as_bytes()).unwrap();
        assert_eq!(reply.id(), &id);
        reply
            .validate_recovery_discovery(profile, &request)
            .unwrap();
        assert_cli(field(row, "cli"), reply);
        selection = Some(request);
    }
    let selection = selection.unwrap();
    let id = CorrelationId::new("cli").unwrap();
    for code in [
        RefusalCode::InvalidArguments,
        RefusalCode::Unavailable,
        RefusalCode::Busy,
        RefusalCode::UnsupportedData,
    ] {
        let expected = field(field(&data, "refusals"), code.as_str());
        let actual = encode_error_reply(
            &id,
            SafeError {
                code,
                operation_id: None,
            },
        )
        .unwrap();
        assert_frame(field(expected, "response"), &actual);
        let reply = decode_reply(actual.as_bytes()).unwrap();
        reply
            .validate_recovery_discovery(Profile::Chipnet, &selection)
            .unwrap();
        assert_cli(field(expected, "cli"), reply);
    }
}

fn assert_cli(expected: &Value, reply: Reply) {
    let mut output = reply.into_public_json().unwrap();
    output.push(b'\n');
    assert_eq!(output, text_field(expected, "stdout_utf8").as_bytes());
}

#[test]
fn discovery_capacity_frame_matches_frozen_escaped_correlation_and_row_budget() {
    let data = fixture();
    let limits = field(&data, "limits");
    let encoding = field(limits, "encoding");
    let (_, request) = request_from(field(encoding, "request"), Profile::Chipnet);
    let sample = json::parse(
        text_field(encoding, "widest_row_utf8").as_bytes(),
        Limits::WIRE,
    )
    .unwrap();
    let row = expected_output(&sample);
    let id = CorrelationId::new("\0".repeat(64)).unwrap();
    let mut outputs = (0..MAX_RECOVERY_DISCOVERY_ROWS)
        .map(|index| {
            let mut row = row;
            row.outpoint.txid[24..].copy_from_slice(&(index as u64).to_be_bytes());
            row
        })
        .collect::<Vec<_>>();
    let actual = encode_recovery_discovery_reply(
        &id,
        observation(Profile::Chipnet, &request, outputs.clone()),
    )
    .unwrap();
    let expected = field(encoding, "maximum");
    assert_frame_pin(expected, &actual);
    assert_eq!(
        actual.as_bytes().len() as u64,
        number(field(expected, "payload"), "bytes")
    );
    assert_eq!(
        wallet_state::hex(&sha256(actual.as_bytes())),
        text_field(field(expected, "payload"), "sha256")
    );
    decode_reply(actual.as_bytes())
        .unwrap()
        .validate_recovery_discovery(Profile::Chipnet, &request)
        .unwrap();
    outputs.push(row);
    assert!(matches!(
        encode_recovery_discovery_reply(&id, observation(Profile::Chipnet, &request, outputs)),
        Err(CodecError::UnsupportedData)
    ));
}

fn fields_mut(value: &mut Value) -> &mut Vec<(String, Value)> {
    let Value::Object(fields) = value else {
        panic!("object")
    };
    fields
}

fn field_mut<'a>(value: &'a mut Value, key: &str) -> &'a mut Value {
    &mut fields_mut(value)
        .iter_mut()
        .find(|(name, _)| name == key)
        .unwrap()
        .1
}

fn patch_object(value: &mut Value, patch: &Value) {
    let Value::Object(patch) = patch else {
        panic!("patch object")
    };
    let fields = fields_mut(value);
    for (name, value) in patch {
        if let Some((_, current)) = fields.iter_mut().find(|(key, _)| key == name) {
            *current = value.clone();
        } else {
            fields.push((name.clone(), value.clone()));
        }
    }
}

#[test]
fn frozen_selector_and_reply_mutations_enforce_closed_owner_discovery_domains() {
    let data = fixture();
    let cases = array(field(&data, "successes"));
    let positive = cases
        .iter()
        .find(|row| text_field(row, "id") == "chipnet-B-receive-zero")
        .unwrap();
    let profile = Profile::Chipnet;
    let wire_request = field(positive, "request");
    let (id, request) = request_from(wire_request, profile);
    let original = json::parse(
        text_field(wire_request, "payload_utf8").as_bytes(),
        Limits::WIRE,
    )
    .unwrap();
    let syntax = field(&data, "syntax_cases");
    for (key, valid) in [
        ("valid_substitutions", true),
        ("invalid_substitutions", false),
    ] {
        for patch in array(field(syntax, key)) {
            let mut value = original.clone();
            let params = field_mut(&mut value, "params");
            patch_object(params, patch);
            let params = json::encode(params, Limits::WIRE).unwrap();
            assert_eq!(recovery_discovery_from_params(&params).is_ok(), valid);
            let bytes = json::encode(&value, Limits::WIRE).unwrap();
            let decoded = decode_runtime_request(&bytes, profile);
            if valid {
                assert!(matches!(decoded, Ok(RuntimeRequest::Discovery { .. })));
            } else {
                assert!(matches!(
                    decoded,
                    Ok(RuntimeRequest::InvalidDiscovery { id: actual }) if actual == id
                ));
            }
        }
    }
    let mut missing = original.clone();
    let missing_field = text_field(syntax, "invalid_missing_parameter");
    fields_mut(field_mut(&mut missing, "params")).retain(|(name, _)| name != missing_field);
    let missing = json::encode(&missing, Limits::WIRE).unwrap();
    assert!(matches!(
        decode_runtime_request(&missing, profile),
        Ok(RuntimeRequest::InvalidDiscovery { id: actual }) if actual == id
    ));
    let duplicate_field = text_field(syntax, "invalid_duplicate_parameter");
    let duplicate = text_field(wire_request, "payload_utf8").replace(
        &format!("\"{duplicate_field}\":\"1\""),
        &format!("\"{duplicate_field}\":\"1\",\"{duplicate_field}\":\"1\""),
    );
    assert!(matches!(
        decode_runtime_request(duplicate.as_bytes(), profile),
        Err(RequestError::Close)
    ));

    let raw = text_field(field(positive, "response"), "payload_utf8").as_bytes();
    let original = json::parse(raw, Limits::WIRE).unwrap();
    let invalid = field(&data, "invalid_success_cases");
    for (key, first_row) in [
        ("observation_substitutions", false),
        ("first_row_substitutions", true),
    ] {
        for patch in array(field(invalid, key)) {
            let mut value = original.clone();
            let body = field_mut(field_mut(&mut value, "result"), "recovery_discovery");
            if first_row {
                let Value::Array(rows) = field_mut(body, "outputs") else {
                    panic!("outputs")
                };
                patch_object(&mut rows[0], patch);
            } else {
                patch_object(body, patch);
            }
            let bytes = json::encode(&value, Limits::WIRE).unwrap();
            let reply = decode_reply(&bytes).unwrap();
            assert!(
                reply
                    .validate_recovery_discovery(profile, &request)
                    .is_err()
            );
        }
    }
    let zero = expected_output(field(field(&data, "limits"), "zero_token_amount_row"));
    let actual =
        encode_recovery_discovery_reply(&id, observation(profile, &request, vec![zero])).unwrap();
    decode_reply(actual.as_bytes())
        .unwrap()
        .validate_recovery_discovery(profile, &request)
        .unwrap();
}

fn coverage_request() -> RecoveryCoverageRequest {
    RecoveryCoverageRequest {
        selection: RecoveryDiscoveryRequest {
            wallet_id: [1; 16],
            point: ChainPoint {
                height: 325_628,
                hash: [2; 32],
            },
            branch: DerivationChain::Change,
            children: 3..5,
        },
        spend_candidates: vec![Outpoint {
            txid: [3; 32],
            index: 1,
        }],
    }
}

#[test]
fn coverage_request_has_a_closed_bounded_candidate_array_on_the_runtime_path() {
    let id = CorrelationId::new("coverage").unwrap();
    let profile = Profile::Chipnet;
    let mut request = coverage_request();
    let original = request.spend_candidates[0];
    for count in [0, MAX_RECOVERY_SPEND_CANDIDATES] {
        request.spend_candidates = (0..count)
            .map(|index| Outpoint {
                index: index as u32,
                ..original
            })
            .collect();
        let frame = encode_recovery_coverage_request(&id, &request).unwrap();
        let envelope = json::parse(frame.as_bytes(), Limits::WIRE).unwrap();
        let params = field(&envelope, "params");
        assert_eq!(text_field(&envelope, "method"), COVERAGE_METHOD);
        assert_eq!(array(field(params, "spend_candidates")).len(), count);
        let params = json::encode(params, Limits::WIRE).unwrap();
        assert_eq!(recovery_coverage_from_params(&params).unwrap(), request);
        assert!(recovery_discovery_from_params(&params).is_err());
        assert!(matches!(
            decode_runtime_request(frame.as_bytes(), profile),
            Ok(RuntimeRequest::Coverage { id: actual_id, request: actual })
                if actual_id == id && actual == request
        ));
        assert!(matches!(
            decode_request(frame.as_bytes(), profile),
            Err(RequestError::Reply { id: actual, code: RefusalCode::InvalidArguments })
                if actual == id
        ));
    }

    let frame = encode_recovery_coverage_request(&id, &request).unwrap();
    let valid = json::parse(frame.as_bytes(), Limits::WIRE).unwrap();
    request.spend_candidates.push(Outpoint {
        index: 64,
        ..original
    });
    assert!(encode_recovery_coverage_request(&id, &request).is_err());
    let malformed = [
        Value::Array(vec![outpoint_value(&original); 2]),
        outpoint_array(&request.spend_candidates),
        Value::Array(vec![object([
            ("txid", hex(&original.txid)),
            ("index", string("01")),
        ])]),
        Value::Null,
    ];
    for candidates in malformed {
        let mut envelope = valid.clone();
        *field_mut(field_mut(&mut envelope, "params"), "spend_candidates") = candidates;
        assert!(matches!(
            decode_runtime_request(&json::encode(&envelope, Limits::WIRE).unwrap(), profile),
            Ok(RuntimeRequest::InvalidDiscovery { id: actual }) if actual == id
        ));
    }
    let mut missing = valid;
    fields_mut(field_mut(&mut missing, "params")).retain(|(name, _)| name != "spend_candidates");
    assert!(matches!(
        decode_runtime_request(&json::encode(&missing, Limits::WIRE).unwrap(), profile),
        Ok(RuntimeRequest::InvalidDiscovery { id: actual }) if actual == id
    ));
}

#[test]
fn coverage_reply_checks_exact_outpoints_for_prior_and_same_block_spends() {
    let id = CorrelationId::new("coverage").unwrap();
    let profile = Profile::Chipnet;
    let request = coverage_request();
    let earlier = request.spend_candidates[0];
    let created = Outpoint {
        txid: [4; 32],
        index: 2,
    };
    let row = DiscoveryOutputObservation {
        outpoint: created,
        child_index: 3,
        amount_sat: 5_000,
        asset_kind: AssetKind::PlainBch,
        coinbase: false,
    };
    for spends in [vec![], vec![earlier], vec![created], vec![earlier, created]] {
        let frame = encode_recovery_coverage_reply(
            &id,
            observation(profile, &request.selection, vec![row]),
            spends.clone(),
        )
        .unwrap();
        let reply = decode_reply(frame.as_bytes()).unwrap();
        reply.validate_recovery_coverage(profile, &request).unwrap();
        assert!(
            reply
                .validate_recovery_coverage(Profile::Mainnet, &request)
                .is_err()
        );
        assert!(
            reply
                .validate_recovery_discovery(profile, &request.selection)
                .is_err()
        );
        let envelope = json::parse(frame.as_bytes(), Limits::WIRE).unwrap();
        let coverage = field(field(&envelope, "result"), "recovery_coverage");
        assert_eq!(text_field(coverage, "block_height"), "325628");
        assert_eq!(field(coverage, "spends"), &outpoint_array(&spends));
    }
    let wrong_index = Outpoint {
        index: 0,
        ..earlier
    };
    for (outputs, spends) in [
        (vec![row], vec![wrong_index]),
        (vec![row], vec![earlier, earlier]),
        (vec![], vec![created]),
        (vec![row, row], vec![]),
    ] {
        let frame = encode_recovery_coverage_reply(
            &id,
            observation(profile, &request.selection, outputs),
            spends,
        )
        .unwrap();
        assert!(
            decode_reply(frame.as_bytes())
                .unwrap()
                .validate_recovery_coverage(profile, &request)
                .is_err()
        );
    }
    assert!(matches!(
        encode_recovery_coverage_reply(
            &id,
            observation(profile, &request.selection, vec![]),
            vec![earlier; MAX_RECOVERY_DISCOVERY_ROWS + 1],
        ),
        Err(CodecError::UnsupportedData)
    ));
}
