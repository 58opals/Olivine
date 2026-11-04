//! Canonical recovery DATA decoding, independent from reply/frame representation.
use super::super::conformance as oracle;
use super::*;

fn controls() -> Value {
    json::parse(
        include_bytes!("../../../tests/fixtures/enable-wallet-v1/controls.json"),
        Limits::SNAPSHOT,
    )
    .unwrap()
}

fn reply(data: &[u8], id: &str) -> Vec<u8> {
    let mut bytes = format!("{{\"version\":1,\"id\":\"{id}\",\"result\":").into_bytes();
    bytes.extend(data);
    bytes.push(b'}');
    bytes
}

fn commitment(data: &[u8]) -> Result<[u8; 32]> {
    decode_reply(&reply(data, "recovery"))?.into_recovery_state_commitment()
}

#[test]
fn projected_fields_and_derived_blocker_have_the_independent_commitments() {
    let all = controls();
    let mut changed = 0;
    for name in ["mainnet", "chipnet"] {
        let control = oracle::field(oracle::field(&all, "controls"), name);
        let baseline = oracle::field(control, "baseline_projection");
        let expected = oracle::bytes(oracle::text_field(baseline, "digest_hex"));
        assert_eq!(
            commitment(&oracle::bytes(oracle::text_field(baseline, "data_hex")))
                .unwrap()
                .as_slice(),
            expected,
        );
        for row in oracle::array(oracle::field(control, "changed_projected_fields")) {
            let answer = oracle::field(row, "answer");
            let bytes = oracle::bytes(oracle::text_field(answer, "data_hex"));
            let result = commitment(&bytes);
            if oracle::text_field(row, "field") == "blocker" {
                // This frozen isolated algebra row changes only the derived
                // blocker. It is not a valid recovery-status DATA projection.
                assert_eq!(result, Err(CodecError::InvalidArguments));
            } else {
                assert_eq!(
                    result.unwrap().as_slice(),
                    oracle::bytes(oracle::text_field(answer, "digest_hex")),
                    "{name}/{}",
                    oracle::text_field(row, "field")
                );
            }
            changed += 1;
        }
    }
    assert_eq!(changed, 18);
}

#[test]
fn member_order_escapes_correlation_and_framing_are_not_alternate_preimages() {
    let all = controls();
    for name in ["mainnet", "chipnet"] {
        let control = oracle::field(oracle::field(&all, "controls"), name);
        let baseline = oracle::field(control, "baseline_projection");
        let expected = oracle::bytes(oracle::text_field(baseline, "digest_hex"));
        let reordered = oracle::field(control, "reordered_json");
        assert_eq!(
            commitment(&oracle::bytes(oracle::text_field(
                reordered,
                "raw_data_hex"
            )))
            .unwrap()
            .as_slice(),
            expected,
        );
        assert_ne!(
            expected,
            oracle::bytes(oracle::text_field(reordered, "raw_digest_hex"))
        );
        let canonical =
            String::from_utf8(oracle::bytes(oracle::text_field(baseline, "data_hex"))).unwrap();
        let escaped = canonical.replace("\"wallet_id\"", "\"\\u0077allet_id\"");
        assert_eq!(commitment(escaped.as_bytes()).unwrap().as_slice(), expected);
        for row in oracle::array(oracle::field(control, "envelope_and_correlation")) {
            let payload = oracle::bytes(oracle::text_field(row, "reply_hex"));
            let frame = oracle::bytes(oracle::text_field(row, "frame_hex"));
            let decoded = decode_reply(&payload).unwrap();
            assert_eq!(
                decoded.id().as_str(),
                oracle::text_field(row, "correlation")
            );
            assert_eq!(
                decoded.into_recovery_state_commitment().unwrap().as_slice(),
                expected
            );
            assert_eq!(&frame[4..], payload);
            assert_ne!(
                expected,
                oracle::bytes(oracle::text_field(row, "raw_reply_hash_hex"))
            );
            assert_ne!(
                expected,
                oracle::bytes(oracle::text_field(row, "raw_frame_hash_hex"))
            );
        }
    }
}

#[test]
fn malformed_recovery_data_and_error_replies_cannot_produce_a_commitment() {
    let all = controls();
    let mut negatives = 0;
    for name in ["mainnet", "chipnet"] {
        let control = oracle::field(oracle::field(&all, "controls"), name);
        for row in oracle::array(oracle::field(control, "invalid_representation_controls")) {
            assert_eq!(
                commitment(&oracle::bytes(oracle::text_field(row, "input_hex"))),
                Err(CodecError::InvalidArguments),
                "{name}/{}",
                oracle::text_field(row, "reason")
            );
            negatives += 1;
        }
        let baseline = oracle::field(control, "baseline_projection");
        let canonical =
            String::from_utf8(oracle::bytes(oracle::text_field(baseline, "data_hex"))).unwrap();
        for liabilities in [
            "null",
            "[\"00000000000000000000000000000000\"]",
            "[\"01000000000000000000000000000000\",\"01000000000000000000000000000000\"]",
        ] {
            let malformed = canonical.replace(
                "\"liability_operation_ids\":[]",
                &format!("\"liability_operation_ids\":{liabilities}"),
            );
            assert_eq!(
                commitment(malformed.as_bytes()),
                Err(CodecError::InvalidArguments)
            );
        }
    }
    assert_eq!(negatives, 14);
    let frame = encode_error_reply(
        &CorrelationId::new("recovery-error").unwrap(),
        SafeError {
            code: RefusalCode::WalletLocked,
            operation_id: None,
        },
    )
    .unwrap();
    assert_eq!(
        decode_reply(frame.as_bytes())
            .unwrap()
            .into_recovery_state_commitment(),
        Err(CodecError::InvalidArguments)
    );
}
