//! Opaque-key adapter coverage uses permanently exposed static operands only.
//! The protocol owner covers all verdicts; this boundary preserves the separate
//! explicit inspection path and ordinary locked/pinned owner entry points.
use super::*;
use crate::{
    json::{self, Limits, Value},
    local_protocol::{
        AuthMessage, AuthRole,
        conformance::{array, field, text_field},
        decode_auth,
    },
};

fn data(bytes: &[u8]) -> Value {
    json::parse(bytes, Limits::SNAPSHOT).unwrap()
}
fn number(row: &Value, key: &str) -> u64 {
    let Value::Number(value) = field(row, key) else {
        panic!("reference number")
    };
    value.parse().unwrap()
}
fn fixed<const N: usize>(row: &Value, key: &str) -> [u8; N] {
    wallet_state::unhex(text_field(row, key)).unwrap()
}
fn profile(row: &Value) -> Profile {
    match number(row, "network") {
        1 => Profile::Mainnet,
        2 => Profile::Chipnet,
        _ => panic!("reference profile"),
    }
}

#[test]
fn opaque_owner_key_keeps_inspection_and_ordinary_pinned_answers_separate() {
    let original = data(include_bytes!(
        "../../tests/fixtures/local-substrate-client-mac-v1.json"
    ));
    let inspection = data(include_bytes!(
        "../../tests/fixtures/runtime-owner-inspect-auth-v1.json"
    ));
    let operands = array(field(&original, "vectors"));
    let cases = array(field(&inspection, "cases"));
    for id in [
        "1-owner-unlocked-valid-mac-wrong-wallet_id",
        "2-owner-unlocked-valid-mac-wrong-wallet_id",
        "1-owner-locked-known-answer",
        "2-owner-locked-known-answer",
        "1-owner-unlocked-wrong-key",
        "2-owner-locked-wrong-original-principal",
    ] {
        let case = cases
            .iter()
            .find(|case| text_field(case, "id") == id)
            .unwrap();
        let row = &operands[number(case, "source_index") as usize];
        assert_eq!(text_field(row, "id"), id);
        // A private test constructs only the literal exposed key. Production
        // still obtains this opaque type exclusively from its checked reader.
        let key = OwnerBootstrapKey(Secret::from_bytes(fixed(row, "key_hex")));
        let input = field(row, "hello");
        let hello = Hello {
            principal_id: fixed(input, "principal_id"),
            credential_generation: text_field(input, "credential_generation").parse().unwrap(),
            client_nonce: fixed(input, "client_nonce"),
        };
        let challenge_bytes = json::encode(field(row, "challenge"), Limits::WIRE).unwrap();
        let AuthMessage::Challenge(challenge) =
            decode_auth(&challenge_bytes, AuthRole::Owner).unwrap()
        else {
            panic!("reference owner challenge")
        };
        let pins = field(row, "expected_server");
        let profile = profile(pins);
        let result = key.answer_owner_inspection(profile, &hello, &challenge);
        if text_field(case, "expected") == "ok" {
            let (context, proof) = result.unwrap();
            let authenticated = field(case, "authenticated_context");
            assert_eq!(context.profile, self::profile(authenticated), "{id}");
            assert_eq!(context.wallet_id, fixed(authenticated, "wallet_id"), "{id}");
            assert_eq!(
                context.recovery_generation,
                fixed(authenticated, "recovery_generation"),
                "{id}"
            );
            assert_eq!(proof, fixed(case, "client_proof_hex"), "{id}");
        } else {
            assert!(matches!(result, Err(ClientError)), "{id}");
        }
        let ordinary = match text_field(pins, "kind") {
            "locked_owner" => key.answer_locked_owner(profile, &hello, &challenge),
            "unlocked_owner" => key.answer_unlocked_owner(
                profile,
                fixed(pins, "wallet_id"),
                fixed(pins, "recovery_generation"),
                &hello,
                &challenge,
            ),
            _ => panic!("reference owner pins"),
        };
        assert_eq!(
            ordinary.is_ok(),
            text_field(row, "expected") == "ok",
            "{id}"
        );
    }
}
