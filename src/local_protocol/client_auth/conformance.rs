//! Fixed independent client MAC answers; successful repeated calls deliberately
//! do not confer a session, nonce freshness, elapsed-time or one-use guarantee.
use super::*;
use crate::{
    json::{self, Limits, Value},
    local_protocol::conformance::{array, bytes, field, number, text_field},
};

fn data() -> Value {
    json::parse(
        include_bytes!("../../../tests/fixtures/local-substrate-client-mac-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap()
}
fn fixed<const N: usize>(row: &Value, key: &str) -> [u8; N] {
    bytes(text_field(row, key)).try_into().unwrap()
}
fn network(row: &Value) -> Profile {
    match number(row, "network") {
        1 => Profile::Mainnet,
        2 => Profile::Chipnet,
        _ => panic!("unknown reference profile"),
    }
}
fn hello(row: &Value) -> Hello {
    Hello {
        principal_id: fixed(row, "principal_id"),
        credential_generation: text_field(row, "credential_generation").parse().unwrap(),
        client_nonce: fixed(row, "client_nonce"),
    }
}
fn challenge(row: &Value) -> WireChallenge {
    WireChallenge {
        role: match text_field(row, "role") {
            "owner" => AuthRole::Owner,
            "integration" => AuthRole::Integration,
            _ => panic!("reference role"),
        },
        profile: network(row),
        wallet_id: fixed(row, "wallet_id"),
        recovery_generation: fixed(row, "recovery_generation"),
        credential_generation: text_field(row, "credential_generation").parse().unwrap(),
        runtime_epoch: fixed(row, "runtime_epoch"),
        client_nonce: fixed(row, "client_nonce"),
        server_nonce: fixed(row, "server_nonce"),
        server_proof: fixed(row, "server_proof"),
    }
}
fn expected(row: &Value) -> std::result::Result<ExpectedServer, crate::wallet::Error> {
    match text_field(row, "kind") {
        "locked_owner" => Ok(ExpectedServer::locked_owner(network(row))),
        "unlocked_owner" => ExpectedServer::unlocked_owner(
            network(row),
            fixed(row, "wallet_id"),
            fixed(row, "recovery_generation"),
        ),
        "integration" => ExpectedServer::integration(
            network(row),
            fixed(row, "wallet_id"),
            fixed(row, "recovery_generation"),
        ),
        _ => panic!("reference expected-server kind"),
    }
}

#[test]
fn independent_mac_context_pins_and_stateless_zero_and_repeat_answers() {
    let data = data();
    let rows = array(field(&data, "vectors"));
    assert_eq!(rows.len(), 110);
    for row in rows {
        let label = text_field(row, "id");
        let hello = hello(field(row, "hello"));
        let challenge = challenge(field(row, "challenge"));
        let expected = expected(field(row, "expected_server")).unwrap();
        let key = fixed::<32>(row, "key_hex");
        assert_eq!(bytes(text_field(row, "transcript_hex")).len(), 179);
        for _ in 0..number(row, "repeat_calls") {
            let result = answer_challenge(&key, &hello, &expected, &challenge);
            if text_field(row, "expected") == "ok" {
                assert_eq!(
                    result.unwrap().as_slice(),
                    bytes(text_field(row, "client_proof_hex")),
                    "{label}"
                );
            } else {
                assert!(
                    matches!(result, Err(crate::wallet::Error::AuthorityUnavailable)),
                    "{label}"
                );
            }
        }
    }
    let rows = array(field(&data, "invalid_pin_factories"));
    assert_eq!(rows.len(), 12);
    for row in rows {
        assert!(
            matches!(
                expected(field(row, "expected_server")),
                Err(crate::wallet::Error::AuthorityUnavailable)
            ),
            "{}",
            text_field(row, "id")
        );
    }
    // A raw stateless helper cannot know an environment credential's configured
    // principal/generation. The high-level client separately refuses these tuples.
    let rows = array(field(&data, "configured_client_vectors"));
    assert_eq!(rows.len(), 4);
    for row in rows {
        assert_eq!(text_field(row, "stateless_helper_expected"), "ok");
        assert_eq!(text_field(row, "configured_client_expected"), "refuse");
        let result = answer_challenge(
            &fixed(row, "key_hex"),
            &hello(field(row, "hello")),
            &expected(field(row, "expected_server")).unwrap(),
            &challenge(field(row, "challenge")),
        );
        assert_eq!(
            result.unwrap().as_slice(),
            bytes(text_field(row, "client_proof_hex")),
            "{}",
            text_field(row, "id")
        );
    }
}

fn inspection_data() -> Value {
    json::parse(
        include_bytes!("../../../tests/fixtures/runtime-owner-inspect-auth-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap()
}

#[test]
fn independent_owner_inspection_verdicts_preserve_stateless_and_pinned_distinctions() {
    let original = data();
    let operands = array(field(&original, "vectors"));
    let inspection = inspection_data();
    let cases = array(field(&inspection, "cases"));
    assert_eq!(operands.len(), 110);
    assert_eq!(cases.len(), operands.len());
    let mut accepted = 0;
    let mut refused = 0;
    for (index, case) in cases.iter().enumerate() {
        assert_eq!(number(case, "source_index") as usize, index);
        let row = &operands[index];
        let label = text_field(case, "id");
        assert_eq!(label, text_field(row, "id"));
        let profile = network(field(row, "expected_server"));
        assert_eq!(
            number(case, "explicit_network"),
            number(field(row, "expected_server"), "network")
        );
        let hello = hello(field(row, "hello"));
        let challenge = challenge(field(row, "challenge"));
        let key = fixed::<32>(row, "key_hex");
        // Repetition and deliberately zero nonces/epochs are mathematical
        // fixtures, not a live session or a client-nonce freshness witness.
        for _ in 0..number(row, "repeat_calls") {
            let result = answer_owner_inspection(&key, profile, &hello, &challenge);
            match text_field(case, "expected") {
                "ok" => {
                    let (context, proof) = result.unwrap();
                    let authenticated = field(case, "authenticated_context");
                    assert_eq!(context.profile, network(authenticated), "{label}");
                    assert_eq!(
                        context.wallet_id,
                        fixed(authenticated, "wallet_id"),
                        "{label}"
                    );
                    assert_eq!(
                        context.recovery_generation,
                        fixed(authenticated, "recovery_generation"),
                        "{label}"
                    );
                    assert_eq!(
                        proof.as_slice(),
                        bytes(text_field(case, "client_proof_hex")),
                        "{label}"
                    );
                }
                "refuse" => assert!(
                    matches!(result, Err(crate::wallet::Error::AuthorityUnavailable)),
                    "{label}"
                ),
                _ => panic!("unknown inspection verdict"),
            }
        }
        if text_field(case, "expected") == "ok" {
            accepted += 1;
        } else {
            refused += 1;
        }
    }
    assert_eq!(accepted, number(&inspection, "accepted"));
    assert_eq!(refused, number(&inspection, "refused"));
    assert_eq!((accepted, refused), (28, 82));
}

#[test]
fn owner_inspection_proofs_bridge_the_sixteen_inherited_message_operands() {
    use crate::local_protocol::{AuthMessage, decode_auth, encode_auth};

    let inspection = inspection_data();
    let wire = crate::local_protocol::conformance::fixture("auth");
    let original = data();
    let operands = array(field(&original, "vectors"));
    let records = array(field(&inspection, "inherited_owner_records"));
    assert_eq!(records.len(), 16);
    for group in records.as_chunks::<4>().0 {
        let messages: Vec<_> = group
            .iter()
            .map(|reference| {
                assert_eq!(text_field(reference, "array"), "valid");
                let row = array(field(&wire, "valid"))
                    .iter()
                    .find(|row| text_field(row, "id") == text_field(reference, "id"))
                    .unwrap();
                let frame = bytes(text_field(row, "frame_hex"));
                assert_eq!(frame.len(), number(reference, "frame_bytes") as usize);
                assert_eq!(
                    crate::hash::sha256(&frame).as_slice(),
                    bytes(text_field(reference, "frame_sha256"))
                );
                assert_eq!(&frame[..4], &((frame.len() - 4) as u32).to_be_bytes());
                decode_auth(&frame[4..], AuthRole::Owner).unwrap()
            })
            .collect();
        let AuthMessage::Hello(hello) = &messages[0] else {
            panic!("inherited owner hello")
        };
        let AuthMessage::Challenge(challenge) = &messages[1] else {
            panic!("inherited owner challenge")
        };
        let prefix = text_field(&group[0], "id").strip_suffix("-hello").unwrap();
        let row = operands
            .iter()
            .find(|row| text_field(row, "id") == format!("{prefix}-known-answer"))
            .unwrap();
        let (context, proof) = answer_owner_inspection(
            &fixed(row, "key_hex"),
            network(field(row, "expected_server")),
            hello,
            challenge,
        )
        .unwrap();
        assert_eq!(context.profile, challenge.profile);
        assert_eq!(context.wallet_id, challenge.wallet_id);
        assert_eq!(context.recovery_generation, challenge.recovery_generation);
        assert_eq!(messages[2], AuthMessage::Authenticate(proof));
        let authenticate = array(field(&wire, "valid"))
            .iter()
            .find(|row| text_field(row, "id") == text_field(&group[2], "id"))
            .unwrap();
        assert_eq!(
            encode_auth(&AuthMessage::Authenticate(proof))
                .unwrap()
                .as_bytes(),
            &bytes(text_field(authenticate, "frame_hex"))[4..]
        );
        assert_eq!(messages[3], AuthMessage::Ready);
        // Decoding this static Ready operand does not complete an exchange.
    }
}
