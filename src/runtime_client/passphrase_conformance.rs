//! Actual response boundary distinguishes typed syntax from configured pins.
use super::*;
use crate::{
    json::{self, Limits},
    local_protocol::conformance::{array, field, text_field},
};
fn bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
#[test]
fn rotation_reply_requires_typed_unlocked_status_and_exact_configured_identity() {
    let raw = include_bytes!("../../tests/fixtures/runtime-owner-passphrase-replies-v1.json");
    assert_eq!(
        crate::hash::sha256(raw).as_slice(),
        bytes("f62622033c320e0df77a2294282526a3b208a4484abdb4c5d127636fb04f28cf")
    );
    let fixture = json::parse(raw, Limits::SNAPSHOT).unwrap();
    let rows = array(field(&fixture, "cases"));
    assert_eq!(rows.len(), 21);
    for row in rows {
        let id = text_field(row, "id");
        let frame = Frame::new(bytes(text_field(row, "payload_hex"))).unwrap();
        let typed = wire::decode_reply(frame.as_bytes()).and_then(Reply::into_owner_status);
        assert_eq!(
            typed.is_ok(),
            text_field(row, "typed_owner_status_expected") == "ok",
            "{id}: syntax"
        );
        if let Ok(status) = typed {
            let correlation = wire::decode_reply(frame.as_bytes()).unwrap().id().clone();
            assert_eq!(
                wire::encode_owner_status_reply(&correlation, status)
                    .unwrap()
                    .as_bytes(),
                frame.as_bytes(),
                "{id}: exact existing shape"
            );
        }
        let expected = wire::OwnerStatus {
            process_state: wire::ProcessState::Unlocked,
            profile: if text_field(row, "expected_profile") == "mainnet" {
                Profile::Mainnet
            } else {
                Profile::Chipnet
            },
            wallet_id: Some(
                bytes(text_field(row, "expected_wallet_id"))
                    .try_into()
                    .unwrap(),
            ),
            recovery_generation: Some(
                bytes(text_field(row, "expected_recovery_generation"))
                    .try_into()
                    .unwrap(),
            ),
        };
        let actual = received_reply(
            &frame,
            &wire::CorrelationId::new("cli").unwrap(),
            None,
            Some(&expected),
        );
        assert_eq!(
            actual.is_ok(),
            text_field(row, "pinned_rotation_client_expected") == "ok",
            "{id}: configured pins"
        );
        if let Ok(reply) = actual {
            let mut public = reply.into_public_json().unwrap();
            public.push(b'\n');
            assert_eq!(public, bytes(text_field(row, "cli_stdout_hex")), "{id}");
        }
    }
    let expected = wire::OwnerStatus {
        process_state: wire::ProcessState::Unlocked,
        profile: Profile::Mainnet,
        wallet_id: Some([0x10; 16]),
        recovery_generation: Some([0x30; 16]),
    };
    let errors = array(field(&fixture, "errors"));
    assert_eq!(errors.len(), 5);
    for row in errors {
        let frame = Frame::new(bytes(text_field(row, "payload_hex"))).unwrap();
        let reply = received_reply(
            &frame,
            &wire::CorrelationId::new("cli").unwrap(),
            None,
            Some(&expected),
        )
        .unwrap();
        assert_eq!(
            reply.error().unwrap().code,
            wire::RefusalCode::try_from(text_field(row, "id")).unwrap()
        );
        let mut public = reply.into_public_json().unwrap();
        public.push(b'\n');
        assert_eq!(public, bytes(text_field(row, "cli_stdout_hex")));
    }
}
