//! Optional fee display at the native argument and public reply boundaries.
use super::*;

#[path = "../json.rs"]
#[allow(dead_code, reason = "Fixtures use only the snapshot decoder.")]
mod fixture_json;
use fixture_json::{Limits, Value};

#[test]
fn fee_rate_flag_is_bare_and_scoped_to_the_agent_operation_read() {
    let operation = r#"{"wallet_id":"101112131415161718191a1b1c1d1e1f","operation_id":"a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"}"#;
    let cli = |role, method, params, flags: &[&str]| {
        parse(
            [
                role,
                "--profile",
                "mainnet",
                "--state-dir",
                "fixture",
                "--wallet-id",
                "101112131415161718191a1b1c1d1e1f",
                "--recovery-generation",
                "303132333435363738393a3b3c3d3e3f",
                "--method",
                method,
                "--params",
                params,
            ]
            .into_iter()
            .chain(flags.iter().copied())
            .map(OsString::from),
        )
    };
    let request = |flags: &[&str], enabled| {
        let Action::Agent {
            profile,
            request,
            show_fee_rate,
            ..
        } = cli("agent", "get_operation", operation, flags).unwrap()
        else {
            panic!("expected an agent read");
        };
        assert_eq!(show_fee_rate, enabled);
        wire::encode_request(&request, profile).unwrap()
    };
    assert_eq!(
        request(&[], false).as_bytes(),
        request(&["--show-fee-rate"], true).as_bytes(),
    );
    for (role, method, params) in [
        ("owner", "get_operation", operation),
        ("agent", "list_wallets", "{}"),
    ] {
        assert!(cli(role, method, params, &[]).is_ok());
        assert!(cli(role, method, params, &["--show-fee-rate"]).is_err());
    }
    for flags in [
        ["--show-fee-rate", "--show-fee-rate"],
        ["--show-fee-rate", "true"],
    ] {
        assert!(cli("agent", "get_operation", operation, &flags).is_err());
    }
}

fn member<'a>(value: &'a Value, key: &str) -> &'a Value {
    let Value::Object(fields) = value else {
        panic!("expected fixture object");
    };
    &fields.iter().find(|(name, _)| name == key).unwrap().1
}

fn fixture_case<'a>(fixture: &'a Value, id: &str) -> &'a Value {
    let Value::Array(rows) = member(fixture, "cases") else {
        panic!("expected fixture rows");
    };
    rows.iter()
        .find(|row| matches!(member(row, "id"), Value::String(name) if name == id))
        .unwrap()
}

fn fixture_bytes<'a>(row: &'a Value, key: &str) -> &'a [u8] {
    let Value::String(value) = member(row, key) else {
        panic!("expected fixture JSON string");
    };
    value.as_bytes()
}

#[test]
fn fee_display_preserves_the_frozen_preview_and_follows_json_delivery() {
    let fixture = fixture_json::parse(
        include_bytes!("../../tests/fixtures/payment-previews-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let row = fixture_case(&fixture, "mainnet-dust-below");
    let reply = || wire::decode_reply(fixture_bytes(row, "local_reply_json")).unwrap();
    let mut expected = fixture_bytes(row, "public_result_json").to_vec();
    expected.push(b'\n');
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    assert_eq!(
        client_with_fee_rate(&mut stdout, &mut stderr, Ok(reply())),
        ExitCode::SUCCESS,
    );
    assert_eq!(stdout, expected);
    assert_eq!(stderr, b"Effective fee rate is 905/326 sat/B\n");

    let mut prefix = [0; 13];
    stderr.clear();
    assert_eq!(
        client_with_fee_rate(&mut prefix.as_mut_slice(), &mut stderr, Ok(reply())),
        ExitCode::FAILURE,
    );
    assert_eq!(prefix, expected[..prefix.len()]);
    assert!(stderr.is_empty());
}

#[test]
fn fee_display_is_silent_for_an_absent_preview_or_refusal() {
    let fixture = fixture_json::parse(
        include_bytes!("../../tests/fixtures/payment-states-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let preparing = fixture_case(&fixture, "mainnet-preparing");
    let mut stderr = Vec::new();
    for (frame, status) in [
        (fixture_bytes(preparing, "local_reply_json"), ExitCode::SUCCESS),
        (
            br#"{"version":1,"id":"r","error":{"code":"unavailable","message":"Unavailable.","operation_id":null}}"#
                .as_slice(),
            ExitCode::FAILURE,
        ),
    ] {
        let mut baseline = Vec::new();
        assert_eq!(client_with(&mut baseline, Ok(wire::decode_reply(frame).unwrap())), status);
        let mut stdout = Vec::new();
        assert_eq!(
            client_with_fee_rate(&mut stdout, &mut stderr, Ok(wire::decode_reply(frame).unwrap())),
            status,
        );
        assert_eq!(stdout, baseline);
        assert!(stderr.is_empty());
    }
}
