use super::{Event, Output, RequestId, Session, read_payload};
use crate::test_fixture::{array, field as member, text};
use crate::{
    contextual::Profile,
    json::{self, Limits, Value},
    local_protocol::{
        Command, CorrelationId, Reply, decode_reply, decode_request, encode_request,
        request_from_params,
    },
};
use std::{
    collections::VecDeque,
    io::{BufReader, Cursor, ErrorKind, Read},
};

const SUPPLEMENTAL: &[u8] = include_bytes!("../../../tests/fixtures/mcp-c1-supplemental-v1.json");
const REFERENCES: &[u8] = include_bytes!("../../../Documentation/References/interfaces.json");

fn parse(bytes: &[u8]) -> Value {
    json::parse(bytes, Limits::WIRE).unwrap()
}

fn encode(value: &Value) -> Vec<u8> {
    json::encode(value, Limits::WIRE).unwrap()
}

fn integer(value: &Value) -> usize {
    let Value::Number(number) = value else {
        panic!("expected integer")
    };
    number.parse().unwrap()
}

fn canonical(mut value: Value) -> Value {
    match &mut value {
        Value::Array(values) => {
            for item in values {
                *item = canonical(std::mem::replace(item, Value::Null));
            }
        }
        Value::Object(fields) => {
            fields.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
            for (_, item) in fields {
                *item = canonical(std::mem::replace(item, Value::Null));
            }
        }
        _ => {}
    }
    value
}

fn assert_object(actual: Value, expected: &Value, name: &str) {
    assert_eq!(canonical(actual), canonical(expected.clone()), "{name}");
}

fn payload(frame: &Value) -> &[u8] {
    text(frame).as_bytes().strip_suffix(b"\n").unwrap()
}

fn output_value(output: &Output) -> Value {
    let bytes = output.as_bytes().strip_suffix(b"\n").unwrap();
    assert!(!bytes.iter().any(|byte| matches!(byte, b'\r' | b'\n')));
    parse(bytes)
}

fn catalogue(references: &Value) -> Value {
    let Value::Array(mut catalogue) = member(references, "tool_catalogue").clone() else {
        panic!("expected independent catalogue")
    };
    assert_eq!(catalogue.len(), 14);
    for descriptor in &mut catalogue {
        let Value::Object(fields) = descriptor else {
            panic!("expected tool descriptor")
        };
        let field_count = fields.len();
        fields.retain(|(name, _)| name != "result_contract");
        assert_eq!(fields.len() + 1, field_count);
    }
    Value::Array(catalogue)
}

fn substitute(expected: &mut Value, catalogue: &Value, instructions: &Value) {
    match expected {
        Value::String(value) if value == "@CARGO_PKG_VERSION@" => {
            *value = env!("CARGO_PKG_VERSION").into();
        }
        Value::String(value) if value == "@INDEPENDENT_CATALOGUE@" => {
            *expected = catalogue.clone();
        }
        Value::Array(values) => {
            for value in values {
                substitute(value, catalogue, instructions);
            }
        }
        Value::Object(fields) => {
            // Extend the retained initialize fixture for the current profile.
            if fields.iter().any(|(key, _)| key == "serverInfo") {
                fields.push(("instructions".into(), instructions.clone()));
                let (_, Value::Object(capabilities)) = fields
                    .iter_mut()
                    .find(|(key, _)| key == "capabilities")
                    .unwrap()
                else {
                    panic!("initialize capabilities")
                };
                capabilities.push((
                    "resources".into(),
                    Value::Object(vec![("subscribe".into(), Value::Bool(true))]),
                ));
            }
            for (_, value) in fields {
                substitute(value, catalogue, instructions);
            }
        }
        _ => {}
    }
}

const INITIALIZE: &[u8] = br#"{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}"#;
const INITIALIZED: &[u8] = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

fn ready_session() -> Session {
    ready_session_for(Profile::Mainnet)
}

fn ready_session_for(profile: Profile) -> Session {
    let mut session = Session::new(profile);
    assert!(matches!(session.receive(INITIALIZE), Event::Reply(_)));
    assert!(matches!(session.receive(INITIALIZED), Event::Ignore));
    session
}

#[test]
fn retained_golden_frames_are_exact_bytes() {
    let references = json::parse(REFERENCES, Limits::SNAPSHOT).unwrap();
    let goldens = array(member(&references, "mcp_golden_frames"));
    assert_eq!(goldens.len(), 3);
    for golden in goldens {
        assert_eq!(text(member(golden, "state")), "initialized");
        let Event::Reply(output) = ready_session().receive(payload(member(golden, "input"))) else {
            panic!("expected reply for {}", text(member(golden, "id")))
        };
        assert_eq!(
            output.as_bytes(),
            text(member(golden, "output")).as_bytes(),
            "{}",
            text(member(golden, "id"))
        );
    }
}

#[test]
fn independent_sessions_match_all_frame_expectations() {
    let fixture = parse(SUPPLEMENTAL);
    assert_eq!(integer(member(&fixture, "version")), 1);
    let references = json::parse(REFERENCES, Limits::SNAPSHOT).unwrap();
    let catalogue = catalogue(&references);
    let instructions = member(&references, "mcp_server_instructions");
    assert!((1..=512).contains(&text(instructions).len()));
    let mut executed = 0;
    for scenario in array(member(&fixture, "sessions")) {
        let mut session = Session::new(Profile::Mainnet);
        for case in array(member(scenario, "steps")) {
            let name = text(member(case, "name"));
            let expectation = member(case, "expect");
            let kind = text(member(expectation, "kind"));
            match (kind, session.receive(payload(member(case, "frame")))) {
                ("ignore", Event::Ignore) => {}
                ("reply" | "catalogue", Event::Reply(output)) => {
                    let mut expected = member(expectation, "value").clone();
                    substitute(&mut expected, &catalogue, instructions);
                    assert_object(output_value(&output), &expected, name);
                }
                ("call", Event::Call { id, request }) => {
                    let expected = member(expectation, "value");
                    assert_eq!(&id.value(), member(expected, "id"), "{name}");
                    let encoded = encode_request(&request, Profile::Mainnet).unwrap();
                    let encoded = parse(encoded.as_bytes());
                    assert_eq!(
                        member(&encoded, "method"),
                        member(expected, "method"),
                        "{name}"
                    );
                    assert_object(
                        member(&encoded, "params").clone(),
                        member(expected, "arguments"),
                        name,
                    );
                }
                ("cancel", Event::Cancel(id)) => {
                    assert_eq!(
                        &id.value(),
                        member(member(expectation, "value"), "id"),
                        "{name}"
                    );
                }
                _ => panic!("expected {kind} for {name}"),
            }
            executed += 1;
        }
    }
    assert_eq!(
        executed
            + array(member(&fixture, "framing")).len()
            + array(member(&fixture, "projections")).len(),
        integer(member(&fixture, "case_count"))
    );
}

struct Fragmented {
    chunks: VecDeque<Cursor<Vec<u8>>>,
}

impl Read for Fragmented {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        while let Some(chunk) = self.chunks.front_mut() {
            let size = chunk.read(buffer)?;
            if size != 0 {
                return Ok(size);
            }
            self.chunks.pop_front();
        }
        Ok(0)
    }
}

fn framed_input(chunk: &Value) -> Vec<u8> {
    match chunk {
        Value::String(text) => text.as_bytes().to_vec(),
        object => text(member(object, "repeat"))
            .as_bytes()
            .repeat(integer(member(object, "count"))),
    }
}

#[test]
fn independent_framing_recipes_include_early_oversize_retirement() {
    let fixture = parse(SUPPLEMENTAL);
    for case in array(member(&fixture, "framing")) {
        let name = text(member(case, "name"));
        let mut input = BufReader::new(Fragmented {
            chunks: array(member(case, "chunks"))
                .iter()
                .map(framed_input)
                .map(Cursor::new)
                .collect(),
        });
        for frame in array(member(case, "frames")) {
            let Value::Object(fields) = frame else {
                panic!("expected framing recipe object")
            };
            let (field, value) = &fields[0];
            let expected = match field.as_str() {
                "text" => text(value).as_bytes().to_vec(),
                "repeat_count_between_braces" => {
                    format!("{{{}}}", " ".repeat(integer(value))).into_bytes()
                }
                _ => panic!("unknown framing recipe for {name}"),
            };
            assert_eq!(read_payload(&mut input).unwrap(), Some(expected), "{name}");
        }
        match text(member(case, "terminal")) {
            "eof" => assert_eq!(read_payload(&mut input).unwrap(), None, "{name}"),
            "oversize" => {
                assert_eq!(
                    read_payload(&mut input).unwrap_err().kind(),
                    ErrorKind::InvalidData,
                    "{name}"
                );
                let later = input.get_ref().chunks.back().unwrap();
                assert_eq!(later.get_ref(), b"\n{}\n", "{name}");
                assert_eq!(later.position(), 0, "{name}");
            }
            _ => panic!("unknown framing terminal for {name}"),
        }
    }
}

fn list_wallets_call() -> (RequestId, String) {
    let input = br#"{"jsonrpc":"2.0","id":"projection","method":"tools/call","params":{"name":"list_wallets"}}"#;
    let Event::Call { id, request } = ready_session().receive(input) else {
        panic!("expected typed list_wallets")
    };
    (id, request.id.as_str().into())
}

fn local_reply(correlation: String, body: &Value) -> Reply {
    let Value::Object(outcome) = body else {
        panic!("expected local result or error")
    };
    let mut fields = vec![
        ("version".into(), Value::Number("1".into())),
        ("id".into(), Value::String(correlation)),
    ];
    fields.extend(outcome.clone());
    decode_reply(&encode(&Value::Object(fields))).unwrap()
}

#[test]
fn independent_public_projections_match_both_result_forms() {
    let fixture = parse(SUPPLEMENTAL);
    for case in array(member(&fixture, "projections")) {
        let name = text(member(case, "name"));
        assert_eq!(text(member(case, "method")), "list_wallets");
        let (id, correlation) = list_wallets_call();
        assert_eq!(&id.value(), member(case, "id"));
        let reply = local_reply(correlation, member(case, "local_reply"));
        assert_object(
            output_value(&id.complete_call(reply)),
            member(case, "expect"),
            name,
        );
    }
}

fn expect_reply(payload: &[u8]) -> Value {
    let Event::Reply(output) = Session::new(Profile::Mainnet).receive(payload) else {
        panic!("expected protocol reply");
    };
    output_value(&output)
}

#[test]
fn equal_id_bytes_keep_correlation_and_cancellation_separate() {
    let (_, local_correlation) = list_wallets_call();
    let expected_id = Value::String(local_correlation.clone());
    let wire_id = String::from_utf8(encode(&expected_id)).unwrap();
    let initialize = br#"{"jsonrpc":"2.0","id":-1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}"#;
    let mut session = Session::new(Profile::Mainnet);
    assert!(matches!(session.receive(initialize), Event::Reply(_)));
    assert!(matches!(session.receive(INITIALIZED), Event::Ignore));
    let call = format!(
        r#"{{"jsonrpc":"2.0","id":{wire_id},"method":"tools/call","params":{{"name":"list_wallets"}}}}"#
    );
    let Event::Call { id, request } = session.receive(call.as_bytes()) else {
        panic!("expected a call when the caller ID matches the local correlation")
    };
    assert_eq!(id.value(), expected_id);
    assert_eq!(request.id.as_str(), local_correlation);

    let cancel = format!(
        r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":{wire_id}}}}}"#
    );
    let Event::Cancel(target) = session.receive(cancel.as_bytes()) else {
        panic!("expected a transport cancellation event")
    };
    assert_eq!(target.value(), expected_id);
    let reply = local_reply(local_correlation, &parse(br#"{"result":{"wallets":[]}}"#));
    let output = output_value(&id.complete_call(reply));
    assert_eq!(member(&output, "id"), &expected_id);
    assert_object(
        member(&output, "result").clone(),
        &parse(br#"{"isError":false,"structuredContent":{"ok":true,"data":{"wallets":[]}},"content":[{"type":"text","text":"{\"ok\":true,\"data\":{\"wallets\":[]}}"}]}"#),
        "public reply after codec cancellation event",
    );
}

#[test]
fn payment_recipient_must_match_the_session_profile() {
    let invalid = parse(
        br#"{"jsonrpc":"2.0","id":"network","error":{"code":-32602,"message":"Invalid params"}}"#,
    );
    let script = [
        0x76, 0xa9, 0x14, 0x76, 0xa0, 0x40, 0x53, 0xbd, 0xa0, 0xa8, 0x8b, 0xda, 0x51, 0x77, 0xb8,
        0x6a, 0x15, 0xc3, 0xb2, 0x9f, 0x55, 0x98, 0x73, 0x88, 0xac,
    ];
    for (profile, other, recipient) in [
        (
            Profile::Mainnet,
            Profile::Chipnet,
            "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a",
        ),
        (
            Profile::Chipnet,
            Profile::Mainnet,
            "bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvqcw003ap",
        ),
    ] {
        let call = format!(
            r#"{{"jsonrpc":"2.0","id":"network","method":"tools/call","params":{{"name":"prepare_payment","arguments":{{"wallet_id":"000102030405060708090a0b0c0d0e0f","account_id":"101112131415161718191a1b1c1d1e1f","request_key":"a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf","recipient":"{recipient}","amount_sat":"1000"}}}}}}"#
        );
        let Event::Call { id, request } = ready_session_for(profile).receive(call.as_bytes())
        else {
            panic!("expected typed {profile:?} payment")
        };
        let Command::PreparePayment(payment) = request.command else {
            panic!("expected typed payment command")
        };
        assert_eq!(id.value(), Value::String("network".into()));
        assert_eq!(payment.profile, profile);
        assert_eq!(payment.recipient_script, script);
        assert_eq!(payment.amount_sat, 1000);

        let Event::Reply(output) = ready_session_for(other).receive(call.as_bytes()) else {
            panic!("wrong-network payment must fail before typed handoff")
        };
        assert_object(output_value(&output), &invalid, "wrong recipient network");
    }
}

#[test]
fn funding_address_has_the_same_receive_intent_with_closed_parameters() {
    let arguments = r#""wallet_id":"000102030405060708090a0b0c0d0e0f","account_id":"101112131415161718191a1b1c1d1e1f","request_key":"a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf""#;
    let call = |method, extra| {
        format!(
            r#"{{"jsonrpc":"2.0","id":"funding","method":"tools/call","params":{{"name":"{method}","arguments":{{{arguments}{extra}}}}}}}"#
        )
    };
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let Event::Call { request, .. } =
            ready_session_for(profile).receive(call("request_funding_address", "").as_bytes())
        else {
            panic!("expected a typed funding address request")
        };
        let frame = encode_request(&request, profile).unwrap();
        let decoded = decode_request(frame.as_bytes(), profile).unwrap();
        let Command::FundingAddress(receive) = decoded.command else {
            panic!("expected the funding address method in the local frame")
        };
        assert_eq!(receive.profile, profile);

        let Event::Call { request: raw, .. } =
            ready_session_for(profile).receive(call("create_receive_request", "").as_bytes())
        else {
            panic!("expected the existing receive request")
        };
        let bound = |command: &Command| {
            command
                .normalized()
                .unwrap()
                .unwrap()
                .binding_digest(&[0x42; 16])
                .unwrap()
        };
        assert_eq!(bound(&request.command), bound(&raw.command));
    }

    let invalid = parse(
        br#"{"jsonrpc":"2.0","id":"funding","error":{"code":-32602,"message":"Invalid params"}}"#,
    );
    for extra in [
        r#", "proof":"ab""#,
        r#", "pairing_directory":"/tmp/pairing""#,
    ] {
        let Event::Reply(output) =
            ready_session().receive(call("request_funding_address", extra).as_bytes())
        else {
            panic!("funding address arguments must reject caller-supplied evidence and paths")
        };
        assert_object(
            output_value(&output),
            &invalid,
            "unexpected funding argument",
        );
    }

    let internal_args = br#"{"wallet_id":"000102030405060708090a0b0c0d0e0f","account_id":"101112131415161718191a1b1c1d1e1f","operation_id":"202122232425262728292a2b2c2d2e2f"}"#;
    assert!(
        request_from_params(
            CorrelationId::new("funding").unwrap(),
            "funding_address_projection",
            internal_args,
            Profile::Mainnet,
        )
        .is_err()
    );
}

#[test]
fn first_funding_address_is_a_closed_local_read_outside_mcp() {
    use crate::wallet::ReadRequest;

    const ARGUMENTS: &str = r#"{"wallet_id":"11111111111111111111111111111111","account_id":"22222222222222222222222222222222"}"#;
    let local = |arguments: &str| {
        request_from_params(
            CorrelationId::new("first").unwrap(),
            "get_first_funding_address",
            arguments.as_bytes(),
            Profile::Mainnet,
        )
    };
    let request = local(ARGUMENTS).unwrap();
    assert!(request.command.normalized().unwrap().is_none());
    let frame = encode_request(&request, Profile::Mainnet).unwrap();
    let decoded = decode_request(frame.as_bytes(), Profile::Mainnet).unwrap();
    let Command::Read(ReadRequest::FirstFundingAddress {
        wallet_id,
        account_id,
    }) = decoded.command
    else {
        panic!("expected the first funding address read");
    };
    assert_eq!(wallet_id, [0x11; 16]);
    assert_eq!(account_id, [0x22; 16]);
    for malformed in [
        r#"{"wallet_id":"11111111111111111111111111111111"}"#,
        r#"{"wallet_id":"11111111111111111111111111111111","account_id":"22222222222222222222222222222222","proof":"ab"}"#,
    ] {
        assert!(local(malformed).is_err());
    }

    let call = format!(
        r#"{{"jsonrpc":"2.0","id":"first","method":"tools/call","params":{{"name":"get_first_funding_address","arguments":{ARGUMENTS}}}}}"#
    );
    let Event::Reply(output) = ready_session().receive(call.as_bytes()) else {
        panic!("the MCP bridge must refuse the local read");
    };
    let invalid = parse(
        br#"{"jsonrpc":"2.0","id":"first","error":{"code":-32602,"message":"Invalid params"}}"#,
    );
    assert_object(output_value(&output), &invalid, "local read through MCP");
}

#[test]
fn payment_budget_fields_round_trip_as_optional_canonical_satoshis() {
    const PREFIX: &str = r#"{"jsonrpc":"2.0","id":"budget","method":"tools/call","params":{"name":"prepare_payment","arguments":{"wallet_id":"000102030405060708090a0b0c0d0e0f","account_id":"101112131415161718191a1b1c1d1e1f","request_key":"a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf","recipient":"bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a","amount_sat":"1000""#;
    let call = |extra: &str| [PREFIX, extra, "}}}"].concat();
    for (extra, fee, debit) in [
        ("", None, None),
        (r#","max_fee_sat":"0""#, Some(0), None),
        (
            r#","max_total_debit_sat":"2100000000000000""#,
            None,
            Some(2_100_000_000_000_000),
        ),
        (
            r#","max_fee_sat":"219","max_total_debit_sat":"1219""#,
            Some(219),
            Some(1219),
        ),
    ] {
        let Event::Call { request, .. } = ready_session().receive(call(extra).as_bytes()) else {
            panic!("valid optional limits refused")
        };
        let Command::PreparePayment(payment) = &request.command else {
            panic!("expected typed payment command")
        };
        assert_eq!(payment.limits.max_fee_sat, fee);
        assert_eq!(payment.limits.max_total_debit_sat, debit);
        let frame = encode_request(&request, Profile::Mainnet).unwrap();
        let local = parse(frame.as_bytes());
        let Value::Object(params) = member(&local, "params") else {
            panic!("expected local payment parameters")
        };
        for (field, limit) in [("max_fee_sat", fee), ("max_total_debit_sat", debit)] {
            assert_eq!(
                params
                    .iter()
                    .find(|(name, _)| name == field)
                    .map(|(_, v)| v),
                limit
                    .map(|amount| Value::String(amount.to_string()))
                    .as_ref(),
            );
        }
    }

    let invalid = parse(
        br#"{"jsonrpc":"2.0","id":"budget","error":{"code":-32602,"message":"Invalid params"}}"#,
    );
    for field in ["max_fee_sat", "max_total_debit_sat"] {
        for value in ["null", "0", r#""-1""#, r#""01""#, r#""2100000000000001""#] {
            let extra = format!(r#","{field}":{value}"#);
            let Event::Reply(output) = ready_session().receive(call(&extra).as_bytes()) else {
                panic!("noncanonical or out-of-range payment limit accepted")
            };
            assert_object(output_value(&output), &invalid, field);
        }
    }
}

#[test]
fn payload_rejects_non_utf8_cr_and_over_limit_metadata() {
    let error = parse(br#"{"jsonrpc":"2.0","error":{"code":-32700,"message":"Parse error"}}"#);
    for payload in [
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"invalid-utf8\":\"\xff\"}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\r\"id\":1,\"method\":\"ping\"}".as_slice(),
    ] {
        assert_object(expect_reply(payload), &error, "invalid payload");
    }

    let success = parse(br#"{"jsonrpc":"2.0","id":1,"result":{}}"#);
    for (array_count, expected) in [(1024, &success), (1025, &error)] {
        let entries = "0,".repeat(array_count - 1);
        let ping = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"_meta":{{"a":[{entries}0]}}}}}}"#
        );
        assert_object(
            expect_reply(ping.as_bytes()),
            expected,
            "metadata array limit",
        );
    }
    for (nested, expected) in [(29, &success), (30, &error)] {
        let open = "[".repeat(nested);
        let close = "]".repeat(nested);
        let ping = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"_meta":{{"a":{open}0{close}}}}}}}"#
        );
        assert_object(
            expect_reply(ping.as_bytes()),
            expected,
            "metadata depth limit",
        );
    }
}

#[test]
fn correlation_mismatch_is_a_sanitized_protocol_error() {
    let (id, _) = list_wallets_call();
    let reply = decode_reply(br#"{"version":1,"id":"different-local-id","result":{"wallets":[]}}"#)
        .unwrap();
    let expected = parse(
        br#"{"jsonrpc":"2.0","id":"projection","error":{"code":-32603,"message":"Internal error"}}"#,
    );
    assert_object(
        output_value(&id.complete_call(reply)),
        &expected,
        "correlation mismatch",
    );
}

fn unsupported_projection() -> Value {
    parse(br#"{"jsonrpc":"2.0","id":"projection","result":{"isError":true,"structuredContent":{"ok":false,"error":{"code":"unsupportedData","message":"Unsupported data.","operation_id":null}},"content":[{"type":"text","text":"{\"ok\":false,\"error\":{\"code\":\"unsupportedData\",\"message\":\"Unsupported data.\",\"operation_id\":null}}"}]}}"#)
}

#[test]
fn escaped_projection_respects_the_text_and_payload_limits() {
    let expected_error = unsupported_projection();
    let empty = br#"{"ok":true,"data":{"fixture":""}}"#;
    let exact_text = 65_536 - empty.len();
    for (text_len, success) in [(exact_text, true), (exact_text + 1, false), (65_536, false)] {
        let (id, correlation) = list_wallets_call();
        let content = "x".repeat(text_len);
        let body = Value::Object(vec![(
            "result".into(),
            Value::Object(vec![("fixture".into(), Value::String(content.clone()))]),
        )]);
        let reply = local_reply(correlation, &body);
        let output = output_value(&id.complete_call(reply));
        if success {
            let result = member(&output, "result");
            let text_content = member(&array(member(result, "content"))[0], "text");
            assert_eq!(member(result, "isError"), &Value::Bool(false));
            assert_eq!(
                text(text_content),
                format!(r#"{{"ok":true,"data":{{"fixture":"{content}"}}}}"#)
            );
            assert_eq!(text(text_content).len(), 65_536);
        } else {
            assert_object(output, &expected_error, "oversized text projection");
        }
    }

    let (id, correlation) = list_wallets_call();
    let prefix = format!(r#"{{"version":1,"id":"{correlation}","result":{{"a":""#);
    let suffix = "\"}}";
    let remaining = 262_144 - prefix.len() - suffix.len();
    let escaped = "\\u0001".repeat(remaining / 6);
    let padding = "x".repeat(remaining % 6);
    let exact = format!("{prefix}{escaped}{padding}{suffix}");
    assert_eq!(exact.len(), 262_144);
    let reply = decode_reply(exact.as_bytes()).unwrap();
    assert_object(
        output_value(&id.complete_call(reply)),
        &expected_error,
        "exact local frame limit with escaping",
    );
}

#[test]
fn modern_cache_fields_share_the_frame_limit() {
    const EMPTY: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","contents":["","","",""],"ttlMs":0,"cacheScope":"private"}}"#;
    const CHUNK: usize = 65_520;
    let id = RequestId(super::Id::Integer(1), super::Protocol::Modern);
    let limit = crate::local_protocol::MAX_FRAME_BYTES;
    let contents = |len| {
        super::object([(
            "contents",
            Value::Array(
                [CHUNK, CHUNK, CHUNK, len]
                    .map(|size| Value::String("x".repeat(size)))
                    .into(),
            ),
        )])
    };
    let last = limit - EMPTY.len() - 3 * CHUNK;
    let output = super::cacheable_result(&id, contents(last)).unwrap();
    assert_eq!(output.as_bytes().len(), limit + 1);
    assert_eq!(output.as_bytes().last(), Some(&b'\n'));
    assert!(super::cacheable_result(&id, contents(last + 1)).is_err());
}

#[test]
fn maximum_input_preview_remains_a_successful_public_result() {
    let input = br#"{"jsonrpc":"2.0","id":"preview","method":"tools/call","params":{"name":"get_operation","arguments":{"wallet_id":"000102030405060708090a0b0c0d0e0f","operation_id":"51515151515151515151515151515151"}}}"#;
    let Event::Call { id, request } = ready_session().receive(input) else {
        panic!("expected typed operation lookup")
    };
    let script = "76a91476a04053bda0a88bda5177b86a15c3b29f55987388ac";
    let point = "01".repeat(32);
    let inputs: Vec<_> = (1..=100)
        .map(|index| {
            format!(
                r#"{{"outpoint":{{"txid":"{index:064x}","index":"0"}},"amount_sat":"1000","script_hex":"{script}","creation_point":{{"height":"800000","hash":"{point}"}},"coinbase":false}}"#
            )
        })
        .collect();
    let inputs = inputs.join(",");
    let wallet = "000102030405060708090a0b0c0d0e0f";
    let operation = "51515151515151515151515151515151";
    let account = "101112131415161718191a1b1c1d1e1f";
    let request_key = "02".repeat(32);
    let preview_digest = "03".repeat(32);
    let preview = format!(
        r#"{{"wallet_id":"{wallet}","account_id":"{account}","operation_id":"{operation}","network":1,"origin_principal_id":"202122232425262728292a2b2c2d2e2f","origin_credential_generation":"1","recovery_generation":"303132333435363738393a3b3c3d3e3f","recipient":"bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a","recipient_script_hex":"{script}","amount_sat":"80000","inputs":[{inputs}],"change":{{"script_hex":"{script}","amount_sat":"5822"}},"fee_sat":"14178","serialized_size":"14178","target_fee_rate_sat_per_byte":"1","created_at_utc":"1700000000","expires_at_utc":"1700000300","policy_revision":"2"}}"#
    );
    let data = format!(
        r#"{{"operation":{{"operation_id":"{operation}","kind":"payment","account_id":"{account}","network":1,"request_key":"{request_key}","state":"pendingApproval","closure_reason":null,"preview":{preview},"preview_digest":"{preview_digest}","txid":null,"ordinary_admissions":"0","owner_admissions":"0","next_ordinary_relay_at_utc":null,"liability_held":false,"blocker":"approvalNeeded"}}}}"#
    );
    let correlation = request.id.as_str();
    let local = format!(r#"{{"version":1,"id":"{correlation}","result":{data}}}"#);
    let reply = decode_reply(local.as_bytes()).unwrap();
    let output = output_value(&id.complete_call(reply));
    let result = member(&output, "result");
    assert_eq!(member(result, "isError"), &Value::Bool(false));
    let expected = format!(r#"{{"ok":true,"data":{data}}}"#);
    assert_eq!(
        text(member(&array(member(result, "content"))[0], "text")),
        expected
    );
    assert_object(
        member(result, "structuredContent").clone(),
        &parse(expected.as_bytes()),
        "preview structured result",
    );
}
