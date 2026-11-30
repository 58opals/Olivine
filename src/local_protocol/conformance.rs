//! Independently frozen local wire data. Codec success is never authentication,
//! execution, authorized disclosure, or an MCP/host qualification.
use super::*;

pub(super) fn fixture(name: &str) -> Value {
    let bytes: &[u8] = match name {
        "auth" => include_bytes!("../../tests/fixtures/local-wire-auth-v1.json"),
        "requests" => include_bytes!("../../tests/fixtures/local-wire-requests-v1.json"),
        "replies" => include_bytes!("../../tests/fixtures/local-wire-replies-v1.json"),
        "json" => include_bytes!("../../tests/fixtures/local-wire-json-v1.json"),
        "stream" => include_bytes!("../../tests/fixtures/local-wire-stream-v1.json"),
        _ => panic!("unknown static fixture"),
    };
    json::parse(bytes, Limits::SNAPSHOT).unwrap()
}
pub(crate) fn field<'a>(v: &'a Value, key: &str) -> &'a Value {
    let Value::Object(fields) = v else {
        panic!("expected object")
    };
    &fields.iter().find(|(name, _)| name == key).unwrap().1
}
pub(crate) fn text_field<'a>(v: &'a Value, key: &str) -> &'a str {
    let Value::String(s) = field(v, key) else {
        panic!("string {key}")
    };
    s
}
pub(crate) fn array(v: &Value) -> &[Value] {
    let Value::Array(a) = v else { panic!("array") };
    a
}
pub(super) fn number(v: &Value, key: &str) -> u64 {
    let Value::Number(s) = field(v, key) else {
        panic!("number {key}")
    };
    s.parse().unwrap()
}
pub(super) fn boolean(v: &Value, key: &str) -> bool {
    let Value::Bool(v) = field(v, key) else {
        panic!("bool {key}")
    };
    *v
}
pub(super) fn bytes(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
pub(super) fn case<'a>(data: &'a Value, group: &str, id: &str) -> &'a Value {
    array(field(data, group))
        .iter()
        .find(|r| text_field(r, "id") == id)
        .unwrap()
}
fn profile(v: &Value) -> Profile {
    match number(v, "network") {
        1 => Profile::Mainnet,
        2 => Profile::Chipnet,
        _ => panic!("profile"),
    }
}
fn role(v: &Value) -> AuthRole {
    match text_field(v, "role") {
        "owner" => AuthRole::Owner,
        "integration" => AuthRole::Integration,
        _ => panic!("role"),
    }
}
fn assert_wire_receipt(row: &Value, payload: &[u8]) {
    let frame = bytes(text_field(row, "frame_hex"));
    assert_eq!(&frame[..4], &(payload.len() as u32).to_be_bytes());
    assert_eq!(&frame[4..], payload);
    assert_eq!(
        crate::hash::sha256(&frame).as_slice(),
        bytes(text_field(row, "frame_sha256"))
    );
}
#[test]
fn exact_both_network_auth_and_closed_object_failures_preserve_binary_references() {
    let data = fixture("auth");
    let valid = array(field(&data, "valid"));
    assert_eq!(valid.len(), 32);
    for row in valid {
        let input = text_field(row, "json");
        let decoded = decode_auth(input.as_bytes(), role(row)).unwrap();
        let value = json::parse(input.as_bytes(), Limits::WIRE).unwrap();
        match (&decoded, text_field(row, "kind")) {
            (AuthMessage::Hello(h), "hello") => {
                assert_eq!(
                    h.principal_id.as_slice(),
                    bytes(text_field(&value, "principal_id"))
                );
                assert_eq!(
                    h.credential_generation,
                    text_field(&value, "credential_generation")
                        .parse::<u64>()
                        .unwrap()
                );
                assert_eq!(
                    h.client_nonce.as_slice(),
                    bytes(text_field(&value, "client_nonce"))
                );
            }
            (AuthMessage::Challenge(c), "challenge") => {
                assert_eq!(c.role, role(row));
                assert_eq!(c.profile, profile(row));
                let mut transcript = b"OLIVINE-LOCAL-AUTH-V1\0".to_vec();
                transcript.push(if c.role == AuthRole::Owner { 0 } else { 1 });
                transcript.extend((number(row, "network") as u32).to_le_bytes());
                transcript.extend(c.wallet_id);
                transcript.extend(c.recovery_generation);
                transcript.extend(bytes(text_field(row, "principal_id")));
                transcript.extend(c.credential_generation.to_le_bytes());
                transcript.extend(c.runtime_epoch);
                transcript.extend(c.client_nonce);
                transcript.extend(c.server_nonce);
                assert_eq!(transcript, bytes(text_field(row, "transcript_hex")));
                for (label, expected) in [
                    (b"server\0".as_slice(), text_field(row, "server_proof")),
                    (b"client\0".as_slice(), text_field(row, "client_proof")),
                ] {
                    let key = std::array::from_fn::<_, 32, _>(|i| i as u8);
                    let mut mac = crate::hmac::HmacSha256::new(&key);
                    mac.update(label);
                    mac.update(&transcript);
                    assert_eq!(mac.finalize().as_slice(), bytes(expected));
                }
                assert_eq!(
                    c.server_proof.as_slice(),
                    bytes(text_field(row, "server_proof"))
                );
            }
            (AuthMessage::Authenticate(proof), "authenticate") => {
                assert_eq!(proof.as_slice(), bytes(text_field(&value, "client_proof")))
            }
            (AuthMessage::Ready, "ready") | (AuthMessage::Unavailable, "unavailable") => {}
            _ => panic!("wrong typed auth variant"),
        }
        let encoded = encode_auth(&decoded).unwrap();
        assert_eq!(
            encoded.as_bytes(),
            input.as_bytes(),
            "{}",
            text_field(row, "id")
        );
        assert_wire_receipt(row, encoded.as_bytes());
        assert!(
            format!("{decoded:?}").len() < 128,
            "auth Debug is bounded/redacted"
        );
    }
    let invalid = array(field(&data, "invalid_objects"));
    assert_eq!(invalid.len(), 58);
    for row in invalid {
        assert_eq!(
            decode_auth(text_field(row, "json").as_bytes(), role(row)).unwrap_err(),
            AuthDecodeError::Unavailable,
            "{}",
            text_field(row, "id")
        );
    }
    let hello = text_field(&valid[0], "json");
    let mut max = hello.as_bytes().to_vec();
    max.resize(4096, b' ');
    assert!(decode_auth(&max, AuthRole::Integration).is_ok());
    max.push(b' ');
    assert_eq!(
        decode_auth(&max, AuthRole::Integration).unwrap_err(),
        AuthDecodeError::Close
    );
    for bytes in [
        &b""[..],
        &b"[]"[..],
        &b"{}{}"[..],
        &[0xff][..],
        &b"{\"type\":1,\"type\":2}"[..],
    ] {
        assert_eq!(
            decode_auth(bytes, AuthRole::Integration).unwrap_err(),
            AuthDecodeError::Close
        );
    }
}
fn assert_read_params(read: &crate::wallet::ReadRequest, params: &Value) {
    use crate::wallet::{OperationSelector, ReadRequest};
    let id = |name| bytes(text_field(params, name));
    let wallet = match read {
        ReadRequest::FundingAddress { .. } => {
            panic!("internal funding projection must not decode from the wire")
        }
        ReadRequest::ListWallets => {
            assert_eq!(*params, Value::Object(Vec::new()));
            return;
        }
        ReadRequest::ListAccounts { wallet_id }
        | ReadRequest::ListIntegrations { wallet_id }
        | ReadRequest::GetRecoveryStatus { wallet_id }
        | ReadRequest::GetAllocationFrontiers { wallet_id }
        | ReadRequest::GetPaymentPolicy { wallet_id } => wallet_id,
        ReadRequest::VerifyRecoveredReceiveAddress {
            wallet_id,
            account_id,
            child_index,
            expected_address,
        } => {
            assert_eq!(account_id.as_slice(), id("account_id"));
            assert_eq!(child_index.to_string(), text_field(params, "child_index"));
            assert_eq!(expected_address, text_field(params, "expected_address"));
            wallet_id
        }
        ReadRequest::GetPaymentRelayContext {
            wallet_id,
            operation_id,
        }
        | ReadRequest::GetWordsReceiveOperation {
            wallet_id,
            operation_id,
        } => {
            assert_eq!(operation_id.as_slice(), id("operation_id"));
            wallet_id
        }
        ReadRequest::ListPayments { wallet_id, cursor } => {
            if let Some(cursor) = cursor {
                assert_eq!(cursor, text_field(params, "cursor"));
            }
            wallet_id
        }
        ReadRequest::GetBalance {
            wallet_id,
            account_id,
        }
        | ReadRequest::GetSyncStatus {
            wallet_id,
            account_id,
        }
        | ReadRequest::FirstFundingAddress {
            wallet_id,
            account_id,
        } => {
            assert_eq!(account_id.as_slice(), id("account_id"));
            wallet_id
        }
        ReadRequest::ListTransactions {
            wallet_id,
            account_id,
            cursor,
        }
        | ReadRequest::ListUtxos {
            wallet_id,
            account_id,
            cursor,
        } => {
            assert_eq!(account_id.as_slice(), id("account_id"));
            let Value::Object(fields) = params else {
                unreachable!()
            };
            let expected = fields
                .iter()
                .find(|(key, _)| key == "cursor")
                .map(|(_, value)| {
                    let Value::String(s) = value else {
                        panic!("cursor")
                    };
                    s
                });
            assert_eq!(cursor.as_ref(), expected);
            wallet_id
        }
        ReadRequest::ListIncomingPayments {
            wallet_id,
            account_id,
            receive_operation_id,
            cursor,
        } => {
            assert_eq!(account_id.as_slice(), id("account_id"));
            let mut params = Obj::new(params.clone()).unwrap();
            assert_eq!(
                params
                    .optional("receive_operation_id")
                    .map(identifier)
                    .transpose()
                    .unwrap(),
                *receive_operation_id
            );
            assert_eq!(
                params
                    .optional("cursor")
                    .map(fixed_hex)
                    .transpose()
                    .unwrap(),
                *cursor
            );
            wallet_id
        }
        ReadRequest::GetOperation {
            wallet_id,
            selector,
        } => {
            match selector {
                OperationSelector::ById(operation_id) => {
                    assert_eq!(operation_id.as_slice(), id("operation_id"))
                }
                OperationSelector::ByRequest {
                    effect_kind,
                    request_key,
                } => {
                    assert_eq!(effect_kind.as_str(), text_field(params, "effect_kind"));
                    assert_eq!(request_key.as_slice(), id("request_key"));
                }
            }
            wallet_id
        }
    };
    assert_eq!(wallet.as_slice(), id("wallet_id"));
}

#[test]
fn all_closed_methods_and_normalizations_match_independent_request_answers() {
    let data = fixture("requests");
    let rows = array(field(&data, "cases"));
    assert_eq!(rows.len(), 327);
    let mut methods = std::collections::BTreeSet::new();
    let mut tags = std::collections::BTreeSet::new();
    for row in rows {
        let input = text_field(row, "request_json");
        assert_wire_receipt(row, input.as_bytes());
        let result = decode_request(input.as_bytes(), profile(row));
        let id = text_field(row, "id");
        match text_field(row, "expected") {
            "ok" => {
                let request = result.unwrap_or_else(|e| panic!("{id}: {e:?}"));
                assert_eq!(request.command.method(), text_field(row, "method"));
                let parsed = json::parse(input.as_bytes(), Limits::WIRE).unwrap();
                let params = field(&parsed, "params");
                if let Command::Read(read) = &request.command {
                    assert_read_params(read, params);
                }
                if let Command::Unlock(material) = &request.command {
                    assert_eq!(
                        material.as_bytes(),
                        bytes(text_field(params, "passphrase_hex"))
                    );
                }
                assert_eq!(request.id.as_str(), text_field(&parsed, "id"));
                methods.insert(request.command.method().to_owned());
                assert!(
                    format!("{request:?}").len() < 256,
                    "request Debug is bounded/redacted"
                );
                if let Value::Object(fields) = row
                    && fields.iter().any(|(k, _)| k == "effect_tag")
                {
                    let normalized = request
                        .command
                        .normalized()
                        .unwrap()
                        .expect("frozen effect vector");
                    let tag = number(row, "effect_tag") as u16;
                    assert_eq!(normalized.effect_tag(), tag, "{id}");
                    assert_eq!(normalized.request_format(), 1);
                    assert_eq!(
                        normalized.payload(),
                        bytes(text_field(row, "canonical_payload_hex")),
                        "{id}"
                    );
                    let principal: [u8; 16] =
                        bytes(text_field(row, "principal_id")).try_into().unwrap();
                    assert_eq!(
                        normalized.binding_digest(&principal).unwrap().as_slice(),
                        bytes(text_field(row, "binding_digest")),
                        "{id}"
                    );
                    tags.insert(tag);
                } else {
                    assert!(
                        request.command.normalized().unwrap().is_none(),
                        "no effect for read/control {id}"
                    );
                }
            }
            "close" => assert!(
                matches!(result, Err(RequestError::Close)),
                "{id}: {result:?}"
            ),
            expected => {
                let Err(RequestError::Reply {
                    id: correlation,
                    code,
                }) = result
                else {
                    panic!("{id}: {result:?}")
                };
                assert_eq!(code.as_str(), expected, "{id}");
                let parsed = json::parse(input.as_bytes(), Limits::WIRE).unwrap();
                assert_eq!(correlation.as_str(), text_field(&parsed, "id"));
            }
        }
    }
    assert_eq!(methods.len(), 26);
    assert_eq!(tags.len(), 13);
}
#[test]
fn fixed_wire_json_boundaries_remain_distinct_from_schema_admission() {
    let data = fixture("json");
    for row in array(field(&data, "recipes")) {
        let args = field(row, "arguments");
        let raw = match text_field(row, "recipe") {
            "root_object_nested_arrays" => format!(
                "{{\"v\":{}0{}}}",
                "[".repeat(number(args, "containers") as usize - 1),
                "]".repeat(number(args, "containers") as usize - 1)
            )
            .into_bytes(),
            "numbered_null_members" => format!(
                "{{{}}}",
                (0..number(args, "count"))
                    .map(|i| format!("\"{i}\":null"))
                    .collect::<Vec<_>>()
                    .join(",")
            )
            .into_bytes(),
            "null_array" => format!(
                "{{\"v\":[{}]}}",
                vec!["null"; number(args, "count") as usize].join(",")
            )
            .into_bytes(),
            "multibyte_key" => format!(
                "{{\"{}{}\":null}}",
                "é".repeat(number(args, "copies_of_e_acute") as usize),
                text_field(args, "ascii_suffix")
            )
            .into_bytes(),
            "multibyte_string" => format!(
                "{{\"v\":\"{}{}\"}}",
                "é".repeat(number(args, "copies_of_e_acute") as usize),
                text_field(args, "ascii_suffix")
            )
            .into_bytes(),
            "integer_token" => {
                format!("{{\"v\":{}}}", "1".repeat(number(args, "ones") as usize)).into_bytes()
            }
            "sixteen_arrays" => format!(
                "{{{}}}",
                (0..16)
                    .map(|i| {
                        let n = if i < 15 {
                            number(args, "first15_lengths")
                        } else {
                            number(args, "last_length")
                        };
                        format!("\"{i}\":[{}]", vec!["null"; n as usize].join(","))
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            )
            .into_bytes(),
            _ => panic!("recipe"),
        };
        assert_eq!(raw.len() as u64, number(row, "bytes"));
        assert_eq!(
            crate::hash::sha256(&raw).as_slice(),
            bytes(text_field(row, "sha256"))
        );
        assert_eq!(
            json::parse(&raw, Limits::WIRE).is_ok(),
            boolean(row, "json_accepted"),
            "{}",
            text_field(row, "id")
        );
    }
    // Legacy compatibility witness: snapshot encoding retains the original
    // long escapes. New WIRE formatting uses the already-frozen short forms.
    let controls = (0..32)
        .map(|n| char::from_u32(n).unwrap())
        .collect::<String>();
    let legacy = format!(
        "\"{}\"",
        (0..32).map(|n| format!("\\u{n:04x}")).collect::<String>()
    );
    assert_eq!(
        json::encode(&Value::String(controls.clone()), Limits::SNAPSHOT).unwrap(),
        legacy.as_bytes()
    );
    let replies = fixture("replies");
    let exact = text_field(case(&replies, "valid", "all-ascii-0"), "json");
    let start = exact.find("\"id\":").unwrap() + 5;
    let token = &exact[start..];
    let short = format!("{}\"", &token[..token.find(' ').unwrap()]);
    assert_eq!(
        json::encode(&Value::String(controls), Limits::WIRE).unwrap(),
        short.as_bytes()
    );
    for row in array(field(&data, "literals")) {
        let raw = bytes(text_field(row, "hex"));
        assert_eq!(
            json::parse(&raw, Limits::WIRE).is_ok(),
            boolean(row, "json_accepted"),
            "{}",
            text_field(row, "id")
        );
        if !boolean(row, "wire_object") {
            assert!(matches!(
                decode_request(&raw, Profile::Mainnet),
                Err(RequestError::Close)
            ));
        }
    }
}

#[test]
fn owner_frontier_request_schema_matches_independent_wire_bytes() {
    use crate::wallet::ReadRequest;
    let fixture = json::parse(
        include_bytes!("../../tests/fixtures/runtime-owner-frontiers-v1.json"),
        Limits::WIRE,
    )
    .unwrap();
    let rejection = field(field(&fixture, "wire_errors"), "invalidArguments");
    for row in array(field(&fixture, "wire_request_cases")) {
        let payload = text_field(row, "payload_utf8").as_bytes();
        assert_eq!(
            bytes(text_field(row, "length_prefix_u32be_hex")),
            u32::try_from(payload.len()).unwrap().to_be_bytes(),
        );
        let profile = match text_field(row, "profile") {
            "mainnet" => Profile::Mainnet,
            "chipnet" => Profile::Chipnet,
            _ => panic!("fixture profile"),
        };
        let decoded = decode_request(payload, profile);
        match text_field(row, "decode") {
            "recognized" => {
                let request = decoded.unwrap();
                assert_eq!(request.command.method(), "get_allocation_frontiers");
                let Command::Read(read @ ReadRequest::GetAllocationFrontiers { .. }) =
                    &request.command
                else {
                    panic!("expected a frontier read");
                };
                let input = json::parse(payload, Limits::WIRE).unwrap();
                assert_read_params(read, field(&input, "params"));
                assert!(request.command.normalized().unwrap().is_none());
                assert_eq!(
                    encode_request(&request, profile).unwrap().as_bytes(),
                    payload
                );
            }
            "reply:invalidArguments" => {
                let Err(RequestError::Reply { id, code }) = decoded else {
                    panic!("expected a fixed rejection");
                };
                assert_eq!(code, RefusalCode::InvalidArguments);
                let result = encode_error_reply(
                    &id,
                    SafeError {
                        code,
                        operation_id: None,
                    },
                )
                .unwrap();
                assert_eq!(
                    result.as_bytes(),
                    text_field(rejection, "payload_utf8").as_bytes(),
                );
            }
            "close" => assert!(matches!(decoded, Err(RequestError::Close))),
            _ => panic!("fixture outcome"),
        }
    }
    // The fixture's CLI correlation is not a method-wide wire restriction.
    let other_correlation = text_field(
        case(&fixture, "wire_request_cases", "mainnet-owner"),
        "payload_utf8",
    )
    .replacen("\"cli\"", "\"owner-read\"", 1);
    let request = decode_request(other_correlation.as_bytes(), Profile::Mainnet).unwrap();
    assert_eq!(request.id.as_str(), "owner-read");
}

#[test]
fn words_receive_operation_request_uses_only_the_explicit_wallet_and_operation() {
    use crate::wallet::ReadRequest;
    let wire = br#"{"version":1,"id":"owner","method":"get_words_receive_operation","params":{"wallet_id":"10101010101010101010101010101010","operation_id":"20202020202020202020202020202020"}}"#;
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let request = decode_request(wire, profile).unwrap();
        let Command::Read(ReadRequest::GetWordsReceiveOperation {
            wallet_id,
            operation_id,
        }) = &request.command
        else {
            panic!("expected a words receive operation read");
        };
        assert_eq!(*wallet_id, [0x10; 16]);
        assert_eq!(*operation_id, [0x20; 16]);
        assert!(request.command.normalized().unwrap().is_none());
        assert_eq!(encode_request(&request, profile).unwrap().as_bytes(), wire);

        for params in [
            br#"{"wallet_id":"10101010101010101010101010101010"}"#.as_slice(),
            br#"{"wallet_id":"10101010101010101010101010101010","operation_id":"00000000000000000000000000000000"}"#,
            br#"{"wallet_id":"10101010101010101010101010101010","operation_id":"20202020202020202020202020202020","effect_kind":"create_receive_request"}"#,
        ] {
            assert!(matches!(
                request_from_params(
                    CorrelationId::new("owner").unwrap(),
                    "get_words_receive_operation",
                    params,
                    profile,
                ),
                Err(CodecError::InvalidArguments)
            ));
        }
    }
}

#[test]
fn recovered_receive_address_request_is_closed_and_profile_bound() {
    use crate::wallet::ReadRequest;
    const MAINNET: &str = "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a";
    const CHIPNET: &str = "bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvqcw003ap";
    for (profile, address, other_profile) in [
        (Profile::Mainnet, MAINNET, Profile::Chipnet),
        (Profile::Chipnet, CHIPNET, Profile::Mainnet),
    ] {
        let canonical = format!(
            concat!(
                r#"{{"version":1,"id":"owner","method":"verify_recovered_receive_address","params":{{"#,
                r#""wallet_id":"000102030405060708090a0b0c0d0e0f","account_id":"101112131415161718191a1b1c1d1e1f","#,
                r#""child_index":"0","expected_address":"{}"}}}}"#
            ),
            address
        );
        let uppercase = canonical.replace(address, &address.to_ascii_uppercase());
        for input in [&canonical, &uppercase] {
            let request = decode_request(input.as_bytes(), profile).unwrap();
            let Command::Read(read @ ReadRequest::VerifyRecoveredReceiveAddress { .. }) =
                &request.command
            else {
                panic!("expected a recovered receive address read");
            };
            let parsed = json::parse(canonical.as_bytes(), Limits::WIRE).unwrap();
            assert_read_params(read, field(&parsed, "params"));
            assert!(request.command.normalized().unwrap().is_none());
            assert_eq!(
                encode_request(&request, profile).unwrap().as_bytes(),
                canonical.as_bytes()
            );
        }
        assert_recovered_address_request_refused(&canonical, other_profile);
        for rejected in [
            canonical.replace(r#""child_index":"0""#, r#""child_index":0"#),
            canonical.replace(r#""child_index":"0""#, r#""child_index":"00""#),
            canonical.replace(r#""child_index":"0""#, r#""child_index":"2147483648""#),
            canonical.replace(r#""child_index":"0","#, ""),
            canonical.replace(r#""child_index":"0""#, r#""child_index":"0","extra":null"#),
            canonical.replace(address, address.split_once(':').unwrap().1),
        ] {
            assert_recovered_address_request_refused(&rejected, profile);
        }
    }
}

fn assert_recovered_address_request_refused(input: &str, profile: Profile) {
    assert!(matches!(
        decode_request(input.as_bytes(), profile),
        Err(RequestError::Reply {
            code: RefusalCode::InvalidArguments,
            ..
        })
    ));
}
