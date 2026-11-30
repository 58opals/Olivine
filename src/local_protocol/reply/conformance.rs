//! Exact local DATA/error envelopes and real typed owner-client decoding.
//! Values are synthetic codec data, never proof of delivery/authorization.
use super::super::conformance as oracle;
use super::*;

#[test]
fn setup_status_reads_scoped_legacy_and_current_peer_diagnostics() {
    let wallet = [1; 16];
    let account = [2; 16];
    let response = |notice: Option<Value>| {
        let mut fields = vec![
            ("wallet_id".into(), hex(&wallet)),
            ("account_id".into(), hex(&account)),
            ("network".into(), Value::Number("2".into())),
            ("view".into(), Value::Object(vec![])),
        ];
        fields.extend(notice.map(|value| ("peer_error".into(), value)));
        Reply {
            id: CorrelationId::new("status").unwrap(),
            outcome: Outcome::Success(Value::Object(fields)),
        }
    };
    for (code, expected) in [
        ("networkUnreachable", PeerError::NetworkUnreachable),
        (
            "nativeConnectionRefused",
            PeerError::NativeConnectionRefused,
        ),
        ("httpsHelperMissing", PeerError::HttpsHelperMissing),
        (
            "httpsCertificateVerificationFailed",
            PeerError::HttpsCertificateVerificationFailed,
        ),
        ("httpsTrustUnavailable", PeerError::HttpsTrustUnavailable),
        (
            "httpsConnectionTimedOut",
            PeerError::HttpsConnectionTimedOut,
        ),
        ("httpsProxyTimedOut", PeerError::HttpsProxyTimedOut),
        (
            "httpsSourceDisagreement",
            PeerError::HttpsSourceDisagreement,
        ),
    ] {
        let reply = || response(Some(string(code)));
        assert!(
            matches!(reply().into_setup_peer_error(wallet, account, Profile::Chipnet), Ok(Some(reason)) if reason == expected)
        );
        assert!(
            reply()
                .into_setup_peer_error(wallet, account, Profile::Mainnet)
                .is_err()
        );
    }
    assert!(matches!(
        response(None).into_setup_peer_error(wallet, account, Profile::Chipnet),
        Ok(None)
    ));
    assert!(
        response(Some(string("unrecognized")))
            .into_setup_peer_error(wallet, account, Profile::Chipnet)
            .is_err()
    );
}

#[test]
fn setup_status_requires_matching_recovery_scope_before_displaying_a_subtotal() {
    let wallet = [1; 16];
    let account = [2; 16];
    let point = |height, hash| object([("height", string(height)), ("hash", hex(&[hash; 32]))]);
    let response = |complete, scanned, ends, subtotal: Option<&str>| {
        let mut fields = vec![
            ("wallet_id".into(), hex(&wallet)),
            ("account_id".into(), hex(&account)),
            ("network".into(), profile_value(Profile::Chipnet)),
            (
                "view".into(),
                object([
                    ("selected_tip", point("115", 1)),
                    ("scan_tip", scanned),
                    ("observed_at_utc", Value::Null),
                    ("scan_complete", Value::Bool(complete)),
                    ("spend_ready", Value::Bool(false)),
                    ("blocker", string("recoveryRequired")),
                ]),
            ),
            ("confirmed_sat".into(), Value::Null),
            ("immature_sat".into(), Value::Null),
            ("reserved_sat".into(), Value::Null),
            ("spendable_sat".into(), Value::Null),
            ("unsupported_token_sat".into(), Value::Null),
            ("unsupported_token_output_count".into(), Value::Null),
        ];
        if let Some((receive_end, change_end)) = ends {
            fields.push((
                "recovery_scan".into(),
                object([
                    ("first_block", point("10", 3)),
                    ("receive_end_exclusive", string(receive_end)),
                    ("change_end_exclusive", string(change_end)),
                    (
                        "confirmed_in_range_sat",
                        subtotal.map_or(Value::Null, string),
                    ),
                ]),
            ));
        }
        Reply {
            id: CorrelationId::new("status").unwrap(),
            outcome: Outcome::Success(Value::Object(fields)),
        }
    };
    let inspect =
        |reply: Reply| reply.into_setup_recovery_balance(wallet, account, Profile::Chipnet);
    assert_eq!(inspect(response(false, Value::Null, None, None)), Ok(None));
    assert_eq!(
        inspect(response(false, point("114", 2), Some(("64", "64")), None)),
        Ok(Some(SetupRecoveryBalance::Pending)),
    );
    let verified = || response(true, point("115", 1), Some(("64", "64")), Some("15781"));
    assert_eq!(
        inspect(verified()),
        Ok(Some(SetupRecoveryBalance::Verified {
            confirmed_sat: 15_781,
            first_height: 10,
            last_height: 115,
            receive_end: 64,
            change_end: 64,
        })),
    );
    assert!(
        verified()
            .into_setup_recovery_balance(wallet, [0; 16], Profile::Chipnet)
            .is_err()
    );
    assert!(
        inspect(response(
            true,
            point("115", 2),
            Some(("64", "64")),
            Some("15781")
        ))
        .is_err()
    );
    assert!(
        inspect(response(
            true,
            point("115", 1),
            Some(("65536", "64")),
            Some("15781")
        ))
        .is_err()
    );
    assert!(
        inspect(response(
            false,
            point("114", 2),
            Some(("64", "64")),
            Some("15781")
        ))
        .is_err()
    );
    assert_eq!(
        inspect(response(
            false,
            point("114", 2),
            Some(("65536", "65536")),
            None
        )),
        Ok(Some(SetupRecoveryBalance::Pending)),
    );
    assert_eq!(
        inspect(response(
            true,
            point("115", 1),
            Some(("65536", "65536")),
            Some("15781")
        )),
        Ok(Some(SetupRecoveryBalance::Verified {
            confirmed_sat: 15_781,
            first_height: 10,
            last_height: 115,
            receive_end: 65_536,
            change_end: 65_536,
        })),
    );
}

#[test]
fn export_receipts_are_closed_canonical_public_data_with_zero_hashes_allowed() {
    let bytes = include_bytes!("../../../tests/fixtures/runtime-owner-export-replies-v1.json");
    assert_eq!(
        crate::hash::sha256(bytes).as_slice(),
        oracle::bytes("cbe022711a28aefd2390e9b0ecb3ab103a4e1fac4771abcc45413675e2711c24")
    );
    let data = json::parse(bytes, Limits::SNAPSHOT).unwrap();
    let rows = oracle::array(oracle::field(&data, "cases"));
    assert_eq!(rows.len(), 50);
    let mut accepted = 0;
    for row in rows {
        let id = oracle::text_field(row, "id");
        let raw = oracle::bytes(oracle::text_field(row, "payload_hex"));
        let result = decode_reply(&raw).and_then(Reply::into_recovery_receipt);
        if oracle::text_field(row, "typed_export_expected") != "ok" {
            assert_eq!(result, Err(CodecError::InvalidArguments), "{id}");
            continue;
        }
        accepted += 1;
        let receipt = result.unwrap();
        let expected = oracle::field(row, "decoded_receipt");
        assert_eq!(
            receipt.filename,
            oracle::text_field(expected, "filename"),
            "{id}"
        );
        assert_eq!(
            receipt.source_sequence.to_string(),
            oracle::text_field(expected, "source_sequence"),
            "{id}"
        );
        assert_eq!(
            receipt.source_snapshot_hash.as_slice(),
            oracle::bytes(oracle::text_field(expected, "source_snapshot_hash")),
            "{id}"
        );
        assert_eq!(
            receipt.package_hash.as_slice(),
            oracle::bytes(oracle::text_field(expected, "package_hash")),
            "{id}"
        );
        assert!(!receipt.authority_history_complete);
        let encoded =
            encode_export_recovery_reply(&CorrelationId::new("cli").unwrap(), &receipt).unwrap();
        assert_eq!(encoded.as_bytes(), raw, "{id}");
        let mut frame = (raw.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&raw);
        assert_eq!(
            frame,
            oracle::bytes(oracle::text_field(row, "frame_hex")),
            "{id}"
        );
        assert_eq!(
            crate::hash::sha256(&frame).as_slice(),
            oracle::bytes(oracle::text_field(row, "frame_sha256")),
            "{id}"
        );
    }
    assert_eq!(accepted, 5);
    let formatter = oracle::array(oracle::field(&data, "cli_formatter_cases"));
    assert_eq!(formatter.len(), 3);
    for row in formatter {
        let receipt = export_receipt_data(oracle::field(row, "receipt").clone()).unwrap();
        let frame =
            encode_export_recovery_reply(&CorrelationId::new("cli").unwrap(), &receipt).unwrap();
        let mut public = decode_reply(frame.as_bytes())
            .unwrap()
            .into_public_json()
            .unwrap();
        public.push(b'\n');
        assert_eq!(public, oracle::bytes(oracle::text_field(row, "stdout_hex")));
        for invalid in [
            RecoveryReceipt {
                source_sequence: 0,
                ..receipt.clone()
            },
            RecoveryReceipt {
                authority_history_complete: true,
                ..receipt.clone()
            },
            RecoveryReceipt {
                filename: "wallet.oliv".into(),
                ..receipt
            },
        ] {
            assert!(matches!(
                encode_export_recovery_reply(&CorrelationId::new("cli").unwrap(), &invalid),
                Err(CodecError::InvalidArguments)
            ));
        }
    }
}

fn optional_id(v: &Value) -> Option<[u8; 16]> {
    if *v == Value::Null {
        None
    } else {
        let Value::String(s) = v else { panic!("id") };
        Some(oracle::bytes(s).try_into().unwrap())
    }
}
fn profile(data: &Value) -> Profile {
    match oracle::number(data, "network") {
        1 => Profile::Mainnet,
        2 => Profile::Chipnet,
        _ => panic!("profile"),
    }
}
fn status(data: &Value) -> OwnerStatus {
    OwnerStatus {
        process_state: match oracle::text_field(data, "process_state") {
            "locked" => ProcessState::Locked,
            "unlocking" => ProcessState::Unlocking,
            "unlocked" => ProcessState::Unlocked,
            "locking" => ProcessState::Locking,
            "stopping" => ProcessState::Stopping,
            _ => panic!("state"),
        },
        profile: profile(data),
        wallet_id: optional_id(oracle::field(data, "wallet_id")),
        recovery_generation: optional_id(oracle::field(data, "recovery_generation")),
    }
}
fn assert_wire(row: &Value, frame: &Frame) {
    let payload = oracle::text_field(row, "json").as_bytes();
    assert_eq!(
        frame.as_bytes(),
        payload,
        "{}",
        oracle::text_field(row, "id")
    );
    let mut raw = (payload.len() as u32).to_be_bytes().to_vec();
    raw.extend(payload);
    assert_eq!(raw, oracle::bytes(oracle::text_field(row, "frame_hex")));
    assert_eq!(
        crate::hash::sha256(&raw).as_slice(),
        oracle::bytes(oracle::text_field(row, "frame_sha256"))
    );
}
#[test]
fn all_safe_codes_and_owner_or_public_data_have_exact_local_envelopes() {
    let data = oracle::fixture("replies");
    let rows = oracle::array(oracle::field(&data, "valid"));
    assert_eq!(rows.len(), 75);
    for row in rows {
        let expected = oracle::text_field(row, "json");
        let correlation = CorrelationId::new(oracle::text_field(row, "correlation_id")).unwrap();
        let kind = oracle::text_field(row, "kind");
        let frame = match kind {
            "error" => {
                let code = RefusalCode::try_from(oracle::text_field(row, "code")).unwrap();
                let operation_id = optional_id(oracle::field(row, "operation_id"));
                let reply = decode_reply(expected.as_bytes()).unwrap();
                assert_eq!(reply.error(), Some(SafeError { code, operation_id }));
                assert_eq!(
                    safe_message(code),
                    oracle::text_field(
                        oracle::field(
                            &json::parse(expected.as_bytes(), Limits::WIRE).unwrap(),
                            "error"
                        ),
                        "message"
                    )
                );
                encode_error_reply(&correlation, SafeError { code, operation_id }).unwrap()
            }
            "process_status" => {
                let original = status(oracle::field(row, "data"));
                assert_eq!(
                    decode_reply(expected.as_bytes())
                        .unwrap()
                        .into_owner_status()
                        .unwrap(),
                    original
                );
                encode_owner_status_reply(&correlation, original).unwrap()
            }
            "credential_issue" => {
                let issue = decode_reply(expected.as_bytes())
                    .unwrap()
                    .into_credential_issue()
                    .unwrap();
                let d = oracle::field(row, "data");
                assert_eq!(
                    issue.integration_id,
                    optional_id(oracle::field(d, "integration_id")).unwrap()
                );
                assert_eq!(issue.grant_id, issue.integration_id);
                assert_eq!(issue.credential_generation, 7);
                if oracle::text_field(d, "credential_delivery") == "consumed" {
                    assert!(issue.credential_key.is_none());
                } else {
                    assert_eq!(issue.credential_key.as_ref().unwrap().as_bytes(), &[0; 32]);
                }
                encode_credential_reply(&correlation, &issue).unwrap()
            }
            "revoke_ack" => {
                let ack = decode_reply(expected.as_bytes())
                    .unwrap()
                    .into_acknowledged()
                    .unwrap();
                assert_eq!(ack.resulting_revision, 9);
                let nullable = decode_reply(expected.as_bytes())
                    .unwrap()
                    .into_owner_acknowledged()
                    .unwrap();
                assert_eq!(nullable.target_id, Some(ack.target_id));
                assert_eq!(
                    encode_owner_acknowledged_reply(&correlation, nullable)
                        .unwrap()
                        .as_bytes(),
                    expected.as_bytes()
                );
                encode_acknowledged_reply(&correlation, ack).unwrap()
            }
            "read" | "operation" => {
                encode_data_reply(&correlation, oracle::field(row, "data").clone()).unwrap()
            }
            _ => panic!("reply kind"),
        };
        assert_wire(row, &frame);
        let parsed = json::parse(expected.as_bytes(), Limits::WIRE).unwrap();
        let public = if kind == "error" {
            object([
                ("ok", Value::Bool(false)),
                ("error", oracle::field(&parsed, "error").clone()),
            ])
        } else {
            object([
                ("ok", Value::Bool(true)),
                ("data", oracle::field(&parsed, "result").clone()),
            ])
        };
        let reply = decode_reply(expected.as_bytes()).unwrap();
        assert_eq!(reply.id().as_str(), correlation.as_str());
        assert_eq!(
            reply.into_public_json().unwrap(),
            json::encode(&public, Limits::WIRE).unwrap()
        );
    }
    // The actual opaque public read-result accessor composes with the local
    // encoder; the private generic helper above owns the broader byte matrix.
    for row in rows.iter().filter(|r| {
        oracle::text_field(r, "id").starts_with("operation-")
            && oracle::text_field(r, "id").ends_with("sync-only")
    }) {
        let data = oracle::field(oracle::field(row, "data"), "operation");
        let p = match oracle::number(data, "network") {
            1 => Profile::Mainnet,
            2 => Profile::Chipnet,
            _ => unreachable!(),
        };
        let point = oracle::field(data, "requested_from");
        let read = ReadResponse::from_sync_operation(
            oracle::bytes("101112131415161718191a1b1c1d1e1f")
                .try_into()
                .unwrap(),
            crate::wallet::SyncOperationView {
                operation_id: optional_id(oracle::field(data, "operation_id")).unwrap(),
                account_id: optional_id(oracle::field(data, "account_id")).unwrap(),
                network: p,
                request_key: oracle::bytes(oracle::text_field(data, "request_key"))
                    .try_into()
                    .unwrap(),
                state: crate::authority::SyncState::Queued,
                requested_from: Some(crate::wallet::ChainPoint {
                    height: oracle::text_field(point, "height").parse().unwrap(),
                    hash: oracle::bytes(oracle::text_field(point, "hash"))
                        .try_into()
                        .unwrap(),
                }),
                target_tip: None,
                completed_tip: None,
                blocker: None,
            },
        );
        assert_wire(
            row,
            &encode_read_reply(&CorrelationId::new("r").unwrap(), read).unwrap(),
        );
    }
}

#[test]
fn policy_null_target_acknowledgments_match_frozen_frames_and_keep_revoke_strict() {
    let data = json::parse(
        include_bytes!("../../../tests/fixtures/policy-transcripts-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    for row in oracle::array(oracle::field(&data, "cases")) {
        let blob = oracle::field(row, "response");
        let raw = crate::wallet_state::fixture_support::reference_blob(blob).unwrap();
        assert_eq!(
            u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize,
            raw.len() - 4
        );
        let expected = &raw[4..];
        let parsed = decode_reply(expected).unwrap();
        if oracle::field(row, "response_data") == &Value::Null {
            let error = parsed.error().unwrap();
            assert_eq!(error.code, RefusalCode::StaleState);
            assert_eq!(error.message(), "State has changed.");
            assert_eq!(error.operation_id, None);
            assert_eq!(
                encode_error_reply(parsed.id(), error).unwrap().as_bytes(),
                expected
            );
        } else {
            let correlation = parsed.id().clone();
            let acknowledgment = parsed.into_owner_acknowledged().unwrap();
            assert_eq!(acknowledgment.target_id, None);
            assert_eq!(
                acknowledgment.resulting_revision.to_string(),
                oracle::text_field(row, "expected_revision_after")
            );
            assert_eq!(
                encode_owner_acknowledged_reply(&correlation, acknowledgment)
                    .unwrap()
                    .as_bytes(),
                expected
            );
            assert!(decode_reply(expected).unwrap().into_acknowledged().is_err());
        }
    }
    for malformed in [
        r#"{"target_id":null,"resulting_revision":"0"}"#,
        r#"{"target_id":null,"resulting_revision":"01"}"#,
        r#"{"target_id":null,"resulting_revision":null}"#,
        r#"{"target_id":"00000000000000000000000000000000","resulting_revision":"2"}"#,
        r#"{"target_id":null,"resulting_revision":"2","extra":null}"#,
    ] {
        let raw = format!(r#"{{"version":1,"id":"r","result":{malformed}}}"#);
        assert!(
            decode_reply(raw.as_bytes())
                .unwrap()
                .into_owner_acknowledged()
                .is_err()
        );
    }
    for acknowledgment in [
        OwnerAcknowledged {
            target_id: Some([0; 16]),
            resulting_revision: 2,
        },
        OwnerAcknowledged {
            target_id: None,
            resulting_revision: 0,
        },
    ] {
        assert!(
            encode_owner_acknowledged_reply(&CorrelationId::new("r").unwrap(), acknowledgment)
                .is_err()
        );
    }
}
#[test]
fn typed_owner_decoders_refuse_the_independent_invalid_shapes() {
    let data = oracle::fixture("replies");
    let rows = oracle::array(oracle::field(&data, "invalid_owner_data"));
    assert_eq!(rows.len(), 7);
    for row in rows {
        let raw = json::encode(
            &object([
                ("version", Value::Number("1".into())),
                ("id", string("r")),
                ("result", oracle::field(row, "data").clone()),
            ]),
            Limits::WIRE,
        )
        .unwrap();
        let reply = decode_reply(&raw).unwrap();
        match oracle::text_field(row, "kind") {
            "process_status" => {
                assert!(reply.into_owner_status().is_err());
                assert!(
                    encode_owner_status_reply(
                        &CorrelationId::new("r").unwrap(),
                        status(oracle::field(row, "data"))
                    )
                    .is_err()
                );
            }
            "credential_issue" => assert!(reply.into_credential_issue().is_err()),
            _ => panic!("owner kind"),
        }
    }
}
#[test]
fn exact_maximum_logical_output_is_framed_and_one_over_is_refused_before_any_frame() {
    let data = oracle::fixture("json");
    for row in oracle::array(oracle::field(&data, "output_recipes")) {
        let lengths = oracle::array(oracle::field(row, "string_lengths"));
        let fields = lengths
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let Value::Number(n) = v else {
                    panic!("length")
                };
                (
                    ((b'a' + i as u8) as char).to_string(),
                    string("x".repeat(n.parse().unwrap())),
                )
            })
            .collect();
        let value = Value::Object(fields);
        let result = encode_data_reply(&CorrelationId::new("r").unwrap(), value);
        if oracle::text_field(row, "expected") == "ok" {
            let frame = result.unwrap();
            assert_eq!(
                frame.as_bytes().len() as u64,
                oracle::number(row, "payload_bytes")
            );
            assert_eq!(
                crate::hash::sha256(frame.as_bytes()).as_slice(),
                oracle::bytes(oracle::text_field(row, "payload_sha256"))
            );
            assert!(decode_reply(frame.as_bytes()).is_ok());
        } else {
            assert!(matches!(result, Err(CodecError::UnsupportedData)));
        }
    }
}

#[test]
fn clients_reject_ambiguous_error_envelopes_and_unknown_owner_members() {
    let data = oracle::fixture("replies");
    let rows = oracle::array(oracle::field(&data, "invalid_replies"));
    assert_eq!(rows.len(), 15);
    for row in rows {
        let raw = oracle::text_field(row, "json").as_bytes();
        let result = decode_reply(raw);
        match oracle::text_field(row, "kind") {
            "reply" => assert!(
                matches!(result, Err(CodecError::InvalidArguments)),
                "{}",
                oracle::text_field(row, "id")
            ),
            "process_status" => assert!(result.unwrap().into_owner_status().is_err()),
            "credential_issue" => assert!(result.unwrap().into_credential_issue().is_err()),
            "revoke_ack" => assert!(result.unwrap().into_acknowledged().is_err()),
            _ => unreachable!(),
        }
    }
}
