//! Independent version/range literals. These hypothetical account records do
//! not claim that their funding occurred in the admitted historical bodies.
use super::*;
use crate::authority::OperationDetail;
use std::{fs, path::Path};

fn bytes(text: &str) -> Vec<u8> {
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn data(name: &str) -> Vec<u8> {
    let mut b = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap();
    if b.last() == Some(&b'\n') {
        b.pop();
    }
    b
}
fn value(name: &str) -> Value {
    json::parse(&data(name), Limits::SNAPSHOT).unwrap()
}
fn field<'a>(v: &'a Value, key: &str) -> &'a Value {
    let Value::Object(rows) = v else {
        panic!("fixture object")
    };
    &rows.iter().find(|(k, _)| k == key).unwrap().1
}
fn at<'a>(v: &'a mut Value, key: &str) -> &'a mut Value {
    let Value::Object(rows) = v else {
        panic!("fixture object")
    };
    &mut rows.iter_mut().find(|(k, _)| k == key).unwrap().1
}
fn rows(v: &Value) -> &[Value] {
    let Value::Array(rows) = v else {
        panic!("fixture array")
    };
    rows
}
fn list(v: &mut Value) -> &mut Vec<Value> {
    let Value::Array(rows) = v else {
        panic!("fixture array")
    };
    rows
}
fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    let Value::String(text) = field(v, key) else {
        panic!("fixture string")
    };
    text
}
fn put(v: &mut Value, key: &str, s: impl Into<String>) {
    *at(v, key) = Value::String(s.into());
}
fn remove(v: &mut Value, key: &str) {
    let Value::Object(rows) = v else {
        panic!("fixture object")
    };
    rows.retain(|(k, _)| k != key);
}
fn profile_name(profile: Profile) -> &'static str {
    if profile == Profile::Mainnet {
        "mainnet"
    } else {
        "chipnet"
    }
}
fn snapshot(profile: Profile, prepared: bool) -> (Value, Header) {
    let name = profile_name(profile);
    let line = include_str!("../../tests/fixtures/coverage-custody-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with(&format!("coverage-{name}-snapshot3\t")))
        .unwrap();
    let cols: Vec<_> = line.split('\t').collect();
    let mut header = Header::parse(&bytes(cols[11]), profile, Kind::Snapshot).unwrap();
    if !prepared {
        header.sequence = 43;
    }
    (
        value(&format!(
            "coverage-{name}-{}-plaintext-v1.json",
            if prepared { "prepared" } else { "input" }
        )),
        header,
    )
}
fn recovery(profile: Profile) -> (Value, Header) {
    let name = profile_name(profile);
    let line = include_str!("../../tests/fixtures/coverage-custody-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with(&format!("coverage-{name}-recovery2\t")))
        .unwrap();
    let cols: Vec<_> = line.split('\t').collect();
    (
        value(&format!("coverage-{name}-recovery-plaintext-v1.json")),
        Header::parse(&bytes(cols[11]), profile, Kind::Recovery).unwrap(),
    )
}
fn decode(v: &Value, header: &Header) -> Result<State> {
    State::decode(&json::encode(v, Limits::SNAPSHOT).unwrap(), header)
}
fn watch(profile: Profile, index: u32) -> Value {
    let v = value("coverage-watch-v1.json");
    let network = if profile == Profile::Mainnet {
        "1"
    } else {
        "2"
    };
    let row = rows(field(&v, "rows"))
        .iter()
        .find(|r| field(r, "network") == &Value::Number(network.into()))
        .unwrap();
    rows(field(row, "selected"))
        .iter()
        .find(|r| text(r, "child_index") == index.to_string())
        .unwrap()
        .clone()
}
fn live(v: &mut Value) -> &mut Value {
    list(at(v, "utxos"))
        .iter_mut()
        .find(|r| text(r, "chain") == "change" && text(r, "child_index") == "63")
        .unwrap()
}
fn spent(v: &mut Value) -> &mut Value {
    for undo in list(at(v, "block_undo")) {
        for coin in list(at(undo, "spent_utxos")) {
            if text(coin, "chain") == "change" {
                return coin;
            }
        }
    }
    panic!("fixture spent change")
}
fn empty_restricted(v: &mut Value, allocated: u32, end: u32) {
    let wallet = at(v, "wallet");
    put(wallet, "change_next", allocated.to_string());
    put(wallet, "change_watch_next", end.to_string());
    *at(wallet, "authority_history_complete") = Value::Bool(false);
    *at(wallet, "discovery_complete") = Value::Bool(false);
    put(wallet, "recovery_state", "restricted");
    for key in [
        "integrations",
        "grants",
        "request_bindings",
        "operations",
        "address_allocations",
        "utxos",
        "block_undo",
        "transaction_history",
    ] {
        *at(v, key) = Value::Array(Vec::new());
    }
    let view = at(v, "chain_view");
    *at(view, "wallet_scan_tip") = Value::Null;
    *at(view, "last_peer_observation") = Value::Null;
    *at(view, "scan_complete") = Value::Bool(false);
    put(view, "availability", "unavailable");
}

#[test]
fn independent_snapshot3_recovery2_and_input_literals_roundtrip_exactly() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for prepared in [false, true] {
            let (v, h) = snapshot(profile, prepared);
            let s = decode(&v, &h).unwrap();
            assert_eq!(s.snapshot_schema(), 3);
            assert_eq!(s.change_watch_next, Some(64));
            assert_eq!(s.change_next, u32::from(prepared));
            assert_eq!(
                s.encode().unwrap(),
                json::encode(&v, Limits::SNAPSHOT).unwrap()
            );
            assert!(
                s.scan
                    .utxos
                    .iter()
                    .any(|r| r.chain == DerivationChain::Change && r.child_index == 63)
            );
            assert!(
                s.scan
                    .undo
                    .iter()
                    .flat_map(|u| &u.spent_utxos)
                    .any(|r| r.chain == DerivationChain::Change && r.child_index == 0)
            );
            assert!(
                s.allocations
                    .iter()
                    .all(|r| r.chain != DerivationChain::Change || r.index == 0)
            );
        }
        let (v, h) = recovery(profile);
        let r = Recovery::decode(&json::encode(&v, Limits::SNAPSHOT).unwrap(), &h).unwrap();
        assert_eq!(r.recovery_schema(), 2);
        assert_eq!(r.change_next, 1);
        assert_eq!(r.change_watch_end(), 64);
        assert_eq!(
            r.encode(profile).unwrap(),
            json::encode(&v, Limits::SNAPSHOT).unwrap()
        );
        let mut equal = v.clone();
        put(&mut equal, "change_watch_next", "1");
        let equal_bytes = json::encode(&equal, Limits::SNAPSHOT).unwrap();
        let equal = Recovery::decode(&equal_bytes, &h).unwrap();
        assert_eq!(equal.recovery_schema(), 2);
        assert_eq!(equal.change_watch_next, Some(equal.change_next));
        assert_eq!(equal.encode(profile).unwrap(), equal_bytes);
    }
}

#[test]
fn mnemonic_profile_roundtrips_in_authenticated_snapshot_and_recovery() {
    const PROFILE: &str = "bip44-bip39-english-24-v1";
    let network = Profile::Chipnet;
    let authenticate = |value: &Value, header: &Header| {
        let bytes = json::encode(value, Limits::SNAPSHOT).unwrap();
        let key = crate::custody::Key::derive(b"public fixture passphrase", &header.salt).unwrap();
        let sealed = key.seal(header, &bytes).unwrap();
        let actual = Header::parse(&sealed, network, header.kind).unwrap();
        let opened = key.open(&actual, &sealed).unwrap();
        assert_eq!(opened, bytes);
        (opened, actual)
    };

    let (mut snapshot, header) = snapshot(network, false);
    put(at(&mut snapshot, "wallet"), "derivation_profile", PROFILE);
    // A relabeled snapshot cannot reinterpret its retained raw-profile scripts.
    assert!(decode(&snapshot, &header).is_err());
    empty_restricted(&mut snapshot, 0, 64);
    let (snapshot_bytes, header) = authenticate(&snapshot, &header);
    let state = State::decode(&snapshot_bytes, &header).unwrap();
    assert!(matches!(state.seed, bip32::Seed::Words(_)));
    assert_eq!(state.encode().unwrap(), snapshot_bytes);

    let (mut recovery, header) = recovery(network);
    put(&mut recovery, "derivation_profile", PROFILE);
    let (recovery_bytes, header) = authenticate(&recovery, &header);
    let decoded = Recovery::decode(&recovery_bytes, &header).unwrap();
    assert!(matches!(decoded.seed, bip32::Seed::Words(_)));
    assert!(decoded.seed == state.seed);
    assert_eq!(decoded.encode(network).unwrap(), recovery_bytes);

    put(&mut recovery, "derivation_profile", "bip44-unrecognized");
    let unknown = json::encode(&recovery, Limits::SNAPSHOT).unwrap();
    assert!(Recovery::decode(&unknown, &header).is_err());
}

#[test]
fn independent_closed_format_and_range_boundaries_preserve_large_recovery_bounds() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut count = 0;
        for line in include_str!("../../tests/fixtures/coverage-boundaries-v1.tsv")
            .lines()
            .filter(|l| !l.starts_with('#'))
        {
            let c: Vec<_> = line.split('\t').collect();
            assert_eq!(c.len(), 4);
            let (mut v, mut h) = snapshot(profile, false);
            let expected = match c[0] {
                // Actual newly-supported-schema AEAD tampering is checked by
                // the owning complete-envelope test, not a second KDF suite.
                "authenticated-schema-tamper" => continue,
                "snapshot3-missing-watch" => {
                    remove(at(&mut v, "wallet"), "change_watch_next");
                    decode(&v, &h).is_ok()
                }
                "snapshot2-injected-watch" => {
                    *at(&mut v, "schema_version") = Value::Number("2".into());
                    h.plaintext_schema = 2;
                    decode(&v, &h).is_ok()
                }
                "recovery2-missing-watch" | "recovery1-injected-watch" => {
                    let (mut r, mut rh) = recovery(profile);
                    if c[0] == "recovery2-missing-watch" {
                        remove(&mut r, "change_watch_next")
                    } else {
                        *at(&mut r, "schema_version") = Value::Number("1".into());
                        rh.plaintext_schema = 1;
                    }
                    Recovery::decode(&json::encode(&r, Limits::SNAPSHOT).unwrap(), &rh).is_ok()
                }
                "allocated-exceeds-watch" => {
                    empty_restricted(&mut v, 65, 65);
                    assert!(decode(&v, &h).is_ok());
                    put(at(&mut v, "wallet"), "change_watch_next", "64");
                    decode(&v, &h).is_ok()
                }
                "equal-frontiers" => {
                    empty_restricted(&mut v, 64, 64);
                    let s = decode(&v, &h).unwrap();
                    assert_eq!(s.snapshot_schema(), 3);
                    assert!(!crate::wallet::payments::change_covered(&s));
                    assert!(
                        crate::wallet::payments::next_watched_change(&s)
                            .unwrap()
                            .is_none()
                    );
                    true
                }
                "sentinel-range" => {
                    empty_restricted(&mut v, bip32::EXHAUSTED, bip32::EXHAUSTED);
                    let s = decode(&v, &h).unwrap();
                    assert!(matches!(
                        crate::wallet::payments::next_watched_change(&s),
                        Err(crate::wallet::Error::ResourceUnavailable)
                    ));
                    assert!(s.encode().is_ok());
                    let modern = s.encode().unwrap();
                    let mut legacy = s.clone();
                    legacy.change_watch_next = None;
                    // Frozen maximum extra field size: ten decimal digits and
                    // its fixed name/delimiters. No active record is upgraded.
                    assert_eq!(modern.len() - legacy.encode().unwrap().len(), 33);
                    true
                }
                "above-sentinel" => {
                    put(at(&mut v, "wallet"), "change_watch_next", "2147483649");
                    decode(&v, &h).is_ok()
                }
                "future-live-end-minus1" => decode(&v, &h).is_ok(),
                "future-live-end" | "future-script-mismatch" => {
                    let w = watch(profile, 64);
                    let r = live(&mut v);
                    if c[0] == "future-live-end" {
                        put(r, "child_index", "64")
                    };
                    put(r, "script_hex", text(&w, "script_hex"));
                    decode(&v, &h).is_ok()
                }
                "future-undo-end-minus1" | "future-undo-end" => {
                    let index = if c[0] == "future-undo-end" { 64 } else { 63 };
                    let w = watch(profile, index);
                    let r = spent(&mut v);
                    put(r, "child_index", index.to_string());
                    put(r, "script_hex", text(&w, "script_hex"));
                    decode(&v, &h).is_ok()
                }
                "allocation-still-issued-only" => {
                    let (mut p, ph) = snapshot(profile, true);
                    let w = watch(profile, 1);
                    let a = list(at(&mut p, "address_allocations"))
                        .iter_mut()
                        .find(|r| text(r, "chain") == "change")
                        .unwrap();
                    put(a, "child_index", "1");
                    put(a, "script_hex", text(&w, "script_hex"));
                    put(a, "public_key", text(&w, "public_key"));
                    decode(&p, &ph).is_ok()
                }
                "receive-not-expanded" => {
                    let r = live(&mut v);
                    put(r, "chain", "receive");
                    put(r, "child_index", "3");
                    let network = if profile == Profile::Mainnet {
                        "1"
                    } else {
                        "2"
                    };
                    let row = include_str!("../../tests/fixtures/credential-receive-paths-v1.tsv")
                        .lines()
                        .find(|l| l.starts_with(&format!("{network}\t3\t")))
                        .unwrap();
                    put(r, "script_hex", row.split('\t').nth(3).unwrap());
                    decode(&v, &h).is_ok()
                }
                "scanner-exact-cap" | "scanner-over-cap" => {
                    let end = if c[0] == "scanner-exact-cap" {
                        65_533
                    } else {
                        65_534
                    };
                    empty_restricted(&mut v, 0, end);
                    let s = decode(&v, &h).unwrap();
                    let next = crate::wallet::payments::next_watched_change(&s);
                    if c[0] == "scanner-exact-cap" {
                        assert!(next.unwrap().is_some());
                        true
                    } else {
                        assert!(matches!(
                            next,
                            Err(crate::wallet::Error::ResourceUnavailable)
                        ));
                        false
                    }
                }
                "header-body-schema" => {
                    let legacy = value(&format!(
                        "payment-{}-current-base-plaintext-v1.json",
                        profile_name(profile)
                    ));
                    let mut legacy_header = h.clone();
                    legacy_header.sequence = 44;
                    legacy_header.plaintext_schema = 2;
                    assert!(decode(&legacy, &legacy_header).is_ok());
                    legacy_header.plaintext_schema = 3;
                    decode(&legacy, &legacy_header).is_ok()
                }
                "unknown-schema" => {
                    h.plaintext_schema = 5;
                    assert!(h.encode(1).is_ok());
                    h.plaintext_schema = 6;
                    // The checkpoint schema accepts framing, but a legacy
                    // body cannot claim restore provenance by changing its tag.
                    assert!(h.encode(1).is_ok());
                    *at(&mut v, "schema_version") = Value::Number("6".into());
                    assert!(decode(&v, &h).is_err());
                    h.plaintext_schema = 10;
                    assert!(h.encode(1).is_err());
                    h.kind = Kind::Recovery;
                    h.plaintext_schema = 3;
                    // This frozen row's Recovery3 rejection is historical:
                    // D2A accepts its header framing; body validation is separate.
                    assert!(h.encode(1).is_ok());
                    h.plaintext_schema = 5;
                    assert!(h.encode(1).is_err());
                    count += 1;
                    continue;
                }
                _ => panic!("unknown independent boundary {}", c[0]),
            };
            let accepted = c[3].starts_with("accept")
                || c[3].starts_with("format-valid")
                || c[3].starts_with("65536-");
            assert_eq!(expected, accepted, "{} {}", profile_name(profile), c[0]);
            count += 1;
        }
        assert_eq!(count, 19);
    }
}

#[test]
fn independent_full_prefix_preview_can_select_an_unallocated_watched_input() {
    let cases = value("coverage-selected-input-v1.json");
    assert_eq!(rows(field(&cases, "cases")).len(), 2);
    for case in rows(field(&cases, "cases")) {
        let profile = if field(case, "network") == &Value::Number("1".into()) {
            Profile::Mainnet
        } else {
            Profile::Chipnet
        };
        let (mut v, h) = snapshot(profile, true);
        let op = list(at(&mut v, "operations"))
            .iter_mut()
            .find(|r| text(r, "kind") == "payment")
            .unwrap();
        let old = text(op, "request_binding_digest").to_owned();
        put(op, "request_binding_digest", text(case, "binding_digest"));
        *at(at(op, "detail"), "preview") = field(case, "preview").clone();
        put(
            at(op, "detail"),
            "preview_digest",
            text(case, "preview_digest"),
        );
        let binding = list(at(&mut v, "request_bindings"))
            .iter_mut()
            .find(|r| text(r, "payload_digest") == old)
            .unwrap();
        put(
            binding,
            "canonical_payload_hex",
            text(case, "canonical_payload_hex"),
        );
        put(binding, "payload_digest", text(case, "binding_digest"));
        for a in list(at(&mut v, "address_allocations")) {
            if text(a, "request_binding_digest") == old {
                put(a, "request_binding_digest", text(case, "binding_digest"));
            }
        }
        let selected: Vec<_> = rows(field(field(case, "preview"), "inputs"))
            .iter()
            .map(|r| field(r, "outpoint").clone())
            .collect();
        let annotate = |r: &mut Value| {
            *at(r, "reserving_operation_id") = if selected.contains(field(r, "outpoint")) {
                field(field(case, "preview"), "operation_id").clone()
            } else {
                Value::Null
            };
        };
        for r in list(at(&mut v, "utxos")) {
            annotate(r);
        }
        for u in list(at(&mut v, "block_undo")) {
            for r in list(at(u, "spent_utxos")) {
                annotate(r);
            }
        }
        let expected = json::encode(&v, Limits::SNAPSHOT).unwrap();
        let s = State::decode(&expected, &h).unwrap();
        assert_eq!(s.encode().unwrap(), expected);
        let p = s
            .authority
            .operations
            .iter()
            .find_map(|o| {
                if let OperationDetail::Payment(p) = &o.detail {
                    Some(p)
                } else {
                    None
                }
            })
            .unwrap();
        let preview = p.preview.as_ref().unwrap();
        assert_eq!(
            preview.canonical_bytes().unwrap(),
            text(case, "preview_json").as_bytes()
        );
        assert_eq!(
            preview.digest().unwrap().as_slice(),
            bytes(text(case, "preview_digest"))
        );
        assert_eq!(preview.inputs.len(), 81);
        assert!(
            preview
                .inputs
                .iter()
                .any(|i| i.chain == DerivationChain::Change && i.child_index == 1)
        );
        assert!(
            !s.allocations
                .iter()
                .any(|a| a.chain == DerivationChain::Change && a.index == 1)
        );
    }
}

fn receive_scope(v: &mut Value, header: &mut Header, end: &str) {
    *at(v, "schema_version") = Value::Number("4".into());
    header.plaintext_schema = 4;
    let Value::Object(wallet) = at(v, "wallet") else {
        panic!("wallet object")
    };
    wallet.insert(5, ("receive_watch_next".into(), Value::String(end.into())));
}

#[test]
fn receive_scope_codec_accepts_unallocated_scan_paths_without_fabricating_allocations() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (mut v, mut h) = snapshot(profile, false);
        receive_scope(&mut v, &mut h, "64");
        let network = if profile == Profile::Mainnet {
            "1"
        } else {
            "2"
        };
        let literal = include_str!("../../tests/fixtures/credential-receive-paths-v1.tsv")
            .lines()
            .find(|line| line.starts_with(&format!("{network}\t3\t")))
            .unwrap();
        let script = literal.split('\t').nth(3).unwrap();
        for undo in [false, true] {
            let coin = if undo { spent(&mut v) } else { live(&mut v) };
            put(coin, "chain", "receive");
            put(coin, "child_index", "3");
            put(coin, "script_hex", script);
        }
        let expected = json::encode(&v, Limits::SNAPSHOT).unwrap();
        let state = State::decode(&expected, &h).unwrap();
        assert_eq!(state.snapshot_schema(), 4);
        assert_eq!((state.receive_next, state.receive_watch_end()), (3, 64));
        assert_eq!(state.encode().unwrap(), expected);
        assert!(
            state
                .scan
                .utxos
                .iter()
                .any(|coin| { coin.chain == DerivationChain::Receive && coin.child_index == 3 })
        );
        assert!(state.allocations.iter().all(|allocation| {
            allocation.chain != DerivationChain::Receive || allocation.index < 3
        }));
        for undo in [false, true] {
            let (mut one, mut header) = snapshot(profile, false);
            receive_scope(&mut one, &mut header, "3");
            let coin = if undo {
                spent(&mut one)
            } else {
                live(&mut one)
            };
            put(coin, "chain", "receive");
            put(coin, "child_index", "3");
            put(coin, "script_hex", script);
            assert!(
                decode(&one, &header).is_err(),
                "each live/undo path respects its exclusive watched end"
            );
        }
        for value in [
            Value::Null,
            Value::String("2".into()),
            Value::String("2147483649".into()),
            Value::String("064".into()),
        ] {
            let mut bad = v.clone();
            *at(at(&mut bad, "wallet"), "receive_watch_next") = value;
            assert!(decode(&bad, &h).is_err());
        }
        let mut end = v.clone();
        put(at(&mut end, "wallet"), "receive_watch_next", "3");
        assert!(
            decode(&end, &h).is_err(),
            "watch end is exclusive for live and undo paths"
        );
        let mut missing = v.clone();
        remove(at(&mut missing, "wallet"), "receive_watch_next");
        assert!(decode(&missing, &h).is_err());
        let mut legacy = h.clone();
        legacy.plaintext_schema = 3;
        *at(&mut v, "schema_version") = Value::Number("3".into());
        assert!(
            decode(&v, &legacy).is_err(),
            "legacy schema does not silently accept new scope"
        );
        let (mut nullable, mut header) = snapshot(profile, false);
        empty_restricted(&mut nullable, 0, 64);
        receive_scope(&mut nullable, &mut header, "64");
        *at(at(&mut nullable, "wallet"), "change_watch_next") = Value::Null;
        let expected = json::encode(&nullable, Limits::SNAPSHOT).unwrap();
        let state = State::decode(&expected, &header).unwrap();
        assert_eq!(state.change_watch_next, None);
        assert_eq!(state.encode().unwrap(), expected);
    }
}

#[test]
fn recovery4_codec_keeps_receive_scope_and_optional_change_scope_with_policy() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for (policy, revision) in [
            ("autonomous", "1"),
            ("approvalRequired", "2"),
            ("autonomous", "3"),
        ] {
            for change in [Value::Null, Value::String("64".into())] {
                let (mut v, mut h) = recovery(profile);
                *at(&mut v, "schema_version") = Value::Number("4".into());
                h.plaintext_schema = 4;
                let Value::Object(fields) = &mut v else {
                    panic!("recovery object")
                };
                fields.insert(6, ("receive_watch_next".into(), Value::String("64".into())));
                fields.insert(9, ("default_policy".into(), Value::String(policy.into())));
                fields.insert(
                    10,
                    ("policy_revision".into(), Value::String(revision.into())),
                );
                *at(&mut v, "change_watch_next") = change.clone();
                let encoded = json::encode(&v, Limits::SNAPSHOT).unwrap();
                let restored = Recovery::decode(&encoded, &h).unwrap();
                assert_eq!(restored.recovery_schema(), 4);
                assert_eq!(
                    (restored.receive_next, restored.receive_watch_end()),
                    (3, 64)
                );
                assert_eq!(restored.change_watch_next.is_none(), change == Value::Null);
                assert_eq!(restored.encode(profile).unwrap(), encoded);
                for value in [
                    Value::Null,
                    Value::String("2".into()),
                    Value::String("2147483649".into()),
                ] {
                    let mut bad = v.clone();
                    *at(&mut bad, "receive_watch_next") = value;
                    assert!(
                        Recovery::decode(&json::encode(&bad, Limits::SNAPSHOT).unwrap(), &h)
                            .is_err()
                    );
                }
                let mut missing = v.clone();
                remove(&mut missing, "change_watch_next");
                assert!(
                    Recovery::decode(&json::encode(&missing, Limits::SNAPSHOT).unwrap(), &h)
                        .is_err()
                );
                let mut maximum = v.clone();
                put(&mut maximum, "receive_watch_next", "2147483648");
                let bound = json::encode(&maximum, Limits::SNAPSHOT).unwrap();
                assert_eq!(
                    Recovery::decode(&bound, &h)
                        .unwrap()
                        .encode(profile)
                        .unwrap(),
                    bound
                );
            }
        }
    }
}
