//! Independent logical-state literals; every credential and seed is public fixture data.
use super::*;
use crate::custody::Kind;

fn fixture(profile: Profile) -> (&'static [u8], Header) {
    let (case, plaintext): (&str, &[u8]) = match profile {
        Profile::Mainnet => (
            "mainnet-snapshot\t",
            include_bytes!("../../tests/fixtures/authority-mainnet-plaintext-v1.json"),
        ),
        Profile::Chipnet => (
            "chipnet-snapshot\t",
            include_bytes!("../../tests/fixtures/authority-chipnet-plaintext-v1.json"),
        ),
    };
    let line = include_str!("../../tests/fixtures/custody-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with(case))
        .unwrap();
    let columns: Vec<_> = line.split('\t').collect();
    let envelope: Vec<_> = columns[11]
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let mut header = Header::parse(&envelope, profile, Kind::Snapshot).unwrap();
    header.sequence = 9;
    header.plaintext_schema = 2;
    (plaintext.strip_suffix(b"\n").unwrap(), header)
}

fn at<'a>(value: &'a mut Value, path: &str) -> &'a mut Value {
    let mut current = value;
    for component in path.split('/') {
        current = match current {
            Value::Object(fields) => {
                &mut fields
                    .iter_mut()
                    .find(|(name, _)| name == component)
                    .unwrap()
                    .1
            }
            Value::Array(rows) => &mut rows[component.parse::<usize>().unwrap()],
            _ => panic!("non-container in fixture path {path}"),
        };
    }
    current
}

fn mutation(value: &mut Value, action: &str, path: &str, replacement: Value) {
    let target = at(value, path);
    if action == "replace" {
        *target = replacement;
        return;
    }
    let Value::Array(rows) = target else {
        panic!("fixture action {action} requires array")
    };
    match action {
        "swap" => {
            let Value::Array(indices) = replacement else {
                panic!("swap requires indices")
            };
            let index = |value: &Value| match value {
                Value::Number(text) => text.parse::<usize>().unwrap(),
                _ => panic!("index requires number"),
            };
            rows.swap(index(&indices[0]), index(&indices[1]));
        }
        "remove" | "duplicate" => {
            let Value::Number(index) = replacement else {
                panic!("index requires number")
            };
            let index = index.parse::<usize>().unwrap();
            if action == "remove" {
                rows.remove(index);
            } else {
                rows.insert(index, rows[index].clone());
            }
        }
        _ => panic!("unknown fixture action {action}"),
    }
}

fn member<'a>(value: &'a Value, name: &str) -> &'a Value {
    let Value::Object(fields) = value else {
        panic!("expected fixture object")
    };
    &fields.iter().find(|(key, _)| key == name).unwrap().1
}

fn text(value: &Value) -> &str {
    match value {
        Value::String(text) => text,
        _ => panic!("expected fixture string"),
    }
}

#[test]
fn independent_thirteen_tag_inventory_remains_bound_to_reference() {
    let reference = json::parse(
        include_bytes!("../../Documentation/References/interfaces.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let Value::Array(vectors) = member(&reference, "request_binding_vectors") else {
        panic!("expected request vector inventory")
    };
    assert_eq!(vectors.len(), 13);
    let rows: Vec<Vec<_>> = include_str!("../../tests/fixtures/authority-request-digests-v1.tsv")
        .lines()
        .skip(1)
        .map(|line| line.split('\t').collect())
        .collect();
    assert_eq!(rows.len(), 21);
    for (literal, vector) in rows.iter().take(13).zip(vectors) {
        assert_eq!(literal.len(), 9);
        for (index, key) in [
            (0, "id"),
            (1, "wallet_id"),
            (2, "principal_id"),
            (4, "request_key"),
            (6, "canonical_payload_hex"),
            (7, "binding_preimage_hex"),
            (8, "binding_digest"),
        ] {
            assert_eq!(literal[index], text(member(vector, key)), "{key}");
        }
        for (index, key) in [(3, "effect_tag"), (5, "request_format")] {
            let Value::Number(expected) = member(vector, key) else {
                panic!("expected reference integer")
            };
            assert_eq!(literal[index], expected);
        }
    }
}

#[test]
fn definitive_no_effect_results_retain_every_tag_without_payment_authority() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (plaintext, header) = fixture(profile);
        let mut logical = json::parse(plaintext, Limits::SNAPSHOT).unwrap();
        let Value::Array(bindings) = at(&mut logical, "request_bindings") else {
            panic!("expected bindings")
        };
        let mut count = 0;
        for line in include_str!("../../tests/fixtures/authority-refused-results-v1.tsv")
            .lines()
            .skip(1)
        {
            let columns: Vec<_> = line.split('\t').collect();
            assert_eq!(columns.len(), 3);
            if columns[1].parse::<u32>().unwrap() == network(profile) {
                bindings.push(json::parse(columns[2].as_bytes(), Limits::SNAPSHOT).unwrap());
                count += 1;
            }
        }
        assert_eq!(count, 13);
        // Fixed-width lowercase hex has decoded-byte order. Tags have numeric order.
        bindings.sort_by_cached_key(|binding| {
            (
                text(member(binding, "principal_id")).to_owned(),
                text(member(binding, "effect_tag")).parse::<u16>().unwrap(),
                text(member(binding, "request_key")).to_owned(),
            )
        });
        let expected = json::encode(&logical, Limits::SNAPSHOT).unwrap();
        let state = State::decode(&expected, &header).unwrap();
        assert_eq!(state.encode().unwrap(), expected);
        assert_eq!(state.allocations.len(), 3);
        assert!(state.scan.scan_tip.is_none());
    }
}

#[test]
fn independent_both_network_authority_records_reserialize_exactly() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (plaintext, header) = fixture(profile);
        let state = State::decode(plaintext, &header).expect("independent canonical state");
        assert_eq!(state.encode().unwrap(), plaintext);
        assert_eq!(state.allocations.len(), 3);
        assert_eq!(state.receive_next, 3);
        assert!(state.scan.scan_tip.is_none());
        assert!(!state.scan.complete());
        assert_eq!(state.availability, Availability::Unavailable);
    }
}

#[test]
fn faster_chipnet_wallet_round_trips_only_the_closed_chain_view_variant() {
    const V1: &str = r#""rule_profile_id":"olivine-bch-agent-chain-v1""#;
    const V2: &str = r#""rule_profile_id":"olivine-bch-agent-chain-v2""#;
    const MARKER: &str = r#","chipnet_activation_height":"325700""#;
    let (base, header) = fixture(Profile::Chipnet);
    const CHECKPOINT_TIP: &str = r#""selected_tip":{"height":"325627""#;
    const LATER_TIP: &str = r#""selected_tip":{"height":"325710""#;
    let legacy = std::str::from_utf8(base)
        .unwrap()
        .replacen(CHECKPOINT_TIP, LATER_TIP, 1);
    assert!(legacy.contains(LATER_TIP));
    let legacy_state = State::decode(legacy.as_bytes(), &header).unwrap();
    assert_eq!(legacy_state.scan.chipnet_activation_height, None);
    assert_eq!(legacy_state.encode().unwrap(), legacy.as_bytes());

    // Literal projection over an independent snapshot. No authority history or
    // enclosing custody schema changes to carry this branch context.
    let faster = legacy.replacen(V1, &format!("{V2}{MARKER}"), 1);
    let mut state = State::decode(faster.as_bytes(), &header).unwrap();
    assert_eq!(state.scan.chipnet_activation_height, Some(325_700));
    assert_eq!(state.encode().unwrap(), faster.as_bytes());
    state.scan.reset();
    assert_eq!(state.encode().unwrap(), faster.as_bytes());

    for malformed in [
        faster.replace(MARKER, ""),
        faster.replace(V2, V1),
        faster.replace(V2, r#""rule_profile_id":"olivine-bch-agent-chain-v3""#),
        faster.replace(MARKER, r#","chipnet_activation_height":325700"#),
        faster.replace(MARKER, r#","chipnet_activation_height":"0325700""#),
        faster.replace(MARKER, r#","chipnet_activation_height":"325627""#),
        faster.replace(MARKER, r#","chipnet_activation_height":"325711""#),
    ] {
        assert!(State::decode(malformed.as_bytes(), &header).is_err());
    }
    let (mainnet, header) = fixture(Profile::Mainnet);
    let mainnet = std::str::from_utf8(mainnet)
        .unwrap()
        .replacen(
            r#""selected_tip":{"height":"970892""#,
            r#""selected_tip":{"height":"970902""#,
            1,
        )
        .replacen(
            V1,
            &format!(r#"{V2},"chipnet_activation_height":"970900""#),
            1,
        );
    assert!(State::decode(mainnet.as_bytes(), &header).is_err());
}

#[test]
fn elapsed_grant_expiry_does_not_invent_a_retirement_transition_on_decode() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (plaintext, header) = fixture(profile);
        let mut logical = json::parse(plaintext, Limits::SNAPSHOT).unwrap();
        let line = include_str!("../../tests/fixtures/authority-unobserved-expiry-v1.tsv")
            .lines()
            .skip(1)
            .find(|line| {
                line.split('\t').next().unwrap().parse::<u32>().unwrap() == network(profile)
            })
            .unwrap();
        let columns: Vec<_> = line.split('\t').collect();
        *at(&mut logical, "grants/0/expires_at") = Value::String(columns[1].into());
        let replacement = json::parse(columns[2].as_bytes(), Limits::SNAPSHOT).unwrap();
        let Value::Array(bindings) = at(&mut logical, "request_bindings") else {
            panic!("expected bindings")
        };
        let enrollment = bindings
            .iter_mut()
            .find(|binding| text(member(binding, "request_key")) == "91".repeat(32))
            .unwrap();
        *enrollment = replacement;
        let expected = json::encode(&logical, Limits::SNAPSHOT).unwrap();
        let state = State::decode(&expected, &header).unwrap();
        assert_eq!(state.encode().unwrap(), expected);
        assert!(state.scan.scan_tip.is_none());
    }
}

#[test]
fn independent_cross_record_mutations_are_refused_without_dropping_history() {
    let table = include_str!("../../tests/fixtures/authority-state-refusals-v1.tsv");
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (plaintext, header) = fixture(profile);
        let original = json::parse(plaintext, Limits::SNAPSHOT).unwrap();
        let mut count = 0;
        for line in table.lines().skip(1) {
            let columns: Vec<_> = line.split('\t').collect();
            assert_eq!(columns.len(), 4);
            let mut invalid = original.clone();
            let replacement = json::parse(columns[3].as_bytes(), Limits::SNAPSHOT).unwrap();
            mutation(&mut invalid, columns[1], columns[2], replacement);
            assert!(
                State::decode(&json::encode(&invalid, Limits::SNAPSHOT).unwrap(), &header).is_err(),
                "accepted closed-state refusal {} on network {}",
                columns[0],
                network(profile)
            );
            count += 1;
        }
        assert_eq!(count, 70);
        assert_eq!(
            State::decode(plaintext, &header).unwrap().encode().unwrap(),
            plaintext,
            "refused inputs cannot alter the retained independent source"
        );
    }
}
