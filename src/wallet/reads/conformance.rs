//! Independent private projection/math vectors, never synthetic Chain admission.
use super::*;

fn fixture(profile: Profile) -> State {
    let (label, data) = if profile == Profile::Mainnet {
        (
            "mainnet-snapshot\t",
            include_bytes!("../../../tests/fixtures/reads-mainnet-complete-plaintext-v1.json")
                .as_slice(),
        )
    } else {
        (
            "chipnet-snapshot\t",
            include_bytes!("../../../tests/fixtures/reads-chipnet-complete-plaintext-v1.json")
                .as_slice(),
        )
    };
    let line = include_str!("../../../tests/fixtures/custody-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with(label))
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
    header.sequence = 42;
    header.plaintext_schema = 2;
    State::decode(data.strip_suffix(b"\n").unwrap(), &header)
        .expect("independent coherent logical ledger")
}
fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    let Value::Object(fields) = value else {
        panic!("expected projection object")
    };
    &fields.iter().find(|(name, _)| name == key).unwrap().1
}
#[test]
fn literal_cursors_keep_exact_layout_scope_and_offset_policy() {
    let mut state = fixture(Profile::Mainnet);
    let mut count = 0;
    for line in include_str!("../../../tests/fixtures/reads-cursors-v1.tsv")
        .lines()
        .skip(1)
    {
        let c: Vec<_> = line.split('\t').collect();
        state.wallet_id = wallet_state::unhex(c[1]).unwrap();
        state.account = wallet_state::unhex(c[2]).unwrap();
        state.sequence = c[4].parse().unwrap();
        let collection = c[3].parse().unwrap();
        let length = c[6].parse().unwrap();
        let result = page_start(&state, collection, length, Some(c[7]));
        match c[8] {
            "ok" => {
                assert_eq!(result.unwrap(), c[5].parse::<usize>().unwrap(), "{}", c[0]);
                assert_eq!(
                    next_cursor(&state, collection, c[5].parse().unwrap(), length).unwrap(),
                    Value::String(c[7].into())
                );
            }
            "staleCursor" => assert!(matches!(result, Err(Error::StaleCursor)), "{}", c[0]),
            "invalidArguments" => {
                assert!(matches!(result, Err(Error::InvalidArguments)), "{}", c[0])
            }
            _ => panic!("unknown cursor expectation"),
        }
        count += 1;
    }
    assert_eq!(count, 34);
}
#[test]
fn coinbase99_100_and_token_exclusion_use_the_real_private_projector() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let original = fixture(profile);
        let evaluation = Evaluation {
            availability: Availability::Unavailable,
            spend_ready: false,
            blocker: Some(FreshnessBlocker::Unavailable),
        };
        for line in include_str!("../../../tests/fixtures/reads-maturity-v1.tsv")
            .lines()
            .skip(1)
        {
            let c: Vec<_> = line.split('\t').collect();
            let token = c[3] == "true";
            let coinbase = c[2] == "true";
            let source = original
                .scan
                .utxos
                .iter()
                .find(|row| {
                    (row.asset_kind == crate::transaction::AssetKind::TokenBearing) == token
                        && row.coinbase == coinbase
                })
                .unwrap()
                .clone();
            let mut state = original.clone();
            state.scan.selected_tip.height =
                source.creation_point.height + c[1].parse::<u32>().unwrap() - 1;
            state.scan.utxos = vec![source];
            // The hypothetical height is used only in this production renderer;
            // no header is manufactured/admitted and no ready evaluation is supplied.
            let projection = utxos_json(&state, &evaluation, None).unwrap();
            let Value::Array(rows) = field(&projection, "utxos") else {
                unreachable!()
            };
            if c[4] == "excluded" {
                assert!(rows.is_empty());
            } else {
                assert_eq!(rows.len(), 1);
                assert_eq!(field(&rows[0], "mature"), &Value::Bool(c[4] == "true"));
                assert_eq!(
                    field(&rows[0], "confirmations"),
                    &Value::String(c[1].into())
                );
            }
        }
    }
}
#[test]
fn owner_inspection_is_credential_free_and_recovery_specific() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let original = fixture(profile);
        for line in include_str!("../../../tests/fixtures/reads-owner-inspection-v1.tsv")
            .lines()
            .skip(1)
        {
            let c: Vec<_> = line.split('\t').collect();
            if c[0].parse::<u32>().unwrap() != custody::network(profile) {
                continue;
            }
            let mut state = original.clone();
            match c[1] {
                "enabled" => {}
                "restricted-complete" => state.restricted = true,
                "recovered-known-range" | "recovered-incomplete-range" => {
                    state.restricted = true;
                    state.authority_complete = false;
                    state.discovery_complete = c[1] == "recovered-known-range";
                    state.generation = [0x77; 16];
                    state.authority = AuthorityState::default();
                    state.allocations.clear();
                }
                _ => panic!("unknown owner fixture state"),
            }
            let projection = if c[2] == "list_integrations" {
                integrations_json(&state).unwrap()
            } else {
                recovery_json(&state)
            };
            assert_eq!(
                json::encode(&projection, Limits::WIRE).unwrap(),
                c[3].as_bytes(),
                "network{} {}",
                c[0],
                c[1]
            );
        }
    }
}

#[test]
fn owner_balance_reports_recovered_amount_only_with_its_completed_scan_range() {
    let mut state = fixture(Profile::Chipnet);
    let evaluation = Evaluation {
        availability: Availability::Unavailable,
        spend_ready: false,
        blocker: Some(FreshnessBlocker::Unavailable),
    };
    let normal = balance_json(&state, &evaluation, true).unwrap();
    assert_eq!(field(&normal, "confirmed_sat"), &uint(87_543));
    assert_eq!(normal, balance_json(&state, &evaluation, false).unwrap());
    state.restricted = true;
    assert_eq!(normal, balance_json(&state, &evaluation, true).unwrap());

    // Exercise both preserved-frontier and unknown-frontier restores over the
    // same independent ledger. No artificial header is admitted by this test.
    state.authority_complete = false;
    state.receive_watch_next = Some(64);
    state.change_watch_next = Some(128);
    state.authority = AuthorityState::default();
    for discovery_complete in [true, false] {
        state.discovery_complete = discovery_complete;
        let balance = balance_json(&state, &evaluation, true).unwrap();
        for name in [
            "confirmed_sat",
            "immature_sat",
            "reserved_sat",
            "spendable_sat",
            "unsupported_token_sat",
            "unsupported_token_output_count",
        ] {
            assert_eq!(field(&balance, name), &Value::Null, "{name}");
        }
        let coverage = field(&balance, "recovery_scan");
        assert_eq!(field(coverage, "confirmed_in_range_sat"), &uint(87_543));
        assert_eq!(field(coverage, "receive_end_exclusive"), &uint(64));
        assert_eq!(field(coverage, "change_end_exclusive"), &uint(128));
        assert_eq!(
            field(field(coverage, "first_block"), "height"),
            &uint(325_627),
        );
    }

    state.scan.reset();
    let incomplete = balance_json(&state, &evaluation, true).unwrap();
    assert_eq!(
        field(
            field(&incomplete, "recovery_scan"),
            "confirmed_in_range_sat"
        ),
        &Value::Null,
    );
    assert_eq!(field(&incomplete, "confirmed_sat"), &Value::Null);
}
