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
