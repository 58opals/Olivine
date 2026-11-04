//! Selected independent owner records and their literal single-transition
//! edits. These are codec/history operands, never runtime completion evidence.
use super::fixture_support::{assert_exact_bytes, field};
use super::*;
use crate::authority::{AttemptKind, OperationDetail};

fn read(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}
fn document(name: &str) -> Value {
    json::parse(&read(name), Limits::SNAPSHOT).unwrap()
}
fn rows(value: &Value) -> &[Value] {
    let Value::Array(rows) = value else {
        panic!("reference array")
    };
    rows
}
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    let Value::String(value) = field(value, key).unwrap() else {
        panic!("reference text")
    };
    value
}
fn number(value: &Value, key: &str) -> u64 {
    match field(value, key).unwrap() {
        Value::String(value) | Value::Number(value) => value.parse().unwrap(),
        _ => panic!("reference integer"),
    }
}
fn named<'a>(values: &'a Value, id: &str) -> &'a Value {
    rows(values)
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap()
}
fn at_path<'a>(value: &'a mut Value, path: &[Value]) -> &'a mut Value {
    let Some((first, rest)) = path.split_first() else {
        return value;
    };
    let next = match (value, first) {
        (Value::Object(rows), Value::String(key)) => {
            &mut rows.iter_mut().find(|(name, _)| name == key).unwrap().1
        }
        (Value::Array(rows), Value::Number(index)) => &mut rows[index.parse::<usize>().unwrap()],
        _ => panic!("reference edit path"),
    };
    at_path(next, rest)
}
fn edit(value: &mut Value, edits: &Value, reverse: bool) {
    for row in rows(edits) {
        let at = at_path(value, rows(field(row, "path").unwrap()));
        let (before, after) = if reverse {
            ("new", "old")
        } else {
            ("old", "new")
        };
        assert_eq!(&*at, field(row, before).unwrap(), "literal edit premise");
        *at = field(row, after).unwrap().clone();
    }
}
fn physical(id: &str) -> (Vec<u8>, Header) {
    let catalog = document("owner-relay-states-v1.json");
    let row = named(&catalog, id);
    let manifest = document("owner-relay-fixtures-v1.json");
    let mapping = rows(field(&manifest, "physical_cut_mappings").unwrap())
        .iter()
        .find(|mapping| text(mapping, "cut_id") == id)
        .unwrap();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(text(mapping, "path"));
    let raw = std::fs::read(path).unwrap();
    assert_eq!(raw.len() as u64, number(row, "bytes"));
    assert_eq!(sha256(&raw), unhex::<32>(text(row, "sha256")).unwrap());
    let anchor = field(row, "header_anchor").unwrap();
    let header = Header {
        profile: match number(anchor, "network") {
            1 => Profile::Mainnet,
            2 => Profile::Chipnet,
            _ => panic!("reference profile"),
        },
        wallet_id: unhex(text(anchor, "wallet_id")).unwrap(),
        recovery_generation: unhex(text(anchor, "recovery_generation")).unwrap(),
        salt: [0; 16],
        nonce: [0x6d; 24],
        sequence: number(anchor, "snapshot_sequence"),
        kind: Kind::Snapshot,
        plaintext_schema: number(anchor, "plaintext_schema").try_into().unwrap(),
    };
    (raw, header)
}
pub(crate) fn reference_case(id: &str) -> (State, Header) {
    let (raw, header) = physical(id);
    (
        State::decode(&raw, &header).unwrap_or_else(|_| panic!("{id}")),
        header,
    )
}

/// Reverse only the literal owner-admission event. Its independent source
/// digest checks the complete parent, including the retained ordinary prefix.
pub(crate) fn admission_source(id: &str) -> (State, Header) {
    let (raw, mut header) = physical(id);
    let events = document("owner-relay-events-v1.json");
    let event = named(&events, id);
    let mut value = json::parse(&raw, Limits::SNAPSHOT).unwrap();
    edit(&mut value, field(event, "edits").unwrap(), true);
    let raw = json::encode(&value, Limits::SNAPSHOT).unwrap();
    assert_eq!(
        sha256(&raw),
        unhex::<32>(text(event, "source_canonical_sha256")).unwrap()
    );
    header.sequence = number(event, "sequence_before");
    (State::decode(&raw, &header).unwrap(), header)
}

/// The only nonphysical malformed-control parent is ownerA/ended, one literal
/// End after the selected admitted cut. This is not a general graph executor.
pub(crate) fn malformed_candidates() -> Vec<(String, State, Vec<u8>, Header)> {
    let controls = document("owner-relay-controls-v1.json");
    let events = document("owner-relay-events-v1.json");
    rows(&controls)
        .iter()
        .filter(|row| text(row, "id").contains("/malformed/"))
        .map(|row| {
            let parent = text(row, "parent");
            let (mut raw, mut header) = if let Some(profile) = parent.strip_suffix("/ownerA/ended")
            {
                let (raw, mut header) = physical(&format!("{profile}/ownerA/admitted"));
                let event = named(&events, parent);
                assert_eq!(
                    sha256(&raw),
                    unhex::<32>(text(event, "source_canonical_sha256")).unwrap()
                );
                let mut value = json::parse(&raw, Limits::SNAPSHOT).unwrap();
                edit(&mut value, field(event, "edits").unwrap(), false);
                let raw = json::encode(&value, Limits::SNAPSHOT).unwrap();
                assert_eq!(
                    sha256(&raw),
                    unhex::<32>(text(event, "result_canonical_sha256")).unwrap()
                );
                header.sequence = number(event, "sequence_after");
                (raw, header)
            } else {
                physical(parent)
            };
            let source = State::decode(&raw, &header).unwrap();
            let mut value = json::parse(&raw, Limits::SNAPSHOT).unwrap();
            edit(&mut value, field(row, "edits").unwrap(), false);
            raw = json::encode(&value, Limits::SNAPSHOT).unwrap();
            assert_eq!(raw.len() as u64, number(row, "candidate_canonical_bytes"));
            assert_eq!(
                sha256(&raw),
                unhex::<32>(text(row, "candidate_canonical_sha256")).unwrap()
            );
            header.sequence = source.sequence;
            (text(row, "id").to_owned(), source, raw, header)
        })
        .collect()
}

#[test]
fn selected_owner_cuts_roundtrip_exact_and_count_each_kind_without_owner_quota() {
    for profile in ["mainnet", "chipnet"] {
        for role in [
            "ownerA/admitted",
            "ownerB/ended",
            "ownerD/ended",
            "required_active/owner_consumed",
            "retired/prefix_unavailable",
        ] {
            let id = format!("{profile}/{role}");
            let (raw, header) = physical(&id);
            let state = State::decode(&raw, &header).unwrap_or_else(|_| panic!("{id}"));
            assert_exact_bytes(&state.encode().unwrap(), &raw, &id);
            let catalog = document("owner-relay-states-v1.json");
            let scalars = field(named(&catalog, &id), "scalars").unwrap();
            let payment = state
                .authority
                .operations
                .iter()
                .find_map(|operation| match &operation.detail {
                    OperationDetail::Payment(payment) => Some(payment),
                    _ => None,
                })
                .unwrap();
            assert_eq!(
                u64::from(payment.ordinary_admissions()),
                number(scalars, "ordinary_count")
            );
            assert_eq!(
                u64::from(payment.owner_admissions()),
                number(scalars, "owner_count")
            );
            assert_eq!(
                payment.next_attempt_number().unwrap() as usize,
                payment.attempts.len() + 1
            );
            assert_eq!(
                payment.attempts.first().unwrap().kind,
                AttemptKind::Ordinary
            );
            if role == "ownerD/ended" {
                assert_eq!(
                    (payment.ordinary_admissions(), payment.owner_admissions()),
                    (3, 4)
                );
                assert_eq!(payment.next_ordinary_relay_at_utc(), Ok(None));
                assert_eq!(payment.last_ordinary_attempt().unwrap().number, 5);
            }
        }
    }
}

#[test]
fn owner_candidate_counter_headroom_uses_independent_additional_invocation_bounds() {
    let numeric = document("owner-relay-numeric-v1.json");
    let family = field(
        field(&numeric, "families").unwrap(),
        "F3_atomic_owner_admission",
    )
    .unwrap();
    let row = &rows(field(family, "rows").unwrap())[0];
    let limits = field(row, "protected_source_intersection").unwrap();
    let sequence = number(limits, "source_sequence_max");
    let material = number(limits, "source_material_max") + number(row, "material_increments");
    for id in [
        "mainnet/ownerA/admitted",
        "mainnet/required_active/owner_consumed",
    ] {
        let (mut candidate, _) = reference_case(id);
        let operation_id = candidate
            .authority
            .operations
            .iter()
            .find(|operation| matches!(operation.detail, OperationDetail::Payment(_)))
            .unwrap()
            .operation_id;
        // This checks the actual candidate fold, not current authorization or
        // the separately selected real protected-publisher source intersection.
        candidate.sequence = sequence;
        candidate.restriction_revision = material;
        assert!(candidate.first_admission_fits(operation_id), "{id}");
        candidate.sequence += 1;
        assert!(
            !candidate.first_admission_fits(operation_id),
            "{id}: one sequence beyond"
        );
        candidate.sequence = sequence;
        candidate.restriction_revision += 1;
        assert!(
            !candidate.first_admission_fits(operation_id),
            "{id}: one material beyond"
        );
    }
}
