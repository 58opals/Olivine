//! Test-only intake for reference metadata, which is not a wallet snapshot.
use super::*;

pub(crate) fn field<'a>(value: &'a Value, key: &str) -> Result<&'a Value> {
    crate::test_fixture::find_field(value, key).ok_or(())
}

/// Concatenate sealed reference bytes without re-encoding them with the SUT.
/// This wrapper is test data, not a wallet or wire format.
pub(crate) fn reference_blob(value: &Value) -> Result<Vec<u8>> {
    let Value::Object(rows) = value else {
        return Err(());
    };
    if rows.len() != 3 || rows[0].0 != "hex_chunks" || rows[1].0 != "bytes" || rows[2].0 != "sha256"
    {
        return Err(());
    }
    let Value::Array(chunks) = &rows[0].1 else {
        return Err(());
    };
    let mut bytes = Vec::new();
    for chunk in chunks {
        let Value::String(text) = chunk else {
            return Err(());
        };
        if text.is_empty() || text.len() > 16_384 {
            return Err(());
        }
        bytes.extend(decode_script(text)?);
    }
    let Value::Number(length) = &rows[1].1 else {
        return Err(());
    };
    let Value::String(digest) = &rows[2].1 else {
        return Err(());
    };
    if length.parse::<usize>().map_err(|_| ())? != bytes.len()
        || unhex::<32>(digest)? != sha256(&bytes)
    {
        return Err(());
    }
    Ok(bytes)
}

/// Large max-input references carry redundant hex of their public reply frame.
/// Keep the production 65,536-byte string limit unchanged: omit only that
/// independently sealed, unused hex metadata while retaining exact reply JSON.
pub(crate) fn reference_metadata(bytes: &[u8]) -> Result<Value> {
    let key = b"\"local_frame_hex\":\"";
    let mut remaining = bytes;
    let mut projected = Vec::new();
    while let Some(offset) = remaining.windows(key.len()).position(|part| part == key) {
        let end_key = offset + key.len();
        projected.extend_from_slice(&remaining[..end_key]);
        remaining = &remaining[end_key..];
        let end = remaining.iter().position(|byte| *byte == b'"').ok_or(())?;
        if !remaining[..end].len().is_multiple_of(2)
            || !remaining[..end]
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        {
            return Err(());
        }
        projected.push(b'"');
        remaining = &remaining[end + 1..];
    }
    projected.extend_from_slice(remaining);
    json::parse(&projected, Limits::SNAPSHOT).map_err(|_| ())
}
pub(crate) fn assert_exact_bytes(actual: &[u8], expected: &[u8], label: &str) {
    let first = actual
        .iter()
        .zip(expected)
        .position(|(a, b)| a != b)
        .unwrap_or(actual.len().min(expected.len()));
    assert!(
        actual == expected,
        "{label}: exact bytes differ at {first}; actual len={} sha256={}, expected len={} sha256={}",
        actual.len(),
        hex(&sha256(actual)),
        expected.len(),
        hex(&sha256(expected))
    );
}

/// Decode and re-encode a positive fixture against its unchanged canonical bytes.
#[track_caller]
pub(super) fn canonical_snapshot(raw: &[u8], header: &Header, id: &str) -> State {
    let state = State::decode(raw, header).unwrap_or_else(|_| panic!("{id}: snapshot decode"));
    assert_exact_bytes(&state.encode().unwrap(), raw, id);
    state
}

/// Use the independently recorded identity and logical header of a plaintext fixture.
pub(super) fn anchored_snapshot_header(anchor: &Value) -> Header {
    use crate::test_fixture::{integer_field as number, text_field as text};

    Header {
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
    }
}

/// Logical snapshot header for indexed fixtures with the shared synthetic IDs.
pub(super) fn fixture_snapshot_header(
    profile: Profile,
    sequence: u64,
    plaintext_schema: u32,
    salt: [u8; 16],
    nonce: u8,
) -> Header {
    Header {
        profile,
        wallet_id: std::array::from_fn(|i| 16 + i as u8),
        recovery_generation: std::array::from_fn(|i| 48 + i as u8),
        salt,
        nonce: [nonce; 24],
        sequence,
        kind: Kind::Snapshot,
        plaintext_schema,
    }
}

/// The first payment is the fixture-selected row in these state scenarios.
pub(super) fn first_payment_detail(state: &State) -> &crate::authority::PaymentDetail {
    state
        .authority
        .operations
        .iter()
        .find_map(|op| match &op.detail {
            OperationDetail::Payment(payment) => Some(payment),
            _ => None,
        })
        .unwrap()
}

pub(super) fn first_payment_value(root: &mut Value) -> &mut Value {
    use crate::test_fixture::{array_mut, field_mut, text_field};

    let operation = array_mut(field_mut(root, "operations"))
        .iter_mut()
        .find(|operation| text_field(operation, "kind") == "payment")
        .unwrap();
    field_mut(operation, "detail")
}
