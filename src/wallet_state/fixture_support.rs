//! Test-only intake for reference metadata, which is not a wallet snapshot.
use super::*;

pub(crate) fn field<'a>(value: &'a Value, key: &str) -> Result<&'a Value> {
    let Value::Object(rows) = value else {
        return Err(());
    };
    rows.iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
        .ok_or(())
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
