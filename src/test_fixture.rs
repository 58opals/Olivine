//! Test-only readers for independent reference fixtures.

use crate::json::Value;

pub(crate) fn find_field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    let Value::Object(fields) = value else {
        return None;
    };
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

#[track_caller]
pub(crate) fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    find_field(value, key).unwrap_or_else(|| panic!("expected fixture field {key}"))
}

#[track_caller]
pub(crate) fn field_mut<'a>(value: &'a mut Value, key: &str) -> &'a mut Value {
    let Value::Object(fields) = value else {
        panic!("expected fixture object for {key}");
    };
    &mut fields
        .iter_mut()
        .find(|(name, _)| name == key)
        .expect(key)
        .1
}

#[track_caller]
pub(crate) fn array(value: &Value) -> &[Value] {
    let Value::Array(rows) = value else {
        panic!("expected fixture array");
    };
    rows
}

#[track_caller]
pub(crate) fn array_mut(value: &mut Value) -> &mut Vec<Value> {
    let Value::Array(rows) = value else {
        panic!("expected fixture array");
    };
    rows
}

#[track_caller]
pub(crate) fn text(value: &Value) -> &str {
    let Value::String(text) = value else {
        panic!("expected fixture string");
    };
    text
}

#[track_caller]
pub(crate) fn text_field<'a>(value: &'a Value, key: &str) -> &'a str {
    text(field(value, key))
}

#[track_caller]
pub(crate) fn number(value: &Value) -> u64 {
    let Value::Number(number) = value else {
        panic!("expected fixture number");
    };
    number.parse().unwrap()
}

#[track_caller]
pub(crate) fn number_field(value: &Value, key: &str) -> u64 {
    number(field(value, key))
}

#[track_caller]
pub(crate) fn decimal(value: &Value) -> u64 {
    text(value).parse().unwrap()
}

#[track_caller]
pub(crate) fn decimal_field(value: &Value, key: &str) -> u64 {
    decimal(field(value, key))
}

#[track_caller]
pub(crate) fn integer(value: &Value) -> u64 {
    match value {
        Value::String(number) | Value::Number(number) => number.parse().unwrap(),
        _ => panic!("expected fixture integer"),
    }
}

#[track_caller]
pub(crate) fn integer_field(value: &Value, key: &str) -> u64 {
    integer(field(value, key))
}

/// Read exactly one byte per pair. The caller supplies any whitespace rules.
#[track_caller]
pub(crate) fn hex_bytes(value: &str) -> Vec<u8> {
    assert!(value.len().is_multiple_of(2));
    hex_pairs(value)
}

/// Read complete pairs for fixtures whose existing readers ignore an odd tail.
#[track_caller]
pub(crate) fn hex_pairs(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[track_caller]
pub(crate) fn trimmed_hex_pairs(value: &str) -> Vec<u8> {
    hex_pairs(value.trim())
}
