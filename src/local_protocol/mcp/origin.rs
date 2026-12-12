//! Separate payment intentions using the existing durable request journal.

use crate::{
    hash::Sha256,
    json::Value,
    local_protocol::{Command, Reply},
    wallet::{OperationSelector, ReadRequest},
    wallet_state::unhex,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct IntentOrigin([u8; 16]);

impl IntentOrigin {
    pub(crate) fn local(scope: [u8; 32], intent: [u8; 32]) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"olivine/local-payment-intent/v1\0");
        hash.update(&scope);
        hash.update(&intent);
        Self(hash.finalize()[..16].try_into().expect("fixed prefix"))
    }

    pub(crate) fn new(
        scope: [u8; 32],
        caller: [u8; 32],
        channel: [u8; 32],
        intent: [u8; 32],
    ) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"olivine/platform-intent/v1\0");
        for field in [scope, caller, channel, intent] {
            hash.update(&field);
        }
        Self(hash.finalize()[..16].try_into().expect("fixed prefix"))
    }

    pub(crate) fn tag(self) -> [u8; 16] {
        self.0
    }

    fn scoped_key(self, key: &mut [u8; 32]) {
        // Apply even when supplied bytes begin with a known origin prefix.
        // A caller cannot pass another intention's retained key through.
        let mut hash = Sha256::new();
        hash.update(b"olivine/platform-request/v1\0");
        hash.update(&self.0);
        hash.update(key);
        key[..16].copy_from_slice(&self.0);
        key[16..].copy_from_slice(&hash.finalize()[..16]);
    }

    pub(crate) fn scope(self, command: &mut Command) {
        let key = match command {
            Command::PreparePayment(request) => &mut request.request_key,
            Command::SubmitPayment(request) | Command::CancelOperation(request) => {
                &mut request.request_key
            }
            Command::Receive(request) | Command::FundingAddress(request) => {
                &mut request.request_key
            }
            Command::Synchronize(request) => &mut request.request_key,
            Command::Read(ReadRequest::GetOperation {
                selector: OperationSelector::ByRequest { request_key, .. },
                ..
            }) => request_key,
            _ => return,
        };
        self.scoped_key(key);
    }

    pub(crate) fn owns_payment(self, reply: &Reply, id: [u8; 16]) -> bool {
        operation_origin(reply) == Some((id, "payment", self.tag()))
    }

    pub(super) fn prepared_key(reply: &Reply) -> Option<[u8; 32]> {
        let operation = operation_value(reply)?;
        if text(operation, "kind")? != "payment" {
            return None;
        }
        unhex(text(operation, "request_key")?).ok()
    }

    pub(crate) fn allows_lookup(self, reply: &Reply) -> bool {
        reply.error().is_some()
            || match operation_origin(reply) {
                Some((_, "receive" | "synchronize", _)) => true,
                Some((_, "payment", origin)) => origin == self.tag(),
                _ => false,
            }
    }

    pub(super) fn local_lookup(
        origin: Option<Self>,
        expected: Option<[u8; 16]>,
        reply: &Reply,
    ) -> bool {
        let matches_id = |id| expected.is_none_or(|expected| expected == id);
        if let Some(error) = reply.error() {
            return error.operation_id.is_none_or(matches_id);
        }
        match operation_origin(reply) {
            Some((id, "receive" | "synchronize", _)) => matches_id(id),
            Some((id, "payment", tag)) => {
                matches_id(id) && origin.is_some_and(|origin| tag == origin.tag())
            }
            _ => false,
        }
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    let Value::Object(fields) = value else {
        return None;
    };
    fields.iter().find_map(|(name, value)| match value {
        Value::String(value) if name == key => Some(value.as_str()),
        _ => None,
    })
}

fn operation_origin(reply: &Reply) -> Option<([u8; 16], &str, [u8; 16])> {
    let operation = operation_value(reply)?;
    let id = unhex(text(operation, "operation_id")?).ok()?;
    let kind = text(operation, "kind")?;
    let key = text(operation, "request_key").and_then(|value| unhex::<32>(value).ok())?;
    Some((id, kind, key[..16].try_into().ok()?))
}

fn operation_value(reply: &Reply) -> Option<&Value> {
    let Value::Object(fields) = reply.data()? else {
        return None;
    };
    Some(&fields.iter().find(|(name, _)| name == "operation")?.1)
}

pub(super) fn expose_local_key(public: &mut Value, intent: [u8; 32]) {
    fn field<'a>(value: &'a mut Value, key: &str) -> Option<&'a mut Value> {
        let Value::Object(fields) = value else {
            return None;
        };
        fields
            .iter_mut()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }
    if let Some(data) = field(public, "data")
        && let Some(operation) = field(data, "operation")
        && text(operation, "kind") == Some("payment")
        && let Some(key) = field(operation, "request_key")
    {
        *key = Value::String(crate::wallet_state::hex(&intent));
    }
}

#[cfg(test)]
#[test]
fn successful_payment_lookup_without_valid_origin_is_withheld() {
    let origin = IntentOrigin::new([1; 32], [2; 32], [3; 32], [4; 32]);
    for operation in [
        r#"{"kind":"payment","operation_id":"09090909090909090909090909090909"}"#,
        r#"{"kind":"payment","operation_id":"09090909090909090909090909090909","request_key":"bad"}"#,
        r#"{"operation_id":"09090909090909090909090909090909"}"#,
    ] {
        let bytes = format!(r#"{{"version":1,"id":"mcp","result":{{"operation":{operation}}}}}"#);
        let reply = crate::local_protocol::decode_reply(bytes.as_bytes()).unwrap();
        assert!(!origin.allows_lookup(&reply));
        assert!(!origin.owns_payment(&reply, [9; 16]));
    }
}

#[cfg(test)]
#[test]
fn local_payment_reply_must_name_the_requested_operation_and_intent() {
    let key = [4; 32];
    let origin = IntentOrigin::local([1; 32], key);
    let other = IntentOrigin::local([1; 32], [5; 32]);
    let mut scoped = key;
    origin.scoped_key(&mut scoped);
    let prepared = format!(
        r#"{{"version":1,"id":"mcp","result":{{"operation":{{"kind":"payment","operation_id":"{}","request_key":"{}"}}}}}}"#,
        crate::wallet_state::hex(&[9; 16]),
        crate::wallet_state::hex(&scoped),
    );
    let reply = crate::local_protocol::decode_reply(prepared.as_bytes()).unwrap();
    assert!(IntentOrigin::local_lookup(
        Some(origin),
        Some([9; 16]),
        &reply
    ));
    assert!(!IntentOrigin::local_lookup(
        Some(origin),
        Some([8; 16]),
        &reply
    ));
    assert!(!IntentOrigin::local_lookup(
        Some(other),
        Some([9; 16]),
        &reply
    ));
}
