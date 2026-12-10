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

    pub(crate) fn allows_lookup(self, reply: &Reply) -> bool {
        reply.error().is_some()
            || match operation_origin(reply) {
                Some((_, "receive" | "synchronize", _)) => true,
                Some((_, "payment", origin)) => origin == self.tag(),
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
    let Value::Object(fields) = reply.data()? else {
        return None;
    };
    let operation = &fields.iter().find(|(name, _)| name == "operation")?.1;
    let id = unhex(text(operation, "operation_id")?).ok()?;
    let kind = text(operation, "kind")?;
    let key = text(operation, "request_key").and_then(|value| unhex::<32>(value).ok())?;
    Some((id, kind, key[..16].try_into().ok()?))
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
