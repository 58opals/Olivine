//! MCP resource discovery and the receipt resource's account scope.

use super::*;
use crate::wallet::ReadRequest;

const PREFIX: &str = "olivine://incoming-payments/";
const MIME: &str = "application/json";

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Resource {
    wallet: [u8; 16],
    account: [u8; 16],
}

impl Resource {
    pub(super) fn parse(params: Option<Value>) -> Result<Self> {
        let mut params = param_object(params)?;
        let uri = text(params.take("uri")?)?;
        params.finish()?;
        let (wallet, account) = uri
            .strip_prefix(PREFIX)
            .and_then(|value| value.split_once('/'))
            .ok_or(CodecError::InvalidArguments)?;
        Ok(Self {
            wallet: identifier(string(wallet))?,
            account: identifier(string(account))?,
        })
    }

    fn uri(&self) -> Value {
        string(format!(
            "{PREFIX}{}/{}",
            wallet_state::hex(&self.wallet),
            wallet_state::hex(&self.account)
        ))
    }

    pub(super) fn request(self) -> Request {
        Request {
            id: CorrelationId(LOCAL_ID.into()),
            command: Command::Read(ReadRequest::ListIncomingPayments {
                wallet_id: self.wallet,
                account_id: self.account,
                receive_operation_id: None,
                cursor: None,
            }),
        }
    }

    pub(super) fn content(self, id: &RequestId, data: Value) -> Result<Output> {
        cacheable_result(
            id,
            object([(
                "contents",
                Value::Array(vec![object([
                    ("uri", self.uri()),
                    ("mimeType", string(MIME)),
                    ("text", string(payload_text(&data)?)),
                ])]),
            )]),
        )
    }

    pub(super) fn update(self) -> Output {
        let mut bytes = json::encode(
            &object([
                ("jsonrpc", string("2.0")),
                ("method", string("notifications/resources/updated")),
                ("params", object([("uri", self.uri())])),
            ]),
            Limits::WIRE,
        )
        .expect("fixed resource URI");
        bytes.push(b'\n');
        Output { bytes, id: None }
    }
}

pub(super) fn templates() -> Value {
    object([(
        "resourceTemplates",
        Value::Array(vec![object([
            (
                "uriTemplate",
                string(format!("{PREFIX}{{wallet_id}}/{{account_id}}")),
            ),
            ("name", string("incoming-payments")),
            (
                "description",
                string(
                    "The first page of an authorized account's receipt feed. Use list_incoming_payments for paging and resuming.",
                ),
            ),
            ("mimeType", string(MIME)),
        ])]),
    )])
}

pub(super) fn payload_text(data: &Value) -> Result<String> {
    let bytes = json::encode(data, Limits::WIRE).map_err(|_| CodecError::UnsupportedData)?;
    String::from_utf8(bytes).map_err(|_| CodecError::UnsupportedData)
}

pub(super) fn subscription_scope(data: &Value) -> Result<[u8; 32]> {
    let Value::Object(fields) = data else {
        return Err(CodecError::InvalidArguments);
    };
    let Some((_, Value::String(scope))) =
        fields.iter().find(|(name, _)| name == "subscription_scope")
    else {
        return Err(CodecError::InvalidArguments);
    };
    wallet_state::unhex(scope).map_err(|_| CodecError::InvalidArguments)
}
