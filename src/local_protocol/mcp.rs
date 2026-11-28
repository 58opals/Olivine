//! The fixed MCP stdio profile's bounded framing and session codec.
//! A decoded call is an integration intention; it grants no authority.
use super::*;
use std::io::{self, BufRead};

mod bridge;
mod catalogue;
mod resources;

pub(crate) use bridge::run_stdio_with_credential_file_via;
pub use bridge::{run_stdio, run_stdio_with_credential_file};
pub use resources::Resource;

pub const VERSION: &str = "2025-11-25";
const LOCAL_ID: &str = "mcp";
const INSTRUCTIONS: &str = "Check access with list_wallets, then list_accounts. Check get_sync_status before payments. Null amounts are unavailable. For a new effect, save the method, payload and request_key (32 OS-random bytes as 64 lowercase hex characters) before sending. After a lost or uncertain reply, replay exactly or use get_operation. Ask the owner to check unavailable access. For pendingApproval, the owner reviews and approves the exact preview. Report confirmation only after confirmed chain accounting.";
const MAX_ID: i64 = 9_007_199_254_740_991;

/// Read one complete LF-delimited payload without the LF. EOF discards any
/// unterminated tail. The caller must retire input after any read error.
pub fn read_payload(reader: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
    let mut payload = Vec::new();
    loop {
        let chunk = match reader.fill_buf() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if chunk.is_empty() {
            return Ok(None);
        }
        let remaining = MAX_FRAME_BYTES - payload.len();
        let end = chunk[..chunk.len().min(remaining + 1)]
            .iter()
            .position(|&byte| byte == b'\n');
        let len = end.unwrap_or(chunk.len());
        if len > remaining {
            return Err(io::ErrorKind::InvalidData.into());
        }
        payload.extend_from_slice(&chunk[..len]);
        reader.consume(len + usize::from(end.is_some()));
        if end.is_some() {
            return Ok(Some(payload));
        }
    }
}

/// Protocol output is encoded and bounded in full before it can be written.
pub struct Output(Vec<u8>);

impl Output {
    /// One compact JSON-RPC object with a final LF.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A connection-local correlation ID; never a wallet request key.
#[derive(Clone, PartialEq, Eq)]
pub struct RequestId(Id);

#[derive(Clone, PartialEq, Eq)]
enum Id {
    Text(String),
    Integer(i64),
}

impl RequestId {
    fn decode(value: Value) -> Option<Self> {
        match value {
            Value::String(s) if s.len() <= 128 => Some(Self(Id::Text(s))),
            Value::Number(n) => {
                let n = n.parse::<i64>().ok()?;
                (-MAX_ID..=MAX_ID)
                    .contains(&n)
                    .then_some(Self(Id::Integer(n)))
            }
            _ => None,
        }
    }

    fn value(&self) -> Value {
        match &self.0 {
            Id::Text(s) => string(s),
            Id::Integer(n) => Value::Number(n.to_string()),
        }
    }

    /// Project only the correlated reply from the pinned integration exchange.
    fn complete_call(&self, reply: Reply) -> Output {
        if reply.id().as_str() != LOCAL_ID {
            return self.internal_error();
        }
        let is_error = reply.error().is_some();
        let Ok(data) = reply.into_public_value() else {
            return self.internal_error();
        };
        tool_result(self, is_error, data)
            .unwrap_or_else(|_| self.tool_refusal(RefusalCode::UnsupportedData))
    }

    fn internal_error(&self) -> Output {
        Error::Internal.output(Some(self))
    }

    fn tool_refusal(&self, code: RefusalCode) -> Output {
        let error = SafeError {
            code,
            operation_id: None,
        };
        let data = object([
            ("ok", Value::Bool(false)),
            ("error", error.value().expect("fixed safe refusal")),
        ]);
        tool_result(self, true, data).expect("bounded fixed tool refusal")
    }
}

pub enum Event {
    Ignore,
    Reply(Output),
    Call {
        id: RequestId,
        request: Request,
    },
    ReadResource(RequestId, Resource),
    Subscribe(RequestId, Resource),
    Unsubscribe(RequestId, Resource),
    /// The bridge may stop a matching wait. This is not a wallet cancellation.
    Cancel(RequestId),
}

#[derive(PartialEq, Eq)]
enum Phase {
    New,
    AwaitInitialized,
    Ready,
}

/// One transport connection's lifecycle. It does not perform or admit IO.
pub struct Session {
    profile: Profile,
    phase: Phase,
}

impl Session {
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            phase: Phase::New,
        }
    }

    /// Decode one complete payload from `read_payload`, excluding its LF.
    pub fn receive(&mut self, payload: &[u8]) -> Event {
        self.receive_with_live_check(payload, |_| false)
            .expect("standalone codec has no live request")
    }

    // None tells the bridge to retire without emitting another reply with
    // its live tool ID, even for a malformed request.
    fn receive_with_live_check(
        &mut self,
        payload: &[u8],
        live_tool: impl FnOnce(&RequestId) -> bool,
    ) -> Option<Event> {
        self.decode(payload, live_tool)
            .unwrap_or_else(|(error, id)| Some(Event::Reply(error.output(id.as_ref()))))
    }

    fn decode(
        &mut self,
        payload: &[u8],
        live_tool: impl FnOnce(&RequestId) -> bool,
    ) -> std::result::Result<Option<Event>, (Error, Option<RequestId>)> {
        if payload.len() > MAX_FRAME_BYTES || payload.contains(&b'\n') || payload.contains(&b'\r') {
            return Err((Error::Parse, None));
        }
        let value = json::parse(payload, Limits::WIRE).map_err(|_| (Error::Parse, None))?;
        let mut fields = Obj::new(value).map_err(|_| (Error::InvalidRequest, None))?;
        let id = match fields.optional("id") {
            None => None,
            Some(value) => Some(RequestId::decode(value).ok_or((Error::InvalidRequest, None))?),
        };
        if id.as_ref().is_some_and(live_tool) {
            return Ok(None);
        }
        let Ok(method) = fields.take("method").and_then(text) else {
            return Err((Error::InvalidRequest, id));
        };
        let version = fields.optional("jsonrpc");
        let params = fields.optional("params");
        if !matches!(version, Some(Value::String(v)) if v == "2.0") || fields.finish().is_err() {
            return Err((Error::InvalidRequest, id));
        }
        let Some(id) = id else {
            return Ok(Some(self.notification(&method, params)));
        };
        self.request(&id, &method, params)
            .map(Some)
            .map_err(|error| (error, Some(id)))
    }

    fn request(
        &mut self,
        id: &RequestId,
        method: &str,
        params: Option<Value>,
    ) -> std::result::Result<Event, Error> {
        let result = match method {
            "notifications/initialized" | "notifications/cancelled" => {
                return Err(Error::InvalidRequest);
            }
            "ping" => {
                no_params(params)?;
                object([])
            }
            "initialize" => {
                if self.phase != Phase::New {
                    return Err(Error::AlreadyInitialized);
                }
                initialize(params)?;
                self.phase = Phase::AwaitInitialized;
                object([
                    ("protocolVersion", string(VERSION)),
                    (
                        "capabilities",
                        object([
                            ("tools", object([("listChanged", Value::Bool(false))])),
                            ("resources", object([("subscribe", Value::Bool(true))])),
                        ]),
                    ),
                    (
                        "serverInfo",
                        object([
                            ("name", string("Olivine")),
                            ("version", string(env!("CARGO_PKG_VERSION"))),
                        ]),
                    ),
                    ("instructions", string(INSTRUCTIONS)),
                ])
            }
            "tools/list"
            | "tools/call"
            | "resources/list"
            | "resources/templates/list"
            | "resources/read"
            | "resources/subscribe"
            | "resources/unsubscribe"
                if self.phase != Phase::Ready =>
            {
                return Err(Error::NotInitialized);
            }
            "tools/list" => {
                no_params(params)?;
                catalogue::list()
            }
            "resources/list" => {
                no_params(params)?;
                object([("resources", Value::Array(vec![]))])
            }
            "resources/templates/list" => {
                no_params(params)?;
                resources::templates()
            }
            "resources/read" | "resources/subscribe" | "resources/unsubscribe" => {
                let resource = Resource::parse(params)?;
                let id = id.clone();
                return Ok(match method {
                    "resources/read" => Event::ReadResource(id, resource),
                    "resources/subscribe" => Event::Subscribe(id, resource),
                    _ => Event::Unsubscribe(id, resource),
                });
            }
            "tools/call" => {
                let mut params = param_object(params)?;
                let name = text(params.take("name")?)?;
                let args = params.optional("arguments").unwrap_or_else(|| object([]));
                params.finish()?;
                if !catalogue::contains(&name) {
                    return Err(Error::InvalidParams);
                }
                let command = request::parse_command(&name, Obj::new(args)?, self.profile)?;
                return Ok(Event::Call {
                    id: id.clone(),
                    request: Request {
                        id: CorrelationId(LOCAL_ID.into()),
                        command,
                    },
                });
            }
            _ => return Err(Error::UnknownMethod),
        };
        result_output(id, result)
            .map(Event::Reply)
            .map_err(|_| Error::Internal)
    }

    fn notification(&mut self, method: &str, params: Option<Value>) -> Event {
        match method {
            "notifications/initialized" => {
                if self.phase == Phase::AwaitInitialized && no_params(params).is_ok() {
                    self.phase = Phase::Ready;
                }
                Event::Ignore
            }
            "notifications/cancelled" if self.phase == Phase::Ready => {
                cancel_target(params).map_or(Event::Ignore, Event::Cancel)
            }
            _ => Event::Ignore,
        }
    }
}

fn param_object(params: Option<Value>) -> Result<Obj> {
    let mut fields = Obj::new(params.unwrap_or_else(|| object([])))?;
    if let Some(meta) = fields.optional("_meta") {
        Obj::new(meta)?;
    }
    Ok(fields)
}

fn no_params(params: Option<Value>) -> Result<()> {
    param_object(params)?.finish()
}

fn initialize(params: Option<Value>) -> Result<()> {
    let mut fields = param_object(params)?;
    text(fields.take("protocolVersion")?)?;
    Obj::new(fields.take("capabilities")?)?;
    let mut client = Obj::new(fields.take("clientInfo")?)?;
    text(client.take("name")?)?;
    text(client.take("version")?)?;
    fields.finish()
}

fn cancel_target(params: Option<Value>) -> Option<RequestId> {
    let mut fields = param_object(params).ok()?;
    let target = RequestId::decode(fields.take("requestId").ok()?)?;
    if let Some(reason) = fields.optional("reason") {
        text(reason).ok()?;
    }
    fields.finish().ok()?;
    Some(target)
}

#[derive(Clone, Copy)]
enum Error {
    Parse,
    InvalidRequest,
    UnknownMethod,
    InvalidParams,
    Internal,
    NotInitialized,
    AlreadyInitialized,
    ResourceUnavailable,
}

impl From<CodecError> for Error {
    fn from(_: CodecError) -> Self {
        Self::InvalidParams
    }
}

impl Error {
    fn output(self, id: Option<&RequestId>) -> Output {
        let (code, message) = match self {
            Self::Parse => (-32700, "Parse error"),
            Self::InvalidRequest => (-32600, "Invalid Request"),
            Self::UnknownMethod => (-32601, "Method not found"),
            Self::InvalidParams => (-32602, "Invalid params"),
            Self::Internal => (-32603, "Internal error"),
            Self::ResourceUnavailable => (-32002, "Resource unavailable"),
            Self::NotInitialized | Self::AlreadyInitialized => (-32000, "Invalid lifecycle state"),
        };
        let mut fields = vec![
            ("code", Value::Number(code.to_string())),
            ("message", string(message)),
        ];
        if let Some(code) = match self {
            Self::NotInitialized => Some("notInitialized"),
            Self::AlreadyInitialized => Some("alreadyInitialized"),
            Self::ResourceUnavailable => Some("unavailable"),
            _ => None,
        } {
            fields.push(("data", object([("code", string(code))])));
        }
        envelope(id, "error", fields_value(fields)).expect("bounded fixed protocol error")
    }
}

fn tool_result(id: &RequestId, is_error: bool, data: Value) -> Result<Output> {
    let bytes = json::encode(&data, Limits::WIRE).map_err(|_| CodecError::UnsupportedData)?;
    let text = String::from_utf8(bytes).map_err(|_| CodecError::UnsupportedData)?;
    result_output(
        id,
        object([
            ("isError", Value::Bool(is_error)),
            ("structuredContent", data),
            (
                "content",
                Value::Array(vec![object([
                    ("type", string("text")),
                    ("text", string(text)),
                ])]),
            ),
        ]),
    )
}

fn result_output(id: &RequestId, result: Value) -> Result<Output> {
    envelope(Some(id), "result", result)
}

fn envelope(id: Option<&RequestId>, field: &str, value: Value) -> Result<Output> {
    let mut fields = vec![("jsonrpc", string("2.0"))];
    if let Some(id) = id {
        fields.push(("id", id.value()));
    }
    fields.push((field, value));
    let mut bytes = json::encode(&fields_value(fields), Limits::WIRE)
        .map_err(|_| CodecError::UnsupportedData)?;
    bytes.push(b'\n');
    Ok(Output(bytes))
}

fn fields_value(fields: Vec<(&str, Value)>) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

#[cfg(test)]
mod conformance;
