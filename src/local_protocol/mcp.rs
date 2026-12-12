//! The fixed MCP stdio profile's bounded framing and session codec.
//! A decoded call is an integration intention; it grants no authority.
use super::*;
use std::io::{self, BufRead};

mod bridge;
mod catalogue;
mod origin;
mod resources;

pub(crate) use bridge::{
    AuthorizeFrame, LocalConnection, run_stdio_local, run_stdio_protected,
    run_stdio_with_credential_file_via,
};
pub use bridge::{run_stdio, run_stdio_with_credential_file};
pub(crate) use origin::IntentOrigin;
pub use resources::Resource;

pub const VERSION: &str = "2025-11-25";
const MODERN_VERSION: &str = "2026-07-28";
const PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
const SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
const LOCAL_ID: &str = "mcp";
const INSTRUCTIONS: &str = "Check access with list_wallets, then list_accounts. For first funding, use request_funding_address and retry with the saved key while pending. Check get_sync_status before payments. Null amounts are unavailable. Save each effect and its 32-byte random request key before sending. Replay exactly after a lost reply. Use get_operation for payment status. The owner reviews the exact pendingApproval preview. Report confirmation from verified chain accounting.";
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
pub struct Output {
    bytes: Vec<u8>,
    id: Option<RequestId>,
}

impl Output {
    /// One compact JSON-RPC object with a final LF.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// A connection-local correlation ID; never a wallet request key.
#[derive(Clone)]
pub struct RequestId(Id, Protocol);

impl PartialEq for RequestId {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for RequestId {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Legacy,
    Modern,
}

#[derive(Clone, PartialEq, Eq)]
enum Id {
    Text(String),
    Integer(i64),
}

impl RequestId {
    fn decode(value: Value) -> Option<Self> {
        match value {
            Value::String(s) if s.len() <= 128 => Some(Self(Id::Text(s), Protocol::Legacy)),
            Value::Number(n) => {
                let n = n.parse::<i64>().ok()?;
                (-MAX_ID..=MAX_ID)
                    .contains(&n)
                    .then_some(Self(Id::Integer(n), Protocol::Legacy))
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

    fn modern(&self) -> bool {
        self.1 == Protocol::Modern
    }

    /// Project only the correlated reply from the pinned integration exchange.
    fn complete_call(&self, reply: Reply) -> Output {
        self.complete_call_with_intent(reply, None)
    }

    fn complete_call_with_intent(&self, reply: Reply, intent: Option<[u8; 32]>) -> Output {
        if reply.id().as_str() != LOCAL_ID {
            return self.internal_error();
        }
        let is_error = reply.error().is_some();
        let Ok(mut data) = reply.into_public_value() else {
            return self.internal_error();
        };
        if let Some(intent) = intent {
            origin::expose_local_key(&mut data, intent);
        }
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

enum LiveId {
    Vacant,
    Ignore,
    Retire,
}

/// One transport connection's lifecycle. It does not perform or admit IO.
pub struct Session {
    profile: Profile,
    phase: Phase,
    subscriptions: bool,
    modern_seen: bool,
    local: bool,
    admitted_intent: Option<[u8; 32]>,
}

impl Session {
    pub fn new(profile: Profile) -> Self {
        Self::with_access(profile, true, false)
    }

    fn with_access(profile: Profile, subscriptions: bool, local: bool) -> Self {
        Self {
            profile,
            phase: Phase::New,
            subscriptions,
            modern_seen: false,
            local,
            admitted_intent: None,
        }
    }

    /// Decode one complete payload from `read_payload`, excluding its LF.
    pub fn receive(&mut self, payload: &[u8]) -> Event {
        self.receive_with_live_check(payload, |_| LiveId::Vacant)
            .expect("standalone codec has no live request")
    }

    // None tells the bridge to retire without emitting another reply with
    // its live tool ID, even for a malformed request.
    fn receive_with_live_check(
        &mut self,
        payload: &[u8],
        live_tool: impl FnOnce(&RequestId) -> LiveId,
    ) -> Option<Event> {
        self.admitted_intent = None;
        self.decode(payload, live_tool)
            .unwrap_or_else(|(error, id)| Some(Event::Reply(error.output(id.as_ref()))))
    }

    fn decode(
        &mut self,
        payload: &[u8],
        live_tool: impl FnOnce(&RequestId) -> LiveId,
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
        if let Some(id) = &id {
            match live_tool(id) {
                LiveId::Vacant => (),
                LiveId::Ignore => return Ok(Some(Event::Ignore)),
                LiveId::Retire => return Ok(None),
            }
        }
        let Ok(method) = fields.take("method").and_then(text) else {
            return Err((Error::InvalidRequest, id));
        };
        let version = fields.optional("jsonrpc");
        let params = fields.optional("params");
        if !matches!(version, Some(Value::String(v)) if v == "2.0") || fields.finish().is_err() {
            return Err((Error::InvalidRequest, id));
        }
        let Some(mut id) = id else {
            return Ok(Some(self.notification(&method, params)));
        };
        id.1 = protocol(&method, params.as_ref()).map_err(|error| (error, Some(id.clone())))?;
        // For an unmarked pre-handshake call, this selects only the error
        // diagnostic. Modern dispatch still requires valid metadata each time.
        self.modern_seen |= id.modern();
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
                if id.modern() {
                    return Err(Error::UnknownMethod);
                }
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
                            ("tools", tool_capabilities()),
                            (
                                "resources",
                                object([("subscribe", Value::Bool(self.subscriptions))]),
                            ),
                        ]),
                    ),
                    ("serverInfo", server_info()),
                    ("instructions", string(INSTRUCTIONS)),
                ])
            }
            "server/discover" => {
                no_params(params)?;
                object([
                    ("supportedVersions", supported_versions()),
                    (
                        "capabilities",
                        object([("tools", tool_capabilities()), ("resources", object([]))]),
                    ),
                    ("_meta", object([(SERVER_INFO, server_info())])),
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
                if !id.modern() && self.phase != Phase::Ready =>
            {
                return Err(if self.phase == Phase::New && self.modern_seen {
                    Error::InvalidParams
                } else {
                    Error::NotInitialized
                });
            }
            "tools/list" => {
                no_params(params)?;
                catalogue::list(id.modern(), self.local)
            }
            "resources/list" => {
                no_params(params)?;
                object([("resources", Value::Array(vec![]))])
            }
            "resources/templates/list" => {
                no_params(params)?;
                resources::templates()
            }
            "resources/subscribe" | "resources/unsubscribe"
                if id.modern() || !self.subscriptions =>
            {
                return Err(Error::UnknownMethod);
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
                let mut args = Obj::new(args)?;
                let mut intent = None;
                if self.local
                    && matches!(
                        name.as_str(),
                        "submit_payment" | "cancel_operation" | "get_operation"
                    )
                {
                    intent = args.optional_as(catalogue::INTENT_REQUEST_KEY, local_intent)?;
                    if intent.is_none() && name != "get_operation" {
                        return Err(Error::InvalidParams);
                    }
                }
                let command = request::parse_command(&name, args, self.profile)?;
                if self.local {
                    use crate::wallet::{EffectKind, OperationSelector, ReadRequest};
                    intent = match &command {
                        Command::PreparePayment(payment) => Some(payment.request_key),
                        Command::Read(ReadRequest::GetOperation {
                            selector:
                                OperationSelector::ByRequest {
                                    effect_kind: EffectKind::PreparePayment,
                                    request_key,
                                },
                            ..
                        }) if intent.is_none_or(|intent| intent == *request_key) => {
                            Some(*request_key)
                        }
                        Command::Read(ReadRequest::GetOperation {
                            selector:
                                OperationSelector::ByRequest {
                                    effect_kind: EffectKind::PreparePayment,
                                    ..
                                },
                            ..
                        }) => return Err(Error::InvalidParams),
                        _ => intent,
                    };
                }
                self.admitted_intent = intent;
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
        let output = match method {
            "server/discover" | "tools/list" | "resources/list" | "resources/templates/list" => {
                cacheable_result(id, result)
            }
            _ => result_output(id, result),
        };
        output.map(Event::Reply).map_err(|_| Error::Internal)
    }

    fn notification(&mut self, method: &str, params: Option<Value>) -> Event {
        match method {
            "notifications/initialized" => {
                if self.phase == Phase::AwaitInitialized && no_params(params).is_ok() {
                    self.phase = Phase::Ready;
                }
                Event::Ignore
            }
            "notifications/cancelled" if protocol(method, params.as_ref()).is_ok() => {
                cancel_target(params).map_or(Event::Ignore, Event::Cancel)
            }
            _ => Event::Ignore,
        }
    }
}

fn supported_versions() -> Value {
    Value::Array(vec![string(MODERN_VERSION), string(VERSION)])
}

fn server_info() -> Value {
    object([
        ("name", string("Olivine")),
        ("version", string(env!("CARGO_PKG_VERSION"))),
    ])
}

fn tool_capabilities() -> Value {
    object([("listChanged", Value::Bool(false))])
}

fn protocol(method: &str, params: Option<&Value>) -> std::result::Result<Protocol, Error> {
    let meta = match params {
        Some(Value::Object(params)) => params
            .iter()
            .find(|(key, _)| key == "_meta")
            .map(|(_, value)| value),
        _ => None,
    };
    let Some(Value::Object(meta)) = meta else {
        return if method == "server/discover" || meta.is_some() {
            Err(Error::InvalidParams)
        } else {
            Ok(Protocol::Legacy)
        };
    };
    let field = |key| {
        meta.iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    };
    let version = field(PROTOCOL_VERSION);
    let capabilities = field(CLIENT_CAPABILITIES);
    let info = field(CLIENT_INFO);
    if method != "server/discover"
        && !meta
            .iter()
            .any(|(key, _)| key.starts_with("io.modelcontextprotocol/"))
    {
        return Ok(Protocol::Legacy);
    }
    let (Some(Value::String(version)), Some(Value::Object(_))) = (version, capabilities) else {
        return Err(Error::InvalidParams);
    };
    if let Some(info) = info {
        let mut info = Obj::new(info.clone())?;
        info.take_as("name", text)?;
        info.take_as("version", text)?;
    }
    match version.as_str() {
        MODERN_VERSION => Ok(Protocol::Modern),
        VERSION if method != "server/discover" => Ok(Protocol::Legacy),
        VERSION => Ok(Protocol::Modern),
        version if version.len() <= 128 => Err(Error::UnsupportedVersion(version.into())),
        _ => Err(Error::InvalidParams),
    }
}

fn local_intent(value: Value) -> Result<[u8; 32]> {
    crate::wallet_state::unhex(&text(value)?)
        .ok()
        .filter(|key| *key != [0; 32])
        .ok_or(CodecError::InvalidArguments)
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

enum Error {
    Parse,
    InvalidRequest,
    UnknownMethod,
    InvalidParams,
    Internal,
    NotInitialized,
    AlreadyInitialized,
    ResourceUnavailable,
    ResourceBusy,
    UnsupportedVersion(String),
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
            Self::ResourceBusy => (1, "Resource busy"),
            Self::UnsupportedVersion(_) => (-32022, "Unsupported protocol version"),
            Self::NotInitialized | Self::AlreadyInitialized => (-32000, "Invalid lifecycle state"),
        };
        let mut fields = vec![
            ("code", Value::Number(code.to_string())),
            ("message", string(message)),
        ];
        if let Self::UnsupportedVersion(version) = self {
            fields.push((
                "data",
                object([
                    ("supported", supported_versions()),
                    ("requested", string(version)),
                ]),
            ));
            return envelope(id, "error", fields_value(fields)).expect("bounded version error");
        }
        if let Some(code) = match self {
            Self::NotInitialized => Some("notInitialized"),
            Self::AlreadyInitialized => Some("alreadyInitialized"),
            Self::ResourceUnavailable => Some("unavailable"),
            Self::ResourceBusy => Some("busy"),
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
    let mut result = result;
    if id.modern() {
        let Value::Object(fields) = &mut result else {
            return Err(CodecError::UnsupportedData);
        };
        fields.insert(0, ("resultType".into(), string("complete")));
    }
    envelope(Some(id), "result", result)
}

fn cacheable_result(id: &RequestId, mut result: Value) -> Result<Output> {
    if id.modern() {
        let Value::Object(fields) = &mut result else {
            return Err(CodecError::UnsupportedData);
        };
        fields.push(("ttlMs".into(), Value::Number("0".into())));
        fields.push(("cacheScope".into(), string("private")));
    }
    result_output(id, result)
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
    Ok(Output {
        bytes,
        id: id.cloned(),
    })
}

fn fields_value(fields: Vec<(&str, Value)>) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

#[cfg(test)]
mod conformance;
