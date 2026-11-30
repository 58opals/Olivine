//! Fixed local version-1 wire values and bounded concrete byte framing.
//!
//! Parsing and framing confer no authentication, endpoint role, effect or
//! descriptor-disclosure authority. The future runtime owns those barriers.

use std::fmt;

use crate::{
    contextual::Profile,
    json::{self, Limits, Value},
    wallet_state,
};

pub use crate::wallet::{AuthRole, RefusalCode};

mod auth;
mod client_auth;
mod discovery;
pub mod mcp;
mod payment_list;
mod receipt_list;
mod reply;
mod request;
mod request_encode;
mod request_fields;
mod stream;

pub use auth::*;
pub(crate) use client_auth::{AuthenticatedOwner, answer_owner_inspection};
pub use client_auth::{ExpectedServer, answer_challenge};
pub(crate) use discovery::{
    MAX_RECOVERY_DISCOVERY_ROWS, encode_recovery_coverage_request,
    encode_recovery_discovery_request,
};
pub use discovery::{
    RecoveryCoverageRequest, RecoveryDiscoveryRequest, recovery_coverage_from_params,
    recovery_discovery_from_params,
};
pub(crate) use receipt_list::{ReceiptMonitor, ReceiptPage, ReceiptPoint};
pub use reply::*;
pub use request::*;
pub use request_encode::{encode_request, export_filename_from_params, request_from_params};
pub use stream::{Frame, FramedStream, ReadStatus, StreamError, WriteStatus};

pub const MAX_FRAME_BYTES: usize = 262_144;
pub const AUTH_FRAME_BYTES: usize = 4_096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    InvalidArguments,
    UnsupportedData,
}
impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidArguments => "invalid local message",
            Self::UnsupportedData => "unsupported local output",
        })
    }
}
impl std::error::Error for CodecError {}

type Result<T> = std::result::Result<T, CodecError>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerError {
    NetworkUnreachable,
    NativeConnectionRefused,
    HttpsHelperMissing,
    HttpsCertificateVerificationFailed,
    HttpsTrustUnavailable,
    HttpsConnectionTimedOut,
    HttpsProxyTimedOut,
    HttpsSourceDisagreement,
}

impl PeerError {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkUnreachable => "networkUnreachable",
            Self::NativeConnectionRefused => "nativeConnectionRefused",
            Self::HttpsHelperMissing => "httpsHelperMissing",
            Self::HttpsCertificateVerificationFailed => "httpsCertificateVerificationFailed",
            Self::HttpsTrustUnavailable => "httpsTrustUnavailable",
            Self::HttpsConnectionTimedOut => "httpsConnectionTimedOut",
            Self::HttpsProxyTimedOut => "httpsProxyTimedOut",
            Self::HttpsSourceDisagreement => "httpsSourceDisagreement",
        }
    }

    fn parse(code: &str) -> Option<Self> {
        [
            Self::NetworkUnreachable,
            Self::NativeConnectionRefused,
            Self::HttpsHelperMissing,
            Self::HttpsCertificateVerificationFailed,
            Self::HttpsTrustUnavailable,
            Self::HttpsConnectionTimedOut,
            Self::HttpsProxyTimedOut,
            Self::HttpsSourceDisagreement,
        ]
        .into_iter()
        .find(|reason| reason.as_str() == code)
    }
}

impl From<crate::https::Failure> for PeerError {
    fn from(failure: crate::https::Failure) -> Self {
        match failure {
            crate::https::Failure::CertificateVerification => {
                Self::HttpsCertificateVerificationFailed
            }
            crate::https::Failure::PlatformTrust => Self::HttpsTrustUnavailable,
            crate::https::Failure::ConnectionTimeout => Self::HttpsConnectionTimedOut,
            crate::https::Failure::ProxyTimeout => Self::HttpsProxyTimedOut,
        }
    }
}

/// Correlation is not a durable request key or an authorization token.
#[derive(Clone, PartialEq, Eq)]
pub struct CorrelationId(String);
impl CorrelationId {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.is_empty() || value.len() > 64 || !value.is_ascii() {
            return Err(CodecError::InvalidArguments);
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for CorrelationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CorrelationId(..)")
    }
}

// JSON already rejects decoded duplicate keys. Taking every declared member
// and rejecting leftovers gives each fixed schema one closed admission path.
struct Obj(Vec<(String, Value)>);
impl Obj {
    fn new(value: Value) -> Result<Self> {
        match value {
            Value::Object(fields) => Ok(Self(fields)),
            _ => Err(CodecError::InvalidArguments),
        }
    }
    fn take(&mut self, key: &str) -> Result<Value> {
        self.optional(key).ok_or(CodecError::InvalidArguments)
    }
    fn take_as<T>(&mut self, key: &str, parse: impl FnOnce(Value) -> Result<T>) -> Result<T> {
        parse(self.take(key)?)
    }
    fn optional(&mut self, key: &str) -> Option<Value> {
        let index = self.0.iter().position(|(name, _)| name == key)?;
        Some(self.0.remove(index).1)
    }
    fn optional_as<T>(
        &mut self,
        key: &str,
        parse: impl FnOnce(Value) -> Result<T>,
    ) -> Result<Option<T>> {
        self.optional(key).map(parse).transpose()
    }
    fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(CodecError::InvalidArguments)
        }
    }
}
fn text(value: Value) -> Result<String> {
    match value {
        Value::String(text) => Ok(text),
        _ => Err(CodecError::InvalidArguments),
    }
}
fn decimal(value: Value) -> Result<u64> {
    let value = text(value)?;
    decimal_text(&value)
}
fn decimal_text(value: &str) -> Result<u64> {
    if !unsigned(value) {
        return Err(CodecError::InvalidArguments);
    }
    value.parse().map_err(|_| CodecError::InvalidArguments)
}
fn unsigned(value: &str) -> bool {
    value == "0"
        || (value
            .as_bytes()
            .first()
            .is_some_and(|byte| (b'1'..=b'9').contains(byte))
            && value.bytes().all(|byte| byte.is_ascii_digit()))
}
fn positive(value: Value) -> Result<u64> {
    let value = decimal(value)?;
    if value == 0 {
        Err(CodecError::InvalidArguments)
    } else {
        Ok(value)
    }
}
fn fixed_hex<const N: usize>(value: Value) -> Result<[u8; N]> {
    wallet_state::unhex(&text(value)?).map_err(|_| CodecError::InvalidArguments)
}
fn identifier(value: Value) -> Result<[u8; request_fields::IDENTIFIER_BYTES]> {
    let value = fixed_hex(value)?;
    if value == [0; request_fields::IDENTIFIER_BYTES] {
        Err(CodecError::InvalidArguments)
    } else {
        Ok(value)
    }
}
fn network(value: Value) -> Result<Profile> {
    match value {
        Value::Number(number) if number == "1" => Ok(Profile::Mainnet),
        Value::Number(number) if number == "2" => Ok(Profile::Chipnet),
        _ => Err(CodecError::InvalidArguments),
    }
}
fn version(value: Value) -> Result<bool> {
    match value {
        Value::Number(number) if unsigned(&number) => Ok(number == "1"),
        _ => Err(CodecError::InvalidArguments),
    }
}
fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}
fn string(value: impl Into<String>) -> Value {
    Value::String(value.into())
}
fn uint(value: u64) -> Value {
    string(value.to_string())
}
fn hex(value: &[u8]) -> Value {
    string(wallet_state::hex(value))
}
fn profile_value(profile: Profile) -> Value {
    Value::Number(
        match profile {
            Profile::Mainnet => "1",
            Profile::Chipnet => "2",
        }
        .into(),
    )
}
fn encode_value(value: Value, max_bytes: usize) -> Result<Frame> {
    let mut bytes = json::encode(&value, Limits::WIRE).map_err(|_| CodecError::UnsupportedData)?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        bytes.fill(0);
        return Err(CodecError::UnsupportedData);
    }
    Frame::new(bytes).map_err(|_| CodecError::UnsupportedData)
}

#[cfg(test)]
pub(crate) mod conformance;
