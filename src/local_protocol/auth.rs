//! Authentication message grammar only; proof acceptance stays in wallet auth.
use super::*;

#[derive(Clone, PartialEq, Eq)]
pub struct Hello {
    pub principal_id: [u8; 16],
    pub credential_generation: u64,
    pub client_nonce: [u8; 32],
}

/// Principal is intentionally absent: a client retains it from its own hello.
#[derive(Clone, PartialEq, Eq)]
pub struct WireChallenge {
    pub role: AuthRole,
    pub profile: Profile,
    pub wallet_id: [u8; 16],
    pub recovery_generation: [u8; 16],
    pub credential_generation: u64,
    pub runtime_epoch: [u8; 32],
    pub client_nonce: [u8; 32],
    pub server_nonce: [u8; 32],
    pub server_proof: [u8; 32],
}
impl From<&crate::wallet::Challenge> for WireChallenge {
    fn from(value: &crate::wallet::Challenge) -> Self {
        Self {
            role: value.role,
            profile: value.profile,
            wallet_id: value.wallet_id,
            recovery_generation: value.recovery_generation,
            credential_generation: value.credential_generation,
            runtime_epoch: value.runtime_epoch,
            client_nonce: value.client_nonce,
            server_nonce: value.server_nonce,
            server_proof: value.server_proof,
        }
    }
}
#[derive(Clone, PartialEq, Eq)]
pub enum AuthMessage {
    Hello(Hello),
    Challenge(WireChallenge),
    Authenticate([u8; 32]),
    Ready,
    Unavailable,
}
macro_rules! redacted {
    ($($kind:ident),+ $(,)?) => {$ (
        impl fmt::Debug for $kind {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($kind), "(..)"))
            }
        }
    )+};
}
redacted!(Hello, WireChallenge, AuthMessage);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthDecodeError {
    Close,
    Unavailable,
}
impl fmt::Display for AuthDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Close => "invalid authentication frame",
            Self::Unavailable => "authentication unavailable",
        })
    }
}
impl std::error::Error for AuthDecodeError {}

pub fn decode_auth(
    payload: &[u8],
    role: AuthRole,
) -> std::result::Result<AuthMessage, AuthDecodeError> {
    if payload.is_empty() || payload.len() > AUTH_FRAME_BYTES {
        return Err(AuthDecodeError::Close);
    }
    let value = json::parse(payload, Limits::WIRE).map_err(|_| AuthDecodeError::Close)?;
    if !matches!(value, Value::Object(_)) {
        return Err(AuthDecodeError::Close);
    }
    decode(value, role).map_err(|_| AuthDecodeError::Unavailable)
}
fn decode(value: Value, role: AuthRole) -> Result<AuthMessage> {
    let mut input = Obj::new(value)?;
    if !version(input.take("version")?)? {
        return Err(CodecError::InvalidArguments);
    }
    let kind = text(input.take("type")?)?;
    let message = match kind.as_str() {
        "hello" => AuthMessage::Hello(Hello {
            principal_id: fixed_hex(input.take("principal_id")?)?,
            credential_generation: positive(input.take("credential_generation")?)?,
            client_nonce: fixed_hex(input.take("client_nonce")?)?,
        }),
        "challenge" => AuthMessage::Challenge(WireChallenge {
            role: match text(input.take("role")?)?.as_str() {
                "owner" => AuthRole::Owner,
                "integration" => AuthRole::Integration,
                _ => return Err(CodecError::InvalidArguments),
            },
            profile: network(input.take("network")?)?,
            wallet_id: fixed_hex(input.take("wallet_id")?)?,
            recovery_generation: fixed_hex(input.take("recovery_generation")?)?,
            credential_generation: positive(input.take("credential_generation")?)?,
            runtime_epoch: fixed_hex(input.take("runtime_epoch")?)?,
            client_nonce: fixed_hex(input.take("client_nonce")?)?,
            server_nonce: fixed_hex(input.take("server_nonce")?)?,
            server_proof: fixed_hex(input.take("server_proof")?)?,
        }),
        "authenticate" => AuthMessage::Authenticate(fixed_hex(input.take("client_proof")?)?),
        "ready" => AuthMessage::Ready,
        "unavailable" => AuthMessage::Unavailable,
        _ => return Err(CodecError::InvalidArguments),
    };
    input.finish()?;
    validate(&message, role)?;
    Ok(message)
}
fn validate(message: &AuthMessage, role: AuthRole) -> Result<()> {
    let valid = match message {
        AuthMessage::Hello(hello) => match role {
            AuthRole::Owner => hello.principal_id == [0; 16] && hello.credential_generation == 1,
            AuthRole::Integration => {
                hello.principal_id != [0; 16] && hello.credential_generation != 0
            }
        },
        AuthMessage::Challenge(challenge) => {
            challenge.role == role
                && match role {
                    AuthRole::Owner => {
                        challenge.credential_generation == 1
                            && (challenge.wallet_id == [0; 16])
                                == (challenge.recovery_generation == [0; 16])
                    }
                    AuthRole::Integration => {
                        challenge.credential_generation != 0
                            && challenge.wallet_id != [0; 16]
                            && challenge.recovery_generation != [0; 16]
                    }
                }
        }
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        Err(CodecError::InvalidArguments)
    }
}
pub fn encode_auth(message: &AuthMessage) -> Result<Frame> {
    let value = match message {
        AuthMessage::Hello(hello) => {
            let role = if hello.principal_id == [0; 16] {
                AuthRole::Owner
            } else {
                AuthRole::Integration
            };
            validate(message, role)?;
            object([
                ("version", Value::Number("1".into())),
                ("type", string("hello")),
                ("principal_id", hex(&hello.principal_id)),
                ("credential_generation", uint(hello.credential_generation)),
                ("client_nonce", hex(&hello.client_nonce)),
            ])
        }
        AuthMessage::Challenge(challenge) => {
            validate(message, challenge.role)?;
            object([
                ("version", Value::Number("1".into())),
                ("type", string("challenge")),
                (
                    "role",
                    string(match challenge.role {
                        AuthRole::Owner => "owner",
                        AuthRole::Integration => "integration",
                    }),
                ),
                ("network", profile_value(challenge.profile)),
                ("wallet_id", hex(&challenge.wallet_id)),
                ("recovery_generation", hex(&challenge.recovery_generation)),
                (
                    "credential_generation",
                    uint(challenge.credential_generation),
                ),
                ("runtime_epoch", hex(&challenge.runtime_epoch)),
                ("client_nonce", hex(&challenge.client_nonce)),
                ("server_nonce", hex(&challenge.server_nonce)),
                ("server_proof", hex(&challenge.server_proof)),
            ])
        }
        AuthMessage::Authenticate(proof) => object([
            ("version", Value::Number("1".into())),
            ("type", string("authenticate")),
            ("client_proof", hex(proof)),
        ]),
        AuthMessage::Ready | AuthMessage::Unavailable => object([
            ("version", Value::Number("1".into())),
            (
                "type",
                string(if matches!(message, AuthMessage::Ready) {
                    "ready"
                } else {
                    "unavailable"
                }),
            ),
        ]),
    };
    encode_value(value, AUTH_FRAME_BYTES)
}
