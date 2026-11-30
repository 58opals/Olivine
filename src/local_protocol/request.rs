//! Closed wire intentions and existing version-1 content normalization.
use super::{request_fields::*, *};
use crate::{
    authority::{self, EffectTag},
    cashaddr,
    transaction::MAX_MONEY,
    wallet::{
        Enrollment, OperationSelector, ReadRequest, ReceiveRequest, Revocation, Rotation,
        SynchronizeRequest,
    },
};

pub struct Request {
    pub id: CorrelationId,
    pub command: Command,
}

pub(crate) enum RuntimeRequest {
    Ordinary(Request),
    Discovery {
        id: CorrelationId,
        request: RecoveryDiscoveryRequest,
    },
    Coverage {
        id: CorrelationId,
        request: RecoveryCoverageRequest,
    },
    InvalidDiscovery {
        id: CorrelationId,
    },
}
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Request(..)")
    }
}

pub enum RequestError {
    Close,
    Reply {
        id: CorrelationId,
        code: RefusalCode,
    },
}
impl fmt::Debug for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Close => f.write_str("RequestError::Close"),
            Self::Reply { code, .. } => f.debug_tuple("RequestError::Reply").field(code).finish(),
        }
    }
}
impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("local request unavailable")
    }
}
impl std::error::Error for RequestError {}

/// Raw passphrase bytes; no trimming, UTF-8 conversion, or normalization.
/// Safe Rust clearing is practical cleanup, not guaranteed memory erasure.
pub struct UnlockMaterial(Vec<u8>);
impl UnlockMaterial {
    pub(crate) fn from_raw(mut bytes: Vec<u8>) -> Result<Self> {
        if !(16..=1024).contains(&bytes.len()) {
            bytes.fill(0);
            return Err(CodecError::InvalidArguments);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    fn decode(value: Value) -> Result<Self> {
        let encoded = Self(text(value)?.into_bytes());
        if !(32..=2048).contains(&encoded.0.len())
            || !encoded.0.len().is_multiple_of(2)
            || !encoded
                .0
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            return Err(CodecError::InvalidArguments);
        }
        let mut decoded = Self::from_raw(vec![0; encoded.0.len() / 2])?;
        for (out, pair) in decoded.0.iter_mut().zip(encoded.0.as_chunks::<2>().0) {
            *out = u8::from_str_radix(
                std::str::from_utf8(pair).map_err(|_| CodecError::InvalidArguments)?,
                16,
            )
            .map_err(|_| CodecError::InvalidArguments)?;
        }
        Ok(decoded)
    }
}
impl Drop for UnlockMaterial {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}
impl fmt::Debug for UnlockMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnlockMaterial([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentPolicy {
    Autonomous,
    ApprovalRequired,
}
pub use crate::wallet::{OperationRequest, PrepareRequest};
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PolicyRequest {
    pub wallet_id: [u8; 16],
    pub request_key: [u8; 32],
    pub expected_policy_revision: u64,
    pub policy: PaymentPolicy,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ClientSpendingRequest {
    pub wallet_id: [u8; 16],
    pub request_key: [u8; 32],
    pub expected_policy_revision: u64,
    pub integration_id: [u8; 16],
    pub expected_credential_generation: u64,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub wallet_id: [u8; 16],
    pub request_key: [u8; 32],
    pub operation_id: [u8; 16],
    pub preview_digest: [u8; 32],
    pub expected_policy_revision: u64,
    pub expected_recovery_generation: [u8; 16],
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EnableRequest {
    pub wallet_id: [u8; 16],
    pub request_key: [u8; 32],
    pub expected_recovery_generation: [u8; 16],
    pub expected_state_commitment: [u8; 32],
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ActivateRecoveryRequest {
    pub enable: EnableRequest,
    pub point: [u8; 32],
    pub instance: [u8; 16],
    pub confirm_exclusive: bool,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OwnerRelayRequest {
    pub wallet_id: [u8; 16],
    pub request_key: [u8; 32],
    pub operation_id: [u8; 16],
    pub transaction_digest: [u8; 32],
    pub expected_policy_revision: u64,
    pub expected_recovery_generation: [u8; 16],
    pub expected_account_restriction_revision: u64,
}

/// Recognizing a future intention does not enable its effect handler.
pub enum Command {
    Read(ReadRequest),
    Synchronize(SynchronizeRequest),
    Receive(ReceiveRequest),
    FundingAddress(ReceiveRequest),
    PreparePayment(PrepareRequest),
    SubmitPayment(OperationRequest),
    CancelOperation(OperationRequest),
    GetOwnerStatus,
    GetRuntimeVersion,
    GetClockStatus,
    Unlock(UnlockMaterial),
    ExportRecovery {
        filename: String,
        material: UnlockMaterial,
    },
    RotatePassphrase {
        passphrase: UnlockMaterial,
    },
    Lock,
    Shutdown,
    EnrollIntegration(Enrollment),
    RotateIntegration(Rotation),
    RevokeIntegration(Revocation),
    SetPaymentPolicy(PolicyRequest),
    EnableClientSpending(ClientSpendingRequest),
    ApprovePayment(ApprovalRequest),
    RejectPayment(ApprovalRequest),
    EnableWallet(EnableRequest),
    ActivateRecovery(ActivateRecoveryRequest),
    AuthorizePaymentRelay(OwnerRelayRequest),
}
macro_rules! redacted {
    ($($kind:ident),+ $(,)?) => {$ (
        impl fmt::Debug for $kind {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(concat!(stringify!($kind), "(..)")) }
        }
    )+};
}
redacted!(
    Command,
    PolicyRequest,
    ClientSpendingRequest,
    ApprovalRequest,
    EnableRequest,
    OwnerRelayRequest
);

/// Immutable canonical bytes; a digest is content identity, not authorization.
pub struct NormalizedEffect {
    wallet_id: [u8; 16],
    request_key: [u8; 32],
    tag: EffectTag,
    payload: Vec<u8>,
}
redacted!(NormalizedEffect);
impl NormalizedEffect {
    pub fn wallet_id(&self) -> [u8; 16] {
        self.wallet_id
    }
    pub fn request_key(&self) -> [u8; 32] {
        self.request_key
    }
    pub fn effect_tag(&self) -> u16 {
        self.tag.as_u16()
    }
    pub fn request_format(&self) -> u16 {
        authority::REQUEST_FORMAT
    }
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
    pub fn binding_digest(&self, principal: &[u8; 16]) -> Result<[u8; 32]> {
        authority::binding_digest(
            &self.wallet_id,
            principal,
            self.tag,
            &self.request_key,
            authority::REQUEST_FORMAT,
            &self.payload,
        )
        .map_err(|_| CodecError::InvalidArguments)
    }
}

impl Command {
    pub fn method(&self) -> &'static str {
        match self {
            Self::Read(request) => match request {
                ReadRequest::ListWallets => "list_wallets",
                ReadRequest::ListAccounts { .. } => "list_accounts",
                ReadRequest::GetBalance { .. } => "get_balance",
                ReadRequest::ListTransactions { .. } => "list_transactions",
                ReadRequest::ListUtxos { .. } => "list_utxos",
                ReadRequest::ListIncomingPayments { .. } => "list_incoming_payments",
                ReadRequest::GetSyncStatus { .. } => "get_sync_status",
                ReadRequest::GetOperation { .. } => "get_operation",
                ReadRequest::FundingAddress { .. } => "funding_address_projection",
                ReadRequest::FirstFundingAddress { .. } => "get_first_funding_address",
                ReadRequest::GetWordsReceiveOperation { .. } => "get_words_receive_operation",
                ReadRequest::ListPayments { .. } => "list_payments",
                ReadRequest::GetPaymentRelayContext { .. } => "get_payment_relay_context",
                ReadRequest::ListIntegrations { .. } => "list_integrations",
                ReadRequest::GetRecoveryStatus { .. } => "get_recovery_status",
                ReadRequest::GetAllocationFrontiers { .. } => "get_allocation_frontiers",
                ReadRequest::VerifyRecoveredReceiveAddress { .. } => {
                    "verify_recovered_receive_address"
                }
                ReadRequest::GetPaymentPolicy { .. } => "get_payment_policy",
            },
            Self::Synchronize(_) => "synchronize_account",
            Self::Receive(_) => "create_receive_request",
            Self::FundingAddress(_) => "request_funding_address",
            Self::PreparePayment(_) => "prepare_payment",
            Self::SubmitPayment(_) => "submit_payment",
            Self::CancelOperation(_) => "cancel_operation",
            Self::GetOwnerStatus => "get_owner_status",
            Self::GetRuntimeVersion => "get_runtime_version",
            Self::GetClockStatus => "get_clock_status",
            Self::Unlock(_) => "unlock",
            Self::ExportRecovery { .. } => "export_recovery",
            Self::RotatePassphrase { .. } => "rotate_passphrase",
            Self::Lock => "lock",
            Self::Shutdown => "shutdown",
            Self::EnrollIntegration(_) => "enroll_integration",
            Self::RotateIntegration(_) => "rotate_integration",
            Self::RevokeIntegration(_) => "revoke_integration",
            Self::SetPaymentPolicy(_) => "set_payment_policy",
            Self::EnableClientSpending(_) => "enable_client_spending",
            Self::ApprovePayment(_) => "approve_payment",
            Self::RejectPayment(_) => "reject_payment",
            Self::EnableWallet(_) => "enable_wallet",
            Self::ActivateRecovery(_) => "activate_recovery",
            Self::AuthorizePaymentRelay(_) => "authorize_payment_relay",
        }
    }
    pub fn normalized(&self) -> Result<Option<NormalizedEffect>> {
        let (wallet_id, request_key, tag, payload) = match self {
            Self::Synchronize(r) => (
                r.wallet_id,
                r.request_key,
                EffectTag::Synchronize,
                authority::account_payload(&r.account_id, r.profile).to_vec(),
            ),
            Self::Receive(r) | Self::FundingAddress(r) => (
                r.wallet_id,
                r.request_key,
                EffectTag::Receive,
                authority::account_payload(&r.account_id, r.profile).to_vec(),
            ),
            Self::PreparePayment(r) => {
                let mut p = authority::account_payload(&r.account_id, r.profile).to_vec();
                p.extend_from_slice(&25u32.to_le_bytes());
                p.extend_from_slice(&r.recipient_script);
                p.extend_from_slice(&r.amount_sat.to_le_bytes());
                p.extend_from_slice(&1u64.to_le_bytes());
                p.extend_from_slice(&300u32.to_le_bytes());
                r.limits
                    .append_to(&mut p)
                    .map_err(|_| CodecError::InvalidArguments)?;
                (r.wallet_id, r.request_key, EffectTag::Prepare, p)
            }
            Self::SubmitPayment(r) => (
                r.wallet_id,
                r.request_key,
                EffectTag::Submit,
                r.operation_id.to_vec(),
            ),
            Self::CancelOperation(r) => (
                r.wallet_id,
                r.request_key,
                EffectTag::Cancel,
                r.operation_id.to_vec(),
            ),
            Self::EnrollIntegration(r) => {
                let mut p = authority::account_payload(&r.account_id, r.profile).to_vec();
                p.extend_from_slice(&r.capabilities.to_le_bytes());
                p.push(u8::from(r.expires_at.is_some()));
                p.extend_from_slice(&r.expires_at.unwrap_or(0).to_le_bytes());
                (r.wallet_id, r.request_key, EffectTag::EnrollIntegration, p)
            }
            Self::RotateIntegration(r) => (
                r.wallet_id,
                r.request_key,
                EffectTag::RotateIntegration,
                join(&[
                    &r.integration_id,
                    &r.expected_credential_generation.to_le_bytes(),
                ]),
            ),
            Self::RevokeIntegration(r) => (
                r.wallet_id,
                r.request_key,
                EffectTag::RevokeIntegration,
                r.integration_id.to_vec(),
            ),
            Self::SetPaymentPolicy(r) => (
                r.wallet_id,
                r.request_key,
                EffectTag::SetPaymentPolicy,
                join(&[
                    &r.expected_policy_revision.to_le_bytes(),
                    &[match r.policy {
                        PaymentPolicy::Autonomous => 0,
                        PaymentPolicy::ApprovalRequired => 1,
                    }],
                ]),
            ),
            Self::EnableClientSpending(r) => (
                r.wallet_id,
                r.request_key,
                EffectTag::SetPaymentPolicy,
                join(&[
                    &r.expected_policy_revision.to_le_bytes(),
                    &[0],
                    &r.integration_id,
                    &r.expected_credential_generation.to_le_bytes(),
                ]),
            ),
            Self::ApprovePayment(r) | Self::RejectPayment(r) => (
                r.wallet_id,
                r.request_key,
                if matches!(self, Self::ApprovePayment(_)) {
                    EffectTag::ApprovePayment
                } else {
                    EffectTag::RejectPayment
                },
                join(&[
                    &r.operation_id,
                    &r.preview_digest,
                    &r.expected_policy_revision.to_le_bytes(),
                    &r.expected_recovery_generation,
                ]),
            ),
            Self::ActivateRecovery(ActivateRecoveryRequest {
                confirm_exclusive: false,
                ..
            }) => {
                return Err(CodecError::InvalidArguments);
            }
            Self::EnableWallet(r)
            | Self::ActivateRecovery(ActivateRecoveryRequest { enable: r, .. }) => (
                r.wallet_id,
                r.request_key,
                EffectTag::EnableWallet,
                join(&[
                    &r.expected_recovery_generation,
                    &r.expected_state_commitment,
                ]),
            ),
            Self::AuthorizePaymentRelay(r) => (
                r.wallet_id,
                r.request_key,
                EffectTag::AuthorizePaymentRelay,
                join(&[
                    &r.operation_id,
                    &r.transaction_digest,
                    &r.expected_policy_revision.to_le_bytes(),
                    &r.expected_recovery_generation,
                    &r.expected_account_restriction_revision.to_le_bytes(),
                ]),
            ),
            _ => return Ok(None),
        };
        if wallet_id == [0; 16] {
            return Err(CodecError::InvalidArguments);
        }
        authority::parse_payload(tag, &payload).map_err(|_| CodecError::InvalidArguments)?;
        Ok(Some(NormalizedEffect {
            wallet_id,
            request_key,
            tag,
            payload,
        }))
    }
}
fn join(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|part| part.iter().copied()).collect()
}

pub fn decode_request(
    payload: &[u8],
    profile: Profile,
) -> std::result::Result<Request, RequestError> {
    let (id, method, params) = decode_envelope(payload)?;
    decode_ordinary(id, &method, params, profile)
}

pub(crate) fn decode_runtime_request(
    payload: &[u8],
    profile: Profile,
) -> std::result::Result<RuntimeRequest, RequestError> {
    let (id, method, params) = decode_envelope(payload)?;
    if method == discovery::METHOD {
        return Ok(match RecoveryDiscoveryRequest::decode(params) {
            Ok(request) => RuntimeRequest::Discovery { id, request },
            Err(_) => RuntimeRequest::InvalidDiscovery { id },
        });
    }
    if method == discovery::COVERAGE_METHOD {
        return Ok(match RecoveryCoverageRequest::decode(params) {
            Ok(request) => RuntimeRequest::Coverage { id, request },
            Err(_) => RuntimeRequest::InvalidDiscovery { id },
        });
    }
    decode_ordinary(id, &method, params, profile).map(RuntimeRequest::Ordinary)
}

fn invalid(id: &CorrelationId) -> RequestError {
    RequestError::Reply {
        id: id.clone(),
        code: RefusalCode::InvalidArguments,
    }
}

fn decode_envelope(
    payload: &[u8],
) -> std::result::Result<(CorrelationId, String, Obj), RequestError> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(RequestError::Close);
    }
    let value = json::parse(payload, Limits::WIRE).map_err(|_| RequestError::Close)?;
    let mut outer = Obj::new(value).map_err(|_| RequestError::Close)?;
    let id = outer
        .take("id")
        .and_then(text)
        .and_then(CorrelationId::new)
        .map_err(|_| RequestError::Close)?;
    let envelope = (|| -> Result<_> {
        let v = outer.take("version")?;
        let method = text(outer.take("method")?)?;
        let params = Obj::new(outer.take("params")?)?;
        outer.finish()?;
        Ok((version(v)?, method, params))
    })();
    let (supported, method, params) = envelope.map_err(|_| invalid(&id))?;
    if !supported {
        return Err(RequestError::Reply {
            id,
            code: RefusalCode::IncompatibleVersion,
        });
    }
    Ok((id, method, params))
}

fn decode_ordinary(
    id: CorrelationId,
    method: &str,
    params: Obj,
    profile: Profile,
) -> std::result::Result<Request, RequestError> {
    let command = parse_command(method, params, profile).map_err(|_| invalid(&id))?;
    Ok(Request { id, command })
}

pub(super) fn canonical_recovered_receive_address(
    profile: Profile,
    address: &str,
) -> Result<String> {
    let network = wallet_state::address_network(profile);
    let hash = cashaddr::decode(network, address).map_err(|_| CodecError::InvalidArguments)?;
    Ok(cashaddr::encode(network, &hash))
}

// These intentions carry the same closed fields in both directions. The
// parser still checks empty/extra fields and normalizes the typed command.
pub(super) trait EffectParameters: Sized {
    fn decode_fields(params: &mut Obj) -> Result<Self>;
    fn encode_fields(&self) -> Vec<(&'static str, Value)>;
}

fn encode_number(value: &u64) -> Value {
    uint(*value)
}

macro_rules! effect_parameters {
    ($request:ident { $($field:ident => $key:expr, $decode:ident, $encode:ident;)* }) => {
        impl EffectParameters for $request {
            fn decode_fields(params: &mut Obj) -> Result<Self> {
                Ok(Self {
                    wallet_id: params.take_as(WALLET_ID, identifier)?,
                    request_key: request_key(params)?,
                    $($field: params.take_as($key, $decode)?,)*
                })
            }

            fn encode_fields(&self) -> Vec<(&'static str, Value)> {
                request_encode::intention(
                    &self.wallet_id, &self.request_key,
                    [$(($key, $encode(&self.$field)),)*],
                )
            }
        }
    };
}

effect_parameters!(Rotation {
    integration_id => "integration_id", identifier, hex;
    expected_credential_generation => "expected_credential_generation", positive, encode_number;
});
effect_parameters!(Revocation {
    integration_id => "integration_id", identifier, hex;
});
effect_parameters!(ClientSpendingRequest {
    expected_policy_revision => "expected_policy_revision", positive, encode_number;
    integration_id => "integration_id", identifier, hex;
    expected_credential_generation => "expected_credential_generation", positive, encode_number;
});
effect_parameters!(ApprovalRequest {
    operation_id => OPERATION_ID, identifier, hex;
    preview_digest => "preview_digest", fixed_hex, hex;
    expected_policy_revision => "expected_policy_revision", positive, encode_number;
    expected_recovery_generation => "expected_recovery_generation", identifier, hex;
});
effect_parameters!(EnableRequest {
    expected_recovery_generation => "expected_recovery_generation", identifier, hex;
    expected_state_commitment => "expected_state_commitment", fixed_hex, hex;
});
effect_parameters!(OwnerRelayRequest {
    operation_id => OPERATION_ID, identifier, hex;
    transaction_digest => "transaction_digest", fixed_hex, hex;
    expected_policy_revision => "expected_policy_revision", positive, encode_number;
    expected_recovery_generation => "expected_recovery_generation", identifier, hex;
    expected_account_restriction_revision =>
        "expected_account_restriction_revision", decimal, encode_number;
});

pub(super) fn parse_command(method: &str, mut p: Obj, profile: Profile) -> Result<Command> {
    let command = match method {
        "list_wallets" => Command::Read(ReadRequest::ListWallets),
        "list_accounts" => Command::Read(ReadRequest::ListAccounts {
            wallet_id: p.take_as(WALLET_ID, identifier)?,
        }),
        "get_balance" | "get_sync_status" => {
            let wallet_id = p.take_as(WALLET_ID, identifier)?;
            let account_id = p.take_as(ACCOUNT_ID, identifier)?;
            Command::Read(if method == "get_balance" {
                ReadRequest::GetBalance {
                    wallet_id,
                    account_id,
                }
            } else {
                ReadRequest::GetSyncStatus {
                    wallet_id,
                    account_id,
                }
            })
        }
        "list_transactions" | "list_utxos" => {
            let wallet_id = p.take_as(WALLET_ID, identifier)?;
            let account_id = p.take_as(ACCOUNT_ID, identifier)?;
            let cursor = p.optional_as(CURSOR, page_cursor)?;
            Command::Read(if method == "list_transactions" {
                ReadRequest::ListTransactions {
                    wallet_id,
                    account_id,
                    cursor,
                }
            } else {
                ReadRequest::ListUtxos {
                    wallet_id,
                    account_id,
                    cursor,
                }
            })
        }
        "list_incoming_payments" => Command::Read(ReadRequest::ListIncomingPayments {
            wallet_id: p.take_as(WALLET_ID, identifier)?,
            account_id: p.take_as(ACCOUNT_ID, identifier)?,
            receive_operation_id: p.optional_as(RECEIVE_OPERATION_ID, identifier)?,
            cursor: p.optional_as(CURSOR, fixed_hex::<{ RECEIPT_CURSOR_BYTES }>)?,
        }),
        "get_operation" => {
            let wallet_id = p.take_as(WALLET_ID, identifier)?;
            let selector = if let Some(id) = p.optional(OPERATION_ID) {
                OperationSelector::ById(identifier(id)?)
            } else {
                OperationSelector::ByRequest {
                    effect_kind: crate::wallet::EffectKind::try_from(
                        p.take_as(EFFECT_KIND, text)?.as_str(),
                    )
                    .map_err(|_| CodecError::InvalidArguments)?,
                    request_key: request_key(&mut p)?,
                }
            };
            Command::Read(ReadRequest::GetOperation {
                wallet_id,
                selector,
            })
        }
        "get_first_funding_address" => Command::Read(ReadRequest::FirstFundingAddress {
            wallet_id: p.take_as(WALLET_ID, identifier)?,
            account_id: p.take_as(ACCOUNT_ID, identifier)?,
        }),
        "get_words_receive_operation" => Command::Read(ReadRequest::GetWordsReceiveOperation {
            wallet_id: p.take_as(WALLET_ID, identifier)?,
            operation_id: p.take_as(OPERATION_ID, identifier)?,
        }),
        "synchronize_account" => Command::Synchronize(SynchronizeRequest {
            wallet_id: p.take_as(WALLET_ID, identifier)?,
            account_id: p.take_as(ACCOUNT_ID, identifier)?,
            profile,
            request_key: request_key(&mut p)?,
        }),
        "create_receive_request" | "request_funding_address" => {
            let request = ReceiveRequest {
                wallet_id: p.take_as(WALLET_ID, identifier)?,
                account_id: p.take_as(ACCOUNT_ID, identifier)?,
                profile,
                request_key: request_key(&mut p)?,
            };
            if method == "request_funding_address" {
                Command::FundingAddress(request)
            } else {
                Command::Receive(request)
            }
        }
        "prepare_payment" => {
            let wallet_id = p.take_as(WALLET_ID, identifier)?;
            let account_id = p.take_as(ACCOUNT_ID, identifier)?;
            let request_key = request_key(&mut p)?;
            let recipient = p.take_as(RECIPIENT, text)?;
            if recipient.len() > RECIPIENT_LIMIT {
                return Err(CodecError::InvalidArguments);
            }
            let amount_sat = p.take_as(AMOUNT_SAT, positive)?;
            if amount_sat > MAX_MONEY {
                return Err(CodecError::InvalidArguments);
            }
            let limits = authority::PaymentLimits {
                max_fee_sat: p.optional_as(MAX_FEE_SAT, decimal)?,
                max_total_debit_sat: p.optional_as(MAX_TOTAL_DEBIT_SAT, decimal)?,
            };
            if [limits.max_fee_sat, limits.max_total_debit_sat]
                .into_iter()
                .flatten()
                .any(|limit| limit > MAX_MONEY)
            {
                return Err(CodecError::InvalidArguments);
            }
            let address_network = wallet_state::address_network(profile);
            let hash = cashaddr::decode(address_network, &recipient)
                .map_err(|_| CodecError::InvalidArguments)?;
            Command::PreparePayment(PrepareRequest {
                wallet_id,
                account_id,
                profile,
                request_key,
                recipient_script: cashaddr::p2pkh_script(&hash),
                amount_sat,
                limits,
            })
        }
        "submit_payment" | "cancel_operation" => {
            let request = OperationRequest {
                wallet_id: p.take_as(WALLET_ID, identifier)?,
                operation_id: p.take_as(OPERATION_ID, identifier)?,
                request_key: request_key(&mut p)?,
            };
            if method == "submit_payment" {
                Command::SubmitPayment(request)
            } else {
                Command::CancelOperation(request)
            }
        }
        "get_owner_status" => Command::GetOwnerStatus,
        "get_runtime_version" => Command::GetRuntimeVersion,
        "get_clock_status" => Command::GetClockStatus,
        "unlock" => Command::Unlock(p.take_as("passphrase_hex", UnlockMaterial::decode)?),
        "rotate_passphrase" => Command::RotatePassphrase {
            passphrase: p.take_as("passphrase_hex", UnlockMaterial::decode)?,
        },
        "export_recovery" => Command::ExportRecovery {
            filename: p.take_as("filename", recovery_filename)?,
            material: p.take_as("passphrase_hex", UnlockMaterial::decode)?,
        },
        "lock" => Command::Lock,
        "shutdown" => Command::Shutdown,
        "list_integrations" => Command::Read(ReadRequest::ListIntegrations {
            wallet_id: p.take_as(WALLET_ID, identifier)?,
        }),
        "get_payment_relay_context" => Command::Read(ReadRequest::GetPaymentRelayContext {
            wallet_id: p.take_as(WALLET_ID, identifier)?,
            operation_id: p.take_as(OPERATION_ID, identifier)?,
        }),
        "list_payments" => {
            let wallet_id = p.take_as(WALLET_ID, identifier)?;
            let cursor = p.optional_as(CURSOR, page_cursor)?;
            Command::Read(ReadRequest::ListPayments { wallet_id, cursor })
        }
        "get_recovery_status" => Command::Read(ReadRequest::GetRecoveryStatus {
            wallet_id: p.take_as(WALLET_ID, identifier)?,
        }),
        "get_allocation_frontiers" => Command::Read(ReadRequest::GetAllocationFrontiers {
            wallet_id: p.take_as(WALLET_ID, identifier)?,
        }),
        "verify_recovered_receive_address" => {
            let child_index = p.take_as("child_index", decimal)?;
            if child_index >= 1 << 31 {
                return Err(CodecError::InvalidArguments);
            }
            Command::Read(ReadRequest::VerifyRecoveredReceiveAddress {
                wallet_id: p.take_as(WALLET_ID, identifier)?,
                account_id: p.take_as(ACCOUNT_ID, identifier)?,
                child_index: child_index as u32,
                expected_address: canonical_recovered_receive_address(
                    profile,
                    &p.take_as("expected_address", text)?,
                )?,
            })
        }
        "get_payment_policy" => Command::Read(ReadRequest::GetPaymentPolicy {
            wallet_id: p.take_as(WALLET_ID, identifier)?,
        }),
        "enroll_integration" => Command::EnrollIntegration(Enrollment {
            wallet_id: p.take_as(WALLET_ID, identifier)?,
            request_key: request_key(&mut p)?,
            account_id: p.take_as(ACCOUNT_ID, identifier)?,
            profile: p.take_as("network", network)?,
            capabilities: p.take_as("capabilities", capabilities)?,
            expires_at: match p.take("expires_at")? {
                Value::Null => None,
                value => Some(decimal(value)?),
            },
        }),
        "rotate_integration" => Command::RotateIntegration(Rotation::decode_fields(&mut p)?),
        "revoke_integration" => Command::RevokeIntegration(Revocation::decode_fields(&mut p)?),
        "set_payment_policy" => Command::SetPaymentPolicy(PolicyRequest {
            wallet_id: p.take_as(WALLET_ID, identifier)?,
            request_key: request_key(&mut p)?,
            expected_policy_revision: p.take_as("expected_policy_revision", positive)?,
            policy: match p.take_as("policy", text)?.as_str() {
                "autonomous" => PaymentPolicy::Autonomous,
                "approvalRequired" => PaymentPolicy::ApprovalRequired,
                _ => return Err(CodecError::InvalidArguments),
            },
        }),
        "enable_client_spending" => {
            Command::EnableClientSpending(ClientSpendingRequest::decode_fields(&mut p)?)
        }
        "approve_payment" | "reject_payment" => {
            let r = ApprovalRequest::decode_fields(&mut p)?;
            if method == "approve_payment" {
                Command::ApprovePayment(r)
            } else {
                Command::RejectPayment(r)
            }
        }
        "enable_wallet" => Command::EnableWallet(EnableRequest::decode_fields(&mut p)?),
        "activate_recovery" if p.take("confirm_exclusive")? == Value::Bool(true) => {
            Command::ActivateRecovery(ActivateRecoveryRequest {
                enable: EnableRequest::decode_fields(&mut p)?,
                point: p.take_as("recovery_point", fixed_hex)?,
                instance: p.take_as("restore_instance", identifier)?,
                confirm_exclusive: true,
            })
        }
        "authorize_payment_relay" => {
            Command::AuthorizePaymentRelay(OwnerRelayRequest::decode_fields(&mut p)?)
        }
        _ => return Err(CodecError::InvalidArguments),
    };
    p.finish()?;
    command.normalized()?;
    Ok(command)
}

pub(super) fn recovery_filename(value: Value) -> Result<String> {
    let filename = text(value)?;
    if !crate::wallet::valid_filename(&filename) {
        return Err(CodecError::InvalidArguments);
    }
    Ok(filename)
}

fn page_cursor(value: Value) -> Result<String> {
    let value = text(value)?;
    wallet_state::unhex::<{ PAGE_CURSOR_BYTES }>(&value)
        .map_err(|_| CodecError::InvalidArguments)?;
    Ok(value)
}

fn request_key(params: &mut Obj) -> Result<[u8; REQUEST_KEY_BYTES]> {
    params.take_as(REQUEST_KEY, fixed_hex)
}

fn capabilities(value: Value) -> Result<u32> {
    let Value::Array(values) = value else {
        return Err(CodecError::InvalidArguments);
    };
    let mut mask = 0;
    for value in values {
        let name = text(value)?;
        let index = CAPABILITY_NAMES
            .iter()
            .position(|&capability| capability == name)
            .ok_or(CodecError::InvalidArguments)?;
        let bit = 1 << index;
        if mask & bit != 0 {
            return Err(CodecError::InvalidArguments);
        }
        mask |= bit;
    }
    Ok(mask)
}
