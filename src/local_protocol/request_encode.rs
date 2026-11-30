//! Closed typed client requests. Encoding does not authorize any intention.
use super::*;
use crate::{
    cashaddr,
    wallet::{OperationSelector, ReadRequest},
};

type Fields = Vec<(&'static str, Value)>;

/// Parse a client argument object with the same closed request schema. This
/// produces typed data only; callers still select credentials and pinned scope.
pub fn request_from_params(
    id: CorrelationId,
    method: &str,
    params: &[u8],
    profile: Profile,
) -> Result<Request> {
    if params.len() > MAX_FRAME_BYTES {
        return Err(CodecError::InvalidArguments);
    }
    let params = json::parse(params, Limits::WIRE).map_err(|_| CodecError::InvalidArguments)?;
    let frame = encode_request_envelope(&id, method, params)?;
    decode_request(frame.as_bytes(), profile).map_err(|_| CodecError::InvalidArguments)
}

/// Parses only the public filename object, before a caller obtains protected
/// phrase input. This grants no IO or export authority.
pub fn export_filename_from_params(params: &[u8]) -> Result<String> {
    if params.len() > MAX_FRAME_BYTES {
        return Err(CodecError::InvalidArguments);
    }
    let value = json::parse(params, Limits::WIRE).map_err(|_| CodecError::InvalidArguments)?;
    let mut fields = Obj::new(value)?;
    let filename = text(fields.take("filename")?)?;
    fields.finish()?;
    if !crate::wallet::valid_filename(&filename) {
        return Err(CodecError::InvalidArguments);
    }
    Ok(filename)
}
fn wallet_fields(wallet: &[u8; 16]) -> Fields {
    vec![("wallet_id", hex(wallet))]
}
fn account_fields(wallet: &[u8; 16], account: &[u8; 16]) -> Fields {
    vec![("wallet_id", hex(wallet)), ("account_id", hex(account))]
}
fn intention(wallet: &[u8; 16], key: &[u8; 32]) -> Fields {
    vec![("wallet_id", hex(wallet)), ("request_key", hex(key))]
}

/// Uses the same closed validator as incoming requests, including canonical
/// content normalization for fields not represented separately on the wire.
pub fn encode_request(request: &Request, profile: Profile) -> Result<Frame> {
    let params = match &request.command {
        Command::Read(r) => match r {
            ReadRequest::FundingAddress { .. } => return Err(CodecError::InvalidArguments),
            ReadRequest::ListWallets => vec![],
            ReadRequest::ListAccounts { wallet_id }
            | ReadRequest::ListIntegrations { wallet_id }
            | ReadRequest::GetRecoveryStatus { wallet_id }
            | ReadRequest::GetAllocationFrontiers { wallet_id }
            | ReadRequest::GetPaymentPolicy { wallet_id } => wallet_fields(wallet_id),
            ReadRequest::VerifyRecoveredReceiveAddress {
                wallet_id,
                account_id,
                child_index,
                expected_address,
            } => {
                let mut fields = account_fields(wallet_id, account_id);
                fields.push(("child_index", uint(u64::from(*child_index))));
                fields.push((
                    "expected_address",
                    string(&request::canonical_recovered_receive_address(
                        profile,
                        expected_address,
                    )?),
                ));
                fields
            }
            ReadRequest::GetPaymentRelayContext {
                wallet_id,
                operation_id,
            }
            | ReadRequest::GetWordsReceiveOperation {
                wallet_id,
                operation_id,
            } => {
                vec![
                    ("wallet_id", hex(wallet_id)),
                    ("operation_id", hex(operation_id)),
                ]
            }
            ReadRequest::ListPayments { wallet_id, cursor } => {
                let mut fields = wallet_fields(wallet_id);
                if let Some(cursor) = cursor {
                    fields.push(("cursor", string(cursor)));
                }
                fields
            }
            ReadRequest::ListIncomingPayments {
                wallet_id,
                account_id,
                receive_operation_id,
                cursor,
            } => {
                let mut fields = account_fields(wallet_id, account_id);
                if let Some(id) = receive_operation_id {
                    fields.push(("receive_operation_id", hex(id)));
                }
                if let Some(cursor) = cursor {
                    fields.push(("cursor", hex(cursor)));
                }
                fields
            }
            ReadRequest::GetBalance {
                wallet_id,
                account_id,
            }
            | ReadRequest::GetSyncStatus {
                wallet_id,
                account_id,
            }
            | ReadRequest::FirstFundingAddress {
                wallet_id,
                account_id,
            } => account_fields(wallet_id, account_id),
            ReadRequest::ListTransactions {
                wallet_id,
                account_id,
                cursor,
            }
            | ReadRequest::ListUtxos {
                wallet_id,
                account_id,
                cursor,
            } => {
                let mut f = account_fields(wallet_id, account_id);
                if let Some(c) = cursor {
                    f.push(("cursor", string(c)));
                }
                f
            }
            ReadRequest::GetOperation {
                wallet_id,
                selector,
            } => {
                let mut f = wallet_fields(wallet_id);
                match selector {
                    OperationSelector::ById(id) => f.push(("operation_id", hex(id))),
                    OperationSelector::ByRequest {
                        effect_kind,
                        request_key,
                    } => {
                        f.push(("effect_kind", string(effect_kind.as_str())));
                        f.push(("request_key", hex(request_key)));
                    }
                }
                f
            }
        },
        Command::Synchronize(r) => {
            let mut f = intention(&r.wallet_id, &r.request_key);
            f.push(("account_id", hex(&r.account_id)));
            f
        }
        Command::Receive(r) | Command::FundingAddress(r) => {
            let mut f = intention(&r.wallet_id, &r.request_key);
            f.push(("account_id", hex(&r.account_id)));
            f
        }
        Command::PreparePayment(r) => {
            if r.recipient_script[..3] != [0x76, 0xa9, 0x14]
                || r.recipient_script[23..] != [0x88, 0xac]
            {
                return Err(CodecError::InvalidArguments);
            }
            let hash: &[u8; 20] = r.recipient_script[3..23]
                .try_into()
                .map_err(|_| CodecError::InvalidArguments)?;
            let net = match r.profile {
                Profile::Mainnet => cashaddr::Network::Mainnet,
                Profile::Chipnet => cashaddr::Network::Chipnet,
            };
            let mut f = intention(&r.wallet_id, &r.request_key);
            f.extend([
                ("account_id", hex(&r.account_id)),
                ("recipient", string(cashaddr::encode(net, hash))),
                ("amount_sat", uint(r.amount_sat)),
            ]);
            if let Some(limit) = r.limits.max_fee_sat {
                f.push(("max_fee_sat", uint(limit)));
            }
            if let Some(limit) = r.limits.max_total_debit_sat {
                f.push(("max_total_debit_sat", uint(limit)));
            }
            f
        }
        Command::SubmitPayment(r) | Command::CancelOperation(r) => {
            let mut f = intention(&r.wallet_id, &r.request_key);
            f.push(("operation_id", hex(&r.operation_id)));
            f
        }
        Command::GetOwnerStatus
        | Command::GetRuntimeVersion
        | Command::GetClockStatus
        | Command::Lock
        | Command::Shutdown => vec![],
        Command::Unlock(material) => vec![("passphrase_hex", hex(material.as_bytes()))],
        Command::RotatePassphrase { passphrase } => {
            vec![("passphrase_hex", hex(passphrase.as_bytes()))]
        }
        Command::ExportRecovery { filename, material } => vec![
            ("filename", string(filename)),
            ("passphrase_hex", hex(material.as_bytes())),
        ],
        Command::EnrollIntegration(r) => {
            if r.capabilities & !63 != 0 {
                return Err(CodecError::InvalidArguments);
            }
            let names = [
                "read",
                "synchronize",
                "receive",
                "prepare",
                "submit",
                "cancel",
            ];
            let caps = Value::Array(
                names
                    .into_iter()
                    .enumerate()
                    .filter(|(i, _)| r.capabilities & (1 << i) != 0)
                    .map(|(_, n)| string(n))
                    .collect(),
            );
            let mut f = intention(&r.wallet_id, &r.request_key);
            f.extend([
                ("account_id", hex(&r.account_id)),
                ("network", profile_value(r.profile)),
                ("capabilities", caps),
                ("expires_at", r.expires_at.map_or(Value::Null, uint)),
            ]);
            f
        }
        Command::RotateIntegration(r) => {
            let mut f = intention(&r.wallet_id, &r.request_key);
            f.extend([
                ("integration_id", hex(&r.integration_id)),
                (
                    "expected_credential_generation",
                    uint(r.expected_credential_generation),
                ),
            ]);
            f
        }
        Command::RevokeIntegration(r) => {
            let mut f = intention(&r.wallet_id, &r.request_key);
            f.push(("integration_id", hex(&r.integration_id)));
            f
        }
        Command::SetPaymentPolicy(r) => {
            let mut f = intention(&r.wallet_id, &r.request_key);
            f.extend([
                ("expected_policy_revision", uint(r.expected_policy_revision)),
                (
                    "policy",
                    string(match r.policy {
                        PaymentPolicy::Autonomous => "autonomous",
                        PaymentPolicy::ApprovalRequired => "approvalRequired",
                    }),
                ),
            ]);
            f
        }
        Command::EnableClientSpending(r) => {
            let mut f = intention(&r.wallet_id, &r.request_key);
            f.extend([
                ("expected_policy_revision", uint(r.expected_policy_revision)),
                ("integration_id", hex(&r.integration_id)),
                (
                    "expected_credential_generation",
                    uint(r.expected_credential_generation),
                ),
            ]);
            f
        }
        Command::ApprovePayment(r) | Command::RejectPayment(r) => {
            let mut f = intention(&r.wallet_id, &r.request_key);
            f.extend([
                ("operation_id", hex(&r.operation_id)),
                ("preview_digest", hex(&r.preview_digest)),
                ("expected_policy_revision", uint(r.expected_policy_revision)),
                (
                    "expected_recovery_generation",
                    hex(&r.expected_recovery_generation),
                ),
            ]);
            f
        }
        Command::EnableWallet(r)
        | Command::ActivateRecovery(ActivateRecoveryRequest { enable: r, .. }) => {
            let mut f = intention(&r.wallet_id, &r.request_key);
            f.extend([
                (
                    "expected_recovery_generation",
                    hex(&r.expected_recovery_generation),
                ),
                (
                    "expected_state_commitment",
                    hex(&r.expected_state_commitment),
                ),
            ]);
            if let Command::ActivateRecovery(restore) = &request.command {
                f.extend([
                    ("recovery_point", hex(&restore.point)),
                    ("restore_instance", hex(&restore.instance)),
                    ("confirm_exclusive", Value::Bool(restore.confirm_exclusive)),
                ]);
            }
            f
        }
        Command::AuthorizePaymentRelay(r) => {
            let mut f = intention(&r.wallet_id, &r.request_key);
            f.extend([
                ("operation_id", hex(&r.operation_id)),
                ("transaction_digest", hex(&r.transaction_digest)),
                ("expected_policy_revision", uint(r.expected_policy_revision)),
                (
                    "expected_recovery_generation",
                    hex(&r.expected_recovery_generation),
                ),
                (
                    "expected_account_restriction_revision",
                    uint(r.expected_account_restriction_revision),
                ),
            ]);
            f
        }
    };
    let frame = encode_request_envelope(
        &request.id,
        request.command.method(),
        Value::Object(params.into_iter().map(|(k, v)| (k.into(), v)).collect()),
    )?;
    let decoded =
        decode_request(frame.as_bytes(), profile).map_err(|_| CodecError::InvalidArguments)?;
    if let Some(original) = request.command.normalized()? {
        let reconstructed = decoded
            .command
            .normalized()?
            .ok_or(CodecError::InvalidArguments)?;
        if original.wallet_id() != reconstructed.wallet_id()
            || original.request_key() != reconstructed.request_key()
            || original.effect_tag() != reconstructed.effect_tag()
            || original.payload() != reconstructed.payload()
        {
            return Err(CodecError::InvalidArguments);
        }
    }
    Ok(frame)
}

pub(super) fn encode_request_envelope(
    id: &CorrelationId,
    method: &str,
    params: Value,
) -> Result<Frame> {
    let value = object([
        ("version", Value::Number("1".into())),
        ("id", string(id.as_str())),
        ("method", string(method)),
        ("params", params),
    ]);
    let encoded = json::encode(&value, Limits::WIRE);
    clear_owned(value);
    Frame::new(encoded.map_err(|_| CodecError::UnsupportedData)?)
        .map_err(|_| CodecError::UnsupportedData)
}

// Clear owned JSON text copies, including unlock's temporary hexadecimal form.
// Compiler/allocator/kernel copies remain outside software erasure guarantees.
fn clear_owned(value: Value) {
    match value {
        Value::String(s) | Value::Number(s) => s.into_bytes().fill(0),
        Value::Array(values) => values.into_iter().for_each(clear_owned),
        Value::Object(fields) => fields.into_iter().for_each(|(_, v)| clear_owned(v)),
        Value::Bool(_) | Value::Null => {}
    }
}

#[cfg(test)]
mod conformance;

#[cfg(test)]
mod passphrase_conformance;
