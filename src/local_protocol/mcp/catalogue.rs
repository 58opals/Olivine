//! Static discovery schemas for the closed integration catalogue.

use super::super::{Value, object, string};
use crate::wallet::EffectKind;

enum Field {
    WalletId,
    AccountId,
    OperationId,
    RequestKey,
    Cursor,
    ReceiptCursor,
    ReceiveOperationId,
    Recipient,
    AmountSat,
    MaxFeeSat,
    MaxTotalDebitSat,
    Effect,
}
use Field::{AccountId, AmountSat, Cursor, Effect, OperationId, Recipient, RequestKey, WalletId};

enum InputSchema {
    Required(&'static [Field]),
    Page,
    OperationLookup,
    Receipts,
    PaymentPreparation,
}
use InputSchema::{OperationLookup, Page, Required};

const ACCOUNT: &[Field] = &[WalletId, AccountId];
const ACCOUNT_EFFECT: &[Field] = &[WalletId, AccountId, RequestKey];
const OPERATION_EFFECT: &[Field] = &[WalletId, OperationId, RequestKey];
const NEW_REQUEST_KEY: &str = "For a new intention, generate request_key from 32 OS-random bytes encoded as exactly 64 lowercase hexadecimal characters. Save the method, key and payload before sending. If the reply is lost or uncertain, reuse the original method, key and payload or use get_operation to look up the retained result.";

const TOOLS: [(&str, &str, InputSchema); 14] = [
    (
        "list_wallets",
        "Check the connection with an authenticated wallet read. Use the returned wallet ID with list_accounts.",
        Required(&[]),
    ),
    (
        "list_accounts",
        "Read account IDs and payment policy for this wallet. Use an account ID with get_sync_status before requesting a payment.",
        Required(&[WalletId]),
    ),
    (
        "get_balance",
        "Read amounts with their coverage and proof time. Treat null as unavailable and historical amounts as as-of. Check get_sync_status for spending readiness.",
        Required(ACCOUNT),
    ),
    (
        "list_transactions",
        "Read a page of transaction history as of the reported proof. Continue with the returned cursor while current. Restart paging after staleCursor.",
        Page,
    ),
    (
        "list_utxos",
        "Read a page of unspent outputs and their eligibility. Continue with the returned cursor while current. Check get_sync_status for spending readiness.",
        Page,
    ),
    (
        "list_incoming_payments",
        "Read incoming outputs and receiver monitoring status. Optionally filter by your receive request operation ID. Follow next_cursor to finish paging, then save change_position and pass it as cursor to poll. On staleCursor start a fresh snapshot. Deduplicate by transaction ID, output index and revision.",
        InputSchema::Receipts,
    ),
    (
        "get_sync_status",
        "Check selected and scanned tips, coverage, spend readiness and the blocker. Poll any queued or running synchronization with get_operation.",
        Required(ACCOUNT),
    ),
    (
        "synchronize_account",
        "Start or replay synchronization for this account. Keep the operation ID. Poll get_operation until it finishes, then check get_sync_status.",
        Required(ACCOUNT_EFFECT),
    ),
    (
        "create_receive_request",
        "Allocate or replay a low-level receive request. This returns the address without checking first-funding readiness. Use request_funding_address for first funding. A new key requests another address.",
        Required(ACCOUNT_EFFECT),
    ),
    (
        "request_funding_address",
        "Allocate or replay the receive request for first funding. The address is returned only with verified paired owner recovery evidence and current payment readiness. Generate request_key from 32 OS-random bytes encoded as exactly 64 lowercase hexadecimal characters. Save the method, key and payload before sending. If pending or the reply is lost, retry this tool with the original request_key.",
        Required(ACCOUNT_EFFECT),
    ),
    (
        "prepare_payment",
        "Prepare an exact unsigned payment preview for this recipient and amount in satoshis. Check spend readiness first. Optional max_fee_sat caps the fee. Optional max_total_debit_sat caps the amount plus fee. Keep the preview and operation ID.",
        InputSchema::PaymentPreparation,
    ),
    (
        "submit_payment",
        "Record submission intent for the retained payment. If pendingApproval, ask the owner to review and approve the exact preview. Follow this operation through confirmation.",
        Required(OPERATION_EFFECT),
    ),
    (
        "get_operation",
        "Read retained status by operation_id, or look up the retained result by effect_kind and the original request_key. For lookup, reuse the saved key of exactly 64 lowercase hexadecimal characters encoding the original 32 OS-random bytes. Track synchronization, payment approval and confirmation here. Receive results can include an address without checking first-funding readiness. Use request_funding_address for first funding.",
        OperationLookup,
    ),
    (
        "cancel_operation",
        "Close a provably unsubmitted payment. Keep the operation ID. Inspect any admitted or uncertain liability with get_operation.",
        Required(OPERATION_EFFECT),
    ),
];

pub(super) fn contains(name: &str) -> bool {
    TOOLS.iter().any(|(tool, _, _)| *tool == name)
}

pub(super) fn list() -> Value {
    let tools = TOOLS
        .iter()
        .map(|(name, description, schema)| {
            let description = match schema {
                Required(fields)
                    if *name != "request_funding_address"
                        && fields.iter().any(|field| matches!(field, RequestKey)) =>
                {
                    format!("{description} {NEW_REQUEST_KEY}")
                }
                InputSchema::PaymentPreparation => format!("{description} {NEW_REQUEST_KEY}"),
                _ => (*description).into(),
            };
            object([
                ("name", string(*name)),
                ("description", string(description)),
                ("inputSchema", schema.value()),
            ])
        })
        .collect();
    object([("tools", Value::Array(tools))])
}

impl InputSchema {
    fn value(&self) -> Value {
        match self {
            Self::Required(fields) => closed_schema(fields, &[]),
            Self::Page => closed_schema(ACCOUNT, &[Cursor]),
            Self::Receipts => {
                closed_schema(ACCOUNT, &[Field::ReceiveOperationId, Field::ReceiptCursor])
            }
            Self::PaymentPreparation => closed_schema(
                &[WalletId, AccountId, RequestKey, Recipient, AmountSat],
                &[Field::MaxFeeSat, Field::MaxTotalDebitSat],
            ),
            Self::OperationLookup => object([
                ("type", string("object")),
                (
                    "oneOf",
                    Value::Array(vec![
                        closed_schema(&[WalletId, OperationId], &[]),
                        closed_schema(&[WalletId, Effect, RequestKey], &[]),
                    ]),
                ),
            ]),
        }
    }
}

fn closed_schema(required: &[Field], optional: &[Field]) -> Value {
    let properties = required
        .iter()
        .chain(optional)
        .map(|field| (field.name().into(), field.schema()))
        .collect();
    let required = required.iter().map(|field| string(field.name())).collect();
    object([
        ("type", string("object")),
        ("properties", Value::Object(properties)),
        ("required", Value::Array(required)),
        ("additionalProperties", Value::Bool(false)),
    ])
}

impl Field {
    fn name(&self) -> &'static str {
        match self {
            WalletId => "wallet_id",
            AccountId => "account_id",
            OperationId => "operation_id",
            RequestKey => "request_key",
            Cursor | Self::ReceiptCursor => "cursor",
            Self::ReceiveOperationId => "receive_operation_id",
            Recipient => "recipient",
            AmountSat => "amount_sat",
            Self::MaxFeeSat => "max_fee_sat",
            Self::MaxTotalDebitSat => "max_total_debit_sat",
            Effect => "effect_kind",
        }
    }

    fn schema(&self) -> Value {
        match self {
            WalletId | AccountId | OperationId | Self::ReceiveOperationId => hex_schema(32),
            RequestKey => hex_schema(64),
            Cursor => hex_schema(90),
            Self::ReceiptCursor => hex_schema(82),
            Recipient => object([
                ("type", string("string")),
                ("minLength", number(1)),
                ("maxLength", number(128)),
            ]),
            AmountSat => patterned_string("^[1-9][0-9]{0,15}$", 1, 16),
            Self::MaxFeeSat | Self::MaxTotalDebitSat => {
                patterned_string("^(0|[1-9][0-9]{0,15})$", 1, 16)
            }
            Effect => {
                let kinds = [
                    EffectKind::SynchronizeAccount,
                    EffectKind::CreateReceiveRequest,
                    EffectKind::PreparePayment,
                    EffectKind::SubmitPayment,
                    EffectKind::CancelOperation,
                ];
                object([
                    ("type", string("string")),
                    (
                        "enum",
                        Value::Array(
                            kinds
                                .into_iter()
                                .map(|kind| string(kind.as_str()))
                                .collect(),
                        ),
                    ),
                ])
            }
        }
    }
}

fn hex_schema(length: u64) -> Value {
    patterned_string(format!("^[0-9a-f]{{{length}}}$"), length, length)
}

fn patterned_string(pattern: impl Into<String>, minimum: u64, maximum: u64) -> Value {
    object([
        ("type", string("string")),
        ("pattern", string(pattern)),
        ("minLength", number(minimum)),
        ("maxLength", number(maximum)),
    ])
}

fn number(value: u64) -> Value {
    Value::Number(value.to_string())
}
