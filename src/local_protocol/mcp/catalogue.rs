//! Static discovery schemas for the closed integration catalogue.

use super::super::{Value, object, string};
use crate::wallet::EffectKind;

enum Field {
    WalletId,
    AccountId,
    OperationId,
    RequestKey,
    Cursor,
    Recipient,
    AmountSat,
    Effect,
}
use Field::{AccountId, AmountSat, Cursor, Effect, OperationId, Recipient, RequestKey, WalletId};

enum InputSchema {
    Required(&'static [Field]),
    Page,
    OperationLookup,
}
use InputSchema::{OperationLookup, Page, Required};

const ACCOUNT: &[Field] = &[WalletId, AccountId];
const ACCOUNT_EFFECT: &[Field] = &[WalletId, AccountId, RequestKey];
const OPERATION_EFFECT: &[Field] = &[WalletId, OperationId, RequestKey];

const TOOLS: [(&str, InputSchema); 12] = [
    ("list_wallets", Required(&[])),
    ("list_accounts", Required(&[WalletId])),
    ("get_balance", Required(ACCOUNT)),
    ("list_transactions", Page),
    ("list_utxos", Page),
    ("get_sync_status", Required(ACCOUNT)),
    ("synchronize_account", Required(ACCOUNT_EFFECT)),
    ("create_receive_request", Required(ACCOUNT_EFFECT)),
    (
        "prepare_payment",
        Required(&[WalletId, AccountId, RequestKey, Recipient, AmountSat]),
    ),
    ("submit_payment", Required(OPERATION_EFFECT)),
    ("get_operation", OperationLookup),
    ("cancel_operation", Required(OPERATION_EFFECT)),
];

pub(super) fn contains(name: &str) -> bool {
    TOOLS.iter().any(|(tool, _)| *tool == name)
}

pub(super) fn list() -> Value {
    let tools = TOOLS
        .iter()
        .map(|(name, schema)| object([("name", string(*name)), ("inputSchema", schema.value())]))
        .collect();
    object([("tools", Value::Array(tools))])
}

impl InputSchema {
    fn value(&self) -> Value {
        match self {
            Self::Required(fields) => closed_schema(fields, &[]),
            Self::Page => closed_schema(ACCOUNT, &[Cursor]),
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
            Cursor => "cursor",
            Recipient => "recipient",
            AmountSat => "amount_sat",
            Effect => "effect_kind",
        }
    }

    fn schema(&self) -> Value {
        match self {
            WalletId | AccountId | OperationId => hex_schema(32),
            RequestKey => hex_schema(64),
            Cursor => hex_schema(90),
            Recipient => object([
                ("type", string("string")),
                ("minLength", number(1)),
                ("maxLength", number(128)),
            ]),
            AmountSat => patterned_string("^[1-9][0-9]{0,15}$", 1, 16),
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
