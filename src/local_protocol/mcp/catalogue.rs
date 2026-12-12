//! Static discovery schemas for the closed integration catalogue.

use super::super::{Value, object, request_fields as wire, string};
use crate::wallet::EffectKind;

type Field = (&'static str, fn() -> Value);

pub(super) const INTENT_REQUEST_KEY: &str = "intent_request_key";
const INTENT: Field = (INTENT_REQUEST_KEY, || hex_schema(wire::REQUEST_KEY_BYTES));

const WALLET_ID: Field = (wire::WALLET_ID, identifier_schema);
const ACCOUNT_ID: Field = (wire::ACCOUNT_ID, identifier_schema);
const OPERATION_ID: Field = (wire::OPERATION_ID, identifier_schema);
const RECEIVE_OPERATION_ID: Field = (wire::RECEIVE_OPERATION_ID, identifier_schema);
const REQUEST_KEY: Field = (wire::REQUEST_KEY, || hex_schema(wire::REQUEST_KEY_BYTES));
const CURSOR: Field = (wire::CURSOR, || hex_schema(wire::PAGE_CURSOR_BYTES));
const RECEIPT_CURSOR: Field = (wire::CURSOR, || hex_schema(wire::RECEIPT_CURSOR_BYTES));
const RECIPIENT: Field = (wire::RECIPIENT, || {
    object([
        ("type", string("string")),
        ("minLength", number(1)),
        ("maxLength", number(wire::RECIPIENT_LIMIT)),
    ])
});
const AMOUNT_SAT: Field = (wire::AMOUNT_SAT, || {
    patterned_string("^[1-9][0-9]{0,15}$", 1, 16)
});
const MAX_FEE_SAT: Field = (wire::MAX_FEE_SAT, debit_limit_schema);
const MAX_TOTAL_DEBIT_SAT: Field = (wire::MAX_TOTAL_DEBIT_SAT, debit_limit_schema);
const EFFECT_KIND: Field = (wire::EFFECT_KIND, effect_schema);

enum InputSchema {
    Fields(&'static [Field], &'static [Field]),
    OperationLookup,
}
use InputSchema::{Fields, OperationLookup};

const fn required(fields: &'static [Field]) -> InputSchema {
    Fields(fields, &[])
}

const ACCOUNT_FIELDS: &[Field] = &[WALLET_ID, ACCOUNT_ID];
const ACCOUNT_EFFECT: &[Field] = &[WALLET_ID, ACCOUNT_ID, REQUEST_KEY];
const OPERATION_EFFECT: &[Field] = &[WALLET_ID, OPERATION_ID, REQUEST_KEY];
const PAGE: InputSchema = Fields(ACCOUNT_FIELDS, &[CURSOR]);
const PREPARE_PAYMENT_SCHEMA: InputSchema = Fields(
    &[WALLET_ID, ACCOUNT_ID, REQUEST_KEY, RECIPIENT, AMOUNT_SAT],
    &[MAX_FEE_SAT, MAX_TOTAL_DEBIT_SAT],
);
const NEW_REQUEST_KEY: &str = "For a new intention, generate request_key from 32 OS-random bytes encoded as exactly 64 lowercase hexadecimal characters. Save the method, key and payload before sending. If the reply is lost or uncertain, reuse the original method, key and payload or use get_operation to look up the retained result.";

const TOOLS: [(&str, &str, InputSchema); 14] = [
    (
        "list_wallets",
        "Check the connection with an authenticated wallet read. Use the returned wallet ID with list_accounts.",
        required(&[]),
    ),
    (
        "list_accounts",
        "Read account IDs and payment policy for this wallet. Use an account ID with get_sync_status before requesting a payment.",
        required(&[WALLET_ID]),
    ),
    (
        "get_balance",
        "Read amounts with their coverage and proof time. Treat null as unavailable and historical amounts as as-of. Check get_sync_status for spending readiness.",
        required(ACCOUNT_FIELDS),
    ),
    (
        "list_transactions",
        "Read a page of transaction history as of the reported proof. Continue with the returned cursor while current. Restart paging after staleCursor.",
        PAGE,
    ),
    (
        "list_utxos",
        "Read a page of unspent outputs and their eligibility. Continue with the returned cursor while current. Check get_sync_status for spending readiness.",
        PAGE,
    ),
    (
        "list_incoming_payments",
        "Read incoming outputs and receiver monitoring status. Optionally filter by your receive request operation ID. Follow next_cursor to finish paging, then save change_position and pass it as cursor to poll. On staleCursor start a fresh snapshot. Deduplicate by transaction ID, output index and revision.",
        Fields(ACCOUNT_FIELDS, &[RECEIVE_OPERATION_ID, RECEIPT_CURSOR]),
    ),
    (
        "get_sync_status",
        "Check selected and scanned tips, coverage, spend readiness and the blocker. Poll any queued or running synchronization with get_operation.",
        required(ACCOUNT_FIELDS),
    ),
    (
        "synchronize_account",
        "Start or replay synchronization for this account. Keep the operation ID. Poll get_operation until it finishes, then check get_sync_status.",
        required(ACCOUNT_EFFECT),
    ),
    (
        "create_receive_request",
        "Allocate or replay a low-level receive request. This returns the address without checking first-funding readiness. Use request_funding_address for first funding. A new key requests another address.",
        required(ACCOUNT_EFFECT),
    ),
    (
        "request_funding_address",
        "Allocate or replay the receive request for first funding. The address is returned only with verified paired owner recovery evidence and current payment readiness. Generate request_key from 32 OS-random bytes encoded as exactly 64 lowercase hexadecimal characters. Save the method, key and payload before sending. If pending or the reply is lost, retry this tool with the original request_key.",
        required(ACCOUNT_EFFECT),
    ),
    (
        "prepare_payment",
        "Prepare an exact unsigned payment preview for this recipient and amount in satoshis. Check spend readiness first. Optional max_fee_sat caps the fee. Optional max_total_debit_sat caps the amount plus fee. Keep the preview and operation ID.",
        PREPARE_PAYMENT_SCHEMA,
    ),
    (
        "submit_payment",
        "Record submission intent for the retained payment. If pendingApproval, ask the owner to review and approve the exact preview. Follow this operation through confirmation.",
        required(OPERATION_EFFECT),
    ),
    (
        "get_operation",
        "Read retained status by operation_id, or look up the retained result by effect_kind and the original request_key. For lookup, reuse the saved key of exactly 64 lowercase hexadecimal characters encoding the original 32 OS-random bytes. Track synchronization, payment approval and confirmation here. Receive results can include an address without checking first-funding readiness. Use request_funding_address for first funding.",
        OperationLookup,
    ),
    (
        "cancel_operation",
        "Close a provably unsubmitted payment. Keep the operation ID. Inspect any admitted or uncertain liability with get_operation.",
        required(OPERATION_EFFECT),
    ),
];

pub(super) fn contains(name: &str) -> bool {
    TOOLS.iter().any(|(tool, _, _)| *tool == name)
}

pub(super) fn list(modern: bool, local: bool) -> Value {
    let tools = TOOLS
        .iter()
        .map(|(name, description, schema)| {
            let description = match schema {
                Fields(fields, _)
                    if *name != "request_funding_address"
                        && fields.iter().any(|&(name, _)| name == wire::REQUEST_KEY) =>
                {
                    format!("{description} {NEW_REQUEST_KEY}")
                }
                _ => (*description).into(),
            };
            let (description, schema) = if local {
                match *name {
                    "prepare_payment" => (format!("{description} Keep its request_key as the intent_request_key for this payment."), schema.value()),
                    "submit_payment" | "cancel_operation" => (
                        format!("{description} Set intent_request_key to the original prepare_payment request_key for this operation."),
                        closed_schema(&[WALLET_ID, OPERATION_ID, REQUEST_KEY, INTENT], &[]),
                    ),
                    "get_operation" => (
                        "Look up the original prepare_payment by its saved request_key. For a payment lookup by operation_id, or by a submit or cancel request_key, also pass the original prepare_payment key as intent_request_key. For receive and synchronization lookups, omit it.".into(),
                        schema.operation_lookup(&[INTENT]),
                    ),
                    "request_funding_address" => (
                        "Get the original reserved first receive address after verified owner completion and current funding readiness. Save the request key and reuse it if the reply is pending or lost.".into(),
                        schema.value(),
                    ),
                    "create_receive_request" => (
                        format!("Allocate or replay a receive request once this local wallet permits address disclosure. For first funding use request_funding_address and reuse the reserved first address. {NEW_REQUEST_KEY}"),
                        schema.value(),
                    ),
                    _ => (description, schema.value()),
                }
            } else {
                (description, schema.value())
            };
            let mut fields = vec![
                ("name", string(*name)),
                ("description", string(description)),
                ("inputSchema", schema),
            ];
            if modern {
                let read_only = matches!(
                    *name,
                    "list_wallets"
                        | "list_accounts"
                        | "get_balance"
                        | "list_transactions"
                        | "list_utxos"
                        | "list_incoming_payments"
                        | "get_sync_status"
                        | "get_operation"
                );
                fields.push((
                    "annotations",
                    object([("readOnlyHint", Value::Bool(read_only))]),
                ));
            }
            object(fields)
        })
        .collect();
    object([("tools", Value::Array(tools))])
}

impl InputSchema {
    fn value(&self) -> Value {
        match self {
            Self::Fields(required, optional) => closed_schema(required, optional),
            Self::OperationLookup => self.operation_lookup(&[]),
        }
    }

    fn operation_lookup(&self, optional: &[Field]) -> Value {
        object([
            ("type", string("object")),
            (
                "oneOf",
                Value::Array(vec![
                    closed_schema(&[WALLET_ID, OPERATION_ID], optional),
                    closed_schema(&[WALLET_ID, EFFECT_KIND, REQUEST_KEY], optional),
                ]),
            ),
        ])
    }
}

fn closed_schema(required: &[Field], optional: &[Field]) -> Value {
    let properties = required
        .iter()
        .chain(optional)
        .map(|&(name, schema)| (name.into(), schema()))
        .collect();
    let required = required.iter().map(|&(name, _)| string(name)).collect();
    object([
        ("type", string("object")),
        ("properties", Value::Object(properties)),
        ("required", Value::Array(required)),
        ("additionalProperties", Value::Bool(false)),
    ])
}

fn identifier_schema() -> Value {
    hex_schema(wire::IDENTIFIER_BYTES)
}

fn debit_limit_schema() -> Value {
    patterned_string("^(0|[1-9][0-9]{0,15})$", 1, 16)
}

fn effect_schema() -> Value {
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

fn hex_schema(bytes: usize) -> Value {
    let length = bytes * 2;
    patterned_string(format!("^[0-9a-f]{{{length}}}$"), length, length)
}

fn patterned_string(pattern: impl Into<String>, minimum: usize, maximum: usize) -> Value {
    object([
        ("type", string("string")),
        ("pattern", string(pattern)),
        ("minLength", number(minimum)),
        ("maxLength", number(maximum)),
    ])
}

fn number(value: usize) -> Value {
    Value::Number(value.to_string())
}
