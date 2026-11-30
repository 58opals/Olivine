//! Version-1 wire names and bounds used by the integration catalogue.

pub(super) const WALLET_ID: &str = "wallet_id";
pub(super) const ACCOUNT_ID: &str = "account_id";
pub(super) const OPERATION_ID: &str = "operation_id";
pub(super) const RECEIVE_OPERATION_ID: &str = "receive_operation_id";
pub(super) const REQUEST_KEY: &str = "request_key";
pub(super) const CURSOR: &str = "cursor";
pub(super) const RECIPIENT: &str = "recipient";
pub(super) const AMOUNT_SAT: &str = "amount_sat";
pub(super) const MAX_FEE_SAT: &str = "max_fee_sat";
pub(super) const MAX_TOTAL_DEBIT_SAT: &str = "max_total_debit_sat";
pub(super) const EFFECT_KIND: &str = "effect_kind";

pub(super) const IDENTIFIER_BYTES: usize = 16;
pub(super) const REQUEST_KEY_BYTES: usize = 32;
pub(super) const PAGE_CURSOR_BYTES: usize = 45;
pub(super) const RECEIPT_CURSOR_BYTES: usize = 41;
pub(super) const RECIPIENT_LIMIT: usize = 128;

// Position in this list is the bit index in the version-1 capability mask.
pub(super) const CAPABILITY_NAMES: [&str; 6] = [
    "read",
    "synchronize",
    "receive",
    "prepare",
    "submit",
    "cancel",
];
