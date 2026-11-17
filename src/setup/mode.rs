//! Guided owner operations over the wallet's existing payment policy.

use super::{Layout, Owner, Result, output};
use crate::{
    authority::Policy,
    local_protocol::{Command, PaymentPolicy, PolicyRequest},
    wallet::ReadRequest,
};
use std::ffi::OsStr;

pub(super) const ACKNOWLEDGMENT_REQUIRED: &str = "Yolo Mode applies to this whole wallet. Every active client with payment access can spend its full eligible BCH, including later receipts, without per-payment approval. Revoke clients that should not have this authority, then use --acknowledge-wallet-wide-spending yes.";

pub(super) struct Change {
    pub(super) policy: Policy,
    pub(super) expected_revision: u64,
    pub(super) request_key: [u8; 32],
}

pub(super) fn parse(value: Option<&OsStr>) -> Result<Policy> {
    match value.and_then(OsStr::to_str) {
        Some("owner-approval") => Ok(Policy::ApprovalRequired),
        Some("yolo") => Ok(Policy::Autonomous),
        _ => Err("Choose owner-approval or yolo for the payment mode."),
    }
}

pub(super) fn revision(value: Option<&OsStr>) -> Result<u64> {
    value
        .and_then(OsStr::to_str)
        .filter(|text| !text.starts_with('0') && text.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|text| text.parse::<u64>().ok())
        .filter(|revision| *revision > 0)
        .ok_or("Supply the current payment policy revision shown by setup status.")
}

pub(super) const fn label(policy: Policy) -> &'static str {
    match policy {
        Policy::ApprovalRequired => "Owner Approval",
        Policy::Autonomous => "Yolo Mode",
    }
}

pub(super) fn current(owner: &Owner<'_>) -> Result<(Policy, u64)> {
    owner
        .call(Command::Read(ReadRequest::GetPaymentPolicy {
            wallet_id: owner.wallet_id,
        }))?
        .into_setup_payment_policy(owner.wallet_id)
        .map_err(|_| "Cannot inspect the current payment policy revision.")
}

pub(super) fn set(layout: &Layout, change: Change) -> Result<()> {
    const NO_RECEIPT: &str = "The mode change receipt could not be verified or written. Run setup status. To retry the same change, keep the same wallet, mode, expected revision and request key.";
    let owner = Owner::unlocked(layout, layout.status()?)?;
    let reply = owner
        .call(Command::SetPaymentPolicy(PolicyRequest {
            wallet_id: owner.wallet_id,
            expected_policy_revision: change.expected_revision,
            request_key: change.request_key,
            policy: match change.policy {
                Policy::ApprovalRequired => PaymentPolicy::ApprovalRequired,
                Policy::Autonomous => PaymentPolicy::Autonomous,
            },
        }))
        .map_err(|_| NO_RECEIPT)?;
    if let Some(error) = reply.error() {
        return Err(error.message());
    }
    let receipt = reply.into_owner_acknowledged().map_err(|_| NO_RECEIPT)?;
    if receipt.target_id.is_some()
        || !(receipt.resulting_revision == change.expected_revision
            || change.expected_revision.checked_add(1) == Some(receipt.resulting_revision))
    {
        return Err(NO_RECEIPT);
    }
    let text = format!(
        "Payment mode request recorded: {} (whole wallet), policy revision {}.\nRun setup status for the current mode.\n",
        label(change.policy),
        receipt.resulting_revision,
    );
    output(text.as_bytes()).map_err(|_| NO_RECEIPT)
}
