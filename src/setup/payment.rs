//! Guided review and explicit decisions over an existing payment preview.

use super::{Layout, Owner, Result, output};
use crate::{
    authority::{ClosureReason, PaymentState},
    contextual::Profile,
    local_protocol::{ApprovalRequest, Command, Reply, SetupPayment},
    runtime_client::OwnerContext,
    wallet::{OperationSelector, ReadRequest, RefusalCode},
    wallet_state::{hex, unhex},
};
use std::{ffi::OsString, fmt::Write};

#[derive(Clone, Copy)]
pub(crate) enum Decision {
    Approve,
    Reject,
}

pub(super) fn operation_id(value: OsString) -> Result<[u8; 16]> {
    value
        .to_str()
        .and_then(|value| unhex(value).ok())
        .filter(|id| *id != [0; 16])
        .ok_or("Use the 32 lowercase hexadecimal digits of the payment operation ID.")
}

pub(super) fn preview_digest(value: OsString) -> Result<[u8; 32]> {
    value
        .to_str()
        .and_then(|value| unhex(value).ok())
        .ok_or("Use the 64 lowercase hexadecimal digits of the reviewed preview digest.")
}

pub(super) fn request_key(value: OsString) -> Result<[u8; 32]> {
    value
        .to_str()
        .and_then(|value| unhex(value).ok())
        .ok_or("Use a stable decision request key of 64 lowercase hexadecimal digits.")
}

pub(super) fn cursor(value: OsString) -> Result<String> {
    let cursor = value
        .into_string()
        .map_err(|_| "Use the cursor printed by setup payments.")?;
    unhex::<45>(&cursor).map_err(|_| "Use the cursor printed by setup payments.")?;
    Ok(cursor)
}

pub(super) fn list(layout: &Layout, cursor: Option<String>) -> Result<()> {
    let owner = Owner::unlocked(layout, layout.status()?)?;
    let reply = owner.call(Command::Read(ReadRequest::ListPayments {
        wallet_id: owner.wallet_id,
        cursor,
    }))?;
    if let Some(error) = reply.error() {
        return Err(match error.code {
            RefusalCode::StaleCursor => {
                "The payment list changed. Run setup payments again without a cursor."
            }
            _ => error.message(),
        });
    }
    let page = reply
        .into_setup_payment_list(layout.profile, owner.wallet_id)
        .map_err(|_| "Cannot verify the payment list. Check the owner authority and retry.")?;
    if page.payments.is_empty() {
        return output(b"No retained payments awaiting approval or reconciliation.\n");
    }

    let mut text = String::from("Payments awaiting approval or reconciliation\n");
    for row in page.payments {
        write!(
            text,
            "{}  {}",
            hex(&row.operation_id),
            state_label(row.state)
        )
        .unwrap();
        if let Some(expiry) = row.original_expiry_utc {
            write!(text, "  (original expiry {expiry}, UTC Unix seconds)").unwrap();
        }
        text.push('\n');
    }
    text.push_str("Run setup payment with the operation ID to review the payment.\n");
    if let Some(cursor) = page.next_cursor {
        writeln!(text, "Next page. Run setup payments with --cursor {cursor}").unwrap();
    }
    output(text.as_bytes())
}

pub(super) fn read_payment(
    profile: Profile,
    wallet_id: [u8; 16],
    operation_id: [u8; 16],
    call: &mut impl FnMut(Command) -> Result<Reply>,
) -> Result<SetupPayment> {
    let reply = call(Command::Read(ReadRequest::GetOperation {
        wallet_id,
        selector: OperationSelector::ById(operation_id),
    }))?;
    if let Some(error) = reply.error() {
        return Err(error.message());
    }
    reply
        .into_setup_payment(profile, wallet_id, operation_id)
        .map_err(|_| "Cannot inspect that payment operation. Check the operation ID and selected wallet.")
}

pub(super) fn show(layout: &Layout, operation_id: [u8; 16]) -> Result<()> {
    let owner = Owner::unlocked(layout, layout.status()?)?;
    let payment = read_payment(
        layout.profile,
        owner.wallet_id,
        operation_id,
        &mut |command| owner.call(command),
    )?;
    output(render(&payment).as_bytes())
}

pub(super) fn decide(
    layout: &Layout,
    decision: Decision,
    operation_id: [u8; 16],
    digest: [u8; 32],
    request_key: [u8; 32],
) -> Result<()> {
    let owner = Owner::unlocked(layout, layout.status()?)?;
    let payment = decide_with(
        layout.profile,
        owner.context(),
        decision,
        operation_id,
        digest,
        request_key,
        |command| owner.call(command),
    )?;
    let mut text = String::from(match decision {
        Decision::Approve => {
            "Approval receipt received. The authority may sign and attempt relay after replying.\n"
        }
        Decision::Reject => {
            "Rejection recorded. Any existing admission still requires reconciliation.\n"
        }
    });
    text.push_str(&render(&payment));
    output(text.as_bytes()).map_err(|_| DECISION_REPLY_UNAVAILABLE)
}

const DECISION_REPLY_UNAVAILABLE: &str = "The decision response could not be verified or written. Approval may already have led to a relay attempt. Inspect the same payment. If repeating the decision, use the same operation ID, preview digest and request key.";

pub(crate) fn decide_with(
    profile: Profile,
    context: OwnerContext,
    decision: Decision,
    operation_id: [u8; 16],
    digest: [u8; 32],
    request_key: [u8; 32],
    mut call: impl FnMut(Command) -> Result<Reply>,
) -> Result<SetupPayment> {
    let OwnerContext::Unlocked {
        wallet_id,
        recovery_generation,
    } = context
    else {
        return Err("Wallet is locked. Run setup unlock from the owner Terminal.");
    };
    let payment = read_payment(profile, wallet_id, operation_id, &mut call)?;
    let preview = payment
        .preview
        .ok_or("This payment has no completed preview to decide.")?;
    if digest != preview.digest {
        return Err(
            "The preview digest differs. Run setup payment and review the exact recipient, amount and fee.",
        );
    }
    if recovery_generation != preview.recovery_generation {
        return Err("The payment preview belongs to a different recovery generation.");
    }
    // Retained lookup in the authority precedes fresh-state checks. Use the
    // reviewed preview context so retrying this key sends the original payload.
    let request = ApprovalRequest {
        wallet_id,
        request_key,
        operation_id,
        preview_digest: digest,
        expected_policy_revision: preview.policy_revision,
        expected_recovery_generation: preview.recovery_generation,
    };
    let command = match decision {
        Decision::Approve => Command::ApprovePayment(request),
        Decision::Reject => Command::RejectPayment(request),
    };
    let reply = call(command).map_err(|_| DECISION_REPLY_UNAVAILABLE)?;
    if let Some(error) = reply.error() {
        return Err(error.message());
    }
    let decided = reply
        .into_setup_payment(profile, wallet_id, operation_id)
        .map_err(|_| DECISION_REPLY_UNAVAILABLE)?;
    if decided.preview.as_ref().map(|preview| preview.digest) != Some(digest) {
        return Err(DECISION_REPLY_UNAVAILABLE);
    }
    Ok(decided)
}

pub(super) fn state_label(state: PaymentState) -> &'static str {
    match state {
        PaymentState::Preparing => "Preparing a preview",
        PaymentState::Prepared => "Prepared and awaiting submission intent",
        PaymentState::PendingApproval => "Pending owner approval",
        PaymentState::Ready => "Ready, with no relay admission yet",
        PaymentState::Submitting => "Relay admitted and awaiting accounting",
        PaymentState::Uncertain => "Relay outcome uncertain and awaiting accounting",
        PaymentState::Confirmed => "Confirmed in retained accounting",
        PaymentState::Conflicted => "Conflicting spend recorded in retained accounting",
        PaymentState::ClosedUnsubmitted => "Closed before any relay admission",
    }
}

fn render(payment: &SetupPayment) -> String {
    let state = state_label(payment.state);
    let mut text = format!(
        "Payment {} on {}\n{state}\n",
        hex(&payment.operation_id),
        payment.profile.name(),
    );
    if let Some(reason) = payment.closure_reason {
        let reason = match reason {
            ClosureReason::Cancelled => "Cancelled",
            ClosureReason::Rejected => "Rejected by the owner",
            ClosureReason::Expired => "Preview expired",
            ClosureReason::AuthorizationInvalidated => "Authority changed",
            ClosureReason::RestartInvalidated => "Preparation ended during restart",
            ClosureReason::FailedUnsubmitted => "Preparation failed",
        };
        writeln!(text, "{reason}.").unwrap();
    }
    if let Some(preview) = &payment.preview {
        writeln!(
            text,
            "Recipient  {}\nAmount     {} sat\nFee        {} sat\nOriginal expiry  {} (UTC Unix seconds)\nPreview digest   {}",
            preview.recipient,
            preview.amount_sat,
            preview.fee_sat,
            preview.expires_at_utc,
            hex(&preview.digest),
        )
        .unwrap();
    }
    if let Some(blocker) = payment.blocker {
        writeln!(text, "Blocker    {}", blocker.as_str()).unwrap();
    }
    if payment.liability_held {
        text.push_str("The wallet is holding the payment liability.\n");
    }
    text
}
