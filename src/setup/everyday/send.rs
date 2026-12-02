//! One browser payment journal per wallet. User consent is committed before
//! either submission or approval, and every retry retains the original keys.

use super::{
    FORM, ProtectedForm, Result, Selected, Session, nonce,
    view::{button, paragraph},
};
#[cfg(target_os = "macos")]
use crate::json::{Value, object, string};
use crate::{
    authority::{PaymentLimits, PaymentState, Policy},
    cashaddr::{self, Network},
    hash::sha256,
    local_protocol::SetupPayment,
    setup::{
        connection::{Scope, ensure_grant},
        everyday_payment::{EverydayPayment, ReviewedPayment},
        payment::state_label,
    },
    transaction::MAX_MONEY,
    wallet_disk::PrivateStateFile,
    wallet_state::{address_network, hex, unhex},
};
use std::{fmt::Write as _, path::Path};

const RECORD: &str = "browser-send";
const VERSION: &[u8] = b"OLVBSND1";
const CLIENT: &str = "olivine-owner-browser";
const JOURNAL: &str =
    "The browser payment record could not be verified or saved. Keep it and reopen the wallet.";
const RECORD_SCOPE: &str =
    "The saved browser payment belongs to a different wallet, account, or recovery generation.";
const CHANGED: &str = "The retained payment differs from the reviewed or saved details. Inspect its status before proceeding.";

const PREPARE: &str = "send_prepare";
const REVIEW: &str = "send_review";
const RESUME: &str = "send_resume";
const CLEAR: &str = "send_clear";
const TICKET: &str = "send_ticket";
const NO_STATUS: &str = "No preparation status is available yet.";

type Ticket = [u8; 32];
type OperationId = [u8; 16];

#[derive(Clone, Copy, PartialEq, Eq)]
struct Review {
    digest: [u8; 32],
    fee_sat: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Progress {
    Draft,
    Preparing,
    Known(OperationId),
    Reviewed(OperationId, Review),
}

impl Progress {
    fn operation(self) -> Option<OperationId> {
        match self {
            Self::Draft | Self::Preparing => None,
            Self::Known(operation) | Self::Reviewed(operation, _) => Some(operation),
        }
    }
}

#[derive(PartialEq, Eq)]
struct Send {
    recipient: String,
    amount_sat: u64,
    max_fee_sat: Option<u64>,
    start_ticket: Ticket,
    prepare_key: Ticket,
    submit_key: Ticket,
    approve_key: Ticket,
    progress: Progress,
}

struct PaymentView {
    payment: Option<SetupPayment>,
    review: Option<Review>,
    can_review: bool,
    can_resume: bool,
    can_clear: bool,
}

impl Send {
    fn ticket(&self) -> Ticket {
        sha256(&self.prepare_key)
    }

    fn read(&self, payment: &EverydayPayment<'_, '_>) -> Result<Option<SetupPayment>> {
        let retained = match self.progress {
            Progress::Draft => None,
            Progress::Preparing => payment.retained_preparation(self.prepare_key)?,
            Progress::Known(id) | Progress::Reviewed(id, _) => Some(payment.retained(id)?),
        };
        if let Some(payment) = &retained {
            self.check(payment)?;
        }
        Ok(retained)
    }

    fn inspect(
        &self,
        adapter: &EverydayPayment<'_, '_>,
        notices: &mut Vec<String>,
    ) -> Result<Option<SetupPayment>> {
        match self.read(adapter) {
            Err(error) if self.progress.operation().is_none() && error != CHANGED => {
                // An unobserved preparation can have an authenticated refusal
                // and still lack an operation. Only this pre-consent journal
                // can be discarded without a confirmed operation status.
                notices.push(error.into());
                Ok(None)
            }
            result => result,
        }
    }

    fn describe(
        &self,
        payment: Option<SetupPayment>,
        notices: &mut Vec<String>,
    ) -> Result<PaymentView> {
        let review = if let Some(payment) = &payment {
            self.check(payment)?
        } else {
            notices.push(NO_STATUS.into());
            None
        };
        let reviewed = matches!(self.progress, Progress::Reviewed(..));
        let can_review = !reviewed
            && review.is_some()
            && payment
                .as_ref()
                .is_some_and(|payment| payment.state == PaymentState::Prepared);
        let can_resume = payment.as_ref().is_none_or(|payment| {
            payment.state == PaymentState::Preparing
                || (reviewed
                    && matches!(
                        payment.state,
                        PaymentState::Prepared | PaymentState::PendingApproval
                    ))
        });
        let can_clear = self.may_clear(payment.as_ref());
        Ok(PaymentView {
            payment,
            review,
            can_review,
            can_resume,
            can_clear,
        })
    }

    fn check(&self, payment: &SetupPayment) -> Result<Option<Review>> {
        if payment.operation_id == [0; 16]
            || self
                .progress
                .operation()
                .is_some_and(|id| id != payment.operation_id)
        {
            return Err(CHANGED);
        }
        let preview = payment
            .preview
            .as_ref()
            .map(|preview| {
                if preview.recipient != self.recipient
                    || preview.amount_sat != self.amount_sat
                    || self.max_fee_sat.is_some_and(|max| preview.fee_sat > max)
                    || self
                        .amount_sat
                        .checked_add(preview.fee_sat)
                        .is_none_or(|total| total > MAX_MONEY)
                    || Policy::at_revision(preview.policy_revision)
                        != Some(Policy::ApprovalRequired)
                {
                    return Err(CHANGED);
                }
                Ok(Review {
                    digest: preview.digest,
                    fee_sat: preview.fee_sat,
                })
            })
            .transpose()?;
        if let Progress::Reviewed(_, reviewed) = self.progress
            && preview != Some(reviewed)
        {
            return Err(CHANGED);
        }
        Ok(preview)
    }

    fn may_clear(&self, payment: Option<&SetupPayment>) -> bool {
        match payment {
            Some(payment) => {
                matches!(
                    payment.state,
                    PaymentState::Confirmed
                        | PaymentState::Conflicted
                        | PaymentState::ClosedUnsubmitted
                ) || (!matches!(self.progress, Progress::Reviewed(..))
                    && matches!(
                        payment.state,
                        PaymentState::Preparing | PaymentState::Prepared
                    )
                    && !payment.liability_held)
            }
            None => matches!(self.progress, Progress::Draft | Progress::Preparing),
        }
    }
}

#[derive(PartialEq, Eq)]
enum Entry {
    Idle(Ticket),
    Active(Box<Send>),
}

struct Journal {
    file: PrivateStateFile,
    scope: [u8; 48],
    network: Network,
    entry: Entry,
}

impl Journal {
    fn open(selected: &Selected) -> Result<Self> {
        let mut scope = [0; 48];
        scope[..16].copy_from_slice(&selected.wallet_id);
        scope[16..32].copy_from_slice(&selected.account_id);
        scope[32..].copy_from_slice(&selected.generation);
        let network = address_network(selected.layout.profile);
        Self::open_scoped(&selected.layout.root.child(RECORD), scope, network)
    }

    fn open_scoped(path: &Path, scope: [u8; 48], network: Network) -> Result<Self> {
        let file = PrivateStateFile::open(path).map_err(|_| JOURNAL)?;
        let entry = match file.read_bounded(512).map_err(|_| JOURNAL)? {
            None => Entry::Idle([0; 32]),
            Some(bytes) => {
                let body = bytes.strip_prefix(VERSION).ok_or(JOURNAL)?;
                let body = body.strip_prefix(scope.as_slice()).ok_or(RECORD_SCOPE)?;
                decode(body, network).ok_or(JOURNAL)?
            }
        };
        Ok(Self {
            file,
            scope,
            network,
            entry,
        })
    }

    fn save(&mut self) -> Result<()> {
        let mut bytes = Vec::from(VERSION);
        bytes.extend_from_slice(&self.scope);
        encode(&self.entry, &mut bytes);
        self.file.publish(&bytes).map_err(|_| JOURNAL)
    }

    fn active(&self) -> Result<&Send> {
        match &self.entry {
            Entry::Active(send) => Ok(send),
            Entry::Idle(_) => Err(FORM),
        }
    }

    fn advance(&mut self, progress: Progress) -> Result<()> {
        let Entry::Active(send) = &mut self.entry else {
            return Err(JOURNAL);
        };
        if send.progress != progress {
            send.progress = progress;
            self.save()?;
        }
        Ok(())
    }
}

fn encode(entry: &Entry, bytes: &mut Vec<u8>) {
    let send = match entry {
        Entry::Idle(ticket) => {
            bytes.push(0);
            bytes.extend_from_slice(ticket);
            return;
        }
        Entry::Active(send) => send,
    };
    let tag = match send.progress {
        Progress::Draft => 1,
        Progress::Preparing => 2,
        Progress::Known(_) => 3,
        Progress::Reviewed(..) => 4,
    };
    bytes.push(tag);
    bytes.extend_from_slice(&send.start_ticket);
    bytes.extend_from_slice(&send.prepare_key);
    bytes.extend_from_slice(&send.submit_key);
    bytes.extend_from_slice(&send.approve_key);
    bytes.extend_from_slice(&send.amount_sat.to_le_bytes());
    bytes.extend_from_slice(&send.max_fee_sat.unwrap_or(u64::MAX).to_le_bytes());
    bytes.push(u8::try_from(send.recipient.len()).expect("bounded CashAddr"));
    bytes.extend_from_slice(send.recipient.as_bytes());
    if let Some(operation) = send.progress.operation() {
        bytes.extend_from_slice(&operation);
    }
    if let Progress::Reviewed(_, review) = send.progress {
        bytes.extend_from_slice(&review.digest);
        bytes.extend_from_slice(&review.fee_sat.to_le_bytes());
    }
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    let (field, rest) = bytes.split_first_chunk::<N>()?;
    *bytes = rest;
    Some(*field)
}

fn decode(mut bytes: &[u8], network: Network) -> Option<Entry> {
    let [tag] = take(&mut bytes)?;
    if tag == 0 {
        let ticket = take(&mut bytes)?;
        return (ticket != [0; 32] && bytes.is_empty()).then_some(Entry::Idle(ticket));
    }
    let start_ticket = take(&mut bytes)?;
    let prepare_key = take(&mut bytes)?;
    let submit_key = take(&mut bytes)?;
    let approve_key = take(&mut bytes)?;
    if [prepare_key, submit_key, approve_key].contains(&[0; 32])
        || prepare_key == submit_key
        || prepare_key == approve_key
        || submit_key == approve_key
    {
        return None;
    }
    let amount_sat = u64::from_le_bytes(take(&mut bytes)?);
    let max = u64::from_le_bytes(take(&mut bytes)?);
    let max_fee_sat = (max != u64::MAX).then_some(max);
    if amount_sat == 0 || amount_sat > MAX_MONEY || max_fee_sat.is_some_and(|max| max > MAX_MONEY) {
        return None;
    }
    let [len] = take(&mut bytes)?;
    let (recipient, rest) = bytes.split_at_checked(usize::from(len))?;
    let recipient = std::str::from_utf8(recipient).ok()?;
    if canonical(recipient, network).ok()?.as_str() != recipient {
        return None;
    }
    bytes = rest;
    let progress = match tag {
        1 => Progress::Draft,
        2 => Progress::Preparing,
        3 | 4 => {
            let operation = take(&mut bytes)?;
            if operation == [0; 16] {
                return None;
            }
            if tag == 3 {
                Progress::Known(operation)
            } else {
                let digest = take(&mut bytes)?;
                let fee_sat = u64::from_le_bytes(take(&mut bytes)?);
                if fee_sat > MAX_MONEY || max_fee_sat.is_some_and(|max| fee_sat > max) {
                    return None;
                }
                Progress::Reviewed(operation, Review { digest, fee_sat })
            }
        }
        _ => return None,
    };
    bytes.is_empty().then(|| {
        Entry::Active(Box::new(Send {
            recipient: recipient.into(),
            amount_sat,
            max_fee_sat,
            start_ticket,
            prepare_key,
            submit_key,
            approve_key,
            progress,
        }))
    })
}

fn canonical(recipient: &str, network: Network) -> Result<String> {
    cashaddr::decode(network, recipient)
        .map(|hash| cashaddr::encode(network, &hash))
        .map_err(|_| "Enter a full CashAddr for the selected network.")
}

fn satoshis(text: &str) -> Result<u64> {
    let value: u64 = text
        .parse()
        .map_err(|_| "Enter whole satoshis using digits.")?;
    if value > MAX_MONEY || value.to_string() != text {
        return Err("Enter whole satoshis using digits.");
    }
    Ok(value)
}

fn prepare(
    journal: &mut Journal,
    owner: &crate::setup::Owner<'_>,
    account: [u8; 16],
    adapter: &EverydayPayment<'_, '_>,
) -> Result<SetupPayment> {
    if journal.active()?.progress.operation().is_some() {
        return journal.active()?.read(adapter)?.ok_or(JOURNAL);
    }
    ensure_grant(
        owner,
        account,
        CLIENT,
        Some(Scope::Payments),
        Some(Policy::ApprovalRequired),
        None,
    )?;
    record_preparation(
        journal,
        |send| send.read(adapter),
        |send| {
            adapter.prepare(
                &send.recipient,
                send.amount_sat,
                PaymentLimits {
                    max_fee_sat: send.max_fee_sat,
                    max_total_debit_sat: None,
                },
                send.prepare_key,
            )
        },
    )
}

fn record_preparation(
    journal: &mut Journal,
    read: impl FnOnce(&Send) -> Result<Option<SetupPayment>>,
    prepare: impl FnOnce(&Send) -> Result<SetupPayment>,
) -> Result<SetupPayment> {
    let retained = read(journal.active()?)?;
    let payment = match retained {
        Some(payment) => payment,
        None => {
            journal.advance(Progress::Preparing)?;
            prepare(journal.active()?)?
        }
    };
    journal.active()?.check(&payment)?;
    journal.advance(Progress::Known(payment.operation_id))?;
    Ok(payment)
}

fn continue_reviewed(send: &Send, adapter: &EverydayPayment<'_, '_>) -> Result<SetupPayment> {
    resume_reviewed(
        send,
        |id| adapter.retained(id),
        |id, key| adapter.submit(id, key),
        |review, key| adapter.approve(review, key),
    )
}

fn resume_reviewed(
    send: &Send,
    mut retained: impl FnMut(OperationId) -> Result<SetupPayment>,
    submit: impl FnOnce(OperationId, Ticket) -> Result<SetupPayment>,
    approve: impl FnOnce(&ReviewedPayment<'_>, Ticket) -> Result<SetupPayment>,
) -> Result<SetupPayment> {
    let Progress::Reviewed(id, review) = send.progress else {
        return Err(FORM);
    };
    let mut observe = || {
        let payment = retained(id)?;
        send.check(&payment)?;
        Ok(payment)
    };
    let mut payment = observe()?;
    if payment.state == PaymentState::Prepared {
        let submitted = submit(id, send.submit_key)?;
        send.check(&submitted)?;
        // Reopen before approval. A reply can describe a state that changed
        // while it was in flight, including a separate owner decision.
        payment = observe()?;
    }
    if payment.state == PaymentState::PendingApproval {
        payment = approve(
            &ReviewedPayment {
                operation_id: id,
                digest: review.digest,
                recipient: &send.recipient,
                amount_sat: send.amount_sat,
                fee_sat: review.fee_sat,
            },
            send.approve_key,
        )?;
        send.check(&payment)?;
    }
    Ok(payment)
}

fn hidden(html: &mut String, name: &str, value: &str) {
    // Callers supply only validated CashAddr, decimal text or lowercase hex.
    write!(
        html,
        r#"<input type="hidden" name="{name}" value="{value}">"#
    )
    .unwrap();
}

fn action_form(session: &Session, html: &mut String, action: &str, token: Ticket) {
    session.form(html, action);
    hidden(html, TICKET, &hex(&token));
}

fn status(html: &mut String, payment: &SetupPayment) {
    paragraph(html, state_label(payment.state));
    paragraph(
        html,
        &format!("Payment operation {}", hex(&payment.operation_id)),
    );
    if let Some(txid) = payment.txid {
        paragraph(html, &format!("Transaction {}", hex(&txid)));
    }
}

pub(super) fn render(session: &Session, selected: &Selected, html: &mut String) -> Result<()> {
    html.push_str("<section><h2>Send BCH</h2>");
    let result = render_content(session, selected, html);
    html.push_str("</section>");
    result
}

#[cfg(target_os = "macos")]
pub(super) fn native_snapshot(selected: &Selected) -> Result<Value> {
    let owner = selected.owner()?;
    let journal = Journal::open(selected)?;
    let send = match &journal.entry {
        Entry::Active(send) => send,
        Entry::Idle(ticket) => {
            return Ok(object([
                ("ticket", string(hex(ticket))),
                ("canPrepare", Value::Bool(true)),
                ("canReview", Value::Bool(false)),
                ("canResume", Value::Bool(false)),
                ("canClear", Value::Bool(false)),
                ("notices", Value::Array(Vec::new())),
            ]));
        }
    };
    let adapter = EverydayPayment::open(&owner, selected.account_id, CLIENT)?;
    let mut notices = Vec::new();
    let payment = send.inspect(&adapter, &mut notices)?;
    let view = send.describe(payment, &mut notices)?;
    Ok(native_payment(send, view, notices))
}

#[cfg(target_os = "macos")]
fn native_payment(send: &Send, view: PaymentView, notices: Vec<String>) -> Value {
    let mut fields = vec![
        ("ticket", string(hex(&send.ticket()))),
        ("canPrepare", Value::Bool(false)),
        ("canReview", Value::Bool(view.can_review)),
        ("canResume", Value::Bool(view.can_resume)),
        ("canClear", Value::Bool(view.can_clear)),
        ("recipient", string(send.recipient.as_str())),
        ("amount", Value::Number(send.amount_sat.to_string())),
        (
            "notices",
            Value::Array(notices.into_iter().map(string).collect()),
        ),
    ];
    if let Some(max) = send.max_fee_sat {
        fields.push(("maxFee", Value::Number(max.to_string())));
    }
    if let Some(payment) = view.payment {
        fields.push(("operationId", string(hex(&payment.operation_id))));
        fields.push(("state", string(state_label(payment.state))));
        if let Some(txid) = payment.txid {
            fields.push(("transactionId", string(hex(&txid))));
        }
        if let Some(review) = view.review {
            fields.push(("digest", string(hex(&review.digest))));
            for (name, value) in [
                ("fee", Some(review.fee_sat)),
                ("total", send.amount_sat.checked_add(review.fee_sat)),
                (
                    "change",
                    payment.preview.and_then(|preview| preview.change_sat),
                ),
            ] {
                if let Some(value) = value {
                    fields.push((name, Value::Number(value.to_string())));
                }
            }
        }
    }
    object(fields)
}

fn render_content(session: &Session, selected: &Selected, html: &mut String) -> Result<()> {
    let owner = selected.owner()?;
    let journal = Journal::open(selected)?;
    let send = match &journal.entry {
        Entry::Active(send) => send,
        Entry::Idle(ticket) => {
            action_form(session, html, PREPARE, *ticket);
            html.push_str(concat!(
                r#"<label>Recipient CashAddr <input name="recipient" spellcheck="false" required></label>"#,
                r#"<label>Amount in satoshis <input name="amount_sat" inputmode="numeric" pattern="[0-9]+" required></label>"#,
                r#"<label>Maximum fee in satoshis (optional) <input name="max_fee_sat" inputmode="numeric" pattern="[0-9]+"></label>"#,
            ));
            button(html, "Preview payment");
            return Ok(());
        }
    };
    paragraph(html, &format!("Recipient {}", send.recipient));
    paragraph(html, &format!("Amount {} sat", send.amount_sat));
    if let Some(max) = send.max_fee_sat {
        paragraph(html, &format!("Maximum fee {max} sat"));
    }
    let adapter = EverydayPayment::open(&owner, selected.account_id, CLIENT)?;
    let mut notices = Vec::new();
    let payment = send.inspect(&adapter, &mut notices)?;
    let view = send.describe(payment, &mut notices)?;
    for notice in notices {
        paragraph(html, &notice);
    }
    if let Some(payment) = &view.payment {
        status(html, payment);
        if let Some(review) = view.review {
            paragraph(html, &format!("Fee {} sat", review.fee_sat));
            if let Some(total) = send.amount_sat.checked_add(review.fee_sat) {
                paragraph(html, &format!("Total {total} sat"));
            }
            if view.can_review {
                action_form(session, html, REVIEW, send.ticket());
                hidden(html, "operation_id", &hex(&payment.operation_id));
                hidden(html, "preview_digest", &hex(&review.digest));
                hidden(html, "recipient", &send.recipient);
                hidden(html, "amount_sat", &send.amount_sat.to_string());
                hidden(html, "fee_sat", &review.fee_sat.to_string());
                button(html, "Approve and send");
            }
        }
    }

    if view.can_resume {
        action_form(session, html, RESUME, send.ticket());
        button(html, "Check or resume this payment");
    }
    if view.can_clear {
        action_form(session, html, CLEAR, send.ticket());
        let label = if view.payment.as_ref().is_some_and(|payment| {
            matches!(
                payment.state,
                PaymentState::Confirmed
                    | PaymentState::Conflicted
                    | PaymentState::ClosedUnsubmitted
            )
        }) {
            "Clear completed payment"
        } else {
            "Discard unsigned preview"
        };
        button(html, label);
    }
    Ok(())
}

pub(super) fn apply(
    selected: &Selected,
    form: &ProtectedForm,
    notices: &mut Vec<String>,
) -> Result<()> {
    let action = form.get("action").ok_or(FORM)?;
    let extra: &[&str] = match action {
        PREPARE => &["recipient", "amount_sat", "max_fee_sat"],
        REVIEW => &[
            "operation_id",
            "preview_digest",
            "recipient",
            "amount_sat",
            "fee_sat",
        ],
        RESUME | CLEAR => &[],
        _ => return Err(FORM),
    };
    let mut fields = vec!["csrf", "action", TICKET];
    fields.extend_from_slice(extra);
    if !form.has_only(&fields) {
        return Err(FORM);
    }
    let ticket = unhex::<32>(form.get(TICKET).ok_or(FORM)?).map_err(|_| FORM)?;
    let owner = selected.owner()?;
    let adapter = EverydayPayment::open(&owner, selected.account_id, CLIENT)?;
    let mut journal = Journal::open(selected)?;
    match action {
        PREPARE => {
            let recipient = canonical(form.get("recipient").ok_or(FORM)?, journal.network)?;
            let amount_sat = satoshis(form.get("amount_sat").ok_or(FORM)?)?;
            if amount_sat == 0 {
                return Err("Enter a positive payment amount.");
            }
            let max_fee_sat = form
                .get("max_fee_sat")
                .filter(|value| !value.is_empty())
                .map(satoshis)
                .transpose()?;
            match &journal.entry {
                Entry::Idle(expected) if *expected == ticket => {
                    journal.entry = Entry::Active(Box::new(Send {
                        recipient,
                        amount_sat,
                        max_fee_sat,
                        start_ticket: ticket,
                        prepare_key: nonce()?,
                        submit_key: nonce()?,
                        approve_key: nonce()?,
                        progress: Progress::Draft,
                    }));
                    journal.save()?;
                }
                Entry::Active(send)
                    if send.start_ticket == ticket
                        && send.recipient == recipient
                        && send.amount_sat == amount_sat
                        && send.max_fee_sat == max_fee_sat => {}
                _ => {
                    return Err(
                        "Open the current wallet page to check the saved payment or start a new preview.",
                    );
                }
            }
            prepare(&mut journal, &owner, selected.account_id, &adapter)?;
        }
        _ => {
            let send = journal.active()?;
            if send.ticket() != ticket {
                return Err(FORM);
            }
            match action {
                REVIEW => {
                    let payment = send.read(&adapter)?.ok_or(CHANGED)?;
                    let review = send.check(&payment)?.ok_or(CHANGED)?;
                    if form.get("operation_id") != Some(hex(&payment.operation_id).as_str())
                        || form.get("preview_digest") != Some(hex(&review.digest).as_str())
                        || form.get("recipient") != Some(send.recipient.as_str())
                        || form.get("amount_sat") != Some(send.amount_sat.to_string().as_str())
                        || form.get("fee_sat") != Some(review.fee_sat.to_string().as_str())
                    {
                        return Err(CHANGED);
                    }
                    if !matches!(send.progress, Progress::Reviewed(..)) {
                        if payment.state != PaymentState::Prepared {
                            return Err(CHANGED);
                        }
                        journal.advance(Progress::Reviewed(payment.operation_id, review))?;
                    }
                    continue_reviewed(journal.active()?, &adapter)?;
                }
                RESUME => {
                    if matches!(send.progress, Progress::Reviewed(..)) {
                        continue_reviewed(send, &adapter)?;
                    } else {
                        prepare(&mut journal, &owner, selected.account_id, &adapter)?;
                    }
                }
                CLEAR => {
                    if !send.may_clear(send.inspect(&adapter, notices)?.as_ref()) {
                        return Err(
                            "This payment still needs review or reconciliation. Keep its saved record.",
                        );
                    }
                    // Rotate the idle ticket so reloading an old POST cannot
                    // recreate a cleared payment with a new request key.
                    journal.entry = Entry::Idle(nonce()?);
                    journal.save()?;
                    notices.push("Browser payment record cleared.".into());
                }
                _ => return Err(FORM),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{contextual::Profile, local_protocol::SetupPaymentPreview};
    use std::cell::{Cell, RefCell};

    fn send(progress: Progress) -> Send {
        Send {
            recipient: "bitcoincash:qzlpu4vqftmmufrt2zvh8v2l8kskjuwllcmx6mydzm".into(),
            amount_sat: 10_000,
            max_fee_sat: Some(250),
            start_ticket: [0; 32],
            prepare_key: [1; 32],
            submit_key: [2; 32],
            approve_key: [3; 32],
            progress,
        }
    }

    const OPERATION: OperationId = [4; 16];
    const REVIEWED: Review = Review {
        digest: [5; 32],
        fee_sat: 125,
    };

    fn payment(send: &Send, state: PaymentState) -> SetupPayment {
        SetupPayment {
            operation_id: OPERATION,
            profile: Profile::Mainnet,
            state,
            closure_reason: None,
            preview: Some(SetupPaymentPreview {
                digest: REVIEWED.digest,
                recovery_generation: [6; 16],
                policy_revision: 2,
                recipient: send.recipient.clone(),
                amount_sat: send.amount_sat,
                fee_sat: REVIEWED.fee_sat,
                change_sat: Some(20_000),
                expires_at_utc: 123_456,
            }),
            blocker: None,
            liability_held: false,
            txid: None,
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_preview_contains_exact_review_fields_and_satoshi_values() {
        let send = send(Progress::Known(OPERATION));
        let mut notices = Vec::new();
        let view = send
            .describe(Some(payment(&send, PaymentState::Prepared)), &mut notices)
            .unwrap();
        let expected = crate::json::parse(
            br#"{
                "ticket": "72cd6e8422c407fb6d098690f1130b7ded7ec2f7f5e1d30bd9d521f015363793",
                "canPrepare": false,
                "canReview": true,
                "canResume": false,
                "canClear": true,
                "recipient": "bitcoincash:qzlpu4vqftmmufrt2zvh8v2l8kskjuwllcmx6mydzm",
                "amount": 10000,
                "notices": [],
                "maxFee": 250,
                "operationId": "04040404040404040404040404040404",
                "state": "Prepared and awaiting submission intent",
                "digest": "0505050505050505050505050505050505050505050505050505050505050505",
                "fee": 125,
                "total": 10125,
                "change": 20000
            }"#,
            crate::json::Limits::WIRE,
        )
        .unwrap();
        let (Value::Object(actual), Value::Object(expected)) =
            (native_payment(&send, view, notices), expected)
        else {
            panic!("expected payment objects");
        };
        assert_eq!(
            actual
                .into_iter()
                .collect::<std::collections::BTreeMap<_, _>>(),
            expected
                .into_iter()
                .collect::<std::collections::BTreeMap<_, _>>(),
        );
    }

    #[test]
    fn saved_payment_round_trips_all_original_fields_and_stale_tickets() {
        let path = crate::test_fixture::ScratchDirectory::new("browser-send-journal");
        let mut file = PrivateStateFile::open(&path.path(RECORD)).unwrap();
        for progress in [
            Progress::Draft,
            Progress::Preparing,
            Progress::Known(OPERATION),
            Progress::Reviewed(OPERATION, REVIEWED),
        ] {
            let active = Entry::Active(Box::new(send(progress)));
            let mut bytes = Vec::new();
            encode(&active, &mut bytes);
            file.publish(&bytes).unwrap();
            let actual = file.read_bounded(512).unwrap().unwrap();
            assert!(decode(&actual, Network::Mainnet) == Some(active));
            assert!(decode(&actual, Network::Chipnet).is_none());
            assert!(decode(&actual[..actual.len() - 1], Network::Mainnet).is_none());
            assert!(decode(&[actual.as_slice(), &[0]].concat(), Network::Mainnet).is_none());
        }
        let cleared = Entry::Idle([9; 32]);
        let mut bytes = Vec::new();
        encode(&cleared, &mut bytes);
        file.publish(&bytes).unwrap();
        drop(file);
        let reopened = PrivateStateFile::open(&path.path(RECORD)).unwrap();
        let bytes = reopened.read_bounded(512).unwrap().unwrap();
        assert!(decode(&bytes, Network::Mainnet) == Some(cleared));
        assert!([9; 32] != send(Progress::Draft).start_ticket);
    }

    #[test]
    fn lost_prepare_reply_reopens_the_original_scoped_record_before_replay() {
        let scratch = crate::test_fixture::ScratchDirectory::new("browser-send-prepare-loss");
        let path = scratch.path(RECORD);
        let scope = [8; 48];
        let open = || Journal::open_scoped(&path, scope, Network::Mainnet).unwrap();
        let mut journal = open();
        journal.entry = Entry::Active(Box::new(send(Progress::Draft)));
        journal.save().unwrap();
        let interrupted = |active: &Send| {
            let bytes = std::fs::read(&path).unwrap();
            let body = &bytes[VERSION.len() + scope.len()..];
            assert!(
                decode(body, Network::Mainnet)
                    == Some(Entry::Active(Box::new(send(Progress::Preparing))))
            );
            assert!(active == &send(Progress::Preparing));
            Err("lost prepare response")
        };
        assert!(matches!(
            record_preparation(&mut journal, |_| Ok(None), interrupted),
            Err("lost prepare response")
        ));
        drop(journal);
        for offset in [0, 16, 32] {
            let mut foreign = scope;
            foreign[offset] ^= 1;
            assert!(matches!(
                Journal::open_scoped(&path, foreign, Network::Mainnet),
                Err(RECORD_SCOPE)
            ));
        }
        let mut journal = open();
        assert!(matches!(
            record_preparation(
                &mut journal,
                |_| Err("status transport failed"),
                |_| panic!()
            ),
            Err("status transport failed")
        ));
        let observed = Cell::new(false);
        assert!(matches!(
            record_preparation(
                &mut journal,
                |_| {
                    observed.set(true);
                    Ok(None)
                },
                |active| {
                    assert!(observed.get());
                    interrupted(active)
                }
            ),
            Err("lost prepare response")
        ));
        let found = record_preparation(
            &mut journal,
            |active| Ok(Some(payment(active, PaymentState::Prepared))),
            |_| panic!(),
        )
        .unwrap();
        assert_eq!(found.operation_id, OPERATION);
        drop(journal);
        assert!(open().active().unwrap() == &send(Progress::Known(OPERATION)));
    }

    #[test]
    fn refuses_changed_review_terms_and_preserves_transfer_liability() {
        let signed = send(Progress::Reviewed(OPERATION, REVIEWED));
        let cases: [fn(&mut SetupPayment); 6] = [
            |payment| payment.operation_id = [8; 16],
            |payment| payment.preview.as_mut().unwrap().recipient = "wrong-recipient".into(),
            |payment| payment.preview.as_mut().unwrap().amount_sat += 1,
            |payment| payment.preview.as_mut().unwrap().fee_sat += 1,
            |payment| payment.preview.as_mut().unwrap().digest[0] ^= 1,
            |payment| payment.preview.as_mut().unwrap().policy_revision = 3,
        ];
        for tamper in cases {
            let mut record = payment(&signed, PaymentState::Prepared);
            tamper(&mut record);
            assert!(matches!(signed.check(&record), Err(CHANGED)));
        }
        for state in [
            PaymentState::Prepared,
            PaymentState::PendingApproval,
            PaymentState::Ready,
            PaymentState::Submitting,
            PaymentState::Uncertain,
        ] {
            assert!(!signed.may_clear(Some(&payment(&signed, state))));
        }
        for state in [
            PaymentState::Confirmed,
            PaymentState::Conflicted,
            PaymentState::ClosedUnsubmitted,
        ] {
            assert!(signed.may_clear(Some(&payment(&signed, state))));
        }
        assert!(!signed.may_clear(None));
        let unsigned = send(Progress::Known(OPERATION));
        let mut prepared = payment(&unsigned, PaymentState::Prepared);
        assert!(unsigned.may_clear(Some(&prepared)));
        prepared.liability_held = true;
        assert!(!unsigned.may_clear(Some(&prepared)));
    }

    #[test]
    fn lost_submission_and_approval_replies_resume_with_the_original_keys() {
        let mut archived = Vec::new();
        encode(
            &Entry::Active(Box::new(send(Progress::Reviewed(OPERATION, REVIEWED)))),
            &mut archived,
        );
        let Entry::Active(saved) = decode(&archived, Network::Mainnet).unwrap() else {
            panic!("expected retained payment");
        };
        let state = Cell::new(PaymentState::Prepared);
        let events = RefCell::new(Vec::new());
        let resume = || {
            resume_reviewed(
                &saved,
                |id| {
                    assert_eq!(id, OPERATION);
                    events.borrow_mut().push("read");
                    Ok(payment(&saved, state.get()))
                },
                |id, key| {
                    assert_eq!(id, OPERATION);
                    assert_eq!(key, [2; 32]);
                    events.borrow_mut().push("submit");
                    state.set(PaymentState::PendingApproval);
                    Err("interrupted submit")
                },
                |review, key| {
                    assert_eq!(review.operation_id, OPERATION);
                    assert_eq!(review.recipient, saved.recipient);
                    assert_eq!(review.amount_sat, 10_000);
                    assert_eq!(review.fee_sat, REVIEWED.fee_sat);
                    assert_eq!(review.digest, REVIEWED.digest);
                    assert_eq!(key, [3; 32]);
                    events.borrow_mut().push("approve");
                    state.set(PaymentState::Ready);
                    Err("interrupted approve")
                },
            )
        };
        assert!(matches!(resume(), Err("interrupted submit")));
        assert!(matches!(resume(), Err("interrupted approve")));
        assert!(matches!(resume(), Ok(status) if status.state == PaymentState::Ready));
        assert_eq!(
            *events.borrow(),
            ["read", "submit", "read", "approve", "read"]
        );
        assert!(matches!(
            resume_reviewed(
                &saved,
                |_| Err("status transport failed"),
                |_, _| panic!(),
                |_, _| panic!()
            ),
            Err("status transport failed")
        ));
    }
}
