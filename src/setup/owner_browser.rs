//! Same-computer browser review over the authenticated owner interface.

use super::{Layout, Owner, Result, connection, mode, payment};
use crate::{
    authority::{PaymentState, Policy},
    local_protocol::{ClientSpendingRequest, Command, Reply, SetupPayment},
    runtime_client::OwnerContext,
    wallet::fresh_client_nonce,
    wallet_state::hex,
};
use std::{
    fmt::Write,
    process::Command as Process,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(super) mod http;
use http::{Page, Request, Server};

pub(super) enum Action {
    Payment([u8; 16]),
    Grant(String),
    Revoke(String),
}

enum Review {
    Payment(SetupPayment),
    Grant { client: String, revision: u64 },
    Revoke(String),
}

pub(super) fn open(layout: &Layout, action: Action, print_url: bool) -> Result<()> {
    let owner = Owner::unlocked(layout, layout.status()?)?;
    let review = match action {
        Action::Payment(id) => Review::Payment(current_payment(&owner, id)?),
        Action::Grant(client) => {
            let (policy, revision) = mode::current(&owner)?;
            if policy != Policy::ApprovalRequired {
                return Err("Start from a dedicated wallet in Owner Approval.");
            }
            Review::Grant { client, revision }
        }
        Action::Revoke(client) => Review::Revoke(client),
    };
    let server = Server::bind(nonce()?).map_err(|_| "Cannot open a local review session.")?;
    let mut session = ReviewSession::new(server.url())?;
    if print_url {
        super::output(format!("{}\n", session.url).as_bytes())?;
    } else {
        open_browser(&session.url)?;
    }

    server
        .serve(Duration::from_secs(900), |request| {
            session.respond(
                request,
                |key, html| render(&owner, &review, key, html),
                |key| apply(&owner, &review, key),
                || match &review {
                    Review::Payment(initial) => Some(current_payment(&owner, initial.operation_id)),
                    _ => None,
                },
            )
        })
        .map_err(|_| "The local review session ended unexpectedly.")
}

struct ReviewSession {
    url: String,
    button_key: String,
    request_key: [u8; 32],
    viewed: bool,
    outcome: Option<Result<&'static str>>,
}

impl ReviewSession {
    fn new(url: String) -> Result<Self> {
        Ok(Self {
            url,
            button_key: hex(&nonce()?),
            request_key: nonce()?,
            viewed: false,
            outcome: None,
        })
    }

    fn respond(
        &mut self,
        request: Request,
        render: impl FnOnce(&str, &mut String) -> Option<u64>,
        decide: impl FnOnce([u8; 32]) -> Result<&'static str>,
        current: impl FnOnce() -> Option<Result<SetupPayment>>,
    ) -> Page {
        match request {
            Request::Review => self.viewed = true,
            Request::Decide(key) if self.viewed && key == self.button_key => {
                if self.outcome.is_none() {
                    self.outcome = Some(decide(self.request_key));
                }
            }
            Request::Decide(_) => {
                return page("<h1>Open the review page first</h1>", None, &self.url);
            }
        }
        let mut body = String::new();
        let mut refresh = None;
        match self.outcome {
            Some(Ok(message)) => {
                section(&mut body, message, "The wallet recorded your decision.");
                match current() {
                    Some(Ok(payment)) => {
                        status(&mut body, &payment);
                        if !matches!(
                            payment.state,
                            PaymentState::Confirmed
                                | PaymentState::Conflicted
                                | PaymentState::ClosedUnsubmitted
                        ) {
                            // A GET only rereads the retained operation.
                            refresh = Some(5);
                        }
                    }
                    Some(Err(_)) => {
                        body.push_str("<p>Checking the recorded payment…</p>");
                        refresh = Some(5);
                    }
                    None => {}
                }
            }
            Some(Err(error)) => {
                section(&mut body, "Check the decision status", error);
                if let Some(Ok(payment)) = current() {
                    status(&mut body, &payment);
                }
            }
            None => refresh = render(&self.button_key, &mut body),
        }
        page(&body, refresh, &self.url)
    }
}

fn nonce() -> Result<[u8; 32]> {
    fresh_client_nonce()
        .ok()
        .filter(|value| *value != [0; 32])
        .ok_or("Cannot secure the owner review session.")
}

fn open_browser(url: &str) -> Result<()> {
    let opener = if cfg!(target_os = "macos") {
        "/usr/bin/open"
    } else {
        "xdg-open"
    };
    let mut child = Process::new(opener)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| "Cannot open the default browser on this computer.")?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

fn current_payment(owner: &Owner<'_>, id: [u8; 16]) -> Result<SetupPayment> {
    payment::read_payment(owner.layout.profile, owner.wallet_id, id, &mut |command| {
        owner.call(command)
    })
}

fn now_utc() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

fn remaining(expires: u64, now: Option<u64>) -> Option<u64> {
    expires.checked_sub(now?).filter(|seconds| *seconds > 0)
}

fn apply_payment(
    payment: &SetupPayment,
    owner: OwnerContext,
    key: [u8; 32],
    now: Option<u64>,
    call: impl FnMut(Command) -> Result<Reply>,
) -> Result<&'static str> {
    let preview = payment
        .preview
        .as_ref()
        .ok_or("No payment preview exists.")?;
    if payment.state != PaymentState::PendingApproval
        || remaining(preview.expires_at_utc, now).is_none()
    {
        return Err("This preview has expired or cannot accept a decision.");
    }
    payment::decide_with(
        payment.profile,
        owner,
        payment::Decision::Approve,
        payment.operation_id,
        preview.digest,
        key,
        call,
    )?;
    Ok("Approval recorded")
}

fn apply(owner: &Owner<'_>, review: &Review, key: [u8; 32]) -> Result<&'static str> {
    match review {
        Review::Payment(payment) => {
            apply_payment(payment, owner.context(), key, now_utc(), |command| {
                owner.call(command)
            })
        }
        Review::Grant { client, revision } => {
            if mode::current(owner)? != (Policy::ApprovalRequired, *revision) {
                return Err("The wallet payment policy changed. Open a fresh review.");
            }
            let recovery = owner.recovery()?;
            if recovery.blocker().is_some() {
                return Err("The wallet needs recovery before it can grant payment access.");
            }
            let binding = connection::ensure_grant(
                owner,
                recovery.account_id,
                client,
                Some(connection::Scope::Payments),
                Some(Policy::ApprovalRequired),
                None,
            )?;
            // Confirm the credential and connection while the grant is still
            // protected by Owner Approval. The authority checks exclusivity
            // and the reviewed revision in the same commit as activation.
            connection::host_entry(owner.layout, client, None)?;
            let reply = owner.call(Command::EnableClientSpending(ClientSpendingRequest {
                wallet_id: owner.wallet_id,
                request_key: key,
                expected_policy_revision: *revision,
                integration_id: binding.id,
                expected_credential_generation: binding.generation,
            }))?;
            if let Some(error) = reply.error() {
                return Err(error.message());
            }
            let receipt = reply.into_owner_acknowledged().map_err(
                |_| "Check the current wallet mode and named client before trying again.",
            )?;
            if receipt.target_id.is_some()
                || revision.checked_add(1) != Some(receipt.resulting_revision)
            {
                return Err("Check the current wallet mode and named client before trying again.");
            }
            Ok("Wallet spending granted")
        }
        Review::Revoke(client) => {
            connection::revoke_named(owner, client)?;
            Ok("Client revoked")
        }
    }
}

fn render(owner: &Owner<'_>, review: &Review, key: &str, html: &mut String) -> Option<u64> {
    match review {
        Review::Payment(selected) => {
            return render_payment(
                selected,
                current_payment(owner, selected.operation_id),
                owner.context(),
                key,
                now_utc(),
                html,
            );
        }
        Review::Grant { client, .. } => {
            section(
                html,
                "Grant wallet spending",
                "Use a dedicated wallet. This enables payments without separate approvals.",
            );
            grant_details(owner, client, html);
            paragraph(
                html,
                "The named client can read the wallet, request receive addresses, prepare payments, submit them and cancel eligible requests. It can spend the full eligible BCH balance, including future deposits, until revoked. Olivine changes the wallet’s payment mode only if this is its sole payment-capable client.",
            );
            button(html, "Grant spending", key);
        }
        Review::Revoke(client) => {
            section(
                html,
                "Revoke client access",
                "This ends the client’s access. The wallet’s payment mode stays in place. Any relay already admitted still needs reconciliation.",
            );
            grant_details(owner, client, html);
            button(html, "Revoke client", key);
        }
    }
    None
}

fn render_payment(
    selected: &SetupPayment,
    current: Result<SetupPayment>,
    owner: OwnerContext,
    key: &str,
    now: Option<u64>,
    html: &mut String,
) -> Option<u64> {
    let OwnerContext::Unlocked {
        wallet_id,
        recovery_generation,
    } = owner
    else {
        return None;
    };
    html.push_str("<h1>Review payment</h1>");
    let current = match current {
        Ok(current) => current,
        Err(error) => {
            paragraph(html, error);
            return None;
        }
    };
    status(html, &current);
    let preview = current.preview.as_ref()?;
    let expires_in = remaining(preview.expires_at_utc, now);
    html.push_str("<dl>");
    row(html, "Network", current.profile.name());
    row(html, "Wallet", &hex(&wallet_id));
    row(html, "Recipient", &preview.recipient);
    row(html, "Amount", &format!("{} sat", preview.amount_sat));
    row(html, "Miner fee", &format!("{} sat", preview.fee_sat));
    if let Some(total) = preview.amount_sat.checked_add(preview.fee_sat) {
        row(html, "Total debit", &format!("{total} sat"));
    }
    row(
        html,
        "Change",
        &format!("{} sat", preview.change_sat.unwrap_or(0)),
    );
    if let Some(seconds) = expires_in {
        row(html, "Expires in", &format!("{seconds} seconds"));
    }
    html.push_str("</dl>");
    if current.state == PaymentState::PendingApproval
        && selected.preview.as_ref().map(|value| value.digest) == Some(preview.digest)
        && expires_in.is_some()
        && preview.recovery_generation == recovery_generation
    {
        button(html, "Approve payment", key);
        return expires_in;
    }
    if expires_in.is_none() {
        paragraph(
            html,
            "This preview expired. A fresh preview needs a fresh review.",
        );
    }
    None
}

#[cfg(test)]
pub(crate) fn test_serve_payment(
    profile: crate::contextual::Profile,
    owner: OwnerContext,
    operation_id: [u8; 16],
    clock: impl Fn() -> u64,
    mut call: impl FnMut(Command) -> Result<Reply>,
    ready: std::sync::mpsc::Sender<String>,
    should_stop: impl Fn() -> bool,
) -> Result<()> {
    let OwnerContext::Unlocked { wallet_id, .. } = owner else {
        return Err("The test authority must be unlocked.");
    };
    let selected = payment::read_payment(profile, wallet_id, operation_id, &mut call)?;
    let call = std::cell::RefCell::new(call);
    let authenticated = |command| call.borrow_mut()(command);
    let read = || payment::read_payment(profile, wallet_id, operation_id, &mut { authenticated });
    let server = Server::bind(nonce()?).map_err(|_| "Cannot open a local review session.")?;
    let mut session = ReviewSession::new(server.url())?;
    ready
        .send(session.url.clone())
        .map_err(|_| "The test client disconnected.")?;
    server
        .serve(Duration::from_secs(12), |request| {
            let mut page = session.respond(
                request,
                |key, html| render_payment(&selected, read(), owner, key, Some(clock()), html),
                |key| apply_payment(&selected, owner, key, Some(clock()), authenticated),
                || Some(read()),
            );
            page.done = should_stop();
            page
        })
        .map_err(|_| "The local review session ended unexpectedly.")
}

fn grant_details(owner: &Owner<'_>, client: &str, html: &mut String) {
    html.push_str("<dl>");
    row(html, "Network", owner.layout.profile.name());
    row(html, "Wallet", &hex(&owner.wallet_id));
    row(html, "Client", client);
    html.push_str("</dl>");
}

fn status(html: &mut String, payment: &SetupPayment) {
    paragraph(html, payment::state_label(payment.state));
    if let Some(txid) = payment.txid {
        html.push_str("<dl>");
        row(html, "Transaction ID", &hex(&txid));
        html.push_str("</dl>");
    }
}

fn escape(html: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => html.push_str("&amp;"),
            '<' => html.push_str("&lt;"),
            '>' => html.push_str("&gt;"),
            '"' => html.push_str("&quot;"),
            '\'' => html.push_str("&#39;"),
            _ => html.push(ch),
        }
    }
}

fn section(html: &mut String, title: &str, detail: &str) {
    html.push_str("<h1>");
    escape(html, title);
    html.push_str("</h1>");
    paragraph(html, detail);
}

fn paragraph(html: &mut String, value: &str) {
    html.push_str("<p>");
    escape(html, value);
    html.push_str("</p>");
}

fn row(html: &mut String, label: &str, value: &str) {
    html.push_str("<dt>");
    escape(html, label);
    html.push_str("</dt><dd>");
    escape(html, value);
    html.push_str("</dd>");
}

fn button(html: &mut String, label: &str, key: &str) {
    html.push_str("<form method=\"post\"><input type=\"hidden\" name=\"decision\" value=\"");
    escape(html, key);
    html.push_str("\"><button type=\"submit\">");
    escape(html, label);
    html.push_str("</button></form>");
}

fn page(body: &str, refresh: Option<u64>, url: &str) -> Page {
    let mut html = String::from(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">\
        <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
        <title>Olivine owner review</title>",
    );
    // After a form submission the browser must not reload its POST.
    // The same URL is fetched with GET using a refresh target.
    if let Some(seconds) = refresh {
        let _ = write!(
            html,
            "<meta http-equiv=\"refresh\" content=\"{seconds};url="
        );
        escape(&mut html, url);
        html.push_str("\">");
    }
    html.push_str(
        "<style>body{font:1rem/1.5 system-ui,sans-serif;margin:0;padding:1.5rem;\
        color:#19251f;background:#eff4f0}main{box-sizing:border-box;max-width:36rem;margin:5vh auto;padding:2rem;\
        background:#fff;border:1px solid #d3ded6;border-radius:1rem}h1{font-size:1.6rem;margin:.8rem 0 .3rem}p{margin:.7rem 0;color:#35483c}strong{color:#315a45}\
        dl{display:grid;grid-template-columns:max-content 1fr;gap:.65rem 1rem;background:#f1f5f2;padding:1rem;border-radius:.55rem}dd{margin:0;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}dt{font-weight:600}\
        button{background:#20563e;color:#fff;border:0;border-radius:.5rem;padding:.75rem 1.25rem;font:inherit;font-weight:650;cursor:pointer}button:focus-visible{outline:3px solid #50735f;outline-offset:3px}\
        @media(max-width:420px){body{padding:.75rem}main{margin:0;padding:1rem}dl{display:block}dd{margin:0 0 .55rem}}\
        </style><main><strong>Olivine</strong>",
    );
    html.push_str(body);
    html.push_str("</main></html>");
    Page { html, done: false }
}
