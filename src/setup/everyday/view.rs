//! Local wallet pages and scoped projections of authenticated owner reads.

use super::{Page, Result, Selected, Session};
use crate::{
    contextual::Profile,
    json::Value,
    local_protocol::{Command, PeerError},
    runtime_client::CredentialName,
    transaction::MAX_MONEY,
    wallet::ReadRequest,
    wallet_state::{hex, unhex},
};
use std::{fmt::Write as _, fs, hint::black_box};

const HEAD: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Olivine</title>
<style>
:root{color-scheme:light dark;font:100%/1.5 system-ui,sans-serif}
body{margin:0;background:Canvas;color:CanvasText}
main{max-width:52rem;margin:auto;padding:2rem 1rem 4rem}
h1,h2,h3,p{margin:.65rem 0}h1{font-size:2.3rem;line-height:1.1}h2{font-size:1.35rem}
section,details{margin:1rem 0;padding:1rem;border:1px solid GrayText;border-radius:.55rem}
section details{margin-bottom:0}summary{cursor:pointer;font-weight:650}
label{display:block;margin:.75rem 0 .15rem;font-weight:600}
input:not([type=hidden]),select,textarea{box-sizing:border-box;width:100%;max-width:36rem;font:inherit;padding:.35rem .5rem}
button{font:inherit;font-weight:650;margin:.8rem .4rem .15rem 0;padding:.35rem .7rem;cursor:pointer}
code,output{overflow-wrap:anywhere}table{border-collapse:collapse;width:100%;font-size:.9rem}
td,th{border-bottom:1px solid GrayText;text-align:left;padding:.4rem .3rem;vertical-align:top}
td code{overflow-wrap:anywhere;word-break:break-all}.history{overflow-x:auto}
.actions{display:flex;flex-wrap:wrap;gap:.3rem}.balance{font-size:1.6rem;font-weight:650}
</style></head><body><main>"#;
const TAIL: &str = "</main></body></html>";

pub(super) fn document(body: String, done: bool) -> Page {
    let mut html = String::with_capacity(HEAD.len() + body.len() + TAIL.len());
    html.push_str(HEAD);
    html.push_str(&body);
    html.push_str(TAIL);
    let mut body = body.into_bytes();
    body.fill(0);
    black_box(&mut body);
    Page { html, done }
}

pub(super) fn escape(html: &mut String, text: &str) {
    for character in text.chars() {
        match character {
            '&' => html.push_str("&amp;"),
            '<' => html.push_str("&lt;"),
            '>' => html.push_str("&gt;"),
            '"' => html.push_str("&quot;"),
            '\'' => html.push_str("&#39;"),
            _ => html.push(character),
        }
    }
}

pub(super) fn paragraph(html: &mut String, text: &str) {
    html.push_str("<p>");
    escape(html, text);
    html.push_str("</p>");
}

pub(super) fn button(html: &mut String, label: &str) {
    html.push_str("<button type=\"submit\">");
    escape(html, label);
    html.push_str("</button></form>");
}

const CHOOSER_UNAVAILABLE: &str = "The wallet list could not be verified.";
const READ_UNAVAILABLE: &str = "The wallet view could not be verified.";
const HISTORY_LIMIT: usize = 12;

fn wallet_names(session: &Session) -> Result<Vec<String>> {
    session.root.verify().map_err(|_| CHOOSER_UNAVAILABLE)?;
    let mut names = Vec::new();
    for entry in fs::read_dir(session.root.path()).map_err(|_| CHOOSER_UNAVAILABLE)? {
        let entry = entry.map_err(|_| CHOOSER_UNAVAILABLE)?;
        if !entry.file_type().map_err(|_| CHOOSER_UNAVAILABLE)?.is_dir() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if CredentialName::new(name.clone()).is_err() {
            continue;
        }
        if let Ok(layout) = super::Layout::open(entry.path())
            && layout.root.owner() == session.root.owner()
            && layout.check_existing().is_ok()
        {
            names.push(name);
        }
    }
    session.root.verify().map_err(|_| CHOOSER_UNAVAILABLE)?;
    names.sort_unstable();
    Ok(names)
}

pub(super) fn chooser(session: &Session, html: &mut String) -> Result<()> {
    let names = wallet_names(session)?;
    html.push_str("<h1>Olivine</h1>");
    if !names.is_empty() {
        html.push_str("<section><h2>Wallets</h2>");
        session.form(html, "open");
        html.push_str(
            r#"<label for="open-name">Wallet</label><select id="open-name" name="name" required>"#,
        );
        for name in names {
            html.push_str("<option value=\"");
            escape(html, &name);
            html.push_str("\">");
            escape(html, &name);
            html.push_str("</option>");
        }
        html.push_str("</select>");
        vault(html, "open", false);
        button(html, "Unlock wallet");
        html.push_str("</section>");
    }
    account_form(session, html, false);
    account_form(session, html, true);
    html.push_str("<details><summary>Pair a runner wallet</summary>");
    session.form(html, "pair");
    wallet_name(html, "pair");
    vault(html, "pair", true);
    html.push_str(r#"<label for="pair-state">Private pairing directory</label><input id="pair-state" name="pairing" required>
<label for="pair-inbox">Invitation directory</label><input id="pair-inbox" name="inbox" required>
<label for="pair-expected">Known first receive address</label><input id="pair-expected" name="expected" required spellcheck="false" autocapitalize="off">
<label for="pair-ack">Acknowledgment directory</label><input id="pair-ack" name="ack-directory" required>
<details><summary>Advanced connection options</summary><label for="pair-peer">BCH peer address</label><input id="pair-peer" name="peer" spellcheck="false" autocapitalize="off"></details>"#);
    button(html, "Verify and pair wallet");
    html.push_str("</details>");
    session.form(html, "close");
    button(html, "Close wallet session");
    Ok(())
}

fn wallet_name(html: &mut String, form: &str) {
    let _ = write!(
        html,
        r#"<label for="{form}-name">Wallet name</label><input id="{form}-name" name="name" maxlength="64" required>"#
    );
}

fn vault(html: &mut String, form: &str, confirm: bool) {
    let _ = write!(
        html,
        r#"<label for="{form}-vault">Vault passphrase</label><input id="{form}-vault" name="vault" type="password" autocomplete="off" required>"#
    );
    if confirm {
        let _ = write!(
            html,
            r#"<label for="{form}-vault-confirm">Confirm vault passphrase</label><input id="{form}-vault-confirm" name="vault-confirm" type="password" autocomplete="off" required>"#
        );
    }
}

fn account_form(session: &Session, html: &mut String, restore: bool) {
    let (action, title) = if restore {
        ("restore", "Restore a wallet")
    } else {
        ("create", "Create a wallet")
    };
    let _ = write!(html, "<details><summary>{title}</summary>");
    session.form(html, action);
    wallet_name(html, action);
    let _ = write!(
        html,
        r#"<label for="{action}-network">Network</label><select id="{action}-network" name="network"><option value="mainnet">Mainnet</option><option value="chipnet">Chipnet</option></select>"#
    );
    if restore {
        html.push_str(r#"<label for="restore-words">English recovery words</label><input id="restore-words" name="words" type="password" required autocorrect="off" autocapitalize="off" spellcheck="false" autocomplete="off">
<label for="restore-expected">Known first receive address, if available</label><input id="restore-expected" name="expected" spellcheck="false" autocapitalize="off">"#);
    }
    vault(html, action, true);
    let _ = write!(
        html,
        r#"<details><summary>Advanced account options</summary>
<label for="{action}-path">BIP32 account path</label><input id="{action}-path" name="path" placeholder="Use the network default" spellcheck="false" autocapitalize="off">
<label for="{action}-seed">BIP39 seed passphrase</label><input id="{action}-seed" name="seed" type="password" autocomplete="off">"#
    );
    if !restore {
        let _ = write!(
            html,
            r#"<label for="{action}-seed-confirm">Confirm BIP39 seed passphrase</label><input id="{action}-seed-confirm" name="seed-confirm" type="password" autocomplete="off">"#
        );
    }
    let _ = write!(
        html,
        r#"<label for="{action}-peer">BCH peer address</label><input id="{action}-peer" name="peer" spellcheck="false" autocapitalize="off"></details>"#
    );
    button(html, title);
    html.push_str("</details>");
}

pub(super) fn dashboard(session: &Session, selected: &Selected, html: &mut String) -> Result<()> {
    let owner = selected.owner()?;
    let restricted = owner.recovery()?.blocker().is_some();
    html.push_str("<h1>");
    escape(html, &selected.name);
    html.push_str("</h1>");
    paragraph(
        html,
        match selected.layout.profile {
            Profile::Mainnet => "Bitcoin Cash Mainnet",
            Profile::Chipnet => "Bitcoin Cash Chipnet",
        },
    );
    html.push_str(r#"<p><a href="">Refresh wallet</a></p>"#);
    let offline = selected.offline
        || matches!(
            owner.peer_error(selected.account_id),
            Some(
                PeerError::NetworkUnreachable
                    | PeerError::NativeConnectionRefused
                    | PeerError::HttpsConnectionTimedOut
                    | PeerError::HttpsProxyTimedOut
            )
        );
    if offline {
        html.push_str("<p role=\"status\"><strong>Offline</strong></p>");
    }

    html.push_str("<section><h2>Balance</h2>");
    if let Err(error) = owner
        .call(Command::Read(ReadRequest::GetBalance {
            wallet_id: selected.wallet_id,
            account_id: selected.account_id,
        }))
        .and_then(|reply| reply.into_data().map_err(|_| READ_UNAVAILABLE))
        .and_then(|data| balance(&data, selected, offline, html))
    {
        paragraph(html, error);
    }
    html.push_str("</section>");
    if restricted {
        paragraph(
            html,
            "Recovery wallet. Ordinary receiving and spending are unavailable.",
        );
    } else {
        receive_form(session, html);
        if let Err(error) = super::send::render(session, selected, html) {
            paragraph(html, error);
        }
    }
    html.push_str("<section><h2>Recent transactions</h2>");
    if let Err(error) = owner
        .call(Command::Read(ReadRequest::ListTransactions {
            wallet_id: selected.wallet_id,
            account_id: selected.account_id,
            cursor: None,
        }))
        .and_then(|reply| reply.into_data().map_err(|_| READ_UNAVAILABLE))
        .and_then(|data| history(&data, selected, html))
    {
        paragraph(html, error);
    }
    html.push_str("</section><details><summary>Back up recovery words</summary>");
    session.form(html, "backup");
    vault(html, "backup", false);
    button(html, "Show recovery words");
    html.push_str("</details><div class=\"actions\">");
    session.form(html, "lock");
    button(html, "Lock wallet");
    session.form(html, "close");
    button(html, "Close wallet session");
    html.push_str("</div>");
    Ok(())
}

fn receive_form(session: &Session, html: &mut String) {
    html.push_str("<section><h2>Receive</h2>");
    if let Some((_, address)) = session
        .receive
        .as_ref()
        .filter(|(_, address)| !address.is_empty())
    {
        html.push_str("<p><code>");
        escape(html, address);
        html.push_str("</code></p>");
        session.form(html, "new-address");
        button(html, "Start another receive request");
    } else {
        session.form(html, "receive");
        button(
            html,
            if session.receive.is_some() {
                "Retry receive request"
            } else {
                "Get a receive address"
            },
        );
    }
    html.push_str("</section>");
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a Value> {
    let Value::Object(rows) = value else {
        return Err(READ_UNAVAILABLE);
    };
    rows.iter()
        .find_map(|(key, value)| (key == name).then_some(value))
        .ok_or(READ_UNAVAILABLE)
}

fn text(value: &Value) -> Result<&str> {
    let Value::String(text) = value else {
        return Err(READ_UNAVAILABLE);
    };
    Ok(text)
}

fn integer(value: &Value, maximum: u64) -> Result<u64> {
    let decimal = text(value)?;
    let number: u64 = decimal.parse().map_err(|_| READ_UNAVAILABLE)?;
    if number > maximum || number.to_string() != decimal {
        return Err(READ_UNAVAILABLE);
    }
    Ok(number)
}

fn optional<'a, T>(
    value: &'a Value,
    decode: impl FnOnce(&'a Value) -> Result<T>,
) -> Result<Option<T>> {
    if value == &Value::Null {
        Ok(None)
    } else {
        decode(value).map(Some)
    }
}

fn flag(value: &Value) -> Result<bool> {
    let Value::Bool(value) = value else {
        return Err(READ_UNAVAILABLE);
    };
    Ok(*value)
}

fn scope<'a>(data: &'a Value, selected: &Selected) -> Result<&'a Value> {
    let network = match selected.layout.profile {
        Profile::Mainnet => "1",
        Profile::Chipnet => "2",
    };
    if text(field(data, "wallet_id")?)? != hex(&selected.wallet_id)
        || text(field(data, "account_id")?)? != hex(&selected.account_id)
        || !matches!(field(data, "network")?, Value::Number(code) if code == network)
    {
        return Err(READ_UNAVAILABLE);
    }
    field(data, "view")
}

fn point(value: &Value) -> Result<(u64, [u8; 32])> {
    let hash = unhex::<32>(text(field(value, "hash")?)?).map_err(|_| READ_UNAVAILABLE)?;
    let height = integer(field(value, "height")?, u64::from(u32::MAX))?;
    Ok((height, hash))
}

fn money(value: &Value) -> Result<u64> {
    integer(value, MAX_MONEY)
}

fn balance(data: &Value, selected: &Selected, offline: bool, html: &mut String) -> Result<()> {
    let view = scope(data, selected)?;
    let tip = point(field(view, "selected_tip")?)?;
    let scanned = optional(field(view, "scan_tip")?, point)?;
    let complete = flag(field(view, "scan_complete")?)?;
    let ready = flag(field(view, "spend_ready")?)?;
    let blocker = optional(field(view, "blocker")?, text)?;
    let confirmed = optional(field(data, "confirmed_sat")?, money)?;
    let spendable = optional(field(data, "spendable_sat")?, money)?;
    if scanned.is_some_and(|(height, _)| height > tip.0)
        || (complete && scanned != Some(tip))
        || (confirmed.is_some() && !complete)
        || spendable.is_some_and(|amount| confirmed.is_none_or(|confirmed| amount > confirmed))
        || ready != blocker.is_none()
    {
        return Err(READ_UNAVAILABLE);
    }
    if let Some(amount) = confirmed {
        let _ = write!(html, "<p class=\"balance\">{amount} sat confirmed</p>");
        if let Some((height, hash)) = scanned {
            selected.accounted_balance.set(Some((
                crate::wallet::ChainPoint {
                    height: height as u32,
                    hash,
                },
                amount,
            )));
        }
    } else if let Some((previous, amount)) = selected.accounted_balance.get() {
        let _ = write!(
            html,
            "<p class=\"balance\">{amount} sat last verified at block {}</p>",
            previous.height
        );
    } else {
        paragraph(html, "Confirmed balance unavailable");
    }
    if let Some((height, _)) = scanned {
        let _ = write!(html, "<p>Last verified wallet block {height}</p>");
    }
    if !complete {
        let _ = write!(
            html,
            "<p>Wallet scan incomplete. Verified headers through block {}.</p>",
            tip.0
        );
    }
    let reason = match blocker {
        Some("clockUncertain") => Some("The wallet could not verify the current time."),
        Some("staleState") if !offline => {
            Some("The selected chain has not been verified recently.")
        }
        Some("unavailable") if !offline => Some("Current chain status unavailable."),
        Some("scanIncomplete") if complete => Some("The wallet still needs spending coverage."),
        Some("unsupportedData") => Some("The selected chain data is unsupported."),
        Some("recoveryRequired" | "accountRestricted") => {
            Some("This wallet has restricted spending.")
        }
        Some("pendingReconciliation") => Some("A payment is awaiting reconciliation."),
        _ => None,
    };
    if let Some(reason) = reason {
        paragraph(html, reason);
    }
    if let Some(spendable) =
        spendable.filter(|_| !offline && (ready || blocker == Some("insufficientFunds")))
    {
        let _ = write!(html, "<p>{spendable} sat available to spend</p>");
    } else {
        paragraph(html, "Current spendable balance unavailable");
    }
    Ok(())
}

struct HistoryRow<'a> {
    txid: &'a str,
    block: u64,
    incoming: u64,
    outgoing: u64,
    fee: Option<u64>,
}

fn history(data: &Value, selected: &Selected, html: &mut String) -> Result<()> {
    let view = scope(data, selected)?;
    let scanned = optional(field(view, "scan_tip")?, point)?;
    let Value::Array(transactions) = field(data, "transactions")? else {
        return Err(READ_UNAVAILABLE);
    };
    let rows = transactions
        .iter()
        .take(HISTORY_LIMIT)
        .map(|record| {
            let txid = text(field(record, "txid")?)?;
            unhex::<32>(txid).map_err(|_| READ_UNAVAILABLE)?;
            let (block, _) = point(field(record, "chain_point")?)?;
            if scanned.is_none_or(|(height, _)| block > height) {
                return Err(READ_UNAVAILABLE);
            }
            Ok(HistoryRow {
                txid,
                block,
                incoming: money(field(record, "incoming_sat")?)?,
                outgoing: money(field(record, "outgoing_sat")?)?,
                fee: optional(field(record, "fee_sat")?, money)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    if rows.is_empty() {
        paragraph(html, "No verified transactions to show");
        return Ok(());
    }
    html.push_str("<div class=\"history\"><table><thead><tr><th scope=\"col\">Block</th><th scope=\"col\">Received</th><th scope=\"col\">Sent</th><th scope=\"col\">Fee</th><th scope=\"col\">Transaction ID</th></tr></thead><tbody>");
    for row in rows {
        let _ = write!(
            html,
            "<tr><td>{}</td><td>{} sat</td><td>{} sat</td><td>",
            row.block, row.incoming, row.outgoing
        );
        if let Some(fee) = row.fee {
            let _ = write!(html, "{fee} sat");
        } else {
            html.push('—');
        }
        html.push_str("</td><td><code>");
        escape(html, row.txid);
        html.push_str("</code></td></tr>");
    }
    html.push_str("</tbody></table></div>");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        json::{self, Limits},
        test_fixture::{ScratchDirectory, field_mut},
    };

    #[test]
    fn authenticated_view_keeps_offline_history_and_withholds_current_spendability() {
        let scratch = ScratchDirectory::new("olivine-view");
        let root = super::super::PrivateDirectory::open(scratch.0.clone()).unwrap();
        let selected = Selected {
            name: "fixture".into(),
            layout: super::super::Layout::new(root, Profile::Chipnet),
            wallet_id: [0x41; 16],
            account_id: [0x42; 16],
            generation: [0x43; 16],
            offline: false,
            accounted_balance: std::cell::Cell::new(None),
        };
        let mut data = json::parse(br#"{
            "wallet_id":"41414141414141414141414141414141",
            "account_id":"42424242424242424242424242424242",
            "network":2,
            "view":{
                "selected_tip":{"height":"325628","hash":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
                "scan_tip":{"height":"325628","hash":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
                "scan_complete":true,"spend_ready":true,"blocker":null
            },
            "confirmed_sat":"10001","spendable_sat":"9975",
            "transactions":[{
                "txid":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                "chain_point":{"height":"325627","hash":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"},
                "incoming_sat":"10001","outgoing_sat":"0","fee_sat":null
            }],
            "other":"<script>untrusted reply field</script>"
        }"#, Limits::WIRE).unwrap();

        let mut html = String::new();
        balance(&data, &selected, false, &mut html).unwrap();
        assert!(html.contains("9975 sat available to spend"));
        html.clear();
        balance(&data, &selected, true, &mut html).unwrap();
        history(&data, &selected, &mut html).unwrap();
        assert!(html.contains("Last verified wallet block 325628"));
        assert!(html.contains("10001 sat confirmed"));
        assert!(html.contains("Current spendable balance unavailable"));
        assert!(html.contains("<td>325627</td><td>10001 sat</td>"));
        assert!(!html.contains("9975"));
        assert!(!html.contains("untrusted reply field"));

        for (blocker, label) in [
            (
                "staleState",
                "The selected chain has not been verified recently.",
            ),
            (
                "clockUncertain",
                "The wallet could not verify the current time.",
            ),
        ] {
            let view = field_mut(&mut data, "view");
            *field_mut(view, "spend_ready") = Value::Bool(false);
            *field_mut(view, "blocker") = json::string(blocker);
            html.clear();
            balance(&data, &selected, false, &mut html).unwrap();
            assert!(html.contains(label));
            assert!(!html.contains("9975"));
        }

        *field_mut(&mut data, "account_id") = json::string("42424242424242424242424242424243");
        html.clear();
        assert_eq!(
            balance(&data, &selected, false, &mut html),
            Err(READ_UNAVAILABLE)
        );
        assert_eq!(history(&data, &selected, &mut html), Err(READ_UNAVAILABLE));
        assert!(html.is_empty());
    }

    #[test]
    fn text_and_button_labels_are_encoded_inside_the_local_document() {
        let mut body = String::new();
        paragraph(&mut body, "<script>owner & wallet</script>");
        body.push_str("<form method=\"post\">");
        button(&mut body, "Close \"wallet\"");
        let page = document(body, true);
        assert!(page.done);
        assert!(
            page.html
                .contains("&lt;script&gt;owner &amp; wallet&lt;/script&gt;")
        );
        assert!(
            page.html
                .contains("Close &quot;wallet&quot;</button></form>")
        );
        assert!(!page.html.contains("<script>"));
        assert!(!page.html.contains("https://"));
    }
}
