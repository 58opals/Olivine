//! Terminal view over the authenticated owner receipt feed.

use super::{Layout, Owner, Result, output};
use crate::{
    local_protocol::{Command, ReceiptMonitor},
    wallet::{ReadRequest, RefusalCode},
    wallet_state::{hex, unhex},
};
use std::{collections::BTreeMap, ffi::OsString, fmt::Write, thread, time::Duration};

pub(super) fn receive_operation_id(value: OsString) -> Result<[u8; 16]> {
    value
        .to_str()
        .and_then(|value| unhex(value).ok())
        .filter(|id| *id != [0; 16])
        .ok_or("Use the 32 lowercase hexadecimal digits of the receive operation ID.")
}

pub(super) fn show(layout: &Layout, follow: bool, filter: Option<[u8; 16]>) -> Result<()> {
    let owner = Owner::unlocked(layout, layout.status()?)?;
    let account = owner.recovery()?.account_id;
    let mut cursor = None;
    let mut monitor: Option<ReceiptMonitor> = None;
    let mut displayed = BTreeMap::new();

    loop {
        let reply = owner.call(Command::Read(ReadRequest::ListIncomingPayments {
            wallet_id: owner.wallet_id,
            account_id: account,
            receive_operation_id: filter,
            cursor,
        }))?;
        if let Some(error) = reply.error() {
            match error.code {
                RefusalCode::StaleCursor if cursor.is_some() => {
                    cursor = None;
                    output(b"Receipt feed changed. Refreshing the snapshot.\n")?;
                    continue;
                }
                _ => return Err(error.message()),
            }
        }
        let page = reply
            .into_receipts(layout.profile, owner.wallet_id, account, filter)
            .map_err(|_| "Cannot verify incoming payments from the wallet authority.")?;
        let mut text = String::new();
        let verify_again = follow
            && cursor.is_some()
            && monitor
                .as_ref()
                .is_some_and(|last| last.verified_tip != page.monitor.verified_tip);
        if monitor.as_ref() != Some(&page.monitor) {
            if monitor.is_none() {
                if let Some(id) = filter {
                    writeln!(text, "Receive request {}", hex(&id)).unwrap();
                } else {
                    writeln!(text, "Incoming payments").unwrap();
                }
            }
            status(&mut text, &page.monitor);
        }
        for row in page.payments {
            let output = (row.txid, row.output_index);
            let display = (row.revision, row.confirmations);
            if displayed.insert(output, display) == Some(display) {
                continue;
            }
            let evidence = match row.evidence.as_str() {
                "unconfirmed" => "seen, awaiting confirmation",
                "confirmed" if row.confirmations == 0 => "awaiting chain reconciliation",
                "confirmed" => "confirmed",
                "confirmationRemoved" => "confirmation removed",
                "conflicted" => "conflicted on the verified chain",
                "walletTransfer" => "wallet transfer",
                _ => unreachable!("validated receipt state"),
            };
            write!(
                text,
                "{} sat{}  {}:{}  {evidence}  confirmations {}",
                row.amount_sat,
                if row.token_bearing {
                    " (carries CashTokens)"
                } else {
                    ""
                },
                hex(&row.txid),
                row.output_index,
                row.confirmations
            )
            .unwrap();
            if let Some(block) = row.block {
                write!(text, "  block {} {}", block.height, hex(&block.hash)).unwrap();
            }
            if filter.is_none()
                && let Some(request) = row.request
            {
                write!(text, "  request {}", hex(&request)).unwrap();
            }
            text.push('\n');
        }
        if monitor.is_none() && displayed.is_empty() && page.next_cursor.is_none() {
            text.push_str("Waiting for payment.\n");
        }
        monitor = Some(page.monitor);
        if !text.is_empty() {
            output(text.as_bytes())?;
        }
        if verify_again {
            // The tip may advance without changing any receipt revision.
            cursor = None;
            continue;
        }
        if let Some(next) = page.next_cursor {
            cursor = Some(next);
            continue;
        }
        if !follow {
            return Ok(());
        }
        cursor = page.change_position;
        thread::sleep(Duration::from_millis(500));
    }
}

fn status(text: &mut String, monitor: &ReceiptMonitor) {
    if let Some(source) = &monitor.source {
        let label = if source == "directory" {
            "Block directory"
        } else {
            "HTTPS source"
        };
        write!(text, "{label} {}. Confirmed payments only.", monitor.peer).unwrap();
    } else {
        write!(text, "Peer {}.", monitor.peer).unwrap();
    }
    if monitor.rebuilding {
        text.push_str(" Rebuilding receipt coverage.");
    } else if monitor.catching_up {
        text.push_str(" Catching up.");
    }
    if monitor.source.is_none() && monitor.observation_gap {
        text.push_str(" Unconfirmed observation has gaps.");
    }
    write!(text, " Verified tip {}", monitor.verified_tip.height).unwrap();
    if let Some(scanned) = &monitor.scan_tip {
        write!(text, ", scanned to {}", scanned.height).unwrap();
    }
    text.push('.');
    if let Some(utc) = monitor.last_checked_utc {
        write!(text, " Last successful check {utc} (UTC Unix seconds).").unwrap();
    } else {
        text.push_str(" Waiting for the first successful check.");
    }
    text.push('\n');
}
