//! Terminal view over the authenticated owner receipt feed.

use super::{AUTHORITY_UNAVAILABLE, Layout, Owner, Result, output};
use crate::{
    local_protocol::{Command, ReceiptMonitor, ReceiptPage, Reply},
    wallet::{ReadRequest, RefusalCode},
    wallet_state::{hex, unhex},
};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fmt::Write as _,
    io::{self, Write as _},
    sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError},
    thread,
    time::Duration,
};

const FOLLOW_INTERVAL: Duration = Duration::from_millis(500);
const FOLLOW_RETRIES: u8 = 3;

pub(super) fn receive_operation_id(value: OsString) -> Result<[u8; 16]> {
    value
        .to_str()
        .and_then(|value| unhex(value).ok())
        .filter(|id| *id != [0; 16])
        .ok_or("Use the 32 lowercase hexadecimal digits of the receive operation ID.")
}

pub(super) fn show(layout: &Layout, follow: bool, filter: Option<[u8; 16]>) -> Result<()> {
    observe(layout, follow, filter, None, |bytes| {
        output(bytes).map(|()| true)
    })
}

pub(super) fn follow_to_stderr(
    layout: &Layout,
    filter: Option<[u8; 16]>,
    stop: Receiver<()>,
) -> Result<()> {
    observe(layout, true, filter, Some(stop), |bytes| {
        let mut stderr = io::stderr().lock();
        match stderr.write_all(bytes).and_then(|()| stderr.flush()) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(false),
            Err(_) => Err("Could not write the terminal receipt output."),
        }
    })
}

fn observe(
    layout: &Layout,
    follow: bool,
    filter: Option<[u8; 16]>,
    stop: Option<Receiver<()>>,
    emit: impl Fn(&[u8]) -> Result<bool>,
) -> Result<()> {
    if !continuing(stop.as_ref()) {
        return Ok(());
    }
    let owner = Owner::unlocked(layout, layout.status()?)?;
    let account = owner.recovery()?.account_id;
    observe_feed(
        follow,
        filter,
        stop,
        emit,
        |cursor| {
            owner.call(Command::Read(ReadRequest::ListIncomingPayments {
                wallet_id: owner.wallet_id,
                account_id: account,
                receive_operation_id: filter,
                cursor,
            }))
        },
        |reply| {
            reply
                .into_receipts(layout.profile, owner.wallet_id, account, filter)
                .map_err(|_| "Cannot verify incoming payments from the wallet authority.")
        },
    )
}

fn observe_feed(
    follow: bool,
    filter: Option<[u8; 16]>,
    stop: Option<Receiver<()>>,
    emit: impl Fn(&[u8]) -> Result<bool>,
    mut read: impl FnMut(Option<[u8; 41]>) -> Result<Reply>,
    decode: impl Fn(Reply) -> Result<ReceiptPage>,
) -> Result<()> {
    let stop = stop.as_ref();
    let mut cursor = None;
    let mut monitor: Option<ReceiptMonitor> = None;
    let mut displayed = BTreeMap::new();
    let mut retries = 0;

    while continuing(stop) {
        let received = read(cursor);
        let interrupted = match &received {
            Err(error) => *error == AUTHORITY_UNAVAILABLE,
            Ok(reply) => reply
                .error()
                .is_some_and(|error| error.code == RefusalCode::Unavailable),
        };
        // Each retry authenticates the same owner and keeps the cursor.
        // Report the interruption once and bound consecutive failed reads.
        if follow && interrupted && retries < FOLLOW_RETRIES {
            if !continuing(stop)
                || (retries == 0 && !emit(b"Receipt check interrupted. Retrying.\n")?)
                || !wait_for_poll(stop)
            {
                return Ok(());
            }
            retries += 1;
            continue;
        }
        let reply = received?;
        if let Some(error) = reply.error() {
            match error.code {
                RefusalCode::StaleCursor if cursor.is_some() => {
                    cursor = None;
                    if !continuing(stop)
                        || !emit(b"Receipt feed changed. Refreshing the snapshot.\n")?
                    {
                        return Ok(());
                    }
                    continue;
                }
                _ => return Err(error.message()),
            }
        }
        let page = decode(reply)?;
        retries = 0;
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
        if !text.is_empty() && (!continuing(stop) || !emit(text.as_bytes())?) {
            return Ok(());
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
        if !wait_for_poll(stop) {
            return Ok(());
        }
    }
    Ok(())
}

fn continuing(stop: Option<&Receiver<()>>) -> bool {
    stop.is_none_or(|stop| matches!(stop.try_recv(), Err(TryRecvError::Empty)))
}

fn wait_for_poll(stop: Option<&Receiver<()>>) -> bool {
    match stop {
        Some(stop) => matches!(
            stop.recv_timeout(FOLLOW_INTERVAL),
            Err(RecvTimeoutError::Timeout)
        ),
        None => {
            thread::sleep(FOLLOW_INTERVAL);
            true
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{contextual::Profile, local_protocol::decode_reply};
    use std::cell::RefCell;

    const WALLET: [u8; 16] = [11; 16];
    const ACCOUNT: [u8; 16] = [12; 16];
    const CURSOR: [u8; 41] = [13; 41];
    const VERIFIED_SCAN: &str = "Verified tip 325629, scanned to 325629.";

    fn receipt_page(scanned: bool) -> Reply {
        let height = if scanned { 325629 } else { 325627 };
        let point = format!(r#"{{"height":"{height}","hash":"{}"}}"#, "11".repeat(32));
        let scan_tip = if scanned { point.as_str() } else { "null" };
        let checked = if scanned { r#""1731170000""# } else { "null" };
        let peer = if scanned { "online" } else { "connecting" };
        decode_reply(
            format!(
                r#"{{"version":1,"id":"setup","result":{{
                    "wallet_id":"{}","account_id":"{}","network":2,"receive_operation_id":null,
                    "payments":[],"feed_revision":"0","subscription_scope":null,
                    "change_position":"{}","next_cursor":null,
                    "monitor":{{"source":"https","peer":"{peer}","catching_up":{},
                        "rebuilding":false,"observation_gap":true,"last_checked_utc":{checked},
                        "verified_tip":{point},"scan_tip":{scan_tip}}}
                }}}}"#,
                hex(&WALLET),
                hex(&ACCOUNT),
                hex(&CURSOR),
                !scanned
            )
            .as_bytes(),
        )
        .unwrap()
    }

    fn decode_page(reply: Reply) -> Result<ReceiptPage> {
        reply
            .into_receipts(Profile::Chipnet, WALLET, ACCOUNT, None)
            .map_err(|_| "Invalid receipt fixture.")
    }

    #[test]
    fn follower_recovers_the_same_cursor_after_consecutive_unavailable_reads() {
        let unavailable = || {
            decode_reply(
                br#"{"version":1,"id":"setup","error":{
                    "code":"unavailable","message":"Unavailable.","operation_id":null}}"#,
            )
            .unwrap()
        };
        let mut replies = [
            Ok(receipt_page(false)),
            Err(AUTHORITY_UNAVAILABLE),
            Ok(unavailable()),
            Ok(receipt_page(false)),
            Ok(unavailable()),
            Err(AUTHORITY_UNAVAILABLE),
            Ok(receipt_page(true)),
        ]
        .into_iter();
        let mut cursors = Vec::new();
        let output = RefCell::new(String::new());
        observe_feed(
            true,
            None,
            None,
            |bytes| {
                let text = std::str::from_utf8(bytes).unwrap();
                output.borrow_mut().push_str(text);
                Ok(!text.contains(VERIFIED_SCAN))
            },
            |cursor| {
                cursors.push(cursor);
                replies
                    .next()
                    .expect("bounded retries of the same receipt read")
            },
            decode_page,
        )
        .unwrap();
        assert_eq!(
            cursors,
            [
                None,
                Some(CURSOR),
                Some(CURSOR),
                Some(CURSOR),
                Some(CURSOR),
                Some(CURSOR),
                Some(CURSOR)
            ]
        );
        let transcript = output.into_inner();
        assert_eq!(transcript.matches("Incoming payments\n").count(), 1);
        assert_eq!(
            transcript
                .matches("Catching up. Verified tip 325627.")
                .count(),
            1
        );
        assert_eq!(transcript.matches("Receipt check interrupted.").count(), 2);
        assert_eq!(transcript.matches(VERIFIED_SCAN).count(), 1);
    }

    #[test]
    fn follower_gives_up_after_bounded_retries_and_one_shot_still_refuses_immediately() {
        for (follow, error, expected_calls) in [
            (true, AUTHORITY_UNAVAILABLE, 4),
            (false, AUTHORITY_UNAVAILABLE, 1),
            (
                true,
                "The setup directory changed. Keep its files and inspect it.",
                1,
            ),
        ] {
            let mut calls = 0;
            let result = observe_feed(
                follow,
                None,
                None,
                |_| Ok(true),
                |_| {
                    calls += 1;
                    Err(error)
                },
                decode_page,
            );
            assert_eq!(result, Err(error));
            assert_eq!(calls, expected_calls);
        }
    }
}
