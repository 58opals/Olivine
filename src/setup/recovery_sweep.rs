//! An owner-controlled recovery operation over the local wallet and chain store.

#[cfg(not(target_os = "macos"))]
use std::io::IsTerminal;
use std::{ffi::OsStr, fs, io, net::SocketAddr, path::PathBuf};

use crate::{
    chain_store::ChainStore,
    contextual::Profile,
    json::{self, Limits, Value},
    local_client,
    local_protocol::UnlockMaterial,
    runtime_clock::ClockMonitor,
    synchronization,
    wallet::{
        Error, Wallet,
        recovery_sweep::{Approval, Report, Status},
    },
    wallet_scan::ChainPoint,
    wallet_state::{hex, unhex},
};

#[cfg(not(target_os = "macos"))]
use super::first_run;
use super::{
    Flags, Layout, Result, USAGE, checkpoint_context, create_layout,
    first_run::{TerminalInput, object, string},
    output, parse_peer, setup_path,
};

#[cfg(target_os = "macos")]
const PROTECTED_ONLY: &str = "On macOS, use --passphrase-stdin and provide the recovery sweep passphrases through a protected FIFO.";

pub(super) struct Options {
    peer: SocketAddr,
    action: Action,
    protected: bool,
    json: bool,
}

enum Action {
    Prepare(PathBuf),
    Approve([u8; 32]),
    Read([u8; 16]),
}

impl Options {
    pub(super) fn take(options: &mut Flags) -> Result<Self> {
        let peer = parse_peer(&options.required("--peer")?)?;
        let action = match (
            options.take("--destination"),
            options.take("--approve"),
            options.take("--operation-id"),
        ) {
            (Some(path), None, None) => Action::Prepare(setup_path(&path)?),
            (None, Some(digest), None) => Action::Approve(parse_id(&digest)?),
            (None, None, Some(operation)) => Action::Read(parse_id(&operation)?),
            _ => return Err(USAGE),
        };
        let protected = options.take("--passphrase-stdin").is_some();
        let json = match options.take("--format").as_deref() {
            None => false,
            Some(value) if value == "text" => false,
            Some(value) if value == "json" => true,
            _ => return Err(USAGE),
        };
        Ok(Self {
            peer,
            action,
            protected,
            json,
        })
    }

    pub(super) fn uses_terminal(&self) -> bool {
        cfg!(not(target_os = "macos")) && !self.protected
    }
}

fn parse_id<const N: usize>(value: &OsStr) -> Result<[u8; N]> {
    value
        .to_str()
        .and_then(|text| unhex(text).ok())
        .filter(|value| *value != [0; N])
        .ok_or("Enter the exact lowercase hexadecimal identifier from the sweep preview.")
}

pub(super) fn unlock(layout: &Layout, phrase: &[u8]) -> Result<Wallet> {
    layout.check_existing()?;
    let mut wallet = Wallet::open(&layout.wallet(), layout.profile).map_err(
        |_| "Could not open the wallet locally. Stop its running authority and keep its files.",
    )?;
    wallet
        .unlock(phrase)
        .map_err(|_| "Could not unlock the selected wallet.")?;
    Ok(wallet)
}

fn open_destination(path: PathBuf, phrase: Option<UnlockMaterial>) -> Result<Wallet> {
    let exists = match fs::symlink_metadata(&path) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(_) => return Err("Cannot inspect the selected destination wallet directory."),
    };
    let phrase = match phrase {
        Some(phrase) => phrase,
        #[cfg(target_os = "macos")]
        None => return Err(PROTECTED_ONLY),
        #[cfg(not(target_os = "macos"))]
        None if exists => {
            first_run::read_hidden_line("Enter the separate destination wallet passphrase: ")?
        }
        #[cfg(not(target_os = "macos"))]
        None => {
            let phrase = first_run::read_hidden_line(
                "Choose a passphrase for the new destination wallet: ",
            )?;
            let confirmation =
                first_run::read_hidden_line("Confirm the new destination passphrase: ")?;
            if phrase.as_bytes() != confirmation.as_bytes() {
                return Err("Passphrases did not match.");
            }
            phrase
        }
    };
    let destination = if exists {
        Layout::open(path)?
    } else {
        create_layout(path, Profile::Mainnet, false, phrase.as_bytes())?
    };
    unlock(&destination, phrase.as_bytes())
}

pub(super) fn run(layout: &Layout, options: Options, terminal: TerminalInput<'_>) -> Result<()> {
    if layout.profile != Profile::Mainnet {
        return Err(
            "Recovery sweeps currently require a restored Mainnet wallet and a native BCH peer.",
        );
    }
    if !options.protected {
        #[cfg(target_os = "macos")]
        {
            let _ = terminal;
            return Err(PROTECTED_ONLY);
        }
        #[cfg(not(target_os = "macos"))]
        {
            if !io::stdin().is_terminal() {
                return Err("Use an owner-controlled Terminal or the protected owner input pipe.");
            }
            if let TerminalInput::Unguarded(args) = terminal {
                return first_run::guard_terminal(args);
            }
        }
    }
    let preparing = matches!(options.action, Action::Prepare(_));
    let (source_phrase, destination_phrase) = if options.protected && preparing {
        let (source, destination) = local_client::read_recovery_stdin().map_err(|_| {
            "Provide the restored wallet passphrase and the destination wallet passphrase through the protected owner input pipe."
        })?;
        (source, Some(destination))
    } else {
        let source = if options.protected {
            local_client::read_unlock_stdin().map_err(
                |_| "Provide the restored wallet passphrase through a protected FIFO on stdin.",
            )?
        } else {
            #[cfg(target_os = "macos")]
            return Err(PROTECTED_ONLY);
            #[cfg(not(target_os = "macos"))]
            first_run::read_hidden_line("Enter the restored wallet passphrase: ")?
        };
        (source, None)
    };
    layout.check_existing()?;
    let context = checkpoint_context(layout.profile)?;
    let mut chain = ChainStore::open(&layout.headers(), layout.profile, &context)
        .map_err(|_| "Cannot acquire the contextual store. Stop the authority before recovery.")?;
    let mut wallet = unlock(layout, source_phrase.as_bytes())?;
    wallet.check_recovery_sweep_source().map_err(|_| {
        "Select a restricted backup restore without client grants. Use a separately seeded owner wallet as the destination."
    })?;
    let (mut destination, action) = match options.action {
        Action::Prepare(path) => (Some(open_destination(path, destination_phrase)?), None),
        action => (None, Some(action)),
    };
    let floor = wallet
        .effect_floor()
        .map_err(|_| "The recovered wallet could not be verified.")?;
    let mut clock =
        ClockMonitor::new(floor).map_err(|_| "Check the system clock before recovery.")?;
    let live = synchronization::synchronize_recovery(
        options.peer,
        &mut chain,
        &mut wallet,
        &layout.wallet(),
        &mut clock,
        || false,
    );
    let tip = match live {
        Ok(Some(tip)) => tip,
        Ok(None) | Err(synchronization::Error::Timeout) => {
            return pending_scan(
                &wallet,
                options.json,
                "scanIncomplete",
                "The verified recovery scan is still catching up. Repeat this command to continue from the saved progress.",
            );
        }
        Err(error) if !error.authority_failure() => {
            return pending_scan(
                &wallet,
                options.json,
                "chainUnavailable",
                "The peer did not establish current verified recovery coverage. Check the selected BCH peer before retrying.",
            );
        }
        Err(_) => {
            return Err("The recovery store could not be verified. Preserve its files and reopen.");
        }
    };
    let result = match action {
        None => wallet.prepare_recovery_sweep(
            destination
                .as_mut()
                .expect("a preparation opens the destination"),
            &chain,
            &tip,
            &mut clock,
            false,
        ),
        Some(Action::Approve(digest)) => wallet.approve_recovery_sweep(
            &chain,
            &tip,
            &mut clock,
            options.peer,
            digest,
            Approval::Cli,
        ),
        Some(Action::Read(operation)) => {
            wallet.read_recovery_sweep(&chain, &tip, &mut clock, operation)
        }
        Some(Action::Prepare(_)) => {
            unreachable!("preparation opens the destination before scanning")
        }
    };
    match result {
        Ok(report) => display(report, options.json),
        Err(Error::StaleState) => pending_scan(
            &wallet,
            options.json,
            "scanIncomplete",
            "A fresh complete scan of the watched addresses is required. Repeat this command to refresh it.",
        ),
        Err(Error::Busy) => pending(
            options.json,
            "previousSweepUnresolved",
            "A previous signed sweep is unresolved. Check its operation before preparing another sweep.",
        ),
        Err(Error::PaymentBlocked(code)) => {
            if code == crate::authority::PublicErrorCode::FragmentedFunds {
                pending(
                    options.json,
                    "fragmentedFunds",
                    "The watched balance needs more than 100 inputs. A sweep was withheld.",
                )
            } else {
                pending(
                    options.json,
                    code.as_str(),
                    "Could not prepare or submit a recovery sweep for these inputs.",
                )
            }
        }
        Err(Error::RequestConflict) => Err(
            "A different destination already has a pending quote. Keep and review that original quote.",
        ),
        Err(Error::InvalidArguments) => Err(
            "Use the exact retained quote or operation, or select a fresh separately seeded owner wallet on Mainnet.",
        ),
        Err(Error::AuthorityUnavailable) => pending(
            options.json,
            "chainUnavailable",
            "The selected BCH peer did not open for submission. Check the existing operation before retrying.",
        ),
        Err(_) => Err(
            "Could not finish the recovery command. Preserve both wallets and inspect the retained operation before retrying.",
        ),
    }
}

fn pending_scan(wallet: &Wallet, json: bool, status: &str, detail: &str) -> Result<()> {
    let (view, receive_end, change_end) = wallet
        .recovery_sweep_progress()
        .map_err(|_| "The recovery state could not be verified. Preserve its files and reopen.")?;
    if json {
        write_json(scan_value(status, detail, view, receive_end, change_end))
    } else {
        let scanned = view
            .scan_tip
            .map_or("none".to_owned(), |tip| tip.height.to_string());
        output(format!("{detail}\nSaved selected height {}. Saved scanned height {}. Watched indices below {} for receive and {} for change.\n",
            view.selected_tip.height, scanned, receive_end, change_end).as_bytes())
    }
}

pub(super) fn scan_value(
    status: &str,
    detail: &str,
    view: crate::wallet::ScanView,
    receive_end: u32,
    change_end: u32,
) -> Value {
    object([
        ("status", string(status)),
        ("detail", string(detail)),
        ("selected_tip", point(view.selected_tip)),
        ("scanned_tip", view.scan_tip.map_or(Value::Null, point)),
        ("scan_complete", Value::Bool(view.scan_complete)),
        (
            "receive_end_exclusive",
            Value::Number(receive_end.to_string()),
        ),
        (
            "change_end_exclusive",
            Value::Number(change_end.to_string()),
        ),
    ])
}

fn pending(json: bool, status: &str, detail: &str) -> Result<()> {
    if json {
        write_json(object([
            ("status", string(status)),
            ("detail", string(detail)),
        ]))
    } else {
        output(format!("{detail}\n").as_bytes())
    }
}

fn point(point: ChainPoint) -> Value {
    let mut hash = point.hash;
    hash.reverse();
    object([
        ("height", Value::Number(point.height.to_string())),
        ("hash", string(hex(&hash))),
    ])
}

fn write_json(value: Value) -> Result<()> {
    let mut bytes =
        json::encode(&value, Limits::WIRE).map_err(|_| "Could not encode the sweep result.")?;
    bytes.push(b'\n');
    output(&bytes)
}

pub(super) fn report_value(report: &Report) -> Result<Value> {
    let preview = &report.preview;
    let operation = hex(&preview.operation_id);
    let digest = hex(&preview
        .digest()
        .map_err(|_| "Could not authenticate the quote.")?);
    let total = preview.amount_sat + preview.fee_sat;
    let txid = report.txid.map(|mut txid| {
        txid.reverse();
        hex(&txid)
    });
    let support = match report.status {
        Status::Confirmed(point) | Status::Conflicted(point) => Some(point),
        _ => None,
    };
    Ok(object([
        ("status", string(report.status.name())),
        ("operation_id", string(operation)),
        ("preview_digest", string(digest)),
        ("destination", string(&preview.recipient)),
        ("amount_sat", string(preview.amount_sat.to_string())),
        ("fee_sat", string(preview.fee_sat.to_string())),
        ("total_debit_sat", string(total.to_string())),
        ("txid", txid.map_or(Value::Null, string)),
        ("attempts", Value::Number(report.attempts.to_string())),
        ("tip", point(report.tip)),
        ("supporting_block", support.map_or(Value::Null, point)),
        (
            "coverage",
            object([
                (
                    "first_height",
                    Value::Number(report.first_height.to_string()),
                ),
                (
                    "receive_end_exclusive",
                    Value::Number(report.receive_end.to_string()),
                ),
                (
                    "change_end_exclusive",
                    Value::Number(report.change_end.to_string()),
                ),
                ("immature_sat", string(report.immature_sat.to_string())),
                ("token_output_sat", string(report.token_sat.to_string())),
            ]),
        ),
    ]))
}

fn display(report: Report, json: bool) -> Result<()> {
    if json {
        return write_json(report_value(&report)?);
    }
    let preview = &report.preview;
    let operation = hex(&preview.operation_id);
    let digest = hex(&preview
        .digest()
        .map_err(|_| "Could not authenticate the quote.")?);
    let total = preview.amount_sat + preview.fee_sat;
    let detail = match report.status {
        Status::Prepared => {
            "Back up the new wallet's 24 words before approving. Review the amounts and destination, then use --approve with the exact quote digest. The quote expires after five minutes."
        }
        Status::Expired => "This quote expired before submission. Prepare and review a new quote.",
        Status::ChainChanged => {
            "The selected chain no longer proves the original inputs. Check this operation after verification advances."
        }
        Status::SubmissionUncertain => {
            "The signed transaction is retained. Use --operation-id to check for confirmation. Repeating the same approval can only submit those same bytes."
        }
        Status::Confirmed(_) => {
            "The transfer is confirmed on the selected chain. Direct all future receipts to the new wallet. The old keys can still spend later deposits to old addresses."
        }
        Status::Conflicted(_) => {
            "Another transaction spent a quoted input on the selected chain. Review a new quote for any remaining eligible funds."
        }
    };
    output(format!(
        "Recovery sweep {} at verified height {}.\nOperation {}\nQuote digest {}\nDestination {}\nAmount {} sat\nMiner fee {} sat\nTotal debit {} sat\nCoverage starts at block {} and covers receive indices below {} and change indices below {}. Excluded from the sweep: {} immature sat and {} sat in token outputs.\n{}\n",
        report.status.name(), report.tip.height, operation, digest, preview.recipient,
        preview.amount_sat, preview.fee_sat, total, report.first_height, report.receive_end,
        report.change_end, report.immature_sat, report.token_sat, detail,
    ).as_bytes())
}
