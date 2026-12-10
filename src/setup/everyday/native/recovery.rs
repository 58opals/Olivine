//! Owner-only recovery requests on a separate private app pipe.

use super::super::{FORM, ProtectedForm, Result, UNAVAILABLE, confirm_vault, named, network};
use super::ProtectedJson;
use crate::{
    chain_store::ChainStore,
    contextual::{Profile, checkpoint_context},
    json::{self, Limits, Value, object, string},
    local_protocol::{Command, ProcessState, UnlockMaterial},
    runtime_clock::ClockMonitor,
    setup::{
        Layout, OwnerContext, create_layout_with, first_run, layout::PrivateDirectory, parse_peer,
        recovery_sweep,
    },
    synchronization::{self, RecoveryTip},
    wallet::{
        Error, MnemonicBackup, Wallet,
        recovery_sweep::{Approval, Report, Status},
    },
    wallet_state::{MAX_RECOVERY_SWEEP_ATTEMPTS, unhex},
};
use std::{
    ffi::OsStr,
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
};

const VAULT: &str = "Could not verify this wallet and its owner vault for recovery.";
const BUSY: &str =
    "Could not confirm the local writer is idle. Lock the named wallet and try again.";
const CHANGED: &str = "This wallet changed. Close recovery and verify the named wallet again.";
const REVIEW: &str = "Read and review the exact saved sweep before continuing.";
const BACKUP: &str = "Verify the destination backup before reviewing a sweep.";
const STORE: &str = "Could not verify the recovery store. Preserve the wallet files and reopen.";

type Identity = ([u8; 16], [u8; 16], [u8; 16]);

struct Selected {
    layout: Layout,
    identity: Identity,
    phrase: UnlockMaterial,
    source: bool,
}

impl Selected {
    fn open(layout: Layout, phrase: UnlockMaterial, source: bool) -> Result<Self> {
        layout.check_existing()?;
        if layout.profile != Profile::Mainnet {
            return Err("Recovery sweeps support restricted BCH Mainnet restores.");
        }
        let identity =
            Wallet::authenticate_sweep_wallet(&layout.wallet(), phrase.as_bytes(), source)
                .map_err(|_| VAULT)?;
        Ok(Self {
            layout,
            identity,
            phrase,
            source,
        })
    }

    fn idle(&self) -> Result<()> {
        self.layout.root.verify().map_err(|_| CHANGED)?;
        if self.layout.endpoints_absent() {
            return self.layout.require_idle_writers();
        }
        // Authenticate the current disk identity before asking a locked writer to
        // stop. The locked request cannot stop an authority that unlocked in
        // the meantime. Keep busy or ambiguous writers intact.
        let current = Wallet::authenticate_sweep_wallet(
            &self.layout.wallet(),
            self.phrase.as_bytes(),
            self.source,
        )
        .map_err(|_| VAULT)?;
        if current != self.identity {
            return Err(CHANGED);
        }
        if self.layout.status().map_err(|_| BUSY)?.process_state != ProcessState::Locked {
            return Err(BUSY);
        }
        let status = self
            .layout
            .request(OwnerContext::Locked, Command::Shutdown)
            .map_err(|_| BUSY)?
            .into_owner_status()
            .map_err(|_| BUSY)?;
        if status.process_state != ProcessState::Stopping {
            return Err(BUSY);
        }
        network::wait_until_stopped(&self.layout).map_err(|_| BUSY)
    }

    fn unlock(&self) -> Result<Wallet> {
        self.layout.root.verify().map_err(|_| CHANGED)?;
        let wallet = recovery_sweep::unlock(&self.layout, self.phrase.as_bytes())?;
        if wallet.sweep_identity().map_err(|_| VAULT)? != self.identity {
            return Err(CHANGED);
        }
        Ok(wallet)
    }

    fn destination(&self) -> Result<Wallet> {
        self.idle()?;
        self.unlock()
    }

    fn source(&self) -> Result<Source> {
        self.idle()?;
        let context = checkpoint_context(Profile::Mainnet)?;
        let chain = ChainStore::open(&self.layout.headers(), Profile::Mainnet, &context)
            .map_err(|_| BUSY)?;
        let wallet = self.unlock()?;
        wallet.check_recovery_sweep_source().map_err(|_| VAULT)?;
        let floor = wallet.effect_floor().map_err(|_| STORE)?;
        let clock =
            ClockMonitor::new(floor).map_err(|_| "Check the system clock before recovery.")?;
        Ok(Source {
            wallet,
            chain,
            clock,
        })
    }
}

struct Source {
    wallet: Wallet,
    chain: ChainStore,
    clock: ClockMonitor,
}

impl Source {
    fn refresh(
        &mut self,
        peer: SocketAddr,
        selected: &Selected,
        closed: &AtomicBool,
    ) -> Result<std::result::Result<RecoveryTip, Value>> {
        let result = synchronization::synchronize_recovery(
            peer,
            &mut self.chain,
            &mut self.wallet,
            &selected.layout.wallet(),
            &mut self.clock,
            || closed.load(Ordering::Acquire),
        );
        let (status, detail) = match result {
            Ok(Some(tip)) => return Ok(Ok(tip)),
            Ok(None) | Err(synchronization::Error::Timeout) => (
                "scanIncomplete",
                "The verified recovery scan is still catching up. Check again to continue.",
            ),
            Err(error) if !error.authority_failure() => (
                "chainUnavailable",
                "The peer did not establish current verified coverage.",
            ),
            Err(_) => return Err(STORE),
        };
        self.progress(status, detail).map(Err)
    }

    fn progress(&self, status: &str, detail: &str) -> Result<Value> {
        let (view, receive, change) = self.wallet.recovery_sweep_progress().map_err(|_| STORE)?;
        Ok(recovery_sweep::scan_value(
            status, detail, view, receive, change,
        ))
    }
}

struct Destination {
    selected: Selected,
    verified: bool,
}

pub(super) struct Session<'a> {
    catalog: &'a PrivateDirectory,
    closed: &'a AtomicBool,
    source: Option<(Selected, SocketAddr)>,
    destination: Option<Destination>,
    reviewed: Vec<([u8; 32], Status)>,
}

impl<'a> Session<'a> {
    pub(super) fn new(catalog: &'a PrivateDirectory, closed: &'a AtomicBool) -> Self {
        Self {
            catalog,
            closed,
            source: None,
            destination: None,
            reviewed: Vec::new(),
        }
    }

    pub(super) fn apply(&mut self, bytes: &[u8]) -> (Value, bool) {
        let result = (|| {
            let mut parsed = ProtectedJson(json::parse(bytes, Limits::WIRE).map_err(|_| FORM)?);
            let form = ProtectedForm::take_json(&mut parsed.0).map_err(|_| FORM)?;
            self.request(&form)
        })();
        result.unwrap_or_else(|error| (object([("error", string(error))]), false))
    }

    fn request(&mut self, form: &ProtectedForm) -> Result<(Value, bool)> {
        self.catalog.verify().map_err(|_| UNAVAILABLE)?;
        let action = form.get("action").ok_or(FORM)?;
        let value = match action {
            "close" if form.has_only(&["action"]) => {
                self.source = None;
                self.destination = None;
                self.reviewed.clear();
                return Ok((object([("closed", Value::Bool(true))]), true));
            }
            "open" if form.has_only(&["action", "name", "vault", "vault-format", "peer"]) => {
                self.source = None;
                self.destination = None;
                self.reviewed.clear();
                let (name, phrase) = named(form)?;
                let layout = Layout::open(self.catalog.child(name))?;
                let selected = Selected::open(layout, material(phrase.as_bytes())?, true)?;
                let peer = match form.get("peer").filter(|value| !value.is_empty()) {
                    Some(value) => parse_peer(OsStr::new(value))?,
                    None => first_run::desktop_peer(&selected.layout)?,
                };
                if peer == first_run::OFFLINE {
                    return Err("Choose a trusted native BCH peer before scanning for recovery.");
                }
                self.source = Some((selected, peer));
                object([("source", string(name))])
            }
            "inspect" if form.has_only(&["action"]) => self.sweep(Request::Inspect)?,
            "createDestination"
                if form.has_only(&["action", "name", "vault", "vault-format", "vault-confirm"]) =>
            {
                self.open_destination(form, true)?
            }
            "openDestination" if form.has_only(&["action", "name", "vault", "vault-format"]) => {
                self.open_destination(form, false)?
            }
            "destinationBackup" if form.has_only(&["action"]) => self.backup()?,
            "verifyDestination" if form.has_only(&["action", "word4", "word11", "word19"]) => {
                self.verify_destination(form)?
            }
            "prepare" if form.has_only(&["action"]) => self.sweep(Request::Prepare)?,
            "approve" | "retry" if form.has_only(&["action", "digest"]) => {
                let digest = form
                    .get("digest")
                    .and_then(|text| unhex(text).ok())
                    .ok_or(REVIEW)?;
                let request = if action == "approve" {
                    Request::Approve(digest)
                } else {
                    Request::Retry(digest)
                };
                self.sweep(request)?
            }
            _ => return Err(FORM),
        };
        Ok((value, false))
    }

    fn source(&self) -> Result<&(Selected, SocketAddr)> {
        self.source
            .as_ref()
            .ok_or("Unlock the restored wallet for recovery first.")
    }

    fn open_destination(&mut self, form: &ProtectedForm, create: bool) -> Result<Value> {
        self.destination = None;
        self.reviewed.clear();
        let (selected, _) = self.source()?;
        let (name, vault) = named(form)?;
        let phrase = material(vault.as_bytes())?;
        let path = self.catalog.child(name);
        let source = selected.source()?;
        let layout = if create {
            confirm_vault(form, &vault)?;
            source
                .wallet
                .can_reserve_recovery_destination()
                .map_err(destination_error)?;
            create_layout_with(path, Profile::Mainnet, false, |layout| {
                let mut wallet =
                    Wallet::create(&layout.wallet(), Profile::Mainnet, phrase.as_bytes())
                        .map_err(|_| STORE)?;
                wallet.unlock(phrase.as_bytes()).map_err(|_| VAULT)?;
                source
                    .wallet
                    .reserve_recovery_destination(&mut wallet)
                    .map_err(destination_error)
            })?
        } else {
            Layout::open(path)?
        };
        let selected = Selected::open(layout, phrase, false)?;
        source
            .wallet
            .reserved_recovery_destination(&selected.destination()?)
            .map_err(destination_error)?;
        self.destination = Some(Destination {
            selected,
            verified: false,
        });
        Ok(object([("destinationWallet", string(name))]))
    }

    fn backup_words(&self) -> Result<MnemonicBackup> {
        let (selected, _) = self.source()?;
        let destination = self.destination.as_ref().ok_or(BACKUP)?;
        selected
            .source()?
            .wallet
            .recovery_destination_backup(&destination.selected.destination()?)
            .map_err(destination_error)
    }

    fn backup(&self) -> Result<Value> {
        let backup = self.backup_words()?;
        let words = std::str::from_utf8(backup.words.as_bytes()).map_err(|_| STORE)?;
        Ok(object([(
            "backup",
            object([
                ("words", string(words)),
                ("network", string(Profile::Mainnet.name())),
                ("path", string(backup.path.to_string())),
                ("seedPassphrase", Value::Bool(backup.uses_passphrase)),
            ]),
        )]))
    }

    fn verify_destination(&mut self, form: &ProtectedForm) -> Result<Value> {
        if let Some(destination) = &mut self.destination {
            destination.verified = false;
        }
        self.reviewed.clear();
        let backup = self.backup_words()?;
        let words = std::str::from_utf8(backup.words.as_bytes()).map_err(|_| STORE)?;
        for (index, field) in [(3, "word4"), (10, "word11"), (18, "word19")] {
            if words.split_ascii_whitespace().nth(index)
                != Some(form.get(field).ok_or(FORM)?.trim())
            {
                return Err("The offline backup words did not match the destination wallet.");
            }
        }
        self.destination.as_mut().ok_or(BACKUP)?.verified = true;
        Ok(object([("backupVerified", Value::Bool(true))]))
    }

    fn sweep(&mut self, request: Request) -> Result<Value> {
        let (selected, peer) = self.source()?;
        let peer = *peer;
        if let Some((digest, status)) = request.required_review()
            && !self.reviewed.contains(&(digest, status))
        {
            return Err(REVIEW);
        }
        let mut source = selected.source()?;
        let tip = match source.refresh(peer, selected, self.closed)? {
            Ok(tip) => tip,
            Err(progress) => return Ok(object([("progress", progress)])),
        };
        if request == Request::Inspect {
            let reports = source
                .wallet
                .list_recovery_sweeps(&source.chain, &tip, &mut source.clock)
                .map_err(|_| STORE)?;
            let values = reports
                .iter()
                .map(owner_report)
                .collect::<Result<Vec<_>>>()?;
            self.reviewed = reports
                .iter()
                .filter(|report| reviewable(report.status))
                .map(review)
                .collect::<Result<_>>()?;
            return Ok(object([("operations", Value::Array(values))]));
        }
        let result = match request {
            Request::Prepare => {
                let mut dest = self.verified_destination()?;
                source.wallet.prepare_recovery_sweep(
                    &mut dest,
                    &source.chain,
                    &tip,
                    &mut source.clock,
                    true,
                )
            }
            Request::Approve(digest) => {
                let dest = self.verified_destination()?;
                source.wallet.approve_recovery_sweep(
                    &source.chain,
                    &tip,
                    &mut source.clock,
                    peer,
                    digest,
                    Approval::Reviewed(&dest, self.closed),
                )
            }
            Request::Retry(digest) => source.wallet.approve_recovery_sweep(
                &source.chain,
                &tip,
                &mut source.clock,
                peer,
                digest,
                Approval::Retry(self.closed),
            ),
            Request::Inspect => unreachable!("inspection returns the retained list"),
        };
        let report = match result {
            Ok(report) => report,
            Err(Error::StaleState) => {
                return Ok(object([(
                    "progress",
                    source.progress(
                        "scanIncomplete",
                        "Check for current verified recovery coverage.",
                    )?,
                )]));
            }
            Err(Error::Busy) => {
                return Err("A previous signed sweep is unresolved. Check its retained operation.");
            }
            Err(Error::PaymentBlocked(code)) => {
                return Err(match code {
                    crate::authority::PublicErrorCode::FragmentedFunds => {
                        "The watched balance needs more than 100 inputs. A sweep was withheld."
                    }
                    crate::authority::PublicErrorCode::InsufficientFunds => {
                        "The verified balance has no eligible sweep after the fee."
                    }
                    _ => "The verified inputs could not be swept.",
                });
            }
            Err(Error::AuthorityUnavailable) => {
                return Err(
                    "The selected peer did not accept a relay connection. Check the retained operation before retrying.",
                );
            }
            Err(error) => return Err(destination_error(error)),
        };
        let entry = review(&report)?;
        self.reviewed.retain(|(digest, _)| *digest != entry.0);
        if request == Request::Prepare {
            self.reviewed
                .retain(|(_, status)| *status != Status::Prepared);
        }
        if reviewable(entry.1) {
            self.reviewed.push(entry);
        }
        Ok(object([("operation", owner_report(&report)?)]))
    }

    fn verified_destination(&self) -> Result<Wallet> {
        let dest = self
            .destination
            .as_ref()
            .filter(|dest| dest.verified)
            .ok_or(BACKUP)?;
        dest.selected.destination()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Request {
    Inspect,
    Prepare,
    Approve([u8; 32]),
    Retry([u8; 32]),
}

impl Request {
    fn required_review(self) -> Option<([u8; 32], Status)> {
        match self {
            Self::Approve(digest) => Some((digest, Status::Prepared)),
            Self::Retry(digest) => Some((digest, Status::SubmissionUncertain)),
            _ => None,
        }
    }
}

fn review(report: &Report) -> Result<([u8; 32], Status)> {
    Ok((report.preview.digest().map_err(|_| REVIEW)?, report.status))
}

fn reviewable(status: Status) -> bool {
    matches!(status, Status::Prepared | Status::SubmissionUncertain)
}

fn owner_report(report: &Report) -> Result<Value> {
    Ok(object([
        ("report", recovery_sweep::report_value(report)?),
        (
            "expiresAt",
            Value::Number(report.preview.expires_at_utc.to_string()),
        ),
        (
            "canRetry",
            Value::Bool(
                report.status == Status::SubmissionUncertain
                    && report.attempts < MAX_RECOVERY_SWEEP_ATTEMPTS,
            ),
        ),
    ]))
}

fn material(phrase: &[u8]) -> Result<UnlockMaterial> {
    UnlockMaterial::from_raw(phrase.to_vec()).map_err(|_| VAULT)
}

fn destination_error(error: Error) -> &'static str {
    match error {
        Error::InvalidArguments | Error::Restricted | Error::RequestConflict => {
            "Choose the independently seeded owner wallet reserved for this restore. Check that it has no installation grants."
        }
        _ => STORE,
    }
}
