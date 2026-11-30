//! Owner-readable status assembled from authenticated local projections.

use super::{AUTHORITY_OFFLINE, Layout, Owner, OwnerContext, Result, connection, mode, output};
use crate::{
    authority::Policy,
    contextual::Profile,
    local_protocol::{Command, PeerError, ProcessState, Reply, SetupAccount, SetupRecoveryBalance},
    wallet::ReadRequest,
    wallet_freshness::Blocker,
    wallet_state::hex,
};
use std::fmt::Write as _;

pub(super) fn show(layout: &Layout, client: &str) -> Result<()> {
    layout.check_existing()?;
    let status = match layout.status() {
        Ok(status) => status,
        Err(AUTHORITY_OFFLINE) => {
            return output(b"Wallet authority is offline. Coverage, payment readiness and client permissions are unavailable.\nAuthority version: unknown.\nNext: Run setup start or use setup serve in the foreground. Use the intended peer if configured, then unlock. If this source was retired, use the checkpoint recovery procedure.\n");
        }
        Err(super::lifecycle::AUTHORITY_BUSY) if layout.embedded.is_none() => {
            return output(b"Wallet stores are in use. Wait for setup status to report offline before restarting.\n");
        }
        Err(error) => return Err(error),
    };
    match status.process_state {
        ProcessState::Locked => {
            let version = layout.request(OwnerContext::Locked, Command::GetRuntimeVersion);
            let mut text = String::from("Wallet is locked. Coverage, payment readiness and client permissions are unavailable.\n");
            write_version(&mut text, version);
            text.push_str("Next: Run setup unlock from the owner Terminal.\n");
            output(text.as_bytes())
        }
        ProcessState::Unlocking => output(b"Wallet is unlocking and reconciling.\nAuthority version: unknown.\nNext: Wait for setup status to show unlocked.\n"),
        ProcessState::Locking | ProcessState::Stopping => output(b"Wallet authority is stopping or locking.\nAuthority version: unknown.\nNext: Run setup status again after the transition.\n"),
        ProcessState::Unlocked => unlocked(layout, client, &Owner::unlocked(layout, status)?),
    }
}

fn write_version(text: &mut String, reply: Result<Reply>) {
    let version = reply.as_ref().ok().and_then(|r| r.runtime_version().ok());
    let _ = writeln!(text, "Authority version: {}.", version.unwrap_or("unknown"));
    if version.is_some_and(|version| version != env!("CARGO_PKG_VERSION")) {
        text.push_str("Version differs from this executable. Verify which executable serves this wallet before restarting. See the installation guide.\n");
    }
}

fn unlocked(layout: &Layout, client: &str, owner: &Owner<'_>) -> Result<()> {
    let recovery = owner.recovery()?;
    let profile = match layout.profile {
        Profile::Mainnet => "mainnet",
        Profile::Chipnet => "chipnet",
    };
    let mut text = format!(
        "Wallet is unlocked.\nNetwork: {profile}\nWallet ID: {}\nAccount ID: {}\nRecovery generation: {}\n",
        hex(&owner.wallet_id),
        hex(&recovery.account_id),
        hex(&owner.recovery_generation),
    );
    write_version(&mut text, owner.call(Command::GetRuntimeVersion));
    let clock = owner
        .call(Command::GetClockStatus)
        .ok()
        .and_then(|reply| reply.into_clock_accepted().ok());
    text.push_str(match clock {
        Some(true) => "Time: the running authority accepted a clock sample.\n",
        Some(false) => "Time: the running authority did not accept a clock sample. Authenticated client access and new payments are blocked at this check. A recorded grant can show expired=false and still be unusable.\n",
        None => "Time: the running authority's clock status could not be verified.\n",
    });
    let account = owner.account(recovery.account_id);
    let account_action = match &account {
        Ok(account) => render_account(
            &mut text,
            account,
            recovery.restricted,
            clock == Some(false),
            owner.peer_error(recovery.account_id),
        ),
        Err(_) => {
            text.push_str("Synchronization: authenticated coverage unavailable.\nPayment readiness: unavailable.\n");
            Some("Check the contextual store and run setup status again.")
        }
    };
    let current_policy = mode::current(owner);
    if let Some(policy) = current_policy
        .as_ref()
        .ok()
        .map(|(policy, _)| *policy)
        .or_else(|| account.as_ref().ok().map(|account| account.policy))
    {
        let _ = writeln!(
            text,
            "Payment policy: {}.\nPayment mode: {} (whole wallet).",
            policy.as_str(),
            mode::label(policy),
        );
        if policy == Policy::Autonomous {
            text.push_str("Any active payment grant can spend the full eligible BCH balance, including later receipts, without per-payment approval.\n");
        }
    } else {
        text.push_str("Payment policy: unavailable.\nPayment mode: unavailable.\n");
    }
    match current_policy {
        Ok((_, revision)) => {
            let _ = writeln!(text, "Payment policy revision: {revision}.");
        }
        Err(_) => text.push_str("Payment policy revision: unavailable. Check the running authority version and use a matching version that supports setup set-payment-mode.\n"),
    }
    let recovery_action = if let Some(checkpoint) = recovery.checkpoint
        && !checkpoint.activated
    {
        let _ = writeln!(
            text,
            "Recovery: pending activation.\nRecovery point {}.",
            hex(&checkpoint.point)
        );
        Some(
            "Confirm that every other copy is fenced and none advanced past this point before using setup activate-recovery.",
        )
    } else if !recovery.authority_complete || !recovery.discovery_complete {
        let missing = if !recovery.authority_complete {
            "authority history is incomplete"
        } else {
            "address discovery is incomplete"
        };
        let _ = writeln!(text, "Recovery: restricted because {missing}.");
        if !recovery.authority_complete {
            text.push_str("Full wallet balance unavailable. The recovery scan covers a bounded address range.\n");
            if recovery.restricted {
                let coverage = owner
                    .call(Command::Read(ReadRequest::GetBalance {
                        wallet_id: owner.wallet_id,
                        account_id: recovery.account_id,
                    }))
                    .ok()
                    .and_then(|reply| {
                        reply
                            .into_setup_recovery_balance(
                                owner.wallet_id,
                                recovery.account_id,
                                layout.profile,
                            )
                            .ok()
                            .flatten()
                    });
                write_recovery_balance(&mut text, account.as_ref().ok(), coverage);
            }
        }
        Some("Preserve the original state and consult recovery limits in the installation guide.")
    } else if recovery.restricted {
        text.push_str("Recovery: restricted.\n");
        Some("Inspect the recovery state and follow the owner recovery procedure.")
    } else {
        text.push_str("Recovery: enabled.\n");
        if let Some(checkpoint) = recovery.checkpoint {
            let _ = writeln!(text, "Recovery point {}.", hex(&checkpoint.point));
        }
        None
    };
    let _ = writeln!(
        text,
        "Retained payment liabilities: {}.",
        recovery.liability_ids.len()
    );
    let liability_action = (!recovery.liability_ids.is_empty())
        .then_some("Run setup payments to inspect the held payment liabilities.");
    let (client_status, client_action) = if recovery.restricted {
        (
            "unavailable while the wallet is restricted".into(),
            "Inspect recovery status.",
        )
    } else {
        connection::status(layout, client, owner, recovery.account_id)
            .unwrap_or_else(|error| (format!("unavailable. {error}"), error))
    };
    let _ = writeln!(text, "Client {client}: {client_status}");
    let payment_action = liability_action.or(account_action);
    if let Some(action) = payment_action
        && clock != Some(false)
    {
        let _ = writeln!(text, "Payment action: {action}");
    }
    if !recovery.restricted && clock != Some(false) {
        text.push_str("Host access: verify with list_wallets from the client host.\n");
    }
    let next = if clock == Some(false) {
        concat!(
            "Check the system date and time and run setup status again. If the authority still cannot accept time, run setup stop and wait for setup status to report offline. ",
            "Restart in the previous mode with the same directory and intended peer. Use setup start for managed operation or setup serve for foreground operation. Confirm locked status and unlock with the existing passphrase. ",
            "Run setup status again to confirm time and follow its client or recovery guidance. ",
            "Keep a responding bridge. Replay the original method, request key and arguments only after list_wallets verifies access."
        )
    } else {
        recovery_action.unwrap_or(client_action)
    };
    let _ = writeln!(text, "Next: {next}");
    output(text.as_bytes())
}

fn write_recovery_balance(
    text: &mut String,
    account: Option<&SetupAccount>,
    coverage: Option<SetupRecoveryBalance>,
) {
    // The scan can advance between the account and balance reads. Wait for a
    // consistent status check before showing an amount beside the account view.
    match coverage {
        Some(SetupRecoveryBalance::Pending) if account.is_none_or(|view| !view.scan_complete) => {
            text.push_str("Watched balance is pending while the recovery scan catches up.\n");
        }
        Some(SetupRecoveryBalance::Verified {
            confirmed_sat,
            first_height,
            last_height,
            receive_end,
            change_end,
        }) if account
            .is_none_or(|view| view.scan_complete && view.selected_height == last_height) =>
        {
            let _ = writeln!(
                text,
                "Watched balance is {confirmed_sat} sat confirmed across blocks {first_height}–{last_height}, for receive indices below {receive_end} and change indices below {change_end}."
            );
        }
        _ => {}
    }
}

fn render_account(
    text: &mut String,
    account: &SetupAccount,
    restricted: bool,
    time_blocked: bool,
    peer_error: Option<PeerError>,
) -> Option<&'static str> {
    let coverage = if account.scan_complete {
        "complete through the selected tip"
    } else {
        "incomplete"
    };
    let scan = account
        .scan_height
        .map_or_else(|| "none".into(), |height| height.to_string());
    let observed = account.observed_at_utc.map_or_else(
        || "none".into(),
        |time| format!("{time} (Unix UTC seconds)"),
    );
    let _ = writeln!(
        text,
        "Synchronization: scan {coverage}. Selected tip: {}. Scan tip: {scan}.\nLast retained peer observation: {observed}.",
        account.selected_height,
    );
    let default_action =
        "Check the selected peer and synchronize as described in the installation guide.";
    let (notice, sync_action) = match peer_error {
        Some(PeerError::NetworkUnreachable) => {
            ("The network cannot reach the peer.", default_action)
        }
        Some(PeerError::NativeConnectionRefused) => (
            "The configured peer refused the connection.",
            default_action,
        ),
        Some(PeerError::HttpsHelperMissing) => (
            "The running authority reports that its HTTPS helper is missing.",
            "Make the local HTTPS helper available, then synchronize again.",
        ),
        Some(PeerError::HttpsCertificateVerificationFailed) => (
            "The HTTPS service's certificate could not be verified.",
            "Check the HTTPS service address and certificate, then synchronize again.",
        ),
        Some(PeerError::HttpsTrustUnavailable) => (
            "Olivine cannot use the system certificate policy for HTTPS on this computer.",
            "Check the HTTPS platform requirements in the installation guide.",
        ),
        Some(PeerError::HttpsConnectionTimedOut) => (
            "The connection to the HTTPS service timed out.",
            "Check the network and the HTTPS service, then synchronize again.",
        ),
        Some(PeerError::HttpsProxyTimedOut) => (
            "The connection through the HTTPS proxy timed out.",
            "Check the configured HTTPS proxy, then synchronize again.",
        ),
        Some(PeerError::HttpsSourceDisagreement) => (
            "The HTTPS sources reported different chain tips.",
            "Check the configured HTTPS sources before synchronizing again.",
        ),
        None => ("", default_action),
    };
    if !notice.is_empty() {
        let _ = writeln!(text, "{notice}");
    }
    if account.blocker == Some(Blocker::UnsupportedData) {
        text.push_str("Synchronization: this release cannot continue with the selected chain rules or data. Keep this wallet and its header store. Check the supported chain interval and use a compatible Olivine update before attempting to synchronize beyond it.\n");
    }
    if restricted {
        text.push_str("Payment readiness: blocked by recovery restriction.\n");
        return None;
    }
    if time_blocked {
        text.push_str("Payment readiness: blocked by the clock check.\n");
        return None;
    }
    let Some(blocker) = account.blocker else {
        debug_assert!(account.spend_ready);
        text.push_str("Payment readiness: ready at this check. Each payment still requires its current authority and policy checks.\n");
        return None;
    };
    let (reason, next) = match blocker {
        Blocker::Unavailable | Blocker::StaleState => {
            ("current chain evidence is unavailable", sync_action)
        }
        Blocker::ClockUncertain => (
            "the wallet lacks current time-checked chain evidence",
            "After the authority accepts time, synchronize again with the intended peer.",
        ),
        Blocker::UnsupportedData => {
            text.push_str("Payment readiness: blocked by unsupported chain rules or data.\n");
            return None;
        }
        Blocker::ScanIncomplete => (
            "required scan or address coverage is incomplete",
            sync_action,
        ),
        Blocker::RecoveryRequired | Blocker::AccountRestricted => (
            "wallet recovery is required",
            "Follow the owner recovery procedure.",
        ),
        Blocker::PendingReconciliation => (
            "another payment is in progress or still holds its inputs",
            "Run setup payments for approvals and held liabilities. For other in-progress payments, inspect the originating client's retained operation.",
        ),
        Blocker::InsufficientFunds => (
            "no eligible confirmed BCH is available",
            "Use a receive address and verify confirmation and coverage before preparing a payment.",
        ),
    };
    let _ = writeln!(text, "Payment readiness: blocked because {reason}.");
    Some(next)
}
