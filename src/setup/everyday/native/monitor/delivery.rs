//! Refresh a selected account from its authenticated private delivery inbox.

use super::{MAX_PROFILE, PrivateDirectory, RECEIPTS, Selected, now, publish_exact};
use crate::{
    backup_handoff::monitor::{Offer, Receipt},
    wallet::monitor::{GrantStatus, Permissions},
    wallet_disk::{PrivateStateFile, read_private_bounded},
    wallet_scan::TransactionRecord,
    wallet_state::hex,
};
use std::{
    io::{self, ErrorKind},
    path::Path,
};

const INBOX: &str = ".monitor-inbox";
const PERMISSIONS: &str = "permissions";
const CONFLICT_TAG: &[u8] = b"OLIVINE-PERMISSIONS-CONFLICT-v1\0";
const MAX_SAVED_PERMISSIONS: usize = 2 * MAX_PROFILE + CONFLICT_TAG.len() + 2;
const MAX_RECEIPT: usize = 1024;

#[derive(Clone, Copy)]
struct SignedReport<'a> {
    bytes: &'a [u8],
    permission: Permissions,
}

impl<'a> SignedReport<'a> {
    fn read(original: &Offer, bytes: &'a [u8]) -> Option<Self> {
        let delivery = Offer::verify(bytes, &original.source_pin).ok()?;
        if !original.same_account(&delivery) {
            return None;
        }
        Some(Self {
            bytes,
            permission: delivery.permissions?,
        })
    }

    fn contradicts(self, other: Self) -> bool {
        self.permission.reported_at == other.permission.reported_at
            && matches!((self.permission.review, other.permission.review),
                (Some(first), Some(second)) if first != second)
    }
}

#[derive(Clone, Copy)]
struct RetainedReports<'a> {
    primary: SignedReport<'a>,
    conflicting: Option<SignedReport<'a>>,
}

impl<'a> RetainedReports<'a> {
    fn read(original: &'a Offer, saved: Option<&'a [u8]>) -> Result<Option<Self>, ()> {
        let Some(bytes) = saved else {
            return Ok(original.permissions.map(|permission| Self {
                primary: SignedReport {
                    bytes: original.bytes(),
                    permission,
                },
                conflicting: None,
            }));
        };
        let (primary, conflicting) = if let Some(pair) = bytes.strip_prefix(CONFLICT_TAG) {
            let (len, records) = pair.split_at_checked(2).ok_or(())?;
            let len = usize::from(u16::from_be_bytes(len.try_into().map_err(|_| ())?));
            let (primary, conflicting) = records.split_at_checked(len).ok_or(())?;
            let primary = SignedReport::read(original, primary).ok_or(())?;
            let conflicting = SignedReport::read(original, conflicting).ok_or(())?;
            if !primary.contradicts(conflicting)
                || can_replace(primary.permission, conflicting.permission)
            {
                return Err(());
            }
            (primary, Some(conflicting))
        } else {
            (SignedReport::read(original, bytes).ok_or(())?, None)
        };
        Ok(Some(Self {
            primary,
            conflicting,
        }))
    }

    fn effective(self) -> Permissions {
        let mut permission = self.primary.permission;
        if self.conflicting.is_some() {
            permission.review = None;
        }
        permission
    }

    fn encode(self) -> Vec<u8> {
        let Some(conflicting) = self.conflicting else {
            return self.primary.bytes.to_vec();
        };
        let mut bytes = CONFLICT_TAG.to_vec();
        bytes.extend((self.primary.bytes.len() as u16).to_be_bytes());
        bytes.extend(self.primary.bytes);
        bytes.extend(conflicting.bytes);
        bytes
    }

    fn updated(current: Option<Self>, delivered: SignedReport<'a>) -> Option<Self> {
        let Some(current) = current else {
            return Some(Self {
                primary: delivered,
                conflicting: None,
            });
        };
        if can_replace(current.primary.permission, delivered.permission) {
            let conflicting = [Some(current.primary), current.conflicting]
                .into_iter()
                .flatten()
                .find(|report| delivered.contradicts(*report));
            return Some(Self {
                primary: delivered,
                conflicting,
            });
        }
        if current.conflicting.is_none() && current.primary.contradicts(delivered) {
            return Some(Self {
                conflicting: Some(delivered),
                ..current
            });
        }
        None
    }
}

fn can_replace(previous: Permissions, delivered: Permissions) -> bool {
    let was_revoked = previous.status == GrantStatus::Revoked;
    let is_revoked = delivered.status == GrantStatus::Revoked;
    // Both reports bind the same principal, whose grant is retired by revocation.
    (is_revoked || !was_revoked)
        && (delivered.reported_at > previous.reported_at
            || (delivered.reported_at == previous.reported_at && is_revoked && !was_revoked))
}

fn while_pending(
    previous: Option<RetainedReports<'_>>,
    delivered: SignedReport<'_>,
) -> Option<Permissions> {
    let mut permission = previous?.effective();
    if let Some(updated) = RetainedReports::updated(previous, delivered) {
        if updated.primary.permission.status == GrantStatus::Revoked
            && permission.status != GrantStatus::Revoked
        {
            return None;
        }
        if updated.conflicting.is_some() {
            permission.review = None;
        }
    }
    Some(permission)
}

fn ready_report<'a>(original: &Offer, bytes: &'a [u8]) -> Option<SignedReport<'a>> {
    SignedReport::read(original, bytes)
        .filter(|candidate| now().is_some_and(|now| candidate.permission.reported_at <= now))
}

fn apply_report(
    directory: &PrivateDirectory,
    state: &mut PrivateStateFile,
    latest: Option<RetainedReports<'_>>,
    delivered: SignedReport<'_>,
) -> io::Result<Option<Permissions>> {
    let Some(updated) = RetainedReports::updated(latest, delivered) else {
        return Ok(latest.map(RetainedReports::effective));
    };
    directory.verify()?;
    state.publish(&updated.encode())?;
    Ok(Some(updated.effective()))
}

pub(super) fn retain_permissions(
    directory: &PrivateDirectory,
    original: &Offer,
    bytes: &[u8],
) -> io::Result<()> {
    let invalid = || io::Error::from(ErrorKind::InvalidData);
    let delivered = ready_report(original, bytes).ok_or_else(invalid)?;
    directory.verify()?;
    let mut state = PrivateStateFile::open(&directory.child(PERMISSIONS))?;
    let saved = state.read_bounded(MAX_SAVED_PERMISSIONS)?;
    let latest = RetainedReports::read(original, saved.as_deref()).map_err(|_| invalid())?;
    apply_report(directory, &mut state, latest, delivered)?;
    // Also finish a previous publication if it became visible before its sync.
    directory.sync()
}

pub(super) fn permissions(root: &PrivateDirectory, selected: &Selected) -> Option<Permissions> {
    selected.directory.verify().ok()?;
    let read_current = || match read_private_bounded(
        selected.directory.path(),
        PERMISSIONS,
        MAX_SAVED_PERMISSIONS,
    ) {
        Ok(bytes) => Some(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Some(None),
        Err(_) => None,
    };
    let saved = read_current()?;
    let current = RetainedReports::read(&selected.offer, saved.as_deref()).ok()?;
    let Some(bytes) = read_inbox(root, &root.child(INBOX), PERMISSIONS, MAX_PROFILE) else {
        return current.map(RetainedReports::effective);
    };
    let Some(delivered) = ready_report(&selected.offer, &bytes)
        .filter(|delivered| RetainedReports::updated(current, *delivered).is_some())
    else {
        return current.map(RetainedReports::effective);
    };
    let Ok(mut state) = PrivateStateFile::open(&selected.directory.child(PERMISSIONS)) else {
        let refreshed = read_current();
        let latest = refreshed
            .as_ref()
            .and_then(|bytes| RetainedReports::read(&selected.offer, bytes.as_deref()).ok())
            .unwrap_or(current);
        return while_pending(latest, delivered);
    };
    let saved = state.read_bounded(MAX_SAVED_PERMISSIONS).ok()?;
    let latest = RetainedReports::read(&selected.offer, saved.as_deref()).ok()?;
    apply_report(&selected.directory, &mut state, latest, delivered)
        .unwrap_or_else(|_| while_pending(latest, delivered))
}

fn read_inbox(root: &PrivateDirectory, path: &Path, name: &str, limit: usize) -> Option<Vec<u8>> {
    root.verify().ok()?;
    let bytes = read_private_bounded(path, name, limit).ok()?;
    root.verify().ok()?;
    Some(bytes)
}

fn match_payment(offer: &Offer, row: &TransactionRecord, bytes: &[u8]) -> Option<Receipt> {
    let fee = row.fee_sat.filter(|_| row.outgoing_sat > 0)?;
    let receipt = offer.verify_receipt(bytes).ok()?;
    (receipt.txid == row.txid
        && receipt.fee_sat == fee
        && receipt.amount_sat.checked_add(fee) == row.outgoing_sat.checked_sub(row.incoming_sat))
    .then_some(receipt)
}

pub(super) fn retain_receipt(directory: &PrivateDirectory, receipt: &Receipt) -> io::Result<()> {
    directory.verify()?;
    let receipts = PrivateDirectory::open_or_create(directory.child(RECEIPTS))?;
    publish_exact(&receipts, &hex(&receipt.txid), receipt.bytes(), MAX_RECEIPT)
}

pub(super) fn payment(
    root: &PrivateDirectory,
    selected: &Selected,
    row: &TransactionRecord,
) -> Option<u64> {
    row.fee_sat.filter(|_| row.outgoing_sat > 0)?;
    let name = hex(&row.txid);
    let receipts = selected.directory.child(RECEIPTS);
    if let Some(receipt) = read_private_bounded(&receipts, &name, MAX_RECEIPT)
        .ok()
        .and_then(|bytes| match_payment(&selected.offer, row, &bytes))
    {
        return Some(receipt.amount_sat);
    }
    let mut display_txid = row.txid;
    display_txid.reverse();
    let delivered = read_inbox(
        root,
        &root.child(INBOX).join(RECEIPTS),
        &hex(&display_txid),
        MAX_RECEIPT,
    )?;
    let receipt = match_payment(&selected.offer, row, &delivered)?;
    retain_receipt(&selected.directory, &receipt).ok()?;
    Some(receipt.amount_sat)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authority::Policy,
        backup_handoff::{create_identity, monitor},
        bip32::Seed,
        contextual::Profile,
        test_fixture::ScratchDirectory,
        wallet::monitor::{Account, Payment, ReviewPreference},
        wallet_scan::ChainPoint,
        wallet_state::unhex,
    };
    use std::{fs, path::Path};

    fn account() -> Account {
        let seed = Seed::Raw(std::array::from_fn(|i| i as u8));
        let (path, key) = seed.public_account(true).unwrap();
        Account {
            wallet_id: [1; 16],
            account_id: [2; 16],
            generation: [3; 16],
            operation_id: [4; 16],
            child_index: 0,
            address_hash: unhex("a5ef72f023487561f3611a3e8d002689547e7c73").unwrap(),
            path,
            key,
            history_start: Some(Profile::Chipnet.checkpoint_height()),
            principal: Some([5; 16]),
            permissions: None,
        }
    }

    #[test]
    fn signed_same_second_revocation_wins_and_survives_restart_and_replay() {
        let scratch = ScratchDirectory::in_parent(Path::new("/tmp"), "olivine-grant-inbox");
        let root = PrivateDirectory::open(scratch.0.clone()).unwrap();
        let pairing = PrivateDirectory::create(scratch.path("pairing")).unwrap();
        let inbox = PrivateDirectory::create(root.child(INBOX)).unwrap();
        let catalog = PrivateDirectory::create(scratch.path("selected")).unwrap();
        let pin = create_identity(pairing.path()).unwrap();
        let signed = |name, client, status, reported_at, review| {
            let outbox = PrivateDirectory::create(scratch.path(name)).unwrap();
            let mut account = account();
            account.permissions = Some(Permissions {
                reported_at,
                policy: Policy::ApprovalRequired,
                status,
                capabilities: if status == GrantStatus::Active { 5 } else { 0 },
                review,
            });
            monitor::export(
                pairing.path(),
                outbox.path(),
                Profile::Chipnet,
                "Isolated installation",
                Some(client),
                (3, 1),
                &account,
            )
            .unwrap();
            outbox.child(monitor::OFFER_FILE)
        };
        let ask = Some(ReviewPreference::Ask);
        let default = Some(ReviewPreference::Default);
        let active = signed("active", "mcp", GrantStatus::Active, 100, ask);
        let offer = Offer::verify(&fs::read(active).unwrap(), &pin).unwrap();
        let directory = PrivateDirectory::create(catalog.child("wallet")).unwrap();
        let selected = Selected::new("wallet", directory, offer, None).unwrap();
        selected.persist().unwrap();
        let delivery = inbox.child(PERMISSIONS);
        for invalid in [
            signed("other-client", "other", GrantStatus::Revoked, 100, default),
            signed("older", "mcp", GrantStatus::Revoked, 99, default),
            signed(
                "future",
                "mcp",
                GrantStatus::Revoked,
                now().unwrap() + 60,
                default,
            ),
        ] {
            fs::copy(invalid, &delivery).unwrap();
            let report = permissions(&root, &selected).unwrap();
            assert_eq!((report.status, report.review), (GrantStatus::Active, ask));
        }

        fs::copy(
            signed(
                "same-second-conflict",
                "mcp",
                GrantStatus::Active,
                100,
                default,
            ),
            &delivery,
        )
        .unwrap();
        let conflict = permissions(&root, &selected).unwrap();
        assert_eq!(
            (conflict.status, conflict.reported_at, conflict.review),
            (GrantStatus::Active, 100, None)
        );
        let private_state = selected.directory.child(PERMISSIONS);
        let mut damaged = fs::read(&private_state).unwrap();
        assert!(damaged.starts_with(CONFLICT_TAG));
        *damaged.last_mut().unwrap() ^= 1;
        assert!(RetainedReports::read(&selected.offer, Some(&damaged)).is_err());

        fs::copy(
            signed("same-second", "mcp", GrantStatus::Revoked, 100, default),
            &delivery,
        )
        .unwrap();
        let writing = PrivateStateFile::open(&private_state).unwrap();
        assert!(permissions(&root, &selected).is_none());
        drop(writing);
        let revoked = permissions(&root, &selected).unwrap();
        assert_eq!(
            (revoked.status, revoked.reported_at, revoked.review),
            (GrantStatus::Revoked, 100, None)
        );
        drop(selected);
        fs::remove_file(&delivery).unwrap();
        let reopened = Selected::load(&catalog, "wallet").unwrap();
        for (name, status, time) in [
            ("equal-active", GrantStatus::Active, 100),
            ("newer-active", GrantStatus::Active, 101),
            ("newer-expired", GrantStatus::Expired, 101),
            ("newer-unavailable", GrantStatus::Unavailable, 101),
        ] {
            assert_eq!(
                permissions(&root, &reopened).unwrap().status,
                GrantStatus::Revoked
            );
            fs::copy(signed(name, "mcp", status, time, ask), &delivery).unwrap();
            let report = permissions(&root, &reopened).unwrap();
            assert_eq!(
                (report.status, report.reported_at, report.review),
                (GrantStatus::Revoked, 100, None)
            );
        }
        fs::copy(
            signed("newer-revoked", "mcp", GrantStatus::Revoked, 102, default),
            &delivery,
        )
        .unwrap();
        let report = permissions(&root, &reopened).unwrap();
        assert_eq!(
            (report.status, report.reported_at, report.review),
            (GrantStatus::Revoked, 102, default)
        );
        fs::copy(
            signed("legacy-revoked", "mcp", GrantStatus::Revoked, 103, None),
            &delivery,
        )
        .unwrap();
        let report = permissions(&root, &reopened).unwrap();
        assert_eq!(
            (report.status, report.reported_at, report.review),
            (GrantStatus::Revoked, 103, None)
        );
    }

    #[test]
    fn paired_inbox_attributes_only_the_matching_observed_payment_and_retains_it() {
        let scratch = ScratchDirectory::in_parent(Path::new("/tmp"), "olivine-receipt-inbox");
        let root = PrivateDirectory::open(scratch.0.clone()).unwrap();
        let pairing = PrivateDirectory::create(scratch.path("pairing")).unwrap();
        let outbox = PrivateDirectory::create(scratch.path("outbox")).unwrap();
        let inbox = PrivateDirectory::create(root.child(INBOX)).unwrap();
        let receipts = PrivateDirectory::create(inbox.child(RECEIPTS)).unwrap();
        let catalog = PrivateDirectory::create(scratch.path("selected")).unwrap();
        let profile = Profile::Chipnet;
        let pin = create_identity(pairing.path()).unwrap();
        monitor::export(
            pairing.path(),
            outbox.path(),
            profile,
            "Isolated installation",
            Some("mcp"),
            (3, 1),
            &account(),
        )
        .unwrap();
        let offer =
            Offer::verify(&fs::read(outbox.child(monitor::OFFER_FILE)).unwrap(), &pin).unwrap();
        let txid =
            unhex("3e6f3c73268f1d8c15cf4b0e5a7b5abc7307a6db33a9934595df65c65dde9b3d").unwrap();
        monitor::export_receipt(
            pairing.path(),
            outbox.path(),
            &offer,
            [6; 16],
            &Payment {
                txid,
                amount_sat: 1000,
                fee_sat: 360,
                recipient: "bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvqcw003ap".into(),
            },
        )
        .unwrap();
        let selected = Selected::new("runner", catalog, offer, None).unwrap();
        let mut row = TransactionRecord {
            txid: [7; 32],
            chain_point: ChainPoint {
                height: profile.checkpoint_height() + 1,
                hash: [8; 32],
            },
            incoming_sat: 10_000,
            outgoing_sat: 11_360,
            fee_sat: Some(360),
        };
        assert_eq!(payment(&root, &selected, &row), None);
        let receipt = fs::read(outbox.child(monitor::RECEIPT_FILE)).unwrap();
        receipts.publish(&hex(&row.txid), &receipt).unwrap();
        assert_eq!(payment(&root, &selected, &row), None);

        row.txid = txid;
        let mut display_txid = txid;
        display_txid.reverse();
        receipts.publish(&hex(&display_txid), &receipt).unwrap();
        row.fee_sat = Some(359);
        assert_eq!(payment(&root, &selected, &row), None);
        row.fee_sat = Some(360);
        assert_eq!(payment(&root, &selected, &row), Some(1000));
        assert_eq!(
            fs::read(selected.directory.child(RECEIPTS).join(hex(&txid))).unwrap(),
            receipt
        );
        fs::remove_dir_all(inbox.path()).unwrap();
        assert_eq!(payment(&root, &selected, &row), Some(1000));
    }
}
