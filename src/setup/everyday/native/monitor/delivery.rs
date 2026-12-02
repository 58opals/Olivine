//! Refresh a selected account from its authenticated private delivery inbox.

use super::{MAX_PROFILE, PrivateDirectory, RECEIPTS, Selected, now, publish_exact};
use crate::{
    backup_handoff::monitor::{Offer, Receipt},
    wallet::monitor::{GrantStatus, Permissions},
    wallet_disk::{PrivateStateFile, read_private_bounded},
    wallet_scan::TransactionRecord,
    wallet_state::hex,
};
use std::{io::ErrorKind, path::Path};

const INBOX: &str = ".monitor-inbox";
const PERMISSIONS: &str = "permissions";
const MAX_RECEIPT: usize = 1024;

fn report(original: &Offer, bytes: &[u8]) -> Option<Permissions> {
    let delivery = Offer::verify(bytes, &original.source_pin).ok()?;
    if original.same_account(&delivery) {
        delivery.permissions
    } else {
        None
    }
}

fn can_replace(previous: Option<Permissions>, delivered: Permissions) -> bool {
    let Some(previous) = previous else {
        return true;
    };
    let was_revoked = previous.status == GrantStatus::Revoked;
    let is_revoked = delivered.status == GrantStatus::Revoked;
    // Both reports bind the same principal, whose grant is retired by revocation.
    (is_revoked || !was_revoked)
        && (delivered.reported_at > previous.reported_at
            || (delivered.reported_at == previous.reported_at && is_revoked && !was_revoked))
}

fn while_pending(previous: Option<Permissions>, delivered: Permissions) -> Option<Permissions> {
    previous.filter(|report| {
        delivered.status != GrantStatus::Revoked
            || report.status == GrantStatus::Revoked
            || !can_replace(Some(*report), delivered)
    })
}

pub(super) fn permissions(root: &PrivateDirectory, selected: &Selected) -> Option<Permissions> {
    selected.directory.verify().ok()?;
    let read_current =
        || match read_private_bounded(selected.directory.path(), PERMISSIONS, MAX_PROFILE) {
            Ok(bytes) => Some(Some(report(&selected.offer, &bytes)?)),
            Err(error) if error.kind() == ErrorKind::NotFound => Some(selected.offer.permissions),
            Err(_) => None,
        };
    let current = read_current()?;
    let Some(bytes) = read_inbox(root, &root.child(INBOX), PERMISSIONS, MAX_PROFILE) else {
        return current;
    };
    let Some(delivered) = report(&selected.offer, &bytes).filter(|delivered| {
        can_replace(current, *delivered) && now().is_some_and(|now| delivered.reported_at <= now)
    }) else {
        return current;
    };
    let Ok(mut state) = PrivateStateFile::open(&selected.directory.child(PERMISSIONS)) else {
        return while_pending(read_current().unwrap_or(current), delivered);
    };
    let latest = match state.read_bounded(MAX_PROFILE).ok()? {
        Some(bytes) => Some(report(&selected.offer, &bytes)?),
        None => selected.offer.permissions,
    };
    if !can_replace(latest, delivered) {
        return latest;
    }
    if selected.directory.verify().is_ok() && state.publish(&bytes).is_ok() {
        Some(delivered)
    } else {
        while_pending(latest, delivered)
    }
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
    selected.directory.verify().ok()?;
    let receipts = PrivateDirectory::open_or_create(receipts).ok()?;
    publish_exact(&receipts, &name, receipt.bytes(), MAX_RECEIPT).ok()?;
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
            signed("same-second", "mcp", GrantStatus::Revoked, 100, None),
            &delivery,
        )
        .unwrap();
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
