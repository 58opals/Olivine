//! Read-only status and owner-confirmed withdrawal of a local client's grant.

use super::{PrivateDirectory, Selected, delivery};
use crate::{
    backup_handoff::monitor::Offer,
    hash::sha256,
    setup::{
        Result, agent_enrollment::local::onboarding, everyday::ProtectedForm, everyday::vault,
    },
    wallet::monitor::{GrantStatus, Permissions},
    wallet_disk::{PrivateStateFile, read_private_bounded},
};
use std::io;

const FILE: &str = "stop-access";
const STORE: &str = "Could not retain the access status for this monitor.";
const PENDING: &str = "Wallet access has stopped. Registration cleanup is pending.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Requested = 1,
    Detached = 2,
}

fn decode(bytes: &[u8], original: &Offer) -> Result<Phase> {
    let (phase, binding) = bytes.split_first().ok_or(STORE)?;
    if binding != sha256(original.bytes()) {
        return Err(STORE);
    }
    match phase {
        1 => Ok(Phase::Requested),
        2 => Ok(Phase::Detached),
        _ => Err(STORE),
    }
}

fn set_phase(selected: &Selected, phase: Phase) -> Result<()> {
    let directory = &selected.directory;
    directory.verify().map_err(|_| STORE)?;
    let mut state = PrivateStateFile::open(&directory.child(FILE)).map_err(|_| STORE)?;
    if let Some(record) = state.read_bounded(33).map_err(|_| STORE)? {
        let previous = decode(&record, &selected.offer)?;
        if previous == phase || previous == Phase::Detached {
            return directory.sync().map_err(|_| STORE);
        }
    }
    let mut record = [0; 33];
    record[0] = phase as u8;
    record[1..].copy_from_slice(&sha256(selected.offer.bytes()));
    state.publish(&record).map_err(|_| STORE)
}

fn is_revoked(report: Option<Permissions>) -> bool {
    report.is_some_and(|report| report.status == GrantStatus::Revoked)
}

fn phase(selected: &Selected) -> Result<Option<Phase>> {
    match read_private_bounded(selected.directory.path(), FILE, 33) {
        Ok(record) => decode(&record, &selected.offer).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(STORE),
    }
}

pub(super) fn status(selected: &Selected, report: Option<Permissions>) -> &'static str {
    match (is_revoked(report), phase(selected)) {
        (true, Ok(Some(Phase::Detached))) => "stopped",
        (true, _) => "cleanupPending",
        (false, Ok(None)) if report.is_some() => "lastReported",
        (false, Ok(None)) => "unavailable",
        (false, _) => "stopUnconfirmed",
    }
}

pub(super) fn stop(
    root: &PrivateDirectory,
    selected: &Selected,
    form: &ProtectedForm,
) -> Result<()> {
    let phrase = vault(form)?;
    let report = onboarding::stop_access(root, &selected.offer, phrase.as_bytes(), || {
        set_phase(selected, Phase::Requested)
    })?;
    drop(phrase);
    delivery::retain_permissions(&selected.directory, &selected.offer, report.bytes())
        .map_err(|_| STORE)?;
    cleanup(root, selected)
}

pub(super) fn cleanup(root: &PrivateDirectory, selected: &Selected) -> Result<()> {
    if !is_revoked(delivery::permissions(root, selected)) {
        return Err("Confirm that wallet access has stopped before retrying cleanup.");
    }
    if phase(selected).map_err(|_| PENDING)? == Some(Phase::Detached) {
        return Ok(());
    }
    onboarding::detach_stopped(root, &selected.offer).map_err(|_| PENDING)?;
    set_phase(selected, Phase::Detached).map_err(|_| PENDING)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authority::Policy,
        backup_handoff::monitor::local_offer,
        bip32::Seed,
        cashaddr::hash160,
        contextual::Profile,
        test_fixture::ScratchDirectory,
        wallet::{Secret, monitor::Account},
    };

    #[test]
    fn a_reopened_monitor_retains_confirmed_stop_when_cleanup_is_pending() {
        let scratch = ScratchDirectory::new("monitor-stop-status");
        let root = PrivateDirectory::open(scratch.0.clone()).unwrap();
        let catalog = PrivateDirectory::create(root.child(".monitors")).unwrap();
        let mut seed = Seed::Words([19; 32]);
        let (path, key) = seed.public_account(true).unwrap();
        seed.clear();
        let permissions = Permissions {
            reported_at: super::super::now().unwrap(),
            policy: Policy::Autonomous,
            status: GrantStatus::Active,
            capabilities: 5,
            review: None,
        };
        let mut account = Account {
            wallet_id: [1; 16],
            account_id: [2; 16],
            generation: [3; 16],
            operation_id: [4; 16],
            child_index: 0,
            address_hash: hash160(&key.child(0).unwrap().child(0).unwrap().public_key()),
            path,
            key,
            history_start: None,
            birth: None,
            principal: Some([5; 16]),
            permissions: Some(permissions),
        };
        let sign = |account: &Account| {
            local_offer(
                Secret::from_bytes([6; 32]),
                Profile::Chipnet,
                "mcp",
                account,
                1,
            )
            .unwrap()
        };
        let original = sign(&account);
        let name = super::super::local_name(original.wallet_id);
        let directory = PrivateDirectory::create(catalog.child(&name)).unwrap();
        let selected = Selected::new(&name, directory, original, None).unwrap();
        selected.persist().unwrap();
        assert_eq!(status(&selected, None), "unavailable");
        assert_eq!(
            status(&selected, delivery::permissions(&root, &selected)),
            "lastReported"
        );
        set_phase(&selected, Phase::Requested).unwrap();
        assert_eq!(
            status(&selected, delivery::permissions(&root, &selected)),
            "stopUnconfirmed"
        );
        assert!(cleanup(&root, &selected).is_err());
        account.permissions = Some(Permissions {
            status: GrantStatus::Revoked,
            capabilities: 0,
            ..permissions
        });
        delivery::retain_permissions(&selected.directory, &selected.offer, sign(&account).bytes())
            .unwrap();
        drop(selected);
        let reopened = Selected::load(&catalog, &name).unwrap();
        assert_eq!(
            status(&reopened, delivery::permissions(&root, &reopened)),
            "cleanupPending"
        );
        assert_eq!(cleanup(&root, &reopened), Err(PENDING));
        assert_eq!(
            status(&reopened, delivery::permissions(&root, &reopened)),
            "cleanupPending"
        );
    }
}
