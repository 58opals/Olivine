//! A local owner's decision to stop publishing receive addresses.

use super::{DIRECTORY, Selected, local_name, publish_exact};
use crate::{contextual::Profile, hash::Sha256, setup::Result, wallet_disk::read_private_bounded};
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};

const FILE: &str = "retired-account";
const STORE: &str = "Could not verify or save this account’s retirement.";

fn binding(profile: Profile, ids: [[u8; 16]; 3], operation: [u8; 16], grant: [u8; 16]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"olivine/local-monitor/retirement/v1\0");
    digest.update(profile.name().as_bytes());
    for id in ids.into_iter().chain([operation, grant]) {
        digest.update(&id);
    }
    digest.finalize()
}

fn read(path: &Path, expected: &[u8; 32]) -> Result<bool> {
    match read_private_bounded(path, FILE, expected.len()) {
        Ok(record) if record == expected => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        _ => Err(STORE),
    }
}

pub(in crate::setup) fn local_receive_gate(
    catalog: PathBuf,
    profile: Profile,
    ids: [[u8; 16]; 3],
    operation: [u8; 16],
    grant: [u8; 16],
) -> impl Fn() -> bool {
    let path = catalog.join(DIRECTORY).join(local_name(ids[0]));
    let expected = binding(profile, ids, operation, grant);
    move || read(&path, &expected) == Ok(false)
}

fn selected_binding(selected: &Selected) -> Result<[u8; 32]> {
    let offer = &selected.offer;
    if !offer.is_local() {
        return Err(STORE);
    }
    Ok(binding(
        offer.profile,
        [offer.wallet_id, offer.generation, offer.account_id],
        offer.operation_id,
        offer.principal().map_err(|_| STORE)?,
    ))
}

pub(super) fn status(selected: &Selected) -> Option<&'static str> {
    match selected_binding(selected).and_then(|expected| read(selected.directory.path(), &expected))
    {
        Ok(false) => None,
        Ok(true) => Some("retired"),
        Err(_) => Some("unavailable"),
    }
}

pub(super) fn retire(selected: &Selected) -> Result<()> {
    let expected = selected_binding(selected)?;
    let directory = &selected.directory;
    directory.verify().map_err(|_| STORE)?;
    publish_exact(directory, FILE, &expected, expected.len()).map_err(|_| STORE)?;
    directory.sync().map_err(|_| STORE)
}

#[cfg(test)]
mod tests {
    use super::super::{
        PrivateDirectory, RECEIPTS, activity::Observation, cache, catalog, delivery, field,
        install_local_monitor, string,
    };
    use super::*;
    use crate::{
        authority::Policy,
        backup_handoff::monitor::{delegated_receipt, local_offer},
        bip32::Seed,
        cashaddr::{self, hash160},
        json::Value,
        test_fixture::ScratchDirectory,
        wallet::{
            Secret,
            monitor::{Account, GrantStatus, Payment, Permissions},
        },
        wallet_scan::{ChainPoint, TransactionRecord},
        wallet_state::hex,
    };

    #[test]
    fn retired_monitor_keeps_payment_evidence_and_late_deposits_after_reopen() {
        let scratch = ScratchDirectory::new("retired-monitor");
        let root = PrivateDirectory::open(scratch.0.clone()).unwrap();
        let profile = Profile::Chipnet;
        let mut seed = Seed::Words([19; 32]);
        let (path, key) = seed.public_account(true).unwrap();
        seed.clear();
        let first = ChainPoint {
            height: profile.checkpoint_height(),
            hash: profile.checkpoint_hash(),
        };
        let account = Account {
            wallet_id: [1; 16],
            account_id: [2; 16],
            generation: [3; 16],
            operation_id: [4; 16],
            child_index: 0,
            address_hash: hash160(&key.child(0).unwrap().child(0).unwrap().public_key()),
            path,
            key,
            history_start: Some(first.height),
            birth: None,
            principal: Some([5; 16]),
            permissions: Some(Permissions {
                reported_at: 1,
                policy: Policy::Autonomous,
                status: GrantStatus::Active,
                capabilities: 5,
                review: None,
            }),
        };
        let signing = || Secret::from_bytes([6; 32]);
        let offer = local_offer(signing(), profile, "mcp", &account, 1).unwrap();
        let receipt = delegated_receipt(
            signing(),
            &offer,
            [8; 16],
            &Payment {
                txid: [9; 32],
                recipient: cashaddr::encode(cashaddr::Network::Chipnet, &[7; 20]),
                amount_sat: 1_000,
                fee_sat: 100,
            },
        )
        .unwrap();
        install_local_monitor(&root, offer).unwrap();
        let catalog = catalog(&root, false).unwrap().unwrap();
        let name = local_name(account.wallet_id);
        let selected = Selected::load(&catalog, &name).unwrap();
        let pending = |selected: &Selected, evidence| {
            let snapshot = selected.snapshot(&root, None, None).unwrap();
            let projection = field(&snapshot, "paymentEvidence").unwrap();
            assert_eq!(
                field(projection, "retainedAdmission"),
                Some(&Value::Bool(evidence))
            );
            assert_eq!(
                field(projection, "chainCoverage"),
                Some(&string("unavailable"))
            );
            assert!(field(&snapshot, "confirmed").is_none());
            assert_eq!(
                field(&snapshot, "transactions"),
                Some(&Value::Array(Vec::new()))
            );
        };
        pending(&selected, false);
        let inbox = PrivateDirectory::create(selected.directory.child(RECEIPTS)).unwrap();
        inbox.publish(&hex(&[12; 32]), receipt.bytes()).unwrap();
        pending(&selected, false);
        delivery::retain_receipt(&selected.directory, &receipt).unwrap();
        pending(&selected, true);
        let sent = TransactionRecord {
            txid: receipt.txid,
            chain_point: first,
            incoming_sat: 400,
            outgoing_sat: 1_500,
            fee_sat: Some(100),
        };
        let observed = Observation {
            first,
            selected_tip: first,
            confirmed: 400,
            checked_utc: 1,
            history: vec![sent].into(),
            ledger: None,
        };
        cache::save(selected.directory.path(), &selected.offer, &observed).unwrap();
        retire(&selected).unwrap();
        retire(&selected).unwrap();
        drop(selected);
        let reopened = Selected::load(&catalog, &name).unwrap();
        assert_eq!(status(&reopened), Some("retired"));
        pending(&reopened, true);
        let previous = cache::load(&reopened.directory, &reopened.offer).unwrap();
        assert_eq!(previous.confirmed, 400);
        assert!(!delivery::has_unmatched_admission(
            &reopened,
            &previous.history
        ));
        assert_eq!(
            delivery::payment(&root, &reopened, &previous.history[0]),
            Some(1_000)
        );
        let next = ChainPoint {
            height: first.height + 1,
            hash: [10; 32],
        };
        let updated = Observation {
            selected_tip: next,
            confirmed: 900,
            checked_utc: 2,
            history: vec![
                previous.history[0].clone(),
                TransactionRecord {
                    txid: [11; 32],
                    chain_point: next,
                    incoming_sat: 500,
                    outgoing_sat: 0,
                    fee_sat: None,
                },
            ]
            .into(),
            ..previous
        };
        cache::save(reopened.directory.path(), &reopened.offer, &updated).unwrap();
        drop(reopened);
        let reopened = Selected::load(&catalog, &name).unwrap();
        let saved = cache::load(&reopened.directory, &reopened.offer).unwrap();
        assert_eq!(status(&reopened), Some("retired"));
        assert_eq!(saved.confirmed, 900);
        assert_eq!(saved.history[1].incoming_sat, 500);
        assert_eq!(
            delivery::payment(&root, &reopened, &saved.history[0]),
            Some(1_000)
        );
        assert_eq!(
            delivery::permissions(&root, &reopened).unwrap().status,
            GrantStatus::Active
        );
    }
}
