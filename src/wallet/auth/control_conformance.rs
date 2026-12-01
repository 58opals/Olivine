//! Real opaque owner sessions, fixed exposed custody vectors and the narrow
//! control gate. No process command or final unlock descriptor handoff occurs.
use super::*;
use crate::wallet::{
    local_endpoints::conformance::{fixture_wallet, scratch_dir},
    read_sync_conformance::{PASS, auth_entropy, owner_session},
};
use std::{fs, os::unix::fs::PermissionsExt};
const CONTROLS: [OwnerControl; 4] = [
    OwnerControl::Status,
    OwnerControl::Unlock,
    OwnerControl::Lock,
    OwnerControl::Shutdown,
];
fn allowed(wallet: &Wallet, session: &OwnerSession, locked: bool) {
    for control in CONTROLS {
        let r = validate_owner_control(wallet, session, control);
        if locked && control == OwnerControl::Lock {
            assert!(matches!(r, Err(Error::AuthorityUnavailable)));
        } else {
            r.unwrap();
        }
    }
    assert_eq!(validate_owner(wallet, session).is_ok(), !locked);
}
#[test]
fn locked_allowlist_and_failed_unlock_and_successful_lifecycle_retirement_both_profiles() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let scratch = scratch_dir();
        let root = scratch.path("w");
        let mut wallet = fixture_wallet(&root, profile);
        let mut entropy = auth_entropy();
        let old = owner_session(&mut wallet, &mut entropy);
        let before = fs::read(root.join("wallet.oliv")).unwrap();
        allowed(&wallet, &old, true);
        assert_eq!(fs::read(root.join("wallet.oliv")).unwrap(), before);
        assert!(wallet.unlock(b"wrong synthetic passphrase").is_err());
        allowed(&wallet, &old, true);
        wallet.unlock(PASS).unwrap();
        for control in CONTROLS {
            assert!(matches!(
                validate_owner_control(&wallet, &old, control),
                Err(Error::AuthorityUnavailable)
            ));
        }
        let unlocked = owner_session(&mut wallet, &mut entropy);
        allowed(&wallet, &unlocked, false);
        wallet.lock();
        for control in CONTROLS {
            assert!(matches!(
                validate_owner_control(&wallet, &unlocked, control),
                Err(Error::AuthorityUnavailable)
            ));
        }
        let locked = owner_session(&mut wallet, &mut entropy);
        allowed(&wallet, &locked, true);
        // No clock or header-store argument exists on this current owner gate.
        assert_eq!(fs::read(root.join("wallet.oliv")).unwrap(), before);
    }
}
#[test]
fn wrong_instance_changed_sources_uncertainty_and_context_exhaustion_fail_closed() {
    for changed in [
        "instance",
        "bootstrap",
        "missing-bootstrap",
        "snapshot",
        "lock",
        "uncertain",
        "exhausted",
    ] {
        let scratch = scratch_dir();
        let root = scratch.path("w");
        let mut wallet = fixture_wallet(&root, Profile::Mainnet);
        let mut entropy = auth_entropy();
        let session = owner_session(&mut wallet, &mut entropy);
        if changed == "instance" {
            let mut other = fixture_wallet(&scratch.path("other"), Profile::Mainnet);
            let mut other_entropy = auth_entropy();
            other_entropy.key = 0xb0;
            let _other_session = owner_session(&mut other, &mut other_entropy);
            for control in CONTROLS {
                assert!(matches!(
                    validate_owner_control(&other, &session, control),
                    Err(Error::AuthorityUnavailable)
                ));
            }
            continue;
        }
        match changed {
            "bootstrap" => fs::write(root.join("owner.bootstrap"), [0xcc; 32]).unwrap(),
            "missing-bootstrap" => fs::remove_file(root.join("owner.bootstrap")).unwrap(),
            "snapshot" => {
                let p = root.join("wallet.oliv");
                let mut b = fs::read(&p).unwrap();
                b[0] ^= 1;
                fs::write(p, b).unwrap();
            }
            "lock" => {
                let p = root.join("wallet.lock");
                fs::remove_file(&p).unwrap();
                fs::write(&p, b"").unwrap();
                fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
            }
            "uncertain" => wallet.uncertain = true,
            "exhausted" => {
                wallet.authentication.context = Some(u64::MAX);
                wallet.authentication.invalidate();
                assert_eq!(wallet.authentication.context, None);
            }
            _ => unreachable!(),
        }
        for control in CONTROLS {
            assert!(
                matches!(
                    validate_owner_control(&wallet, &session, control),
                    Err(Error::AuthorityUnavailable)
                ),
                "{changed}/{control:?}"
            );
        }
    }
}
