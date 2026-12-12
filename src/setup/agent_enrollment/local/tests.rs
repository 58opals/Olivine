use super::{
    activation::{CONSENT, WriterReservation, make_writer},
    owner::{PROOF, construction_vault},
    records::{Build, Version},
    writer::{UNLOCK, WRITER},
    *,
};
use crate::test_fixture::ScratchDirectory;
use crate::wallet::Secret;
use std::os::unix::fs::MetadataExt;

#[cfg(target_os = "macos")]
#[test]
fn completed_hosted_wallet_cannot_launch_before_its_bound_registration() {
    let scratch = ScratchDirectory::new("local-hosted-gate");
    let mut root = PrivateDirectory::create(scratch.path("hosted")).unwrap();
    root.lock().unwrap();
    let owner = owner_directory(&root, true).unwrap();
    let mut vault = construction_vault(&root);
    vault.config.hosted = true;
    retain(&owner, PROOF, &vault.attestation(b"offline-recovery")).unwrap();
    activate(root, &owner, &vault, true).unwrap();

    let path = scratch.path("hosted");
    let active = Active::load(path.clone()).unwrap();
    assert!(active.config.hosted);
    assert!(!active.registration_ready().unwrap());
    assert!(launcher(path.clone(), CLIENT).is_err());
    assert!(Active::open(path.clone(), active.pin).is_err());
    assert!(!active.layout.wallet().join("agent.sock").exists());
    assert!(!active.layout.wallet().join("owner.sock").exists());

    // A substituted receipt must not make any connection eligible.
    active
        .root
        .publish("host-registration", &[0x33; 32])
        .unwrap();
    assert!(Active::open(path.clone(), active.pin).is_err());
    assert!(active.record_registration().is_err());
    fs::remove_file(path.join("host-registration")).unwrap();

    let wallet = active.layout.wallet().join("wallet.oliv");
    let original = fs::read(&wallet).unwrap();
    active.record_registration().unwrap();
    active.record_registration().unwrap();
    assert!(Active::open(path, active.pin).is_ok());
    active.check_hosted_grant().unwrap();
    assert_eq!(fs::read(&wallet).unwrap(), original);
    active.revoke().unwrap();
    let revoked = fs::read(&wallet).unwrap();
    assert_ne!(original, revoked);
    assert!(active.check_hosted_grant().is_err());
    assert_eq!(fs::read(wallet).unwrap(), revoked);
}

#[test]
fn reservation_resumes_exact_files_and_rejects_substitution_before_releasing_the_key() {
    let scratch = ScratchDirectory::new("local-construction");
    let mut root = PrivateDirectory::create(scratch.path("root")).unwrap();
    root.lock().unwrap();
    let owner = owner_directory(&root, true).unwrap();
    let vault = construction_vault(&root);
    WriterReservation::start(&owner, &vault).unwrap();
    // An exit just after mkdir did not publish the directory's identity.
    let unbound = PrivateDirectory::create(root.child(WRITER)).unwrap();
    let writer_inode = fs::metadata(unbound.path()).unwrap().ino();
    let built = make_writer(&root, &owner, &vault).unwrap();
    assert_eq!(
        fs::metadata(built.layout.root.path()).unwrap().ino(),
        writer_inode
    );
    let wallet = built.layout.wallet();
    let snapshot = wallet.join("wallet.oliv");
    let bootstrap = wallet.join("owner.bootstrap");
    let profile = built.layout.root.child(crate::setup::layout::PROFILE);
    let unlock_path = built.layout.root.child(UNLOCK);
    let ciphertext = fs::read(&snapshot).unwrap();
    let owner_key = Secret::<32>::from_bytes(fs::read(&bootstrap).unwrap().try_into().unwrap());
    let snapshot_inode = fs::metadata(&snapshot).unwrap().ino();
    assert!(!unlock_path.exists());
    // Exercise exact prefixes and the complete snapshot cut before the
    // profile is committed. Resume must continue the original inode.
    for cut in [0, ciphertext.len() / 2, ciphertext.len()] {
        fs::remove_file(&profile).unwrap();
        fs::write(&snapshot, &ciphertext[..cut]).unwrap();
        fs::write(&bootstrap, &owner_key.as_bytes()[..16]).unwrap();
        let resumed = make_writer(&root, &owner, &vault).unwrap();
        assert!(resumed.unlock.as_bytes() == built.unlock.as_bytes());
        assert!(fs::read(&snapshot).unwrap() == ciphertext);
        assert_eq!(fs::metadata(&snapshot).unwrap().ino(), snapshot_inode);
        assert!(!unlock_path.exists());
    }

    fs::remove_file(profile).unwrap();
    let invalid = [ciphertext[0] ^ 0xff];
    fs::write(&snapshot, invalid).unwrap();
    assert!(make_writer(&root, &owner, &vault).is_err());
    assert_eq!(fs::read(&snapshot).unwrap(), invalid);
    assert!(!unlock_path.exists());
    fs::write(&snapshot, &ciphertext).unwrap();
    let saved = scratch.path("retained-wallet");
    fs::rename(&wallet, &saved).unwrap();
    PrivateDirectory::create(wallet.clone()).unwrap();
    assert!(make_writer(&root, &owner, &vault).is_err());
    assert!(fs::read_dir(&wallet).unwrap().next().is_none());
    assert!(fs::read(saved.join("wallet.oliv")).unwrap() == ciphertext);
    fs::remove_dir(&wallet).unwrap();
    fs::rename(saved, &wallet).unwrap();

    let unresolved = wallet.join(".wallet-tmp-1-1");
    wallet_disk_fixture(&unresolved);
    assert!(make_writer(&root, &owner, &vault).is_err());
    assert_eq!(fs::read(&unresolved).unwrap(), b"unverified fixture bytes");
    assert!(!unlock_path.exists());
    fs::remove_file(unresolved).unwrap();

    retain(&owner, PROOF, &vault.attestation(b"offline-recovery")).unwrap();
    retain(
        &owner,
        CONSENT,
        &vault.attestation(b"full-local-delegation"),
    )
    .unwrap();
    activate(root, &owner, &vault, false).unwrap();
    assert!(fs::read(&unlock_path).unwrap() == built.unlock.as_bytes());
    let completed = Active::load(scratch.path("root")).unwrap();
    assert_eq!(completed.config.ids, vault.config.ids);
    assert_eq!(
        fs::metadata(wallet).unwrap().ino(),
        fs::metadata(completed.layout.wallet()).unwrap().ino()
    );
}

fn wallet_disk_fixture(path: &Path) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(b"unverified fixture bytes")
        .unwrap();
}

#[test]
fn a_retained_upgrade_replays_only_its_exact_transition() {
    let initial = Build {
        version: Version([1, 0, 0, 1]),
        digest: [1; 32],
        predecessor: None,
    };
    let upgrade = Build {
        version: Version([1, 0, 0, 2]),
        digest: [2; 32],
        predecessor: Some(initial.digest),
    };
    assert!(matches!(upgrade.replacement(initial), Ok(Some(_))));
    let bytes = upgrade.record(&[3; 32], &[4; 32]);
    let selected = Build::decode(&bytes).unwrap();
    assert!(matches!(upgrade.replacement(selected), Ok(None)));
    for refused in [
        Build {
            predecessor: Some([5; 32]),
            ..upgrade
        },
        Build {
            digest: [5; 32],
            ..upgrade
        },
        Build {
            predecessor: Some(upgrade.digest),
            ..initial
        },
    ] {
        assert!(refused.replacement(selected).is_err());
    }
}
