//! Authenticated monitor delivery and protected recovery through the Mac app pipe.
#![cfg(target_os = "macos")]

use olivine::{
    backup_handoff::pair_on_owner_device,
    contextual::{Clock, Profile},
    hash::sha256,
    schnorr, secp256k1,
    wallet::Wallet,
};
use std::{
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener},
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const SOURCE_VAULT: &str = "disposable source wallet vault";
const RECOVERY_VAULT: &str = "disposable owner recovery vault";
const RESTORED_VAULT: &str = "disposable restored wallet vault";
const SEED: &str = "disposable café\nBIP39 phrase";
const PATH: &str = "m/11'/1/7'";
const SNAPSHOT: &str = r#"{"action":"snapshot"}"#;
const DELIVERY_SETUP: &str = "Private delivery needs setup.";
const WAITING_FOR_ACCOUNT: &str = "Waiting for the installation’s account.";

#[test]
fn paired_monitor_recovers_the_original_request_with_a_separate_vault() {
    check_paired_recovery(BackupKind::Words);
}

#[test]
fn paired_monitor_imports_saved_encrypted_backup_without_reading_words() {
    check_paired_recovery(BackupKind::Encrypted);
}

#[test]
fn default_chooser_reopens_the_saved_legacy_pairing_with_a_new_private_catalog() {
    let scratch = Scratch::new();
    let (home, app) = mac_home(&scratch);
    let pairing = app.join("Olivine Pairing");
    let state = app.join("Owner Handoff State");
    private_directory(&pairing);
    private_directory(&state);
    let installation_key = scratch.0.join("installation-public-key.txt");
    let document = format!("{}\n", hex(&secp256k1::public_key(&[42; 32]).unwrap()));
    private_write(&installation_key, document.as_bytes());
    pair_on_owner_device(&home, Some(&app), &installation_key).unwrap();

    let private = app.join("Private");
    let legacy_catalog = app.join("wallets");
    assert!(!private.exists() && !legacy_catalog.exists());
    let retained = [
        state.join("pairing-location"),
        state.join("pairing-ready"),
        pairing.join("owner-public-key.txt"),
        pairing.join("owner-code-key.txt"),
        pairing.join("peer.key"),
    ];
    let original = retained.each_ref().map(|file| fs::read(file).unwrap());

    for _ in 0..2 {
        let mut owner = Native::default_home(&home, None);
        assert_pairing_status(&mut owner, Some(DELIVERY_SETUP));
        owner.finish();

        assert_directory_mode(&app, 0o755);
        assert_directory_mode(&private, 0o700);
        assert_directory_mode(&private.join("wallets"), 0o700);
        assert_directory_mode(&pairing, 0o700);
        assert_directory_mode(&state, 0o700);
        assert!(!legacy_catalog.exists());
        assert!(!private.join("Olivine Pairing").exists());
        assert!(!private.join("Owner Handoff State").exists());
        assert_eq!(
            retained.each_ref().map(|file| fs::read(file).unwrap()),
            original
        );
    }
}

#[test]
fn saved_pairing_provisions_the_custom_directory_without_a_path() {
    let scratch = Scratch::new();
    let (home, app) = mac_home(&scratch);
    let custom = home.join("Chosen Folder");
    private_directory(&custom);
    let pairing = custom.join("Olivine Pairing");
    let runner = home.join("runner");
    private_directory(&runner);
    let runner_key = successful(
        binary()
            .args(["backup-handoff", "create-identity"])
            .arg(&runner)
            .output()
            .unwrap(),
    );
    let installation_key = home.join("installation-public-key.txt");
    private_write(&installation_key, runner_key.as_bytes());
    pair_on_owner_device(&home, Some(&custom), &installation_key).unwrap();
    let owner_key = pairing.join("owner-public-key.txt");
    let owner_digest = hex(&sha256(&fs::read(&owner_key).unwrap()));
    successful(
        binary()
            .args(["backup-handoff", "pair-owner-verified"])
            .arg(&runner)
            .arg(&owner_key)
            .arg(pairing.join("owner-code-key.txt"))
            .arg(owner_digest)
            .output()
            .unwrap(),
    );
    let runner_card = fs::read_to_string(runner.join("owner-code-key.txt")).unwrap();
    let config = chooser_delivery_config(runner_card.trim(), [0xab; 32]);
    let configure = |home: &Path, path: Option<&Path>, config: &str| {
        let mut command = binary();
        command
            .args(["backup-handoff", "configure-pairing-https"])
            .env("HOME", home);
        command.args(path);
        input(&mut command, config.as_bytes())
    };
    let refuse = |output: Output| {
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
    };
    let empty = Scratch::new();
    let (unpaired_home, unpaired_app) = mac_home(&empty);
    refuse(configure(&unpaired_home, None, &config));
    assert_eq!(fs::read_dir(unpaired_app).unwrap().count(), 0);

    let private = app.join("Private");
    let state = private.join("Owner Handoff State");
    let ready = state.join("pairing-ready");
    let pending = home.join("held-ready");
    fs::rename(&ready, &pending).unwrap();
    refuse(configure(&home, None, &config));
    fs::rename(&pending, &ready).unwrap();

    let conflicting_state = app.join("Owner Handoff State");
    private_directory(&conflicting_state);
    refuse(configure(&home, None, &config));
    fs::remove_dir(conflicting_state).unwrap();

    let wrong_card = fs::read_to_string(pairing.join("owner-code-key.txt")).unwrap();
    let mismatch = chooser_delivery_config(wrong_card.trim(), [0xab; 32]);
    refuse(configure(&home, None, &mismatch));
    let delivery = [
        "pairing-service-ca.der",
        "peer-code-key.txt",
        "pairing-service",
    ]
    .map(|name| pairing.join(name));
    assert!(delivery.iter().all(|file| !file.exists()));

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = Some(proxy.local_addr().unwrap());
    let mut chooser = Native::default_home(&home, proxy_addr);
    assert_pairing_status(&mut chooser, Some(DELIVERY_SETUP));
    chooser.finish();

    let retained = [state.join("pairing-location"), ready, owner_key];
    let snapshot = |file: &PathBuf| {
        let meta = fs::symlink_metadata(file).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
        (meta.ino(), fs::read(file).unwrap())
    };
    let saved_pairing = retained.each_ref().map(snapshot);
    let configured = "Private pairing delivery configured.\n";
    assert_eq!(successful(configure(&home, None, &config)), configured);
    let saved_delivery = delivery.each_ref().map(snapshot);
    assert_eq!(successful(configure(&home, None, &config)), configured);
    assert_eq!(
        successful(configure(&home, Some(&pairing), &config)),
        configured
    );
    let other_service = chooser_delivery_config(runner_card.trim(), [0xcd; 32]);
    refuse(configure(&home, None, &other_service));
    assert_eq!(delivery.each_ref().map(snapshot), saved_delivery);
    assert_eq!(retained.each_ref().map(snapshot), saved_pairing);

    let mut reopened = Native::default_home(&home, proxy_addr);
    assert_pairing_status(&mut reopened, Some(WAITING_FOR_ACCOUNT));
    reopened.finish();
    assert_directory_mode(&app, 0o755);
    assert_directory_mode(&private.join("wallets"), 0o700);
    assert_directory_mode(&pairing, 0o700);
    assert!(!app.join("wallets").exists());
    assert!(!private.join("Olivine Pairing").exists());
}

#[test]
fn default_cli_and_chooser_use_the_same_fresh_or_legacy_catalog() {
    for relative in ["Private/wallets", "wallets"] {
        let scratch = Scratch::new();
        let (home, app) = mac_home(&scratch);
        let catalog = app.join(relative);
        if relative == "wallets" {
            private_directory(&catalog);
        }
        let wallet = catalog.join("default");
        let observed = if relative == "wallets" {
            &catalog
        } else {
            &app
        };
        let before = fs::metadata(observed).unwrap().modified().unwrap();
        let paths = successful(home_setup(&home, "paths").output().unwrap());
        assert_eq!(string_field(&paths, "wallet_directory"), wallet.to_str());
        assert_eq!(fs::metadata(observed).unwrap().modified().unwrap(), before);
        assert!(!wallet.exists());

        let mut init = home_setup(&home, "init");
        init.args(["--profile", "chipnet"]);
        successful(input(&mut init, SOURCE_VAULT.as_bytes()));
        assert_directory_mode(&wallet, 0o700);
        let status = successful(home_setup(&home, "status").output().unwrap());
        assert!(status.contains("Wallet authority is offline."), "{status}");

        let mut owner = Native::default_home(&home, None);
        let snapshot = owner.request(SNAPSHOT);
        assert!(snapshot.contains(r#""names":["default"]"#), "{snapshot}");
        assert!(string_field(&snapshot, "error").is_none(), "{snapshot}");
        owner.finish();

        let other = if relative == "wallets" {
            app.join("Private/wallets")
        } else {
            app.join("wallets")
        };
        assert!(!other.exists());
    }
}

enum BackupKind {
    Words,
    Encrypted,
}

fn check_paired_recovery(kind: BackupKind) {
    let scratch = Scratch::new();
    let source_root = scratch.0.join("src");
    let source = source_root.join("runner");
    private_directory(&source_root);
    let runner_pairing = scratch.0.join("runner-pairing");
    let native_enrollment = matches!(kind, BackupKind::Words);
    let native_home = native_enrollment.then(|| mac_home(&scratch));
    let (mac, owner_pairing) = if let Some((_, app)) = &native_home {
        let private = app.join("Private");
        private_directory(&private);
        (private.join("wallets"), private.join("Olivine Pairing"))
    } else {
        let mac = scratch.0.join("mac");
        let pairing = mac.join(".monitor-pairing");
        (mac, pairing)
    };
    // Any request from the existing delivery worker is confined to this
    // loopback listener. The chooser must not need a response from it.
    let proxy = native_enrollment.then(|| TcpListener::bind("127.0.0.1:0").unwrap());
    let open_owner = || {
        if let Some((home, _)) = &native_home {
            Native::default_home(
                home,
                proxy.as_ref().map(|proxy| proxy.local_addr().unwrap()),
            )
        } else {
            Native::open(&mac)
        }
    };
    let inbox = mac.join(".monitor-inbox");
    let outbox = scratch.0.join("outbox");
    for path in [&runner_pairing, &mac, &inbox, &outbox] {
        private_directory(path);
    }

    let mut init = setup(&source, "init");
    init.args([
        "--profile",
        "chipnet",
        "--account-path",
        PATH,
        "--seed-passphrase",
    ]);
    let mut initialization = Vec::new();
    for field in [SOURCE_VAULT, SEED, SEED] {
        initialization.extend_from_slice(&(field.len() as u16).to_le_bytes());
        initialization.extend_from_slice(field.as_bytes());
    }
    successful(input(&mut init, &initialization));

    let mut wallet = Wallet::open(&source.join("wallet"), Profile::Chipnet).unwrap();
    wallet.unlock(SOURCE_VAULT.as_bytes()).unwrap();
    let info = wallet.info().unwrap();
    assert_eq!(info.receive_next, 0);
    let clock = Clock::Healthy(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    let first = wallet
        .receive(info.account_id, Profile::Chipnet, [3; 32], clock)
        .unwrap();
    drop(wallet);

    let source_key = successful(
        binary()
            .args(["backup-handoff", "create-identity"])
            .arg(&runner_pairing)
            .output()
            .unwrap(),
    );
    let installation_key = scratch.0.join("installation-public-key.txt");
    private_write(&installation_key, source_key.as_bytes());
    if let Some((_, app)) = &native_home {
        let mut owner = open_owner();
        assert_pairing_status(&mut owner, None);
        confirm_introduction(&mut owner, &app.join("Private"), &inbox, source_key.trim());
        assert_pairing_status(&mut owner, Some(DELIVERY_SETUP));
        owner.finish();
    } else {
        successful(
            binary()
                .args(["backup-handoff", "pair-owner"])
                .arg(&owner_pairing)
                .arg(&installation_key)
                .output()
                .unwrap(),
        );
    }
    let owner_key = fs::read_to_string(owner_pairing.join("owner-public-key.txt")).unwrap();
    successful(
        binary()
            .args(["backup-handoff", "pin-peer"])
            .arg(&runner_pairing)
            .arg(owner_key.trim())
            .output()
            .unwrap(),
    );
    if native_enrollment {
        let mut owner = open_owner();
        assert_pairing_status(&mut owner, Some(DELIVERY_SETUP));
        configure_chooser_delivery(&runner_pairing, &owner_pairing);
        assert_pairing_status(&mut owner, Some(WAITING_FOR_ACCOUNT));
        owner.finish();

        let mut owner = open_owner();
        assert_pairing_status(&mut owner, Some(WAITING_FOR_ACCOUNT));
        for (file, index) in [("pairing-service-ca.der", 10), ("peer-code-key.txt", 66)] {
            let file = owner_pairing.join(file);
            let original = fs::read(&file).unwrap();
            let mut substituted = original.clone();
            substituted[index] = if substituted[index] == b'0' {
                b'1'
            } else {
                b'0'
            };
            private_write(&file, &substituted);
            assert_pairing_status(&mut owner, Some(DELIVERY_SETUP));
            private_write(&file, &original);
            assert_pairing_status(&mut owner, Some(WAITING_FOR_ACCOUNT));
        }
        owner.finish();
    }

    let runtime = Process::start(&source);
    let mut source_app = Native::open(&source_root);
    let opened = source_app.request(&format!(
        r#"{{"action":"open","name":"runner","vault":"{SOURCE_VAULT}"}}"#
    ));
    assert!(
        opened.contains(r#""wallet":{"#) && !opened.contains(r#""error":"#),
        "{opened}"
    );
    successful(
        setup(&source, "connect")
            .args(["--client", "mcp"])
            .output()
            .unwrap(),
    );

    let wallet_id = hex(&info.wallet_id);
    let account_id = hex(&info.account_id);
    let generation = hex(&info.recovery_generation);
    let operation = hex(&first.operation_id);
    let issue = |action| {
        let mut command = setup(&source, action);
        command
            .arg("--pairing-directory")
            .arg(&runner_pairing)
            .args([
                "--wallet-id",
                &wallet_id,
                "--recovery-generation",
                &generation,
                "--account-id",
                &account_id,
                "--operation-id",
                &operation,
                "--child-index",
                "0",
            ]);
        command
    };
    let issued = successful(issue("issue-recovery-words").output().unwrap());
    assert_eq!(string_field(&issued, "status"), Some("wordsRequestIssued"));
    let saved_backup = scratch.0.join("saved");
    let saved_code = scratch.0.join("code");
    let words = match kind {
        BackupKind::Words => {
            let backup = source_app.request(&format!(
                r#"{{"action":"backup","vault":"{SOURCE_VAULT}"}}"#
            ));
            let words = string_field(&backup, "words").expect("protected source backup");
            assert_eq!(words.split_whitespace().count(), 24);
            assert_eq!(string_field(&backup, "path"), Some(PATH));
            Some(words.to_owned())
        }
        BackupKind::Encrypted => {
            let invitation = successful(
                issue("issue-backup-handoff")
                    .arg("--owner-code-key")
                    .arg(owner_pairing.join("owner-code-key.txt"))
                    .arg("--outbox")
                    .arg(&outbox)
                    .output()
                    .unwrap(),
            );
            assert_ne!(Some(invitation.trim()), string_field(&issued, "invitation"));
            successful(
                binary()
                    .args(["backup-handoff", "save-shared"])
                    .arg(&owner_pairing)
                    .arg(invitation.trim())
                    .arg(outbox.join("request"))
                    .arg(outbox.join("backup.oliv"))
                    .arg(&saved_backup)
                    .arg(&saved_code)
                    .output()
                    .unwrap(),
            );
            None
        }
    };
    let mut offer = setup(&source, "monitor-offer");
    offer
        .arg("--pairing-directory")
        .arg(&runner_pairing)
        .arg("--outbox")
        .arg(&outbox)
        .args([
            "--installation",
            "Disposable runner",
            "--operation-id",
            &operation,
            "--receive-end",
            "2",
            "--change-end",
            "2",
            "--client",
            "mcp",
        ]);
    successful(input(&mut offer, SOURCE_VAULT.as_bytes()));
    source_app.finish();
    runtime.stop(&source);
    fs::rename(&source, scratch.0.join("unavailable-source")).unwrap();

    // Simulate arrival over an existing paired handoff using the real signed files.
    private_write(
        &inbox.join("monitor-offer"),
        &fs::read(outbox.join("monitor-offer")).unwrap(),
    );
    let request = fs::read(runner_pairing.join("words-request")).unwrap();
    let proof_outbox = mac.join(".monitor-outbox");
    let issuer_outbox = proof_outbox.join(source_key.trim());
    let queued_proof = issuer_outbox.join(hex(&sha256(&request)));
    assert_eq!(
        string_field(&issued, "signed_request"),
        Some(hex(&request).as_str())
    );
    let mut owner_app = open_owner();
    assert!(string_field(&owner_app.request(SNAPSHOT), "pairedMonitor").is_none());
    let mut bad_request = request.clone();
    *bad_request.last_mut().unwrap() ^= 1;
    private_write(&inbox.join("words-request"), &bad_request);
    let refused = owner_app.request(SNAPSHOT);
    assert!(string_field(&refused, "pairedMonitor").is_none());
    if native_enrollment {
        assert_eq!(
            string_field(&refused, "pairingStatus"),
            Some(WAITING_FOR_ACCOUNT)
        );
    }
    assert!(!proof_outbox.exists());
    private_write(&inbox.join("words-request"), &request);
    let delivered = owner_app.request(SNAPSHOT);
    assert_eq!(
        string_field(&delivered, "pairedMonitor"),
        Some("Disposable runner")
    );
    assert!(string_field(&delivered, "pairingStatus").is_none());
    assert!(!mac.join(".monitors").exists());

    let selected = owner_app.request(r#"{"action":"monitor_accept_paired"}"#);
    public_snapshot(&selected, &first.address);
    assert!(string_field(&selected, "pairingStatus").is_none());
    assert_eq!(string_field(&selected, "clientGrant"), Some("active"));
    let name = string_field(&selected, "name").unwrap();
    let change = string_field(&selected, "changePreview").unwrap();
    assert_ne!(change, first.address);
    let recovery_file = mac.join(".monitors").join(name).join("recovery-vault");
    let saved = if let Some(words) = &words {
        let save = |seed| {
            format!(
                r#"{{"action":"monitor_recovery_save","words":"{words}","seed-passphrase":"{seed}","seed-format":"utf8-hex","vault":"{RECOVERY_VAULT}","vault-confirm":"{RECOVERY_VAULT}"}}"#
            )
        };
        let refused = owner_app.request(&save("626164"));
        assert!(
            refused.contains("did not reproduce the monitored account"),
            "{refused}"
        );
        assert!(string_field(&refused, "recoveryProof").is_none());
        assert!(!recovery_file.exists());
        assert!(!proof_outbox.exists());
        owner_app.request(&save(&hex(SEED.as_bytes())))
    } else {
        let file = saved_backup.join("backup.oliv");
        let code = fs::read_to_string(saved_code.join("recovery-code.txt")).unwrap();
        let import = |code: &str| {
            format!(
                r#"{{"action":"monitor_recovery_import","backup-file":"{}","recovery-code":"{code}","vault":"{RECOVERY_VAULT}","vault-confirm":"{RECOVERY_VAULT}"}}"#,
                file.display()
            )
        };
        let assert_refused = |response: &str| {
            assert!(string_field(response, "error").is_some(), "{response}");
            assert!(string_field(response, "recoveryProof").is_none());
            assert!(!recovery_file.exists());
            assert!(!proof_outbox.exists());
        };
        assert_refused(&owner_app.request(&import(&"0".repeat(64))));

        let original = fs::read(&file).unwrap();
        let mut tampered = original.clone();
        *tampered.last_mut().unwrap() ^= 1;
        private_write(&file, &tampered);
        assert_refused(&owner_app.request(&import(&code)));
        private_write(&file, &original);

        let saved = owner_app.request(&import(&code));
        assert!(!saved.contains(&code));
        for directory in [&saved_backup, &saved_code, &outbox] {
            fs::rename(directory, directory.with_extension("unavailable")).unwrap();
        }
        // The source verifier must use the original words-only request.
        fs::rename(
            runner_pairing.join("request"),
            scratch.0.join("unavailable-file-request"),
        )
        .unwrap();
        saved
    };
    public_snapshot(&saved, &first.address);
    assert!(saved.contains(r#""recoveryConfigured":true"#));
    let saved_proof = string_field(&saved, "recoveryProof").expect("bound recovery evidence");
    let assert_queued = |proof: &str| {
        for directory in [&proof_outbox, &issuer_outbox] {
            let metadata = fs::symlink_metadata(directory).unwrap();
            assert!(metadata.is_dir());
            assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        }
        let metadata = fs::symlink_metadata(&queued_proof).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read_dir(&proof_outbox).unwrap().count(), 1);
        assert_eq!(fs::read_dir(&issuer_outbox).unwrap().count(), 1);
        assert_eq!(
            fs::read(&queued_proof).unwrap(),
            format!("{proof}\n").as_bytes()
        );
    };
    assert_queued(saved_proof);
    assert_eq!(
        fs::metadata(&recovery_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let encrypted = fs::read(&recovery_file).unwrap();
    if let Some(words) = &words {
        assert!(
            !encrypted
                .windows(words.len())
                .any(|window| window == words.as_bytes())
        );
    }
    assert!(
        !encrypted
            .windows(SEED.len())
            .any(|window| window == SEED.as_bytes())
    );
    let verify = |address, proof| {
        let expected = format!(
            r#"{{"network":"chipnet","wallet_id":"{wallet_id}","account_id":"{account_id}","operation_id":"{operation}","child_index":"0","address":"{address}","proof":"{proof}"}}"#
        );
        input(
            binary()
                .args(["backup-handoff", "verify-words"])
                .arg(&runner_pairing),
            expected.as_bytes(),
        )
    };
    assert_eq!(
        string_field(
            &successful(verify(first.address.as_str(), saved_proof)),
            "status"
        ),
        Some("wordsVerified")
    );
    assert!(!verify(change, saved_proof).status.success());

    assert!(string_field(&owner_app.request(SNAPSHOT), "recoveryProof").is_none());
    owner_app.finish();
    fs::rename(&inbox, scratch.0.join("unavailable-inbox")).unwrap();
    let mut owner_app = open_owner();
    assert_pairing_status(&mut owner_app, None);
    let reopened = owner_app.request(&format!(r#"{{"action":"monitor_open","name":"{name}"}}"#));
    public_snapshot(&reopened, &first.address);
    assert!(reopened.contains(r#""recoveryConfigured":true"#));
    assert!(string_field(&reopened, "recoveryProof").is_none());
    assert_eq!(string_field(&reopened, "changePreview"), Some(change));
    assert_queued(saved_proof);
    fs::rename(&queued_proof, scratch.0.join("drained-proof")).unwrap();
    assert!(string_field(&owner_app.request(SNAPSHOT), "recoveryProof").is_none());
    let locked = owner_app.request(r#"{"action":"monitor_recovery_verify"}"#);
    assert!(string_field(&locked, "recoveryProof").is_none());
    let rejected = owner_app
        .request(r#"{"action":"monitor_recovery_verify","vault":"wrong disposable owner vault"}"#);
    assert!(
        rejected.contains("Could not unlock the monitor recovery vault"),
        "{rejected}"
    );
    assert!(string_field(&rejected, "recoveryProof").is_none());
    assert_eq!(fs::read_dir(&issuer_outbox).unwrap().count(), 0);

    let verify_action =
        format!(r#"{{"action":"monitor_recovery_verify","vault":"{RECOVERY_VAULT}"}}"#);
    if words.is_some() {
        let conflict = b"conflicting proof\n";
        private_write(&queued_proof, conflict);
        let refused = owner_app.request(&verify_action);
        assert!(
            refused.contains("Could not queue the recovery proof"),
            "{refused}"
        );
        assert!(string_field(&refused, "recoveryProof").is_none());
        assert_eq!(fs::read(&queued_proof).unwrap(), conflict);
        fs::rename(&queued_proof, scratch.0.join("conflicting-proof")).unwrap();
    }
    for _ in 0..2 {
        let verified = owner_app.request(&verify_action);
        public_snapshot(&verified, &first.address);
        assert_eq!(string_field(&verified, "recoveryProof"), Some(saved_proof));
        assert_queued(saved_proof);
    }
    fs::rename(&queued_proof, scratch.0.join("drained-retry")).unwrap();

    let owner_key_path = scratch.0.join("unavailable-owner-key");
    fs::rename(owner_pairing.join("signing.key"), &owner_key_path).unwrap();
    let restored = owner_app.request(&format!(
        r#"{{"action":"monitor_recovery_restore","name":"restored","vault":"{RECOVERY_VAULT}","new-vault":"{RESTORED_VAULT}","new-vault-confirm":"{RESTORED_VAULT}"}}"#
    ));
    public_snapshot(&restored, &first.address);
    assert!(restored.contains(r#""names":["restored"]"#), "{restored}");
    assert!(string_field(&restored, "recoveryProof").is_none());
    assert_eq!(fs::read_dir(&issuer_outbox).unwrap().count(), 0);
    if native_enrollment {
        let long_name = "r".repeat(64);
        let long_path = mac.join(&long_name);
        assert!(
            std::os::unix::net::SocketAddr::from_pathname(long_path.join("wallet/owner.sock"))
                .is_err()
        );
        let restored = owner_app.request(&format!(
            r#"{{"action":"monitor_recovery_restore","name":"{long_name}","vault":"{RECOVERY_VAULT}","new-vault":"{RESTORED_VAULT}","new-vault-confirm":"{RESTORED_VAULT}"}}"#
        ));
        public_snapshot(&restored, &first.address);
        assert!(string_field(&restored, "recoveryProof").is_none());
        assert_directory_mode(&long_path, 0o700);
        assert!(!long_path.join("wallet/owner.sock").exists());
    }
    owner_app.finish();

    if let Some(words) = &words {
        fs::rename(owner_key_path, owner_pairing.join("signing.key")).unwrap();
        let mut manual = Native::open(&mac);
        let enrolled = manual.request(&format!(
            r#"{{"action":"monitor_enroll","name":"manual","network":"chipnet","expected":"{}","pairing":"{}","offer":"{}"}}"#,
            first.address,
            owner_pairing.display(),
            outbox.join("monitor-offer").display(),
        ));
        public_snapshot(&enrolled, &first.address);
        let saved = manual.request(&format!(
            r#"{{"action":"monitor_recovery_save","words":"{words}","seed-passphrase":"{}","seed-format":"utf8-hex","vault":"{RECOVERY_VAULT}","vault-confirm":"{RECOVERY_VAULT}","pairing":"{}","invitation":"{}","signed-request":"{}"}}"#,
            hex(SEED.as_bytes()),
            owner_pairing.display(),
            string_field(&issued, "invitation").unwrap(),
            hex(&request),
        ));
        public_snapshot(&saved, &first.address);
        assert_eq!(string_field(&saved, "recoveryProof"), Some(saved_proof));
        assert_eq!(fs::read_dir(&issuer_outbox).unwrap().count(), 0);
        manual.finish();
    }

    let restored_path = mac.join("restored");
    let state_dir = restored_path.join("wallet");
    let mut restored = Wallet::open(&state_dir, Profile::Chipnet).unwrap();
    assert!(
        restored.info().is_err(),
        "restored wallet must start locked"
    );
    restored.unlock(RESTORED_VAULT.as_bytes()).unwrap();
    let recovered = restored.info().unwrap();
    assert!(recovered.restricted && !recovered.authority_history_complete);
    assert_ne!(recovered.wallet_id, info.wallet_id);
    assert_ne!(recovered.account_id, info.account_id);
    assert!(!recovered.discovery_complete);
    drop(restored);

    let restored_runtime = Process::start(&restored_path);
    successful(input(
        &mut setup(&restored_path, "unlock"),
        RESTORED_VAULT.as_bytes(),
    ));
    let recovered_id = hex(&recovered.wallet_id);
    let grants = successful(
        binary()
            .args(["runtime", "owner", "--profile", "chipnet", "--state-dir"])
            .arg(&state_dir)
            .args([
                "--wallet-id",
                &recovered_id,
                "--recovery-generation",
                &hex(&recovered.recovery_generation),
                "--method",
                "list_integrations",
                "--params",
                &format!(r#"{{"wallet_id":"{recovered_id}"}}"#),
            ])
            .output()
            .unwrap(),
    );
    assert!(grants.contains(r#""integrations":[]"#), "{grants}");
    restored_runtime.stop(&restored_path);
}

fn assert_pairing_status(owner: &mut Native, expected: Option<&str>) {
    let snapshot = owner.request(SNAPSHOT);
    assert!(!snapshot.contains(r#""error":"#));
    assert_eq!(string_field(&snapshot, "pairingStatus"), expected);
    assert!(string_field(&snapshot, "pairedMonitor").is_none());
}

fn configure_chooser_delivery(runner: &Path, owner: &Path) {
    successful(
        binary()
            .args(["backup-handoff", "pair-owner"])
            .arg(runner)
            .arg(owner.join("owner-public-key.txt"))
            .output()
            .unwrap(),
    );
    let card = fs::read_to_string(runner.join("owner-code-key.txt")).unwrap();
    let config = chooser_delivery_config(card.trim(), [0xab; 32]);
    successful(input(
        binary()
            .args(["backup-handoff", "configure-pairing-https"])
            .arg(owner),
        config.as_bytes(),
    ));
}

fn chooser_delivery_config(card: &str, mailbox: [u8; 32]) -> String {
    let ca = include_bytes!("fixtures/pairing-test-ca.der");
    format!(
        r#"{{"url":"https://delivery.invalid/v1/pairing/{}","peerRecipientCard":"{}","caSha256":"{}","caDerHex":"{}"}}"#,
        hex(&mailbox),
        card,
        hex(&sha256(ca)),
        hex(ca),
    )
}

fn confirm_introduction(owner: &mut Native, private: &Path, inbox: &Path, runner: &str) {
    let signer = [42; 32];
    let state = private.join("Owner Handoff State");
    private_directory(&state);
    let introducer = secp256k1::public_key(&signer).unwrap();
    private_write(
        &state.join("pairing-introducer"),
        &[introducer.as_slice(), &[21; 32]].concat(),
    );
    let waiting = owner.request(SNAPSHOT);
    assert!(!waiting.contains("\"pairingConfirmation\"") && !waiting.contains("\"error\""));
    assert!(string_field(&waiting, "pairingStatus").is_none());
    let mac = fs::read_to_string(state.join("enrollment-public-key.txt")).unwrap();
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let mut wire = vec![1];
    wire.extend_from_slice(&[21; 32]);
    wire.extend_from_slice(&[22; 32]);
    for key in [runner, mac.trim()] {
        wire.extend(
            (0..key.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&key[i..i + 2], 16).unwrap()),
        );
    }
    wire.extend_from_slice(&expires.to_be_bytes());
    let digest = sha256(&[b"olivine/native-owner-enrollment/v1\0".as_slice(), &wire].concat());
    wire.extend_from_slice(&schnorr::sign(&signer, &digest).unwrap());
    private_write(&inbox.join("pairing-introduction"), &wire);
    let pending = owner.request(SNAPSHOT);
    let id = hex(&sha256(&wire));
    assert_eq!(string_field(&pending, "id"), Some(id.as_str()));
    assert_eq!(string_field(&pending, "runnerKey"), Some(runner));
    assert_eq!(string_field(&pending, "macKey"), Some(mac.trim()));
    assert!(string_field(&pending, "pairedMonitor").is_none());
    assert!(string_field(&pending, "pairingStatus").is_none());
    assert!(!private.join("Olivine Pairing/peer.key").exists());
    let confirmed = owner.request(&format!(
        r#"{{"action":"monitor_confirm_pairing","id":"{id}"}}"#
    ));
    assert!(confirmed.contains("This Mac is paired with the installation."));
    assert!(!confirmed.contains("\"pairingConfirmation\""));
    assert!(string_field(&confirmed, "pairedMonitor").is_none());
    assert_eq!(fs::read(state.join("enrollment-confirmed")).unwrap(), wire);
}

fn binary() -> Command {
    Command::new(
        std::env::var_os("OLIVINE_MONITOR_TEST_EXECUTABLE")
            .unwrap_or_else(|| OsString::from(env!("CARGO_BIN_EXE_olivine"))),
    )
}

fn setup(directory: &Path, action: &str) -> Command {
    let mut command = binary();
    command
        .args(["setup", action, "--directory"])
        .arg(directory);
    command
}

fn home_setup(home: &Path, action: &str) -> Command {
    let mut command = binary();
    command.args(["setup", action]).env("HOME", home);
    command
}

fn input(command: &mut Command, bytes: &[u8]) -> Output {
    let (reader, mut writer) = io::pipe().unwrap();
    writer.write_all(bytes).unwrap();
    drop(writer);
    command.stdin(reader).output().unwrap()
}

fn successful(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn public_snapshot(response: &str, address: &str) {
    assert!(!response.contains(r#""error":"#), "{response}");
    assert_eq!(string_field(response, "receiveAddress"), Some(address));
    assert_eq!(string_field(response, "receivePreview"), Some(address));
    assert_eq!(string_field(response, "network"), Some("chipnet"));
    assert_eq!(string_field(response, "path"), Some(PATH));
    for key in ["wallet", "payment", "backup", "words"] {
        assert!(
            !response.contains(&format!("\"{key}\":")),
            "private field in watch response"
        );
    }
}

fn string_field<'a>(response: &'a str, field: &str) -> Option<&'a str> {
    response
        .split_once(&format!(r#""{field}":""#))?
        .1
        .split('"')
        .next()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn private_directory(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn mac_home(scratch: &Scratch) -> (PathBuf, PathBuf) {
    let home = scratch.0.canonicalize().unwrap();
    let support = home.join("Library/Application Support");
    fs::create_dir_all(&support).unwrap();
    let app = support.join("Olivine");
    fs::create_dir(&app).unwrap();
    fs::set_permissions(&app, fs::Permissions::from_mode(0o755)).unwrap();
    (home, app)
}

fn assert_directory_mode(path: &Path, mode: u32) {
    let metadata = fs::symlink_metadata(path).unwrap();
    assert!(metadata.is_dir(), "{}", path.display());
    assert_eq!(
        metadata.permissions().mode() & 0o7777,
        mode,
        "{}",
        path.display()
    );
}

fn private_write(path: &Path, bytes: &[u8]) {
    fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = PathBuf::from(format!(
            "/tmp/ov-{:x}-{:x}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        private_directory(&path);
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Process(Child);

impl Process {
    fn start(source: &Path) -> Self {
        let runtime = Self(
            setup(source, "serve")
                .args(["--peer", "127.0.0.1:0"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let endpoint = source.join("wallet/agent.sock");
        let until = Instant::now() + Duration::from_secs(10);
        while !fs::symlink_metadata(&endpoint).is_ok_and(|meta| meta.file_type().is_socket()) {
            assert!(
                Instant::now() < until,
                "runner did not create its authenticated endpoint"
            );
            thread::sleep(Duration::from_millis(10));
        }
        runtime
    }

    fn stop(mut self, source: &Path) {
        successful(setup(source, "stop").output().unwrap());
        assert!(self.0.wait().unwrap().success());
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Native {
    process: Process,
    input: ChildStdin,
    output: ChildStdout,
}

impl Native {
    fn open(root: &Path) -> Self {
        Self::start(setup(root, "wallet"))
    }

    fn default_home(home: &Path, loopback_proxy: Option<SocketAddr>) -> Self {
        let mut command = home_setup(home, "wallet");
        if let Some(loopback_proxy) = loopback_proxy {
            command
                .env("https_proxy", format!("http://{loopback_proxy}"))
                .env_remove("no_proxy")
                .env_remove("NO_PROXY");
        }
        Self::start(command)
    }

    fn start(mut command: Command) -> Self {
        let mut process = Process(
            command
                .arg("--app-session")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let input = process.0.stdin.take().unwrap();
        let output = process.0.stdout.take().unwrap();
        Self {
            process,
            input,
            output,
        }
    }

    fn request(&mut self, text: &str) -> String {
        self.input
            .write_all(&(text.len() as u32).to_le_bytes())
            .unwrap();
        self.input.write_all(text.as_bytes()).unwrap();
        let mut prefix = [0; 4];
        self.output.read_exact(&mut prefix).unwrap();
        let size = u32::from_le_bytes(prefix) as usize;
        assert!((1..=128 * 1024).contains(&size));
        let mut reply = vec![0; size];
        self.output.read_exact(&mut reply).unwrap();
        String::from_utf8(reply).unwrap()
    }

    fn finish(mut self) {
        drop(self.input);
        assert!(self.process.0.wait().unwrap().success());
    }
}
