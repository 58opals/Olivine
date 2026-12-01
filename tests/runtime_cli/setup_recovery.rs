//! Guided export and restore across two independent native authorities.

use super::{
    initialize::{Temporary, hex},
    recover::cases::pair,
    setup::{init_wallet, invoke, setup, start, stop_runtime, success, unlock_wallet},
    *,
};
use olivine::{
    cashaddr::{self, Network},
    runtime_client::{self, OwnerContext},
    wallet::{ReadRequest, Wallet},
};

const RECOVERY_PHRASE: &[u8] = b"public guided recovery package fixture";
const NEW_PHRASE: &[u8] = b"public guided restored wallet fixture";

fn owner(directory: &Path) -> (OwnerContext, [u8; 16]) {
    let status = runtime_client::inspect_owner(directory, Profile::Mainnet)
        .unwrap()
        .into_owner_status()
        .unwrap();
    assert_eq!(status.process_state, wire::ProcessState::Unlocked);
    let wallet_id = status.wallet_id.unwrap();
    (
        OwnerContext::Unlocked {
            wallet_id,
            recovery_generation: status.recovery_generation.unwrap(),
        },
        wallet_id,
    )
}

fn request(directory: &Path, context: OwnerContext, command: wire::Command) -> Vec<u8> {
    let reply = runtime_client::owner_request(
        directory,
        Profile::Mainnet,
        context,
        wire::Request {
            id: wire::CorrelationId::new("guided-recovery").unwrap(),
            command,
        },
    )
    .unwrap();
    assert!(reply.error().is_none(), "{:?}", reply.error());
    reply.into_public_json().unwrap()
}

fn verify_address(directory: &Path, role: &str, context: OwnerContext, params: &str) -> Output {
    let mut args = runtime_arguments(role, "mainnet", directory);
    args.extend([
        "--method".into(),
        "verify_recovered_receive_address".into(),
        "--params".into(),
        params.into(),
    ]);
    match context {
        OwnerContext::Locked => args.push("--locked".into()),
        OwnerContext::Unlocked {
            wallet_id,
            recovery_generation,
        } => args.extend([
            "--wallet-id".into(),
            hex(&wallet_id).into(),
            "--recovery-generation".into(),
            hex(&recovery_generation).into(),
        ]),
    }
    Process::spawn(command(&args)).finish()
}

fn assert_usage(output: Output) {
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        b"invalid runtime arguments; use 'olivine runtime --help'\n"
    );
}

fn assert_unavailable(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, UNAVAILABLE);
    assert!(output.stderr.is_empty());
}

#[test]
fn restore_words_requires_explicit_protected_input_outside_terminal() {
    let root = Temporary::new();
    let destination = root.0.join("restored");
    let words = format!("{}art", "abandon ".repeat(23));
    let input = pair(words.as_bytes(), NEW_PHRASE);
    let terminal = ["--profile", "mainnet"];
    let protected = ["--profile", "mainnet", "--passphrase-stdin"];

    let default = invoke(&destination, "restore-words", &terminal, Some(&input));
    assert_eq!(default.status.code(), Some(1));
    let expected: &[u8] = if cfg!(target_os = "macos") {
        b"On macOS, open Olivine.app to restore recovery words, or use --passphrase-stdin with a protected FIFO.\n"
    } else {
        b"Use an owner-controlled Terminal for recovery words.\n"
    };
    assert_eq!(default.stderr, expected);
    assert!(default.stdout.is_empty());
    assert!(!destination.exists());

    let file = root.0.join("framed-input");
    fs::write(&file, &input).unwrap();
    let mut command = setup(&destination, "restore-words", &protected);
    command.stdin(fs::File::open(file).unwrap());
    let redirected = Process::spawn(command).finish();
    assert_eq!(redirected.status.code(), Some(1));
    assert!(redirected.stdout.is_empty());
    assert!(!destination.exists());

    let invalid = pair(words.replace("art", "abandon").as_bytes(), NEW_PHRASE);
    for input in [&invalid[..], &input[..input.len() - 1]] {
        let refused = invoke(&destination, "restore-words", &protected, Some(input));
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert!(!destination.exists());
    }

    let parent = root.0.join(
        "Library/Application Support/Olivine/Wallets/Recovered from the original installation",
    );
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&parent)
        .unwrap();
    let destination = parent
        .canonicalize()
        .unwrap()
        .join("Recovered Mainnet Wallet");
    assert!(destination.as_os_str().len() > 108);
    let result = success(invoke(
        &destination,
        "restore-words",
        &protected,
        Some(&input),
    ));
    assert_eq!(
        result,
        b"Restored a locked, restricted wallet. Discovery and prior authority history are incomplete.\n\
          First receive address (derived): bitcoincash:qzlpu4vqftmmufrt2zvh8v2l8kskjuwllcmx6mydzm\n\
          First change address (derived): bitcoincash:qq7aetu4lpkgr8ltsguwf7d2zs92gnq6ts5rg7dcwn\n"
    );

    let snapshot = destination.join("wallet/wallet.oliv");
    let before = fs::read(&snapshot).unwrap();
    let refused = invoke(&destination, "serve", &["--peer", "127.0.0.1:0"], None);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert_eq!(
        refused.stderr,
        b"The setup path is too long for the local socket. Choose a shorter --directory path.\n"
    );
    assert_eq!(fs::read(&snapshot).unwrap(), before);
    for socket in ["wallet/owner.sock", "wallet/agent.sock"] {
        assert_eq!(
            fs::symlink_metadata(destination.join(socket))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }
}

#[test]
fn restore_saved_words_requires_a_protected_pipe_and_authenticated_backup() {
    use std::io::Seek as _;

    let root = Temporary::new();
    let destination = root.0.join("restored");
    let pairing = root.0.join("pairing");
    let backup = root.0.join("saved");
    for directory in [&pairing, &backup] {
        fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
    }
    let invitation = format!("01{}", "11".repeat(32));
    let arguments = [
        "--pairing-directory",
        pairing.to_str().unwrap(),
        "--backup-directory",
        backup.to_str().unwrap(),
        "--invitation",
        &invitation,
    ];
    let action = "restore-saved-words";
    let input = pair(RECOVERY_PHRASE, NEW_PHRASE);
    let refuse = |output: Output, reason: &str| {
        assert_eq!(output.status.code(), Some(1), "{:?}", output.stderr);
        assert!(output.stdout.is_empty());
        let stderr = std::str::from_utf8(&output.stderr).unwrap();
        assert!(stderr.contains(reason), "{stderr}");
        assert!(!destination.exists());
    };

    let input_path = root.0.join("framed-input");
    private_file(&input_path, &input);
    let mut file = fs::File::open(&input_path).unwrap();
    let mut redirected = setup(&destination, action, &arguments);
    redirected.stdin(file.try_clone().unwrap());
    refuse(
        Process::spawn(redirected).finish(),
        "protected restore input pipe",
    );
    assert_eq!(file.stream_position().unwrap(), 0);

    for frame in [&[][..], &input[..input.len() - 1]] {
        refuse(
            invoke(&destination, action, &arguments, Some(frame)),
            "protected restore input pipe",
        );
    }
    refuse(
        invoke(&destination, action, &arguments, Some(&input)),
        "Could not authenticate a BIP39 backup for this request.",
    );
    assert!(fs::read_dir(pairing).unwrap().next().is_none());
    assert!(fs::read_dir(backup).unwrap().next().is_none());
}

#[cfg(target_os = "macos")]
#[test]
fn mac_recovery_guides_backup_to_the_selected_wallet_and_sweep_to_fifo() {
    let root = Temporary::new();
    let named = root.0.join("Named wallet");
    let destination = root.0.join("Never created");
    init_wallet(&named, Profile::Mainnet);
    let snapshot = named.join("wallet/wallet.oliv");
    let before = fs::read(&snapshot).unwrap();

    let backup = invoke(&named, "backup-words", &[], Some(PASS));
    assert_eq!(backup.status.code(), Some(1));
    assert!(backup.stdout.is_empty());
    assert_eq!(backup.stderr, b"On macOS, open the selected wallet in Olivine.app and choose Back up recovery words. For a custom wallet location, run 'olivine setup wallet --print-url --directory ABS' with the parent of the wallet directory.\n");

    let restore = invoke(
        &destination,
        "restore",
        &[
            "--profile",
            "mainnet",
            "--recovery-package",
            named.join("missing.oliv").to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(restore.status.code(), Some(1));
    assert!(restore.stdout.is_empty());
    assert!(
        String::from_utf8(restore.stderr)
            .unwrap()
            .contains("protected restore input pipe")
    );

    let sweep = [
        "--peer",
        "127.0.0.1:1",
        "--destination",
        destination.to_str().unwrap(),
    ];
    let framed = pair(PASS, NEW_PHRASE);
    let denied = invoke(&named, "recovery-sweep", &sweep, Some(&framed));
    assert_eq!(denied.status.code(), Some(1));
    assert!(denied.stdout.is_empty());
    assert_eq!(denied.stderr, b"On macOS, use --passphrase-stdin and provide the recovery sweep passphrases through a protected FIFO.\n");

    let prepare = [&sweep[..], &["--passphrase-stdin"]].concat();
    let read = [
        "--peer",
        "127.0.0.1:1",
        "--operation-id",
        "01010101010101010101010101010101",
        "--passphrase-stdin",
    ];
    for (arguments, input) in [(&prepare[..], &framed[..]), (&read[..], PASS)] {
        let refused = invoke(&named, "recovery-sweep", arguments, Some(input));
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert!(
            String::from_utf8(refused.stderr)
                .unwrap()
                .contains("Select a restricted backup restore")
        );
        assert!(!destination.exists());
    }
    assert_eq!(fs::read(snapshot).unwrap(), before);
}

#[cfg(target_os = "linux")]
#[test]
fn terminal_guard_supervisor_rejects_redirected_input() {
    use std::io::Seek as _;

    let root = Temporary::new();
    let path = root.0.join("terminal-input");
    fs::write(&path, b"harmless input\n").unwrap();
    let mut source = fs::File::open(&path).unwrap();
    let mut args = vec![
        "setup".into(),
        "--terminal-guard-supervisor".into(),
        "backup-words".into(),
        "--directory".into(),
        root.0.join("wallet").into_os_string(),
    ];
    let result = command(&args)
        .stdin(source.try_clone().unwrap())
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert_eq!(
        result.stderr,
        "Enter the passphrase privately in Terminal. Use 16–1024 bytes.\n".as_bytes()
    );
    assert_eq!(source.stream_position().unwrap(), 0);
    args.push("extra".into());
    let usage = command(&args).output().unwrap();
    assert_eq!(usage.status.code(), Some(2));
    assert!(usage.stdout.is_empty());
}

#[test]
fn prove_words_requires_explicit_protected_input_before_proof_validation() {
    let root = Temporary::new();
    let destination = root.0.join("restored");
    let words = format!("{}art", "abandon ".repeat(23));
    let input = pair(words.as_bytes(), NEW_PHRASE);
    success(invoke(
        &destination,
        "restore-words",
        &["--profile", "mainnet", "--passphrase-stdin"],
        Some(&input),
    ));
    let snapshot = destination.join("wallet/wallet.oliv");
    let before = fs::read(&snapshot).unwrap();
    let pairing = root.0.join("pairing");
    let proof = [
        "--pairing-directory",
        pairing.to_str().unwrap(),
        "--invitation",
        "invalid",
        "--signed-request",
        "invalid",
    ];
    let protected = [&proof[..], &["--passphrase-stdin"]].concat();
    let refuse = |output: Output, status, reason| {
        assert_eq!(output.status.code(), Some(status));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(reason), "{stderr}");
    };
    refuse(
        invoke(&destination, "prove-recovery-words", &proof, Some(&input)),
        1,
        if cfg!(target_os = "macos") {
            "On macOS, use --passphrase-stdin and provide the recovery words and passphrases through a protected FIFO."
        } else {
            "Use an owner-controlled Terminal for recovery words."
        },
    );
    let mut child = command(&[
        "setup".into(),
        "--terminal-guard-child".into(),
        "prove-recovery-words".into(),
        "--directory".into(),
        destination.as_os_str().to_owned(),
    ]);
    child.args(&protected);
    refuse(
        Process::spawn(child).finish(),
        2,
        "Invalid setup arguments.",
    );
    let file = root.0.join("framed-input");
    private_file(&file, &input);
    let mut redirected = setup(&destination, "prove-recovery-words", &protected);
    redirected.stdin(fs::File::open(file).unwrap());
    refuse(Process::spawn(redirected).finish(), 1, "protected");
    refuse(
        invoke(
            &destination,
            "prove-recovery-words",
            &protected,
            Some(&input[..input.len() - 1]),
        ),
        1,
        "protected",
    );
    refuse(
        invoke(
            &destination,
            "prove-recovery-words",
            &protected,
            Some(&input),
        ),
        1,
        "Could not verify the recovery words for this receive request.",
    );
    assert_eq!(fs::read(snapshot).unwrap(), before);
    assert!(!pairing.exists());
}

#[test]
fn guided_recovery_preserves_source_and_restores_restricted_without_grants() {
    let root = Temporary::new();
    let source = root.0.join("original");
    let destination = root.0.join("restored");
    let original_wallet = source.join("wallet");
    let package = original_wallet.join("recovery.oliv");
    let export = ["--filename", "recovery.oliv"];
    let restore = [
        "--profile",
        "mainnet",
        "--recovery-package",
        package.to_str().unwrap(),
    ];

    init_wallet(&source, Profile::Mainnet);
    // Establish a known nonzero frontier before running the guided flow.
    let (original_info, first_receive) = {
        let mut wallet = Wallet::open(&original_wallet, Profile::Mainnet).unwrap();
        wallet.unlock(PASS).unwrap();
        let info = wallet.info().unwrap();
        let first_receive = wallet
            .receive(
                info.account_id,
                Profile::Mainnet,
                [0x41; 32],
                olivine::contextual::Clock::Healthy(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                ),
            )
            .unwrap();
        (wallet.info().unwrap(), first_receive)
    };
    assert_eq!(original_info.receive_next, 1);

    let original_runtime = start(&source);
    let locked = invoke(&source, "export-recovery", &export, None);
    assert_eq!(locked.status.code(), Some(1));
    assert!(String::from_utf8(locked.stderr).unwrap().contains("locked"));
    assert!(!package.exists());
    unlock_wallet(&source);
    success(invoke(&source, "connect", &[], None));

    let (original_context, original_id) = owner(&original_wallet);
    let params = |wallet_id: [u8; 16],
                  account_id: [u8; 16],
                  child_index: &str,
                  expected_address: &str| {
        format!(
            r#"{{"wallet_id":"{}","account_id":"{}","child_index":"{child_index}","expected_address":"{expected_address}"}}"#,
            hex(&wallet_id),
            hex(&account_id),
        )
    };
    let account = original_info.account_id;
    let verified = params(original_id, account, "0", &first_receive.address);
    assert_unavailable(verify_address(
        &original_wallet,
        "owner",
        original_context,
        &verified,
    ));
    let original_grants = request(
        &original_wallet,
        original_context,
        wire::Command::Read(ReadRequest::ListIntegrations {
            wallet_id: original_id,
        }),
    );
    assert!(
        String::from_utf8(original_grants)
            .unwrap()
            .contains("\"credential_generation\":\"1\"")
    );
    let original_policy = request(
        &original_wallet,
        original_context,
        wire::Command::Read(ReadRequest::ListAccounts {
            wallet_id: original_id,
        }),
    );
    assert!(
        String::from_utf8(original_policy)
            .unwrap()
            .contains("\"policy\":\"approvalRequired\"")
    );

    let source_files = [
        original_wallet.join("wallet.oliv"),
        original_wallet.join("owner.bootstrap"),
        source.join("headers.dat"),
    ];
    let before = source_files.each_ref().map(|file| fs::read(file).unwrap());
    let exported = success(invoke(
        &source,
        "export-recovery",
        &export,
        Some(RECOVERY_PHRASE),
    ));
    assert!(
        String::from_utf8(exported)
            .unwrap()
            .contains("wallet/recovery.oliv")
    );
    assert_eq!(
        fs::symlink_metadata(&package).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        source_files.each_ref().map(|file| fs::read(file).unwrap()),
        before
    );
    let package_bytes = fs::read(&package).unwrap();
    let check_saved_file = |phrase: &[u8]| {
        let args = [
            "runtime".into(),
            "verify-recovery".into(),
            "--profile".into(),
            "mainnet".into(),
            "--recovery-package".into(),
            package.as_os_str().to_owned(),
            "--wallet-id".into(),
            hex(&original_id).into(),
            "--account-id".into(),
            hex(&account).into(),
            "--child-index".into(),
            "0".into(),
            "--expected-address".into(),
            first_receive.address.clone().into(),
        ];
        let mut cmd = command(&args);
        cmd.stdin(Stdio::piped());
        let mut process = Process::spawn(cmd);
        process
            .child
            .stdin
            .take()
            .unwrap()
            .write_all(phrase)
            .unwrap();
        process.finish()
    };
    let checked = check_saved_file(RECOVERY_PHRASE);
    assert!(checked.status.success());
    assert!(checked.stderr.is_empty());
    assert_eq!(
        checked.stdout,
        format!(
            "{{\"ok\":true,\"data\":{{\"address_matches\":true,\"package_sha256\":\"{}\"}}}}\n",
            hex(&olivine::hash::sha256(&package_bytes))
        )
        .as_bytes()
    );
    assert_unavailable(check_saved_file(PASS));
    assert!(!destination.exists());
    assert_eq!(fs::read(&package).unwrap(), package_bytes);

    let rejected = invoke(
        &destination,
        "restore",
        &restore,
        Some(&pair(PASS, NEW_PHRASE)),
    );
    assert_eq!(rejected.status.code(), Some(1));
    assert!(
        String::from_utf8(rejected.stderr)
            .unwrap()
            .contains("authenticate")
    );
    assert!(!destination.exists());

    // Deliberately keep stdin open. Rejection of an existing root must
    // finish without waiting for input or modifying the wallet.
    let mut existing = setup(&source, "restore", &restore);
    existing.stdin(Stdio::piped());
    let mut existing = Process::spawn(existing);
    let held_stdin = existing.child.stdin.take().unwrap();
    let rejected = existing.finish();
    drop(held_stdin);
    assert_eq!(rejected.status.code(), Some(1));
    assert!(
        String::from_utf8(rejected.stderr)
            .unwrap()
            .contains("new setup directory")
    );
    assert_eq!(
        source_files.each_ref().map(|file| fs::read(file).unwrap()),
        before
    );

    let restored = success(invoke(
        &destination,
        "restore",
        &restore,
        Some(&pair(RECOVERY_PHRASE, NEW_PHRASE)),
    ));
    assert!(
        String::from_utf8(restored)
            .unwrap()
            .contains("locked, restricted")
    );
    assert_eq!(fs::read(&package).unwrap(), package_bytes);
    let restored_wallet = destination.join("wallet");
    assert_ne!(
        fs::read(restored_wallet.join("owner.bootstrap")).unwrap(),
        before[1]
    );
    assert!(
        fs::read_dir(destination.join("clients"))
            .unwrap()
            .next()
            .is_none()
    );

    let restored_runtime = start(&destination);
    let locked = runtime_client::inspect_owner(&restored_wallet, Profile::Mainnet)
        .unwrap()
        .into_owner_status()
        .unwrap();
    assert_eq!(locked.process_state, wire::ProcessState::Locked);
    assert_usage(verify_address(
        &restored_wallet,
        "owner",
        OwnerContext::Locked,
        &verified,
    ));
    success(invoke(&destination, "unlock", &[], Some(NEW_PHRASE)));
    let status = String::from_utf8(success(invoke(&destination, "status", &[], None))).unwrap();
    assert!(status.contains("restricted"));
    assert!(status.contains("authority history is incomplete"));
    assert_eq!(
        invoke(&destination, "connect", &[], None).status.code(),
        Some(1)
    );
    assert!(
        fs::read_dir(destination.join("clients"))
            .unwrap()
            .next()
            .is_none()
    );
    let (restored_context, restored_id) = owner(&restored_wallet);
    assert_eq!(restored_id, original_id);
    assert_ne!(restored_context, original_context);
    let snapshot = fs::read(restored_wallet.join("wallet.oliv")).unwrap();
    let read_frontiers = || {
        request(
            &restored_wallet,
            restored_context,
            wire::Command::Read(ReadRequest::GetAllocationFrontiers {
                wallet_id: restored_id,
            }),
        )
    };
    let frontiers = read_frontiers();
    let recovered_address = success(verify_address(
        &restored_wallet,
        "owner",
        restored_context,
        &verified,
    ));
    assert_eq!(
        recovered_address,
        format!(
            concat!(
                r#"{{"ok":true,"data":{{"wallet_id":"{}","account_id":"{}","network":1,"child_index":"0","address":"{}"}}}}"#,
                "\n"
            ),
            hex(&restored_id),
            hex(&account),
            first_receive.address,
        )
        .into_bytes()
    );
    let address_hash = cashaddr::decode(Network::Mainnet, &first_receive.address).unwrap();
    let mut unrelated_hash = address_hash;
    unrelated_hash[0] ^= 1;
    let wrong_address = cashaddr::encode(Network::Mainnet, &unrelated_hash);
    for refused in [
        params(account, account, "0", &first_receive.address),
        params(restored_id, restored_id, "0", &first_receive.address),
        params(restored_id, account, "1", &first_receive.address),
        params(restored_id, account, "0", &wrong_address),
    ] {
        assert_unavailable(verify_address(
            &restored_wallet,
            "owner",
            restored_context,
            &refused,
        ));
    }
    let wrong_network = cashaddr::encode(Network::Chipnet, &address_hash);
    for invalid in [
        params(restored_id, account, "0", &wrong_network),
        params(restored_id, account, "0", "bitcoincash:invalid"),
        params(restored_id, account, "01", &first_receive.address),
    ] {
        assert_usage(verify_address(
            &restored_wallet,
            "owner",
            restored_context,
            &invalid,
        ));
    }
    assert_usage(verify_address(
        &restored_wallet,
        "agent",
        restored_context,
        &verified,
    ));
    assert_eq!(read_frontiers(), frontiers);
    assert_eq!(
        success(invoke(&destination, "status", &[], None)),
        status.as_bytes()
    );
    assert_eq!(
        fs::read(restored_wallet.join("wallet.oliv")).unwrap(),
        snapshot
    );
    let restored_grants = request(
        &restored_wallet,
        restored_context,
        wire::Command::Read(ReadRequest::ListIntegrations {
            wallet_id: restored_id,
        }),
    );
    assert_eq!(
        restored_grants,
        b"{\"ok\":true,\"data\":{\"integrations\":[]}}"
    );
    let restored_policy = request(
        &restored_wallet,
        restored_context,
        wire::Command::Read(ReadRequest::ListAccounts {
            wallet_id: restored_id,
        }),
    );
    assert!(
        String::from_utf8(restored_policy)
            .unwrap()
            .contains("\"policy\":\"approvalRequired\"")
    );
    stop_runtime(&destination, restored_runtime);
    stop_runtime(&source, original_runtime);

    let mut wallet = Wallet::open(&restored_wallet, Profile::Mainnet).unwrap();
    wallet.unlock(NEW_PHRASE).unwrap();
    let restored_info = wallet.info().unwrap();
    assert_eq!(restored_info.account_id, original_info.account_id);
    assert_eq!(restored_info.receive_next, original_info.receive_next);
    assert!(restored_info.restricted && !restored_info.authority_history_complete);
}
