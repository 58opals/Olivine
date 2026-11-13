//! Guided export and restore across two independent native authorities.

use super::{
    initialize::Temporary,
    recover::cases::pair,
    setup::{invoke, setup, start, success},
    *,
};
use olivine::{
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

    success(invoke(
        &source,
        "init",
        &["--profile", "mainnet"],
        Some(PASS),
    ));
    // Establish a known nonzero frontier before running the guided flow.
    let original_info = {
        let mut wallet = Wallet::open(&original_wallet, Profile::Mainnet).unwrap();
        wallet.unlock(PASS).unwrap();
        let info = wallet.info().unwrap();
        wallet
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
        wallet.info().unwrap()
    };
    assert_eq!(original_info.receive_next, 1);

    let original_runtime = start(&source);
    let locked = invoke(&source, "export-recovery", &export, None);
    assert_eq!(locked.status.code(), Some(1));
    assert!(String::from_utf8(locked.stderr).unwrap().contains("locked"));
    assert!(!package.exists());
    success(invoke(&source, "unlock", &[], Some(PASS)));
    success(invoke(&source, "connect", &[], None));

    let (original_context, original_id) = owner(&original_wallet);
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
    success(invoke(&destination, "stop", &[], None));
    assert!(restored_runtime.finish().status.success());
    success(invoke(&source, "stop", &[], None));
    assert!(original_runtime.finish().status.success());

    let mut wallet = Wallet::open(&restored_wallet, Profile::Mainnet).unwrap();
    wallet.unlock(NEW_PHRASE).unwrap();
    let restored_info = wallet.info().unwrap();
    assert_eq!(restored_info.account_id, original_info.account_id);
    assert_eq!(restored_info.receive_next, original_info.receive_next);
    assert!(restored_info.restricted && !restored_info.authority_history_complete);
}
