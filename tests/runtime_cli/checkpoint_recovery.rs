//! Artifact-only recovery through the shipped CLI and independent owner processes.

use super::{
    initialize::Temporary,
    mcp::{Bridge, Value, call_tool, fixture, member, string},
    recover::cases::pair,
    setup::{invoke, setup, start, success},
    *,
};
use olivine::{
    runtime_client::{self, OwnerContext},
    wallet::{OperationSelector, ReadRequest, ReceiveRequest},
};
use std::fmt::Write as _;

const PROFILE: Profile = Profile::Mainnet;
const PACKAGE_PHRASE: &[u8] = b"public final recovery checkpoint fixture";
const RESTORED_PHRASE: &[u8] = b"public restored checkpoint vault fixture";
const OWNER_REQUEST: [u8; 32] = [0x41; 32];
const INTEGRATION_REQUEST: &str =
    "4242424242424242424242424242424242424242424242424242424242424242";

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(output, "{byte:02x}").unwrap();
    }
    output
}

fn context(wallet: &Path, state: wire::ProcessState) -> wire::OwnerStatus {
    let result = runtime_client::inspect_owner(wallet, PROFILE)
        .unwrap()
        .into_owner_status()
        .unwrap();
    assert_eq!(result.process_state, state);
    result
}

fn owner_call(wallet: &Path, context: OwnerContext, command: wire::Command) -> wire::Reply {
    runtime_client::owner_request(
        wallet,
        PROFILE,
        context,
        wire::Request {
            id: wire::CorrelationId::new("checkpoint-recovery").unwrap(),
            command,
        },
    )
    .unwrap()
}

fn owner_data(wallet: &Path, context: OwnerContext, command: wire::Command) -> String {
    let reply = owner_call(wallet, context, command);
    assert!(reply.error().is_none(), "{:?}", reply.error());
    String::from_utf8(reply.into_public_json().unwrap()).unwrap()
}

fn bridge(state: &Path, client: &str) -> Bridge {
    let mut command = setup(state, "mcp", &["--client", client]);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut bridge = Bridge::spawn(command);
    bridge.initialize(member(&fixture(), "frames"));
    bridge
}

fn receive(bridge: &mut Bridge, wallet_id: &str, account_id: &str, key: &str) -> (String, String) {
    let parameters = format!(
        r#"{{"wallet_id":"{wallet_id}","account_id":"{account_id}","request_key":"{key}"}}"#
    );
    let reply = call_tool(bridge, "receive", "create_receive_request", &parameters);
    let content = member(member(&reply, "result"), "structuredContent");
    assert_eq!(member(content, "ok"), &Value::Bool(true));
    let operation = member(member(content, "data"), "operation");
    (
        string(operation, "operation_id").into(),
        string(operation, "address").into(),
    )
}

fn point(output: Vec<u8>) -> String {
    let text = String::from_utf8(output).unwrap();
    let point = text
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("Recovery point "))
        .and_then(|line| line.strip_suffix('.'))
        .expect("seal prints a recovery point first");
    assert_eq!(point.len(), 64);
    assert!(
        point
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    point.into()
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

fn owner_challenge(wallet: &Path) -> (UnixStream, Hello, wire::WireChallenge) {
    let mut stream = UnixStream::connect(wallet.join("owner.sock")).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let hello = Hello {
        principal_id: [0; 16],
        credential_generation: 1,
        client_nonce: [0x19; 32],
    };
    write_frame(
        &mut stream,
        wire::encode_auth(&AuthMessage::Hello(hello.clone()))
            .unwrap()
            .as_bytes(),
    );
    let AuthMessage::Challenge(challenge) =
        wire::decode_auth(&read_frame(&mut stream), AuthRole::Owner).unwrap()
    else {
        panic!("expected an authenticated owner challenge")
    };
    (stream, hello, challenge)
}

fn expected_owner(status: wire::OwnerStatus) -> ExpectedServer {
    ExpectedServer::unlocked_owner(
        PROFILE,
        status.wallet_id.unwrap(),
        status.recovery_generation.unwrap(),
    )
    .unwrap()
}

fn old_owner_is_refused(wallet: &Path, key: &[u8; 32], status: wire::OwnerStatus) {
    let (_, hello, challenge) = owner_challenge(wallet);
    assert!(wire::answer_challenge(key, &hello, &expected_owner(status), &challenge).is_err());
}

fn activate_without_confirmation(
    wallet: &Path,
    status: wire::OwnerStatus,
    params: &str,
) -> Vec<u8> {
    let key = fs::read(wallet.join("owner.bootstrap"))
        .unwrap()
        .try_into()
        .unwrap();
    let (mut stream, hello, challenge) = owner_challenge(wallet);
    let proof = wire::answer_challenge(&key, &hello, &expected_owner(status), &challenge).unwrap();
    write_frame(
        &mut stream,
        wire::encode_auth(&AuthMessage::Authenticate(proof))
            .unwrap()
            .as_bytes(),
    );
    assert_eq!(read_frame(&mut stream), br#"{"version":1,"type":"ready"}"#);
    raw_call(&mut stream, "activate_recovery", params)
}

fn old_integration_read(
    wallet: &Path,
    wallet_id: &str,
    generation: &str,
    binding: &[u8],
    key: &[u8],
) -> Output {
    let credential_generation = u64::from_le_bytes(binding[16..24].try_into().unwrap());
    let mut command = command(&[
        "runtime".into(),
        "agent".into(),
        "--profile".into(),
        "mainnet".into(),
        "--state-dir".into(),
        wallet.as_os_str().to_owned(),
        "--wallet-id".into(),
        wallet_id.into(),
        "--recovery-generation".into(),
        generation.into(),
        "--method".into(),
        "list_wallets".into(),
    ]);
    command
        .env("OLIVINE_INTEGRATION_ID", hex(&binding[..16]))
        .env(
            "OLIVINE_CREDENTIAL_GENERATION",
            credential_generation.to_string(),
        )
        .env("OLIVINE_CREDENTIAL_KEY", hex(key));
    Process::spawn(command).finish()
}

#[test]
fn final_checkpoint_restores_without_the_source_and_replays_authoritative_history() {
    let root = Temporary::new();
    let root_path = root.0.canonicalize().unwrap();
    let source = root_path.join("source");
    let destination = root_path.join("restored");
    let source_wallet = source.join("wallet");
    let restored_wallet = destination.join("wallet");
    let artifact = root_path.join("checkpoint.oliv");
    let resumed = root_path.join("resumed.oliv");
    success(invoke(
        &source,
        "init",
        &["--profile", "mainnet"],
        Some(PASS),
    ));

    // A nonempty contextual graph distinguishes restoring the artifact's store
    // from initializing a new store at the profile checkpoint.
    let headers = bytes(include_str!(
        "../fixtures/mainnet-970882-970892.headers.hex"
    ));
    let next = bytes(include_str!("../fixtures/mainnet-970893-970900.hex"));
    let context_headers = headers.as_chunks::<80>().0;
    let historical = next.as_chunks::<80>().0;
    {
        let mut store =
            ChainStore::open(&source.join("headers.dat"), PROFILE, context_headers).unwrap();
        assert_eq!(
            store.replay_batch(historical).unwrap().added,
            historical.len()
        );
    }
    let source_runtime = start(&source);
    success(invoke(&source, "unlock", &[], Some(PASS)));
    let original = context(&source_wallet, wire::ProcessState::Unlocked);
    let wallet_id = original.wallet_id.unwrap();
    let generation = original.recovery_generation.unwrap();
    let unlocked = OwnerContext::Unlocked {
        wallet_id,
        recovery_generation: generation,
    };
    let old_owner_key: [u8; 32] = fs::read(source_wallet.join("owner.bootstrap"))
        .unwrap()
        .try_into()
        .unwrap();

    let frontiers = || wire::Command::Read(ReadRequest::GetAllocationFrontiers { wallet_id });
    let initial = owner_data(&source_wallet, unlocked, frontiers());
    let account_field = initial.split_once(r#""account_id":""#).unwrap().1;
    let account_id: [u8; 16] = bytes(account_field.split_once('"').unwrap().0)
        .try_into()
        .unwrap();
    let owner_receive = || {
        wire::Command::Receive(ReceiveRequest {
            wallet_id,
            account_id,
            profile: PROFILE,
            request_key: OWNER_REQUEST,
        })
    };
    let first = owner_data(&source_wallet, unlocked, owner_receive());
    success(invoke(
        &source,
        "connect",
        &["--client", "old", "--scope", "receive"],
        None,
    ));
    let old_binding = fs::read(source.join("clients/old/connection")).unwrap();
    let old_key = fs::read(source.join("clients/old/credential")).unwrap();
    assert_eq!(old_binding.len(), 56);
    assert_eq!(old_key.len(), 32);
    let mut old_bridge = bridge(&source, "old");
    let (old_operation_id, old_address) = receive(
        &mut old_bridge,
        &hex(&wallet_id),
        &hex(&account_id),
        INTEGRATION_REQUEST,
    );
    old_bridge.close_input();
    old_bridge.finish(0, b"");
    let old_operation = || {
        wire::Command::Read(ReadRequest::GetOperation {
            wallet_id,
            selector: OperationSelector::ById(bytes(&old_operation_id).try_into().unwrap()),
        })
    };
    let integration_history = owner_data(&source_wallet, unlocked, old_operation());
    let old_integration_before = old_integration_read(
        &source_wallet,
        &hex(&wallet_id),
        &hex(&generation),
        &old_binding,
        &old_key,
    );
    assert!(old_integration_before.status.success());
    let source_frontiers = owner_data(&source_wallet, unlocked, frontiers());
    assert!(source_frontiers.contains(r#""receive_next":"2""#));
    success(invoke(&source, "stop", &[], None));
    assert!(source_runtime.finish().status.success());

    let sealed = point(success(invoke(
        &source,
        "seal-recovery",
        &["--output", artifact.to_str().unwrap()],
        Some(&pair(PASS, PACKAGE_PHRASE)),
    )));
    assert_eq!(
        fs::symlink_metadata(&artifact).unwrap().mode() & 0o777,
        0o600
    );
    let source_files = [
        source_wallet.join("wallet.oliv"),
        source_wallet.join("owner.bootstrap"),
        source.join("headers.dat"),
        artifact.clone(),
    ];
    let before = source_files.each_ref().map(|path| fs::read(path).unwrap());
    let retired = invoke(&source, "serve", &["--peer", "127.0.0.1:0"], None);
    assert_eq!(retired.status.code(), Some(1));
    assert!(retired.stdout.is_empty());
    let guidance = String::from_utf8(retired.stderr).unwrap();
    assert!(guidance.contains("retired"), "{guidance}");
    assert!(guidance.contains("setup restore-checkpoint"));
    assert!(guidance.contains("setup resume-sealed-recovery"));
    assert!(!guidance.contains("recover-endpoints"));
    assert!(!source_wallet.join("owner.sock").exists());
    assert!(!source_wallet.join("agent.sock").exists());
    assert_eq!(
        source_files.each_ref().map(|path| fs::read(path).unwrap()),
        before
    );
    let resume = |path: &Path| {
        invoke(
            &source,
            "resume-sealed-recovery",
            &["--output", path.to_str().unwrap()],
            Some(PACKAGE_PHRASE),
        )
    };
    let released = fs::read(&artifact).unwrap();
    assert_eq!(point(success(resume(&artifact))), sealed);
    assert_eq!(fs::read(&artifact).unwrap(), released);
    assert_eq!(point(success(resume(&resumed))), sealed);
    let tampered = root_path.join("tampered.oliv");
    let mut corrupt = fs::read(&resumed).unwrap();
    *corrupt.last_mut().unwrap() ^= 1;
    private_file(&tampered, &corrupt);
    refused(resume(&tampered));
    assert_eq!(fs::read(&tampered).unwrap(), corrupt);

    let internal = root_path.join("terminal.oliv");
    private_file(
        &internal,
        &fs::read(source_wallet.join("wallet.oliv")).unwrap(),
    );
    // The source is stopped. Remove only these test-owned inputs so the
    // restore command has just the resumed artifact and its expected point.
    fs::remove_dir_all(&source).unwrap();
    fs::remove_file(&artifact).unwrap();
    assert!(!source.exists() && !artifact.exists());
    let retained_artifact = fs::read(&resumed).unwrap();
    let truncated = root_path.join("truncated.oliv");
    private_file(
        &truncated,
        &retained_artifact[..retained_artifact.len() - 1],
    );
    let phrase_input = pair(PACKAGE_PHRASE, RESTORED_PHRASE);
    let wrong_phrase = pair(PASS, RESTORED_PHRASE);
    let restore = |profile: &str, package: &Path, point: &str, input: &[u8]| {
        invoke(
            &destination,
            "restore-checkpoint",
            &[
                "--profile",
                profile,
                "--package",
                package.to_str().unwrap(),
                "--point",
                point,
            ],
            Some(input),
        )
    };
    let wrong_point = (if sealed.starts_with('0') { "1" } else { "0" }).to_owned() + &sealed[1..];
    for (profile, package, point, input) in [
        (
            "mainnet",
            &resumed,
            wrong_point.as_str(),
            phrase_input.as_slice(),
        ),
        (
            "chipnet",
            &resumed,
            sealed.as_str(),
            phrase_input.as_slice(),
        ),
        (
            "mainnet",
            &resumed,
            sealed.as_str(),
            wrong_phrase.as_slice(),
        ),
        (
            "mainnet",
            &tampered,
            sealed.as_str(),
            phrase_input.as_slice(),
        ),
        (
            "mainnet",
            &truncated,
            sealed.as_str(),
            phrase_input.as_slice(),
        ),
        (
            "mainnet",
            &internal,
            sealed.as_str(),
            phrase_input.as_slice(),
        ),
    ] {
        refused(restore(profile, package, point, input));
        assert!(!destination.exists());
    }
    success(restore("mainnet", &resumed, &sealed, &phrase_input));
    assert_eq!(fs::read(&resumed).unwrap(), retained_artifact);
    let restored_files = [
        "wallet/wallet.oliv",
        "wallet/owner.bootstrap",
        "headers.dat",
    ];
    let restored_before = restored_files.map(|name| fs::read(destination.join(name)).unwrap());
    refused(restore("mainnet", &resumed, &sealed, &phrase_input));
    assert_eq!(
        restored_files.map(|name| fs::read(destination.join(name)).unwrap()),
        restored_before
    );
    assert!(
        fs::read_dir(destination.join("clients"))
            .unwrap()
            .next()
            .is_none()
    );

    let restored_runtime = start(&destination);
    let locked = context(&restored_wallet, wire::ProcessState::Locked);
    assert_eq!((locked.wallet_id, locked.recovery_generation), (None, None));
    success(invoke(&destination, "unlock", &[], Some(RESTORED_PHRASE)));
    let restored = context(&restored_wallet, wire::ProcessState::Unlocked);
    assert_eq!(
        (restored.wallet_id, restored.recovery_generation),
        (Some(wallet_id), Some(generation))
    );
    old_owner_is_refused(&restored_wallet, &old_owner_key, restored);
    assert_eq!(
        owner_data(&restored_wallet, unlocked, frontiers()),
        source_frontiers
    );
    assert_eq!(
        owner_data(&restored_wallet, unlocked, old_operation()),
        integration_history
    );

    let status = String::from_utf8(success(invoke(&destination, "status", &[], None))).unwrap();
    assert!(status.contains(&sealed));
    let pending = fs::read(restored_wallet.join("wallet.oliv")).unwrap();
    refused(invoke(
        &destination,
        "connect",
        &["--client", "fresh"],
        None,
    ));
    let recovery = || {
        owner_call(
            &restored_wallet,
            unlocked,
            wire::Command::Read(ReadRequest::GetRecoveryStatus { wallet_id }),
        )
    };
    let commitment = recovery().into_recovery_state_commitment().unwrap();
    let recovery_json = String::from_utf8(recovery().into_public_json().unwrap()).unwrap();
    let instance_field = recovery_json.split_once(r#""instance":""#).unwrap().1;
    let instance = instance_field.split_once('"').unwrap().0;
    let request = format!(
        r#""wallet_id":"{}","request_key":"{}","expected_recovery_generation":"{}","expected_state_commitment":"{}","recovery_point":"{sealed}","restore_instance":"{instance}""#,
        hex(&wallet_id),
        "44".repeat(32),
        hex(&generation),
        hex(&commitment),
    );
    for parameters in [
        format!("{{{request}}}"),
        format!(r#"{{{request},"confirm_exclusive":false}}"#),
    ] {
        let response = activate_without_confirmation(&restored_wallet, restored, &parameters);
        assert!(
            String::from_utf8(response)
                .unwrap()
                .contains(r#""code":"invalidArguments""#)
        );
    }
    let generic = owner_call(
        &restored_wallet,
        unlocked,
        wire::Command::EnableWallet(wire::EnableRequest {
            wallet_id,
            request_key: [0x43; 32],
            expected_recovery_generation: generation,
            expected_state_commitment: commitment,
        }),
    );
    assert!(
        generic.error().map(|error| error.code) == Some(wire::RefusalCode::AccountRestricted),
        "ordinary Enable bypassed pending checkpoint recovery"
    );
    assert!(
        !destination
            .join("clients/fresh")
            .join("credential")
            .exists()
    );
    refused(invoke(
        &destination,
        "activate-recovery",
        &["--point", &wrong_point, "--confirm-exclusive", "yes"],
        None,
    ));
    assert_eq!(
        fs::read(restored_wallet.join("wallet.oliv")).unwrap(),
        pending
    );
    success(invoke(
        &destination,
        "activate-recovery",
        &["--point", &sealed, "--confirm-exclusive", "yes"],
        None,
    ));
    let old_integration_after = old_integration_read(
        &restored_wallet,
        &hex(&wallet_id),
        &hex(&generation),
        &old_binding,
        &old_key,
    );
    assert_eq!(old_integration_after.status.code(), Some(1));
    assert_eq!(old_integration_after.stdout, UNAVAILABLE);
    let snapshot = fs::read(restored_wallet.join("wallet.oliv")).unwrap();
    assert_eq!(
        owner_data(&restored_wallet, unlocked, owner_receive()),
        first
    );
    assert_eq!(
        fs::read(restored_wallet.join("wallet.oliv")).unwrap(),
        snapshot
    );

    success(invoke(
        &destination,
        "connect",
        &["--client", "fresh", "--scope", "receive"],
        None,
    ));
    let mut fresh = bridge(&destination, "fresh");
    let (fresh_operation, fresh_address) = receive(
        &mut fresh,
        &hex(&wallet_id),
        &hex(&account_id),
        INTEGRATION_REQUEST,
    );
    assert_ne!(fresh_operation, old_operation_id);
    assert_ne!(fresh_address, old_address);
    assert!(!first.contains(&fresh_address));
    assert!(owner_data(&restored_wallet, unlocked, frontiers()).contains(r#""receive_next":"3""#));
    assert_eq!(
        owner_data(&restored_wallet, unlocked, old_operation()),
        integration_history
    );
    fresh.close_input();
    fresh.finish(0, b"");
    success(invoke(&destination, "stop", &[], None));
    assert!(restored_runtime.finish().status.success());

    let store =
        ChainStore::open(&destination.join("headers.dat"), PROFILE, context_headers).unwrap();
    assert_eq!(store.chain().header_count(), historical.len());
    assert_eq!(
        store.chain().selected_tip().hash,
        olivine::hash::sha256d(&historical[historical.len() - 1])
    );
}
