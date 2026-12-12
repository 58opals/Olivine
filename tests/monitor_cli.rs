//! Public-only enrollment through the Linux export and native application pipe.

#[cfg(target_os = "macos")]
use olivine::cashaddr::{self, Network};
use olivine::{
    contextual::{Clock, Profile},
    hash::sha256,
    wallet::Wallet,
};
use std::{
    collections::BTreeMap,
    fs, io,
    io::Write,
    net::TcpListener,
    os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const VAULT: &[u8] = b"private synthetic monitor wallet passphrase";
const PROFILE: Profile = Profile::Chipnet;
const ACCOUNT_PATH: &str = "m/11'/1/7'";

// A synthetic P-256 root with CA and keyCertSign set, valid 2020–2049. Its
// private key was discarded. The preview validates this anchor offline.
const DELIVERY_CA: &[u8] = include_bytes!("fixtures/pairing-test-ca.der");

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = PathBuf::from(format!(
            "/tmp/olivine-monitor-cli-{label}-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }

    fn directory(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_olivine"))
}

fn setup(source: &Path, action: &str) -> Command {
    let mut command = binary();
    command.args(["setup", action, "--directory"]).arg(source);
    command
}

fn protected_input(bytes: &[u8]) -> io::PipeReader {
    let (reader, mut writer) = io::pipe().unwrap();
    writer.write_all(bytes).unwrap();
    drop(writer);
    reader
}

fn with_vault(mut command: Command) -> Output {
    command.stdin(protected_input(VAULT)).output().unwrap()
}

fn success(result: Output) -> String {
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.stderr.is_empty());
    String::from_utf8(result.stdout).unwrap()
}

fn cli_identity(directory: &Path) -> String {
    success(
        binary()
            .args(["backup-handoff", "create-identity"])
            .arg(directory)
            .output()
            .unwrap(),
    )
    .trim()
    .to_owned()
}

fn cli_pin(directory: &Path, public: &str) {
    success(
        binary()
            .args(["backup-handoff", "pin-peer"])
            .arg(directory)
            .arg(public)
            .output()
            .unwrap(),
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn export(
    source: &Path,
    pairing: &Path,
    outbox: &Path,
    operation_id: &[u8; 16],
    receive_end: &str,
    client: Option<&str>,
    review: Option<&str>,
) -> Output {
    let mut command = setup(source, "monitor-offer");
    command
        .arg("--pairing-directory")
        .arg(pairing)
        .arg("--outbox")
        .arg(outbox)
        .args([
            "--installation",
            "Disposable runner",
            "--operation-id",
            &hex(operation_id),
            "--receive-end",
            receive_end,
            "--change-end",
            "2",
        ]);
    if let Some(client) = client {
        command.args(["--client", client]);
    }
    if let Some(review) = review {
        command.args(["--review-preference", review]);
    }
    with_vault(command)
}

fn wait_for_later_report_time() {
    let instant = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let prior = instant();
    let deadline = Instant::now() + Duration::from_secs(3);
    while instant() <= prior {
        assert!(Instant::now() < deadline, "report time did not advance");
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(target_os = "macos")]
fn same_second_offers(
    scratch: &Scratch,
    source: &Path,
    pairing: &Path,
    operation_id: &[u8; 16],
) -> [PathBuf; 2] {
    // Both installers use their real UTC clock. Retry if the first pair
    // straddles a second while the two processes authenticate the vault.
    wait_for_later_report_time();
    for attempt in 0..5 {
        let outboxes =
            ["ask", "default"].map(|mode| scratch.directory(&format!("{mode}-{attempt}")));
        thread::scope(|scope| {
            let ask = scope.spawn(|| {
                export(
                    source,
                    pairing,
                    &outboxes[0],
                    operation_id,
                    "2",
                    Some("mcp"),
                    Some("ask"),
                )
            });
            success(export(
                source,
                pairing,
                &outboxes[1],
                operation_id,
                "2",
                Some("mcp"),
                Some("default"),
            ));
            success(ask.join().unwrap());
        });
        let offers = outboxes.map(|outbox| outbox.join("monitor-offer"));
        let [ask, default] = offers.each_ref().map(|offer| fs::read(offer).unwrap());
        // The signed offer stores the permission time immediately after the principal.
        if ask[183..191] == default[183..191] {
            return offers;
        }
    }
    panic!("the installed CLI did not issue two offers in the same UTC second");
}

#[test]
fn monitor_offer_binds_first_request_and_reopens_a_watch_only_account() {
    let scratch = Scratch::new("offer");
    let source = scratch.0.join("linux");
    let mut init = setup(&source, "init");
    init.args(["--profile", PROFILE.name(), "--account-path", ACCOUNT_PATH]);
    success(with_vault(init));

    let wallet_path = source.join("wallet");
    let mut wallet = Wallet::open(&wallet_path, PROFILE).unwrap();
    wallet.unlock(VAULT).unwrap();
    let now = Clock::Healthy(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    let account = wallet.info().unwrap().account_id;
    let first = wallet.receive(account, PROFILE, [3; 32], now).unwrap();
    let later = wallet.receive(account, PROFILE, [4; 32], now).unwrap();
    drop(wallet);
    let runtime = Runtime::start(&source);
    success(with_vault(setup(&source, "unlock")));
    success(
        setup(&source, "connect")
            .args(["--client", "mcp"])
            .output()
            .unwrap(),
    );
    let wallet_file = wallet_path.join("wallet.oliv");
    let unchanged = fs::read(wallet_file).unwrap();

    let runner = scratch.directory("runner-pairing");
    let owner = scratch.directory("owner-pairing");
    let inbox = scratch.directory("inbox");
    let runner_public = cli_identity(&runner);
    let owner_public = cli_identity(&owner);
    cli_pin(&runner, &owner_public);
    cli_pin(&owner, &runner_public);
    for (operation, end) in [(&later.operation_id, "2"), (&first.operation_id, "1")] {
        let refused = export(&source, &runner, &inbox, operation, end, Some("mcp"), None);
        assert!(!refused.status.success() && refused.stdout.is_empty());
        assert!(!inbox.join("monitor-offer").exists());
    }
    for (client, review) in [(None, "ask"), (Some("mcp"), "approve")] {
        let refused = export(
            &source,
            &runner,
            &inbox,
            &first.operation_id,
            "2",
            client,
            Some(review),
        );
        assert!(!refused.status.success() && refused.stdout.is_empty());
        assert!(!inbox.join("monitor-offer").exists());
    }
    let saved = success(export(
        &source,
        &runner,
        &inbox,
        &first.operation_id,
        "2",
        Some("mcp"),
        None,
    ));
    assert!(saved.starts_with("Saved the private monitor offer."));
    let offer = inbox.join("monitor-offer");
    assert_eq!(
        fs::metadata(&offer).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let retained = fs::read(&offer).unwrap();
    success(export(
        &source,
        &runner,
        &inbox,
        &first.operation_id,
        "2",
        Some("mcp"),
        None,
    ));
    assert_eq!(fs::read(&offer).unwrap(), retained);

    let ask = scratch.directory("ask");
    let default = scratch.directory("default");
    wait_for_later_report_time();
    success(export(
        &source,
        &runner,
        &ask,
        &first.operation_id,
        "2",
        Some("mcp"),
        Some("ask"),
    ));
    #[cfg(target_os = "macos")]
    let collision = same_second_offers(&scratch, &source, &runner, &first.operation_id);
    wait_for_later_report_time();
    success(export(
        &source,
        &runner,
        &default,
        &first.operation_id,
        "2",
        Some("mcp"),
        Some("default"),
    ));
    assert_eq!(fs::read(&offer).unwrap(), retained);
    assert_eq!(
        fs::read(wallet_path.join("wallet.oliv")).unwrap(),
        unchanged
    );
    assert!(!saved.contains(std::str::from_utf8(VAULT).unwrap()));

    let mut receipt = setup(&source, "monitor-receipt");
    receipt
        .arg("--pairing-directory")
        .arg(&runner)
        .arg("--outbox")
        .arg(&inbox)
        .arg("--offer")
        .arg(&offer)
        .arg("--operation-id")
        .arg(hex(&first.operation_id));
    let refused = with_vault(receipt);
    assert!(!refused.status.success() && refused.stdout.is_empty());
    assert!(!inbox.join("monitor-receipt").exists());
    let revoked = scratch.directory("revoked");
    success(
        setup(&source, "revoke")
            .args(["--client", "mcp"])
            .output()
            .unwrap(),
    );
    let another_client = scratch.directory("another-client");
    success(
        setup(&source, "connect")
            .args(["--client", "checkout"])
            .output()
            .unwrap(),
    );
    success(export(
        &source,
        &runner,
        &another_client,
        &first.operation_id,
        "2",
        Some("checkout"),
        Some("ask"),
    ));
    wait_for_later_report_time();
    success(export(
        &source,
        &runner,
        &revoked,
        &first.operation_id,
        "2",
        Some("mcp"),
        None,
    ));
    runtime.stop(&source);

    #[cfg(target_os = "macos")]
    {
        // Move the entire runner wallet away. The enrolled profile and all
        // subsequent reads must succeed with only the pinned public data.
        fs::rename(&source, scratch.0.join("unavailable-runner")).unwrap();
        check_native(
            &scratch,
            &owner,
            &offer,
            &revoked.join("monitor-offer"),
            &another_client.join("monitor-offer"),
            [
                &ask.join("monitor-offer"),
                &collision[0],
                &collision[1],
                &default.join("monitor-offer"),
            ],
            &first.address,
        );
    }
}

#[test]
fn recovery_enrollment_previews_its_binding_and_refuses_unapproved_scope() {
    let scratch = Scratch::new("recovery-enrollment");
    let source = scratch.0.join("installation");
    let blocks = scratch.directory("blocks");
    let fifo = scratch.0.join("unlock");
    success(
        Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&fifo)
            .output()
            .unwrap(),
    );
    let embedded = [
        "--stdio-unlock-fifo",
        fifo.to_str().unwrap(),
        "--receive-directory",
        blocks.to_str().unwrap(),
    ];
    let mut provision = setup(&source, "dedicated");
    provision
        .args(["--profile", PROFILE.name(), "--client", "mcp"])
        .args(embedded);
    success(with_vault(provision));

    let wallet_path = source.join("wallet");
    let mut wallet = Wallet::open(&wallet_path, PROFILE).unwrap();
    wallet.unlock(VAULT).unwrap();
    let info = wallet.info().unwrap();
    assert_eq!(info.receive_next, 0);
    let now = Clock::Healthy(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    let first = wallet
        .receive(info.account_id, PROFILE, [3; 32], now)
        .unwrap();
    let later = wallet
        .receive(info.account_id, PROFILE, [4; 32], now)
        .unwrap();
    drop(wallet);

    let runner = scratch.directory("runner-pairing");
    let owner = scratch.directory("owner-pairing");
    let outbox = scratch.directory("outbox");
    let runner_public = cli_identity(&runner);
    let introduction = scratch.0.join("installation-public-key.txt");
    fs::write(&introduction, format!("{runner_public}\n")).unwrap();
    success(
        binary()
            .args(["backup-handoff", "pair-owner"])
            .arg(&owner)
            .arg(&introduction)
            .output()
            .unwrap(),
    );
    let owner_public = fs::read_to_string(owner.join("owner-public-key.txt")).unwrap();
    cli_pin(&runner, owner_public.trim());
    let card = fs::read_to_string(owner.join("owner-code-key.txt")).unwrap();
    let service = format!("https://delivery.invalid/v1/pairing/{}", "ab".repeat(32));
    let ca_pin = hex(&sha256(DELIVERY_CA));
    let ca_der = hex(DELIVERY_CA);
    let config = format!(
        r#"{{"url":"{service}","caSha256":"{ca_pin}","caDerHex":"{ca_der}","peerRecipientCard":"{}"}}"#,
        card.trim()
    );
    success(
        binary()
            .args(["backup-handoff", "configure-pairing-https"])
            .arg(&runner)
            .stdin(protected_input(config.as_bytes()))
            .output()
            .unwrap(),
    );
    // Any attempted connection reaches this loopback listener before DNS for
    // the configured relay. No external service is involved.
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    proxy.set_nonblocking(true).unwrap();
    let run = |operation, end, approval, phrase| {
        let mut command = setup(&source, "monitor-recovery-enrollment");
        command
            .arg("--pairing-directory")
            .arg(&runner)
            .arg("--outbox")
            .arg(&outbox)
            .args([
                "--installation",
                "Disposable runner",
                "--client",
                "mcp",
                "--operation-id",
                operation,
                "--receive-end",
                end,
                "--change-end",
                "2",
            ])
            .args(embedded)
            .env(
                "https_proxy",
                format!("http://{}", proxy.local_addr().unwrap()),
            )
            .env_remove("no_proxy")
            .env_remove("NO_PROXY");
        if let Some(approval) = approval {
            command.args(["--approved-plan", approval]);
        }
        with_unlock_fifo(command, &fifo, phrase)
    };
    let pairing_files = || {
        fs::read_dir(&runner)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), sha256(&fs::read(entry.path()).unwrap()))
            })
            .collect::<BTreeMap<_, _>>()
    };
    let before = pairing_files();
    let wallet_snapshot = sha256(&fs::read(wallet_path.join("wallet.oliv")).unwrap());
    let original = hex(&first.operation_id);
    let preview = success(run(&original, "2", None, VAULT));
    assert!(preview.contains(r#""schema_version":1"#));
    assert_eq!(text_field(&preview, "status"), "awaitingOwnerApproval");
    assert_eq!(text_field(&preview, "network"), PROFILE.name());
    assert_eq!(text_field(&preview, "wallet_id"), hex(&info.wallet_id));
    assert_eq!(text_field(&preview, "account_id"), hex(&info.account_id));
    assert_eq!(text_field(&preview, "operation_id"), original);
    assert!(preview.contains(r#""child_index":0,"#));
    for (field, bytes) in [
        ("source_signing_sha256", unhex(&runner_public)),
        ("owner_signing_sha256", unhex(owner_public.trim())),
        ("owner_recipient_sha256", unhex(&card[2..66])),
        ("service_url_sha256", service.into_bytes()),
        ("service_ca_sha256", DELIVERY_CA.to_vec()),
    ] {
        assert_eq!(text_field(&preview, field), hex(&sha256(&bytes)), "{field}");
    }
    assert!(!preview.contains(&first.address));
    let approved = text_field(&preview, "plan_sha256");
    assert_eq!(unhex(approved).len(), 32);
    assert!(success(run(&original, "2", None, VAULT)) == preview);

    let wrong_plan = "00".repeat(32);
    let later = hex(&later.operation_id);
    for (operation, end, approval, phrase, reason) in [
        (
            original.as_str(),
            "2",
            Some(wrong_plan.as_str()),
            VAULT,
            "approved plan",
        ),
        (
            original.as_str(),
            "3",
            Some(approved),
            VAULT,
            "approved plan",
        ),
        (
            later.as_str(),
            "2",
            Some(approved),
            VAULT,
            "original receive operation",
        ),
        (
            original.as_str(),
            "2",
            None,
            &b"altered synthetic unlock"[..],
            "original receive operation",
        ),
    ] {
        let result = run(operation, end, approval, phrase);
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        let error = String::from_utf8(result.stderr).unwrap();
        assert!(error.contains(reason), "{error}");
    }
    assert_eq!(pairing_files(), before);
    assert!(fs::read_dir(&outbox).unwrap().next().is_none());
    assert_eq!(
        sha256(&fs::read(wallet_path.join("wallet.oliv")).unwrap()),
        wallet_snapshot
    );
    assert!(matches!(proxy.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
}

fn unhex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

fn with_unlock_fifo(mut command: Command, fifo: &Path, phrase: &[u8]) -> Output {
    let mut feeder = Command::new("/bin/sh")
        .args(["-c", r#"exec /bin/cat > "$1""#, "unlock-fifo"])
        .arg(fifo)
        .stdin(protected_input(phrase))
        .spawn()
        .unwrap();
    let result = command.stdin(Stdio::null()).output();
    // A failed command can exit before it opens the FIFO. Reap its feeder in
    // either case instead of leaving a blocked writer behind.
    if feeder.try_wait().unwrap().is_none() {
        let _ = feeder.kill();
    }
    feeder.wait().unwrap();
    result.unwrap()
}

struct Runtime(Child);

impl Runtime {
    fn start(source: &Path) -> Self {
        let mut command = setup(source, "serve");
        command
            .args(["--peer", "127.0.0.1:0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let runtime = Self(command.spawn().unwrap());
        let until = Instant::now() + Duration::from_secs(10);
        let endpoint = source.join("wallet/agent.sock");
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
        success(setup(source, "stop").output().unwrap());
        assert!(self.0.wait().unwrap().success());
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(target_os = "macos")]
fn check_native(
    scratch: &Scratch,
    pairing: &Path,
    offer: &Path,
    revoked: &Path,
    another_client: &Path,
    [ask, equal_ask, equal_default, default]: [&Path; 4],
    address: &str,
) {
    let catalog = scratch.0.join("mac");
    let request = |name, network, address: &str, pairing: &Path, offer: &Path| {
        format!(
            r#"{{"action":"monitor_enroll","name":"{name}","network":"{network}","expected":"{address}","pairing":"{}","offer":"{}"}}"#,
            pairing.display(),
            offer.display(),
        )
    };
    let wrong_pin = scratch.directory("other-pairing");
    cli_identity(&wrong_pin);
    cli_pin(&wrong_pin, &cli_identity(pairing));
    let wrong_address = cashaddr::encode(Network::Chipnet, &[1; 20]);
    let mut session = NativeSession::open(&catalog);
    for invalid in [
        request("runner", "mainnet", address, pairing, offer),
        request("runner", "chipnet", &wrong_address, pairing, offer),
        request("runner", "chipnet", address, &wrong_pin, offer),
    ] {
        let refused = session.request(&invalid);
        assert!(refused.contains(r#""error":"#), "{refused}");
        assert!(!refused.contains(r#""monitor":{"#), "{refused}");
    }
    // Authenticating the monitor requires the retained public pin only.
    fs::remove_file(pairing.join("signing.key")).unwrap();
    let enrolled = session.request(&request("runner", "chipnet", address, pairing, offer));
    assert_snapshot(&enrolled, address);
    assert_eq!(text_field(&enrolled, "client"), "mcp");
    assert_active_review(&enrolled, None);
    let change = text_field(&enrolled, "changePreview");
    assert_ne!(change, address);
    assert!(cashaddr::decode(Network::Chipnet, change).is_ok());
    let forbidden = session.request(r#"{"action":"backup","vault":"synthetic"}"#);
    assert!(forbidden.contains(r#""error":"#));
    assert!(!forbidden.contains(r#""backup":"#));
    let delivery = catalog.join(".monitor-inbox");
    fs::DirBuilder::new().mode(0o700).create(&delivery).unwrap();
    let permissions = delivery.join("permissions");
    fs::copy(another_client, &permissions).unwrap();
    let snapshot = r#"{"action":"snapshot"}"#;
    let mismatched = session.request(snapshot);
    assert_eq!(text_field(&mismatched, "client"), "mcp");
    assert_active_review(&mismatched, None);

    for (file, expected) in [
        (ask, Some("ask")),
        (equal_ask, Some("ask")),
        (equal_default, None),
        (equal_ask, None),
        (equal_default, None),
    ] {
        fs::copy(file, &permissions).unwrap();
        assert_active_review(&session.request(snapshot), expected);
    }
    fs::remove_file(&permissions).unwrap();
    session.finish();
    let mut session = NativeSession::open(&catalog);
    let open = r#"{"action":"monitor_open","name":"runner"}"#;
    assert_active_review(&session.request(open), None);
    for file in [default, equal_ask, equal_default, ask] {
        fs::copy(file, &permissions).unwrap();
        assert_active_review(&session.request(snapshot), Some("default"));
    }

    fs::copy(revoked, &permissions).unwrap();
    let writing = fs::File::open(catalog.join(".monitors/runner")).unwrap();
    writing.try_lock().unwrap();
    let while_writing = session.request(snapshot);
    assert_snapshot(&while_writing, address);
    assert!(
        !while_writing.contains(r#""permissions":"#),
        "{while_writing}"
    );
    writing.unlock().unwrap();
    let updated = session.request(snapshot);
    assert_snapshot(&updated, address);
    assert_eq!(text_field(&updated, "clientGrant"), "revoked");
    assert_eq!(text_field(&updated, "spending"), "Owner approval");
    assert!(updated.contains(r#""capabilityNames":[]"#), "{updated}");
    assert!(!updated.contains(r#""review":"#), "{updated}");
    fs::copy(default, &permissions).unwrap();
    let replayed = session.request(snapshot);
    assert_eq!(text_field(&replayed, "clientGrant"), "revoked");
    assert!(!replayed.contains(r#""review":"#), "{replayed}");
    fs::remove_dir_all(delivery).unwrap();
    session.finish();

    // Reopen with both original transfer locations unavailable.
    fs::rename(pairing, scratch.0.join("unavailable-pairing")).unwrap();
    fs::rename(offer, scratch.0.join("unavailable-offer")).unwrap();
    let mut session = NativeSession::open(&catalog);
    let reopened = session.request(open);
    assert_snapshot(&reopened, address);
    assert_eq!(text_field(&reopened, "changePreview"), change);
    assert_eq!(text_field(&reopened, "clientGrant"), "revoked");
    let stored = catalog.join(".monitors/runner");
    let retained = [
        fs::read(stored.join("profile")).unwrap(),
        fs::read(stored.join("permissions")).unwrap(),
    ];
    let watch = r#"{"action":"monitor_watch_all"}"#;
    let cancel = session.request(r#"{"action":"monitor_remove","name":"runner"}"#);
    assert!(cancel.contains(r#""error":"#));
    assert_snapshot(&session.request(watch), address);
    let removed = session.request(r#"{"action":"monitor_remove","name":"runner","confirm":"yes"}"#);
    assert!(!removed.contains(r#""error":"#) && !removed.contains(r#""monitor":{"#));
    assert!(removed.contains(r#""accounts":[]"#));
    assert!(removed.contains(
        r#""hiddenMonitors":[{"name":"runner","displayName":"runner","network":"chipnet"}]"#
    ));
    session.finish();

    let mut session = NativeSession::open(&catalog);
    let still_hidden = session.request(watch);
    assert!(still_hidden.contains(r#""accounts":[]"#));
    assert!(still_hidden.contains(r#""hiddenMonitors":[{"name":"runner""#));
    let hidden_open = session.request(open);
    assert!(hidden_open.contains(r#""error":"#) && !hidden_open.contains(r#""monitor":{"#));
    let show = r#"{"action":"monitor_show","name":"runner"}"#;
    let restored = session.request(show);
    assert!(restored.contains(r#""hiddenMonitors":[]"#));
    assert!(restored.contains(r#""accounts":[{"name":"runner""#));
    assert_eq!(session.request(show), restored);
    assert_eq!(fs::read(stored.join("profile")).unwrap(), retained[0]);
    assert_eq!(fs::read(stored.join("permissions")).unwrap(), retained[1]);
    assert_eq!(text_field(&session.request(open), "clientGrant"), "revoked");
    session.finish();
}

#[cfg(target_os = "macos")]
fn assert_active_review(response: &str, preference: Option<&str>) {
    assert_eq!(text_field(response, "clientGrant"), "active");
    assert_eq!(text_field(response, "spending"), "Owner approval");
    assert_eq!(text_field(response, "source"), "Disposable runner · mcp");
    assert!(response.contains(r#""capabilityNames":["read","receive"]"#));
    assert!(response.contains(r#""stale":false"#));
    if let Some(preference) = preference {
        assert_eq!(text_field(response, "review"), preference);
    } else {
        assert!(!response.contains(r#""review":"#), "{response}");
    }
}

fn text_field<'a>(response: &'a str, field: &str) -> &'a str {
    response
        .split_once(&format!(r#""{field}":""#))
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap()
}

#[cfg(target_os = "macos")]
fn assert_snapshot(response: &str, address: &str) {
    assert!(!response.contains(r#""error":"#), "{response}");
    for field in [
        r#""runnerName":"Disposable runner""#,
        r#""network":"chipnet""#,
        r#""recoveryConfigured":false"#,
    ] {
        assert!(response.contains(field), "{field}: {response}");
    }
    assert_eq!(text_field(response, "path"), ACCOUNT_PATH);
    assert_eq!(text_field(response, "receiveAddress"), address);
    assert_eq!(text_field(response, "receivePreview"), address);
    for forbidden in [
        r#""backup":"#,
        r#""words":"#,
        r#""payment":"#,
        r#""wallet":"#,
    ] {
        assert!(!response.contains(forbidden), "{response}");
    }
}

#[cfg(target_os = "macos")]
struct NativeSession {
    child: std::process::Child,
    input: std::process::ChildStdin,
    output: std::process::ChildStdout,
}

#[cfg(target_os = "macos")]
impl NativeSession {
    fn open(catalog: &Path) -> Self {
        let mut child = binary()
            .args(["setup", "wallet", "--app-session", "--directory"])
            .arg(catalog)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let output = child.stdout.take().unwrap();
        Self {
            child,
            input,
            output,
        }
    }

    fn request(&mut self, text: &str) -> String {
        use io::Read;
        self.input
            .write_all(&(text.len() as u32).to_le_bytes())
            .unwrap();
        self.input.write_all(text.as_bytes()).unwrap();
        let mut size = [0; 4];
        self.output.read_exact(&mut size).unwrap();
        let mut reply = vec![0; u32::from_le_bytes(size) as usize];
        self.output.read_exact(&mut reply).unwrap();
        String::from_utf8(reply).unwrap()
    }

    fn finish(self) {
        drop(self.input);
        drop(self.output);
        success(self.child.wait_with_output().unwrap());
    }
}
