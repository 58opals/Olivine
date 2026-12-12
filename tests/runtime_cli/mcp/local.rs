//! Ordinary local registrations exercise the production executable offline.

use super::*;
use crate::initialize::hex;
use std::os::unix::fs::FileTypeExt;

const OWNER_PASSWORD: &[u8] = b"independent disposable owner password";
const SEED_PASSPHRASE: &[u8] = b"disposable recovery phrase extension";
const LOCAL: &str = "local-enrollment";

fn protected_fields(fields: [&[u8]; 3]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for field in fields {
        bytes.extend((field.len() as u16).to_le_bytes());
        bytes.extend(field);
    }
    bytes
}

struct Enrollment {
    root: Temporary,
    directory: PathBuf,
    activated: bool,
}

impl Enrollment {
    fn new() -> Self {
        let root = Temporary::new();
        let directory = root.0.join("local");
        Self {
            root,
            directory,
            activated: false,
        }
    }

    fn setup(&self, action: &str, options: &[&str]) -> Command {
        let mut process = command(&[
            "setup".into(),
            action.into(),
            "--directory".into(),
            self.directory.as_os_str().to_owned(),
        ]);
        process.args(options);
        process
    }

    fn create(&self, policy: &str, expiry: Option<u64>) {
        success(self.create_attempt(policy, expiry));
    }

    fn create_attempt(&self, policy: &str, expiry: Option<u64>) -> Output {
        let image = sha256(&fs::read(env!("CARGO_BIN_EXE_olivine")).unwrap());
        let digest = hex(&image);
        let mut process = self.setup(
            "local-enrollment-create",
            &[
                "--profile",
                "chipnet",
                "--review",
                policy,
                "--executable-sha256",
                &digest,
                "--account-path",
                "m/44'/1'/13'",
            ],
        );
        if let Some(expiry) = expiry {
            process.args(["--expires-at", &expiry.to_string()]);
        }
        run_with_input(
            process,
            Some(&protected_fields([
                OWNER_PASSWORD,
                OWNER_PASSWORD,
                SEED_PASSPHRASE,
            ])),
        )
    }

    fn owner(&self, action: &str, options: &[&str]) -> Output {
        run_with_input(self.setup(action, options), Some(OWNER_PASSWORD))
    }

    fn words(&self) -> Vec<u8> {
        let mut words = success(self.owner("local-enrollment-words", &[]));
        assert_eq!(
            words
                .split(|byte| byte.is_ascii_whitespace())
                .filter(|word| !word.is_empty())
                .count(),
            24
        );
        assert_eq!(words.pop(), Some(b'\n'));
        words
    }

    fn verify(&self, words: &[u8], passphrase: &[u8]) -> Output {
        run_with_input(
            self.setup("local-enrollment-verify", &[]),
            Some(&protected_fields([OWNER_PASSWORD, words, passphrase])),
        )
    }

    fn activate(&mut self) {
        success(self.owner(
            "local-enrollment-activate",
            &["--acknowledge-local-spending", "yes"],
        ));
        self.activated = true;
    }

    fn launcher(&self) -> Value {
        object(&success(run_with_input(
            self.setup("launcher", &["--client", "mcp", "--format", "json"]),
            None,
        )))
    }

    fn writer(&self) -> PathBuf {
        self.directory.join("r/wallet")
    }

    fn stop(&self) {
        success(self.owner("local-enrollment-stop", &[]));
        let deadline = Instant::now() + WAIT;
        while self.writer().join("owner.sock").exists() {
            assert!(Instant::now() < deadline, "disposable writer did not stop");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

#[test]
fn local_create_preserves_occupied_paths_and_accepts_an_empty_owner_directory() {
    let fixture = Enrollment::new();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&fixture.directory)
        .unwrap();
    let unrelated = fixture.directory.join("unrelated");
    private_file(&unrelated, b"preserve this file");
    let before = fs::metadata(&fixture.directory).unwrap();
    refuse(fixture.create_attempt("owner", None));
    assert_eq!(fs::read(&unrelated).unwrap(), b"preserve this file");
    assert_eq!(fs::read_dir(&fixture.directory).unwrap().count(), 1);
    assert_eq!(
        fs::metadata(&fixture.directory)
            .unwrap()
            .modified()
            .unwrap(),
        before.modified().unwrap()
    );
    fs::remove_file(unrelated).unwrap();

    // A kill between the two private directory creations can leave this
    // empty owner directory in the selected setup.
    let owner = fixture.directory.join("o");
    fs::DirBuilder::new().mode(0o700).create(&owner).unwrap();
    let inode = fs::metadata(&owner).unwrap().ino();
    fixture.create("owner", None);
    assert_eq!(fs::metadata(&owner).unwrap().ino(), inode);
    let vault = fs::read(owner.join("vault")).unwrap();
    let root_before = fs::metadata(&fixture.directory).unwrap();
    let owner_before = fs::metadata(&owner).unwrap();
    refuse(fixture.create_attempt("owner", None));
    assert!(fs::read(owner.join("vault")).unwrap() == vault);
    assert_eq!(
        fs::metadata(&fixture.directory)
            .unwrap()
            .modified()
            .unwrap(),
        root_before.modified().unwrap()
    );
    assert_eq!(
        fs::metadata(&owner).unwrap().modified().unwrap(),
        owner_before.modified().unwrap()
    );
}

#[test]
fn local_activation_preserves_unresolved_legacy_staging_and_creates_no_writer() {
    let fixture = Enrollment::new();
    fixture.create("owner", None);
    success(fixture.verify(&fixture.words(), SEED_PASSPHRASE));
    let orphan = fixture.directory.join(".local-earlier-staging");
    fs::DirBuilder::new().mode(0o700).create(&orphan).unwrap();
    private_file(&orphan.join("writer-unlock"), b"opaque disposable fixture");
    let refused = fixture.owner(
        "local-enrollment-activate",
        &["--acknowledge-local-spending", "yes"],
    );
    refuse(refused);
    assert_eq!(
        fs::read(orphan.join("writer-unlock")).unwrap(),
        b"opaque disposable fixture"
    );
    assert!(!fixture.directory.join("r").exists());
    assert!(!fixture.directory.join("local-enrollment").exists());
}

impl Drop for Enrollment {
    fn drop(&mut self) {
        if self.activated {
            let _ = self.owner("local-enrollment-stop", &[]);
        }
    }
}

fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    output.stdout
}

fn refuse(output: Output) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

fn launch(entry: &Value) -> Command {
    let mut process = Command::new(string(entry, "command"));
    process
        .env_clear()
        .stdin(Stdio::null())
        .args(array(member(entry, "args")).iter().map(text));
    process
}

fn socket(state: &Path) -> (u64, u64) {
    let metadata = fs::symlink_metadata(state.join("agent.sock")).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o7777, 0o600);
    (metadata.ino(), metadata.dev())
}

fn wallet(bridge: &mut Bridge, id: &str) -> String {
    let result = bridge.tool_content(id, "list_wallets", "{}");
    assert!(matches!(member(&result, "ok"), Value::Bool(true)));
    let wallets = array(member(member(&result, "data"), "wallets"));
    assert_eq!(wallets.len(), 1);
    string(&wallets[0], "wallet_id").to_owned()
}

#[test]
fn local_registration_resumes_one_grant_and_concurrent_stdio_reopens_writer() {
    let mut fixture = Enrollment::new();
    fixture.create("owner", None);
    refuse(fixture.owner(
        "local-enrollment-activate",
        &["--acknowledge-local-spending", "yes"],
    ));
    refuse(run_with_input(
        fixture.setup("mcp", &["--client", "mcp"]),
        None,
    ));
    assert!(!fixture.directory.join("r").exists());

    let words = fixture.words();
    refuse(fixture.verify(&words, b"wrong extension"));
    success(fixture.verify(&words, SEED_PASSPHRASE));
    refuse(fixture.owner("local-enrollment-activate", &[]));
    fixture.activate();

    let credential = fixture.directory.join("r/clients/mcp/credential");
    let vault = fixture.directory.join("o/vault");
    let complete = fixture.directory.join(LOCAL);
    for path in [
        &credential,
        &vault,
        &complete,
        &fixture.directory.join("r/writer-unlock"),
    ] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        assert!(
            !fs::read(path)
                .unwrap()
                .windows(words.len())
                .any(|window| window == words)
        );
    }
    for directory in [
        &fixture.directory,
        &fixture.directory.join("o"),
        &fixture.directory.join("r"),
    ] {
        assert_eq!(
            fs::metadata(directory).unwrap().permissions().mode() & 0o7777,
            0o700
        );
    }
    let unlock = fs::read(fixture.directory.join("r/writer-unlock")).unwrap();
    refuse(run_with_input(
        fixture.setup("local-enrollment-words", &[]),
        Some(&unlock),
    ));
    let primary = fs::read(&complete).unwrap();
    let key = fs::read(&credential).unwrap();
    fs::remove_file(&complete).unwrap();
    refuse(run_with_input(
        fixture.setup("launcher", &["--client", "mcp"]),
        None,
    ));
    success(fixture.owner("local-enrollment-activate", &[]));
    assert!(fs::read(&complete).unwrap() == primary);
    assert!(fs::read(&credential).unwrap() == key);

    let entry = fixture.launcher();
    let args = array(member(&entry, "args"));
    let pin = text(args.last().unwrap());
    refuse(run_with_input(
        fixture.setup("mcp", &["--client", "mcp"]),
        None,
    ));
    refuse(run_with_input(
        fixture.setup("mcp", &["--expected-connection", &"11".repeat(32)]),
        None,
    ));
    let reference = super::fixture();
    let frames = member(&reference, "frames");
    let mut one = Bridge::stdio(launch(&entry));
    let mut two = Bridge::stdio(launch(&entry));
    one.initialize(frames);
    modern::send(&mut two, &modern::frame("1", "server/discover", ""));
    let discovery = object(&two.line());
    assert_eq!(
        array(member(modern::result(&discovery, "1"), "supportedVersions")).len(),
        2
    );
    modern::send(&mut two, &modern::frame("2", "tools/list", ""));
    let catalogue = object(&two.line());
    let tools = member(modern::result(&catalogue, "2"), "tools");
    for tool in ["submit_payment", "cancel_operation"] {
        let schema = member(named(tools, "name", tool), "inputSchema");
        assert!(
            array(member(schema, "required"))
                .iter()
                .any(|key| text(key) == "intent_request_key")
        );
    }
    modern::send(&mut two, &modern::call_frame("3", "list_wallets", "{}"));
    let response = object(&two.line());
    assert!(matches!(
        member(
            member(modern::result(&response, "3"), "structuredContent"),
            "ok"
        ),
        Value::Bool(true)
    ));
    two.initialize(frames);
    let id = wallet(&mut one, "one");
    assert_eq!(wallet(&mut two, "two"), id);
    let initial_socket = socket(&fixture.writer());
    one.finish_cleanly();
    assert_eq!(socket(&fixture.writer()), initial_socket);
    assert_eq!(wallet(&mut two, "still-open"), id);

    let accounts = two.tool_content(
        "accounts",
        "list_accounts",
        &format!(r#"{{"wallet_id":"{id}"}}"#),
    );
    let account = string(
        &array(member(member(&accounts, "data"), "accounts"))[0],
        "account_id",
    );
    let args = format!(
        r#"{{"wallet_id":"{id}","account_id":"{account}","request_key":"{}"}}"#,
        "42".repeat(32)
    );
    let pending = two.tool_content("funding", "request_funding_address", &args);
    let data = member(&pending, "data");
    assert_eq!(string(data, "status"), "fundingNotReady");
    let reserved = string(data, "operation_id");
    let lookup = two.tool_content(
        "withhold",
        "get_operation",
        &format!(r#"{{"wallet_id":"{id}","operation_id":"{reserved}"}}"#),
    );
    assert!(matches!(member(&lookup, "ok"), Value::Bool(false)));
    let raw = two.tool_content("raw-receive", "create_receive_request", &args);
    assert!(matches!(member(&raw, "ok"), Value::Bool(false)));
    let receipts = two.tool_content(
        "receipts",
        "list_incoming_payments",
        &format!(r#"{{"wallet_id":"{id}","account_id":"{account}"}}"#),
    );
    assert!(matches!(member(&receipts, "ok"), Value::Bool(true)));
    for tool in ["submit_payment", "cancel_operation"] {
        let wrong_target = format!(
            r#"{{"wallet_id":"{id}","operation_id":"{reserved}","intent_request_key":"{}","request_key":"{}"}}"#,
            "40".repeat(32),
            "41".repeat(32)
        );
        let result = two.tool_content(tool, tool, &wrong_target);
        assert!(matches!(member(&result, "ok"), Value::Bool(false)));
    }

    fixture.stop();
    let mut writer = fixture
        .setup("__local-enrollment-writer", &["--expected-connection", pin])
        .current_dir(&fixture.directory)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut ready = [0];
    writer
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut ready)
        .unwrap();
    assert_eq!(&ready, b"R");
    writer.kill().unwrap();
    writer.wait().unwrap();
    assert!(
        fixture.writer().join("agent.sock").exists(),
        "crash retained recorded endpoints"
    );
    assert_eq!(wallet(&mut two, "wake-after-crash"), id);
    let retried = two.tool_content("funding-replay", "request_funding_address", &args);
    assert_eq!(string(member(&retried, "data"), "operation_id"), reserved);

    success(fixture.owner("local-enrollment-revoke", &[]));
    let denied = two.tool_content("after-revoke", "list_wallets", "{}");
    assert!(matches!(member(&denied, "ok"), Value::Bool(false)));
    let denial = Instant::now();
    refuse(run_with_input(launch(&entry), None));
    assert!(
        denial.elapsed() < WAIT,
        "the wake helper retained its receipt after denial"
    );
    two.finish_cleanly();
    fixture.stop();
    let denial = Instant::now();
    refuse(run_with_input(launch(&entry), None));
    assert!(
        denial.elapsed() < WAIT,
        "the writer helper retained its receipt after denial"
    );
    assert!(!fixture.writer().join("agent.sock").exists());
    assert!(!fixture.writer().join("owner.sock").exists());
    fixture.activated = false;
    assert!(fixture.root.0.is_dir());
}

#[test]
fn local_owner_vault_opens_independently_and_expiry_closes_connections() {
    let mut fixture = Enrollment::new();
    let seconds = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let expiry = seconds() + 25;
    fixture.create("full-delegation", Some(expiry));
    let words = fixture.words();
    success(fixture.verify(&words, SEED_PASSPHRASE));
    fixture.activate();
    let copy = fixture.root.0.join("owner-copy");
    fs::DirBuilder::new().mode(0o700).create(&copy).unwrap();
    private_file(
        &copy.join("vault"),
        &fs::read(fixture.directory.join("o/vault")).unwrap(),
    );
    let recovery = command(&[
        "setup".into(),
        "local-enrollment-recovery".into(),
        "--directory".into(),
        copy.into_os_string(),
    ]);
    let recovered = success(run_with_input(recovery, Some(OWNER_PASSWORD)));
    let mut expected = protected_fields([b"chipnet", b"m/44'/1'/13'", &words]);
    expected.extend_from_slice(&(SEED_PASSPHRASE.len() as u16).to_le_bytes());
    expected.extend_from_slice(SEED_PASSPHRASE);
    assert!(
        recovered == expected,
        "the independent vault did not return the original recovery input"
    );

    let entry = fixture.launcher();
    let mut bridge = Bridge::open(launch(&entry), member(&super::fixture(), "frames"));
    wallet(&mut bridge, "before-expiry");
    let remaining = expiry.saturating_sub(seconds());
    thread::sleep(Duration::from_secs(remaining + 1));
    let denied = bridge.tool_content("after-expiry", "list_wallets", "{}");
    assert!(matches!(member(&denied, "ok"), Value::Bool(false)));
    refuse(run_with_input(launch(&entry), None));
    bridge.finish_cleanly();
    fixture.stop();
    refuse(run_with_input(launch(&entry), None));
    fixture.activated = false;
}

#[test]
fn local_storage_and_build_substitutions_fail_closed() {
    let mut fixture = Enrollment::new();
    fixture.create("full-delegation", None);
    let words = fixture.words();
    success(fixture.verify(&words, SEED_PASSPHRASE));
    fixture.activate();
    let entry = fixture.launcher();
    let executable = sha256(&fs::read(env!("CARGO_BIN_EXE_olivine")).unwrap());
    refuse(fixture.owner(
        "local-enrollment-upgrade",
        &[
            "--previous-sha256",
            &hex(&executable),
            "--executable-sha256",
            &hex(&executable),
        ],
    ));
    let build = fixture.directory.join("r/local-build");
    let original = fs::read(&build).unwrap();
    fs::write(&build, [0; 80]).unwrap();
    refuse(run_with_input(launch(&entry), None));
    fs::write(&build, original).unwrap();
    let mut foreign = Enrollment::new();
    foreign.create("full-delegation", None);
    let foreign_words = foreign.words();
    assert!(
        foreign_words != words,
        "separate enrollment generated the same recovery phrase"
    );
    success(foreign.verify(&foreign_words, SEED_PASSPHRASE));
    foreign.activate();
    let original_wallet = fixture.writer();
    let foreign_wallet = foreign.writer();
    let held_wallet = fixture.directory.join("held-wallet");
    fs::rename(&original_wallet, &held_wallet).unwrap();
    fs::rename(&foreign_wallet, &original_wallet).unwrap();
    refuse(run_with_input(launch(&entry), None));
    fs::rename(&original_wallet, &foreign_wallet).unwrap();
    fs::rename(&held_wallet, &original_wallet).unwrap();

    let writer = fixture.directory.join("r");
    let moved = fixture.directory.join("unselected");
    fs::rename(&writer, &moved).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&writer).unwrap();
    refuse(run_with_input(launch(&entry), None));
    fs::remove_dir(&writer).unwrap();
    fs::rename(&moved, &writer).unwrap();
    assert!(!fixture.writer().join("owner.sock").exists());
}
