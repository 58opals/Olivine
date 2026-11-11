//! Actual fresh initialization with permanently exposed disposable material.
//! Fixed answers precede execution; random values are linkage operands only.

use super::*;
use olivine::wallet::{Error as WalletError, Wallet};
use std::{io::Seek, os::fd::OwnedFd};

const ARGV: &str = include_str!("../fixtures/runtime-cli-initialize-argv-v1.tsv");
const HELP: &[u8] = include_bytes!("../fixtures/runtime-cli-initialize-help-v1.txt");
const QUALIFICATIONS: &str =
    include_str!("../fixtures/runtime-cli-initialize-help-current-qualifications-v1.tsv");
const CONTRACT: &[u8] = include_bytes!("../fixtures/runtime-cli-initialize-contract-v1.json");
const STATE: &[u8] = include_bytes!("../fixtures/runtime-cli-initialize-state-v1.json");
const FILENAME_QUALIFICATION: &[u8] =
    include_bytes!("../fixtures/runtime-cli-initialize-filename-qualification-v1.json");

// Exact seven-field rows from the pinned additive filename qualification.
// They leave the original conditional opaque-success capture unchanged.
const CHIPNET_PORTABLE: [&str; 7] = [
    "initialize-chipnet-portable-success",
    "initialized",
    "create-chipnet-ascii",
    "72756e74696d651f696e697469616c697a651f2d2d70726f66696c651f636869706e65741f2d2d73746174652d6469721f245354415445",
    "7b226f6b223a747275652c2264617461223a7b22696e697469616c697a6564223a747275657d7d0a",
    "",
    "0",
];
const OPAQUE_REFUSAL: [&str; 7] = [
    "initialize-opaque-illegal-byte-sequence",
    "unavailable",
    "opaque-illegal-byte-sequence",
    "72756e74696d651f696e697469616c697a651f2d2d70726f66696c651f636869706e65741f2d2d73746174652d6469721f2453544154455f4e4f4e55544638",
    "7b226f6b223a66616c73652c226572726f72223a7b22636f6465223a22756e617661696c61626c65222c226d657373616765223a22556e617661696c61626c652e222c226f7065726174696f6e5f6964223a6e756c6c7d7d0a",
    "",
    "1",
];

pub(super) fn current_help(corpus: &str, historical: &[&str], prior: &[u8]) -> Vec<u8> {
    assert_eq!(historical.len(), 6);
    assert_eq!(historical[1], "help");
    let qualifications = rows(QUALIFICATIONS).collect::<Vec<_>>();
    let expected = [
        ("tests/fixtures/runtime-cli-cases-v1.tsv", "help-runtime"),
        ("tests/fixtures/runtime-cli-cases-v1.tsv", "help-serve"),
        ("tests/fixtures/runtime-cli-cases-v1.tsv", "help-owner"),
        ("tests/fixtures/runtime-cli-cases-v1.tsv", "help-agent"),
        (
            "tests/fixtures/runtime-cli-credential-argv-v1.tsv",
            "current-help-runtime",
        ),
        (
            "tests/fixtures/runtime-cli-credential-argv-v1.tsv",
            "current-help-serve",
        ),
        (
            "tests/fixtures/runtime-cli-credential-argv-v1.tsv",
            "current-help-owner",
        ),
        (
            "tests/fixtures/runtime-cli-credential-argv-v1.tsv",
            "current-help-agent",
        ),
    ];
    assert_eq!(qualifications.len(), expected.len());
    for (row, expected) in qualifications.iter().zip(expected) {
        assert_eq!(row.len(), 9);
        assert_eq!((row[0], row[1]), expected);
        let pointer = if row[0] == "tests/fixtures/runtime-cli-cases-v1.tsv" {
            format!(
                "tests/fixtures/runtime-cli-credential-help-current-qualifications-v1.tsv#{}",
                row[1]
            )
        } else {
            String::new()
        };
        assert_eq!(row[8], pointer);
    }
    let row = qualifications
        .iter()
        .find(|row| row[0] == corpus && row[1] == historical[0])
        .unwrap();
    assert_eq!(row[2], historical[2], "identical captured argv");
    assert_eq!(row[3], historical[3], "immutable captured HELP");
    assert!(bytes(row[4]) == prior, "exact effective predecessor");
    assert_eq!((row[6], row[7]), (historical[4], historical[5]));
    let current = bytes(row[5]);
    assert!(current == HELP, "exact current HELP");
    current
}

fn check_references() {
    for (data, hash) in [
        (
            ARGV.as_bytes(),
            "95af6e8d3484c15127a3d1336fd0353550144480d897e4467cf6a87026985e6b",
        ),
        (
            HELP,
            "756ce31f2c1407005bae6463a21035b985cbcf145b5d13f10a442d6315a1e58c",
        ),
        (
            QUALIFICATIONS.as_bytes(),
            "6e078f44f6f0f5bc48c88b078ba7c1db5656c33bc5271da0cb87dd15be8148ce",
        ),
        (
            CONTRACT,
            "d5831aceec1f01905c5a4aeedc1768c176a355636b7efd9aedb2a8ddf18bd417",
        ),
        (
            STATE,
            "4bbe51edce0d88f29da0c50c7d84c20018e996fa0b29cb8a3b08b5221d60f98a",
        ),
        (
            FILENAME_QUALIFICATION,
            "01774369d8863f55a89ea7ed916221b15fb84cfdb590eb0f090726ce8af58159",
        ),
    ] {
        assert!(olivine::hash::sha256(data).as_slice() == bytes(hash));
    }
    assert_eq!(rows(ARGV).count(), 47);
    assert_eq!(HELP.len(), 825);
}

fn case(id: &str) -> Vec<&'static str> {
    rows(ARGV).find(|row| row[0] == id).unwrap()
}

// These public input bytes and initial properties are transcribed from the
// pinned independent JSON; the production JSON parser remains crate-private.
fn phrase(profile: Profile) -> Vec<u8> {
    match profile {
        Profile::Mainnet => (0..16).collect(),
        Profile::Chipnet => (0..=255).cycle().take(1024).collect(),
    }
}

fn birthday(profile: Profile) -> (u32, [u8; 32], u32) {
    match profile {
        Profile::Mainnet => (
            970_892,
            bytes("d88ca6c0265193845969a146db82b2d2bb4e7fe57062e7000000000000000000")
                .try_into()
                .unwrap(),
            1,
        ),
        Profile::Chipnet => (
            325_627,
            bytes("6930cf96b5e611091a6e620d7739c17d0eb170532e02b1d62ba3b82b00000000")
                .try_into()
                .unwrap(),
            2,
        ),
    }
}

pub(super) struct Temporary(pub(super) PathBuf);
impl Temporary {
    pub(super) fn new() -> Self {
        loop {
            let path = PathBuf::from(format!(
                "/tmp/ov-init-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => panic!("owned temporary parent unavailable"),
            }
        }
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn opaque_state(parent: &Path) -> PathBuf {
    parent.join(OsString::from_vec(bytes("696e69742dff")))
}

fn qualified_filename_setup(parent: &Path) -> bool {
    // Establish this parent's namespace before selecting its Olivine recipe.
    // A different OS/filesystem condition fails setup rather than skipping or
    // selecting an expected answer from an unexpected initialization result.
    let control = parent.join("init-ascii");
    fs::DirBuilder::new().mode(0o700).create(&control).unwrap();
    fs::remove_dir(control).unwrap();
    let opaque = opaque_state(parent);
    match std::env::consts::OS {
        "macos" => {
            let error = fs::DirBuilder::new()
                .mode(0o700)
                .create(&opaque)
                .expect_err("selected macOS illegal-filename setup");
            assert_eq!(error.raw_os_error(), Some(92));
            absent(&opaque);
            true
        }
        "linux" => {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&opaque)
                .expect("selected Linux creatable opaque-filename setup");
            fs::remove_dir(opaque).unwrap();
            false
        }
        _ => panic!("unqualified filename setup"),
    }
}

fn arguments(row: &[&str], state: &Path, opaque: &Path, other: &Path) -> Vec<OsString> {
    assert_eq!(row.len(), 7);
    bytes(row[3])
        .split(|byte| *byte == 0x1f)
        .map(|argument| match argument {
            b"$STATE" => state.as_os_str().to_os_string(),
            b"$STATE_NONUTF8" => opaque.as_os_str().to_os_string(),
            b"$OTHER" => other.as_os_str().to_os_string(),
            _ => OsString::from_vec(argument.to_vec()),
        })
        .collect()
}

fn exact_output(output: Output, row: &[&str]) {
    // Boolean comparisons avoid dumping generated material if a regression
    // ever sends private data to a public diagnostic channel.
    let expected = row[6].parse().unwrap();
    assert!(
        output.status.code() == Some(expected),
        "{}: expected exit {}, actual {:?}; stdout {} bytes, stderr {} bytes; unavailable {}",
        row[0],
        expected,
        output.status.code(),
        output.stdout.len(),
        output.stderr.len(),
        output.stdout == UNAVAILABLE,
    );
    assert!(output.stdout == bytes(row[4]), "initializer stdout");
    assert!(output.stderr == bytes(row[5]), "initializer stderr");
}

fn feed(process: &mut Process, material: &[u8]) {
    let mut input = process.child.stdin.take().unwrap();
    input.write_all(material).unwrap();
    drop(input);
}

#[derive(PartialEq, Eq)]
struct Node {
    relative: PathBuf,
    kind: u32,
    device: u64,
    inode: u64,
    uid: u32,
    mode: u32,
    body: Vec<u8>,
    link: Option<PathBuf>,
}

fn tree(root: &Path) -> Vec<Node> {
    fn visit(root: &Path, path: &Path, result: &mut Vec<Node>) {
        let metadata = fs::symlink_metadata(path).unwrap();
        let directory = metadata.is_dir();
        let body = if metadata.is_file() {
            fs::read(path).unwrap()
        } else {
            Vec::new()
        };
        let link = if metadata.file_type().is_symlink() {
            Some(fs::read_link(path).unwrap())
        } else {
            None
        };
        result.push(Node {
            relative: path.strip_prefix(root).unwrap().to_path_buf(),
            kind: metadata.mode() & 0o170000,
            device: metadata.dev(),
            inode: metadata.ino(),
            uid: metadata.uid(),
            mode: metadata.mode() & 0o7777,
            body,
            link,
        });
        if directory {
            let mut children = fs::read_dir(path)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect::<Vec<_>>();
            children.sort();
            for child in children {
                visit(root, &child, result);
            }
        }
    }
    let mut result = Vec::new();
    visit(root, root, &mut result);
    result
}

fn absent(path: &Path) {
    assert!(
        matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
    );
}

#[test]
fn initialize_argv_and_input_refusals_precede_creation() {
    check_references();
    let temporary = Temporary::new();
    let state = temporary.0.join("state");
    let opaque = opaque_state(&temporary.0);
    let other = temporary.0.join("sentinel");
    private_file(&other, b"public untouched sentinel");
    let regular_path = temporary.0.join("public-input");
    private_file(&regular_path, &phrase(Profile::Mainnet));
    let mut regular = fs::File::open(&regular_path).unwrap();
    regular.seek(io::SeekFrom::Start(3)).unwrap();
    let position = regular.stream_position().unwrap();
    let original = tree(&temporary.0);
    let mut counts = [0; 5];
    for row in rows(ARGV) {
        let mut cmd = command(&arguments(&row, &state, &opaque, &other));
        let input = match row[2] {
            "syntax-refusal" | "help-no-io" => {
                cmd.stdin(Stdio::piped());
                counts[0] += usize::from(row[2] == "syntax-refusal");
                counts[1] += usize::from(row[2] == "help-no-io");
                None
            }
            "null-stdin" => {
                counts[2] += 1;
                None
            }
            "regular-stdin" => {
                cmd.stdin(Stdio::from(regular.try_clone().unwrap()));
                counts[3] += 1;
                None
            }
            "short-fifo" => {
                cmd.stdin(Stdio::piped());
                counts[4] += 1;
                Some(phrase(Profile::Mainnet)[..15].to_vec())
            }
            "create-mainnet" | "create-chipnet" | "existing-target" | "closed-stdout" => continue,
            _ => panic!("closed initializer condition"),
        };
        let mut process = Process::spawn(cmd);
        if let Some(input) = input {
            feed(&mut process, &input);
        }
        // Syntax/help cases deliberately keep the FIFO writer open without
        // EOF: reading it would prevent this bounded child from completing.
        let output = process.finish();
        if row[1] == "help" {
            assert_output(
                output,
                row[6].parse().unwrap(),
                &super::export::initialize_help(&row),
                &bytes(row[5]),
                row[0],
            );
        } else {
            exact_output(output, &row);
        }
        absent(&state);
        absent(&opaque);
        assert!(
            tree(&temporary.0) == original,
            "input failure preserves owned tree"
        );
        assert_eq!(regular.stream_position().unwrap(), position);
    }
    assert_eq!(counts, [37, 1, 3, 1, 1]);
}

#[derive(Clone, Copy)]
struct Ids {
    wallet: [u8; 16],
    recovery: [u8; 16],
    account: [u8; 16],
}

fn inspect_created(parent: &Path, state: &Path, profile: Profile, material: &[u8]) -> Ids {
    let uid = fs::metadata(parent).unwrap().uid();
    for (name, directory, mode, length) in [
        ("", true, 0o700, None),
        ("wallet.lock", false, 0o600, Some(0)),
        ("owner.bootstrap", false, 0o600, Some(32)),
        ("wallet.oliv", false, 0o600, None),
    ] {
        let metadata = fs::symlink_metadata(state.join(name)).unwrap();
        assert!(
            metadata.is_dir() == directory && (directory || metadata.is_file()),
            "required node type"
        );
        assert_eq!(metadata.mode() & 0o7777, mode);
        assert_eq!(metadata.uid(), uid);
        if let Some(length) = length {
            assert_eq!(metadata.len(), length);
        }
    }
    let length = fs::metadata(state.join("wallet.oliv")).unwrap().len();
    assert!((145..=67_109_008).contains(&length));
    let envelope = fs::read(state.join("wallet.oliv")).unwrap();
    let fields = [
        (0, "4f4c495643535431"),
        (8, "0100"),
        (10, "8000"),
        (48, "01"),
        (49, "01"),
        (50, "13"),
        (51, "01"),
        (52, "00000100"),
        (56, "03000000"),
        (60, "04000000"),
        (104, "0100000000000000"),
        (120, "05000000"),
        (124, "00000000"),
    ];
    for (offset, expected) in fields {
        let expected = bytes(expected);
        assert!(
            envelope[offset..offset + expected.len()] == expected,
            "fixed format field"
        );
    }
    let (height, hash, network) = birthday(profile);
    assert!(envelope[12..16] == network.to_le_bytes());
    let ciphertext = u64::from_le_bytes(envelope[112..120].try_into().unwrap());
    assert!((1..=67_108_864).contains(&ciphertext));
    assert_eq!(length, 144 + ciphertext);
    // Header checks above are format observations, not validated identity.
    let mut wallet = Wallet::open(state, profile).unwrap();
    assert!(wallet.is_locked() && !wallet.durability_uncertain());
    assert!(matches!(wallet.info(), Err(WalletError::Locked)));
    wallet.unlock(material).unwrap();
    let info = wallet.info().unwrap();
    assert!(info.profile == profile);
    let ids = Ids {
        wallet: info.wallet_id,
        recovery: info.recovery_generation,
        account: info.account_id,
    };
    assert!(ids.wallet != [0; 16] && ids.recovery != [0; 16] && ids.account != [0; 16]);
    assert!(ids.wallet != ids.recovery && ids.wallet != ids.account && ids.recovery != ids.account);
    assert_eq!(info.sequence, 1);
    assert_eq!(info.birthday_height, height);
    assert!(info.birthday_hash == hash);
    assert_eq!((info.receive_next, info.change_next), (0, 0));
    assert!(
        info.discovery_complete
            && info.authority_history_complete
            && !info.restricted
            && !info.scan_complete
    );
    assert_eq!(info.availability.as_str(), "unavailable");
    assert!(
        envelope[16..32] == ids.wallet && envelope[32..48] == ids.recovery,
        "validated header linkage"
    );
    let scan = wallet.scan_view().unwrap();
    assert_eq!(scan.selected_tip.height, height);
    assert!(scan.selected_tip.hash == hash && scan.scan_tip.is_none());
    assert!(!scan.scan_complete && scan.discovery_complete && !scan.spend_ready);
    assert_eq!(scan.availability.as_str(), "unavailable");
    assert!(scan.observed_at_utc.is_none());
    assert_eq!(
        scan.blocker.map(|blocker| blocker.as_str()),
        Some("unavailable")
    );
    assert!(
        scan.confirmed_sat.is_none()
            && scan.immature_sat.is_none()
            && scan.eligible_plain_sat.is_none()
    );
    assert!(scan.unsupported_token_sat.is_none() && scan.unsupported_token_output_count.is_none());
    assert_eq!((scan.utxo_count, scan.transaction_count), (0, 0));
    assert!(wallet.scanned_utxos().unwrap().is_empty());
    assert!(wallet.scanned_transactions().unwrap().is_empty());
    // Drop releases this inspecting owner before any later runtime starts.
    drop(wallet);
    ids
}

fn initialize(row: &[&str], state: &Path, material: &[u8]) -> Output {
    let args = arguments(row, state, state, state);
    let mut cmd = command(&args);
    cmd.stdin(Stdio::piped());
    let mut process = Process::spawn(cmd);
    feed(&mut process, material);
    process.finish()
}

fn preserve(parent: &Path, state: &Path) {
    let before = tree(parent);
    let row = case("initialize-existing-target");
    exact_output(initialize(&row, state, &phrase(Profile::Mainnet)), &row);
    assert!(
        tree(parent) == before,
        "refused initialization preserves whole tree and identities"
    );
}

fn preservation_cases(parent: &Path, complete: &Path) {
    preserve(parent, complete);
    let held = Wallet::open(complete, Profile::Mainnet).unwrap();
    preserve(parent, complete);
    drop(held);
    let empty = parent.join("empty");
    fs::DirBuilder::new().mode(0o700).create(&empty).unwrap();
    preserve(parent, &empty);
    let incomplete = parent.join("incomplete");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&incomplete)
        .unwrap();
    private_file(&incomplete.join("wallet.lock"), b"");
    private_file(
        &incomplete.join("owner.bootstrap"),
        &bytes("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"),
    );
    preserve(parent, &incomplete);
    let regular = parent.join("regular");
    private_file(
        &regular,
        &bytes("7072656578697374696e672d696e697469616c697a6174696f6e2d7461726765740a"),
    );
    preserve(parent, &regular);
    let referent = parent.join("referent");
    fs::DirBuilder::new().mode(0o700).create(&referent).unwrap();
    private_file(&referent.join("sentinel"), b"public referent sentinel");
    let live = parent.join("live-link");
    std::os::unix::fs::symlink("referent", &live).unwrap();
    preserve(parent, &live);
    let dangling = parent.join("dangling-link");
    std::os::unix::fs::symlink("absent-referent", &dangling).unwrap();
    preserve(parent, &dangling);
}

pub(super) fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) struct Store<'a> {
    pub(super) state: &'a Path,
    pub(super) profile: Profile,
    pub(super) peer: TcpListener,
}
impl Store<'_> {
    pub(super) fn start(&self) -> Process {
        let args = vec![
            "runtime".into(),
            "serve".into(),
            "--profile".into(),
            name(self.profile).into(),
            "--state-dir".into(),
            self.state.as_os_str().to_os_string(),
            "--peer".into(),
            self.peer.local_addr().unwrap().to_string().into(),
        ];
        let mut process = Process::spawn(command(&args));
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            assert!(
                process.child.try_wait().unwrap().is_none(),
                "cold runtime exited before bind"
            );
            if self.state.join("owner.sock").exists() && self.state.join("agent.sock").exists() {
                return process;
            }
            assert!(Instant::now() < deadline, "cold runtime bind timed out");
            thread::sleep(Duration::from_millis(5));
        }
    }
    pub(super) fn owner(
        &self,
        pins: Option<([u8; 16], [u8; 16])>,
        method: &str,
        params: Option<&str>,
        input: Option<&[u8]>,
    ) -> Output {
        let mut args = vec![
            "runtime".into(),
            "owner".into(),
            "--profile".into(),
            name(self.profile).into(),
            "--state-dir".into(),
            self.state.as_os_str().to_os_string(),
        ];
        if let Some((wallet, recovery)) = pins {
            args.extend([
                "--wallet-id".into(),
                hex(&wallet).into(),
                "--recovery-generation".into(),
                hex(&recovery).into(),
            ]);
        } else {
            args.push("--locked".into());
        }
        args.extend(["--method".into(), method.into()]);
        if let Some(params) = params {
            args.extend(["--params".into(), params.into()]);
        }
        let mut cmd = command(&args);
        if input.is_some() {
            cmd.stdin(Stdio::piped());
        }
        let mut process = Process::spawn(cmd);
        if let Some(input) = input {
            feed(&mut process, input);
        }
        process.finish()
    }
    pub(super) fn no_peer(&self) {
        assert!(
            matches!(self.peer.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
            "no cold-header peer acquisition"
        );
    }
}

pub(super) fn control(
    output: Output,
    profile: Profile,
    phase: wire::ProcessState,
) -> wire::OwnerStatus {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "owner control success"
    );
    let data = output
        .stdout
        .strip_prefix(b"{\"ok\":true,\"data\":")
        .and_then(|bytes| bytes.strip_suffix(b"}\n"))
        .expect("fixed public control envelope");
    let mut framed = b"{\"version\":1,\"id\":\"observed\",\"result\":".to_vec();
    framed.extend_from_slice(data);
    framed.push(b'}');
    // Decoding observes returned operands; fixed phase/profile and native
    // independently checked identity linkage remain the expected properties.
    let status = wire::decode_reply(&framed)
        .unwrap()
        .into_owner_status()
        .unwrap();
    assert!(status.profile == profile && status.process_state == phase);
    status
}

fn recovery(store: &Store<'_>, pins: ([u8; 16], [u8; 16]), account: [u8; 16]) {
    let wallet = hex(&pins.0);
    let recovery = hex(&pins.1);
    let account = hex(&account);
    let params = format!("{{\"wallet_id\":\"{wallet}\"}}");
    let output = store.owner(Some(pins), "get_recovery_status", Some(&params), None);
    let network = birthday(store.profile).2;
    // All nine fixed fields come from public_recovery_status; only the three
    // previously validated identity operands are substituted.
    let expected = format!(
        "{{\"ok\":true,\"data\":{{\"wallet_id\":\"{wallet}\",\"account_id\":\"{account}\",\"network\":{network},\"recovery_state\":\"enabled\",\"authority_history_complete\":true,\"discovery_complete\":true,\"recovery_generation\":\"{recovery}\",\"liability_operation_ids\":[],\"blocker\":null}}}}\n"
    );
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "cold recovery metadata success"
    );
    assert!(
        output.stdout == expected.as_bytes(),
        "independent public recovery properties and account linkage"
    );
}

fn lifecycle(state: &Path, profile: Profile, material: &[u8], ids: Ids) {
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let store = Store {
        state,
        profile,
        peer,
    };
    for restart in 0..2 {
        let server = store.start();
        let locked = control(
            store.owner(None, "get_owner_status", None, None),
            profile,
            wire::ProcessState::Locked,
        );
        assert!(locked.wallet_id.is_none() && locked.recovery_generation.is_none());
        let unlocked = control(
            store.owner(None, "unlock", None, Some(material)),
            profile,
            wire::ProcessState::Unlocked,
        );
        let pins = (
            unlocked.wallet_id.unwrap(),
            unlocked.recovery_generation.unwrap(),
        );
        assert!(
            pins.0 == ids.wallet && pins.1 == ids.recovery,
            "delivered validated pins retain identity"
        );
        recovery(&store, pins, ids.account);
        let (mode, revision) = match (profile, restart) {
            (Profile::Mainnet, 0) => ("autonomous", 2),
            (Profile::Mainnet, _) => ("autonomous", 3),
            (Profile::Chipnet, _) => ("approvalRequired", 2),
        };
        let policy = format!(
            r#"{{"wallet_id":"{}","request_key":"{}","expected_policy_revision":"{revision}","policy":"{mode}"}}"#,
            hex(&pins.0),
            hex(&[0xe2 + restart; 32])
        );
        let outcome = store.owner(Some(pins), "set_payment_policy", Some(&policy), None);
        assert!(outcome.status.success() && outcome.stderr.is_empty());
        let accepted_revision = if profile == Profile::Mainnet { 3 } else { 2 };
        let expected = format!(
            "{{\"ok\":true,\"data\":{{\"target_id\":null,\"resulting_revision\":\"{accepted_revision}\"}}}}\n"
        );
        assert!(
            outcome.stdout == expected.as_bytes(),
            "accepted policy receipt"
        );
        if profile == Profile::Mainnet && restart == 0 {
            super::frontiers::fresh(&store, pins, ids.wallet, ids.account);
        }
        if restart == 0 {
            let locked = control(
                store.owner(Some(pins), "lock", None, None),
                profile,
                wire::ProcessState::Locked,
            );
            assert!(locked.wallet_id.is_none() && locked.recovery_generation.is_none());
            control(
                store.owner(None, "shutdown", None, None),
                profile,
                wire::ProcessState::Stopping,
            );
        } else {
            control(
                store.owner(Some(pins), "shutdown", None, None),
                profile,
                wire::ProcessState::Stopping,
            );
        }
        let output = server.finish();
        assert!(
            output.status.success() && output.stdout.is_empty() && output.stderr.is_empty(),
            "explicit cold runtime shutdown"
        );
        store.no_peer();
    }
}

fn closed_stdout(row: &[&str], state: &Path, material: &[u8]) -> Output {
    let (writer, receiver) = UnixStream::pair().unwrap();
    drop(receiver); // No receiver exists even before the actual child starts.
    let mut cmd = command(&arguments(row, state, state, state));
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    drop(cmd);
    let stderr = collect(child.stderr.take().unwrap());
    let mut process = Process {
        child,
        stdout: Some(collect(io::empty())),
        stderr: Some(stderr),
        exited: false,
    };
    feed(&mut process, material);
    process.finish()
}

#[test]
fn initialize_owned_profiles_preserve_nodes_and_survive_output_loss() {
    check_references();
    for (profile, id) in [
        (Profile::Mainnet, "initialize-mainnet-success"),
        (Profile::Chipnet, "initialize-chipnet-success"),
    ] {
        let temporary = Temporary::new();
        let material = phrase(profile);
        let (state, row) = if profile == Profile::Chipnet {
            if qualified_filename_setup(&temporary.0) {
                let captured = case(id);
                assert_eq!(
                    OPAQUE_REFUSAL[3], captured[3],
                    "literal opaque argv retained"
                );
                assert_eq!(
                    CHIPNET_PORTABLE[4..],
                    captured[4..],
                    "unchanged success result"
                );
                let opaque = opaque_state(&temporary.0);
                let before = tree(&temporary.0);
                exact_output(
                    initialize(&OPAQUE_REFUSAL, &opaque, &material),
                    &OPAQUE_REFUSAL,
                );
                absent(&opaque);
                assert!(
                    tree(&temporary.0) == before,
                    "opaque namespace refusal preserves whole parent"
                );
                (temporary.0.join("state"), CHIPNET_PORTABLE.to_vec())
            } else {
                (opaque_state(&temporary.0), case(id))
            }
        } else {
            (temporary.0.join("state"), case(id))
        };
        exact_output(initialize(&row, &state, &material), &row);
        let ids = inspect_created(&temporary.0, &state, profile, &material);
        if profile == Profile::Mainnet {
            preservation_cases(&temporary.0, &state);
        }
        lifecycle(&state, profile, &material, ids);
    }
    let temporary = Temporary::new();
    let state = temporary.0.join("state");
    let material = phrase(Profile::Mainnet);
    let row = case("initialize-closed-stdout");
    exact_output(closed_stdout(&row, &state, &material), &row);
    inspect_created(&temporary.0, &state, Profile::Mainnet, &material);
    preserve(&temporary.0, &state);
}
