//! Browser wallet qualification through the packaged executable on loopback.

#[cfg(target_os = "macos")]
#[path = "everyday_wallet/app_session.rs"]
mod app_session;
#[path = "everyday_wallet/vault.rs"]
mod vault;

use olivine::{
    backup_handoff,
    cashaddr::{self, Network},
    contextual::{Clock, Profile},
    local_protocol::{OwnerStatus, ProcessState},
    runtime_client,
    wallet::Wallet,
};
use std::{
    fmt::Write as _,
    fs, io,
    io::{BufRead, BufReader, Read, Write as _},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const ALPHA: &str = "alpha";
const BRAVO: &str = "bravo";
const ALPHA_VAULT: &str = "synthetic-alpha-vault-secret";
const BRAVO_VAULT: &str = "synthetic-bravo-vault-secret";
const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const SEED: &str = "  \u{212b}\u{0315}\u{0300} airgapped-iris-cedar  ";
const ACCOUNT: &str = "m/44'/145'/7'/3";
// Independently computed BIP39/BIP32/CashAddr vectors also checked by the
// protected CLI fixture in hd_account_cli.rs.
const MATCH: &str = "bitcoincash:qzmsj2hpw5csy0jqrnp5ar23t7z6du6fccm9z99wwy";
const MISMATCH: &str = "bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6";
const TIMEOUT: Duration = Duration::from_secs(45);

struct Wallets(PathBuf);

impl Wallets {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let tmp = fs::canonicalize("/tmp").unwrap();
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = tmp.join(format!("ow-{}-{id}", std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create private browser fixture: {error}"),
            }
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn private_directory(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        path
    }

    fn stop(&self, name: &str) {
        let path = self.path(name);
        let result = setup("stop", &path).output().unwrap();
        assert!(result.status.success(), "setup stop failed for {name}");
        assert!(wait_for_offline(&path), "{name} authority did not stop");
    }
}

fn protected(mut command: Command, input: &[u8]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn clock() -> Clock {
    Clock::Healthy(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
}

impl Drop for Wallets {
    fn drop(&mut self) {
        for name in [ALPHA, BRAVO] {
            let path = self.path(name);
            if path.join("wallet/owner.sock").exists() {
                let _ = setup("stop", &path).output();
                wait_for_offline(&path);
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn setup(action: &str, path: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_olivine"));
    command
        .env_clear()
        .args(["setup", action, "--directory"])
        .arg(path)
        .stdin(Stdio::null());
    command
}

fn wait_for_offline(path: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if setup("status", path).output().is_ok_and(|status| {
            status.status.success()
                && String::from_utf8_lossy(&status.stdout).contains("Wallet authority is offline.")
        }) {
            return true;
        }
        thread::sleep(Duration::from_millis(30));
    }
    false
}

fn owner(path: &Path, profile: Profile) -> OwnerStatus {
    runtime_client::inspect_owner(&path.join("wallet"), profile)
        .unwrap()
        .into_owner_status()
        .unwrap()
}

struct SessionProcess(Option<Child>);

impl Drop for SessionProcess {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct Browser {
    process: SessionProcess,
    address: SocketAddr,
    path: String,
}

impl Browser {
    fn open(parent: &Path) -> Self {
        let child = setup("wallet", parent)
            .arg("--print-url")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut process = SessionProcess(Some(child));
        let stdout = process.0.as_mut().unwrap().stdout.take().unwrap();
        let (send, receive) = mpsc::sync_channel(1);
        let read = thread::spawn(move || {
            let mut line = String::new();
            let result = BufReader::new(stdout).take(256).read_line(&mut line);
            let _ = send.send(result.map(|_| line));
        });
        let url = receive
            .recv_timeout(TIMEOUT)
            .expect("browser URL timed out")
            .unwrap();
        read.join().unwrap();
        let (host, token) = url
            .trim_end()
            .strip_prefix("http://")
            .and_then(|url| url.split_once('/'))
            .expect("local browser URL");
        let address: SocketAddr = host.parse().unwrap();
        assert_eq!(address.ip(), Ipv4Addr::LOCALHOST);
        assert_eq!(token.len(), 64);
        assert!(
            token
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        );
        Self {
            process,
            address,
            path: format!("/{token}"),
        }
    }

    fn exchange(&self, request: &str) -> String {
        let mut stream = TcpStream::connect_timeout(&self.address, TIMEOUT).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(TIMEOUT)).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        stream.take(160_000).read_to_string(&mut response).unwrap();
        assert_private(&response);
        response
    }

    fn get(&self, host: &str) -> String {
        self.exchange(&format!(
            "GET {} HTTP/1.1\r\nHost: {host}\r\nSec-Fetch-Site: none\r\n\r\n",
            self.path
        ))
    }

    fn post_at(&self, origin: &str, token: &str, action: &str, fields: &[(&str, &str)]) -> String {
        let mut body = format!("csrf={token}&action={action}");
        for &(key, value) in fields {
            let _ = write!(body, "&{key}=");
            for byte in value.bytes() {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                    body.push(char::from(byte));
                } else {
                    let _ = write!(body, "%{byte:02X}");
                }
            }
        }
        self.exchange(&format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            self.path, self.address, body.len()
        ))
    }

    fn post(&self, token: &str, action: &str, fields: &[(&str, &str)]) -> String {
        let response = self.post_at(&format!("http://{}", self.address), token, action, fields);
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        response
    }

    fn close(mut self, token: &str) {
        assert!(
            self.post(token, "close", &[])
                .contains("Wallet session closed.")
        );
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let child = self.process.0.as_mut().unwrap();
            if child.try_wait().unwrap().is_some() {
                let result = self.process.0.take().unwrap().wait_with_output().unwrap();
                assert_private(std::str::from_utf8(&result.stderr).unwrap());
                assert!(result.status.success());
                assert!(result.stderr.is_empty());
                return;
            }
            assert!(Instant::now() < deadline, "browser session did not exit");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

fn assert_private(text: &str) {
    for secret in [
        ALPHA_VAULT,
        BRAVO_VAULT,
        "abandon abandon",
        "airgapped-iris-cedar",
    ] {
        assert!(
            !text.contains(secret),
            "private form value appeared in output"
        );
    }
}

fn csrf(page: &str) -> &str {
    let token = page
        .split_once("name=\"csrf\" value=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(token, _)| token)
        .expect("private form CSRF token");
    assert_eq!(token.len(), 64);
    token
}

fn receive_address(page: &str) -> &str {
    let (_, section) = page
        .split_once("<section><h2>Receive</h2>")
        .expect("receive section");
    let (prefix, address) = section
        .split_once("<code>")
        .expect("verified receive address");
    assert!(!prefix.contains("</section>"));
    let (address, _) = address.split_once("</code>").unwrap();
    assert!(cashaddr::decode(Network::Chipnet, address).is_ok());
    address
}

fn dashboard(page: &str, name: &str) {
    assert!(
        page.contains(&format!("<h1>{name}</h1>")),
        "named wallet did not open: {name}"
    );
    assert!(page.contains("<strong>Offline</strong>"));
    assert!(page.contains("Current spendable balance unavailable"));
    assert!(page.contains("<h2>Recent transactions</h2>"));
}

#[test]
fn browser_exposes_mainnet_discovery_and_reconnects_to_a_saved_peer() {
    let wallets = Wallets::new();
    let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    peer.set_nonblocking(true).unwrap();
    let address = peer.local_addr().unwrap().to_string();
    let (finish_peer, finished) = mpsc::channel::<()>();
    let (connected, connections) = mpsc::channel();
    let loopback = thread::spawn(move || {
        while finished.recv_timeout(Duration::from_millis(10))
            == Err(mpsc::RecvTimeoutError::Timeout)
        {
            while let Ok((stream, _)) = peer.accept() {
                // This fixture measures the actual selected TCP route. Close
                // promptly so an unanswered peer handshake cannot delay stop.
                drop(stream);
                if connected.send(()).is_err() {
                    return;
                }
            }
        }
    });
    let browser = Browser::open(&wallets.0);
    let chooser = browser.get(&browser.address.to_string());
    assert!(chooser.contains(r#"<option value="discover">Connect to public BCH Mainnet</option>"#));
    assert!(chooser.contains(r#"<option value="offline">Work offline</option>"#));
    let created = browser.post(
        csrf(&chooser),
        "create",
        &[
            ("name", ALPHA),
            ("network", "mainnet"),
            ("connection", "peer"),
            ("peer", &address),
            ("vault", ALPHA_VAULT),
            ("vault-confirm", ALPHA_VAULT),
        ],
    );
    assert!(created.contains("<h1>alpha</h1>"));
    connections
        .recv_timeout(TIMEOUT)
        .expect("the selected peer was not contacted");
    let identity = owner(&wallets.path(ALPHA), Profile::Mainnet);
    let pinned_path = wallets.path(ALPHA).join("guided-peer-v1");
    let pinned = fs::read(&pinned_path).unwrap();
    assert_eq!(pinned[0], b'p');
    assert_eq!(&pinned[1..1 + address.len()], address.as_bytes());
    browser.close(csrf(&created));
    wallets.stop(ALPHA);
    while connections.try_recv().is_ok() {}

    let browser = Browser::open(&wallets.0);
    let chooser = browser.get(&browser.address.to_string());
    let reopened = browser.post(
        csrf(&chooser),
        "open",
        &[("name", ALPHA), ("vault", ALPHA_VAULT)],
    );
    assert!(reopened.contains("<h1>alpha</h1>"));
    connections
        .recv_timeout(TIMEOUT)
        .expect("the reopened wallet did not contact its saved peer");
    assert_eq!(fs::read(&pinned_path).unwrap(), pinned);
    let after = owner(&wallets.path(ALPHA), Profile::Mainnet);
    assert_eq!(after.wallet_id, identity.wallet_id);
    assert_eq!(after.recovery_generation, identity.recovery_generation);
    browser.close(csrf(&reopened));
    wallets.stop(ALPHA);
    finish_peer.send(()).unwrap();
    loopback.join().unwrap();
}

#[test]
fn browser_pair_checks_the_original_receive_before_the_runner_can_verify_funding() {
    let runner_home = Wallets::new();
    let owner_home = Wallets::new();
    let runner = runner_home.path(ALPHA);
    let mut initialize = setup("init", &runner);
    initialize.args(["--profile", "chipnet"]);
    assert!(
        protected(initialize, ALPHA_VAULT.as_bytes())
            .status
            .success()
    );

    let mut source = Wallet::open(&runner.join("wallet"), Profile::Chipnet).unwrap();
    source.unlock(ALPHA_VAULT.as_bytes()).unwrap();
    let source_info = source.info().unwrap();
    let first = source
        .receive(source_info.account_id, Profile::Chipnet, [1; 32], clock())
        .unwrap();
    drop(source);

    let runner_pins = runner_home.private_directory("pins");
    let owner_pins = owner_home.private_directory("pins");
    let outbox = runner_home.private_directory("outbox");
    let inbox = owner_home.private_directory("inbox");
    let acknowledgments = owner_home.private_directory("acknowledgments");
    let key_document = runner_pins.join("source.txt");
    let runner_key = backup_handoff::create_identity(&runner_pins).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key_document)
        .unwrap()
        .write_all(format!("{}\n", hex(&runner_key)).as_bytes())
        .unwrap();
    backup_handoff::prepare_owner_pairing(&owner_pins, &key_document).unwrap();
    backup_handoff::pin_peer(
        &runner_pins,
        backup_handoff::create_identity(&owner_pins).unwrap(),
    )
    .unwrap();

    let mut offer = setup("pair-wallet-offer", &runner);
    offer
        .arg("--pairing-directory")
        .arg(&runner_pins)
        .arg("--owner-code-key")
        .arg(owner_pins.join("owner-code-key.txt"))
        .arg("--outbox")
        .arg(&outbox)
        .args([
            "--operation-id",
            &hex(&first.operation_id),
            "--receive-end",
            "8",
            "--change-end",
            "8",
        ]);
    let offered = protected(offer, ALPHA_VAULT.as_bytes());
    assert!(
        offered.status.success(),
        "signed offer could not be created"
    );
    assert!(!String::from_utf8_lossy(&offered.stdout).contains(&first.address));
    for file in ["ordinary-pair-offer", "ordinary-pair-package.oliv"] {
        fs::copy(outbox.join(file), inbox.join(file)).unwrap();
    }
    let verify = || {
        Command::new(env!("CARGO_BIN_EXE_olivine"))
            .args(["setup", "pair-wallet-verify", "--pairing-directory"])
            .arg(&runner_pins)
            .arg("--outbox")
            .arg(&outbox)
            .arg("--acknowledgment")
            .arg(acknowledgments.join("ordinary-pair-ack"))
            .output()
            .unwrap()
    };
    assert!(!verify().status.success());

    let browser = Browser::open(&owner_home.0);
    let chooser = browser.get(&browser.address.to_string());
    let fields = |expected| {
        [
            ("name", BRAVO),
            ("vault", BRAVO_VAULT),
            ("vault-confirm", BRAVO_VAULT),
            ("pairing", owner_pins.to_str().unwrap()),
            ("inbox", inbox.to_str().unwrap()),
            ("expected", expected),
            ("ack-directory", acknowledgments.to_str().unwrap()),
        ]
    };
    let other = cashaddr::encode(Network::Chipnet, &[9; 20]);
    let refused = browser.post(csrf(&chooser), "pair", &fields(&other));
    assert!(
        refused.contains("Could not authenticate the pairing or match its first receive address")
    );
    assert!(!owner_home.path(BRAVO).exists());
    assert!(!acknowledgments.join("ordinary-pair-ack").exists());
    let paired = browser.post(csrf(&refused), "pair", &fields(&first.address));
    dashboard(&paired, BRAVO);
    let owner_info = owner(&owner_home.path(BRAVO), Profile::Chipnet);
    assert_ne!(owner_info.wallet_id, Some(source_info.wallet_id));
    let verified = verify();
    assert!(verified.status.success());
    assert_eq!(
        String::from_utf8(verified.stdout).unwrap().lines().last(),
        Some(first.address.as_str())
    );
    let issued = browser.post(csrf(&paired), "receive", &[]);
    let owner_address = receive_address(&issued);
    assert_ne!(owner_address, first.address);
    browser.close(csrf(&issued));
    owner_home.stop(BRAVO);

    let again = Browser::open(&owner_home.0);
    let chooser = again.get(&again.address.to_string());
    let mut duplicate = fields(&first.address);
    duplicate[0] = ("name", "duplicate");
    let refused = again.post(csrf(&chooser), "pair", &duplicate);
    assert!(refused.contains("Could not verify the pairing"));
    assert!(!owner_home.path("duplicate").exists());
    let original_ack = fs::read(acknowledgments.join("ordinary-pair-ack")).unwrap();
    let resumed = again.post(csrf(&refused), "pair", &fields(&first.address));
    dashboard(&resumed, BRAVO);
    assert_eq!(
        fs::read(acknowledgments.join("ordinary-pair-ack")).unwrap(),
        original_ack
    );
    again.close(csrf(&resumed));
    owner_home.stop(BRAVO);

    let mut source = Wallet::open(&runner.join("wallet"), Profile::Chipnet).unwrap();
    source.unlock(ALPHA_VAULT.as_bytes()).unwrap();
    let next = source
        .receive(source_info.account_id, Profile::Chipnet, [2; 32], clock())
        .unwrap();
    assert_ne!(next.address, owner_address);
}

#[test]
fn browser_wallet_creates_restores_and_reopens_only_the_authenticated_selection() {
    let wallets = Wallets::new();
    let browser = Browser::open(&wallets.0);
    let chooser = browser.get(&browser.address.to_string());
    assert!(chooser.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(chooser.contains("Cache-Control: no-store\r\n"));
    assert!(chooser.contains("form-action 'self'"));
    assert!(
        browser
            .get(&format!("localhost:{}", browser.address.port()))
            .starts_with("HTTP/1.1 404 Not Found")
    );
    let create = [
        ("name", ALPHA),
        ("network", "chipnet"),
        ("vault", ALPHA_VAULT),
        ("vault-confirm", ALPHA_VAULT),
    ];
    assert!(
        browser
            .post_at("http://example.test", csrf(&chooser), "create", &create)
            .starts_with("HTTP/1.1 404 Not Found")
    );
    let bad = browser.post(&"00".repeat(32), "create", &create);
    assert!(bad.contains("wallet form could not be verified"));
    assert!(!wallets.path(ALPHA).exists());
    // An interrupted request never supplies the full framed form to the wallet.
    let prefix = format!(
        "csrf={}&action=create&name={ALPHA}&network=chipnet&vault={ALPHA_VAULT}",
        csrf(&chooser)
    );
    let mut partial = TcpStream::connect_timeout(&browser.address, TIMEOUT).unwrap();
    write!(partial,
        "POST {} HTTP/1.1\r\nHost: {}\r\nOrigin: http://{}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{prefix}",
        browser.path, browser.address, browser.address, prefix.len() + 32,
    ).unwrap();
    partial.shutdown(Shutdown::Write).unwrap();
    partial.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut interrupted = String::new();
    partial.read_to_string(&mut interrupted).unwrap();
    assert_private(&interrupted);
    assert!(!wallets.path(ALPHA).exists());
    let created = browser.post(csrf(&chooser), "create", &create);
    dashboard(&created, ALPHA);
    assert_ne!(csrf(&chooser), csrf(&created));
    let first_identity = owner(&wallets.path(ALPHA), Profile::Chipnet);
    assert_eq!(first_identity.process_state, ProcessState::Unlocked);
    let snapshot_path = wallets.path(ALPHA).join("wallet/wallet.oliv");
    let before_receive = fs::read(&snapshot_path).unwrap();
    let issued = browser.post(csrf(&created), "receive", &[]);
    let address = receive_address(&issued);
    let committed = fs::read(&snapshot_path).unwrap();
    assert_ne!(committed, before_receive);
    let retry = browser.post(csrf(&created), "receive", &[]);
    assert_eq!(receive_address(&retry), address);
    assert_eq!(fs::read(&snapshot_path).unwrap(), committed);

    let locked = browser.post(csrf(&retry), "lock", &[]);
    assert!(locked.contains("<option value=\"alpha\">alpha</option>"));
    assert!(!locked.contains(address));
    assert_eq!(
        owner(&wallets.path(ALPHA), Profile::Chipnet).process_state,
        ProcessState::Locked
    );
    let wrong = browser.post(
        csrf(&locked),
        "open",
        &[("name", ALPHA), ("vault", BRAVO_VAULT)],
    );
    assert!(wrong.contains("Could not unlock the selected wallet"));
    assert!(!wrong.contains("<h1>alpha</h1>"));
    assert_eq!(
        owner(&wallets.path(ALPHA), Profile::Chipnet).process_state,
        ProcessState::Locked
    );

    let restore = |expected| {
        [
            ("name", BRAVO),
            ("network", "mainnet"),
            ("vault", BRAVO_VAULT),
            ("vault-confirm", BRAVO_VAULT),
            ("words", WORDS),
            ("path", ACCOUNT),
            ("seed", SEED),
            ("expected", expected),
        ]
    };
    let mismatch = browser.post(csrf(&wrong), "restore", &restore(MISMATCH));
    assert!(mismatch.contains("The first receive address did not match the supplied address."));
    assert!(!wallets.path(BRAVO).exists());
    assert!(!mismatch.contains(MATCH));
    let restored = browser.post(csrf(&mismatch), "restore", &restore(MATCH));
    dashboard(&restored, BRAVO);
    assert!(restored.contains("The restored wallet is restricted."));
    assert!(restored.contains(MATCH));
    assert!(!restored.contains(address));
    let bravo = owner(&wallets.path(BRAVO), Profile::Mainnet);
    assert_ne!(bravo.wallet_id, first_identity.wallet_id);
    let stale = csrf(&restored).to_owned();
    browser.close(&stale);
    wallets.stop(ALPHA);
    wallets.stop(BRAVO);

    let wallet_path = wallets.path(ALPHA).join("wallet");
    let mut stored = Wallet::open(&wallet_path, Profile::Chipnet).unwrap();
    stored.unlock(ALPHA_VAULT.as_bytes()).unwrap();
    assert_eq!(stored.info().unwrap().receive_next, 1);
    drop(stored);

    let browser = Browser::open(&wallets.0);
    let chooser = browser.get(&browser.address.to_string());
    for name in [ALPHA, BRAVO] {
        assert!(chooser.contains(&format!("<option value=\"{name}\">{name}</option>")));
    }
    let open = [("name", ALPHA), ("vault", ALPHA_VAULT)];
    let refused = browser.post(&stale, "open", &open);
    assert!(refused.contains("wallet form could not be verified"));
    assert!(!wallet_path.join("owner.sock").exists());
    let reopened = browser.post(csrf(&chooser), "open", &open);
    dashboard(&reopened, ALPHA);
    let reopened_identity = owner(&wallets.path(ALPHA), Profile::Chipnet);
    assert_eq!(reopened_identity, first_identity);
    let cross_wallet = browser.post(
        csrf(&reopened),
        "open",
        &[("name", BRAVO), ("vault", BRAVO_VAULT)],
    );
    assert!(cross_wallet.contains("Lock the current wallet before opening another."));
    dashboard(&cross_wallet, ALPHA);
    assert!(!wallets.path(BRAVO).join("wallet/owner.sock").exists());
    browser.close(csrf(&cross_wallet));
    wallets.stop(ALPHA);
}
