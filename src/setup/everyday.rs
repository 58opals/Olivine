//! The owner's ordinary wallet for the native app and local browser sessions.

use super::{
    Layout, MnemonicOptions, Owner, Result, SeedSetup, Wallet, create_layout_with, first_run,
    layout::PrivateDirectory, lifecycle, output, owner_browser::http, pairing, recovery,
    setup_path, unlock_with,
};
use crate::{
    cashaddr,
    contextual::Profile,
    json::Value,
    local_protocol::{Command, ProcessState, UnlockMaterial},
    runtime_client::CredentialName,
    wallet::{MnemonicBackup, ReceiveRequest, fresh_client_nonce},
    wallet_state::{address_network, hex},
};
use http::{Page, ProtectedForm, RequestBody, Server};
use std::{
    ffi::OsString,
    fmt::Write,
    thread,
    time::{Duration, Instant},
};

#[cfg(target_os = "macos")]
mod native;
#[cfg(target_os = "macos")]
pub(in crate::setup) use native::{
    install_local_monitor, local_monitor_publisher, local_receive_gate,
};
mod network;
mod send;
mod view;

const WRONG_VAULT: &str = "Could not unlock the selected wallet with that vault passphrase.";
const UNAVAILABLE: &str = "The selected wallet is unavailable. Reopen it to confirm its identity.";
const FORM: &str =
    "The wallet form could not be verified. Open the current wallet page and try again.";

pub(super) enum Mode {
    PrintUrl,
    #[cfg(target_os = "macos")]
    AppSession,
    #[cfg(target_os = "macos")]
    RecoverySession,
}

pub(super) fn open(directory: Option<OsString>, mode: Mode) -> Result<()> {
    match mode {
        Mode::PrintUrl => open_browser(directory),
        #[cfg(target_os = "macos")]
        Mode::AppSession => native::open(directory),
        #[cfg(target_os = "macos")]
        Mode::RecoverySession => native::open_recovery(directory),
    }
}

fn open_browser(directory: Option<OsString>) -> Result<()> {
    #[cfg(not(target_os = "macos"))]
    if directory.is_none() {
        return Err("On this platform, choose an explicit --directory and --print-url.");
    }
    let mut session = Session::open(directory)?;
    let server = Server::bind(nonce()?).map_err(|_| "Could not open a local wallet session.")?;
    output(format!("{}\n", server.url()).as_bytes())?;
    server
        .serve_forms(Duration::from_secs(1_800), |request| {
            session.respond(request)
        })
        .map_err(|_| "The local wallet session ended unexpectedly.")
}

fn nonce() -> Result<[u8; 32]> {
    fresh_client_nonce()
        .ok()
        .filter(|nonce| *nonce != [0; 32])
        .ok_or("Local wallet input could not be secured.")
}

struct Selected {
    name: String,
    layout: Layout,
    wallet_id: [u8; 16],
    generation: [u8; 16],
    account_id: [u8; 16],
    offline: bool,
}

impl Selected {
    fn owner(&self) -> Result<Owner<'_>> {
        let owner = Owner::unlocked(&self.layout, self.layout.status()?)?;
        if owner.wallet_id != self.wallet_id
            || owner.recovery_generation != self.generation
            || owner.recovery()?.account_id != self.account_id
        {
            return Err(UNAVAILABLE);
        }
        Ok(owner)
    }

    fn unlock(name: &str, layout: Layout, vault: &[u8]) -> Result<Self> {
        let authenticated =
            Wallet::authenticate_owner_snapshot(&layout.wallet(), layout.profile, vault, false)
                .map_err(|_| WRONG_VAULT)?;
        let peer = first_run::desktop_peer(&layout)?;
        if let Err(error) = lifecycle::ensure(&layout, peer) {
            if layout.endpoints_absent()
                || Wallet::recover_local_endpoints(&layout.wallet(), layout.profile).is_err()
            {
                return Err(error);
            }
            lifecycle::ensure(&layout, peer)?;
        }
        if layout.status()?.process_state == ProcessState::Locked {
            let input = UnlockMaterial::from_raw(vault.to_vec()).map_err(|_| WRONG_VAULT)?;
            unlock_with(&layout, input)?;
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            let status = layout.status()?;
            if status.process_state != ProcessState::Unlocking {
                break status;
            }
            if Instant::now() >= deadline {
                return Err("The wallet is reconciling. Wait briefly and open it again.");
            }
            thread::sleep(Duration::from_millis(100));
        };
        let owner = Owner::unlocked(&layout, status)?;
        if owner.wallet_id != authenticated.wallet_id
            || owner.recovery_generation != authenticated.generation
        {
            return Err(UNAVAILABLE);
        }
        let account_id = owner.recovery()?.account_id;
        Ok(Self {
            name: name.into(),
            wallet_id: authenticated.wallet_id,
            generation: authenticated.generation,
            account_id,
            layout,
            offline: peer == first_run::OFFLINE,
        })
    }

    fn lock(&self) -> Result<()> {
        self.owner()?
            .call(Command::Lock)?
            .into_owner_status()
            .map_err(|_| UNAVAILABLE)?;
        Ok(())
    }
}

struct Session {
    root: PrivateDirectory,
    selected: Option<Selected>,
    csrf: [u8; 32],
    receive: Option<([u8; 32], String)>,
}

#[derive(Default)]
struct ActionResult {
    messages: Vec<String>,
    backup: Option<(Profile, MnemonicBackup)>,
    done: bool,
    #[cfg(target_os = "macos")]
    protected_launch: bool,
    #[cfg(target_os = "macos")]
    local_enrollment: bool,
}

impl Session {
    fn open(directory: Option<OsString>) -> Result<Self> {
        let root = if let Some(directory) = directory {
            setup_path(&directory)?
        } else {
            let locations = super::MacLocations::current()?;
            let default = locations.default_directory()?;
            locations.prepare_catalog(&default)?;
            default.parent().ok_or(UNAVAILABLE)?.to_path_buf()
        };
        Ok(Self {
            root: PrivateDirectory::open_or_create(root).map_err(|_| UNAVAILABLE)?,
            selected: None,
            csrf: nonce()?,
            receive: None,
        })
    }

    fn respond(&mut self, request: RequestBody) -> Page {
        let mut html = String::with_capacity(4096);
        let mut outcome = ActionResult::default();
        if let RequestBody::Form(form) = request {
            let result = if form.verify_csrf(&self.csrf) {
                self.apply(&form, &mut outcome)
            } else {
                Err(FORM)
            };
            for message in &outcome.messages {
                view::paragraph(&mut html, message);
            }
            if let Err(error) = result {
                view::paragraph(&mut html, error);
            } else if let Some((profile, backup)) = outcome.backup {
                if let Ok(words) = std::str::from_utf8(backup.words.as_bytes()) {
                    html.push_str("<section><h2>Recovery backup</h2>");
                    view::paragraph(&mut html, words);
                    view::paragraph(&mut html, &format!("{} · {}", profile.name(), backup.path));
                    view::paragraph(
                        &mut html,
                        if backup.uses_passphrase {
                            "Record the words, network and path privately. Back up the exact seed passphrase you chose."
                        } else {
                            "Record the words, network and path privately. Use an empty BIP39 seed passphrase."
                        },
                    );
                    html.push_str(r#"</section><p><a href="">Close recovery backup</a></p>"#);
                    return view::document(html, false);
                }
                view::paragraph(&mut html, UNAVAILABLE);
            }
        }
        if !outcome.done {
            let result = if let Some(selected) = &self.selected {
                view::dashboard(self, selected, &mut html)
            } else {
                view::chooser(self, &mut html)
            };
            if let Err(error) = result {
                view::paragraph(&mut html, error);
                self.form(&mut html, "close");
                view::button(&mut html, "Close wallet session");
            }
        }
        view::document(html, outcome.done)
    }

    fn form(&self, html: &mut String, action: &str) {
        let _ = write!(
            html,
            r#"<form method="post" autocomplete="off"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="action" value="{action}">"#,
            hex(&self.csrf)
        );
    }

    fn apply(&mut self, form: &ProtectedForm, outcome: &mut ActionResult) -> Result<()> {
        match form.get("action").ok_or(FORM)? {
            "open" if form.has_only(&["csrf", "action", "name", "vault", "vault-format"]) => {
                let (name, vault) = named(form)?;
                self.available()?;
                let directory = self.root.child(name);
                super::layout::check_socket_path(&directory)?;
                let layout = Layout::open(directory)?;
                self.select(Selected::unlock(name, layout, vault.as_bytes())?)?;
            }
            "create" | "restore" => self.account(form, &mut outcome.messages)?,
            "pair" => self.pair(form, &mut outcome.messages)?,
            "connect-public" if form.has_only(&["csrf", "action", "vault", "vault-format"]) => {
                let selected = self.selected.as_ref().ok_or(UNAVAILABLE)?;
                let phrase = vault(form)?;
                match network::reattach(selected, phrase.as_bytes())? {
                    network::Reconnect::Unchanged(notice) => outcome.messages.push(notice.into()),
                    network::Reconnect::Connected(selected) => {
                        self.selected = Some(selected);
                        self.csrf = nonce()?;
                        outcome.messages.push(
                            "Saved a BCH Mainnet peer. The wallet is verifying the chain.".into(),
                        );
                    }
                }
            }
            "receive" if form.has_only(&["csrf", "action"]) => self.receive()?,
            "new-address" if form.has_only(&["csrf", "action"]) => self.receive = None,
            "backup" if form.has_only(&["csrf", "action", "vault", "vault-format"]) => {
                outcome.backup = Some(self.backup(form)?);
            }
            "lock" | "close" if form.has_only(&["csrf", "action"]) => {
                if let Some(selected) = self.selected.take()
                    && let Err(error) = selected.lock()
                {
                    self.selected = Some(selected);
                    return Err(error);
                }
                self.receive = None;
                self.csrf = nonce()?;
                if form.get("action") == Some("close") {
                    outcome.messages.push("Wallet session closed.".into());
                    outcome.done = true;
                }
            }
            "send_prepare" | "send_review" | "send_resume" | "send_clear" => {
                send::apply(
                    self.selected.as_ref().ok_or(UNAVAILABLE)?,
                    form,
                    &mut outcome.messages,
                )?;
            }
            _ => return Err(FORM),
        }
        Ok(())
    }

    fn available(&self) -> Result<()> {
        if self.selected.is_some() {
            return Err("Lock the current wallet before opening another.");
        }
        self.root.verify().map_err(|_| UNAVAILABLE)
    }

    fn select(&mut self, selected: Selected) -> Result<()> {
        self.csrf = nonce()?;
        self.selected = Some(selected);
        self.receive = None;
        Ok(())
    }

    fn account(&mut self, form: &ProtectedForm, messages: &mut Vec<String>) -> Result<()> {
        self.available()?;
        let restore = form.get("action") == Some("restore");
        if !form.has_only(&[
            "csrf",
            "action",
            "name",
            "network",
            "vault",
            "vault-confirm",
            "vault-format",
            "path",
            "seed-format",
            "seed",
            "connection",
            "peer",
            if restore { "words" } else { "seed-confirm" },
            "expected",
        ]) {
            return Err(FORM);
        }
        let (name, phrase) = named(form)?;
        confirm_vault(form, &phrase)?;
        let vault = phrase.as_bytes();
        let seed_format = form.get("seed-format");
        let seed = BrowserSecret::read_seed(seed_format, form.get("seed").unwrap_or(""))?;
        let (profile, options) = options(form, seed.as_bytes())?;
        let connection = network::Connection::read(form)?;
        let directory = self.root.child(name);
        super::layout::check_socket_path(&directory)?;
        recovery::require_fresh_destination(&directory)?;
        let (layout, prepared) = if restore {
            let words = form.get("words").ok_or(FORM)?;
            let entropy = crate::bip39::parse_entropy(words.as_bytes())
                .map_err(|_| "Enter 12, 15, 18, 21 or 24 checksum-valid English recovery words.")?;
            let expected = form
                .get("expected")
                .filter(|value| !value.is_empty())
                .map(|address| {
                    cashaddr::decode(address_network(profile), address).map_err(
                        |_| "Enter the full first receive CashAddr for the selected network.",
                    )
                })
                .transpose()?;
            let [first, _] = recovery::create_words_wallet(
                directory.clone(),
                profile,
                options.seed(entropy, profile),
                vault,
                expected,
            )?;
            messages.push(
                "The restored wallet is restricted. Its derived first receive address is:".into(),
            );
            messages.push(first);
            (Layout::open(directory)?, connection.prepare(profile)?)
        } else {
            let confirmation =
                BrowserSecret::read_seed(seed_format, form.get("seed-confirm").unwrap_or(""))?;
            if confirmation.as_bytes() != seed.as_bytes() {
                return Err("The BIP39 seed passphrases did not match.");
            }
            drop(confirmation);
            let prepared = connection.prepare(profile)?;
            let layout = create_layout_with(directory, profile, false, |layout| {
                Wallet::create_with_mnemonic_options(
                    &layout.wallet(),
                    profile,
                    vault,
                    options,
                    prepared.has_peer(),
                )
                .map(drop)
                .map_err(|_| super::INCOMPLETE_SETUP)
            })?;
            messages.push("Back up the recovery words before receiving BCH.".into());
            (layout, prepared)
        };
        drop(seed);
        prepared.pin(&layout, vault)?;
        if let Some(notice) = prepared.notice() {
            messages.push(notice.into());
        }
        self.select(Selected::unlock(name, layout, vault)?)
    }

    fn pair(&mut self, form: &ProtectedForm, messages: &mut Vec<String>) -> Result<()> {
        self.available()?;
        if !form.has_only(&[
            "csrf",
            "action",
            "name",
            "vault",
            "vault-confirm",
            "vault-format",
            "pairing",
            "inbox",
            "expected",
            "ack-directory",
            "connection",
            "peer",
        ]) {
            return Err(FORM);
        }
        let (name, phrase) = named(form)?;
        confirm_vault(form, &phrase)?;
        let vault = phrase.as_bytes();
        let accepted = pairing::Accept {
            pairing: setup_path(form.get("pairing").ok_or(FORM)?.as_ref())?,
            inbox: setup_path(form.get("inbox").ok_or(FORM)?.as_ref())?,
            expected: form.get("expected").ok_or(FORM)?.into(),
            acknowledgments: setup_path(form.get("ack-directory").ok_or(FORM)?.as_ref())?,
        };
        let connection = network::Connection::read(form)?;
        let directory = self.root.child(name);
        super::layout::check_socket_path(&directory)?;
        let layout = pairing::accept(directory, &accepted, vault)?;
        let prepared = connection.prepare(layout.profile)?;
        prepared.pin(&layout, vault)?;
        if let Some(notice) = prepared.notice() {
            messages.push(notice.into());
        }
        self.select(Selected::unlock(name, layout, vault)?)
    }

    fn receive(&mut self) -> Result<()> {
        if self.receive.is_none() {
            self.receive = Some((nonce()?, String::new()));
        }
        let (key, address) = self.receive.as_mut().ok_or(UNAVAILABLE)?;
        let selected = self.selected.as_ref().ok_or(UNAVAILABLE)?;
        let reply = selected
            .owner()?
            .call(Command::Receive(ReceiveRequest {
                wallet_id: selected.wallet_id,
                account_id: selected.account_id,
                profile: selected.layout.profile,
                request_key: *key,
            }))?
            .into_data()
            .map_err(|_| "Could not create the receive request.")?;
        let operation = field(&reply, "operation").ok_or(UNAVAILABLE)?;
        let value = string_field(operation, "address").ok_or(UNAVAILABLE)?;
        let hash = cashaddr::decode(address_network(selected.layout.profile), value)
            .map_err(|_| UNAVAILABLE)?;
        if string_field(operation, "kind") != Some("receive")
            || string_field(operation, "state") != Some("published")
            || string_field(operation, "account_id") != Some(hex(&selected.account_id).as_str())
            || string_field(operation, "request_key") != Some(hex(key).as_str())
            || string_field(operation, "script_hex")
                != Some(hex(&cashaddr::p2pkh_script(&hash)).as_str())
        {
            return Err(UNAVAILABLE);
        }
        *address = value.into();
        Ok(())
    }

    fn backup(&self, form: &ProtectedForm) -> Result<(Profile, MnemonicBackup)> {
        let selected = self.selected.as_ref().ok_or(UNAVAILABLE)?;
        let vault = vault(form)?;
        let profile = selected.layout.profile;
        let initial = Wallet::authenticate_owner_snapshot(
            &selected.layout.wallet(),
            profile,
            vault.as_bytes(),
            true,
        )
        .map_err(|_| "Could not verify the vault or show recovery words.")?;
        drop(vault);
        if initial.wallet_id != selected.wallet_id || initial.generation != selected.generation {
            return Err(UNAVAILABLE);
        }
        Ok((profile, initial.mnemonic.ok_or(UNAVAILABLE)?))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(selected) = &self.selected {
            let _ = selected.lock();
        }
    }
}

fn named(form: &ProtectedForm) -> Result<(&str, BrowserSecret<'_>)> {
    let name = form.get("name").ok_or(FORM)?;
    CredentialName::new(name.into()).map_err(
        |_| "Use a wallet name with 1–64 letters, digits, dots, underscores or hyphens.",
    )?;
    Ok((name, vault(form)?))
}

fn vault(form: &ProtectedForm) -> Result<BrowserSecret<'_>> {
    BrowserSecret::read_vault(form.get("vault-format"), form.get("vault").ok_or(FORM)?)
}

fn confirm_vault(form: &ProtectedForm, vault: &BrowserSecret<'_>) -> Result<()> {
    const MISMATCH: &str = "The vault passphrases did not match.";
    let confirmation = form.get("vault-confirm").ok_or(MISMATCH)?;
    let confirmation =
        BrowserSecret::read_vault(form.get("vault-format"), confirmation).map_err(|_| MISMATCH)?;
    if confirmation.as_bytes() != vault.as_bytes() {
        return Err(MISMATCH);
    }
    Ok(())
}

struct BrowserSecret<'a>(std::borrow::Cow<'a, [u8]>);

impl<'a> BrowserSecret<'a> {
    fn read_seed(format: Option<&str>, input: &'a str) -> Result<Self> {
        use std::borrow::Cow;
        match format {
            None | Some("single-line") => {
                if input.contains(['\r', '\n']) {
                    return Err("Use Exact UTF-8 hex for a seed passphrase with line breaks.");
                }
                if input.len() > 1024 {
                    return Err("Use at most 1024 UTF-8 bytes for the BIP39 seed passphrase.");
                }
                Ok(Self(Cow::Borrowed(input.as_bytes())))
            }
            Some("utf8-hex") => {
                let seed = Self::from_hex(input)?;
                std::str::from_utf8(seed.as_bytes())
                    .map_err(|_| "The seed passphrase hex must decode to valid UTF-8.")?;
                Ok(seed)
            }
            Some(_) => Err(FORM),
        }
    }

    fn read_vault(format: Option<&str>, input: &'a str) -> Result<Self> {
        let vault = match format {
            None | Some("single-line") => {
                if input.contains(['\r', '\n']) {
                    return Err("Use Raw bytes hex for a vault passphrase with line breaks.");
                }
                if !(16..=1024).contains(&input.len()) {
                    return Err("Use a vault passphrase of 16–1024 UTF-8 bytes.");
                }
                Self(std::borrow::Cow::Borrowed(input.as_bytes()))
            }
            Some("raw-hex") => {
                let vault = Self::from_hex(input)?;
                if vault.as_bytes().len() < 16 {
                    return Err("Use a vault passphrase of 16–1024 decoded bytes.");
                }
                vault
            }
            Some(_) => return Err(FORM),
        };
        Ok(vault)
    }

    fn from_hex(input: &str) -> Result<Self> {
        if input.len() > 2048
            || !input.len().is_multiple_of(2)
            || !input.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err("Enter up to 1024 bytes as consecutive hexadecimal pairs.");
        }
        let bytes = input
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("checked hexadecimal input");
                u8::from_str_radix(pair, 16).expect("checked hexadecimal pair")
            })
            .collect();
        Ok(Self(std::borrow::Cow::Owned(bytes)))
    }

    fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl Drop for BrowserSecret<'_> {
    fn drop(&mut self) {
        if let std::borrow::Cow::Owned(bytes) = &mut self.0 {
            bytes.fill(0);
            std::hint::black_box(bytes);
        }
    }
}

fn options<'a>(form: &ProtectedForm, seed: &'a [u8]) -> Result<(Profile, MnemonicOptions<'a>)> {
    let profile = match form.get("network") {
        Some("mainnet") => Profile::Mainnet,
        Some("chipnet") => Profile::Chipnet,
        _ => return Err("Choose the wallet network."),
    };
    let path = form
        .get("path")
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse()
                .map_err(|_| "Use a valid absolute BIP32 account path.")
        })
        .transpose()?;
    let seed_setup = SeedSetup {
        path,
        passphrase: !seed.is_empty(),
    };
    Ok((profile, seed_setup.input(seed)?))
}

fn field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    let Value::Object(rows) = value else {
        return None;
    };
    rows.iter()
        .find_map(|(key, value)| (key == name).then_some(value))
}

fn string_field<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    match field(value, name)? {
        Value::String(text) => Some(text),
        _ => None,
    }
}

#[cfg(test)]
mod seed_input_tests {
    use super::*;

    #[test]
    fn browser_seed_modes_bound_input_and_preserve_exact_bytes() {
        let single = BrowserSecret::read_seed(None, "  café  ").unwrap();
        assert_eq!(single.0.as_ref(), "  café  ".as_bytes());
        for breaks in ["alpha\nbeta", "alpha\rbeta"] {
            assert!(BrowserSecret::read_seed(Some("single-line"), breaks).is_err());
        }
        for invalid in ["f", "ff", "c0af", "f0 9f", "+1"] {
            assert!(BrowserSecret::read_seed(Some("utf8-hex"), invalid).is_err());
        }
        let lower = BrowserSecret::read_seed(Some("utf8-hex"), "0d0ac3a900").unwrap();
        let upper = BrowserSecret::read_seed(Some("utf8-hex"), "0D0AC3A900").unwrap();
        assert_eq!(lower.0.as_ref(), b"\r\n\xc3\xa9\0");
        assert_eq!(lower.0, upper.0);
        let max = "78".repeat(1024);
        assert_eq!(
            BrowserSecret::read_seed(Some("utf8-hex"), &max)
                .unwrap()
                .0
                .len(),
            1024
        );
        assert!(BrowserSecret::read_seed(Some("utf8-hex"), &(max + "78")).is_err());
    }

    #[test]
    fn exact_seed_line_breaks_produce_the_independently_derived_address() {
        let seed =
            BrowserSecret::read_seed(Some("utf8-hex"), "616c7068610d0a6265746120c3a9f09f9982")
                .unwrap();
        let setup = SeedSetup {
            path: None,
            passphrase: true,
        };
        let entropy = crate::bip39::Entropy::from_slice(&[0; 16]).unwrap();
        let seed = setup
            .input(seed.0.as_ref())
            .unwrap()
            .seed(entropy, Profile::Mainnet);
        let child = seed.account(false, false).unwrap().child(0).unwrap();
        let actual = cashaddr::encode(
            address_network(Profile::Mainnet),
            &cashaddr::hash160(&child.public_key()),
        );
        // Python PBKDF2, LibreSSL secp256k1 and the independent CashAddr encoder.
        assert_eq!(
            actual,
            "bitcoincash:qzz545gglxnqrqxtnfvaxhakkj6yjnsvmus9pdh90s"
        );
    }
}

#[cfg(test)]
#[test]
fn browser_raw_vault_is_byte_exact_and_bounded() {
    let encoded = "696e646570656e64656e74760D0AFF00";
    let raw = BrowserSecret::read_vault(Some("raw-hex"), encoded).unwrap();
    assert_eq!(raw.as_bytes(), b"independentv\r\n\xff\0");
    let text = BrowserSecret::read_vault(None, encoded).unwrap();
    assert_eq!(text.as_bytes(), encoded.as_bytes());
    assert!(BrowserSecret::read_vault(Some("utf8-hex"), encoded).is_err());
    assert!(BrowserSecret::read_vault(Some("single-line"), "a sufficiently long\nvalue").is_err());
    assert!(BrowserSecret::read_vault(Some("raw-hex"), &"ff".repeat(15)).is_err());
    let upper = "ff".repeat(1024);
    assert_eq!(
        BrowserSecret::read_vault(Some("raw-hex"), &upper)
            .unwrap()
            .as_bytes()
            .len(),
        1024
    );
    assert!(BrowserSecret::read_vault(Some("raw-hex"), &(upper + "ff")).is_err());
}
