//! The owner's ordinary wallet, served in a protected local browser session.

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
    wallet::{ChainPoint, ReceiveRequest, fresh_client_nonce},
    wallet_state::{address_network, hex},
};
use http::{Page, ProtectedForm, RequestBody, Server};
use std::{
    cell::Cell,
    ffi::OsString,
    fmt::Write,
    net::SocketAddr,
    thread,
    time::{Duration, Instant},
};

mod send;
mod view;

const WRONG_VAULT: &str = "Could not unlock the selected wallet with that vault passphrase.";
const UNAVAILABLE: &str = "The selected wallet is unavailable. Reopen it to confirm its identity.";
const FORM: &str =
    "The wallet form could not be verified. Open the current wallet page and try again.";

pub(super) fn open(directory: Option<OsString>, print_url: bool) -> Result<()> {
    #[cfg(not(target_os = "macos"))]
    if !print_url || directory.is_none() {
        return Err("On this platform, choose an explicit --directory and --print-url.");
    }
    let root = if let Some(directory) = directory {
        setup_path(&directory)?
    } else {
        let default = super::MacLocations::current()?.default_directory()?;
        super::layout::prepare_default_parent(&default)?;
        default.parent().ok_or(UNAVAILABLE)?.to_path_buf()
    };
    let root = PrivateDirectory::open_or_create(root).map_err(|_| UNAVAILABLE)?;
    let server = Server::bind(nonce()?).map_err(|_| "Could not open a local wallet session.")?;
    let url = server.url();
    let mut session = Session {
        root,
        selected: None,
        csrf: nonce()?,
        receive: None,
    };
    #[cfg(target_os = "macos")]
    let mut launch = (!print_url)
        .then(|| super::everyday_launch::open(&url))
        .transpose()?;
    if print_url {
        output(format!("{url}\n").as_bytes())?;
    }
    server
        .serve_forms(Duration::from_secs(1_800), |request| {
            #[cfg(target_os = "macos")]
            drop(launch.take());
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
    accounted_balance: Cell<Option<(ChainPoint, u64)>>,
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
        let peer = first_run::desktop_peer(&layout, None)?;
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
            accounted_balance: Cell::new(authenticated.accounted_balance),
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

impl Session {
    fn respond(&mut self, request: RequestBody) -> Page {
        let mut html = String::with_capacity(4096);
        let mut done = false;
        if let RequestBody::Form(form) = request {
            match self.apply(&form, &mut html) {
                Ok(false) if form.get("action") == Some("backup") => {
                    html.push_str(r#"<p><a href="">Close recovery backup</a></p>"#);
                    return view::document(html, false);
                }
                Ok(close) => done = close,
                Err(error) => view::paragraph(&mut html, error),
            }
        }
        if !done {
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
        view::document(html, done)
    }

    fn form(&self, html: &mut String, action: &str) {
        let _ = write!(
            html,
            r#"<form method="post" autocomplete="off"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="action" value="{action}">"#,
            hex(&self.csrf)
        );
    }

    fn apply(&mut self, form: &ProtectedForm, html: &mut String) -> Result<bool> {
        if !form.verify_csrf(&self.csrf) {
            return Err(FORM);
        }
        match form.get("action").ok_or(FORM)? {
            "open" if form.has_only(&["csrf", "action", "name", "vault"]) => {
                let (name, vault) = named(form)?;
                self.available()?;
                let directory = self.root.child(name);
                super::layout::check_socket_path(&directory)?;
                let layout = Layout::open(directory)?;
                self.select(Selected::unlock(name, layout, vault)?)?;
            }
            "create" | "restore" => self.account(form, html)?,
            "pair" => self.pair(form)?,
            "receive" if form.has_only(&["csrf", "action"]) => self.receive()?,
            "new-address" if form.has_only(&["csrf", "action"]) => self.receive = None,
            "backup" if form.has_only(&["csrf", "action", "vault"]) => self.backup(form, html)?,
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
                    view::paragraph(html, "Wallet session closed.");
                    return Ok(true);
                }
            }
            "send_prepare" | "send_review" | "send_resume" | "send_clear" => {
                send::apply(self.selected.as_ref().ok_or(UNAVAILABLE)?, form, html)?;
            }
            _ => return Err(FORM),
        }
        Ok(false)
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

    fn account(&mut self, form: &ProtectedForm, html: &mut String) -> Result<()> {
        self.available()?;
        let restore = form.get("action") == Some("restore");
        if !form.has_only(&[
            "csrf",
            "action",
            "name",
            "network",
            "vault",
            "vault-confirm",
            "path",
            "seed",
            "peer",
            if restore { "words" } else { "seed-confirm" },
            "expected",
        ]) {
            return Err(FORM);
        }
        let (name, vault) = named(form)?;
        if form.get("vault-confirm").map(str::as_bytes) != Some(vault) {
            return Err("The vault passphrases did not match.");
        }
        let (profile, options, peer) = options(form)?;
        let directory = self.root.child(name);
        super::layout::check_socket_path(&directory)?;
        let layout = if restore {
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
            recovery::require_fresh_destination(&directory)?;
            let [first, _] = recovery::create_words_wallet(
                directory.clone(),
                profile,
                options.seed(entropy, profile),
                vault,
                expected,
            )?;
            view::paragraph(
                html,
                "The restored wallet is restricted. Its derived first receive address is:",
            );
            view::paragraph(html, &first);
            Layout::open(directory)?
        } else {
            if form.get("seed-confirm").unwrap_or("") != options.seed_passphrase {
                return Err("The BIP39 seed passphrases did not match.");
            }
            let layout = create_layout_with(directory, profile, false, |layout| {
                Wallet::create_with_mnemonic_options(&layout.wallet(), profile, vault, options)
                    .map(drop)
                    .map_err(|_| super::INCOMPLETE_SETUP)
            })?;
            view::paragraph(html, "Back up the recovery words before receiving BCH.");
            layout
        };
        first_run::desktop_peer(&layout, peer)?;
        self.select(Selected::unlock(name, layout, vault)?)
    }

    fn pair(&mut self, form: &ProtectedForm) -> Result<()> {
        self.available()?;
        if !form.has_only(&[
            "csrf",
            "action",
            "name",
            "vault",
            "vault-confirm",
            "pairing",
            "inbox",
            "expected",
            "ack-directory",
            "peer",
        ]) {
            return Err(FORM);
        }
        let (name, vault) = named(form)?;
        if form.get("vault-confirm").map(str::as_bytes) != Some(vault) {
            return Err("The vault passphrases did not match.");
        }
        let accepted = pairing::Accept {
            pairing: setup_path(form.get("pairing").ok_or(FORM)?.as_ref())?,
            inbox: setup_path(form.get("inbox").ok_or(FORM)?.as_ref())?,
            expected: form.get("expected").ok_or(FORM)?.into(),
            acknowledgments: setup_path(form.get("ack-directory").ok_or(FORM)?.as_ref())?,
        };
        let peer = peer(form)?;
        let directory = self.root.child(name);
        super::layout::check_socket_path(&directory)?;
        let layout = pairing::accept(directory, &accepted, vault)?;
        first_run::desktop_peer(&layout, peer)?;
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

    fn backup(&self, form: &ProtectedForm, html: &mut String) -> Result<()> {
        let selected = self.selected.as_ref().ok_or(UNAVAILABLE)?;
        let vault = form.get("vault").ok_or(FORM)?;
        let profile = selected.layout.profile;
        let initial = Wallet::authenticate_owner_snapshot(
            &selected.layout.wallet(),
            profile,
            vault.as_bytes(),
            true,
        )
        .map_err(|_| "Could not verify the vault or show recovery words.")?;
        if initial.wallet_id != selected.wallet_id || initial.generation != selected.generation {
            return Err(UNAVAILABLE);
        }
        let backup = initial.mnemonic.ok_or(UNAVAILABLE)?;
        html.push_str("<section><h2>Recovery backup</h2>");
        view::paragraph(
            html,
            std::str::from_utf8(backup.words.as_bytes()).map_err(|_| UNAVAILABLE)?,
        );
        view::paragraph(html, &format!("{} · {}", profile.name(), backup.path));
        view::paragraph(
            html,
            if backup.uses_passphrase {
                "Record the words, network and path privately. Back up the exact seed passphrase you chose."
            } else {
                "Record the words, network and path privately. Use an empty BIP39 seed passphrase."
            },
        );
        html.push_str("</section>");
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(selected) = &self.selected {
            let _ = selected.lock();
        }
    }
}

fn named(form: &ProtectedForm) -> Result<(&str, &[u8])> {
    let name = form.get("name").ok_or(FORM)?;
    CredentialName::new(name.into()).map_err(
        |_| "Use a wallet name with 1–64 letters, digits, dots, underscores or hyphens.",
    )?;
    let vault = form.get("vault").ok_or(FORM)?.as_bytes();
    if !(16..=1024).contains(&vault.len()) {
        return Err("Use a vault passphrase of 16–1024 UTF-8 bytes.");
    }
    Ok((name, vault))
}

fn peer(form: &ProtectedForm) -> Result<Option<SocketAddr>> {
    form.get("peer")
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse::<SocketAddr>()
                .ok()
                .filter(|peer| peer.port() != 0)
                .ok_or("Use a numeric BCH peer address and port.")
        })
        .transpose()
}

fn options(form: &ProtectedForm) -> Result<(Profile, MnemonicOptions<'_>, Option<SocketAddr>)> {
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
    let seed = form.get("seed").unwrap_or("");
    if seed.len() > 1024 {
        return Err("Use at most 1024 UTF-8 bytes for the BIP39 seed passphrase.");
    }
    let seed_setup = SeedSetup {
        path,
        passphrase: !seed.is_empty(),
    };
    Ok((profile, seed_setup.input(seed.as_bytes())?, peer(form)?))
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
