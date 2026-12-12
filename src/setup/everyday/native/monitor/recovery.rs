//! The recovery vault is opened only by explicit owner actions.

use super::{
    PrivateDirectory, Selected, decode_hex, hex,
    inbox::{Handoff, INBOX},
    owner, publish_exact, relay, required,
};
use crate::{
    backup_handoff::{self, RECOVERY_BACKUP_BUNDLE_LEN, SourceReceive},
    bip32::{ConfiguredSeed, Seed},
    bip39::{self, Entropy},
    custody::{ENVELOPE_OVERHEAD, Header, Key, Kind},
    hash::sha256,
    setup::{
        agent_enrollment::local::onboarding,
        everyday::{BrowserSecret, FORM, ProtectedForm, Result, confirm_vault, vault},
        layout::check_socket_path,
        owner_browser::http::ProtectedBytes,
        recovery::{create_words_wallet, require_fresh_destination},
        setup_path,
    },
    wallet::fresh_client_nonce,
    wallet_disk::{read_private_bounded, verify_private_published},
};
use std::{
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
};

const FILE: &str = "recovery-vault";
pub(super) const OUTBOX: &str = ".monitor-outbox";
const MAX_FILE: usize = ENVELOPE_OVERHEAD + 8 * 1024;
const WORDS_SCHEMA: u32 = 1;
const IMPORTED_SEED_SCHEMA: u32 = 2;
const UNLOCK: &str = "Could not unlock the monitor recovery vault.";
const STORE: &str = "Could not save the monitor recovery vault. Keep your original backup.";
const REPRODUCE: &str = "The words and seed passphrase did not reproduce the monitored account.";
const REQUEST: &str = "The signed recovery request did not match the monitored receive request.";
const BACKUP: &str = "Could not verify the saved encrypted backup for this monitor. Check the saved backup folder and recovery code.";
const DELIVERED_BACKUP: &str = "Could not verify the delivered encrypted backup for this monitor.";
const EXPORT_BACKUP: &str =
    "Could not save the encrypted backup and recovery code to the selected folders.";
const QUEUE: &str =
    "Could not queue the recovery proof. Check the private delivery folder and verify again.";

struct Request<'a> {
    pairing: &'a str,
    invitation: &'a str,
    signed: &'a str,
}

impl<'a> Request<'a> {
    fn from_handoff(handoff: &'a Handoff) -> Result<Self> {
        Ok(Self {
            pairing: handoff.pairing.to_str().ok_or(REQUEST)?,
            invitation: &handoff.invitation,
            signed: &handoff.request,
        })
    }
}

impl Selected {
    pub(super) fn local_recovery(
        &self,
        root: &PrivateDirectory,
        form: &ProtectedForm,
        destination: Option<PathBuf>,
    ) -> Result<()> {
        self.directory.verify().map_err(|_| UNLOCK)?;
        if !self.offer.is_local() || required(form, "monitor")? != self.name {
            return Err(FORM);
        }
        let mut fields = vec!["action", "monitor", "source"];
        let new = if let Some(path) = &destination {
            fields.extend(["name", "new-vault", "new-vault-confirm", "new-vault-format"]);
            check_socket_path(path)?;
            require_fresh_destination(path)?;
            Some(restore_phrase(form)?)
        } else {
            None
        };
        let mut seed = match form.get("source") {
            Some("saved") => {
                fields.extend(["vault", "vault-format"]);
                if !form.has_only(&fields) {
                    return Err(FORM);
                }
                let phrase = vault(form)?;
                onboarding::recovery_seed(root, &self.offer, phrase.as_bytes())?
            }
            Some("words") => {
                fields.extend(["words", "seed-passphrase", "seed-format"]);
                if !form.has_only(&fields) {
                    return Err(FORM);
                }
                let entropy = bip39::parse_entropy(required(form, "words")?.as_bytes())
                    .map_err(|_| "Enter a checksum-valid English BIP39 backup.")?;
                let passphrase = BrowserSecret::read_seed(
                    form.get("seed-format"),
                    form.get("seed-passphrase").unwrap_or_default(),
                )?;
                let text = std::str::from_utf8(passphrase.as_bytes()).map_err(|_| FORM)?;
                Seed::configured_mnemonic(entropy, text, self.offer.path.clone())
            }
            _ => return Err(FORM),
        };
        // The authenticated offer binds the original receive operation and
        // child. Matching its extended account key binds both branches.
        if !self.offer.matches_recovery_seed(&seed)
            || self.offer.address(false, self.offer.child_index).is_err()
            || self.offer.address(true, 0).is_err()
        {
            seed.clear();
            return Err(REPRODUCE);
        }
        if let Some((path, phrase)) = destination.zip(new) {
            root.verify().map_err(|_| STORE)?;
            create_words_wallet(
                path,
                self.offer.profile,
                seed,
                phrase.as_bytes(),
                Some(self.offer.address_hash),
            )?;
        } else {
            seed.clear();
        }
        Ok(())
    }

    pub(super) fn recovery_configured(&self) -> Result<bool> {
        if self.directory.present(owner::BACKUP).map_err(|_| UNLOCK)? {
            return Ok(true);
        }
        match fs::symlink_metadata(self.directory.child(FILE)) {
            Ok(metadata) if metadata.is_file() => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            _ => Err(UNLOCK),
        }
    }

    pub(super) fn save_recovery(&self, form: &ProtectedForm) -> Result<String> {
        if !form.has_only(&[
            "action",
            "vault",
            "vault-confirm",
            "vault-format",
            "words",
            "seed-passphrase",
            "seed-format",
            "pairing",
            "invitation",
            "signed-request",
        ]) {
            return Err(FORM);
        }
        let phrase = vault(form)?;
        confirm_vault(form, &phrase)?;
        self.require_new_vault()?;
        let words = bip39::parse_entropy(required(form, "words")?.as_bytes())
            .map_err(|_| "Enter a checksum-valid English BIP39 backup.")?;
        let passphrase = BrowserSecret::read_seed(
            form.get("seed-format"),
            form.get("seed-passphrase").unwrap_or_default(),
        )?;
        let manual_pairing;
        let (pairing, invitation, request) = if let Some(handoff) = &self.handoff {
            if ["pairing", "invitation", "signed-request"]
                .iter()
                .any(|name| form.get(name).is_some())
            {
                return Err(FORM);
            }
            (
                handoff.pairing.as_path(),
                handoff.invitation.as_str(),
                handoff.request.as_str(),
            )
        } else {
            manual_pairing = setup_path(OsStr::new(required(form, "pairing")?))?;
            (
                manual_pairing.as_path(),
                required(form, "invitation")?,
                required(form, "signed-request")?,
            )
        };
        let data = self.recovery_data(
            words.as_bytes(),
            passphrase.as_bytes(),
            Request {
                pairing: pairing.to_str().ok_or(REQUEST)?,
                invitation,
                signed: request,
            },
        )?;
        self.save_recovery_data(phrase.as_bytes(), WORDS_SCHEMA, data)
    }

    pub(super) fn import_recovery(&self, form: &ProtectedForm) -> Result<String> {
        if !form.has_only(&[
            "action",
            "backup-file",
            "recovery-code",
            "recovery-code-format",
            "vault",
            "vault-confirm",
            "vault-format",
        ]) {
            return Err(FORM);
        }
        let handoff = self.handoff.as_ref().ok_or(REQUEST)?;
        let phrase = vault(form)?;
        confirm_vault(form, &phrase)?;
        self.require_new_vault()?;
        let file = setup_path(OsStr::new(required(form, "backup-file")?))?;
        let code = BrowserSecret::read_vault(
            form.get("recovery-code-format"),
            required(form, "recovery-code")?,
        )
        .map_err(|_| BACKUP)?;
        let request = Request::from_handoff(handoff)?;
        let seed = backup_handoff::saved_monitor_seed(
            &handoff.pairing,
            &file,
            code.as_bytes(),
            &self.offer,
        )
        .map_err(|_| BACKUP)?;
        drop(code);
        self.save_imported_seed(seed, phrase.as_bytes(), request)
    }

    pub(super) fn import_delivered_recovery(
        &self,
        root: &PrivateDirectory,
        home: &Path,
        form: &ProtectedForm,
    ) -> Result<String> {
        if !form.has_only(&["action", "vault", "vault-confirm", "vault-format"]) {
            return Err(FORM);
        }
        let phrase = vault(form)?;
        confirm_vault(form, &phrase)?;
        self.require_new_vault()?;
        let handoff = self.handoff.as_ref().ok_or(REQUEST)?;
        let request = Request::from_handoff(handoff)?;
        let (bundle, words_request) = self.delivered_backup(root, home)?;
        let seed = backup_handoff::delivered_monitor_seed(
            &handoff.pairing,
            &bundle,
            &words_request,
            &self.offer,
        )
        .map_err(|_| DELIVERED_BACKUP)?;
        self.save_imported_seed(seed, phrase.as_bytes(), request)
    }

    pub(super) fn delivered_backup(
        &self,
        root: &PrivateDirectory,
        home: &Path,
    ) -> Result<([u8; RECOVERY_BACKUP_BUNDLE_LEN], Vec<u8>)> {
        let handoff = self.handoff.as_ref().ok_or(DELIVERED_BACKUP)?;
        let pins = backup_handoff::monitor_pins(home)
            .map_err(|_| DELIVERED_BACKUP)?
            .ok_or(DELIVERED_BACKUP)?;
        if pins.pairing != handoff.pairing || pins.source != self.offer.source_pin {
            return Err(DELIVERED_BACKUP);
        }
        let words_request = decode_hex(&handoff.request).ok_or(DELIVERED_BACKUP)?;
        root.verify().map_err(|_| DELIVERED_BACKUP)?;
        let inbox = PrivateDirectory::open(root.child(INBOX)).map_err(|_| DELIVERED_BACKUP)?;
        if inbox.owner() != root.owner() {
            return Err(DELIVERED_BACKUP);
        }
        let bundle = relay::read_backup(&inbox, &words_request).map_err(|_| DELIVERED_BACKUP)?;
        backup_handoff::authenticate_recovery_backup(
            &bundle,
            &words_request,
            &self.offer,
            &pins.source,
            &pins.owner,
        )
        .map_err(|_| DELIVERED_BACKUP)?;
        root.verify().map_err(|_| DELIVERED_BACKUP)?;
        Ok((bundle, words_request))
    }

    pub(super) fn export_delivered_recovery(
        &self,
        root: &PrivateDirectory,
        home: &Path,
        form: &ProtectedForm,
    ) -> Result<()> {
        if !form.has_only(&[
            "action",
            "vault",
            "vault-format",
            "backup-directory",
            "recovery-code-directory",
        ]) {
            return Err(FORM);
        }
        let phrase = vault(form)?;
        self.unlock(phrase.as_bytes())?;
        drop(phrase);
        let handoff = self.handoff.as_ref().ok_or(REQUEST)?;
        let saved = setup_path(OsStr::new(required(form, "backup-directory")?))?;
        let code_dir = setup_path(OsStr::new(required(form, "recovery-code-directory")?))?;
        let (bundle, words_request) = self.delivered_backup(root, home)?;
        backup_handoff::export_delivered_monitor_backup(
            &handoff.pairing,
            &bundle,
            &words_request,
            &self.offer,
            &saved,
            &code_dir,
        )
        .map_err(|_| EXPORT_BACKUP)
    }

    fn save_imported_seed(
        &self,
        mut seed: Seed,
        phrase: &[u8],
        request: Request<'_>,
    ) -> Result<String> {
        let mut derivation = ProtectedBytes(Vec::with_capacity(65));
        match &seed {
            Seed::Words(_) => {}
            Seed::Configured(configured) => {
                // The backup retains the derived bytes, without the original BIP39 passphrase.
                derivation.0.push(u8::from(configured.uses_passphrase));
                derivation.0.extend_from_slice(&configured.derived);
            }
            Seed::Raw(_) | Seed::Delegated(_) => {
                seed.clear();
                return Err(BACKUP);
            }
        }
        // Check the package's own path before serializing under the offer's path.
        let data = if self.offer.matches_recovery_seed(&seed) {
            self.recovery_data(seed.bytes(), &derivation.0, request)
        } else {
            Err(BACKUP)
        };
        seed.clear();
        self.save_recovery_data(phrase, IMPORTED_SEED_SCHEMA, data?)
    }

    fn require_new_vault(&self) -> Result<()> {
        self.directory.verify().map_err(|_| STORE)?;
        if self.recovery_configured()? {
            return Err(
                "A recovery vault is already saved. Unlock it to verify the retained backup.",
            );
        }
        Ok(())
    }

    fn recovery_data(
        &self,
        entropy: &[u8],
        derivation: &[u8],
        request: Request<'_>,
    ) -> Result<ProtectedBytes> {
        let path = self.offer.path.to_string();
        let parts = [
            entropy,
            derivation,
            request.pairing.as_bytes(),
            request.invitation.as_bytes(),
            request.signed.as_bytes(),
            path.as_bytes(),
        ];
        let total: usize = parts.iter().map(|bytes| bytes.len() + 2).sum();
        let mut data = ProtectedBytes(Vec::with_capacity(32 + total));
        data.0.extend_from_slice(&sha256(self.offer.bytes()));
        for bytes in parts {
            let size = u16::try_from(bytes.len()).map_err(|_| STORE)?;
            data.0.extend_from_slice(&size.to_le_bytes());
            data.0.extend_from_slice(bytes);
        }
        Ok(data)
    }

    fn save_recovery_data(
        &self,
        phrase: &[u8],
        schema: u32,
        data: ProtectedBytes,
    ) -> Result<String> {
        self.prove(schema, &data.0)?;
        let salt = fresh_client_nonce().map_err(|_| STORE)?;
        let nonce = fresh_client_nonce().map_err(|_| STORE)?;
        let header = Header {
            profile: self.offer.profile,
            wallet_id: self.offer.wallet_id,
            recovery_generation: self.offer.generation,
            salt: salt[..16].try_into().unwrap(),
            nonce: nonce[..24].try_into().unwrap(),
            sequence: 1,
            kind: Kind::MonitorRecovery,
            plaintext_schema: schema,
        };
        let key = Key::derive(phrase, &header.salt).map_err(|_| STORE)?;
        let encrypted = key.seal(&header, &data.0).map_err(|_| STORE)?;
        if self.directory.publish(FILE, &encrypted).is_err()
            && !verify_private_published(self.directory.path(), FILE, MAX_FILE, |bytes| {
                if bytes == encrypted {
                    Ok(())
                } else {
                    Err(io::ErrorKind::InvalidData.into())
                }
            })
            .unwrap_or(false)
        {
            return Err(STORE);
        }
        // Return evidence only after opening the exact copy now retained on disk.
        self.unlock(phrase)
            .and_then(|(schema, plain)| self.prove(schema, &plain.0))
    }

    pub(super) fn verify_recovery(&self, form: &ProtectedForm) -> Result<String> {
        if !form.has_only(&["action", "vault", "vault-format"]) {
            return Err(FORM);
        }
        let phrase = vault(form)?;
        if self.directory.present(owner::BACKUP).map_err(|_| UNLOCK)? {
            owner::reopen_backup(&self.directory, &self.offer, phrase.as_bytes())?.clear();
            return Ok(
                "The local encrypted backup reproduced this account and both address branches."
                    .into(),
            );
        }
        let (schema, data) = self.unlock(phrase.as_bytes())?;
        self.prove(schema, &data.0)
    }

    /// Stage only after the explicit recovery action has verified the retained vault.
    pub(super) fn publish_recovery_reply(
        &self,
        root: &PrivateDirectory,
        proof: &str,
    ) -> Result<()> {
        let Some(handoff) = &self.handoff else {
            return Ok(());
        };
        let request = decode_hex(&handoff.request).ok_or(REQUEST)?;
        let name = hex(&sha256(&request));
        let document = format!("{proof}\n");
        self.directory.verify().map_err(|_| QUEUE)?;
        root.verify().map_err(|_| QUEUE)?;
        let outbox = PrivateDirectory::open_or_create(root.child(OUTBOX)).map_err(|_| QUEUE)?;
        if outbox.owner() != root.owner() {
            return Err(QUEUE);
        }
        let recipient =
            PrivateDirectory::open_or_create(outbox.child(&hex(&self.offer.source_pin)))
                .map_err(|_| QUEUE)?;
        if recipient.owner() != root.owner() {
            return Err(QUEUE);
        }
        root.sync().map_err(|_| QUEUE)?;
        outbox.sync().map_err(|_| QUEUE)?;
        publish_exact(&recipient, &name, document.as_bytes(), document.len()).map_err(|_| QUEUE)?;
        root.verify().map_err(|_| QUEUE)
    }

    pub(super) fn restore_recovery(&self, form: &ProtectedForm, path: PathBuf) -> Result<()> {
        if !form.has_only(&[
            "action",
            "name",
            "vault",
            "vault-format",
            "new-vault",
            "new-vault-confirm",
            "new-vault-format",
        ]) {
            return Err(FORM);
        }
        check_socket_path(&path)?;
        let phrase = vault(form)?;
        let new = restore_phrase(form)?;
        let seed = if self.directory.present(owner::BACKUP).map_err(|_| UNLOCK)? {
            owner::reopen_backup(&self.directory, &self.offer, phrase.as_bytes())?
        } else {
            let (schema, data) = self.unlock(phrase.as_bytes())?;
            self.recovered_seed(schema, &data.0)?.0
        };
        // The signed original receive child can differ from raw index zero.
        // recovered_seed checked the entire account and the offer checked the child.
        create_words_wallet(path, self.offer.profile, seed, new.as_bytes(), None)?;
        Ok(())
    }

    fn unlock(&self, phrase: &[u8]) -> Result<(u32, ProtectedBytes)> {
        self.directory.verify().map_err(|_| UNLOCK)?;
        let encrypted =
            read_private_bounded(self.directory.path(), FILE, MAX_FILE).map_err(|_| UNLOCK)?;
        let header = Header::parse(&encrypted, self.offer.profile, Kind::MonitorRecovery)
            .map_err(|_| UNLOCK)?;
        if header.wallet_id != self.offer.wallet_id
            || header.recovery_generation != self.offer.generation
        {
            return Err(UNLOCK);
        }
        let key = Key::derive(phrase, &header.salt).map_err(|_| UNLOCK)?;
        key.open(&header, &encrypted)
            .map(|data| (header.plaintext_schema, ProtectedBytes(data)))
            .map_err(|_| UNLOCK)
    }

    fn prove(&self, schema: u32, data: &[u8]) -> Result<String> {
        let (mut seed, request) = self.recovered_seed(schema, data)?;
        seed.clear();
        let pairing = setup_path(OsStr::new(request.pairing))?;
        if let Some(handoff) = &self.handoff
            && (pairing != handoff.pairing
                || request.invitation != handoff.invitation
                || request.signed != handoff.request)
        {
            return Err(REQUEST);
        }
        backup_handoff::prove_monitor_recovery(
            &pairing,
            request.invitation,
            request.signed,
            &self.offer.source_pin,
            SourceReceive {
                directory: self.directory.path(),
                profile: self.offer.profile,
                wallet_id: self.offer.wallet_id,
                recovery_generation: self.offer.generation,
                account_id: self.offer.account_id,
                operation_id: self.offer.operation_id,
                child_index: self.offer.child_index,
            },
            self.offer.address_hash,
        )
        .map_err(|_| REQUEST)
    }

    fn recovered_seed<'a>(&self, schema: u32, data: &'a [u8]) -> Result<(Seed, Request<'a>)> {
        let (digest, mut fields) = data.split_at_checked(32).ok_or(UNLOCK)?;
        if digest != sha256(self.offer.bytes()) {
            return Err(UNLOCK);
        }
        let entropy = Entropy::from_slice(take(&mut fields)?).map_err(|_| UNLOCK)?;
        let derivation = take(&mut fields)?;
        let pairing = std::str::from_utf8(take(&mut fields)?).map_err(|_| UNLOCK)?;
        let invitation = std::str::from_utf8(take(&mut fields)?).map_err(|_| UNLOCK)?;
        let request = std::str::from_utf8(take(&mut fields)?).map_err(|_| UNLOCK)?;
        let path = std::str::from_utf8(take(&mut fields)?).map_err(|_| UNLOCK)?;
        if !fields.is_empty() || path != self.offer.path.to_string() {
            return Err(UNLOCK);
        }
        let mut seed = match (schema, derivation) {
            (WORDS_SCHEMA, bytes) => Seed::from_mnemonic(
                entropy,
                std::str::from_utf8(bytes).map_err(|_| UNLOCK)?,
                Some(self.offer.path.clone()),
                self.offer.profile == crate::contextual::Profile::Chipnet,
            ),
            (IMPORTED_SEED_SCHEMA, []) => {
                Seed::Words(entropy.as_bytes().try_into().map_err(|_| UNLOCK)?)
            }
            (IMPORTED_SEED_SCHEMA, [passphrase @ 0..=1, derived @ ..]) => {
                Seed::Configured(Box::new(ConfiguredSeed {
                    entropy,
                    path: self.offer.path.clone(),
                    uses_passphrase: *passphrase == 1,
                    derived: derived.try_into().map_err(|_| UNLOCK)?,
                }))
            }
            _ => return Err(UNLOCK),
        };
        if !self.offer.matches_recovery_seed(&seed) {
            seed.clear();
            return Err(REPRODUCE);
        }
        Ok((
            seed,
            Request {
                pairing,
                invitation,
                signed: request,
            },
        ))
    }
}

fn restore_phrase<'a>(form: &'a ProtectedForm) -> Result<BrowserSecret<'a>> {
    let format = form.get("new-vault-format");
    let new = BrowserSecret::read_vault(format, required(form, "new-vault")?)?;
    let confirmation = BrowserSecret::read_vault(format, required(form, "new-vault-confirm")?)?;
    if new.as_bytes() != confirmation.as_bytes() {
        return Err("The new wallet passphrases did not match.");
    }
    Ok(new)
}

fn take<'a>(fields: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (bytes, remainder) = fields.split_first_chunk().ok_or(UNLOCK)?;
    let (value, rest) = remainder
        .split_at_checked(usize::from(u16::from_le_bytes(*bytes)))
        .ok_or(UNLOCK)?;
    *fields = rest;
    Ok(value)
}
