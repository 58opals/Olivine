//! The recovery vault is opened only by explicit owner actions.

use super::{Selected, required};
use crate::{
    backup_handoff::{self, SourceReceive},
    bip32::Seed,
    bip39::{self, Entropy},
    custody::{ENVELOPE_OVERHEAD, Header, Key, Kind},
    hash::sha256,
    setup::{
        everyday::{BrowserSecret, FORM, ProtectedForm, Result, confirm_vault, vault},
        layout::check_socket_path,
        owner_browser::http::ProtectedBytes,
        recovery::create_words_wallet,
        setup_path,
    },
    wallet::fresh_client_nonce,
    wallet_disk::{read_private_bounded, verify_private_published},
};
use std::{ffi::OsStr, fs, io, path::PathBuf};

const FILE: &str = "recovery-vault";
const MAX_FILE: usize = ENVELOPE_OVERHEAD + 8 * 1024;
const UNLOCK: &str = "Could not unlock the monitor recovery vault.";
const STORE: &str = "Could not save the monitor recovery vault. Keep your original backup.";
const REPRODUCE: &str = "The words and seed passphrase did not reproduce the monitored account.";
const REQUEST: &str = "The signed recovery request did not match the monitored receive request.";

struct Request<'a> {
    pairing: &'a str,
    invitation: &'a str,
    signed: &'a str,
}

impl Selected {
    pub(super) fn recovery_configured(&self) -> Result<bool> {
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
        self.directory.verify().map_err(|_| STORE)?;
        if self.recovery_configured()? {
            return Err(
                "A recovery vault is already saved. Unlock it to verify the retained backup.",
            );
        }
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
        let pairing = pairing.to_str().ok_or(REQUEST)?.as_bytes();
        let path = self.offer.path.to_string();
        let parts = [
            words.as_bytes(),
            passphrase.as_bytes(),
            pairing,
            invitation.as_bytes(),
            request.as_bytes(),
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
        self.prove(&data.0)?;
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
            plaintext_schema: 1,
        };
        let key = Key::derive(phrase.as_bytes(), &header.salt).map_err(|_| STORE)?;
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
        self.unlock(phrase.as_bytes())
            .and_then(|plain| self.prove(&plain.0))
    }

    pub(super) fn verify_recovery(&self, form: &ProtectedForm) -> Result<String> {
        if !form.has_only(&["action", "vault", "vault-format"]) {
            return Err(FORM);
        }
        let phrase = vault(form)?;
        let data = self.unlock(phrase.as_bytes())?;
        self.prove(&data.0)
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
        let format = form.get("new-vault-format");
        let new = BrowserSecret::read_vault(format, required(form, "new-vault")?)?;
        let confirmation = BrowserSecret::read_vault(format, required(form, "new-vault-confirm")?)?;
        if new.as_bytes() != confirmation.as_bytes() {
            return Err("The new wallet passphrases did not match.");
        }
        let data = self.unlock(phrase.as_bytes())?;
        let (seed, _) = self.recovered_seed(&data.0)?;
        // The signed original receive child can differ from raw index zero.
        // recovered_seed checked the entire account and the offer checked the child.
        create_words_wallet(path, self.offer.profile, seed, new.as_bytes(), None)?;
        Ok(())
    }

    fn unlock(&self, phrase: &[u8]) -> Result<ProtectedBytes> {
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
            .map(ProtectedBytes)
            .map_err(|_| UNLOCK)
    }

    fn prove(&self, data: &[u8]) -> Result<String> {
        let (mut seed, request) = self.recovered_seed(data)?;
        seed.clear();
        let pairing = setup_path(OsStr::new(request.pairing))?;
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

    fn recovered_seed<'a>(&self, data: &'a [u8]) -> Result<(Seed, Request<'a>)> {
        let (digest, mut fields) = data.split_at_checked(32).ok_or(UNLOCK)?;
        if digest != sha256(self.offer.bytes()) {
            return Err(UNLOCK);
        }
        let entropy = Entropy::from_slice(take(&mut fields)?).map_err(|_| UNLOCK)?;
        let passphrase = std::str::from_utf8(take(&mut fields)?).map_err(|_| UNLOCK)?;
        let pairing = std::str::from_utf8(take(&mut fields)?).map_err(|_| UNLOCK)?;
        let invitation = std::str::from_utf8(take(&mut fields)?).map_err(|_| UNLOCK)?;
        let request = std::str::from_utf8(take(&mut fields)?).map_err(|_| UNLOCK)?;
        let path = std::str::from_utf8(take(&mut fields)?).map_err(|_| UNLOCK)?;
        if !fields.is_empty() || path != self.offer.path.to_string() {
            return Err(UNLOCK);
        }
        let mut seed = Seed::from_mnemonic(
            entropy,
            passphrase,
            Some(self.offer.path.clone()),
            self.offer.profile == crate::contextual::Profile::Chipnet,
        );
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

fn take<'a>(fields: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (bytes, remainder) = fields.split_first_chunk().ok_or(UNLOCK)?;
    let (value, rest) = remainder
        .split_at_checked(usize::from(u16::from_le_bytes(*bytes)))
        .ok_or(UNLOCK)?;
    *fields = rest;
    Ok(value)
}
