//! The owner-side enrollment journal. Recovery secrets only cross the app pipe.

use super::*;
use crate::{
    backup_handoff::monitor::Offer,
    bip39,
    custody::{Header, Key, Kind},
    json::{object, string},
    setup::owner_browser::http::ProtectedForm,
    wallet::{MnemonicBackup, monitor::ReviewPreference},
    wallet_scan::ChainPoint,
};

const JOURNAL: &str = ".agent-enrollment";
const TRUST: &str = ".agent-trust";
const ACTIVE: &str = "current";
const REQUEST: &str = "request";
pub(in crate::setup) const BACKUP: &str = "dedicated-backup";
const VERIFIED: &str = "recovery-verified";
const ACTIVATION: &str = "approved-activation";
const REPLY: &str = "checked-reply";
const COMPLETE: &str = "enrolled";
const RENEWED_FROM: &str = "renewed-from";
const SUPERSEDED_BY: &str = "superseded-by";
const SCHEMA: u32 = 3;
const MAX_BACKUP: usize = 8_192;
const CHECK_AGE: u64 = 180;
const VAULT: &str = "The encrypted backup could not be reopened with that vault passphrase.";
const BACKUP_SAVE: &str = "Could not encrypt or save the new recovery backup. Check the private wallet storage and try again.";
const WRONG_REPLY: &str =
    "This reply does not match the pending wallet, installation or activation.";

#[derive(Default)]
pub(in crate::setup) struct Session {
    words: Option<MnemonicBackup>,
    copy: Option<String>,
}

pub(in crate::setup) struct Candidate {
    pub(in crate::setup) directory: PrivateDirectory,
    pub(in crate::setup) offer: Offer,
    pub(in crate::setup) name: String,
    pub(in crate::setup) platform: String,
    pub(in crate::setup) peer: SocketAddr,
    pub(in crate::setup) point: ChainPoint,
    pub(in crate::setup) id: String,
}

struct Pending {
    directory: PrivateDirectory,
    trust_directory: PrivateDirectory,
    trust: Trust,
    request: [u8; 32],
}

impl Pending {
    fn load(root: &PrivateDirectory) -> Result<Option<Self>> {
        let journal = match PrivateDirectory::open(root.child(JOURNAL)) {
            Ok(journal) => journal,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(STORAGE),
        };
        let Some(id) = read(&journal, ACTIVE, 32)? else {
            return Ok(None);
        };
        let id: [u8; 32] = id.as_slice().try_into().map_err(|_| STORAGE)?;
        let directory = PrivateDirectory::open(journal.child(&hex(&id))).map_err(|_| STORAGE)?;
        let request = read(&directory, REQUEST, wire::MAX_RECORD)?.ok_or(STORAGE)?;
        let trust_directory = trusted_directory(&root.child(TRUST), wire::scope(&request)?)?;
        let trust = Trust::read(&trust_directory)?;
        let request =
            wire::verify_request(&request, &trust.id, &trust.runner_signing, now()?, true)?;
        if request != id {
            return Err(BAD_RECORD);
        }
        Ok(Some(Self {
            directory,
            trust_directory,
            trust,
            request,
        }))
    }

    fn is_enrolled(&self, root: &PrivateDirectory) -> Result<bool> {
        if !self.directory.present(COMPLETE).map_err(|_| STORAGE)? {
            return Ok(false);
        }
        let id = self.backup()?.reservation.ids[2];
        let path = root.child(".monitors").join(format!("agent-{}", hex(&id)));
        Ok(PrivateDirectory::open(path)
            .is_ok_and(|monitor| monitor.present("profile").unwrap_or(false)))
    }

    fn require_current(&self) -> Result<()> {
        self.require_current_at(now()?)
    }

    fn require_current_at(&self, time: u64) -> Result<()> {
        if self.directory.present(SUPERSEDED_BY).map_err(|_| STORAGE)? {
            return Err(
                "This pairing request was replaced by a fresh request from the same installation.",
            );
        }
        let request = read(&self.directory, REQUEST, wire::MAX_RECORD)?.ok_or(STORAGE)?;
        wire::verify_request(
            &request,
            &self.trust.id,
            &self.trust.runner_signing,
            time,
            false,
        )
        .map(|_| ())
    }

    fn backup(&self) -> Result<Backup> {
        let bytes = read(&self.directory, BACKUP, MAX_BACKUP)?.ok_or(STORAGE)?;
        let digest = sha256(&bytes);
        let backup = Backup::decode(bytes)?;
        if backup.request != self.request {
            let provenance = read(&self.directory, RENEWED_FROM, 64)?.ok_or(STORAGE)?;
            let mut fields = provenance.as_slice();
            if *take(&mut fields)? != backup.request
                || *take(&mut fields)? != digest
                || !fields.is_empty()
            {
                return Err(STORAGE);
            }
        }
        Ok(backup)
    }

    fn proof(&self, backup: &Backup) -> Result<[u8; 32]> {
        let signature = read(&self.directory, VERIFIED, 64)?
            .ok_or("Verify your offline recovery words and encrypted backup first.")?;
        let proof = backup.proof(self.request);
        crate::schnorr::verify(
            &self.trust.mac_signing,
            &proof,
            signature.as_slice().try_into().map_err(|_| BAD_RECORD)?,
        )
        .map_err(|_| BAD_RECORD)?;
        Ok(proof)
    }

    fn checked_reply(&self, bytes: &[u8]) -> Result<VerifiedReply> {
        let saved = read(&self.directory, ACTIVATION, wire::MAX_RECORD + 1)?.ok_or(WRONG_REPLY)?;
        let (&review, activation) = saved.split_first().ok_or(WRONG_REPLY)?;
        let (_, recipient) = self.trust.keys(&self.trust_directory, true)?;
        let opened = wire::open(
            wire::REPLY,
            sha256(activation),
            bytes,
            &self.trust.runner_signing,
            recipient.as_bytes(),
        )
        .map_err(|_| WRONG_REPLY)?;
        let mut payload = opened.0.as_slice();
        let backup = self.backup()?;
        let proof = self.proof(&backup)?;
        if *take(&mut payload)? != proof {
            return Err(WRONG_REPLY);
        }
        let session = *take::<32>(&mut payload)?;
        let checked_at = u64::from_be_bytes(*take(&mut payload)?);
        let height = u32::from_be_bytes(*take(&mut payload)?);
        let hash = *take(&mut payload)?;
        let size = usize::from(take::<1>(&mut payload)?[0]);
        let (initial, offer) = payload.split_at_checked(size).ok_or(WRONG_REPLY)?;
        let (first, operation) = runner::reply_initial(initial)?;
        let offer = Offer::verify(offer, &self.trust.runner_signing).map_err(|_| WRONG_REPLY)?;
        let [wallet, generation, account] = backup.reservation.ids;
        let preference = if review == 1 {
            ReviewPreference::Ask
        } else {
            ReviewPreference::Default
        };
        let permission = offer.permissions.ok_or(WRONG_REPLY)?;
        let time = now()?;
        if offer.wallet_id != wallet
            || offer.generation != generation
            || offer.account_id != account
            || offer.profile != self.trust.profile
            || offer.operation_id != operation
            || offer.child_index != 0
            || offer.address_hash != backup.reservation.receive
            || offer.path != backup.reservation.path
            || offer.public_account_parts()
                != (backup.reservation.public, backup.reservation.chain_code)
            || offer.client.as_deref() != Some(&self.trust.client)
            || offer.installation != self.trust.installation
            || permission.review != Some(preference)
            || permission.policy
                != if review == 1 {
                    crate::authority::Policy::ApprovalRequired
                } else {
                    crate::authority::Policy::Autonomous
                }
            || permission.status != crate::wallet::monitor::GrantStatus::Active
            || permission.capabilities != crate::setup::connection::Scope::Payments.capabilities()
            || offer.principal().is_err()
            || first == session
            || session == [0; 32]
            || height < self.trust.profile.checkpoint_height()
            || hash == [0; 32]
            || checked_at > time
        {
            return Err(WRONG_REPLY);
        }
        Ok(VerifiedReply {
            offer,
            point: ChainPoint { height, hash },
            checked_at,
            session_binding: sha256(initial),
        })
    }
}

struct VerifiedReply {
    offer: Offer,
    point: ChainPoint,
    checked_at: u64,
    session_binding: [u8; 32],
}

impl Session {
    pub(in crate::setup) fn apply(
        &mut self,
        root: &PrivateDirectory,
        action: &str,
        form: &ProtectedForm,
    ) -> Result<()> {
        self.apply_at(root, action, form, now()?)
    }

    pub(super) fn apply_at(
        &mut self,
        root: &PrivateDirectory,
        action: &str,
        form: &ProtectedForm,
        time: u64,
    ) -> Result<()> {
        self.words = None;
        self.copy = None;
        root.verify().map_err(|_| STORAGE)?;
        let mut journal =
            PrivateDirectory::open_or_create(root.child(JOURNAL)).map_err(|_| STORAGE)?;
        journal.lock()?;
        if action == "monitor_enrollment_start" && form.has_only(&["action"]) {
            if let Some(pending) = Pending::load(root)?
                && pending.is_enrolled(root)?
            {
                // The completed request directory remains a replay record.
                let path = journal.child(ACTIVE);
                std::fs::remove_file(path).map_err(|_| STORAGE)?;
                journal.sync().map_err(|_| STORAGE)?;
            }
            return Ok(());
        }
        if action == "monitor_enrollment_pair" && form.has_only(&["action", "record"]) {
            let raw = wire::parse_text(required(form, "record")?)?;
            let scope = wire::scope(&raw)?;
            let trusted = trusted_directory(&root.child(TRUST), scope)?;
            let trust = Trust::read(&trusted)?;
            trust.keys(&trusted, true)?;
            let request =
                wire::verify_request(&raw, &trust.id, &trust.runner_signing, time, false)?;
            let directory = PrivateDirectory::open_or_create(journal.child(&hex(&request)))
                .map_err(|_| STORAGE)?;
            if directory.present(COMPLETE).map_err(|_| STORAGE)? {
                return Err("This request already enrolled a wallet. Open it in the sidebar.");
            }
            retain(&directory, REQUEST, &raw)?;
            if let Some(existing) = Pending::load(root)?
                && existing.request != request
                && existing.directory.present(BACKUP).map_err(|_| STORAGE)?
            {
                self.renew(&existing, &directory, &trust, request, time)?;
            }
            return replace(&journal, ACTIVE, &request);
        }
        let pending = Pending::load(root)?.ok_or("Paste the original pairing request first.")?;
        if pending.is_enrolled(root)? {
            return Err(BAD_RECORD);
        }
        match action {
            "monitor_enrollment_create"
                if form.has_only(&[
                    "action",
                    "name",
                    "platform",
                    "vault",
                    "confirm-vault",
                    "seed-passphrase",
                    "confirm-seed-passphrase",
                    "path",
                ]) =>
            {
                pending.require_current_at(time)?;
                if pending.directory.present(BACKUP).map_err(|_| STORAGE)? {
                    return Err(
                        "This request already has a wallet. Continue with its saved backup.",
                    );
                }
                self.create(&pending, form)
            }
            "monitor_enrollment_words" if form.has_only(&["action", "vault"]) => {
                let backup = pending.backup()?;
                let seed = backup.open(pending.trust.profile, vault(form)?)?;
                self.words = Some(mnemonic(&backup, &seed)?);
                Ok(())
            }
            "monitor_enrollment_verify"
                if form.has_only(&["action", "vault", "word4", "word11", "word19"]) =>
            {
                pending.require_current_at(time)?;
                let backup = pending.backup()?;
                let seed = backup.open(pending.trust.profile, vault(form)?)?;
                let words = seed.mnemonic().ok_or(VAULT)?;
                let phrase = std::str::from_utf8(words.as_bytes()).map_err(|_| VAULT)?;
                for (position, key) in [(4, "word4"), (11, "word11"), (19, "word19")] {
                    if phrase.split_ascii_whitespace().nth(position - 1)
                        != Some(required(form, key)?.trim())
                    {
                        return Err(
                            "The recovery words did not match the offline-copy check. No spending access was granted.",
                        );
                    }
                }
                let (signing, _) = pending.trust.keys(&pending.trust_directory, true)?;
                let proof =
                    crate::schnorr::sign(signing.as_bytes(), &backup.proof(pending.request))
                        .map_err(|_| BAD_RECORD)?;
                retain(&pending.directory, VERIFIED, &proof)
            }
            "monitor_enrollment_allow" if form.has_only(&["action", "vault", "review"]) => {
                self.authorize(&pending, form, time)
            }
            "monitor_enrollment_copy" if form.has_only(&["action"]) => {
                let bytes = read(&pending.directory, ACTIVATION, wire::MAX_RECORD + 1)?
                    .ok_or(BAD_RECORD)?;
                self.copy = Some(wire::text(&bytes[1..]));
                Ok(())
            }
            "monitor_enrollment_reply" if form.has_only(&["action", "record"]) => {
                let bytes = wire::parse_text(required(form, "record")?)?;
                let reply = pending.checked_reply(&bytes)?;
                if now()?.saturating_sub(reply.checked_at) > CHECK_AGE {
                    return Err(
                        "The installation’s verification expired. Ask it to reopen the same wallet and paste its fresh reply.",
                    );
                }
                if let Some(old) = read(&pending.directory, REPLY, wire::MAX_RECORD)? {
                    let old = pending.checked_reply(&old)?;
                    if reply.session_binding != old.session_binding
                        || reply.offer.principal().ok() != old.offer.principal().ok()
                    {
                        return Err(WRONG_REPLY);
                    }
                    if reply.checked_at < old.checked_at
                        || reply.checked_at == old.checked_at && reply.point != old.point
                    {
                        return Err(
                            "A newer authenticated reply is already saved for this wallet.",
                        );
                    }
                }
                replace(&pending.directory, REPLY, &bytes)
            }
            _ => Err(BAD_RECORD),
        }
    }

    fn renew(
        &self,
        previous: &Pending,
        target: &PrivateDirectory,
        trust: &Trust,
        request: [u8; 32],
        time: u64,
    ) -> Result<()> {
        if previous.trust.id != trust.id
            || previous
                .directory
                .present(ACTIVATION)
                .map_err(|_| STORAGE)?
            || previous.require_current_at(time).is_ok()
        {
            return Err(
                "A different wallet is already pending. Continue with its original installation.",
            );
        }
        if let Some(replacement) = read(&previous.directory, SUPERSEDED_BY, 32)?
            && replacement != request
        {
            return Err("Resume the fresh request already chosen for this wallet.");
        }
        let backup = previous.backup()?;
        let bytes = backup.encode();
        let mut provenance = backup.request.to_vec();
        provenance.extend_from_slice(&sha256(&bytes));
        retain(target, RENEWED_FROM, &provenance)?;
        retain(target, BACKUP, &bytes)?;
        retain(&previous.directory, SUPERSEDED_BY, &request)
    }

    fn create(&mut self, pending: &Pending, form: &ProtectedForm) -> Result<()> {
        let name = label(required(form, "name")?, false)?;
        let platform = label(required(form, "platform")?, true)?;
        let phrase = vault(form)?;
        if phrase != required(form, "confirm-vault")?.as_bytes() {
            return Err("The vault passphrases did not match.");
        }
        let seed_passphrase = required(form, "seed-passphrase")?;
        if seed_passphrase.len() > 1_024
            || seed_passphrase != required(form, "confirm-seed-passphrase")?
        {
            return Err("The seed passphrases did not match or exceeded 1,024 bytes.");
        }
        let path = match required(form, "path")?.trim() {
            "" => AccountPath::for_network(pending.trust.profile == Profile::Chipnet),
            text => text
                .parse()
                .map_err(|_| "Use an absolute BIP32 account path.")?,
        };
        if !path.isolates_account() {
            return Err("Choose a dedicated account path with a hardened final component.");
        }
        let entropy = Secret::from_bytes(nonce()?);
        let seed = Seed::from_mnemonic(
            bip39::Entropy::from_slice(entropy.as_bytes()).map_err(|_| STORAGE)?,
            seed_passphrase,
            Some(path),
            pending.trust.profile == Profile::Chipnet,
        );
        let ids = [nonce()?, nonce()?, nonce()?]
            .map(|bytes| bytes[..16].try_into().expect("identity length"));
        let reservation = Reservation::derive(pending.trust.profile, ids, &seed)?;
        let backup = Backup::seal(
            pending,
            reservation,
            name,
            platform,
            entropy.as_bytes(),
            seed_passphrase,
            phrase,
        )?;
        retain(&pending.directory, BACKUP, &backup.encode()).map_err(|_| BACKUP_SAVE)?;
        Ok(())
    }

    fn authorize(&mut self, pending: &Pending, form: &ProtectedForm, time: u64) -> Result<()> {
        if read(&pending.directory, ACTIVATION, wire::MAX_RECORD + 1)?.is_some() {
            return Err("Spending was already allowed. Copy the original activation again.");
        }
        pending.require_current_at(time)?;
        let backup = pending.backup()?;
        let proof = pending.proof(&backup)?;
        let review = match required(form, "review")? {
            "yes" if pending.trust.review_signing.is_some() => 1,
            "yes" => return Err("This installation has no trusted chat review connection."),
            "no" => 0,
            _ => return Err(BAD_RECORD),
        };
        let seed = backup.open(pending.trust.profile, vault(form)?)?;
        let account = seed
            .delegate(pending.trust.profile == Profile::Chipnet)
            .map_err(|_| BAD_RECORD)?;
        let (signing, _) = pending.trust.keys(&pending.trust_directory, true)?;
        let reservation = backup.reservation.encode();
        let mut plain = ProtectedBytes(Vec::with_capacity(129 + reservation.len()));
        plain.0.extend_from_slice(&proof);
        plain.0.extend_from_slice(&sha256(&backup.encrypted));
        plain.0.push(review);
        plain.0.extend_from_slice(account.bytes());
        plain.0.extend_from_slice(&reservation);
        let encrypted = wire::seal(
            wire::ACTIVATION,
            pending.request,
            &plain.0,
            signing.as_bytes(),
            &pending.trust.runner_recipient,
        )?;
        let mut record = vec![review];
        record.extend_from_slice(&encrypted);
        retain(&pending.directory, ACTIVATION, &record)?;
        self.copy = Some(wire::text(&encrypted));
        Ok(())
    }

    pub(in crate::setup) fn snapshot(
        &mut self,
        root: &PrivateDirectory,
        fields: &mut Vec<(&'static str, Value)>,
    ) -> Result<()> {
        let Some(pending) = Pending::load(root)? else {
            return Ok(());
        };
        let completed = pending.is_enrolled(root)?;
        let backup = pending.backup().ok();
        let approved = read(&pending.directory, ACTIVATION, wire::MAX_RECORD + 1)?;
        let reply = read(&pending.directory, REPLY, wire::MAX_RECORD)?;
        let verified = backup
            .as_ref()
            .is_some_and(|backup| pending.proof(backup).is_ok());
        let stage = if completed {
            "ready"
        } else if reply.is_some() {
            "checkingChain"
        } else if approved.is_some() {
            "reply"
        } else if verified {
            "access"
        } else if backup.is_some() {
            "recovery"
        } else {
            "wallet"
        };
        let mut state = vec![
            ("stage", string(stage)),
            (
                "name",
                string(
                    backup
                        .as_ref()
                        .map_or(pending.trust.installation.as_str(), |backup| &backup.name),
                ),
            ),
            ("network", string(pending.trust.profile.name())),
            (
                "defaultPath",
                string(
                    AccountPath::for_network(pending.trust.profile == Profile::Chipnet).to_string(),
                ),
            ),
        ];
        state.push((
            "canReview",
            Value::Bool(pending.trust.review_signing.is_some()),
        ));
        state.push((
            "needsRenewal",
            Value::Bool(!completed && approved.is_none() && pending.require_current().is_err()),
        ));
        if let Some(backup) = &backup {
            state.push(("platform", string(&backup.platform)));
            state.push(("path", string(backup.reservation.path.to_string())));
            if completed {
                state.push((
                    "monitorId",
                    string(format!("agent-{}", hex(&backup.reservation.ids[2]))),
                ));
            }
        }
        if let Some(copy) = self.copy.take() {
            fields.push(("enrollmentCopy", string(copy)));
        }
        if let Some(words) = self.words.take() {
            let text = std::str::from_utf8(words.words.as_bytes()).map_err(|_| STORAGE)?;
            fields.push((
                "enrollmentWords",
                object([
                    ("words", string(text)),
                    ("network", string(pending.trust.profile.name())),
                    ("path", string(words.path.to_string())),
                    ("seedPassphrase", Value::Bool(words.uses_passphrase)),
                ]),
            ));
        }
        fields.push(("enrollment", object(state)));
        Ok(())
    }

    pub(in crate::setup) fn candidate(&self, root: &PrivateDirectory) -> Result<Option<Candidate>> {
        let Some(pending) = Pending::load(root)? else {
            return Ok(None);
        };
        let Some(bytes) = read(&pending.directory, REPLY, wire::MAX_RECORD)? else {
            return Ok(None);
        };
        let reply = pending.checked_reply(&bytes)?;
        if now()?.saturating_sub(reply.checked_at) > CHECK_AGE {
            return Ok(None);
        }
        let backup = pending.backup()?;
        Ok(Some(Candidate {
            directory: pending.directory,
            offer: reply.offer,
            name: backup.name,
            platform: backup.platform,
            point: reply.point,
            peer: pending.trust.mac_peer,
            id: format!("agent-{}", hex(&backup.reservation.ids[2])),
        }))
    }

    pub(in crate::setup) fn complete(&self, candidate: &Candidate) -> Result<()> {
        retain(
            &candidate.directory,
            COMPLETE,
            &sha256(candidate.id.as_bytes()),
        )
    }
}

struct Backup {
    request: [u8; 32],
    reservation: Reservation,
    name: String,
    platform: String,
    encrypted: Vec<u8>,
}

impl Backup {
    fn seal(
        pending: &Pending,
        reservation: Reservation,
        name: String,
        platform: String,
        entropy: &[u8; 32],
        seed_passphrase: &str,
        vault: &[u8],
    ) -> Result<Self> {
        let mut backup = Self {
            request: pending.request,
            reservation,
            name,
            platform,
            encrypted: Vec::new(),
        };
        let salt = nonce()?;
        let nonce = nonce()?;
        let header = Header {
            profile: pending.trust.profile,
            wallet_id: backup.reservation.ids[0],
            recovery_generation: backup.reservation.ids[1],
            salt: salt[..16].try_into().expect("salt length"),
            nonce: nonce[..24].try_into().expect("nonce length"),
            sequence: 1,
            kind: Kind::MonitorRecovery,
            plaintext_schema: SCHEMA,
        };
        let mut plain = ProtectedBytes(Vec::with_capacity(64 + seed_passphrase.len()));
        plain.0.extend_from_slice(entropy);
        plain.0.extend_from_slice(&backup.binding());
        plain.0.extend_from_slice(seed_passphrase.as_bytes());
        backup.encrypted = Key::derive(vault, &header.salt)
            .and_then(|key| key.seal(&header, &plain.0))
            .map_err(|_| BACKUP_SAVE)?;
        Ok(backup)
    }

    fn binding(&self) -> [u8; 32] {
        self.reservation.proof(self.request, [0; 32])
    }

    fn proof(&self, request: [u8; 32]) -> [u8; 32] {
        self.reservation.proof(request, sha256(&self.encrypted))
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = self.request.to_vec();
        for part in [
            self.reservation.encode().as_slice(),
            self.name.as_bytes(),
            self.platform.as_bytes(),
        ] {
            bytes.extend_from_slice(&(part.len() as u16).to_be_bytes());
            bytes.extend_from_slice(part);
        }
        bytes.extend_from_slice(&self.encrypted);
        bytes
    }

    fn decode(bytes: Vec<u8>) -> Result<Self> {
        let mut bytes = bytes.as_slice();
        let request = *take(&mut bytes)?;
        let reservation = Reservation::decode(part(&mut bytes)?)?;
        let name = label(
            std::str::from_utf8(part(&mut bytes)?).map_err(|_| STORAGE)?,
            false,
        )?;
        let platform = label(
            std::str::from_utf8(part(&mut bytes)?).map_err(|_| STORAGE)?,
            true,
        )?;
        Ok(Self {
            request,
            reservation,
            name,
            platform,
            encrypted: bytes.to_vec(),
        })
    }

    fn open(&self, profile: Profile, phrase: &[u8]) -> Result<Seed> {
        let header =
            Header::parse(&self.encrypted, profile, Kind::MonitorRecovery).map_err(|_| VAULT)?;
        if header.wallet_id != self.reservation.ids[0]
            || header.recovery_generation != self.reservation.ids[1]
            || header.plaintext_schema != SCHEMA
        {
            return Err(VAULT);
        }
        let data = ProtectedBytes(
            Key::derive(phrase, &header.salt)
                .and_then(|key| key.open(&header, &self.encrypted))
                .map_err(|_| VAULT)?,
        );
        let mut bytes = data.0.as_slice();
        let entropy = bip39::Entropy::from_slice(take::<32>(&mut bytes)?).map_err(|_| VAULT)?;
        if *take::<32>(&mut bytes)? != self.binding() {
            return Err(VAULT);
        }
        let seed = Seed::from_mnemonic(
            entropy,
            std::str::from_utf8(bytes).map_err(|_| VAULT)?,
            Some(self.reservation.path.clone()),
            profile == Profile::Chipnet,
        );
        if Reservation::derive(profile, self.reservation.ids, &seed)? != self.reservation {
            return Err(VAULT);
        }
        Ok(seed)
    }
}

pub(in crate::setup) fn reopen_backup(
    directory: &PrivateDirectory,
    offer: &Offer,
    vault: &[u8],
) -> Result<Seed> {
    let backup = Backup::decode(read(directory, BACKUP, MAX_BACKUP)?.ok_or(VAULT)?)?;
    let seed = backup.open(offer.profile, vault)?;
    if !offer.matches_recovery_seed(&seed)
        || backup.reservation.receive != offer.address_hash
        || backup.reservation.ids != [offer.wallet_id, offer.generation, offer.account_id]
    {
        return Err(VAULT);
    }
    Ok(seed)
}

pub(in crate::setup) fn install_backup(
    from: &PrivateDirectory,
    to: &PrivateDirectory,
) -> Result<()> {
    retain(to, BACKUP, &read(from, BACKUP, MAX_BACKUP)?.ok_or(STORAGE)?)
}

pub(in crate::setup) fn label(text: &str, optional: bool) -> Result<String> {
    let text = text.trim();
    if (!optional && text.is_empty()) || text.len() > 96 || text.chars().any(char::is_control) {
        return Err("Use a name or platform label of up to 96 bytes on one line.");
    }
    Ok(text.into())
}

fn part<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8]> {
    let length = u16::from_be_bytes(*take(bytes)?) as usize;
    let (part, rest) = bytes.split_at_checked(length).ok_or(STORAGE)?;
    *bytes = rest;
    Ok(part)
}

fn mnemonic(backup: &Backup, seed: &Seed) -> Result<MnemonicBackup> {
    Ok(MnemonicBackup {
        words: seed.mnemonic().ok_or(VAULT)?,
        path: backup.reservation.path.clone(),
        uses_passphrase: matches!(seed, Seed::Configured(options) if options.uses_passphrase),
    })
}

fn required<'a>(form: &'a ProtectedForm, name: &str) -> Result<&'a str> {
    form.get(name).ok_or(BAD_RECORD)
}

fn vault(form: &ProtectedForm) -> Result<&[u8]> {
    let vault = required(form, "vault")?.as_bytes();
    if !(16..=1_024).contains(&vault.len()) {
        return Err("Use a vault passphrase of 16–1,024 bytes.");
    }
    Ok(vault)
}
