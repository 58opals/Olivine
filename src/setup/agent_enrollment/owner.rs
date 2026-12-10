//! The owner-side enrollment journal. Recovery secrets only cross the app pipe.

mod bootstrap;
#[cfg(test)]
mod bootstrap_tests;
mod executable_update;
pub(in crate::setup) mod launch;
mod update_delivery;
pub(in crate::setup) use executable_update::{
    apply as apply_executable_update, delivered as apply_delivered_update,
};
pub(in crate::setup) use update_delivery::Delivery as UpdateDelivery;

pub(in crate::setup) fn verify_presentation_session(root: &PrivateDirectory) -> Result<()> {
    let bootstrap = bootstrap::Bootstrap::current()?.ok_or(bootstrap::ERROR)?;
    if root.owner() != bootstrap.owner
        || root.path()
            != bootstrap
                .path
                .parent()
                .ok_or(bootstrap::ERROR)?
                .join("owner-catalog")
    {
        return Err(bootstrap::ERROR);
    }
    bootstrap.admit()
}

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
const PLATFORMS: &str = "platforms";
const TRUST: &str = ".agent-trust";
const ACTIVE: &str = "current";
const REQUEST: &str = "request";
pub(in crate::setup) const BACKUP: &str = "dedicated-backup";
const VERIFIED: &str = "recovery-verified";
const ACTIVATION: &str = "approved-activation";
const REPLY: &str = "checked-reply";
const PROTECTED_REPLY: &str = "protected-checked-reply";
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
const ALREADY_BOUND: &str =
    "This platform installation already has a wallet binding. Open its original wallet.";
const NO_REQUEST: &str = "Paste the original pairing request first.";
const EXPIRED_GRANT: &str = "The reviewed platform grant has expired.";
const EXPIRED_REPLY: &str = "The installation’s verification expired. Ask it to reopen the same wallet and paste its fresh reply.";

#[derive(Default)]
pub(in crate::setup) struct Session {
    words: Option<MnemonicBackup>,
    copy: Option<String>,
    completion: Option<CompletionWindow>,
    completion_blocker: Option<&'static str>,
}

#[derive(Clone, Copy)]
struct CompletionWindow {
    checked_at: u64,
    grant_expires_at: Option<u64>,
}

impl CompletionWindow {
    fn blocker(self, time: u64) -> Option<&'static str> {
        if self.grant_expires_at.is_some_and(|expiry| expiry <= time) {
            Some(EXPIRED_GRANT)
        } else if time < self.checked_at || time - self.checked_at > CHECK_AGE {
            Some(EXPIRED_REPLY)
        } else {
            None
        }
    }
}

pub(in crate::setup) struct Candidate {
    pub(in crate::setup) directory: PrivateDirectory,
    pub(in crate::setup) offer: Offer,
    pub(in crate::setup) name: String,
    pub(in crate::setup) platform: String,
    pub(in crate::setup) peer: SocketAddr,
    pub(in crate::setup) point: ChainPoint,
    pub(in crate::setup) id: String,
    window: CompletionWindow,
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
        Self::load_id(root, &journal, id).map(Some)
    }

    fn load_id(root: &PrivateDirectory, journal: &PrivateDirectory, id: [u8; 32]) -> Result<Self> {
        let directory = PrivateDirectory::open(journal.child(&hex(&id))).map_err(|_| STORAGE)?;
        let request = read(&directory, REQUEST, wire::MAX_RECORD)?.ok_or(STORAGE)?;
        let trust_directory = trusted_directory(&root.child(TRUST), wire::scope(&request)?)?;
        let trust = Trust::read(&trust_directory)?;
        let request =
            wire::verify_request(&request, &trust.id, &trust.runner_signing, now()?, true)?;
        if request != id {
            return Err(BAD_RECORD);
        }
        Ok(Self {
            directory,
            trust_directory,
            trust,
            request,
        })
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

    fn grant_expiry(&self) -> Option<u64> {
        self.trust
            .platform
            .as_ref()
            .and_then(|scope| scope.expires_at)
    }

    fn completion_window(&self, reply: &VerifiedReply) -> CompletionWindow {
        CompletionWindow {
            checked_at: reply.checked_at,
            grant_expires_at: self.grant_expiry(),
        }
    }

    fn checked_reply(&self, bytes: &[u8]) -> Result<VerifiedReply> {
        let (_, recipient) = self.trust.keys(&self.trust_directory, true)?;
        self.checked_reply_with_recipient(bytes, recipient.as_bytes())
    }

    fn checked_reply_with_recipient(
        &self,
        bytes: &[u8],
        recipient: &[u8; 32],
    ) -> Result<VerifiedReply> {
        let opened = self.open_reply(bytes, recipient)?;
        self.reply_payload(&opened.0)
    }

    fn open_reply(&self, bytes: &[u8], recipient: &[u8; 32]) -> Result<ProtectedBytes> {
        let saved = read(&self.directory, ACTIVATION, wire::MAX_RECORD + 1)?.ok_or(WRONG_REPLY)?;
        let (_, activation) = saved.split_first().ok_or(WRONG_REPLY)?;
        wire::open(
            wire::REPLY,
            sha256(activation),
            bytes,
            &self.trust.runner_signing,
            recipient,
        )
        .map_err(|_| WRONG_REPLY)
    }

    fn reply_payload(&self, mut payload: &[u8]) -> Result<VerifiedReply> {
        let saved = read(&self.directory, ACTIVATION, wire::MAX_RECORD + 1)?.ok_or(WRONG_REPLY)?;
        let (&review, activation) = saved.split_first().ok_or(WRONG_REPLY)?;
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
            activation: sha256(activation),
        })
    }

    fn protected(&self) -> Result<bool> {
        self.directory
            .present(bootstrap::PROTECTED)
            .map_err(|_| STORAGE)
    }

    fn protected_reply<'a>(&self, record: &'a [u8]) -> Result<(&'a [u8], &'a [u8])> {
        let record = wire::authenticate(record, &self.trust.mac_signing)?;
        let mut payload = record.strip_prefix(b"OLPC").ok_or(WRONG_REPLY)?;
        if *take(&mut payload)? != self.request {
            return Err(WRONG_REPLY);
        }
        let size = usize::from(u16::from_be_bytes(*take(&mut payload)?));
        let (raw, checked) = payload.split_at_checked(size).ok_or(WRONG_REPLY)?;
        let signed = wire::authenticate(raw, &self.trust.runner_signing)?;
        let activation =
            read(&self.directory, ACTIVATION, wire::MAX_RECORD + 1)?.ok_or(WRONG_REPLY)?;
        let activation = activation.get(1..).ok_or(WRONG_REPLY)?;
        if !signed.starts_with(&wire::REPLY) || signed.get(4..36) != Some(&sha256(activation)) {
            return Err(WRONG_REPLY);
        }
        Ok((raw, checked))
    }

    fn retained_reply(&self) -> Result<Option<VerifiedReply>> {
        if self.protected()? {
            read(&self.directory, PROTECTED_REPLY, 2 * wire::MAX_RECORD)?
                .map(|record| self.reply_payload(self.protected_reply(&record)?.1))
                .transpose()
        } else {
            read(&self.directory, REPLY, wire::MAX_RECORD)?
                .map(|record| self.checked_reply(&record))
                .transpose()
        }
    }

    fn raw_reply(&self) -> Result<Vec<u8>> {
        if self.protected()? {
            let record =
                read(&self.directory, PROTECTED_REPLY, 2 * wire::MAX_RECORD)?.ok_or(WRONG_REPLY)?;
            Ok(self.protected_reply(&record)?.0.to_vec())
        } else {
            read(&self.directory, REPLY, wire::MAX_RECORD)?.ok_or(WRONG_REPLY)
        }
    }
}

struct VerifiedReply {
    offer: Offer,
    point: ChainPoint,
    checked_at: u64,
    session_binding: [u8; 32],
    activation: [u8; 32],
}

fn check_reply_progress(old: &VerifiedReply, reply: &VerifiedReply) -> Result<()> {
    if reply.session_binding != old.session_binding
        || reply.offer.principal().ok() != old.offer.principal().ok()
    {
        return Err(WRONG_REPLY);
    }
    if reply.checked_at < old.checked_at
        || reply.checked_at == old.checked_at && reply.point != old.point
    {
        return Err("A newer authenticated reply is already saved for this wallet.");
    }
    Ok(())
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
        self.apply_with_bootstrap(
            root,
            action,
            form,
            time,
            bootstrap::Bootstrap::current()?.as_ref(),
        )
    }

    fn apply_with_bootstrap(
        &mut self,
        root: &PrivateDirectory,
        action: &str,
        form: &ProtectedForm,
        time: u64,
        installed: Option<&bootstrap::Bootstrap>,
    ) -> Result<()> {
        self.words = None;
        self.copy = None;
        root.verify().map_err(|_| STORAGE)?;
        if action == "monitor_enrollment_identity"
            && form.has_only(&["action", "vault", "confirm-vault"])
        {
            let bootstrap = installed.ok_or(bootstrap::ERROR)?;
            bootstrap.admit()?;
            bootstrap.prepare(root, form)?;
            return bootstrap.poll(root, time);
        }
        if action == "monitor_enrollment_start"
            && form.has_only(&["action"])
            && let Some(bootstrap) = installed
        {
            return bootstrap.poll(root, time);
        }
        if action == "monitor_enrollment_pair" && form.has_only(&["action", "record"]) {
            if installed.is_some() {
                return Err(bootstrap::ERROR);
            }
            return Self::pair(
                root,
                &wire::parse_text(required(form, "record")?)?,
                time,
                None,
            );
        }
        let starting = action == "monitor_enrollment_start" && form.has_only(&["action"]);
        let mut journal = match PrivateDirectory::open(root.child(JOURNAL)) {
            Ok(journal) => journal,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return if starting { Ok(()) } else { Err(NO_REQUEST) };
            }
            Err(_) => return Err(STORAGE),
        };
        journal.lock()?;
        if starting {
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
        let pending = Pending::load(root)?.ok_or(NO_REQUEST)?;
        if pending.is_enrolled(root)? {
            return Err(BAD_RECORD);
        }
        let protected = if pending.protected()? {
            let bootstrap = installed.ok_or(bootstrap::ERROR)?;
            bootstrap.admit()?;
            bootstrap.check(root, &pending)?;
            Some(bootstrap)
        } else {
            None
        };
        let keys = || match protected {
            Some(bootstrap) => bootstrap.pending_keys(root, &pending, vault(form)?),
            None => pending.trust.keys(&pending.trust_directory, true),
        };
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
                if installation_bound(&journal, &pending.trust)? {
                    return Err(ALREADY_BOUND);
                }
                if protected.is_some() {
                    drop(keys()?);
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
                let (signing, _) = keys()?;
                let proof =
                    crate::schnorr::sign(signing.as_bytes(), &backup.proof(pending.request))
                        .map_err(|_| BAD_RECORD)?;
                retain(&pending.directory, VERIFIED, &proof)
            }
            "monitor_enrollment_allow"
                if form.has_only(&["action", "vault", "review", "shared-scope"]) =>
            {
                self.authorize(&journal, &pending, form, time, keys, protected)
            }
            "monitor_enrollment_copy" if form.has_only(&["action"]) && protected.is_none() => {
                let bytes = read(&pending.directory, ACTIVATION, wire::MAX_RECORD + 1)?
                    .ok_or(BAD_RECORD)?;
                self.copy = Some(wire::text(&bytes[1..]));
                Ok(())
            }
            "monitor_enrollment_reply"
                if form.has_only(&["action", "record"]) && protected.is_none() =>
            {
                let bytes = wire::parse_text(required(form, "record")?)?;
                let reply = pending.checked_reply(&bytes)?;
                if let Some(blocker) = pending.completion_window(&reply).blocker(now()?) {
                    return Err(blocker);
                }
                if let Some(old) = read(&pending.directory, REPLY, wire::MAX_RECORD)? {
                    let old = pending.checked_reply(&old)?;
                    check_reply_progress(&old, &reply)?;
                }
                replace(&pending.directory, REPLY, &bytes)
            }
            "monitor_enrollment_finish" if form.has_only(&["action", "vault"]) => {
                let bootstrap = protected.ok_or(bootstrap::ERROR)?;
                let (signing, recipient) = keys()?;
                let bytes = bootstrap.reply()?;
                let opened = pending.open_reply(&bytes, recipient.as_bytes())?;
                let reply = pending.reply_payload(&opened.0)?;
                if let Some(blocker) = pending.completion_window(&reply).blocker(now()?) {
                    return Err(blocker);
                }
                if let Some(old) = pending.retained_reply()? {
                    check_reply_progress(&old, &reply)?;
                }
                let backup = pending.backup()?;
                let vault = vault(form)?;
                drop(backup.open(pending.trust.profile, vault)?);
                let digest = runner::binding_digest(
                    pending.trust.id,
                    reply.activation,
                    reply.session_binding,
                    backup.reservation.ids,
                );
                let identity = update_delivery::seal(
                    &pending,
                    &backup,
                    digest,
                    vault,
                    (&signing, &recipient),
                )?;
                let size = u16::try_from(bytes.len())
                    .map_err(|_| WRONG_REPLY)?
                    .to_be_bytes();
                let record = wire::signed(
                    [
                        b"OLPC".as_slice(),
                        &pending.request,
                        &size,
                        &bytes,
                        &opened.0,
                    ]
                    .concat(),
                    signing.as_bytes(),
                )?;
                bootstrap.send_pin(
                    [pending.trust.id, pending.request, digest, identity].as_flattened(),
                    signing.as_bytes(),
                )?;
                replace(&pending.directory, PROTECTED_REPLY, &record)
            }
            _ => Err(BAD_RECORD),
        }
    }

    fn pair(
        root: &PrivateDirectory,
        raw: &[u8],
        time: u64,
        context: Option<[u8; 32]>,
    ) -> Result<()> {
        let trusted = trusted_directory(&root.child(TRUST), wire::scope(raw)?)?;
        let trust = Trust::read(&trusted)?;
        if context.is_none() {
            trust.keys(&trusted, true)?;
        } else if trust.platform.is_none()
            || trusted.present("local-signing.key").map_err(|_| STORAGE)?
            || trusted
                .present("local-recipient.key")
                .map_err(|_| STORAGE)?
        {
            return Err(bootstrap::ERROR);
        }
        let request = wire::verify_request(raw, &trust.id, &trust.runner_signing, time, false)?;

        let mut journal =
            PrivateDirectory::open_or_create(root.child(JOURNAL)).map_err(|_| STORAGE)?;
        journal.lock()?;
        let leaf = hex(&request);
        let target = journal
            .present(&leaf)
            .map_err(|_| STORAGE)?
            .then(|| PrivateDirectory::open(journal.child(&leaf)).map_err(|_| STORAGE))
            .transpose()?;
        if let Some(directory) = &target {
            if directory.present(COMPLETE).map_err(|_| STORAGE)? {
                return Err("This request already enrolled a wallet. Open it in the sidebar.");
            }
        } else if installation_bound(&journal, &trust)? {
            return Err(ALREADY_BOUND);
        }
        let active = Pending::load(root)?;
        let renewal = if let Some(previous) = &active
            && previous.request != request
            && previous.directory.present(BACKUP).map_err(|_| STORAGE)?
        {
            Some((
                previous,
                Self::renewal_backup(previous, &trust, request, time)?,
            ))
        } else {
            None
        };

        let directory = target.map_or_else(
            || PrivateDirectory::create(journal.child(&leaf)).map_err(|_| STORAGE),
            Ok,
        )?;
        if let Some(context) = context {
            retain(&directory, bootstrap::PROTECTED, &context)?;
        }
        retain(&directory, REQUEST, raw)?;
        if let Some((previous, backup)) = renewal {
            let bytes = backup.encode();
            let mut provenance = backup.request.to_vec();
            provenance.extend_from_slice(&sha256(&bytes));
            retain(&directory, RENEWED_FROM, &provenance)?;
            retain(&directory, BACKUP, &bytes)?;
            retain(&previous.directory, SUPERSEDED_BY, &request)?;
        }
        replace(&journal, ACTIVE, &request)
    }

    fn renewal_backup(
        previous: &Pending,
        trust: &Trust,
        request: [u8; 32],
        time: u64,
    ) -> Result<Backup> {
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
        previous.backup()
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

    fn authorize(
        &mut self,
        journal: &PrivateDirectory,
        pending: &Pending,
        form: &ProtectedForm,
        time: u64,
        keys: impl FnOnce() -> Result<(Secret<32>, Secret<32>)>,
        protected: Option<&bootstrap::Bootstrap>,
    ) -> Result<()> {
        if read(&pending.directory, ACTIVATION, wire::MAX_RECORD + 1)?.is_some() {
            return Err("Spending was already allowed. Copy the original activation again.");
        }
        pending.require_current_at(time)?;
        if form.get("shared-scope")
            != pending
                .trust
                .platform
                .as_ref()
                .map(|_| hex(&pending.trust.id))
                .as_deref()
        {
            return Err(
                "Review the current installation and shared access before allowing spending.",
            );
        }
        if pending.grant_expiry().is_some_and(|expiry| expiry <= time) {
            return Err(EXPIRED_GRANT);
        }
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
        let (signing, _) = keys()?;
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
        if let Some(scope) = &pending.trust.platform {
            let platforms =
                PrivateDirectory::open_or_create(journal.child(PLATFORMS)).map_err(|_| STORAGE)?;
            let mut binding = pending.trust.id.to_vec();
            binding.extend_from_slice(&backup.reservation.ids[0]);
            retain(&platforms, &hex(&scope.installation_key()), &binding)
                .map_err(|_| "This platform installation already has a wallet binding, or its binding could not be saved.")?;
        }
        retain(&pending.directory, ACTIVATION, &record)?;
        if let Some(bootstrap) = protected {
            bootstrap.send_activation(&encrypted)?;
        } else {
            self.copy = Some(wire::text(&encrypted));
        }
        Ok(())
    }

    pub(in crate::setup) fn snapshot(
        &mut self,
        root: &PrivateDirectory,
        fields: &mut Vec<(&'static str, Value)>,
    ) -> Result<()> {
        let Some(pending) = Pending::load(root)? else {
            let installed = bootstrap::Bootstrap::current()
                .and_then(|bootstrap| bootstrap.map(|b| b.state(root)).transpose());
            match installed {
                Ok(Some(state)) => fields.push(("protectedEnrollment", state)),
                Ok(None) => {}
                Err(error) => fields.push((
                    "protectedEnrollment",
                    object([
                        ("identityCreated", Value::Bool(false)),
                        ("unavailable", string(error)),
                    ]),
                )),
            }
            return Ok(());
        };
        let completed = pending.is_enrolled(root)?;
        let backup = pending.backup().ok();
        let approved = read(&pending.directory, ACTIVATION, wire::MAX_RECORD + 1)?;
        let protected = pending.protected()?;
        let has_reply = pending
            .directory
            .present(if protected { PROTECTED_REPLY } else { REPLY })
            .map_err(|_| STORAGE)?;
        let verified = backup
            .as_ref()
            .is_some_and(|backup| pending.proof(backup).is_ok());
        let stage = if completed {
            "ready"
        } else if has_reply {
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
        if protected {
            state.push(("protectedDelivery", Value::Bool(true)));
        }
        if let Some(scope) = &pending.trust.platform {
            state.push((
                "sharedAccess",
                object([
                    ("scope", string(hex(&pending.trust.id))),
                    ("installation", string(&pending.trust.installation)),
                    ("installationId", string(hex(&scope.installation_id))),
                    ("client", string(&pending.trust.client)),
                    (
                        "expiresAt",
                        scope
                            .expires_at
                            .map_or(Value::Null, |time| Value::Number(time.to_string())),
                    ),
                ]),
            ));
        }
        state.push((
            "needsRenewal",
            Value::Bool(!completed && approved.is_none() && pending.require_current().is_err()),
        ));
        if completed {
            if let Some(window) = self.completion.take()
                && window.blocker(now()?).is_none()
            {
                state.push(("justCompleted", Value::Bool(true)));
            }
        } else if let Some(blocker) = self.completion_blocker.take().or_else(|| {
            (protected && approved.is_some() && !has_reply && pending.require_current().is_err())
                .then_some(bootstrap::AFTER_DEADLINE)
        }) {
            state.push(("completionBlocker", string(blocker)));
        }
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

    pub(in crate::setup) fn candidate(
        &mut self,
        root: &PrivateDirectory,
        time: Option<u64>,
    ) -> Result<Option<Candidate>> {
        self.candidate_with_bootstrap(root, time, bootstrap::Bootstrap::current)
    }

    fn candidate_with_bootstrap(
        &mut self,
        root: &PrivateDirectory,
        time: Option<u64>,
        installed: impl FnOnce() -> Result<Option<bootstrap::Bootstrap>>,
    ) -> Result<Option<Candidate>> {
        self.completion = None;
        self.completion_blocker = None;
        let Some(pending) = Pending::load(root)? else {
            return Ok(None);
        };
        if pending.is_enrolled(root)? {
            return Ok(None);
        }
        if pending.protected()?
            && installed()
                .and_then(|bootstrap| bootstrap.ok_or(bootstrap::ERROR)?.check(root, &pending))
                .is_err()
        {
            self.completion_blocker = Some(bootstrap::ERROR);
            return Ok(None);
        }
        let Some(reply) = pending.retained_reply()? else {
            return Ok(None);
        };
        let window = pending.completion_window(&reply);
        self.completion_blocker =
            window.blocker(time.ok_or("Check the system clock before continuing enrollment.")?);
        if self.completion_blocker.is_some() {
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
            window,
        }))
    }

    pub(in crate::setup) fn complete(&mut self, candidate: &Candidate, time: u64) -> Result<bool> {
        if let Some(blocker) = candidate.window.blocker(time) {
            self.completion_blocker = Some(blocker);
            return Ok(false);
        }
        retain(
            &candidate.directory,
            COMPLETE,
            &sha256(candidate.id.as_bytes()),
        )?;
        self.completion = Some(candidate.window);
        Ok(true)
    }
}

fn installation_bound(journal: &PrivateDirectory, trust: &Trust) -> Result<bool> {
    let Some(scope) = &trust.platform else {
        return Ok(false);
    };
    if !journal.present(PLATFORMS).map_err(|_| STORAGE)? {
        return Ok(false);
    }
    PrivateDirectory::open(journal.child(PLATFORMS))
        .map_err(|_| STORAGE)?
        .present(&hex(&scope.installation_key()))
        .map_err(|_| STORAGE)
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
