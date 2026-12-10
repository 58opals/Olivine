//! Initial owner custody and record delivery for a protected installation.

use super::{
    launch::{self, Record},
    *,
};
use crate::setup::agent_enrollment::update_exchange::read_regular;
use std::{os::unix::net::UnixStream, path::PathBuf};

pub(super) const INSTALL: &str = "owner-enrollment";
const WORK: &str = ".protected-enrollment";
const DRAFT: &str = "draft-identity";
const SCOPE_OUT: &str = "owner-scope";
pub(super) const PROTECTED: &str = "protected-enrollment";
pub(super) const ERROR: &str =
    "The protected owner enrollment or its installed trust could not be verified.";
pub(super) const AFTER_DEADLINE: &str = "The pairing request expired before this Mac verified activation. Ask the protected installer to verify or resume the original activation. Keep this wallet unfunded.";

pub(super) struct Bootstrap {
    pub(super) path: PathBuf,
    authority: u32,
    pub(super) owner: u32,
    client: u32,
    profile: Profile,
    template: Vec<u8>,
    pub(super) context: [u8; 32],
    pub(super) channel: Option<UnixStream>,
}

impl Bootstrap {
    pub(super) fn current() -> Result<Option<Self>> {
        super::update_delivery::installed_sibling(INSTALL)?
            .map(|path| {
                let mut bootstrap = Self::open(path, 0)?;
                bootstrap.channel = launch::inherited();
                Ok(bootstrap)
            })
            .transpose()
    }

    pub(super) fn open(path: PathBuf, authority: u32) -> Result<Self> {
        let file = |name, limit| {
            read_regular(&path.join(name), authority, &[0o444, 0o644], limit)?.ok_or(ERROR)
        };
        let roles = file("roles", 8)?;
        let fields = roles.as_slice().as_chunks::<4>();
        let ([owner, client], []) = fields else {
            return Err(ERROR);
        };
        let [owner, client] = [*owner, *client].map(u32::from_be_bytes);
        if owner == 0 || client == 0 || owner == client {
            return Err(ERROR);
        }
        let template = file("scope-template", MAX_SCOPE)?;
        let fields = json::parse(&template, json::Limits::WIRE).map_err(|_| ERROR)?;
        let profile = match string_field(&fields, "network") {
            Some("mainnet") => Profile::Mainnet,
            Some("chipnet") => Profile::Chipnet,
            _ => return Err(ERROR),
        };
        let writer = string_field(&fields, "isolated_uid").and_then(|uid| uid.parse::<u32>().ok());
        if string_field(&fields, "schema") != Some("2")
            || string_field(&fields, "mac_signing") != Some("")
            || string_field(&fields, "mac_recipient") != Some("")
            || writer.is_none_or(|uid| [0, owner, client].contains(&uid))
        {
            return Err(ERROR);
        }
        let context = sha256(&[b"olivine/owner-enrollment/v1\0", &roles[..], &template].concat());
        Ok(Self {
            path,
            authority,
            owner,
            client,
            profile,
            template,
            context,
            channel: None,
        })
    }

    fn work(&self, root: &PrivateDirectory, create: bool) -> Result<PrivateDirectory> {
        if root.owner() != self.owner {
            return Err(ERROR);
        }
        let open = if create {
            PrivateDirectory::open_or_create
        } else {
            PrivateDirectory::open
        };
        open(root.child(WORK)).map_err(|_| ERROR)
    }

    pub(super) fn installed(&self) -> Result<()> {
        let current = Self::open(self.path.clone(), self.authority)?;
        if current.context != self.context {
            return Err(ERROR);
        }
        Ok(())
    }

    pub(super) fn installer_record(&self, name: &str) -> Result<Option<Vec<u8>>> {
        self.installed()?;
        self.record(name)
    }

    pub(super) fn record(&self, name: &str) -> Result<Option<Vec<u8>>> {
        read_regular(
            &self.path.join(name),
            self.authority,
            &[0o444, 0o644],
            wire::MAX_RECORD,
        )
    }

    fn send(&self, kind: Record, record: &[u8]) -> Result<()> {
        launch::send(self.channel.as_ref().ok_or(ERROR)?, kind, |_| {
            Ok(record.to_vec())
        })
    }

    pub(super) fn admit(&self) -> Result<()> {
        self.send(Record::Check, &[])
    }

    pub(super) fn send_pin(&self, bytes: &[u8], key: &[u8; 32]) -> Result<()> {
        self.send_proof(Record::Identity, b"OLPI", bytes, key)
    }

    fn send_proof(&self, kind: Record, tag: &[u8; 4], bytes: &[u8], key: &[u8; 32]) -> Result<()> {
        launch::send(self.channel.as_ref().ok_or(ERROR)?, kind, |challenge| {
            wire::signed(
                [tag.as_slice(), &self.context, &challenge, bytes].concat(),
                key,
            )
        })
    }

    pub(super) fn state(&self, root: &PrivateDirectory) -> Result<Value> {
        if root.owner() != self.owner {
            return Err(ERROR);
        }
        let published = self.installer_record("accepted-scope")?.is_some();
        if self.channel.is_none() {
            return Err(ERROR);
        }
        Ok(object([
            ("identityCreated", Value::Bool(published)),
            ("network", string(self.profile.name())),
        ]))
    }

    pub(super) fn prepare(&self, root: &PrivateDirectory, form: &ProtectedForm) -> Result<()> {
        let vault = vault(form)?;
        if vault != required(form, "confirm-vault")?.as_bytes() {
            return Err("The vault passphrases did not match.");
        }
        self.installed()?;
        let mut work = self.work(root, true)?;
        work.lock()?;
        if !work.present(DRAFT).map_err(|_| ERROR)? {
            let signing = Secret::from_bytes(nonce()?);
            let recipient = Secret::from_bytes(nonce()?);
            let mut plain = ProtectedBytes(self.context.to_vec());
            plain.0.extend_from_slice(signing.as_bytes());
            plain.0.extend_from_slice(recipient.as_bytes());
            let header = Header {
                profile: self.profile,
                wallet_id: self.context[..16].try_into().expect("fixed context length"),
                recovery_generation: self.context[16..].try_into().expect("fixed context length"),
                salt: nonce()?[..16].try_into().expect("fixed salt length"),
                nonce: nonce()?[..24].try_into().expect("fixed nonce length"),
                sequence: 1,
                kind: Kind::OwnerUpdateIdentity,
                plaintext_schema: 2,
            };
            let record = Key::derive(vault, &header.salt)
                .and_then(|key| key.seal(&header, &plain.0))
                .map_err(|_| VAULT)?;
            retain(&work, DRAFT, &record)?;
        }
        let (signing, recipient) = self.keys(root, vault)?;
        let public = secp256k1::public_key(signing.as_bytes()).map_err(|_| ERROR)?;
        let scope = self.scope(public, hpke::public_key(recipient.as_bytes()))?;
        retain(&work, SCOPE_OUT, &scope)?;
        self.send_proof(Record::Scope, b"OLPK", &scope, signing.as_bytes())
    }

    pub(super) fn scope(&self, signing: [u8; 33], recipient: [u8; 32]) -> Result<Vec<u8>> {
        let Value::Object(mut fields) =
            json::parse(&self.template, json::Limits::WIRE).map_err(|_| ERROR)?
        else {
            return Err(ERROR);
        };
        for (name, value) in &mut fields {
            match name.as_str() {
                "mac_signing" => *value = string(hex(&signing)),
                "mac_recipient" => *value = string(hex(&recipient)),
                _ => {}
            }
        }
        json::encode(&Value::Object(fields), json::Limits::WIRE).map_err(|_| ERROR)
    }

    fn keys(&self, root: &PrivateDirectory, phrase: &[u8]) -> Result<(Secret<32>, Secret<32>)> {
        let record = read(&self.work(root, false)?, DRAFT, 512)?.ok_or(ERROR)?;
        let header =
            Header::parse(&record, self.profile, Kind::OwnerUpdateIdentity).map_err(|_| ERROR)?;
        if header.plaintext_schema != 2
            || header.wallet_id != self.context[..16]
            || header.recovery_generation != self.context[16..]
        {
            return Err(ERROR);
        }
        let plain = ProtectedBytes(
            Key::derive(phrase, &header.salt)
                .and_then(|key| key.open(&header, &record))
                .map_err(|_| VAULT)?,
        );
        let ([context, signing, recipient], []) = plain.0.as_chunks::<32>() else {
            return Err(ERROR);
        };
        if *context != self.context {
            return Err(ERROR);
        }
        Ok((Secret::from_bytes(*signing), Secret::from_bytes(*recipient)))
    }

    pub(super) fn check(&self, root: &PrivateDirectory, pending: &Pending) -> Result<()> {
        self.installed()?;
        if pending.directory.read(PROTECTED).map_err(|_| ERROR)? != Some(self.context)
            || self.owner != root.owner()
            || pending.trust_directory.owner() != self.owner
            || [self.owner, self.client].contains(&pending.trust.uid)
            || pending.trust.platform.is_none()
            || pending
                .trust_directory
                .present("local-signing.key")
                .map_err(|_| ERROR)?
            || pending
                .trust_directory
                .present("local-recipient.key")
                .map_err(|_| ERROR)?
        {
            return Err(ERROR);
        }
        let scope = self.scope(pending.trust.mac_signing, pending.trust.mac_recipient)?;
        if sha256(&scope) != pending.trust.id {
            return Err(ERROR);
        }
        Ok(())
    }

    pub(super) fn pending_keys(
        &self,
        root: &PrivateDirectory,
        pending: &Pending,
        phrase: &[u8],
    ) -> Result<(Secret<32>, Secret<32>)> {
        self.check(root, pending)?;
        let (signing, recipient) = self.keys(root, phrase)?;
        if secp256k1::public_key(signing.as_bytes()).ok() != Some(pending.trust.mac_signing)
            || hpke::public_key(recipient.as_bytes()) != pending.trust.mac_recipient
        {
            return Err(ERROR);
        }
        Ok((signing, recipient))
    }

    pub(super) fn poll(&self, root: &PrivateDirectory, time: u64) -> Result<()> {
        self.admit()?;
        if root.owner() != self.owner {
            return Err(ERROR);
        }
        if !root.present(WORK).map_err(|_| ERROR)? {
            return Ok(());
        }
        let work = self.work(root, false)?;
        let Some(scope) = read(&work, SCOPE_OUT, MAX_SCOPE)? else {
            return Ok(());
        };
        let fields = json::parse(&scope, json::Limits::WIRE).map_err(|_| ERROR)?;
        let public = |key| unhex(string_field(&fields, key).ok_or(ERROR)?).map_err(|_| ERROR);
        let signing: [u8; 33] = public("mac_signing")?;
        let recipient =
            unhex(string_field(&fields, "mac_recipient").ok_or(ERROR)?).map_err(|_| ERROR)?;
        if scope != self.scope(signing, recipient)? {
            return Err(ERROR);
        }
        if self.installer_record("accepted-scope")?.as_deref() != Some(&scope) {
            return Err("Open the local vault to return the original enrollment identity.");
        }
        if let Some(pending) = Pending::load(root)?
            && let Some(context) = pending.directory.read(PROTECTED).map_err(|_| ERROR)?
        {
            if context != self.context {
                return Err(ERROR);
            }
            self.check(root, &pending)?;
            if pending.is_enrolled(root)? {
                return Ok(());
            }
            if let Some(activation) = read(&pending.directory, ACTIVATION, wire::MAX_RECORD + 1)? {
                let delivered = self.send_activation(activation.get(1..).ok_or(ERROR)?);
                return if !pending
                    .directory
                    .present(PROTECTED_REPLY)
                    .map_err(|_| ERROR)?
                    && pending.require_current_at(time).is_err()
                {
                    Err(AFTER_DEADLINE)
                } else {
                    delivered
                };
            }
        }
        let Some(request) = self.installer_record("request")? else {
            return Ok(());
        };
        let id = sha256(&scope);
        if wire::scope(&request)? != id {
            return Err(ERROR);
        }
        let scopes = PrivateDirectory::open_or_create(root.child(TRUST)).map_err(|_| ERROR)?;
        let directory =
            PrivateDirectory::open_or_create(scopes.child(&hex(&id))).map_err(|_| ERROR)?;
        retain(&directory, SCOPE, &scope)?;
        Session::pair(root, &request, time, Some(self.context))
    }

    pub(super) fn send_activation(&self, activation: &[u8]) -> Result<()> {
        self.send(Record::Activation, activation)
    }

    pub(super) fn reply(&self) -> Result<Vec<u8>> {
        self.installer_record("reply")?
            .ok_or("The protected installer has not delivered the verified reply yet.")
    }
}
