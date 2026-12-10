//! Bounded signed-record exchange for an administrator-provisioned owner app.

use super::*;
use crate::setup::agent_enrollment::{
    selector::administrator_path,
    update::Proposal,
    update_exchange::{EXCHANGE, EXCHANGE_ERROR as ERROR, Exchange},
};
use std::fs;

pub(super) const IDENTITY: &str = "sealed-update-identity";
const IDENTITY_BYTES: usize = 160;
pub(in crate::setup) struct Delivery(pub(super) Exchange);

pub(super) fn installed_sibling(name: &str) -> Result<Option<std::path::PathBuf>> {
    let executable = std::env::current_exe().map_err(|_| ERROR)?;
    let Some(bundle) = executable
        .ancestors()
        .nth(3)
        .filter(|bundle| bundle.extension().is_some_and(|ext| ext == "app"))
    else {
        return Ok(None);
    };
    let path = bundle.parent().ok_or(ERROR)?.join(name);
    if fs::symlink_metadata(&path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound) {
        return Ok(None);
    }
    administrator_path(&path, true).map_err(|_| ERROR)?;
    administrator_path(&executable, false).map_err(|_| ERROR)?;
    Ok(Some(path))
}

impl Delivery {
    #[cfg(test)]
    pub(in crate::setup::agent_enrollment) fn fixture(
        path: std::path::PathBuf,
        authority: u32,
    ) -> Self {
        Self(Exchange::open(path, authority).unwrap())
    }

    pub(in crate::setup) fn current() -> Result<Option<Self>> {
        installed_sibling(EXCHANGE)?
            .map(|path| Exchange::open(path, 0).map(Self))
            .transpose()
    }

    pub(super) fn return_approval(&self, proposal: &Proposal<'_>) -> Result<()> {
        if proposal.approved.is_empty() || self.0.proposal()?.as_deref() != Some(proposal.signed) {
            return Err(ERROR);
        }
        let outbox = PrivateDirectory::open(self.0.outbox()?).map_err(|_| ERROR)?;
        let record = format!(
            "{}\n{}\n",
            wire::text(proposal.signed),
            wire::text(&proposal.approval_record())
        );
        retain(&outbox, &hex(&proposal.request), record.as_bytes()).map_err(|_| ERROR)
    }

    pub(super) fn identity(&self, pending: &Pending, backup: &Backup) -> Result<(Header, Vec<u8>)> {
        let pins = &self.0.pins;
        pins.check(
            &pending.trust,
            super::super::update::Binding {
                enrollment: pending.request,
                digest: pins.binding.digest,
            },
        )?;
        if pending.trust_directory.owner() != pins.owner {
            return Err(ERROR);
        }
        // A protected scope must never have a usable plaintext fallback.
        for name in ["local-signing.key", "local-recipient.key"] {
            if pending.trust_directory.present(name).map_err(|_| ERROR)? {
                return Err(ERROR);
            }
        }
        let bytes = read(&pending.trust_directory, IDENTITY, 512)?.ok_or(ERROR)?;
        if sha256(&bytes) != pins.identity {
            return Err(ERROR);
        }
        let header = Header::parse(&bytes, pending.trust.profile, Kind::OwnerUpdateIdentity)
            .map_err(|_| ERROR)?;
        if header.plaintext_schema != 1
            || header.wallet_id != backup.reservation.ids[0]
            || header.recovery_generation != backup.reservation.ids[1]
        {
            return Err(ERROR);
        }
        Ok((header, bytes))
    }

    pub(super) fn open_keys(
        &self,
        pending: &Pending,
        backup: &Backup,
        vault: &[u8],
    ) -> Result<(Secret<32>, Secret<32>)> {
        let (header, bytes) = self.identity(pending, backup)?;
        let plain = ProtectedBytes(
            Key::derive(vault, &header.salt)
                .and_then(|key| key.open(&header, &bytes))
                .map_err(|_| VAULT)?,
        );
        let fields = plain.0.as_slice().as_chunks::<32>().0;
        if plain.0.len() != IDENTITY_BYTES {
            return Err(ERROR);
        }
        let [scope, enrollment, digest, signing, recipient] = fields else {
            return Err(ERROR);
        };
        let pins = &self.0.pins;
        if *scope != pins.scope
            || *enrollment != pins.binding.enrollment
            || *digest != pins.binding.digest
            || secp256k1::public_key(signing).ok() != Some(pending.trust.mac_signing)
            || hpke::public_key(recipient) != pending.trust.mac_recipient
        {
            return Err(ERROR);
        }
        Ok((Secret::from_bytes(*signing), Secret::from_bytes(*recipient)))
    }
}

pub(super) fn seal(
    pending: &Pending,
    backup: &Backup,
    binding: [u8; 32],
    vault: &[u8],
    keys: (&Secret<32>, &Secret<32>),
) -> Result<[u8; 32]> {
    let mut plain = ProtectedBytes(
        [pending.trust.id, pending.request, binding]
            .as_flattened()
            .to_vec(),
    );
    plain.0.extend_from_slice(keys.0.as_bytes());
    plain.0.extend_from_slice(keys.1.as_bytes());
    let directory = &pending.trust_directory;
    if let Some(record) = read(directory, IDENTITY, 512)? {
        let header = Header::parse(&record, pending.trust.profile, Kind::OwnerUpdateIdentity)
            .map_err(|_| ERROR)?;
        let previous = ProtectedBytes(
            Key::derive(vault, &header.salt)
                .and_then(|key| key.open(&header, &record))
                .map_err(|_| VAULT)?,
        );
        if header.plaintext_schema != 1
            || header.wallet_id != backup.reservation.ids[0]
            || header.recovery_generation != backup.reservation.ids[1]
            || previous.0 != plain.0
        {
            return Err(ERROR);
        }
        return Ok(sha256(&record));
    }
    let header = Header {
        profile: pending.trust.profile,
        wallet_id: backup.reservation.ids[0],
        recovery_generation: backup.reservation.ids[1],
        salt: nonce()?[..16].try_into().expect("fixed salt length"),
        nonce: nonce()?[..24].try_into().expect("fixed nonce length"),
        sequence: 1,
        kind: Kind::OwnerUpdateIdentity,
        plaintext_schema: 1,
    };
    let bytes = Key::derive(vault, &header.salt)
        .and_then(|key| key.seal(&header, &plain.0))
        .map_err(|_| VAULT)?;
    retain(directory, IDENTITY, &bytes)?;
    Ok(sha256(&bytes))
}
