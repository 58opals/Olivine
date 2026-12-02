//! Fixed, authenticated envelopes addressed to independently paired devices.

use super::super::{
    Identity, Result, Unavailable, WORDS_PROOF_LEN, hpke, random, read_owner_selected,
};
use super::{CONFIRMATION_LEN, OFFER_LEN};
use crate::{
    chacha20poly1305,
    hash::Sha256,
    schnorr,
    wallet::Secret,
    wallet_disk::{publish_private_new, verify_private_published},
};
use std::{io, path::Path};

const MAGIC_LEN: usize = 8;
const ENCAPSULATION_END: usize = MAGIC_LEN + 32;
const HEADER_LEN: usize = ENCAPSULATION_END + 24;
const OVERHEAD: usize = HEADER_LEN + 16 + 64;
const ENVELOPE_LEN: usize = OFFER_LEN + OVERHEAD;
pub(super) const MONITOR_LEN: usize = 4096;
pub(super) const MONITOR_BUNDLE_LEN: usize = MONITOR_LEN - OVERHEAD;
pub(super) const PROOF_LEN: usize = WORDS_PROOF_LEN + OVERHEAD;
const RECOVERY_BACKUP_LEN: usize = 8192;
pub(super) const RECOVERY_BACKUP_BUNDLE_LEN: usize = RECOVERY_BACKUP_LEN - OVERHEAD;

pub(super) type Sealed = [u8; ENVELOPE_LEN];
pub(super) const OFFER_OUTBOX: &str = "code-check-offer.oliv";
pub(super) const CONFIRMATION_OUTBOX: &str = "code-check-confirmation.oliv";

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Offer,
    Confirmation([u8; 32]),
}

impl Kind {
    fn record_len(self) -> usize {
        match self {
            Self::Offer => OFFER_LEN,
            Self::Confirmation(_) => CONFIRMATION_LEN,
        }
    }

    fn packet(self) -> Packet<'static, ENVELOPE_LEN, OFFER_LEN> {
        let (direction, binding, cache_name) = match self {
            Self::Offer => (1, [0; 32], "sealed-code-check-offer"),
            Self::Confirmation(hash) => (2, hash, "sealed-code-check-confirmation"),
        };
        Packet {
            magic: b"OLIVCSE1",
            domains: &Domains {
                context: b"olivine/backup-handoff/code-check-envelope/context/v1\0",
                key: b"olivine/backup-handoff/code-check-envelope/key/v1",
                signature: b"olivine/backup-handoff/code-check-envelope/signature/v1\0",
                cache: b"olivine/backup-handoff/code-check-envelope/cache/v1\0",
            },
            direction,
            binding,
            cache_name,
        }
    }
}

struct Domains {
    context: &'static [u8],
    key: &'static [u8],
    signature: &'static [u8],
    cache: &'static [u8],
}

const MONITOR_DOMAINS: Domains = Domains {
    context: b"olivine/backup-handoff/monitor-envelope/context/v1\0",
    key: b"olivine/backup-handoff/monitor-envelope/key/v1",
    signature: b"olivine/backup-handoff/monitor-envelope/signature/v1\0",
    cache: b"olivine/backup-handoff/monitor-envelope/cache/v1\0",
};

pub(super) const MONITOR: Packet<'static, MONITOR_LEN, MONITOR_BUNDLE_LEN> = Packet {
    magic: b"OLIVMSE1",
    domains: &MONITOR_DOMAINS,
    direction: 1,
    binding: [0; 32],
    cache_name: "sealed-monitor-enrollment",
};

pub(super) fn words_proof(request_hash: [u8; 32]) -> Packet<'static, PROOF_LEN, WORDS_PROOF_LEN> {
    Packet {
        magic: b"OLIVMSE1",
        domains: &MONITOR_DOMAINS,
        direction: 2,
        binding: request_hash,
        cache_name: "sealed-monitor-words-proof",
    }
}

pub(super) fn recovery_backup(
    request_hash: [u8; 32],
) -> Packet<'static, RECOVERY_BACKUP_LEN, RECOVERY_BACKUP_BUNDLE_LEN> {
    Packet {
        magic: b"OLIVMSE1",
        domains: &MONITOR_DOMAINS,
        direction: 3,
        binding: request_hash,
        cache_name: "sealed-monitor-recovery-backup",
    }
}

pub(super) fn monitor_update(
    binding: [u8; 32],
    cache_name: &str,
) -> Packet<'_, MONITOR_LEN, MONITOR_BUNDLE_LEN> {
    Packet {
        magic: b"OLIVMSE1",
        domains: &MONITOR_DOMAINS,
        direction: 4,
        binding,
        cache_name,
    }
}

pub(super) struct Packet<'a, const WIRE: usize, const PLAIN: usize> {
    magic: &'static [u8; MAGIC_LEN],
    domains: &'static Domains,
    direction: u8,
    binding: [u8; 32],
    cache_name: &'a str,
}

fn digest(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    for part in parts {
        hash.update(part);
    }
    hash.finalize()
}

impl<const WIRE: usize, const PLAIN: usize> Packet<'_, WIRE, PLAIN> {
    const SIGNED_LEN: usize = WIRE - 64;

    fn context(&self, sender: &[u8; 33], receiver: &[u8; 33], recipient: &[u8; 32]) -> [u8; 32] {
        digest(
            self.domains.context,
            &[
                &[self.direction],
                sender,
                receiver,
                recipient,
                &self.binding,
            ],
        )
    }

    fn authenticate(
        &self,
        envelope: &[u8; WIRE],
        sender: &[u8; 33],
        context: &[u8; 32],
    ) -> Result<()> {
        if &envelope[..MAGIC_LEN] != self.magic {
            return Err(Unavailable);
        }
        let (signed, signature) = envelope.split_at(Self::SIGNED_LEN);
        let signature = signature.try_into().expect("fixed signature length");
        let message = digest(self.domains.signature, &[context, signed]);
        schnorr::verify(sender, &message, signature).map_err(|_| Unavailable)
    }

    fn seal(
        &self,
        local: &Identity,
        recipient: &[u8; 32],
        context: &[u8; 32],
        record: &[u8],
    ) -> Result<[u8; WIRE]> {
        const { assert!(WIRE == PLAIN + OVERHEAD) };
        let ephemeral = random()?;
        let nonce = random()?;
        let nonce: &[u8; 24] = nonce.as_bytes()[..24]
            .try_into()
            .expect("fixed nonce length");
        let (enc, key) = hpke::sender(ephemeral.as_bytes(), recipient, context, self.domains.key)
            .ok_or(Unavailable)?;
        let mut envelope = [0; WIRE];
        envelope[..MAGIC_LEN].copy_from_slice(self.magic);
        envelope[MAGIC_LEN..ENCAPSULATION_END].copy_from_slice(&enc);
        envelope[ENCAPSULATION_END..HEADER_LEN].copy_from_slice(nonce);
        let mut padded = Secret::from_bytes([0; PLAIN]);
        padded.as_mut_bytes()[..record.len()].copy_from_slice(record);
        let ciphertext = chacha20poly1305::seal(
            key.as_bytes(),
            nonce,
            &envelope[..HEADER_LEN],
            padded.as_bytes(),
        )
        .map_err(|_| Unavailable)?;
        envelope[HEADER_LEN..Self::SIGNED_LEN].copy_from_slice(&ciphertext);
        let message = digest(
            self.domains.signature,
            &[context, &envelope[..Self::SIGNED_LEN]],
        );
        let signature =
            schnorr::sign(local.secret.as_bytes(), &message).map_err(|_| Unavailable)?;
        envelope[Self::SIGNED_LEN..].copy_from_slice(&signature);
        Ok(envelope)
    }

    fn cached(
        &self,
        pairing: &Path,
        binding: &[u8; 32],
        sender: &[u8; 33],
        context: &[u8; 32],
    ) -> Result<Option<[u8; WIRE]>> {
        let mut envelope = None;
        verify_private_published(pairing, self.cache_name, 32 + WIRE, |bytes| {
            if bytes.len() != 32 + WIRE || &bytes[..32] != binding {
                return Err(invalid());
            }
            let sealed = bytes[32..]
                .try_into()
                .expect("fixed cached envelope length");
            self.authenticate(&sealed, sender, context)
                .map_err(|_| invalid())?;
            envelope = Some(sealed);
            Ok(())
        })
        .map_err(|_| Unavailable)?;
        Ok(envelope)
    }

    /// Authenticate the exact prepared enrollment without creating a new one.
    pub(super) fn require_retained(
        &self,
        pairing: &Path,
        sender: &[u8; 33],
        peer: &[u8; 33],
        recipient: &[u8; 32],
        record: &[u8],
    ) -> Result<()> {
        let context = self.context(sender, peer, recipient);
        let binding = digest(self.domains.cache, &[&context, record]);
        self.cached(pairing, &binding, sender, &context)?
            .map(|_| ())
            .ok_or(Unavailable)
    }

    /// Persist one immutable ciphertext before attempting any delivery.
    pub(super) fn retain(
        &self,
        pairing: &Path,
        local: &Identity,
        peer: &[u8; 33],
        recipient: &[u8; 32],
        record: &[u8],
    ) -> Result<[u8; WIRE]> {
        if record.len() > PLAIN || &local.public == peer {
            return Err(Unavailable);
        }
        let context = self.context(&local.public, peer, recipient);
        let binding = digest(self.domains.cache, &[&context, record]);
        let existing = || self.cached(pairing, &binding, &local.public, &context);
        match existing()? {
            Some(existing) => Ok(existing),
            None => {
                let candidate = self.seal(local, recipient, &context, record)?;
                let mut cached = Vec::with_capacity(32 + WIRE);
                cached.extend_from_slice(&binding);
                cached.extend_from_slice(&candidate);
                match publish_private_new(pairing, self.cache_name, &cached) {
                    Ok(()) => Ok(candidate),
                    // A concurrent publisher or an interrupted directory sync can
                    // leave a complete file. Validate and sync it before delivery.
                    Err(_) => existing()?.ok_or(Unavailable),
                }
            }
        }
    }

    pub(super) fn open(
        &self,
        envelope: &[u8; WIRE],
        local: &Identity,
        peer: &[u8; 33],
        recipient_secret: &Secret<32>,
    ) -> Result<Secret<PLAIN>> {
        const { assert!(WIRE == PLAIN + OVERHEAD) };
        if &local.public == peer {
            return Err(Unavailable);
        }
        let recipient = hpke::public_key(recipient_secret.as_bytes());
        let context = self.context(peer, &local.public, &recipient);
        self.authenticate(envelope, peer, &context)?;
        let enc = envelope[MAGIC_LEN..ENCAPSULATION_END]
            .try_into()
            .expect("fixed encapsulation length");
        let nonce = envelope[ENCAPSULATION_END..HEADER_LEN]
            .try_into()
            .expect("fixed nonce length");
        let key = hpke::recipient(recipient_secret.as_bytes(), enc, &context, self.domains.key)
            .ok_or(Unavailable)?;
        let mut plain = chacha20poly1305::open(
            key.as_bytes(),
            nonce,
            &envelope[..HEADER_LEN],
            &envelope[HEADER_LEN..Self::SIGNED_LEN],
        )
        .map_err(|_| Unavailable)?;
        let result = if plain.len() == PLAIN {
            let mut record = Secret::from_bytes([0; PLAIN]);
            record.as_mut_bytes().copy_from_slice(&plain);
            Ok(record)
        } else {
            Err(Unavailable)
        };
        plain.fill(0);
        result
    }
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub(super) fn publish_outbox(output: &Path, name: &str, envelope: &Sealed) -> Result<()> {
    let complete_existing = || {
        verify_private_published(output, name, ENVELOPE_LEN, |bytes| {
            if bytes == envelope {
                Ok(())
            } else {
                Err(invalid())
            }
        })
        .map_err(|_| Unavailable)
    };
    if !complete_existing()?
        && publish_private_new(output, name, envelope).is_err()
        && !complete_existing()?
    {
        return Err(Unavailable);
    }
    Ok(())
}

pub(super) fn retain_ciphertext(
    kind: Kind,
    pairing: &Path,
    local: &Identity,
    peer: &[u8; 33],
    recipient: &[u8; 32],
    record: &[u8],
) -> Result<Sealed> {
    if record.len() != kind.record_len() {
        return Err(Unavailable);
    }
    kind.packet()
        .retain(pairing, local, peer, recipient, record)
}

pub(super) fn read(input: &Path) -> Result<Sealed> {
    read_owner_selected(input, ENVELOPE_LEN)?
        .try_into()
        .map_err(|_| Unavailable)
}

pub(super) fn open(
    kind: Kind,
    envelope: &Sealed,
    local: &Identity,
    peer: &[u8; 33],
    recipient_secret: &Secret<32>,
) -> Result<Secret<OFFER_LEN>> {
    let record = kind
        .packet()
        .open(envelope, local, peer, recipient_secret)?;
    if record.as_bytes()[kind.record_len()..]
        .iter()
        .any(|&byte| byte != 0)
    {
        return Err(Unavailable);
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_monitor_proof_requires_exact_request_and_both_paired_devices() {
        let source = Identity::from_secret(Secret::from_bytes([1; 32])).unwrap();
        let owner = Identity::from_secret(Secret::from_bytes([2; 32])).unwrap();
        let third_party = Identity::from_secret(Secret::from_bytes([3; 32])).unwrap();
        let source_secret = Secret::from_bytes([4; 32]);
        let recipient = hpke::public_key(source_secret.as_bytes());
        let packet = words_proof([5; 32]);
        let raw_proof = [6; WORDS_PROOF_LEN];
        let seal_for = |sender: &Identity| {
            let context = packet.context(&sender.public, &source.public, &recipient);
            packet
                .seal(sender, &recipient, &context, &raw_proof)
                .unwrap()
        };
        let mut sealed = seal_for(&owner);
        assert_eq!(sealed.len(), 241);
        assert_eq!(
            packet
                .open(&sealed, &source, &owner.public, &source_secret)
                .unwrap()
                .as_bytes(),
            &raw_proof
        );
        assert!(
            words_proof([7; 32])
                .open(&sealed, &source, &owner.public, &source_secret)
                .is_err()
        );
        assert!(
            packet
                .open(
                    &sealed,
                    &source,
                    &owner.public,
                    &Secret::from_bytes([8; 32])
                )
                .is_err()
        );
        assert!(
            packet
                .open(&sealed, &third_party, &owner.public, &source_secret)
                .is_err()
        );
        let substituted = seal_for(&third_party);
        assert!(
            packet
                .open(&substituted, &source, &third_party.public, &source_secret)
                .is_ok()
        );
        assert!(
            packet
                .open(&substituted, &source, &owner.public, &source_secret)
                .is_err()
        );
        sealed[HEADER_LEN] ^= 1;
        assert!(
            packet
                .open(&sealed, &source, &owner.public, &source_secret)
                .is_err()
        );
    }
}
