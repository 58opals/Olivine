//! Sealed transport for the two fixed recovery code-check records.

use super::super::{Identity, Result, Unavailable, hpke, random, read_owner_selected};
use super::{CONFIRMATION_LEN, OFFER_LEN};
use crate::{
    chacha20poly1305,
    hash::Sha256,
    schnorr,
    wallet::Secret,
    wallet_disk::{publish_private_new, verify_private_published},
};
use std::{io, path::Path};

const MAGIC: &[u8; 8] = b"OLIVCSE1";
const ENCAPSULATION_END: usize = MAGIC.len() + 32;
const HEADER_LEN: usize = ENCAPSULATION_END + 24;
const SEALED_LEN: usize = OFFER_LEN + 16;
const SIGNED_LEN: usize = HEADER_LEN + SEALED_LEN;
const ENVELOPE_LEN: usize = SIGNED_LEN + 64;
const CACHE_LEN: usize = 32 + ENVELOPE_LEN;
const CONTEXT_DOMAIN: &[u8] = b"olivine/backup-handoff/code-check-envelope/context/v1\0";
const EXPORT_DOMAIN: &[u8] = b"olivine/backup-handoff/code-check-envelope/key/v1";
const SIGN_DOMAIN: &[u8] = b"olivine/backup-handoff/code-check-envelope/signature/v1\0";
const CACHE_DOMAIN: &[u8] = b"olivine/backup-handoff/code-check-envelope/cache/v1\0";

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

    fn cache_name(self) -> &'static str {
        match self {
            Self::Offer => "sealed-code-check-offer",
            Self::Confirmation(_) => "sealed-code-check-confirmation",
        }
    }

    fn context(self, sender: &[u8; 33], receiver: &[u8; 33], recipient: &[u8; 32]) -> [u8; 32] {
        let (direction, request) = match self {
            Self::Offer => (1, [0; 32]),
            Self::Confirmation(offer_hash) => (2, offer_hash),
        };
        digest(
            CONTEXT_DOMAIN,
            &[&[direction], sender, receiver, recipient, &request],
        )
    }
}

fn digest(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    for part in parts {
        hash.update(part);
    }
    hash.finalize()
}

fn authenticate(
    envelope: &[u8; ENVELOPE_LEN],
    sender: &[u8; 33],
    context: &[u8; 32],
) -> Result<()> {
    if &envelope[..MAGIC.len()] != MAGIC {
        return Err(Unavailable);
    }
    let (signed, signature) = envelope.split_at(SIGNED_LEN);
    let signature = signature.try_into().expect("fixed signature length");
    schnorr::verify(sender, &digest(SIGN_DOMAIN, &[context, signed]), signature)
        .map_err(|_| Unavailable)
}

fn seal(
    local: &Identity,
    recipient: &[u8; 32],
    context: &[u8; 32],
    record: &[u8],
) -> Result<[u8; ENVELOPE_LEN]> {
    let ephemeral = random()?;
    let nonce = random()?;
    let nonce: &[u8; 24] = nonce.as_bytes()[..24]
        .try_into()
        .expect("fixed nonce length");
    let (enc, key) =
        hpke::sender(ephemeral.as_bytes(), recipient, context, EXPORT_DOMAIN).ok_or(Unavailable)?;
    let mut envelope = [0; ENVELOPE_LEN];
    envelope[..MAGIC.len()].copy_from_slice(MAGIC);
    envelope[MAGIC.len()..ENCAPSULATION_END].copy_from_slice(&enc);
    envelope[ENCAPSULATION_END..HEADER_LEN].copy_from_slice(nonce);
    let mut padded = Secret::from_bytes([0; OFFER_LEN]);
    padded.as_mut_bytes()[..record.len()].copy_from_slice(record);
    let ciphertext = chacha20poly1305::seal(
        key.as_bytes(),
        nonce,
        &envelope[..HEADER_LEN],
        padded.as_bytes(),
    )
    .map_err(|_| Unavailable)?;
    envelope[HEADER_LEN..SIGNED_LEN].copy_from_slice(&ciphertext);
    let message = digest(SIGN_DOMAIN, &[context, &envelope[..SIGNED_LEN]]);
    let signature = schnorr::sign(local.secret.as_bytes(), &message).map_err(|_| Unavailable)?;
    envelope[SIGNED_LEN..].copy_from_slice(&signature);
    Ok(envelope)
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn cached_envelope(
    pairing: &Path,
    name: &str,
    binding: &[u8; 32],
    sender: &[u8; 33],
    context: &[u8; 32],
) -> Result<Option<[u8; ENVELOPE_LEN]>> {
    let mut envelope = None;
    verify_private_published(pairing, name, CACHE_LEN, |bytes| {
        let bytes: &[u8; CACHE_LEN] = bytes.try_into().map_err(|_| invalid())?;
        if &bytes[..32] != binding {
            return Err(invalid());
        }
        let sealed = bytes[32..]
            .try_into()
            .expect("fixed cached envelope length");
        authenticate(&sealed, sender, context).map_err(|_| invalid())?;
        envelope = Some(sealed);
        Ok(())
    })
    .map_err(|_| Unavailable)?;
    Ok(envelope)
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

/// Persist one immutable ciphertext before attempting any delivery.
pub(super) fn retain_ciphertext(
    kind: Kind,
    pairing: &Path,
    local: &Identity,
    peer: &[u8; 33],
    recipient: &[u8; 32],
    record: &[u8],
) -> Result<Sealed> {
    if record.len() != kind.record_len() || &local.public == peer {
        return Err(Unavailable);
    }
    let context = kind.context(&local.public, peer, recipient);
    let binding = digest(CACHE_DOMAIN, &[&context, record]);
    let cache_name = kind.cache_name();
    let existing = || cached_envelope(pairing, cache_name, &binding, &local.public, &context);
    match existing()? {
        Some(existing) => Ok(existing),
        None => {
            let candidate = seal(local, recipient, &context, record)?;
            let mut cached = [0; CACHE_LEN];
            cached[..32].copy_from_slice(&binding);
            cached[32..].copy_from_slice(&candidate);
            match publish_private_new(pairing, cache_name, &cached) {
                Ok(()) => Ok(candidate),
                // A concurrent publisher or an interrupted directory sync can
                // leave a complete file. Validate and sync it before delivery.
                Err(_) => existing()?.ok_or(Unavailable),
            }
        }
    }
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
    if &local.public == peer {
        return Err(Unavailable);
    }
    let recipient = hpke::public_key(recipient_secret.as_bytes());
    let context = kind.context(peer, &local.public, &recipient);
    authenticate(envelope, peer, &context)?;
    let enc = envelope[MAGIC.len()..ENCAPSULATION_END]
        .try_into()
        .expect("fixed encapsulation length");
    let nonce = envelope[ENCAPSULATION_END..HEADER_LEN]
        .try_into()
        .expect("fixed nonce length");
    let key = hpke::recipient(recipient_secret.as_bytes(), enc, &context, EXPORT_DOMAIN)
        .ok_or(Unavailable)?;
    let mut plain = chacha20poly1305::open(
        key.as_bytes(),
        nonce,
        &envelope[..HEADER_LEN],
        &envelope[HEADER_LEN..SIGNED_LEN],
    )
    .map_err(|_| Unavailable)?;
    let result =
        if plain.len() == OFFER_LEN && plain[kind.record_len()..].iter().all(|&byte| byte == 0) {
            let mut record = Secret::from_bytes([0; OFFER_LEN]);
            record.as_mut_bytes().copy_from_slice(&plain);
            Ok(record)
        } else {
            Err(Unavailable)
        };
    plain.fill(0);
    result
}
