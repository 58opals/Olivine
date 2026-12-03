//! A signed proof that both paired devices derive the same HPKE secret.
//! This exchange neither opens a wallet nor carries recovery material.

mod delivery;
mod envelope;
mod provision;
mod updates;

use super::{Identity, Result, Unavailable, disjoint, hpke, pairing_keys, random, retain, shared};
use crate::{
    hash::{Sha256, sha256},
    hmac::HmacSha256,
    local_client::read_regular_bounded,
    schnorr, secp256k1,
    wallet::Secret,
    wallet_disk::{
        open_private_root, publish_private_new, read_private_fixed, verify_private_published,
    },
    wallet_state::{hex, unhex},
};
pub(crate) use delivery::RecoveryDelivery;
#[cfg(target_os = "macos")]
pub(crate) use delivery::{
    RECOVERY_BACKUP_BUNDLE_LEN, authenticate_recovery_backup, parse_monitor_delivery,
    receive_monitor_https, receive_recovery_backup_https, submit_monitor_proof_https,
    validate_monitor_delivery,
};
pub use delivery::{
    accept_https_recovery_code_check, confirm_https_recovery_code_check,
    offer_https_recovery_code_check, publish_monitor_https, publish_recovery_backup_https,
    receive_words_proof_https,
};
use envelope::{Kind, Sealed};
pub use provision::configure_pairing_https_stdin;
#[cfg(target_os = "macos")]
pub use provision::configure_saved_pairing_https_stdin;
use std::{
    io::{self, ErrorKind},
    path::Path,
};
pub(super) use updates::{MonitorStage, MonitorUpdateSender};
#[cfg(target_os = "macos")]
pub(crate) use updates::{MonitorUpdate, receive_monitor_update_https};
pub use updates::{MonitorUpdateKind, publish_monitor_update_https};

const VERSION: u8 = 1;
const NONCE_END: usize = 33;
const ENCAPSULATION_END: usize = NONCE_END + 32;
const OFFER_BODY_LEN: usize = ENCAPSULATION_END + 32;
const OFFER_LEN: usize = OFFER_BODY_LEN + 64;
const CONFIRMATION_BODY_LEN: usize = NONCE_END + 32;
const CONFIRMATION_LEN: usize = CONFIRMATION_BODY_LEN + 64;
const INTENT_LEN: usize = OFFER_LEN + 32;
const OFFER_FILE: &str = "code-check-offer.txt";
const CONFIRMATION_FILE: &str = "code-check-confirmation.txt";
const INTENT: &str = "code-check-intent";
const ACCEPTED: &str = "code-check-accepted";
const CONTEXT_DOMAIN: &[u8] = b"olivine/backup-handoff/code-check-context/v1\0";
const EXPORTER_CONTEXT: &[u8] = b"olivine/backup-handoff/code-check-key/v1";
const OFFER_DOMAIN: &[u8] = b"olivine/backup-handoff/code-check-offer/v1\0";
const PROOF_DOMAIN: &[u8] = b"olivine/backup-handoff/code-check-proof/v1\0";
const CONFIRMATION_DOMAIN: &[u8] = b"olivine/backup-handoff/code-check-confirmation/v1\0";

fn paired_identities(pairing: &Path) -> Result<(Identity, [u8; 33])> {
    let (local, peer) = pairing_keys(pairing)?;
    if local.public == peer {
        return Err(Unavailable);
    }
    secp256k1::validate_public_key(&peer).map_err(|_| Unavailable)?;
    Ok((local, peer))
}

fn digest(domain: &[u8], source: &[u8; 33], owner: &[u8; 33], parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(source);
    hash.update(owner);
    for part in parts {
        hash.update(part);
    }
    hash.finalize()
}

fn offer_context(offer: &[u8; OFFER_LEN], source: &[u8; 33], owner: &[u8; 33]) -> [u8; 32] {
    // DHKEM already includes the encapsulation. Both signatures and the
    // confirmation MAC separately authenticate the complete signed offer.
    digest(
        CONTEXT_DOMAIN,
        source,
        owner,
        &[
            &offer[..NONCE_END],
            &offer[ENCAPSULATION_END..OFFER_BODY_LEN],
        ],
    )
}

fn proof(key: &Secret<32>, offer: &[u8; OFFER_LEN]) -> [u8; 32] {
    let mut mac = HmacSha256::new(key.as_bytes());
    mac.update(PROOF_DOMAIN);
    mac.update(offer);
    mac.finalize()
}

fn offer_recipient(offer: &[u8; OFFER_LEN]) -> &[u8; 32] {
    offer[ENCAPSULATION_END..OFFER_BODY_LEN]
        .try_into()
        .expect("fixed recipient layout")
}

fn verify_offer(offer: &[u8; OFFER_LEN], source: &[u8; 33], owner: &[u8; 33]) -> Result<()> {
    if offer[0] != VERSION || offer[1..NONCE_END] == [0; 32] {
        return Err(Unavailable);
    }
    let signed = digest(OFFER_DOMAIN, source, owner, &[&offer[..OFFER_BODY_LEN]]);
    let signature = offer[OFFER_BODY_LEN..]
        .try_into()
        .expect("fixed source signature");
    schnorr::verify(source, &signed, signature).map_err(|_| Unavailable)
}

fn make_intent(
    source: &Identity,
    owner: &[u8; 33],
    recipient: &[u8; 32],
) -> Result<Secret<INTENT_LEN>> {
    let nonce = random()?;
    if *nonce.as_bytes() == [0; 32] {
        return Err(Unavailable);
    }
    let mut offer = [0; OFFER_LEN];
    offer[0] = VERSION;
    offer[1..NONCE_END].copy_from_slice(nonce.as_bytes());
    offer[ENCAPSULATION_END..OFFER_BODY_LEN].copy_from_slice(recipient);
    let info = offer_context(&offer, &source.public, owner);
    let ephemeral = random()?;
    let (encapsulation, key) =
        hpke::sender(ephemeral.as_bytes(), recipient, &info, EXPORTER_CONTEXT)
            .ok_or(Unavailable)?;
    offer[NONCE_END..ENCAPSULATION_END].copy_from_slice(&encapsulation);
    let signed = digest(
        OFFER_DOMAIN,
        &source.public,
        owner,
        &[&offer[..OFFER_BODY_LEN]],
    );
    let signature = schnorr::sign(source.secret.as_bytes(), &signed).map_err(|_| Unavailable)?;
    offer[OFFER_BODY_LEN..].copy_from_slice(&signature);
    let mut intent = Secret::from_bytes([0; INTENT_LEN]);
    intent.as_mut_bytes()[..OFFER_LEN].copy_from_slice(&offer);
    intent.as_mut_bytes()[OFFER_LEN..].copy_from_slice(&proof(&key, &offer));
    Ok(intent)
}

fn retained_offer(intent: &Secret<INTENT_LEN>) -> &[u8; OFFER_LEN] {
    (&intent.as_bytes()[..OFFER_LEN])
        .try_into()
        .expect("fixed intent offer layout")
}

fn load_intent(pairing: &Path) -> Result<Option<Secret<INTENT_LEN>>> {
    let mut intent = None;
    verify_private_published(pairing, INTENT, INTENT_LEN, |bytes| {
        let bytes = bytes
            .try_into()
            .map_err(|_| io::Error::from(ErrorKind::InvalidData))?;
        intent = Some(Secret::from_bytes(bytes));
        Ok(())
    })
    .map_err(|_| Unavailable)?;
    if intent.is_none()
        && !matches!(
            read_private_fixed::<CONFIRMATION_LEN>(pairing, ACCEPTED),
            Err(error) if error.kind() == ErrorKind::NotFound
        )
    {
        return Err(Unavailable);
    }
    Ok(intent)
}

fn offer_intent(
    pairing: &Path,
    source: &Identity,
    owner: &[u8; 33],
    recipient: &[u8; 32],
) -> Result<Secret<INTENT_LEN>> {
    let intent = if let Some(intent) = load_intent(pairing)? {
        intent
    } else {
        let candidate = make_intent(source, owner, recipient)?;
        match publish_private_new(pairing, INTENT, candidate.as_bytes()) {
            Ok(()) => candidate,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                load_intent(pairing)?.ok_or(Unavailable)?
            }
            Err(_) => return Err(Unavailable),
        }
    };
    let offer = retained_offer(&intent);
    verify_offer(offer, &source.public, owner)?;
    if offer_recipient(offer) != recipient {
        return Err(Unavailable);
    }
    Ok(intent)
}

fn read_public<const N: usize>(path: &Path) -> Result<[u8; N]> {
    let document = read_regular_bounded(path, N * 2 + 1).map_err(|_| Unavailable)?;
    let contents = document.strip_suffix(b"\n").unwrap_or(&document);
    unhex(std::str::from_utf8(contents).map_err(|_| Unavailable)?).map_err(|_| Unavailable)
}

fn write_public<const DOCUMENT_LEN: usize>(output: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let document = format!("{}\n", hex(bytes));
    let text: &[u8; DOCUMENT_LEN] = document.as_bytes().try_into().map_err(|_| Unavailable)?;
    retain(output, name, text)
}

/// Retain one challenge for the independently authenticated pair and write
/// its signed public offer to a separate owner-private output directory.
pub fn offer_recovery_code_check(
    pairing: &Path,
    owner_code_card: &Path,
    output: &Path,
) -> Result<()> {
    disjoint(pairing, output)?;
    open_private_root(output).map_err(|_| Unavailable)?;
    let (source, owner) = paired_identities(pairing)?;
    let recipient = shared::card_recipient(owner_code_card, &source.public, &owner)?;
    let intent = offer_intent(pairing, &source, &owner, &recipient)?;
    let offer = retained_offer(&intent);
    write_public::<{ 2 * OFFER_LEN + 1 }>(output, OFFER_FILE, offer)
}

fn recipient_secret(pairing: &Path) -> Result<Secret<32>> {
    Ok(Secret::from_bytes(
        read_private_fixed(pairing, shared::OWNER_SECRET).map_err(|_| Unavailable)?,
    ))
}

fn signed_confirmation(
    offer: &[u8; OFFER_LEN],
    owner: &Identity,
    source: &[u8; 33],
    secret: &Secret<32>,
) -> Result<[u8; CONFIRMATION_LEN]> {
    verify_offer(offer, source, &owner.public)?;
    if hpke::public_key(secret.as_bytes()) != *offer_recipient(offer) {
        return Err(Unavailable);
    }
    let enc = offer[NONCE_END..ENCAPSULATION_END]
        .try_into()
        .expect("fixed encapsulation");
    let info = offer_context(offer, source, &owner.public);
    let key =
        hpke::recipient(secret.as_bytes(), enc, &info, EXPORTER_CONTEXT).ok_or(Unavailable)?;
    let mut confirmation = [0; CONFIRMATION_LEN];
    confirmation[..NONCE_END].copy_from_slice(&offer[..NONCE_END]);
    confirmation[NONCE_END..CONFIRMATION_BODY_LEN].copy_from_slice(&proof(&key, offer));
    let signed = digest(
        CONFIRMATION_DOMAIN,
        source,
        &owner.public,
        &[offer, &confirmation[..CONFIRMATION_BODY_LEN]],
    );
    let signature = schnorr::sign(owner.secret.as_bytes(), &signed).map_err(|_| Unavailable)?;
    confirmation[CONFIRMATION_BODY_LEN..].copy_from_slice(&signature);
    Ok(confirmation)
}

/// Verify an imported offer and return proof from the paired owner device.
pub fn confirm_recovery_code_check(pairing: &Path, offer: &Path, output: &Path) -> Result<()> {
    disjoint(pairing, output)?;
    let (owner, source) = paired_identities(pairing)?;
    let offer = read_public(offer)?;
    let confirmation = signed_confirmation(&offer, &owner, &source, &recipient_secret(pairing)?)?;
    write_public::<{ 2 * CONFIRMATION_LEN + 1 }>(output, CONFIRMATION_FILE, &confirmation)
}

fn verify_confirmation(
    intent: &Secret<INTENT_LEN>,
    confirmation: &[u8; CONFIRMATION_LEN],
    source: &[u8; 33],
    owner: &[u8; 33],
) -> Result<()> {
    let offer = retained_offer(intent);
    verify_offer(offer, source, owner)?;
    if confirmation[..NONCE_END] != offer[..NONCE_END] {
        return Err(Unavailable);
    }
    let signed = digest(
        CONFIRMATION_DOMAIN,
        source,
        owner,
        &[offer, &confirmation[..CONFIRMATION_BODY_LEN]],
    );
    let signature = confirmation[CONFIRMATION_BODY_LEN..]
        .try_into()
        .expect("fixed owner signature");
    schnorr::verify(owner, &signed, signature).map_err(|_| Unavailable)?;
    // Use the same full-width XOR comparison as the owner authentication path.
    let difference = intent.as_bytes()[OFFER_LEN..]
        .iter()
        .zip(&confirmation[NONCE_END..CONFIRMATION_BODY_LEN])
        .fold(0u8, |difference, (a, b)| difference | (a ^ b));
    if difference != 0 {
        return Err(Unavailable);
    }
    Ok(())
}

/// Verify and durably retain the matching owner's confirmation, idempotently.
pub fn accept_recovery_code_check(pairing: &Path, confirmation: &Path) -> Result<()> {
    let (source, owner) = paired_identities(pairing)?;
    let intent = Secret::from_bytes(read_private_fixed(pairing, INTENT).map_err(|_| Unavailable)?);
    let confirmation = read_public(confirmation)?;
    verify_confirmation(&intent, &confirmation, &source.public, &owner)?;
    retain(pairing, ACCEPTED, &confirmation)
}

/// Publish the paired installation's encrypted code-check offer.
pub fn offer_sealed_recovery_code_check(
    pairing: &Path,
    owner_code_card: &Path,
    output: &Path,
) -> Result<()> {
    disjoint(pairing, output)?;
    open_private_root(output).map_err(|_| Unavailable)?;
    let offer = sealed_offer(pairing, owner_code_card)?;
    envelope::publish_outbox(output, envelope::OFFER_OUTBOX, &offer)
}

fn sealed_offer(pairing: &Path, owner_code_card: &Path) -> Result<Sealed> {
    let (source, owner) = paired_identities(pairing)?;
    let recipient = shared::card_recipient(owner_code_card, &source.public, &owner)?;
    let intent = offer_intent(pairing, &source, &owner, &recipient)?;
    envelope::retain_ciphertext(
        Kind::Offer,
        pairing,
        &source,
        &owner,
        &recipient,
        retained_offer(&intent),
    )
}

/// Verify an encrypted offer and publish the encrypted reply to that installation.
pub fn confirm_sealed_recovery_code_check(
    pairing: &Path,
    runner_code_card: &Path,
    offer: &Path,
    output: &Path,
) -> Result<()> {
    disjoint(pairing, output)?;
    open_private_root(output).map_err(|_| Unavailable)?;
    let confirmation = sealed_confirmation(pairing, runner_code_card, &envelope::read(offer)?)?;
    envelope::publish_outbox(output, envelope::CONFIRMATION_OUTBOX, &confirmation)
}

fn sealed_confirmation(pairing: &Path, runner_code_card: &Path, offer: &Sealed) -> Result<Sealed> {
    let (owner, source) = paired_identities(pairing)?;
    let secret = recipient_secret(pairing)?;
    let recipient = shared::card_recipient(runner_code_card, &owner.public, &source)?;
    let offer = envelope::open(Kind::Offer, offer, &owner, &source, &secret)?;
    let confirmation = signed_confirmation(offer.as_bytes(), &owner, &source, &secret)?;
    envelope::retain_ciphertext(
        Kind::Confirmation(sha256(offer.as_bytes())),
        pairing,
        &owner,
        &source,
        &recipient,
        &confirmation,
    )
}

/// Verify and retain the encrypted reply for the original signed offer.
pub fn accept_sealed_recovery_code_check(pairing: &Path, confirmation: &Path) -> Result<()> {
    accept_sealed_confirmation(pairing, &envelope::read(confirmation)?)
}

fn accept_sealed_confirmation(pairing: &Path, confirmation: &Sealed) -> Result<()> {
    let (source, owner) = paired_identities(pairing)?;
    let intent = load_intent(pairing)?.ok_or(Unavailable)?;
    let kind = Kind::Confirmation(sha256(retained_offer(&intent)));
    let opened = envelope::open(
        kind,
        confirmation,
        &source,
        &owner,
        &recipient_secret(pairing)?,
    )?;
    let confirmation = opened.as_bytes()[..CONFIRMATION_LEN]
        .try_into()
        .expect("fixed confirmation layout");
    verify_confirmation(&intent, confirmation, &source.public, &owner)?;
    match publish_private_new(pairing, ACCEPTED, confirmation) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let verified =
                verify_private_published(pairing, ACCEPTED, CONFIRMATION_LEN, |retained| {
                    if retained != confirmation {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    Ok(())
                })
                .map_err(|_| Unavailable)?;
            verified.then_some(()).ok_or(Unavailable)
        }
        Err(_) => Err(Unavailable),
    }
}

pub(super) fn check_confirmed_recipient(pairing: &Path, recipient: &[u8; 32]) -> Result<()> {
    let Some(intent) = load_intent(pairing)? else {
        return Ok(());
    };
    if offer_recipient(retained_offer(&intent)) != recipient {
        return Err(Unavailable);
    }
    let (source, owner) = paired_identities(pairing)?;
    let confirmation = read_private_fixed(pairing, ACCEPTED).map_err(|_| Unavailable)?;
    verify_confirmation(&intent, &confirmation, &source.public, &owner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::PathBuf,
    };

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "olivine-code-check-{}",
                hex(random().unwrap().as_bytes())
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        fn directory(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn code_check_requires_the_paired_owner_signature_and_keeps_one_durable_offer() {
        let scratch = Scratch::new();
        let source = scratch.directory("source");
        let owner = scratch.directory("owner");
        let other = scratch.directory("other");
        let outbox = scratch.directory("outbox");
        let returned = scratch.directory("returned");
        let source_key = super::super::create_identity(&source).unwrap();
        let owner_key = super::super::create_identity(&owner).unwrap();
        super::super::pin_peer(&source, owner_key).unwrap();
        super::super::pin_peer(&owner, source_key).unwrap();
        super::super::create_identity(&other).unwrap();
        super::super::pin_peer(&other, source_key).unwrap();
        shared::prepare_recipient(&owner, &source_key).unwrap();
        shared::prepare_recipient(&other, &source_key).unwrap();
        let card = owner.join("owner-code-key.txt");
        let recipient = shared::card_recipient(&card, &source_key, &owner_key).unwrap();
        assert!(check_confirmed_recipient(&source, &recipient).is_ok());

        offer_recovery_code_check(&source, &card, &outbox).unwrap();
        let offer = outbox.join(OFFER_FILE);
        let original = fs::read(&offer).unwrap();
        assert_eq!(original.len(), OFFER_LEN * 2 + 1);
        offer_recovery_code_check(&source, &card, &outbox).unwrap();
        assert_eq!(fs::read(&offer).unwrap(), original);
        assert!(check_confirmed_recipient(&source, &recipient).is_err());
        assert!(
            offer_recovery_code_check(&source, &other.join("owner-code-key.txt"), &outbox).is_err()
        );

        let download = scratch.0.join("downloaded-offer.txt");
        fs::write(&download, &original).unwrap();
        fs::set_permissions(&download, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(confirm_recovery_code_check(&other, &download, &returned).is_err());
        let mut malformed = original.clone();
        malformed.push(b'x');
        let invalid = scratch.0.join("invalid-offer.txt");
        fs::write(&invalid, malformed).unwrap();
        assert!(confirm_recovery_code_check(&owner, &invalid, &returned).is_err());
        assert!(!returned.join(CONFIRMATION_FILE).exists());

        confirm_recovery_code_check(&owner, &download, &returned).unwrap();
        let response = returned.join(CONFIRMATION_FILE);
        let confirmation = fs::read(&response).unwrap();
        assert_eq!(confirmation.len(), CONFIRMATION_LEN * 2 + 1);
        confirm_recovery_code_check(&owner, &download, &returned).unwrap();
        assert_eq!(fs::read(&response).unwrap(), confirmation);

        let intent = Secret::from_bytes(read_private_fixed(&source, INTENT).unwrap());
        let mut forged = read_public::<CONFIRMATION_LEN>(&response).unwrap();
        forged[CONFIRMATION_BODY_LEN..].fill(0);
        let forgery = scratch.0.join("unproven-confirmation.txt");
        fs::write(&forgery, hex(&forged)).unwrap();
        assert!(accept_recovery_code_check(&source, &forgery).is_err());
        assert!(check_confirmed_recipient(&source, &recipient).is_err());

        let mut altered = read_public::<CONFIRMATION_LEN>(&response).unwrap();
        altered[NONCE_END] ^= 1;
        let offer = retained_offer(&intent);
        let owner = Identity::load(&owner).unwrap();
        let signed = digest(
            CONFIRMATION_DOMAIN,
            &source_key,
            &owner_key,
            &[offer, &altered[..CONFIRMATION_BODY_LEN]],
        );
        altered[CONFIRMATION_BODY_LEN..]
            .copy_from_slice(&schnorr::sign(owner.secret.as_bytes(), &signed).unwrap());
        fs::write(&forgery, hex(&altered)).unwrap();
        assert!(accept_recovery_code_check(&source, &forgery).is_err());
        assert!(!source.join(ACCEPTED).exists());

        accept_recovery_code_check(&source, &response).unwrap();
        accept_recovery_code_check(&source, &response).unwrap();
        assert!(check_confirmed_recipient(&source, &recipient).is_ok());
        assert!(check_confirmed_recipient(&source, &hpke::public_key(&[11; 32])).is_err());
        fs::remove_file(source.join(INTENT)).unwrap();
        assert!(check_confirmed_recipient(&source, &recipient).is_err());
        assert!(offer_recovery_code_check(&source, &card, &outbox).is_err());
    }

    #[test]
    fn sealed_code_check_reuses_the_original_records_across_delivery_retries() {
        let scratch = Scratch::new();
        let source = scratch.directory("source");
        let owner = scratch.directory("owner");
        let offer_out = scratch.directory("offer");
        let offer_retry = scratch.directory("offer-retry");
        let confirmation_out = scratch.directory("confirmation");
        let confirmation_retry = scratch.directory("confirmation-retry");
        let legacy = scratch.directory("legacy");
        let source_key = super::super::create_identity(&source).unwrap();
        let owner_key = super::super::create_identity(&owner).unwrap();
        super::super::pin_peer(&source, owner_key).unwrap();
        super::super::pin_peer(&owner, source_key).unwrap();
        shared::prepare_recipient(&source, &owner_key).unwrap();
        shared::prepare_recipient(&owner, &source_key).unwrap();
        let owner_card = owner.join("owner-code-key.txt");
        let source_card = source.join("owner-code-key.txt");

        offer_recovery_code_check(&source, &owner_card, &legacy).unwrap();
        let legacy_offer = read_public::<OFFER_LEN>(&legacy.join(OFFER_FILE)).unwrap();
        std::thread::scope(|scope| {
            let first =
                scope.spawn(|| offer_sealed_recovery_code_check(&source, &owner_card, &offer_out));
            let second = offer_sealed_recovery_code_check(&source, &owner_card, &offer_retry);
            assert!(first.join().unwrap().is_ok() || second.is_ok());
        });
        offer_sealed_recovery_code_check(&source, &owner_card, &offer_out).unwrap();
        offer_sealed_recovery_code_check(&source, &owner_card, &offer_retry).unwrap();
        let offer_name = "code-check-offer.oliv";
        let offer_path = offer_out.join(offer_name);
        let ciphertext = fs::read(&offer_path).unwrap();
        assert_eq!(ciphertext, fs::read(offer_retry.join(offer_name)).unwrap());
        assert!(
            !ciphertext
                .windows(OFFER_LEN)
                .any(|window| window == legacy_offer)
        );
        assert!(!offer_out.join(OFFER_FILE).exists());

        assert!(
            confirm_sealed_recovery_code_check(&owner, &owner_card, &offer_path, &confirmation_out)
                .is_err()
        );
        assert!(
            confirm_sealed_recovery_code_check(
                &owner,
                &source_card,
                &legacy.join(OFFER_FILE),
                &confirmation_out
            )
            .is_err()
        );
        assert_eq!(fs::read_dir(&confirmation_out).unwrap().count(), 0);

        confirm_recovery_code_check(&owner, &legacy.join(OFFER_FILE), &legacy).unwrap();
        let legacy_confirmation =
            read_public::<CONFIRMATION_LEN>(&legacy.join(CONFIRMATION_FILE)).unwrap();
        confirm_sealed_recovery_code_check(&owner, &source_card, &offer_path, &confirmation_out)
            .unwrap();
        let reply_name = "code-check-confirmation.oliv";
        let reply_path = confirmation_out.join(reply_name);
        assert!(!confirmation_out.join(CONFIRMATION_FILE).exists());
        let reply = fs::read(&reply_path).unwrap();
        assert_eq!(ciphertext.len(), reply.len());
        assert!(
            !reply
                .windows(CONFIRMATION_LEN)
                .any(|window| window == legacy_confirmation)
        );
        let mut tampered = reply.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let injection = scratch.0.join("tampered.oliv");
        fs::write(&injection, tampered).unwrap();
        assert!(accept_sealed_recovery_code_check(&source, &injection).is_err());
        assert!(accept_sealed_recovery_code_check(&source, &offer_path).is_err());
        assert!(!source.join(ACCEPTED).exists());

        accept_sealed_recovery_code_check(&source, &reply_path).unwrap();
        fs::remove_file(&reply_path).unwrap();
        confirm_sealed_recovery_code_check(&owner, &source_card, &offer_path, &confirmation_retry)
            .unwrap();
        let recovered = confirmation_retry.join(reply_name);
        assert_eq!(reply, fs::read(&recovered).unwrap());
        accept_sealed_recovery_code_check(&source, &recovered).unwrap();
        assert_eq!(
            read_private_fixed::<CONFIRMATION_LEN>(&source, ACCEPTED).unwrap(),
            legacy_confirmation
        );
        let recipient = shared::card_recipient(&owner_card, &source_key, &owner_key).unwrap();
        assert!(check_confirmed_recipient(&source, &recipient).is_ok());
    }
}
