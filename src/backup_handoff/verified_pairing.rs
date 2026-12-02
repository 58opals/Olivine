//! Accept an owner signing document and recipient card together.

use super::{
    Identity, Result, Unavailable, prepare_pairing, proof::RECIPIENT_CARD_LEN,
    read_installation_key_with_pin, read_regular_bounded, retain, shared,
};
use crate::{https::x25519, wallet_disk::read_private_bounded};
use std::{io::ErrorKind, path::Path};

const PEER_CARD: &str = "peer-code-key.txt";
const CARD_DOCUMENT_LEN: usize = RECIPIENT_CARD_LEN * 2 + 1;

/// Authenticate both owner inputs before retaining either one. The expected
/// digest must come from the independently authenticated introduction.
pub fn accept_owner_recipient(
    pairing: &Path,
    owner_document: &Path,
    owner_card: &Path,
    expected_owner_digest: &[u8; 32],
) -> Result<()> {
    let source = Identity::load(pairing)?.public;
    let owner = read_installation_key_with_pin(owner_document, Some(expected_owner_digest))?;
    if source == owner {
        return Err(Unavailable);
    }
    let card = read_regular_bounded(owner_card, CARD_DOCUMENT_LEN).map_err(|_| Unavailable)?;
    let card: &[u8; CARD_DOCUMENT_LEN] = (&card[..]).try_into().map_err(|_| Unavailable)?;
    let body = card.strip_suffix(b"\n").ok_or(Unavailable)?;
    let recipient = shared::verify_recipient_card(card, &source, &owner)?;
    // A public clamped scalar detects low-order keys without using a pairing secret.
    if x25519::shared_secret(&[42; 32], &recipient).is_none() {
        return Err(Unavailable);
    }

    let already_retained = match read_private_bounded(pairing, PEER_CARD, CARD_DOCUMENT_LEN) {
        Ok(existing) if existing.strip_suffix(b"\n").unwrap_or(&existing) == body => true,
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        _ => return Err(Unavailable),
    };
    // An existing signing pin has priority. A partial valid publication can be
    // retried with the same input, and the retained card cannot be replaced.
    prepare_pairing(pairing, &owner)?;
    if !already_retained {
        retain(pairing, PEER_CARD, card)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        backup_handoff::{KEY, PEER, create_identity, hpke, proof::RecipientCard},
        hash::sha256,
        test_fixture::ScratchDirectory,
        wallet::Secret,
        wallet_disk::read_private_fixed,
        wallet_state::hex,
    };
    use std::fs;

    #[test]
    fn signed_low_order_recipient_is_rejected_before_the_issuer_is_changed() {
        let issuer = ScratchDirectory::new("olivine-verified-pairing");
        let imported = ScratchDirectory::new("olivine-verified-owner-docs");
        let source = create_identity(&issuer.0).unwrap();
        let owner = Identity::from_secret(Secret::from_bytes([7; 32])).unwrap();
        let owner_document = imported.path("owner-public-key.txt");
        let owner_card = imported.path("owner-code-key.txt");
        let document = format!("{}\n", hex(&owner.public));
        fs::write(&owner_document, &document).unwrap();
        let digest = sha256(document.as_bytes());
        let signed_card = |recipient| {
            let card =
                RecipientCard::sign(recipient, owner.secret.as_bytes(), &source, &owner.public)
                    .unwrap();
            format!("{}\n", hex(&card.encode()))
        };

        let mut low_order = [0; 32];
        low_order[0] = 1;
        fs::write(&owner_card, signed_card(low_order)).unwrap();
        assert_eq!(
            accept_owner_recipient(&issuer.0, &owner_document, &owner_card, &digest),
            Err(Unavailable)
        );
        let files = fs::read_dir(&issuer.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(files, [KEY]);
        assert_eq!(Identity::load(&issuer.0).unwrap().public, source);

        let valid = signed_card(hpke::public_key(&[8; 32]));
        fs::write(&owner_card, &valid).unwrap();
        accept_owner_recipient(&issuer.0, &owner_document, &owner_card, &digest).unwrap();
        assert_eq!(
            read_private_fixed::<33>(&issuer.0, PEER).unwrap(),
            owner.public
        );
        assert_eq!(
            read_private_fixed::<CARD_DOCUMENT_LEN>(&issuer.0, PEER_CARD).unwrap(),
            valid.as_bytes()
        );
    }
}
