//! Accept an owner signing document and recipient card together.

use super::{
    Identity, Result, Unavailable, prepare_pairing, proof::RECIPIENT_CARD_LEN,
    read_installation_key_with_pin, read_regular_bounded, retain, shared,
};
use crate::wallet_disk::read_private_bounded;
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
    shared::verify_recipient_card(card, &source, &owner)?;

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
