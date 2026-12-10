//! Records copied explicitly between an owner and an isolated installation.

use super::{BAD_RECORD, Result, nonce};
use crate::{
    backup_handoff::hpke, chacha20poly1305, hash::sha256, schnorr,
    setup::owner_browser::http::ProtectedBytes, wallet_state::hex,
};

const SIGNATURE: usize = 64;
const REQUEST_LENGTH: usize = 4 + 32 + 32 + 8 + 8;
const ENVELOPE_HEADER: usize = 4 + 32 + 32;
pub(super) const MAX_RECORD: usize = 6_144;
pub(super) const REQUEST: [u8; 4] = *b"OLR1";
pub(super) const ACTIVATION: [u8; 4] = *b"OLA1";
pub(super) const REPLY: [u8; 4] = *b"OLV1";

pub(super) fn text(message: &[u8]) -> String {
    format!("olivine-enrollment:{}", hex(message))
}

pub(super) fn parse_text(text: &str) -> Result<Vec<u8>> {
    let text = text
        .trim()
        .strip_prefix("olivine-enrollment:")
        .ok_or(BAD_RECORD)?;
    if text.len() < 8 || text.len() > 2 * MAX_RECORD || text.len() % 2 != 0 {
        return Err(BAD_RECORD);
    }
    super::decode_hex(text)
}

pub(super) fn signed(mut message: Vec<u8>, key: &[u8; 32]) -> Result<Vec<u8>> {
    let signature = schnorr::sign(key, &sha256(&message)).map_err(|_| BAD_RECORD)?;
    message.extend_from_slice(&signature);
    Ok(message)
}

pub(super) fn authenticate<'a>(bytes: &'a [u8], public: &[u8; 33]) -> Result<&'a [u8]> {
    let length = bytes.len().checked_sub(SIGNATURE).ok_or(BAD_RECORD)?;
    let (body, signature) = bytes.split_at(length);
    schnorr::verify(
        public,
        &sha256(body),
        signature.try_into().map_err(|_| BAD_RECORD)?,
    )
    .map_err(|_| BAD_RECORD)?;
    Ok(body)
}

pub(super) fn request(scope: &[u8; 32], key: &[u8; 32], now: u64) -> Result<Vec<u8>> {
    let mut body = REQUEST.to_vec();
    body.extend_from_slice(scope);
    body.extend_from_slice(&nonce()?);
    body.extend_from_slice(&now.to_be_bytes());
    body.extend_from_slice(&now.checked_add(86_400).ok_or(BAD_RECORD)?.to_be_bytes());
    signed(body, key)
}

pub(super) fn scope(bytes: &[u8]) -> Result<[u8; 32]> {
    if bytes.len() != REQUEST_LENGTH + SIGNATURE || !bytes.starts_with(&REQUEST) {
        return Err(BAD_RECORD);
    }
    bytes[4..36].try_into().map_err(|_| BAD_RECORD)
}

pub(super) fn verify_request(
    bytes: &[u8],
    expected: &[u8; 32],
    runner: &[u8; 33],
    now: u64,
    allow_expired: bool,
) -> Result<[u8; 32]> {
    if scope(bytes)? != *expected || bytes[36..68] == [0; 32] {
        return Err(BAD_RECORD);
    }
    let body = authenticate(bytes, runner)?;
    let issued = u64::from_be_bytes(body[68..76].try_into().map_err(|_| BAD_RECORD)?);
    let expires = u64::from_be_bytes(body[76..84].try_into().map_err(|_| BAD_RECORD)?);
    if issued > now
        || issued.checked_add(86_400) != Some(expires)
        || (!allow_expired && now >= expires)
    {
        return Err("This pairing request expired. Ask the same installation for a fresh request.");
    }
    Ok(sha256(bytes))
}

pub(super) fn seal(
    kind: [u8; 4],
    binding: [u8; 32],
    payload: &[u8],
    signing: &[u8; 32],
    recipient: &[u8; 32],
) -> Result<Vec<u8>> {
    let mut body = kind.to_vec();
    body.extend_from_slice(&binding);
    let ephemeral = crate::wallet::Secret::from_bytes(nonce()?);
    let (enc, key) =
        hpke::sender(ephemeral.as_bytes(), recipient, &kind, &binding).ok_or(BAD_RECORD)?;
    body.extend_from_slice(&enc);
    let encrypted =
        chacha20poly1305::chacha20poly1305_seal(key.as_bytes(), &[0; 12], &body, payload)
            .map_err(|_| BAD_RECORD)?;
    body.extend_from_slice(&encrypted);
    if body.len() + SIGNATURE > MAX_RECORD {
        return Err(BAD_RECORD);
    }
    signed(body, signing)
}

pub(super) fn open(
    kind: [u8; 4],
    binding: [u8; 32],
    bytes: &[u8],
    signing: &[u8; 33],
    recipient: &[u8; 32],
) -> Result<ProtectedBytes> {
    let body = authenticate(bytes, signing)?;
    if body.len() <= ENVELOPE_HEADER || body[..4] != kind || body[4..36] != binding {
        return Err(BAD_RECORD);
    }
    let enc = body[36..ENVELOPE_HEADER]
        .try_into()
        .map_err(|_| BAD_RECORD)?;
    let key = hpke::recipient(recipient, enc, &kind, &binding).ok_or(BAD_RECORD)?;
    chacha20poly1305::chacha20poly1305_open(
        key.as_bytes(),
        &[0; 12],
        &body[..ENVELOPE_HEADER],
        &body[ENVELOPE_HEADER..],
    )
    .map(ProtectedBytes)
    .map_err(|_| BAD_RECORD)
}
