//! Bounded HTTPS delivery of typed sealed records for an established pairing.

use super::super::{
    SignedRequest, VerifiedRequest, WORDS_PROOF_LEN, WORDS_REQUEST, WORDS_REQUEST_LEN, WordsProof,
    match_monitor_request, monitor, read_owner_selected, shared,
};
use super::{
    Result, Sealed, Unavailable, accept_sealed_confirmation, envelope, load_intent,
    paired_identities, recipient_secret, sealed_confirmation, sealed_offer,
};
use crate::{
    hash::sha256,
    https::{self, Endpoint},
    json::{self, Limits, Value},
    wallet_disk::{read_private_bounded, read_private_fixed},
    wallet_state::{hex, unhex},
};
use std::path::Path;

const SERVICE: &str = "pairing-service";
const SERVICE_CA: &str = "pairing-service-ca.der";
const PEER_CARD: &str = "peer-code-key.txt";
const MAX_CA: usize = 8192;
const MAILBOX_PATH: &str = "/v1/pairing/";
const MONITOR_ENROLLMENT: &str = "monitor-enrollment";
const WORDS_PROOF: &str = "words-proof";
const OFFER_LENGTH_LEN: usize = 2;
const MAX_ENROLLMENT_OFFER: usize =
    envelope::MONITOR_BUNDLE_LEN - OFFER_LENGTH_LEN - WORDS_REQUEST_LEN;

struct Service {
    offer: Endpoint,
    confirmation: Endpoint,
    base: String,
    ca: Option<Vec<u8>>,
}

fn routes(base: &str) -> Result<(Endpoint, Endpoint)> {
    let (origin, mailbox) = base.split_once(MAILBOX_PATH).ok_or(Unavailable)?;
    let authority = origin.strip_prefix("https://").ok_or(Unavailable)?;
    if authority.contains(['/', '?']) || unhex::<32>(mailbox).map_err(|_| Unavailable)? == [0; 32] {
        return Err(Unavailable);
    }
    let at = |record| Endpoint::parse(&format!("{base}/{record}")).map_err(|_| Unavailable);
    Ok((at("offer")?, at("confirmation")?))
}

impl Service {
    fn load(pairing: &Path) -> Result<Self> {
        let bytes = read_private_bounded(pairing, SERVICE, 2048).map_err(|_| Unavailable)?;
        let Value::Object(fields) = json::parse(&bytes, Limits::WIRE).map_err(|_| Unavailable)?
        else {
            return Err(Unavailable);
        };
        let mut url = None;
        let mut ca = None;
        for (name, value) in fields {
            match (name.as_str(), value) {
                ("url", Value::String(value)) if url.is_none() => url = Some(value),
                ("caSha256", Value::String(value)) if ca.is_none() => {
                    let pin = unhex::<32>(&value).map_err(|_| Unavailable)?;
                    let der = read_private_bounded(pairing, SERVICE_CA, MAX_CA)
                        .map_err(|_| Unavailable)?;
                    if der.is_empty() || sha256(&der) != pin {
                        return Err(Unavailable);
                    }
                    ca = Some(der);
                }
                _ => return Err(Unavailable),
            }
        }
        let base = url.ok_or(Unavailable)?;
        let (offer, confirmation) = routes(&base)?;
        Ok(Self {
            offer,
            confirmation,
            base,
            ca,
        })
    }

    fn route(&self, record: &str) -> Result<Endpoint> {
        Endpoint::parse(&format!("{}/{record}", self.base)).map_err(|_| Unavailable)
    }

    fn receive<const N: usize>(&self, endpoint: &Endpoint) -> Result<[u8; N]> {
        https::pairing_delivery(endpoint, self.ca.as_deref(), None, N)
            .map_err(|_| Unavailable)?
            .try_into()
            .map_err(|_| Unavailable)
    }

    fn submit(&self, endpoint: &Endpoint, record: &[u8]) -> Result<()> {
        https::pairing_delivery(endpoint, self.ca.as_deref(), Some(record), 0)
            .map(|_| ())
            .map_err(|_| Unavailable)
    }
}

/// Upload the already-paired installation's retained encrypted offer.
pub fn offer_https_recovery_code_check(pairing: &Path) -> Result<()> {
    let service = Service::load(pairing)?;
    let record = sealed_offer(pairing, &pairing.join(PEER_CARD))?;
    service.submit(&service.offer, &record)
}

/// Verify an encrypted offer and upload the paired owner's retained reply.
pub fn confirm_https_recovery_code_check(pairing: &Path) -> Result<()> {
    paired_identities(pairing)?;
    let service = Service::load(pairing)?;
    let offer: Sealed = service.receive(&service.offer)?;
    let confirmation = sealed_confirmation(pairing, &pairing.join(PEER_CARD), &offer)?;
    service.submit(&service.confirmation, &confirmation)
}

/// Accept only the confirmation that authenticates the retained signed offer.
pub fn accept_https_recovery_code_check(pairing: &Path) -> Result<()> {
    paired_identities(pairing)?;
    load_intent(pairing)?.ok_or(Unavailable)?;
    let service = Service::load(pairing)?;
    let confirmation = service.receive(&service.confirmation)?;
    accept_sealed_confirmation(pairing, &confirmation)
}

/// Send the signed monitor offer together with this pairing's exact words request.
pub fn publish_monitor_https(pairing: &Path, offer_file: &Path) -> Result<()> {
    let (source, owner) = paired_identities(pairing)?;
    let service = Service::load(pairing)?;
    let endpoint = service.route(MONITOR_ENROLLMENT)?;
    let recipient = shared::card_recipient(&pairing.join(PEER_CARD), &source.public, &owner)?;
    let offer_bytes = read_owner_selected(offer_file, MAX_ENROLLMENT_OFFER)?;
    let offer = monitor::Offer::verify(&offer_bytes, &source.public)?;
    let request = retained_words_request(pairing)?;
    match_monitor_request(&request, &source.public, &owner, &offer)?;

    let mut bundle = [0; envelope::MONITOR_BUNDLE_LEN];
    let offer_end = OFFER_LENGTH_LEN + offer_bytes.len();
    bundle[..OFFER_LENGTH_LEN].copy_from_slice(&(offer_bytes.len() as u16).to_be_bytes());
    bundle[OFFER_LENGTH_LEN..offer_end].copy_from_slice(&offer_bytes);
    bundle[offer_end..][..WORDS_REQUEST_LEN].copy_from_slice(&request);
    let packet = envelope::MONITOR.retain(pairing, &source, &owner, &recipient, &bundle)?;
    service.submit(&endpoint, &packet)
}

#[cfg(target_os = "macos")]
pub(crate) struct MonitorDelivery {
    pub(crate) offer: monitor::Offer,
    pub(crate) invitation: String,
    pub(crate) request: Vec<u8>,
}

/// Check the canonical bundle and the shared original receive binding.
#[cfg(target_os = "macos")]
pub(crate) fn parse_monitor_delivery(
    bytes: &[u8],
    source: &[u8; 33],
    owner: &[u8; 33],
) -> Result<MonitorDelivery> {
    let bytes: &[u8; envelope::MONITOR_BUNDLE_LEN] = bytes.try_into().map_err(|_| Unavailable)?;
    let offer_len = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    if offer_len == 0 || offer_len > MAX_ENROLLMENT_OFFER {
        return Err(Unavailable);
    }
    let (offer, tail) = bytes[OFFER_LENGTH_LEN..].split_at(offer_len);
    let (request, padding) = tail.split_at(WORDS_REQUEST_LEN);
    if padding.iter().any(|&byte| byte != 0) {
        return Err(Unavailable);
    }
    let offer = monitor::Offer::verify(offer, source)?;
    let invitation = match_monitor_request(request, source, owner, &offer)?;
    Ok(MonitorDelivery {
        offer,
        invitation,
        request: request.to_vec(),
    })
}

#[cfg(target_os = "macos")]
pub(crate) fn receive_monitor_https(pairing: &Path) -> Result<Vec<u8>> {
    let (owner, source) = paired_identities(pairing)?;
    let secret = recipient_secret(pairing)?;
    let service = Service::load(pairing)?;
    let packet = service.receive(&service.route(MONITOR_ENROLLMENT)?)?;
    let bundle = envelope::MONITOR.open(&packet, &owner, &source, &secret)?;
    parse_monitor_delivery(bundle.as_bytes(), &source, &owner.public)?;
    Ok(bundle.as_bytes().to_vec())
}

fn retained_words_request(pairing: &Path) -> Result<[u8; WORDS_REQUEST_LEN]> {
    read_private_fixed(pairing, WORDS_REQUEST).map_err(|_| Unavailable)
}

fn authenticate_words(
    request: &[u8],
    source: &[u8; 33],
    owner: &[u8; 33],
) -> Result<VerifiedRequest> {
    let request = SignedRequest::decode(request).map_err(|_| Unavailable)?;
    if !request.is_words_only() {
        return Err(Unavailable);
    }
    request.verify(source, owner).map_err(|_| Unavailable)
}

fn verify_words(request: &VerifiedRequest, raw_proof: &[u8; WORDS_PROOF_LEN]) -> Result<()> {
    let proof = WordsProof::decode(raw_proof).map_err(|_| Unavailable)?;
    request.verify_words_proof(&proof).map_err(|_| Unavailable)
}

/// Read and authenticate the proof for this installation's exact words request.
pub fn receive_words_proof_https(pairing: &Path) -> Result<String> {
    let (source, owner) = paired_identities(pairing)?;
    let request = retained_words_request(pairing)?;
    let verified = authenticate_words(&request, &source.public, &owner)?;
    let secret = recipient_secret(pairing)?;
    let service = Service::load(pairing)?;
    let packet = service.receive(&service.route(WORDS_PROOF)?)?;
    let proof = envelope::words_proof(sha256(&request)).open(&packet, &source, &owner, &secret)?;
    verify_words(&verified, proof.as_bytes())?;
    Ok(hex(proof.as_bytes()))
}

/// Upload a retained owner proof for the exact authenticated words request.
#[cfg(target_os = "macos")]
pub(crate) fn submit_monitor_proof_https(
    pairing: &Path,
    request: &[u8],
    proof: &str,
) -> Result<()> {
    let (owner, source) = paired_identities(pairing)?;
    let verified = authenticate_words(request, &source, &owner.public)?;
    let proof = unhex(proof).map_err(|_| Unavailable)?;
    verify_words(&verified, &proof)?;
    let service = Service::load(pairing)?;
    let endpoint = service.route(WORDS_PROOF)?;
    let recipient = shared::card_recipient(&pairing.join(PEER_CARD), &owner.public, &source)?;
    let packet = envelope::words_proof(sha256(request))
        .retain(pairing, &owner, &source, &recipient, &proof)?;
    service.submit(&endpoint, &packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_accept_only_one_private_pairing_mailbox_on_a_configured_origin() {
        let mailbox = "01".repeat(32);
        let base = format!("https://example.test:9443/v1/pairing/{mailbox}");
        let (offer, confirmation) = routes(&base).unwrap();
        assert_eq!(offer.as_str(), format!("{base}/offer"));
        assert_eq!(confirmation.as_str(), format!("{base}/confirmation"));
        for base in [
            format!("http://example.test/v1/pairing/{mailbox}"),
            format!("https://owner@example.test/v1/pairing/{mailbox}"),
            format!("https://example.test/other/v1/pairing/{mailbox}"),
            format!("https://example.test/v1/pairing/{mailbox}?query"),
            format!("https://example.test/v1/pairing/{mailbox}/another-record"),
            format!("https://example.test/v1/pairing/{}", "00".repeat(32)),
        ] {
            assert!(routes(&base).is_err());
        }
    }
}
