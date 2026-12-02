//! HTTPS delivery of the two sealed records for an established pairing.

use super::{
    Result, Sealed, Unavailable, accept_sealed_confirmation, load_intent, paired_identities,
    sealed_confirmation, sealed_offer,
};
use crate::{
    hash::sha256,
    https::{self, Endpoint},
    json::{self, Limits, Value},
    wallet_disk::read_private_bounded,
    wallet_state::unhex,
};
use std::{mem::size_of, path::Path};

const SERVICE: &str = "pairing-service";
const SERVICE_CA: &str = "pairing-service-ca.der";
const PEER_CARD: &str = "peer-code-key.txt";
const MAX_CA: usize = 8192;
const MAILBOX_PATH: &str = "/v1/pairing/";

struct Service {
    offer: Endpoint,
    confirmation: Endpoint,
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
        let (offer, confirmation) = routes(&url.ok_or(Unavailable)?)?;
        Ok(Self {
            offer,
            confirmation,
            ca,
        })
    }

    fn receive(&self, endpoint: &Endpoint) -> Result<Sealed> {
        https::pairing_delivery(endpoint, self.ca.as_deref(), None, size_of::<Sealed>())
            .map_err(|_| Unavailable)?
            .try_into()
            .map_err(|_| Unavailable)
    }

    fn submit(&self, endpoint: &Endpoint, record: &Sealed) -> Result<()> {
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
    let offer = service.receive(&service.offer)?;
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
