//! Bounded HTTPS delivery of typed sealed records for an established pairing.

#[cfg(target_os = "macos")]
use super::super::monitor_binding;
use super::super::{
    BACKUP, Binding, Identity, MAX_SIGNED_REQUEST_LEN, REQUEST, SignedRequest, SourceReceive,
    VerifiedRequest, WORDS_PROOF_LEN, WORDS_REQUEST, WORDS_REQUEST_LEN, WordsProof, hpke,
    issue_words_for_recipient_via, match_monitor_request, monitor, read_owner_selected, shared,
};
#[cfg(target_os = "macos")]
use super::super::{owner_location::MonitorPins, proof::RECIPIENT_CARD_LEN};
use super::{
    Result, Sealed, Unavailable, accept_sealed_confirmation, check_confirmed_recipient, digest,
    envelope, load_intent, paired_identities, recipient_secret, sealed_confirmation, sealed_offer,
};
use crate::{
    custody::{Header, Kind},
    hash::sha256,
    https::{self, Endpoint},
    json::{self, Limits, Value},
    runtime::EmbeddedClient,
    wallet_disk::{read_private_bounded, read_private_fixed},
    wallet_state::{hex, unhex},
};
use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

pub(super) const SERVICE: &str = "pairing-service";
pub(super) const SERVICE_CA: &str = "pairing-service-ca.der";
pub(super) const PEER_CARD: &str = "peer-code-key.txt";
pub(super) const MAX_CA: usize = 8192;
pub(super) const MAX_SERVICE: usize = 2048;
const MAILBOX_PATH: &str = "/v1/pairing/";
const MONITOR_ENROLLMENT: &str = "monitor-enrollment";
const WORDS_PROOF: &str = "words-proof";
const PROOF_POLL_INTERVAL: Duration = Duration::from_secs(2);
const RECOVERY_BACKUP: &str = "recovery-backup";
const RECOVERY_DELIVERY_DOMAIN: &[u8] = b"olivine/backup-handoff/recovery-delivery/v1\0";
pub(crate) const RECOVERY_BACKUP_BUNDLE_LEN: usize = envelope::RECOVERY_BACKUP_BUNDLE_LEN;
const BACKUP_PREFIX_LEN: usize = MAX_SIGNED_REQUEST_LEN + 2;
const MAX_RECOVERY_BACKUP: usize = RECOVERY_BACKUP_BUNDLE_LEN - BACKUP_PREFIX_LEN;
const OFFER_LENGTH_LEN: usize = 2;
const MAX_ENROLLMENT_OFFER: usize =
    envelope::MONITOR_BUNDLE_LEN - OFFER_LENGTH_LEN - WORDS_REQUEST_LEN;

pub(super) struct Service {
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

#[derive(PartialEq, Eq)]
pub(super) struct ServiceConfig {
    url: String,
    pub(super) ca_pin: Option<[u8; 32]>,
}

impl ServiceConfig {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        let Value::Object(fields) = json::parse(bytes, Limits::WIRE).map_err(|_| Unavailable)?
        else {
            return Err(Unavailable);
        };
        Self::from_fields(fields)
    }

    pub(super) fn from_fields(fields: Vec<(String, Value)>) -> Result<Self> {
        let mut url = None;
        let mut ca_pin = None;
        for (name, value) in fields {
            match (name.as_str(), value) {
                ("url", Value::String(value)) if url.is_none() => url = Some(value),
                ("caSha256", Value::String(value)) if ca_pin.is_none() => {
                    ca_pin = Some(unhex(&value).map_err(|_| Unavailable)?);
                }
                _ => return Err(Unavailable),
            }
        }
        Ok(Self {
            url: url.ok_or(Unavailable)?,
            ca_pin,
        })
    }

    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        let mut fields = vec![("url", json::string(&self.url))];
        if let Some(pin) = self.ca_pin {
            fields.push(("caSha256", json::string(hex(&pin))));
        }
        let bytes = json::encode(&json::object(fields), Limits::WIRE).map_err(|_| Unavailable)?;
        if bytes.len() > MAX_SERVICE {
            return Err(Unavailable);
        }
        Ok(bytes)
    }

    pub(super) fn validate(&self, ca: Option<&[u8]>) -> Result<()> {
        let (offer, _) = routes(&self.url)?;
        if ca.map(sha256) != self.ca_pin {
            return Err(Unavailable);
        }
        https::validate_pairing_configuration(&offer, ca).map_err(|_| Unavailable)
    }
}

impl Service {
    pub(super) fn load(pairing: &Path) -> Result<Self> {
        let bytes = read_private_bounded(pairing, SERVICE, MAX_SERVICE).map_err(|_| Unavailable)?;
        let config = ServiceConfig::parse(&bytes)?;
        let ca = if let Some(pin) = config.ca_pin {
            let der = read_private_bounded(pairing, SERVICE_CA, MAX_CA).map_err(|_| Unavailable)?;
            if der.is_empty() || sha256(&der) != pin {
                return Err(Unavailable);
            }
            Some(der)
        } else {
            None
        };
        let (offer, confirmation) = routes(&config.url)?;
        Ok(Self {
            offer,
            confirmation,
            base: config.url,
            ca,
        })
    }

    pub(super) fn route(&self, record: &str) -> Result<Endpoint> {
        Endpoint::parse(&format!("{}/{record}", self.base)).map_err(|_| Unavailable)
    }

    fn validate_trust(&self) -> Result<()> {
        https::validate_pairing_configuration(&self.offer, self.ca.as_deref())
            .map_err(|_| Unavailable)
    }

    pub(super) fn receive<const N: usize>(&self, endpoint: &Endpoint) -> Result<[u8; N]> {
        https::pairing_delivery(endpoint, self.ca.as_deref(), None, N)
            .map_err(|_| Unavailable)?
            .try_into()
            .map_err(|_| Unavailable)
    }

    pub(super) fn submit(&self, endpoint: &Endpoint, record: &[u8]) -> Result<()> {
        https::pairing_delivery(endpoint, self.ca.as_deref(), Some(record), 0)
            .map(|_| ())
            .map_err(|_| Unavailable)
    }
}

/// Check locally provisioned monitor delivery against a completed pairing.
#[cfg(target_os = "macos")]
pub(crate) fn validate_monitor_delivery(pins: &MonitorPins) -> Result<()> {
    let service = Service::load(&pins.pairing)?;
    let card = read_private_bounded(&pins.pairing, PEER_CARD, RECIPIENT_CARD_LEN * 2 + 1)
        .map_err(|_| Unavailable)?;
    let recipient = shared::verify_recipient_card(&card, &pins.owner, &pins.source)?;
    if https::x25519::shared_secret(&[42; 32], &recipient).is_none() {
        return Err(Unavailable);
    }
    service.validate_trust()
}

/// The authenticated peer and configured HTTPS route for one recovery enrollment.
pub(crate) struct RecoveryDelivery {
    service: Service,
    source: Identity,
    owner: [u8; 33],
    recipient: [u8; 32],
}

pub(crate) struct RecoveryDeliveryPins {
    pub(crate) source_signing_sha256: [u8; 32],
    pub(crate) owner_signing_sha256: [u8; 32],
    pub(crate) owner_recipient_sha256: [u8; 32],
    pub(crate) service_url_sha256: [u8; 32],
    pub(crate) service_ca_sha256: Option<[u8; 32]>,
}

impl RecoveryDelivery {
    pub(crate) fn load(pairing: &Path) -> Result<Self> {
        let delivery = Self::for_publication(pairing)?;
        check_confirmed_recipient(pairing, &delivery.recipient)?;
        if https::x25519::shared_secret(&[42; 32], &delivery.recipient).is_none() {
            return Err(Unavailable);
        }
        delivery.service.validate_trust()?;
        Ok(delivery)
    }

    fn for_publication(pairing: &Path) -> Result<Self> {
        let (source, owner) = paired_identities(pairing)?;
        let service = Service::load(pairing)?;
        let recipient = shared::card_recipient(&pairing.join(PEER_CARD), &source.public, &owner)?;
        Ok(Self {
            service,
            source,
            owner,
            recipient,
        })
    }

    pub(crate) fn commitment(&self) -> [u8; 32] {
        let ca = self.service.ca.as_deref().map(sha256);
        digest(
            RECOVERY_DELIVERY_DOMAIN,
            &self.source.public,
            &self.owner,
            &[
                &self.recipient,
                &[u8::from(ca.is_some())],
                &ca.unwrap_or_default(),
                self.service.base.as_bytes(),
            ],
        )
    }

    pub(crate) fn pins(&self) -> RecoveryDeliveryPins {
        RecoveryDeliveryPins {
            source_signing_sha256: sha256(&self.source.public),
            owner_signing_sha256: sha256(&self.owner),
            owner_recipient_sha256: sha256(&self.recipient),
            service_url_sha256: sha256(self.service.base.as_bytes()),
            service_ca_sha256: self.service.ca.as_deref().map(sha256),
        }
    }

    pub(crate) fn issue_words(
        &self,
        pairing: &Path,
        source: SourceReceive<'_>,
        embedded: Option<&EmbeddedClient>,
    ) -> Result<()> {
        issue_words_for_recipient_via(pairing, source, &self.source, &self.owner, embedded)?;
        Ok(())
    }

    pub(crate) fn issue_backup(
        &self,
        pairing: &Path,
        source: SourceReceive<'_>,
        outbox: &Path,
        embedded: Option<&EmbeddedClient>,
    ) -> Result<()> {
        shared::issue_shared_for_recipient_via(
            pairing,
            source,
            &self.source,
            &self.owner,
            &self.recipient,
            outbox,
            embedded,
        )?;
        Ok(())
    }

    pub(crate) fn publish_monitor(
        &self,
        pairing: &Path,
        offer_file: &Path,
    ) -> Result<[u8; WORDS_REQUEST_LEN]> {
        let endpoint = self.service.route(MONITOR_ENROLLMENT)?;
        let enrollment = monitor_enrollment(pairing, offer_file, &self.source.public, &self.owner)?;
        let packet = envelope::MONITOR.retain(
            pairing,
            &self.source,
            &self.owner,
            &self.recipient,
            &enrollment.bundle,
        )?;
        self.service.submit(&endpoint, &packet)?;
        Ok(enrollment.request)
    }

    pub(crate) fn publish_backup(&self, pairing: &Path, outbox: &Path) -> Result<()> {
        let words_request = retained_words_request(pairing)?;
        let original =
            authenticate_words(&words_request, &self.source.public, &self.owner)?.binding();

        let request = read_private_fixed::<MAX_SIGNED_REQUEST_LEN>(pairing, REQUEST)
            .map_err(|_| Unavailable)?;
        let exported = read_private_fixed::<MAX_SIGNED_REQUEST_LEN>(outbox, REQUEST)
            .map_err(|_| Unavailable)?;
        if request != exported {
            return Err(Unavailable);
        }
        let package =
            read_private_bounded(outbox, BACKUP, MAX_RECOVERY_BACKUP).map_err(|_| Unavailable)?;
        authenticate_shared_backup(
            &request,
            &package,
            original,
            &self.source.public,
            &self.owner,
        )?;

        let endpoint = self.service.route(RECOVERY_BACKUP)?;
        let bundle = pack_recovery_backup(&request, &package)?;
        let packet = envelope::recovery_backup(sha256(&words_request)).retain(
            pairing,
            &self.source,
            &self.owner,
            &self.recipient,
            &bundle,
        )?;
        self.service.submit(&endpoint, &packet)
    }

    /// Wait on the exact request that the approved enrollment uploaded.
    pub(crate) fn wait_for_words_proof(
        &self,
        pairing: &Path,
        request: &[u8; WORDS_REQUEST_LEN],
        wait: Duration,
    ) -> Result<Option<String>> {
        let deadline = Instant::now() + wait;
        let verified = authenticate_words(request, &self.source.public, &self.owner)?;
        let secret = recipient_secret(pairing)?;
        let recipient = shared::card_recipient(
            &pairing.join("owner-code-key.txt"),
            &self.owner,
            &self.source.public,
        )?;
        if hpke::public_key(secret.as_bytes()) != recipient {
            return Err(Unavailable);
        }
        let endpoint = self.service.route(WORDS_PROOF)?;
        let packet = envelope::words_proof(sha256(request));
        loop {
            let received = https::pairing_lookup(
                &endpoint,
                self.service.ca.as_deref(),
                envelope::PROOF_LEN,
                deadline,
            )
            .map_err(|_| Unavailable)?;
            if let Some(bytes) = received {
                let proof = packet.open(
                    bytes.as_slice().try_into().map_err(|_| Unavailable)?,
                    &self.source,
                    &self.owner,
                    &secret,
                )?;
                verify_words(&verified, proof.as_bytes())?;
                if Instant::now() >= deadline {
                    return Err(Unavailable);
                }
                return Ok(Some(hex(proof.as_bytes())));
            }
            // A completed, verified miss is the only reason to keep waiting.
            thread::sleep(
                PROOF_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())),
            );
            if Instant::now() >= deadline {
                return Ok(None);
            }
        }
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
    RecoveryDelivery::for_publication(pairing)?
        .publish_monitor(pairing, offer_file)
        .map(|_| ())
}

pub(super) struct MonitorEnrollment {
    pub(super) offer: monitor::Offer,
    pub(super) request: [u8; WORDS_REQUEST_LEN],
    pub(super) bundle: [u8; envelope::MONITOR_BUNDLE_LEN],
}

pub(super) fn monitor_enrollment(
    pairing: &Path,
    offer_file: &Path,
    source: &[u8; 33],
    owner: &[u8; 33],
) -> Result<MonitorEnrollment> {
    let offer_bytes = read_owner_selected(offer_file, MAX_ENROLLMENT_OFFER)?;
    let offer = monitor::Offer::verify(&offer_bytes, source)?;
    let request = retained_words_request(pairing)?;
    match_monitor_request(&request, source, owner, &offer)?;

    let mut bundle = [0; envelope::MONITOR_BUNDLE_LEN];
    let offer_end = OFFER_LENGTH_LEN + offer_bytes.len();
    bundle[..OFFER_LENGTH_LEN].copy_from_slice(&(offer_bytes.len() as u16).to_be_bytes());
    bundle[OFFER_LENGTH_LEN..offer_end].copy_from_slice(&offer_bytes);
    bundle[offer_end..][..WORDS_REQUEST_LEN].copy_from_slice(&request);
    Ok(MonitorEnrollment {
        offer,
        request,
        bundle,
    })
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

/// Publish the installation's exact retained shared backup for its original receive.
pub fn publish_recovery_backup_https(pairing: &Path, outbox: &Path) -> Result<()> {
    RecoveryDelivery::for_publication(pairing)?.publish_backup(pairing, outbox)
}

fn pack_recovery_backup(
    request: &[u8; MAX_SIGNED_REQUEST_LEN],
    package: &[u8],
) -> Result<[u8; RECOVERY_BACKUP_BUNDLE_LEN]> {
    if package.is_empty() || package.len() > MAX_RECOVERY_BACKUP {
        return Err(Unavailable);
    }
    let mut bundle = [0; RECOVERY_BACKUP_BUNDLE_LEN];
    bundle[..MAX_SIGNED_REQUEST_LEN].copy_from_slice(request);
    bundle[MAX_SIGNED_REQUEST_LEN..BACKUP_PREFIX_LEN]
        .copy_from_slice(&(package.len() as u16).to_be_bytes());
    bundle[BACKUP_PREFIX_LEN..][..package.len()].copy_from_slice(package);
    Ok(bundle)
}

fn authenticate_shared_backup(
    request: &[u8],
    package: &[u8],
    original: Binding,
    source: &[u8; 33],
    owner: &[u8; 33],
) -> Result<Header> {
    let request = SignedRequest::decode(request)
        .and_then(|request| request.verify(source, owner))
        .map_err(|_| Unavailable)?;
    let binding = request.binding();
    if request.encapsulation().is_none()
        || (Binding {
            package_sha256: [0; 32],
            ..binding
        }) != original
        || binding.package_sha256 != sha256(package)
    {
        return Err(Unavailable);
    }
    let header =
        Header::parse(package, binding.profile, Kind::Recovery).map_err(|_| Unavailable)?;
    if header.wallet_id != binding.wallet_id {
        return Err(Unavailable);
    }
    Ok(header)
}

#[cfg(any(target_os = "macos", test))]
fn parse_recovery_backup(bundle: &[u8]) -> Result<(&[u8], &[u8])> {
    let bundle: &[u8; RECOVERY_BACKUP_BUNDLE_LEN] = bundle.try_into().map_err(|_| Unavailable)?;
    let package_len = u16::from_be_bytes([
        bundle[MAX_SIGNED_REQUEST_LEN],
        bundle[BACKUP_PREFIX_LEN - 1],
    ]);
    let package_len = usize::from(package_len);
    if package_len == 0 || package_len > MAX_RECOVERY_BACKUP {
        return Err(Unavailable);
    }
    let (package, padding) = bundle[BACKUP_PREFIX_LEN..].split_at(package_len);
    if padding.iter().any(|&byte| byte != 0) {
        return Err(Unavailable);
    }
    Ok((&bundle[..MAX_SIGNED_REQUEST_LEN], package))
}

/// Verify owner-local staged delivery without recovering the backup key or seed.
#[cfg(target_os = "macos")]
pub(crate) fn authenticate_recovery_backup<'a>(
    bundle: &'a [u8],
    words_request: &[u8],
    offer: &monitor::Offer,
    source: &[u8; 33],
    owner: &[u8; 33],
) -> Result<(&'a [u8], &'a [u8])> {
    if &offer.source_pin != source {
        return Err(Unavailable);
    }
    match_monitor_request(words_request, source, owner, offer)?;
    let (request, package) = parse_recovery_backup(bundle)?;
    let original = monitor_binding(offer, [0; 32]);
    let header = authenticate_shared_backup(request, package, original, source, owner)?;
    if header.recovery_generation != offer.generation {
        return Err(Unavailable);
    }
    Ok((request, package))
}

/// Fetch a backup addressed to the paired owner for the exact monitor request.
#[cfg(target_os = "macos")]
pub(crate) fn receive_recovery_backup_https(
    pairing: &Path,
    words_request: &[u8],
    offer: &monitor::Offer,
) -> Result<Vec<u8>> {
    let (owner, source) = paired_identities(pairing)?;
    let secret = recipient_secret(pairing)?;
    let service = Service::load(pairing)?;
    let packet = service.receive(&service.route(RECOVERY_BACKUP)?)?;
    let bundle =
        envelope::recovery_backup(sha256(words_request)).open(&packet, &owner, &source, &secret)?;
    authenticate_recovery_backup(
        bundle.as_bytes(),
        words_request,
        offer,
        &source,
        &owner.public,
    )?;
    Ok(bundle.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_slot_fits_the_longest_account_path_and_requires_the_original_receive() {
        use super::super::super::{Identity, InvitationId, hpke};
        use crate::{
            authority::Policy,
            bip32::{ConfiguredSeed, EXHAUSTED, Seed},
            bip39::Entropy,
            contextual::Profile,
            custody::ENVELOPE_OVERHEAD,
            wallet::Secret,
            wallet_state::Recovery,
        };

        let profile = Profile::Mainnet;
        let path = format!("m{}", "/2147483647'".repeat(253)).parse().unwrap();
        let recovery = Recovery {
            account: [1; 16],
            seed: Seed::Configured(Box::new(ConfiguredSeed {
                entropy: Entropy::from_slice(&[2; 32]).unwrap(),
                path,
                uses_passphrase: false,
                derived: [3; 64],
            })),
            receive_next: EXHAUSTED,
            receive_watch_next: Some(EXHAUSTED),
            change_next: EXHAUSTED,
            change_watch_next: Some(EXHAUSTED),
            default_policy: Policy::ApprovalRequired,
            policy_revision: u64::MAX - 1,
            frontiers_complete: false,
            source_sequence: u64::MAX,
            source_hash: [4; 32],
        };
        let plaintext_len = recovery.encode(profile).unwrap().len();
        let header = Header {
            profile,
            wallet_id: [5; 16],
            recovery_generation: [6; 16],
            salt: [7; 16],
            nonce: [8; 24],
            sequence: recovery.source_sequence,
            kind: Kind::Recovery,
            plaintext_schema: recovery.recovery_schema(),
        };
        // Use the encoder's size with canonical framing; delivery does not
        // decrypt the placeholder ciphertext in this test.
        let mut package = header.encode(plaintext_len).unwrap().to_vec();
        package.resize(ENVELOPE_OVERHEAD + plaintext_len, 9);
        assert!(package.len() > envelope::MONITOR_BUNDLE_LEN - BACKUP_PREFIX_LEN);

        let source = Identity::from_secret(Secret::from_bytes([10; 32])).unwrap();
        let owner = Identity::from_secret(Secret::from_bytes([11; 32])).unwrap();
        let original = Binding {
            profile,
            wallet_id: header.wallet_id,
            account_id: recovery.account,
            operation_id: [12; 16],
            child_index: 0,
            address_hash: [13; 20],
            package_sha256: [0; 32],
        };
        let request = SignedRequest::sign_shared(
            InvitationId::new([14; 32]).unwrap(),
            Binding {
                package_sha256: sha256(&package),
                ..original
            },
            hpke::public_key(&[15; 32]),
            source.secret.as_bytes(),
            &source.public,
            &owner.public,
        )
        .unwrap();
        let encoded: [u8; MAX_SIGNED_REQUEST_LEN] = request.encode().try_into().unwrap();
        let mut bundle = pack_recovery_backup(&encoded, &package).unwrap();
        let (request, parsed) = parse_recovery_backup(&bundle).unwrap();
        assert_eq!(request, encoded);
        assert_eq!(parsed, package);
        let authenticated =
            authenticate_shared_backup(request, parsed, original, &source.public, &owner.public)
                .unwrap();
        assert_eq!(
            authenticated.recovery_generation,
            header.recovery_generation
        );

        let unrelated = Binding {
            child_index: 1,
            ..original
        };
        assert!(
            authenticate_shared_backup(request, parsed, unrelated, &source.public, &owner.public)
                .is_err()
        );
        bundle[BACKUP_PREFIX_LEN + package.len() - 1] ^= 1;
        let (request, changed) = parse_recovery_backup(&bundle).unwrap();
        assert!(
            authenticate_shared_backup(request, changed, original, &source.public, &owner.public)
                .is_err()
        );
        bundle[RECOVERY_BACKUP_BUNDLE_LEN - 1] = 1;
        assert!(parse_recovery_backup(&bundle).is_err());
    }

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
