//! Offline provisioning by a trusted local setup process.

use super::super::proof::RECIPIENT_CARD_LEN;
use super::{
    Result, Unavailable,
    delivery::{MAX_CA, MAX_SERVICE, PEER_CARD, SERVICE, SERVICE_CA, ServiceConfig},
    paired_identities, shared,
};
use crate::{
    https::x25519,
    json::{self, Limits, Value},
    wallet_disk::{
        open_private_root, publish_private_new, verify_directory, verify_private_published,
    },
    wallet_state::unhex,
};
use std::{
    fs::File,
    io::{self, Read},
    os::{fd::AsFd, unix::fs::FileTypeExt},
    path::Path,
};

const MAX_INPUT: usize = 20 * 1024;
const CARD_BODY_LEN: usize = 2 * RECIPIENT_CARD_LEN;
const CARD_DOCUMENT_LEN: usize = CARD_BODY_LEN + 1;

struct Provision {
    service: ServiceConfig,
    card: [u8; CARD_DOCUMENT_LEN],
    ca: Option<Vec<u8>>,
}

/// Install relay settings from one bounded JSON object on a protected FIFO.
pub fn configure_pairing_https_stdin(pairing: &Path) -> Result<()> {
    read_provision()?.apply(pairing)
}

/// Configure the Mac owner's verified, completed saved pairing from a protected pipe.
#[cfg(target_os = "macos")]
pub fn configure_saved_pairing_https_stdin(home: &Path) -> Result<()> {
    let provision = read_provision()?;
    let pairing = super::super::owner_location::verified_saved_pairing_path(home)?;
    provision.apply(&pairing)
}

fn read_provision() -> Result<Provision> {
    let descriptor = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| Unavailable)?;
    let file = File::from(descriptor);
    if !file
        .metadata()
        .map_err(|_| Unavailable)?
        .file_type()
        .is_fifo()
    {
        return Err(Unavailable);
    }
    let mut bytes = Vec::new();
    file.take(MAX_INPUT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Unavailable)?;
    Provision::parse(&bytes)
}

impl Provision {
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_INPUT {
            return Err(Unavailable);
        }
        let Value::Object(fields) = json::parse(bytes, Limits::WIRE).map_err(|_| Unavailable)?
        else {
            return Err(Unavailable);
        };
        let mut parts = Vec::new();
        let mut card = None;
        let mut ca = None;
        for (name, value) in fields {
            match (name.as_str(), value) {
                ("peerRecipientCard", Value::String(value)) if value.len() == CARD_BODY_LEN => {
                    let mut document = [b'\n'; CARD_DOCUMENT_LEN];
                    document[..CARD_BODY_LEN].copy_from_slice(value.as_bytes());
                    card = Some(document);
                }
                ("caDerHex", Value::String(value)) => {
                    let (pairs, tail) = value.as_bytes().as_chunks::<2>();
                    if !(1..=MAX_CA).contains(&pairs.len()) || !tail.is_empty() {
                        return Err(Unavailable);
                    }
                    ca = Some(
                        pairs
                            .iter()
                            .map(|pair| {
                                let text = std::str::from_utf8(pair).map_err(|_| Unavailable)?;
                                let [byte] = unhex(text).map_err(|_| Unavailable)?;
                                Ok(byte)
                            })
                            .collect::<Result<Vec<_>>>()?,
                    );
                }
                (_, value) => parts.push((name, value)),
            }
        }
        Ok(Self {
            service: ServiceConfig::from_fields(parts)?,
            card: card.ok_or(Unavailable)?,
            ca,
        })
    }

    fn apply(&self, pairing: &Path) -> Result<()> {
        let (directory, uid) = open_private_root(pairing).map_err(|_| Unavailable)?;
        directory.try_lock().map_err(|_| Unavailable)?;
        let (local, peer) = paired_identities(pairing)?;
        let recipient = shared::verify_recipient_card(&self.card, &local.public, &peer)?;
        if x25519::shared_secret(&[42; 32], &recipient).is_none() {
            return Err(Unavailable);
        }
        self.service.validate(self.ca.as_deref())?;
        verify_directory(pairing, uid, &directory).map_err(|_| Unavailable)?;
        self.publish(pairing)
    }

    fn publish(&self, pairing: &Path) -> Result<()> {
        let service = self.service.encode()?;
        let service_ready = existing(pairing, SERVICE, MAX_SERVICE, |bytes| {
            ServiceConfig::parse(bytes).is_ok_and(|config| config == self.service)
        })?;
        let ca_ready = existing(pairing, SERVICE_CA, MAX_CA, |bytes| {
            self.ca.as_deref() == Some(bytes)
        })?;
        let card_ready = existing(pairing, PEER_CARD, CARD_DOCUMENT_LEN, |bytes| {
            bytes.strip_suffix(b"\n").unwrap_or(bytes) == &self.card[..CARD_BODY_LEN]
        })?;

        if let Some(ca) = &self.ca
            && !ca_ready
        {
            publish_private_new(pairing, SERVICE_CA, ca).map_err(|_| Unavailable)?;
        }
        if !card_ready {
            publish_private_new(pairing, PEER_CARD, &self.card).map_err(|_| Unavailable)?;
        }
        // Readers only activate an explicit service; an interrupted setup can
        // resume its CA and card using the same input.
        if !service_ready {
            publish_private_new(pairing, SERVICE, &service).map_err(|_| Unavailable)?;
        }
        Ok(())
    }
}

fn existing(
    pairing: &Path,
    name: &str,
    limit: usize,
    matches: impl FnOnce(&[u8]) -> bool,
) -> Result<bool> {
    verify_private_published(pairing, name, limit, |bytes| {
        matches(bytes)
            .then_some(())
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    })
    .map_err(|_| Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hash::sha256, test_fixture::ScratchDirectory, wallet_state::hex};
    use std::fs;

    #[test]
    fn publication_checks_conflicts_before_resuming_a_partial_configuration() {
        let pairing = ScratchDirectory::new("olivine-provision");
        let url = format!("https://relay.example/v1/pairing/{}", "ab".repeat(32));
        // Exercise only retained-file ordering here. The command validates the
        // signed card and DER trust input before calling this writer.
        let der = b"scope fixture";
        let pin = hex(&sha256(der));
        let card = "21".repeat(RECIPIENT_CARD_LEN);
        let input = format!(
            r#"{{"url":"{url}","caSha256":"{pin}","caDerHex":"{}","peerRecipientCard":"{card}"}}"#,
            hex(der)
        );
        let duplicate = input.replacen(r#""url":"#, &format!(r#""url":"{url}","url":"#), 1);
        assert!(Provision::parse(duplicate.as_bytes()).is_err());
        let required = Provision::parse(input.as_bytes()).unwrap();

        publish_private_new(&pairing.0, PEER_CARD, b"conflicting existing card").unwrap();
        assert_eq!(required.publish(&pairing.0), Err(Unavailable));
        assert!(!pairing.path(SERVICE_CA).exists());
        assert!(!pairing.path(SERVICE).exists());

        let restart = ScratchDirectory::new("olivine-provision-retry");
        publish_private_new(&restart.0, SERVICE_CA, der).unwrap();
        required.publish(&restart.0).unwrap();
        required.publish(&restart.0).unwrap();
        assert_eq!(fs::read(restart.path(PEER_CARD)).unwrap(), required.card);

        let manual = ScratchDirectory::new("olivine-provision-legacy");
        let config = format!("{{\n  \"caSha256\": \"{pin}\",\n  \"url\": \"{url}\"\n}}\n");
        publish_private_new(&manual.0, SERVICE, config.as_bytes()).unwrap();
        publish_private_new(&manual.0, SERVICE_CA, der).unwrap();
        publish_private_new(&manual.0, PEER_CARD, card.as_bytes()).unwrap();
        required.publish(&manual.0).unwrap();
        assert_eq!(fs::read(manual.path(SERVICE)).unwrap(), config.as_bytes());
        assert_eq!(fs::read(manual.path(PEER_CARD)).unwrap(), card.as_bytes());
    }
}
