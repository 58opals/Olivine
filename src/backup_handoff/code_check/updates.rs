//! Ordered delivery of signed permission reports and payment receipts.

#[cfg(target_os = "macos")]
use super::super::match_monitor_request;
use super::super::{
    monitor::{Offer, Receipt},
    read_owner_selected,
};
#[cfg(target_os = "macos")]
use super::recipient_secret;
use super::{
    Result, Unavailable,
    delivery::{PEER_CARD, Service, monitor_enrollment},
    envelope::{self, MONITOR_BUNDLE_LEN, MONITOR_LEN},
    paired_identities, shared,
};
use crate::{
    hash::{Sha256, sha256},
    wallet_disk::{publish_private_new, read_private_fixed, verify_private_published},
};
use std::{io::ErrorKind, path::Path};

const UPDATE_DOMAIN: &[u8] = b"olivine/backup-handoff/monitor-update/v1\0";
const PREFIX_LEN: usize = 3;
const MAX_RECORD: usize = MONITOR_BUNDLE_LEN - PREFIX_LEN;
const CACHE_LEN: usize = 32 + MONITOR_LEN;

#[derive(Clone, Copy)]
pub enum MonitorUpdateKind {
    Permissions = 1,
    Receipt = 2,
}

pub(crate) enum MonitorUpdate {
    Permissions(Vec<u8>),
    Receipt(Receipt),
}

impl MonitorUpdate {
    fn verify(kind: MonitorUpdateKind, original: &Offer, bytes: &[u8]) -> Result<Self> {
        match kind {
            MonitorUpdateKind::Permissions => {
                let updated = Offer::verify(bytes, &original.source_pin)?;
                if !original.same_account(&updated) || updated.permissions.is_none() {
                    return Err(Unavailable);
                }
                Ok(Self::Permissions(bytes.to_vec()))
            }
            MonitorUpdateKind::Receipt => Ok(Self::Receipt(original.verify_receipt(bytes)?)),
        }
    }

    fn pack(&self) -> [u8; MONITOR_BUNDLE_LEN] {
        let (kind, bytes) = match self {
            Self::Permissions(bytes) => (MonitorUpdateKind::Permissions, bytes.as_slice()),
            Self::Receipt(receipt) => (MonitorUpdateKind::Receipt, receipt.bytes()),
        };
        let mut bundle = [0; MONITOR_BUNDLE_LEN];
        bundle[0] = kind as u8;
        bundle[1..PREFIX_LEN].copy_from_slice(&(bytes.len() as u16).to_be_bytes());
        bundle[PREFIX_LEN..][..bytes.len()].copy_from_slice(bytes);
        bundle
    }

    #[cfg(any(target_os = "macos", test))]
    fn unpack(original: &Offer, bundle: &[u8; MONITOR_BUNDLE_LEN]) -> Result<Self> {
        let kind = match bundle[0] {
            1 => MonitorUpdateKind::Permissions,
            2 => MonitorUpdateKind::Receipt,
            _ => return Err(Unavailable),
        };
        let size = usize::from(u16::from_be_bytes([bundle[1], bundle[2]]));
        if !(1..=MAX_RECORD).contains(&size) {
            return Err(Unavailable);
        }
        let (record, padding) = bundle[PREFIX_LEN..].split_at(size);
        if padding.iter().any(|&byte| byte != 0) {
            return Err(Unavailable);
        }
        Self::verify(kind, original, record)
    }
}

#[derive(Clone, Copy)]
struct Slot(u64);

impl Slot {
    fn new(sequence: u64) -> Result<Self> {
        (sequence != 0).then_some(Self(sequence)).ok_or(Unavailable)
    }

    fn route(self) -> String {
        format!("monitor-updates/{:016x}", self.0)
    }

    fn cache_name(self) -> String {
        format!("sealed-monitor-update-{:016x}", self.0)
    }

    fn acknowledgment(self) -> String {
        format!("acked-monitor-update-{:016x}", self.0)
    }

    fn binding(self, original: &Offer, request: &[u8]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(UPDATE_DOMAIN);
        hash.update(&sha256(original.bytes()));
        hash.update(&sha256(request));
        hash.update(&self.0.to_be_bytes());
        hash.finalize()
    }

    fn require_previous_ack(self, pairing: &Path) -> Result<()> {
        if self.0 == 1 {
            return Ok(());
        }
        let previous = Self(self.0 - 1);
        let cached = read_private_fixed::<CACHE_LEN>(pairing, &previous.cache_name())
            .map_err(|_| Unavailable)?;
        if !previous.acknowledged(pairing, &sha256(&cached[32..]))? {
            return Err(Unavailable);
        }
        Ok(())
    }

    fn acknowledged(self, pairing: &Path, expected: &[u8; 32]) -> Result<bool> {
        verify_private_published(pairing, &self.acknowledgment(), expected.len(), |bytes| {
            if bytes == expected {
                Ok(())
            } else {
                Err(ErrorKind::InvalidData.into())
            }
        })
        .map_err(|_| Unavailable)
    }

    fn acknowledge(self, pairing: &Path, digest: &[u8; 32]) -> Result<()> {
        if publish_private_new(pairing, &self.acknowledgment(), digest).is_err()
            && !self.acknowledged(pairing, digest)?
        {
            return Err(Unavailable);
        }
        Ok(())
    }
}

/// Publish a consecutive monitor update for the exact retained enrollment.
pub fn publish_monitor_update_https(
    pairing: &Path,
    original_offer: &Path,
    sequence: u64,
    kind: MonitorUpdateKind,
    record: &Path,
) -> Result<()> {
    let slot = Slot::new(sequence)?;
    let (source, owner) = paired_identities(pairing)?;
    let recipient = shared::card_recipient(&pairing.join(PEER_CARD), &source.public, &owner)?;
    let enrollment = monitor_enrollment(pairing, original_offer, &source.public, &owner)?;
    envelope::MONITOR.require_retained(
        pairing,
        &source.public,
        &owner,
        &recipient,
        &enrollment.bundle,
    )?;
    let bytes = read_owner_selected(record, MAX_RECORD)?;
    let update = MonitorUpdate::verify(kind, &enrollment.offer, &bytes)?;
    slot.require_previous_ack(pairing)?;

    let service = Service::load(pairing)?;
    let endpoint = service.route(&slot.route())?;
    let cache_name = slot.cache_name();
    let packet = envelope::monitor_update(
        slot.binding(&enrollment.offer, &enrollment.request),
        &cache_name,
    )
    .retain(pairing, &source, &owner, &recipient, &update.pack())?;
    let digest = sha256(&packet);
    if !slot.acknowledged(pairing, &digest)? {
        service.submit(&endpoint, &packet)?;
        slot.acknowledge(pairing, &digest)?;
    }
    Ok(())
}

/// Receive only the next update signed for the exact enrolled offer and request.
#[cfg(target_os = "macos")]
pub(crate) fn receive_monitor_update_https(
    pairing: &Path,
    original: &Offer,
    words_request: &[u8],
    sequence: u64,
) -> Result<MonitorUpdate> {
    let slot = Slot::new(sequence)?;
    let (owner, source) = paired_identities(pairing)?;
    if source != original.source_pin {
        return Err(Unavailable);
    }
    match_monitor_request(words_request, &source, &owner.public, original)?;
    let secret = recipient_secret(pairing)?;
    let service = Service::load(pairing)?;
    let packet = service.receive(&service.route(&slot.route())?)?;
    let bundle =
        envelope::monitor_update(slot.binding(original, words_request), &slot.cache_name())
            .open(&packet, &owner, &source, &secret)?;
    MonitorUpdate::unpack(original, bundle.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authority::Policy,
        backup_handoff::{
            Binding, Identity, InvitationId, SignedRequest, WORDS_REQUEST, create_identity, hpke,
            monitor, pin_peer,
        },
        bip32::Seed,
        contextual::Profile,
        test_fixture::ScratchDirectory,
        wallet::{
            Secret,
            monitor::{Account, GrantStatus, Payment, Permissions, ReviewPreference},
        },
        wallet_state::{hex, unhex},
    };
    use std::{fs, os::unix::fs::DirBuilderExt};

    #[test]
    fn exact_enrollment_orders_immutable_authenticated_updates() {
        let scratch = ScratchDirectory::new("olivine-ordered-updates");
        let directory = |name| {
            let path = scratch.path(name);
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            path
        };
        let pairing = directory("source");
        let source = create_identity(&pairing).unwrap();
        let source_identity = Identity::load(&pairing).unwrap();
        let owner = Identity::from_secret(Secret::from_bytes([11; 32])).unwrap();
        pin_peer(&pairing, owner.public).unwrap();
        let owner_secret = Secret::from_bytes([12; 32]);
        let recipient = hpke::public_key(owner_secret.as_bytes());
        let owner_card = super::super::super::proof::RecipientCard::sign(
            recipient,
            owner.secret.as_bytes(),
            &source,
            &owner.public,
        )
        .unwrap();
        publish_private_new(
            &pairing,
            PEER_CARD,
            format!("{}\n", hex(&owner_card.encode())).as_bytes(),
        )
        .unwrap();

        let profile = Profile::Chipnet;
        let (path, key) = Seed::Raw(std::array::from_fn(|i| i as u8))
            .public_account(true)
            .unwrap();
        let mut account = Account {
            wallet_id: [1; 16],
            account_id: [2; 16],
            generation: [3; 16],
            operation_id: [4; 16],
            child_index: 0,
            address_hash: unhex("a5ef72f023487561f3611a3e8d002689547e7c73").unwrap(),
            path,
            key,
            history_start: Some(profile.checkpoint_height()),
            principal: Some([5; 16]),
            permissions: Some(Permissions {
                reported_at: 100,
                policy: Policy::ApprovalRequired,
                status: GrantStatus::Active,
                capabilities: 5,
                review: Some(ReviewPreference::Ask),
            }),
        };
        let binding = Binding {
            profile,
            wallet_id: account.wallet_id,
            account_id: account.account_id,
            operation_id: account.operation_id,
            child_index: account.child_index,
            address_hash: account.address_hash,
            package_sha256: [0; 32],
        };
        let request = SignedRequest::sign_words(
            InvitationId::new([6; 32]).unwrap(),
            binding,
            source_identity.secret.as_bytes(),
            &source,
            &owner.public,
        )
        .unwrap()
        .encode();
        publish_private_new(&pairing, WORDS_REQUEST, &request).unwrap();
        let export = |name, account: &Account| {
            let outbox = directory(name);
            monitor::export(
                &pairing,
                &outbox,
                profile,
                "Fixture",
                Some("mcp"),
                (3, 1),
                account,
            )
            .unwrap();
            monitor_enrollment(
                &pairing,
                &outbox.join(monitor::OFFER_FILE),
                &source,
                &owner.public,
            )
            .unwrap()
        };
        let original = export("original", &account);
        account.permissions.as_mut().unwrap().review = Some(ReviewPreference::Default);
        let later = export("later", &account);
        assert!(original.offer.same_account(&later.offer));

        envelope::MONITOR
            .retain(
                &pairing,
                &source_identity,
                &owner.public,
                &recipient,
                &original.bundle,
            )
            .unwrap();
        assert!(
            envelope::MONITOR
                .require_retained(&pairing, &source, &owner.public, &recipient, &later.bundle)
                .is_err()
        );
        let update = MonitorUpdate::verify(
            MonitorUpdateKind::Permissions,
            &original.offer,
            later.offer.bytes(),
        )
        .unwrap();
        let first = Slot::new(1).unwrap();
        let second = Slot::new(2).unwrap();
        assert!(Slot::new(0).is_err());
        assert_eq!(first.route(), "monitor-updates/0000000000000001");
        assert!(second.require_previous_ack(&pairing).is_err());
        let name = first.cache_name();
        let packet = envelope::monitor_update(first.binding(&original.offer, &request), &name);
        let retain = || {
            packet.retain(
                &pairing,
                &source_identity,
                &owner.public,
                &recipient,
                &update.pack(),
            )
        };
        let sealed = retain().unwrap();
        assert_eq!(sealed.len(), 4096);
        assert_eq!(sealed, retain().unwrap());
        assert!(second.require_previous_ack(&pairing).is_err());
        for other_binding in [
            second.binding(&original.offer, &request),
            first.binding(&later.offer, &request),
            first.binding(&original.offer, &request[..request.len() - 1]),
        ] {
            assert!(
                envelope::monitor_update(other_binding, &name)
                    .open(&sealed, &owner, &source, &owner_secret)
                    .is_err()
            );
        }
        let opened = packet
            .open(&sealed, &owner, &source, &owner_secret)
            .unwrap();
        assert!(matches!(
            MonitorUpdate::unpack(&original.offer, opened.as_bytes()),
            Ok(MonitorUpdate::Permissions(ref bytes)) if bytes == later.offer.bytes()
        ));
        let mut invalid_padding = *opened.as_bytes();
        invalid_padding[MONITOR_BUNDLE_LEN - 1] = 1;
        assert!(MonitorUpdate::unpack(&original.offer, &invalid_padding).is_err());

        let receipts = directory("receipts");
        monitor::export_receipt(
            &pairing,
            &receipts,
            &original.offer,
            [7; 16],
            &Payment {
                txid: [8; 32],
                recipient: "bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvqcw003ap".into(),
                amount_sat: 1000,
                fee_sat: 219,
            },
        )
        .unwrap();
        let receipt = fs::read(receipts.join(monitor::RECEIPT_FILE)).unwrap();
        let receipt =
            MonitorUpdate::verify(MonitorUpdateKind::Receipt, &original.offer, &receipt).unwrap();
        assert!(matches!(
            MonitorUpdate::unpack(&original.offer, &receipt.pack()),
            Ok(MonitorUpdate::Receipt(ref receipt)) if receipt.txid == [8; 32]
        ));
        assert!(MonitorUpdate::unpack(&later.offer, &receipt.pack()).is_err());
        assert!(
            packet
                .retain(
                    &pairing,
                    &source_identity,
                    &owner.public,
                    &recipient,
                    &receipt.pack()
                )
                .is_err()
        );

        first.acknowledge(&pairing, &sha256(&sealed)).unwrap();
        second.require_previous_ack(&pairing).unwrap();
        assert!(first.acknowledged(&pairing, &[0; 32]).is_err());
    }
}
