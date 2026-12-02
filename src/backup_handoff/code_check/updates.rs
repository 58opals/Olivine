//! Ordered delivery of signed permission reports and payment receipts.

#[cfg(target_os = "macos")]
use super::super::match_monitor_request;
use super::super::{
    Identity, WORDS_REQUEST_LEN,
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
    wallet::monitor::{GrantStatus, Payment, Permissions},
    wallet_disk::{
        PrivateStateFile, publish_private_new, read_private_bounded, read_private_fixed,
        verify_private_published,
    },
    wallet_state::hex,
};
use std::{
    collections::HashSet,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::Mutex,
};

const UPDATE_DOMAIN: &[u8] = b"olivine/backup-handoff/monitor-update/v1\0";
const PREFIX_LEN: usize = 3;
const MAX_RECORD: usize = MONITOR_BUNDLE_LEN - PREFIX_LEN;
const CACHE_LEN: usize = 32 + MONITOR_LEN;
const QUEUE: &str = "automatic-monitor-update";
const REVOCATION: &str = "automatic-monitor-revocation";
const STAMP_LEN: usize = 15;
const QUEUE_LIMIT: usize = 8 + STAMP_LEN + MONITOR_BUNDLE_LEN;
const REVOCATION_LEN: usize = 8 + MONITOR_BUNDLE_LEN;
const REFRESH_REPORT_SECONDS: u64 = 12 * 60 * 60;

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
    let sender = MonitorUpdateSender::open(pairing, original_offer)?;
    let bytes = read_owner_selected(record, MAX_RECORD)?;
    let update = MonitorUpdate::verify(kind, sender.offer(), &bytes)?;
    let packet = {
        let (_, queue) = sender.queue()?;
        if queue
            .pending
            .as_ref()
            .is_some_and(|(pending, _)| pending.0 == slot.0)
        {
            return Err(Unavailable);
        }
        sender.seal(slot, &update.pack())?
    };
    sender.deliver(slot, &packet)
}

pub(crate) enum MonitorStage {
    Staged,
    AlreadyObserved,
    Pending,
}

pub(crate) struct MonitorUpdateSender {
    pairing: PathBuf,
    source: Identity,
    owner: [u8; 33],
    recipient: [u8; 32],
    offer: Offer,
    offer_digest: [u8; 32],
    request: [u8; WORDS_REQUEST_LEN],
    delivered: Mutex<HashSet<[u8; 16]>>,
}

struct Queue {
    completed: u64,
    report: [u8; STAMP_LEN],
    pending: Option<(Slot, [u8; MONITOR_BUNDLE_LEN])>,
}

impl Queue {
    fn report_time(&self) -> u64 {
        u64::from_be_bytes(self.report[..8].try_into().unwrap())
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let (sequence, rest) = bytes.split_first_chunk::<8>().ok_or(Unavailable)?;
        let (report, rest) = rest.split_first_chunk::<STAMP_LEN>().ok_or(Unavailable)?;
        let sequence = u64::from_be_bytes(*sequence);
        let (completed, pending) = if rest.is_empty() {
            (sequence, None)
        } else {
            let slot = Slot::new(sequence)?;
            (
                sequence - 1,
                Some((slot, rest.try_into().map_err(|_| Unavailable)?)),
            )
        };
        Ok(Self {
            completed,
            report: *report,
            pending,
        })
    }

    fn store(&self, file: &mut PrivateStateFile) -> Result<()> {
        let sequence = self
            .pending
            .as_ref()
            .map_or(self.completed, |(slot, _)| slot.0);
        let mut bytes = sequence.to_be_bytes().to_vec();
        bytes.extend(self.report);
        if let Some((_, bundle)) = &self.pending {
            bytes.extend_from_slice(bundle);
        }
        file.publish(&bytes).map_err(|_| Unavailable)
    }
}

fn permission_stamp(report: Permissions) -> [u8; STAMP_LEN] {
    let mut bytes = [0; STAMP_LEN];
    bytes[..8].copy_from_slice(&report.reported_at.to_be_bytes());
    bytes[8] = report.status as u8;
    bytes[9] = report.policy as u8;
    bytes[10..14].copy_from_slice(&report.capabilities.to_be_bytes());
    bytes[14] = report.review.map_or(0, |preference| preference as u8);
    bytes
}

impl MonitorUpdateSender {
    pub(crate) fn open(pairing: &Path, original_offer: &Path) -> Result<Self> {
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
        Ok(Self {
            pairing: pairing.to_owned(),
            source,
            owner,
            recipient,
            offer_digest: sha256(enrollment.offer.bytes()),
            offer: enrollment.offer,
            request: enrollment.request,
            delivered: Mutex::default(),
        })
    }

    pub(crate) fn offer(&self) -> &Offer {
        &self.offer
    }

    fn queue(&self) -> Result<(PrivateStateFile, Queue)> {
        let file = PrivateStateFile::open(&self.pairing.join(QUEUE)).map_err(|_| Unavailable)?;
        let queue = match file.read_bounded(QUEUE_LIMIT).map_err(|_| Unavailable)? {
            Some(bytes) => Queue::decode(&bytes)?,
            None => self.empty_queue(),
        };
        Ok((file, queue))
    }

    fn empty_queue(&self) -> Queue {
        Queue {
            completed: 0,
            report: self
                .offer
                .permissions
                .map_or([0; STAMP_LEN], permission_stamp),
            pending: None,
        }
    }

    pub(crate) fn has_pending(&self) -> bool {
        let queue = match read_private_bounded(&self.pairing, QUEUE, QUEUE_LIMIT) {
            Ok(bytes) => Queue::decode(&bytes),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(self.empty_queue()),
            Err(_) => Err(Unavailable),
        };
        queue.map_or(true, |queue| {
            queue.pending.is_some()
                || self
                    .deliverable_revocation(&queue)
                    .map_or(true, |item| item.is_some())
        })
    }

    fn receipt_name(id: [u8; 16]) -> String {
        format!("delivered-monitor-payment-{}", hex(&id))
    }

    pub(crate) fn payment_seen(&self, id: [u8; 16]) -> bool {
        if self
            .delivered
            .lock()
            .is_ok_and(|delivered| delivered.contains(&id))
        {
            return true;
        }
        read_private_fixed::<32>(&self.pairing, &Self::receipt_name(id)).is_ok_and(|digest| {
            if digest != self.offer_digest {
                return false;
            }
            if let Ok(mut delivered) = self.delivered.lock() {
                delivered.insert(id);
            }
            true
        })
    }

    fn next_slot(&self, completed: u64) -> Result<Slot> {
        let mut sequence = completed;
        loop {
            sequence = sequence.checked_add(1).ok_or(Unavailable)?;
            let slot = Slot(sequence);
            match read_private_fixed::<CACHE_LEN>(&self.pairing, &slot.cache_name()) {
                Ok(cached) if slot.acknowledged(&self.pairing, &sha256(&cached[32..]))? => {}
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(slot),
                _ => return Err(Unavailable),
            }
        }
    }

    pub(crate) fn stage_permissions(&self, report: Permissions) -> Result<MonitorStage> {
        let (mut file, mut queue) = self.queue()?;
        let next = permission_stamp(report);
        let last_time = queue.report_time();
        let revokes =
            report.status == GrantStatus::Revoked && queue.report[8] != GrantStatus::Revoked as u8;
        if report.reported_at < last_time
            || (queue.report[8] == GrantStatus::Revoked as u8
                && report.status != GrantStatus::Revoked)
            || (next[8..] == queue.report[8..]
                && report.reported_at - last_time < REFRESH_REPORT_SECONDS)
        {
            return Ok(MonitorStage::AlreadyObserved);
        }
        if (!revokes && report.reported_at == last_time) || queue.pending.is_some() {
            return Ok(MonitorStage::Pending);
        }
        let update =
            MonitorUpdate::Permissions(self.offer.sign_permissions(&self.source, report)?).pack();
        queue.pending = Some((self.next_slot(queue.completed)?, update));
        queue.store(&mut file)?;
        Ok(MonitorStage::Staged)
    }

    /// Leave a terminal observation even while an older slot is in flight.
    /// The terminal record joins the consecutive stream after the older ACK.
    pub(crate) fn note_revocation(&self, report: Permissions) -> Result<()> {
        if report.status != GrantStatus::Revoked {
            return Ok(());
        }
        if self.revocation()?.is_none() {
            let update =
                MonitorUpdate::Permissions(self.offer.sign_permissions(&self.source, report)?)
                    .pack();
            let mut bytes = report.reported_at.to_be_bytes().to_vec();
            bytes.extend_from_slice(&update);
            if publish_private_new(&self.pairing, REVOCATION, &bytes).is_err()
                && self.revocation()?.is_none()
            {
                return Err(Unavailable);
            }
        }
        Ok(())
    }

    fn revocation(&self) -> Result<Option<[u8; REVOCATION_LEN]>> {
        match read_private_fixed(&self.pairing, REVOCATION) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(_) => Err(Unavailable),
        }
    }

    fn deliverable_revocation(&self, queue: &Queue) -> Result<Option<[u8; MONITOR_BUNDLE_LEN]>> {
        if queue.report[8] == GrantStatus::Revoked as u8 {
            return Ok(None);
        }
        // A restarted clock can trail the last signed observation while still
        // meeting the wallet effect floor. Observe the terminal grant again
        // once the authority's real clock catches up.
        Ok(self.revocation()?.and_then(|bytes| {
            let (time, bundle) = bytes.split_first_chunk::<8>().unwrap();
            (u64::from_be_bytes(*time) >= queue.report_time()).then(|| bundle.try_into().unwrap())
        }))
    }

    pub(crate) fn stage_receipt(&self, id: [u8; 16], payment: &Payment) -> Result<MonitorStage> {
        let (mut file, mut queue) = self.queue()?;
        if queue.pending.is_some() {
            return Ok(MonitorStage::Pending);
        }
        if self.payment_seen(id) {
            return Ok(MonitorStage::AlreadyObserved);
        }
        let slot = self.next_slot(queue.completed)?;
        let receipt = self.offer.sign_receipt(&self.source, id, payment)?;
        queue.pending = Some((slot, MonitorUpdate::Receipt(receipt).pack()));
        queue.store(&mut file)?;
        Ok(MonitorStage::Staged)
    }

    fn seal(&self, slot: Slot, bundle: &[u8; MONITOR_BUNDLE_LEN]) -> Result<[u8; MONITOR_LEN]> {
        slot.require_previous_ack(&self.pairing)?;
        envelope::monitor_update(slot.binding(&self.offer, &self.request), &slot.cache_name())
            .retain(
                &self.pairing,
                &self.source,
                &self.owner,
                &self.recipient,
                bundle,
            )
    }

    fn deliver(&self, slot: Slot, packet: &[u8; MONITOR_LEN]) -> Result<()> {
        let digest = sha256(packet);
        if !slot.acknowledged(&self.pairing, &digest)? {
            let service = Service::load(&self.pairing)?;
            service.submit(&service.route(&slot.route())?, packet)?;
            slot.acknowledge(&self.pairing, &digest)?;
        }
        Ok(())
    }

    pub(crate) fn drain_one(&self) -> Result<bool> {
        let (slot, bundle) = {
            let (mut file, mut queue) = self.queue()?;
            if queue.pending.is_none()
                && let Some(bundle) = self.deliverable_revocation(&queue)?
            {
                queue.pending = Some((self.next_slot(queue.completed)?, bundle));
                queue.store(&mut file)?;
            }
            let Some(pending) = queue.pending else {
                return Ok(false);
            };
            pending
        };
        let update = MonitorUpdate::unpack(&self.offer, &bundle)?;
        let packet = self.seal(slot, &bundle)?;
        self.deliver(slot, &packet)?;
        let (mut file, mut queue) = self.queue()?;
        if queue.completed >= slot.0 {
            return Ok(true);
        }
        if queue.pending.as_ref().map(|(slot, _)| slot.0) != Some(slot.0) {
            return Err(Unavailable);
        }
        match update {
            MonitorUpdate::Permissions(bytes) => {
                let report = Offer::verify(&bytes, &self.offer.source_pin)?
                    .permissions
                    .ok_or(Unavailable)?;
                queue.report = permission_stamp(report);
            }
            MonitorUpdate::Receipt(receipt) => {
                if publish_private_new(
                    &self.pairing,
                    &Self::receipt_name(receipt.operation_id),
                    &self.offer_digest,
                )
                .is_err()
                    && !self.payment_seen(receipt.operation_id)
                {
                    return Err(Unavailable);
                }
            }
        }
        queue.completed = slot.0;
        queue.pending = None;
        queue.store(&mut file)?;
        Ok(true)
    }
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
        let payment = Payment {
            txid: [8; 32],
            recipient: "bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvqcw003ap".into(),
            amount_sat: 1000,
            fee_sat: 219,
        };
        monitor::export_receipt(&pairing, &receipts, &original.offer, [7; 16], &payment).unwrap();
        let receipt_path = receipts.join(monitor::RECEIPT_FILE);
        let receipt = fs::read(&receipt_path).unwrap();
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

        let original_path = scratch.path("original").join(monitor::OFFER_FILE);
        let open = || MonitorUpdateSender::open(&pairing, &original_path).unwrap();
        let sender = open();
        assert!(matches!(
            sender.stage_permissions(later.offer.permissions.unwrap()),
            Ok(MonitorStage::Pending)
        ));
        assert!(matches!(
            sender.stage_receipt([7; 16], &payment),
            Ok(MonitorStage::Staged)
        ));
        let bundle = receipt.pack();
        let packet = sender.seal(second, &bundle).unwrap();
        assert!(
            publish_monitor_update_https(
                &pairing,
                &original_path,
                2,
                MonitorUpdateKind::Receipt,
                &receipt_path
            )
            .is_err()
        );

        let sender = open();
        let mut revoked = original.offer.permissions.unwrap();
        revoked.status = GrantStatus::Revoked;
        revoked.capabilities = 0;
        revoked.reported_at -= 1;
        {
            let (_lock, _) = sender.queue().unwrap();
            sender.note_revocation(revoked).unwrap();
        }
        assert!(sender.has_pending());
        assert_eq!(packet, sender.seal(second, &bundle).unwrap());
        second.acknowledge(&pairing, &sha256(&packet)).unwrap();
        assert!(sender.drain_one().unwrap());
        assert!(open().payment_seen([7; 16]));
        assert!(!sender.has_pending());
        assert!(!sender.drain_one().unwrap());
        // The retained terminal intent predates the last signed report. Keep
        // the slot unused until the authority can observe it at a valid time.
        revoked.reported_at += 1;
        assert!(matches!(
            sender.stage_permissions(revoked),
            Ok(MonitorStage::Staged)
        ));
        assert!(sender.has_pending());

        // The absent service leaves slot three retained and ready to retry.
        assert!(sender.drain_one().is_err());
        let (_, terminal) = sender.queue().unwrap().1.pending.unwrap();
        let third = Slot::new(3).unwrap();
        let encrypted = sender.seal(third, &terminal).unwrap();
        third.acknowledge(&pairing, &sha256(&encrypted)).unwrap();
        let sender = open();
        assert!(sender.drain_one().unwrap());
        assert!(!sender.has_pending());
        assert!(matches!(
            sender.stage_receipt([7; 16], &payment),
            Ok(MonitorStage::AlreadyObserved)
        ));
        let mut active = later.offer.permissions.unwrap();
        active.reported_at += 1;
        assert!(matches!(
            sender.stage_permissions(active),
            Ok(MonitorStage::AlreadyObserved)
        ));
    }
}
