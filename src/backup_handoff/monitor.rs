//! Installation-signed public account offers and payment receipts.

#[cfg(target_os = "macos")]
use super::PEER;
use super::{Identity, Result, Unavailable, disjoint, establish};
#[cfg(target_os = "macos")]
use crate::bip32::Seed;
#[cfg(target_os = "macos")]
use crate::wallet_disk::read_private_fixed;
use crate::{
    authority::Policy,
    bip32::{AccountPath, PublicKey},
    cashaddr,
    contextual::Profile,
    hash::{Sha256, sha256},
    runtime_client::CredentialName,
    schnorr,
    transaction::MAX_MONEY,
    wallet::monitor::{Account, GrantStatus, Payment, Permissions, ReviewPreference},
    wallet_disk::read_private_bounded,
    wallet_scan::RECOVERY_BRANCH_LIMIT,
    wallet_state::address_network,
    wire_cursor::{SliceCursor, SliceError},
};
use std::{io::ErrorKind, ops::Range, path::Path};

const OFFER_V1_DOMAIN: &[u8] = b"olivine/hd-monitor/offer/v1\0";
const OFFER_V2_DOMAIN: &[u8] = b"olivine/hd-monitor/offer/v2\0";
const LOCAL_OFFER_DOMAIN: &[u8] = b"olivine/local-monitor/offer/v1\0";
const LOCAL_OFFER: u8 = 3;
const LOCAL_BIRTH_OFFER_DOMAIN: &[u8] = b"olivine/local-monitor/offer/v2\0";
const LOCAL_BIRTH_OFFER: u8 = 4;
const RECEIPT_DOMAIN: &[u8] = b"olivine/hd-monitor/payment-receipt/v1\0";
const SIGNATURE_LEN: usize = 64;
const MAX_OFFER: usize = 4096;
const MAX_RECEIPT: usize = 256;
const MAX_INSTALLATION: usize = 80;
#[cfg(target_os = "macos")]
const LOCAL_INSTALLATION: &str = "Local Agent Wallet";
pub(crate) const OFFER_FILE: &str = "monitor-offer";
pub(crate) const RECEIPT_FILE: &str = "monitor-receipt";

impl SliceError for super::Error {
    fn truncated() -> Self {
        Unavailable
    }

    fn noncanonical_compact_size() -> Self {
        Unavailable
    }
}

fn digest(domain: &[u8], body: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(body);
    hash.finalize()
}

fn offer_domain(version: u8) -> Result<&'static [u8]> {
    match version {
        1 => Ok(OFFER_V1_DOMAIN),
        2 => Ok(OFFER_V2_DOMAIN),
        LOCAL_OFFER => Ok(LOCAL_OFFER_DOMAIN),
        LOCAL_BIRTH_OFFER => Ok(LOCAL_BIRTH_OFFER_DOMAIN),
        _ => Err(Unavailable),
    }
}

fn offer_version(permissions: Option<Permissions>) -> u8 {
    if permissions.and_then(|report| report.review).is_some() {
        2
    } else {
        1
    }
}

fn append_permissions(body: &mut Vec<u8>, permissions: Option<Permissions>) {
    let Some(report) = permissions else {
        body.extend([0; 14]);
        return;
    };
    body.extend(report.reported_at.to_be_bytes());
    body.push(match report.policy {
        Policy::ApprovalRequired => 1,
        Policy::Autonomous => 2,
    });
    body.push(report.status as u8);
    body.extend(report.capabilities.to_be_bytes());
    if let Some(review) = report.review {
        body.push(review as u8);
    }
}

fn signed(identity: &Identity, domain: &[u8], mut body: Vec<u8>) -> Result<Vec<u8>> {
    let signature = schnorr::sign(identity.secret.as_bytes(), &digest(domain, &body))
        .map_err(|_| Unavailable)?;
    body.extend(signature);
    Ok(body)
}

fn authenticate<'a>(
    bytes: &'a [u8],
    maximum: usize,
    domain: &[u8],
    pin: &[u8; 33],
) -> Result<SliceCursor<'a, super::Error>> {
    if bytes.len() > maximum {
        return Err(Unavailable);
    }
    let signature_offset = bytes.len().checked_sub(SIGNATURE_LEN).ok_or(Unavailable)?;
    let (body, signature) = bytes.split_at(signature_offset);
    schnorr::verify(
        pin,
        &digest(domain, body),
        signature.try_into().map_err(|_| Unavailable)?,
    )
    .map_err(|_| Unavailable)?;
    Ok(SliceCursor::new(body))
}

fn read(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let directory = path.parent().ok_or(Unavailable)?;
    let leaf = path
        .file_name()
        .and_then(|leaf| leaf.to_str())
        .ok_or(Unavailable)?;
    read_private_bounded(directory, leaf, maximum).map_err(|_| Unavailable)
}

fn deliver(directory: &Path, name: &str, bytes: &[u8], maximum: usize) -> Result<()> {
    match read_private_bounded(directory, name, maximum) {
        Ok(existing) if existing == bytes => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => establish(directory, name, bytes),
        _ => Err(Unavailable),
    }
}

pub(crate) fn valid_installation(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_INSTALLATION
        && name.trim() == name
        && !name.chars().any(char::is_control)
}

pub(crate) struct Offer {
    bytes: Vec<u8>,
    pub(crate) source_pin: [u8; 33],
    pub(crate) profile: Profile,
    pub(crate) wallet_id: [u8; 16],
    pub(crate) account_id: [u8; 16],
    pub(crate) generation: [u8; 16],
    pub(crate) operation_id: [u8; 16],
    pub(crate) child_index: u32,
    pub(crate) address_hash: [u8; 20],
    pub(crate) receive_end: u32,
    pub(crate) change_end: u32,
    pub(crate) path: AccountPath,
    account: PublicKey,
    pub(crate) installation: String,
    pub(crate) client: Option<String>,
    pub(crate) permissions: Option<Permissions>,
    permission_bytes: Range<usize>,
    pub(crate) history_start: Option<u32>,
    pub(crate) birth: Option<crate::wallet_scan::ChainPoint>,
    principal: Option<[u8; 16]>,
    credential_generation: Option<u64>,
}

impl Offer {
    pub(crate) fn verify(bytes: &[u8], source_pin: &[u8; 33]) -> Result<Self> {
        if matches!(
            bytes.first().copied(),
            Some(LOCAL_OFFER | LOCAL_BIRTH_OFFER)
        ) {
            return Err(Unavailable);
        }
        Self::verify_catalog(bytes, source_pin)
    }

    pub(crate) fn verify_catalog(bytes: &[u8], source_pin: &[u8; 33]) -> Result<Self> {
        let domain = offer_domain(*bytes.first().ok_or(Unavailable)?)?;
        let mut reader = authenticate(bytes, MAX_OFFER, domain, source_pin)?;
        let body_length = reader.tail().len();
        let version = reader.byte()?;
        let profile = match reader.byte()? {
            1 => Profile::Mainnet,
            2 => Profile::Chipnet,
            _ => return Err(Unavailable),
        };
        let wallet_id = reader.array()?;
        let account_id = reader.array()?;
        let generation = reader.array()?;
        let operation_id = reader.array()?;
        let child_index = u32::from_be_bytes(reader.array()?);
        let address_hash = reader.array()?;
        let receive_end = u32::from_be_bytes(reader.array()?);
        let change_end = u32::from_be_bytes(reader.array()?);
        let start = u32::from_be_bytes(reader.array()?);
        let birth = if version == LOCAL_BIRTH_OFFER {
            let hash = reader.array()?;
            if profile != Profile::Mainnet
                || start <= profile.checkpoint_height()
                || start > i32::MAX as u32
                || hash == [0; 32]
            {
                return Err(Unavailable);
            }
            Some(crate::wallet_scan::ChainPoint {
                height: start,
                hash,
            })
        } else {
            None
        };
        if [wallet_id, account_id, generation, operation_id].contains(&[0; 16])
            || child_index >= receive_end
            || change_end == 0
            || receive_end > RECOVERY_BRANCH_LIMIT
            || change_end > RECOVERY_BRANCH_LIMIT
            || (start != 0 && start < profile.checkpoint_height())
        {
            return Err(Unavailable);
        }
        let account = PublicKey::new(reader.array()?, reader.array()?).map_err(|_| Unavailable)?;
        let principal = reader.array()?;
        let credential_generation = if matches!(version, LOCAL_OFFER | LOCAL_BIRTH_OFFER) {
            let generation = u64::from_be_bytes(reader.array()?);
            if generation == 0 || principal == [0; 16] {
                return Err(Unavailable);
            }
            Some(generation)
        } else {
            None
        };
        let permission_start = body_length - reader.tail().len();
        let reported_at = u64::from_be_bytes(reader.array()?);
        let policy = reader.byte()?;
        let status = reader.byte()?;
        let capabilities = u32::from_be_bytes(reader.array()?);
        let review = if version == 2 {
            Some(ReviewPreference::from_byte(reader.byte()?).ok_or(Unavailable)?)
        } else {
            None
        };
        let permission_end = body_length - reader.tail().len();
        let permissions = match (reported_at, policy, status, capabilities) {
            (0, 0, 0, 0) if review.is_none() => None,
            (reported_at, policy, status, capabilities)
                if principal != [0; 16] && reported_at != 0 && capabilities & !63 == 0 =>
            {
                let policy = match policy {
                    1 => Policy::ApprovalRequired,
                    2 => Policy::Autonomous,
                    _ => return Err(Unavailable),
                };
                let status = GrantStatus::from_byte(status).ok_or(Unavailable)?;
                if !matches!(status, GrantStatus::Active) && capabilities != 0 {
                    return Err(Unavailable);
                }
                Some(Permissions {
                    reported_at,
                    policy,
                    status,
                    capabilities,
                    review,
                })
            }
            _ => return Err(Unavailable),
        };
        let installation_length = usize::from(reader.byte()?);
        let installation =
            std::str::from_utf8(reader.take(installation_length)?).map_err(|_| Unavailable)?;
        let client_length = usize::from(reader.byte()?);
        let client = match client_length {
            0 if principal == [0; 16] => None,
            1.. if principal != [0; 16] => {
                let name =
                    std::str::from_utf8(reader.take(client_length)?).map_err(|_| Unavailable)?;
                CredentialName::new(name.to_owned()).map_err(|_| Unavailable)?;
                Some(name.to_owned())
            }
            _ => return Err(Unavailable),
        };
        let path_text = std::str::from_utf8(reader.tail()).map_err(|_| Unavailable)?;
        let path: AccountPath = path_text.parse().map_err(|_| Unavailable)?;
        let receive = account
            .child(0)
            .and_then(|branch| branch.child(child_index))
            .map_err(|_| Unavailable)?;
        account.child(1).map_err(|_| Unavailable)?;
        if !valid_installation(installation)
            || path.to_string() != path_text
            || cashaddr::hash160(&receive.public_key()) != address_hash
            || (credential_generation.is_some()
                && (!path.isolates_account() || permissions.is_none() || child_index != 0))
        {
            return Err(Unavailable);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            source_pin: *source_pin,
            profile,
            wallet_id,
            account_id,
            generation,
            operation_id,
            child_index,
            address_hash,
            receive_end,
            change_end,
            path,
            account,
            installation: installation.to_owned(),
            client,
            permissions,
            permission_bytes: permission_start..permission_end,
            history_start: (start != 0).then_some(start),
            birth,
            principal: (principal != [0; 16]).then_some(principal),
            credential_generation,
        })
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn is_local(&self) -> bool {
        self.credential_generation.is_some()
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn load(pairing: &Path, offer: &Path, expected_address: &str) -> Result<Self> {
        disjoint(pairing, offer.parent().ok_or(Unavailable)?)?;
        let source = read_private_fixed(pairing, PEER).map_err(|_| Unavailable)?;
        let offer = Self::verify(&read(offer, MAX_OFFER)?, &source)?;
        let expected = cashaddr::decode(address_network(offer.profile), expected_address)
            .map_err(|_| Unavailable)?;
        if expected != offer.address_hash {
            return Err(Unavailable);
        }
        Ok(offer)
    }

    pub(crate) fn for_source(pairing: &Path, offer: &Path) -> Result<Self> {
        disjoint(pairing, offer.parent().ok_or(Unavailable)?)?;
        let identity = Identity::load(pairing)?;
        Self::verify(&read(offer, MAX_OFFER)?, &identity.public)
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn branch(&self, change: bool) -> Result<PublicKey> {
        self.account
            .child(u32::from(change))
            .map_err(|_| Unavailable)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn address(&self, change: bool, index: u32) -> Result<String> {
        let end = if change {
            self.change_end
        } else {
            self.receive_end
        };
        if index >= end {
            return Err(Unavailable);
        }
        let key = self.branch(change)?.child(index).map_err(|_| Unavailable)?;
        Ok(cashaddr::encode(
            address_network(self.profile),
            &cashaddr::hash160(&key.public_key()),
        ))
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn matches_recovery_seed(&self, seed: &Seed) -> bool {
        seed.public_account(self.profile == Profile::Chipnet)
            .is_ok_and(|(path, key)| {
                self.path == path
                    && self.account.public_key() == key.public_key()
                    && self.account.chain_code() == key.chain_code()
            })
    }

    pub(crate) fn principal(&self) -> Result<[u8; 16]> {
        self.principal.ok_or(Unavailable)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn public_account_parts(&self) -> ([u8; 33], [u8; 32]) {
        (self.account.public_key(), self.account.chain_code())
    }

    /// Replace only the permission report on the exact authenticated account.
    pub(super) fn sign_permissions(
        &self,
        source: &Identity,
        permissions: Permissions,
    ) -> Result<Vec<u8>> {
        self.principal()?;
        if source.public != self.source_pin {
            return Err(Unavailable);
        }
        let version = if self.credential_generation.is_some() {
            if permissions.review.is_some() {
                return Err(Unavailable);
            }
            self.bytes[0]
        } else {
            offer_version(Some(permissions))
        };
        let mut body = self.bytes[..self.permission_bytes.start].to_vec();
        body[0] = version;
        append_permissions(&mut body, Some(permissions));
        body.extend(&self.bytes[self.permission_bytes.end..self.bytes.len() - SIGNATURE_LEN]);
        let bytes = signed(source, offer_domain(version)?, body)?;
        Self::verify_catalog(&bytes, &self.source_pin)?;
        Ok(bytes)
    }

    pub(super) fn sign_receipt(
        &self,
        source: &Identity,
        operation_id: [u8; 16],
        payment: &Payment,
    ) -> Result<Receipt> {
        if source.public != self.source_pin {
            return Err(Unavailable);
        }
        let mut body = vec![1];
        body.extend(sha256(self.bytes()));
        body.extend(operation_id);
        body.extend(payment.txid);
        body.extend(payment.amount_sat.to_be_bytes());
        body.extend(payment.fee_sat.to_be_bytes());
        body.extend(payment.recipient.as_bytes());
        let bytes = signed(source, RECEIPT_DOMAIN, body)?;
        let receipt = self.verify_receipt(&bytes)?;
        if receipt.operation_id != operation_id
            || receipt.txid != payment.txid
            || receipt.recipient != payment.recipient
            || receipt.amount_sat != payment.amount_sat
            || receipt.fee_sat != payment.fee_sat
        {
            return Err(Unavailable);
        }
        Ok(receipt)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn load_receipt(&self, file: &Path) -> Result<Receipt> {
        self.verify_receipt(&read(file, MAX_RECEIPT)?)
    }

    pub(crate) fn verify_receipt(&self, bytes: &[u8]) -> Result<Receipt> {
        let mut reader = authenticate(bytes, MAX_RECEIPT, RECEIPT_DOMAIN, &self.source_pin)?;
        if reader.byte()? != 1 || reader.array::<32>()? != sha256(self.bytes()) {
            return Err(Unavailable);
        }
        self.principal()?;
        let operation_id = reader.array()?;
        let txid = reader.array()?;
        let amount_sat = u64::from_be_bytes(reader.array()?);
        let fee_sat = u64::from_be_bytes(reader.array()?);
        let recipient = std::str::from_utf8(reader.tail()).map_err(|_| Unavailable)?;
        if operation_id == [0; 16]
            || txid == [0; 32]
            || amount_sat == 0
            || amount_sat
                .checked_add(fee_sat)
                .is_none_or(|sum| sum > MAX_MONEY)
            || cashaddr::decode(address_network(self.profile), recipient).is_err()
        {
            return Err(Unavailable);
        }
        Ok(Receipt {
            bytes: bytes.to_vec(),
            operation_id,
            txid,
            amount_sat,
            fee_sat,
            recipient: recipient.to_owned(),
        })
    }

    /// The fields that identify the paired account and its installation client.
    pub(crate) fn same_account(&self, other: &Self) -> bool {
        self.source_pin == other.source_pin
            && self.profile == other.profile
            && self.wallet_id == other.wallet_id
            && self.account_id == other.account_id
            && self.generation == other.generation
            && self.operation_id == other.operation_id
            && self.child_index == other.child_index
            && self.address_hash == other.address_hash
            && self.path == other.path
            && self.account.public_key() == other.account.public_key()
            && self.account.chain_code() == other.account.chain_code()
            && self.installation == other.installation
            && self.client == other.client
            && self.principal == other.principal
            && self.credential_generation == other.credential_generation
            && self.birth == other.birth
    }

    fn same_terms(&self, other: &Self) -> bool {
        let permission_terms = |report: Permissions| {
            (
                report.policy,
                report.status,
                report.capabilities,
                report.review,
            )
        };
        self.same_account(other)
            && self.receive_end == other.receive_end
            && self.change_end == other.change_end
            && self.history_start == other.history_start
            && self.permissions.map(permission_terms) == other.permissions.map(permission_terms)
    }
}

#[cfg(target_os = "macos")]
pub(crate) struct LocalMonitorSigner(Identity);

#[cfg(target_os = "macos")]
impl LocalMonitorSigner {
    pub(crate) fn new(signing: crate::wallet::Secret<32>) -> Result<Self> {
        Identity::from_secret(signing).map(Self)
    }

    pub(crate) fn matches(&self, offer: &Offer, client: &crate::wallet::monitor::Client) -> bool {
        offer.source_pin == self.0.public
            && offer.installation == LOCAL_INSTALLATION
            && (offer.wallet_id, offer.account_id, offer.generation)
                == (client.wallet_id, client.account_id, client.generation)
            && offer.principal == Some(client.principal)
            && offer.credential_generation == Some(client.credential_generation)
    }

    pub(crate) fn permissions(&self, offer: &Offer, report: Permissions) -> Result<Vec<u8>> {
        offer.sign_permissions(&self.0, report)
    }

    pub(crate) fn receipt(
        &self,
        offer: &Offer,
        operation: [u8; 16],
        payment: &Payment,
    ) -> Result<Receipt> {
        offer.sign_receipt(&self.0, operation, payment)
    }
}

pub(crate) struct Receipt {
    bytes: Vec<u8>,
    pub(crate) operation_id: [u8; 16],
    pub(crate) txid: [u8; 32],
    pub(crate) amount_sat: u64,
    pub(crate) fee_sat: u64,
    pub(crate) recipient: String,
}

impl Receipt {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub(crate) fn export(
    pairing: &Path,
    outbox: &Path,
    profile: Profile,
    installation: &str,
    client: Option<&str>,
    bounds: (u32, u32),
    account: &Account,
) -> Result<()> {
    let offer = signed_offer(pairing, profile, installation, client, bounds, account)?;
    retain_offer(pairing, outbox, &offer, Offer::same_terms)
}

pub(crate) fn export_enrollment(
    pairing: &Path,
    outbox: &Path,
    profile: Profile,
    installation: &str,
    client: &str,
    bounds: (u32, u32),
    account: &Account,
) -> Result<()> {
    let offer = signed_offer(
        pairing,
        profile,
        installation,
        Some(client),
        bounds,
        account,
    )?;
    retain_offer(pairing, outbox, &offer, |retained, proposed| {
        // Permissions and scan start can change while delivery is interrupted.
        retained.same_account(proposed)
            && retained.receive_end == proposed.receive_end
            && retained.change_end == proposed.change_end
    })
}

fn signed_offer(
    pairing: &Path,
    profile: Profile,
    installation: &str,
    client: Option<&str>,
    bounds: (u32, u32),
    account: &Account,
) -> Result<Offer> {
    let source = Identity::load(pairing)?;
    make_offer(
        &source,
        profile,
        installation,
        client,
        bounds,
        account,
        None,
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn delegated_offer(
    signing: crate::wallet::Secret<32>,
    profile: Profile,
    installation: &str,
    client: &str,
    account: &Account,
) -> Result<Offer> {
    let source = Identity::from_secret(signing)?;
    make_offer(
        &source,
        profile,
        installation,
        Some(client),
        (RECOVERY_BRANCH_LIMIT, RECOVERY_BRANCH_LIMIT),
        account,
        None,
    )
}

#[cfg(target_os = "macos")]
pub(crate) fn local_offer(
    signing: crate::wallet::Secret<32>,
    profile: Profile,
    client: &str,
    account: &Account,
    credential_generation: u64,
) -> Result<Offer> {
    if account
        .permissions
        .is_none_or(|report| report.review.is_some())
    {
        return Err(Unavailable);
    }
    let source = Identity::from_secret(signing)?;
    make_offer(
        &source,
        profile,
        LOCAL_INSTALLATION,
        Some(client),
        (RECOVERY_BRANCH_LIMIT, RECOVERY_BRANCH_LIMIT),
        account,
        Some(credential_generation),
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn delegated_receipt(
    signing: crate::wallet::Secret<32>,
    offer: &Offer,
    operation: [u8; 16],
    payment: &Payment,
) -> Result<Receipt> {
    offer.sign_receipt(&Identity::from_secret(signing)?, operation, payment)
}

fn make_offer(
    source: &Identity,
    profile: Profile,
    installation: &str,
    client: Option<&str>,
    bounds: (u32, u32),
    account: &Account,
    credential_generation: Option<u64>,
) -> Result<Offer> {
    if !valid_installation(installation) {
        return Err(Unavailable);
    }
    let profile_byte = match profile {
        Profile::Mainnet => 1,
        Profile::Chipnet => 2,
    };
    let birth = credential_generation.and(account.birth);
    let version = match (credential_generation, birth) {
        (Some(_), Some(_)) => LOCAL_BIRTH_OFFER,
        (Some(_), None) => LOCAL_OFFER,
        (None, _) => offer_version(account.permissions),
    };
    let mut body = Vec::new();
    body.extend([version, profile_byte]);
    body.extend(account.wallet_id);
    body.extend(account.account_id);
    body.extend(account.generation);
    body.extend(account.operation_id);
    body.extend(account.child_index.to_be_bytes());
    body.extend(account.address_hash);
    body.extend(bounds.0.to_be_bytes());
    body.extend(bounds.1.to_be_bytes());
    body.extend(
        birth
            .map(|point| point.height)
            .or(account.history_start)
            .unwrap_or_default()
            .to_be_bytes(),
    );
    if let Some(birth) = birth {
        body.extend(birth.hash);
    }
    body.extend(account.key.public_key());
    body.extend(account.key.chain_code());
    body.extend(account.principal.unwrap_or_default());
    if let Some(generation) = credential_generation {
        body.extend(generation.to_be_bytes());
    }
    append_permissions(&mut body, account.permissions);
    body.push(installation.len() as u8);
    body.extend(installation.as_bytes());
    let client = client.unwrap_or_default();
    body.push(client.len().try_into().map_err(|_| Unavailable)?);
    body.extend(client.as_bytes());
    body.extend(account.path.to_string().as_bytes());
    let bytes = signed(source, offer_domain(version)?, body)?;
    Offer::verify_catalog(&bytes, &source.public)
}

fn retain_offer(
    pairing: &Path,
    outbox: &Path,
    offer: &Offer,
    same_terms: impl FnOnce(&Offer, &Offer) -> bool,
) -> Result<()> {
    disjoint(pairing, outbox)?;
    match read_private_bounded(outbox, OFFER_FILE, MAX_OFFER) {
        Ok(existing) if same_terms(&Offer::verify(&existing, &offer.source_pin)?, offer) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            establish(outbox, OFFER_FILE, offer.bytes())
        }
        _ => Err(Unavailable),
    }
}

pub(crate) fn export_receipt(
    pairing: &Path,
    outbox: &Path,
    offer: &Offer,
    operation_id: [u8; 16],
    payment: &Payment,
) -> Result<()> {
    disjoint(pairing, outbox)?;
    let source = Identity::load(pairing)?;
    let receipt = offer.sign_receipt(&source, operation_id, payment)?;
    deliver(outbox, RECEIPT_FILE, receipt.bytes(), MAX_RECEIPT)
}

#[cfg(test)]
pub(super) fn chipnet_offer_account(review: Option<ReviewPreference>) -> Account {
    let (path, key) = crate::bip32::Seed::Raw(std::array::from_fn(|i| i as u8))
        .public_account(true)
        .unwrap();
    Account {
        wallet_id: [1; 16],
        account_id: [2; 16],
        generation: [3; 16],
        operation_id: [4; 16],
        child_index: 0,
        address_hash: crate::wallet_state::unhex("a5ef72f023487561f3611a3e8d002689547e7c73")
            .unwrap(),
        path,
        key,
        history_start: Some(Profile::Chipnet.checkpoint_height()),
        birth: None,
        principal: Some([5; 16]),
        permissions: Some(Permissions {
            reported_at: 100,
            policy: Policy::ApprovalRequired,
            status: GrantStatus::Active,
            capabilities: 5,
            review,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixture::ScratchDirectory;
    use std::fs;

    #[test]
    fn signed_review_preference_has_canonical_versions_and_preserves_receipt_binding() {
        const REVIEW_BYTE: usize = 197;
        let scratch = ScratchDirectory::new("olivine-signed-review");
        let pairing = scratch.path("pairing");
        super::super::ensure_private_directory(&pairing).unwrap();
        let pin = super::super::create_identity(&pairing).unwrap();
        let identity = Identity::load(&pairing).unwrap();
        let profile = Profile::Chipnet;
        let mut account = chipnet_offer_account(None);
        let export_offer = |name, account: &Account| {
            let outbox = scratch.path(name);
            super::super::ensure_private_directory(&outbox).unwrap();
            export(
                &pairing,
                &outbox,
                profile,
                "Fixture",
                Some("mcp"),
                (3, 1),
                account,
            )
            .unwrap();
            fs::read(outbox.join(OFFER_FILE)).unwrap()
        };
        let v1 = export_offer("original", &account);
        assert_eq!(v1[0], 1);
        assert_eq!(v1[REVIEW_BYTE], 7);
        let original = Offer::verify(&v1, &pin).unwrap();
        assert_eq!(original.permissions.unwrap().review, None);
        let receipts = scratch.path("receipts");
        super::super::ensure_private_directory(&receipts).unwrap();
        export_receipt(
            &pairing,
            &receipts,
            &original,
            [6; 16],
            &Payment {
                txid: [7; 32],
                recipient: "bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvqcw003ap".into(),
                amount_sat: 1000,
                fee_sat: 219,
            },
        )
        .unwrap();
        let receipt = fs::read(receipts.join(RECEIPT_FILE)).unwrap();
        for (name, preference, tag) in [
            ("ask", ReviewPreference::Ask, 1),
            ("default", ReviewPreference::Default, 2),
        ] {
            account.permissions.as_mut().unwrap().review = Some(preference);
            let mut v2 = export_offer(name, &account);
            assert_eq!(v2[0], 2);
            assert_eq!(v2[REVIEW_BYTE], tag);
            assert_eq!(&v1[1..REVIEW_BYTE], &v2[1..REVIEW_BYTE]);
            assert_eq!(
                &v1[REVIEW_BYTE..v1.len() - 64],
                &v2[REVIEW_BYTE + 1..v2.len() - 64],
            );
            let offered = Offer::verify(&v2, &pin).unwrap();
            assert_eq!(offered.permissions.unwrap().review, Some(preference));
            assert!(offered.same_account(&original));
            assert!(offered.verify_receipt(&receipt).is_err());
            let updated = original
                .sign_permissions(&identity, account.permissions.unwrap())
                .unwrap();
            assert_eq!(updated[..updated.len() - 64], v2[..v2.len() - 64]);
            let mut cleared_report = offered.permissions.unwrap();
            cleared_report.review = None;
            let cleared = offered.sign_permissions(&identity, cleared_report).unwrap();
            assert_eq!(cleared[..cleared.len() - 64], v1[..v1.len() - 64]);
            v2[REVIEW_BYTE] = 3 - tag;
            assert!(Offer::verify(&v2, &pin).is_err());
            v2.truncate(v2.len() - 64);
            for unknown in [0, 3] {
                v2[REVIEW_BYTE] = unknown;
                let signed = signed(&identity, OFFER_V2_DOMAIN, v2.clone()).unwrap();
                assert!(Offer::verify(&signed, &pin).is_err());
            }
        }
        let other_pairing = scratch.path("other-pairing");
        super::super::ensure_private_directory(&other_pairing).unwrap();
        super::super::create_identity(&other_pairing).unwrap();
        let other_source = Identity::load(&other_pairing).unwrap();
        assert!(
            original
                .sign_permissions(&other_source, account.permissions.unwrap())
                .is_err()
        );
        assert!(original.verify_receipt(&receipt).is_ok());
    }
}
