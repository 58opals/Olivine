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
    wallet::monitor::{Account, GrantStatus, Payment, Permissions},
    wallet_disk::read_private_bounded,
    wallet_scan::RECOVERY_BRANCH_LIMIT,
    wallet_state::address_network,
    wire_cursor::{SliceCursor, SliceError},
};
use std::{io::ErrorKind, path::Path};

const OFFER_DOMAIN: &[u8] = b"olivine/hd-monitor/offer/v1\0";
const RECEIPT_DOMAIN: &[u8] = b"olivine/hd-monitor/payment-receipt/v1\0";
const MAX_OFFER: usize = 4096;
const MAX_RECEIPT: usize = 256;
const MAX_INSTALLATION: usize = 80;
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
    let signature_offset = bytes.len().checked_sub(64).ok_or(Unavailable)?;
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
    pub(crate) history_start: Option<u32>,
    principal: Option<[u8; 16]>,
}

impl Offer {
    pub(crate) fn verify(bytes: &[u8], source_pin: &[u8; 33]) -> Result<Self> {
        let mut reader = authenticate(bytes, MAX_OFFER, OFFER_DOMAIN, source_pin)?;
        if reader.byte()? != 1 {
            return Err(Unavailable);
        }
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
        let reported_at = u64::from_be_bytes(reader.array()?);
        let policy = reader.byte()?;
        let status = reader.byte()?;
        let capabilities = u32::from_be_bytes(reader.array()?);
        let permissions = match (reported_at, policy, status, capabilities) {
            (0, 0, 0, 0) => None,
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
            history_start: (start != 0).then_some(start),
            principal: (principal != [0; 16]).then_some(principal),
        })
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
    }

    fn same_terms(&self, other: &Self) -> bool {
        let permission_terms =
            |report: Permissions| (report.policy, report.status, report.capabilities);
        self.same_account(other)
            && self.receive_end == other.receive_end
            && self.change_end == other.change_end
            && self.history_start == other.history_start
            && self.permissions.map(permission_terms) == other.permissions.map(permission_terms)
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
    disjoint(pairing, outbox)?;
    if !valid_installation(installation) {
        return Err(Unavailable);
    }
    let source = Identity::load(pairing)?;
    let profile_byte = match profile {
        Profile::Mainnet => 1,
        Profile::Chipnet => 2,
    };
    let mut body = Vec::new();
    body.extend([1, profile_byte]);
    body.extend(account.wallet_id);
    body.extend(account.account_id);
    body.extend(account.generation);
    body.extend(account.operation_id);
    body.extend(account.child_index.to_be_bytes());
    body.extend(account.address_hash);
    body.extend(bounds.0.to_be_bytes());
    body.extend(bounds.1.to_be_bytes());
    body.extend(account.history_start.unwrap_or_default().to_be_bytes());
    body.extend(account.key.public_key());
    body.extend(account.key.chain_code());
    body.extend(account.principal.unwrap_or_default());
    if let Some(report) = account.permissions {
        body.extend(report.reported_at.to_be_bytes());
        body.push(match report.policy {
            Policy::ApprovalRequired => 1,
            Policy::Autonomous => 2,
        });
        body.push(report.status as u8);
        body.extend(report.capabilities.to_be_bytes());
    } else {
        body.extend([0; 14]);
    }
    body.push(installation.len() as u8);
    body.extend(installation.as_bytes());
    let client = client.unwrap_or_default();
    body.push(client.len().try_into().map_err(|_| Unavailable)?);
    body.extend(client.as_bytes());
    body.extend(account.path.to_string().as_bytes());
    let bytes = signed(&source, OFFER_DOMAIN, body)?;
    let offer = Offer::verify(&bytes, &source.public)?;
    match read_private_bounded(outbox, OFFER_FILE, MAX_OFFER) {
        Ok(existing) if Offer::verify(&existing, &source.public)?.same_terms(&offer) => Ok(()),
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
    if source.public != offer.source_pin {
        return Err(Unavailable);
    }
    let mut body = vec![1];
    body.extend(sha256(offer.bytes()));
    body.extend(operation_id);
    body.extend(payment.txid);
    body.extend(payment.amount_sat.to_be_bytes());
    body.extend(payment.fee_sat.to_be_bytes());
    body.extend(payment.recipient.as_bytes());
    let bytes = signed(&source, RECEIPT_DOMAIN, body)?;
    let receipt = offer.verify_receipt(&bytes)?;
    if receipt.operation_id != operation_id
        || receipt.txid != payment.txid
        || receipt.recipient != payment.recipient
        || receipt.amount_sat != payment.amount_sat
        || receipt.fee_sat != payment.fee_sat
    {
        return Err(Unavailable);
    }
    deliver(outbox, RECEIPT_FILE, receipt.bytes(), MAX_RECEIPT)
}
