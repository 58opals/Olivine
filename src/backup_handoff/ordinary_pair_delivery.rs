//! Private, resumable delivery of ordinary-device pairing artifacts.

use super::{
    Result, Unavailable, destination, disjoint, establish,
    ordinary_pair::{ACK_LEN, OFFER_LEN, PreparedOffer, VerifiedOffer},
    pairing_keys,
    proof::RECIPIENT_CARD_LEN,
    random, read_owner_selected, retain,
    shared::OWNER_SECRET,
};
use crate::{
    cashaddr,
    contextual::Clock,
    hash::sha256,
    local_client::MAX_PACKAGE,
    wallet::{Secret, Wallet, paired::PairSource},
    wallet_disk::{open_private_root, read_private_fixed},
    wallet_state::{address_network, unhex},
};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

pub(crate) const OFFER_FILE: &str = "ordinary-pair-offer";
pub(crate) const PACKAGE_FILE: &str = "ordinary-pair-package.oliv";
pub(crate) const ACK_FILE: &str = "ordinary-pair-ack";
const INTENT_FILE: &str = "ordinary-pair-intent";
const INTENT_LEN: usize = 1 + 32 + 32;
const CLAIM_FILE: &str = "ordinary-pair-owner-claim";
const CLAIM_LEN: usize = 1 + 32 + 32;
const VAULT_FILE: &str = "ordinary-pair-owner-vault";
const VAULT_LEN: usize = 1 + 32 + 16 + 16;

pub(crate) struct RunnerDelivery<'a> {
    pub(crate) wallet_directory: &'a Path,
    pub(crate) pairing: &'a Path,
    pub(crate) recipient_card: &'a Path,
    pub(crate) outbox: &'a Path,
    pub(crate) operation_id: [u8; 16],
    pub(crate) receive_end: u32,
    pub(crate) change_end: u32,
}

/// Seal one plan before encrypting any copy of the runner signing material.
pub(crate) fn export_offer(
    wallet: &mut Wallet,
    request: RunnerDelivery<'_>,
    clock: Clock,
) -> Result<PairSource> {
    disjoint(request.pairing, request.outbox)?;
    disjoint(request.wallet_directory, request.outbox)?;
    disjoint(request.wallet_directory, request.pairing)?;
    open_private_root(request.outbox).map_err(|_| Unavailable)?;
    let (identity, owner) = pairing_keys(request.pairing)?;
    let card = recipient_card(request.recipient_card)?;
    let source = wallet
        .pairing_source(
            request.operation_id,
            request.receive_end,
            request.change_end,
        )
        .map_err(|_| Unavailable)?;
    let intent = retained::<INTENT_LEN>(request.pairing, INTENT_FILE)?;
    let retained_offer = retained::<OFFER_LEN>(request.pairing, OFFER_FILE)?;
    let nonce = match intent.as_ref() {
        Some(bytes) => decode_intent(bytes)?.0,
        None => {
            // A foreign delivery collision cannot commit a fresh source plan.
            if retained_offer.is_some()
                || exists(&request.outbox.join(PACKAGE_FILE))?
                || exists(&request.outbox.join(OFFER_FILE))?
                || exists(&request.wallet_directory.join(PACKAGE_FILE))?
            {
                return Err(Unavailable);
            }
            *random()?.as_bytes()
        }
    };
    let ephemeral = wallet.pairing_ephemeral(&nonce).map_err(|_| Unavailable)?;
    let offer = PreparedOffer::new(&identity, &owner, &card, source, nonce, &ephemeral)?;
    let base = offer.base_digest();
    if let Some(intent) = intent {
        if decode_intent(&intent)?.1 != base {
            return Err(Unavailable);
        }
    } else {
        let mut intent = [0; INTENT_LEN];
        intent[0] = 1;
        intent[1..33].copy_from_slice(&nonce);
        intent[33..].copy_from_slice(&base);
        establish(request.pairing, INTENT_FILE, &intent)?;
    }
    wallet
        .seal_runner_pair(source, base, clock)
        .map_err(|_| Unavailable)?;

    let package_path = request.wallet_directory.join(PACKAGE_FILE);
    let receipt = if exists(&package_path)? {
        None
    } else if retained_offer.is_some() || exists(&request.outbox.join(PACKAGE_FILE))? {
        // Once a signed offer can exist, retries keep its original ciphertext.
        return Err(Unavailable);
    } else {
        Some(
            wallet
                .export_recovery(PACKAGE_FILE, offer.recovery_code(), clock)
                .map_err(|_| Unavailable)?,
        )
    };
    let package = read_owner_selected(&package_path, MAX_PACKAGE)?;
    if receipt.is_some_and(|receipt| receipt.package_hash != sha256(&package)) {
        return Err(Unavailable);
    }
    Wallet::verify_pair_package(source, &package, offer.recovery_code())
        .map_err(|_| Unavailable)?;
    let signed = offer.finish(&identity, &package)?;
    if retained::<OFFER_LEN>(request.outbox, OFFER_FILE)?.is_some_and(|bytes| bytes != signed) {
        return Err(Unavailable);
    }
    retain(request.pairing, OFFER_FILE, &signed)?;
    save_package(request.outbox, &package)?;
    retain(request.outbox, OFFER_FILE, &signed)?;
    Ok(source)
}

pub(crate) struct OwnerOffer {
    pairing: PathBuf,
    inbox: PathBuf,
    verified: VerifiedOffer,
    package: Vec<u8>,
    code: Secret<64>,
}

/// Select the signed delivery privately and match an independently held address.
pub(crate) fn inspect_offer(
    pairing: &Path,
    inbox: &Path,
    expected_cashaddr: &str,
) -> Result<OwnerOffer> {
    let pairing = pairing.canonicalize().map_err(|_| Unavailable)?;
    let inbox = inbox.canonicalize().map_err(|_| Unavailable)?;
    disjoint(&pairing, &inbox)?;
    let (owner, source) = pairing_keys(&pairing)?;
    let (_, package, verified) = read_offer(&inbox, &source, &owner.public)?;
    let facts = verified.source();
    let expected = cashaddr::decode(address_network(facts.profile), expected_cashaddr)
        .map_err(|_| Unavailable)?;
    if expected != facts.address_hash {
        return Err(Unavailable);
    }
    let recipient = Secret::from_bytes(
        read_private_fixed::<32>(&pairing, OWNER_SECRET).map_err(|_| Unavailable)?,
    );
    let code = verified.recovery_code(&recipient)?;
    Wallet::verify_pair_package(facts, &package, code.as_bytes()).map_err(|_| Unavailable)?;
    Ok(OwnerOffer {
        pairing,
        inbox,
        verified,
        package,
        code,
    })
}

impl OwnerOffer {
    pub(crate) fn source(&self) -> PairSource {
        self.verified.source()
    }

    fn claim(&self, wallet: &Path) -> [u8; CLAIM_LEN] {
        let mut claim = [0; CLAIM_LEN];
        claim[0] = 1;
        claim[1..33].copy_from_slice(&self.verified.offer_digest());
        claim[33..].copy_from_slice(&sha256(wallet.as_os_str().as_encoded_bytes()));
        claim
    }

    pub(crate) fn import(
        &self,
        wallet_destination: &Path,
        create_wallet_destination: impl FnOnce() -> io::Result<PathBuf>,
        new_vault: &[u8],
    ) -> Result<Wallet> {
        let expected = new_wallet_destination(wallet_destination)?;
        if [self.pairing.as_path(), self.inbox.as_path()]
            .into_iter()
            .any(|root| expected.starts_with(root) || root.starts_with(&expected))
        {
            return Err(Unavailable);
        }
        Wallet::import_paired_owner(
            || {
                // A retry may finish this exact destination. No second local
                // owner can start at the same lane frontier through this offer.
                retain(&self.pairing, CLAIM_FILE, &self.claim(&expected))
                    .map_err(io::Error::other)?;
                if retained::<VAULT_LEN>(&self.pairing, VAULT_FILE)
                    .map_err(io::Error::other)?
                    .is_some()
                {
                    return Err(io::Error::other(Unavailable));
                }
                let created = create_wallet_destination()?;
                let physical = destination(&created).map_err(io::Error::other)?;
                if physical != expected {
                    return Err(io::Error::other(Unavailable));
                }
                Ok(physical)
            },
            self.source(),
            self.verified.base_digest(),
            &self.package,
            self.code.as_bytes(),
            new_vault,
        )
        .map_err(|_| Unavailable)
    }

    /// The caller reopens and unlocks the committed owner wallet first.
    pub(crate) fn acknowledge(
        &self,
        reopened: &Wallet,
        wallet_directory: &Path,
        outbox: &Path,
    ) -> Result<()> {
        disjoint(&self.pairing, outbox)?;
        disjoint(&self.inbox, outbox)?;
        disjoint(wallet_directory, outbox)?;
        open_private_root(outbox).map_err(|_| Unavailable)?;
        let physical = destination(wallet_directory)?;
        let claim =
            read_private_fixed::<CLAIM_LEN>(&self.pairing, CLAIM_FILE).map_err(|_| Unavailable)?;
        if claim != self.claim(&physical) {
            return Err(Unavailable);
        }
        reopened
            .verify_paired_owner(self.source(), self.verified.base_digest())
            .map_err(|_| Unavailable)?;
        let info = reopened.info().map_err(|_| Unavailable)?;
        let mut vault = [0; VAULT_LEN];
        vault[0] = 1;
        vault[1..33].copy_from_slice(&self.verified.offer_digest());
        vault[33..49].copy_from_slice(&info.wallet_id);
        vault[49..].copy_from_slice(&info.recovery_generation);
        retain(&self.pairing, VAULT_FILE, &vault)?;
        let (owner, _) = pairing_keys(&self.pairing)?;
        let ack = self.verified.acknowledge(&owner)?;
        retain(outbox, ACK_FILE, &ack)
    }
}

/// Retain the owner receipt only for the original sealed and delivered offer.
pub(crate) fn accept_acknowledgment(
    pairing: &Path,
    source_outbox: &Path,
    owner_ack_file: &Path,
) -> Result<PairSource> {
    let ack_parent = owner_ack_file.parent().ok_or(Unavailable)?;
    disjoint(pairing, source_outbox)?;
    disjoint(pairing, ack_parent)?;
    disjoint(source_outbox, ack_parent)?;
    let (source, owner) = pairing_keys(pairing)?;
    let (offer, _, verified) = read_offer(source_outbox, &source.public, &owner)?;
    let intent = retained::<INTENT_LEN>(pairing, INTENT_FILE)?.ok_or(Unavailable)?;
    if verified.base_digest() != decode_intent(&intent)?.1
        || retained::<OFFER_LEN>(pairing, OFFER_FILE)? != Some(offer)
    {
        return Err(Unavailable);
    }
    let ack = read_owner_selected(owner_ack_file, ACK_LEN)?;
    verified.verify_acknowledgment(&ack)?;
    let ack: &[u8; ACK_LEN] = ack.as_slice().try_into().map_err(|_| Unavailable)?;
    retain(pairing, ACK_FILE, ack)?;
    Ok(verified.source())
}

fn retained<const N: usize>(directory: &Path, name: &str) -> Result<Option<[u8; N]>> {
    match read_private_fixed(directory, name) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Unavailable),
    }
}

fn decode_intent(intent: &[u8; INTENT_LEN]) -> Result<([u8; 32], [u8; 32])> {
    let nonce = intent[1..33].try_into().map_err(|_| Unavailable)?;
    let base = intent[33..].try_into().map_err(|_| Unavailable)?;
    if intent[0] != 1 || nonce == [0; 32] || base == [0; 32] {
        return Err(Unavailable);
    }
    Ok((nonce, base))
}

fn recipient_card(path: &Path) -> Result<[u8; RECIPIENT_CARD_LEN]> {
    let document = read_owner_selected(path, 2 * RECIPIENT_CARD_LEN + 1)?;
    let hex = document.strip_suffix(b"\n").unwrap_or(&document);
    unhex(std::str::from_utf8(hex).map_err(|_| Unavailable)?).map_err(|_| Unavailable)
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Unavailable),
    }
}

fn save_package(directory: &Path, bytes: &[u8]) -> Result<()> {
    let target = directory.join(PACKAGE_FILE);
    if exists(&target)? {
        if read_owner_selected(&target, MAX_PACKAGE)? != bytes {
            return Err(Unavailable);
        }
        return Ok(());
    }
    establish(directory, PACKAGE_FILE, bytes)
}

fn read_offer(
    directory: &Path,
    source: &[u8; 33],
    owner: &[u8; 33],
) -> Result<([u8; OFFER_LEN], Vec<u8>, VerifiedOffer)> {
    let offer: [u8; OFFER_LEN] = read_owner_selected(&directory.join(OFFER_FILE), OFFER_LEN)?
        .try_into()
        .map_err(|_| Unavailable)?;
    let package = read_owner_selected(&directory.join(PACKAGE_FILE), MAX_PACKAGE)?;
    let verified = VerifiedOffer::verify(&offer, &package, source, owner)?;
    Ok((offer, package, verified))
}

fn new_wallet_destination(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() || exists(path)? {
        return Err(Unavailable);
    }
    let parent = path.parent().ok_or(Unavailable)?;
    let leaf = path.file_name().ok_or(Unavailable)?;
    if exists(parent)? {
        return destination(path);
    }
    // Managed setup creates this one outer layout directory in its callback.
    Ok(destination(parent)?.join(leaf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{contextual::Profile, test_fixture::ScratchDirectory};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn pairing_delivery_replays_exact_artifacts_and_requires_the_independent_address() {
        use super::super::{create_identity, ensure_private_directory, pin_peer, shared};

        let scratch = ScratchDirectory::new("ordinary-pair-transfer");
        let runner_path = scratch.path("runner");
        let owner_path = scratch.path("owner");
        let runner_pair = scratch.path("runner-pair");
        let owner_pair = scratch.path("owner-pair");
        let transfer = scratch.path("transfer");
        let response = scratch.path("response");
        for path in [&runner_pair, &owner_pair, &transfer, &response] {
            ensure_private_directory(path).unwrap();
        }
        let source_key = create_identity(&runner_pair).unwrap();
        let owner_key = create_identity(&owner_pair).unwrap();
        pin_peer(&runner_pair, owner_key).unwrap();
        pin_peer(&owner_pair, source_key).unwrap();
        shared::prepare_recipient(&owner_pair, &source_key).unwrap();
        let card = owner_pair.join("owner-code-key.txt");
        let runner_vault = b"public fixture runner vault";
        let owner_vault = b"separate public fixture owner vault";
        let profile = Profile::Chipnet;
        let clock = Clock::Healthy(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        );

        let mut runner = Wallet::create(&runner_path, profile, runner_vault).unwrap();
        runner.unlock(runner_vault).unwrap();
        let account = runner.info().unwrap().account_id;
        let first = runner.receive(account, profile, [0x46; 32], clock).unwrap();
        let settings = || RunnerDelivery {
            wallet_directory: &runner_path,
            pairing: &runner_pair,
            recipient_card: &card,
            outbox: &transfer,
            operation_id: first.operation_id,
            receive_end: 16,
            change_end: 16,
        };
        establish(&transfer, OFFER_FILE, b"foreign").unwrap();
        assert!(export_offer(&mut runner, settings(), clock).is_err());
        assert!(!runner_pair.join(INTENT_FILE).exists());
        assert!(!runner_path.join(PACKAGE_FILE).exists());
        fs::remove_file(transfer.join(OFFER_FILE)).unwrap();

        // Simulate a stop after the durable lane seal, before any ciphertext
        // exists. The same offer must remain resumable after a runner issue.
        let source = runner.pairing_source(first.operation_id, 16, 16).unwrap();
        let nonce = [0x87; 32];
        let ephemeral = runner.pairing_ephemeral(&nonce).unwrap();
        let identity = pairing_keys(&runner_pair).unwrap().0;
        let prepared = PreparedOffer::new(
            &identity,
            &owner_key,
            &recipient_card(&card).unwrap(),
            source,
            nonce,
            &ephemeral,
        )
        .unwrap();
        let mut pending = [0; INTENT_LEN];
        pending[0] = 1;
        pending[1..33].copy_from_slice(&nonce);
        pending[33..].copy_from_slice(&prepared.base_digest());
        establish(&runner_pair, INTENT_FILE, &pending).unwrap();
        runner
            .seal_runner_pair(source, prepared.base_digest(), clock)
            .unwrap();
        drop(runner);
        let mut runner = Wallet::open(&runner_path, profile).unwrap();
        runner.unlock(runner_vault).unwrap();
        runner.receive(account, profile, [0x47; 32], clock).unwrap();
        assert_eq!(runner.info().unwrap().receive_next, 3);

        let source = export_offer(&mut runner, settings(), clock).unwrap();
        let offer = fs::read(transfer.join(OFFER_FILE)).unwrap();
        let package = fs::read(transfer.join(PACKAGE_FILE)).unwrap();
        let intent = fs::read(runner_pair.join(INTENT_FILE)).unwrap();
        assert_eq!(intent.len(), 65);
        assert_eq!(
            intent[33..],
            VerifiedOffer::verify(&offer, &package, &source_key, &owner_key)
                .unwrap()
                .base_digest()
        );
        drop(runner);

        // Recover a lost public publication from separately retained artifacts.
        fs::remove_file(transfer.join(OFFER_FILE)).unwrap();
        let mut runner = Wallet::open(&runner_path, profile).unwrap();
        runner.unlock(runner_vault).unwrap();
        assert_eq!(
            export_offer(&mut runner, settings(), Clock::Unavailable).unwrap(),
            source
        );
        assert_eq!(fs::read(transfer.join(OFFER_FILE)).unwrap(), offer);
        assert_eq!(fs::read(transfer.join(PACKAGE_FILE)).unwrap(), package);

        let wrong_address = cashaddr::encode(address_network(profile), &[0x88; 20]);
        assert!(inspect_offer(&owner_pair, &transfer, &wrong_address).is_err());
        assert!(!owner_path.exists());
        assert!(!owner_pair.join(CLAIM_FILE).exists());
        let offer = inspect_offer(&owner_pair, &transfer, &first.address).unwrap();
        assert!(
            offer
                .import(
                    &owner_path,
                    || panic!("wrong vault input opened a destination"),
                    b"short"
                )
                .is_err()
        );
        assert!(!owner_pair.join(CLAIM_FILE).exists());
        let wallet = offer
            .import(&owner_path, || Ok(owner_path.clone()), owner_vault)
            .unwrap();
        drop(wallet);
        let mut owner = Wallet::open(&owner_path, profile).unwrap();
        assert!(owner.unlock(runner_vault).is_err());
        owner.unlock(owner_vault).unwrap();
        offer.acknowledge(&owner, &owner_path, &response).unwrap();
        offer.acknowledge(&owner, &owner_path, &response).unwrap();
        let reopened_offer = inspect_offer(&owner_pair, &transfer, &first.address).unwrap();
        let duplicate = scratch.path("duplicate-owner");
        assert!(
            reopened_offer
                .import(
                    &duplicate,
                    || panic!("duplicate owner opened a destination"),
                    owner_vault
                )
                .is_err()
        );
        assert!(!duplicate.exists());
        assert_eq!(
            accept_acknowledgment(&runner_pair, &transfer, &response.join(ACK_FILE)).unwrap(),
            source
        );
        assert_eq!(
            fs::read(runner_pair.join(ACK_FILE)).unwrap(),
            fs::read(response.join(ACK_FILE)).unwrap()
        );
        drop(owner);
        fs::rename(&owner_path, scratch.path("moved-owner")).unwrap();
        assert!(
            reopened_offer
                .import(
                    &owner_path,
                    || panic!("bound vault was replaced"),
                    owner_vault
                )
                .is_err()
        );
    }
}
