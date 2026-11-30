//! Owner-authorized retention of exact receive recovery evidence.

use super::{
    Binding, MAX_VERIFICATION_INPUT, Result, Unavailable, verification_input,
    verified_backup_binding, verified_words_binding,
};
use crate::{
    contextual::Profile,
    json::Value,
    wallet_disk::{
        open_private_root, publish_private_new, read_private_bounded, verify_directory,
        verify_private_published,
    },
};
use std::{
    ffi::OsStr,
    io::ErrorKind,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

const RECORD: &str = "funding-evidence-v1";
const MAX_PAIRING_PATH: usize = 4_096;
const MAX_RECORD: usize = 18 + MAX_PAIRING_PATH + MAX_VERIFICATION_INPUT;

#[derive(Clone, Copy)]
pub(crate) struct FundingTarget {
    pub(crate) profile: Profile,
    pub(crate) wallet_id: [u8; 16],
    pub(crate) account_id: [u8; 16],
    pub(crate) recovery_generation: [u8; 16],
    pub(crate) operation_id: [u8; 16],
    pub(crate) address_hash: [u8; 20],
}

#[derive(PartialEq, Eq)]
enum VerifiedEvidence {
    Words(Binding),
    Backup(Binding),
}

fn verify_document(pairing: &Path, document: &[u8]) -> Result<VerifiedEvidence> {
    let Value::Object(fields) = verification_input(document, 1)? else {
        return Err(Unavailable);
    };
    let Some((kind, Value::String(evidence))) = fields.into_iter().next() else {
        return Err(Unavailable);
    };
    match kind.as_str() {
        "proof" => verified_words_binding(pairing, &evidence).map(VerifiedEvidence::Words),
        "backup_sha256" => {
            verified_backup_binding(pairing, &evidence).map(VerifiedEvidence::Backup)
        }
        _ => Err(Unavailable),
    }
}

fn match_receive(
    evidence: &VerifiedEvidence,
    profile: Profile,
    wallet_id: [u8; 16],
    account_id: [u8; 16],
    operation_id: [u8; 16],
    address_hash: [u8; 20],
) -> Result<()> {
    let (VerifiedEvidence::Words(binding) | VerifiedEvidence::Backup(binding)) = evidence;
    if binding.profile != profile
        || binding.wallet_id != wallet_id
        || binding.account_id != account_id
        || binding.operation_id != operation_id
        || binding.address_hash != address_hash
    {
        return Err(Unavailable);
    }
    Ok(())
}

/// Compare signed recovery evidence with the live receive operation. The
/// evidence cannot specify or override any part of the operation's identity.
pub(crate) fn verify_funding_evidence(
    pairing: &Path,
    profile: Profile,
    wallet_id: [u8; 16],
    account_id: [u8; 16],
    operation_id: [u8; 16],
    address_hash: [u8; 20],
    evidence_json: &[u8],
) -> Result<()> {
    match_receive(
        &verify_document(pairing, evidence_json)?,
        profile,
        wallet_id,
        account_id,
        operation_id,
        address_hash,
    )
}

struct Record<'a> {
    generation: [u8; 16],
    pairing: &'a Path,
    evidence: &'a [u8],
}

impl<'a> Record<'a> {
    // Generation, little-endian u16 path length, native path bytes, then the
    // original bounded proof-or-fingerprint JSON. The leaf name fixes v1.
    fn decode(bytes: &'a [u8]) -> Result<Self> {
        let (head, tail) = bytes.split_at_checked(18).ok_or(Unavailable)?;
        let size = u16::from_le_bytes(head[16..].try_into().expect("fixed record header")) as usize;
        let (pairing, evidence) = tail.split_at_checked(size).ok_or(Unavailable)?;
        if size > MAX_PAIRING_PATH
            || pairing.contains(&0)
            || evidence.len() > MAX_VERIFICATION_INPUT
        {
            return Err(Unavailable);
        }
        let pairing = Path::new(OsStr::from_bytes(pairing));
        if !pairing.is_absolute() {
            return Err(Unavailable);
        }
        Ok(Self {
            generation: head[..16].try_into().expect("fixed recovery generation"),
            pairing,
            evidence,
        })
    }

    fn encode(&self) -> Vec<u8> {
        let pairing = self.pairing.as_os_str().as_bytes();
        let mut bytes = Vec::with_capacity(18 + pairing.len() + self.evidence.len());
        bytes.extend_from_slice(&self.generation);
        bytes.extend_from_slice(&(pairing.len() as u16).to_le_bytes());
        bytes.extend_from_slice(pairing);
        bytes.extend_from_slice(self.evidence);
        bytes
    }

    fn verify(&self, target: FundingTarget) -> Result<VerifiedEvidence> {
        if self.generation != target.recovery_generation {
            return Err(Unavailable);
        }
        let (canonical, evidence) = authenticate_pairing(self.pairing, self.evidence, target)?;
        if canonical.as_os_str() != self.pairing.as_os_str() {
            return Err(Unavailable);
        }
        Ok(evidence)
    }
}

fn authenticate_pairing(
    pairing: &Path,
    document: &[u8],
    target: FundingTarget,
) -> Result<(PathBuf, VerifiedEvidence)> {
    let (directory, owner) = open_private_root(pairing).map_err(|_| Unavailable)?;
    let canonical = pairing.canonicalize().map_err(|_| Unavailable)?;
    if canonical.as_os_str().as_bytes().len() > MAX_PAIRING_PATH {
        return Err(Unavailable);
    }
    verify_directory(&canonical, owner, &directory).map_err(|_| Unavailable)?;
    let evidence = verify_document(&canonical, document)?;
    match_receive(
        &evidence,
        target.profile,
        target.wallet_id,
        target.account_id,
        target.operation_id,
        target.address_hash,
    )?;
    verify_directory(&canonical, owner, &directory).map_err(|_| Unavailable)?;
    Ok((canonical, evidence))
}

pub(crate) fn retain_funding_evidence(
    wallet_root: &Path,
    pairing: &Path,
    target: FundingTarget,
    evidence_json: &[u8],
) -> Result<()> {
    let (pairing, verified) = authenticate_pairing(pairing, evidence_json, target)?;
    let candidate = Record {
        generation: target.recovery_generation,
        pairing: &pairing,
        evidence: evidence_json,
    };
    let verify_prior = || {
        verify_private_published(wallet_root, RECORD, MAX_RECORD, |bytes| {
            let prior = Record::decode(bytes).map_err(|_| ErrorKind::InvalidData)?;
            if prior.pairing.as_os_str() != pairing.as_os_str()
                || prior.verify(target).map_err(|_| ErrorKind::InvalidData)? != verified
            {
                return Err(ErrorKind::InvalidData.into());
            }
            Ok(())
        })
        .map_err(|_| Unavailable)
    };
    if verify_prior()? {
        return Ok(());
    }
    if let Err(error) = publish_private_new(wallet_root, RECORD, &candidate.encode())
        && (error.kind() != ErrorKind::AlreadyExists || !verify_prior()?)
    {
        return Err(Unavailable);
    }
    Ok(())
}

/// Read only the fixed record in the active wallet's checked state directory.
/// No path or proof is taken from the integration request.
pub(crate) fn verify_retained_funding_evidence(
    wallet_root: &Path,
    profile: Profile,
    wallet_id: [u8; 16],
    account_id: [u8; 16],
    recovery_generation: [u8; 16],
    operation_id: [u8; 16],
    address_hash: [u8; 20],
) -> Result<()> {
    let bytes = read_private_bounded(wallet_root, RECORD, MAX_RECORD).map_err(|_| Unavailable)?;
    Record::decode(&bytes)?
        .verify(FundingTarget {
            profile,
            wallet_id,
            account_id,
            recovery_generation,
            operation_id,
            address_hash,
        })
        .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{backup_handoff as handoff, wallet_state::hex};
    use std::fs;

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn retained_words_proof_cannot_be_rebound_or_reuse_deleted_pairing() {
        let suffix = hex(handoff::random().unwrap().as_bytes());
        let scratch =
            Scratch(std::env::temp_dir().join(format!("olivine-funding-evidence-{suffix}")));
        let wallet = scratch.0.join("wallet");
        let pairing = scratch.0.join("pairing");
        handoff::ensure_private_directory(&scratch.0).unwrap();
        handoff::ensure_private_directory(&wallet).unwrap();
        handoff::ensure_private_directory(&pairing).unwrap();
        let source = handoff::Identity::from_secret(handoff::Secret::from_bytes([7; 32])).unwrap();
        let owner = handoff::Identity::from_secret(handoff::Secret::from_bytes([8; 32])).unwrap();
        handoff::establish(&pairing, handoff::KEY, source.secret.as_bytes()).unwrap();
        handoff::establish(&pairing, handoff::PEER, &owner.public).unwrap();

        let binding = Binding {
            profile: Profile::Mainnet,
            wallet_id: [1; 16],
            account_id: [2; 16],
            operation_id: [3; 16],
            child_index: 7,
            address_hash: [4; 20],
            package_sha256: [0; 32],
        };
        let request = handoff::SignedRequest::sign_words(
            handoff::InvitationId::new([6; 32]).unwrap(),
            binding,
            source.secret.as_bytes(),
            &source.public,
            &owner.public,
        )
        .unwrap();
        handoff::establish(&pairing, handoff::WORDS_REQUEST, &request.encode()).unwrap();
        let proof = request
            .verify(&source.public, &owner.public)
            .unwrap()
            .sign_words_proof(owner.secret.as_bytes())
            .unwrap()
            .encode();
        let document = format!("{{\"proof\":\"{}\"}}", hex(&proof));
        let target = FundingTarget {
            profile: binding.profile,
            wallet_id: binding.wallet_id,
            account_id: binding.account_id,
            recovery_generation: [5; 16],
            operation_id: binding.operation_id,
            address_hash: binding.address_hash,
        };
        let verify = |target: FundingTarget| {
            verify_retained_funding_evidence(
                &wallet,
                target.profile,
                target.wallet_id,
                target.account_id,
                target.recovery_generation,
                target.operation_id,
                target.address_hash,
            )
        };
        let retain =
            |target, evidence: &[u8]| retain_funding_evidence(&wallet, &pairing, target, evidence);
        assert_eq!(verify(target), Err(Unavailable));
        let mut wrong_proof = proof;
        wrong_proof[96] ^= 1;
        let wrong = format!("{{\"proof\":\"{}\"}}", hex(&wrong_proof));
        assert_eq!(retain(target, wrong.as_bytes()), Err(Unavailable));
        assert!(!wallet.join(RECORD).exists());
        retain(target, document.as_bytes()).unwrap();
        let saved = fs::read(wallet.join(RECORD)).unwrap();
        retain(target, format!(" {document}\n").as_bytes()).unwrap();
        verify(target).unwrap();
        let stale = FundingTarget {
            recovery_generation: [9; 16],
            ..target
        };
        assert_eq!(verify(stale), Err(Unavailable));
        assert_eq!(retain(stale, document.as_bytes()), Err(Unavailable));
        let different_operation = FundingTarget {
            operation_id: [8; 16],
            ..target
        };
        assert_eq!(verify(different_operation), Err(Unavailable));
        assert_eq!(
            retain(different_operation, document.as_bytes()),
            Err(Unavailable)
        );
        assert_eq!(fs::read(wallet.join(RECORD)).unwrap(), saved);
        fs::remove_file(pairing.join(handoff::WORDS_REQUEST)).unwrap();
        assert_eq!(verify(target), Err(Unavailable));
    }
}
