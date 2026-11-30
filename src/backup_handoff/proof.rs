//! Fixed, local backup handoff proofs. Signing keys are independently pinned
//! handoff identities; these proofs confer no wallet or network permission.

use std::fmt;

use crate::{bip32, contextual::Profile, hash::Sha256, schnorr, secp256k1};

const VERSION: u8 = 1;
const SHARED_REQUEST_VERSION: u8 = 2;
const WORDS_REQUEST_VERSION: u8 = 3;
pub(super) const INVITATION_LEN: usize = 33;
const RECEIVE_PAYLOAD_LEN: usize = 106;
const REQUEST_PAYLOAD_LEN: usize = RECEIVE_PAYLOAD_LEN + 32;
pub(super) const WORDS_REQUEST_LEN: usize = RECEIVE_PAYLOAD_LEN + 64;
pub(super) const SIGNED_REQUEST_LEN: usize = REQUEST_PAYLOAD_LEN + 64;
pub(super) const MAX_SIGNED_REQUEST_LEN: usize = SIGNED_REQUEST_LEN + 32;
pub(super) const ACKNOWLEDGMENT_LEN: usize = 32 + 64;
pub(super) const WORDS_PROOF_LEN: usize = INVITATION_LEN + 64;
pub(super) const RECIPIENT_CARD_LEN: usize = 1 + 32 + 64;

const SOURCE_DOMAIN: &[u8] = b"olivine/backup-handoff/source-request/v1\0";
const OWNER_DOMAIN: &[u8] = b"olivine/backup-handoff/owner-ack/v1\0";
const SHARED_SOURCE_DOMAIN: &[u8] = b"olivine/backup-handoff/source-request/v2\0";
const SHARED_OWNER_DOMAIN: &[u8] = b"olivine/backup-handoff/owner-ack/v2\0";
const WORDS_SOURCE_DOMAIN: &[u8] = b"olivine/backup-handoff/source-request/v3\0";
const WORDS_PROOF_DOMAIN: &[u8] = b"olivine/backup-handoff/owner-words-proof/v1\0";
const RECIPIENT_DOMAIN: &[u8] = b"olivine/backup-handoff/owner-recipient/v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ProofError;

impl fmt::Display for ProofError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("backup handoff proof unavailable")
    }
}

impl std::error::Error for ProofError {}

type Result<T> = std::result::Result<T, ProofError>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct InvitationId([u8; 32]);

impl InvitationId {
    pub(super) fn new(id: [u8; 32]) -> Result<Self> {
        if id == [0; 32] {
            return Err(ProofError);
        }
        Ok(Self(id))
    }

    pub(super) fn encode(self) -> [u8; INVITATION_LEN] {
        let mut bytes = [0; INVITATION_LEN];
        bytes[0] = VERSION;
        bytes[1..].copy_from_slice(&self.0);
        bytes
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; INVITATION_LEN] = bytes.try_into().map_err(|_| ProofError)?;
        if bytes[0] != VERSION {
            return Err(ProofError);
        }
        Self::new(bytes[1..].try_into().expect("fixed invitation layout"))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Binding {
    pub(super) profile: Profile,
    pub(super) wallet_id: [u8; 16],
    pub(super) account_id: [u8; 16],
    pub(super) operation_id: [u8; 16],
    pub(super) child_index: u32,
    pub(super) address_hash: [u8; 20],
    pub(super) package_sha256: [u8; 32],
}

impl Binding {
    fn check(self) -> Result<()> {
        if self.wallet_id == [0; 16]
            || self.account_id == [0; 16]
            || self.operation_id == [0; 16]
            || self.child_index >= bip32::EXHAUSTED
        {
            return Err(ProofError);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum RequestKind {
    File,
    Shared([u8; 32]),
    Words,
}

pub(super) struct SignedRequest {
    invitation: InvitationId,
    binding: Binding,
    kind: RequestKind,
    signature: [u8; 64],
}

impl SignedRequest {
    pub(super) fn sign(
        invitation: InvitationId,
        binding: Binding,
        source_secret: &[u8; 32],
        pinned_source: &[u8; 33],
        pinned_owner: &[u8; 33],
    ) -> Result<Self> {
        Self::sign_request(
            invitation,
            binding,
            RequestKind::File,
            source_secret,
            pinned_source,
            pinned_owner,
        )
    }

    pub(super) fn sign_shared(
        invitation: InvitationId,
        binding: Binding,
        encapsulation: [u8; 32],
        source_secret: &[u8; 32],
        pinned_source: &[u8; 33],
        pinned_owner: &[u8; 33],
    ) -> Result<Self> {
        check_x25519_bytes(&encapsulation)?;
        Self::sign_request(
            invitation,
            binding,
            RequestKind::Shared(encapsulation),
            source_secret,
            pinned_source,
            pinned_owner,
        )
    }

    pub(super) fn sign_words(
        invitation: InvitationId,
        binding: Binding,
        source_secret: &[u8; 32],
        pinned_source: &[u8; 33],
        pinned_owner: &[u8; 33],
    ) -> Result<Self> {
        if binding.package_sha256 != [0; 32] {
            return Err(ProofError);
        }
        Self::sign_request(
            invitation,
            binding,
            RequestKind::Words,
            source_secret,
            pinned_source,
            pinned_owner,
        )
    }

    fn sign_request(
        invitation: InvitationId,
        binding: Binding,
        kind: RequestKind,
        source_secret: &[u8; 32],
        pinned_source: &[u8; 33],
        pinned_owner: &[u8; 33],
    ) -> Result<Self> {
        binding.check()?;
        check_owner_pin(pinned_source, pinned_owner)?;
        check_signer(source_secret, pinned_source)?;
        let mut request = Self {
            invitation,
            binding,
            kind,
            signature: [0; 64],
        };
        let digest = request.digest(pinned_source, pinned_owner);
        request.signature = schnorr::sign(source_secret, &digest).map_err(|_| ProofError)?;
        Ok(request)
    }

    pub(super) fn invitation(&self) -> InvitationId {
        self.invitation
    }

    pub(super) fn is_words_only(&self) -> bool {
        matches!(self.kind, RequestKind::Words)
    }

    fn payload_len(&self) -> usize {
        if self.is_words_only() {
            RECEIVE_PAYLOAD_LEN
        } else {
            REQUEST_PAYLOAD_LEN
        }
    }

    // The request version precedes the invitation ID, profile, wallet/account/
    // operation IDs, big-endian child index, P2PKH HASH160 and package SHA-256.
    // A shared request adds the X25519 encapsulation before the signature.
    // A words-only request ends the payload at the HASH160.
    fn payload(&self) -> [u8; REQUEST_PAYLOAD_LEN] {
        let mut bytes = [0; REQUEST_PAYLOAD_LEN];
        bytes[..INVITATION_LEN].copy_from_slice(&self.invitation.encode());
        bytes[0] = match self.kind {
            RequestKind::File => VERSION,
            RequestKind::Shared(_) => SHARED_REQUEST_VERSION,
            RequestKind::Words => WORDS_REQUEST_VERSION,
        };
        bytes[33] = match self.binding.profile {
            Profile::Mainnet => 1,
            Profile::Chipnet => 2,
        };
        bytes[34..50].copy_from_slice(&self.binding.wallet_id);
        bytes[50..66].copy_from_slice(&self.binding.account_id);
        bytes[66..82].copy_from_slice(&self.binding.operation_id);
        bytes[82..86].copy_from_slice(&self.binding.child_index.to_be_bytes());
        bytes[86..106].copy_from_slice(&self.binding.address_hash);
        bytes[106..138].copy_from_slice(&self.binding.package_sha256);
        bytes
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(match self.kind {
            RequestKind::File => SIGNED_REQUEST_LEN,
            RequestKind::Shared(_) => MAX_SIGNED_REQUEST_LEN,
            RequestKind::Words => WORDS_REQUEST_LEN,
        });
        bytes.extend_from_slice(&self.payload()[..self.payload_len()]);
        if let RequestKind::Shared(encapsulation) = &self.kind {
            bytes.extend_from_slice(encapsulation);
        }
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        let kind = match (bytes.first().copied(), bytes.len()) {
            (Some(VERSION), SIGNED_REQUEST_LEN) => RequestKind::File,
            (Some(SHARED_REQUEST_VERSION), MAX_SIGNED_REQUEST_LEN) => {
                let key = bytes[REQUEST_PAYLOAD_LEN..REQUEST_PAYLOAD_LEN + 32]
                    .try_into()
                    .expect("fixed encapsulation layout");
                check_x25519_bytes(&key)?;
                RequestKind::Shared(key)
            }
            (Some(WORDS_REQUEST_VERSION), WORDS_REQUEST_LEN) => RequestKind::Words,
            _ => return Err(ProofError),
        };
        let invitation = InvitationId::new(
            bytes[1..INVITATION_LEN]
                .try_into()
                .expect("fixed invitation layout"),
        )?;
        let binding = Binding {
            profile: match bytes[33] {
                1 => Profile::Mainnet,
                2 => Profile::Chipnet,
                _ => return Err(ProofError),
            },
            wallet_id: bytes[34..50].try_into().expect("fixed request layout"),
            account_id: bytes[50..66].try_into().expect("fixed request layout"),
            operation_id: bytes[66..82].try_into().expect("fixed request layout"),
            child_index: u32::from_be_bytes(
                bytes[82..86].try_into().expect("fixed request layout"),
            ),
            address_hash: bytes[86..106].try_into().expect("fixed request layout"),
            package_sha256: if matches!(kind, RequestKind::Words) {
                [0; 32]
            } else {
                bytes[106..138].try_into().expect("fixed request layout")
            },
        };
        binding.check()?;
        let signature = bytes[bytes.len() - 64..]
            .try_into()
            .expect("fixed source signature layout");
        Ok(Self {
            invitation,
            binding,
            kind,
            signature,
        })
    }

    fn digest(&self, pinned_source: &[u8; 33], pinned_owner: &[u8; 33]) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(match self.kind {
            RequestKind::File => SOURCE_DOMAIN,
            RequestKind::Shared(_) => SHARED_SOURCE_DOMAIN,
            RequestKind::Words => WORDS_SOURCE_DOMAIN,
        });
        digest.update(pinned_source);
        digest.update(pinned_owner);
        digest.update(&self.payload()[..self.payload_len()]);
        if let RequestKind::Shared(encapsulation) = &self.kind {
            digest.update(encapsulation);
        }
        digest.finalize()
    }

    pub(super) fn verify(
        &self,
        pinned_source: &[u8; 33],
        pinned_owner: &[u8; 33],
    ) -> Result<VerifiedRequest> {
        check_owner_pin(pinned_source, pinned_owner)?;
        let digest = self.digest(pinned_source, pinned_owner);
        schnorr::verify(pinned_source, &digest, &self.signature).map_err(|_| ProofError)?;
        let owner_digest = |domain: &[u8]| {
            let mut hash = Sha256::new();
            hash.update(domain);
            hash.update(&digest);
            hash.update(&self.signature);
            hash.finalize()
        };
        Ok(VerifiedRequest {
            invitation: self.invitation,
            binding: self.binding,
            encapsulation: match self.kind {
                RequestKind::Shared(encapsulation) => Some(encapsulation),
                _ => None,
            },
            owner: *pinned_owner,
            acknowledgment_digest: match self.kind {
                RequestKind::File => Some(owner_digest(OWNER_DOMAIN)),
                RequestKind::Shared(_) => Some(owner_digest(SHARED_OWNER_DOMAIN)),
                RequestKind::Words => None,
            },
            words_proof_digest: owner_digest(WORDS_PROOF_DOMAIN),
        })
    }
}

/// Authenticates the source and expected bindings. The owner workflow must
/// check its saved package or restored words before signing the matching proof.
pub(super) struct VerifiedRequest {
    invitation: InvitationId,
    binding: Binding,
    encapsulation: Option<[u8; 32]>,
    owner: [u8; 33],
    acknowledgment_digest: Option<[u8; 32]>,
    words_proof_digest: [u8; 32],
}

impl VerifiedRequest {
    pub(super) fn binding(&self) -> Binding {
        self.binding
    }

    pub(super) fn encapsulation(&self) -> Option<[u8; 32]> {
        self.encapsulation
    }

    pub(super) fn sign_acknowledgment(&self, owner_secret: &[u8; 32]) -> Result<Acknowledgment> {
        let digest = self.acknowledgment_digest.as_ref().ok_or(ProofError)?;
        check_signer(owner_secret, &self.owner)?;
        let signature = schnorr::sign(owner_secret, digest).map_err(|_| ProofError)?;
        Ok(Acknowledgment {
            invitation: self.invitation,
            signature,
        })
    }

    pub(super) fn verify_acknowledgment(&self, acknowledgment: &Acknowledgment) -> Result<()> {
        if acknowledgment.invitation != self.invitation {
            return Err(ProofError);
        }
        let digest = self.acknowledgment_digest.as_ref().ok_or(ProofError)?;
        schnorr::verify(&self.owner, digest, &acknowledgment.signature).map_err(|_| ProofError)
    }

    pub(super) fn sign_words_proof(&self, owner_secret: &[u8; 32]) -> Result<WordsProof> {
        check_signer(owner_secret, &self.owner)?;
        let signature =
            schnorr::sign(owner_secret, &self.words_proof_digest).map_err(|_| ProofError)?;
        Ok(WordsProof {
            invitation: self.invitation,
            signature,
        })
    }

    pub(super) fn verify_words_proof(&self, proof: &WordsProof) -> Result<()> {
        if proof.invitation != self.invitation {
            return Err(ProofError);
        }
        schnorr::verify(&self.owner, &self.words_proof_digest, &proof.signature)
            .map_err(|_| ProofError)
    }
}

pub(super) struct Acknowledgment {
    invitation: InvitationId,
    signature: [u8; 64],
}

impl Acknowledgment {
    pub(super) fn encode(&self) -> [u8; ACKNOWLEDGMENT_LEN] {
        let mut bytes = [0; ACKNOWLEDGMENT_LEN];
        bytes[..32].copy_from_slice(&self.invitation.0);
        bytes[32..].copy_from_slice(&self.signature);
        bytes
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; ACKNOWLEDGMENT_LEN] = bytes.try_into().map_err(|_| ProofError)?;
        Ok(Self {
            invitation: InvitationId::new(
                bytes[..32].try_into().expect("fixed acknowledgment ID"),
            )?,
            signature: bytes[32..]
                .try_into()
                .expect("fixed owner signature layout"),
        })
    }
}

/// The paired owner's proof for the exact receive child reproduced from words.
pub(super) struct WordsProof {
    invitation: InvitationId,
    signature: [u8; 64],
}

impl WordsProof {
    pub(super) fn invitation(&self) -> InvitationId {
        self.invitation
    }

    pub(super) fn encode(&self) -> [u8; WORDS_PROOF_LEN] {
        let mut bytes = [0; WORDS_PROOF_LEN];
        bytes[..INVITATION_LEN].copy_from_slice(&self.invitation.encode());
        bytes[INVITATION_LEN..].copy_from_slice(&self.signature);
        bytes
    }

    pub(super) fn decode(bytes: &[u8; WORDS_PROOF_LEN]) -> Result<Self> {
        Ok(Self {
            invitation: InvitationId::decode(&bytes[..INVITATION_LEN])?,
            signature: bytes[INVITATION_LEN..]
                .try_into()
                .expect("fixed words proof signature layout"),
        })
    }
}

/// The owner's X25519 public key, authenticated by the separately paired
/// signing identity for this exact source and owner pair.
pub(super) struct RecipientCard {
    recipient: [u8; 32],
    signature: [u8; 64],
}

impl RecipientCard {
    pub(super) fn sign(
        recipient: [u8; 32],
        owner_secret: &[u8; 32],
        pinned_source: &[u8; 33],
        pinned_owner: &[u8; 33],
    ) -> Result<Self> {
        check_x25519_bytes(&recipient)?;
        check_owner_pin(pinned_source, pinned_owner)?;
        secp256k1::validate_public_key(pinned_source).map_err(|_| ProofError)?;
        check_signer(owner_secret, pinned_owner)?;
        let signature = schnorr::sign(
            owner_secret,
            &Self::digest(&recipient, pinned_source, pinned_owner),
        )
        .map_err(|_| ProofError)?;
        Ok(Self {
            recipient,
            signature,
        })
    }

    pub(super) fn encode(&self) -> [u8; RECIPIENT_CARD_LEN] {
        let mut bytes = [0; RECIPIENT_CARD_LEN];
        bytes[0] = VERSION;
        bytes[1..33].copy_from_slice(&self.recipient);
        bytes[33..].copy_from_slice(&self.signature);
        bytes
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; RECIPIENT_CARD_LEN] = bytes.try_into().map_err(|_| ProofError)?;
        if bytes[0] != VERSION {
            return Err(ProofError);
        }
        let recipient = bytes[1..33].try_into().expect("fixed recipient key layout");
        check_x25519_bytes(&recipient)?;
        let signature = bytes[33..]
            .try_into()
            .expect("fixed owner signature layout");
        Ok(Self {
            recipient,
            signature,
        })
    }

    pub(super) fn verify(
        &self,
        pinned_source: &[u8; 33],
        pinned_owner: &[u8; 33],
    ) -> Result<[u8; 32]> {
        check_owner_pin(pinned_source, pinned_owner)?;
        secp256k1::validate_public_key(pinned_source).map_err(|_| ProofError)?;
        schnorr::verify(
            pinned_owner,
            &Self::digest(&self.recipient, pinned_source, pinned_owner),
            &self.signature,
        )
        .map_err(|_| ProofError)?;
        Ok(self.recipient)
    }

    fn digest(recipient: &[u8; 32], pinned_source: &[u8; 33], pinned_owner: &[u8; 33]) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(RECIPIENT_DOMAIN);
        digest.update(pinned_source);
        digest.update(pinned_owner);
        digest.update(&[VERSION]);
        digest.update(recipient);
        digest.finalize()
    }
}

// Reject an absent key in the wire format. The key exchange separately
// refuses every public input that produces an all-zero shared secret.
fn check_x25519_bytes(key: &[u8; 32]) -> Result<()> {
    if *key == [0; 32] {
        Err(ProofError)
    } else {
        Ok(())
    }
}

fn check_owner_pin(source: &[u8; 33], owner: &[u8; 33]) -> Result<()> {
    if source == owner {
        return Err(ProofError);
    }
    secp256k1::validate_public_key(owner).map_err(|_| ProofError)
}

fn check_signer(secret: &[u8; 32], public: &[u8; 33]) -> Result<()> {
    let derived = secp256k1::public_key(secret).map_err(|_| ProofError)?;
    if derived != *public {
        return Err(ProofError);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> Binding {
        Binding {
            profile: Profile::Chipnet,
            wallet_id: [0x11; 16],
            account_id: [0x22; 16],
            operation_id: [0x33; 16],
            child_index: 0x0102_0304,
            address_hash: [0x44; 20],
            package_sha256: [0x55; 32],
        }
    }

    #[test]
    fn a_retained_acknowledgment_requires_the_callers_exact_binding() {
        use crate::{backup_handoff as handoff, cashaddr, wallet_state};
        use std::{fs, path::PathBuf};

        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let nonce = handoff::random().unwrap();
        let scratch = Scratch(std::env::temp_dir().canonicalize().unwrap().join(format!(
            "olivine-retained-ack-{}",
            wallet_state::hex(nonce.as_bytes())
        )));
        handoff::ensure_private_directory(&scratch.0).unwrap();
        let source_secret = [1; 32];
        let owner_secret = [2; 32];
        let source = secp256k1::public_key(&source_secret).unwrap();
        let owner = secp256k1::public_key(&owner_secret).unwrap();
        let invitation = InvitationId::new([0x99; 32]).unwrap();
        let expected = format!(
            r#"{{"network":"chipnet","wallet_id":"{}","account_id":"{}","operation_id":"{}","address":"{}","backup_sha256":"{}"}}"#,
            "11".repeat(16),
            "22".repeat(16),
            "33".repeat(16),
            cashaddr::encode(wallet_state::address_network(Profile::Chipnet), &[0x44; 20]),
            "55".repeat(32),
        );
        for (name, request) in [
            (
                "legacy",
                SignedRequest::sign(invitation, binding(), &source_secret, &source, &owner)
                    .unwrap(),
            ),
            (
                "shared",
                SignedRequest::sign_shared(
                    invitation,
                    binding(),
                    [0x6a; 32],
                    &source_secret,
                    &source,
                    &owner,
                )
                .unwrap(),
            ),
        ] {
            let pairing = scratch.0.join(name);
            handoff::ensure_private_directory(&pairing).unwrap();
            handoff::establish(&pairing, handoff::KEY, &source_secret).unwrap();
            handoff::pin_peer(&pairing, owner).unwrap();
            handoff::establish(&pairing, handoff::REQUEST, &request.encode()).unwrap();
            assert!(
                handoff::verify_retained_acknowledgment(&pairing, expected.as_bytes()).is_err()
            );

            let ack = request
                .verify(&source, &owner)
                .unwrap()
                .sign_acknowledgment(&owner_secret)
                .unwrap();
            let mut document = format!("{}\n", wallet_state::hex(&ack.encode())).into_bytes();
            let returned = scratch.0.join("returned.txt");
            fs::write(&returned, &document).unwrap();
            handoff::accept_acknowledgment(&pairing, &returned).unwrap();
            fs::remove_file(returned).unwrap();
            handoff::verify_retained_acknowledgment(&pairing, expected.as_bytes()).unwrap();
            let wrong = expected.replace(&"33".repeat(16), &"34".repeat(16));
            assert!(handoff::verify_retained_acknowledgment(&pairing, wrong.as_bytes()).is_err());

            // A previously accepted acknowledgment still needs a valid signature.
            document[64] = if document[64] == b'0' { b'1' } else { b'0' };
            fs::write(pairing.join(handoff::ACK), document).unwrap();
            assert!(
                handoff::verify_retained_acknowledgment(&pairing, expected.as_bytes()).is_err()
            );
        }
    }

    #[test]
    fn words_proof_verification_is_read_only_and_binds_the_exact_receive_request() {
        use crate::{backup_handoff as handoff, cashaddr, wallet_state};
        use std::{fs, path::PathBuf};

        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let nonce = handoff::random().unwrap();
        let pairing = Scratch(std::env::temp_dir().canonicalize().unwrap().join(format!(
            "olivine-words-proof-{}",
            wallet_state::hex(nonce.as_bytes())
        )));
        handoff::ensure_private_directory(&pairing.0).unwrap();
        let source_secret = [1; 32];
        let owner_secret = [2; 32];
        let source = secp256k1::public_key(&source_secret).unwrap();
        let owner = secp256k1::public_key(&owner_secret).unwrap();
        let invitation = InvitationId::new([0x99; 32]).unwrap();
        let original = binding();
        let signed =
            SignedRequest::sign(invitation, original, &source_secret, &source, &owner).unwrap();
        handoff::establish(&pairing.0, handoff::KEY, &source_secret).unwrap();
        handoff::pin_peer(&pairing.0, owner).unwrap();
        handoff::establish(&pairing.0, handoff::REQUEST, &signed.encode()).unwrap();

        let authenticated = signed.verify(&source, &owner).unwrap();
        let proof = authenticated
            .sign_words_proof(&owner_secret)
            .unwrap()
            .encode();
        let address =
            cashaddr::encode(wallet_state::address_network(Profile::Chipnet), &[0x44; 20]);
        let exported = |bytes: &[u8]| {
            format!(
                r#"{{"network":"chipnet","wallet_id":"{}","account_id":"{}","operation_id":"{}","child_index":"16909060","address":"{address}","proof":"{}"}}"#,
                "11".repeat(16),
                "22".repeat(16),
                "33".repeat(16),
                wallet_state::hex(bytes)
            )
        };
        let expected = exported(&proof);
        for _ in 0..2 {
            handoff::verify_words_proof(&pairing.0, expected.as_bytes()).unwrap();
        }
        for (correct, wrong) in [
            ("chipnet".into(), "mainnet".into()),
            ("11".repeat(16), "12".repeat(16)),
            ("22".repeat(16), "23".repeat(16)),
            ("33".repeat(16), "34".repeat(16)),
            ("16909060".into(), "016909060".into()),
            (
                address.clone(),
                cashaddr::encode(wallet_state::address_network(Profile::Chipnet), &[0x45; 20]),
            ),
        ] {
            let changed = expected.replacen(&correct, &wrong, 1);
            assert!(handoff::verify_words_proof(&pairing.0, changed.as_bytes()).is_err());
        }

        // A different operation signed by both of the same identities
        // cannot satisfy the retained request, even with the same invitation.
        let different = Binding {
            operation_id: [0x34; 16],
            ..original
        };
        let wrong_proof =
            SignedRequest::sign(invitation, different, &source_secret, &source, &owner)
                .unwrap()
                .verify(&source, &owner)
                .unwrap()
                .sign_words_proof(&owner_secret)
                .unwrap()
                .encode();
        assert!(
            handoff::verify_words_proof(&pairing.0, exported(&wrong_proof).as_bytes()).is_err()
        );

        // Altering the envelope length cannot turn either proof into the other.
        let ack = authenticated
            .sign_acknowledgment(&owner_secret)
            .unwrap()
            .encode();
        let relabeled_ack = [&[1], ack.as_slice()].concat();
        assert!(
            handoff::verify_words_proof(&pairing.0, exported(&relabeled_ack).as_bytes()).is_err()
        );
        let relabeled_words = Acknowledgment::decode(&proof[1..]).unwrap();
        assert!(
            authenticated
                .verify_acknowledgment(&relabeled_words)
                .is_err()
        );
        assert_eq!(fs::read_dir(&pairing.0).unwrap().count(), 3);

        let words_invitation = InvitationId::new([0x98; 32]).unwrap();
        let words = SignedRequest::sign_words(
            words_invitation,
            Binding {
                package_sha256: [0; 32],
                ..original
            },
            &source_secret,
            &source,
            &owner,
        )
        .unwrap();
        let wire = words.encode();
        let mut prefix = signed.encode()[..106].to_vec();
        prefix[0] = 3;
        prefix[1..33].fill(0x98);
        let digest = crate::hash::sha256(
            &[
                b"olivine/backup-handoff/source-request/v3\0".as_slice(),
                &source,
                &owner,
                &prefix,
            ]
            .concat(),
        );
        let signature = schnorr::sign(&source_secret, &digest).unwrap();
        assert_eq!(wire, [prefix.as_slice(), &signature].concat());
        assert_eq!(wire.len(), 170);
        handoff::establish(&pairing.0, handoff::WORDS_REQUEST, &wire).unwrap();
        let verified_words = words.verify(&source, &owner).unwrap();
        assert!(verified_words.sign_acknowledgment(&owner_secret).is_err());
        let same_invitation_file =
            SignedRequest::sign(words_invitation, original, &source_secret, &source, &owner)
                .unwrap();
        let file_proof = same_invitation_file.verify(&source, &owner).unwrap();
        let file_ack = file_proof.sign_acknowledgment(&owner_secret).unwrap();
        assert!(verified_words.verify_acknowledgment(&file_ack).is_err());
        let words_proof = verified_words
            .sign_words_proof(&owner_secret)
            .unwrap()
            .encode();
        let words_expected = exported(&words_proof);
        for _ in 0..2 {
            handoff::verify_words_proof(&pairing.0, words_expected.as_bytes()).unwrap();
            handoff::verify_words_proof(&pairing.0, expected.as_bytes()).unwrap();
        }
        let wrong_context = words_expected.replacen(&"33".repeat(16), &"34".repeat(16), 1);
        assert!(handoff::verify_words_proof(&pairing.0, wrong_context.as_bytes()).is_err());

        let shared = SignedRequest::sign_shared(
            invitation,
            original,
            [0x6a; 32],
            &source_secret,
            &source,
            &owner,
        )
        .unwrap();
        fs::write(pairing.0.join(handoff::REQUEST), shared.encode()).unwrap();
        let shared_proof = shared
            .verify(&source, &owner)
            .unwrap()
            .sign_words_proof(&owner_secret)
            .unwrap()
            .encode();
        handoff::verify_words_proof(&pairing.0, exported(&shared_proof).as_bytes()).unwrap();

        // A matching v3 invitation cannot fall back to a differently signed
        // file request even when both were signed for the same binding.
        fs::write(
            pairing.0.join(handoff::REQUEST),
            same_invitation_file.encode(),
        )
        .unwrap();
        let file_words = file_proof.sign_words_proof(&owner_secret).unwrap().encode();
        assert!(handoff::verify_words_proof(&pairing.0, exported(&file_words).as_bytes()).is_err());
        handoff::verify_words_proof(&pairing.0, words_expected.as_bytes()).unwrap();
        assert_eq!(fs::read_dir(&pairing.0).unwrap().count(), 4);
    }

    #[test]
    fn public_tokens_are_minimal_and_acknowledge_only_the_exact_signed_request() {
        let source_secret = [1; 32];
        let owner_secret = [2; 32];
        let source = secp256k1::public_key(&source_secret).unwrap();
        let owner = secp256k1::public_key(&owner_secret).unwrap();
        let invitation = InvitationId::new([0x99; 32]).unwrap();
        let mut invitation_fixture = [0x99; 33];
        invitation_fixture[0] = 1;
        assert_eq!(invitation.encode(), invitation_fixture);

        let request =
            SignedRequest::sign(invitation, binding(), &source_secret, &source, &owner).unwrap();
        let wire = request.encode();
        // Construct the preexisting v1 transcript independently of the
        // version-aware encoder, including its unchanged authorization domains.
        let legacy_payload = [
            invitation_fixture.as_slice(),
            &[2],
            &[0x11; 16],
            &[0x22; 16],
            &[0x33; 16],
            &[1, 2, 3, 4],
            &[0x44; 20],
            &[0x55; 32],
        ]
        .concat();
        let legacy_source_digest = crate::hash::sha256(
            &[
                b"olivine/backup-handoff/source-request/v1\0".as_slice(),
                &source,
                &owner,
                &legacy_payload,
            ]
            .concat(),
        );
        let legacy_source_signature = schnorr::sign(&source_secret, &legacy_source_digest).unwrap();
        assert_eq!(
            wire,
            [legacy_payload.as_slice(), &legacy_source_signature].concat()
        );
        assert_eq!(&wire[..33], &invitation_fixture);
        assert_eq!(&wire[82..86], &[1, 2, 3, 4]);
        let request = SignedRequest::decode(&wire).unwrap();
        assert!(request.invitation() == InvitationId::decode(&invitation_fixture).unwrap());
        let verified = request.verify(&source, &owner).unwrap();
        assert!(verified.binding() == binding());
        assert_eq!(verified.encapsulation(), None);
        let acknowledgment = verified
            .sign_acknowledgment(&owner_secret)
            .unwrap()
            .encode();
        assert_eq!(acknowledgment.len(), 96);
        assert_eq!(&acknowledgment[..32], &[0x99; 32]);
        let legacy_owner_digest = crate::hash::sha256(
            &[
                b"olivine/backup-handoff/owner-ack/v1\0".as_slice(),
                &legacy_source_digest,
                &legacy_source_signature,
            ]
            .concat(),
        );
        let legacy_owner_signature = schnorr::sign(&owner_secret, &legacy_owner_digest).unwrap();
        assert_eq!(&acknowledgment[32..], &legacy_owner_signature);
        let words_proof = verified.sign_words_proof(&owner_secret).unwrap().encode();
        let words_digest = crate::hash::sha256(
            &[
                b"olivine/backup-handoff/owner-words-proof/v1\0".as_slice(),
                &legacy_source_digest,
                &legacy_source_signature,
            ]
            .concat(),
        );
        assert_eq!(&words_proof[..33], &invitation_fixture);
        assert_eq!(
            &words_proof[33..],
            &schnorr::sign(&owner_secret, &words_digest).unwrap()
        );
        assert!(verified.sign_words_proof(&source_secret).is_err());
        let acknowledgment = Acknowledgment::decode(&acknowledgment).unwrap();
        assert!(verified.verify_acknowledgment(&acknowledgment).is_ok());
        assert!(verified.sign_acknowledgment(&source_secret).is_err());

        // Each changed binding remains structurally well-formed, but cannot
        // be authenticated by the original signature.
        for index in [1, 33, 34, 50, 66, 85, 86, 106, 138] {
            let mut changed = wire.clone();
            if index == 33 {
                changed[index] = 1;
            } else {
                changed[index] ^= 1;
            }
            assert!(
                SignedRequest::decode(&changed)
                    .unwrap()
                    .verify(&source, &owner)
                    .is_err()
            );
        }
        let other = secp256k1::public_key(&[3; 32]).unwrap();
        assert!(request.verify(&other, &owner).is_err());
        assert!(request.verify(&source, &other).is_err());
        assert!(request.verify(&source, &source).is_err());
        let mut changed_binding = binding();
        changed_binding.package_sha256[0] ^= 1;
        let other_request =
            SignedRequest::sign(invitation, changed_binding, &source_secret, &source, &owner)
                .unwrap()
                .verify(&source, &owner)
                .unwrap();
        assert!(
            other_request
                .verify_acknowledgment(&acknowledgment)
                .is_err()
        );

        let source_domain_signature =
            schnorr::sign(&owner_secret, &request.digest(&source, &owner)).unwrap();
        let wrong_domain = Acknowledgment {
            invitation,
            signature: source_domain_signature,
        };
        assert!(verified.verify_acknowledgment(&wrong_domain).is_err());
    }

    #[test]
    fn fixed_encodings_reject_other_versions_lengths_and_invalid_indices() {
        let mut request = [0x11; SIGNED_REQUEST_LEN];
        request[0] = 1;
        request[33] = 2;
        assert!(SignedRequest::decode(&request).is_ok());
        assert!(SignedRequest::decode(&request[..SIGNED_REQUEST_LEN - 1]).is_err());
        assert!(SignedRequest::decode(&[0; SIGNED_REQUEST_LEN + 1]).is_err());
        request[0] = 2;
        assert!(InvitationId::decode(&request[..INVITATION_LEN]).is_err());
        assert!(SignedRequest::decode(&request).is_err());
        request[0] = 1;
        request[82] = 0x80;
        assert!(SignedRequest::decode(&request).is_err());
        request[82] = 0;
        request[50..66].fill(0);
        assert!(SignedRequest::decode(&request).is_err());
        assert!(Acknowledgment::decode(&[0; ACKNOWLEDGMENT_LEN]).is_err());
        assert!(Acknowledgment::decode(&[1; ACKNOWLEDGMENT_LEN + 1]).is_err());
    }

    #[test]
    fn shared_request_binds_the_encapsulation_and_separates_acknowledgments() {
        let source_secret = [1; 32];
        let owner_secret = [2; 32];
        let source = secp256k1::public_key(&source_secret).unwrap();
        let owner = secp256k1::public_key(&owner_secret).unwrap();
        let other = secp256k1::public_key(&[3; 32]).unwrap();
        let invitation = InvitationId::new([0x99; 32]).unwrap();
        let encapsulation = [0x6a; 32];

        let request = SignedRequest::sign_shared(
            invitation,
            binding(),
            encapsulation,
            &source_secret,
            &source,
            &owner,
        )
        .unwrap();
        let wire = request.encode();
        assert_eq!(wire.len(), MAX_SIGNED_REQUEST_LEN);
        assert_eq!(wire[0], 2);
        assert_eq!(&wire[138..170], &encapsulation);
        let request = SignedRequest::decode(&wire).unwrap();
        assert_eq!(request.invitation().encode(), invitation.encode());
        let verified = request.verify(&source, &owner).unwrap();
        assert!(verified.binding() == binding());
        assert_eq!(verified.encapsulation(), Some(encapsulation));
        assert!(request.verify(&source, &other).is_err());
        assert!(request.verify(&other, &owner).is_err());
        let acknowledgment = verified.sign_acknowledgment(&owner_secret).unwrap();
        verified.verify_acknowledgment(&acknowledgment).unwrap();

        let mut changed = wire.clone();
        changed[138] ^= 1;
        assert!(
            SignedRequest::decode(&changed)
                .unwrap()
                .verify(&source, &owner)
                .is_err()
        );
        assert!(SignedRequest::decode(&wire[..SIGNED_REQUEST_LEN]).is_err());
        let mut mislabeled = wire;
        mislabeled[0] = VERSION;
        assert!(SignedRequest::decode(&mislabeled).is_err());
        let different_encapsulation = SignedRequest::sign_shared(
            invitation,
            binding(),
            [0x6b; 32],
            &source_secret,
            &source,
            &owner,
        )
        .unwrap()
        .verify(&source, &owner)
        .unwrap();
        assert!(
            different_encapsulation
                .verify_acknowledgment(&acknowledgment)
                .is_err()
        );
        let legacy = SignedRequest::sign(invitation, binding(), &source_secret, &source, &owner)
            .unwrap()
            .verify(&source, &owner)
            .unwrap();
        assert!(legacy.verify_acknowledgment(&acknowledgment).is_err());
        changed[138..170].fill(0);
        assert!(SignedRequest::decode(&changed).is_err());
    }

    #[test]
    fn owner_card_authenticates_only_its_recipient_and_paired_identities() {
        let source_secret = [1; 32];
        let owner_secret = [2; 32];
        let source = secp256k1::public_key(&source_secret).unwrap();
        let owner = secp256k1::public_key(&owner_secret).unwrap();
        let other = secp256k1::public_key(&[3; 32]).unwrap();
        let recipient = [0x6a; 32];
        let wire = RecipientCard::sign(recipient, &owner_secret, &source, &owner)
            .unwrap()
            .encode();
        assert_eq!(wire[0], 1);
        assert_eq!(&wire[1..33], &recipient);
        let card = RecipientCard::decode(&wire).unwrap();
        assert_eq!(card.verify(&source, &owner).unwrap(), recipient);
        assert!(card.verify(&other, &owner).is_err());
        assert!(card.verify(&source, &other).is_err());
        assert!(card.verify(&owner, &source).is_err());
        assert!(RecipientCard::sign(recipient, &source_secret, &source, &owner).is_err());
        assert!(RecipientCard::sign([0; 32], &owner_secret, &source, &owner).is_err());
        assert!(RecipientCard::decode(&wire[..RECIPIENT_CARD_LEN - 1]).is_err());
        let mut altered = wire;
        altered[1] ^= 1;
        assert!(
            RecipientCard::decode(&altered)
                .unwrap()
                .verify(&source, &owner)
                .is_err()
        );
        altered[0] = 2;
        assert!(RecipientCard::decode(&altered).is_err());
    }
}
