//! Signed ordinary-device offers and their exact owner acknowledgments.

use super::{Identity, Result, Unavailable, hpke, proof::RecipientCard, shared::portable};
use crate::{
    contextual::Profile,
    hash::{Sha256, sha256},
    local_client::MAX_PACKAGE,
    schnorr, secp256k1,
    wallet::{Secret, paired::PairSource},
    wallet_scan::DerivationChain::{Change, Receive},
    wallet_state::paired_allocation::{AllocationPlan, BranchPlan},
};
use std::ops::Range;

const VERSION: u8 = 1;
const BASE_DOMAIN: &[u8] = b"olivine/ordinary-pair/base/v1\0";
const EXPORT_DOMAIN: &[u8] = b"olivine/ordinary-pair/vault-code/v1";
const SIGN_DOMAIN: &[u8] = b"olivine/ordinary-pair/offer-signature/v1\0";
const OFFER_DOMAIN: &[u8] = b"olivine/ordinary-pair/signed-offer/v1\0";
const ACK_DOMAIN: &[u8] = b"olivine/ordinary-pair/owner-ack/v1\0";

const SOURCE: Range<usize> = 1..34;
const OWNER: Range<usize> = 34..67;
const RECIPIENT: Range<usize> = 67..99;
const NONCE: Range<usize> = 99..131;
const PROFILE: usize = 131;
const WALLET: Range<usize> = 132..148;
const ACCOUNT: Range<usize> = 148..164;
const GENERATION: Range<usize> = 164..180;
const OPERATION: Range<usize> = 180..196;
const CHILD: Range<usize> = 196..200;
const ADDRESS: Range<usize> = 200..220;
const RECEIVE_CUTOVER: Range<usize> = 220..224;
const RECEIVE_END: Range<usize> = 224..228;
const CHANGE_CUTOVER: Range<usize> = 228..232;
const CHANGE_END: Range<usize> = 232..236;
const ENCAPSULATION: Range<usize> = 236..268;
const BASE_LEN: usize = ENCAPSULATION.end;
const PACKAGE_HASH: Range<usize> = BASE_LEN..BASE_LEN + 32;
const BODY_LEN: usize = PACKAGE_HASH.end;
pub(super) const OFFER_LEN: usize = BODY_LEN + 64;
const ACK_BODY_LEN: usize = 1 + 32;
pub(super) const ACK_LEN: usize = ACK_BODY_LEN + 64;

pub(super) struct PreparedOffer {
    base: [u8; BASE_LEN],
    base_digest: [u8; 32],
    code: Secret<64>,
}

impl PreparedOffer {
    /// The caller supplies one retained nonce and ephemeral key per invitation.
    pub(super) fn new(
        source: &Identity,
        owner_pin: &[u8; 33],
        recipient_card: &[u8],
        pair: PairSource,
        nonce: [u8; 32],
        ephemeral: &Secret<32>,
    ) -> Result<Self> {
        check_pins(&source.public, owner_pin)?;
        check_source(pair)?;
        if nonce == [0; 32] || *ephemeral.as_bytes() == [0; 32] {
            return Err(Unavailable);
        }
        let recipient = RecipientCard::decode(recipient_card)
            .and_then(|card| card.verify(&source.public, owner_pin))
            .map_err(|_| Unavailable)?;
        let enc = hpke::public_key(ephemeral.as_bytes());
        let base = encode_base(&source.public, owner_pin, &recipient, &nonce, pair, &enc);
        let base_digest = digest(BASE_DOMAIN, &base);
        let (actual_enc, raw) = hpke::sender(
            ephemeral.as_bytes(),
            &recipient,
            &base_digest,
            EXPORT_DOMAIN,
        )
        .ok_or(Unavailable)?;
        if actual_enc != enc {
            return Err(Unavailable);
        }
        Ok(Self {
            base,
            base_digest,
            code: portable(raw),
        })
    }

    /// Commit this digest to the source wallet before preparing the package.
    pub(super) fn base_digest(&self) -> [u8; 32] {
        self.base_digest
    }

    pub(super) fn recovery_code(&self) -> &[u8; 64] {
        self.code.as_bytes()
    }

    /// Sign the exact encrypted package obtained from the sealed source wallet.
    pub(super) fn finish(
        &self,
        source: &Identity,
        encrypted_package: &[u8],
    ) -> Result<[u8; OFFER_LEN]> {
        if source.public != field::<33>(&self.base, SOURCE) {
            return Err(Unavailable);
        }
        let mut offer = [0; OFFER_LEN];
        offer[..BASE_LEN].copy_from_slice(&self.base);
        offer[PACKAGE_HASH].copy_from_slice(&package_hash(encrypted_package)?);
        let message = digest(SIGN_DOMAIN, &offer[..BODY_LEN]);
        let signature =
            schnorr::sign(source.secret.as_bytes(), &message).map_err(|_| Unavailable)?;
        offer[BODY_LEN..].copy_from_slice(&signature);
        Ok(offer)
    }
}

pub(super) struct VerifiedOffer {
    owner: [u8; 33],
    recipient: [u8; 32],
    enc: [u8; 32],
    pair: PairSource,
    base_digest: [u8; 32],
    offer_digest: [u8; 32],
}

impl VerifiedOffer {
    pub(super) fn verify(
        offer: &[u8],
        encrypted_package: &[u8],
        source_pin: &[u8; 33],
        owner_pin: &[u8; 33],
    ) -> Result<Self> {
        let offer: &[u8; OFFER_LEN] = offer.try_into().map_err(|_| Unavailable)?;
        check_pins(source_pin, owner_pin)?;
        let recipient = field(offer, RECIPIENT);
        let enc = field(offer, ENCAPSULATION);
        if offer[0] != VERSION
            || &offer[SOURCE] != source_pin
            || &offer[OWNER] != owner_pin
            || offer[NONCE] == [0; 32]
            || recipient == [0; 32]
            || enc == [0; 32]
        {
            return Err(Unavailable);
        }
        let pair = decode_source(offer)?;
        let message = digest(SIGN_DOMAIN, &offer[..BODY_LEN]);
        let signature = field(offer, BODY_LEN..OFFER_LEN);
        schnorr::verify(source_pin, &message, &signature).map_err(|_| Unavailable)?;
        if offer[PACKAGE_HASH] != package_hash(encrypted_package)? {
            return Err(Unavailable);
        }
        Ok(Self {
            owner: *owner_pin,
            recipient,
            enc,
            pair,
            base_digest: digest(BASE_DOMAIN, &offer[..BASE_LEN]),
            offer_digest: digest(OFFER_DOMAIN, offer),
        })
    }

    pub(super) fn source(&self) -> PairSource {
        self.pair
    }

    pub(super) fn base_digest(&self) -> [u8; 32] {
        self.base_digest
    }

    #[cfg(test)]
    fn offer_digest(&self) -> [u8; 32] {
        self.offer_digest
    }

    pub(super) fn recovery_code(&self, recipient_secret: &Secret<32>) -> Result<Secret<64>> {
        if hpke::public_key(recipient_secret.as_bytes()) != self.recipient {
            return Err(Unavailable);
        }
        hpke::recipient(
            recipient_secret.as_bytes(),
            &self.enc,
            &self.base_digest,
            EXPORT_DOMAIN,
        )
        .map(portable)
        .ok_or(Unavailable)
    }

    /// Publish only after the local wallet has verified the signed receive child
    /// against the imported account and retained the pairing.
    pub(super) fn acknowledge(&self, owner: &Identity) -> Result<[u8; ACK_LEN]> {
        if owner.public != self.owner {
            return Err(Unavailable);
        }
        let mut ack = [0; ACK_LEN];
        ack[0] = VERSION;
        ack[1..ACK_BODY_LEN].copy_from_slice(&self.offer_digest);
        let message = digest(ACK_DOMAIN, &ack[..ACK_BODY_LEN]);
        let signature =
            schnorr::sign(owner.secret.as_bytes(), &message).map_err(|_| Unavailable)?;
        ack[ACK_BODY_LEN..].copy_from_slice(&signature);
        Ok(ack)
    }

    pub(super) fn verify_acknowledgment(&self, ack: &[u8]) -> Result<()> {
        let ack: &[u8; ACK_LEN] = ack.try_into().map_err(|_| Unavailable)?;
        if ack[0] != VERSION || ack[1..ACK_BODY_LEN] != self.offer_digest {
            return Err(Unavailable);
        }
        schnorr::verify(
            &self.owner,
            &digest(ACK_DOMAIN, &ack[..ACK_BODY_LEN]),
            &field(ack, ACK_BODY_LEN..ACK_LEN),
        )
        .map_err(|_| Unavailable)
    }
}

fn encode_base(
    source: &[u8; 33],
    owner: &[u8; 33],
    recipient: &[u8; 32],
    nonce: &[u8; 32],
    pair: PairSource,
    enc: &[u8; 32],
) -> [u8; BASE_LEN] {
    let mut base = [0; BASE_LEN];
    base[0] = VERSION;
    base[PROFILE] = match pair.profile {
        Profile::Mainnet => 1,
        Profile::Chipnet => 2,
    };
    let receive = pair.plan.branch(Receive);
    let change = pair.plan.branch(Change);
    for (slot, bytes) in [
        (SOURCE, &source[..]),
        (OWNER, owner),
        (RECIPIENT, recipient),
        (NONCE, nonce),
        (WALLET, &pair.wallet_id),
        (ACCOUNT, &pair.account_id),
        (GENERATION, &pair.generation),
        (OPERATION, &pair.operation_id),
        (CHILD, &pair.child_index.to_be_bytes()),
        (ADDRESS, &pair.address_hash),
        (RECEIVE_CUTOVER, &receive.cutover().to_be_bytes()),
        (RECEIVE_END, &receive.watch_end().to_be_bytes()),
        (CHANGE_CUTOVER, &change.cutover().to_be_bytes()),
        (CHANGE_END, &change.watch_end().to_be_bytes()),
        (ENCAPSULATION, enc),
    ] {
        base[slot].copy_from_slice(bytes);
    }
    base
}

fn decode_source(offer: &[u8; OFFER_LEN]) -> Result<PairSource> {
    let number = |range| u32::from_be_bytes(field(offer, range));
    let receive =
        BranchPlan::new(number(RECEIVE_CUTOVER), number(RECEIVE_END)).ok_or(Unavailable)?;
    let change = BranchPlan::new(number(CHANGE_CUTOVER), number(CHANGE_END)).ok_or(Unavailable)?;
    let pair = PairSource {
        profile: match offer[PROFILE] {
            1 => Profile::Mainnet,
            2 => Profile::Chipnet,
            _ => return Err(Unavailable),
        },
        wallet_id: field(offer, WALLET),
        account_id: field(offer, ACCOUNT),
        generation: field(offer, GENERATION),
        operation_id: field(offer, OPERATION),
        child_index: number(CHILD),
        address_hash: field(offer, ADDRESS),
        plan: AllocationPlan::new(receive, change).ok_or(Unavailable)?,
    };
    check_source(pair)?;
    Ok(pair)
}

fn check_source(pair: PairSource) -> Result<()> {
    if [
        pair.wallet_id,
        pair.account_id,
        pair.generation,
        pair.operation_id,
    ]
    .contains(&[0; 16])
        || pair.child_index >= pair.plan.branch(Receive).cutover()
    {
        return Err(Unavailable);
    }
    Ok(())
}

fn check_pins(source: &[u8; 33], owner: &[u8; 33]) -> Result<()> {
    // A negated public key has an equally derivable secret from its peer.
    if source[1..] == owner[1..] {
        return Err(Unavailable);
    }
    for key in [source, owner] {
        secp256k1::validate_public_key(key).map_err(|_| Unavailable)?;
    }
    Ok(())
}

fn package_hash(package: &[u8]) -> Result<[u8; 32]> {
    if package.is_empty() || package.len() > MAX_PACKAGE {
        return Err(Unavailable);
    }
    Ok(sha256(package))
}

fn field<const N: usize>(bytes: &[u8], range: Range<usize>) -> [u8; N] {
    bytes[range].try_into().expect("fixed pairing wire field")
}

fn digest(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(bytes);
    hash.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_state::unhex;

    const PACKAGE: &[u8] = b"portable ordinary pairing test package v1";

    fn sequence<const N: usize>(start: u8) -> [u8; N] {
        std::array::from_fn(|index| start + index as u8)
    }

    fn identity(scalar: u8) -> Identity {
        let mut secret = Secret::from_bytes([0; 32]);
        secret.as_mut_bytes()[31] = scalar;
        Identity::from_secret(secret).unwrap()
    }

    fn pair() -> PairSource {
        PairSource {
            profile: Profile::Chipnet,
            wallet_id: sequence(0x10),
            account_id: sequence(0x20),
            generation: sequence(0x30),
            operation_id: sequence(0x40),
            child_index: 7,
            address_hash: sequence(0x50),
            plan: AllocationPlan::new(
                BranchPlan::new(11, 43).unwrap(),
                BranchPlan::new(3, 37).unwrap(),
            )
            .unwrap(),
        }
    }

    fn fixture() -> (Identity, Identity, Secret<32>, PreparedOffer) {
        let source = identity(1);
        let owner = identity(2);
        let recipient_secret = Secret::from_bytes(sequence(0x31));
        let card = RecipientCard::sign(
            hpke::public_key(recipient_secret.as_bytes()),
            owner.secret.as_bytes(),
            &source.public,
            &owner.public,
        )
        .unwrap()
        .encode();
        let offer = PreparedOffer::new(
            &source,
            &owner.public,
            &card,
            pair(),
            sequence(0xb0),
            &Secret::from_bytes(sequence(0x12)),
        )
        .unwrap();
        (source, owner, recipient_secret, offer)
    }

    #[test]
    fn ordinary_pair_has_independent_fixed_offer_export_and_acknowledgment() {
        // CryptoKit supplied the X25519 keys and shared secret. A separate
        // Python affine-secp256k1 and RFC 9180 computation supplied the wire.
        let expected_offer = unhex::<364>(concat!(
            "010279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817",
            "9802c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709",
            "ee55f09b7f97a40b50220697064b43b27411b07a4aa1fe05370b27519826983d3",
            "0db0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdce",
            "cf02101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2",
            "e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e",
            "4f00000007505152535455565758595a5b5c5d5e5f606162630000000b0000002b",
            "000000030000002589b0e983ccbf3804cdae3bab5409e49c72209b0f9c0e6ab24",
            "caca35c5d3a346cb998c3a4933f43b137c2b6246af786c3474e3d4df7d4041afb",
            "8f86603e268b8d8c9cf1cfff67c4a844d3a2bd7188d6f59f9631da73c895cb9a",
            "29d8c9f88b5aa57151488cb1c2ab7ab1845be8883fa5f15199eca05b68ef9fe09",
            "f3a2858a15ae0"
        ))
        .unwrap();
        let expected_ack = unhex::<97>(concat!(
            "01e37aab991f6a83c90a2ad22c804ac605e958d4ad7b2fc3e01591640d4672a828",
            "afbdef390557aee05f0c3dbd5a7d4ecf8add0c80ff59d81d7ec68073efc2ed089",
            "618cc877c4fea0d1a99d034dbf90985ee61eec4e92e03f372a399552d8527d2"
        ))
        .unwrap();
        let expected_code = b"6ee3136f385df93c8e6a6798b41160389b87559cc1028ebbdc5d98dd04167501";
        let base =
            unhex("977814277c6b198840a5069e125e832cf1331506d7c2d6ee830f4bce0c4147fb").unwrap();
        let (source, owner, recipient_secret, prepared) = fixture();
        assert_eq!(prepared.base_digest(), base);
        assert_eq!(prepared.recovery_code(), expected_code);
        assert_eq!(prepared.finish(&source, PACKAGE).unwrap(), expected_offer);
        let verified =
            VerifiedOffer::verify(&expected_offer, PACKAGE, &source.public, &owner.public).unwrap();
        assert_eq!(verified.base_digest(), base);
        assert_eq!(verified.source(), pair());
        assert_eq!(verified.offer_digest(), expected_ack[1..33]);
        assert_eq!(
            verified
                .recovery_code(&recipient_secret)
                .unwrap()
                .as_bytes(),
            expected_code
        );
        assert_eq!(verified.acknowledge(&owner).unwrap(), expected_ack);
        verified.verify_acknowledgment(&expected_ack).unwrap();
    }

    #[test]
    fn offer_and_acknowledgment_refuse_modified_fields_and_cross_offer_replay() {
        let (source, owner, _, prepared) = fixture();
        let verify = |offer: &[u8], package: &[u8]| {
            VerifiedOffer::verify(offer, package, &source.public, &owner.public)
        };
        let offer = prepared.finish(&source, PACKAGE).unwrap();
        for offset in [
            0, 1, 34, 67, 99, 131, 132, 148, 164, 180, 199, 200, 223, 227, 231, 235, 236, 268, 363,
        ] {
            let mut changed = offer;
            changed[offset] ^= 1;
            assert!(verify(&changed, PACKAGE).is_err(), "offer byte {offset}");
        }
        assert!(verify(&offer[..OFFER_LEN - 1], PACKAGE).is_err());
        assert!(verify(&[&offer[..], &[0]].concat(), PACKAGE).is_err());
        assert!(verify(&offer, b"different package").is_err());
        assert!(verify(&offer, &[]).is_err());
        assert!(prepared.finish(&owner, PACKAGE).is_err());
        let another = identity(3);
        assert!(VerifiedOffer::verify(&offer, PACKAGE, &another.public, &owner.public).is_err());
        assert!(VerifiedOffer::verify(&offer, PACKAGE, &source.public, &another.public).is_err());

        let verified = verify(&offer, PACKAGE).unwrap();
        assert!(
            verified
                .recovery_code(&Secret::from_bytes([6; 32]))
                .is_err()
        );
        assert!(verified.acknowledge(&source).is_err());
        let ack = verified.acknowledge(&owner).unwrap();
        for offset in [0, 1, 33, ACK_LEN - 1] {
            let mut changed = ack;
            changed[offset] ^= 1;
            assert!(verified.verify_acknowledgment(&changed).is_err());
        }
        let other_package = b"another valid offer for these exact source facts";
        let replacement = prepared.finish(&source, other_package).unwrap();
        let other = verify(&replacement, other_package).unwrap();
        assert_eq!(verified.base_digest(), other.base_digest());
        assert!(other.verify_acknowledgment(&ack).is_err());
        assert!(verified.verify_acknowledgment(&ack[..ACK_LEN - 1]).is_err());
        assert!(
            verified
                .verify_acknowledgment(&[&ack[..], &[0]].concat())
                .is_err()
        );
    }

    #[test]
    fn even_a_correct_signature_does_not_admit_an_invalid_context() {
        let (source, owner, _, prepared) = fixture();
        let offer = prepared.finish(&source, PACKAGE).unwrap();
        for (slot, bytes) in [
            (0..1, &[2][..]),
            (99..131, &[0; 32]),
            (131..132, &[3]),
            (164..180, &[0; 16]),
            (196..200, &11_u32.to_be_bytes()),
            (224..228, &12_u32.to_be_bytes()),
            (236..268, &[0; 32]),
        ] {
            let mut changed = offer;
            changed[slot].copy_from_slice(bytes);
            let message = sha256(
                &[
                    b"olivine/ordinary-pair/offer-signature/v1\0",
                    &changed[..300],
                ]
                .concat(),
            );
            changed[300..]
                .copy_from_slice(&schnorr::sign(source.secret.as_bytes(), &message).unwrap());
            assert!(
                VerifiedOffer::verify(&changed, PACKAGE, &source.public, &owner.public).is_err()
            );
        }

        let recipient = hpke::public_key(&sequence(0x31));
        let card = RecipientCard::sign(
            recipient,
            owner.secret.as_bytes(),
            &source.public,
            &owner.public,
        )
        .unwrap()
        .encode();
        let make = |card: &[u8], nonce, ephemeral: &Secret<32>| {
            PreparedOffer::new(&source, &owner.public, card, pair(), nonce, ephemeral)
        };
        let ephemeral = Secret::from_bytes(sequence(0x12));
        assert!(make(&card, [0; 32], &ephemeral).is_err());
        assert!(make(&card, [6; 32], &Secret::from_bytes([0; 32])).is_err());
        let mut changed = card;
        changed[1] ^= 1;
        assert!(make(&changed, [6; 32], &ephemeral).is_err());
        let mut opposite_source = source.public;
        opposite_source[0] ^= 1;
        assert!(check_pins(&source.public, &opposite_source).is_err());
    }
}
