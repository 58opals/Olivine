//! RFC 9180 Base DHKEM(X25519, HKDF-SHA256) with the export-only AEAD.
//! The handoff protocol separately authenticates peers and binds requests.

use crate::{hkdf::hkdf_sha256_expand, hmac::HmacSha256, https::x25519, wallet::Secret};

const KEM_SUITE: &[u8] = b"KEM\x00\x20";
const HPKE_SUITE: &[u8] = b"HPKE\x00\x20\x00\x01\xff\xff";
const VERSION: &[u8] = b"HPKE-v1";
const MAX_CONTEXT: usize = 64;

pub(crate) fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    x25519::public_key(secret)
}

/// The caller supplies a fresh ephemeral secret for each new request.
pub(crate) fn sender(
    ephemeral: &[u8; 32],
    recipient: &[u8; 32],
    info: &[u8],
    exporter_context: &[u8],
) -> Option<([u8; 32], Secret<32>)> {
    if info.len() > MAX_CONTEXT || exporter_context.len() > MAX_CONTEXT {
        return None;
    }
    let enc = public_key(ephemeral);
    let shared = kem_secret(ephemeral, recipient, &enc, recipient)?;
    let (_, exporter_secret) = key_schedule(shared.as_bytes(), info);
    Some((enc, export(exporter_secret.as_bytes(), exporter_context)))
}

pub(crate) fn recipient(
    secret: &[u8; 32],
    enc: &[u8; 32],
    info: &[u8],
    exporter_context: &[u8],
) -> Option<Secret<32>> {
    if info.len() > MAX_CONTEXT || exporter_context.len() > MAX_CONTEXT {
        return None;
    }
    let recipient = public_key(secret);
    let shared = kem_secret(secret, enc, enc, &recipient)?;
    let (_, exporter_secret) = key_schedule(shared.as_bytes(), info);
    Some(export(exporter_secret.as_bytes(), exporter_context))
}

fn kem_secret(
    secret: &[u8; 32],
    peer: &[u8; 32],
    enc: &[u8; 32],
    recipient: &[u8; 32],
) -> Option<Secret<32>> {
    let dh = Secret::from_bytes(x25519::shared_secret(secret, peer)?);
    let mut context = [0; 64];
    context[..32].copy_from_slice(enc);
    context[32..].copy_from_slice(recipient);
    let prk = labeled_extract(KEM_SUITE, b"", b"eae_prk", dh.as_bytes());
    Some(labeled_expand(
        KEM_SUITE,
        prk.as_bytes(),
        b"shared_secret",
        &context,
    ))
}

fn key_schedule(shared: &[u8; 32], info: &[u8]) -> ([u8; 65], Secret<32>) {
    let psk_id_hash = labeled_extract(HPKE_SUITE, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(HPKE_SUITE, b"", b"info_hash", info);
    // Base mode (0) has no pre-shared key or pre-shared key identifier.
    let mut context = [0; 65];
    context[1..33].copy_from_slice(psk_id_hash.as_bytes());
    context[33..].copy_from_slice(info_hash.as_bytes());
    let secret = labeled_extract(HPKE_SUITE, shared, b"secret", b"");
    (
        context,
        labeled_expand(HPKE_SUITE, secret.as_bytes(), b"exp", &context),
    )
}

fn export(exporter_secret: &[u8; 32], context: &[u8]) -> Secret<32> {
    labeled_expand(HPKE_SUITE, exporter_secret, b"sec", context)
}

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], input: &[u8]) -> Secret<32> {
    // Streaming HKDF-Extract keeps the labeled DH input out of a second buffer.
    let mut extract = HmacSha256::new(salt);
    for part in [VERSION, suite, label, input] {
        extract.update(part);
    }
    Secret::from_bytes(extract.finalize())
}

fn labeled_expand(suite: &[u8], key: &[u8; 32], label: &[u8], info: &[u8]) -> Secret<32> {
    const OUTPUT_LEN: usize = 32;
    let mut labeled_info =
        Vec::with_capacity(2 + VERSION.len() + suite.len() + label.len() + info.len());
    labeled_info.extend_from_slice(&(OUTPUT_LEN as u16).to_be_bytes());
    for part in [VERSION, suite, label, info] {
        labeled_info.extend_from_slice(part);
    }
    let mut output = Secret::from_bytes([0; OUTPUT_LEN]);
    hkdf_sha256_expand(key, &labeled_info, output.as_mut_bytes()).expect("fixed HPKE output size");
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes<const N: usize>(value: &str) -> [u8; N] {
        crate::wallet_state::unhex(value).unwrap()
    }

    fn derive_test_key(material: &[u8; 32]) -> Secret<32> {
        let prk = labeled_extract(KEM_SUITE, b"", b"dkp_prk", material);
        labeled_expand(KEM_SUITE, prk.as_bytes(), b"sk", b"")
    }

    #[test]
    fn rfc_9180_a7_1_matches_both_export_roles_and_intermediates() {
        let ephemeral = derive_test_key(&bytes(
            "55bc245ee4efda25d38f2d54d5bb6665291b99f8108a8c4b686c2b14893ea5d9",
        ));
        let recipient_secret = derive_test_key(&bytes(
            "683ae0da1d22181e74ed2e503ebf82840deb1d5e872cade20f4b458d99783e31",
        ));
        assert_eq!(
            ephemeral.as_bytes(),
            &bytes("095182b502f1f91f63ba584c7c3ec473d617b8b4c2cec3fad5af7fa6748165ed"),
        );
        assert_eq!(
            recipient_secret.as_bytes(),
            &bytes("33d196c830a12f9ac65d6e565a590d80f04ee9b19c83c87f2c170d972a812848"),
        );
        let enc = public_key(ephemeral.as_bytes());
        let recipient_public = public_key(recipient_secret.as_bytes());
        assert_eq!(
            enc,
            bytes("e5e8f9bfff6c2f29791fc351d2c25ce1299aa5eaca78a757c0b4fb4bcd830918"),
        );
        assert_eq!(
            recipient_public,
            bytes("194141ca6c3c3beb4792cd97ba0ea1faff09d98435012345766ee33aae2d7664"),
        );
        let shared = kem_secret(
            ephemeral.as_bytes(),
            &recipient_public,
            &enc,
            &recipient_public,
        )
        .unwrap();
        assert_eq!(
            shared.as_bytes(),
            &bytes("e81716ce8f73141d4f25ee9098efc968c91e5b8ce52ffff59d64039e82918b66"),
        );
        let info = bytes::<20>("4f6465206f6e2061204772656369616e2055726e");
        let (context, exporter_secret) = key_schedule(shared.as_bytes(), &info);
        assert_eq!(
            context,
            bytes(concat!(
                "009bd09219212a8cf27c6bb5d54998c5240793a70ca0a89",
                "2234bd5e082bc619b6a3f4c22aa6d9a0424c2b4292fdf",
                "43b8257df93c2f6adbf6ddc9c64fee26bdd292"
            )),
        );
        assert_eq!(
            exporter_secret.as_bytes(),
            &bytes("79dc8e0509cf4a3364ca027e5a0138235281611ca910e435e8ed58167c72f79b"),
        );
        for (context, expected) in [
            (
                &b""[..],
                "7a36221bd56d50fb51ee65edfd98d06a23c4dc87085aa5866cb7087244bd2a36",
            ),
            (
                &b"\0"[..],
                "d5535b87099c6c3ce80dc112a2671c6ec8e811a2f284f948cec6dd1708ee33f0",
            ),
            (
                &b"TestContext"[..],
                "ffaabc85a776136ca0c378e5d084c9140ab552b78f039d2e8775f26efff4c70e",
            ),
        ] {
            let (enc_from_sender, sent) =
                sender(ephemeral.as_bytes(), &recipient_public, &info, context).unwrap();
            let received = recipient(recipient_secret.as_bytes(), &enc, &info, context).unwrap();
            assert_eq!(enc_from_sender, enc);
            assert_eq!(sent.as_bytes(), &bytes(expected));
            assert_eq!(received.as_bytes(), &bytes(expected));
        }
    }

    #[test]
    fn all_zero_dh_and_oversized_contexts_refuse_and_changed_context_binds() {
        let ephemeral = [1; 32];
        let owner = [2; 32];
        let owner_public = public_key(&owner);
        let (enc, code) = sender(&ephemeral, &owner_public, b"binding", b"purpose").unwrap();
        for (info, context) in [
            (&b"different binding"[..], &b"purpose"[..]),
            (&b"binding"[..], &b"different purpose"[..]),
        ] {
            let mismatch = recipient(&owner, &enc, info, context).unwrap();
            assert_ne!(mismatch.as_bytes(), code.as_bytes());
        }
        for peer in [[0; 32], {
            let mut low_order = [0; 32];
            low_order[0] = 1;
            low_order
        }] {
            assert!(sender(&ephemeral, &peer, b"binding", b"purpose").is_none());
            assert!(recipient(&owner, &peer, b"binding", b"purpose").is_none());
        }
        assert!(sender(&ephemeral, &owner_public, &[0; 65], b"").is_none());
        assert!(recipient(&owner, &enc, b"", &[0; 65]).is_none());
    }
}
