use olivine::chacha20poly1305::{
    Error, chacha20poly1305_open, chacha20poly1305_seal, hchacha20, open, seal,
};

fn hex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

#[test]
fn hchacha20_matches_draft03_subkey_vector() {
    let key = std::array::from_fn(|index| index as u8);
    let nonce = hex("000000090000004a0000000031415927").try_into().unwrap();
    assert_eq!(
        hchacha20(&key, &nonce).as_slice(),
        hex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
    );
}

#[test]
fn published_and_independent_aead_vectors_match_exact_ciphertext_and_tags() {
    // The fixture includes RFC 8439 2.8.2/A.5 and XChaCha draft03 A.3.1.
    // Other fixed answers use independently checked Python HChaCha plus
    // cryptography's ChaCha20Poly1305; no external tool is used by tests.
    let mut count = 0;
    for line in include_str!("fixtures/chacha20poly1305-vectors.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let columns: Vec<_> = line.split_ascii_whitespace().collect();
        assert_eq!(columns.len(), 6);
        let key = hex(columns[1]).try_into().unwrap();
        let nonce = hex(columns[2]);
        let associated_data = hex(columns[3]);
        let plaintext = hex(columns[4]);
        let expected = hex(columns[5]);
        let (encrypted, decrypted) = match columns[0] {
            "ietf" => {
                let nonce = nonce.try_into().unwrap();
                (
                    chacha20poly1305_seal(&key, &nonce, &associated_data, &plaintext),
                    chacha20poly1305_open(&key, &nonce, &associated_data, &expected),
                )
            }
            "xchacha" => {
                let nonce = nonce.try_into().unwrap();
                (
                    seal(&key, &nonce, &associated_data, &plaintext),
                    open(&key, &nonce, &associated_data, &expected),
                )
            }
            _ => panic!("unsupported fixture algorithm"),
        };
        assert_eq!(encrypted.unwrap(), expected, "seal case {count}");
        assert_eq!(decrypted.unwrap(), plaintext, "open case {count}");
        count += 1;
    }
    assert_eq!(count, 107);
}

#[test]
fn wrong_tag_ciphertext_nonce_key_and_associated_data_release_no_plaintext() {
    // Fixed independent XChaCha fixture with the wallet's 128-byte AAD length.
    let columns: Vec<_> = include_str!("fixtures/chacha20poly1305-vectors.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split_ascii_whitespace().collect::<Vec<_>>())
        .find(|columns| hex(columns[3]).len() == 128 && hex(columns[4]).len() == 129)
        .unwrap();
    let key: [u8; 32] = hex(columns[1]).try_into().unwrap();
    let nonce: [u8; 24] = hex(columns[2]).try_into().unwrap();
    let associated_data = hex(columns[3]);
    let sealed = hex(columns[5]);
    for index in 0..sealed.len() {
        let mut corrupt = sealed.clone();
        corrupt[index] ^= 1;
        assert_eq!(
            open(&key, &nonce, &associated_data, &corrupt),
            Err(Error::Authentication),
            "ciphertext/tag byte {index}"
        );
    }
    for index in 0..associated_data.len() {
        let mut corrupt = associated_data.clone();
        corrupt[index] ^= 1;
        assert_eq!(
            open(&key, &nonce, &corrupt, &sealed),
            Err(Error::Authentication)
        );
    }
    let mut wrong_key = key;
    wrong_key[0] ^= 1;
    assert_eq!(
        open(&wrong_key, &nonce, &associated_data, &sealed),
        Err(Error::Authentication)
    );
    for index in [0, 15, 16, 23] {
        let mut wrong_nonce = nonce;
        wrong_nonce[index] ^= 1;
        assert_eq!(
            open(&key, &wrong_nonce, &associated_data, &sealed),
            Err(Error::Authentication)
        );
    }
    for length in 0..16 {
        assert_eq!(
            open(&key, &nonce, &associated_data, &sealed[..length]),
            Err(Error::Authentication)
        );
    }
    let mut extra = sealed;
    extra.push(0);
    assert_eq!(
        open(&key, &nonce, &associated_data, &extra),
        Err(Error::Authentication)
    );
}
