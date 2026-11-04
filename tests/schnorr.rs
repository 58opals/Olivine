use olivine::{schnorr, secp256k1};

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

fn rows(text: &str) -> Vec<Vec<&str>> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split_whitespace().collect())
        .collect()
}

#[test]
fn pinned_bch_signature_acceptance_and_rejection_vectors_match() {
    let cases = rows(include_str!("fixtures/bch-schnorr-verify-v1.tsv"));
    assert_eq!(cases.len(), 13);
    for row in cases {
        assert_eq!(
            schnorr::verify(&bytes(row[1]), &bytes(row[2]), &bytes(row[3])).is_ok(),
            row[4] == "valid",
            "BCH vector {}",
            row[0]
        );
    }
}

#[test]
fn deterministic_signatures_match_published_bch_expected_bytes() {
    let cases = rows(include_str!("fixtures/bch-schnorr-sign-v1.tsv"));
    assert_eq!(cases.len(), 2);
    for row in cases {
        let secret = bytes(row[1]);
        let message = bytes(row[2]);
        let expected = bytes(row[3]);
        assert_eq!(schnorr::sign(&secret, &message), Ok(expected));
        let public = secp256k1::public_key(&secret).unwrap();
        assert_eq!(schnorr::verify(&public, &message, &expected), Ok(()));
        let mut changed_message = message;
        changed_message[0] ^= 1;
        assert_eq!(
            schnorr::verify(&public, &changed_message, &expected),
            Err(schnorr::Error::InvalidSignature)
        );
    }
}

#[test]
fn malformed_signing_inputs_and_public_keys_are_refused() {
    assert_eq!(
        schnorr::sign(&[0; 32], &[0; 32]),
        Err(schnorr::Error::InvalidSecretKey)
    );
    assert_eq!(
        schnorr::sign(&[0xff; 32], &[0; 32]),
        Err(schnorr::Error::InvalidSecretKey)
    );
    assert_eq!(
        schnorr::verify(&[0; 33], &[0; 32], &[0; 64]),
        Err(schnorr::Error::InvalidPublicKey)
    );
}

#[test]
fn raw_message_and_scalar_boundaries_match_independent_signatures() {
    let cases = rows(include_str!("fixtures/bch-schnorr-sign-boundaries-v1.tsv"));
    assert_eq!(cases.len(), 4);
    for row in cases {
        let secret = bytes(row[1]);
        let message = bytes(row[2]);
        let expected = bytes(row[3]);
        assert_eq!(schnorr::sign(&secret, &message), Ok(expected), "{}", row[0]);
        let public = secp256k1::public_key(&secret).unwrap();
        assert_eq!(schnorr::verify(&public, &message, &expected), Ok(()));
    }
}
