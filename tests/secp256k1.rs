use olivine::secp256k1::{Error, add_secret_tweak, public_key, validate_public_key};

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
fn public_keys_match_independent_affine_curve_vectors() {
    let cases = rows(include_str!("fixtures/secp256k1-public-v1.tsv"));
    assert_eq!(cases.len(), 26);
    for row in cases {
        let key = bytes(row[0]);
        let expected = bytes(row[1]);
        assert_eq!(public_key(&key), Ok(expected));
        assert_eq!(validate_public_key(&expected), Ok(()));
    }
}

#[test]
fn scalar_tweaks_match_independent_modular_arithmetic_and_zero_refusal() {
    let cases = rows(include_str!("fixtures/secp256k1-tweaks-v1.tsv"));
    assert_eq!(cases.len(), 27);
    for row in cases {
        let expected = if row[2] == "zero" {
            Err(Error::ZeroResult)
        } else {
            Ok(bytes(row[2]))
        };
        assert_eq!(add_secret_tweak(&bytes(row[0]), &bytes(row[1])), expected);
    }
}

#[test]
fn invalid_secret_tweak_and_compressed_point_boundaries_are_rejected() {
    let order = bytes("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let mut one = [0; 32];
    one[31] = 1;
    for key in [[0; 32], order, [0xff; 32]] {
        assert_eq!(public_key(&key), Err(Error::InvalidSecretKey));
    }
    assert_eq!(add_secret_tweak(&one, &order), Err(Error::InvalidTweak));
    assert_eq!(
        add_secret_tweak(&[0; 32], &[0; 32]),
        Err(Error::InvalidSecretKey)
    );

    let generator = public_key(&one).unwrap();
    for prefix in [0, 1, 4, 5, 6, 7, 0xff] {
        let mut bad = generator;
        bad[0] = prefix;
        assert_eq!(validate_public_key(&bad), Err(Error::InvalidPublicKey));
    }
    let field_modulus =
        bytes::<32>("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    for x in [field_modulus, [0xff; 32], [0; 32]] {
        let mut bad = [0; 33];
        bad[0] = 2;
        bad[1..].copy_from_slice(&x);
        assert_eq!(validate_public_key(&bad), Err(Error::InvalidPublicKey));
    }
}
