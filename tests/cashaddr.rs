use olivine::cashaddr::{Error, Network, decode, encode, hash160, p2pkh_script};

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

#[test]
fn published_payload_vectors_preserve_the_narrow_p2pkh_profile() {
    let mut count = 0;
    for line in include_str!("fixtures/cashaddr-v1.tsv").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let row: Vec<_> = line.split_whitespace().collect();
        let network = match row[0] {
            "mainnet" => Network::Mainnet,
            "chipnet" => Network::Chipnet,
            _ => panic!("unexpected fixture network"),
        };
        if row[3] == "valid" {
            let expected = bytes(row[2]);
            assert_eq!(decode(network, row[1]), Ok(expected));
            assert_eq!(encode(network, &expected), row[1]);
            assert_eq!(decode(network, &row[1].to_ascii_uppercase()), Ok(expected));
        } else {
            assert_eq!(decode(network, row[1]), Err(Error::UnsupportedPayload));
        }
        count += 1;
    }
    assert_eq!(count, 22);
}

#[test]
fn network_case_checksum_and_explicit_prefix_are_checked() {
    let address = "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a";
    assert_eq!(decode(Network::Chipnet, address), Err(Error::WrongNetwork));
    assert_eq!(
        decode(Network::Mainnet, &address[12..]),
        Err(Error::InvalidEncoding)
    );
    assert_eq!(
        decode(
            Network::Mainnet,
            "BITCOINCASH:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a"
        ),
        Err(Error::MixedCase)
    );
    assert_eq!(
        decode(
            Network::Mainnet,
            "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6q"
        ),
        Err(Error::Checksum)
    );
    assert_eq!(
        decode(Network::Mainnet, "bitcoincash:"),
        Err(Error::InvalidEncoding)
    );
    assert_eq!(
        decode(Network::Mainnet, "bitcoincash:🙂"),
        Err(Error::InvalidEncoding)
    );
    let hash = bytes("76a04053bda0a88bda5177b86a15c3b29f559873");
    let chip = encode(Network::Chipnet, &hash);
    assert_eq!(decode(Network::Chipnet, &chip), Ok(hash));
    assert_eq!(decode(Network::Mainnet, &chip), Err(Error::WrongNetwork));
}

#[test]
fn hash160_and_locking_script_match_independent_known_answers() {
    let generator =
        bytes::<33>("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    // Independently checked SHA256 then RIPEMD160 of SEC2's compressed generator.
    assert_eq!(
        hash160(&generator),
        bytes("751e76e8199196d454941c45d1b3a323f1433bd6")
    );
    assert_eq!(
        p2pkh_script(&bytes("76a04053bda0a88bda5177b86a15c3b29f559873")),
        bytes("76a91476a04053bda0a88bda5177b86a15c3b29f55987388ac")
    );
}

#[test]
fn recomputed_checksum_cannot_hide_invalid_padding_version_or_type() {
    for line in include_str!("fixtures/cashaddr-invalid-v1.tsv").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let row: Vec<_> = line.split_whitespace().collect();
        let expected = if row[0] == "token-aware-type" {
            Error::UnsupportedPayload
        } else {
            Error::InvalidEncoding
        };
        assert_eq!(
            decode(Network::Mainnet, row[1]),
            Err(expected),
            "{}",
            row[0]
        );
    }
}
