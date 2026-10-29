use olivine::{
    hkdf::{OutputLengthExceeded, hkdf_sha256_expand, hkdf_sha256_extract},
    hmac::{HmacSha256, HmacSha512, hmac_sha256, hmac_sha512},
};

fn hex(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

#[test]
fn rfc4231_complete_and_truncated_known_answers_stream_identically() {
    // RFC 4231 section 4 cases 1..7. Only case 5 publishes a 128-bit prefix;
    // the public API still returns its complete 32/64-byte tag.
    // Exact source bytes are pinned as rfc4231 in Documentation/References/cryptography.json.
    let vectors = [
        (
            hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
            hex("4869205468657265"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        ),
        (
            hex("4a656665"),
            hex("7768617420646f2079612077616e7420666f72206e6f7468696e673f"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        ),
        (
            hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            hex(
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            ),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
        ),
        (
            hex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
            hex(
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
            ),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
        ),
        (
            hex("0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"),
            hex("546573742057697468205472756e636174696f6e"),
            "a3b6167473100ee06e0c796c2955552b",
            "415fad6271580a531d4179bc891d87a6",
        ),
        (
            hex(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            hex(
                "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579204669727374",
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
        ),
        (
            hex(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            hex(
                "5468697320697320612074657374207573696e672061206c6172676572207468616e20626c6f636b2d73697a65206b657920616e642061206c6172676572207468616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565647320746f20626520686173686564206265666f7265206265696e6720757365642062792074686520484d414320616c676f726974686d2e",
            ),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
        ),
    ];
    for (index, (key, data, expected256, expected512)) in vectors.into_iter().enumerate() {
        let expected256 = hex(expected256);
        let expected512 = hex(expected512);
        assert_eq!(expected256.len(), if index == 4 { 16 } else { 32 });
        assert_eq!(expected512.len(), if index == 4 { 16 } else { 64 });
        assert_eq!(&hmac_sha256(&key, &data)[..expected256.len()], expected256);
        assert_eq!(&hmac_sha512(&key, &data)[..expected512.len()], expected512);
        for chunk_size in [1, 3, 7, 63, 64, 65, 127, 128, 129] {
            let mut sha256 = HmacSha256::new(&key);
            let mut sha512 = HmacSha512::new(&key);
            sha256.update(&[]);
            sha512.update(&[]);
            for chunk in data.chunks(chunk_size) {
                sha256.update(chunk);
                sha512.update(chunk);
                sha256.update(&[]);
                sha512.update(&[]);
            }
            assert_eq!(
                &sha256.finalize()[..expected256.len()],
                expected256,
                "SHA-256 RFC case {}, chunk size {chunk_size}",
                index + 1
            );
            assert_eq!(
                &sha512.finalize()[..expected512.len()],
                expected512,
                "SHA-512 RFC case {}, chunk size {chunk_size}",
                index + 1
            );
        }
    }
}

#[test]
fn hmac_empty_inputs_and_exact_key_block_boundaries_match_independent_tags() {
    // Expected full tags were independently calculated using Python hmac/hashlib.
    // Key/data byte i is i % 256; empty messages are separately represented.
    let vectors = [
        (
            0,
            0,
            "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad",
            "b936cee86c9f87aa5d3c6f2e84cb5a4239a5fe50480a6ec66b70ab5b1f4ac6730c6c515421b327ec1d69402e53dfb49ad7381eb067b338fd7b0cb22247225d47",
        ),
        (
            3,
            0,
            "9746ce1ea6e27767b732e9bac1cb3fbf8081c80b1e6c185652557c3c6ccba839",
            "cc7cdb4a9ac04be6ccd5ea44902c03b32cad573f38d93a3a38c1f7622a0913666cd736a84a438f0a9c72463c55f307e3cfe2dd3d2c1dd48ae24609e6d949634e",
        ),
        (
            0,
            257,
            "8966be387bab0cc4f9820ab342eb26fe61e7813502639fcc415f99f632030228",
            "25a67de04d7b924a036a060d48934b786653cc6b91769f02ea5e1ae04a60a55ed7454e9f80bd74b66ad056ae9da9acc25a1fc6968e8e9142258f59090bc4c192",
        ),
        (
            63,
            257,
            "571d40a73a932f0d4ec8b8eeeaef23e5bf506a8c49239f2bbf7ca47c87ab4b45",
            "3421c987453dd050df02b9d55d6ae838366906db70b93dcb2b967b449d8dc02080d24445370ca68845796f2d7246c74b5157997fdf4590edc495dbaf15d5d2f8",
        ),
        (
            64,
            257,
            "73985e18e786e2585e0c3f3617d361ef99fec5f5538b663b5b2df59e37254215",
            "2cd7e5ee407293044520b251bf3f34893b71b7c8350a59c98626b8b139694dc853c16ae60bf5a3e442ecf25c96bd48bac674621dad487c5283c2a817f21146cb",
        ),
        (
            65,
            257,
            "b72b4850bad1923d5558ae1a5afb87a6b3903ec226498c2224b40dbb44a284d0",
            "183446637a88aab48ab2d9cf964981da2dd0d6eb3275a62103b3fd27aabb194ec95fea2f90d8409f5e349777c2ff9fe6b96f6b76ddc6bbfead2501fd02424a25",
        ),
        (
            127,
            257,
            "5464ae95467c61ff92ea47edc83f4304158a45af4fc3820c49c8b3fef72e2d48",
            "c0bef285c5df5ec89d775d87b9823109322c1379b298f126309689c777b7e187093ca691b0ee9eb715e7546561c0400c6174bae89f187e83ad3c32e2a6f647c3",
        ),
        (
            128,
            257,
            "49ca6714ad0b90efcf045062394d3c76aae0fe2b870ab68fc75be93e7351a298",
            "31525dd02d99e3291a662f2390c27dc5c2ce15938f1c800f4086abd5b7a0069bf57b28bd70b5024289c167a7831853ad9fbbd113b0e64092d9901954ff1d006c",
        ),
        (
            129,
            257,
            "3707db9b1b6417f820a311252d34c90736217a107d89562bbb42b52ab941e1b0",
            "7e82a46ebb4153fe89338cb4163469b8d259126647e1c6e35616fd2d229de53c35306d73cb6a8647e88838fc700772f01be36a56c3cefd4465be7854d58eb292",
        ),
    ];
    for (key_length, data_length, expected256, expected512) in vectors {
        let key: Vec<u8> = (0..key_length).map(|index| (index % 256) as u8).collect();
        let data: Vec<u8> = (0..data_length).map(|index| (index % 256) as u8).collect();
        assert_eq!(
            hmac_sha256(&key, &data).as_slice(),
            hex(expected256),
            "key length {key_length}, data length {data_length}"
        );
        assert_eq!(
            hmac_sha512(&key, &data).as_slice(),
            hex(expected512),
            "key length {key_length}, data length {data_length}"
        );
    }
}

#[test]
fn rfc5869_sha256_extract_and_expand_match_published_answers() {
    // RFC 5869 Appendix A.1..A.3. Supply the independently expected PRK to
    // expansion so extraction and expansion each have their own fixed oracle.
    let vectors = [
        (
            hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
            hex("000102030405060708090a0b0c"),
            hex("f0f1f2f3f4f5f6f7f8f9"),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        ),
        (
            hex(
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
            ),
            hex(
                "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
            ),
            hex(
                "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            ),
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
        ),
        (
            hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
            hex(""),
            hex(""),
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        ),
    ];
    for (ikm, salt, info, expected_prk, expected_okm) in vectors {
        let expected_prk: [u8; 32] = hex(expected_prk).try_into().unwrap();
        assert_eq!(hkdf_sha256_extract(&salt, &ikm), expected_prk);
        let expected_okm = hex(expected_okm);
        let mut output = vec![0xa5; expected_okm.len()];
        hkdf_sha256_expand(&expected_prk, &info, &mut output).unwrap();
        assert_eq!(output, expected_okm);
    }
}

#[test]
fn hkdf_zero_empty_material_and_maximum_output_match_independent_answers() {
    // Empty IKM/salt plus 8160-byte output were independently calculated with
    // Python hmac/hashlib using RFC 5869's recurrence, with no runtime tool dependency.
    let empty_prk: [u8; 32] =
        hex("b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad")
            .try_into()
            .unwrap();
    assert_eq!(hkdf_sha256_extract(&[], &[]), empty_prk);
    let mut empty_material_output = [0; 42];
    hkdf_sha256_expand(&empty_prk, &[], &mut empty_material_output).unwrap();
    assert_eq!(
        empty_material_output.as_slice(),
        hex("eb70f01dede9afafa449eee1b1286504e1f62388b3f7dd4f956697b0e828fe181e59c2ec0fe6e7e7ac26")
    );
    let prk: [u8; 32] = std::array::from_fn(|index| index as u8);
    let info = b"olivine-hkdf-boundary-v1";
    let expected = hex(include_str!("fixtures/hkdf-sha256-8160.hex"));
    assert_eq!(expected.len(), 8160);
    for length in [0, 1, 31, 32, 33, 8159, 8160] {
        let mut output = vec![0xa5; length];
        hkdf_sha256_expand(&prk, info, &mut output).unwrap();
        assert_eq!(output, expected[..length], "output length {length}");
    }
}

#[test]
fn hkdf_excess_length_is_rejected_before_any_output_is_modified() {
    let mut output = [0xa5; 8161];
    assert_eq!(
        hkdf_sha256_expand(&[0; 32], b"info", &mut output),
        Err(OutputLengthExceeded)
    );
    assert!(output.iter().all(|byte| *byte == 0xa5));
}
