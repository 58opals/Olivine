#[path = "../src/hash.rs"]
mod hash;

use hash::{Sha256, sha256, sha256d};

fn digest(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64);
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap();
    }
    bytes
}

#[test]
fn published_sha256_known_answers() {
    // Standard SHA-256 examples: NIST's empty-message vector and the short and
    // multi-block examples also published in RFC 6234, section 8.5.
    // https://www.rfc-editor.org/rfc/rfc6234.html#section-8.5
    for (input, expected) in [
        (
            b"".as_slice(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc".as_slice(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_slice(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ] {
        assert_eq!(sha256(input), digest(expected));
    }
}

#[test]
fn million_a_known_answer_streams_without_retaining_the_message() {
    // RFC 6234's million-'a' vector; each update supplies 1,000 bytes.
    let mut engine = Sha256::new();
    for _ in 0..1_000 {
        engine.update(&[b'a'; 1_000]);
    }
    assert_eq!(
        engine.finalize(),
        digest("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")
    );
}

#[test]
fn padding_and_streaming_boundaries_match_independent_digests() {
    // Fixed expectations generated independently with Python hashlib.sha256.
    // Input byte i is i % 256. These lengths straddle the padding-length field
    // at byte 56 and the 64-byte compression boundary in consecutive blocks.
    for (length, expected) in [
        (
            0,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            1,
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        ),
        (
            55,
            "463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59",
        ),
        (
            56,
            "da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562",
        ),
        (
            63,
            "29af2686fd53374a36b0846694cc342177e428d1647515f078784d69cdb9e488",
        ),
        (
            64,
            "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108",
        ),
        (
            65,
            "4bfd2c8b6f1eec7a2afeb48b934ee4b2694182027e6d0fc075074f2fabb31781",
        ),
        (
            119,
            "da18797ed7c3a777f0847f429724a2d8cd5138e6ed2895c3fa1a6d39d18f7ec6",
        ),
        (
            120,
            "f52b23db1fbb6ded89ef42a23ce0c8922c45f25c50b568a93bf1c075420bbb7c",
        ),
        (
            127,
            "92ca0fa6651ee2f97b884b7246a562fa71250fedefe5ebf270d31c546bfea976",
        ),
        (
            128,
            "471fb943aa23c511f6f72f8d1652d9c880cfa392ad80503120547703e56a2be5",
        ),
        (
            129,
            "5099c6a56203f9687f7d33f4bfdf576d31dc91f6b695ecea38b2770c87631135",
        ),
    ] {
        let input: Vec<u8> = (0..length).map(|index| (index % 256) as u8).collect();
        let expected = digest(expected);
        assert_eq!(sha256(&input), expected, "one-shot length {length}");
        for chunk_size in [1, 3, 7, 55, 56, 63, 64, 65, 127] {
            let mut engine = Sha256::new();
            engine.update(&[]);
            for chunk in input.chunks(chunk_size) {
                engine.update(chunk);
                engine.update(&[]);
            }
            assert_eq!(
                engine.finalize(),
                expected,
                "length {length}, chunk size {chunk_size}"
            );
        }
    }
}

#[test]
fn double_sha256_matches_independent_digests() {
    // Independently calculated with hashlib.sha256(hashlib.sha256(data).digest()).
    for (input, expected) in [
        (
            b"".as_slice(),
            "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456",
        ),
        (
            b"abc".as_slice(),
            "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_slice(),
            "0cffe17f68954dac3a84fb1458bd5ec99209449749b2b308b7cb55812f9563af",
        ),
    ] {
        assert_eq!(sha256d(input), digest(expected));
    }
}
