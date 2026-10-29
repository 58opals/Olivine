use olivine::blake2b::{Blake2b, ParameterError, blake2b};

struct Vector {
    output_length: usize,
    key: Vec<u8>,
    input: Vec<u8>,
    expected: Vec<u8>,
}

fn hex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    assert!(text.len().is_multiple_of(2));
    assert!(
        text.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn vectors(text: &str) -> impl Iterator<Item = Vector> + '_ {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let columns: Vec<_> = line.split_ascii_whitespace().collect();
            assert_eq!(columns.len(), 4, "fixture must have exactly four columns");
            let vector = Vector {
                output_length: columns[0].parse().unwrap(),
                key: hex(columns[1]),
                input: hex(columns[2]),
                expected: hex(columns[3]),
            };
            assert_eq!(vector.output_length, vector.expected.len());
            vector
        })
}

fn check_vector(vector: &Vector) {
    assert_eq!(
        blake2b(&vector.input, vector.output_length, &vector.key).unwrap(),
        vector.expected,
        "one-shot: output {}, key {}, input {}",
        vector.output_length,
        vector.key.len(),
        vector.input.len()
    );
    for chunk_size in [1, 7, 127, 128, 129, 255, 256] {
        let mut engine = Blake2b::new(vector.output_length, &vector.key).unwrap();
        engine.update(&[]);
        for chunk in vector.input.chunks(chunk_size) {
            engine.update(chunk);
            // In particular, this must not flush a retained full final block
            // or the padded key block when the actual message is empty.
            engine.update(&[]);
        }
        assert_eq!(
            engine.finalize(),
            vector.expected,
            "streaming: output {}, key {}, input {}, chunk {chunk_size}",
            vector.output_length,
            vector.key.len(),
            vector.input.len()
        );
    }
}

#[test]
fn official_keyed_and_unkeyed_blake2b_known_answers() {
    // Literal blake2b records extracted from the pinned BLAKE2 project's KAT
    // collection after checking its complete source SHA-256. No upstream
    // implementation is included. Provenance is also in the fixture header.
    let mut seen = [[false; 256]; 2];
    for vector in vectors(include_str!("fixtures/blake2b-kat.txt")) {
        assert_eq!(vector.output_length, 64);
        let key_class = match vector.key.len() {
            0 => 0,
            64 => 1,
            other => panic!("unexpected official key length: {other}"),
        };
        let present = &mut seen[key_class][vector.input.len()];
        assert!(!*present, "duplicate KAT input length in one key class");
        *present = true;
        check_vector(&vector);
    }
    assert!(seen.into_iter().flatten().all(|present| present));
}

#[test]
fn variable_digest_key_and_final_block_boundaries_match_independent_answers() {
    // Static hashlib.blake2b answers cover parameterized digest lengths, short
    // and maximum keys, empty messages and exact/partial two-block endings.
    // In particular, shorter digests are parameterized hashes, not truncations
    // of a 64-byte result. Python is not used by these tests.
    let mut count = 0;
    for vector in vectors(include_str!("fixtures/blake2b-boundaries.txt")) {
        check_vector(&vector);
        count += 1;
    }
    assert_eq!(count, 28);
}

#[test]
fn invalid_digest_and_key_lengths_are_rejected() {
    for output_length in [0, 65] {
        assert!(matches!(
            Blake2b::new(output_length, &[]),
            Err(ParameterError::DigestLength)
        ));
        assert_eq!(
            blake2b(b"message", output_length, &[]),
            Err(ParameterError::DigestLength)
        );
    }
    assert!(matches!(
        Blake2b::new(64, &[0; 65]),
        Err(ParameterError::KeyLength)
    ));
    assert_eq!(
        blake2b(b"message", 64, &[0; 65]),
        Err(ParameterError::KeyLength)
    );
}
