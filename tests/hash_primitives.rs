use olivine::ripemd160::{Ripemd160, ripemd160};
use olivine::sha512::{Sha512, sha512};

struct Vector {
    algorithm: &'static str,
    kind: &'static str,
    argument: &'static str,
    expected: &'static str,
}

fn vectors() -> Vec<Vector> {
    let vectors: Vec<_> = include_str!("fixtures/hash-primitives-v1.tsv")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            assert_eq!(fields.len(), 5, "malformed fixture row");
            assert!(matches!(fields[0], "sha512" | "ripemd160"));
            assert!(matches!(fields[1], "hex" | "pattern" | "repeat-a"));
            Vector {
                algorithm: fields[0],
                kind: fields[1],
                argument: fields[2],
                expected: fields[3],
            }
        })
        .collect();
    assert_eq!(vectors.len(), 50, "incomplete fixed-vector inventory");
    vectors
}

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

fn input(vector: &Vector) -> Vec<u8> {
    match vector.kind {
        "hex" => hex(vector.argument),
        "pattern" => (0..vector.argument.parse::<usize>().unwrap())
            .map(|index| (index % 256) as u8)
            .collect(),
        _ => panic!("not an ordinary input fixture"),
    }
}

#[test]
fn sha512_matches_published_short_and_multiblock_answers() {
    for vector in vectors()
        .into_iter()
        .filter(|vector| vector.algorithm == "sha512" && vector.kind == "hex")
    {
        assert_eq!(sha512(&input(&vector)).as_slice(), hex(vector.expected));
    }
}

#[test]
fn ripemd160_matches_original_author_answers() {
    for vector in vectors()
        .into_iter()
        .filter(|vector| vector.algorithm == "ripemd160" && vector.kind == "hex")
    {
        assert_eq!(ripemd160(&input(&vector)).as_slice(), hex(vector.expected));
    }
}

#[test]
fn million_a_answers_stream_without_retaining_the_message() {
    for vector in vectors()
        .into_iter()
        .filter(|vector| vector.kind == "repeat-a")
    {
        let count = vector.argument.parse::<usize>().unwrap();
        assert_eq!(count, 1_000_000);
        let block = [b'a'; 1_000];
        match vector.algorithm {
            "sha512" => {
                let mut engine = Sha512::default();
                for _ in 0..count / block.len() {
                    engine.update(&block);
                }
                assert_eq!(engine.finalize().as_slice(), hex(vector.expected));
            }
            "ripemd160" => {
                let mut engine = Ripemd160::default();
                for _ in 0..count / block.len() {
                    engine.update(&block);
                }
                assert_eq!(engine.finalize().as_slice(), hex(vector.expected));
            }
            _ => panic!("unknown hash fixture algorithm"),
        }
    }
}

#[test]
fn independent_padding_answers_hold_for_varied_chunking_and_empty_updates() {
    // Each expected digest is fixed external-oracle data. One-shot and streaming
    // results are both checked against it, never merely against each other.
    for vector in vectors()
        .into_iter()
        .filter(|vector| vector.kind == "pattern")
    {
        let bytes = input(&vector);
        let expected = hex(vector.expected);
        match vector.algorithm {
            "sha512" => assert_eq!(sha512(&bytes).as_slice(), expected),
            "ripemd160" => assert_eq!(ripemd160(&bytes).as_slice(), expected),
            _ => panic!("unknown hash fixture algorithm"),
        }
        for chunk_size in [1, 3, 7, 31, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129] {
            match vector.algorithm {
                "sha512" => {
                    let mut engine = Sha512::default();
                    engine.update(&[]);
                    for chunk in bytes.chunks(chunk_size) {
                        engine.update(chunk);
                        engine.update(&[]);
                    }
                    assert_eq!(
                        engine.finalize().as_slice(),
                        expected,
                        "SHA-512 length {}, chunk size {chunk_size}",
                        bytes.len()
                    );
                }
                "ripemd160" => {
                    let mut engine = Ripemd160::default();
                    engine.update(&[]);
                    for chunk in bytes.chunks(chunk_size) {
                        engine.update(chunk);
                        engine.update(&[]);
                    }
                    assert_eq!(
                        engine.finalize().as_slice(),
                        expected,
                        "RIPEMD-160 length {}, chunk size {chunk_size}",
                        bytes.len()
                    );
                }
                _ => unreachable!(),
            }
        }
    }
}
