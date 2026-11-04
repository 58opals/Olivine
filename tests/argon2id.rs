use olivine::argon2id::{Error, Params, derive};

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

fn check_vectors(text: &str) -> usize {
    let mut count = 0;
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let columns: Vec<_> = line.split_ascii_whitespace().collect();
        assert_eq!(columns.len(), 9);
        let params = Params {
            memory_kib: columns[0].parse().unwrap(),
            iterations: columns[1].parse().unwrap(),
            lanes: columns[2].parse().unwrap(),
        };
        let expected = hex(columns[8]);
        assert_eq!(expected.len(), columns[3].parse::<usize>().unwrap());
        let mut output = vec![0xa5; expected.len()];
        derive(
            &hex(columns[4]),
            &hex(columns[5]),
            &hex(columns[6]),
            &hex(columns[7]),
            params,
            &mut output,
        )
        .unwrap();
        assert_eq!(output, expected, "case {count}, params {params:?}");
        count += 1;
    }
    count
}

#[test]
fn rfc9106_and_independent_lane_rounding_h_prime_vectors() {
    // RFC 9106 5.3 includes nonempty secret/ad. Independent cryptography
    // vectors cover requested-vs-rounded memory, lanes 1..4, H' lengths
    // below/at/above 64, address-block rollover and the ten-pass bound.
    assert_eq!(
        check_vectors(include_str!("fixtures/argon2id-vectors.txt")),
        16
    );
}

#[test]
fn selected_64_mib_wallet_profile_matches_independent_root() {
    // Exactly one full-profile derivation per test run; this is synthetic
    // public input, independently evaluated with cryptography 50.0.2.
    assert_eq!(
        check_vectors(include_str!("fixtures/argon2id-selected-profile.txt")),
        1
    );
}

#[test]
fn invalid_parameters_and_input_bounds_preserve_caller_output() {
    let valid = Params {
        memory_kib: 32,
        iterations: 3,
        lanes: 4,
    };
    for (params, expected) in [
        (Params { lanes: 0, ..valid }, Error::Lanes),
        (Params { lanes: 5, ..valid }, Error::Lanes),
        (
            Params {
                iterations: 0,
                ..valid
            },
            Error::Iterations,
        ),
        (
            Params {
                iterations: 11,
                ..valid
            },
            Error::Iterations,
        ),
        (
            Params {
                memory_kib: 31,
                ..valid
            },
            Error::Memory,
        ),
        (
            Params {
                memory_kib: 65_537,
                ..valid
            },
            Error::Memory,
        ),
    ] {
        let mut output = [0xa5; 32];
        assert_eq!(
            derive(b"password", b"12345678", &[], &[], params, &mut output),
            Err(expected)
        );
        assert_eq!(output, [0xa5; 32]);
    }
    for length in [0, 3, 1025] {
        let mut output = vec![0xa5; length];
        assert_eq!(
            derive(b"password", b"12345678", &[], &[], valid, &mut output),
            Err(Error::OutputLength)
        );
        assert!(output.iter().all(|byte| *byte == 0xa5));
    }
    let oversized = vec![0; 1_048_577];
    for inputs in [
        [oversized.as_slice(), b"12345678", &[], &[]],
        [b"password", oversized.as_slice(), &[], &[]],
        [b"password", b"12345678", oversized.as_slice(), &[]],
        [b"password", b"12345678", &[], oversized.as_slice()],
        [b"password", b"1234567", &[], &[]],
    ] {
        let mut output = [0xa5; 32];
        assert_eq!(
            derive(
                inputs[0],
                inputs[1],
                inputs[2],
                inputs[3],
                valid,
                &mut output
            ),
            Err(Error::InputLength)
        );
        assert_eq!(output, [0xa5; 32]);
    }
}
