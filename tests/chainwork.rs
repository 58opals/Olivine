use olivine::chainwork::Work;

fn from_hex(text: &str) -> Work {
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().rev().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap();
    }
    Work::from_le_bytes(bytes)
}

#[test]
fn block_work_matches_independent_integer_literals() {
    let mut count = 0;
    for line in include_str!("fixtures/chainwork-v1.tsv")
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let (bits, expected) = line.split_once('\t').unwrap();
        let actual = Work::from_compact(u32::from_str_radix(bits, 16).unwrap()).unwrap();
        assert_eq!(actual, from_hex(expected), "{bits}");
        assert_eq!(actual.to_string(), expected);
        count += 1;
    }
    assert_eq!(count, 9);
}

#[test]
fn accumulation_is_unsigned_checked_and_does_not_wrap() {
    let genesis = Work::from_compact(0x1d00_ffff).unwrap();
    assert_eq!(
        genesis.to_string(),
        "0000000000000000000000000000000000000000000000000000000100010001"
    );
    assert_eq!(
        genesis.checked_add(genesis).unwrap().to_string(),
        "0000000000000000000000000000000000000000000000000000000200020002"
    );
    let half = Work::from_compact(0x0101_0000).unwrap();
    assert!(half > genesis);
    assert_eq!(half.checked_add(half), None);
    let maximum = Work::from_le_bytes([0xff; 32]);
    let mut one = [0; 32];
    one[0] = 1;
    assert_eq!(maximum.checked_add(Work::from_le_bytes(one)), None);
    assert_eq!(maximum.checked_add(Work::ZERO), Some(maximum));
    assert!(
        from_hex("0000000000000000000000000000000000000000000000000000000000000100")
            > from_hex("00000000000000000000000000000000000000000000000000000000000000ff")
    );
}

#[test]
fn invalid_or_above_network_targets_have_no_work_value() {
    for bits in [0, 0x1d80_ffff, 0x2300_0001, 0x1d01_0000] {
        assert!(Work::from_compact(bits).is_err());
    }
}
