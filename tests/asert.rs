use olivine::{
    asert::{Error, calculate_asert},
    hash::sha256,
};

const RUNS: [(&str, &str, &str, usize); 12] = [
    (
        "run01",
        include_str!("fixtures/asert/run01"),
        "fd49ffbfda52ca07acac56b19ea4458248f31c075e12b63dd4bf71d61c690afd",
        10,
    ),
    (
        "run02",
        include_str!("fixtures/asert/run02"),
        "e8b772c407a7f6613daf6e49498e73c8b3b18b1c20aba5b3c08dd6b37aa2aef0",
        10,
    ),
    (
        "run03",
        include_str!("fixtures/asert/run03"),
        "512080a24491df4f15bb874c20d77ae244d854de6a50a5a9a6ec501996808a8f",
        10,
    ),
    (
        "run04",
        include_str!("fixtures/asert/run04"),
        "19c577bf7e4256d8db559cb485b976347d4a581db24caee1bd95857b0a68df10",
        225,
    ),
    (
        "run05",
        include_str!("fixtures/asert/run05"),
        "4cfd246bdcfa42770d65e7b92edce36b75e882240b448a0207c0a1569df9107e",
        225,
    ),
    (
        "run06",
        include_str!("fixtures/asert/run06"),
        "792e14651c25f83afe290817497fd7252ddde1d4574dd2f1f1b5d558e401addc",
        1_000,
    ),
    (
        "run07",
        include_str!("fixtures/asert/run07"),
        "4488cbb6703526d7d53f18b69a4cc97ed124942d35a2f2f3c15c82da68f5c9b0",
        1_000,
    ),
    (
        "run08",
        include_str!("fixtures/asert/run08"),
        "ff5287a5d2f8f877f251e9f0e485cf4c45e277b0bf13056165e69804ffead209",
        500,
    ),
    (
        "run09",
        include_str!("fixtures/asert/run09"),
        "c5268d37b11114b705361c631493905b8ddf5751b1fbe87daab87037bba019b5",
        10,
    ),
    (
        "run10",
        include_str!("fixtures/asert/run10"),
        "f75f9885ae32d2261d77afadfe281b7440074a7e59158e0fbf61cb03057c9659",
        10,
    ),
    (
        "run11",
        include_str!("fixtures/asert/run11"),
        "f912d4fb2edcf65037fa7e8c279c49a291e8e74ce507b15b3478146fe653ad88",
        1_000,
    ),
    (
        "run12",
        include_str!("fixtures/asert/run12"),
        "897418f85dcb17814ea7b7556547565271c524723ece8af8d47fab4bdc0ab179",
        10_000,
    ),
];

fn hex32(text: &str) -> [u8; 32] {
    std::array::from_fn(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap())
}

#[test]
fn official_vector_files_match_their_pinned_source_receipts() {
    for (name, contents, expected, _) in RUNS {
        assert_eq!(sha256(contents.as_bytes()), hex32(expected), "{name}");
    }
}

#[test]
fn all_fourteen_thousand_published_asert_arithmetic_cases_match() {
    let mut total = 0;
    for (name, contents, _, expected_count) in RUNS {
        let mut anchor_height = None;
        let mut anchor_time = None;
        let mut anchor_bits = None;
        let mut count = 0;
        for line in contents.lines() {
            if let Some(value) = line.strip_prefix("##   anchor height: ") {
                anchor_height = Some(value.parse::<i128>().unwrap());
            } else if let Some(value) = line.strip_prefix("##   anchor parent time: ") {
                anchor_time = Some(value.parse::<i128>().unwrap());
            } else if let Some(value) = line.strip_prefix("##   anchor nBits: 0x") {
                anchor_bits = Some(u32::from_str_radix(value, 16).unwrap());
            } else if !line.is_empty() && !line.starts_with('#') {
                let fields: Vec<_> = line.split_whitespace().collect();
                assert_eq!(fields.len(), 4, "{name}: {line}");
                count += 1;
                assert_eq!(fields[0].parse::<usize>().unwrap(), count);
                let height = fields[1].parse::<i128>().unwrap();
                let time = fields[2].parse::<i128>().unwrap();
                let expected =
                    u32::from_str_radix(fields[3].strip_prefix("0x").unwrap(), 16).unwrap();
                // The published runs include absolute heights beyond i64::MAX.
                // Differences remain small; do not impose wire-height policy
                // on this independent arithmetic contract.
                let height_diff = i64::try_from(height - anchor_height.unwrap()).unwrap();
                let time_diff = i64::try_from(time - anchor_time.unwrap()).unwrap();
                assert_eq!(
                    calculate_asert(anchor_bits.unwrap(), 600, time_diff, height_diff, 172_800)
                        .unwrap(),
                    expected,
                    "{name}: {line}"
                );
            }
        }
        assert_eq!(count, expected_count, "{name}");
        total += count;
    }
    assert_eq!(total, 14_000);
}

#[test]
fn unsupported_parameters_and_checked_arithmetic_fail_without_panics() {
    for (spacing, height, half_life) in [
        (0, 0, 1),
        (-1, 0, 1),
        (600, -1, 1),
        (600, 0, 0),
        (600, 0, -1),
    ] {
        assert_eq!(
            calculate_asert(0x1804_dafe, spacing, 0, height, half_life),
            Err(Error::InvalidParameters)
        );
    }
    for bits in [0, 0x1d80_ffff, 0x2300_0001, 0x1d01_0000] {
        assert_eq!(
            calculate_asert(bits, 600, 600, 0, 172_800),
            Err(Error::InvalidReferenceTarget)
        );
    }
    assert_eq!(
        calculate_asert(0x1804_dafe, i64::MAX, i64::MIN, i64::MAX, 1),
        Err(Error::ArithmeticOverflow)
    );
}
