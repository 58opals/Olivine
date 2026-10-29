use olivine::contextual::{Clock, Error, Profile, Validator};

fn headers(text: &str) -> Vec<[u8; 80]> {
    text.lines()
        .map(|line| {
            assert_eq!(line.len(), 160);
            std::array::from_fn(|index| {
                u8::from_str_radix(&line[index * 2..index * 2 + 2], 16).unwrap()
            })
        })
        .collect()
}

fn context(profile: Profile) -> Vec<[u8; 80]> {
    headers(match profile {
        Profile::Mainnet => include_str!("fixtures/mainnet-970882-970892.headers.hex"),
        Profile::Chipnet => include_str!("fixtures/chipnet-325617-325627.headers.hex"),
    })
}

fn descendants(profile: Profile) -> Vec<[u8; 80]> {
    headers(match profile {
        Profile::Mainnet => include_str!("fixtures/mainnet-970893-970900.hex"),
        Profile::Chipnet => include_str!("fixtures/chipnet-325628-325635.headers.hex"),
    })
}

fn displayed(hash: [u8; 32]) -> String {
    hash.iter()
        .rev()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn authentic_contexts_and_mined_descendants_validate_in_both_profiles() {
    for (profile, expected_height, expected_hash) in [
        (
            Profile::Mainnet,
            970_900,
            "000000000000000001404b6e41143ed15e699ac14cf46225898e43071ff544c2",
        ),
        (
            Profile::Chipnet,
            325_635,
            "00000000036b2ba34ab1b8463cbf44a400a947af78b4c95c435dc5d0b69b2281",
        ),
    ] {
        let mut validator = Validator::new(profile, &context(profile)).unwrap();
        assert_eq!(validator.tip_height(), profile.checkpoint_height());
        assert_eq!(validator.tip_hash(), profile.checkpoint_hash());
        let batch = descendants(profile);
        validator.replay_batch(&batch).unwrap();
        assert_eq!(validator.tip_height(), expected_height);
        assert_eq!(displayed(validator.tip_hash()), expected_hash);
        let mut individually = Validator::new(profile, &context(profile)).unwrap();
        for header in &batch {
            individually
                .replay_batch(std::slice::from_ref(header))
                .unwrap();
        }
        assert_eq!(validator, individually);
    }
}

#[test]
fn contexts_require_exact_length_checkpoint_and_backwards_authentication() {
    let original = context(Profile::Mainnet);
    assert_eq!(
        Validator::new(Profile::Mainnet, &original[..10]),
        Err(Error::ContextLength { actual: 10 })
    );
    let mut extra = original.clone();
    extra.push(original[10]);
    assert_eq!(
        Validator::new(Profile::Mainnet, &extra),
        Err(Error::ContextLength { actual: 12 })
    );
    assert_eq!(
        Validator::new(Profile::Chipnet, &original),
        Err(Error::CheckpointMismatch {
            profile: Profile::Chipnet
        })
    );
    let mut bad_checkpoint = original.clone();
    bad_checkpoint[10][76] ^= 1;
    assert_eq!(
        Validator::new(Profile::Mainnet, &bad_checkpoint),
        Err(Error::CheckpointMismatch {
            profile: Profile::Mainnet
        })
    );
    let mut bad_link = original;
    bad_link[3][4] ^= 1;
    assert_eq!(
        Validator::new(Profile::Mainnet, &bad_link),
        Err(Error::ContextLinkage { index: 3 })
    );
}

#[test]
fn mainnet_and_chipnet_required_targets_use_the_exact_network_wrappers() {
    assert_eq!(
        Profile::Mainnet
            .required_bits(970_892, 1_790_792_156, u32::MAX)
            .unwrap(),
        0x1802_2604
    );
    assert_eq!(
        Profile::Chipnet
            .required_bits(325_627, 1_790_714_560, 1_790_715_760)
            .unwrap(),
        0x1c3b_0ba4
    );
    assert_eq!(
        Profile::Chipnet
            .required_bits(325_627, 1_790_714_560, 1_790_715_761)
            .unwrap(),
        0x1d00_ffff
    );
    assert_eq!(
        Profile::Mainnet.required_bits(0, 0, 0),
        Err(olivine::asert::Error::InvalidParameters)
    );
}

#[test]
fn rejected_batches_do_not_advance_any_part_of_the_validator() {
    let initial = Validator::new(Profile::Mainnet, &context(Profile::Mainnet)).unwrap();
    let original = descendants(Profile::Mainnet);
    let mut bad_work = original.clone();
    bad_work[1][76] ^= 1;
    let mut validator = initial.clone();
    assert_eq!(
        validator.replay_batch(&bad_work),
        Err(Error::ProofOfWork { height: 970_894 })
    );
    assert_eq!(validator, initial);
    validator.replay_batch(&original).unwrap();
    assert_eq!(validator.tip_height(), 970_900);

    for (offset, value, expected) in [
        (4, 0, Error::Linkage { height: 970_893 }),
        (
            0,
            1,
            Error::Version {
                height: 970_893,
                version: 1,
            },
        ),
    ] {
        let mut bad = original[0];
        if offset == 0 {
            bad[..4].copy_from_slice(&1_i32.to_le_bytes());
        } else {
            bad[offset] = value;
        }
        let mut validator = initial.clone();
        assert_eq!(validator.replay_batch(&[bad]), Err(expected));
        assert_eq!(validator, initial);
    }

    let mut negative_version = original[0];
    negative_version[..4].copy_from_slice(&i32::MIN.to_le_bytes());
    let mut validator = initial.clone();
    assert_eq!(
        validator.replay_batch(&[negative_version]),
        Err(Error::Version {
            height: 970_893,
            version: i32::MIN
        })
    );
    assert_eq!(validator, initial);

    let mut wrong_bits = original[0];
    wrong_bits[72..76].copy_from_slice(&0x1802_2605_u32.to_le_bytes());
    let mut validator = initial.clone();
    assert_eq!(
        validator.replay_batch(&[wrong_bits]),
        Err(Error::RequiredTarget {
            height: 970_893,
            expected: 0x1802_2604,
            actual: 0x1802_2605
        })
    );
    assert_eq!(validator, initial);

    let mut old_time = original[0];
    old_time[68..72].copy_from_slice(&1_790_790_309_u32.to_le_bytes());
    let mut validator = initial.clone();
    assert_eq!(
        validator.replay_batch(&[old_time]),
        Err(Error::MedianTimePast {
            height: 970_893,
            timestamp: 1_790_790_309,
            median: 1_790_790_309
        })
    );
    assert_eq!(validator, initial);
}

#[test]
fn live_clock_deferral_is_distinct_from_deterministic_replay() {
    let initial = Validator::new(Profile::Mainnet, &context(Profile::Mainnet)).unwrap();
    let batch = descendants(Profile::Mainnet);
    let first_time = u32::from_le_bytes(batch[0][68..72].try_into().unwrap());
    let mut validator = initial.clone();
    assert_eq!(
        validator.admit_batch(&batch[..1], Clock::Unavailable),
        Err(Error::ClockUnavailable)
    );
    assert_eq!(validator, initial);
    assert_eq!(
        validator.admit_batch(&batch[..1], u64::MAX),
        Err(Error::ClockUnavailable)
    );
    assert_eq!(validator, initial);
    assert_eq!(
        validator.admit_batch(&batch[..1], u64::from(first_time) - 7_201),
        Err(Error::FutureTimestamp {
            height: 970_893,
            timestamp: first_time,
            maximum: u64::from(first_time) - 1
        })
    );
    assert_eq!(validator, initial);
    validator
        .admit_batch(&batch[..1], u64::from(first_time) - 7_200)
        .unwrap();
    let mut replayed = initial;
    replayed.replay_batch(&batch[..1]).unwrap();
    assert_eq!(validator, replayed);
}
