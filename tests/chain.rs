use olivine::{
    chain::{Chain, Error},
    contextual::{Clock, Profile},
    hash::sha256d,
};

fn headers(text: &str) -> Vec<[u8; 80]> {
    text.lines()
        .map(|line| {
            std::array::from_fn(|index| {
                u8::from_str_radix(&line[index * 2..index * 2 + 2], 16).unwrap()
            })
        })
        .collect()
}

fn fixture(profile: Profile) -> (Vec<[u8; 80]>, Vec<[u8; 80]>) {
    match profile {
        Profile::Mainnet => (
            headers(include_str!("fixtures/mainnet-970882-970892.headers.hex")),
            headers(include_str!("fixtures/mainnet-970893-970900.hex")),
        ),
        Profile::Chipnet => (
            headers(include_str!("fixtures/chipnet-325617-325627.headers.hex")),
            headers(include_str!("fixtures/chipnet-325628-325635.headers.hex")),
        ),
    }
}

#[test]
fn actual_mined_headers_extend_the_authenticated_checkpoint_and_accumulate_work() {
    for (profile, expected_work) in [
        (
            Profile::Mainnet,
            "0000000000000000000000000000000000000000000003b7eac217eba0399738",
        ),
        (
            Profile::Chipnet,
            "0000000000000000000000000000000000000000000000000000001d7f0121c7",
        ),
    ] {
        let (context, descendants) = fixture(profile);
        let mut chain = Chain::new(profile, &context).unwrap();
        let original = chain.selected_tip();
        let update = chain.replay_batch(&descendants).unwrap();
        assert_eq!(update.added, 8);
        assert_eq!(update.previous, original);
        assert_eq!(update.common_ancestor, original);
        assert!(update.detached.is_empty());
        assert_eq!(
            update.attached,
            descendants
                .iter()
                .map(|header| sha256d(header.as_slice()))
                .collect::<Vec<_>>()
        );
        assert_eq!(chain.selected_tip().height, profile.checkpoint_height() + 8);
        assert_eq!(chain.selected_tip().work.to_string(), expected_work);
        assert_eq!(chain.selected_path().len(), 9);
        assert_eq!(chain.header(&update.selected.hash), descendants.last());
        let unchanged = chain.clone();
        let duplicate = chain.replay_batch(&descendants).unwrap();
        assert_eq!(duplicate.added, 0);
        assert!(duplicate.attached.is_empty() && duplicate.detached.is_empty());
        assert_eq!(chain, unchanged);
    }
}

#[test]
fn unknown_parent_invalid_suffix_and_future_clock_leave_graph_unchanged() {
    let (context, descendants) = fixture(Profile::Mainnet);
    let original = Chain::new(Profile::Mainnet, &context).unwrap();
    let mut chain = original.clone();
    assert!(matches!(
        chain.replay_batch(&descendants[1..]),
        Err(Error::UnknownParent(_))
    ));
    assert_eq!(chain, original);
    let mut invalid = descendants.clone();
    invalid[1][76] ^= 1;
    assert!(matches!(
        chain.replay_batch(&invalid),
        Err(Error::Validation(_))
    ));
    assert_eq!(chain, original);
    assert!(matches!(
        chain.admit_batch(&descendants, Clock::Unavailable),
        Err(Error::Validation(
            olivine::contextual::Error::ClockUnavailable
        ))
    ));
    assert_eq!(chain, original);
    assert!(matches!(
        chain.admit_batch(&descendants, 0_u64),
        Err(Error::Validation(
            olivine::contextual::Error::FutureTimestamp { .. }
        ))
    ));
    assert_eq!(chain, original);
    assert!(matches!(
        chain.replay_batch(&vec![descendants[0]; 2001]),
        Err(Error::BatchTooLarge { actual: 2001 })
    ));
    assert_eq!(chain, original);
}

#[test]
fn wrong_profile_or_predecessor_context_cannot_bootstrap_a_graph() {
    let (context, _) = fixture(Profile::Mainnet);
    assert!(matches!(
        Chain::new(Profile::Chipnet, &context),
        Err(Error::Validation(_))
    ));
    assert!(matches!(
        Chain::new(Profile::Mainnet, &context[..10]),
        Err(Error::Validation(_))
    ));
}
