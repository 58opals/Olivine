use olivine::{
    cashaddr,
    contextual::Profile,
    payment_plan::{Error, Plan},
    transaction::{self, AssetKind, Input, MAX_MONEY, Outpoint},
};

// Permanently public synthetic input keys/outpoints, never funded.
const RECIPIENT: &str = "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a";
// Independent bit-string CashAddr calculation, checked against the published
// mainnet conversion above before calculating its bchtest checksum.
const CHIP_RECIPIENT: &str = "bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvqcw003ap";

fn hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N);
    std::array::from_fn(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap())
}

fn change_key() -> [u8; 33] {
    hex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
}

fn input(identity: u32, amount_sat: u64) -> Input {
    let mut txid = [0; 32];
    txid[28..].copy_from_slice(&identity.to_be_bytes());
    Input {
        previous_output: Outpoint { txid, index: 0 },
        amount_sat,
        script_pubkey: hex::<25>("76a914751e76e8199196d454941c45d1b3a323f1433bd688ac").to_vec(),
        asset: AssetKind::PlainBch,
    }
}

fn zero_prefix(count: usize, final_value: u64) -> Vec<Input> {
    let mut inputs: Vec<_> = (0..count).map(|index| input(index as u32, 0)).collect();
    inputs.last_mut().unwrap().amount_sat = final_value;
    inputs
}

#[test]
fn selection_uses_value_then_raw_txid_then_index_and_stops_at_first_sufficient_prefix() {
    let mut a = input(1, 1_000);
    a.previous_output.txid[0] = 1;
    a.previous_output.txid[1] = 0xff;
    a.previous_output.index = 9;
    let mut b = input(1, 1_000);
    b.previous_output.txid[0] = 2;
    let mut c = a.clone();
    c.previous_output.index = 3;
    let inputs = [b, input(0, 5_000), a.clone(), c.clone()];

    let plan = Plan::build(Profile::Mainnet, &inputs, RECIPIENT, 1_500, &change_key()).unwrap();
    // Two 141-byte signed inputs, one 34-byte output, ten framing bytes.
    assert_eq!(plan.transaction().inputs(), &[c.clone(), a]);
    assert_eq!(plan.transaction().signed_size(), 326);
    assert_eq!(plan.fee_sat(), 500);
    assert_eq!(plan.change_sat(), None);
    assert_eq!(plan.transaction().outputs().len(), 1);

    let first = Plan::build(Profile::Mainnet, &inputs, RECIPIENT, 546, &change_key()).unwrap();
    assert_eq!(first.transaction().inputs(), &[c]);
    assert_eq!(first.fee_sat(), 454);
    assert_eq!(first.change_sat(), None);
    // Additional inputs could create change, but cannot replace this prefix.
    assert_eq!(first.transaction().outputs()[0].amount_sat, 546);
}

#[test]
fn exact_signed_fee_and_dust_change_boundaries_preserve_output_order() {
    // Independent wire accounting: 4 + 1 + (36 + 1 + 100 + 4) + 1
    // + 34*outputs + 4 = 185 bytes with one output, 219 with two.
    for (value, expected_fee, expected_change, expected_size) in [
        (1_185, 185, None, 185),
        (1_764, 764, None, 185),
        (1_765, 219, Some(546), 219),
    ] {
        let plan = Plan::build(
            Profile::Mainnet,
            &[input(1, value)],
            RECIPIENT,
            1_000,
            &change_key(),
        )
        .unwrap();
        assert_eq!(plan.fee_sat(), expected_fee, "input value {value}");
        assert_eq!(plan.change_sat(), expected_change);
        assert_eq!(plan.transaction().signed_size(), expected_size);
        let outputs = plan.transaction().outputs();
        assert_eq!(outputs[0].amount_sat, 1_000);
        assert_eq!(
            outputs[0].script_pubkey,
            hex::<25>("76a91476a04053bda0a88bda5177b86a15c3b29f55987388ac")
        );
        assert_eq!(outputs.len(), if expected_change.is_some() { 2 } else { 1 });
        if expected_change.is_some() {
            assert_eq!(
                outputs[1].script_pubkey,
                hex::<25>("76a914751e76e8199196d454941c45d1b3a323f1433bd688ac")
            );
        }
    }
    assert!(matches!(
        Plan::build(
            Profile::Mainnet,
            &[input(1, 1_184)],
            RECIPIENT,
            1_000,
            &change_key()
        ),
        Err(Error::InsufficientFunds)
    ));
    let maximum = Plan::build(
        Profile::Mainnet,
        &[input(1, MAX_MONEY)],
        RECIPIENT,
        MAX_MONEY - 185,
        &change_key(),
    )
    .unwrap();
    assert_eq!(
        maximum.transaction().outputs()[0].amount_sat,
        MAX_MONEY - 185
    );
    assert_eq!(maximum.fee_sat(), 185);
    assert_eq!(maximum.change_sat(), None);
}

#[test]
fn zero_value_candidates_remain_in_the_ordered_prefix_and_pay_their_actual_size() {
    let mut inputs = zero_prefix(2, 872);
    let plan = Plan::build(Profile::Mainnet, &inputs, RECIPIENT, 546, &change_key()).unwrap();
    assert_eq!(plan.transaction().inputs().len(), 2);
    assert_eq!(plan.transaction().inputs()[0].amount_sat, 0);
    assert_eq!(plan.transaction().signed_size(), 326);
    assert_eq!(plan.fee_sat(), 326);
    inputs[1].amount_sat = 871;
    assert!(matches!(
        Plan::build(Profile::Mainnet, &inputs, RECIPIENT, 546, &change_key()),
        Err(Error::InsufficientFunds)
    ));
    assert!(matches!(
        Plan::build(
            Profile::Mainnet,
            &zero_prefix(3, 0),
            RECIPIENT,
            546,
            &change_key()
        ),
        Err(Error::InsufficientFunds)
    ));
    assert!(matches!(
        Plan::build(Profile::Mainnet, &[], RECIPIENT, 546, &change_key()),
        Err(Error::InsufficientFunds)
    ));
}

#[test]
fn fragmentation_requires_a_truly_fundable_prefix_including_compact_size_width() {
    let inputs = zero_prefix(100, 14_690); // 546 + (44 + 141*100).
    let plan = Plan::build(Profile::Mainnet, &inputs, RECIPIENT, 546, &change_key()).unwrap();
    assert_eq!(plan.transaction().inputs().len(), 100);
    assert_eq!(plan.transaction().signed_size(), 14_144);
    assert_eq!(plan.fee_sat(), 14_144);

    // The 253-input prefix needs a three-byte input count; 65,536 needs five.
    // A nominal total or a fixed one-byte count would misclassify the short
    // cases as fragmented even though the entire prefix cannot pay its fee.
    for (count, exact_funding) in [(101, 14_831), (253, 36_265), (65_536, 9_241_170)] {
        let mut inputs = zero_prefix(count, exact_funding - 1);
        assert!(
            matches!(
                Plan::build(Profile::Mainnet, &inputs, RECIPIENT, 546, &change_key()),
                Err(Error::InsufficientFunds)
            ),
            "short {count}-input prefix"
        );
        inputs.last_mut().unwrap().amount_sat = exact_funding;
        assert!(
            matches!(
                Plan::build(Profile::Mainnet, &inputs, RECIPIENT, 546, &change_key()),
                Err(Error::FragmentedFunds)
            ),
            "fundable {count}-input prefix"
        );
    }
    assert!(matches!(
        Plan::build(
            Profile::Mainnet,
            &zero_prefix(65_537, 10_000_000),
            RECIPIENT,
            546,
            &change_key()
        ),
        Err(Error::CandidateLimit)
    ));
    // Candidate count itself does not imply fragmentation.
    let inputs: Vec<_> = (0..101).map(|index| input(index, 1_000)).collect();
    let plan = Plan::build(Profile::Mainnet, &inputs, RECIPIENT, 546, &change_key()).unwrap();
    assert_eq!(plan.transaction().inputs().len(), 1);
}

#[test]
fn every_candidate_is_validated_even_if_an_earlier_prefix_could_pay() {
    let valid = input(1, 1_000);
    let mut token = input(2, 10_000);
    token.asset = AssetKind::TokenBearing;
    let mut prefix = input(3, 10_000);
    prefix.script_pubkey.insert(0, 0xef);
    let mut p2sh = input(4, 10_000);
    p2sh.script_pubkey = hex::<23>("a91476a04053bda0a88bda5177b86a15c3b29f55987387").to_vec();
    let mut malformed = input(5, 10_000);
    malformed.script_pubkey.pop();
    let mut null = input(0, 10_000);
    null.previous_output.index = u32::MAX;
    for (bad, expected) in [
        (token, transaction::Error::TokenBearing),
        (prefix, transaction::Error::UnsupportedScript),
        (p2sh, transaction::Error::UnsupportedScript),
        (malformed, transaction::Error::UnsupportedScript),
        (null, transaction::Error::NullOutpoint),
        (input(6, MAX_MONEY + 1), transaction::Error::MoneyRange),
        (input(7, u64::MAX), transaction::Error::MoneyRange),
    ] {
        assert!(matches!(
            Plan::build(Profile::Mainnet, &[valid.clone(), bad], RECIPIENT, 546, &change_key()),
            Err(Error::InvalidInput(error)) if error == expected
        ));
    }
    let mut duplicate = valid.clone();
    duplicate.amount_sat = 2_000;
    assert!(matches!(
        Plan::build(
            Profile::Mainnet,
            &[valid, duplicate],
            RECIPIENT,
            546,
            &change_key()
        ),
        Err(Error::DuplicateOutpoint)
    ));
}

#[test]
fn amount_and_aggregate_money_bounds_are_checked_before_building_outputs() {
    for amount in [0, 1, 545] {
        assert!(matches!(
            Plan::build(
                Profile::Mainnet,
                &[input(1, 10_000)],
                RECIPIENT,
                amount,
                &change_key()
            ),
            Err(Error::InvalidAmount)
        ));
    }
    for amount in [MAX_MONEY + 1, u64::MAX] {
        assert!(matches!(
            Plan::build(
                Profile::Mainnet,
                &[input(1, MAX_MONEY)],
                RECIPIENT,
                amount,
                &change_key()
            ),
            Err(Error::MoneyRange)
        ));
    }
    for inputs in [
        [input(1, MAX_MONEY), input(2, 1)],
        [input(1, MAX_MONEY), input(2, MAX_MONEY)],
    ] {
        assert!(matches!(
            Plan::build(Profile::Mainnet, &inputs, RECIPIENT, 546, &change_key()),
            Err(Error::MoneyRange)
        ));
    }
    assert!(matches!(
        Plan::build(
            Profile::Mainnet,
            &[input(1, MAX_MONEY)],
            RECIPIENT,
            MAX_MONEY,
            &change_key()
        ),
        Err(Error::InsufficientFunds)
    ));
}

#[test]
fn recipient_normalization_network_type_and_change_key_are_explicit_boundaries() {
    for (profile, address, expected) in [
        (Profile::Mainnet, RECIPIENT.to_ascii_uppercase(), RECIPIENT),
        (
            Profile::Chipnet,
            CHIP_RECIPIENT.to_ascii_uppercase(),
            CHIP_RECIPIENT,
        ),
    ] {
        let plan =
            Plan::build(profile, &[input(1, 2_000)], &address, 1_000, &change_key()).unwrap();
        assert_eq!(plan.recipient(), expected);
    }
    for (address, expected) in [
        (CHIP_RECIPIENT, cashaddr::Error::WrongNetwork),
        (&RECIPIENT[12..], cashaddr::Error::InvalidEncoding),
        (
            "BITCOINCASH:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a",
            cashaddr::Error::MixedCase,
        ),
        (
            "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6q",
            cashaddr::Error::Checksum,
        ),
        (
            "bitcoincash:ppm2qsznhks23z7629mms6s4cwef74vcwvn0h829pq",
            cashaddr::Error::UnsupportedPayload,
        ),
        (
            "bitcoincash:zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqweyg7usz",
            cashaddr::Error::UnsupportedPayload,
        ),
    ] {
        assert!(matches!(
            Plan::build(Profile::Mainnet, &[input(1, 2_000)], address, 1_000, &change_key()),
            Err(Error::InvalidRecipient(error)) if error == expected
        ));
    }
    assert!(matches!(
        Plan::build(
            Profile::Mainnet,
            &[input(1, 2_000)],
            RECIPIENT,
            1_000,
            &[0; 33]
        ),
        Err(Error::InvalidChangeKey)
    ));
}
