//! Static independent transaction oracles; fixed exposed keys, never fund.
use olivine::{
    hash::sha256,
    schnorr, secp256k1,
    transaction::{AssetKind, Error, Input, Outpoint, Output, Transaction},
};

const MONEY_LIMIT: u64 = 2_100_000_000_000_000;
type SignatureAndKey = ([u8; 64], [u8; 33]);

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
fn fixed<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().unwrap()
}
fn rows(text: &str) -> impl Iterator<Item = Vec<&str>> {
    text.lines()
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(|s| s.split('\t').collect())
}
fn inputs(text: &str) -> Vec<Input> {
    text.split(';')
        .map(|row| {
            let c: Vec<_> = row.split(':').collect();
            assert_eq!(c.len(), 4);
            Input {
                previous_output: Outpoint {
                    txid: fixed(c[0]),
                    index: c[1].parse().unwrap(),
                },
                amount_sat: c[2].parse().unwrap(),
                script_pubkey: hex(c[3]),
                asset: AssetKind::PlainBch,
            }
        })
        .collect()
}
fn outputs(text: &str) -> Vec<Output> {
    text.split(';')
        .map(|row| {
            let (amount, script) = row.split_once(':').unwrap();
            Output {
                amount_sat: amount.parse().unwrap(),
                script_pubkey: hex(script),
            }
        })
        .collect()
}
fn fixed_list<const N: usize>(text: &str) -> Vec<[u8; N]> {
    text.split(',').map(fixed).collect()
}
fn signed_rows() -> impl Iterator<Item = Vec<&'static str>> {
    rows(include_str!("fixtures/transaction-signed-v1.tsv"))
}
fn first_signed() -> (Transaction, Vec<SignatureAndKey>) {
    let c = signed_rows().next().unwrap();
    let signatures = fixed_list::<64>(c[7])
        .into_iter()
        .zip(fixed_list::<33>(c[4]))
        .collect();
    (
        Transaction::new(inputs(c[1]), outputs(c[2])).unwrap(),
        signatures,
    )
}

#[test]
fn all_five_frozen_sighash_cases_match_exact_bytes_components_and_raw_digests() {
    // The normalization must not silently outlive a changed source JSON. This
    // digest was computed independently and is pinned in the source inventory.
    assert_eq!(
        sha256(include_bytes!("fixtures/bch-sighash-v1.json")),
        fixed("78b6591afa697b2566c93e0ddb4b931362eda36803bdc545d080ed43430dc6d4")
    );
    assert_eq!(
        sha256(include_bytes!("fixtures/transaction-sighash-v1.tsv")),
        fixed("a6dc0e21be819fd29dd522c2772a5c65737854ddfb959aa23f8b6df91ea449d8")
    );
    let mut count = 0;
    let mut unsigned = Vec::new();
    let mut digests = std::collections::BTreeSet::new();
    for c in rows(include_str!("fixtures/transaction-sighash-v1.tsv")) {
        assert_eq!(c.len(), 13);
        let transaction = Transaction::new(inputs(c[2]), outputs(c[3])).unwrap();
        let index = c[1].parse().unwrap();
        assert_eq!(transaction.unsigned_bytes(), hex(c[4]), "{} unsigned", c[0]);
        assert_eq!(
            transaction.signed_size(),
            c[8].parse::<usize>().unwrap(),
            "{} size",
            c[0]
        );
        let preimage = transaction.signature_preimage(index).unwrap();
        assert_eq!(preimage, hex(c[5]), "{} preimage", c[0]);
        assert_eq!(preimage.len(), 182);
        assert_eq!(&preimage[4..36], hex(c[10]), "{} prevouts", c[0]);
        assert_eq!(&preimage[36..68], hex(c[11]), "{} sequences", c[0]);
        assert_eq!(&preimage[142..174], hex(c[12]), "{} outputs", c[0]);
        assert_eq!(&preimage[178..], &[0x41, 0, 0, 0]);
        let digest = transaction.signature_digest(index).unwrap();
        assert_eq!(digest, fixed::<32>(c[6]), "{} digest", c[0]);
        let display: Vec<_> = digest.iter().rev().copied().collect();
        assert_eq!(display, hex(c[7]), "{} display order", c[0]);
        unsigned.push(transaction.unsigned_bytes());
        digests.insert(digest);
        count += 1;
    }
    assert_eq!(count, 5);
    assert_eq!(digests.len(), 5);
    // Selecting another input or changing its amount/script leaves the raw
    // unsigned transaction unchanged, but changes the signed message context.
    assert!(unsigned[..4].iter().all(|bytes| bytes == &unsigned[0]));
    assert_ne!(unsigned[0], unsigned[4]);
}

#[test]
fn complete_independent_signed_transactions_match_schnorr_wire_bytes_and_txids() {
    assert_eq!(
        sha256(include_bytes!("fixtures/transaction-signed-v1.tsv")),
        fixed("2e869e9151226e9aac0d75154399b59b3ad4267a69c705ed1cd4aeb5995f3ce7")
    );
    let mut count = 0;
    for c in signed_rows() {
        assert_eq!(c.len(), 14);
        let input_records = inputs(c[1]);
        let output_records = outputs(c[2]);
        let transaction = Transaction::new(input_records.clone(), output_records.clone()).unwrap();
        assert_eq!(transaction.inputs(), input_records);
        assert_eq!(transaction.outputs(), output_records);
        let secrets = fixed_list::<32>(c[3]);
        let publics = fixed_list::<33>(c[4]);
        let preimages: Vec<_> = c[5].split(',').map(hex).collect();
        let digests = fixed_list::<32>(c[6]);
        let signatures = fixed_list::<64>(c[7]);
        assert_eq!(secrets.len(), transaction.inputs().len());
        for index in 0..secrets.len() {
            assert_eq!(
                secp256k1::public_key(&secrets[index]).unwrap(),
                publics[index],
                "{} key",
                c[0]
            );
            assert_eq!(
                transaction.signature_preimage(index).unwrap(),
                preimages[index],
                "{} preimage{index}",
                c[0]
            );
            assert_eq!(
                transaction.signature_digest(index).unwrap(),
                digests[index],
                "{} digest{index}",
                c[0]
            );
            assert_eq!(
                schnorr::sign(&secrets[index], &digests[index]).unwrap(),
                signatures[index],
                "{} signature{index}",
                c[0]
            );
        }
        let signed_inputs: Vec<_> = signatures.iter().copied().zip(publics).collect();
        let signed = transaction.finalize(&signed_inputs).unwrap();
        assert_eq!(transaction.unsigned_bytes(), hex(c[8]), "{} unsigned", c[0]);
        assert_eq!(signed.bytes(), hex(c[9]), "{} signed", c[0]);
        assert_eq!(signed.bytes().len(), c[10].parse::<usize>().unwrap());
        assert_eq!(transaction.signed_size(), signed.bytes().len());
        assert_eq!(signed.txid(), fixed::<32>(c[11]), "{} wire txid", c[0]);
        let display: Vec<_> = signed.txid().iter().rev().copied().collect();
        assert_eq!(display, hex(c[12]), "{} display txid", c[0]);
        assert_ne!(c[11], c[12]);
        assert_eq!(signed.fee_sat(), c[13].parse::<u64>().unwrap());
        assert_eq!(&signed.bytes()[..4], &[2, 0, 0, 0]);
        let mut cursor = 5;
        for (signature, public) in &signed_inputs {
            assert_eq!(signed.bytes()[cursor + 36], 100);
            let script = &signed.bytes()[cursor + 37..cursor + 137];
            assert_eq!(script[0], 65);
            assert_eq!(&script[1..65], signature);
            assert_eq!(&script[65..67], &[0x41, 0x21]);
            assert_eq!(&script[67..], public);
            assert_eq!(&signed.bytes()[cursor + 137..cursor + 141], &[0xff; 4]);
            cursor += 141;
        }
        assert_eq!(signed.bytes()[cursor] as usize, transaction.outputs().len());
        assert_eq!(&signed.bytes()[signed.bytes().len() - 4..], &[0; 4]);
        count += 1;
    }
    assert_eq!(count, 3);
}

#[test]
fn constructor_enforces_bounded_counts_outpoints_money_and_plain_p2pkh() {
    let (base, _) = first_signed();
    let input = base.inputs()[0].clone();
    let output = base.outputs()[0].clone();
    assert_eq!(
        Transaction::new(Vec::new(), vec![output.clone()]).unwrap_err(),
        Error::InputCount
    );
    assert_eq!(
        Transaction::new(vec![input.clone()], Vec::new()).unwrap_err(),
        Error::OutputCount
    );
    assert_eq!(
        Transaction::new(vec![input.clone()], vec![output.clone(); 3]).unwrap_err(),
        Error::OutputCount
    );
    let hundred: Vec<_> = (0..100)
        .map(|index| {
            let mut i = input.clone();
            i.previous_output.index = index;
            i.amount_sat = 1000;
            i
        })
        .collect();
    let low_output = Output {
        amount_sat: 1,
        script_pubkey: output.script_pubkey.clone(),
    };
    let accepted = Transaction::new(hundred.clone(), vec![low_output.clone()]).unwrap();
    assert_eq!(accepted.inputs().len(), 100);
    assert_eq!(accepted.signed_size(), 14_144);
    let mut excessive = hundred;
    let mut last = input.clone();
    last.previous_output.index = 100;
    excessive.push(last);
    assert_eq!(
        Transaction::new(excessive, vec![low_output.clone()]).unwrap_err(),
        Error::InputCount
    );
    assert_eq!(
        Transaction::new(vec![input.clone(); 2], vec![output.clone()]).unwrap_err(),
        Error::DuplicateOutpoint
    );
    let mut null = input.clone();
    null.previous_output = Outpoint {
        txid: [0; 32],
        index: u32::MAX,
    };
    assert_eq!(
        Transaction::new(vec![null.clone()], vec![output.clone()]).unwrap_err(),
        Error::NullOutpoint
    );
    null.previous_output.index = 0;
    assert!(Transaction::new(vec![null], vec![output.clone()]).is_ok());
    let mut high_index = input.clone();
    high_index.previous_output.index = u32::MAX;
    assert!(Transaction::new(vec![high_index], vec![output.clone()]).is_ok());
    for amount in [MONEY_LIMIT + 1, u64::MAX] {
        let mut bad = input.clone();
        bad.amount_sat = amount;
        assert_eq!(
            Transaction::new(vec![bad], vec![output.clone()]).unwrap_err(),
            Error::MoneyRange
        );
        let mut bad = output.clone();
        bad.amount_sat = amount;
        assert_eq!(
            Transaction::new(vec![input.clone()], vec![bad]).unwrap_err(),
            Error::MoneyRange
        );
    }
    let mut max = input.clone();
    max.amount_sat = MONEY_LIMIT;
    let max_output = Output {
        amount_sat: MONEY_LIMIT,
        script_pubkey: output.script_pubkey.clone(),
    };
    assert!(Transaction::new(vec![max.clone()], vec![max_output.clone()]).is_ok());
    let mut extra = input.clone();
    extra.previous_output.index += 1;
    extra.amount_sat = 1;
    assert_eq!(
        Transaction::new(vec![max.clone(), extra], vec![output.clone()]).unwrap_err(),
        Error::MoneyRange
    );
    assert_eq!(
        Transaction::new(vec![max], vec![max_output, low_output.clone()]).unwrap_err(),
        Error::MoneyRange
    );
    let mut tiny = input.clone();
    tiny.amount_sat = 1;
    let mut two = output.clone();
    two.amount_sat = 2;
    assert_eq!(
        Transaction::new(vec![tiny], vec![two]).unwrap_err(),
        Error::InsufficientInputValue
    );
    let mut zero = input.clone();
    zero.amount_sat = 0;
    let mut zero_output = output.clone();
    zero_output.amount_sat = 0;
    assert!(Transaction::new(vec![zero], vec![zero_output]).is_ok());
    let mut token = input.clone();
    token.asset = AssetKind::TokenBearing;
    assert_eq!(
        Transaction::new(vec![token], vec![output.clone()]).unwrap_err(),
        Error::TokenBearing
    );
    let mut scripts = vec![Vec::new(), vec![0x51], vec![0x76; 24], vec![0x76; 26]];
    let mut token_prefix = vec![0xef];
    token_prefix.extend_from_slice(&input.script_pubkey);
    scripts.push(token_prefix);
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend_from_slice(&[1; 20]);
    p2sh.push(0x87);
    scripts.push(p2sh);
    let mut malformed = input.script_pubkey.clone();
    malformed[24] = 0;
    scripts.push(malformed);
    for script in scripts {
        let mut bad = input.clone();
        bad.script_pubkey = script.clone();
        assert_eq!(
            Transaction::new(vec![bad], vec![output.clone()]).unwrap_err(),
            Error::UnsupportedScript
        );
        let mut bad = output.clone();
        bad.script_pubkey = script;
        assert_eq!(
            Transaction::new(vec![input.clone()], vec![bad]).unwrap_err(),
            Error::UnsupportedScript
        );
    }
}

#[test]
fn finalization_rejects_bad_index_signature_count_ownership_and_context() {
    let (base, signatures) = first_signed();
    assert_eq!(
        base.signature_preimage(base.inputs().len()).unwrap_err(),
        Error::InputIndex
    );
    assert_eq!(
        base.signature_digest(usize::MAX).unwrap_err(),
        Error::InputIndex
    );
    assert_eq!(base.finalize(&[]).unwrap_err(), Error::SignatureCount);
    assert_eq!(
        base.finalize(&[signatures[0]; 2]).unwrap_err(),
        Error::SignatureCount
    );
    let mut bad_key = signatures.clone();
    bad_key[0].1[0] = 4;
    assert_eq!(
        base.finalize(&bad_key).unwrap_err(),
        Error::InvalidPublicKey
    );
    // Another fixture's valid public key cannot satisfy this input's P2PKH.
    let other = signed_rows().nth(1).unwrap();
    let mut wrong_owner = signatures.clone();
    wrong_owner[0].1 = fixed_list::<33>(other[4])[0];
    assert_eq!(
        base.finalize(&wrong_owner).unwrap_err(),
        Error::KeyScriptMismatch
    );
    let mut bad_signature = signatures.clone();
    bad_signature[0].0[63] ^= 1;
    assert_eq!(
        base.finalize(&bad_signature).unwrap_err(),
        Error::InvalidSignature
    );
    bad_signature[0].0 = [0; 64];
    assert_eq!(
        base.finalize(&bad_signature).unwrap_err(),
        Error::InvalidSignature
    );
    let mut input = base.inputs()[0].clone();
    input.amount_sat += 1;
    let changed_amount = Transaction::new(vec![input], base.outputs().to_vec()).unwrap();
    assert_eq!(changed_amount.unsigned_bytes(), base.unsigned_bytes());
    assert_ne!(
        changed_amount.signature_digest(0).unwrap(),
        base.signature_digest(0).unwrap()
    );
    assert_eq!(
        changed_amount.finalize(&signatures).unwrap_err(),
        Error::InvalidSignature
    );
    let mut output = base.outputs()[0].clone();
    output.amount_sat -= 1;
    let changed_output = Transaction::new(base.inputs().to_vec(), vec![output]).unwrap();
    assert_ne!(
        changed_output.signature_digest(0).unwrap(),
        base.signature_digest(0).unwrap()
    );
    assert_eq!(
        changed_output.finalize(&signatures).unwrap_err(),
        Error::InvalidSignature
    );
    let c = signed_rows().nth(2).unwrap();
    let multi = Transaction::new(inputs(c[1]), outputs(c[2])).unwrap();
    let mut swapped: Vec<_> = fixed_list::<64>(c[7])
        .into_iter()
        .zip(fixed_list::<33>(c[4]))
        .collect();
    swapped.swap(0, 1);
    assert_eq!(
        multi.finalize(&swapped).unwrap_err(),
        Error::KeyScriptMismatch
    );
}
