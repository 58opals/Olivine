//! Owner-only recovery sweep records in the encrypted wallet snapshot.

use super::{
    Object, Result, State, address_network, array, hx, obj, payment::decode_preview, uint, unhex,
};
use crate::{
    authority::{PaymentPreview, Policy, SignedEvidence},
    bip32, cashaddr,
    hash::sha256,
    json::Value,
    payment_plan::P2PKH_DUST_SAT,
    transaction::{MAX_INPUTS, signed_size_for_counts},
    wallet_scan::DerivationChain,
};
use std::collections::BTreeSet;

pub(crate) const MAX_RECOVERY_SWEEPS: usize = 8;
pub(crate) const MAX_RECOVERY_SWEEP_ATTEMPTS: u8 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecoverySweep {
    pub(crate) preview: PaymentPreview,
    pub(crate) signed: Option<SignedEvidence>,
    pub(crate) attempts: u8,
}

pub(super) fn encode(snapshot_schema: u32, sweeps: &[RecoverySweep]) -> Value {
    obj([
        (
            "snapshot_schema",
            Value::Number(snapshot_schema.to_string()),
        ),
        (
            "records",
            array(sweeps.iter().map(|sweep| {
                obj([
                    ("preview", sweep.preview.value()),
                    ("attempts", uint(sweep.attempts)),
                    (
                        "signed_transaction",
                        sweep.signed.as_ref().map_or(Value::Null, |signed| {
                            obj([
                                ("bytes_hex", hx(&signed.bytes)),
                                ("digest", hx(&signed.digest)),
                                ("txid", hx(&signed.txid)),
                            ])
                        }),
                    ),
                ])
            })),
        ),
    ])
}

pub(super) fn decode(value: Value) -> Result<(u32, Vec<RecoverySweep>)> {
    let mut wrapper = Object::new(value)?;
    let snapshot_schema = match wrapper.take("snapshot_schema")? {
        Value::Number(schema)
            if matches!(schema.as_str(), "2" | "3" | "4" | "5" | "6" | "7" | "8") =>
        {
            schema.parse().map_err(|_| ())?
        }
        _ => return Err(()),
    };
    let records = wrapper.array("records")?;
    wrapper.finish()?;
    if !(1..=MAX_RECOVERY_SWEEPS).contains(&records.len()) {
        return Err(());
    }
    let sweeps = records
        .into_iter()
        .map(decode_record)
        .collect::<Result<_>>()?;
    Ok((snapshot_schema, sweeps))
}

fn decode_record(value: Value) -> Result<RecoverySweep> {
    let mut record = Object::new(value)?;
    let preview = decode_preview(record.take("preview")?)?;
    let attempts = u8::try_from(record.u32("attempts")?).map_err(|_| ())?;
    let signed = match record.take("signed_transaction")? {
        Value::Null => None,
        value => {
            let mut signed = Object::new(value)?;
            let text = signed.text("bytes_hex")?;
            let n = signed_size_for_counts(preview.inputs.len(), 1).ok_or(())?;
            if preview.inputs.len() > MAX_INPUTS || text.len() != n * 2 {
                return Err(());
            }
            let bytes = text
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| unhex::<1>(std::str::from_utf8(pair).map_err(|_| ())?).map(|b| b[0]))
                .collect::<Result<Vec<_>>>()?;
            let digest = signed.id("digest")?;
            let txid = signed.id("txid")?;
            signed.finish()?;
            Some(SignedEvidence {
                bytes,
                digest,
                txid,
            })
        }
    };
    record.finish()?;
    Ok(RecoverySweep {
        preview,
        signed,
        attempts,
    })
}

pub(super) fn validate(state: &State, receive: &bip32::Key, change: &bip32::Key) -> Result<()> {
    if state.recovery_sweeps.is_empty() {
        return Ok(());
    }
    if !state.recovery_scan_is_limited()
        || !state.authority.grants.is_empty()
        || !state.authority.integrations.is_empty()
    {
        return Err(());
    }
    let mut ids = BTreeSet::new();
    let destination = state.recovery_sweeps[0].preview.recipient_script;
    for (index, sweep) in state.recovery_sweeps.iter().enumerate() {
        let preview = &sweep.preview;
        if preview.operation_id == [0; 16]
            || !ids.insert(preview.operation_id)
            || state
                .authority
                .operations
                .iter()
                .any(|operation| operation.operation_id == preview.operation_id)
            || preview.wallet_id != state.wallet_id
            || preview.account_id != state.account
            || preview.network != state.profile
            || preview.recovery_generation != state.generation
            || preview.origin_principal_id != [0; 16]
            || preview.origin_credential_generation != 1
            || preview.change.is_some()
            || preview.recipient_script != destination
            || (sweep.signed.is_none() && index + 1 != state.recovery_sweeps.len())
            || preview.amount_sat < P2PKH_DUST_SAT
            || preview.created_at_utc > state.last_effect
            || preview.expires_at_utc <= preview.created_at_utc
            || preview.policy_revision > state.policy_revision
            || Policy::at_revision(preview.policy_revision).is_none()
            || sweep.attempts > MAX_RECOVERY_SWEEP_ATTEMPTS
            || sweep.signed.is_some() != (sweep.attempts != 0)
        {
            return Err(());
        }
        validate_transaction(sweep, receive, change)?;
    }
    Ok(())
}

fn validate_transaction(
    sweep: &RecoverySweep,
    receive: &bip32::Key,
    change: &bip32::Key,
) -> Result<()> {
    let preview = &sweep.preview;
    let network = address_network(preview.network);
    let destination = cashaddr::decode(network, &preview.recipient).map_err(|_| ())?;
    let transaction = preview.transaction().map_err(|_| ())?;
    if preview.recipient != cashaddr::encode(network, &destination)
        || preview.recipient_script != cashaddr::p2pkh_script(&destination)
        || transaction.signed_size() != preview.serialized_size as usize
        || transaction.fee_sat() != preview.fee_sat
        || preview.fee_sat != u64::from(preview.serialized_size)
    {
        return Err(());
    }
    let mut expected_keys = Vec::with_capacity(preview.inputs.len());
    let mut previous = None;
    for input in &preview.inputs {
        let ordering = (input.amount_sat, input.outpoint.txid, input.outpoint.index);
        let height = input.creation_point.height;
        if previous.is_some_and(|p| p >= ordering)
            || height < preview.network.checkpoint_height()
            || height > i32::MAX as u32
            || (height == preview.network.checkpoint_height()
                && input.creation_point.hash != preview.network.checkpoint_hash())
            || input.child_index >= bip32::EXHAUSTED
        {
            return Err(());
        }
        previous = Some(ordering);
        let branch = match input.chain {
            DerivationChain::Receive => receive,
            DerivationChain::Change => change,
        };
        let key = branch
            .child(input.child_index)
            .map_err(|_| ())?
            .public_key();
        if input.script != cashaddr::p2pkh_script(&cashaddr::hash160(&key)) {
            return Err(());
        }
        expected_keys.push(key);
    }
    if let Some(signed) = &sweep.signed {
        let checked = transaction
            .validate_signed_bytes(&signed.bytes, &expected_keys)
            .map_err(|_| ())?;
        if signed.digest != sha256(&signed.bytes) || signed.txid != checked.txid() {
            return Err(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authority::SelectedInput,
        contextual::Profile,
        custody::{Header, Key, Kind},
        hash::sha256,
        transaction::Outpoint,
        wallet_scan::ChainPoint,
    };

    fn bytes(encoded: &str) -> Vec<u8> {
        encoded
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| unhex::<1>(std::str::from_utf8(pair).unwrap()).unwrap()[0])
            .collect()
    }

    #[test]
    fn encrypted_snapshot_retains_exact_signing_and_admission_even_without_live_scan() {
        let fixture = include_str!("../../tests/fixtures/custody-envelope-v1.tsv")
            .lines()
            .find(|line| line.starts_with("mainnet-snapshot\t"))
            .unwrap();
        let columns: Vec<_> = fixture.split_ascii_whitespace().collect();
        let mut header =
            Header::parse(&bytes(columns[11]), Profile::Mainnet, Kind::Snapshot).unwrap();
        let mut state = State::decode(&bytes(columns[10]), &header).unwrap();
        state.restricted = true;
        state.authority_complete = false;
        state.discovery_complete = false;
        let prior_schema = state.snapshot_schema();
        let key = state.seed.account(false, false).unwrap().child(0).unwrap();
        let public = key.public_key();
        let destination = [3; 20];
        let preview = PaymentPreview {
            wallet_id: state.wallet_id,
            account_id: state.account,
            operation_id: [8; 16],
            network: state.profile,
            origin_principal_id: [0; 16],
            origin_credential_generation: 1,
            recovery_generation: state.generation,
            recipient: cashaddr::encode(address_network(state.profile), &destination),
            recipient_script: cashaddr::p2pkh_script(&destination),
            amount_sat: 9_815,
            inputs: vec![SelectedInput {
                outpoint: Outpoint {
                    txid: [4; 32],
                    index: 1,
                },
                amount_sat: 10_000,
                script: cashaddr::p2pkh_script(&cashaddr::hash160(&public)),
                chain: DerivationChain::Receive,
                child_index: 0,
                creation_point: ChainPoint {
                    height: state.profile.checkpoint_height() + 1,
                    hash: [5; 32],
                },
                coinbase: false,
            }],
            change: None,
            fee_sat: 185,
            serialized_size: 185,
            created_at_utc: state.last_effect,
            expires_at_utc: state.last_effect + 300,
            policy_revision: state.policy_revision,
        };
        let tx = preview.transaction().unwrap();
        let signature = key.sign_digest(&tx.signature_digest(0).unwrap()).unwrap();
        let tx = tx.finalize(&[(signature, public)]).unwrap();
        state.recovery_sweeps.push(RecoverySweep {
            preview,
            signed: Some(SignedEvidence {
                bytes: tx.bytes().to_vec(),
                digest: sha256(tx.bytes()),
                txid: tx.txid(),
            }),
            attempts: 1,
        });
        assert_eq!(state.snapshot_schema(), 9);
        header.plaintext_schema = 9;
        let snapshot_key = Key::derive(&bytes(columns[3]), &header.salt).unwrap();
        let plain = state.encode().unwrap();
        let envelope = snapshot_key.seal(&header, &plain).unwrap();
        let reopened_header = Header::parse(&envelope, Profile::Mainnet, Kind::Snapshot).unwrap();
        let restored = State::decode(
            &snapshot_key.open(&reopened_header, &envelope).unwrap(),
            &reopened_header,
        )
        .unwrap();
        assert_eq!(restored.recovery_sweeps, state.recovery_sweeps);
        assert!(restored.scan.scan_tip.is_none());
        assert!(restored.authority.grants.is_empty());
        assert!(restored.restricted);
        assert_eq!(restored.encode().unwrap(), plain);

        // An old reader cannot silently ignore a new signed attempt. An
        // authenticated schema 9 record still has to satisfy the same quote
        // and signing invariants after reopen.
        let mut old_header = header.clone();
        old_header.plaintext_schema = prior_schema;
        assert!(State::decode(&plain, &old_header).is_err());
        for change in [
            |state: &mut State| state.recovery_sweeps[0].attempts = 0,
            |state: &mut State| state.recovery_sweeps[0].signed.as_mut().unwrap().bytes[40] ^= 1,
            |state: &mut State| state.recovery_sweeps[0].preview.origin_principal_id = [1; 16],
            |state: &mut State| state.recovery_sweeps.push(state.recovery_sweeps[0].clone()),
            |state: &mut State| state.authority_complete = true,
        ] {
            let mut invalid = restored.clone();
            change(&mut invalid);
            assert!(State::decode(&invalid.encode().unwrap(), &header).is_err());
        }
    }
}
