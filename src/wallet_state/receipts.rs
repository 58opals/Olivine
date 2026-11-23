//! Closed format for the encrypted per-output receipt book.

use super::{
    AssetKind, BTreeMap, ChainPoint, DerivationChain, Object, Result, Value, array, chain_point,
    decode_outpoint, decode_point, hx, obj, outpoint, string, uint,
};
use crate::wallet_scan::{IncomingReceipt, ReceiptBook, ReceiptEvidence};

pub(super) fn encode(book: &ReceiptBook, base_schema: u32) -> Value {
    obj([
        ("base_schema", uint(base_schema)),
        ("position", uint(book.position)),
        ("floor", uint(book.floor)),
        ("rebuilding", Value::Bool(book.rebuilding)),
        ("replay_pending", Value::Bool(book.replay_pending)),
        ("observation_gap", Value::Bool(book.observation_gap)),
        (
            "receipts",
            array(book.rows.values().map(|row| {
                obj([
                    ("outpoint", outpoint(row.outpoint)),
                    ("amount_sat", uint(row.amount_sat)),
                    (
                        "asset_kind",
                        string(match row.asset_kind {
                            AssetKind::PlainBch => "plainBCH",
                            AssetKind::TokenBearing => "tokenBearing",
                        }),
                    ),
                    (
                        "chain",
                        string(match row.chain {
                            DerivationChain::Receive => "receive",
                            DerivationChain::Change => "change",
                        }),
                    ),
                    ("child_index", uint(row.child_index)),
                    ("revision", uint(row.revision)),
                    ("evidence", encode_evidence(row.evidence)),
                ])
            })),
        ),
        (
            "tracked_inputs",
            array(book.tracked_inputs.iter().map(|(txid, inputs)| {
                obj([
                    ("txid", hx(txid)),
                    ("inputs", array(inputs.iter().copied().map(outpoint))),
                ])
            })),
        ),
    ])
}

fn encode_evidence(evidence: ReceiptEvidence) -> Value {
    fn with_point<const N: usize>(
        state: &str,
        point: ChainPoint,
        rest: [(&str, Value); N],
    ) -> Value {
        let fields = [("state", string(state)), ("point", chain_point(point))];
        Value::Object(
            fields
                .into_iter()
                .chain(rest)
                .map(|(k, v)| (k.into(), v))
                .collect(),
        )
    }
    match evidence {
        ReceiptEvidence::Unconfirmed => obj([("state", string("unconfirmed"))]),
        ReceiptEvidence::ConfirmationRemoved => obj([("state", string("confirmationRemoved"))]),
        ReceiptEvidence::Confirmed(point) => with_point("confirmed", point, []),
        ReceiptEvidence::Conflicted {
            point,
            transaction_id,
            confirmation_removed,
        } => with_point(
            "conflicted",
            point,
            [
                ("transaction_id", hx(&transaction_id)),
                ("confirmation_removed", Value::Bool(confirmation_removed)),
            ],
        ),
        ReceiptEvidence::WalletTransfer { point } => with_point("walletTransfer", point, []),
    }
}

pub(super) fn decode(value: Value) -> Result<(u32, ReceiptBook)> {
    let mut object = Object::new(value)?;
    let base_schema = object.u32("base_schema")?;
    if !(2..=6).contains(&base_schema) {
        return Err(());
    }
    let position = object.u64("position")?;
    let floor = object.u64("floor")?;
    let rebuilding = object.boolean("rebuilding")?;
    let replay_pending = object.boolean("replay_pending")?;
    let observation_gap = object.boolean("observation_gap")?;
    let mut rows = BTreeMap::new();
    for value in object.array("receipts")? {
        let mut row = Object::new(value)?;
        let outpoint = decode_outpoint(row.take("outpoint")?)?;
        if rows
            .last_key_value()
            .is_some_and(|(previous, _)| previous >= &outpoint)
        {
            return Err(());
        }
        let amount_sat = row.u64("amount_sat")?;
        let asset_kind = match row.text("asset_kind")?.as_str() {
            "plainBCH" => AssetKind::PlainBch,
            "tokenBearing" => AssetKind::TokenBearing,
            _ => return Err(()),
        };
        let chain = match row.text("chain")?.as_str() {
            "receive" => DerivationChain::Receive,
            "change" => DerivationChain::Change,
            _ => return Err(()),
        };
        let child_index = row.u32("child_index")?;
        let revision = row.u64("revision")?;
        let evidence = decode_evidence(row.take("evidence")?)?;
        row.finish()?;
        rows.insert(
            outpoint,
            IncomingReceipt {
                outpoint,
                amount_sat,
                asset_kind,
                chain,
                child_index,
                revision,
                evidence,
            },
        );
    }
    let mut tracked_inputs = BTreeMap::new();
    for value in object.array("tracked_inputs")? {
        let mut tracking = Object::new(value)?;
        let txid = tracking.id("txid")?;
        if tracked_inputs
            .last_key_value()
            .is_some_and(|(previous, _)| previous >= &txid)
        {
            return Err(());
        }
        let inputs = tracking
            .array("inputs")?
            .into_iter()
            .map(decode_outpoint)
            .collect::<Result<Vec<_>>>()?;
        tracking.finish()?;
        tracked_inputs.insert(txid, inputs);
    }
    object.finish()?;
    Ok((
        base_schema,
        ReceiptBook {
            rows,
            position,
            floor,
            rebuilding,
            replay_pending,
            observation_gap,
            tracked_inputs,
        },
    ))
}

fn decode_evidence(value: Value) -> Result<ReceiptEvidence> {
    let mut object = Object::new(value)?;
    let evidence = match object.text("state")?.as_str() {
        "unconfirmed" => ReceiptEvidence::Unconfirmed,
        "confirmed" => ReceiptEvidence::Confirmed(decode_point(object.take("point")?)?),
        "confirmationRemoved" => ReceiptEvidence::ConfirmationRemoved,
        "conflicted" => ReceiptEvidence::Conflicted {
            point: decode_point(object.take("point")?)?,
            transaction_id: object.id("transaction_id")?,
            confirmation_removed: object.boolean("confirmation_removed")?,
        },
        "walletTransfer" => ReceiptEvidence::WalletTransfer {
            point: decode_point(object.take("point")?)?,
        },
        _ => return Err(()),
    };
    object.finish()?;
    Ok(evidence)
}
