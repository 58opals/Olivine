//! The closed owner-only recovery discovery request and result.

use std::ops::Range;

use crate::{
    transaction::{AssetKind, MAX_MONEY},
    wallet::{ChainPoint, DerivationChain, DiscoveryBlockObservation},
};

use super::*;

#[cfg(test)]
mod conformance;

pub(super) const METHOD: &str = "inspect_recovery_discovery_block";
pub(crate) const MAX_RECOVERY_DISCOVERY_ROWS: usize = 1_024;
const MAX_CHILD_END: u32 = 1 << 31;
const MAX_CHILD_WIDTH: u32 = 64;

/// One retained block and a bounded raw child interval for a pinned owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryDiscoveryRequest {
    pub wallet_id: [u8; 16],
    pub point: ChainPoint,
    pub branch: DerivationChain,
    pub children: Range<u32>,
}

impl RecoveryDiscoveryRequest {
    pub(super) fn decode(mut params: Obj) -> Result<Self> {
        let wallet_id = identifier(params.take("wallet_id")?)?;
        let point = ChainPoint {
            height: to_u32(decimal(params.take("block_height")?)?)?,
            hash: fixed_hex(params.take("block_hash")?)?,
        };
        let branch = match text(params.take("branch")?)?.as_str() {
            "receive" => DerivationChain::Receive,
            "change" => DerivationChain::Change,
            _ => return Err(CodecError::InvalidArguments),
        };
        let start = to_u32(decimal(params.take("child_start")?)?)?;
        let end = to_u32(decimal(params.take("child_end")?)?)?;
        params.finish()?;
        let request = Self {
            wallet_id,
            point,
            branch,
            children: start..end,
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<()> {
        if self.wallet_id == [0; 16]
            || self.point.height > i32::MAX as u32
            || self.children.end > MAX_CHILD_END
            || self.children.is_empty()
            || self.children.end - self.children.start > MAX_CHILD_WIDTH
        {
            return Err(CodecError::InvalidArguments);
        }
        Ok(())
    }
}

fn to_u32(value: u64) -> Result<u32> {
    u32::try_from(value).map_err(|_| CodecError::InvalidArguments)
}

/// Parse the closed parameter object without connecting to a local endpoint.
pub fn recovery_discovery_from_params(params: &[u8]) -> Result<RecoveryDiscoveryRequest> {
    let value = json::parse(params, Limits::WIRE).map_err(|_| CodecError::InvalidArguments)?;
    RecoveryDiscoveryRequest::decode(Obj::new(value)?)
}

pub(crate) fn encode_recovery_discovery_request(
    id: &CorrelationId,
    request: &RecoveryDiscoveryRequest,
) -> Result<Frame> {
    request.validate()?;
    let [height, hash, branch, start, end] =
        selection(request.point, request.branch, &request.children);
    request_encode::encode_request_envelope(
        id,
        METHOD,
        object([
            ("wallet_id", hex(&request.wallet_id)),
            height,
            hash,
            branch,
            start,
            end,
        ]),
    )
}

fn selection(
    point: ChainPoint,
    branch: DerivationChain,
    children: &Range<u32>,
) -> [(&'static str, Value); 5] {
    [
        ("block_height", uint(point.height.into())),
        ("block_hash", hex(&point.hash)),
        (
            "branch",
            string(match branch {
                DerivationChain::Receive => "receive",
                DerivationChain::Change => "change",
            }),
        ),
        ("child_start", uint(children.start.into())),
        ("child_end", uint(children.end.into())),
    ]
}

pub(super) fn result_value(observation: DiscoveryBlockObservation) -> Result<Value> {
    if observation.outputs.len() > MAX_RECOVERY_DISCOVERY_ROWS {
        return Err(CodecError::UnsupportedData);
    }
    let [height, hash, branch, start, end] =
        selection(observation.point, observation.branch, &observation.children);
    let outputs = observation
        .outputs
        .into_iter()
        .map(|row| {
            object([
                (
                    "outpoint",
                    object([
                        ("txid", hex(&row.outpoint.txid)),
                        ("index", uint(row.outpoint.index.into())),
                    ]),
                ),
                ("child_index", uint(row.child_index.into())),
                ("amount_sat", uint(row.amount_sat)),
                (
                    "asset_kind",
                    string(match row.asset_kind {
                        AssetKind::PlainBch => "plain-bch",
                        AssetKind::TokenBearing => "token-bearing",
                    }),
                ),
                ("coinbase", Value::Bool(row.coinbase)),
            ])
        })
        .collect();
    Ok(object([(
        "recovery_discovery",
        object([
            ("network", profile_value(observation.profile)),
            height,
            hash,
            branch,
            start,
            end,
            ("outputs", Value::Array(outputs)),
        ]),
    )]))
}

pub(super) fn validate_result(
    result: &Value,
    profile: Profile,
    request: &RecoveryDiscoveryRequest,
) -> Result<()> {
    let [observation] = closed(result, ["recovery_discovery"])?;
    let [(_, height), (_, hash), (_, branch), (_, start), (_, end)] =
        selection(request.point, request.branch, &request.children);
    let [
        actual_network,
        actual_height,
        actual_hash,
        actual_branch,
        actual_start,
        actual_end,
        rows,
    ] = closed(
        observation,
        [
            "network",
            "block_height",
            "block_hash",
            "branch",
            "child_start",
            "child_end",
            "outputs",
        ],
    )?;
    if actual_network != &profile_value(profile)
        || actual_height != &height
        || actual_hash != &hash
        || actual_branch != &branch
        || actual_start != &start
        || actual_end != &end
    {
        return Err(CodecError::InvalidArguments);
    }
    let Value::Array(rows) = rows else {
        return Err(CodecError::InvalidArguments);
    };
    for row in rows {
        validate_row(row, &request.children)?;
    }
    Ok(())
}

fn validate_row(row: &Value, children: &Range<u32>) -> Result<()> {
    let [outpoint, child, amount, asset, coinbase] = closed(
        row,
        [
            "outpoint",
            "child_index",
            "amount_sat",
            "asset_kind",
            "coinbase",
        ],
    )?;
    let [txid, index] = closed(outpoint, ["txid", "index"])?;
    wallet_state::unhex::<32>(text_ref(txid)?).map_err(|_| CodecError::InvalidArguments)?;
    to_u32(decimal_text(text_ref(index)?)?)?;
    let child = to_u32(decimal_text(text_ref(child)?)?)?;
    if !children.contains(&child)
        || decimal_text(text_ref(amount)?)? > MAX_MONEY
        || !matches!(text_ref(asset)?, "plain-bch" | "token-bearing")
        || !matches!(coinbase, Value::Bool(_))
    {
        return Err(CodecError::InvalidArguments);
    }
    Ok(())
}

fn text_ref(value: &Value) -> Result<&str> {
    match value {
        Value::String(value) => Ok(value),
        _ => Err(CodecError::InvalidArguments),
    }
}

// Read the already parsed fields without copying the bounded result for stdout.
fn closed<'a, const N: usize>(value: &'a Value, keys: [&str; N]) -> Result<[&'a Value; N]> {
    let Value::Object(fields) = value else {
        return Err(CodecError::InvalidArguments);
    };
    if fields.len() != N {
        return Err(CodecError::InvalidArguments);
    }
    let mut values = [&Value::Null; N];
    for (value, key) in values.iter_mut().zip(keys) {
        *value = &fields
            .iter()
            .find(|(name, _)| name == key)
            .ok_or(CodecError::InvalidArguments)?
            .1;
    }
    Ok(values)
}
