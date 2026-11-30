//! Closed owner-only block observations for recovery.

use std::{collections::BTreeSet, ops::Range};

use crate::{
    transaction::{AssetKind, MAX_MONEY, Outpoint},
    wallet::{ChainPoint, DerivationChain, DiscoveryBlockObservation},
};

use super::*;

#[cfg(test)]
mod conformance;

pub(super) const METHOD: &str = "inspect_recovery_discovery_block";
pub(super) const COVERAGE_METHOD: &str = "inspect_recovery_coverage_block";
pub(crate) const MAX_RECOVERY_DISCOVERY_ROWS: usize = 1_024;
const MAX_RECOVERY_SPEND_CANDIDATES: usize = 64;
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

/// One owner's block selection and exact earlier outputs to check for spends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryCoverageRequest {
    pub selection: RecoveryDiscoveryRequest,
    pub spend_candidates: Vec<Outpoint>,
}

impl RecoveryCoverageRequest {
    pub(super) fn decode(mut params: Obj) -> Result<Self> {
        let Value::Array(candidates) = params.take("spend_candidates")? else {
            return Err(CodecError::InvalidArguments);
        };
        if candidates.len() > MAX_RECOVERY_SPEND_CANDIDATES {
            return Err(CodecError::InvalidArguments);
        }
        let selection = RecoveryDiscoveryRequest::decode(params)?;
        let spend_candidates = candidates
            .iter()
            .map(decode_outpoint)
            .collect::<Result<Vec<_>>>()?;
        let request = Self {
            selection,
            spend_candidates,
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<()> {
        self.selection.validate()?;
        if self.spend_candidates.len() > MAX_RECOVERY_SPEND_CANDIDATES
            || self.spend_candidates.iter().collect::<BTreeSet<_>>().len()
                != self.spend_candidates.len()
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

/// Parse the closed coverage parameters without connecting to a local endpoint.
pub fn recovery_coverage_from_params(params: &[u8]) -> Result<RecoveryCoverageRequest> {
    let value = json::parse(params, Limits::WIRE).map_err(|_| CodecError::InvalidArguments)?;
    RecoveryCoverageRequest::decode(Obj::new(value)?)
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

pub(crate) fn encode_recovery_coverage_request(
    id: &CorrelationId,
    request: &RecoveryCoverageRequest,
) -> Result<Frame> {
    request.validate()?;
    let chosen = &request.selection;
    let [height, hash, branch, start, end] =
        selection(chosen.point, chosen.branch, &chosen.children);
    request_encode::encode_request_envelope(
        id,
        COVERAGE_METHOD,
        object([
            ("wallet_id", hex(&chosen.wallet_id)),
            height,
            hash,
            branch,
            start,
            end,
            (
                "spend_candidates",
                outpoint_array(&request.spend_candidates),
            ),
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
    Ok(object([(
        "recovery_discovery",
        object(observation_fields(observation)?),
    )]))
}

pub(super) fn coverage_result_value(
    observation: DiscoveryBlockObservation,
    spends: Vec<Outpoint>,
) -> Result<Value> {
    if spends.len() > MAX_RECOVERY_DISCOVERY_ROWS {
        return Err(CodecError::UnsupportedData);
    }
    let [network, height, hash, branch, start, end, outputs] = observation_fields(observation)?;
    Ok(object([(
        "recovery_coverage",
        object([
            network,
            height,
            hash,
            branch,
            start,
            end,
            outputs,
            ("spends", outpoint_array(&spends)),
        ]),
    )]))
}

fn observation_fields(
    observation: DiscoveryBlockObservation,
) -> Result<[(&'static str, Value); 7]> {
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
                ("outpoint", outpoint_value(&row.outpoint)),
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
    Ok([
        ("network", profile_value(observation.profile)),
        height,
        hash,
        branch,
        start,
        end,
        ("outputs", Value::Array(outputs)),
    ])
}

fn outpoint_value(outpoint: &Outpoint) -> Value {
    object([
        ("txid", hex(&outpoint.txid)),
        ("index", uint(outpoint.index.into())),
    ])
}

fn outpoint_array(outpoints: &[Outpoint]) -> Value {
    Value::Array(outpoints.iter().map(outpoint_value).collect())
}

pub(super) fn validate_result(
    result: &Value,
    profile: Profile,
    request: &RecoveryDiscoveryRequest,
) -> Result<()> {
    let [observation] = closed(result, ["recovery_discovery"])?;
    let fields = closed(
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
    for row in validate_observation(fields, profile, request)? {
        validate_row(row, &request.children)?;
    }
    Ok(())
}

pub(super) fn validate_coverage_result(
    result: &Value,
    profile: Profile,
    request: &RecoveryCoverageRequest,
) -> Result<()> {
    request.validate()?;
    let [observation] = closed(result, ["recovery_coverage"])?;
    let [network, height, hash, branch, start, end, outputs, spends] = closed(
        observation,
        [
            "network",
            "block_height",
            "block_hash",
            "branch",
            "child_start",
            "child_end",
            "outputs",
            "spends",
        ],
    )?;
    let rows = validate_observation(
        [network, height, hash, branch, start, end, outputs],
        profile,
        &request.selection,
    )?;
    let mut eligible = BTreeSet::new();
    for row in rows {
        if !eligible.insert(validate_row(row, &request.selection.children)?) {
            return Err(CodecError::InvalidArguments);
        }
    }
    eligible.extend(request.spend_candidates.iter().copied());
    let Value::Array(spends) = spends else {
        return Err(CodecError::InvalidArguments);
    };
    for spent in spends {
        if !eligible.remove(&decode_outpoint(spent)?) {
            return Err(CodecError::InvalidArguments);
        }
    }
    Ok(())
}

fn validate_observation<'a>(
    [
        actual_network,
        actual_height,
        actual_hash,
        actual_branch,
        actual_start,
        actual_end,
        rows,
    ]: [&'a Value; 7],
    profile: Profile,
    request: &RecoveryDiscoveryRequest,
) -> Result<&'a [Value]> {
    let [(_, height), (_, hash), (_, branch), (_, start), (_, end)] =
        selection(request.point, request.branch, &request.children);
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
    Ok(rows)
}

fn validate_row(row: &Value, children: &Range<u32>) -> Result<Outpoint> {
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
    let outpoint = decode_outpoint(outpoint)?;
    let child = to_u32(decimal_text(text_ref(child)?)?)?;
    if !children.contains(&child)
        || decimal_text(text_ref(amount)?)? > MAX_MONEY
        || !matches!(text_ref(asset)?, "plain-bch" | "token-bearing")
        || !matches!(coinbase, Value::Bool(_))
    {
        return Err(CodecError::InvalidArguments);
    }
    Ok(outpoint)
}

fn decode_outpoint(value: &Value) -> Result<Outpoint> {
    let [txid, index] = closed(value, ["txid", "index"])?;
    Ok(Outpoint {
        txid: wallet_state::unhex(text_ref(txid)?).map_err(|_| CodecError::InvalidArguments)?,
        index: to_u32(decimal_text(text_ref(index)?)?)?,
    })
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
