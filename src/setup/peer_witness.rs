//! Independent public Mainnet header evidence for a saved discovery route.

use super::{
    Layout, Result, dedicated,
    first_run::{emit, object, string},
    parse_peer,
    peer_discovery::{self, WitnessError},
};
use crate::{contextual::Profile, json::Value, wallet_scan::ChainPoint, wallet_state};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    net::SocketAddr,
};

const DISCOVERY_REQUIRED: &str = "This wallet has no usable saved public Mainnet discovery route. Keep its selected route and use a separately permitted source to corroborate its tip.";
const PRIMARY_MISMATCH: &str = "The registered peer differs from the saved public Mainnet peer. Check the current registration before requesting corroboration.";
const WITNESS_UNAVAILABLE: &str = "No distinct public Mainnet peer supplied a current verified tip. Check that this host permits the existing public BCH route, then retry.";
const TIP_DISAGREEMENT: &str = "A distinct public Mainnet peer supplied a different current verified tip. Refresh the authenticated wallet state before comparing again.";
const CLOCK_UNAVAILABLE: &str = "A healthy clock is required to corroborate a current Mainnet tip.";
const CONTEXT_INVALID: &str = "Could not verify the built-in Mainnet checkpoint context.";

pub(super) struct Options {
    primary: SocketAddr,
    expected: ChainPoint,
}

impl Options {
    pub(super) fn take(options: &mut BTreeMap<OsString, OsString>) -> Result<Self> {
        let primary = parse_peer(&options.remove(OsStr::new("--peer")).ok_or(super::USAGE)?)?;
        let height = options
            .remove(OsStr::new("--height"))
            .and_then(|value| value.to_str()?.parse::<u32>().ok())
            .filter(|height| {
                (Profile::Mainnet.checkpoint_height() + 1..=i32::MAX as u32).contains(height)
            })
            .ok_or(
                "Supply the wallet's verified Mainnet tip height above the built-in checkpoint.",
            )?;
        let mut hash = options
            .remove(OsStr::new("--hash"))
            .and_then(|value| wallet_state::unhex::<32>(value.to_str()?).ok())
            .ok_or("Supply the wallet's verified tip hash as 64 lowercase hexadecimal digits in display order.")?;
        hash.reverse();
        Ok(Self {
            primary,
            expected: ChainPoint { height, hash },
        })
    }
}

pub(super) fn corroborate(layout: &Layout, options: Options) -> Result<()> {
    layout.check_existing()?;
    let primary = dedicated::discovered_mainnet_peer(layout).map_err(|_| DISCOVERY_REQUIRED)?;
    if primary != options.primary {
        return Err(PRIMARY_MISMATCH);
    }
    let observation =
        peer_discovery::corroborate(primary, options.expected).map_err(|error| match error {
            WitnessError::Unavailable => WITNESS_UNAVAILABLE,
            WitnessError::Disagreement => TIP_DISAGREEMENT,
            WitnessError::Clock => CLOCK_UNAVAILABLE,
            WitnessError::Context => CONTEXT_INVALID,
        })?;
    let mut hash = observation.tip.hash;
    hash.reverse();
    emit(object([
        ("schema_version", Value::Number("1".into())),
        ("status", string("corroborated")),
        ("network", string("mainnet")),
        ("peer", string(observation.peer.to_string())),
        (
            "observed_at_utc",
            Value::Number(observation.observed_utc.to_string()),
        ),
        (
            "tip",
            object([
                ("height", Value::Number(observation.tip.height.to_string())),
                ("hash", string(wallet_state::hex(&hash))),
                ("relative_work", string(observation.tip.work.to_string())),
            ]),
        ),
    ]))
}

pub(super) fn refusal(message: &str) -> (&'static str, &'static str) {
    match message {
        DISCOVERY_REQUIRED => ("publicDiscoveryNotConfigured", "keepSelectedRoute"),
        PRIMARY_MISMATCH => ("primaryPeerMismatch", "inspectRegistration"),
        WITNESS_UNAVAILABLE => ("witnessUnavailable", "checkPublicConnection"),
        TIP_DISAGREEMENT => ("tipDisagreement", "refreshWalletTip"),
        CLOCK_UNAVAILABLE => ("clockUnavailable", "checkClock"),
        _ => ("tipCorroborationRefused", "inspectSetup"),
    }
}
