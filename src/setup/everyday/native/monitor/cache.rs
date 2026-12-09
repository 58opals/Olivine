//! A bounded projection of the last verified observation for cold display.

use super::activity::Observation;
use crate::{
    hash::{Sha256, sha256},
    setup::{layout::PrivateDirectory, monitor_offer::Offer},
    wallet_disk::{PrivateStateFile, read_private_bounded},
    wallet_scan::{ChainPoint, RECOVERY_BRANCH_LIMIT, TransactionRecord},
};
use std::{io, path::Path};

const FILE: &str = "last-verified";
const VERSION: &[u8] = b"olivine/hd-monitor/last-verified/v1\0";
const POINT_BYTES: usize = 36;
const ROW_BYTES: usize = 32 + POINT_BYTES + 3 * 8;
const MAX_FILE: usize = 16 * 1024;
const UNKNOWN_FEE: u64 = u64::MAX;

pub(super) fn load(directory: &PrivateDirectory, offer: &Offer) -> Option<Observation> {
    directory.verify().ok()?;
    let bytes = read_private_bounded(directory.path(), FILE, MAX_FILE).ok()?;
    let (digest, content) = bytes.split_at_checked(32)?;
    let (binding, mut fields) = content.split_at_checked(32)?;
    if binding != scope(offer) || digest != sha256(content) {
        return None;
    }
    let first = point(take(&mut fields)?);
    let selected_tip = point(take(&mut fields)?);
    let confirmed = u64::from_be_bytes(take(&mut fields)?);
    let checked_utc = u64::from_be_bytes(take(&mut fields)?);
    let (rows, remainder) = fields.as_chunks::<ROW_BYTES>();
    if !remainder.is_empty()
        || rows.len() > super::activity::DISPLAY_LIMIT
        || first.height != offer.profile.checkpoint_height()
        || first.hash != offer.profile.checkpoint_hash()
        || selected_tip.height < first.height
        || checked_utc == 0
    {
        return None;
    }
    let history = rows
        .iter()
        .map(|row| {
            let mut row = row.as_slice();
            let txid = take(&mut row)?;
            let chain_point = point(take(&mut row)?);
            let incoming_sat = u64::from_be_bytes(take(&mut row)?);
            let outgoing_sat = u64::from_be_bytes(take(&mut row)?);
            let fee_sat = u64::from_be_bytes(take(&mut row)?);
            (first.height..=selected_tip.height)
                .contains(&chain_point.height)
                .then_some(TransactionRecord {
                    txid,
                    chain_point,
                    incoming_sat,
                    outgoing_sat,
                    fee_sat: (fee_sat != UNKNOWN_FEE).then_some(fee_sat),
                })
        })
        .collect::<Option<Vec<_>>>()?;
    directory.verify().ok()?;
    Some(Observation {
        first,
        selected_tip,
        confirmed,
        checked_utc,
        history: history.into(),
        ledger: None,
    })
}

pub(super) fn save(path: &Path, offer: &Offer, observation: &Observation) -> io::Result<()> {
    let mut bytes = vec![0; 32];
    bytes.extend_from_slice(&scope(offer));
    append_point(&mut bytes, observation.first);
    append_point(&mut bytes, observation.selected_tip);
    bytes.extend_from_slice(&observation.confirmed.to_be_bytes());
    bytes.extend_from_slice(&observation.checked_utc.to_be_bytes());
    for row in observation
        .history
        .iter()
        .take(super::activity::DISPLAY_LIMIT)
    {
        bytes.extend_from_slice(&row.txid);
        append_point(&mut bytes, row.chain_point);
        bytes.extend_from_slice(&row.incoming_sat.to_be_bytes());
        bytes.extend_from_slice(&row.outgoing_sat.to_be_bytes());
        bytes.extend_from_slice(&row.fee_sat.unwrap_or(UNKNOWN_FEE).to_be_bytes());
    }
    let digest = sha256(&bytes[32..]);
    bytes[..32].copy_from_slice(&digest);
    PrivateStateFile::open(&path.join(FILE))?.publish(&bytes)
}

fn scope(offer: &Offer) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(VERSION);
    digest.update(offer.bytes());
    digest.update(&offer.profile.checkpoint_hash());
    digest.update(&RECOVERY_BRANCH_LIMIT.to_be_bytes());
    digest.finalize()
}

fn take<const N: usize>(fields: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = fields.split_first_chunk()?;
    *fields = rest;
    Some(*head)
}

fn point(bytes: [u8; POINT_BYTES]) -> ChainPoint {
    let (height, hash) = bytes.split_at(4);
    ChainPoint {
        height: u32::from_be_bytes(height.try_into().expect("point height")),
        hash: hash.try_into().expect("point hash"),
    }
}

fn append_point(bytes: &mut Vec<u8>, point: ChainPoint) {
    bytes.extend_from_slice(&point.height.to_be_bytes());
    bytes.extend_from_slice(&point.hash);
}
