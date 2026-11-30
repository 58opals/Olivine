//! Bounded public BCH Mainnet seed discovery and initial chain checks.

use crate::{chain::Chain, https::resolve_host};
use std::{
    collections::BTreeSet,
    net::{SocketAddr, SocketAddrV6},
    time::{Duration, Instant},
};

const SEEDS: [&str; 3] = [
    "bch.bitjson.com",
    "seed.bch.loping.net",
    "bchseed.c3-soft.com",
];
pub(crate) const PORT: u16 = 8333;
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
pub(crate) const MAX_PROBE_BYTES: u64 = 1024 * 1024;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CANDIDATES: usize = 12;

pub(crate) fn resolve_seeds(
    deadline: Instant,
    cancelled: impl Fn() -> bool,
) -> [Vec<SocketAddr>; SEEDS.len()] {
    SEEDS.map(|seed| {
        if cancelled() {
            return Vec::new();
        }
        let lookup_deadline = deadline.min(Instant::now() + LOOKUP_TIMEOUT);
        resolve_host(seed, PORT, lookup_deadline).unwrap_or_default()
    })
}

pub(crate) fn admits_checkpoint_descendants(chain: &Chain, headers: &[[u8; 80]], now: u64) -> bool {
    // A protocol handshake or advertised height does not prove chain identity.
    // The admitted batch here is only a candidate check. The wallet performs
    // its ordinary full verification and scan on the selected peer.
    !headers.is_empty()
        && chain
            .clone()
            .admit_batch(headers, now)
            .is_ok_and(|batch| batch.added > 0)
}

pub(crate) fn candidates(
    resolved: &[Vec<SocketAddr>],
    primary: Option<SocketAddr>,
) -> impl Iterator<Item = SocketAddr> + '_ {
    let mut seen = BTreeSet::new();
    let exclude = primary.map(|peer| peer.ip().to_canonical());
    let rounds = resolved.iter().map(Vec::len).max().unwrap_or(0);
    (0..rounds)
        .flat_map(|round| {
            resolved
                .iter()
                .filter_map(move |pool| pool.get(round).copied())
        })
        .filter(move |peer| {
            is_public_peer(*peer) && exclude != Some(peer.ip().to_canonical()) && seen.insert(*peer)
        })
        .take(MAX_CANDIDATES)
}

pub(crate) fn is_public_peer(peer: SocketAddr) -> bool {
    if peer.port() != PORT {
        return false;
    }
    match peer {
        SocketAddr::V4(peer) => !matches!(
            peer.ip().octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        SocketAddr::V6(peer) => public_v6(peer),
    }
}

fn public_v6(peer: SocketAddrV6) -> bool {
    let [first, second, ..] = peer.ip().segments();
    // Use only public unicast. Exclude transition ranges and special-use or
    // documentation prefixes even when their addresses fit that allocation.
    peer.scope_id() == 0
        && peer.flowinfo() == 0
        && (0x2000..=0x3fff).contains(&first)
        && !matches!(
            (first, second),
            (0x2001, 0..=0x01ff | 0x0db8) | (0x2002 | 0x3fff, _)
        )
}
