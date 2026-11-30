//! One decoded header batch from one explicitly selected modern peer.
//! Linkage to requested locators does not admit headers, select a chain or
//! establish peer/network freshness. The caller owns contextual admission.

use std::{net::SocketAddr, time::Duration};

use crate::{
    chain::{Chain, Hash},
    hash::sha256d,
    peer::{
        Connection, check_deadline,
        wire::{Cursor, VERSION},
    },
    wallet_scan::ChainPoint,
};

pub use crate::peer::AcquireError;

const MAX_LOCATORS: usize = 64;
const MAX_HEADERS: usize = 2_000;
const MAX_HEADERS_BYTES: usize = 162_003;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcquireLimits {
    pub max_received_bytes: u64,
    pub timeout: Duration,
}

impl Default for AcquireLimits {
    fn default() -> Self {
        Self {
            max_received_bytes: 64_000_000,
            timeout: Duration::from_secs(30),
        }
    }
}

/// Completes one handshake and getheaders exchange without mutating `chain`.
/// An empty response is only this peer's response, not synchronization proof.
pub fn acquire(
    peer: SocketAddr,
    chain: &Chain,
    limits: AcquireLimits,
) -> Result<Vec<[u8; 80]>, AcquireError> {
    acquire_from_tip(peer, chain, &chain.selected_tip().hash, limits)
}

/// A coordinator may continue a durably known side branch before it wins work.
pub(crate) fn acquire_from_tip(
    peer: SocketAddr,
    chain: &Chain,
    tip: &Hash,
    limits: AcquireLimits,
) -> Result<Vec<[u8; 80]>, AcquireError> {
    acquire_prepared(peer, Request::prepare(chain, tip)?, limits)
}

/// Frozen locator context for detached acquisition, with no store reference.
pub(crate) struct Request {
    profile: crate::contextual::Profile,
    locators: Vec<Hash>,
    locator_points: Vec<ChainPoint>,
    pub(crate) historic_locator: Option<&'static ChainPoint>,
    payload: Vec<u8>,
}

impl Request {
    pub(crate) fn profile(&self) -> crate::contextual::Profile {
        self.profile
    }

    pub(crate) fn locators(&self) -> &[Hash] {
        &self.locators
    }

    pub(crate) fn locator_points(&self) -> &[ChainPoint] {
        &self.locator_points
    }

    pub(crate) fn prepare(chain: &Chain, tip: &Hash) -> Result<Self, AcquireError> {
        let path = chain.path_to(tip).ok_or(AcquireError::Protocol(
            "header locator tip is absent from the accepted graph",
        ))?;
        let locators = locator_hashes(&path)?;
        let mut locator_points = Vec::new();
        locator_points
            .try_reserve_exact(locators.len())
            .map_err(|_| AcquireError::ResourceLimit)?;
        for hash in &locators {
            let point = chain.tip(hash).ok_or(AcquireError::Protocol(
                "locator is absent from the accepted graph",
            ))?;
            locator_points.push(ChainPoint {
                height: point.height,
                hash: *hash,
            });
        }
        let payload = encode_request(&locators)?;
        Ok(Self {
            profile: chain.profile(),
            locators,
            locator_points,
            historic_locator: None,
            payload,
        })
    }
}

pub(crate) fn acquire_prepared(
    peer: SocketAddr,
    request: Request,
    limits: AcquireLimits,
) -> Result<Vec<[u8; 80]>, AcquireError> {
    let mut connection = Connection::open(
        peer,
        request.profile,
        limits.timeout,
        limits.max_received_bytes,
    )?;
    acquire_on(&mut connection, request)
}

/// One exchange on an exclusively held admitted connection. The caller drops
/// the connection on any error rather than carrying partial framing forward.
pub(crate) fn acquire_on(
    connection: &mut Connection,
    request: Request,
) -> Result<Vec<[u8; 80]>, AcquireError> {
    check_deadline(connection.deadline())?;
    connection.send("getheaders", &request.payload)?;
    loop {
        let frame = connection.read_frame()?;
        match frame.command() {
            "block" => {
                return Err(AcquireError::Protocol(
                    "unsolicited block during headers request",
                ));
            }
            "headers" => {
                if frame.payload_len > MAX_HEADERS_BYTES {
                    return Err(AcquireError::Protocol(
                        "headers payload exceeds batch bound",
                    ));
                }
                let payload = connection.read_control(&frame)?;
                let headers = decode_headers(&payload, &request.locators)?;
                check_deadline(connection.deadline())?;
                return Ok(headers);
            }
            _ => {
                let payload = connection.read_control(&frame)?;
                match frame.command() {
                    "version" | "verack" => {
                        return Err(AcquireError::Protocol("repeated handshake message"));
                    }
                    "ping" => connection.pong(&payload)?,
                    _ => {}
                }
            }
        }
    }
}

// The concrete Chain supplies a nonempty, checkpoint-first selected path.
fn locator_hashes(path: &[Hash]) -> Result<Vec<Hash>, AcquireError> {
    let mut locators = Vec::new();
    locators
        .try_reserve_exact(MAX_LOCATORS)
        .map_err(|_| AcquireError::ResourceLimit)?;
    let mut position = path.len() - 1;
    let mut step = 1usize;
    loop {
        if locators.len() == MAX_LOCATORS {
            return Err(AcquireError::ResourceLimit);
        }
        locators.push(path[position]);
        if position == 0 {
            return Ok(locators);
        }
        position = position.saturating_sub(step);
        // BCHN computes the next position with the old step, then doubles it.
        if locators.len() > 10 {
            step = step.saturating_mul(2);
        }
    }
}

fn encode_request(locators: &[Hash]) -> Result<Vec<u8>, AcquireError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(4 + 1 + locators.len() * 32 + 32)
        .map_err(|_| AcquireError::ResourceLimit)?;
    bytes.extend_from_slice(&VERSION.to_le_bytes());
    // At most 64 locators fit the canonical one-byte CompactSize form.
    bytes.push(locators.len() as u8);
    for hash in locators {
        bytes.extend_from_slice(hash);
    }
    bytes.extend_from_slice(&[0; 32]);
    Ok(bytes)
}

fn decode_headers(payload: &[u8], locators: &[Hash]) -> Result<Vec<[u8; 80]>, AcquireError> {
    let mut cursor = Cursor::new(payload);
    let count = cursor.compact_size()?;
    if count > MAX_HEADERS as u64 {
        return Err(AcquireError::Protocol(
            "headers response exceeds batch bound",
        ));
    }
    let mut headers = Vec::new();
    headers
        .try_reserve_exact(count as usize)
        .map_err(|_| AcquireError::ResourceLimit)?;
    let mut previous = None;
    for _ in 0..count {
        let header: [u8; 80] = cursor.array()?;
        if cursor.compact_size()? != 0 {
            return Err(AcquireError::Protocol(
                "header transaction count must be zero",
            ));
        }
        let parent: Hash = header[4..36].try_into().expect("fixed header parent width");
        match previous {
            Some(hash) if parent != hash => {
                return Err(AcquireError::Protocol(
                    "headers response has broken linkage",
                ));
            }
            None if !locators.contains(&parent) => {
                return Err(AcquireError::Protocol(
                    "headers response does not match a requested locator",
                ));
            }
            _ => {}
        }
        previous = Some(sha256d(&header));
        headers.push(header);
    }
    if !cursor.is_empty() {
        return Err(AcquireError::Protocol("trailing headers payload bytes"));
    }
    Ok(headers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contextual::Profile;

    fn hex(text: &str) -> Vec<u8> {
        if text == "-" {
            return Vec::new();
        }
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn wire_row(id: &str) -> Vec<&'static str> {
        include_str!("../tests/fixtures/headers-wire-v1.tsv")
            .lines()
            .find(|line| line.starts_with(&format!("{id}\t")))
            .unwrap()
            .split('\t')
            .collect()
    }

    #[test]
    fn independent_locator_positions_and_complete_requests_cover_exponential_steps() {
        let mut cases = 0;
        for line in include_str!("../tests/fixtures/headers-locators-v1.tsv")
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let columns: Vec<_> = line.split('\t').collect();
            assert_eq!(columns.len(), 6);
            let count: u32 = columns[1].parse().unwrap();
            // This recipe supplies inputs; expected positions/request bytes
            // were frozen independently with the pinned BCHN ordering.
            let path: Vec<Hash> = (0..count)
                .map(|index| {
                    let mut bytes = b"olivine/header-locator/v1\0".to_vec();
                    bytes.extend_from_slice(&index.to_le_bytes());
                    sha256d(&bytes)
                })
                .collect();
            let expected: Vec<Hash> = columns[2]
                .split(',')
                .map(|index| path[index.parse::<usize>().unwrap()])
                .collect();
            let actual = locator_hashes(&path).unwrap();
            assert_eq!(actual, expected, "{} positions", columns[0]);
            assert_eq!(
                encode_request(&actual).unwrap(),
                hex(columns[3]),
                "{} complete request",
                columns[0]
            );
            cases += 1;
        }
        assert_eq!(cases, 11);
    }

    #[test]
    fn literal_header_codec_preserves_bytes_and_requires_canonical_zero_counts() {
        for (profile, raw) in [
            (
                Profile::Mainnet,
                include_str!("../tests/fixtures/mainnet-970893-970900.hex"),
            ),
            (
                Profile::Chipnet,
                include_str!("../tests/fixtures/chipnet-325628-325635.headers.hex"),
            ),
        ] {
            let expected: Vec<[u8; 80]> = raw
                .lines()
                .map(|line| hex(line).try_into().unwrap())
                .collect();
            for (suffix, count) in [("empty", 0), ("one", 1), ("eight", 8)] {
                let row = wire_row(&format!("{}-headers-{suffix}", profile.name()));
                assert_eq!(
                    decode_headers(&hex(row[4]), &[profile.checkpoint_hash()]).unwrap(),
                    expected[..count],
                    "{}",
                    row[0]
                );
            }
        }
        // These direct codec negatives protect the strict selected response
        // syntax; public loopback tests separately exercise framing/session I/O.
        for id in [
            "count-noncanonical-zero",
            "transaction-count-one",
            "transaction-count-noncanonical-zero",
            "trailing-after-empty",
        ] {
            let row = wire_row(id);
            assert!(matches!(
                decode_headers(&hex(row[4]), &[Profile::Mainnet.checkpoint_hash()]),
                Err(AcquireError::Protocol(_))
            ));
        }
    }
}
