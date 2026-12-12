//! Bounded public Mainnet peer discovery and independent header observations.

use super::{Result, layout::checkpoint_context};
use crate::{
    chain::{Chain, Tip},
    contextual::Profile,
    hash::sha256d,
    header_download::{self, AcquireError, AcquireLimits},
    peer::{
        Connection, check_deadline,
        discovery::{
            MAX_PROBE_BYTES, PROBE_TIMEOUT, admits_checkpoint_descendants, candidates,
            resolve_seeds,
        },
    },
    runtime_clock::{ClockMonitor, Sample},
    synchronization::cursor_after_response,
    wallet_freshness::header_observation_current,
    wallet_scan::ChainPoint,
};
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

pub(super) use crate::peer::discovery::{PORT, is_public_peer};

const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
const WITNESS_PEER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_WITNESS_BYTES: u64 = 8 * 1024 * 1024;
const MAX_WITNESS_BATCHES: usize = 64;
const UNAVAILABLE: &str = "No public Mainnet BCH peer passed discovery. Check that this host permits DNS and public BCH connections on TCP port 8333, or supply a permitted numeric peer.";
const CLOCK_UNAVAILABLE: &str = "A healthy clock is required to check Mainnet peer discovery.";

/// The caller opts in before DNS. Only public addresses from the OS resolver
/// qualify, and only the returned numeric peer is used by the wallet.
pub(super) fn select() -> Result<SocketAddr> {
    select_available(None, || false)
}

pub(super) fn select_available(
    exclude: Option<SocketAddr>,
    cancelled: impl Fn() -> bool,
) -> Result<SocketAddr> {
    let deadline = Instant::now() + TOTAL_TIMEOUT;
    let profile = Profile::Mainnet;
    let chain = Chain::new(profile, &checkpoint_context(profile)?)
        .map_err(|_| "The built-in checkpoint context is invalid.")?;
    let mut clock = ClockMonitor::new(0).map_err(|_| CLOCK_UNAVAILABLE)?;
    let resolved = resolve_seeds(deadline, &cancelled);
    for peer in candidates(&resolved, exclude) {
        if cancelled() {
            break;
        }
        let attempt_end = deadline.min(Instant::now() + PROBE_TIMEOUT);
        let Some(timeout) = attempt_end
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
        else {
            break;
        };
        let Ok(headers) = header_download::acquire(
            peer,
            &chain,
            AcquireLimits {
                max_received_bytes: MAX_PROBE_BYTES,
                timeout,
            },
        ) else {
            continue;
        };
        let now = clock.sample(0).map_err(|_| CLOCK_UNAVAILABLE)?;
        if !cancelled()
            && Instant::now() < attempt_end
            && admits_checkpoint_descendants(&chain, &headers, now.utc())
            && Instant::now() < attempt_end
        {
            return Ok(peer);
        }
    }
    Err(UNAVAILABLE)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Observation {
    pub(super) peer: SocketAddr,
    pub(super) tip: Tip,
    pub(super) observed_utc: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WitnessError {
    Unavailable,
    Disagreement,
    Clock,
    Context,
}

/// Require a fresh selected tip from a distinct endpoint. No header or claimed
/// height supplied by the primary is used as validation context.
pub(super) fn corroborate(
    primary: SocketAddr,
    expected: ChainPoint,
) -> std::result::Result<Observation, WitnessError> {
    find_current_peer(primary, Some(expected))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn verify_pinned_tip(
    profile: Profile,
    witness: SocketAddr,
    expected: ChainPoint,
) -> std::result::Result<(), WitnessError> {
    let context = checkpoint_context(profile).map_err(|_| WitnessError::Context)?;
    let checkpoint = Chain::new(profile, &context).map_err(|_| WitnessError::Context)?;
    let mut clock = ClockMonitor::new(0).map_err(|_| WitnessError::Clock)?;
    observe_candidate(
        witness,
        checkpoint,
        Some(expected),
        Instant::now() + WITNESS_PEER_TIMEOUT,
        &mut clock,
    )
    .map(|_| ())
}

pub(super) fn select_replacement(primary: SocketAddr) -> Result<SocketAddr> {
    find_current_peer(primary, None)
        .map(|observation| observation.peer)
        .map_err(|error| match error {
            WitnessError::Clock => CLOCK_UNAVAILABLE,
            WitnessError::Context => "The built-in checkpoint context is invalid.",
            _ => "No distinct public Mainnet peer supplied a current verified tip. The saved peer was preserved.",
        })
}

#[cfg(target_os = "macos")]
pub(super) fn verified_mainnet_birth() -> Result<Chain> {
    find_current_chain(None, None)
        .map(|(_, chain)| chain)
        .map_err(|_| "Could not verify a current Mainnet starting block. Check access to public BCH peers and try again.")
}

#[cfg(target_os = "macos")]
pub(super) fn select_local_route(previous: Option<SocketAddr>) -> Option<SocketAddr> {
    let deadline = Instant::now() + TOTAL_TIMEOUT;
    let profile = Profile::Mainnet;
    let checkpoint = Chain::new(profile, &checkpoint_context(profile).ok()?).ok()?;
    let mut clock = ClockMonitor::new(0).ok()?;
    let resolved = resolve_seeds(deadline, || false);
    let mut peers = candidates(&resolved, None).collect::<Vec<_>>();
    if let Some(previous) = previous
        && let Some(index) = peers.iter().position(|peer| peer.ip() == previous.ip())
    {
        peers.rotate_left(index + 1);
    }
    for peer in peers {
        if Some(peer.ip()) == previous.map(|peer| peer.ip()) {
            continue;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let attempt_end = deadline.min(now + WITNESS_PEER_TIMEOUT);
        if observe_chain_with(
            peer,
            checkpoint.clone(),
            None,
            attempt_end,
            &mut clock,
            Connection::open_receipt_probe,
        )
        .is_ok()
        {
            return Some(peer);
        }
    }
    None
}

fn find_current_peer(
    primary: SocketAddr,
    expected: Option<ChainPoint>,
) -> std::result::Result<Observation, WitnessError> {
    find_current_chain(Some(primary), expected).map(|(observation, _)| observation)
}

fn find_current_chain(
    primary: Option<SocketAddr>,
    expected: Option<ChainPoint>,
) -> std::result::Result<(Observation, Chain), WitnessError> {
    let deadline = Instant::now() + TOTAL_TIMEOUT;
    let profile = Profile::Mainnet;
    let context = checkpoint_context(profile).map_err(|_| WitnessError::Context)?;
    let checkpoint = Chain::new(profile, &context).map_err(|_| WitnessError::Context)?;
    let mut clock = ClockMonitor::new(0).map_err(|_| WitnessError::Clock)?;
    let resolved = resolve_seeds(deadline, || false);
    for peer in candidates(&resolved, primary) {
        if Instant::now() >= deadline {
            break;
        }
        let attempt_end = deadline.min(Instant::now() + WITNESS_PEER_TIMEOUT);
        match observe_chain(peer, checkpoint.clone(), expected, attempt_end, &mut clock) {
            Err(WitnessError::Unavailable) => continue,
            outcome => return outcome,
        }
    }
    Err(WitnessError::Unavailable)
}

fn observe_candidate(
    peer: SocketAddr,
    chain: Chain,
    expected: Option<ChainPoint>,
    deadline: Instant,
    clock: &mut ClockMonitor,
) -> std::result::Result<Observation, WitnessError> {
    observe_chain(peer, chain, expected, deadline, clock).map(|(observation, _)| observation)
}

fn observe_chain(
    peer: SocketAddr,
    chain: Chain,
    expected: Option<ChainPoint>,
    deadline: Instant,
    clock: &mut ClockMonitor,
) -> std::result::Result<(Observation, Chain), WitnessError> {
    observe_chain_with(peer, chain, expected, deadline, clock, Connection::open)
}

fn observe_chain_with(
    peer: SocketAddr,
    mut chain: Chain,
    expected: Option<ChainPoint>,
    deadline: Instant,
    clock: &mut ClockMonitor,
    open: impl FnOnce(
        SocketAddr,
        Profile,
        Duration,
        u64,
    ) -> std::result::Result<Connection, AcquireError>,
) -> std::result::Result<(Observation, Chain), WitnessError> {
    let timeout = deadline.saturating_duration_since(Instant::now());
    let mut connection =
        open(peer, chain.profile(), timeout, MAX_WITNESS_BYTES).map_err(witness_acquire_error)?;
    // Retain the same deadline and receive budget through the terminal request.
    connection.limit_deadline(deadline);
    let mut cursor = chain.selected_tip().hash;
    for _ in 0..MAX_WITNESS_BATCHES {
        check_deadline(deadline).map_err(witness_acquire_error)?;
        let request =
            header_download::Request::prepare(&chain, &cursor).map_err(witness_acquire_error)?;
        let headers =
            header_download::acquire_on(&mut connection, request).map_err(witness_acquire_error)?;
        let observed = clock.sample(0).map_err(|_| WitnessError::Clock)?;
        let tail = headers.last().map(|header| sha256d(header));
        if tail.is_some()
            && chain
                .admit_batch(&headers, observed.utc())
                .map_err(|_| WitnessError::Unavailable)?
                .added
                == 0
        {
            return Err(WitnessError::Unavailable);
        }
        let next = cursor_after_response(cursor, chain.selected_tip().hash, tail)
            .map_err(|_| WitnessError::Unavailable)?;
        if let Some(next) = next {
            cursor = next;
        } else {
            let now = clock.sample(0).map_err(|_| WitnessError::Clock)?;
            let tip = corroborated_tip(&chain, expected, &observed, &now);
            check_deadline(deadline).map_err(witness_acquire_error)?;
            return Ok((
                Observation {
                    peer,
                    tip: tip?,
                    observed_utc: observed.utc(),
                },
                chain,
            ));
        }
    }
    Err(WitnessError::Unavailable)
}

fn witness_acquire_error(error: AcquireError) -> WitnessError {
    match error {
        AcquireError::Clock => WitnessError::Clock,
        _ => WitnessError::Unavailable,
    }
}

fn corroborated_tip(
    chain: &Chain,
    expected: Option<ChainPoint>,
    observed: &Sample,
    now: &Sample,
) -> std::result::Result<Tip, WitnessError> {
    let tip = chain.selected_tip();
    let actual = ChainPoint {
        height: tip.height,
        hash: tip.hash,
    };
    if chain.header_count() == 0 || !header_observation_current(chain, actual, observed, now) {
        return Err(WitnessError::Unavailable);
    }
    if expected.is_some_and(|expected| actual != expected) {
        Err(WitnessError::Disagreement)
    } else {
        Ok(tip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::wire;
    use std::{
        net::{Ipv4Addr, Ipv6Addr, SocketAddrV6, TcpListener, TcpStream},
        thread,
    };

    #[test]
    fn discovery_refuses_local_private_and_special_use_destinations() {
        for destination in [
            "0.0.0.0:8333",
            "10.1.2.3:8333",
            "100.64.2.3:8333",
            "127.0.0.1:8333",
            "169.254.2.3:8333",
            "172.31.2.3:8333",
            "192.0.0.4:8333",
            "192.0.2.3:8333",
            "192.88.99.3:8333",
            "192.168.2.3:8333",
            "198.19.2.3:8333",
            "198.51.100.3:8333",
            "203.0.113.3:8333",
            "224.0.0.1:8333",
            "240.1.2.3:8333",
            "255.255.255.255:8333",
            "[::1]:8333",
            "[::ffff:127.0.0.1]:8333",
            "[64:ff9b::7f00:1]:8333",
            "[2001::1]:8333",
            "[2001:db8::1]:8333",
            "[2002:7f00:1::1]:8333",
            "[3fff::1]:8333",
            "[fc00::1]:8333",
            "[fe80::1]:8333",
            "[ff02::1]:8333",
            "8.8.8.8:18333",
        ] {
            assert!(
                !is_public_peer(destination.parse().unwrap()),
                "{destination}"
            );
        }
        let scoped = SocketAddr::V6(SocketAddrV6::new(
            "2606:4700::1".parse::<Ipv6Addr>().unwrap(),
            PORT,
            0,
            1,
        ));
        assert!(!is_public_peer(scoped));
        for destination in ["8.8.8.8:8333", "[2606:4700::1]:8333"] {
            assert!(
                is_public_peer(destination.parse().unwrap()),
                "{destination}"
            );
        }
    }

    #[test]
    fn candidate_budget_rotates_across_seed_answers_and_deduplicates() {
        let first: Vec<_> = (1..=16)
            .map(|host| SocketAddr::from((Ipv4Addr::new(8, 8, 8, host), PORT)))
            .collect();
        let later: SocketAddr = "9.9.9.9:8333".parse().unwrap();
        let rejected: SocketAddr = "127.0.0.1:8333".parse().unwrap();
        let addresses = [first.clone(), vec![], vec![rejected, later, first[0]]];
        let selected: Vec<_> = candidates(&addresses, None).collect();
        assert_eq!(
            &selected[..5],
            &[first[0], first[1], later, first[2], first[3]]
        );
        assert_eq!(selected.len(), 12);

        let mapped_primary = "[::ffff:8.8.8.1]:48333".parse().unwrap();
        let witnesses: Vec<_> = candidates(&addresses, Some(mapped_primary)).collect();
        assert_eq!(witnesses.len(), 12);
        assert_eq!(&witnesses[..3], &[first[1], later, first[2]]);
        assert!(!witnesses.contains(&first[0]));
    }

    #[test]
    fn candidate_requires_real_checkpoint_descendants() {
        let (chain, [header, _]) = mainnet_fixture();
        const NOW: u64 = 1_797_000_000;
        assert!(admits_checkpoint_descendants(&chain, &[header], NOW));
        assert!(!admits_checkpoint_descendants(&chain, &[], NOW));
        let mut invalid = header;
        invalid[79] ^= 1;
        assert!(!admits_checkpoint_descendants(&chain, &[invalid], NOW));
    }

    fn fixed_bytes<const N: usize>(line: &str) -> [u8; N] {
        let (bytes, remainder) = line.as_bytes().as_chunks::<2>();
        assert_eq!(bytes.len(), N);
        assert!(remainder.is_empty());
        std::array::from_fn(|index| {
            u8::from_str_radix(std::str::from_utf8(&bytes[index]).unwrap(), 16).unwrap()
        })
    }

    fn mainnet_fixture() -> (Chain, [[u8; 80]; 2]) {
        let profile = Profile::Mainnet;
        let chain = Chain::new(profile, &checkpoint_context(profile).unwrap()).unwrap();
        let mut headers = include_str!("../../tests/fixtures/mainnet-970893-970900.hex").lines();
        (
            chain,
            std::array::from_fn(|_| fixed_bytes(headers.next().unwrap())),
        )
    }

    // Independent expected block hashes in wire order.
    fn first_descendant() -> ChainPoint {
        ChainPoint {
            height: 970_893,
            hash: fixed_bytes("ca58b8c7da287edfc3e0850d7e6d51dade0101532e7e2d000000000000000000"),
        }
    }

    fn second_descendant() -> ChainPoint {
        ChainPoint {
            height: 970_894,
            hash: fixed_bytes("fb9880ebcbc674c13108b4960a993c123eceb60334e3cf000000000000000000"),
        }
    }

    #[test]
    fn witness_requires_exact_fresh_point_and_reports_independent_relative_work() {
        let (mut chain, headers) = mainnet_fixture();
        let base = Instant::now();
        let utc = Duration::from_secs(1_790_794_047);
        let mut clock = ClockMonitor::start_at(0, Some(utc), base).unwrap();
        let observed = clock.sample_at(0, Some(utc), base).unwrap();
        let expected = second_descendant();
        chain.admit_batch(&headers, observed.utc()).unwrap();
        let tip = corroborated_tip(&chain, Some(expected), &observed, &observed).unwrap();
        assert_eq!(
            corroborated_tip(&chain, None, &observed, &observed),
            Ok(tip)
        );
        assert_eq!((tip.height, tip.hash), (expected.height, expected.hash));
        // Sum of floor(2^256 / (target + 1)) for compact targets 18022604
        // and 18022679, independently calculated from the raw headers.
        assert_eq!(
            tip.work.to_string(),
            "0000000000000000000000000000000000000000000000ee34ffeddeb6297a03"
        );
        assert_eq!(
            corroborated_tip(&chain, Some(first_descendant()), &observed, &observed),
            Err(WitnessError::Disagreement)
        );
        let conflicting = ChainPoint {
            hash: first_descendant().hash,
            ..expected
        };
        assert_eq!(
            corroborated_tip(&chain, Some(conflicting), &observed, &observed),
            Err(WitnessError::Disagreement)
        );
        let elapsed = Duration::from_secs(61);
        let expired = clock
            .sample_at(0, Some(utc + elapsed), base + elapsed)
            .unwrap();
        assert_eq!(
            corroborated_tip(&chain, Some(expected), &observed, &expired),
            Err(WitnessError::Unavailable)
        );
        assert_eq!(
            corroborated_tip(&chain, None, &observed, &expired),
            Err(WitnessError::Unavailable)
        );
    }

    fn read_witness_request(stream: &mut TcpStream, command: &str) -> Vec<u8> {
        let mut budget = 4096;
        let header = wire::read_header(stream, Profile::Mainnet, &mut budget).unwrap();
        assert_eq!(header.command(), command);
        wire::read_control_payload(stream, &header).unwrap()
    }

    #[test]
    fn witness_walks_to_live_terminal_on_same_connection_and_refuses_stale_chain() {
        let (chain, headers) = mainnet_fixture();
        let anchor = chain.selected_tip().hash;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(PROBE_TIMEOUT)).unwrap();
            stream.set_write_timeout(Some(PROBE_TIMEOUT)).unwrap();
            let profile = Profile::Mainnet;
            let request = read_witness_request(&mut stream, "version");
            let nonce = u64::from_le_bytes(request[72..80].try_into().unwrap());
            let mut version = wire::encode_version(!nonce, 0);
            version[4..12].copy_from_slice(&1u64.to_le_bytes());
            wire::write_message(&mut stream, profile, "version", &version).unwrap();
            assert!(read_witness_request(&mut stream, "verack").is_empty());
            wire::write_message(&mut stream, profile, "verack", &[]).unwrap();
            for (cursor, header) in [anchor, first_descendant().hash].into_iter().zip(headers) {
                let request = read_witness_request(&mut stream, "getheaders");
                assert_eq!(request[5..37], cursor);
                let mut payload = vec![1];
                payload.extend_from_slice(&header);
                payload.push(0);
                wire::write_message(&mut stream, profile, "headers", &payload).unwrap();
            }
            let request = read_witness_request(&mut stream, "getheaders");
            assert_eq!(request[5..37], second_descendant().hash);
            wire::write_message(&mut stream, profile, "headers", &[0]).unwrap();
        });
        let mut clock = ClockMonitor::new(0).unwrap();
        assert_eq!(
            observe_candidate(
                peer,
                chain,
                Some(second_descendant()),
                Instant::now() + PROBE_TIMEOUT,
                &mut clock,
            ),
            Err(WitnessError::Unavailable)
        );
        server.join().unwrap();
    }
}
