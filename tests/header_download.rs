//! Independent loopback framing/association proof, separate from contextual
//! admission. Synthetic linked zero-target headers are never mined evidence.
use olivine::{
    chain::Chain,
    chain_store::ChainStore,
    contextual::{Clock, Profile},
    hash::{sha256, sha256d},
    header_download::{AcquireError, AcquireLimits, acquire},
};
use std::{
    fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

#[path = "common/transport.rs"]
mod transport;
use transport::{
    Row, assert_client_version, bytes, context, finish_handshake, fixed, name, peer, read_frame,
    row, send as send_dynamic, temporary_path, transport as prior, version_payload,
};

fn wire(id: &str) -> Row {
    row(include_str!("fixtures/headers-wire-v1.tsv"), id)
}
fn large(id: &str) -> Row {
    row(include_str!("fixtures/headers-large-v1.tsv"), id)
}
fn fixtures(profile: Profile) -> (Vec<[u8; 80]>, Vec<[u8; 80]>) {
    let descendants = match profile {
        Profile::Mainnet => include_str!("fixtures/mainnet-970893-970900.hex"),
        Profile::Chipnet => include_str!("fixtures/chipnet-325628-325635.headers.hex"),
    };
    (context(profile), headers(descendants))
}
fn headers(text: &str) -> Vec<[u8; 80]> {
    let b = bytes(text);
    assert_eq!(b.len() % 80, 0);
    b.as_chunks::<80>().0.to_vec()
}
fn chain(profile: Profile, advanced: usize) -> Chain {
    let (c, d) = fixtures(profile);
    let mut chain = Chain::new(profile, &c).unwrap();
    chain.replay_batch(&d[..advanced]).unwrap();
    chain
}
fn limits() -> AcquireLimits {
    AcquireLimits {
        max_received_bytes: 64_000_000,
        timeout: Duration::from_secs(3),
    }
}

fn receive(stream: &mut TcpStream, profile: Profile) -> Vec<u8> {
    read_frame(stream, profile, 4096).unwrap()
}

fn local_version(stream: &mut TcpStream, profile: Profile) -> [u8; 8] {
    let frame = receive(stream, profile);
    let nonce = assert_client_version(&frame, profile);
    assert!(i64::from_le_bytes(frame[36..44].try_into().unwrap()) >= 0);
    nonce
}

fn peer_version(
    stream: &mut TcpStream,
    profile: Profile,
    nonce: [u8; 8],
    template: Option<&str>,
    self_connection: bool,
) {
    let payload = version_payload(profile, nonce, template, self_connection);
    send_dynamic(stream, profile, "version", &payload).unwrap();
}

fn handshake(stream: &mut TcpStream, profile: Profile) {
    let nonce = local_version(stream, profile);
    finish_handshake(stream, profile, nonce);
}

fn request(stream: &mut TcpStream, profile: Profile, stage: &str) {
    let expected = wire(&format!("{}-getheaders-{stage}", name(profile)));
    let raw = bytes(expected[5]);
    assert_eq!(sha256(&raw), fixed(expected[6]));
    assert_eq!(receive(stream, profile), raw)
}
fn send_literal(stream: &mut TcpStream, id: &str) -> io::Result<()> {
    let r = wire(id);
    let raw = bytes(r[5]);
    assert_eq!(sha256(&raw), fixed(r[6]));
    stream.write_all(&raw)
}
fn run<F>(
    chain: &Chain,
    configuration: AcquireLimits,
    action: F,
) -> Result<Vec<[u8; 80]>, AcquireError>
where
    F: FnOnce(&mut TcpStream) + Send + 'static,
{
    let before = chain.clone();
    let (addr, server) = peer(action);
    let result = acquire(addr, chain, configuration);
    server.join().unwrap();
    assert_eq!(*chain, before, "acquisition must not mutate borrowed graph");
    result
}
fn outcome(result: &Result<Vec<[u8; 80]>, AcquireError>) -> String {
    match result {
        Ok(h) => format!("unexpected{}headers", h.len()),
        Err(e) => format!("{e:?}"),
    }
}

#[test]
fn both_profiles_use_exact_checkpoint_and_advanced_locators_and_keep_controls_separate() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for (advanced, stage, response) in [
            (0, "checkpoint", "eight"),
            (4, "advanced4", "eight"),
            (8, "advanced8", "empty"),
        ] {
            let chain = chain(profile, advanced);
            let result = run(&chain, limits(), move |s| {
                handshake(s, profile);
                request(s, profile, stage);
                if advanced == 0 {
                    let ping = prior(&format!("{}-ping", name(profile)));
                    s.write_all(&bytes(ping[4])).unwrap();
                    assert_eq!(
                        receive(s, profile),
                        bytes(prior(&format!("{}-pong", name(profile)))[4])
                    );
                    send_literal(s, &format!("{}-notice", name(profile))).unwrap();
                    s.write_all(&bytes(
                        prior(&format!("{}-notfound-checkpoint", name(profile)))[4],
                    ))
                    .unwrap();
                }
                send_literal(s, &format!("{}-headers-{response}", name(profile))).unwrap();
            })
            .unwrap();
            assert_eq!(
                result,
                if response == "eight" {
                    fixtures(profile).1
                } else {
                    Vec::new()
                }
            );
        }
    }
}

fn full_headers(profile: Profile) -> (Vec<[u8; 80]>, Vec<u8>) {
    let r = large(&format!("{}-headers-full2000", name(profile)));
    let mut parent = fixed::<32>(r[9]);
    let mut headers = Vec::new();
    let mut payload = vec![253, 0xd0, 0x07];
    for i in 0..2000_u32 {
        let mut h = [0; 80];
        h[..4].copy_from_slice(&4_i32.to_le_bytes());
        h[4..36].copy_from_slice(&parent);
        h[36..68].fill(0x50 + (i % 16) as u8);
        h[68..72].copy_from_slice(&(1_793_000_000 + i).to_le_bytes());
        h[76..80].copy_from_slice(&i.to_le_bytes());
        parent = sha256d(&h);
        headers.push(h);
        payload.extend(h);
        payload.push(0)
    }
    assert_eq!(headers[0], fixed(r[6]));
    assert_eq!(headers[1999], fixed(r[7]));
    assert_eq!(parent, fixed(r[8]));
    assert_eq!(payload.len(), r[2].parse::<usize>().unwrap());
    assert_eq!(sha256(&payload), fixed(r[3]));
    let mut frame = bytes(r[4]);
    frame.extend(payload);
    assert_eq!(sha256(&frame), fixed(r[5]));
    (headers, frame)
}

#[test]
fn full2000_responses_are_atomic_transport_data_and_not_contextual_admission() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (expected, frame) = full_headers(profile);
        let mut chain = chain(profile, 0);
        let got = run(&chain, limits(), move |s| {
            handshake(s, profile);
            request(s, profile, "checkpoint");
            s.write_all(&frame).unwrap()
        })
        .unwrap();
        assert_eq!(got, expected);
        let before = chain.clone();
        assert!(
            chain.replay_batch(&got).is_err(),
            "linked zero-target bytes must not become admitted headers"
        );
        assert_eq!(chain, before);
    }
}

#[test]
fn malformed_response_framing_counts_entries_and_association_never_return_a_partial_batch() {
    let cases = [
        "count-noncanonical-zero",
        "count-noncanonical-eight",
        "count-over2000",
        "payload-empty",
        "count-only",
        "second-header-truncated",
        "transaction-count-one",
        "transaction-count-noncanonical-zero",
        "trailing-after-empty",
        "parent-not-requested",
        "second-link-mismatch",
        "cross-profile-parent",
        "wrong-magic",
        "command-padding",
        "wrong-checksum",
        "short-frame",
        "short-frame-payload",
        "headers-oversize",
        "ordinary-oversize",
        "unsolicited-block",
    ];
    for case in cases {
        let graph = chain(Profile::Mainnet, 0);
        let result = run(&graph, limits(), move |s| {
            handshake(s, Profile::Mainnet);
            request(s, Profile::Mainnet, "checkpoint");
            send_literal(s, case).unwrap();
            if matches!(
                case,
                "headers-oversize" | "ordinary-oversize" | "unsolicited-block"
            ) {
                let mut b = [0; 1];
                assert_eq!(
                    s.read(&mut b).unwrap(),
                    0,
                    "advertised-body refusal must close without waiting for absent payload"
                );
            }
        });
        assert!(result.is_err(), "{case}:{}", outcome(&result));
        if !matches!(case, "short-frame" | "short-frame-payload") {
            assert!(
                matches!(result, Err(AcquireError::Protocol(_))),
                "{case}:{}",
                outcome(&result)
            );
        }
    }
}

#[test]
fn handshake_and_repeated_data_policy_remain_owned_by_the_shared_peer_connection() {
    for case in [
        "peer-old-version",
        "peer-limited-only",
        "self",
        "early-verack",
        "early-headers",
        "early-block",
        "duplicate-version",
        "late-version",
        "late-verack",
        "ping-short",
        "disconnect",
    ] {
        let graph = chain(Profile::Mainnet, 0);
        let result = run(&graph, limits(), move |s| {
            let p = Profile::Mainnet;
            match case {
                "peer-old-version" | "peer-limited-only" | "self" => {
                    let nonce = local_version(s, p);
                    peer_version(
                        s,
                        p,
                        nonce,
                        if case == "self" { None } else { Some(case) },
                        case == "self",
                    );
                }
                "early-verack" => {
                    local_version(s, p);
                    s.write_all(&bytes(prior("mainnet-verack")[4])).unwrap();
                }
                "early-headers" | "early-block" => {
                    local_version(s, p);
                    let raw = if case == "early-headers" {
                        bytes(wire("mainnet-headers-empty")[5])
                    } else {
                        bytes(wire("unsolicited-block")[5])
                    };
                    s.write_all(&raw[..24]).unwrap();
                    let mut b = [0; 1];
                    assert_eq!(s.read(&mut b).unwrap(), 0);
                }
                "duplicate-version" => {
                    let nonce = local_version(s, p);
                    peer_version(s, p, nonce, None, false);
                    assert_eq!(receive(s, p), bytes(prior("mainnet-verack")[4]));
                    peer_version(s, p, nonce, None, false);
                }
                _ => {
                    handshake(s, p);
                    request(s, p, "checkpoint");
                    match case {
                        "late-version" => {
                            s.write_all(&bytes(prior("mainnet-version-peer-fixed")[4]))
                                .unwrap();
                        }
                        "late-verack" => {
                            s.write_all(&bytes(prior("mainnet-verack")[4])).unwrap();
                        }
                        "ping-short" => {
                            send_dynamic(s, p, "ping", &[0; 7]).unwrap();
                        }
                        "disconnect" => {}
                        _ => unreachable!(),
                    }
                }
            }
        });
        assert!(result.is_err(), "{case}:{}", outcome(&result));
        match case {
            "peer-old-version" | "peer-limited-only" => {
                assert!(matches!(result, Err(AcquireError::UnsupportedPeer)))
            }
            "self" => assert!(matches!(result, Err(AcquireError::SelfConnection))),
            "disconnect" => assert!(matches!(result, Err(AcquireError::Network(_)))),
            _ => assert!(
                matches!(result, Err(AcquireError::Protocol(_))),
                "{case}:{}",
                outcome(&result)
            ),
        }
    }
}

#[test]
fn exact_received_budget_and_absolute_deadline_do_not_reset_on_valid_controls() {
    for (max, success) in [(174, true), (173, false)] {
        let graph = chain(Profile::Mainnet, 0);
        let mut configuration = limits();
        configuration.max_received_bytes = max;
        let result = run(&graph, configuration, move |s| {
            handshake(s, Profile::Mainnet);
            request(s, Profile::Mainnet, "checkpoint");
            let _ = send_literal(s, "mainnet-headers-empty");
        });
        if success {
            assert_eq!(result.unwrap(), Vec::<[u8; 80]>::new())
        } else {
            assert!(
                matches!(result, Err(AcquireError::ResourceLimit)),
                "{}",
                outcome(&result)
            );
        }
    }
    let graph = chain(Profile::Mainnet, 0);
    let mut configuration = limits();
    configuration.max_received_bytes = 174;
    let result = run(&graph, configuration, move |s| {
        handshake(s, Profile::Mainnet);
        request(s, Profile::Mainnet, "checkpoint");
        let _ = send_literal(s, "mainnet-notice");
    });
    assert!(matches!(result, Err(AcquireError::ResourceLimit)));
    let mut configuration = limits();
    configuration.timeout = Duration::from_millis(600);
    let start = Instant::now();
    let result = run(&graph, configuration, move |s| {
        handshake(s, Profile::Mainnet);
        request(s, Profile::Mainnet, "checkpoint");
        for _ in 0..30 {
            if send_literal(s, "mainnet-notice").is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(40));
        }
    });
    assert!(
        matches!(&result,Err(AcquireError::Network(e))if e.kind()==io::ErrorKind::TimedOut),
        "{}",
        outcome(&result)
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(matches!(
        acquire(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &graph,
            AcquireLimits {
                timeout: Duration::ZERO,
                ..limits()
            }
        ),
        Err(AcquireError::InvalidLimits)
    ));
    let result = run(
        &graph,
        AcquireLimits {
            max_received_bytes: 0,
            ..limits()
        },
        |s| {
            local_version(s, Profile::Mainnet);
        },
    );
    assert!(
        matches!(result, Err(AcquireError::ResourceLimit)),
        "{}",
        outcome(&result)
    );
}

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let p = temporary_path("olivine-headers-composition");
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn actual_historical_acquisition_requires_separate_healthy_admission_and_reopens_exact_store() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let dir = Directory::new();
        let path = dir.0.join("chain.oliv");
        let (context, desc) = fixtures(profile);
        let mut store = ChainStore::create(&path, profile, &context).unwrap();
        let original = fs::read(&path).unwrap();
        let got = run(store.chain(), limits(), move |s| {
            handshake(s, profile);
            request(s, profile, "checkpoint");
            send_literal(s, &format!("{}-headers-eight", name(profile))).unwrap()
        })
        .unwrap();
        assert_eq!(got, desc);
        assert_eq!(store.sequence(), 1);
        assert_eq!(store.chain().header_count(), 0);
        assert_eq!(fs::read(&path).unwrap(), original);
        assert!(store.admit_batch(&got, Clock::Unavailable).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(store.sequence(), 1);
        let now = got
            .iter()
            .map(|h| u32::from_le_bytes(h[68..72].try_into().unwrap()) as u64)
            .max()
            .unwrap();
        let update = store.admit_batch(&got, Clock::Healthy(now)).unwrap();
        assert_eq!(update.added, 8);
        assert_eq!(store.sequence(), 2);
        let expected = bytes(match profile {
            Profile::Mainnet => include_str!("fixtures/sync-contextual-mainnet-eight-v2.hex"),
            Profile::Chipnet => include_str!("fixtures/sync-contextual-chipnet-eight-v2.hex"),
        });
        assert_eq!(fs::read(&path).unwrap(), expected);
        let selected = store.chain().clone();
        drop(store);
        let reopened = ChainStore::open(&path, profile, &context).unwrap();
        assert_eq!(reopened.chain(), &selected);
        assert_eq!(reopened.sequence(), 2);
        assert!(!reopened.durability_uncertain());
    }
}
