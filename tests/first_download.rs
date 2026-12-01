use std::{
    fs,
    io::Write,
    net::TcpStream,
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

mod common;
#[path = "common/peer.rs"]
mod peer;
#[path = "common/peer_cli.rs"]
mod peer_cli;

use common::{
    CHECKPOINT, CHECKPOINT_HEIGHT, CHECKPOINT_TEXT, HEADER_HASHES, fixture_bytes, header,
};
use peer::{expect, frame, headers_frame, request, send_headers};
use peer_cli::{headers_command, scripted_peer, text};

fn begin_handshake(stream: &mut TcpStream) {
    let version = expect(stream, "version");
    assert_eq!(version[..4], 70016_i32.to_le_bytes());
    assert_eq!(
        version[4..12],
        [0; 8],
        "client must not claim block-serving services"
    );
    assert_eq!(
        version.last(),
        Some(&0),
        "transaction relay must be disabled"
    );
    peer::send_version(stream, &version, 44);
}

fn handshake_and_request(stream: &mut TcpStream) {
    begin_handshake(stream);
    // A ping may arrive while the client waits for the peer's verack.
    let nonce = [0x21, 0x43, 0x65, 0x87, 0x09, 0xab, 0xcd, 0xef];
    stream.write_all(&frame("ping", &nonce)).unwrap();
    assert_eq!(expect(stream, "pong"), nonce);
    stream.write_all(&frame("verack", &[])).unwrap();
    request(stream, CHECKPOINT);
}

fn run_peer(script: impl FnOnce(&mut TcpStream) + Send + 'static) -> Output {
    let (address, server) = scripted_peer(Duration::from_secs(5), Duration::from_secs(3), script);
    let output = headers_command(address, CHECKPOINT_HEIGHT, 1)
        .output()
        .unwrap();
    server.join().unwrap();
    output
}

#[test]
fn handshake_ping_and_first_linked_batch() {
    let first = header(0);
    let second = header(1);
    let expected_hash = HEADER_HASHES[1];
    let output = run_peer(move |stream| {
        handshake_and_request(stream);
        // Fixed checksum and complete frame bytes were generated independently
        // of both client and mock-peer hashing code.
        let expected = fixture_bytes(include_str!("fixtures/headers-970893-970894.hex"));
        assert_eq!(headers_frame(&[first, second]), expected);
        stream.write_all(&expected).unwrap();
    });
    assert!(output.status.success(), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(stdout.contains("Handshake complete"), "{stdout}");
    assert!(
        stdout.contains(&format!(
            "Received 2 linked headers; height 970894 hash {expected_hash}"
        )),
        "{stdout}"
    );
}

#[test]
fn empty_response_keeps_the_checkpoint_tip() {
    let output = run_peer(|stream| {
        handshake_and_request(stream);
        send_headers(stream, &[]);
    });
    assert!(output.status.success(), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains(&format!(
            "Received 0 linked headers; height 970892 hash {CHECKPOINT_TEXT}"
        )),
        "{stdout}"
    );
}

#[test]
fn divergent_batch_fails_without_reporting_download_success() {
    let output = run_peer(|stream| {
        handshake_and_request(stream);
        let mut divergent = header(0);
        divergent[4] ^= 1;
        send_headers(stream, &[divergent]);
    });
    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    assert!(stderr.contains("headers download"), "{stderr}");
    assert!(stderr.contains("diverges"), "{stderr}");
    assert!(!text(&output.stdout).contains("Received 1 linked headers"));
}

#[test]
fn peer_version_without_verack_is_not_a_successful_handshake() {
    let output = run_peer(begin_handshake);
    assert!(!output.status.success());
    assert!(text(&output.stderr).contains("handshake"));
    assert!(!text(&output.stdout).contains("Handshake complete"));
}

#[test]
fn stalled_partial_frame_exits_on_the_phase_deadline() {
    let started = Instant::now();
    let output = run_peer(|stream| {
        handshake_and_request(stream);
        // A complete message header never arrives. Bytes continue arriving more
        // often than the one-second timeout, so a timeout per read would not end
        // the phase. Stop writing when the client has closed its connection.
        for byte in frame("headers", &[0]).iter().take(20) {
            if stream.write_all(&[*byte]).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(200));
        }
    });
    assert!(!output.status.success());
    assert!(text(&output.stderr).contains("headers download"));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "partial reads kept the phase alive"
    );
}

#[test]
fn first_run_shows_wallet_setup_and_keeps_explicit_headers_options() {
    let home = std::env::temp_dir().join(format!("olivine-first-run-{}", std::process::id()));
    fs::create_dir(&home).unwrap();
    let command = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_olivine"));
        command.current_dir(&home).env("HOME", &home);
        command
    };
    let bare = command().output().unwrap();
    let help = command().arg("--help").output().unwrap();
    let short_help = command().arg("-h").output().unwrap();
    let wallet = command().args(["setup", "wallet"]).output().unwrap();
    let incomplete = command().args(["--peer", "127.0.0.1:0"]).output().unwrap();
    fs::remove_dir(home).expect("discovery must not create wallet or headers files");

    assert!(bare.status.success());
    assert!(bare.stderr.is_empty());
    assert!(help.status.success());
    assert!(help.stderr.is_empty());
    assert!(short_help.status.success());
    assert!(short_help.stderr.is_empty());
    assert_eq!(short_help.stdout, help.stdout);
    assert_eq!(wallet.status.code(), Some(2));
    assert!(wallet.stdout.is_empty());
    let guidance = text(&wallet.stderr);
    if cfg!(target_os = "macos") {
        assert!(guidance.contains("Open Olivine.app"));
        assert!(guidance.contains("olivine setup wallet --print-url"));
    } else {
        assert!(guidance.contains("olivine setup wallet --directory ABS --print-url"));
    }

    let setup = text(&bare.stdout);
    assert!(setup.lines().count() <= 18);
    assert!(setup.lines().all(|line| line.chars().count() <= 80));
    assert!(setup.contains("macOS: Open Olivine.app"));
    assert!(setup.contains("Linux: olivine setup onboard --directory \"$HOME/olivine-wallet\""));
    assert!(setup.contains("olivine setup dedicated"));
    assert!(setup.contains("olivine --help"));
    assert!(!setup.contains("--checkpoint-hash"));

    let reference = text(&help.stdout);
    assert!(reference.starts_with(setup.split_once("\n\nRun ").unwrap().0));
    assert!(reference.contains("--checkpoint-hash"));
    assert!(reference.contains("olivine verify-headers"));
    assert!(reference.contains("olivine runtime --help"));
    assert!(reference.contains("olivine watch-only --help"));
    assert!(reference.contains("olivine request-key"));
    assert!(!incomplete.status.success());
    assert!(text(&incomplete.stderr).contains("--checkpoint-height is required"));
}
