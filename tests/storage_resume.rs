use std::{
    fs,
    io::Write,
    net::{SocketAddr, TcpStream},
    path::Path,
    process::{Command, Output},
    thread,
    time::Duration,
};

mod common;
#[path = "common/header_store.rs"]
mod header_store;
#[path = "common/peer.rs"]
mod peer;
#[path = "common/peer_cli.rs"]
mod peer_cli;

use common::{CHECKPOINT, CHECKPOINT_HEIGHT, HEADER_HASHES, fixture_bytes, header, sha256d};
use header_store::{TestDirectory, assert_snapshot};
use peer::{handshake, headers_frame, request, send_headers};
use peer_cli::{headers_command, listener, scripted_peer, text};

fn handshake_and_request(stream: &mut TcpStream, expected_height: u32, expected_hash: [u8; 32]) {
    handshake(stream, expected_height);
    request(stream, expected_hash);
}

fn command(address: SocketAddr, path: &Path, checkpoint_height: u32) -> Command {
    let mut command = headers_command(address, checkpoint_height, 1);
    command.arg("--headers-file").arg(path);
    command
}

fn run_peer(path: &Path, script: impl FnOnce(&mut TcpStream) + Send + 'static) -> Output {
    let (address, server) = scripted_peer(Duration::from_secs(5), Duration::from_secs(3), script);
    let output = command(address, path, CHECKPOINT_HEIGHT).output().unwrap();
    server.join().unwrap();
    output
}

fn seed_one(path: &Path) -> [u8; 80] {
    let first = header(0);
    let output = run_peer(path, move |stream| {
        handshake_and_request(stream, CHECKPOINT_HEIGHT, CHECKPOINT);
        send_headers(stream, &[first]);
    });
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_snapshot(path, &[first]);
    first
}

#[test]
fn separate_runs_resume_without_lost_or_duplicate_headers() {
    let directory = TestDirectory::new("storage");
    let path = directory.file();
    let first = header(0);
    let second = header(1);
    let third = header(2);
    let output = run_peer(&path, move |stream| {
        handshake_and_request(stream, CHECKPOINT_HEIGHT, CHECKPOINT);
        send_headers(stream, &[first, second]);
    });
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains(&format!(
        "Stored 2 headers; height 970894 hash {}",
        HEADER_HASHES[1]
    )));
    assert_snapshot(&path, &[first, second]);
    // Match the complete pre-existing OLIVHDR1 contract, including its fixed
    // independently generated checksum. The next run resumes these exact bytes.
    assert_eq!(
        fs::read(&path).unwrap(),
        fixture_bytes(include_str!("fixtures/olivhdr1-970893-970894.hex"))
    );

    let output = run_peer(&path, move |stream| {
        handshake_and_request(stream, CHECKPOINT_HEIGHT + 2, sha256d(&second));
        send_headers(stream, &[third]);
    });
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains(&format!(
        "Stored 3 headers; height 970895 hash {}",
        HEADER_HASHES[2]
    )));
    assert_snapshot(&path, &[first, second, third]);

    let before_empty = fs::read(&path).unwrap();
    let output = run_peer(&path, move |stream| {
        handshake_and_request(stream, CHECKPOINT_HEIGHT + 3, sha256d(&third));
        send_headers(stream, &[]);
    });
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains("Stored 3 headers; height 970895 hash"));
    assert_eq!(fs::read(&path).unwrap(), before_empty);
}

#[test]
fn divergence_preserves_the_previous_store() {
    let directory = TestDirectory::new("storage");
    let path = directory.file();
    let first = seed_one(&path);
    let before = fs::read(&path).unwrap();
    let output = run_peer(&path, move |stream| {
        handshake_and_request(stream, CHECKPOINT_HEIGHT + 1, sha256d(&first));
        send_headers(
            stream,
            &[{
                let mut bytes = header(1);
                bytes[4] ^= 1;
                bytes
            }],
        );
    });
    assert!(!output.status.success());
    assert!(
        text(&output.stderr).contains("diverges"),
        "{}",
        text(&output.stderr)
    );
    assert!(!text(&output.stdout).contains("Stored 2 headers"));
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn invalid_later_header_keeps_the_entire_batch_uncommitted() {
    let directory = TestDirectory::new("storage");
    let path = directory.file();
    let first = seed_one(&path);
    let before = fs::read(&path).unwrap();
    let second = header(1);
    let mut third = header(2);
    third[76] ^= 1;
    let output = run_peer(&path, move |stream| {
        handshake_and_request(stream, CHECKPOINT_HEIGHT + 1, sha256d(&first));
        send_headers(stream, &[second, third]);
    });
    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    assert!(stderr.contains("proof of work"), "{stderr}");
    assert!(!text(&output.stdout).contains("Stored 2 headers"));
    assert!(!text(&output.stdout).contains("Stored 3 headers"));
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn checksummed_store_with_invalid_work_is_rejected_before_connecting() {
    let directory = TestDirectory::new("storage");
    let path = directory.file();
    seed_one(&path);
    let mut legacy = fs::read(&path).unwrap();
    legacy[56 + 76] ^= 1;
    let checksum_start = legacy.len() - 32;
    let checksum = sha256d(&legacy[..checksum_start]);
    legacy[checksum_start..].copy_from_slice(&checksum);
    // Linkage, count, format and checksum all still pass the old file checks.
    assert_eq!(legacy[56 + 4..56 + 36], CHECKPOINT);
    fs::write(&path, &legacy).unwrap();

    let (listener, address) = listener();
    let output = command(address, &path, CHECKPOINT_HEIGHT).output().unwrap();
    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    assert!(stderr.contains("proof of work"), "{stderr}");
    assert!(!text(&output.stdout).contains("Handshake complete"));
    match listener.accept() {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(_) => panic!("invalid saved proof of work reached the network"),
        Err(error) => panic!("accept: {error}"),
    }
    assert_eq!(fs::read(&path).unwrap(), legacy);
}

#[test]
fn invalid_existing_store_is_rejected_before_network_access() {
    let directory = TestDirectory::new("storage");
    let path = directory.file();
    seed_one(&path);
    let before = fs::read(&path).unwrap();
    let unreachable = "127.0.0.1:0".parse().unwrap();
    let mismatch = command(unreachable, &path, CHECKPOINT_HEIGHT + 1)
        .output()
        .unwrap();
    assert!(!mismatch.status.success());
    let stderr = text(&mismatch.stderr);
    assert!(stderr.contains("checkpoint"), "{stderr}");
    assert!(
        !stderr.contains("connect:"),
        "store validation happened after network access: {stderr}"
    );
    assert_eq!(fs::read(&path).unwrap(), before);

    let mut corrupt = before;
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&path, &corrupt).unwrap();
    let output = command(unreachable, &path, CHECKPOINT_HEIGHT)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    assert!(stderr.contains("checksum"), "{stderr}");
    assert!(
        !stderr.contains("connect:"),
        "store validation happened after network access: {stderr}"
    );
    assert_eq!(fs::read(&path).unwrap(), corrupt);
}

#[test]
fn interrupted_download_preserves_the_previous_store() {
    let directory = TestDirectory::new("storage");
    let path = directory.file();
    let first = seed_one(&path);
    let before = fs::read(&path).unwrap();
    let output = run_peer(&path, move |stream| {
        handshake_and_request(stream, CHECKPOINT_HEIGHT + 1, sha256d(&first));
        let bytes = headers_frame(&[header(1)]);
        stream.write_all(&bytes[..24 + 40]).unwrap();
        thread::sleep(Duration::from_millis(1250));
    });
    assert!(!output.status.success());
    assert!(
        text(&output.stderr).contains("headers download"),
        "{}",
        text(&output.stderr)
    );
    assert!(!text(&output.stdout).contains("Stored 2 headers"));
    assert_eq!(fs::read(&path).unwrap(), before);
}
