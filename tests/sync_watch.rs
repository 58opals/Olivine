use std::{
    fs,
    io::Write,
    net::{SocketAddr, TcpStream},
    path::Path,
    process::{Command, Output},
    sync::mpsc,
    thread::{self, JoinHandle},
    time::Duration,
};

mod common;
#[path = "common/header_store.rs"]
mod header_store;
#[path = "common/peer.rs"]
mod peer;
#[path = "common/peer_cli.rs"]
mod peer_cli;
#[path = "common/process.rs"]
mod process;

use common::{CHECKPOINT, CHECKPOINT_HEIGHT, HEADER_HASHES, header, sha256d};
use header_store::{TestDirectory, assert_snapshot};
use peer::{
    assert_locator, expect, frame, handshake, read_header, read_payload, request, send_headers,
};
use peer_cli::{headers_command, scripted_peer, text};
use process::Process;

fn receive(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let header = read_header(stream);
    let command = &header[4..16];
    let end = command.iter().position(|byte| *byte == 0).unwrap_or(12);
    assert!(command[end..].iter().all(|byte| *byte == 0));
    let command = String::from_utf8(command[..end].to_vec()).unwrap();
    (command, read_payload(stream, &header))
}

fn peer(script: impl FnOnce(&mut TcpStream) + Send + 'static) -> (SocketAddr, JoinHandle<()>) {
    scripted_peer(Duration::from_secs(8), Duration::from_secs(5), script)
}

fn command(address: SocketAddr, path: Option<&Path>) -> Command {
    let mut command = headers_command(address, CHECKPOINT_HEIGHT, 2);
    if let Some(path) = path {
        command.arg("--headers-file").arg(path);
    }
    command
}

fn sync(path: &Path, script: impl FnOnce(&mut TcpStream) + Send + 'static) -> Output {
    let (address, server) = peer(script);
    let output =
        Process::spawn(command(address, Some(path)).arg("--sync")).wait(Duration::from_secs(10));
    server.join().unwrap();
    output
}

fn watch(path: &Path, script: impl FnOnce(&mut TcpStream) + Send + 'static) -> Output {
    let (done_tx, done_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = mpsc::channel();
    let (address, server) = peer(move |stream| {
        script(stream);
        done_tx.send(()).unwrap();
        // Keep the connection alive until the test externally stops the watcher.
        stop_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    });
    let process =
        Process::spawn(command(address, Some(path)).args(["--watch", "--poll-seconds", "1"]));
    done_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let output = process.stop();
    stop_tx.send(()).unwrap();
    server.join().unwrap();
    output
}

#[test]
fn sync_commits_each_short_batch_before_advancing_on_one_connection() {
    let directory = TestDirectory::new("sync");
    let path = directory.file();
    let server_path = path.clone();
    let first = header(0);
    let second = header(1);
    let third = header(2);
    let output = sync(&path, move |stream| {
        handshake(stream, CHECKPOINT_HEIGHT);
        request(stream, CHECKPOINT);
        send_headers(stream, &[first, second]);
        request(stream, sha256d(&second));
        assert_snapshot(&server_path, &[first, second]);
        send_headers(stream, &[third]);
        request(stream, sha256d(&third));
        assert_snapshot(&server_path, &[first, second, third]);
        send_headers(stream, &[]);
    });
    assert!(output.status.success(), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains(&format!(
            "Caught up with peer; height 970895 hash {}",
            HEADER_HASHES[2]
        )),
        "{stdout}"
    );
    assert_snapshot(&path, &[first, second, third]);
}

#[test]
fn failed_second_sync_batch_keeps_the_first_committed_batch() {
    let directory = TestDirectory::new("sync");
    let path = directory.file();
    let server_path = path.clone();
    let first = header(0);
    let output = sync(&path, move |stream| {
        handshake(stream, CHECKPOINT_HEIGHT);
        request(stream, CHECKPOINT);
        send_headers(stream, &[first]);
        request(stream, sha256d(&first));
        assert_snapshot(&server_path, &[first]);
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
    assert!(!text(&output.stdout).contains("Caught up with peer"));
    assert_snapshot(&path, &[first]);
}

#[test]
fn watch_answers_idle_ping_detects_a_new_header_and_resumes_after_process_stop() {
    let directory = TestDirectory::new("sync");
    let path = directory.file();
    let server_path = path.clone();
    let first = header(0);
    let second = header(1);
    let output = watch(&path, move |stream| {
        handshake(stream, CHECKPOINT_HEIGHT);
        request(stream, CHECKPOINT);
        send_headers(stream, &[first]);
        request(stream, sha256d(&first));
        send_headers(stream, &[]);
        let nonce = [0x21, 0x43, 0x65, 0x87, 0x09, 0xab, 0xcd, 0xef];
        stream.write_all(&frame("ping", &nonce)).unwrap();
        assert_eq!(
            expect(stream, "pong"),
            nonce,
            "idle polling must service ping before the next request"
        );
        request(stream, sha256d(&first));
        send_headers(stream, &[second]);
        request(stream, sha256d(&second));
        assert_snapshot(&server_path, &[first, second]);
        send_headers(stream, &[]);
    });
    assert!(text(&output.stdout).contains("Stored 2 headers; height 970894 hash"));
    assert_snapshot(&path, &[first, second]);
    let before = fs::read(&path).unwrap();
    let resumed = sync(&path, move |stream| {
        handshake(stream, CHECKPOINT_HEIGHT + 2);
        request(stream, sha256d(&second));
        send_headers(stream, &[]);
    });
    assert!(resumed.status.success(), "{}", text(&resumed.stderr));
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn watch_preserves_an_idle_partial_frame_across_the_poll_timer() {
    let directory = TestDirectory::new("sync");
    let path = directory.file();
    let server_path = path.clone();
    let first = header(0);
    watch(&path, move |stream| {
        handshake(stream, CHECKPOINT_HEIGHT);
        request(stream, CHECKPOINT);
        send_headers(stream, &[]);
        let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
        let ping = frame("ping", &nonce);
        thread::sleep(Duration::from_millis(450));
        stream.write_all(&ping[..7]).unwrap();
        thread::sleep(Duration::from_millis(800));
        stream.write_all(&ping[7..]).unwrap();
        let mut saw_pong = false;
        let mut saw_request = false;
        for _ in 0..2 {
            let (command, payload) = receive(stream);
            match command.as_str() {
                "pong" => {
                    assert!(!saw_pong);
                    assert_eq!(payload, nonce);
                    saw_pong = true;
                }
                "getheaders" => {
                    assert!(!saw_request);
                    assert_locator(&payload, CHECKPOINT);
                    saw_request = true;
                }
                _ => panic!("unexpected client message: {command}"),
            }
        }
        assert!(saw_pong && saw_request);
        send_headers(stream, &[first]);
        request(stream, sha256d(&first));
        assert_snapshot(&server_path, &[first]);
        send_headers(stream, &[]);
    });
    assert_snapshot(&path, &[first]);
}

#[test]
fn mode_and_poll_options_reject_invalid_combinations_before_network_access() {
    let directory = TestDirectory::new("sync");
    let path = directory.file();
    let unreachable = "127.0.0.1:0".parse().unwrap();
    for mode in ["--sync", "--watch"] {
        let output = command(unreachable, None).arg(mode).output().unwrap();
        assert!(!output.status.success());
        let stderr = text(&output.stderr);
        assert!(stderr.contains("--headers-file"), "{stderr}");
        assert!(!stderr.contains("connect:"), "{stderr}");
    }
    for options in [
        vec!["--sync", "--watch"],
        vec!["--sync", "--sync"],
        vec!["--watch", "--watch"],
        vec!["--poll-seconds", "1"],
        vec!["--watch", "--poll-seconds", "0"],
        vec!["--watch", "--poll-seconds", "3601"],
        vec!["--watch", "--poll-seconds", "1", "--poll-seconds", "2"],
    ] {
        let output = command(unreachable, Some(&path))
            .args(options)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = text(&output.stderr);
        assert!(
            !stderr.contains("connect:"),
            "invalid options reached networking: {stderr}"
        );
    }
    assert!(!path.exists());
}
