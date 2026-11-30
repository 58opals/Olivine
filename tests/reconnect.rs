use std::{
    fs,
    io::Write,
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    process::{Command, Output},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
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

use common::{CHECKPOINT, CHECKPOINT_HEIGHT, header, sha256d};
use header_store::{TestDirectory, assert_snapshot};
use peer::{frame, handshake, headers_frame, request, send_headers};
use peer_cli::{headers_command, listener, text};
use process::Process;

const PROCESS_TIMEOUT: Duration = Duration::from_secs(20);

fn accept(listener: &TcpListener) -> TcpStream {
    peer_cli::accept(listener, Duration::from_secs(10), Duration::from_secs(5))
}

fn command(address: SocketAddr, path: &Path, mode: Option<&str>) -> Command {
    let mut command = headers_command(address, CHECKPOINT_HEIGHT, 2);
    command.arg("--headers-file").arg(path);
    if let Some(mode) = mode {
        command.arg(mode);
    }
    command
}

#[test]
fn reconnects_to_the_same_endpoint_from_the_last_durable_batch() {
    let directory = TestDirectory::new("reconnect");
    let path = directory.file();
    let server_path = path.clone();
    let first = header(0);
    let second = header(1);
    let (listener, address) = listener();
    let server = thread::spawn(move || {
        {
            let mut stream = accept(&listener);
            handshake(&mut stream, CHECKPOINT_HEIGHT);
            request(&mut stream, CHECKPOINT);
            send_headers(&mut stream, &[first]);
            request(&mut stream, sha256d(&first));
            assert_snapshot(&server_path, &[first]);
        }
        let mut stream = accept(&listener);
        handshake(&mut stream, CHECKPOINT_HEIGHT + 1);
        request(&mut stream, sha256d(&first));
        send_headers(&mut stream, &[second]);
        request(&mut stream, sha256d(&second));
        send_headers(&mut stream, &[]);
    });
    let output = Process::spawn(&mut command(address, &path, Some("--sync"))).wait(PROCESS_TIMEOUT);
    server.join().unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("retry 1/3"));
    assert!(text(&output.stdout).contains("Caught up with peer; height 970894 hash"));
    assert_snapshot(&path, &[first, second]);
}

#[test]
fn interrupted_frame_retries_from_committed_progress_without_duplicates() {
    let directory = TestDirectory::new("reconnect");
    let path = directory.file();
    let server_path = path.clone();
    let first = header(0);
    let second = header(1);
    let (listener, address) = listener();
    let server = thread::spawn(move || {
        let before;
        {
            let mut stream = accept(&listener);
            handshake(&mut stream, CHECKPOINT_HEIGHT);
            request(&mut stream, CHECKPOINT);
            send_headers(&mut stream, &[first]);
            request(&mut stream, sha256d(&first));
            before = fs::read(&server_path).unwrap();
            stream
                .write_all(&headers_frame(&[second])[..24 + 40])
                .unwrap();
        }
        let mut stream = accept(&listener);
        assert_eq!(fs::read(&server_path).unwrap(), before);
        handshake(&mut stream, CHECKPOINT_HEIGHT + 1);
        request(&mut stream, sha256d(&first));
        send_headers(&mut stream, &[second]);
        request(&mut stream, sha256d(&second));
        send_headers(&mut stream, &[]);
    });
    let output = Process::spawn(&mut command(address, &path, Some("--sync"))).wait(PROCESS_TIMEOUT);
    server.join().unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("retry 1/3"));
    assert_snapshot(&path, &[first, second]);
}

#[test]
fn watch_reconnects_after_an_idle_disconnect_and_detects_the_next_header() {
    let directory = TestDirectory::new("reconnect");
    let path = directory.file();
    let server_path = path.clone();
    let first = header(0);
    let second = header(1);
    let (listener, address) = listener();
    let (done_tx, done_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        {
            let mut stream = accept(&listener);
            handshake(&mut stream, CHECKPOINT_HEIGHT);
            request(&mut stream, CHECKPOINT);
            send_headers(&mut stream, &[first]);
            request(&mut stream, sha256d(&first));
            send_headers(&mut stream, &[]);
        }
        let mut stream = accept(&listener);
        handshake(&mut stream, CHECKPOINT_HEIGHT + 1);
        request(&mut stream, sha256d(&first));
        send_headers(&mut stream, &[second]);
        request(&mut stream, sha256d(&second));
        assert_snapshot(&server_path, &[first, second]);
        send_headers(&mut stream, &[]);
        done_tx.send(()).unwrap();
        stop_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    });
    let process =
        Process::spawn(command(address, &path, Some("--watch")).args(["--poll-seconds", "1"]));
    done_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let output = process.stop();
    stop_tx.send(()).unwrap();
    server.join().unwrap();
    assert!(text(&output.stderr).contains("retry 1/3"));
    assert!(text(&output.stdout).contains("Stored 2 headers; height 970894 hash"));
    assert_snapshot(&path, &[first, second]);
}

fn assert_no_reconnect(mode: Option<&str>, response: Option<Vec<u8>>) -> Output {
    let directory = TestDirectory::new("reconnect");
    let path = directory.file();
    let (listener, address) = listener();
    let (done_tx, done_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        {
            let mut stream = accept(&listener);
            handshake(&mut stream, CHECKPOINT_HEIGHT);
            request(&mut stream, CHECKPOINT);
            if let Some(bytes) = response {
                stream.write_all(&bytes).unwrap();
            }
        }
        // Keep accepting on the configured endpoint until the process exits;
        // closing the listener here would conceal unwanted retry attempts.
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match listener.accept() {
                Ok(_) => panic!("fatal failure unexpectedly opened a second connection"),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("accept: {error}"),
            }
            if done_rx.try_recv().is_ok() {
                return;
            }
            assert!(Instant::now() < deadline, "fatal failure did not stop");
            thread::sleep(Duration::from_millis(10));
        }
    });
    let output = Process::spawn(&mut command(address, &path, mode)).wait(PROCESS_TIMEOUT);
    let _ = done_tx.send(());
    server.join().unwrap();
    assert!(!output.status.success());
    assert!(
        !text(&output.stderr).contains("retry "),
        "{}",
        text(&output.stderr)
    );
    assert!(!path.exists(), "failed first batch must not be stored");
    output
}

#[test]
fn protocol_checksum_and_chain_failures_are_fatal_and_one_batch_remains_fail_fast() {
    let malformed = frame("headers", &[0xfd, 0, 0]); // Noncanonical CompactSize.
    let mut bad_checksum = headers_frame(&[]);
    bad_checksum[20] ^= 1;
    let divergent = headers_frame(&[{
        let mut bytes = header(0);
        bytes[4] ^= 1;
        bytes
    }]);
    for response in [malformed, bad_checksum, divergent] {
        assert_no_reconnect(Some("--sync"), Some(response));
    }
    // The original one-batch command still stops on a transport EOF.
    assert_no_reconnect(None, None);
}

#[test]
fn invalid_proof_of_work_is_fatal_for_sync_and_watch() {
    // The preceding hash and nBits remain valid: only the mined nonce changes.
    // Complete framing and a valid checksum must not turn this into a retry.
    let mut unmined = header(0);
    unmined[76] ^= 1;
    for mode in ["--sync", "--watch"] {
        let output = assert_no_reconnect(Some(mode), Some(headers_frame(&[unmined])));
        let stderr = text(&output.stderr);
        assert!(stderr.contains("proof of work"), "{stderr}");
    }
}

#[test]
fn retry_budget_is_bounded_and_does_not_reset_when_progress_is_saved() {
    let directory = TestDirectory::new("reconnect");
    let path = directory.file();
    let server_path = path.clone();
    let (listener, address) = listener();
    let (done_tx, done_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let mut headers = Vec::new();
        let mut previous = CHECKPOINT;
        let mut attempts = Vec::new();
        for attempt in 0..4 {
            let mut stream = accept(&listener);
            attempts.push(Instant::now());
            handshake(&mut stream, CHECKPOINT_HEIGHT + attempt);
            request(&mut stream, previous);
            let next = header(attempt as usize);
            headers.push(next);
            send_headers(&mut stream, &[next]);
            previous = sha256d(&next);
            request(&mut stream, previous);
            assert_snapshot(&server_path, &headers);
            // Every connection makes progress and then loses its transport.
        }
        for (pair, minimum) in attempts.array_windows::<2>().zip([900, 1800, 3600]) {
            assert!(
                pair[1].duration_since(pair[0]) >= Duration::from_millis(minimum),
                "reconnect skipped its backoff"
            );
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match listener.accept() {
                Ok(_) => panic!("retry budget allowed a fifth connection"),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("accept: {error}"),
            }
            if done_rx.try_recv().is_ok() {
                return headers;
            }
            assert!(
                Instant::now() < deadline,
                "exhausted retry budget did not stop"
            );
            thread::sleep(Duration::from_millis(10));
        }
    });
    let output = Process::spawn(&mut command(address, &path, Some("--sync"))).wait(PROCESS_TIMEOUT);
    let _ = done_tx.send(());
    let headers = server.join().unwrap();
    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    for retry in ["retry 1/3", "retry 2/3", "retry 3/3"] {
        assert!(stderr.contains(retry), "{stderr}");
    }
    assert!(
        stderr.contains("retry budget exhausted after 3 retries"),
        "{stderr}"
    );
    assert_snapshot(&path, &headers);
    assert!(text(&output.stdout).contains("Stored 4 headers; height 970896 hash"));
}
