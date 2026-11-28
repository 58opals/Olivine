use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

const MAGIC: [u8; 4] = [0xe3, 0xe1, 0xf3, 0xe8];
mod common;
use common::{CHECKPOINT, CHECKPOINT_HEIGHT, CHECKPOINT_TEXT, fixture_bytes, header, sha256d};

// These peers build and inspect the wire bytes independently of the executable.
fn frame(command: &str, payload: &[u8]) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    let mut field = [0; 12];
    field[..command.len()].copy_from_slice(command.as_bytes());
    bytes.extend_from_slice(&field);
    bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&sha256d(payload)[..4]);
    bytes.extend_from_slice(payload);
    bytes
}

fn receive(stream: &mut TcpStream, expected_command: &str) -> Vec<u8> {
    let mut header = [0; 24];
    stream.read_exact(&mut header).unwrap();
    assert_eq!(header[..4], MAGIC);
    let mut command = [0; 12];
    command[..expected_command.len()].copy_from_slice(expected_command.as_bytes());
    assert_eq!(header[4..16], command);
    let length = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    assert!(length <= 1024, "unexpectedly large client message");
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).unwrap();
    assert_eq!(header[20..24], sha256d(&payload)[..4]);
    payload
}

fn send_version(stream: &mut TcpStream) {
    let version = receive(stream, "version");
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
    let our_nonce = u64::from_le_bytes(version[72..80].try_into().unwrap());

    let mut peer_version = 70016_i32.to_le_bytes().to_vec();
    peer_version.extend_from_slice(&0_u64.to_le_bytes());
    peer_version.extend_from_slice(&1_700_000_000_i64.to_le_bytes());
    peer_version.extend_from_slice(&[0; 52]); // Receiving and sending addresses.
    peer_version.extend_from_slice(&(!our_nonce).to_le_bytes());
    peer_version.push(0); // Empty user agent.
    peer_version.extend_from_slice(&44_i32.to_le_bytes());
    peer_version.push(0); // No transaction relay.
    stream.write_all(&frame("version", &peer_version)).unwrap();
    assert!(receive(stream, "verack").is_empty());
}

fn handshake_and_request(stream: &mut TcpStream) {
    send_version(stream);
    // A ping may arrive while the client waits for the peer's verack.
    let nonce = [0x21, 0x43, 0x65, 0x87, 0x09, 0xab, 0xcd, 0xef];
    stream.write_all(&frame("ping", &nonce)).unwrap();
    assert_eq!(receive(stream, "pong"), nonce);
    stream.write_all(&frame("verack", &[])).unwrap();
    let request = receive(stream, "getheaders");
    let mut expected = 70016_i32.to_le_bytes().to_vec();
    expected.push(1);
    expected.extend_from_slice(&CHECKPOINT);
    expected.extend_from_slice(&[0; 32]);
    assert_eq!(
        request, expected,
        "getheaders must use the supplied checkpoint only"
    );
}

fn hash_text(hash: &[u8; 32]) -> String {
    hash.iter()
        .rev()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn run_peer(script: impl FnOnce(&mut TcpStream) + Send + 'static) -> Output {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "client never connected");
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("accept: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        script(&mut stream);
    });
    let output = command(address).output().unwrap();
    server.join().unwrap();
    output
}

fn command(address: SocketAddr) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_olivine"));
    command.args([
        "--peer",
        &address.to_string(),
        "--checkpoint-height",
        &CHECKPOINT_HEIGHT.to_string(),
        "--checkpoint-hash",
        CHECKPOINT_TEXT,
        "--timeout-seconds",
        "1",
    ]);
    command
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn handshake_ping_and_first_linked_batch() {
    let first = header(0);
    let second = header(1);
    let expected_hash = hash_text(&sha256d(&second));
    let output = run_peer(move |stream| {
        handshake_and_request(stream);
        let mut payload = vec![2];
        payload.extend_from_slice(&first);
        payload.push(0);
        payload.extend_from_slice(&second);
        payload.push(0);
        // Fixed checksum and complete frame bytes were generated independently
        // of both client and mock-peer hashing code.
        let expected = fixture_bytes(include_str!("fixtures/headers-970893-970894.hex"));
        assert_eq!(frame("headers", &payload), expected);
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
        stream.write_all(&frame("headers", &[0])).unwrap();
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
        let mut payload = vec![1];
        payload.extend_from_slice(&{
            let mut bytes = header(0);
            bytes[4] ^= 1;
            bytes
        });
        payload.push(0);
        stream.write_all(&frame("headers", &payload)).unwrap();
    });
    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    assert!(stderr.contains("headers download"), "{stderr}");
    assert!(stderr.contains("diverges"), "{stderr}");
    assert!(!text(&output.stdout).contains("Received 1 linked headers"));
}

#[test]
fn peer_version_without_verack_is_not_a_successful_handshake() {
    let output = run_peer(send_version);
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
    let incomplete = command().args(["--peer", "127.0.0.1:0"]).output().unwrap();
    fs::remove_dir(home).expect("discovery must not create wallet or headers files");

    assert!(bare.status.success());
    assert!(bare.stderr.is_empty());
    assert!(help.status.success());
    assert!(help.stderr.is_empty());
    assert!(short_help.status.success());
    assert!(short_help.stderr.is_empty());
    assert_eq!(short_help.stdout, help.stdout);

    let setup = text(&bare.stdout);
    assert!(setup.lines().count() <= 18);
    assert!(setup.lines().all(|line| line.chars().count() <= 80));
    assert!(setup.contains("macOS: olivine setup onboard"));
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
