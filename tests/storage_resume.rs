use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAGIC: [u8; 4] = [0xe3, 0xe1, 0xf3, 0xe8];
mod common;
use common::{CHECKPOINT, CHECKPOINT_HEIGHT, CHECKPOINT_TEXT, fixture_bytes, header, sha256d};
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct StoreDirectory(PathBuf);

impl StoreDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "olivine-storage-test-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn file(&self) -> PathBuf {
        self.0.join("headers.dat")
    }
}

impl Drop for StoreDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Scripted peers and file inspection use their own wire/storage encoding.
// Generic checksums use the local hash; fixed fixtures verify independent bytes.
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

fn receive(stream: &mut TcpStream, expected: &str) -> Vec<u8> {
    let mut header = [0; 24];
    stream.read_exact(&mut header).unwrap();
    assert_eq!(header[..4], MAGIC);
    let mut command = [0; 12];
    command[..expected.len()].copy_from_slice(expected.as_bytes());
    assert_eq!(header[4..16], command);
    let length = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    assert!(length <= 1024, "unexpectedly large client message");
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).unwrap();
    assert_eq!(header[20..24], sha256d(&payload)[..4]);
    payload
}

fn handshake_and_request(stream: &mut TcpStream, expected_height: u32, expected_hash: [u8; 32]) {
    let version = receive(stream, "version");
    assert_eq!(version[..4], 70016_i32.to_le_bytes());
    let user_agent_length = version[80] as usize;
    assert!(user_agent_length < 253);
    assert_eq!(
        version[81 + user_agent_length..85 + user_agent_length],
        (expected_height as i32).to_le_bytes(),
        "restart must advertise the stored height",
    );
    let our_nonce = u64::from_le_bytes(version[72..80].try_into().unwrap());
    let mut peer_version = 70016_i32.to_le_bytes().to_vec();
    peer_version.extend_from_slice(&0_u64.to_le_bytes());
    peer_version.extend_from_slice(&1_700_000_000_i64.to_le_bytes());
    peer_version.extend_from_slice(&[0; 52]);
    peer_version.extend_from_slice(&(!our_nonce).to_le_bytes());
    peer_version.push(0);
    peer_version.extend_from_slice(&100_i32.to_le_bytes());
    peer_version.push(0);
    stream.write_all(&frame("version", &peer_version)).unwrap();
    assert!(receive(stream, "verack").is_empty());
    stream.write_all(&frame("verack", &[])).unwrap();
    let mut expected = 70016_i32.to_le_bytes().to_vec();
    expected.push(1);
    expected.extend_from_slice(&expected_hash);
    expected.extend_from_slice(&[0; 32]);
    assert_eq!(
        receive(stream, "getheaders"),
        expected,
        "restart must request from the stored tip"
    );
}

fn send_headers(stream: &mut TcpStream, headers: &[[u8; 80]]) {
    assert!(headers.len() < 253);
    let mut payload = vec![headers.len() as u8];
    for header in headers {
        payload.extend_from_slice(header);
        payload.push(0);
    }
    stream.write_all(&frame("headers", &payload)).unwrap();
}

fn digest(header: &[u8; 80]) -> [u8; 32] {
    sha256d(header)
}

fn hash_text(hash: &[u8; 32]) -> String {
    hash.iter()
        .rev()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn command(address: SocketAddr, path: &Path, checkpoint_height: u32) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_olivine"));
    command.args([
        "--peer",
        &address.to_string(),
        "--checkpoint-height",
        &checkpoint_height.to_string(),
        "--checkpoint-hash",
        CHECKPOINT_TEXT,
        "--timeout-seconds",
        "1",
        "--headers-file",
    ]);
    command.arg(path);
    command
}

fn run_peer(path: &Path, script: impl FnOnce(&mut TcpStream) + Send + 'static) -> Output {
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
    let output = command(address, path, CHECKPOINT_HEIGHT).output().unwrap();
    server.join().unwrap();
    output
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn assert_stored(path: &Path, headers: &[[u8; 80]]) {
    let bytes = fs::read(path).unwrap();
    assert_eq!(bytes.len(), 56 + 80 * headers.len() + 32);
    assert_eq!(&bytes[..8], b"OLIVHDR1");
    assert_eq!(bytes[8..12], MAGIC);
    assert_eq!(bytes[12..16], CHECKPOINT_HEIGHT.to_le_bytes());
    assert_eq!(bytes[16..48], CHECKPOINT);
    assert_eq!(bytes[48..56], (headers.len() as u64).to_le_bytes());
    for (stored, expected) in bytes[56..bytes.len() - 32]
        .as_chunks::<80>()
        .0
        .iter()
        .zip(headers)
    {
        assert_eq!(stored, expected);
    }
    assert_eq!(
        bytes[bytes.len() - 32..],
        sha256d(&bytes[..bytes.len() - 32]),
    );
}

fn seed_one(path: &Path) -> [u8; 80] {
    let first = header(0);
    let output = run_peer(path, move |stream| {
        handshake_and_request(stream, CHECKPOINT_HEIGHT, CHECKPOINT);
        send_headers(stream, &[first]);
    });
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_stored(path, &[first]);
    first
}

#[test]
fn separate_runs_resume_without_lost_or_duplicate_headers() {
    let directory = StoreDirectory::new();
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
        hash_text(&digest(&second))
    )));
    assert_stored(&path, &[first, second]);
    // Match the complete pre-existing OLIVHDR1 contract, including its fixed
    // independently generated checksum. The next run resumes these exact bytes.
    assert_eq!(
        fs::read(&path).unwrap(),
        fixture_bytes(include_str!("fixtures/olivhdr1-970893-970894.hex"))
    );

    let output = run_peer(&path, move |stream| {
        handshake_and_request(stream, CHECKPOINT_HEIGHT + 2, digest(&second));
        send_headers(stream, &[third]);
    });
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains(&format!(
        "Stored 3 headers; height 970895 hash {}",
        hash_text(&digest(&third))
    )));
    assert_stored(&path, &[first, second, third]);

    let before_empty = fs::read(&path).unwrap();
    let output = run_peer(&path, move |stream| {
        handshake_and_request(stream, CHECKPOINT_HEIGHT + 3, digest(&third));
        send_headers(stream, &[]);
    });
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains("Stored 3 headers; height 970895 hash"));
    assert_eq!(fs::read(&path).unwrap(), before_empty);
}

#[test]
fn divergence_preserves_the_previous_store() {
    let directory = StoreDirectory::new();
    let path = directory.file();
    let first = seed_one(&path);
    let before = fs::read(&path).unwrap();
    let output = run_peer(&path, move |stream| {
        handshake_and_request(stream, CHECKPOINT_HEIGHT + 1, digest(&first));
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
    let directory = StoreDirectory::new();
    let path = directory.file();
    let first = seed_one(&path);
    let before = fs::read(&path).unwrap();
    let second = header(1);
    let mut third = header(2);
    third[76] ^= 1;
    let output = run_peer(&path, move |stream| {
        handshake_and_request(stream, CHECKPOINT_HEIGHT + 1, digest(&first));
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
    let directory = StoreDirectory::new();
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

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let output = command(listener.local_addr().unwrap(), &path, CHECKPOINT_HEIGHT)
        .output()
        .unwrap();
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
    let directory = StoreDirectory::new();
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
    let directory = StoreDirectory::new();
    let path = directory.file();
    let first = seed_one(&path);
    let before = fs::read(&path).unwrap();
    let output = run_peer(&path, move |stream| {
        handshake_and_request(stream, CHECKPOINT_HEIGHT + 1, digest(&first));
        let next = header(1);
        let mut payload = vec![1];
        payload.extend_from_slice(&next);
        payload.push(0);
        let bytes = frame("headers", &payload);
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
