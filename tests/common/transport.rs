use olivine::{contextual::Profile, hash::sha256d};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub type Row = Vec<&'static str>;

pub fn bytes(text: &str) -> Vec<u8> {
    let text: String = text.split_ascii_whitespace().collect();
    if text == "-" {
        return Vec::new();
    }
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

pub fn fixed<const N: usize>(text: &str) -> [u8; N] {
    bytes(text).try_into().unwrap()
}

pub fn row(fixture: &'static str, id: &str) -> Row {
    let line = fixture
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .find(|line| line.split('\t').next() == Some(id))
        .unwrap_or_else(|| panic!("unknown fixture {id}"));
    line.split('\t').collect()
}

pub fn transport(id: &str) -> Row {
    row(include_str!("../fixtures/transport-frames-v1.tsv"), id)
}

pub fn name(profile: Profile) -> &'static str {
    match profile {
        Profile::Mainnet => "mainnet",
        Profile::Chipnet => "chipnet",
    }
}

// Block acquisition uses the caller's header directly.
#[allow(dead_code)]
pub fn context(profile: Profile) -> Vec<[u8; 80]> {
    let context = match profile {
        Profile::Mainnet => include_str!("../fixtures/mainnet-970882-970892.headers.hex"),
        Profile::Chipnet => include_str!("../fixtures/chipnet-325617-325627.headers.hex"),
    };
    let bytes = bytes(context);
    assert!(bytes.len().is_multiple_of(80));
    bytes.as_chunks::<80>().0.to_vec()
}

// Only the hashing primitive is shared with production. The frame layout and
// network selectors are fixed independently, alongside archived wire fixtures.
fn magic(profile: Profile) -> [u8; 4] {
    match profile {
        Profile::Mainnet => [0xe3, 0xe1, 0xf3, 0xe8],
        Profile::Chipnet => [0xe2, 0xb7, 0xda, 0xaf],
    }
}

fn frame_header(profile: Profile, command: &str, payload: &[u8]) -> [u8; 24] {
    let mut header = [0; 24];
    header[..4].copy_from_slice(&magic(profile));
    header[4..16][..command.len()].copy_from_slice(command.as_bytes());
    header[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    header[20..24].copy_from_slice(&sha256d(payload)[..4]);
    header
}

// The header-only suite sends the prefix and payload separately.
#[allow(dead_code)]
pub fn frame(profile: Profile, command: &str, payload: &[u8]) -> Vec<u8> {
    let mut frame = frame_header(profile, command, payload).to_vec();
    frame.extend_from_slice(payload);
    frame
}

pub fn send(
    stream: &mut TcpStream,
    profile: Profile,
    command: &str,
    payload: &[u8],
) -> io::Result<()> {
    stream.write_all(&frame_header(profile, command, payload))?;
    stream.write_all(payload)
}

pub fn read_frame(stream: &mut TcpStream, profile: Profile, limit: usize) -> io::Result<Vec<u8>> {
    let mut header = [0; 24];
    stream.read_exact(&mut header)?;
    assert_eq!(header[..4], magic(profile));
    let size = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    assert!(
        size <= limit,
        "client message exceeds fixture limit {limit}"
    );
    let mut frame = header.to_vec();
    frame.resize(24 + size, 0);
    stream.read_exact(&mut frame[24..])?;
    assert_eq!(frame[20..24], sha256d(&frame[24..])[..4]);
    Ok(frame)
}

pub fn control(id: &str) -> Row {
    row(include_str!("../fixtures/transport-controls-v1.tsv"), id)
}

pub fn version_payload(
    profile: Profile,
    nonce: [u8; 8],
    template: Option<&str>,
    self_connection: bool,
) -> Vec<u8> {
    let fixture = template
        .map(control)
        .unwrap_or_else(|| transport(&format!("{}-version-peer-fixed", name(profile))));
    let mut version = bytes(fixture[3]);
    let nonce = if self_connection {
        nonce
    } else {
        nonce.map(|byte| !byte)
    };
    version[72..80].copy_from_slice(&nonce);
    version
}

// The block suite checks the client version fields and sends verack explicitly.
#[allow(dead_code)]
pub fn assert_client_version(frame: &[u8], profile: Profile) -> [u8; 8] {
    assert_eq!(&frame[4..16], b"version\0\0\0\0\0");
    let payload = &frame[24..];
    let mut expected = bytes(transport(&format!("{}-version-client-fixed", name(profile)))[3]);
    assert_eq!(payload.len(), 101);
    expected[12..20].copy_from_slice(&payload[12..20]);
    expected[72..80].copy_from_slice(&payload[72..80]);
    assert_eq!(payload, expected);
    payload[72..80].try_into().unwrap()
}

#[allow(dead_code)]
pub fn finish_handshake(stream: &mut TcpStream, profile: Profile, nonce: [u8; 8]) {
    send(
        stream,
        profile,
        "version",
        &version_payload(profile, nonce, None, false),
    )
    .unwrap();
    let verack = bytes(transport(&format!("{}-verack", name(profile)))[4]);
    assert_eq!(read_frame(stream, profile, 4096).unwrap(), verack);
    stream.write_all(&verack).unwrap();
}

pub fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    (listener, address)
}

pub fn accept(listener: &TcpListener, deadline: Instant) -> TcpStream {
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "loopback client did not connect");
                thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("{error}"),
        }
    };
    let timeout = Some(Duration::from_secs(3));
    stream.set_nonblocking(false).unwrap();
    stream.set_nodelay(true).unwrap();
    stream.set_read_timeout(timeout).unwrap();
    stream.set_write_timeout(timeout).unwrap();
    stream
}

// Synchronization retains multiple sessions on the same listener.
#[allow(dead_code)]
pub fn peer(script: impl FnOnce(&mut TcpStream) + Send + 'static) -> (SocketAddr, JoinHandle<()>) {
    let (listener, address) = listener();
    let handle = thread::spawn(move || {
        script(&mut accept(
            &listener,
            Instant::now() + Duration::from_secs(5),
        ));
    });
    (address, handle)
}

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

pub fn temporary_path(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
    ))
}
