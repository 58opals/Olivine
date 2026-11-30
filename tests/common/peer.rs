use std::{
    io::{Read, Write},
    net::TcpStream,
};

use crate::common::sha256d;

pub const MAGIC: [u8; 4] = [0xe3, 0xe1, 0xf3, 0xe8];

// Scripted peers encode wire bytes independently of the client codec.
fn command_field(command: &str) -> [u8; 12] {
    let mut field = [0; 12];
    field[..command.len()].copy_from_slice(command.as_bytes());
    field
}

pub fn frame(command: &str, payload: &[u8]) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend_from_slice(&command_field(command));
    bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&sha256d(payload)[..4]);
    bytes.extend_from_slice(payload);
    bytes
}

pub fn read_header(stream: &mut TcpStream) -> [u8; 24] {
    let mut header = [0; 24];
    stream.read_exact(&mut header).unwrap();
    assert_eq!(header[..4], MAGIC);
    header
}

pub fn read_payload(stream: &mut TcpStream, header: &[u8; 24]) -> Vec<u8> {
    let length = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    assert!(length <= 1024, "unexpectedly large client message");
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).unwrap();
    assert_eq!(header[20..24], sha256d(&payload)[..4]);
    payload
}

pub fn expect(stream: &mut TcpStream, command: &str) -> Vec<u8> {
    let header = read_header(stream);
    assert_eq!(header[4..16], command_field(command));
    read_payload(stream, &header)
}

// first_download checks the handshake in separate steps, including a ping.
#[allow(dead_code)]
pub fn handshake(stream: &mut TcpStream, height: u32) {
    let version = expect(stream, "version");
    assert_eq!(version[..4], 70016_i32.to_le_bytes());
    let user_agent_length = version[80] as usize;
    assert!(user_agent_length < 253);
    assert_eq!(
        version[81 + user_agent_length..85 + user_agent_length],
        (height as i32).to_le_bytes(),
        "client must advertise its current header height"
    );
    send_version(stream, &version, 100);
    stream.write_all(&frame("verack", &[])).unwrap();
}

pub fn send_version(stream: &mut TcpStream, client_version: &[u8], height: i32) {
    let nonce = u64::from_le_bytes(client_version[72..80].try_into().unwrap());
    let mut payload = 70016_i32.to_le_bytes().to_vec();
    payload.extend_from_slice(&0_u64.to_le_bytes());
    payload.extend_from_slice(&1_700_000_000_i64.to_le_bytes());
    payload.extend_from_slice(&[0; 52]);
    payload.extend_from_slice(&(!nonce).to_le_bytes());
    payload.push(0);
    payload.extend_from_slice(&height.to_le_bytes());
    payload.push(0);
    stream.write_all(&frame("version", &payload)).unwrap();
    assert!(expect(stream, "verack").is_empty());
}

pub fn assert_locator(payload: &[u8], hash: [u8; 32]) {
    let mut expected = 70016_i32.to_le_bytes().to_vec();
    expected.push(1);
    expected.extend_from_slice(&hash);
    expected.extend_from_slice(&[0; 32]);
    assert_eq!(
        payload, expected,
        "client must request from the current tip"
    );
}

pub fn request(stream: &mut TcpStream, hash: [u8; 32]) {
    assert_locator(&expect(stream, "getheaders"), hash);
}

pub fn headers_frame(headers: &[[u8; 80]]) -> Vec<u8> {
    assert!(headers.len() < 253);
    let mut payload = vec![headers.len() as u8];
    for header in headers {
        payload.extend_from_slice(header);
        payload.push(0);
    }
    frame("headers", &payload)
}

pub fn send_headers(stream: &mut TcpStream, headers: &[[u8; 80]]) {
    stream.write_all(&headers_frame(headers)).unwrap();
}
