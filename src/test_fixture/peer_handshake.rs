//! Loopback responders for recorded synchronization and relay tests.

use crate::{contextual::Profile, peer::wire};
use std::{
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
    time::Duration,
};

pub(crate) fn expect_control(
    stream: &mut TcpStream,
    profile: Profile,
    budget: &mut u64,
    command: &str,
) -> Vec<u8> {
    let frame = wire::read_header(stream, profile, budget).unwrap();
    assert_eq!(frame.command(), command);
    wire::read_control_payload(stream, &frame).unwrap()
}

pub(crate) fn standard_handshake(stream: &mut TcpStream, profile: Profile, budget: &mut u64) {
    let client = expect_control(stream, profile, budget, "version");
    let nonce = u64::from_le_bytes(client[72..80].try_into().unwrap());
    let mut version = wire::encode_version(!nonce, 0);
    version[4..12].copy_from_slice(&1u64.to_le_bytes());
    wire::write_message(stream, profile, "version", &version).unwrap();
    assert!(expect_control(stream, profile, budget, "verack").is_empty());
    wire::write_message(stream, profile, "verack", &[]).unwrap();
}

pub(crate) fn relay_peer(profile: Profile) -> (SocketAddr, thread::JoinHandle<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let timeout = Some(Duration::from_secs(3));
        stream.set_read_timeout(timeout).unwrap();
        stream.set_write_timeout(timeout).unwrap();
        standard_handshake(&mut stream, profile, &mut (2 * 1024 * 1024));
        stream
    });
    (address, server)
}
