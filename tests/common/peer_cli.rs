use std::{
    io,
    net::{SocketAddr, TcpListener, TcpStream},
    process::Command,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::common::CHECKPOINT_TEXT;

pub fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    (listener, address)
}

pub fn accept(
    listener: &TcpListener,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> TcpStream {
    let deadline = Instant::now() + connect_timeout;
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "client never connected");
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("accept: {error}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(io_timeout)).unwrap();
    stream.set_write_timeout(Some(io_timeout)).unwrap();
    stream
}

// reconnect accepts multiple sessions on its own listener.
#[allow(dead_code)]
pub fn scripted_peer(
    connect_timeout: Duration,
    io_timeout: Duration,
    script: impl FnOnce(&mut TcpStream) + Send + 'static,
) -> (SocketAddr, JoinHandle<()>) {
    let (listener, address) = listener();
    let server = thread::spawn(move || script(&mut accept(&listener, connect_timeout, io_timeout)));
    (address, server)
}

pub fn headers_command(
    address: SocketAddr,
    checkpoint_height: u32,
    timeout_seconds: u32,
) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_olivine"));
    command.args([
        "--peer",
        &address.to_string(),
        "--checkpoint-height",
        &checkpoint_height.to_string(),
        "--checkpoint-hash",
        CHECKPOINT_TEXT,
        "--timeout-seconds",
        &timeout_seconds.to_string(),
    ]);
    command
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
