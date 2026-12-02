//! HTTPS requests for the TLS 1.3 ECDSA DNS profile.

mod aes_gcm;
mod cert;
mod ecdsa;
mod hello;
mod http;
mod path;
mod post_handshake;
mod proxy;
mod schedule;
mod wire;
pub(crate) mod x25519;

#[cfg(target_os = "linux")]
pub(super) use cert::{Der, anchor_subject};

use std::{
    fs::File,
    io::{self, Read},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{
        OnceLock,
        mpsc::{RecvTimeoutError, SyncSender, TrySendError, channel, sync_channel},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::hash::sha256;

use super::{
    Endpoint, Failure, Response,
    post::{Body, Cancellation, SocketRegistration},
};
use hello::{KeyShare, Suite};
use post_handshake::{KEY_UPDATE_ACK, KeyUpdate, KeyUpdateError, PostHandshake};
use wire::{APPLICATION, Cipher, HANDSHAKE, HandshakeQueue, RECORD_PLAINTEXT, Wire, time_left};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ADDRESSES: usize = 16;
const USER_AGENT: &str = concat!("Olivine/", env!("CARGO_PKG_VERSION"));

struct Request<'a> {
    name: &'a str,
    port: u16,
    target: String,
}

impl<'a> Request<'a> {
    fn parse(endpoint: &'a Endpoint) -> io::Result<Self> {
        fn invalid() -> io::Error {
            io::Error::new(io::ErrorKind::InvalidInput, "unsupported HTTPS endpoint")
        }

        let rest = endpoint
            .as_str()
            .strip_prefix("https://")
            .ok_or_else(invalid)?;
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, target) = rest.split_at(end);
        let (name, port) = if let Some((name, port)) = authority.split_once(':') {
            (name, port.parse::<u16>().map_err(|_| invalid())?)
        } else {
            (authority, 443)
        };
        if port == 0 || !path::valid_dns_name(name) {
            return Err(invalid());
        }
        let target = if target.starts_with('/') {
            target.to_owned()
        } else {
            format!("/{target}")
        };
        if !origin_form(&target) {
            return Err(invalid());
        }
        Ok(Self { name, port, target })
    }

    fn authority(&self) -> String {
        if self.port == 443 {
            self.name.to_owned()
        } else {
            format!("{}:{}", self.name, self.port)
        }
    }
}

fn origin_form(path: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") {
        return false;
    }
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            if !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !byte.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?".contains(&byte) {
            return false;
        }
    }
    true
}

struct Lookup {
    name: String,
    port: u16,
    deadline: Instant,
    result: std::sync::mpsc::Sender<io::Result<Vec<SocketAddr>>>,
}

// The system resolver may block beyond a caller deadline. Limit it to one
// active request and one pending request, and drop expired queued work.
fn resolver() -> io::Result<&'static SyncSender<Lookup>> {
    static RESOLVER: OnceLock<LockState> = OnceLock::new();
    type LockState = io::Result<SyncSender<Lookup>>;
    RESOLVER
        .get_or_init(|| {
            let (sender, receiver) = sync_channel::<Lookup>(1);
            thread::Builder::new()
                .name("https-resolver".into())
                .spawn(move || {
                    for job in receiver {
                        let outcome = time_left(job.deadline).and_then(|_| {
                            (job.name.as_str(), job.port)
                                .to_socket_addrs()
                                .map(|resolved| resolved.take(MAX_ADDRESSES).collect())
                        });
                        let _ = job.result.send(outcome);
                    }
                })?;
            Ok(sender)
        })
        .as_ref()
        .map_err(|error| io::Error::new(error.kind(), "could not start HTTPS resolver"))
}

pub(crate) fn resolve(name: &str, port: u16, deadline: Instant) -> io::Result<Vec<SocketAddr>> {
    time_left(deadline)?;
    let (sender, receiver) = channel();
    resolver()?
        .try_send(Lookup {
            name: name.to_owned(),
            port,
            deadline,
            result: sender,
        })
        .map_err(|error| match error {
            TrySendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "HTTPS resolver busy")
            }
            TrySendError::Disconnected(_) => io::Error::other("HTTPS resolver unavailable"),
        })?;
    receiver
        .recv_timeout(time_left(deadline)?)
        .map_err(|error| match error {
            RecvTimeoutError::Timeout => {
                io::Error::new(io::ErrorKind::TimedOut, "HTTPS name resolution timed out")
            }
            RecvTimeoutError::Disconnected => io::Error::other("HTTPS resolver unavailable"),
        })?
}

enum ConnectError {
    Timeout(SocketAddr, io::Error),
    Failed(io::Error),
}

#[derive(Clone, Copy)]
enum Transfer<'a> {
    Read(Option<&'a Cancellation>),
    Submission(&'a Cancellation),
}

impl<'a> Transfer<'a> {
    fn cancellation(self) -> Option<&'a Cancellation> {
        match self {
            Self::Read(cancellation) => cancellation,
            Self::Submission(cancellation) => Some(cancellation),
        }
    }
}

fn connect_attempt(
    addresses: &[SocketAddr],
    deadline: Instant,
    cancellation: Option<&Cancellation>,
) -> std::result::Result<TcpStream, ConnectError> {
    let mut last = io::Error::new(
        io::ErrorKind::NotFound,
        "HTTPS name resolved to no addresses",
    );
    for address in addresses {
        if let Some(cancellation) = cancellation {
            cancellation.check().map_err(ConnectError::Failed)?;
        }
        let left = time_left(deadline).map_err(ConnectError::Failed)?;
        match TcpStream::connect_timeout(address, left) {
            Ok(stream) => return Ok(stream),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                return Err(ConnectError::Timeout(*address, error));
            }
            Err(error) => last = error,
        }
    }
    Err(ConnectError::Failed(last))
}

fn connect(
    name: &str,
    port: u16,
    deadline: Instant,
    transfer: Transfer<'_>,
) -> io::Result<TcpStream> {
    let setup_deadline = deadline.min(Instant::now() + CONNECT_TIMEOUT);
    let addresses = resolve(name, port, setup_deadline)?;
    time_left(setup_deadline)?;
    if let Transfer::Submission(cancellation) = transfer {
        cancellation.check()?;
        let address = addresses.first().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "HTTPS name resolved to no addresses",
            )
        })?;
        return TcpStream::connect_timeout(address, time_left(setup_deadline)?);
    }
    let cancellation = transfer.cancellation();
    match connect_attempt(&addresses, setup_deadline, cancellation) {
        // A chain-data GET can retry a TCP timeout before any usable stream.
        Err(ConnectError::Timeout(address, _)) if deadline > Instant::now() => {
            if let Some(cancellation) = cancellation {
                cancellation.check()?;
            }
            let left = time_left(deadline)?.min(CONNECT_TIMEOUT);
            TcpStream::connect_timeout(&address, left)
        }
        Err(ConnectError::Timeout(_, error) | ConnectError::Failed(error)) => Err(error),
        Ok(stream) => Ok(stream),
    }
}

pub(super) fn get(
    endpoint: &Endpoint,
    max_body: usize,
    deadline: Instant,
    cancellation: Option<&Cancellation>,
) -> io::Result<Vec<u8>> {
    time_left(deadline)?;
    if max_body > http::MAX_BODY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTPS body limit exceeds maximum",
        ));
    }
    let request = Request::parse(endpoint)?;
    let (connection, _socket) =
        authenticate(&request, deadline, Transfer::Read(cancellation), None)?;
    connection.get(&request, max_body).map_err(io_error)
}

pub(super) fn get_header_redirect(
    endpoint: &Endpoint,
    deadline: Instant,
    cancellation: &Cancellation,
) -> io::Result<String> {
    let request = Request::parse(endpoint)?;
    let (mut connection, _socket) =
        authenticate(&request, deadline, Transfer::Read(Some(cancellation)), None)?;
    connection.send_get(&request).map_err(io_error)?;
    connection
        .receive_response(http::Response::redirect())
        .and_then(http::Response::into_location)
        .map_err(io_error)
}

pub(super) fn post(
    endpoint: &Endpoint,
    max_body: usize,
    deadline: Instant,
    cancellation: &Cancellation,
    await_body: impl FnOnce() -> io::Result<Body>,
) -> io::Result<Response> {
    let request = Request::parse(endpoint)?;
    let (connection, _socket) =
        authenticate(&request, deadline, Transfer::Submission(cancellation), None)?;
    let body = await_body()?;
    cancellation.check()?;
    let body = connection
        .post(&request, body, max_body)
        .map_err(io_error)?;
    Ok(Response { status: 200, body })
}

pub(super) fn validate_pairing_configuration(
    endpoint: &Endpoint,
    ca: Option<&[u8]>,
) -> io::Result<()> {
    Request::parse(endpoint)?;
    if let Some(der) = ca {
        let anchor = cert::Certificate::parse(der).map_err(certificate_error)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(certificate_error)?
            .as_secs();
        if !anchor.ca
            || !anchor.key_cert_sign
            || anchor.server_auth == Some(false)
            || anchor.issuer != anchor.subject
            || !(anchor.not_before..=anchor.not_after).contains(&now)
            || !anchor.is_signed_by(&anchor)
        {
            return Err(certificate_error("unsupported HTTPS pairing CA"));
        }
    } else {
        super::trust::load().map_err(|error| Failure::PlatformTrust.attach(error))?;
    }
    Ok(())
}

pub(super) fn pairing_delivery(
    endpoint: &Endpoint,
    ca: Option<&[u8]>,
    body: Option<&[u8]>,
    max_response: usize,
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let request = Request::parse(endpoint)?;
    let cancellation = Cancellation::default();
    let transfer = if body.is_some() {
        Transfer::Submission(&cancellation)
    } else {
        Transfer::Read(None)
    };
    let (connection, _socket) = authenticate(&request, deadline, transfer, ca)?;
    match body {
        Some(body) => connection.post_pairing(&request, body),
        None => connection.get(&request, max_response),
    }
    .map_err(io_error)
}

pub(super) fn pairing_lookup(
    endpoint: &Endpoint,
    ca: Option<&[u8]>,
    max_response: usize,
    deadline: Instant,
) -> io::Result<Option<Vec<u8>>> {
    let request = Request::parse(endpoint)?;
    let (mut connection, _socket) = authenticate(&request, deadline, Transfer::Read(None), ca)?;
    connection.send_get(&request).map_err(io_error)?;
    connection
        .receive_response(http::Response::pairing_lookup(max_response))
        .and_then(http::Response::into_pairing_record)
        .map_err(io_error)
}

fn authenticate<'a>(
    request: &Request<'_>,
    deadline: Instant,
    transfer: Transfer<'a>,
    ca: Option<&[u8]>,
) -> io::Result<(Authenticated, Option<SocketRegistration<'a>>)> {
    time_left(deadline)?;
    let proxy = proxy::selected(request.name, |name| std::env::var_os(name))?;
    let roots = match ca {
        Some(ca) => {
            // A pairing-only root is already pinned by local configuration.
            // Reject malformed DER before opening a connection; the ordinary
            // TLS path checks CA authority, validity and the server DNS name.
            cert::Certificate::parse(ca).map_err(certificate_error)?;
            vec![ca.to_vec()]
        }
        None => super::trust::load().map_err(|error| Failure::PlatformTrust.attach(error))?,
    };
    let cancellation = transfer.cancellation();
    if let Some(cancellation) = cancellation {
        cancellation.check()?;
    }
    let (name, port) = proxy
        .as_ref()
        .map_or((request.name, request.port), |proxy| {
            (&proxy.name, proxy.port)
        });
    let mut stream = connect(name, port, deadline, transfer).map_err(|error| {
        let reason = if proxy.is_some() {
            Failure::ProxyTimeout
        } else {
            Failure::ConnectionTimeout
        };
        classify_timeout(error, reason, false)
    })?;
    let socket = cancellation
        .map(|cancellation| cancellation.register(&stream))
        .transpose()?;
    if proxy.is_some() {
        proxy::establish(&mut stream, request.name, request.port, deadline)
            .map_err(|error| classify_timeout(error, Failure::ProxyTimeout, true))?;
    }
    let connection = negotiate(Wire::new(stream, deadline), request.name)
        .and_then(|negotiated| negotiated.authenticate(request.name, &roots))
        .map_err(io_error)
        .map_err(|error| classify_timeout(error, Failure::ConnectionTimeout, true))?;
    Ok((connection, socket))
}

fn classify_timeout(error: io::Error, reason: Failure, blocking_socket: bool) -> io::Error {
    // Blocking socket I/O can report an expired read or write timeout as WouldBlock.
    // The resolver uses WouldBlock for queue contention before there is a socket.
    if error.kind() == io::ErrorKind::TimedOut
        || (blocking_socket && error.kind() == io::ErrorKind::WouldBlock)
    {
        reason.attach(error)
    } else {
        error
    }
}

fn certificate_error(cause: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    Failure::CertificateVerification.attach(io_error(cause.into()))
}

fn io_error(error: Box<dyn std::error::Error + Send + Sync>) -> io::Error {
    match error.downcast::<io::Error>() {
        Ok(error) => *error,
        Err(error) => io::Error::new(io::ErrorKind::InvalidData, error),
    }
}

struct Secret([u8; 32]);

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

struct Negotiated {
    wire: Wire,
    transcript: Vec<u8>,
    schedule: schedule::Handshake,
    suite: Suite,
}

fn negotiate(mut wire: Wire, name: &str) -> Result<Negotiated> {
    let mut x25519_secret = Secret([0; 32]);
    let mut p256_secret = Secret([0; 32]);
    let mut random = [0; 32];
    let mut entropy = File::open("/dev/urandom")?;
    entropy.read_exact(&mut x25519_secret.0)?;
    entropy.read_exact(&mut random)?;
    let mut p256_share = None;
    for _ in 0..8 {
        wire.check_deadline()?;
        entropy.read_exact(&mut p256_secret.0)?;
        p256_share = ecdsa::p256::public_key(&p256_secret.0);
        if p256_share.is_some() {
            break;
        }
    }
    let p256_share = p256_share.ok_or("could not sample a P-256 scalar")?;
    let mut transcript = hello::client_hello(
        &random,
        &x25519::public_key(&x25519_secret.0),
        &p256_share,
        name,
    )?;
    wire.send_hello(&transcript)?;
    let reply = wire.receive_server_hello()?;
    let (suite, share) = hello::server_hello(&reply)?;
    let shared = Secret(match share {
        KeyShare::X25519(point) => {
            x25519::shared_secret(&x25519_secret.0, &point).ok_or("X25519 all-zero result")?
        }
        KeyShare::P256(point) => ecdsa::p256::shared_secret(&p256_secret.0, &point)
            .ok_or("invalid P-256 peer key share")?,
    });
    wire.check_deadline()?;
    transcript.extend(reply);
    let schedule = schedule::Handshake::start(&shared.0, &sha256(&transcript))?;
    Ok(Negotiated {
        wire,
        transcript,
        schedule,
        suite,
    })
}

struct Authenticated {
    wire: Wire,
    send: Cipher,
    receive: Cipher,
}

impl Negotiated {
    fn authenticate(self, name: &str, roots: &[Vec<u8>]) -> Result<Authenticated> {
        let Self {
            mut wire,
            mut transcript,
            schedule,
            suite,
        } = self;
        let mut receiver = Cipher::new(suite, &schedule.traffic.server.0)?;
        let mut sender = Cipher::new(suite, &schedule.traffic.client.0)?;
        let mut queue = HandshakeQueue::default();
        let mut accept_ccs = true;

        let extensions = queue.receive(&mut wire, &mut receiver, &mut sender, &mut accept_ccs)?;
        hello::validate_encrypted_extensions(&extensions)?;
        transcript.extend(extensions);

        let certificate = queue.receive(&mut wire, &mut receiver, &mut sender, &mut accept_ccs)?;
        let chain = hello::server_chain(&certificate).map_err(certificate_error)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let verified = path::validate(&chain, roots, name, now).map_err(certificate_error)?;
        if verified.leaf_curve != ecdsa::Curve::P256 {
            return Err(certificate_error("TLS CertificateVerify requires a P-256 leaf").into());
        }
        transcript.extend_from_slice(&certificate);

        let certificate_verify =
            queue.receive(&mut wire, &mut receiver, &mut sender, &mut accept_ccs)?;
        let signature =
            hello::certificate_verify_signature(&certificate_verify).map_err(certificate_error)?;
        let mut signed = vec![0x20; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        signed.extend_from_slice(&sha256(&transcript));
        if !ecdsa::verify(
            verified.leaf_curve,
            verified.leaf_point,
            &sha256(&signed),
            signature,
        ) {
            return Err(certificate_error("TLS CertificateVerify authentication failed").into());
        }
        transcript.extend(certificate_verify);

        let server_finished =
            queue.receive(&mut wire, &mut receiver, &mut sender, &mut accept_ccs)?;
        let actual = hello::handshake_body(&server_finished, 20)?;
        let expected = schedule::finished(&schedule.traffic.server.0, &sha256(&transcript))?;
        if !schedule::equal_authenticator(&expected, actual) {
            return Err("TLS server Finished authentication failed".into());
        }
        queue.expect_empty()?;
        transcript.extend(server_finished);

        let transcript_hash = sha256(&transcript);
        let application = schedule.application(&transcript_hash)?;
        let finished = schedule::finished(&schedule.traffic.client.0, &transcript_hash)?;
        wire.send_encrypted(&mut sender, HANDSHAKE, &hello::frame(20, &finished)?)?;

        Ok(Authenticated {
            wire,
            send: Cipher::new(suite, &application.client.0)?,
            receive: Cipher::new(suite, &application.server.0)?,
        })
    }
}

impl Authenticated {
    fn get(mut self, request: &Request<'_>, max_body: usize) -> Result<Vec<u8>> {
        self.send_get(request)?;
        self.response(max_body)
    }

    fn send_get(&mut self, request: &Request<'_>) -> Result<()> {
        let authority = request.authority();
        let message = format!(
            "GET {} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\nAccept-Encoding: identity\r\nCache-Control: no-cache, no-store, max-age=0\r\n\r\n",
            request.target,
        );
        self.wire
            .send_encrypted(&mut self.send, APPLICATION, message.as_bytes())
    }

    fn post(mut self, request: &Request<'_>, body: Body, max_body: usize) -> Result<Vec<u8>> {
        self.send_post(request, "application/json", &body.0)?;
        drop(body);
        self.response(max_body)
    }

    fn post_pairing(mut self, request: &Request<'_>, body: &[u8]) -> Result<Vec<u8>> {
        self.send_post(request, "application/octet-stream", body)?;
        self.response(0)
    }

    fn send_post(
        &mut self,
        request: &Request<'_>,
        content_type: &'static str,
        body: &[u8],
    ) -> Result<()> {
        let authority = request.authority();
        let message = format!(
            "POST {} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\nAccept-Encoding: identity\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
            request.target,
            body.len(),
        );
        self.wire
            .send_encrypted(&mut self.send, APPLICATION, message.as_bytes())?;
        for fragment in body.chunks(RECORD_PLAINTEXT) {
            self.wire
                .send_encrypted(&mut self.send, APPLICATION, fragment)?;
        }
        Ok(())
    }

    fn response(self, max_body: usize) -> Result<Vec<u8>> {
        Ok(self.receive_response(http::Response::new(max_body))?.body)
    }

    fn receive_response(mut self, mut response: http::Response) -> Result<http::Response> {
        let mut post_handshake = PostHandshake::default();
        loop {
            let (kind, bytes) = self.wire.receive_encrypted_with_alert(
                &mut self.receive,
                &mut self.send,
                &mut false,
            )?;
            let message = match kind {
                HANDSHAKE => post_handshake.push(&bytes),
                APPLICATION => post_handshake.expect_boundary().map(|()| None),
                _ => return Err("unexpected TLS record during HTTPS response".into()),
            };
            let update = message.inspect_err(|error| {
                if let Some(update_error) = error.downcast_ref::<KeyUpdateError>() {
                    let _ = self
                        .wire
                        .send_fatal_alert(&mut self.send, update_error.alert());
                }
            })?;
            if kind == HANDSHAKE {
                if let Some(update) = update {
                    self.receive.update()?;
                    if update == KeyUpdate::Requested {
                        self.wire
                            .send_encrypted(&mut self.send, HANDSHAKE, &KEY_UPDATE_ACK)?;
                        self.send.update()?;
                    }
                }
                continue;
            }
            if response.push(&bytes)? {
                self.wire.check_deadline()?;
                return Ok(response);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn encrypted_pair() -> (Authenticated, Wire, Cipher, Cipher) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let send = || Cipher::new(Suite::Aes128Gcm, &[1; 32]).unwrap();
        let receive = || Cipher::new(Suite::Aes128Gcm, &[2; 32]).unwrap();
        (
            Authenticated {
                wire: Wire::new(client, deadline),
                send: send(),
                receive: receive(),
            },
            Wire::new(server, deadline),
            send(),
            receive(),
        )
    }

    fn session_ticket(nonce: u8) -> Vec<u8> {
        hello::frame(4, &[0, 0, 0, 60, 0, 0, 0, 1, 1, nonce, 0, 1, 7, 0, 0]).unwrap()
    }

    #[test]
    fn authenticated_get_and_post_discard_fragmented_and_coalesced_tickets() {
        let endpoint = Endpoint::parse("https://tip.example:8443/blocks?limit=1").unwrap();
        let request = Request::parse(&endpoint).unwrap();
        for (method, body) in [("GET", None), ("POST", Some(b"{}"))] {
            let (client, mut server, mut incoming, mut outgoing) = encrypted_pair();
            let task = thread::spawn(move || {
                let (kind, headers) = server.receive_encrypted(&mut incoming, &mut false).unwrap();
                assert_eq!(kind, APPLICATION);
                let headers = std::str::from_utf8(&headers).unwrap();
                assert!(headers.starts_with(&format!("{method} /blocks?limit=1 HTTP/1.1\r\n")));
                assert!(headers.contains("\r\nHost: tip.example:8443\r\n"));
                assert_eq!(
                    headers.lines().find(|line| line.starts_with("User-Agent:")),
                    Some(concat!("User-Agent: Olivine/", env!("CARGO_PKG_VERSION")))
                );
                if let Some(body) = body {
                    assert!(headers.contains("\r\nContent-Type: application/json\r\n"));
                    assert!(headers.ends_with("\r\nContent-Length: 2\r\n\r\n"));
                    let (kind, actual) =
                        server.receive_encrypted(&mut incoming, &mut false).unwrap();
                    assert_eq!(kind, APPLICATION);
                    assert_eq!(&actual, body);
                }
                let first = session_ticket(1);
                let second = session_ticket(2);
                let coalesced = [&first[3..], second.as_slice()].concat();
                for (kind, payload) in [
                    (HANDSHAKE, &first[..3]),
                    (HANDSHAKE, &coalesced),
                    (
                        APPLICATION,
                        &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no"[..],
                    ),
                    (HANDSHAKE, session_ticket(3).as_slice()),
                    (APPLICATION, &b"k"[..]),
                ] {
                    server.send_encrypted(&mut outgoing, kind, payload).unwrap();
                }
                assert_eq!(
                    server
                        .receive_encrypted(&mut incoming, &mut false)
                        .unwrap_err()
                        .to_string(),
                    "connection closed before complete TLS record"
                );
            });
            let response = match body {
                Some(body) => client.post(&request, Body(body.to_vec()), 2),
                None => client.get(&request, 2),
            };
            assert_eq!(response.unwrap(), b"ok");
            task.join().unwrap();
        }
    }

    #[test]
    fn pairing_post_sends_exact_bytes_and_requires_an_empty_200() {
        let endpoint = Endpoint::parse("https://pairing.example/offer").unwrap();
        let request = Request::parse(&endpoint).unwrap();
        let body = b"\x00\x80\xff";
        for (response, accepted) in [
            (&b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..], true),
            (&b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"[..], false),
            (
                &b"HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n"[..],
                false,
            ),
        ] {
            let (client, mut server, mut incoming, mut outgoing) = encrypted_pair();
            let peer = thread::spawn(move || {
                let (kind, headers) = server.receive_encrypted(&mut incoming, &mut false).unwrap();
                assert_eq!(kind, APPLICATION);
                let headers = std::str::from_utf8(&headers).unwrap();
                assert!(headers.starts_with("POST /offer HTTP/1.1\r\n"));
                assert!(headers.ends_with(
                    "\r\nContent-Type: application/octet-stream\r\nContent-Length: 3\r\n\r\n"
                ));
                assert_eq!(
                    server.receive_encrypted(&mut incoming, &mut false).unwrap(),
                    (APPLICATION, body.to_vec())
                );
                server
                    .send_encrypted(&mut outgoing, APPLICATION, response)
                    .unwrap();
            });
            let ack = client.post_pairing(&request, body);
            assert_eq!(ack.is_ok(), accepted);
            if let Ok(ack) = ack {
                assert!(ack.is_empty());
            }
            peer.join().unwrap();
        }
    }

    #[test]
    fn authenticated_response_rejects_interleaved_or_truncated_tickets() {
        let ticket = session_ticket(1);
        let partial_ticket = (HANDSHAKE, &ticket[..ticket.len() - 1]);
        let response = (
            APPLICATION,
            &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
        );
        for (records, reason) in [
            (
                vec![partial_ticket, response],
                "interleaved TLS session ticket",
            ),
            (
                vec![partial_ticket],
                "connection closed before complete TLS record",
            ),
            (
                vec![(HANDSHAKE, &[]), response],
                "empty TLS post-handshake fragment",
            ),
        ] {
            let (client, mut server, _, mut outgoing) = encrypted_pair();
            for (kind, bytes) in records {
                server.send_encrypted(&mut outgoing, kind, bytes).unwrap();
            }
            drop(server);
            assert_eq!(client.response(2).unwrap_err().to_string(), reason);
        }
    }

    fn fixed_cipher(secret: &str) -> Cipher {
        let secret = crate::wallet_state::unhex(secret).unwrap();
        Cipher::new(Suite::Aes128Gcm, &secret).unwrap()
    }

    // RFC 8446 HKDF-Expand-Label values verified independently.
    const NEXT_SERVER: &str = "8bfa3facab231941c7c4e91c959bc9708e36e86f271b3bee5fe4e7c70e6042d3";
    const SECOND_SERVER: &str = "969c60b61dfe5abca264fc49e19bcfbb6b8c901cc8a4ceb36bfdb6cd97b8dad2";
    const NEXT_CLIENT: &str = "22cff25ff3df5a42c557732456754d4f80372ad4d6071f71f4e24d001f66b073";

    #[test]
    fn authenticated_get_rotates_after_a_fragmented_key_update_and_replies_only_if_requested() {
        let endpoint = Endpoint::parse("https://blocks.example/raw").unwrap();
        let request = Request::parse(&endpoint).unwrap();
        for request_update in [0, 1] {
            let (client, mut server, mut incoming, mut outgoing) = encrypted_pair();
            let task = thread::spawn(move || {
                let (kind, request) = server.receive_encrypted(&mut incoming, &mut false).unwrap();
                assert_eq!(kind, APPLICATION);
                assert!(request.starts_with(b"GET /raw HTTP/1.1\r\n"));
                server
                    .send_encrypted(
                        &mut outgoing,
                        APPLICATION,
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no",
                    )
                    .unwrap();
                let update = [24, 0, 0, 1, request_update];
                let prefix = [session_ticket(1).as_slice(), &update[..2]].concat();
                server
                    .send_encrypted(&mut outgoing, HANDSHAKE, &prefix)
                    .unwrap();
                server
                    .send_encrypted(&mut outgoing, HANDSHAKE, &update[2..])
                    .unwrap();
                let mut outgoing = fixed_cipher(NEXT_SERVER);
                if request_update == 1 {
                    let reply = server.receive_encrypted(&mut incoming, &mut false).unwrap();
                    assert_eq!(reply, (HANDSHAKE, vec![24, 0, 0, 1, 0]));
                    incoming = fixed_cipher(NEXT_CLIENT);
                    server
                        .send_encrypted(&mut outgoing, HANDSHAKE, &[24, 0, 0, 1, 1])
                        .unwrap();
                    let reply = server.receive_encrypted(&mut incoming, &mut false).unwrap();
                    assert_eq!(reply, (HANDSHAKE, vec![24, 0, 0, 1, 0]));
                    outgoing = fixed_cipher(SECOND_SERVER);
                }
                server
                    .send_encrypted(&mut outgoing, APPLICATION, b"k")
                    .unwrap();
                assert_eq!(
                    server
                        .receive_encrypted(&mut incoming, &mut false)
                        .unwrap_err()
                        .to_string(),
                    "connection closed before complete TLS record"
                );
            });
            assert_eq!(client.get(&request, 2).unwrap(), b"ok");
            task.join().unwrap();
        }
    }

    #[test]
    fn peer_fatal_alert_closes_without_sending_an_alert_back() {
        let (client, mut server, mut incoming, mut outgoing) = encrypted_pair();
        server
            .send_encrypted(&mut outgoing, HANDSHAKE, &[24, 0, 0, 1])
            .unwrap();
        server.send_fatal_alert(&mut outgoing, 40).unwrap();
        assert_eq!(
            client.response(0).unwrap_err().to_string(),
            "unexpected TLS record during HTTPS response"
        );
        assert_eq!(
            server
                .receive_encrypted(&mut incoming, &mut false)
                .unwrap_err()
                .to_string(),
            "connection closed before complete TLS record"
        );
    }

    #[test]
    fn malformed_key_updates_send_a_fatal_alert() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let invalid: &[(&[u8], bool, _, _)] = &[
            (
                &[24, 0, 0, 1, 2],
                false,
                47,
                "invalid TLS KeyUpdate request",
            ),
            (&[24, 0, 0, 0], false, 50, "invalid TLS KeyUpdate length"),
            (
                &[24, 0, 0, 1, 0, 4],
                false,
                10,
                "TLS KeyUpdate must end at a record boundary",
            ),
            (
                &[24, 0, 0, 1],
                true,
                10,
                "TLS KeyUpdate must end at a record boundary",
            ),
        ];
        for &(update, interleave, description, error) in invalid {
            let (client, mut server, mut incoming, mut outgoing) = encrypted_pair();
            server
                .send_encrypted(&mut outgoing, HANDSHAKE, update)
                .unwrap();
            if interleave {
                server
                    .send_encrypted(&mut outgoing, APPLICATION, response)
                    .unwrap();
            }
            assert_eq!(client.response(0).unwrap_err().to_string(), error);
            assert_eq!(
                server.receive_encrypted(&mut incoming, &mut false).unwrap(),
                (21, vec![2, description])
            );
        }
    }

    #[test]
    fn post_reports_wrong_key_generation_and_sends_one_fatal_alert() {
        let endpoint = Endpoint::parse("https://relay.example/submit").unwrap();
        let request = Request::parse(&endpoint).unwrap();
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        for send_update in [false, true] {
            let (client, mut server, mut incoming, mut outgoing) = encrypted_pair();
            let peer = thread::spawn(move || {
                let (kind, headers) = server.receive_encrypted(&mut incoming, &mut false).unwrap();
                assert_eq!(kind, APPLICATION);
                assert!(headers.starts_with(b"POST /submit HTTP/1.1\r\n"));
                assert_eq!(
                    server.receive_encrypted(&mut incoming, &mut false).unwrap(),
                    (APPLICATION, b"{}".to_vec())
                );
                if send_update {
                    server
                        .send_encrypted(&mut outgoing, HANDSHAKE, &[24, 0, 0, 1, 0])
                        .unwrap();
                } else {
                    outgoing = fixed_cipher(NEXT_SERVER);
                }
                server
                    .send_encrypted(&mut outgoing, APPLICATION, response)
                    .unwrap();
                assert_eq!(
                    server.receive_encrypted(&mut incoming, &mut false).unwrap(),
                    (21, vec![2, 20])
                );
                assert_eq!(
                    server
                        .receive_encrypted(&mut incoming, &mut false)
                        .unwrap_err()
                        .to_string(),
                    "connection closed before complete TLS record"
                );
            });
            assert_eq!(
                client
                    .post(&request, Body(b"{}".to_vec()), 0)
                    .unwrap_err()
                    .to_string(),
                "TLS AES-GCM record authentication failed"
            );
            peer.join().unwrap();
        }
    }

    #[test]
    fn accepts_dns_authorities_and_preserves_origin_form_targets() {
        for (text, host, port, target) in [
            ("https://header.example", "header.example", 443, "/"),
            (
                "https://header.example?a=%43",
                "header.example",
                443,
                "/?a=%43",
            ),
            (
                "https://header.example:8484/tip?q=1",
                "header.example",
                8484,
                "/tip?q=1",
            ),
        ] {
            let endpoint = Endpoint::parse(text).unwrap();
            let request = Request::parse(&endpoint).unwrap();
            assert_eq!(
                (request.name, request.port, request.target.as_str()),
                (host, port, target)
            );
        }
        for text in [
            "https://127.0.0.1/path",
            "https://[::1]/path",
            "https://host/path",
            "https://host.example//path",
            "https://host.example/path%z1",
        ] {
            let endpoint = Endpoint::parse(text).unwrap();
            assert!(Request::parse(&endpoint).is_err(), "{text}");
        }
    }
}
