//! Capability-scoped loopback HTTP for local owner actions.

#[cfg(target_os = "macos")]
use crate::json::Value;
use crate::wallet_state::{hex, unhex};
use std::{
    hint::black_box,
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

const MAX_HEAD: usize = 8192;
const FORM_FIELD: &str = "decision=";
const DECISION_LEN: usize = 64;
const FORM_LEN: usize = FORM_FIELD.len() + DECISION_LEN;
const MAX_FORM_BODY: usize = 16_384;
const MAX_FORM_FIELDS: usize = 24;
const MAX_FIELD_NAME: usize = 64;
const MAX_FIELD_VALUE: usize = 4_096;
const IO_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) enum Request {
    Review,
    Decide(String),
}

pub(in crate::setup) enum RequestBody {
    Open,
    Form(ProtectedForm),
}

pub(in crate::setup) struct ProtectedForm(Vec<(ProtectedBytes, ProtectedBytes)>);

impl ProtectedForm {
    fn parse(body: &[u8]) -> Result<Self, ()> {
        let mut fields: Vec<(ProtectedBytes, ProtectedBytes)> = Vec::new();
        for pair in body.split(|&byte| byte == b'&') {
            if fields.len() == MAX_FORM_FIELDS {
                return Err(());
            }
            let mut parts = pair.splitn(2, |&byte| byte == b'=');
            let name = decode_component(parts.next().ok_or(())?, MAX_FIELD_NAME)?;
            if !valid_field_name(&name.0) || fields.iter().any(|(key, _)| key.0 == name.0) {
                return Err(());
            }
            let value = decode_component(parts.next().ok_or(())?, MAX_FIELD_VALUE)?;
            std::str::from_utf8(&value.0).map_err(|_| ())?;
            fields.push((name, value));
        }
        Ok(Self(fields))
    }

    #[cfg(target_os = "macos")]
    pub(in crate::setup) fn take_json(value: &mut Value) -> Result<Self, ()> {
        let Value::Object(fields) = value else {
            return Err(());
        };
        if fields.len() > MAX_FORM_FIELDS {
            return Err(());
        }
        let mut out = Vec::<(ProtectedBytes, ProtectedBytes)>::with_capacity(fields.len());
        for (name, value) in fields {
            let Value::String(text) = value else {
                return Err(());
            };
            if !valid_field_name(name.as_bytes())
                || name == "csrf"
                || text.len()
                    > if name == "record" {
                        12_320
                    } else {
                        MAX_FIELD_VALUE
                    }
                || out.iter().any(|(key, _)| key.0 == name.as_bytes())
            {
                return Err(());
            }
            out.push((
                ProtectedBytes(std::mem::take(name).into_bytes()),
                ProtectedBytes(std::mem::take(text).into_bytes()),
            ));
        }
        Ok(Self(out))
    }

    pub(in crate::setup) fn get(&self, name: &str) -> Option<&str> {
        let (_, value) = self.0.iter().find(|(key, _)| key.0 == name.as_bytes())?;
        std::str::from_utf8(&value.0).ok()
    }

    pub(in crate::setup) fn has_only(&self, allowed: &[&str]) -> bool {
        self.0
            .iter()
            .all(|(key, _)| allowed.iter().any(|name| key.0 == name.as_bytes()))
    }

    pub(in crate::setup) fn verify_csrf(&self, expected: &[u8; 32]) -> bool {
        let Some(mut actual) = self.get("csrf").and_then(|value| unhex::<32>(value).ok()) else {
            return false;
        };
        let difference = actual
            .iter()
            .zip(expected)
            .fold(0, |mask, (a, b)| mask | (a ^ b));
        clear(&mut actual);
        black_box(difference) == 0
    }
}

pub(in crate::setup) struct Page {
    pub(in crate::setup) html: String,
    pub(in crate::setup) done: bool,
}

impl Drop for Page {
    fn drop(&mut self) {
        clear(&mut std::mem::take(&mut self.html).into_bytes());
    }
}

pub(in crate::setup) struct ProtectedBytes(pub(in crate::setup) Vec<u8>);

impl Drop for ProtectedBytes {
    fn drop(&mut self) {
        clear(&mut self.0);
    }
}

pub(in crate::setup) fn clear(bytes: &mut [u8]) {
    bytes.fill(0);
    black_box(bytes);
}

fn valid_field_name(name: &[u8]) -> bool {
    (1..=MAX_FIELD_NAME).contains(&name.len())
        && name
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn decode_component(encoded: &[u8], max: usize) -> Result<ProtectedBytes, ()> {
    let nibble = |byte| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(()),
    };
    let mut decoded = ProtectedBytes(Vec::with_capacity(encoded.len().min(max)));
    let mut bytes = encoded.iter().copied();
    while let Some(byte) = bytes.next() {
        if decoded.0.len() == max {
            return Err(());
        }
        let value = match byte {
            b'+' => b' ',
            b'%' => (nibble(bytes.next().ok_or(())?)? << 4) | nibble(bytes.next().ok_or(())?)?,
            0..=32 | 127 => return Err(()),
            _ => byte,
        };
        decoded.0.push(value);
    }
    Ok(decoded)
}

#[derive(Clone, Copy)]
enum FormMode {
    Review,
    Wallet,
}

impl FormMode {
    fn max_body(self) -> usize {
        match self {
            Self::Review => FORM_LEN,
            Self::Wallet => MAX_FORM_BODY,
        }
    }
}

pub(in crate::setup) struct Server {
    listener: TcpListener,
    host: String,
    origin: String,
    path: String,
}

impl Server {
    pub(in crate::setup) fn bind(token: [u8; 32]) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let host = listener.local_addr()?.to_string();
        Ok(Self {
            listener,
            origin: format!("http://{host}"),
            host,
            path: format!("/{}", hex(&token)),
        })
    }

    pub(in crate::setup) fn url(&self) -> String {
        format!("{}{}", self.origin, self.path)
    }

    pub(super) fn serve(
        self,
        lifetime: Duration,
        handler: impl FnMut(Request) -> Page,
    ) -> io::Result<()> {
        self.serve_requests(
            lifetime,
            "Review unavailable.",
            |server, stream, deadline| {
                server.request(
                    stream,
                    deadline,
                    FormMode::Review,
                    Request::Review,
                    review_decision,
                )
            },
            handler,
        )
    }

    pub(in crate::setup) fn serve_forms(
        self,
        lifetime: Duration,
        handler: impl FnMut(RequestBody) -> Page,
    ) -> io::Result<()> {
        self.serve_requests(
            lifetime,
            "Wallet unavailable.",
            |server, stream, deadline| {
                server.request(
                    stream,
                    deadline,
                    FormMode::Wallet,
                    RequestBody::Open,
                    |body| ProtectedForm::parse(body).map(RequestBody::Form),
                )
            },
            handler,
        )
    }

    fn serve_requests<T>(
        self,
        lifetime: Duration,
        unavailable: &str,
        mut read: impl FnMut(&Self, &mut TcpStream, Instant) -> Result<Option<T>, ()>,
        mut handler: impl FnMut(T) -> Page,
    ) -> io::Result<()> {
        let deadline = Instant::now()
            .checked_add(lifetime)
            .ok_or_else(|| io::Error::other("invalid review lifetime"))?;
        while Instant::now() < deadline {
            let mut stream = match self.listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if stream.set_nonblocking(false).is_err() {
                continue;
            }
            let request_deadline = deadline.min(Instant::now() + IO_TIMEOUT);
            let request = match read(&self, &mut stream, request_deadline) {
                Ok(Some(request)) => request,
                // An idle browser preconnection has not sent an HTTP request.
                // Sending a response would let it be mistaken for a later one.
                Ok(None) => continue,
                Err(()) => {
                    let _ = respond(&mut stream, "404 Not Found", unavailable);
                    continue;
                }
            };
            if Instant::now() >= deadline {
                break;
            }
            let page = handler(request);
            let _ = respond(&mut stream, "200 OK", &page.html);
            if page.done {
                break;
            }
        }
        Ok(())
    }

    fn request<T>(
        &self,
        stream: &mut TcpStream,
        deadline: Instant,
        mode: FormMode,
        open: T,
        parse: impl FnOnce(&[u8]) -> Result<T, ()>,
    ) -> Result<Option<T>, ()> {
        let mut protected = ProtectedBytes(vec![0; MAX_HEAD + mode.max_body()]);
        let bytes = &mut protected.0;
        let mut used = 0_usize;
        let head_end = loop {
            let search_from = used.saturating_sub(3);
            let Some(size) = receive(stream, &mut bytes[used..MAX_HEAD], deadline) else {
                return Ok(None);
            };
            used += size;
            if let Some(index) = bytes[search_from..used]
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                break search_from + index;
            }
        };
        let head = std::str::from_utf8(&bytes[..head_end]).map_err(|_| ())?;
        let body_len = self.body_len(head, mode).ok_or(())?;
        let body_start = head_end + 4;
        let end = body_start + body_len;
        if used > end {
            return Err(());
        }
        while used < end {
            let Some(size) = receive(stream, &mut bytes[used..end], deadline) else {
                return Ok(None);
            };
            used += size;
        }
        if body_len == 0 {
            return Ok(Some(open));
        }
        parse(&bytes[body_start..end]).map(Some)
    }

    fn body_len(&self, head: &str, mode: FormMode) -> Option<usize> {
        let mut lines = head.split("\r\n");
        let mut start = lines.next()?.split(' ');
        let post = match start.next()? {
            "GET" => false,
            "POST" => true,
            _ => return None,
        };
        if start.next() != Some(&self.path)
            || start.next() != Some("HTTP/1.1")
            || start.next().is_some()
        {
            return None;
        }
        let mut host = None;
        let mut origin = None;
        let mut fetch_site = None;
        let mut fetch_mode = None;
        let mut fetch_dest = None;
        let mut length = None;
        let mut content_type = None;
        for line in lines {
            let (name, value) = line.split_once(':')?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                || !value
                    .bytes()
                    .all(|byte| byte == b'\t' || (b' '..=b'~').contains(&byte))
            {
                return None;
            }
            let slot = match name.to_ascii_lowercase().as_str() {
                "host" => &mut host,
                "origin" => &mut origin,
                "sec-fetch-site" => &mut fetch_site,
                "sec-fetch-mode" if matches!(mode, FormMode::Wallet) => &mut fetch_mode,
                "sec-fetch-dest" if matches!(mode, FormMode::Wallet) => &mut fetch_dest,
                "content-length" => &mut length,
                "content-type" => &mut content_type,
                "transfer-encoding" | "expect" => return None,
                _ => continue,
            };
            if slot.replace(value.trim()).is_some() {
                return None;
            }
        }
        if host != Some(self.host.as_str()) || origin.is_some_and(|value| value != self.origin) {
            return None;
        }
        if post {
            let length_text = length?;
            let length = length_text.parse::<usize>().ok()?;
            let accepted_length = match mode {
                FormMode::Review => length == FORM_LEN,
                FormMode::Wallet => (1..=MAX_FORM_BODY).contains(&length),
            };
            (origin.is_some()
                && matches!(fetch_site, None | Some("same-origin"))
                && content_type == Some("application/x-www-form-urlencoded")
                && length_text.bytes().all(|byte| byte.is_ascii_digit())
                && accepted_length)
                .then_some(length)
        } else {
            let local_launch = matches!(mode, FormMode::Wallet)
                && fetch_site == Some("cross-site")
                && fetch_mode == Some("navigate")
                && fetch_dest == Some("document")
                && origin.is_none();
            ((local_launch || matches!(fetch_site, None | Some("none" | "same-origin")))
                && matches!(length, None | Some("0")))
            .then_some(0)
        }
    }
}

fn review_decision(body: &[u8]) -> Result<Request, ()> {
    let body = std::str::from_utf8(body).map_err(|_| ())?;
    let decision = body.strip_prefix(FORM_FIELD).ok_or(())?;
    decision
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        .then(|| Request::Decide(decision.to_owned()))
        .ok_or(())
}

fn receive(stream: &mut TcpStream, buffer: &mut [u8], deadline: Instant) -> Option<usize> {
    loop {
        let timeout = deadline.saturating_duration_since(Instant::now());
        if timeout.is_zero() || buffer.is_empty() {
            return None;
        }
        stream.set_read_timeout(Some(timeout)).ok()?;
        match stream.read(buffer) {
            Ok(0) => return None,
            Ok(size) => return Some(size),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
}

fn respond(stream: &mut TcpStream, status: &str, html: &str) -> io::Result<()> {
    // Keep the capability path out of Referer without suppressing the Origin
    // header browsers send for this same-origin form POST.
    let head = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Referrer-Policy: strict-origin\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n\
         Connection: close\r\n\r\n",
        html.len(),
    );
    let deadline = Instant::now() + IO_TIMEOUT;
    for mut bytes in [head.as_bytes(), html.as_bytes()] {
        while !bytes.is_empty() {
            let timeout = deadline.saturating_duration_since(Instant::now());
            if timeout.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            stream.set_write_timeout(Some(timeout))?;
            match stream.write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => bytes = &bytes[written..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn exchange(address: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(address).unwrap();
        stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn idle_preconnection_closes_without_an_http_response() {
        let server = Server::bind([0x12; 32]).unwrap();
        let address = server.listener.local_addr().unwrap();
        let path = format!("/{}", "12".repeat(32));
        let service = thread::spawn(move || {
            server.serve(Duration::from_secs(10), |request| {
                assert!(matches!(request, Request::Review));
                Page {
                    html: "Review".into(),
                    done: true,
                }
            })
        });

        // A browser may open a TCP connection without sending a request yet.
        let mut idle = TcpStream::connect(address).unwrap();
        idle.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert_eq!(idle.read(&mut [0; 1]).unwrap(), 0);

        let review = exchange(
            address,
            &format!("GET {path} HTTP/1.1\r\nHost: {address}\r\n\r\n"),
        );
        assert!(review.ends_with("\r\n\r\nReview"));
        service.join().unwrap().unwrap();
    }

    #[test]
    fn guarded_loopback_review_and_decision() {
        let server = Server::bind([0x12; 32]).unwrap();
        let address = server.listener.local_addr().unwrap();
        let path = format!("/{}", "12".repeat(32));
        let origin = format!("http://{address}");
        assert!(address.ip().is_loopback());
        assert_eq!(server.url(), format!("{origin}{path}"));
        let service = thread::spawn(move || {
            let mut reviewed = 0;
            let mut decisions = Vec::new();
            server
                .serve(Duration::from_secs(5), |request| match request {
                    Request::Review => {
                        reviewed += 1;
                        Page {
                            html: "Review".into(),
                            done: false,
                        }
                    }
                    Request::Decide(value) => {
                        decisions.push(value);
                        Page {
                            html: "Receipt".into(),
                            done: true,
                        }
                    }
                })
                .unwrap();
            (reviewed, decisions)
        });

        let review = exchange(
            address,
            &format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nSec-Fetch-Site: none\r\n\r\n"),
        );
        assert!(review.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(review.contains("Cache-Control: no-store\r\n"));
        assert!(review.contains("Referrer-Policy: strict-origin\r\n"));
        assert!(review.contains("frame-ancestors 'none'"));
        assert!(review.ends_with("\r\n\r\nReview"));

        let decision = "a1".repeat(32);
        let body = format!("decision={decision}");
        let post = |route: &str, host: &str, origin: &str, extra: &str, body: &str| {
            format!(
                "POST {route} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n{extra}\r\n{body}",
                body.len()
            )
        };
        let host = address.to_string();
        for request in [
            post("/wrong", &host, &origin, "", &body),
            post(&path, "example.test", &origin, "", &body),
            post(&path, &host, "http://example.test", "", &body),
            post(
                &path,
                &host,
                &origin,
                "Sec-Fetch-Site: cross-site\r\n",
                &body,
            ),
            post(
                &path,
                &host,
                &origin,
                "Transfer-Encoding: chunked\r\n",
                &body,
            ),
            post(&path, &host, &origin, "", &body.to_uppercase()),
            post(&path, &host, &origin, "", &format!("{body}&other=1")),
        ] {
            assert!(exchange(address, &request).starts_with("HTTP/1.1 404 Not Found\r\n"));
        }
        let receipt = exchange(
            address,
            &post(
                &path,
                &host,
                &origin,
                "Sec-Fetch-Site: same-origin\r\n",
                &body,
            ),
        );
        assert!(receipt.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(receipt.ends_with("\r\n\r\nReceipt"));
        assert_eq!(service.join().unwrap(), (1, vec![decision]));
    }

    #[test]
    fn forms_allow_top_level_launch_and_guard_same_origin_protected_post() {
        let server = Server::bind([0x36; 32]).unwrap();
        let address = server.listener.local_addr().unwrap();
        let origin = format!("http://{address}");
        let path = format!("/{}", "36".repeat(32));
        let csrf = "ab".repeat(32);
        let service = thread::spawn(move || {
            let mut opens = 0;
            let mut form_requests = 0;
            server
                .serve_forms(Duration::from_secs(15), |request| match request {
                    RequestBody::Open => {
                        opens += 1;
                        Page {
                            html: "Wallet view".into(),
                            done: false,
                        }
                    }
                    RequestBody::Form(form) => {
                        form_requests += 1;
                        if !form.verify_csrf(&[0xab; 32]) || !form.has_only(&["csrf", "vault"]) {
                            return Page {
                                html: "Action refused".into(),
                                done: false,
                            };
                        }
                        assert_eq!(form.get("vault"), Some(" K&+e\u{301}\nend"));
                        assert_eq!(form.get("absent"), None);
                        Page {
                            html: "Action accepted".into(),
                            done: true,
                        }
                    }
                })
                .unwrap();
            (opens, form_requests)
        });

        let get =
            |headers: &str| format!("GET {path} HTTP/1.1\r\nHost: {address}\r\n{headers}\r\n");
        let post = |host: &str, request_origin: &str, headers: &str, body: &str| {
            format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {request_origin}\r\nContent-Length: {}\r\nContent-Type: application/x-www-form-urlencoded\r\n{headers}\r\n{body}",
                body.len()
            )
        };
        let host = address.to_string();
        let nav = "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n";
        let positive = format!("csrf={csrf}&vault=+%e2%84%AA%26%2Be%CC%81%0Aend");
        for request in [
            get("Content-Length: 1\r\n"),
            get("Sec-Fetch-Site: cross-site\r\n"),
            get(
                "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: iframe\r\n",
            ),
            get(&format!("{nav}Origin: null\r\n")),
            post(
                &format!("localhost:{}", address.port()),
                &origin,
                "",
                &positive,
            ),
            post(&host, "http://example.test", "", &positive),
            post(&host, &origin, "Sec-Fetch-Site: cross-site\r\n", &positive),
            post(&host, &origin, "Origin: null\r\n", &positive),
            post(&host, &origin, "Content-Length: 1\r\n", &positive),
            post(&host, &origin, "Transfer-Encoding: chunked\r\n", &positive),
            post(&host, &origin, "", "vault=one&%76ault=two"),
            post(&host, &origin, "", "vault=truncated%9"),
            post(&host, &origin, "", "vault=bad%tb"),
            post(&host, &origin, "", "vault=bad%FF"),
            post(&host, &origin, "", &format!("vault={}", "v".repeat(4_097))),
            post(&host, &origin, "", &format!("{}=x", "k".repeat(65))),
            format!(
                "POST {path} HTTP/1.1\r\nHost: {address}\r\nOrigin: {origin}\r\nContent-Length: 16385\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
            ),
            format!(
                "POST {path} HTTP/1.1\r\nHost: {address}\r\nOrigin: {origin}\r\nContent-Length: 10\r\nContent-Type: application/x-www-form-urlencoded; charset=UTF-8\r\n\r\n"
            ),
        ] {
            assert!(exchange(address, &request).ends_with("\r\n\r\nWallet unavailable."));
        }

        for headers in [nav, "Sec-Fetch-Site: none\r\n"] {
            let page = exchange(address, &get(headers));
            assert!(page.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(page.contains("Cache-Control: no-store\r\n"));
            assert!(page.contains("Content-Security-Policy: default-src 'none'"));
            assert!(page.ends_with("\r\n\r\nWallet view"));
        }

        for bad in [
            format!("{positive}&other=x"),
            format!("csrf={}&vault=secret", "36".repeat(32)),
        ] {
            assert!(
                exchange(address, &post(&host, &origin, "", &bad))
                    .ends_with("\r\n\r\nAction refused")
            );
        }
        let accepted = exchange(
            address,
            &post(&host, &origin, "Sec-Fetch-Site: same-origin\r\n", &positive),
        );
        assert!(accepted.ends_with("\r\n\r\nAction accepted"));
        assert!(!accepted.contains("%e2"));
        assert_eq!(service.join().unwrap(), (2, 3));
    }
}
