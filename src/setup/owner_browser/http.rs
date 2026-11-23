//! Loopback HTTP transport for a single local owner review.

use crate::wallet_state::hex;
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

const MAX_HEAD: usize = 8192;
const FORM_FIELD: &str = "decision=";
const DECISION_LEN: usize = 64;
const FORM_LEN: usize = FORM_FIELD.len() + DECISION_LEN;
const IO_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) enum Request {
    Review,
    Decide(String),
}

pub(super) struct Page {
    pub(super) html: String,
    pub(super) done: bool,
}

pub(super) struct Server {
    listener: TcpListener,
    host: String,
    origin: String,
    path: String,
}

impl Server {
    pub(super) fn bind(token: [u8; 32]) -> io::Result<Self> {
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

    pub(super) fn url(&self) -> String {
        format!("{}{}", self.origin, self.path)
    }

    pub(super) fn serve(
        self,
        lifetime: Duration,
        mut handler: impl FnMut(Request) -> Page,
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
            let request = match self.request(&mut stream, request_deadline) {
                Ok(Some(request)) => request,
                // An idle browser preconnection has not sent an HTTP request.
                // Sending a response would let it be mistaken for a later one.
                Ok(None) => continue,
                Err(()) => {
                    let _ = respond(&mut stream, "404 Not Found", "Review unavailable.");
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

    fn request(&self, stream: &mut TcpStream, deadline: Instant) -> Result<Option<Request>, ()> {
        let mut bytes = [0; MAX_HEAD + FORM_LEN];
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
        let body_len = self.body_len(head).ok_or(())?;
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
            return Ok(Some(Request::Review));
        }
        let body = std::str::from_utf8(&bytes[body_start..end]).map_err(|_| ())?;
        let decision = body.strip_prefix(FORM_FIELD).ok_or(())?;
        decision
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            .then(|| Request::Decide(decision.to_owned()))
            .map(Some)
            .ok_or(())
    }

    fn body_len(&self, head: &str) -> Option<usize> {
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
            let length = length?;
            (origin.is_some()
                && matches!(fetch_site, None | Some("same-origin"))
                && content_type == Some("application/x-www-form-urlencoded")
                && length.bytes().all(|byte| byte.is_ascii_digit())
                && length.parse::<usize>().ok()? == FORM_LEN)
                .then_some(FORM_LEN)
        } else {
            (matches!(fetch_site, None | Some("none" | "same-origin"))
                && matches!(length, None | Some("0")))
            .then_some(0)
        }
    }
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
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    // Keep the capability path out of Referer without suppressing the Origin
    // header browsers send for this same-origin form POST.
    write!(
        stream,
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Referrer-Policy: strict-origin\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n\
         Connection: close\r\n\r\n{html}",
        html.len(),
    )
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
}
