//! Bounded HTTPS using the selected system TLS client. Signed request bodies
//! enter the child only through its private stdin pipe.

use std::{
    fmt,
    io::{self, Read, Write},
    net::Ipv6Addr,
    process::{Child, Command, Stdio},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const CURL: &str = "/usr/bin/curl";
const MAX_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE: usize = 32 * 1024 * 1024;
const MAX_POST: usize = 4 * 1024 * 1024 + 128;
const STATUS_SUFFIX: usize = 4;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Endpoint(String);

impl Endpoint {
    pub(crate) fn parse(url: &str) -> io::Result<Self> {
        let invalid = || invalid_input("invalid HTTPS endpoint");
        if url.len() > 2048
            || url
                .bytes()
                .any(|byte| !byte.is_ascii_graphic() || matches!(byte, b'\\' | b'#'))
        {
            return Err(invalid());
        }
        let authority = url
            .strip_prefix("https://")
            .and_then(|rest| rest.split(['/', '?']).next())
            .ok_or_else(invalid)?;
        let port = if let Some(ipv6) = authority.strip_prefix('[') {
            let (host, tail) = ipv6.split_once(']').ok_or_else(invalid)?;
            if host.parse::<Ipv6Addr>().is_err() {
                return Err(invalid());
            }
            if tail.is_empty() {
                None
            } else {
                Some(tail.strip_prefix(':').ok_or_else(invalid)?)
            }
        } else {
            let (host, port) = match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            };
            if host.is_empty()
                || !host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
            {
                return Err(invalid());
            }
            port
        };
        if port.is_some_and(|port| {
            !port.bytes().all(|byte| byte.is_ascii_digit())
                || !port.parse::<u16>().is_ok_and(|port| port != 0)
        }) {
            return Err(invalid());
        }
        Ok(Self(url.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Endpoint(..)")
    }
}

pub(crate) struct Response {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
}

/// Once returned by post, this process might already own the complete body.
/// Neither interruption nor an absent response proves absence of handoff.
pub(crate) struct Post {
    child: Child,
    worker: Option<JoinHandle<io::Result<Response>>>,
    deadline: Instant,
    stopped: bool,
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn invalid_response(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn transport_error() -> io::Error {
    io::Error::other("HTTPS transfer failed")
}

fn read_response(reader: impl Read, max_body: usize) -> io::Result<Response> {
    let max_output = max_body + STATUS_SUFFIX;
    let mut bytes = Vec::new();
    reader
        .take((max_output + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_output {
        return Err(invalid_response("HTTPS response exceeded its byte limit"));
    }
    let Some([b'\n', a, b, c]) = bytes.last_chunk::<STATUS_SUFFIX>() else {
        return Err(invalid_response("HTTPS status missing"));
    };
    if ![a, b, c].into_iter().all(u8::is_ascii_digit) {
        return Err(invalid_response("invalid HTTPS status"));
    }
    let status = 100 * u16::from(a - b'0') + 10 * u16::from(b - b'0') + u16::from(c - b'0');
    if !(200..=599).contains(&status) {
        return Err(invalid_response("invalid HTTPS status"));
    }
    bytes.truncate(bytes.len() - STATUS_SUFFIX);
    Ok(Response {
        status,
        body: bytes,
    })
}

impl Post {
    fn start(
        endpoint: &Endpoint,
        body: Option<Vec<u8>>,
        max_body: usize,
        timeout: Duration,
    ) -> io::Result<Self> {
        if max_body > MAX_RESPONSE
            || timeout.is_zero()
            || body
                .as_ref()
                .is_some_and(|body| body.is_empty() || body.len() > MAX_POST)
        {
            return Err(invalid_input("invalid HTTPS transfer limits"));
        }
        let timeout = timeout.min(MAX_TIMEOUT);
        let deadline = Instant::now() + timeout;
        let millis = timeout.as_millis().max(1);
        let max_time = format!("{}.{:03}", millis / 1000, millis % 1000);
        let mut curl = Command::new(CURL);
        // -q must be the first option. Preserve the ordinary host HTTPS route
        // and certificate verification, with no curlrc, redirects or retries.
        curl.args([
            "-q",
            "--silent",
            "--globoff",
            "--path-as-is",
            "--proto",
            "=https",
            "--max-redirs",
            "0",
            "--retry",
            "0",
            "--connect-timeout",
            "5",
            "--max-time",
            &max_time,
            "--write-out",
            "\n%{http_code}",
            "--url",
            endpoint.as_str(),
        ])
        .env_remove("SSLKEYLOGFILE")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        if body.is_some() {
            // A fresh HTTP/1.1 connection avoids HTTP/2 stream retry behavior.
            curl.args([
                "--http1.1",
                "--header",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
            ])
            .stdin(Stdio::piped());
        } else {
            curl.args(["--header", "Cache-Control: no-cache, no-store, max-age=0"])
                .stdin(Stdio::null());
        }
        let mut child = curl.spawn()?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("configured stdout pipe");
        let worker = thread::Builder::new().spawn(move || {
            if let (Some(mut stdin), Some(mut body)) = (stdin, body) {
                let written = stdin.write_all(&body);
                body.fill(0);
                written?;
            }
            read_response(stdout, max_body)
        });
        let worker = match worker {
            Ok(worker) => worker,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };
        Ok(Self {
            child,
            worker: Some(worker),
            deadline,
            stopped: false,
        })
    }

    /// Request early termination. The authority can keep polling to reap it.
    pub(crate) fn stop(&mut self) {
        if !self.stopped && self.worker.is_some() {
            self.stopped = true;
            let _ = self.child.kill();
        }
    }

    /// Poll without waiting on pipe I/O or a live child. The result is one-shot.
    pub(crate) fn poll(&mut self) -> Option<io::Result<Response>> {
        self.worker.as_ref()?;
        if Instant::now() >= self.deadline {
            self.stop();
        }
        let status = match self.child.try_wait() {
            Ok(status) => status?,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => return None,
            Err(error) => {
                self.stop();
                return Some(Err(error));
            }
        };
        if !self.worker.as_ref()?.is_finished() {
            return None;
        }
        let response = self.worker.take()?.join();
        if self.stopped || !status.success() {
            return Some(Err(transport_error()));
        }
        Some(response.unwrap_or_else(|_| Err(transport_error())))
    }
}

impl Drop for Post {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

pub(crate) fn get(endpoint: &Endpoint, max_body: usize, timeout: Duration) -> io::Result<Vec<u8>> {
    let mut transfer = Post::start(endpoint, None, max_body, timeout)?;
    loop {
        if let Some(response) = transfer.poll() {
            let response = response?;
            if response.status != 200 {
                return Err(invalid_response("HTTPS GET did not return status 200"));
            }
            return Ok(response.body);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

pub(crate) fn post(
    endpoint: &Endpoint,
    json: Vec<u8>,
    max_body: usize,
    timeout: Duration,
) -> io::Result<Post> {
    Post::start(endpoint, Some(json), max_body, timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_accepts_https_addresses_without_embedded_credentials() {
        for url in [
            "https://example.test",
            "https://example.test:8443/blocks/123?format=raw",
            "https://[::1]:443/path",
        ] {
            assert_eq!(Endpoint::parse(url).unwrap().as_str(), url);
        }
        for url in [
            "http://example.test",
            "https:///missing-host",
            "https://trusted.test@other.test",
            "https://example.test:0",
            "https://example.test:65536",
            "https://example.test:443@other.test",
            "https://example.test\\other.test",
            "https://example.test/#fragment",
            "https://example.test/\n--insecure",
        ] {
            assert!(Endpoint::parse(url).is_err());
        }
    }

    #[test]
    fn response_trailer_preserves_binary_body_and_bounds_errors() {
        let accepted = read_response(&b"\xff\0\n201\n200"[..], 6).unwrap();
        assert_eq!(accepted.status, 200);
        assert_eq!(accepted.body, b"\xff\0\n201");
        let refused = read_response(&b"rejected\n422"[..], 8).unwrap();
        assert_eq!(refused.status, 422);
        assert_eq!(refused.body, b"rejected");
        for bytes in [b"wrong\n000".as_slice(), b"missing", b"wrong\na00"] {
            assert!(read_response(bytes, 64).is_err());
        }
        assert!(read_response(&b"above\n200"[..], 4).is_err());
    }
}
