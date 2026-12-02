//! Bounded native HTTPS requests using the configured platform trust.

mod native;
mod post;
mod trust;

use std::{
    fmt, io,
    net::Ipv6Addr,
    time::{Duration, Instant},
};

pub(crate) use native::resolve as resolve_host;
pub(crate) use native::x25519;
pub(crate) use post::{Cancellation, Post, prepare_post};

const MAX_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE: usize = 32 * 1024 * 1024;
const MAX_PAIRING_DELIVERY: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    CertificateVerification,
    PlatformTrust,
    ConnectionTimeout,
    ProxyTimeout,
}

#[derive(Debug)]
struct ClassifiedFailure {
    reason: Failure,
    cause: io::Error,
}

impl fmt::Display for ClassifiedFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.cause.fmt(formatter)
    }
}

impl std::error::Error for ClassifiedFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

impl Failure {
    fn attach(self, cause: io::Error) -> io::Error {
        io::Error::new(
            cause.kind(),
            ClassifiedFailure {
                reason: self,
                cause,
            },
        )
    }

    pub(crate) fn from_io(error: &io::Error) -> Option<Self> {
        error
            .get_ref()?
            .downcast_ref::<ClassifiedFailure>()
            .map(|error| error.reason)
    }
}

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

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(crate) fn get(
    endpoint: &Endpoint,
    max_body: usize,
    deadline: Instant,
    cancellation: Option<&Cancellation>,
) -> io::Result<Vec<u8>> {
    native::get(
        endpoint,
        max_body,
        deadline.min(Instant::now() + MAX_TIMEOUT),
        cancellation,
    )
}

/// Check the paired relay's native endpoint and trust input without connecting.
pub(crate) fn validate_pairing_configuration(
    endpoint: &Endpoint,
    ca: Option<&[u8]>,
) -> io::Result<()> {
    native::validate_pairing_configuration(endpoint, ca)
}

/// Send one bounded opaque pairing record, or read one from the selected endpoint.
/// A submission expects an empty acknowledgment and is never retried here.
pub(crate) fn pairing_delivery(
    endpoint: &Endpoint,
    ca: Option<&[u8]>,
    body: Option<&[u8]>,
    max_response: usize,
) -> io::Result<Vec<u8>> {
    let valid = match body {
        Some(body) => (1..=MAX_PAIRING_DELIVERY).contains(&body.len()) && max_response == 0,
        None => (1..=MAX_PAIRING_DELIVERY).contains(&max_response),
    };
    if !valid {
        return Err(invalid_input("invalid HTTPS pairing delivery limits"));
    }
    native::pairing_delivery(
        endpoint,
        ca,
        body,
        max_response,
        Instant::now() + MAX_TIMEOUT,
    )
}

/// Read one pairing record. An authenticated, empty HTTP 404 means it is absent.
pub(crate) fn pairing_lookup(
    endpoint: &Endpoint,
    ca: Option<&[u8]>,
    max_response: usize,
    deadline: Instant,
) -> io::Result<Option<Vec<u8>>> {
    if !(1..=MAX_PAIRING_DELIVERY).contains(&max_response) {
        return Err(invalid_input("invalid HTTPS pairing delivery limits"));
    }
    native::pairing_lookup(
        endpoint,
        ca,
        max_response,
        deadline.min(Instant::now() + MAX_TIMEOUT),
    )
}

/// Read the Location of a single authenticated 301 without following it.
pub(crate) fn get_header_redirect(
    endpoint: &Endpoint,
    deadline: Instant,
    cancellation: &Cancellation,
) -> io::Result<String> {
    native::get_header_redirect(
        endpoint,
        deadline.min(Instant::now() + MAX_TIMEOUT),
        cancellation,
    )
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
    fn pairing_delivery_rejects_out_of_scope_body_or_response_limits() {
        let endpoint = Endpoint::parse("https://pairing.example/offer").unwrap();
        let too_large = [0; MAX_PAIRING_DELIVERY + 1];
        for (body, limit) in [
            (Some(&[][..]), 0),
            (Some(too_large.as_slice()), 0),
            (Some(&[1][..]), 1),
            (None, 0),
            (None, too_large.len()),
        ] {
            assert_eq!(
                pairing_delivery(&endpoint, None, body, limit)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn native_https_reads_require_a_supported_platform_trust_policy() {
        let endpoint = Endpoint::parse("https://example.test/tip").unwrap();
        let error = get(&endpoint, 16, Instant::now() + Duration::from_secs(1), None).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(Failure::from_io(&error), Some(Failure::PlatformTrust));
    }
}
