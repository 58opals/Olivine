//! Proxy selection and bounded HTTP CONNECT for the HTTPS transport.

use std::{
    ffi::OsString,
    io::{self, Read, Write},
    net::{Ipv6Addr, TcpStream},
    time::Instant,
};

use super::{hello::dns_name, time_left};

const DEFAULT_PORT: u16 = 1080;
const PROXY_VALUE_LIMIT: usize = 512;
const BYPASS_VALUE_LIMIT: usize = 16 * 1024;
const HEAD_LIMIT: usize = 8 * 1024;
const MAX_INFORMATIONAL: usize = 4;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Proxy {
    pub(super) name: String,
    pub(super) port: u16,
}

pub(super) fn selected(
    name: &str,
    lookup: impl Fn(&str) -> Option<OsString>,
) -> io::Result<Option<Proxy>> {
    let nonempty = |key| lookup(key).filter(|value| !value.is_empty());
    let Some(proxy) = ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
        .into_iter()
        .find_map(nonempty)
    else {
        return Ok(None);
    };

    if let Some(bypass) = nonempty("no_proxy").or_else(|| nonempty("NO_PROXY")) {
        let list = bypass
            .to_str()
            .filter(|text| text.len() <= BYPASS_VALUE_LIMIT)
            .ok_or_else(unsupported_proxy)?;
        if bypasses(name, list) {
            return Ok(None);
        }
    }

    let text = proxy
        .to_str()
        .filter(|text| text.len() <= PROXY_VALUE_LIMIT)
        .ok_or_else(unsupported_proxy)?;
    Proxy::parse(text).map(Some)
}

fn bypasses(name: &str, list: &str) -> bool {
    if list == "*" {
        return true;
    }

    for segment in list.split(',') {
        let field = segment.trim_start_matches([' ', '\t']);
        let end = field.find([' ', '\t']).unwrap_or(field.len());
        let (token, rest) = field.split_at(end);
        let token = token.strip_suffix('.').unwrap_or(token);
        let suffix = token.strip_prefix('.').unwrap_or(token);
        if !suffix.is_empty()
            && name.len().checked_sub(suffix.len()).is_some_and(|offset| {
                name.get(offset..)
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
                    && (offset == 0 || name.as_bytes()[offset - 1] == b'.')
            })
        {
            return true;
        }
        if !rest.trim_start_matches([' ', '\t']).is_empty() {
            break;
        }
    }
    false
}

impl Proxy {
    fn parse(input: &str) -> io::Result<Self> {
        let authority = match input.split_once("://") {
            Some((scheme, authority)) if scheme.eq_ignore_ascii_case("http") => authority,
            Some(_) => return Err(unsupported_proxy()),
            None => input,
        };
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        let (name, port) = if let Some(address) = authority.strip_prefix('[') {
            let (host, tail) = address.split_once(']').ok_or_else(unsupported_proxy)?;
            host.parse::<Ipv6Addr>().map_err(|_| unsupported_proxy())?;
            let port = if tail.is_empty() {
                None
            } else {
                Some(tail.strip_prefix(':').ok_or_else(unsupported_proxy)?)
            };
            (host, port)
        } else {
            let (host, port) = authority
                .split_once(':')
                .map_or((authority, None), |(host, port)| (host, Some(port)));
            if !dns_name(host.strip_suffix('.').unwrap_or(host)) {
                return Err(unsupported_proxy());
            }
            (host, port)
        };

        let port = match port {
            Some(digits) => {
                if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(unsupported_proxy());
                }
                digits
                    .parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or_else(unsupported_proxy)?
            }
            None => DEFAULT_PORT,
        };
        Ok(Self {
            name: name.to_owned(),
            port,
        })
    }
}

fn unsupported_proxy() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "HTTPS requires an unauthenticated HTTP proxy address",
    )
}

pub(super) fn establish(
    stream: &mut TcpStream,
    name: &str,
    port: u16,
    deadline: Instant,
) -> io::Result<()> {
    let authority = format!("{name}:{port}");
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    let mut pending = request.as_bytes();
    while !pending.is_empty() {
        stream.set_write_timeout(Some(time_left(deadline)?))?;
        match stream.write(pending) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => pending = &pending[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }

    let mut remaining = HEAD_LIMIT;
    for _ in 0..=MAX_INFORMATIONAL {
        let response = read_head(stream, deadline, remaining)?;
        remaining -= response.len();
        match response_status(&response)? {
            200..=299 => return Ok(()),
            100 | 102..=199 => continue,
            407 => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "HTTP proxy requires authentication",
                ));
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "HTTP proxy refused the CONNECT request",
                ));
            }
        }
    }
    Err(invalid_response())
}

fn read_head(stream: &mut TcpStream, deadline: Instant, limit: usize) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut bytes = [0; 1024];
    while head.len() < limit {
        stream.set_read_timeout(Some(time_left(deadline)?))?;
        let available = (limit - head.len()).min(bytes.len());
        let count = match stream.peek(&mut bytes[..available]) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let previous = head.len();
        head.extend_from_slice(&bytes[..count]);
        let from = previous.saturating_sub(3);
        let end = head[from..]
            .windows(4)
            .position(|suffix| suffix == b"\r\n\r\n")
            .map(|at| from + at + 4);

        // Consume only the head. A successful CONNECT may already be
        // followed by tunnel bytes in the same TCP read buffer.
        let consumed = end.map_or(count, |end| end - previous);
        stream.read_exact(&mut bytes[..consumed])?;
        if let Some(end) = end {
            head.truncate(end);
            time_left(deadline)?;
            return Ok(head);
        }
    }
    Err(invalid_response())
}

fn response_status(head: &[u8]) -> io::Result<u16> {
    let mut lines = head[..head.len() - 2].split_inclusive(|byte| *byte == b'\n');
    let status = lines
        .next()
        .and_then(|line| line.strip_suffix(b"\r\n"))
        .ok_or_else(invalid_response)?;
    let status = status
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| status.strip_prefix(b"HTTP/1.0 "))
        .ok_or_else(invalid_response)?;
    let ([first, second, third, b' '], reason) = status
        .split_first_chunk::<4>()
        .ok_or_else(invalid_response)?
    else {
        return Err(invalid_response());
    };
    if ![first, second, third].into_iter().all(u8::is_ascii_digit) || !field_text(reason) {
        return Err(invalid_response());
    }

    for line in lines {
        let line = line.strip_suffix(b"\r\n").ok_or_else(invalid_response)?;
        let colon = line
            .iter()
            .position(|byte| *byte == b':')
            .ok_or_else(invalid_response)?;
        if colon == 0
            || !line[..colon]
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte))
            || !field_text(&line[colon + 1..])
        {
            return Err(invalid_response());
        }
    }

    // For a successful CONNECT the header terminator ends the HTTP message,
    // irrespective of Content-Length or Transfer-Encoding fields.
    Ok(u16::from(first - b'0') * 100 + u16::from(second - b'0') * 10 + u16::from(third - b'0'))
}

fn field_text(value: &[u8]) -> bool {
    value
        .iter()
        .all(|byte| matches!(byte, b'\t' | b' '..=b'~' | 0x80..=0xff))
}

fn invalid_response() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or oversized HTTP proxy response",
    )
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    use super::*;

    fn configured(entries: &[(&str, &str)]) -> io::Result<Option<Proxy>> {
        selected("tip.chain.example", |key| {
            entries
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| OsString::from(value))
        })
    }

    #[test]
    fn https_proxy_selection_matches_curl_precedence_and_empty_values() {
        let route = [
            ("https_proxy", "preferred.example:1081"),
            ("HTTPS_PROXY", "uppercase.example:1082"),
            ("all_proxy", "general.example:1083"),
            ("ALL_PROXY", "uppercase-general.example:1084"),
            ("HTTP_PROXY", "wrong-scheme.example"),
        ];
        for (offset, (_, address)) in route[..4].iter().enumerate() {
            assert_eq!(
                configured(&route[offset..]).unwrap(),
                Some(Proxy::parse(address).unwrap())
            );
        }
        assert!(configured(&route[4..]).unwrap().is_none());
        assert_eq!(
            configured(&[("https_proxy", ""), route[1]]).unwrap(),
            Some(Proxy::parse(route[1].1).unwrap())
        );
    }

    #[test]
    fn bypass_requires_a_dns_label_boundary_and_an_exact_wildcard_setting() {
        let proxy = ("https_proxy", "proxy.example");
        for subject in [
            "*",
            "CHAIN.example",
            ", .CHAIN.example. ,",
            "tip.chain.example",
        ] {
            assert!(
                configured(&[proxy, ("no_proxy", subject)])
                    .unwrap()
                    .is_none()
            );
        }
        for subject in [
            "hain.example",
            "*.chain.example",
            "tip.chain.example:443",
            "*, other.example",
            "other.example tip.chain.example",
            "127.0.0.0/8",
        ] {
            assert!(
                configured(&[proxy, ("no_proxy", subject)])
                    .unwrap()
                    .is_some()
            );
        }
        assert!(
            configured(&[proxy, ("no_proxy", "elsewhere.example"), ("NO_PROXY", "*")])
                .unwrap()
                .is_some()
        );
        assert!(
            configured(&[proxy, ("no_proxy", ""), ("NO_PROXY", "*")])
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn requires_http_proxy_authority_without_credentials() {
        for (value, name, port) in [
            ("proxy.example", "proxy.example", 1080),
            ("HTTP://proxy.example:8080/", "proxy.example", 8080),
            ("localhost:8080", "localhost", 8080),
            ("127.0.0.1:8080", "127.0.0.1", 8080),
            ("http://[::1]:8080", "::1", 8080),
        ] {
            assert_eq!(
                Proxy::parse(value).unwrap(),
                Proxy {
                    name: name.into(),
                    port
                }
            );
        }
        for value in [
            "https://proxy.example",
            "socks5h://proxy.example",
            "http://name:password@proxy.example",
            "http://proxy.example/path",
            "http://proxy.example?query",
            "proxy.example:0",
            "proxy.example:+123",
            "proxy.example:65536",
            "http://[::1]suffix",
            "proxy.example\r\nExtra:yes",
        ] {
            let error =
                configured(&[("https_proxy", value), ("all_proxy", "backup.example")]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert_eq!(
                error.to_string(),
                "HTTPS requires an unauthenticated HTTP proxy address"
            );
        }
    }

    fn exchange(parts: Vec<Vec<u8>>, read_tunnel: bool) -> io::Result<Vec<u8>> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let expected =
            b"CONNECT tip.chain.example:443 HTTP/1.1\r\nHost: tip.chain.example:443\r\n\r\n";
        let server = thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = vec![0; expected.len()];
            client.read_exact(&mut request).unwrap();
            assert_eq!(request, expected);
            for part in parts {
                if client.write_all(&part).is_err() {
                    break;
                }
            }
        });

        let result = establish(
            &mut stream,
            "tip.chain.example",
            443,
            Instant::now() + Duration::from_secs(2),
        )
        .and_then(|()| {
            let mut bytes = Vec::new();
            if read_tunnel {
                stream.read_to_end(&mut bytes)?;
            }
            Ok(bytes)
        });
        server.join().unwrap();
        result
    }

    #[test]
    fn connect_preserves_tunnel_bytes_and_ignores_success_response_framing() {
        let tunnel = b"\x16\x03\x03\x00\x01\x02";
        let reply = b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.0 200 Established\r\nContent-Length: 9\r\nTransfer-Encoding: chunked\r\n\r\n";
        let mut suffix = reply[reply.len() - 3..].to_vec();
        suffix.extend(tunnel);
        assert_eq!(
            exchange(vec![reply[..reply.len() - 3].to_vec(), suffix], true).unwrap(),
            tunnel
        );
    }

    #[test]
    fn connect_rejects_authentication_refusals_and_invalid_or_overlong_headers() {
        for (reply, expected) in [
            (
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n"
                    .to_vec(),
                io::ErrorKind::PermissionDenied,
            ),
            (
                b"HTTP/1.1 403 Forbidden\r\n\r\n".to_vec(),
                io::ErrorKind::ConnectionRefused,
            ),
            (
                b"HTTP/1.1 200 Established\nNot-CRLF: true\r\n\r\n".to_vec(),
                io::ErrorKind::InvalidData,
            ),
            (
                [
                    b"HTTP/1.1 200 Established\r\nLarge: ".as_slice(),
                    &vec![b'a'; HEAD_LIMIT],
                    b"\r\n\r\n",
                ]
                .concat(),
                io::ErrorKind::InvalidData,
            ),
        ] {
            assert_eq!(exchange(vec![reply], false).unwrap_err().kind(), expected);
        }
    }
}
