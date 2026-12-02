//! Bounded HTTP/1.1 response decoding for a single request.

use super::Result;

const HEADERS_LIMIT: usize = 8192;
pub(super) const MAX_BODY: usize = 32 * 1024 * 1024;
const MAX_CHUNKS: usize = 4096;
const MAX_CHUNK_DIGITS: usize = 16;
const LOCATION_LIMIT: usize = 2048;
const REDIRECT_BODY_LIMIT: usize = 4096;

#[derive(Clone, Copy)]
enum Frame {
    Headers,
    Fixed(usize),
    ChunkSize,
    Chunk(usize),
    ChunkEnd,
    LastChunk,
    Done,
}

enum Status {
    Ok,
    Redirect(Option<String>),
    PairingLookup { missing: bool },
}

pub(super) struct Response {
    frame: Frame,
    status: Status,
    pending: Vec<u8>,
    pub(super) body: Vec<u8>,
    max_body: usize,
    chunks: usize,
}

impl Response {
    pub(super) fn new(max_body: usize) -> Self {
        Self {
            frame: Frame::Headers,
            status: Status::Ok,
            pending: Vec::new(),
            body: Vec::new(),
            max_body,
            chunks: 0,
        }
    }

    pub(super) fn redirect() -> Self {
        Self {
            status: Status::Redirect(None),
            ..Self::new(REDIRECT_BODY_LIMIT)
        }
    }

    pub(super) fn into_location(self) -> Result<String> {
        match (self.frame, self.status) {
            (Frame::Done, Status::Redirect(Some(location))) => Ok(location),
            _ => Err("HTTP redirect needs one Location".into()),
        }
    }

    pub(super) fn pairing_lookup(max_body: usize) -> Self {
        Self {
            status: Status::PairingLookup { missing: false },
            ..Self::new(max_body)
        }
    }

    pub(super) fn into_pairing_record(self) -> Result<Option<Vec<u8>>> {
        match (self.frame, self.status) {
            (Frame::Done, Status::PairingLookup { missing }) => Ok((!missing).then_some(self.body)),
            _ => Err("incomplete HTTP pairing lookup".into()),
        }
    }

    pub(super) fn push(&mut self, record: &[u8]) -> Result<bool> {
        self.pending.extend_from_slice(record);
        let mut input = self.pending.as_slice();
        loop {
            self.frame = match self.frame {
                Frame::Headers => {
                    let Some(end) = input.windows(4).position(|part| part == b"\r\n\r\n") else {
                        if input.len() > HEADERS_LIMIT + 3 {
                            return Err("HTTP headers exceed the limit".into());
                        }
                        break;
                    };
                    if end > HEADERS_LIMIT {
                        return Err("HTTP headers exceed the limit".into());
                    }
                    let frame = headers(&input[..end], &mut self.max_body, &mut self.status)?;
                    input = &input[end + 4..];
                    frame
                }
                Frame::Fixed(remaining) => {
                    let size = remaining.min(input.len());
                    self.body.extend_from_slice(&input[..size]);
                    input = &input[size..];
                    if size != remaining {
                        self.frame = Frame::Fixed(remaining - size);
                        break;
                    }
                    Frame::Done
                }
                Frame::ChunkSize => {
                    let Some(end) = input.windows(2).position(|part| part == b"\r\n") else {
                        let partial_line =
                            input.len() == MAX_CHUNK_DIGITS + 1 && input.ends_with(b"\r");
                        if input.len() > MAX_CHUNK_DIGITS && !partial_line {
                            return Err("HTTP chunk length exceeds the limit".into());
                        }
                        break;
                    };
                    if end == 0
                        || end > MAX_CHUNK_DIGITS
                        || !input[..end].iter().all(u8::is_ascii_hexdigit)
                    {
                        return Err("invalid HTTP chunk length".into());
                    }
                    let size = usize::from_str_radix(std::str::from_utf8(&input[..end])?, 16)?;
                    if size > self.max_body - self.body.len() {
                        return Err("HTTP body exceeds the limit".into());
                    }
                    input = &input[end + 2..];
                    if size == 0 {
                        Frame::LastChunk
                    } else if self.chunks == MAX_CHUNKS {
                        return Err("HTTP chunk count exceeds the limit".into());
                    } else {
                        self.chunks += 1;
                        Frame::Chunk(size)
                    }
                }
                Frame::Chunk(remaining) => {
                    let size = remaining.min(input.len());
                    self.body.extend_from_slice(&input[..size]);
                    input = &input[size..];
                    if size != remaining {
                        self.frame = Frame::Chunk(remaining - size);
                        break;
                    }
                    Frame::ChunkEnd
                }
                Frame::ChunkEnd | Frame::LastChunk => {
                    if !input.starts_with(b"\r\n") {
                        if b"\r\n".starts_with(input) {
                            break;
                        }
                        // Trailers and chunk extensions are outside this profile.
                        return Err("invalid HTTP chunk terminator or unsupported trailers".into());
                    }
                    input = &input[2..];
                    if matches!(self.frame, Frame::LastChunk) {
                        Frame::Done
                    } else {
                        Frame::ChunkSize
                    }
                }
                Frame::Done => {
                    if !input.is_empty() {
                        return Err("trailing bytes beyond the HTTP response".into());
                    }
                    break;
                }
            };
        }
        self.pending.drain(..self.pending.len() - input.len());
        Ok(matches!(self.frame, Frame::Done))
    }
}

fn headers(input: &[u8], max_body: &mut usize, expected: &mut Status) -> Result<Frame> {
    let mut lines = std::str::from_utf8(input)?.split("\r\n");
    let status = lines.next().ok_or("missing HTTP response status")?;
    let status_is = |prefix| {
        status.strip_prefix(prefix).is_some_and(|reason| {
            reason
                .bytes()
                .all(|byte| matches!(byte, b'\t' | b' '..=b'~'))
        })
    };
    let valid_status = match expected {
        Status::Ok => status_is("HTTP/1.1 200 "),
        Status::Redirect(_) => status_is("HTTP/1.1 301 "),
        Status::PairingLookup { missing } => {
            *missing = status_is("HTTP/1.1 404 ");
            if *missing {
                *max_body = 0;
            }
            *missing || status_is("HTTP/1.1 200 ")
        }
    };
    if !valid_status {
        return Err("unexpected HTTP response status".into());
    }
    let mut length = None;
    let mut chunked = false;
    let mut encoding = false;
    for (index, line) in lines.enumerate() {
        if index >= 64 || !line.bytes().all(|byte| matches!(byte, b'\t' | b' '..=b'~')) {
            return Err("invalid HTTP response headers".into());
        }
        let (field, value) = line.split_once(':').ok_or("invalid HTTP header")?;
        if field.is_empty()
            || !field
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        {
            return Err("invalid HTTP header name".into());
        }
        let value = value.trim();
        if field.eq_ignore_ascii_case("content-length") {
            if length.is_some()
                || value.is_empty()
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err("invalid or duplicate HTTP Content-Length".into());
            }
            let value = value.parse::<usize>()?;
            if value > *max_body {
                return Err("HTTP body exceeds the limit".into());
            }
            length = Some(value);
        }
        if field.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err("unsupported HTTP transfer encoding".into());
            }
            chunked = true;
        }
        if field.eq_ignore_ascii_case("content-encoding") {
            if encoding || !value.eq_ignore_ascii_case("identity") {
                return Err("unsupported HTTP content encoding".into());
            }
            encoding = true;
        }
        if field.eq_ignore_ascii_case("location")
            && let Status::Redirect(location) = expected
        {
            if location.is_some()
                || value.is_empty()
                || value.len() > LOCATION_LIMIT
                || !value.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err("invalid or duplicate HTTP Location".into());
            }
            *location = Some(value.to_owned());
        }
    }
    if matches!(expected, Status::Redirect(None)) {
        return Err("HTTP redirect needs one Location".into());
    }
    match (length, chunked) {
        (Some(length), false) => Ok(Frame::Fixed(length)),
        (None, true) => Ok(Frame::ChunkSize),
        _ => Err("HTTP response has no unambiguous body framing".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_bounded_fixed_and_chunked_bodies_across_record_boundaries() {
        for bytes in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n2\r\nbc\r\n0\r\n\r\n",
        ] {
            for size in 1..bytes.len() {
                let mut response = Response::new(3);
                for part in bytes.chunks(size) {
                    assert_eq!(
                        response.push(part).unwrap(),
                        part.as_ptr_range().end == bytes.as_ptr_range().end
                    );
                }
                assert_eq!(response.body, b"abc");
            }
            assert!(Response::new(2).push(bytes).is_err());
        }
    }

    #[test]
    fn refuses_http_redirects_ambiguous_framing_and_unsupported_encodings() {
        for input in [
            "HTTP/1.1 301 Redirect\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Encoding: gzip\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: trailer\r\n\r\n",
        ] {
            assert!(Response::new(32).push(input.as_bytes()).is_err(), "{input}");
        }
    }

    #[test]
    fn pairing_lookup_distinguishes_a_body_from_framed_empty_not_found() {
        let mut found = Response::pairing_lookup(3);
        assert!(
            found
                .push(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
                .unwrap()
        );
        assert_eq!(
            found.into_pairing_record().unwrap().as_deref(),
            Some(&b"abc"[..])
        );

        for input in [
            &b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"[..],
            b"HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ] {
            let split = input.len() - 1;
            let mut response = Response::pairing_lookup(3);
            assert!(!response.push(&input[..split]).unwrap());
            assert!(response.push(&input[split..]).unwrap());
            assert!(response.into_pairing_record().unwrap().is_none());
            assert!(Response::new(3).push(input).is_err());
        }
    }

    #[test]
    fn pairing_lookup_refuses_malformed_absence_and_other_statuses() {
        for input in [
            "HTTP/1.1 404 Not Found\r\n\r\n",
            "HTTP/1.1 404 Not Found\r\nContent-Length: 1\r\n\r\na",
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\na",
            "HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n",
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n",
        ] {
            assert!(
                Response::pairing_lookup(3).push(input.as_bytes()).is_err(),
                "{input}"
            );
        }
    }

    #[test]
    fn accepts_one_redirect_location_across_fragmented_records() {
        const INPUT: &[u8] = b"HTTP/1.1 301 Moved Permanently\r\nLoCation: /chipnet/header.bin\r\nContent-Length: 0\r\n\r\n";
        for split in 1..INPUT.len() {
            let mut response = Response::redirect();
            assert!(!response.push(&INPUT[..split]).unwrap());
            assert!(response.push(&INPUT[split..]).unwrap());
            assert_eq!(response.into_location().unwrap(), "/chipnet/header.bin");
        }
        assert!(Response::new(16).push(INPUT).is_err());
    }

    #[test]
    fn redirects_require_exact_status_single_location_and_bounded_frame() {
        for bytes in [
            "HTTP/1.1 302 Found\r\nLocation: /first\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nLocation: /first\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 301 Moved\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 301 Moved\r\nLocation: /first\r\nlocation: /second\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 301 Moved\r\nLocation: /first /second\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 301 Moved\r\nLocation: /first\r\nContent-Length: 0\r\n\r\nx",
            "HTTP/1.1 301 Moved\r\nLocation: /first\r\nContent-Length: 4097\r\n\r\n",
        ] {
            assert!(
                Response::redirect().push(bytes.as_bytes()).is_err(),
                "{bytes}"
            );
        }
        let oversized = format!(
            "HTTP/1.1 301 Moved\r\nLocation: /{}\r\nContent-Length: 0\r\n\r\n",
            "a".repeat(LOCATION_LIMIT)
        );
        assert!(Response::redirect().push(oversized.as_bytes()).is_err());
    }
}
