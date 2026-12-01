//! One-shot framed block acquisition for an explicitly supplied accepted header.
//!
//! The returned owner contains complete checksum/header-bound bytes. C1 body
//! integrity is a separate borrowed `parse` call; no scan or authority follows
//! from acquisition. Local OS calls are checked around the shared deadline,
//! but safe std cannot forcibly interrupt a blocked filesystem/entropy call.

use std::{
    io::{self, Read},
    net::SocketAddr,
    path::Path,
    time::{Duration, Instant},
};

use crate::{
    block::{self, Block},
    contextual::Profile,
    hash::{Sha256, sha256, sha256d},
    peer::{Connection, check_deadline, wire},
};

mod spool;

use spool::Spool;

const CHUNK_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcquireLimits {
    pub max_block_bytes: usize,
    pub max_received_bytes: u64,
    pub timeout: Duration,
}

impl Default for AcquireLimits {
    fn default() -> Self {
        Self {
            max_block_bytes: 32_000_000,
            max_received_bytes: 64_000_000,
            timeout: Duration::from_secs(30),
        }
    }
}

pub use crate::peer::AcquireError;

#[derive(Debug)]
pub struct BlockPayload {
    bytes: Vec<u8>,
    header: [u8; 80],
}

impl BlockPayload {
    pub(crate) fn from_bytes(
        bytes: Vec<u8>,
        expected_header: &[u8; 80],
    ) -> Result<Self, AcquireError> {
        if bytes.get(..80) != Some(expected_header.as_slice()) {
            return Err(AcquireError::Protocol(
                "block differs from requested header",
            ));
        }
        Ok(Self {
            bytes,
            header: *expected_header,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn block_hash(&self) -> [u8; 32] {
        sha256d(&self.header)
    }
    pub fn parse(&self, limits: block::Limits) -> Result<Block<'_>, block::Error> {
        Block::parse(&self.bytes, &self.header, limits)
    }
}

/// One connection and request, with no discovery, retry or retained partial data.
pub fn acquire(
    peer: SocketAddr,
    profile: Profile,
    expected_header: &[u8; 80],
    spool_directory: &Path,
    limits: AcquireLimits,
) -> Result<BlockPayload, AcquireError> {
    let mut connection =
        Connection::open(peer, profile, limits.timeout, limits.max_received_bytes)?;
    acquire_on(
        &mut connection,
        expected_header,
        spool_directory,
        limits.max_block_bytes,
    )
}

/// The coordinator exclusively owns this already admitted connection. An error
/// discards it; only a complete verified response may be reused.
pub(crate) fn acquire_on(
    connection: &mut Connection,
    expected_header: &[u8; 80],
    spool_directory: &Path,
    max_block_bytes: usize,
) -> Result<BlockPayload, AcquireError> {
    let deadline = connection.deadline();
    let requested = sha256d(expected_header);
    connection.send("getdata", &wire::getdata_payload(&requested))?;
    loop {
        let frame = connection.read_frame()?;
        if frame.command() == "block" {
            let payload = receive_block(
                connection,
                &frame,
                expected_header,
                spool_directory,
                max_block_bytes,
                deadline,
            )?;
            check_deadline(deadline)?;
            return Ok(payload);
        }
        let payload = connection.read_control(&frame)?;
        match frame.command() {
            "version" | "verack" => {
                return Err(AcquireError::Protocol("repeated handshake message"));
            }
            "notfound" if wire::matching_notfound(&payload, &requested)? => {
                return Err(AcquireError::NotFound);
            }
            "ping" => connection.pong(&payload)?,
            _ => {}
        }
    }
}

fn receive_block(
    connection: &mut Connection,
    frame: &wire::Header,
    expected_header: &[u8; 80],
    directory: &Path,
    max_block_bytes: usize,
    deadline: Instant,
) -> Result<BlockPayload, AcquireError> {
    if frame.payload_len > max_block_bytes {
        return Err(AcquireError::ResourceLimit);
    }
    if frame.payload_len < 80 {
        return Err(AcquireError::Protocol(
            "block payload is shorter than its header",
        ));
    }
    let mut header = [0; 80];
    connection
        .read_exact(&mut header)
        .map_err(AcquireError::Network)?;
    check_deadline(deadline)?;
    if &header != expected_header {
        return Err(AcquireError::Protocol(
            "block differs from requested header",
        ));
    }
    let mut spool = Spool::create(directory)?;
    check_deadline(deadline)?;
    let digest = stream_payload(connection, frame.payload_len, &header, deadline, |chunk| {
        spool.write_all(chunk)
    })?;
    if digest[..4] != frame.checksum {
        return Err(AcquireError::Protocol("block checksum mismatch"));
    }
    check_deadline(deadline)?;
    let bytes = spool.into_bytes(frame.payload_len)?;
    check_deadline(deadline)?;
    if bytes.get(..80) != Some(expected_header.as_slice()) || sha256d(&bytes)[..4] != frame.checksum
    {
        return Err(AcquireError::Storage(io::Error::new(
            io::ErrorKind::InvalidData,
            "loaded block checksum or header mismatch",
        )));
    }
    check_deadline(deadline)?;
    Ok(BlockPayload {
        bytes,
        header: *expected_header,
    })
}

// This production loop is also the bounded stream test boundary. The sink is
// the concrete anonymous spool; it is not a public storage/provider interface.
fn stream_payload(
    reader: &mut impl Read,
    payload_len: usize,
    header: &[u8; 80],
    deadline: Instant,
    mut write: impl FnMut(&[u8]) -> Result<(), AcquireError>,
) -> Result<[u8; 32], AcquireError> {
    let mut remaining_bytes =
        payload_len
            .checked_sub(header.len())
            .ok_or(AcquireError::Protocol(
                "block payload is shorter than its header",
            ))?;
    let mut hash = Sha256::new();
    check_deadline(deadline)?;
    write(header)?;
    check_deadline(deadline)?;
    hash.update(header);
    let mut buffer = [0; CHUNK_BYTES];
    while remaining_bytes != 0 {
        let length = remaining_bytes.min(buffer.len());
        check_deadline(deadline)?;
        reader
            .read_exact(&mut buffer[..length])
            .map_err(AcquireError::Network)?;
        check_deadline(deadline)?;
        write(&buffer[..length])?;
        check_deadline(deadline)?;
        hash.update(&buffer[..length]);
        remaining_bytes -= length;
    }
    let digest = sha256(&hash.finalize());
    check_deadline(deadline)?;
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    struct ShortRead<'a> {
        bytes: &'a [u8],
        calls: usize,
        largest_request: usize,
    }
    impl Read for ShortRead<'_> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            self.largest_request = self.largest_request.max(output.len());
            if self.calls % 7 == 1 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let count = output.len().min(self.bytes.len()).min(29);
            output[..count].copy_from_slice(&self.bytes[..count]);
            self.bytes = &self.bytes[count..];
            Ok(count)
        }
    }

    #[derive(Default)]
    struct ShortWrite {
        bytes: Vec<u8>,
        calls: usize,
        largest_request: usize,
    }
    impl Write for ShortWrite {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            self.largest_request = self.largest_request.max(bytes.len());
            if self.calls % 5 == 1 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let count = bytes.len().min(31);
            self.bytes.extend_from_slice(&bytes[..count]);
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn production_stream_is_chunk_bounded_and_preserves_short_interrupted_progress() {
        let bytes: Vec<_> = (0..131_195).map(|index| (index % 251) as u8).collect();
        let header = bytes[..80].try_into().unwrap();
        let mut reader = ShortRead {
            bytes: &bytes[80..],
            calls: 0,
            largest_request: 0,
        };
        let mut writer = ShortWrite::default();
        let deadline = crate::peer::operation_deadline(Duration::from_secs(5)).unwrap();
        let mut writes = Vec::new();
        let hash = stream_payload(&mut reader, bytes.len(), header, deadline, |chunk| {
            writes.push(chunk.len());
            writer.write_all(chunk).map_err(AcquireError::Storage)
        })
        .unwrap();
        assert_eq!(writer.bytes, bytes);
        assert!(reader.bytes.is_empty());
        assert!(reader.calls > 3 && writer.calls > 4);
        assert_eq!(reader.largest_request, 65_536);
        assert_eq!(writer.largest_request, 65_536);
        assert_eq!(writes, [80, 65_536, 65_536, 43]);
        // Independently frozen hashlib SHA256d of byte[i] = i % 251,
        // length 131195. This is a stream proof, not a synthetic block oracle.
        let expected = "13eaf9ed649fddadc3a6ead164d3183fde51494c39f31e1d6ee1304b60fd7735";
        let actual: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn invalid_or_expired_deadline_cannot_start_stream_io() {
        assert!(matches!(
            crate::peer::operation_deadline(Duration::ZERO),
            Err(AcquireError::InvalidLimits)
        ));
        assert!(matches!(
            crate::peer::operation_deadline(Duration::MAX),
            Err(AcquireError::InvalidLimits)
        ));
        let mut reader = ShortRead {
            bytes: &[1],
            calls: 0,
            largest_request: 0,
        };
        let mut writes = 0;
        let result = stream_payload(&mut reader, 81, &[0; 80], Instant::now(), |_| {
            writes += 1;
            Ok(())
        });
        assert!(
            matches!(result, Err(AcquireError::Network(error)) if error.kind() == io::ErrorKind::TimedOut)
        );
        assert_eq!(reader.calls, 0);
        assert_eq!(writes, 0);
    }
}
