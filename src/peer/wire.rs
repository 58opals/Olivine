//! Private framing and bounded modern-peer payloads for explicit peer acquisition.
//! Wire facts are pinned to BCHN 07576013; the selected version, service and
//! full-block limits are Olivine's receiver profile, not general peer policy.

use std::io::{Read, Write};

use super::AcquireError;
use crate::{
    contextual::Profile,
    hash::{Sha256, sha256, sha256d},
};

const HEADER_BYTES: usize = 24;
const ORDINARY_BYTES: usize = 2 * 1024 * 1024;
const HARD_BLOCK_BYTES: usize = 2_000_000_000;
const CHUNK_BYTES: usize = 64 * 1024;
pub(crate) const VERSION: i32 = 70_016;
const USER_AGENT: &[u8] = b"/Olivine:0.1.0/";

#[derive(Clone, Copy, Debug)]
pub(crate) struct Header {
    command: [u8; 12],
    command_len: usize,
    pub(crate) payload_len: usize,
    pub(crate) checksum: [u8; 4],
}

impl Header {
    pub(crate) fn command(&self) -> &str {
        std::str::from_utf8(&self.command[..self.command_len])
            .expect("wire command was checked as printable ASCII")
    }
}

fn magic(profile: Profile) -> [u8; 4] {
    match profile {
        Profile::Mainnet => [0xe3, 0xe1, 0xf3, 0xe8],
        Profile::Chipnet => [0xe2, 0xb7, 0xda, 0xaf],
    }
}

fn command_length(command: &[u8; 12]) -> Result<usize, AcquireError> {
    let length = command.iter().position(|byte| *byte == 0).unwrap_or(12);
    if length == 0
        || !command[..length]
            .iter()
            .all(|byte| (b' '..=b'~').contains(byte))
        || command[length..].iter().any(|byte| *byte != 0)
    {
        return Err(AcquireError::Protocol("invalid command encoding"));
    }
    Ok(length)
}

fn check_payload_length(command: &str, length: usize) -> Result<(), AcquireError> {
    if command == "block" {
        if length > HARD_BLOCK_BYTES {
            return Err(AcquireError::Protocol("block payload exceeds hard ceiling"));
        }
    } else if length > ORDINARY_BYTES {
        return Err(AcquireError::Protocol(
            "ordinary payload exceeds wire ceiling",
        ));
    }
    Ok(())
}

/// Reserve the full frame before its payload can be accepted. On failure the
/// attempt terminates; a rejected frame cannot be retried against this budget.
pub(crate) fn read_header(
    reader: &mut impl Read,
    profile: Profile,
    remaining: &mut u64,
) -> Result<Header, AcquireError> {
    if *remaining < HEADER_BYTES as u64 {
        return Err(AcquireError::ResourceLimit);
    }
    let mut bytes = [0; HEADER_BYTES];
    reader
        .read_exact(&mut bytes)
        .map_err(AcquireError::Network)?;
    if bytes[..4] != magic(profile) {
        return Err(AcquireError::Protocol("wrong network magic"));
    }
    let command = bytes[4..16].try_into().expect("fixed command width");
    let header = Header {
        command_len: command_length(&command)?,
        command,
        payload_len: usize::try_from(u32::from_le_bytes(
            bytes[16..20].try_into().expect("fixed length width"),
        ))
        .map_err(|_| AcquireError::ResourceLimit)?,
        checksum: bytes[20..24].try_into().expect("fixed checksum width"),
    };
    check_payload_length(header.command(), header.payload_len)?;
    let frame_bytes = HEADER_BYTES as u64 + header.payload_len as u64;
    *remaining = remaining
        .checked_sub(frame_bytes)
        .ok_or(AcquireError::ResourceLimit)?;
    Ok(header)
}

/// Ordinary payloads alone may use a whole-message buffer. Block bodies belong
/// to the concrete streaming/spool boundary in `block_download`.
pub(crate) fn read_control_payload(
    reader: &mut impl Read,
    header: &Header,
) -> Result<Vec<u8>, AcquireError> {
    if header.command() == "block" || header.payload_len > ORDINARY_BYTES {
        return Err(AcquireError::Protocol("block payload requires streaming"));
    }
    let mut payload = Vec::new();
    payload
        .try_reserve_exact(header.payload_len)
        .map_err(|_| AcquireError::ResourceLimit)?;
    payload.resize(header.payload_len, 0);
    let mut hasher = Sha256::new();
    for chunk in payload.chunks_mut(CHUNK_BYTES) {
        reader.read_exact(chunk).map_err(AcquireError::Network)?;
        hasher.update(chunk);
    }
    if sha256(&hasher.finalize())[..4] != header.checksum {
        return Err(AcquireError::Protocol("payload checksum mismatch"));
    }
    Ok(payload)
}

pub(crate) fn write_message(
    writer: &mut impl Write,
    profile: Profile,
    command: &str,
    payload: &[u8],
) -> Result<(), AcquireError> {
    if command.is_empty()
        || command.len() > 12
        || !command.bytes().all(|byte| (b' '..=b'~').contains(&byte))
    {
        return Err(AcquireError::Protocol("invalid outgoing command"));
    }
    check_payload_length(command, payload.len())?;
    let length = u32::try_from(payload.len()).map_err(|_| AcquireError::ResourceLimit)?;
    let mut header = [0; HEADER_BYTES];
    header[..4].copy_from_slice(&magic(profile));
    header[4..4 + command.len()].copy_from_slice(command.as_bytes());
    header[16..20].copy_from_slice(&length.to_le_bytes());
    header[20..].copy_from_slice(&sha256d(payload)[..4]);
    writer.write_all(&header).map_err(AcquireError::Network)?;
    for chunk in payload.chunks(CHUNK_BYTES) {
        writer.write_all(chunk).map_err(AcquireError::Network)?;
    }
    Ok(())
}

pub(crate) fn encode_version(nonce: u64, timestamp: i64) -> [u8; 101] {
    let mut payload = [0; 101];
    payload[..4].copy_from_slice(&VERSION.to_le_bytes());
    payload[12..20].copy_from_slice(&timestamp.to_le_bytes());
    payload[72..80].copy_from_slice(&nonce.to_le_bytes());
    payload[80] = USER_AGENT.len() as u8;
    payload[81..96].copy_from_slice(USER_AGENT);
    payload
}

pub(crate) fn validate_peer_version(payload: &[u8], our_nonce: u64) -> Result<(), AcquireError> {
    if payload.len() > ORDINARY_BYTES {
        return Err(AcquireError::Protocol("oversized version payload"));
    }
    let mut cursor = Cursor::new(payload);
    let version = i32::from_le_bytes(cursor.array()?);
    let services = u64::from_le_bytes(cursor.array()?);
    if version < VERSION || services & 1 == 0 {
        return Err(AcquireError::UnsupportedPeer);
    }
    cursor.take(8 + 26 + 26)?; // Peer timestamp and addresses carry no authority.
    if u64::from_le_bytes(cursor.array()?) == our_nonce {
        return Err(AcquireError::SelfConnection);
    }
    let user_agent_bytes = cursor.compact_size()?;
    if user_agent_bytes > 256 {
        return Err(AcquireError::Protocol("peer user agent exceeds 256 bytes"));
    }
    cursor.take(user_agent_bytes as usize)?;
    cursor.take(4)?; // Starting height is unauthenticated metadata.
    if !cursor.is_empty() && cursor.array::<1>()?[0] > 1 {
        return Err(AcquireError::Protocol("invalid peer relay flag"));
    }
    // The known modern prefix is bounded and complete; unknown trailing version
    // extensions are ignored rather than mistaken for additional authority.
    Ok(())
}

pub(crate) fn getdata_payload(hash: &[u8; 32]) -> [u8; 37] {
    let mut payload = [0; 37];
    payload[0] = 1;
    payload[1] = 2;
    payload[5..].copy_from_slice(hash);
    payload
}

pub(crate) fn matching_notfound(
    payload: &[u8],
    requested_hash: &[u8; 32],
) -> Result<bool, AcquireError> {
    Ok(inventory(payload)?.any(|(kind, hash)| kind == 2 && hash == *requested_hash))
}

pub(crate) fn inventory(
    payload: &[u8],
) -> Result<impl Iterator<Item = (u32, [u8; 32])> + '_, AcquireError> {
    let mut cursor = Cursor::new(payload);
    let count = cursor.compact_size()?;
    if count > 50_000 {
        return Err(AcquireError::Protocol("inventory exceeds 50000 entries"));
    }
    if cursor.rest.len() != count as usize * 36 {
        return Err(AcquireError::Protocol("invalid inventory length"));
    }
    Ok(cursor.rest.as_chunks::<36>().0.iter().map(|entry| {
        let kind = u32::from_le_bytes(entry[..4].try_into().expect("fixed inventory type width"));
        let hash = entry[4..].try_into().expect("fixed inventory hash width");
        (kind, hash)
    }))
}

/// Canonical bounded peer quantities share this cursor. Block transaction
/// syntax remains with its separate parser owner.
pub(crate) struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], AcquireError> {
        let result = self
            .rest
            .get(..length)
            .ok_or(AcquireError::Protocol("truncated peer payload"))?;
        self.rest = &self.rest[length..];
        Ok(result)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], AcquireError> {
        Ok(self.take(N)?.try_into().expect("fixed cursor field width"))
    }

    pub(crate) fn compact_size(&mut self) -> Result<u64, AcquireError> {
        let (value, minimum) = match self.array::<1>()?[0] {
            0xfd => (u16::from_le_bytes(self.array()?) as u64, 0xfd),
            0xfe => (u32::from_le_bytes(self.array()?) as u64, 0x1_0000),
            0xff => (u64::from_le_bytes(self.array()?), 0x1_0000_0000),
            value => return Ok(value as u64),
        };
        if value < minimum {
            return Err(AcquireError::Protocol("noncanonical peer CompactSize"));
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURES: &str = include_str!("../../tests/fixtures/transport-frames-v1.tsv");
    const FIXED_NONCE: u64 = 0x0102_0304_0506_0708;

    fn fixture(id: &str) -> Vec<u8> {
        let fields: Vec<_> = FIXTURES
            .lines()
            .find(|line| line.split('\t').next() == Some(id))
            .unwrap()
            .split('\t')
            .collect();
        hex(fields[3])
    }

    fn hex(encoded: &str) -> Vec<u8> {
        let (pairs, tail) = encoded.as_bytes().as_chunks::<2>();
        assert!(tail.is_empty());
        pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn empty_commands_are_rejected() {
        // Mainnet header with empty command/payload and the independently
        // published SHA256d(empty)[..4] checksum. Nonempty is our receiver rule.
        let frame = hex("e3e1f3e8000000000000000000000000000000005df6e0e2");
        let mut remaining = frame.len() as u64;
        let incoming = read_header(
            &mut std::io::Cursor::new(frame),
            Profile::Mainnet,
            &mut remaining,
        );
        let mut output = Vec::new();
        let outgoing = write_message(&mut output, Profile::Mainnet, "", &[]);
        assert!(
            incoming.is_err() && outgoing.is_err(),
            "incoming {incoming:?}; outgoing {outgoing:?}"
        );
        assert!(output.is_empty());
    }

    #[test]
    fn independent_wire_literals_match_both_codec_directions() {
        // This static table was frozen independently with Python struct/hashlib
        // before these helpers were implemented; no expected frame uses them.
        let mut count = 0;
        for line in FIXTURES.lines().filter(|line| !line.starts_with('#')) {
            let fields: Vec<_> = line.split('\t').collect();
            let profile = match fields[1] {
                "mainnet" => Profile::Mainnet,
                "chipnet" => Profile::Chipnet,
                _ => panic!("unknown independent fixture profile"),
            };
            let payload = if fields[3] == "-" {
                Vec::new()
            } else {
                hex(fields[3])
            };
            let frame = hex(fields[4]);
            let mut incoming = std::io::Cursor::new(&frame);
            let mut remaining = frame.len() as u64;
            let header = read_header(&mut incoming, profile, &mut remaining).unwrap();
            assert_eq!(header.command(), fields[2], "{}", fields[0]);
            assert_eq!(remaining, 0);
            assert_eq!(
                read_control_payload(&mut incoming, &header).unwrap(),
                payload
            );
            assert_eq!(incoming.position(), frame.len() as u64);
            let mut emitted = Vec::new();
            write_message(&mut emitted, profile, fields[2], &payload).unwrap();
            assert_eq!(emitted, frame, "{}", fields[0]);
            if fields[0].ends_with("version-client-fixed") {
                assert_eq!(
                    encode_version(FIXED_NONCE, 1_790_790_309).as_slice(),
                    payload
                );
            } else if fields[0].ends_with("version-peer-fixed") {
                validate_peer_version(&payload, FIXED_NONCE).unwrap();
            } else if fields[2] == "getdata" {
                let hash = payload[5..].try_into().unwrap();
                assert_eq!(getdata_payload(hash).as_slice(), payload);
            }
            count += 1;
        }
        assert_eq!(count, 22);
    }

    #[test]
    fn consumed_inventory_quantities_are_canonical_and_complete() {
        let payload = fixture("mainnet-notfound-checkpoint");
        let requested = payload[5..].try_into().unwrap();
        assert!(matching_notfound(&payload, requested).unwrap());
        assert!(!matching_notfound(&[0], requested).unwrap());
        for prefix in ["fd0100", "fe01000000", "ff0100000000000000"] {
            let mut noncanonical = hex(prefix);
            noncanonical.extend_from_slice(&payload[1..]);
            assert!(matching_notfound(&noncanonical, requested).is_err());
        }
        let mut trailing = payload.clone();
        trailing.push(0);
        assert!(matching_notfound(&trailing, requested).is_err());
        assert!(matching_notfound(&payload[..payload.len() - 1], requested).is_err());
        assert!(matching_notfound(&hex("fd51c3"), requested).is_err()); // 50,001.
        let mut flagged_kind = payload.clone();
        flagged_kind[4] = 0x20;
        assert!(!matching_notfound(&flagged_kind, requested).unwrap());

        // A full 253-entry vector exercises the canonical u16 count width.
        let mut many = hex("fdfd00");
        for _ in 0..253 {
            many.extend_from_slice(&payload[1..]);
        }
        assert!(matching_notfound(&many, requested).unwrap());
    }

    #[test]
    fn frame_limits_reserve_before_payload_reads() {
        let frame = hex("e3e1f3e876657261636b000000000000000000005df6e0e2");
        let mut input = std::io::Cursor::new(&frame);
        let mut remaining = 23;
        assert!(matches!(
            read_header(&mut input, Profile::Mainnet, &mut remaining),
            Err(AcquireError::ResourceLimit)
        ));
        assert_eq!(input.position(), 0);
        assert_eq!(remaining, 23);

        // These lengths are the selected receiver policy, independent of BCHN's
        // ABLA-based block-like envelope allowance. No payload bytes are given.
        for (command, length, valid) in [
            ("block", 2_000_000_000_u32, true),
            ("block", 2_000_000_001, false),
            ("notice", 2_097_152, true),
            ("notice", 2_097_153, false),
            ("cmpctblock", 2_097_153, false),
        ] {
            let mut header = frame.clone();
            header[4..16].fill(0);
            header[4..4 + command.len()].copy_from_slice(command.as_bytes());
            header[16..20].copy_from_slice(&length.to_le_bytes());
            let mut input = std::io::Cursor::new(&header);
            let mut remaining = u64::MAX;
            let result = read_header(&mut input, Profile::Mainnet, &mut remaining);
            assert_eq!(result.is_ok(), valid, "{command} {length}");
            assert_eq!(input.position(), 24);
            if valid {
                assert_eq!(remaining, u64::MAX - 24 - u64::from(length));
            }
            if command == "notice" && valid {
                let mut input = std::io::Cursor::new(&header);
                let mut remaining = 24 + u64::from(length) - 1;
                assert!(matches!(
                    read_header(&mut input, Profile::Mainnet, &mut remaining),
                    Err(AcquireError::ResourceLimit)
                ));
                assert_eq!(input.position(), 24);
                assert_eq!(remaining, 24 + u64::from(length) - 1);
            }
        }
    }

    #[test]
    fn short_interrupted_control_io_uses_bounded_requests() {
        // Python struct/hashlib oracle: 65,537 bytes of 0xa5. Body SHA256 is
        // a3253bfa7d790dc6f5d41b75421bcc2c606e8043f9fad4331e8aae0a6c504cfa;
        // SHA256d(payload)[..4] is 3bc93390, frozen before implementation.
        let mut frame = hex("e3e1f3e86e6f74696365000000000000010001003bc93390");
        frame.extend(std::iter::repeat_n(0xa5, 65_537));
        let mut io = FragmentedIo {
            input: std::io::Cursor::new(frame),
            output: Vec::new(),
            reads: 0,
            writes: 0,
            max_read: 0,
            max_write: 0,
        };
        let mut remaining = 65_561;
        let header = read_header(&mut io, Profile::Mainnet, &mut remaining).unwrap();
        let payload = read_control_payload(&mut io, &header).unwrap();
        assert_eq!(payload.len(), 65_537);
        assert!(payload.iter().all(|byte| *byte == 0xa5));
        assert_eq!(remaining, 0);
        write_message(&mut io, Profile::Mainnet, "notice", &payload).unwrap();
        assert_eq!(&io.output, io.input.get_ref());
        assert_eq!(io.max_read, 65_536);
        assert_eq!(io.max_write, 65_536);
    }

    struct FragmentedIo {
        input: std::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
        reads: usize,
        writes: usize,
        max_read: usize,
        max_write: usize,
    }

    impl Read for FragmentedIo {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.max_read = self.max_read.max(buffer.len());
            self.reads += 1;
            if self.reads.is_multiple_of(3) {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let length = buffer.len().min(11);
            self.input.read(&mut buffer[..length])
        }
    }

    impl Write for FragmentedIo {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.max_write = self.max_write.max(bytes.len());
            self.writes += 1;
            if self.writes.is_multiple_of(4) {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let length = bytes.len().min(7);
            self.output.extend_from_slice(&bytes[..length]);
            Ok(length)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}
