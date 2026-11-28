use std::{
    fmt,
    io::{self, Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

use crate::chacha20poly1305::{Error as ChaChaError, chacha20poly1305_open, chacha20poly1305_seal};

use super::{
    Result, Secret, aes_gcm,
    hello::{Suite, length24},
    schedule::label,
};

pub const HANDSHAKE: u8 = 22;
pub const APPLICATION: u8 = 23;
const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const UNEXPECTED_MESSAGE: u8 = 10;
const BAD_RECORD_MAC: u8 = 20;
pub(super) const RECORD_PLAINTEXT: usize = 16 * 1024;
const RECORD_CIPHERTEXT: usize = RECORD_PLAINTEXT + 256;
const AEAD_TAG_BYTES: usize = 16;
const RECORD_COUNT: u32 = 4096;
const HANDSHAKE_BUFFER: usize = 16 * 1024;

pub(super) fn time_left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "HTTPS deadline elapsed"))
}

pub struct Wire {
    stream: TcpStream,
    deadline: Instant,
    read_records: u32,
}

impl Wire {
    pub fn new(stream: TcpStream, deadline: Instant) -> Self {
        Self {
            stream,
            deadline,
            read_records: 0,
        }
    }

    pub fn check_deadline(&self) -> Result<()> {
        time_left(self.deadline)?;
        Ok(())
    }

    fn read_into(&mut self, mut destination: &mut [u8]) -> Result<()> {
        while !destination.is_empty() {
            self.stream
                .set_read_timeout(Some(time_left(self.deadline)?))?;
            match self.stream.read(destination) {
                Ok(0) => return Err("connection closed before complete TLS record".into()),
                Ok(count) => destination = &mut destination[count..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn write(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            self.stream
                .set_write_timeout(Some(time_left(self.deadline)?))?;
            match self.stream.write(data) {
                Ok(0) => return Err("connection closed during TLS write".into()),
                Ok(count) => data = &data[count..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn read_record(&mut self) -> Result<Record> {
        let mut header = [0; 5];
        if self.read_records == RECORD_COUNT {
            return Err("TLS record count exceeded".into());
        }
        self.read_records += 1;
        self.read_into(&mut header)?;
        let [kind, major, minor, high, low] = header;
        if [major, minor] != [3, 3] {
            return Err("unexpected incoming TLS record version".into());
        }
        let length = usize::from(u16::from_be_bytes([high, low]));
        let limit = match kind {
            APPLICATION => RECORD_CIPHERTEXT,
            HANDSHAKE | CHANGE_CIPHER_SPEC | ALERT => RECORD_PLAINTEXT,
            _ => return Err("unsupported TLS record type".into()),
        };
        // A short protected record fails authentication rather than plaintext framing.
        if length > limit || (length == 0 && kind != APPLICATION) {
            return Err("invalid TLS record length".into());
        }
        let mut body = vec![0; length];
        self.read_into(&mut body)?;
        Ok(Record { header, body })
    }

    pub fn send_hello(&mut self, hello: &[u8]) -> Result<()> {
        let length = u16::try_from(hello.len())?.to_be_bytes();
        self.write(&[HANDSHAKE, 3, 1, length[0], length[1]])?;
        self.write(hello)
    }

    pub fn receive_server_hello(&mut self) -> Result<Vec<u8>> {
        let mut queue = HandshakeQueue::default();
        while queue.complete_length(512)?.is_none() {
            let record = self.read_record()?;
            if record.header[0] != HANDSHAKE {
                return Err("expected plaintext ServerHello".into());
            }
            queue.extend(&record.body, 512)?;
        }
        let message = queue.take()?.ok_or("missing ServerHello")?;
        queue.expect_empty()?;
        Ok(message)
    }

    pub fn send_encrypted(&mut self, cipher: &mut Cipher, kind: u8, data: &[u8]) -> Result<()> {
        let record = cipher.seal(kind, data)?;
        self.write(&record.header)?;
        self.write(&record.body)
    }

    pub(super) fn send_fatal_alert(&mut self, cipher: &mut Cipher, description: u8) -> Result<()> {
        self.send_encrypted(cipher, ALERT, &[2, description])
    }

    pub fn receive_encrypted(
        &mut self,
        cipher: &mut Cipher,
        accept_ccs: &mut bool,
    ) -> Result<(u8, Vec<u8>)> {
        let mut record = self.read_record()?;
        if record.header[0] == CHANGE_CIPHER_SPEC && *accept_ccs && record.body == [1] {
            record = self.read_record()?;
        }
        *accept_ccs = false;
        cipher.open(record)
    }

    pub(super) fn receive_encrypted_with_alert(
        &mut self,
        receive: &mut Cipher,
        send: &mut Cipher,
        accept_ccs: &mut bool,
    ) -> Result<(u8, Vec<u8>)> {
        self.receive_encrypted(receive, accept_ccs)
            .inspect_err(|error| {
                let description = if error.downcast_ref::<aes_gcm::OpenError>()
                    == Some(&aes_gcm::OpenError::Authentication)
                    || error.downcast_ref::<ChaChaError>() == Some(&ChaChaError::Authentication)
                {
                    BAD_RECORD_MAC
                } else if error.is::<InnerContentError>() {
                    UNEXPECTED_MESSAGE
                } else {
                    return;
                };
                // Preserve the record error if the peer or deadline prevents the alert.
                let _ = self.send_fatal_alert(send, description);
            })
    }
}

struct Record {
    header: [u8; 5],
    body: Vec<u8>,
}

#[derive(Debug)]
enum InnerContentError {
    MissingType,
    InvalidType,
}

impl fmt::Display for InnerContentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::MissingType => "missing TLS inner content type",
            Self::InvalidType => "invalid TLS inner content",
        })
    }
}

impl std::error::Error for InnerContentError {}

enum RecordKey {
    Aes128Gcm([u8; 16]),
    ChaCha20Poly1305([u8; 32]),
}

impl Drop for RecordKey {
    fn drop(&mut self) {
        let bytes: &mut [u8] = match self {
            Self::Aes128Gcm(key) => key,
            Self::ChaCha20Poly1305(key) => key,
        };
        bytes.fill(0);
        std::hint::black_box(bytes);
    }
}

pub struct Cipher {
    key: RecordKey,
    traffic_secret: Secret,
    iv: [u8; 12],
    sequence: u64,
}

impl Cipher {
    pub fn new(suite: Suite, traffic_secret: &[u8; 32]) -> Result<Self> {
        let key = match suite {
            Suite::Aes128Gcm => RecordKey::Aes128Gcm(label(traffic_secret, "key", b"")?),
            Suite::ChaCha20Poly1305 => {
                RecordKey::ChaCha20Poly1305(label(traffic_secret, "key", b"")?)
            }
        };
        Ok(Self {
            key,
            traffic_secret: Secret(*traffic_secret),
            iv: label(traffic_secret, "iv", b"")?,
            sequence: 0,
        })
    }

    pub(super) fn update(&mut self) -> Result<()> {
        let suite = match &self.key {
            RecordKey::Aes128Gcm(_) => Suite::Aes128Gcm,
            RecordKey::ChaCha20Poly1305(_) => Suite::ChaCha20Poly1305,
        };
        let next = Secret(label(&self.traffic_secret.0, "traffic upd", b"")?);
        *self = Self::new(suite, &next.0)?;
        Ok(())
    }

    fn nonce(&self) -> Result<[u8; 12]> {
        if self.sequence >= u64::from(RECORD_COUNT) {
            return Err("TLS key record limit reached".into());
        }
        let mut nonce = self.iv;
        for (byte, sequence) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
            *byte ^= sequence;
        }
        Ok(nonce)
    }

    fn seal(&mut self, kind: u8, plaintext: &[u8]) -> Result<Record> {
        if plaintext.len() > RECORD_PLAINTEXT {
            return Err("oversized TLS plaintext".into());
        }
        let length = u16::try_from(plaintext.len() + 1 + AEAD_TAG_BYTES)?.to_be_bytes();
        let header = [APPLICATION, 3, 3, length[0], length[1]];
        let nonce = self.nonce()?;
        let mut inner = Vec::with_capacity(plaintext.len() + 1);
        inner.extend_from_slice(plaintext);
        inner.push(kind);
        let body: Result<_> = match &self.key {
            RecordKey::Aes128Gcm(key) => aes_gcm::seal(key, &nonce, &header, &inner)
                .ok_or_else(|| "TLS AES-GCM record encryption failed".into()),
            RecordKey::ChaCha20Poly1305(key) => {
                chacha20poly1305_seal(key, &nonce, &header, &inner).map_err(Into::into)
            }
        };
        inner.fill(0);
        std::hint::black_box(inner.as_slice());
        let body = body?;
        self.sequence += 1;
        Ok(Record { header, body })
    }

    fn open(&mut self, record: Record) -> Result<(u8, Vec<u8>)> {
        if record.header[0] != APPLICATION {
            return Err("expected encrypted TLS record".into());
        }
        // TLSInnerPlaintext includes the type and any zero padding.
        if record.body.len() > RECORD_PLAINTEXT + 1 + AEAD_TAG_BYTES {
            return Err("oversized TLS inner plaintext".into());
        }
        let nonce = self.nonce()?;
        let mut plaintext = match &self.key {
            RecordKey::Aes128Gcm(key) => aes_gcm::open(key, &nonce, &record.header, &record.body)?,
            RecordKey::ChaCha20Poly1305(key) => {
                chacha20poly1305_open(key, &nonce, &record.header, &record.body)?
            }
        };
        let final_byte = plaintext
            .iter()
            .rposition(|byte| *byte != 0)
            .ok_or(InnerContentError::MissingType)?;
        let kind = plaintext[final_byte];
        if final_byte > RECORD_PLAINTEXT || !matches!(kind, APPLICATION | HANDSHAKE | ALERT) {
            return Err(InnerContentError::InvalidType.into());
        }
        self.sequence += 1;
        plaintext.truncate(final_byte);
        Ok((kind, plaintext))
    }
}

impl Drop for Cipher {
    fn drop(&mut self) {
        self.iv.fill(0);
        std::hint::black_box(&self.iv);
    }
}

#[derive(Default)]
pub struct HandshakeQueue(Vec<u8>);

impl HandshakeQueue {
    pub(super) fn extend(&mut self, content: &[u8], limit: usize) -> Result<()> {
        if self.0.len() + content.len() > limit {
            return Err("TLS handshake buffer exceeded".into());
        }
        self.0.extend_from_slice(content);
        Ok(())
    }

    fn complete_length(&self, limit: usize) -> Result<Option<usize>> {
        let Some([_, high, middle, low]) = self.0.first_chunk::<4>() else {
            return Ok(None);
        };
        let length = 4 + length24([*high, *middle, *low]);
        if length > limit {
            return Err("TLS handshake message too large".into());
        }
        Ok((self.0.len() >= length).then_some(length))
    }

    pub(super) fn take(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self
            .complete_length(HANDSHAKE_BUFFER)?
            .map(|length| self.0.drain(..length).collect()))
    }

    pub fn receive(
        &mut self,
        wire: &mut Wire,
        receive: &mut Cipher,
        send: &mut Cipher,
        accept_ccs: &mut bool,
    ) -> Result<Vec<u8>> {
        loop {
            if let Some(message) = self.take()? {
                return Ok(message);
            }
            let (kind, content) = wire.receive_encrypted_with_alert(receive, send, accept_ccs)?;
            if kind != HANDSHAKE || content.is_empty() {
                return Err("expected protected handshake message".into());
            }
            self.extend(&content, HANDSHAKE_BUFFER)?;
        }
    }

    pub fn expect_empty(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err("trailing handshake bytes before epoch change".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Shutdown, TcpListener};

    fn connected_wires() -> (Wire, Wire) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        (Wire::new(client, deadline), Wire::new(server, deadline))
    }

    #[test]
    fn alert_write_failure_preserves_the_authentication_error() {
        for (suite, message) in [
            (Suite::Aes128Gcm, "TLS AES-GCM record authentication failed"),
            (
                Suite::ChaCha20Poly1305,
                "ChaCha20-Poly1305 authentication failed",
            ),
        ] {
            let (mut client, mut server) = connected_wires();
            client.stream.shutdown(Shutdown::Write).unwrap();
            let mut receive = Cipher::new(suite, &[1; 32]).unwrap();
            let mut send = Cipher::new(suite, &[2; 32]).unwrap();
            let mut wrong_key = Cipher::new(suite, &[3; 32]).unwrap();
            server
                .send_encrypted(&mut wrong_key, APPLICATION, b"data")
                .unwrap();
            assert_eq!(
                client
                    .receive_encrypted_with_alert(&mut receive, &mut send, &mut false)
                    .unwrap_err()
                    .to_string(),
                message
            );
        }
    }

    #[test]
    fn deprotection_and_authenticated_content_failures_send_distinct_alerts() {
        for suite in [Suite::Aes128Gcm, Suite::ChaCha20Poly1305] {
            let receive = || Cipher::new(suite, &[1; 32]).unwrap();
            let send = || Cipher::new(suite, &[2; 32]).unwrap();
            let original = receive();
            let nonce = original.nonce().unwrap();
            let protect = |plaintext: &[u8]| {
                let size = u8::try_from(AEAD_TAG_BYTES + plaintext.len()).unwrap();
                let header = [APPLICATION, 3, 3, 0, size];
                match &original.key {
                    RecordKey::Aes128Gcm(key) => {
                        aes_gcm::seal(key, &nonce, &header, plaintext).unwrap()
                    }
                    RecordKey::ChaCha20Poly1305(key) => {
                        chacha20poly1305_seal(key, &nonce, &header, plaintext).unwrap()
                    }
                }
            };
            let authenticated_empty = protect(b"");
            let mut bad_tag = authenticated_empty.clone();
            bad_tag[0] ^= 1;
            for (body, alert) in [
                (vec![], BAD_RECORD_MAC),
                (vec![0; 15], BAD_RECORD_MAC),
                (bad_tag, BAD_RECORD_MAC),
                (authenticated_empty, UNEXPECTED_MESSAGE),
                (protect(&[u8::MAX]), UNEXPECTED_MESSAGE),
            ] {
                let (mut client, mut server) = connected_wires();
                server
                    .write(&[APPLICATION, 3, 3, 0, u8::try_from(body.len()).unwrap()])
                    .unwrap();
                server.write(&body).unwrap();
                let error = client
                    .receive_encrypted_with_alert(&mut receive(), &mut send(), &mut false)
                    .unwrap_err();
                assert_eq!(error.is::<InnerContentError>(), alert == UNEXPECTED_MESSAGE);
                assert_eq!(
                    server.receive_encrypted(&mut send(), &mut false).unwrap(),
                    (ALERT, vec![2, alert])
                );
            }
        }
    }

    #[test]
    fn records_authenticate_header_sequence_and_tag() {
        for suite in [Suite::ChaCha20Poly1305, Suite::Aes128Gcm] {
            let mut writer = Cipher::new(suite, &[42; 32]).unwrap();
            let mut reader = Cipher::new(suite, &[42; 32]).unwrap();
            let first = writer.seal(HANDSHAKE, b"test").unwrap();
            let second = writer.seal(APPLICATION, b"test").unwrap();
            assert_ne!(first.body, second.body);
            let corrupt = |at: usize| {
                let mut bad = Record {
                    header: first.header,
                    body: first.body.clone(),
                };
                if at == 0 {
                    bad.header[4] ^= 1;
                } else {
                    bad.body[0] ^= 1;
                }
                bad
            };
            assert!(reader.open(corrupt(0)).is_err());
            assert!(reader.open(corrupt(1)).is_err());
            assert_eq!(reader.open(first).unwrap(), (HANDSHAKE, b"test".to_vec()));
            assert_eq!(
                reader.open(second).unwrap(),
                (APPLICATION, b"test".to_vec())
            );
        }
    }

    #[test]
    fn padding_counts_against_the_inner_plaintext_limit() {
        let secret = [42; 32];
        let key = label(&secret, "key", b"").unwrap();
        let mut reader = Cipher::new(Suite::Aes128Gcm, &secret).unwrap();
        let padded_record = |length: usize| {
            let mut inner = vec![0; length];
            inner[0] = b'x';
            inner[1] = APPLICATION;
            let [high, low] = u16::try_from(inner.len() + AEAD_TAG_BYTES)
                .unwrap()
                .to_be_bytes();
            let header = [APPLICATION, 3, 3, high, low];
            let body = aes_gcm::seal(&key, &reader.nonce().unwrap(), &header, &inner).unwrap();
            Record { header, body }
        };
        let oversized = padded_record(RECORD_PLAINTEXT + 2);
        let maximum = padded_record(RECORD_PLAINTEXT + 1);
        assert!(reader.open(oversized).is_err());
        assert_eq!(reader.open(maximum).unwrap(), (APPLICATION, b"x".to_vec()));
    }

    #[test]
    fn handshake_frames_can_separate_or_share_records() {
        let mut queue = HandshakeQueue::default();
        queue.extend(&[8, 0, 0], 32).unwrap();
        assert!(queue.take().unwrap().is_none());
        queue.extend(&[1, 3, 20, 0, 0, 0], 32).unwrap();
        assert_eq!(queue.take().unwrap().unwrap(), [8, 0, 0, 1, 3]);
        assert_eq!(queue.take().unwrap().unwrap(), [20, 0, 0, 0]);
        queue.expect_empty().unwrap();
        queue.extend(&[8, 255, 255, 255], 32).unwrap();
        assert!(queue.take().is_err());
    }
}
