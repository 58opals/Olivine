use super::Result;

const X25519: u16 = 0x001d;
const SECP256R1: u16 = 0x0017;
const ECDSA_P256_SHA256: u16 = 0x0403;
const ECDSA_P384_SHA384: u16 = 0x0503;
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Suite {
    Aes128Gcm = 0x1301,
    ChaCha20Poly1305 = 0x1303,
}

impl Suite {
    fn parse(code: u16) -> Result<Self> {
        match code {
            0x1301 => Ok(Self::Aes128Gcm),
            0x1303 => Ok(Self::ChaCha20Poly1305),
            _ => Err("unsupported ServerHello cipher suite".into()),
        }
    }
}

pub enum KeyShare {
    X25519([u8; 32]),
    P256([u8; 65]),
}

pub struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self(input)
    }

    pub fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let (head, tail) = self
            .0
            .split_at_checked(count)
            .ok_or("truncated TLS input")?;
        self.0 = tail;
        Ok(head)
    }

    pub fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into()?))
    }

    pub fn vector8(&mut self) -> Result<&'a [u8]> {
        let len = usize::from(self.byte()?);
        self.take(len)
    }

    pub fn vector16(&mut self) -> Result<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }

    pub fn vector24(&mut self) -> Result<&'a [u8]> {
        let [a, b, c] = self.take(3)?.try_into()?;
        self.take(length24([a, b, c]))
    }

    pub fn empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn end(&self) -> Result<()> {
        if self.empty() {
            Ok(())
        } else {
            Err("trailing TLS input".into())
        }
    }
}

pub fn length24(bytes: [u8; 3]) -> usize {
    u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]) as usize
}

pub fn dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn vector16(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    out.extend(u16::try_from(bytes.len())?.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn extension(out: &mut Vec<u8>, kind: u16, bytes: &[u8]) -> Result<()> {
    out.extend(kind.to_be_bytes());
    vector16(out, bytes)
}

pub fn frame(kind: u8, body: &[u8]) -> Result<Vec<u8>> {
    if body.len() > 0xff_ffff {
        return Err("oversized handshake body".into());
    }
    let len = (body.len() as u32).to_be_bytes();
    let mut frame = vec![kind, len[1], len[2], len[3]];
    frame.extend_from_slice(body);
    Ok(frame)
}

pub fn client_hello(
    random: &[u8; 32],
    x25519_share: &[u8; 32],
    p256_share: &[u8; 65],
    name: &str,
) -> Result<Vec<u8>> {
    if !dns_name(name) {
        return Err("invalid HTTPS DNS name".into());
    }

    let mut extensions = Vec::new();

    let mut name_entry = vec![0];
    vector16(&mut name_entry, name.as_bytes())?;
    let mut name_list = Vec::new();
    vector16(&mut name_list, &name_entry)?;
    extension(&mut extensions, 0, &name_list)?;

    extension(&mut extensions, 43, &[2, 3, 4])?;
    let mut groups = vec![0, 4];
    groups.extend(X25519.to_be_bytes());
    groups.extend(SECP256R1.to_be_bytes());
    extension(&mut extensions, 10, &groups)?;
    let mut signatures = vec![0, 2];
    signatures.extend(ECDSA_P256_SHA256.to_be_bytes());
    extension(&mut extensions, 13, &signatures)?;
    let mut certificate_signatures = vec![0, 4];
    certificate_signatures.extend(ECDSA_P256_SHA256.to_be_bytes());
    certificate_signatures.extend(ECDSA_P384_SHA384.to_be_bytes());
    extension(&mut extensions, 50, &certificate_signatures)?;
    extension(&mut extensions, 16, b"\0\x09\x08http/1.1")?;

    let mut entries = Vec::new();
    entries.extend(X25519.to_be_bytes());
    vector16(&mut entries, x25519_share)?;
    entries.extend(SECP256R1.to_be_bytes());
    vector16(&mut entries, p256_share)?;
    let mut shares = Vec::new();
    vector16(&mut shares, &entries)?;
    extension(&mut extensions, 51, &shares)?;

    let mut body = vec![3, 3];
    body.extend_from_slice(random);
    body.push(0); // No pre-TLS-1.3 session ID.
    let suites = [Suite::ChaCha20Poly1305 as u16, Suite::Aes128Gcm as u16];
    body.extend([0, 4]);
    for suite in suites {
        body.extend(suite.to_be_bytes());
    }
    body.extend([1, 0]); // Exactly one legacy compression value (null).
    vector16(&mut body, &extensions)?;
    frame(1, &body)
}

pub fn handshake_body(message: &[u8], kind: u8) -> Result<&[u8]> {
    let mut cursor = Cursor::new(message);
    if cursor.byte()? != kind {
        return Err("unexpected TLS handshake message".into());
    }
    let body = cursor.vector24()?;
    cursor.end()?;
    Ok(body)
}

pub fn server_hello(message: &[u8]) -> Result<(Suite, KeyShare)> {
    if message.len() > 512 {
        return Err("oversized ServerHello".into());
    }
    let mut body = Cursor::new(handshake_body(message, 2)?);
    if body.u16()? != 0x0303 {
        return Err("unsupported ServerHello legacy version".into());
    }
    let random = body.take(32)?;
    if random == HELLO_RETRY_RANDOM {
        return Err("HelloRetryRequest is unsupported".into());
    }
    if matches!(&random[24..], b"DOWNGRD\0" | b"DOWNGRD\x01") {
        return Err("ServerHello downgrade marker".into());
    }
    if !body.vector8()?.is_empty() {
        return Err("unexpected ServerHello session".into());
    }
    let suite = Suite::parse(body.u16()?)?;
    if body.byte()? != 0 {
        return Err("unexpected ServerHello compression".into());
    }
    let mut extensions = Cursor::new(body.vector16()?);
    body.end()?;
    let mut tls13 = false;
    let mut key = None;
    while !extensions.empty() {
        let kind = extensions.u16()?;
        let mut value = Cursor::new(extensions.vector16()?);
        match kind {
            43 if !tls13 && value.u16()? == 0x0304 => tls13 = true,
            51 if key.is_none() => {
                let group = value.u16()?;
                let share = value.vector16()?;
                key = Some(match group {
                    X25519 => KeyShare::X25519(share.try_into()?),
                    SECP256R1 if share.first() == Some(&4) => KeyShare::P256(share.try_into()?),
                    _ => return Err("unsupported ServerHello key share".into()),
                });
            }
            _ => return Err("unsupported or duplicate ServerHello extension".into()),
        }
        value.end()?;
    }
    if !tls13 {
        return Err("server did not select TLS 1.3".into());
    }
    Ok((suite, key.ok_or("missing ServerHello key share")?))
}

pub fn validate_encrypted_extensions(message: &[u8]) -> Result<()> {
    let mut body = Cursor::new(handshake_body(message, 8)?);
    let mut extensions = Cursor::new(body.vector16()?);
    body.end()?;
    let mut alpn = false;
    let mut server_name = false;
    let mut supported_groups = false;
    while !extensions.empty() {
        let kind = extensions.u16()?;
        let value = extensions.vector16()?;
        match kind {
            0 if !server_name && value.is_empty() => server_name = true,
            10 if !supported_groups => {
                // ClientHello always offers this extension. The server's list
                // is advisory and cannot change the verified ServerHello share.
                let mut value = Cursor::new(value);
                let groups = value.vector16()?;
                value.end()?;
                if groups.is_empty() || !groups.len().is_multiple_of(2) {
                    return Err("invalid TLS supported groups list".into());
                }
                supported_groups = true;
            }
            16 if !alpn && value == b"\0\x09\x08http/1.1" => alpn = true,
            _ => return Err("unsupported or duplicate encrypted extension".into()),
        }
    }
    if alpn {
        Ok(())
    } else {
        Err("server did not negotiate http/1.1".into())
    }
}

pub fn server_chain(message: &[u8]) -> Result<Vec<&[u8]>> {
    let mut body = Cursor::new(handshake_body(message, 11)?);
    if !body.vector8()?.is_empty() {
        return Err("unexpected server certificate request context".into());
    }
    let mut certificates = Cursor::new(body.vector24()?);
    body.end()?;
    let mut chain = Vec::new();
    while !certificates.empty() {
        let certificate = certificates.vector24()?;
        if chain.len() >= 8
            || certificate.is_empty()
            || certificate.len() > 8192
            || !certificates.vector16()?.is_empty()
        {
            return Err("unsupported certificate list or metadata".into());
        }
        chain.push(certificate);
    }
    if chain.is_empty() {
        return Err("missing server certificate".into());
    }
    Ok(chain)
}

pub fn certificate_verify_signature(message: &[u8]) -> Result<&[u8]> {
    let mut body = Cursor::new(handshake_body(message, 15)?);
    if body.u16()? != ECDSA_P256_SHA256 {
        return Err("unsupported CertificateVerify signature scheme".into());
    }
    let signature = body.vector16()?;
    body.end()?;
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_extensions_accept_only_well_formed_supported_groups_advice() {
        fn encrypted_extensions(fields: &[(u16, &[u8])]) -> Vec<u8> {
            let mut extensions = Vec::new();
            for &(kind, value) in fields {
                extension(&mut extensions, kind, value).unwrap();
            }
            let mut body = Vec::new();
            vector16(&mut body, &extensions).unwrap();
            frame(8, &body).unwrap()
        }

        let alpn = (16, b"\0\x09\x08http/1.1".as_slice());
        // Private-use ID, then P-256 before X25519. The offered key shares
        // remain independent of this later server preference list.
        let groups = (10, [0, 6, 0xfe, 1, 0, 0x17, 0, 0x1d].as_slice());
        for fields in [[groups, alpn], [alpn, groups]] {
            validate_encrypted_extensions(&encrypted_extensions(&fields)).unwrap();
        }
        for invalid in [
            &[0, 0][..],
            &[0, 1, 0],
            &[0, 4, 0, 0x17],
            &[0, 2, 0, 0x17, 1],
        ] {
            assert!(
                validate_encrypted_extensions(&encrypted_extensions(&[alpn, (10, invalid)]))
                    .is_err()
            );
        }
        for fields in [
            &[groups, alpn, groups][..],
            &[groups],
            &[groups, alpn, (42, &[])],
        ] {
            assert!(validate_encrypted_extensions(&encrypted_extensions(fields)).is_err());
        }
    }

    #[test]
    fn server_selection_rejects_unoffered_suites_and_key_share_shapes() {
        fn hello(suite: u16, group: u16, point: &[u8]) -> Vec<u8> {
            let mut body = vec![3, 3];
            body.extend([42; 32]);
            body.push(0);
            body.extend(suite.to_be_bytes());
            body.push(0);
            let mut extensions = Vec::new();
            extension(&mut extensions, 43, &[3, 4]).unwrap();
            let mut share = group.to_be_bytes().to_vec();
            vector16(&mut share, point).unwrap();
            extension(&mut extensions, 51, &share).unwrap();
            vector16(&mut body, &extensions).unwrap();
            frame(2, &body).unwrap()
        }

        let aes = Suite::Aes128Gcm as u16;
        assert!(matches!(
            server_hello(&hello(aes, SECP256R1, &[4; 65])).unwrap(),
            (Suite::Aes128Gcm, KeyShare::P256(_))
        ));
        assert!(server_hello(&hello(0x1302, X25519, &[1; 32])).is_err());
        assert!(server_hello(&hello(aes, 0x0018, &[4; 97])).is_err());
        assert!(server_hello(&hello(aes, SECP256R1, &[4; 33])).is_err());
        assert!(server_hello(&hello(aes, SECP256R1, &[2; 65])).is_err());
        assert!(server_hello(&hello(aes, X25519, &[1; 33])).is_err());
    }
}
