//! Canonical subjects for the OpenSSL hashed CA directory.

use crate::https::native::Der;

/// Encode a single-attribute RDN profile as adjacent DER SETs, without the
/// enclosing Name SEQUENCE. Multi-attribute RDNs are unsupported.
pub(super) fn canonical(encoded: &[u8]) -> Option<Vec<u8>> {
    let sequence = Der(encoded).only(0x30).ok()?;
    if sequence.value.is_empty() {
        return None;
    }
    let mut name = Der(sequence.value);
    let mut canonical = Vec::new();
    while !name.0.is_empty() {
        let rdn = name.take(0x31).ok()?;
        let entry = Der(rdn.value).only(0x30).ok()?;
        let mut fields = Der(entry.value);
        let oid = fields.take(0x06).ok()?;
        if !valid_oid(oid.value) {
            return None;
        }
        let value = fields.element().ok()?;
        fields.end().ok()?;
        let value = normalize(value.tag, value.value)?;

        let mut entry = oid.encoded.to_vec();
        write_element(&mut entry, 0x0c, &value)?;
        let mut rdn = Vec::new();
        write_element(&mut rdn, 0x30, &entry)?;
        write_element(&mut canonical, 0x31, &rdn)?;
    }
    Some(canonical)
}

fn valid_oid(value: &[u8]) -> bool {
    if value.is_empty() {
        return false;
    }
    let mut first = true;
    for &byte in value {
        if first && byte == 0x80 {
            return false;
        }
        first = byte & 0x80 == 0;
    }
    first
}

fn normalize(tag: u8, value: &[u8]) -> Option<Vec<u8>> {
    let t61;
    let bytes = match tag {
        0x0c => std::str::from_utf8(value).ok()?.as_bytes(),
        0x13 | 0x16 if value.is_ascii() => value,
        // OpenSSL decodes the legacy one-byte T61 string via MBSTRING_ASC.
        0x14 => {
            t61 = value
                .iter()
                .map(|&byte| char::from(byte))
                .collect::<String>();
            t61.as_bytes()
        }
        _ => return None,
    };
    let mut normalized = Vec::with_capacity(bytes.len());
    let mut space = false;
    for &byte in bytes {
        if matches!(byte, b'\t'..=b'\r' | b' ') {
            space = !normalized.is_empty();
        } else {
            if space {
                normalized.push(b' ');
                space = false;
            }
            normalized.push(byte.to_ascii_lowercase());
        }
    }
    Some(normalized)
}

fn write_element(output: &mut Vec<u8>, tag: u8, value: &[u8]) -> Option<()> {
    output.push(tag);
    match u16::try_from(value.len()).ok()? {
        length @ 0..=127 => output.push(length as u8),
        length @ 128..=255 => output.extend_from_slice(&[0x81, length as u8]),
        length => {
            output.push(0x82);
            output.extend_from_slice(&length.to_be_bytes());
        }
    }
    output.extend_from_slice(value);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equivalent_plain_subject_encodings_normalize_identically() {
        let printable = b"\x30\x17\x31\x15\x30\x13\x06\x03\x55\x04\x03\x13\x0c  ALPHA  b  ";
        let utf8 = b"\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07alpha b";
        assert_eq!(
            canonical(printable).unwrap(),
            b"\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07alpha b",
        );
        assert_eq!(canonical(printable), canonical(utf8));
    }
}
