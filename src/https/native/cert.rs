//! Bounded DER certificate parsing for the ECDSA DNS profile.

use crate::{hash::sha256, sha512::sha384};

use super::ecdsa::{Curve, is_valid_public_key, verify};

type Result<T> = std::result::Result<T, &'static str>;

const INVALID: &str = "certificate outside bounded DER profile";
const MAX_CERTIFICATE: usize = 8 * 1024;
const MAX_EXTENSIONS: usize = 32;
const MAX_RDN: usize = 16;
const MAX_GENERAL_NAMES: usize = 32;
const EC_KEY_OID: &[u8] = b"\x2a\x86\x48\xce\x3d\x02\x01";
const P256_OID: &[u8] = b"\x2a\x86\x48\xce\x3d\x03\x01\x07";
const P384_OID: &[u8] = b"\x2b\x81\x04\x00\x22";
const ECDSA_SHA256_OID: &[u8] = b"\x2a\x86\x48\xce\x3d\x04\x03\x02";
const ECDSA_SHA384_OID: &[u8] = b"\x2a\x86\x48\xce\x3d\x04\x03\x03";
const RSA_SHA256_OID: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b";
const SERVER_AUTH_OID: &[u8] = b"\x2b\x06\x01\x05\x05\x07\x03\x01";

pub(crate) struct Certificate<'a> {
    pub(crate) der: &'a [u8],
    pub(crate) tbs: &'a [u8],
    pub(crate) issuer: &'a [u8],
    pub(crate) subject: &'a [u8],
    pub(crate) point: &'a [u8],
    pub(crate) curve: Curve,
    pub(crate) not_before: u64,
    pub(crate) not_after: u64,
    pub(crate) ca: bool,
    pub(crate) path_len: Option<u8>,
    pub(crate) digital_signature: bool,
    pub(crate) key_cert_sign: bool,
    pub(crate) server_auth: Option<bool>,
    pub(crate) dns_names: Vec<&'a str>,
    signature_kind: Signature,
    signature: &'a [u8],
    subject_key_id: Option<&'a [u8]>,
    authority_key_id: Option<&'a [u8]>,
}

enum Signature {
    P256Sha256,
    P384Sha384,
    // The two served, cross-signed root variants use this signature
    // identifier. They can be parsed, but never accepted as signed edges.
    RsaSha256,
}

impl Signature {
    fn parse(algorithm: Element<'_>) -> Result<Self> {
        let mut fields = Der(algorithm.value);
        let result = match fields.take(0x06)?.value {
            ECDSA_SHA256_OID => Self::P256Sha256,
            ECDSA_SHA384_OID => Self::P384Sha384,
            RSA_SHA256_OID if fields.take(0x05)?.value.is_empty() => Self::RsaSha256,
            _ => return Err("unsupported certificate signature algorithm"),
        };
        fields.end()?;
        Ok(result)
    }
}

impl<'a> Certificate<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_CERTIFICATE {
            return Err(INVALID);
        }
        let mut certificate = Der(Der(bytes).only(0x30)?.value);
        let tbs = certificate.take(0x30)?;
        let algorithm = certificate.take(0x30)?;
        let signature_kind = Signature::parse(algorithm)?;
        let signature = parse_bit_octets(certificate.take(0x03)?.value)?;
        if signature.len() > 512 {
            return Err(INVALID);
        }
        certificate.end()?;

        let mut fields = Der(tbs.value);
        if Der(fields.take(0xa0)?.value).only(0x02)?.value != [2] {
            return Err(INVALID);
        }
        let serial = fields.take(0x02)?.value;
        positive_integer(serial)?;
        if serial.len() > 20 {
            return Err(INVALID);
        }
        if fields.take(0x30)?.encoded != algorithm.encoded {
            return Err("certificate signature algorithms did not match");
        }
        let issuer = fields.take(0x30)?;
        validate_name(issuer)?;
        let mut validity = Der(fields.take(0x30)?.value);
        let not_before = parse_time(validity.element()?)?;
        let not_after = parse_time(validity.element()?)?;
        validity.end()?;
        if not_before > not_after {
            return Err(INVALID);
        }
        let subject = fields.take(0x30)?;
        validate_name(subject)?;
        let spki = fields.take(0x30)?;
        let key = parse_key(spki)?;
        let extensions = parse_extensions(fields.take(0xa3)?.value)?;
        fields.end()?;

        Ok(Self {
            der: bytes,
            tbs: tbs.encoded,
            issuer: issuer.encoded,
            subject: subject.encoded,
            point: key.encoding,
            curve: key.curve,
            not_before,
            not_after,
            ca: extensions.ca,
            path_len: extensions.path_len,
            digital_signature: extensions.key_usage & 0x80 != 0,
            key_cert_sign: extensions.key_usage & 0x04 != 0,
            server_auth: extensions.server_auth,
            dns_names: extensions.dns_names,
            signature_kind,
            signature,
            subject_key_id: extensions.subject_key_id,
            authority_key_id: extensions.authority_key_id,
        })
    }

    pub(crate) fn is_signed_by(&self, issuer: &Certificate<'_>) -> bool {
        if self.issuer != issuer.subject
            || matches!(
                (self.authority_key_id, issuer.subject_key_id),
                (Some(authority), Some(subject)) if authority != subject
            )
        {
            return false;
        }
        match (&self.signature_kind, issuer.curve) {
            (Signature::P256Sha256, Curve::P256) => {
                verify(Curve::P256, issuer.point, &sha256(self.tbs), self.signature)
            }
            (Signature::P384Sha384, Curve::P384) => {
                verify(Curve::P384, issuer.point, &sha384(self.tbs), self.signature)
            }
            _ => false,
        }
    }
}

// Read an anchor's encoded subject before parsing the supported key and
// signature profile. Unrelated platform roots never reach point validation.
pub(in crate::https) fn anchor_subject(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() > MAX_CERTIFICATE {
        return None;
    }
    let mut certificate = Der(Der(bytes).only(0x30).ok()?.value);
    let mut fields = Der(certificate.take(0x30).ok()?.value);
    if fields.0.first() == Some(&0xa0) {
        fields.take(0xa0).ok()?;
    }
    fields.take(0x02).ok()?;
    fields.take(0x30).ok()?;
    fields.take(0x30).ok()?;
    fields.take(0x30).ok()?;
    Some(fields.take(0x30).ok()?.encoded)
}

#[derive(Clone, Copy)]
pub(in crate::https) struct Element<'a> {
    pub(in crate::https) tag: u8,
    pub(in crate::https) value: &'a [u8],
    pub(in crate::https) encoded: &'a [u8],
}

pub(in crate::https) struct Der<'a>(pub(in crate::https) &'a [u8]);

impl<'a> Der<'a> {
    pub(in crate::https) fn element(&mut self) -> Result<Element<'a>> {
        let (&tag, tail) = self.0.split_first().ok_or(INVALID)?;
        let (&first_len, tail) = tail.split_first().ok_or(INVALID)?;
        if tag == 0 || tag & 0x1f == 0x1f {
            return Err(INVALID);
        }
        let (len, length_octets) = match first_len {
            0..=127 => (usize::from(first_len), 0),
            0x81 => (
                usize::from(*tail.first().filter(|n| **n >= 128).ok_or(INVALID)?),
                1,
            ),
            0x82 => {
                let pair: [u8; 2] = tail
                    .get(..2)
                    .ok_or(INVALID)?
                    .try_into()
                    .map_err(|_| INVALID)?;
                if pair[0] == 0 {
                    return Err(INVALID);
                }
                (usize::from(u16::from_be_bytes(pair)), 2)
            }
            _ => return Err(INVALID),
        };
        let header_len = 2 + length_octets;
        let (encoded, rest) = self.0.split_at_checked(header_len + len).ok_or(INVALID)?;
        self.0 = rest;
        Ok(Element {
            tag,
            value: &encoded[header_len..],
            encoded,
        })
    }

    pub(in crate::https) fn take(&mut self, tag: u8) -> Result<Element<'a>> {
        let element = self.element()?;
        if element.tag != tag {
            return Err(INVALID);
        }
        Ok(element)
    }

    pub(in crate::https) fn only(mut self, tag: u8) -> Result<Element<'a>> {
        let result = self.take(tag)?;
        self.end()?;
        Ok(result)
    }

    pub(in crate::https) fn end(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(INVALID)
        }
    }
}

struct PublicKey<'a> {
    curve: Curve,
    encoding: &'a [u8],
}

fn parse_bit_octets(input: &[u8]) -> Result<&[u8]> {
    let (&unused, bytes) = input.split_first().ok_or(INVALID)?;
    if unused != 0 || bytes.is_empty() {
        return Err(INVALID);
    }
    Ok(bytes)
}

fn parse_key(info: Element<'_>) -> Result<PublicKey<'_>> {
    let mut spki = Der(info.value);
    let mut algorithm = Der(spki.take(0x30)?.value);
    if algorithm.take(0x06)?.value != EC_KEY_OID {
        return Err(INVALID);
    }
    let (curve, length) = match algorithm.take(0x06)?.value {
        P256_OID => (Curve::P256, 65),
        P384_OID => (Curve::P384, 97),
        _ => return Err(INVALID),
    };
    algorithm.end()?;
    let encoding = parse_bit_octets(spki.take(0x03)?.value)?;
    spki.end()?;
    if encoding.len() != length || encoding[0] != 4 {
        return Err(INVALID);
    }
    if !is_valid_public_key(curve, encoding) {
        return Err("invalid EC public point");
    }
    Ok(PublicKey { curve, encoding })
}

fn parse_time(node: Element<'_>) -> Result<u64> {
    fn dec(bytes: &[u8]) -> Result<u64> {
        bytes.iter().try_fold(0, |acc, byte| {
            if byte.is_ascii_digit() {
                Ok(acc * 10 + u64::from(byte - b'0'))
            } else {
                Err(INVALID)
            }
        })
    }
    let bytes = node.value;
    let (year, tail) = match (node.tag, bytes.len()) {
        (0x17, 13) => {
            let short_year = dec(&bytes[..2])?;
            (
                if short_year >= 50 {
                    1900 + short_year
                } else {
                    2000 + short_year
                },
                &bytes[2..],
            )
        }
        (0x18, 15) => {
            let year = dec(&bytes[..4])?;
            if year < 2050 {
                return Err(INVALID);
            }
            (year, &bytes[4..])
        }
        _ => return Err(INVALID),
    };
    let month = dec(&tail[..2])?;
    let day = dec(&tail[2..4])?;
    let hour = dec(&tail[4..6])?;
    let minute = dec(&tail[6..8])?;
    let second = dec(&tail[8..10])?;
    if year < 1970
        || !(1..=12).contains(&month)
        || day == 0
        || hour >= 24
        || minute >= 60
        || second >= 60
        || tail[10] != b'Z'
    {
        return Err(INVALID);
    }
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let month_lengths = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let index = usize::try_from(month - 1).map_err(|_| INVALID)?;
    if day > month_lengths[index] {
        return Err(INVALID);
    }
    let past_leap_years = |year: u64| (year - 1) / 4 - (year - 1) / 100 + (year - 1) / 400;
    let days = (year - 1970) * 365 + past_leap_years(year) - past_leap_years(1970)
        + month_lengths[..index].iter().sum::<u64>()
        + day
        - 1;
    Ok(((days * 24 + hour) * 60 + minute) * 60 + second)
}

fn positive_integer(bytes: &[u8]) -> Result<&[u8]> {
    let (&first, tail) = bytes.split_first().ok_or(INVALID)?;
    match first {
        0 if tail.first().is_some_and(|next| next & 0x80 != 0) => Ok(tail),
        1..=0x7f => Ok(bytes),
        _ => Err(INVALID),
    }
}

fn valid_oid(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    let mut first_octet = true;
    for byte in bytes {
        if first_octet && *byte == 0x80 {
            return false;
        }
        first_octet = byte & 0x80 == 0;
    }
    first_octet
}

// Issuer names are matched using exact DER in this profile. Check the observed
// Name forms structurally, without directory-name normalization.
fn validate_name(name: Element<'_>) -> Result<()> {
    let mut name = Der(name.value);
    if name.0.is_empty() {
        return Err(INVALID);
    }
    for _ in 0..MAX_RDN {
        let mut rdn = Der(name.take(0x31)?.value);
        let attribute = rdn.take(0x30)?;
        rdn.end()?;
        let mut attribute = Der(attribute.value);
        if !valid_oid(attribute.take(0x06)?.value) {
            return Err(INVALID);
        }
        let value = attribute.element()?;
        if value.value.is_empty() || value.value.len() > 256 {
            return Err(INVALID);
        }
        let valid_value = match value.tag {
            0x0c => std::str::from_utf8(value.value)
                .is_ok_and(|text| !text.chars().any(char::is_control)),
            0x13 => value
                .value
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(byte)),
            0x16 => value.value.iter().all(|byte| (0x20..=0x7e).contains(byte)),
            _ => false,
        };
        if !valid_value {
            return Err(INVALID);
        }
        attribute.end()?;
        if name.0.is_empty() {
            return Ok(());
        }
    }
    Err(INVALID)
}

fn valid_dns_san(dns: &str) -> bool {
    let labels = dns.strip_prefix("*.").unwrap_or(dns);
    dns.len() <= 253
        && labels.split_once('.').is_some()
        && labels
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().any(|byte| byte.is_ascii_alphabetic()))
        && labels.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn dns_names(encoded: &[u8]) -> Result<Vec<&str>> {
    let mut names = Der(Der(encoded).only(0x30)?.value);
    let mut dns = Vec::new();
    // The supported DNS-only profiles have no other GeneralName forms.
    while !names.0.is_empty() {
        let name = std::str::from_utf8(names.take(0x82)?.value).map_err(|_| INVALID)?;
        if dns.len() == MAX_GENERAL_NAMES || !valid_dns_san(name) {
            return Err(INVALID);
        }
        dns.push(name);
    }
    if dns.is_empty() {
        return Err(INVALID);
    }
    Ok(dns)
}

fn basic_constraints(encoded: &[u8], critical: bool) -> Result<(bool, Option<u8>)> {
    let mut values = Der(Der(encoded).only(0x30)?.value);
    if values.0.is_empty() {
        return Ok((false, None));
    }
    // The DEFAULT FALSE must be omitted in DER. A CA used to validate
    // signatures in this profile must carry critical Basic Constraints.
    if !critical || values.take(0x01)?.value != [0xff] {
        return Err(INVALID);
    }
    let path_len = if values.0.is_empty() {
        None
    } else {
        let bytes = values.take(0x02)?.value;
        let length = match bytes {
            [length @ 0..=127] | [0, length @ 128..=255] => *length,
            _ => return Err(INVALID),
        };
        Some(length)
    };
    values.end()?;
    Ok((true, path_len))
}

fn key_usage(encoded: &[u8]) -> Result<u8> {
    let bytes = Der(encoded).only(0x03)?.value;
    // Only the X.509 KeyUsage named bits are supported. The trailing
    // unused-bit count must end at the last named bit needed.
    match bytes {
        [unused, bits] if *bits != 0 && u32::from(*unused) == bits.trailing_zeros() => Ok(*bits),
        [7, bits, 0x80] => Ok(*bits),
        _ => Err(INVALID),
    }
}

fn extended_key_usage(encoded: &[u8]) -> Result<bool> {
    let mut list = Der(Der(encoded).only(0x30)?.value);
    let mut oids = Vec::new();
    while !list.0.is_empty() {
        let oid = list.take(0x06)?.value;
        if oids.len() == MAX_EXTENSIONS || !valid_oid(oid) || oids.contains(&oid) {
            return Err(INVALID);
        }
        oids.push(oid);
    }
    if oids.is_empty() {
        return Err(INVALID);
    }
    Ok(oids.contains(&SERVER_AUTH_OID))
}

#[derive(Default)]
struct Extensions<'a> {
    ca: bool,
    path_len: Option<u8>,
    key_usage: u8,
    server_auth: Option<bool>,
    dns_names: Vec<&'a str>,
    subject_key_id: Option<&'a [u8]>,
    authority_key_id: Option<&'a [u8]>,
}

fn parse_extensions(encoded: &[u8]) -> Result<Extensions<'_>> {
    let mut list = Der(Der(encoded).only(0x30)?.value);
    let mut extensions = Extensions::default();
    let mut oids = Vec::new();
    while !list.0.is_empty() {
        let mut extension = Der(list.take(0x30)?.value);
        let oid = extension.take(0x06)?.value;
        if oids.len() == MAX_EXTENSIONS || !valid_oid(oid) || oids.contains(&oid) {
            return Err("invalid or duplicate certificate extension");
        }
        oids.push(oid);
        let critical = extension.0.first() == Some(&0x01);
        if critical && extension.take(0x01)?.value != [0xff] {
            return Err(INVALID);
        }
        let value = extension.take(0x04)?.value;
        extension.end()?;
        match oid {
            b"\x55\x1d\x13" => {
                (extensions.ca, extensions.path_len) = basic_constraints(value, critical)?;
            }
            b"\x55\x1d\x0f" => extensions.key_usage = key_usage(value)?,
            b"\x55\x1d\x25" => extensions.server_auth = Some(extended_key_usage(value)?),
            b"\x55\x1d\x11" => extensions.dns_names = dns_names(value)?,
            b"\x55\x1d\x0e" if !critical => {
                let id = Der(value).only(0x04)?.value;
                if id.len() != 20 {
                    return Err(INVALID);
                }
                extensions.subject_key_id = Some(id);
            }
            b"\x55\x1d\x23" if !critical => {
                let id = Der(Der(value).only(0x30)?.value).only(0x80)?.value;
                if id.len() != 20 {
                    return Err(INVALID);
                }
                extensions.authority_key_id = Some(id);
            }
            // These observed noncritical extensions are informational here.
            // Check their outer DER shape. This proof has no policy map,
            // revocation lookup, issuer discovery, or CT evaluation.
            b"\x55\x1d\x20" | b"\x55\x1d\x1f" | b"\x2b\x06\x01\x05\x05\x07\x01\x01"
                if !critical =>
            {
                if Der(value).only(0x30)?.value.is_empty() {
                    return Err(INVALID);
                }
            }
            b"\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x02" if !critical => {
                if Der(value).only(0x04)?.value.is_empty() {
                    return Err(INVALID);
                }
            }
            _ if critical => return Err("unsupported critical certificate extension"),
            // Unsupported constraining extensions fail closed, even when
            // their encoding marks them noncritical.
            _ => return Err("unrecognized certificate extension"),
        }
    }
    if oids.is_empty() || (!extensions.ca && extensions.key_usage & 0x04 != 0) {
        return Err(INVALID);
    }
    Ok(extensions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_nonminimal_der_and_preserves_dns_wildcards() {
        for malformed in [
            &b"\x05\x81\x00"[..],
            b"\x05\x80",
            b"\x05\x82\x00\x00",
            b"\x05\x01",
            b"\x05\x00\x00",
        ] {
            assert!(Der(malformed).only(0x05).is_err());
        }
        assert!(valid_dns_san("*.public.example"));
        for invalid in [
            "*.example",
            "*.*.example",
            "a*.example",
            "127.0.0.1",
            "old.test.",
        ] {
            assert!(!valid_dns_san(invalid));
        }
    }

    #[test]
    fn rejects_an_off_curve_public_key_in_well_formed_spki() {
        let mut spki = b"0Y0\x13\x06\x07".to_vec();
        spki.extend_from_slice(EC_KEY_OID);
        spki.extend_from_slice(b"\x06\x08");
        spki.extend_from_slice(P256_OID);
        spki.extend_from_slice(b"\x03B\x00\x04");
        spki.extend_from_slice(&[0_u8; 64]);
        assert_eq!(
            parse_key(Der(&spki).only(0x30).unwrap()).err(),
            Some("invalid EC public point")
        );
    }

    #[test]
    fn basic_constraints_support_bounded_path_lengths() {
        assert_eq!(basic_constraints(b"\x30\x00", false), Ok((false, None)));
        assert_eq!(
            basic_constraints(b"\x30\x06\x01\x01\xff\x02\x01\x00", true),
            Ok((true, Some(0)))
        );
        assert!(basic_constraints(b"\x30\x03\x02\x01\x00", true).is_err());
        assert!(basic_constraints(b"\x30\x03\x01\x01\xff", false).is_err());
    }

    #[test]
    fn duplicate_and_unknown_critical_extensions_fail_closed() {
        let duplicate =
            b"\x30\x12\x30\x07\x06\x03\x55\x1d\x13\x04\x00\x30\x07\x06\x03\x55\x1d\x13\x04\x00";
        // Use a valid first entry so rejection genuinely exercises duplicates.
        let mut duplicate_valid = b"\x30\x16".to_vec();
        for _ in 0..2 {
            duplicate_valid.extend_from_slice(b"\x30\x09\x06\x03\x55\x1d\x13\x04\x02\x30\x00");
        }
        assert!(parse_extensions(duplicate).is_err());
        assert_eq!(
            parse_extensions(&duplicate_valid).err(),
            Some("invalid or duplicate certificate extension")
        );
        let unknown = b"\x30\x0b\x30\x09\x06\x02\x2a\x03\x01\x01\xff\x04\x00";
        assert_eq!(
            parse_extensions(unknown).err(),
            Some("unsupported critical certificate extension")
        );
    }
}
