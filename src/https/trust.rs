//! Trust inputs for the built-in HTTPS reader.

use std::io;

#[cfg(target_os = "linux")]
mod sha1;
#[cfg(target_os = "linux")]
mod subject;

pub(super) fn load() -> io::Result<Vec<Vec<u8>>> {
    #[cfg(target_os = "linux")]
    {
        ubuntu::load()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "HTTPS reads require a supported platform certificate policy",
        ))
    }
}

#[cfg(target_os = "linux")]
mod ubuntu {
    use std::{
        collections::BTreeSet,
        ffi::OsString,
        fs::{self, File},
        io::{self, Read},
        os::unix::fs::MetadataExt,
        path::{Path, PathBuf},
    };

    use super::{sha1, subject};
    use crate::hash::sha256;
    use crate::https::native::anchor_subject;

    const BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
    const CERTIFICATES: &str = "/etc/ssl/certs";
    const OPENSSL_CONFIG: &str = "/usr/lib/ssl/openssl.cnf";
    const PACKAGED_OPENSSL_CONFIG: &str = "/etc/ssl/openssl.cnf";
    const MAX_BUNDLE: usize = 4 * 1024 * 1024;
    const MAX_CERTIFICATES: usize = 512;
    const MAX_DIRECTORY_ENTRIES: usize = 2048;
    const MAX_DER: usize = 8192;
    const MAX_ENCODED: usize = MAX_DER.div_ceil(3) * 4;

    // Checked against the stock Ubuntu 24.04 OpenSSL initialization profile.
    const UBUNTU_CONFIG: [u8; 32] = [
        0x52, 0x98, 0x15, 0xb0, 0xdd, 0x4b, 0xd6, 0x60, 0x8b, 0xaf, 0xee, 0xb3, 0xd4, 0x10, 0xb0,
        0x68, 0x33, 0x74, 0xe6, 0x1a, 0xef, 0x79, 0x2b, 0x3e, 0x3f, 0x38, 0xb3, 0x76, 0x7d, 0x26,
        0xf7, 0x47,
    ];

    // Debian 13's packaged OpenSSL config activates only its default provider.
    const DEBIAN_CONFIG: [u8; 32] = [
        0xa6, 0x5a, 0x2c, 0xb9, 0xf4, 0xee, 0x8f, 0xfd, 0xc7, 0xef, 0x4f, 0x0a, 0xc6, 0x00, 0xc0,
        0xbd, 0xaf, 0xb9, 0x5b, 0x7b, 0x1a, 0xb4, 0x57, 0x18, 0x8a, 0xc6, 0x10, 0xa6, 0x2f, 0x5a,
        0xd6, 0xb3,
    ];

    fn policy_changed() -> io::Error {
        unavailable("HTTPS reads cannot apply the configured certificate policy")
    }

    fn system_reference(value: Option<OsString>, expected: &str) -> io::Result<()> {
        let Some(value) = value else {
            return Ok(());
        };
        // OpenSSL interprets SSL_CERT_DIR as a list, even if the entire
        // string can also name a filesystem object.
        let path = Path::new(&value);
        if !path.is_absolute()
            || (expected == CERTIFICATES && value.as_encoded_bytes().contains(&b':'))
        {
            return Err(policy_changed());
        }
        let standard = fs::metadata(expected).map_err(|_| policy_changed())?;
        let chosen = fs::metadata(path).map_err(|_| policy_changed())?;
        if standard.dev() == chosen.dev() && standard.ino() == chosen.ino() {
            Ok(())
        } else {
            Err(policy_changed())
        }
    }

    fn certificate_bundle(environment: impl Fn(&str) -> Option<OsString>) -> io::Result<PathBuf> {
        let nonempty = |name| environment(name).filter(|value| !value.is_empty());
        // A nonempty CURL_CA_BUNDLE masks both SSL_CERT_* overrides. The
        // compiled CA directory remains active when only the file is set.
        let chosen = match nonempty("CURL_CA_BUNDLE") {
            Some(bundle) => Some(bundle),
            None => {
                system_reference(nonempty("SSL_CERT_DIR"), CERTIFICATES)?;
                nonempty("SSL_CERT_FILE")
            }
        };
        let path = chosen.map_or_else(|| PathBuf::from(BUNDLE), PathBuf::from);
        if !path.is_absolute() {
            return Err(policy_changed());
        }
        Ok(path)
    }

    fn system_policy() -> io::Result<()> {
        let (release, release_owned_by_root) =
            read_protected(Path::new("/etc/os-release"), 8192, false)?;
        let release = std::str::from_utf8(&release)
            .map_err(|_| unavailable("unsupported HTTPS certificate policy platform"))?;
        let field = |key| {
            release
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .map(|value| value.trim_matches('"'))
        };
        // An unprivileged Debian release hint can only narrow the exact
        // digest required of the root-owned system configuration. Only an
        // authenticated Debian identity permits the absent-config profile.
        let (config, optional) = match (field("ID="), field("VERSION_ID=")) {
            (Some("ubuntu"), Some("24.04")) if release_owned_by_root => (UBUNTU_CONFIG, false),
            (Some("debian"), Some("13")) => (DEBIAN_CONFIG, release_owned_by_root),
            _ => return Err(unavailable("unsupported HTTPS certificate policy platform")),
        };
        if [
            "CURL_SSL_BACKEND",
            "OPENSSL_CONF_INCLUDE",
            "OPENSSL_MODULES",
            "OPENSSL_ENGINES",
        ]
        .iter()
        .any(|name| std::env::var_os(name).is_some())
        {
            return Err(policy_changed());
        }
        system_reference(std::env::var_os("OPENSSL_CONF"), OPENSSL_CONFIG)?;

        let unsupported = || unavailable("unsupported OpenSSL certificate policy configuration");
        match read_owned(Path::new(OPENSSL_CONFIG), 128 * 1024) {
            Ok(bytes) if sha256(&bytes) == config => Ok(()),
            Err(error)
                if optional
                    && error.kind() == io::ErrorKind::NotFound
                    && [OPENSSL_CONFIG, PACKAGED_OPENSSL_CONFIG]
                        .iter()
                        .all(|path| {
                            fs::symlink_metadata(path)
                                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
                        }) =>
            {
                Ok(())
            }
            _ => Err(unsupported()),
        }
    }

    pub(super) fn load() -> io::Result<Vec<Vec<u8>>> {
        system_policy()?;
        let bundle = certificate_bundle(|name| std::env::var_os(name))?;
        let bundle_metadata = fs::metadata(&bundle)?;
        let is_system_bundle = bundle == Path::new(BUNDLE)
            || fs::metadata(BUNDLE).is_ok_and(|standard| same_file(&standard, &bundle_metadata));
        let (active, _) = read_protected(&bundle, MAX_BUNDLE, is_system_bundle)?;
        let anchors = certificates(&active)?;
        let pins: BTreeSet<_> = anchors.iter().map(|der| sha256(der)).collect();
        let mut indexed = Vec::new();
        let directory = Path::new(CERTIFICATES);
        let metadata = fs::metadata(directory)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(unavailable("untrusted HTTPS system certificate directory"));
        }
        for (index, entry) in fs::read_dir(directory)?.enumerate() {
            if index >= MAX_DIRECTORY_ENTRIES {
                return Err(unavailable("oversized HTTPS system certificate directory"));
            }
            let entry = entry?;
            let name = entry.file_name();
            match hash_entry(name.as_encoded_bytes()) {
                HashEntry::Other => (),
                HashEntry::Revocation => {
                    return Err(unavailable(
                        "unsupported system certificate revocation file",
                    ));
                }
                HashEntry::Certificate => {
                    let data = read_owned(&entry.path(), MAX_ENCODED + 1024)?;
                    let mut entry = certificates(&data)?;
                    if is_system_bundle {
                        if !entry.iter().all(|der| pins.contains(&sha256(der))) {
                            return Err(unavailable("HTTPS system certificate stores differ"));
                        }
                    } else {
                        if indexed.len() >= MAX_CERTIFICATES || entry.len() != 1 {
                            return Err(unsupported_directory());
                        }
                        let der = entry.pop().expect("one certificate in indexed entry");
                        if !valid_index(name.as_encoded_bytes(), &der) {
                            return Err(unsupported_directory());
                        }
                        indexed.push(der);
                    }
                }
            }
        }
        let after = fs::metadata(directory)?;
        if !same_version(&metadata, &after)
            || certificate_bundle(|name| std::env::var_os(name))? != bundle
            || read_protected(&bundle, MAX_BUNDLE, is_system_bundle)?.0 != active
            || !same_version(&bundle_metadata, &fs::metadata(&bundle)?)
        {
            return Err(unavailable(
                "HTTPS system certificate stores changed during read",
            ));
        }
        if is_system_bundle {
            return Ok(anchors);
        }
        // This profile accepts a redundant file only. Roots absent from the
        // checked system directory cannot acquire authority through an override.
        let directory_pins: BTreeSet<_> = indexed.iter().map(|der| sha256(der)).collect();
        if !pins.is_subset(&directory_pins) {
            return Err(unavailable(
                "HTTPS configured CA file differs from the system directory",
            ));
        }
        Ok(indexed)
    }

    fn unsupported_directory() -> io::Error {
        unavailable("unsupported HTTPS system certificate directory index")
    }

    fn valid_index(name: &[u8], certificate: &[u8]) -> bool {
        let Some(canonical) = anchor_subject(certificate).and_then(subject::canonical) else {
            return false;
        };
        // OpenSSL stops lookup at the first missing or unreadable ordinal.
        // The supported profile has one unambiguous entry per hash.
        let hash = sha1::subject_hash(&canonical);
        name == format!("{hash:08x}.0").as_bytes()
    }

    fn same_file(first: &fs::Metadata, second: &fs::Metadata) -> bool {
        first.dev() == second.dev() && first.ino() == second.ino()
    }

    fn same_version(first: &fs::Metadata, second: &fs::Metadata) -> bool {
        same_file(first, second)
            && first.ctime() == second.ctime()
            && first.ctime_nsec() == second.ctime_nsec()
    }

    fn unavailable(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, message)
    }

    fn read_owned(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
        read_protected(path, limit, true).map(|(bytes, _)| bytes)
    }

    fn read_protected(path: &Path, limit: usize, root_owned: bool) -> io::Result<(Vec<u8>, bool)> {
        fn check(metadata: &fs::Metadata, limit: usize, root_owned: bool) -> io::Result<()> {
            if !metadata.is_file()
                || (root_owned && metadata.uid() != 0)
                || metadata.mode() & 0o022 != 0
                || metadata.len() > limit as u64
            {
                return Err(unavailable("invalid HTTPS system certificate policy file"));
            }
            Ok(())
        }
        let before = fs::metadata(path)?;
        check(&before, limit, root_owned)?;
        let file = File::open(path)?;
        let opened = file.metadata()?;
        check(&opened, limit, root_owned)?;
        if !same_version(&before, &opened) {
            return Err(unavailable("HTTPS certificate policy changed during open"));
        }
        let mut data = Vec::new();
        (&file).take((limit + 1) as u64).read_to_end(&mut data)?;
        let after = file.metadata()?;
        if data.len() > limit || after.len() != opened.len() || !same_version(&opened, &after) {
            return Err(unavailable("HTTPS certificate policy changed during read"));
        }
        Ok((data, opened.uid() == 0))
    }

    #[derive(Debug, PartialEq, Eq)]
    enum HashEntry {
        Other,
        Certificate,
        Revocation,
    }

    fn hash_entry(name: &[u8]) -> HashEntry {
        let Some((hash, suffix)) = name.split_at_checked(9) else {
            return HashEntry::Other;
        };
        if hash[8] != b'.'
            || !hash[..8]
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        {
            return HashEntry::Other;
        }
        let digits = |input: &[u8]| !input.is_empty() && input.iter().all(u8::is_ascii_digit);
        if digits(suffix) {
            HashEntry::Certificate
        } else if suffix.strip_prefix(b"r").is_some_and(digits) {
            HashEntry::Revocation
        } else {
            HashEntry::Other
        }
    }

    fn certificates(input: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
        const END: &str = "-----END CERTIFICATE-----";
        fn malformed() -> io::Error {
            unavailable("unsupported system certificate or trust metadata")
        }

        let input = std::str::from_utf8(input).map_err(|_| malformed())?;
        let mut output = Vec::new();
        let mut encoded: Option<Vec<u8>> = None;
        for line in input.lines().map(str::trim) {
            match (line, encoded.as_mut()) {
                (BEGIN, None) if output.len() < MAX_CERTIFICATES => encoded = Some(Vec::new()),
                (END, Some(value)) if !value.is_empty() => {
                    let der = decode_base64(value).ok_or_else(malformed)?;
                    if der.len() > MAX_DER || !one_der_object(&der) {
                        return Err(malformed());
                    }
                    output.push(der);
                    encoded = None;
                }
                ("", _) => (),
                (line, Some(value)) if line.len() <= MAX_ENCODED - value.len() => {
                    value.extend_from_slice(line.as_bytes());
                }
                _ => return Err(malformed()),
            }
        }
        if encoded.is_some() || output.is_empty() {
            return Err(malformed());
        }
        Ok(output)
    }

    // Reject trailing ASN.1 objects, including an OpenSSL X509_AUX record
    // attached to a certificate despite the ordinary PEM label.
    fn one_der_object(data: &[u8]) -> bool {
        let [0x30, first, rest @ ..] = data else {
            return false;
        };
        if *first < 128 {
            return usize::from(*first) == rest.len();
        }
        let count = usize::from(*first & 0x7f);
        if !(1..=2).contains(&count) {
            return false;
        }
        let Some((length, body)) = rest.split_at_checked(count) else {
            return false;
        };
        let total = length
            .iter()
            .fold(0_usize, |value, byte| (value << 8) | usize::from(*byte));
        length[0] != 0 && total >= 128 && total == body.len()
    }

    fn decode_base64(encoded: &[u8]) -> Option<Vec<u8>> {
        fn digit(byte: u8) -> Option<u8> {
            match byte {
                b'A'..=b'Z' => Some(byte - b'A'),
                b'a'..=b'z' => Some(byte - b'a' + 26),
                b'0'..=b'9' => Some(byte - b'0' + 52),
                b'+' => Some(62),
                b'/' => Some(63),
                _ => None,
            }
        }

        let (quartets, tail) = encoded.as_chunks::<4>();
        if quartets.is_empty() || !tail.is_empty() {
            return None;
        }
        let mut decoded = Vec::with_capacity(quartets.len() * 3);
        let last = quartets.len() - 1;
        for (index, &[a, b, c, d]) in quartets.iter().enumerate() {
            let a = digit(a)?;
            let b = digit(b)?;
            decoded.push(a << 2 | b >> 4);
            if c == b'=' {
                return (index == last && d == b'=' && b & 0xf == 0).then_some(decoded);
            }
            let c = digit(c)?;
            decoded.push(b << 4 | c >> 2);
            if d == b'=' {
                return (index == last && c & 3 == 0).then_some(decoded);
            }
            decoded.push(c << 6 | digit(d)?);
        }
        Some(decoded)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn selects_one_effective_ca_file() {
            let select = |variables: &[(&str, &str)]| {
                certificate_bundle(|name| {
                    variables
                        .iter()
                        .find(|(key, _)| *key == name)
                        .map(|(_, value)| OsString::from(value))
                })
            };
            assert_eq!(
                select(&[
                    ("CURL_CA_BUNDLE", "/configured/curl.pem"),
                    ("SSL_CERT_FILE", "ignored-relative.pem"),
                    ("SSL_CERT_DIR", "/ignored/path:/ignored/other"),
                ])
                .unwrap(),
                Path::new("/configured/curl.pem"),
            );
            assert_eq!(
                select(&[
                    ("CURL_CA_BUNDLE", ""),
                    ("SSL_CERT_FILE", "/chosen/roots.pem")
                ])
                .unwrap(),
                Path::new("/chosen/roots.pem"),
            );
            assert_eq!(
                select(&[("SSL_CERT_FILE", ""), ("SSL_CERT_DIR", "")]).unwrap(),
                Path::new(BUNDLE),
            );
            for unsupported in [
                [
                    ("CURL_CA_BUNDLE", "relative.pem"),
                    ("SSL_CERT_FILE", BUNDLE),
                ],
                [
                    ("SSL_CERT_DIR", "/configured/path:/configured/other"),
                    ("SSL_CERT_FILE", BUNDLE),
                ],
            ] {
                assert_eq!(
                    select(&unsupported).unwrap_err().kind(),
                    io::ErrorKind::Unsupported
                );
            }
        }

        #[test]
        fn trust_input_refuses_aux_metadata_or_trailing_der() {
            let valid = b"-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n";
            assert_eq!(
                certificates(valid).unwrap(),
                [b"\x30\x03\x02\x01\x01".to_vec()]
            );
            for suspect in [
                b"-----BEGIN TRUSTED CERTIFICATE-----\nMAMCAQE=\n-----END TRUSTED CERTIFICATE-----\n".as_slice(),
                b"-----BEGIN CERTIFICATE-----\nMAMCAQEwAA==\n-----END CERTIFICATE-----\n",
                b"-----BEGIN CERTIFICATE-----\nMAMCAQF=\n-----END CERTIFICATE-----\n",
                b"-----BEGIN CERTIFICATE-----\nMAMCAQE=\n",
            ] {
                assert!(certificates(suspect).is_err());
            }
        }

        #[test]
        fn finds_openssl_lookup_file_shapes() {
            assert_eq!(hash_entry(b"3f2a7cd8.0"), HashEntry::Certificate);
            assert_eq!(hash_entry(b"3f2a7cd8.13"), HashEntry::Certificate);
            assert_eq!(hash_entry(b"3f2a7cd8.r9"), HashEntry::Revocation);
            assert_eq!(hash_entry(b"ca-certificates.crt"), HashEntry::Other);
        }
    }
}
