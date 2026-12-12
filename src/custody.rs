//! Version-1 authenticated envelope; private to the wallet authority.
use crate::{
    argon2id::{self, Params},
    chacha20poly1305,
    contextual::Profile,
    hkdf::{hkdf_sha256_expand, hkdf_sha256_extract},
};

pub(crate) const MAX_PLAINTEXT: usize = 67_108_864;
pub(crate) const PAIRED_SNAPSHOT_SCHEMA: u32 = 10;
pub(crate) const HEADER_LEN: usize = 128;
const TAG_LEN: usize = 16;
pub(crate) const ENVELOPE_OVERHEAD: usize = HEADER_LEN + TAG_LEN;
pub(crate) const CHECKPOINT_PAYLOAD_OVERHEAD: usize = HEADER_LEN + 32 + 32 + 4 + 4;
pub(crate) const SEAL_BINDING_LEN: usize = 40;
const MAX_CHECKPOINT_PLAINTEXT: usize =
    MAX_PLAINTEXT + crate::chain_store::MAX_CHECKPOINT_BYTES + CHECKPOINT_PAYLOAD_OVERHEAD;
pub(crate) const MAX_CHECKPOINT_BYTES: usize =
    MAX_CHECKPOINT_PLAINTEXT + SEAL_BINDING_LEN + ENVELOPE_OVERHEAD;
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Snapshot = 1,
    Recovery = 2,
    CheckpointStage = 3,
    CheckpointReleased = 4,
    #[cfg(target_os = "macos")]
    MonitorRecovery = 5,
    #[cfg(target_os = "macos")]
    OwnerUpdateIdentity = 6,
    LocalOwnerVault = 7,
}
impl Kind {
    fn plaintext_limit(self) -> usize {
        match self {
            Self::Snapshot | Self::Recovery => MAX_PLAINTEXT,
            Self::CheckpointStage => MAX_CHECKPOINT_PLAINTEXT + SEAL_BINDING_LEN,
            Self::CheckpointReleased => MAX_CHECKPOINT_PLAINTEXT,
            #[cfg(target_os = "macos")]
            Self::MonitorRecovery => 8 * 1024,
            #[cfg(target_os = "macos")]
            Self::OwnerUpdateIdentity => 160,
            Self::LocalOwnerVault => 8 * 1024,
        }
    }
}
#[derive(Clone)]
pub(crate) struct Header {
    pub profile: Profile,
    pub wallet_id: [u8; 16],
    pub recovery_generation: [u8; 16],
    pub salt: [u8; 16],
    pub nonce: [u8; 24],
    pub sequence: u64,
    pub kind: Kind,
    pub plaintext_schema: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn paired_schema_is_an_authenticated_snapshot_only() {
        let mut header = Header {
            profile: Profile::Mainnet,
            wallet_id: [1; 16],
            recovery_generation: [2; 16],
            salt: [3; 16],
            nonce: [4; 24],
            sequence: 1,
            kind: Kind::Snapshot,
            plaintext_schema: 10,
        };
        let key = Key {
            root: [5; 32],
            salt: header.salt,
        };
        let payload = b"synthetic authenticated pairing payload";
        let cipher = key.seal(&header, payload).unwrap();
        assert_eq!(key.open(&header, &cipher).unwrap(), payload);

        let mut changed = cipher.clone();
        changed[HEADER_LEN] ^= 1;
        assert_eq!(key.open(&header, &changed), Err(Error::Authentication));

        header.plaintext_schema = 4;
        let mut downgraded = cipher;
        downgraded[..HEADER_LEN].copy_from_slice(&header.encode(payload.len()).unwrap());
        assert_eq!(key.open(&header, &downgraded), Err(Error::Authentication));

        header.plaintext_schema = 10;
        header.kind = Kind::Recovery;
        assert_eq!(key.seal(&header, payload), Err(Error::Format));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn monitor_recovery_formats_authenticate_their_own_schema() {
        let mut header = Header {
            profile: Profile::Chipnet,
            wallet_id: [1; 16],
            recovery_generation: [2; 16],
            salt: [3; 16],
            nonce: [4; 24],
            sequence: 1,
            kind: Kind::MonitorRecovery,
            plaintext_schema: 3,
        };
        let key = Key {
            root: [5; 32],
            salt: header.salt,
        };
        let payload = b"encrypted monitor backup fixture";
        for schema in 1..=3 {
            header.plaintext_schema = schema;
            let mut cipher = key.seal(&header, payload).unwrap();
            let parsed = Header::parse(&cipher, header.profile, header.kind).unwrap();
            assert_eq!(parsed.plaintext_schema, schema);
            assert_eq!(key.open(&parsed, &cipher).unwrap(), payload);
            header.plaintext_schema = (schema % 3) + 1;
            cipher[..HEADER_LEN].copy_from_slice(&header.encode(payload.len()).unwrap());
            assert_eq!(key.open(&header, &cipher), Err(Error::Authentication));
        }
        for invalid in [0, 4, u32::MAX] {
            header.plaintext_schema = invalid;
            assert_eq!(key.seal(&header, payload), Err(Error::Format));
        }
    }

    #[test]
    fn independently_generated_complete_production_envelopes_and_epoch_binding() {
        let mut count = 0;
        for line in include_str!("../tests/fixtures/custody-envelope-v1.tsv")
            .lines()
            .chain(include_str!("../tests/fixtures/schema2-custody-envelope-v1.tsv").lines())
            .chain(include_str!("../tests/fixtures/coverage-custody-envelope-v1.tsv").lines())
            .filter(|s| !s.starts_with('#') && !s.is_empty())
        {
            let c: Vec<_> = line.split_ascii_whitespace().collect();
            assert_eq!(c.len(), 13);
            let profile = if c[1] == "1" {
                Profile::Mainnet
            } else {
                Profile::Chipnet
            };
            let kind = if c[2] == "1" {
                Kind::Snapshot
            } else {
                Kind::Recovery
            };
            let expected = hex(c[11]);
            let plaintext = hex(c[10]);
            let header = Header::parse(&expected, profile, kind).unwrap();
            let key = Key::derive(&hex(c[3]), &hex(c[5]).try_into().unwrap()).unwrap();
            assert_eq!(key.root.as_slice(), hex(c[4]));
            assert_eq!(key.separated(&header).as_slice(), hex(c[12]));
            assert_eq!(key.seal(&header, &plaintext).unwrap(), expected, "{}", c[0]);
            assert_eq!(key.open(&header, &expected).unwrap(), plaintext);
            if kind == Kind::Snapshot {
                let state = crate::wallet_state::State::decode(&plaintext, &header).unwrap();
                assert_eq!(state.sequence, header.sequence);
                if header.plaintext_schema == 1 {
                    assert!(state.scan.utxos.is_empty());
                    let mut current = header.clone();
                    current.plaintext_schema = 2;
                    assert!(
                        crate::wallet_state::State::decode(&state.encode().unwrap(), &current)
                            .is_ok()
                    );
                } else {
                    assert_eq!(state.encode().unwrap(), plaintext);
                }
            } else {
                let recovery = crate::wallet_state::Recovery::decode(&plaintext, &header).unwrap();
                assert_eq!(recovery.encode(profile).unwrap(), plaintext);
            }
            let mut changed = header.clone();
            changed.salt[0] ^= 1;
            assert_eq!(key.seal(&changed, &plaintext), Err(Error::Format));
            let mut changed = expected.clone();
            let changed_schema = if header.plaintext_schema == 1 {
                2u32
            } else {
                1
            };
            changed[120..124].copy_from_slice(&changed_schema.to_le_bytes());
            let changed_header = Header::parse(&changed, profile, kind).unwrap();
            assert_eq!(changed_header.plaintext_schema, changed_schema);
            assert_eq!(
                key.open(&changed_header, &changed),
                Err(Error::Authentication)
            );
            assert_eq!(key.open(&changed_header, &expected), Err(Error::Format));
            changed[120..124].copy_from_slice(&4u32.to_le_bytes());
            let changed_header = Header::parse(&changed, profile, kind).unwrap();
            assert_eq!(
                key.open(&changed_header, &changed),
                Err(Error::Authentication)
            );
            for schema in 5u32..=10 {
                changed[120..124].copy_from_slice(&schema.to_le_bytes());
                if kind == Kind::Snapshot {
                    let changed_header = Header::parse(&changed, profile, kind).unwrap();
                    assert_eq!(changed_header.plaintext_schema, schema);
                    assert_eq!(
                        key.open(&changed_header, &changed),
                        Err(Error::Authentication)
                    );
                } else {
                    assert!(matches!(
                        Header::parse(&changed, profile, kind),
                        Err(Error::Format)
                    ));
                }
            }
            for schema in [0u32, 11] {
                changed[120..124].copy_from_slice(&schema.to_le_bytes());
                assert!(Header::parse(&changed, profile, kind).is_err());
            }
            for index in [16, 32, 80, 104, 128, expected.len() - 1] {
                let mut bad = expected.clone();
                bad[index] ^= 1;
                if let Ok(h) = Header::parse(&bad, profile, kind) {
                    assert!(key.open(&h, &bad).is_err());
                }
            }
            for index in [0, 8, 10, 12, 48, 49, 50, 51, 52, 56, 60, 120, 124] {
                let mut bad = expected.clone();
                bad[index] ^= 0x80;
                assert!(Header::parse(&bad, profile, kind).is_err());
            }
            assert!(Header::parse(&expected[..expected.len() - 1], profile, kind).is_err());
            let mut extra = expected.clone();
            extra.push(0);
            assert!(Header::parse(&extra, profile, kind).is_err());
            let mut oversized = expected.clone();
            oversized[112..120].copy_from_slice(&(MAX_PLAINTEXT as u64 + 1).to_le_bytes());
            assert!(Header::parse(&oversized, profile, kind).is_err());
            count += 1;
        }
        assert_eq!(count, 9);
    }

    #[test]
    fn independent_policy_recovery3_pairs_authenticate_new_schema_without_changing_snapshot_schema()
    {
        use crate::{
            json::{self, Limits, Value},
            wallet_state::fixture_support::{field, reference_blob},
        };
        let catalog = json::parse(
            include_bytes!("../tests/fixtures/policy-recovery3-v1.json"),
            Limits::SNAPSHOT,
        )
        .unwrap();
        let Value::Array(rows) = field(&catalog, "cases").unwrap() else {
            panic!("reference cases")
        };
        let mut count = 0;
        for row in rows {
            let Value::Number(network) = field(row, "network").unwrap() else {
                panic!("reference network")
            };
            let profile = match network.as_str() {
                "1" => Profile::Mainnet,
                "2" => Profile::Chipnet,
                _ => panic!("network"),
            };
            let context = field(row, "source_context").unwrap();
            // These already independently checked Argon roots isolate this
            // test's HKDF/AEAD/schema contract; the legacy test exercises KDF.
            for (kind, prefix, root_field) in [
                (Kind::Snapshot, "source", "source_known_argon_root_hex"),
                (Kind::Recovery, "recovery", "recovery_known_argon_root_hex"),
            ] {
                let file = reference_blob(field(row, &format!("{prefix}_file")).unwrap()).unwrap();
                let plaintext =
                    reference_blob(field(row, &format!("{prefix}_plaintext")).unwrap()).unwrap();
                let header = Header::parse(&file, profile, kind).unwrap();
                assert_eq!(
                    header.plaintext_schema,
                    if kind == Kind::Recovery
                        || field(context, "source_schema").unwrap()
                            == &Value::Number("3".to_owned())
                    {
                        3
                    } else {
                        2
                    }
                );
                let Value::String(root) = field(context, root_field).unwrap() else {
                    panic!("reference root")
                };
                let key = Key {
                    root: hex(root).try_into().unwrap(),
                    salt: header.salt,
                };
                assert_eq!(key.seal(&header, &plaintext).unwrap(), file);
                assert_eq!(key.open(&header, &file).unwrap(), plaintext);
                if kind == Kind::Recovery {
                    let mut changed = file.clone();
                    changed[120..124].copy_from_slice(&2u32.to_le_bytes());
                    let old_schema_header = Header::parse(&changed, profile, kind).unwrap();
                    assert_eq!(
                        key.open(&old_schema_header, &changed),
                        Err(Error::Authentication)
                    );
                    changed[120..124].copy_from_slice(&5u32.to_le_bytes());
                    assert!(Header::parse(&changed, profile, kind).is_err());
                }
            }
            count += 1;
        }
        assert_eq!(count, 4);
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    Format,
    Passphrase,
    Authentication,
    Kdf,
}
pub(crate) struct Key {
    root: [u8; 32],
    salt: [u8; 16],
}
impl Drop for Key {
    fn drop(&mut self) {
        self.root.fill(0);
    }
}
pub(crate) fn network(profile: Profile) -> u32 {
    match profile {
        Profile::Mainnet => 1,
        Profile::Chipnet => 2,
    }
}
impl Header {
    pub fn encode(&self, length: usize) -> Result<[u8; HEADER_LEN], Error> {
        if length == 0
            || length > self.kind.plaintext_limit()
            || self.sequence == 0
            || self.wallet_id == [0; 16]
            || self.recovery_generation == [0; 16]
            || !self.supports_schema()
        {
            return Err(Error::Format);
        }
        let mut out = [0; HEADER_LEN];
        out[..8].copy_from_slice(b"OLIVCST1");
        out[8..10].copy_from_slice(&1u16.to_le_bytes());
        out[10..12].copy_from_slice(&128u16.to_le_bytes());
        out[12..16].copy_from_slice(&network(self.profile).to_le_bytes());
        out[16..32].copy_from_slice(&self.wallet_id);
        out[32..48].copy_from_slice(&self.recovery_generation);
        out[48..52].copy_from_slice(&[1, 1, 0x13, self.kind as u8]);
        out[52..56].copy_from_slice(&65536u32.to_le_bytes());
        out[56..60].copy_from_slice(&3u32.to_le_bytes());
        out[60..64].copy_from_slice(&4u32.to_le_bytes());
        out[64..80].copy_from_slice(&self.salt);
        out[80..104].copy_from_slice(&self.nonce);
        out[104..112].copy_from_slice(&self.sequence.to_le_bytes());
        out[112..120].copy_from_slice(&(length as u64).to_le_bytes());
        out[120..124].copy_from_slice(&self.plaintext_schema.to_le_bytes());
        Ok(out)
    }

    fn supports_schema(&self) -> bool {
        #[cfg(target_os = "macos")]
        if self.kind == Kind::MonitorRecovery {
            return matches!(self.plaintext_schema, 1..=3);
        }
        #[cfg(target_os = "macos")]
        if self.kind == Kind::OwnerUpdateIdentity {
            return matches!(self.plaintext_schema, 1..=2);
        }
        matches!(
            (self.kind, self.plaintext_schema),
            (Kind::Snapshot, 1..=PAIRED_SNAPSHOT_SCHEMA)
                | (Kind::Recovery, 1..=4)
                | (
                    Kind::CheckpointStage | Kind::CheckpointReleased | Kind::LocalOwnerVault,
                    1
                )
        )
    }
    pub fn parse(bytes: &[u8], profile: Profile, kind: Kind) -> Result<Self, Error> {
        if bytes.len() < ENVELOPE_OVERHEAD {
            return Err(Error::Format);
        }
        Self::parse_prefix(
            bytes[..HEADER_LEN].try_into().unwrap(),
            profile,
            kind,
            bytes.len() - ENVELOPE_OVERHEAD,
        )
    }
    pub(crate) fn parse_prefix(
        bytes: &[u8; HEADER_LEN],
        profile: Profile,
        kind: Kind,
        plaintext_len: usize,
    ) -> Result<Self, Error> {
        let n = u64::from_le_bytes(bytes[112..120].try_into().unwrap());
        if n != plaintext_len as u64 {
            return Err(Error::Format);
        }
        let header = Self {
            profile,
            kind,
            wallet_id: bytes[16..32].try_into().unwrap(),
            recovery_generation: bytes[32..48].try_into().unwrap(),
            salt: bytes[64..80].try_into().unwrap(),
            nonce: bytes[80..104].try_into().unwrap(),
            sequence: u64::from_le_bytes(bytes[104..112].try_into().unwrap()),
            plaintext_schema: u32::from_le_bytes(bytes[120..124].try_into().unwrap()),
        };
        if &header.encode(plaintext_len)? != bytes {
            return Err(Error::Format);
        }
        Ok(header)
    }
}
impl Key {
    pub fn derive(passphrase: &[u8], salt: &[u8; 16]) -> Result<Self, Error> {
        if !(16..=1024).contains(&passphrase.len()) {
            return Err(Error::Passphrase);
        }
        let mut root = [0; 32];
        argon2id::derive(
            passphrase,
            salt,
            &[],
            &[],
            Params {
                memory_kib: 65536,
                iterations: 3,
                lanes: 4,
            },
            &mut root,
        )
        .map_err(|_| Error::Kdf)?;
        Ok(Self { root, salt: *salt })
    }
    fn separated(&self, header: &Header) -> [u8; 32] {
        let mut prk = hkdf_sha256_extract(&header.wallet_id, &self.root);
        let label: &[u8] = match header.kind {
            Kind::Snapshot => b"olivine/custody/v1/snapshot\0",
            Kind::Recovery => b"olivine/custody/v1/recovery\0",
            Kind::CheckpointStage => b"olivine/custody/v1/checkpoint-stage\0",
            Kind::CheckpointReleased => b"olivine/custody/v1/checkpoint-released\0",
            #[cfg(target_os = "macos")]
            Kind::MonitorRecovery => b"olivine/custody/v1/monitor-recovery\0",
            #[cfg(target_os = "macos")]
            Kind::OwnerUpdateIdentity => b"olivine/custody/v1/owner-update-identity\0",
            Kind::LocalOwnerVault => b"olivine/custody/v1/local-owner-vault\0",
        };
        let mut info = label.to_vec();
        info.extend_from_slice(&network(header.profile).to_le_bytes());
        info.extend_from_slice(&header.recovery_generation);
        let mut key = [0; 32];
        hkdf_sha256_expand(&prk, &info, &mut key).expect("fixed HKDF output");
        prk.fill(0);
        key
    }
    pub fn seal(&self, header: &Header, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        if header.salt != self.salt {
            return Err(Error::Format);
        }
        let aad = header.encode(plaintext.len())?;
        let mut key = self.separated(header);
        let result =
            chacha20poly1305::seal(&key, &header.nonce, &aad, plaintext).map_err(|_| Error::Format);
        key.fill(0);
        let mut out = aad.to_vec();
        out.extend_from_slice(&result?);
        Ok(out)
    }
    pub fn open(&self, header: &Header, bytes: &[u8]) -> Result<Vec<u8>, Error> {
        if header.salt != self.salt {
            return Err(Error::Format);
        }
        let checked = Header::parse(bytes, header.profile, header.kind)?;
        let plaintext_len = bytes.len() - ENVELOPE_OVERHEAD;
        if checked.encode(plaintext_len)? != header.encode(plaintext_len)? {
            return Err(Error::Format);
        }
        let mut key = self.separated(header);
        let result = chacha20poly1305::open(&key, &header.nonce, &bytes[..128], &bytes[128..])
            .map_err(|_| Error::Authentication);
        key.fill(0);
        result
    }
}
