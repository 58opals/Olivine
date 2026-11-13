//! Authenticated terminal and released checkpoints share one bounded payload.

use super::{Error, Plaintext, Result};
use crate::{
    chain_store,
    contextual::Profile,
    custody::{
        CHECKPOINT_PAYLOAD_OVERHEAD, HEADER_LEN, Header, Key, Kind, MAX_PLAINTEXT, SEAL_BINDING_LEN,
    },
    hash::{Sha256, sha256},
    wallet_disk::SealBinding,
};

pub(super) const MAX_ARTIFACT_BYTES: usize = crate::custody::MAX_CHECKPOINT_BYTES;

#[derive(Clone, Copy)]
pub(super) struct Payload<'a> {
    pub source: &'a Header,
    pub source_digest: [u8; 32],
    pub point: [u8; 32],
    pub snapshot: &'a [u8],
    pub headers: &'a [u8],
}

pub(super) struct Opened {
    plaintext: Plaintext,
    source: Header,
    source_digest: [u8; 32],
    point: [u8; 32],
    snapshot_start: usize,
    headers_start: usize,
}

impl Opened {
    pub(super) fn payload(&self) -> Payload<'_> {
        Payload {
            source: &self.source,
            source_digest: self.source_digest,
            point: self.point,
            snapshot: &self.plaintext.0[self.snapshot_start..self.headers_start],
            headers: &self.plaintext.0[self.headers_start..],
        }
    }
}

pub(super) fn point(
    source: &Header,
    source_digest: [u8; 32],
    snapshot: &[u8],
    headers: &[u8],
) -> Result<[u8; 32]> {
    check_lengths(snapshot.len(), headers.len())?;
    if source.kind != Kind::Snapshot {
        return Err(Error::InvalidFormat);
    }
    let mut digest = Sha256::new();
    digest.update(b"olivine/final-checkpoint/point/v1\0");
    digest.update(&source.encode(snapshot.len())?);
    digest.update(&source_digest);
    digest.update(&sha256(snapshot));
    digest.update(&sha256(headers));
    Ok(digest.finalize())
}

pub(super) fn seal(
    phrase: &[u8],
    salt: [u8; 16],
    nonce: [u8; 24],
    payload: Payload<'_>,
    binding: Option<SealBinding>,
) -> Result<Vec<u8>> {
    if point(
        payload.source,
        payload.source_digest,
        payload.snapshot,
        payload.headers,
    )? != payload.point
    {
        return Err(Error::InvalidFormat);
    }
    let len = CHECKPOINT_PAYLOAD_OVERHEAD
        + binding.map_or(0, |_| SEAL_BINDING_LEN)
        + payload.snapshot.len()
        + payload.headers.len();
    let mut plaintext = Plaintext(Vec::new());
    plaintext
        .0
        .try_reserve_exact(len)
        .map_err(|_| Error::ResourceUnavailable)?;
    if let Some(binding) = binding {
        plaintext.0.extend_from_slice(&binding.0);
    }
    plaintext
        .0
        .extend_from_slice(&payload.source.encode(payload.snapshot.len())?);
    plaintext.0.extend_from_slice(&payload.source_digest);
    plaintext.0.extend_from_slice(&payload.point);
    plaintext
        .0
        .extend_from_slice(&(payload.snapshot.len() as u32).to_le_bytes());
    plaintext
        .0
        .extend_from_slice(&(payload.headers.len() as u32).to_le_bytes());
    plaintext.0.extend_from_slice(payload.snapshot);
    plaintext.0.extend_from_slice(payload.headers);
    let header = Header {
        kind: checkpoint_kind(binding),
        plaintext_schema: 1,
        salt,
        nonce,
        ..payload.source.clone()
    };
    Ok(Key::derive(phrase, &salt)?.seal(&header, &plaintext.0)?)
}

pub(super) fn open(
    bytes: &[u8],
    profile: Profile,
    phrase: &[u8],
    binding: Option<SealBinding>,
) -> Result<Opened> {
    let header = Header::parse(bytes, profile, checkpoint_kind(binding))?;
    let plaintext = Plaintext(Key::derive(phrase, &header.salt)?.open(&header, bytes)?);
    let binding_len = binding.map_or(0, |_| SEAL_BINDING_LEN);
    let snapshot_start = binding_len + CHECKPOINT_PAYLOAD_OVERHEAD;
    if plaintext.0.len() < snapshot_start {
        return Err(Error::InvalidFormat);
    }
    let (prefix, content) = plaintext.0.split_at(snapshot_start);
    let (actual_binding, prefix) = prefix.split_at(binding_len);
    if binding.is_some_and(|expected| actual_binding != expected.0) {
        return Err(Error::InvalidFormat);
    }
    let (source_prefix, prefix) = prefix.split_at(HEADER_LEN);
    let (source_digest, prefix) = prefix.split_at(32);
    let source_digest = source_digest.try_into().unwrap();
    let (recorded_point, lengths) = prefix.split_at(32);
    let recorded_point = recorded_point.try_into().unwrap();
    let snapshot_len = u32::from_le_bytes(lengths[..4].try_into().unwrap()) as usize;
    let headers_len = u32::from_le_bytes(lengths[4..].try_into().unwrap()) as usize;
    check_lengths(snapshot_len, headers_len)?;
    if content.len() != snapshot_len + headers_len {
        return Err(Error::InvalidFormat);
    }
    let source = Header::parse_prefix(
        source_prefix.try_into().unwrap(),
        profile,
        Kind::Snapshot,
        snapshot_len,
    )?;
    let (snapshot, headers) = content.split_at(snapshot_len);
    if source.wallet_id != header.wallet_id
        || source.recovery_generation != header.recovery_generation
        || source.sequence != header.sequence
        || point(&source, source_digest, snapshot, headers)? != recorded_point
    {
        return Err(Error::InvalidFormat);
    }
    Ok(Opened {
        plaintext,
        source,
        source_digest,
        point: recorded_point,
        snapshot_start,
        headers_start: snapshot_start + snapshot_len,
    })
}

fn checkpoint_kind(binding: Option<SealBinding>) -> Kind {
    match binding {
        Some(_) => Kind::CheckpointStage,
        None => Kind::CheckpointReleased,
    }
}

fn check_lengths(snapshot: usize, headers: usize) -> Result<()> {
    if !(1..=MAX_PLAINTEXT).contains(&snapshot)
        || !(1..=chain_store::MAX_CHECKPOINT_BYTES).contains(&headers)
    {
        return Err(Error::InvalidFormat);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_is_bound_to_its_source_and_distinct_from_released_checkpoint() {
        let phrase = b"public checkpoint fixture phrase";
        let source = Header {
            profile: Profile::Mainnet,
            wallet_id: [1; 16],
            recovery_generation: [2; 16],
            salt: [3; 16],
            nonce: [4; 24],
            sequence: 5,
            kind: Kind::Snapshot,
            plaintext_schema: 4,
        };
        let source_digest = [6; 32];
        let headers = b"opaque header fixture";
        let snapshot = b"opaque snapshot fixture";
        let payload = Payload {
            source: &source,
            source_digest,
            point: point(&source, source_digest, snapshot, headers).unwrap(),
            snapshot,
            headers,
        };
        let binding = SealBinding([7; SEAL_BINDING_LEN]);
        let stage = seal(phrase, [8; 16], [9; 24], payload, Some(binding)).unwrap();
        assert!(Header::parse(&stage, source.profile, Kind::Snapshot).is_err());
        assert!(open(&stage, source.profile, phrase, None).is_err());
        assert!(
            open(
                &stage,
                source.profile,
                phrase,
                Some(SealBinding([8; SEAL_BINDING_LEN]))
            )
            .is_err()
        );
        let opened = open(&stage, source.profile, phrase, Some(binding)).unwrap();
        let released = seal(phrase, [10; 16], [11; 24], opened.payload(), None).unwrap();
        assert!(open(&released, source.profile, phrase, Some(binding)).is_err());
        let restored = open(&released, source.profile, phrase, None).unwrap();
        let actual = restored.payload();
        assert_eq!(
            actual.source.encode(actual.snapshot.len()).unwrap(),
            source.encode(payload.snapshot.len()).unwrap()
        );
        assert_eq!(actual.source_digest, payload.source_digest);
        assert_eq!(actual.point, payload.point);
        assert_eq!(actual.snapshot, payload.snapshot);
        assert_eq!(actual.headers, payload.headers);
        assert_ne!(
            point(&source, source_digest, b"altered snapshot bytes!", headers).unwrap(),
            payload.point
        );
        let mut another_schema = source.clone();
        another_schema.plaintext_schema = 5;
        assert_ne!(
            point(&another_schema, source_digest, snapshot, headers).unwrap(),
            payload.point
        );
        assert!(
            seal(
                phrase,
                [12; 16],
                [13; 24],
                Payload {
                    snapshot: b"altered snapshot bytes!",
                    ..payload
                },
                None
            )
            .is_err()
        );
        let mut released_header =
            Header::parse(&released, source.profile, Kind::CheckpointReleased).unwrap();
        let key = Key::derive(phrase, &released_header.salt).unwrap();
        let mut plaintext = Plaintext(key.open(&released_header, &released).unwrap());
        plaintext.0[HEADER_LEN + 32] ^= 1;
        released_header.nonce = [14; 24];
        let inconsistent = key.seal(&released_header, &plaintext.0).unwrap();
        assert!(matches!(
            open(&inconsistent, source.profile, phrase, None),
            Err(Error::InvalidFormat)
        ));
    }

    #[test]
    fn combined_maximum_covers_both_components_without_expanding_snapshot_limit() {
        let mut header = Header {
            profile: Profile::Mainnet,
            wallet_id: [1; 16],
            recovery_generation: [2; 16],
            salt: [3; 16],
            nonce: [4; 24],
            sequence: 5,
            kind: Kind::CheckpointStage,
            plaintext_schema: 1,
        };
        let max = MAX_PLAINTEXT + chain_store::MAX_CHECKPOINT_BYTES + CHECKPOINT_PAYLOAD_OVERHEAD;
        assert!(check_lengths(MAX_PLAINTEXT, chain_store::MAX_CHECKPOINT_BYTES).is_ok());
        assert!(check_lengths(MAX_PLAINTEXT + 1, 1).is_err());
        assert!(check_lengths(1, chain_store::MAX_CHECKPOINT_BYTES + 1).is_err());
        assert!(header.encode(max + SEAL_BINDING_LEN).is_ok());
        assert!(header.encode(max + SEAL_BINDING_LEN + 1).is_err());
        header.kind = Kind::CheckpointReleased;
        assert!(header.encode(max).is_ok());
        assert!(header.encode(max + 1).is_err());
        header.kind = Kind::Snapshot;
        assert!(header.encode(MAX_PLAINTEXT).is_ok());
        assert!(header.encode(MAX_PLAINTEXT + 1).is_err());
    }
}
