//! Disposable wallet conformance setup over the published archive inputs.
//! Exposed roots avoid repeating the passphrase KDF for durable-state checks.
//! Callers supply the independent expected state, protocol and wire results.

use super::hex_pairs;
use crate::{
    chain_store::ChainStore,
    contextual::Profile,
    custody::{Header, Kind},
    wallet_disk::Directory,
    wallet_state::State,
};
use std::{fs, path::Path};

fn snapshot_column(profile: Profile, column: usize) -> &'static str {
    let prefix = match profile {
        Profile::Mainnet => "mainnet-snapshot\t",
        Profile::Chipnet => "chipnet-snapshot\t",
    };
    include_str!("../../tests/fixtures/custody-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with(prefix))
        .unwrap()
        .split('\t')
        .nth(column)
        .unwrap()
}

pub(crate) fn snapshot_header(profile: Profile) -> Header {
    Header::parse(
        &hex_pairs(snapshot_column(profile, 11)),
        profile,
        Kind::Snapshot,
    )
    .unwrap()
}

fn archive_root(profile: Profile) -> [u8; 32] {
    hex_pairs(snapshot_column(profile, 4)).try_into().unwrap()
}

fn snapshot_key(header: &Header, root: &[u8]) -> [u8; 32] {
    let prk = crate::hkdf::hkdf_sha256_extract(&header.wallet_id, root);
    let mut info = b"olivine/custody/v1/snapshot\0".to_vec();
    let network = match header.profile {
        Profile::Mainnet => 1u32,
        Profile::Chipnet => 2,
    };
    info.extend_from_slice(&network.to_le_bytes());
    info.extend_from_slice(&header.recovery_generation);
    let mut key = [0; 32];
    crate::hkdf::hkdf_sha256_expand(&prk, &info, &mut key).unwrap();
    key
}

pub(crate) fn seal_with_root(header: &Header, root: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut envelope = header.encode(plaintext.len()).unwrap().to_vec();
    envelope.extend(
        crate::chacha20poly1305::seal(
            &snapshot_key(header, root),
            &header.nonce,
            &envelope,
            plaintext,
        )
        .unwrap(),
    );
    envelope
}

pub(crate) fn seal_snapshot(header: &Header, plaintext: &[u8]) -> Vec<u8> {
    seal_with_root(header, &archive_root(header.profile), plaintext)
}

pub(crate) fn decrypt_snapshot(profile: Profile, envelope: &[u8]) -> (Header, Vec<u8>) {
    let header = Header::parse(envelope, profile, Kind::Snapshot).unwrap();
    let raw = crate::chacha20poly1305::open(
        &snapshot_key(&header, &archive_root(profile)),
        &header.nonce,
        &envelope[..128],
        &envelope[128..],
    )
    .unwrap();
    (header, raw)
}

pub(crate) fn reconciliation_snapshot(
    profile: Profile,
    file: &str,
    schema: u32,
    nonce: u8,
    covered_nonce: Option<u8>,
) -> Vec<u8> {
    let mut header = snapshot_header(profile);
    header.sequence = 61;
    header.plaintext_schema = schema;
    header.nonce = [nonce; 24];
    let raw = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(file),
    )
    .unwrap();
    let raw = raw.strip_suffix(b"\n").unwrap_or(&raw);
    let mut state = State::decode(raw, &header).expect("sealed conditional wallet input");
    if let Some(covered_nonce) = covered_nonce {
        // Pre-existing receive coverage is a scheduling premise here. Actual
        // historical body acquisition and live freshness have separate cases.
        state.receive_watch_next = Some(64);
        header.plaintext_schema = 4;
        header.nonce = [covered_nonce; 24];
        let covered = state.encode().unwrap();
        State::decode(&covered, &header).unwrap();
        seal_snapshot(&header, &covered)
    } else {
        seal_snapshot(&header, raw)
    }
}

pub(crate) fn publish_snapshot<B: AsRef<[u8]>>(path: &Path, seal: impl FnOnce() -> B) {
    let directory = Directory::create(path).unwrap();
    directory
        .write_new_checked(
            "owner.bootstrap",
            &std::array::from_fn::<_, 32, _>(|i| 0x60 + i as u8),
        )
        .map_err(|error| error.error)
        .unwrap();
    directory
        .publish(seal().as_ref(), true)
        .map_err(|error| error.error)
        .unwrap();
}

pub(crate) fn context_headers(profile: Profile) -> Vec<[u8; 80]> {
    parse_headers(match profile {
        Profile::Mainnet => include_str!("../../tests/fixtures/mainnet-970882-970892.headers.hex"),
        Profile::Chipnet => include_str!("../../tests/fixtures/chipnet-325617-325627.headers.hex"),
    })
}

pub(crate) fn descendants(profile: Profile) -> Vec<[u8; 80]> {
    parse_headers(match profile {
        Profile::Mainnet => include_str!("../../tests/fixtures/mainnet-970893-970900.hex"),
        Profile::Chipnet => include_str!("../../tests/fixtures/chipnet-325628-325635.headers.hex"),
    })
}

fn parse_headers(source: &str) -> Vec<[u8; 80]> {
    source
        .lines()
        .map(|line| hex_pairs(line).try_into().unwrap())
        .collect()
}

pub(crate) fn checkpoint_store(path: &Path, profile: Profile) -> ChainStore {
    ChainStore::create(path, profile, &context_headers(profile)).unwrap()
}

pub(crate) fn archived_store(path: &Path, profile: Profile) -> ChainStore {
    let descendants = descendants(profile);
    let mut store = checkpoint_store(path, profile);
    store.replay_batch(&descendants).unwrap();
    store
}
