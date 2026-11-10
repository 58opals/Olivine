//! Real short private Unix paths and writer lifetime. These are endpoint
//! primitives, never a service/descriptor-dispatch or host-matrix qualification.
use super::*;
use crate::{contextual::Profile, local_protocol::ReadStatus, wallet_disk::Directory};
use std::{
    io::Write,
    os::unix::{
        fs::{DirBuilderExt, symlink},
        net::UnixStream,
    },
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
static NEXT: AtomicU64 = AtomicU64::new(0);
pub(in crate::wallet) struct Scratch(PathBuf);
impl Scratch {
    pub(in crate::wallet) fn new() -> Self {
        let p = PathBuf::from(format!(
            "/tmp/o-e2-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
    pub(in crate::wallet) fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
pub(in crate::wallet) fn bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
pub(in crate::wallet) fn fixture_wallet(path: &Path, profile: Profile) -> Wallet {
    let name = if profile == Profile::Mainnet {
        "mainnet-snapshot\t"
    } else {
        "chipnet-snapshot\t"
    };
    let cols: Vec<_> = include_str!("../../../tests/fixtures/custody-envelope-v1.tsv")
        .lines()
        .find(|r| r.starts_with(name))
        .unwrap()
        .split('\t')
        .collect();
    let dir = Directory::create(path).unwrap();
    dir.write_new_checked(
        "owner.bootstrap",
        &std::array::from_fn::<_, 32, _>(|i| 0x60 + i as u8),
    )
    .map_err(|e| e.error)
    .unwrap();
    dir.publish(&bytes(cols[11]), true)
        .map_err(|e| e.error)
        .unwrap();
    drop(dir);
    let wallet = Wallet::open(path, profile).unwrap();
    assert!(wallet.is_locked());
    wallet
}
fn private_write(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn identity(path: &Path) -> (u64, u64, u32, u32) {
    let m = fs::symlink_metadata(path).unwrap();
    (m.dev(), m.ino(), m.uid(), m.mode())
}

fn leave_recorded_stale(root: &Path, profile: Profile) {
    let wallet = fixture_wallet(root, profile);
    let mut endpoints = wallet.bind_local_endpoints().unwrap();
    endpoints.owner.close_listener();
    endpoints.agent.close_listener();
    // A controlled kernel premise only. The separate CLI test actually kills
    // an owned process after ready and observes the persisted stale record.
    endpoints.owner.path = None;
    endpoints.agent.path = None;
    endpoints.record = None;
    drop(endpoints);
    drop(wallet);
}

type Entry = (
    std::ffi::OsString,
    (u64, u64, u32, u32),
    Option<Vec<u8>>,
    Option<PathBuf>,
);
fn inventory(root: &Path) -> Vec<Entry> {
    let mut entries = fs::read_dir(root)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).unwrap();
            (
                entry.file_name(),
                identity(&path),
                metadata.is_file().then(|| fs::read(&path).unwrap()),
                metadata
                    .file_type()
                    .is_symlink()
                    .then(|| fs::read_link(&path).unwrap()),
            )
        })
        .collect::<Vec<_>>();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}

#[test]
fn recorded_stale_recovery_is_locked_preserves_sources_and_finishes_partial_cleanup() {
    for (profile, partial) in [(Profile::Mainnet, false), (Profile::Chipnet, true)] {
        let scratch = Scratch::new();
        let root = scratch.path("w");
        leave_recorded_stale(&root, profile);
        let snapshot = fs::read(root.join("wallet.oliv")).unwrap();
        let bootstrap = fs::read(root.join("owner.bootstrap")).unwrap();
        let lock = identity(&root.join("wallet.lock"));
        assert_eq!(
            fs::metadata(root.join("wallet.lock")).unwrap().len(),
            ENDPOINT_RECORD_LEN as u64
        );
        if partial {
            fs::remove_file(root.join(OWNER)).unwrap();
        }
        Wallet::recover_local_endpoints(&root, profile).unwrap();
        assert!(!root.join(OWNER).exists() && !root.join(AGENT).exists());
        assert!(fs::read(root.join("wallet.lock")).unwrap().is_empty());
        assert_eq!(identity(&root.join("wallet.lock")), lock);
        assert_eq!(fs::read(root.join("wallet.oliv")).unwrap(), snapshot);
        assert_eq!(fs::read(root.join("owner.bootstrap")).unwrap(), bootstrap);
        let wallet = Wallet::open(&root, profile).unwrap();
        assert!(wallet.is_locked());
        wallet.bind_local_endpoints().unwrap().close().unwrap();
        assert!(wallet.is_locked());
    }
}

#[test]
fn recovery_refuses_active_wallet_and_listener_lease_without_mutation() {
    let scratch = Scratch::new();
    let root = scratch.path("w");
    let wallet = fixture_wallet(&root, Profile::Mainnet);
    let endpoints = wallet.bind_local_endpoints().unwrap();
    let before = inventory(&root);
    assert!(Wallet::recover_local_endpoints(&root, Profile::Mainnet).is_err());
    assert_eq!(inventory(&root), before);
    drop(wallet);
    assert!(Wallet::recover_local_endpoints(&root, Profile::Mainnet).is_err());
    assert_eq!(inventory(&root), before);
    endpoints.close().unwrap();
}

#[test]
fn recovery_preflights_all_recorded_nodes_and_preserves_ambiguous_inputs() {
    for case in [
        "missing-record",
        "corrupt-record",
        "wrong-root",
        "wrong-lock",
        "socket-time",
        "replacement-socket",
        "regular",
        "directory",
        "symlink",
        "missing-snapshot",
        "missing-bootstrap",
        "missing-lock",
        "replaced-lock",
    ] {
        let scratch = Scratch::new();
        let root = scratch.path("w");
        leave_recorded_stale(&root, Profile::Mainnet);
        let lock = root.join("wallet.lock");
        let owner = root.join(OWNER);
        let mut replacement = None;
        match case {
            "missing-record" => private_write(&lock, &[]),
            "corrupt-record" | "wrong-root" | "wrong-lock" | "socket-time" => {
                let mut encoded: [u8; ENDPOINT_RECORD_LEN] =
                    fs::read(&lock).unwrap().try_into().unwrap();
                let index = match case {
                    "corrupt-record" => ENDPOINT_RECORD_LEN - 1,
                    "wrong-root" => 8,
                    "wrong-lock" => 40,
                    _ => 88,
                };
                encoded[index] ^= 1;
                if case != "corrupt-record" {
                    let digest = sha256(&encoded[..RECORD_BODY_LEN]);
                    encoded[RECORD_BODY_LEN..].copy_from_slice(&digest);
                }
                private_write(&lock, &encoded);
            }
            "replacement-socket" => {
                fs::rename(&owner, root.join("old-owner")).unwrap();
                replacement = Some(UnixListener::bind(&owner).unwrap());
                fs::set_permissions(&owner, fs::Permissions::from_mode(0o600)).unwrap();
            }
            "regular" | "directory" | "symlink" => {
                fs::remove_file(&owner).unwrap();
                match case {
                    "regular" => private_write(&owner, b"foreign node"),
                    "directory" => fs::create_dir(&owner).unwrap(),
                    _ => symlink("wallet.oliv", &owner).unwrap(),
                }
            }
            "missing-snapshot" => fs::remove_file(root.join("wallet.oliv")).unwrap(),
            "missing-bootstrap" => fs::remove_file(root.join("owner.bootstrap")).unwrap(),
            "missing-lock" => fs::remove_file(&lock).unwrap(),
            "replaced-lock" => {
                fs::rename(&lock, root.join("old-lock")).unwrap();
                private_write(&lock, &fs::read(root.join("old-lock")).unwrap());
            }
            _ => unreachable!(),
        }
        let before = inventory(&root);
        assert!(
            Wallet::recover_local_endpoints(&root, Profile::Mainnet).is_err(),
            "{case}"
        );
        assert_eq!(inventory(&root), before, "{case}");
        drop(replacement);
    }
    let scratch = Scratch::new();
    let empty = scratch.path("empty");
    fs::DirBuilder::new().mode(0o700).create(&empty).unwrap();
    assert!(Wallet::recover_local_endpoints(&empty, Profile::Mainnet).is_err());
    assert!(fs::read_dir(empty).unwrap().next().is_none());
}

#[test]
fn both_name_preflight_preserves_every_existing_kind_and_invalid_source() {
    // All 12 preexisting-kind rows: no owner socket is first created merely
    // because only the agent name was occupied.
    for role in [OWNER, AGENT] {
        for kind in [
            "live_socket",
            "stale_socket",
            "regular_file",
            "directory",
            "symlink",
            "dangling_symlink",
        ] {
            let scratch = Scratch::new();
            let root = scratch.path("w");
            let wallet = fixture_wallet(&root, Profile::Mainnet);
            let path = root.join(role);
            let target = root.join("target");
            let held = match kind {
                "live_socket" => Some(UnixListener::bind(&path).unwrap()),
                "stale_socket" => {
                    drop(UnixListener::bind(&path).unwrap());
                    None
                }
                "regular_file" => {
                    private_write(&path, b"keep");
                    None
                }
                "directory" => {
                    fs::create_dir(&path).unwrap();
                    None
                }
                "symlink" => {
                    private_write(&target, b"target");
                    symlink(&target, &path).unwrap();
                    None
                }
                "dangling_symlink" => {
                    symlink(&target, &path).unwrap();
                    None
                }
                _ => unreachable!(),
            };
            let old = identity(&path);
            assert!(wallet.bind_local_endpoints().is_err(), "{role}/{kind}");
            assert_eq!(identity(&path), old, "{role}/{kind}");
            assert!(
                !root
                    .join(if role == OWNER { AGENT } else { OWNER })
                    .try_exists()
                    .unwrap()
            );
            if kind == "regular_file" {
                assert_eq!(fs::read(&path).unwrap(), b"keep");
            }
            if kind == "symlink" || kind == "dangling_symlink" {
                assert_eq!(fs::read_link(&path).unwrap(), target);
            }
            drop(held);
        }
    }
    for case in [
        "root-mode",
        "root-symlink",
        "root-replaced",
        "lock-missing",
        "lock-replaced",
        "lock-mode",
        "snapshot-changed",
        "uncertain",
    ] {
        let scratch = Scratch::new();
        let root = scratch.path("w");
        let mut wallet = fixture_wallet(&root, Profile::Mainnet);
        match case {
            "root-mode" => fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap(),
            "root-symlink" => {
                let old = scratch.path("old");
                fs::rename(&root, &old).unwrap();
                symlink(old, &root).unwrap();
            }
            "root-replaced" => {
                fs::rename(&root, scratch.path("old")).unwrap();
                fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            }
            "lock-missing" => fs::remove_file(root.join("wallet.lock")).unwrap(),
            "lock-replaced" => {
                fs::remove_file(root.join("wallet.lock")).unwrap();
                private_write(&root.join("wallet.lock"), b"");
            }
            "lock-mode" => {
                fs::set_permissions(root.join("wallet.lock"), fs::Permissions::from_mode(0o644))
                    .unwrap()
            }
            "snapshot-changed" => {
                let mut b = fs::read(root.join("wallet.oliv")).unwrap();
                b[0] ^= 1;
                private_write(&root.join("wallet.oliv"), &b);
            }
            "uncertain" => wallet.uncertain = true,
            _ => unreachable!(),
        }
        assert!(wallet.bind_local_endpoints().is_err(), "{case}");
        assert!(!root.join(OWNER).try_exists().unwrap());
        assert!(!root.join(AGENT).try_exists().unwrap());
    }
}

#[test]
fn actual_partial_bind_and_cleanup_preserve_foreign_leaf_and_parent() {
    for replacement in ["none", "leaf", "parent"] {
        let scratch = Scratch::new();
        let root = scratch.path("w");
        let wallet = fixture_wallet(&root, Profile::Mainnet);
        let lease = wallet.directory.writer_lease().unwrap();
        let mut calls = 0;
        let result = bind_pair(lease, |lease, name| {
            calls += 1;
            if calls == 1 {
                return BoundEndpoint::bind(lease, name);
            }
            if replacement == "leaf" {
                fs::remove_file(root.join(OWNER)).unwrap();
                private_write(&root.join(OWNER), b"foreign");
            }
            if replacement == "parent" {
                fs::rename(&root, scratch.path("old")).unwrap();
                fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
                private_write(&root.join(OWNER), b"new-root");
            }
            Err(io::Error::other("independent second-bind fault"))
        });
        assert!(result.is_err());
        assert_eq!(calls, 2);
        match replacement {
            "none" => assert!(!root.join(OWNER).exists()),
            "leaf" => assert_eq!(fs::read(root.join(OWNER)).unwrap(), b"foreign"),
            "parent" => {
                assert_eq!(fs::read(root.join(OWNER)).unwrap(), b"new-root");
                assert!(
                    fs::symlink_metadata(scratch.path("old").join(OWNER))
                        .unwrap()
                        .file_type()
                        .is_socket()
                );
            }
            _ => unreachable!(),
        }
        assert!(!root.join(AGENT).exists());
    }
    for replacement in ["root", "lock", "owner", "agent"] {
        let scratch = Scratch::new();
        let root = scratch.path("w");
        let wallet = fixture_wallet(&root, Profile::Mainnet);
        let endpoints = wallet.bind_local_endpoints().unwrap();
        let foreign = if replacement == "root" {
            fs::rename(&root, scratch.path("old")).unwrap();
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            root.join("keep")
        } else {
            root.join(match replacement {
                "lock" => "wallet.lock",
                "owner" => OWNER,
                "agent" => AGENT,
                _ => unreachable!(),
            })
        };
        if replacement != "root" {
            fs::remove_file(&foreign).unwrap();
        }
        private_write(&foreign, b"replacement");
        let old = identity(&foreign);
        assert!(endpoints.verify_current().is_err(), "{replacement}");
        assert!(endpoints.poll_owner().is_err());
        assert!(endpoints.poll_agent().is_err());
        assert!(endpoints.close().is_err());
        assert_eq!(identity(&foreign), old);
        assert_eq!(fs::read(&foreign).unwrap(), b"replacement");
    }
    let scratch = Scratch::new();
    let root = scratch.path("w");
    let wallet = fixture_wallet(&root, Profile::Mainnet);
    let endpoints = wallet.bind_local_endpoints().unwrap();
    fs::remove_file(root.join(OWNER)).unwrap();
    private_write(&root.join(OWNER), b"drop-preserves");
    drop(endpoints);
    assert_eq!(fs::read(root.join(OWNER)).unwrap(), b"drop-preserves");
}

#[test]
fn fixed_role_listeners_framing_anchor_and_shared_writer_lifetime() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let scratch = Scratch::new();
        let root = scratch.path("w");
        let wallet = fixture_wallet(&root, profile);
        let lock = identity(&root.join("wallet.lock"));
        let endpoints = wallet.bind_local_endpoints().unwrap();
        endpoints.verify_current().unwrap();
        assert!(endpoints.poll_owner().unwrap().is_none());
        assert!(endpoints.poll_agent().unwrap().is_none());
        for name in [OWNER, AGENT] {
            let m = fs::symlink_metadata(root.join(name)).unwrap();
            assert!(m.file_type().is_socket());
            assert_eq!(m.permissions().mode() & 0o7777, 0o600);
        }
        let mut owner = UnixStream::connect(root.join(OWNER)).unwrap();
        let mut agent = UnixStream::connect(root.join(AGENT)).unwrap();
        owner.write_all(&[0, 0, 0, 1, b'O']).unwrap();
        agent.write_all(&[0, 0, 0, 1, b'A']).unwrap();
        let mut owner = endpoints.poll_owner().unwrap().unwrap();
        let mut agent = endpoints.poll_agent().unwrap().unwrap();
        for (stream, expected) in [(&mut owner, b'O'), (&mut agent, b'A')] {
            let mut got = None;
            for _ in 0..8 {
                match stream.poll_read().unwrap() {
                    ReadStatus::Frame(frame) => {
                        got = Some(frame.as_bytes().to_vec());
                        break;
                    }
                    ReadStatus::Pending => {}
                    ReadStatus::Closed => panic!("unexpected EOF"),
                }
            }
            assert_eq!(got, Some(vec![expected]));
        }
        private_write(&root.join("keep"), b"sentinel");
        endpoints.close().unwrap();
        assert!(!root.join(OWNER).exists());
        assert!(!root.join(AGENT).exists());
        assert_eq!(fs::read(root.join("keep")).unwrap(), b"sentinel");
        assert!(
            Directory::open(&root).is_err(),
            "closing a duplicate must not unlock the live wallet"
        );
        assert_eq!(identity(&root.join("wallet.lock")), lock);
        let endpoints = wallet.bind_local_endpoints().unwrap();
        drop(wallet);
        assert!(
            Directory::open(&root).is_err(),
            "listeners retain actual original writer"
        );
        endpoints.close().unwrap();
        let reopened = Directory::open(&root).unwrap();
        assert_eq!(identity(&root.join("wallet.lock")), lock);
        drop(reopened);
    }
    // The actual production accepted-stream constructor keeps the original
    // accept anchor, rather than granting five fresh seconds after setup.
    let (server, _client) = UnixStream::pair().unwrap();
    assert!(matches!(
        FramedStream::accepted_at(server, Instant::now() - Duration::from_secs(5)),
        Err(StreamError::Timeout)
    ));
}
