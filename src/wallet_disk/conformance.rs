//! Fixed-key client reads and real captured temporary identities. No competing
//! UID is impersonated; mismatching expected UID tests the actual predicates.
use super::*;
use std::{
    os::unix::{fs::symlink, net::UnixListener},
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let p = PathBuf::from(format!(
            "/tmp/o-e2d-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
    fn root(&self) -> PathBuf {
        let p = self.0.join("w");
        DirBuilder::new().mode(0o700).create(&p).unwrap();
        p
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn write(path: &Path, bytes: &[u8]) {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
}
fn key() -> [u8; 32] {
    std::array::from_fn(|i| 0x60 + i as u8)
}
fn names(path: &Path) -> Vec<std::ffi::OsString> {
    let mut v: Vec<_> = fs::read_dir(path)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    v.sort();
    v
}

#[test]
fn fixed_bootstrap_read_uses_no_writer_or_snapshot_and_rejects_bad_metadata() {
    for value in [key(), [0; 32]] {
        let scratch = Scratch::new();
        let root = scratch.root();
        write(&root.join("owner.bootstrap"), &value);
        let before = names(&root);
        assert_eq!(read_owner_bootstrap(&root).unwrap(), value);
        assert_eq!(names(&root), before);
        assert!(!root.join("wallet.lock").exists());
        assert!(!root.join("wallet.oliv").exists());
        let dir = Directory::open(&root).unwrap();
        let lock = fs::symlink_metadata(root.join("wallet.lock")).unwrap();
        assert_eq!(read_owner_bootstrap(&root).unwrap(), value);
        assert!(Directory::open(&root).is_err());
        assert!(same_node(
            &lock,
            &fs::symlink_metadata(root.join("wallet.lock")).unwrap()
        ));
        drop(dir);
    }
    for size in [0, 31, 33] {
        let scratch = Scratch::new();
        let root = scratch.root();
        write(&root.join("owner.bootstrap"), &vec![0x60; size]);
        let before = names(&root);
        assert!(read_owner_bootstrap(&root).is_err());
        assert_eq!(names(&root), before);
    }
    for kind in ["missing", "symlink", "dangling", "directory", "socket"] {
        let scratch = Scratch::new();
        let root = scratch.root();
        let path = root.join("owner.bootstrap");
        let target = root.join("target");
        let held = match kind {
            "missing" => None,
            "symlink" => {
                write(&target, &key());
                symlink(&target, &path).unwrap();
                None
            }
            "dangling" => {
                symlink(&target, &path).unwrap();
                None
            }
            "directory" => {
                fs::create_dir(&path).unwrap();
                None
            }
            "socket" => Some(UnixListener::bind(&path).unwrap()),
            _ => unreachable!(),
        };
        let before = names(&root);
        assert!(read_owner_bootstrap(&root).is_err(), "{kind}");
        assert_eq!(names(&root), before);
        drop(held);
    }
    for mode in [0o400, 0o644, 0o666] {
        let scratch = Scratch::new();
        let root = scratch.root();
        let path = root.join("owner.bootstrap");
        write(&path, &key());
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert!(read_owner_bootstrap(&root).is_err());
        assert_eq!(fs::read(path).unwrap(), key());
    }
    for case in ["root-mode", "root-symlink"] {
        let scratch = Scratch::new();
        let root = scratch.root();
        write(&root.join("owner.bootstrap"), &key());
        if case == "root-mode" {
            fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        } else {
            let old = scratch.0.join("old");
            fs::rename(&root, &old).unwrap();
            symlink(old, &root).unwrap();
        }
        assert!(read_owner_bootstrap(&root).is_err());
    }
    // Actual private metadata predicates with a different expected UID; no
    // privileged chown or claims about another user's running process.
    let scratch = Scratch::new();
    let root = scratch.root();
    let p = root.join("owner.bootstrap");
    write(&p, &key());
    let f = File::open(&p).unwrap();
    let m = f.metadata().unwrap();
    assert!(private_file(&m, m.uid().wrapping_add(1)).is_err());
    let dir = File::open(&root).unwrap();
    assert!(verify_directory(&root, m.uid().wrapping_add(1), &dir).is_err());
}

#[test]
fn actual_read_postchecks_and_temp_parent_leaf_cleanup_preserve_replacements() {
    for changed in ["key", "root", "descriptor", "same-inode", "restored"] {
        let scratch = Scratch::new();
        let root = scratch.root();
        let p = root.join("owner.bootstrap");
        write(&p, &key());
        let result = read_owner_bootstrap_with(&root, |file, out| {
            if changed == "descriptor" {
                let other = root.join("other");
                write(&other, &key());
                *file = File::open(other)?;
            }
            read_bootstrap_bytes(file, out)?;
            if changed == "key" {
                fs::remove_file(&p)?;
                write(&p, &[0xcc; 32]);
            }
            if changed == "root" {
                fs::rename(&root, scratch.0.join("old"))?;
                DirBuilder::new().mode(0o700).create(&root)?;
                write(&p, &[0xdd; 32]);
            }
            if matches!(changed, "same-inode" | "restored") {
                fs::write(&p, [0xcc; 32])?;
                if changed == "restored" {
                    fs::write(&p, key())?;
                }
                // Force a different IO stamp without depending on filesystem
                // timestamp granularity or waiting for the wall clock.
                file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1))?;
            }
            Ok(())
        });
        assert!(result.is_err(), "{changed}");
        if changed == "key" {
            assert_eq!(fs::read(&p).unwrap(), [0xcc; 32]);
        }
        if changed == "root" {
            assert_eq!(fs::read(&p).unwrap(), [0xdd; 32]);
        }
    }
    for probe in [true, false] {
        let scratch = Scratch::new();
        let root = scratch.root();
        let mut temp = if probe {
            Temporary::probe(&root)
        } else {
            Temporary::create(&root)
        }
        .unwrap();
        let name = temp.path.clone();
        if !probe {
            temp.write(b"nonempty payload").unwrap();
        }
        temp.remove().unwrap();
        assert!(!name.exists());
        for changed in ["leaf", "parent"] {
            let scratch = Scratch::new();
            let root = scratch.root();
            let mut temp = if probe {
                Temporary::probe(&root)
            } else {
                Temporary::create(&root)
            }
            .unwrap();
            let name = temp.path.clone();
            let basename = name.file_name().unwrap().to_owned();
            if changed == "leaf" {
                fs::remove_file(&name).unwrap();
                write(&name, b"foreign");
            } else {
                fs::rename(&root, scratch.0.join("old")).unwrap();
                DirBuilder::new().mode(0o700).create(&root).unwrap();
                write(&root.join(basename), b"foreign");
            }
            assert!(temp.remove().is_err());
            drop(temp);
            assert_eq!(fs::read(name).unwrap(), b"foreign");
        }
    }
    let scratch = Scratch::new();
    let root = scratch.root();
    let mut probe = Temporary::probe(&root).unwrap();
    let name = probe.path.clone();
    probe.write(b"unexpected").unwrap();
    assert!(probe.remove().is_err());
    drop(probe);
    assert_eq!(fs::read(name).unwrap(), b"unexpected");
}

#[test]
fn held_source_pins_refuse_identical_replacement_until_explicit_reopen() {
    fn send_sync<T: Send + Sync>() {}
    send_sync::<Directory>();
    send_sync::<crate::wallet::Wallet>();
    for name in ["wallet.oliv", "owner.bootstrap"] {
        let scratch = Scratch::new();
        let root = scratch.0.join("w");
        let directory = Directory::create(&root).unwrap();
        directory
            .write_new_checked("owner.bootstrap", &key())
            .unwrap_or_else(|error| panic!("{}", error.error));
        directory
            .publish(b"public snapshot bytes", true)
            .unwrap_or_else(|error| panic!("{}", error.error));
        let expected = directory.read(name, 64).unwrap();
        let original = fs::symlink_metadata(root.join(name)).unwrap();
        let replacement = root.join("replacement");
        write(&replacement, &expected);
        fs::rename(&replacement, root.join(name)).unwrap();
        let actual = fs::symlink_metadata(root.join(name)).unwrap();
        assert!(!same_node(&original, &actual));
        assert!(directory.read(name, 64).is_err(), "{name}");
        if name == "wallet.oliv" {
            let error = directory.publish(b"overwrite", false).err().unwrap();
            assert!(!error.uncertain);
            assert_eq!(fs::read(root.join(name)).unwrap(), expected);
        }
        drop(directory);
        let reopened = Directory::open(&root).unwrap();
        assert_eq!(reopened.read(name, 64).unwrap(), expected);
        // Pins retain inode identity, not a lifetime timestamp. Content changes
        // still reach the owning wallet hash/authentication checks on each read.
        fs::write(root.join(name), b"same inode changed content").unwrap();
        assert_eq!(
            reopened.read(name, 64).unwrap(),
            b"same inode changed content"
        );
        fs::write(root.join(name), &expected).unwrap();
        assert_eq!(reopened.read(name, 64).unwrap(), expected);
    }
}

#[test]
fn source_read_brackets_reject_inflight_identity_stamp_root_and_writer_changes() {
    for name in ["wallet.oliv", "owner.bootstrap"] {
        for changed in ["replacement", "same-inode", "restored", "root", "writer"] {
            let scratch = Scratch::new();
            let root = scratch.0.join("w");
            let directory = Directory::create(&root).unwrap();
            directory
                .write_new_checked("owner.bootstrap", &key())
                .unwrap_or_else(|error| panic!("{}", error.error));
            directory
                .publish(b"public snapshot bytes", true)
                .unwrap_or_else(|error| panic!("{}", error.error));
            let path = root.join(name);
            let expected = fs::read(&path).unwrap();
            let result = directory.read_with(name, 64, |file, out| {
                read_at_zero(file, out)?;
                // Exercise mutation after the actual content digest as well
                // as after read completion, before closing source checks.
                std::hint::black_box(sha256(out));
                match changed {
                    "replacement" => {
                        let other = root.join("other");
                        write(&other, &expected);
                        fs::rename(other, &path)?;
                    }
                    "same-inode" | "restored" => {
                        fs::write(&path, vec![0xcc; expected.len()])?;
                        if changed == "restored" {
                            fs::write(&path, &expected)?;
                        }
                        file.set_modified(
                            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1),
                        )?;
                    }
                    "root" => {
                        fs::rename(&root, scratch.0.join("old"))?;
                        DirBuilder::new().mode(0o700).create(&root)?;
                        write(&path, &expected);
                    }
                    "writer" => {
                        fs::remove_file(root.join("wallet.lock"))?;
                        write(&root.join("wallet.lock"), b"");
                    }
                    _ => unreachable!(),
                }
                Ok(())
            });
            assert!(result.is_err(), "{name}: {changed}");
        }
    }
}

#[test]
fn held_snapshot_reads_from_zero_and_returns_the_checked_content_digest() {
    let scratch = Scratch::new();
    let directory = Directory::create(&scratch.0.join("w")).unwrap();
    directory
        .publish(b"abc", true)
        .unwrap_or_else(|error| panic!("{}", error.error));
    // Published pins originate in the writer whose cursor is at EOF. Repeated
    // reads must ignore that cursor and retain the standard SHA-256 abc vector.
    for _ in 0..3 {
        let (bytes, digest) = directory.snapshot_with_digest().unwrap();
        assert_eq!(bytes, b"abc");
        assert_eq!(
            digest,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }
}
