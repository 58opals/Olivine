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
    for changed in ["key", "root", "descriptor"] {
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
