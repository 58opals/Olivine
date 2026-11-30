//! Shared actual-filesystem proof, once per invariant rather than per network.
//! Failure cuts are private injection; other-UID/device checks are predicates.
use super::*;
use crate::wallet_disk::{Directory, NEXT_TEMP};
use std::{
    cell::RefCell,
    fs::{DirBuilder, OpenOptions},
    io::Write,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
        net::UnixListener,
    },
    rc::Rc,
    sync::atomic::Ordering,
};

const RAW: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const SENTINEL: &[u8] = b"existing-destination\n";
const CONTRACT: &str =
    include_str!("../../../tests/fixtures/runtime-cli-credential-filesystem-v1.tsv");

fn contract(id: &str) -> Vec<&str> {
    CONTRACT
        .lines()
        .skip(1)
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .find(|row| row[0] == id)
        .unwrap_or_else(|| panic!("missing contract {id}"))
}
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "olivine-credential-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed),
        ));
        private_dir(&path);
        private_dir(&path.join("state"));
        private_dir(&path.join("output"));
        Self(path)
    }
    fn state(&self) -> PathBuf {
        self.0.join("state")
    }
    fn output(&self) -> PathBuf {
        self.0.join("output")
    }
    fn prepare(&self) -> CredentialOutput {
        CredentialOutput::prepare(&self.state(), &self.output(), name()).unwrap()
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn private_dir(path: &Path) {
    DirBuilder::new().mode(0o700).create(path).unwrap();
}
fn write_new(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}
fn name() -> CredentialName {
    CredentialName::new("credential.raw".into()).unwrap()
}
fn names(path: &Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    names
}

#[test]
fn parent_and_resolved_scope_refusals_preserve_existing_nodes() {
    for case in [
        "parent-missing",
        "parent-file",
        "parent-final-symlink",
        "parent-mode-not0700",
        "output-equals-state",
        "output-inside-state",
        "output-aliases-state",
        "scope-unresolvable",
    ] {
        let row = contract(case);
        assert_eq!(row[1], "preflight");
        assert_eq!(row[2], "none-before-dispatch");
        let scratch = Scratch::new();
        let mut state = scratch.state();
        let output = match case {
            "parent-missing" => scratch.0.join("absent"),
            "parent-file" => {
                let path = scratch.0.join("file");
                write_new(&path, SENTINEL);
                path
            }
            "parent-final-symlink" => {
                let path = scratch.0.join("link");
                symlink(scratch.output(), &path).unwrap();
                path
            }
            "parent-mode-not0700" => {
                fs::set_permissions(scratch.output(), fs::Permissions::from_mode(0o755)).unwrap();
                scratch.output()
            }
            "output-equals-state" => state.clone(),
            "output-inside-state" => {
                let path = state.join("inside");
                private_dir(&path);
                path
            }
            "output-aliases-state" => {
                let alias = scratch.0.join("alias");
                symlink(&state, &alias).unwrap();
                private_dir(&state.join("inside"));
                alias.join("inside")
            }
            "scope-unresolvable" => {
                state = scratch.0.join("missing-state");
                scratch.output()
            }
            _ => unreachable!(),
        };
        let before = names(&scratch.0);
        assert!(
            CredentialOutput::prepare(&state, &output, name()).is_err(),
            "{case}"
        );
        assert_eq!(names(&scratch.0), before, "{case}");
        assert!(!scratch.output().join("credential.raw").exists());
        if case == "parent-file" {
            assert_eq!(fs::read(&output).unwrap(), SENTINEL);
        }
        if case == "parent-mode-not0700" {
            assert_eq!(fs::metadata(&output).unwrap().mode() & 0o7777, 0o755);
        }
    }
    // Actual metadata predicates, not another UID's process or a new device.
    let scratch = Scratch::new();
    let output = scratch.prepare();
    assert!(
        verify_directory(
            &output.path,
            output.owner.wrapping_add(1),
            &output.directory
        )
        .is_err()
    );
    let device = fs::metadata("/dev/null").unwrap();
    assert!(private_file(&device, device.uid()).is_err());
    assert_eq!(contract("parent-owner-mismatch")[2], "none-before-dispatch");
    assert_eq!(
        contract("existing-character-device")[2],
        "none-before-dispatch"
    );
}

#[test]
fn case_alias_scope_refuses_equal_and_descendant_roots_when_the_filesystem_aliases_them() {
    let scratch = Scratch::new();
    let state = scratch.state();
    let alias = scratch.0.join("STATE");
    let actual = fs::metadata(&state).unwrap();
    let Ok(aliased) = fs::metadata(&alias) else {
        eprintln!("credential_case_alias supported=false reason=alias_absent");
        return;
    };
    if (actual.dev(), actual.ino()) != (aliased.dev(), aliased.ino()) {
        eprintln!("credential_case_alias supported=false reason=different_identity");
        return; // This filesystem does not supply the selected case alias.
    }
    private_dir(&state.join("inside"));
    let canonical_state = fs::canonicalize(&state).unwrap();
    let canonical_alias = fs::canonicalize(&alias).unwrap();
    let canonical_descendant = fs::canonicalize(alias.join("inside")).unwrap();
    eprintln!(
        "credential_case_alias supported=true canonical_equal={} descendant_prefix={}",
        canonical_state == canonical_alias,
        canonical_descendant.starts_with(&canonical_state)
    );
    let before = names(&state);
    for output in [alias.clone(), alias.join("inside")] {
        assert!(
            CredentialOutput::prepare(&state, &output, name()).is_err(),
            "an actual state-root directory identity, including its descendant, must be excluded"
        );
    }
    assert_eq!(names(&state), before);
    assert!(names(&state.join("inside")).is_empty());
}

#[test]
fn every_supported_existing_leaf_is_refused_without_open_or_replacement() {
    for case in [
        "existing-private-regular",
        "existing-empty-regular",
        "existing-wrong-mode-regular",
        "existing-directory",
        "existing-symlink-to-file",
        "existing-dangling-symlink",
        "existing-unix-socket",
        "existing-hard-link-to-regular",
    ] {
        assert_eq!(
            contract(case)[3],
            "existing node and all original bytes/identity unchanged"
        );
        let scratch = Scratch::new();
        let path = scratch.output().join("credential.raw");
        let target = scratch.0.join("target");
        let socket = match case {
            "existing-private-regular" => {
                write_new(&path, SENTINEL);
                None
            }
            "existing-empty-regular" => {
                write_new(&path, b"");
                None
            }
            "existing-wrong-mode-regular" => {
                write_new(&path, SENTINEL);
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
                None
            }
            "existing-directory" => {
                private_dir(&path);
                write_new(&path.join("sentinel"), SENTINEL);
                None
            }
            "existing-symlink-to-file" => {
                write_new(&target, SENTINEL);
                symlink(&target, &path).unwrap();
                None
            }
            "existing-dangling-symlink" => {
                symlink(&target, &path).unwrap();
                None
            }
            "existing-unix-socket" => Some(UnixListener::bind(&path).unwrap()),
            "existing-hard-link-to-regular" => {
                write_new(&target, SENTINEL);
                fs::hard_link(&target, &path).unwrap();
                None
            }
            _ => unreachable!(),
        };
        let before = fs::symlink_metadata(&path).unwrap();
        let before_names = names(&scratch.output());
        assert!(
            CredentialOutput::prepare(&scratch.state(), &scratch.output(), name()).is_err(),
            "{case}"
        );
        let after = fs::symlink_metadata(&path).unwrap();
        assert!(same_node(&before, &after), "{case}");
        assert_eq!(after.len(), before.len());
        assert_eq!(names(&scratch.output()), before_names);
        if before.is_file() || case == "existing-symlink-to-file" {
            assert_eq!(
                fs::read(&path).unwrap(),
                if case == "existing-empty-regular" {
                    b""
                } else {
                    SENTINEL
                }
            );
        }
        if before.is_dir() {
            assert_eq!(fs::read(path.join("sentinel")).unwrap(), SENTINEL);
        }
        if before.file_type().is_symlink() {
            assert_eq!(fs::read_link(&path).unwrap(), target);
        }
        drop(socket);
    }
}

#[test]
fn raw32_publication_is_private_complete_and_independent_of_the_wallet_writer() {
    assert_eq!(
        contract("complete-private-publication")[3],
        "complete checked raw32"
    );
    let scratch = Scratch::new();
    let writer = Directory::open(&scratch.state()).unwrap();
    write_new(
        &scratch.state().join("owner.bootstrap"),
        b"unchanged bootstrap sentinel",
    );
    write_new(
        &scratch.state().join("wallet.oliv"),
        b"unchanged wallet sentinel",
    );
    let lock = fs::metadata(scratch.state().join("wallet.lock")).unwrap();
    let state_before = names(&scratch.state());
    let output = scratch.prepare();
    assert!(names(&scratch.output()).is_empty());
    output.write(&RAW).unwrap();
    let path = scratch.output().join("credential.raw");
    assert_eq!(fs::read(&path).unwrap(), RAW);
    assert_eq!(
        read_integration(&scratch.state(), &scratch.output(), &name()).unwrap(),
        RAW
    );
    let meta = fs::symlink_metadata(path).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(meta.uid(), lock.uid());
    assert_eq!(meta.len(), 32);
    assert_eq!(
        names(&scratch.output()),
        [std::ffi::OsString::from("credential.raw")]
    );
    assert_eq!(names(&scratch.state()), state_before);
    assert!(same_node(
        &lock,
        &fs::metadata(scratch.state().join("wallet.lock")).unwrap()
    ));
    assert_eq!(
        fs::read(scratch.state().join("owner.bootstrap")).unwrap(),
        b"unchanged bootstrap sentinel"
    );
    assert_eq!(
        fs::read(scratch.state().join("wallet.oliv")).unwrap(),
        b"unchanged wallet sentinel"
    );
    assert!(Directory::open(&scratch.state()).is_err());
    drop(writer);
}

#[test]
fn raw_input_rejects_wrong_size_mode_symlink_and_wallet_scope() {
    let scratch = Scratch::new();
    let state = scratch.state();
    let output = scratch.output();
    let leaf = output.join("credential.raw");
    for bytes in [&RAW[..31], &[0x42; 33][..]] {
        write_new(&leaf, bytes);
        assert!(read_integration(&state, &output, &name()).is_err());
        assert_eq!(fs::read(&leaf).unwrap(), bytes);
        fs::remove_file(&leaf).unwrap();
    }

    let target = output.join("target.raw");
    write_new(&target, &RAW);
    symlink(&target, &leaf).unwrap();
    assert!(read_integration(&state, &output, &name()).is_err());
    assert_eq!(fs::read_link(&leaf).unwrap(), target);
    fs::remove_file(&leaf).unwrap();

    write_new(&leaf, &RAW);
    fs::set_permissions(&leaf, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(read_integration(&state, &output, &name()).is_err());
    assert_eq!(fs::metadata(&leaf).unwrap().mode() & 0o7777, 0o640);
    fs::set_permissions(&leaf, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&output, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(read_integration(&state, &output, &name()).is_err());
    assert_eq!(fs::metadata(&output).unwrap().mode() & 0o7777, 0o750);
    fs::set_permissions(&output, fs::Permissions::from_mode(0o700)).unwrap();

    let nested = state.join("nested");
    private_dir(&nested);
    write_new(&nested.join("credential.raw"), &RAW);
    assert!(read_integration(&state, &nested, &name()).is_err());
    assert_eq!(fs::read(nested.join("credential.raw")).unwrap(), RAW);
    assert_eq!(names(&nested), ["credential.raw"]);
    assert_eq!(names(&output), ["credential.raw", "target.raw"]);
}

#[test]
fn late_collision_preserves_winner_and_matching_temporary_cleanup() {
    assert_eq!(
        contract("late-destination-collision")[3],
        "winner sentinel unchanged"
    );
    let scratch = Scratch::new();
    let output = scratch.prepare();
    let path = scratch.output().join("credential.raw");
    write_new(&path, SENTINEL);
    let winner = fs::metadata(&path).unwrap();
    assert!(output.write(&RAW).is_err());
    assert_eq!(fs::read(&path).unwrap(), SENTINEL);
    assert!(same_node(&winner, &fs::metadata(&path).unwrap()));
    assert_eq!(
        names(&scratch.output()),
        [std::ffi::OsString::from("credential.raw")]
    );
}

#[test]
fn injected_partial_io_and_durability_failures_never_claim_complete_publication() {
    for (id, failing) in [
        ("temp-create-refused", Cut::Create),
        ("partial-write-failure", Cut::Write),
        ("file-sync-failure", Cut::FileSync),
        ("link-io-failure", Cut::Link),
        ("directory-sync-after-link-failure", Cut::ParentSync),
    ] {
        assert_eq!(contract(id)[7], "1");
        let scratch = Scratch::new();
        let output = scratch.prepare();
        let observed = Rc::new(RefCell::new(None));
        let observation = observed.clone();
        *output.fault.borrow_mut() = Some(Box::new(move |cut, temp| {
            if cut != failing {
                return Ok(());
            }
            if let Some(temp) = temp {
                if cut == Cut::Write {
                    // Actual five-byte prefix then a private injected write failure.
                    temp.file.as_mut().unwrap().write_all(&RAW[..5])?;
                }
                *observation.borrow_mut() = Some((temp.path.clone(), fs::read(&temp.path)?));
            }
            Err(io::Error::other("private credential I/O cut"))
        }));
        assert!(output.write(&RAW).is_err(), "{id}");
        let path = scratch.output().join("credential.raw");
        if failing == Cut::ParentSync {
            assert_eq!(fs::read(&path).unwrap(), RAW); // no final rollback
            assert!(
                verify_private_published(&scratch.output(), "credential.raw", RAW.len(), |bytes| {
                    assert_eq!(bytes, RAW);
                    Ok(())
                })
                .unwrap()
            );
        } else {
            assert!(!path.exists(), "{id}");
        }
        if failing != Cut::Create {
            let observed = observed.borrow();
            let (temp, bytes) = observed.as_ref().unwrap();
            assert_eq!(
                bytes.as_slice(),
                if failing == Cut::Write {
                    &RAW[..5]
                } else {
                    &RAW
                }
            );
            assert!(!temp.exists(), "matching cleanup: {id}");
        } else {
            assert!(names(&scratch.output()).is_empty());
        }
    }
}

#[test]
fn named_temporary_parent_and_final_replacement_checks_preserve_foreign_nodes() {
    for (id, at) in [
        ("temp-named-replacement", Cut::BeforeLink),
        ("parent-prelink-check-failure", Cut::BeforeLink),
        ("final-named-replacement-after-link", Cut::FinalCheck),
        ("parent-postlink-check-failure", Cut::FinalCheck),
    ] {
        assert_eq!(contract(id)[7], "1");
        let scratch = Scratch::new();
        let output = scratch.prepare();
        let parent = scratch.output();
        let saved_parent = scratch.0.join("original-output");
        let changed = Rc::new(RefCell::new(None));
        let observation = changed.clone();
        let parent_for_cut = parent.clone();
        let saved_for_cut = saved_parent.clone();
        *output.fault.borrow_mut() = Some(Box::new(move |cut, temp| {
            if cut != at {
                return Ok(());
            }
            let temp = temp.unwrap();
            let replacement = if id.starts_with("parent-") {
                fs::rename(&parent_for_cut, &saved_for_cut)?;
                private_dir(&parent_for_cut);
                let path = parent_for_cut.join(temp.path.file_name().unwrap());
                write_new(&path, SENTINEL);
                path
            } else {
                let path = if id == "temp-named-replacement" {
                    temp.path.clone()
                } else {
                    parent_for_cut.join("credential.raw")
                };
                fs::remove_file(&path)?;
                write_new(&path, SENTINEL);
                path
            };
            *observation.borrow_mut() =
                Some((replacement.clone(), fs::symlink_metadata(replacement)?));
            Ok(())
        }));
        assert!(output.write(&RAW).is_err(), "{id}");
        let changed = changed.borrow();
        let (replacement, identity) = changed.as_ref().unwrap();
        assert_eq!(fs::read(replacement).unwrap(), SENTINEL);
        assert!(same_node(
            identity,
            &fs::symlink_metadata(replacement).unwrap()
        ));
        if at == Cut::BeforeLink {
            assert!(!parent.join("credential.raw").exists());
        }
        if id == "parent-postlink-check-failure" {
            assert_eq!(fs::read(saved_parent.join("credential.raw")).unwrap(), RAW);
        }
        if id.starts_with("parent-") {
            let private_names = names(&saved_parent);
            assert!(
                private_names
                    .iter()
                    .any(|name| name.to_str().unwrap().starts_with(".wallet-tmp-"))
            );
        }
    }
}

#[test]
fn held_descriptor_mode_and_length_are_checked_after_publication() {
    for altered in ["descriptor", "mode", "length"] {
        let scratch = Scratch::new();
        let output = scratch.prepare();
        let other = scratch.0.join("other");
        write_new(&other, &RAW);
        *output.fault.borrow_mut() = Some(Box::new(move |cut, temp| {
            if cut != Cut::FinalCheck {
                return Ok(());
            }
            let file = temp.unwrap().file.as_mut().unwrap();
            match altered {
                "descriptor" => *file = File::open(&other)?,
                "mode" => file.set_permissions(fs::Permissions::from_mode(0o644))?,
                "length" => file.set_len(31)?,
                _ => unreachable!(),
            }
            Ok(())
        }));
        assert!(output.write(&RAW).is_err(), "{altered}");
        assert!(scratch.output().join("credential.raw").exists()); // no final rollback
    }
}

#[test]
fn best_effort_cleanup_cannot_remove_a_replacement_after_success() {
    assert_eq!(contract("temp-cleanup-replacement-preserved")[7], "0");
    let scratch = Scratch::new();
    let output = scratch.prepare();
    let replacement = Rc::new(RefCell::new(None));
    let observation = replacement.clone();
    *output.fault.borrow_mut() = Some(Box::new(move |cut, temp| {
        if cut != Cut::Cleanup {
            return Ok(());
        }
        let path = temp.unwrap().path.clone();
        fs::remove_file(&path)?;
        write_new(&path, SENTINEL);
        *observation.borrow_mut() = Some((path.clone(), fs::metadata(path)?));
        Ok(())
    }));
    output.write(&RAW).unwrap();
    assert_eq!(
        fs::read(scratch.output().join("credential.raw")).unwrap(),
        RAW
    );
    let replacement = replacement.borrow();
    let (path, identity) = replacement.as_ref().unwrap();
    assert_eq!(fs::read(path).unwrap(), SENTINEL);
    assert!(same_node(identity, &fs::metadata(path).unwrap()));
}
