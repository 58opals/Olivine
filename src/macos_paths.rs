//! Shared locations for the Mac wallet and owner pairing.

use crate::file_metadata::same_node;
use std::{
    fs::{self, DirBuilder, File},
    io::{self, ErrorKind},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Component, Path, PathBuf},
    process::Command,
};

type Result<T> = std::result::Result<T, &'static str>;
const HOME: &str = "Cannot resolve the macOS home directory. Use an explicit --directory path.";
const STORAGE: &str = "Cannot prepare Olivine's private Application Support directories. Keep existing files; use owner-only directories or select an explicit --directory path.";
const CONFLICT: &str = "Both the legacy and Private Olivine locations exist. Keep both and identify the intended location before continuing.";

pub(crate) struct MacLocations {
    pub(crate) home: PathBuf,
    pub(crate) support: PathBuf,
    pub(crate) documents: PathBuf,
    owner: u32,
}

impl MacLocations {
    pub(crate) fn for_home(home: &Path) -> Result<Self> {
        if !home.is_absolute()
            || home.to_str().is_none()
            || home.components().any(|part| part == Component::ParentDir)
        {
            return Err(HOME);
        }
        let home = real_directory(home).map_err(|_| HOME)?;
        let library = real_directory(&home.join("Library")).map_err(|_| HOME)?;
        let platform = real_directory(&library.join("Application Support")).map_err(|_| HOME)?;
        let owner = effective_uid().map_err(|_| STORAGE)?;
        Ok(Self {
            support: platform.join("Olivine"),
            documents: home.join("Documents/Olivine"),
            home,
            owner,
        })
    }

    pub(crate) fn current() -> Result<Self> {
        if !cfg!(target_os = "macos") {
            return Err(
                "Default locations are available on macOS. Use an explicit --directory path.",
            );
        }
        let home = std::env::var_os("HOME").ok_or(HOME)?;
        Self::for_home(Path::new(&home))
    }

    pub(crate) fn private_root(&self) -> PathBuf {
        self.support.join("Private")
    }

    /// Resolve a managed private subdirectory without creating or changing files.
    pub(crate) fn private_location(&self, name: &str) -> Result<PathBuf> {
        let private = self.private_root();
        let new = private.join(name);
        if !self.directory_exists(&self.support, false)? {
            return Ok(new);
        }
        let has_private = self.directory_exists(&private, true)?;
        let legacy = self.support.join(name);
        let has_legacy = self.directory_exists(&legacy, true)?;
        let has_new = has_private && self.directory_exists(&new, true)?;
        match (has_legacy, has_new) {
            (true, true) => Err(CONFLICT),
            (true, false) => Ok(legacy),
            (false, _) => Ok(new),
        }
    }

    pub(crate) fn default_directory(&self) -> Result<PathBuf> {
        Ok(self.private_location("wallets")?.join("default"))
    }

    pub(crate) fn ensure_support(&self) -> Result<()> {
        self.ensure_directory(&self.support, false)
    }

    pub(crate) fn ensure_private_root(&self) -> Result<()> {
        self.ensure_support()?;
        self.ensure_directory(&self.private_root(), true)
    }

    pub(crate) fn prepare_catalog(&self, directory: &Path) -> Result<()> {
        if self.default_directory()? != directory {
            return Err(STORAGE);
        }
        let catalog = directory.parent().ok_or(STORAGE)?;
        if catalog.starts_with(self.private_root()) {
            self.ensure_private_root()?;
        }
        self.ensure_directory(catalog, true)
    }

    fn directory_exists(&self, path: &Path, private: bool) -> Result<bool> {
        let before = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(STORAGE),
        };
        let mode = before.mode() & 0o7777;
        let acceptable_mode = if private {
            mode == 0o700
        } else {
            mode & 0o022 == 0
        };
        if !before.is_dir() || before.uid() != self.owner || !acceptable_mode {
            return Err(STORAGE);
        }
        let held = File::open(path).map_err(|_| STORAGE)?;
        #[cfg(target_os = "macos")]
        check_no_acl(path).map_err(|_| STORAGE)?;
        if path.canonicalize().map_err(|_| STORAGE)? != path
            || !same_node(&before, &held.metadata().map_err(|_| STORAGE)?)
            || !same_node(&before, &fs::symlink_metadata(path).map_err(|_| STORAGE)?)
        {
            return Err(STORAGE);
        }
        Ok(true)
    }

    fn ensure_directory(&self, path: &Path, private: bool) -> Result<()> {
        if !self.directory_exists(path, private)? {
            match DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => File::open(path.parent().ok_or(STORAGE)?)
                    .and_then(|parent| parent.sync_all())
                    .map_err(|_| STORAGE)?,
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(_) => return Err(STORAGE),
            }
            if !self.directory_exists(path, private)? {
                return Err(STORAGE);
            }
        }
        Ok(())
    }
}

fn real_directory(path: &Path) -> io::Result<PathBuf> {
    let before = fs::symlink_metadata(path)?;
    let canonical = path.canonicalize()?;
    let current = fs::symlink_metadata(&canonical)?;
    if !before.is_dir() || !same_node(&before, &current) || canonical.to_str().is_none() {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(canonical)
}

pub(crate) fn effective_uid() -> io::Result<u32> {
    let output = Command::new("/usr/bin/id")
        .arg("-u")
        .env_clear()
        .env("LC_ALL", "C")
        .output()?;
    let uid = output
        .stdout
        .strip_suffix(b"\n")
        .ok_or(ErrorKind::InvalidData)?;
    if !output.status.success()
        || !output.stderr.is_empty()
        || !(1..=10).contains(&uid.len())
        || !uid.iter().all(u8::is_ascii_digit)
    {
        return Err(ErrorKind::InvalidData.into());
    }
    std::str::from_utf8(uid)
        .map_err(|_| ErrorKind::InvalidData)?
        .parse()
        .map_err(|_| ErrorKind::InvalidData.into())
}

#[cfg(target_os = "macos")]
pub(crate) fn check_no_acl(path: &Path) -> io::Result<()> {
    // macOS numeric mode bits do not account for a separate access-control list.
    // A single row may indicate extended attributes without any ACL entries.
    let output = Command::new("/bin/ls")
        .args(["-ldbne", "--"])
        .arg(path)
        .env_clear()
        .env("LC_ALL", "C")
        .output()?;
    let row = output
        .stdout
        .strip_suffix(b"\n")
        .ok_or(ErrorKind::InvalidData)?;
    if !output.status.success()
        || !output.stderr.is_empty()
        || !matches!(row.first(), Some(b'd' | b'-'))
        || !matches!(row.get(10), Some(b' ' | b'@'))
        || row.contains(&b'\n')
    {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixture::ScratchDirectory;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn account() -> (ScratchDirectory, MacLocations) {
        let scratch = ScratchDirectory::new("olivine-mac-layout");
        fs::create_dir_all(scratch.path("Library/Application Support")).unwrap();
        let paths = MacLocations::for_home(&scratch.0).unwrap();
        fs::create_dir(&paths.support).unwrap();
        fs::set_permissions(&paths.support, fs::Permissions::from_mode(0o755)).unwrap();
        (scratch, paths)
    }

    #[test]
    fn an_existing_legacy_catalog_remains_selected_until_a_second_catalog_exists() {
        let (_scratch, paths) = account();
        let legacy = paths.support.join("wallets");
        DirBuilder::new().mode(0o700).create(&legacy).unwrap();
        let retained = legacy.join("retained");
        fs::write(&retained, b"existing catalog").unwrap();
        let default = paths.default_directory().unwrap();
        assert_eq!(default, legacy.join("default"));
        assert!(!paths.private_root().exists());
        paths.prepare_catalog(&default).unwrap();
        assert!(!paths.private_root().exists());

        paths.ensure_private_root().unwrap();
        assert_eq!(paths.default_directory().unwrap(), default);
        let other = paths.private_root().join("wallets");
        DirBuilder::new().mode(0o700).create(&other).unwrap();
        fs::write(other.join("other"), b"other catalog").unwrap();
        assert_eq!(paths.default_directory(), Err(CONFLICT));
        assert!(paths.prepare_catalog(&default).is_err());
        assert_eq!(fs::read(retained).unwrap(), b"existing catalog");
        assert_eq!(fs::read(other.join("other")).unwrap(), b"other catalog");
    }

    #[test]
    fn unsafe_container_and_private_nodes_are_refused_in_place() {
        let (scratch, paths) = account();
        let private = paths.private_root();
        let default = private.join("wallets/default");
        assert_eq!(paths.default_directory().unwrap(), default);
        assert!(!private.exists());

        fs::set_permissions(&paths.support, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(paths.prepare_catalog(&default).is_err());
        assert!(!private.exists());
        assert_eq!(fs::metadata(&paths.support).unwrap().mode() & 0o7777, 0o775);
        fs::set_permissions(&paths.support, fs::Permissions::from_mode(0o755)).unwrap();

        fs::write(&private, b"keep existing file").unwrap();
        assert!(paths.prepare_catalog(&default).is_err());
        assert_eq!(fs::read(&private).unwrap(), b"keep existing file");
        fs::remove_file(&private).unwrap();

        let outside = scratch.path("outside");
        DirBuilder::new().mode(0o700).create(&outside).unwrap();
        symlink(&outside, &private).unwrap();
        assert!(paths.prepare_catalog(&default).is_err());
        assert_eq!(fs::read_link(&private).unwrap(), outside);
        assert_eq!(fs::read_dir(outside).unwrap().count(), 0);
        fs::remove_file(&private).unwrap();

        fs::create_dir(&private).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(paths.prepare_catalog(&default).is_err());
        assert_eq!(fs::metadata(&private).unwrap().mode() & 0o7777, 0o755);
        assert!(!default.parent().unwrap().exists());
    }
}
