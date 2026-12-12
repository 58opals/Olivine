//! Managed setup paths and the existing checked private-directory boundary.

use super::Result;
pub(super) use crate::contextual::checkpoint_context;
use crate::{
    contextual::Profile,
    wallet_disk::{open_private_root, publish_private_new, read_private_fixed, verify_directory},
};
use std::{
    ffi::OsStr,
    fs::{self, DirBuilder, File},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

pub(super) const PROFILE: &str = "profile";
const MAGIC: [u8; 8] = *b"OLIVSET1";
const INCOMPLETE: &str = "This directory is not a complete Olivine setup. Keep its files. Choose a new directory for fresh setup, or use the owner recovery procedure for existing wallet data.";

pub(super) fn check_socket_path(path: &Path) -> Result<()> {
    let endpoint = path.join("wallet/owner.sock");
    #[cfg(target_os = "macos")]
    let address = crate::macos_socket::address(&endpoint).map(drop);
    #[cfg(not(target_os = "macos"))]
    let address = std::os::unix::net::SocketAddr::from_pathname(&endpoint).map(drop);
    address.map_err(
        |_| "The setup path is too long for the local socket. Choose a shorter --directory path.",
    )
}

pub(super) fn setup_path(value: &OsStr) -> Result<PathBuf> {
    let path = Path::new(value);
    if !path.is_absolute()
        || path.to_str().is_none()
        || value.as_encoded_bytes().contains(&0)
        || path.components().any(|part| part == Component::ParentDir)
    {
        return Err("Use an absolute Unicode directory path without parent traversal.");
    }
    let name = path
        .file_name()
        .ok_or("Choose a dedicated directory under an existing parent.")?;
    let parent = path
        .parent()
        .and_then(|p| p.canonicalize().ok())
        .filter(|p| p.is_dir() && p.to_str().is_some())
        .ok_or("The setup directory's parent must already exist.")?;
    Ok(parent.join(name))
}

pub(super) struct PrivateDirectory {
    path: PathBuf,
    file: File,
    owner: u32,
    locked: bool,
}
impl PrivateDirectory {
    pub(super) fn create(path: PathBuf) -> io::Result<Self> {
        DirBuilder::new().mode(0o700).create(&path)?;
        let directory = Self::open(path)?;
        let parent = directory.path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        File::open(parent)?.sync_all()?;
        Ok(directory)
    }

    pub(super) fn open(path: PathBuf) -> io::Result<Self> {
        let (file, owner) = open_private_root(&path)?;
        Ok(Self {
            path,
            file,
            owner,
            locked: false,
        })
    }

    pub(super) fn open_or_create(path: PathBuf) -> io::Result<Self> {
        match Self::create(path.clone()) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Self::open(path),
            result => result,
        }
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        verify_directory(&self.path, self.owner, &self.file)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn use_as_working_directory(&self) -> io::Result<()> {
        self.verify()?;
        std::env::set_current_dir(&self.path)?;
        verify_directory(Path::new("."), self.owner, &self.file)?;
        self.verify()
    }

    pub(super) fn lock(&mut self) -> Result<()> {
        self.verify()
            .map_err(|_| "The client directory changed. Keep its files and inspect the setup.")?;
        self.file.try_lock().map_err(|_| {
            "Another command is working on this client, or its directory cannot be locked. Retry after that command finishes."
        })?;
        self.locked = true;
        Ok(())
    }

    pub(super) fn lock_wait(&mut self) -> io::Result<()> {
        self.verify()?;
        self.file.lock()?;
        self.locked = true;
        self.verify()
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn owner(&self) -> u32 {
        self.owner
    }

    pub(super) fn child(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    pub(super) fn read<const N: usize>(&self, name: &str) -> io::Result<Option<[u8; N]>> {
        self.verify()?;
        let bytes = match read_private_fixed(&self.path, name) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        self.verify()?;
        Ok(bytes)
    }

    pub(super) fn publish(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        self.verify()?;
        publish_private_new(&self.path, name, bytes)?;
        self.verify()
    }

    pub(super) fn complete_reserved(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        crate::wallet_disk::resume_reserved_file(&self.path, self.owner, name, bytes, || {
            self.verify()
        })?;
        self.sync()
    }

    pub(super) fn replace(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        self.verify()?;
        let path = self.child(name);
        let mut record = if self.locked {
            crate::wallet_disk::PrivateStateFile::under_directory_lock(
                &path, &self.file, self.owner,
            )?
        } else {
            crate::wallet_disk::PrivateStateFile::open(&path)?
        };
        record.publish(bytes)?;
        self.verify()
    }

    pub(super) fn sync(&self) -> io::Result<()> {
        self.file.sync_all()?;
        self.verify()
    }

    pub(super) fn present(&self, name: &str) -> io::Result<bool> {
        self.verify()?;
        let exists = match fs::symlink_metadata(self.child(name)) {
            Ok(_) => true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        self.verify()?;
        Ok(exists)
    }

    fn has_file(&self, name: &str) -> bool {
        fs::symlink_metadata(self.child(name)).is_ok_and(|meta| {
            meta.is_file()
                && meta.uid() == self.owner
                && meta.permissions().mode() & 0o7777 == 0o600
        })
    }
}

impl Drop for PrivateDirectory {
    fn drop(&mut self) {
        if self.locked {
            // A child may briefly inherit the same open file description during spawn.
            let _ = self.file.unlock();
        }
    }
}

pub(super) struct Layout {
    pub(super) root: PrivateDirectory,
    pub(super) profile: Profile,
    pub(super) embedded: Option<crate::runtime::EmbeddedClient>,
}
impl Layout {
    pub(super) fn new(root: PrivateDirectory, profile: Profile) -> Self {
        Self {
            root,
            profile,
            embedded: None,
        }
    }

    pub(super) fn open(path: PathBuf) -> Result<Self> {
        let layout = Self::open_with_local_writer(path)?;
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if super::agent_enrollment::local::is_writer(&layout.root)? {
            return Err("Use the local enrollment commands for this delegated writer.");
        }
        Ok(layout)
    }

    pub(in crate::setup) fn open_with_local_writer(path: PathBuf) -> Result<Self> {
        let root = PrivateDirectory::open(path).map_err(|_| {
            "Cannot open the setup directory. Use the intended existing owner-private directory or run setup init for a fresh path."
        })?;
        let marker: [u8; 9] = root
            .read(PROFILE)
            .map_err(|_| INCOMPLETE)?
            .ok_or(INCOMPLETE)?;
        let profile = match marker.split_last() {
            Some((1, prefix)) if prefix == MAGIC => Profile::Mainnet,
            Some((2, prefix)) if prefix == MAGIC => Profile::Chipnet,
            _ => return Err(INCOMPLETE),
        };
        Ok(Self::new(root, profile))
    }

    pub(super) fn finish_initialization(&self) -> Result<()> {
        self.check_existing()?;
        let mut marker = [0; 9];
        marker[..8].copy_from_slice(&MAGIC);
        marker[8] = match self.profile {
            Profile::Mainnet => 1,
            Profile::Chipnet => 2,
        };
        self.root.publish(PROFILE, &marker).map_err(|_| INCOMPLETE)
    }

    pub(super) fn check_existing(&self) -> Result<()> {
        self.root.verify().map_err(|_| INCOMPLETE)?;
        let wallet = PrivateDirectory::open(self.wallet()).map_err(|_| INCOMPLETE)?;
        let clients = PrivateDirectory::open(self.root.child("clients")).map_err(|_| INCOMPLETE)?;
        if !(self.root.has_file("headers.dat")
            && self.root.has_file("headers.dat.lock")
            && wallet.owner == self.root.owner
            && wallet.has_file("wallet.oliv")
            && wallet.has_file("wallet.lock")
            && wallet.has_file("owner.bootstrap")
            && clients.owner == self.root.owner)
        {
            return Err(INCOMPLETE);
        }
        self.root.verify().map_err(|_| INCOMPLETE)
    }

    pub(super) fn wallet(&self) -> PathBuf {
        self.root.child("wallet")
    }

    pub(super) fn headers(&self) -> PathBuf {
        self.root.child("headers.dat")
    }

    pub(super) fn client(&self, name: &str, create: bool) -> Result<Option<PrivateDirectory>> {
        self.root.verify().map_err(|_| INCOMPLETE)?;
        let parent = PrivateDirectory::open(self.root.child("clients")).map_err(|_| INCOMPLETE)?;
        let path = parent.child(name);
        let directory = if create {
            PrivateDirectory::open_or_create(path)
        } else {
            PrivateDirectory::open(path)
        };
        match directory {
            Ok(directory) => {
                parent.verify().map_err(|_| INCOMPLETE)?;
                Ok(Some(directory))
            }
            Err(error) if !create && error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(
                "Cannot open the selected private client directory. Keep its files and inspect the setup.",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixture::ScratchDirectory;

    #[test]
    fn dropping_the_directory_releases_its_lock_with_a_duplicate_descriptor_open() {
        let path = std::env::temp_dir().join(format!("olivine-setup-lock-{}", std::process::id()));
        let mut directory = PrivateDirectory::create(path.clone()).unwrap();
        let scratch = ScratchDirectory(path);
        directory.lock().unwrap();
        let inherited = directory.file.try_clone().unwrap();
        let mut contender = PrivateDirectory::open(scratch.0.clone()).unwrap();
        assert!(contender.lock().is_err());
        drop(directory);
        contender.lock().unwrap();
        drop(inherited);
    }

    #[test]
    fn long_socket_paths_require_a_shorter_explicit_directory() {
        let path = Path::new("/Users").join("a".repeat(110));
        assert!(
            check_socket_path(&path)
                .unwrap_err()
                .contains("shorter --directory")
        );
    }
}
