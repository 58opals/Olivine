//! Managed setup paths and the existing checked private-directory boundary.

use super::Result;
use crate::{
    contextual::{CONTEXT_HEADERS, Profile},
    wallet_disk::{
        ensure_private_executable, open_private_root, publish_private_new, read_private_fixed,
        verify_directory,
    },
};
use std::{
    ffi::OsStr,
    fs::{self, DirBuilder, File},
    io,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        net::SocketAddr,
    },
    path::{Component, Path, PathBuf},
};

const PROFILE: &str = "profile";
const MAGIC: [u8; 8] = *b"OLIVSET1";
const INCOMPLETE: &str = "This directory is not a complete Olivine setup. Keep its files. Choose a new directory for fresh setup, or use the owner recovery procedure for existing wallet data.";
const DEFAULT_PARENT: &str = "Cannot prepare Olivine's private Application Support directories. Keep existing files; use owner-only directories or select an explicit --directory path.";

pub(super) struct MacLocations {
    pub(super) support: PathBuf,
    pub(super) documents: PathBuf,
}

impl MacLocations {
    fn for_home(home: &Path) -> Result<Self> {
        if !home.is_absolute()
            || home.to_str().is_none()
            || home.components().any(|part| part == Component::ParentDir)
        {
            return Err(
                "Cannot resolve the macOS home directory. Use an explicit --directory path.",
            );
        }
        Ok(Self {
            support: home.join("Library/Application Support/Olivine"),
            documents: home.join("Documents/Olivine"),
        })
    }

    pub(super) fn current() -> Result<Self> {
        if !cfg!(target_os = "macos") {
            return Err(
                "Default locations are available on macOS. Use an explicit --directory path.",
            );
        }
        let home = std::env::var_os("HOME")
            .ok_or("Cannot resolve the macOS home directory. Use an explicit --directory path.")?;
        Self::for_home(Path::new(&home))
    }

    pub(super) fn wallet(&self) -> PathBuf {
        self.support.join("wallets/default")
    }

    pub(super) fn default_directory(&self) -> Result<PathBuf> {
        // Resolve the existing platform parent before creating any Olivine data.
        let support = setup_path(self.support.as_os_str())?;
        let directory = support.join("wallets/default");
        check_socket_path(&directory)?;
        for parent in [&support, &support.join("wallets")] {
            match fs::symlink_metadata(parent) {
                Ok(_) => {
                    PrivateDirectory::open(parent.clone()).map_err(|_| DEFAULT_PARENT)?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => break,
                Err(_) => return Err(DEFAULT_PARENT),
            }
        }
        Ok(directory)
    }
}

pub(super) fn prepare_default_parent(directory: &Path) -> Result<()> {
    let wallets = directory.parent().ok_or(DEFAULT_PARENT)?;
    let support = wallets.parent().ok_or(DEFAULT_PARENT)?;
    let root = PrivateDirectory::open_or_create(support.to_owned()).map_err(|_| DEFAULT_PARENT)?;
    let parent =
        PrivateDirectory::open_or_create(wallets.to_owned()).map_err(|_| DEFAULT_PARENT)?;
    root.verify()
        .and_then(|()| parent.verify())
        .map_err(|_| DEFAULT_PARENT)
}

pub(super) fn check_socket_path(path: &Path) -> Result<()> {
    SocketAddr::from_pathname(path.join("wallet/owner.sock")).map_err(
        |_| "The setup path is too long for the local socket. Choose a shorter --directory path.",
    )?;
    Ok(())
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

    pub(super) fn lock(&mut self) -> Result<()> {
        self.verify()
            .map_err(|_| "The client directory changed. Keep its files and inspect the setup.")?;
        self.file.try_lock().map_err(|_| {
            "Another command is working on this client, or its directory cannot be locked. Retry after that command finishes."
        })?;
        self.locked = true;
        Ok(())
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

    pub(super) fn ensure_executable(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        self.verify()?;
        ensure_private_executable(&self.path, name, bytes)?;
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

pub(super) fn checkpoint_context(profile: Profile) -> Result<[[u8; 80]; CONTEXT_HEADERS]> {
    let text = match profile {
        Profile::Mainnet => include_str!("../../tests/fixtures/mainnet-970882-970892.headers.hex"),
        Profile::Chipnet => include_str!("../../tests/fixtures/chipnet-325617-325627.headers.hex"),
    };
    const ERROR: &str = "The built-in checkpoint context is invalid.";
    let mut lines = text.lines();
    let mut headers = [[0; 80]; CONTEXT_HEADERS];
    for header in &mut headers {
        let line = lines.next().filter(|line| line.len() == 160).ok_or(ERROR)?;
        for (byte, pair) in header.iter_mut().zip(line.as_bytes().as_chunks::<2>().0) {
            let hex = std::str::from_utf8(pair).map_err(|_| ERROR)?;
            *byte = u8::from_str_radix(hex, 16).map_err(|_| ERROR)?;
        }
    }
    if lines.next().is_some() {
        return Err(ERROR);
    }
    Ok(headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn dropping_the_directory_releases_its_lock_with_a_duplicate_descriptor_open() {
        let path = std::env::temp_dir().join(format!("olivine-setup-lock-{}", std::process::id()));
        let mut directory = PrivateDirectory::create(path.clone()).unwrap();
        let scratch = Scratch(path);
        directory.lock().unwrap();
        let inherited = directory.file.try_clone().unwrap();
        let mut contender = PrivateDirectory::open(scratch.0.clone()).unwrap();
        assert!(contender.lock().is_err());
        drop(directory);
        contender.lock().unwrap();
        drop(inherited);
    }

    #[test]
    fn macos_locations_separate_live_state_and_owner_documents() {
        let locations = MacLocations::for_home(Path::new("/Users/owner")).unwrap();
        assert_eq!(
            locations.wallet(),
            Path::new("/Users/owner/Library/Application Support/Olivine/wallets/default")
        );
        assert_eq!(
            locations.documents,
            Path::new("/Users/owner/Documents/Olivine")
        );
        for home in ["", "relative", "/Users/owner/../other"] {
            assert!(MacLocations::for_home(Path::new(home)).is_err());
        }
        let long = MacLocations::for_home(&Path::new("/Users").join("a".repeat(100))).unwrap();
        assert!(
            check_socket_path(&long.wallet())
                .unwrap_err()
                .contains("shorter --directory")
        );
    }

    #[test]
    fn default_parents_are_private_and_refuse_links_or_shared_directories() {
        use std::os::unix::fs::symlink;
        // This test creates no wallet or credentials and owns this absent scratch path.
        let path = std::env::temp_dir().join(format!("olivine-layout-{}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        let scratch = Scratch(path);
        let support = scratch.0.join("Olivine");
        let wallets = support.join("wallets");
        let directory = wallets.join("default");
        prepare_default_parent(&directory).unwrap();
        prepare_default_parent(&directory).unwrap();
        for parent in [&support, &wallets] {
            assert_eq!(fs::metadata(parent).unwrap().mode() & 0o777, 0o700);
        }
        assert!(!directory.exists());
        assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 1);
        fs::set_permissions(&wallets, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(prepare_default_parent(&directory).is_err());
        assert_eq!(fs::metadata(&wallets).unwrap().mode() & 0o777, 0o755);
        fs::remove_dir(&wallets).unwrap();
        let outside = scratch.0.join("outside");
        DirBuilder::new().mode(0o700).create(&outside).unwrap();
        symlink(&outside, &wallets).unwrap();
        assert!(prepare_default_parent(&directory).is_err());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }
}
