//! Writer-free raw integration credential delivery and checked input.
use super::{
    Temporary, invalid, open_private_root, private_file, read_at_zero, read_bootstrap_bytes,
    read_private_key_with, same_node, same_read, verify_directory,
};
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

/// A single ASCII output leaf; construction performs no I/O.
pub struct CredentialName(String);
impl CredentialName {
    pub fn new(value: String) -> io::Result<Self> {
        let bytes = value.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 64
            || !bytes[0].is_ascii_alphanumeric()
            || !bytes
                .iter()
                .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(invalid());
        }
        Ok(Self(value))
    }
}

/// Holds an existing private output parent, never a wallet writer or snapshot.
/// Preparation checks absence but does not reserve the selected final name.
pub struct CredentialOutput {
    path: PathBuf,
    state: Option<PathBuf>,
    name: CredentialName,
    owner: u32,
    directory: File,
    #[cfg(test)]
    fault: std::cell::RefCell<Option<Fault>>,
}
impl CredentialOutput {
    pub fn prepare(state: &Path, path: &Path, name: CredentialName) -> io::Result<Self> {
        let output = Self::open(Some(state), path, name)?;
        match fs::symlink_metadata(output.destination()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(invalid()),
        }
        output.verify_current()?;
        Ok(output)
    }

    fn open(state: Option<&Path>, path: &Path, name: CredentialName) -> io::Result<Self> {
        if let Some(state) = state {
            outside_state(state, path)?;
        }
        let (directory, owner) = open_private_root(path)?;
        let output = Self {
            path: path.to_owned(),
            state: state.map(Path::to_owned),
            name,
            owner,
            directory,
            #[cfg(test)]
            fault: std::cell::RefCell::new(None),
        };
        output.verify_current()?;
        Ok(output)
    }

    /// Publishes exactly these raw bytes, including any NUL or LF bytes.
    /// An error after linking can leave the final file. It is never rolled back.
    pub fn write(self, bytes: &[u8; 32]) -> io::Result<()> {
        self.write_bytes(bytes)
    }

    fn write_bytes(&self, bytes: &[u8]) -> io::Result<()> {
        self.verify_current()?;
        #[cfg(test)]
        self.cut(Cut::Create, None)?;
        let mut temp = Temporary::create(&self.path)?;
        #[cfg(test)]
        self.cut(Cut::Write, Some(&mut temp))?;
        {
            use std::io::Write;
            let file = temp.file.as_mut().ok_or_else(invalid)?;
            file.write_all(bytes)?;
            file.flush()?;
        }
        #[cfg(test)]
        self.cut(Cut::FileSync, Some(&mut temp))?;
        temp.file.as_ref().ok_or_else(invalid)?.sync_all()?;
        #[cfg(test)]
        self.cut(Cut::BeforeLink, Some(&mut temp))?;
        self.verify_current()?;
        self.verify_file(&temp, &temp.path, bytes.len())?;
        #[cfg(test)]
        self.cut(Cut::Link, Some(&mut temp))?;
        fs::hard_link(&temp.path, self.destination())?;
        // Keep the original descriptor alive through parent durability and all
        // final identity/mode/length checks. Drop only attempts owned temp cleanup.
        #[cfg(test)]
        self.cut(Cut::ParentSync, Some(&mut temp))?;
        self.directory.sync_all()?;
        #[cfg(test)]
        self.cut(Cut::FinalCheck, Some(&mut temp))?;
        self.verify_current()?;
        self.verify_file(&temp, &self.destination(), bytes.len())?;
        #[cfg(test)]
        let _ = self.cut(Cut::Cleanup, Some(&mut temp));
        Ok(())
    }

    fn verify_existing(
        &self,
        limit: usize,
        validate: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<bool> {
        self.verify_current()?;
        let path = self.destination();
        let before = match fs::symlink_metadata(&path) {
            Ok(before) => before,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.verify_current()?;
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        private_file(&before, self.owner)?;
        read_checkpoint_with(&path, &before, limit, |file, bytes| {
            validate(bytes)?;
            file.sync_all()?;
            self.directory.sync_all()?;
            self.verify_current()
        })?;
        Ok(true)
    }

    fn destination(&self) -> PathBuf {
        self.path.join(&self.name.0)
    }
    fn verify_current(&self) -> io::Result<()> {
        verify_directory(&self.path, self.owner, &self.directory)?;
        if let Some(state) = &self.state {
            outside_state(state, &self.path)?;
        }
        Ok(())
    }
    fn verify_file(&self, temp: &Temporary, path: &Path, len: usize) -> io::Result<()> {
        let held = temp.file.as_ref().ok_or_else(invalid)?.metadata()?;
        let named = fs::symlink_metadata(path)?;
        private_file(&held, self.owner)?;
        private_file(&named, self.owner)?;
        if held.len() != len as u64
            || named.len() != len as u64
            || !same_node(&temp.identity, &held)
            || !same_node(&held, &named)
        {
            return Err(invalid());
        }
        Ok(())
    }

    #[cfg(test)]
    fn cut(&self, cut: Cut, temp: Option<&mut Temporary>) -> io::Result<()> {
        if let Some(fault) = self.fault.borrow_mut().as_mut() {
            fault(cut, temp)?;
        }
        Ok(())
    }
}

/// Publish fixed setup metadata using the same private no-replace handoff.
pub(crate) fn publish_private_new(path: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    CredentialOutput::open(None, path, CredentialName::new(name.to_owned())?)?.write_bytes(bytes)
}

/// Authenticate a previously published private record and complete an interrupted sync.
pub(crate) fn verify_private_published(
    path: &Path,
    name: &str,
    limit: usize,
    validate: impl FnOnce(&[u8]) -> io::Result<()>,
) -> io::Result<bool> {
    CredentialOutput::open(None, path, CredentialName::new(name.to_owned())?)?
        .verify_existing(limit, validate)
}

/// A held, checked owner-private destination outside the whole source setup.
pub(crate) struct CheckpointOutput(CredentialOutput);

impl CheckpointOutput {
    pub(crate) fn new(source_root: &Path, final_path: &Path) -> io::Result<Self> {
        let name = final_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(invalid)?;
        let parent = final_path
            .parent()
            .filter(|parent| parent.is_absolute())
            .ok_or_else(invalid)?;
        let output = CredentialOutput::open(
            Some(source_root),
            &parent.canonicalize()?,
            CredentialName::new(name.to_owned())?,
        )?;
        Ok(Self(output))
    }

    pub(crate) fn require_absent(&self) -> io::Result<()> {
        self.0.verify_current()?;
        match fs::symlink_metadata(self.0.destination()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => self.0.verify_current(),
            Err(error) => Err(error),
            Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
        }
    }

    pub(crate) fn write(&self, bytes: &[u8]) -> io::Result<()> {
        self.0.write_bytes(bytes)
    }

    pub(crate) fn verify_existing(
        &self,
        limit: usize,
        validate: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<bool> {
        self.0.verify_existing(limit, validate)
    }
}

pub(crate) fn read_checkpoint_input(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    read_checkpoint_with(path, &fs::symlink_metadata(path)?, limit, |_, _| Ok(()))
}

fn read_checkpoint_with(
    path: &Path,
    before: &fs::Metadata,
    limit: usize,
    check: impl FnOnce(&File, &[u8]) -> io::Result<()>,
) -> io::Result<Vec<u8>> {
    if !before.is_file() || before.len() > limit as u64 {
        return Err(invalid());
    }
    let file = File::open(path)?;
    let held = file.metadata()?;
    if !same_read(before, &held) {
        return Err(invalid());
    }
    let len = held.len() as usize;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(io::Error::other)?;
    bytes.resize(len, 0);
    read_at_zero(&file, &mut bytes)?;
    check(&file, &bytes)?;
    if !same_read(before, &file.metadata()?) || !same_read(before, &fs::symlink_metadata(path)?) {
        return Err(invalid());
    }
    Ok(bytes)
}

/// Read one explicitly configured raw integration key outside the wallet state.
pub(crate) fn read_integration(
    state: &Path,
    path: &Path,
    name: &CredentialName,
) -> io::Result<[u8; 32]> {
    read_private_key_with(
        path,
        &name.0,
        || outside_state(state, path),
        read_bootstrap_bytes,
    )
}

fn outside_state(state: &Path, output: &Path) -> io::Result<()> {
    let state = fs::canonicalize(state)?;
    let output = fs::canonicalize(output)?;
    if output.starts_with(state) {
        return Err(invalid());
    }
    Ok(())
}

// These bounded failure cuts do not exist in non-test builds. They exercise
// actual owned files and identity checks, not an alternate filesystem model.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cut {
    Create,
    Write,
    FileSync,
    BeforeLink,
    Link,
    ParentSync,
    FinalCheck,
    Cleanup,
}
#[cfg(test)]
type Fault = Box<dyn FnMut(Cut, Option<&mut Temporary>) -> io::Result<()>>;

#[cfg(test)]
mod conformance;
