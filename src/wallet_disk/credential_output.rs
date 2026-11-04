//! Writer-free, create-only raw integration credential output.
use super::{Temporary, invalid, open_private_root, private_file, same_node, verify_directory};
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
    state: PathBuf,
    name: CredentialName,
    owner: u32,
    directory: File,
    #[cfg(test)]
    fault: std::cell::RefCell<Option<Fault>>,
}
impl CredentialOutput {
    pub fn prepare(state: &Path, path: &Path, name: CredentialName) -> io::Result<Self> {
        outside_state(state, path)?;
        let (directory, owner) = open_private_root(path)?;
        let output = Self {
            path: path.to_owned(),
            state: state.to_owned(),
            name,
            owner,
            directory,
            #[cfg(test)]
            fault: std::cell::RefCell::new(None),
        };
        output.verify_current()?;
        match fs::symlink_metadata(output.destination()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(invalid()),
        }
        output.verify_current()?;
        Ok(output)
    }

    /// Publishes exactly these raw bytes, including any NUL or LF bytes.
    /// An error after linking can leave the final file. It is never rolled back.
    pub fn write(self, bytes: &[u8; 32]) -> io::Result<()> {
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
        self.verify_file(&temp, &temp.path)?;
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
        self.verify_file(&temp, &self.destination())?;
        #[cfg(test)]
        let _ = self.cut(Cut::Cleanup, Some(&mut temp));
        Ok(())
    }

    fn destination(&self) -> PathBuf {
        self.path.join(&self.name.0)
    }
    fn verify_current(&self) -> io::Result<()> {
        verify_directory(&self.path, self.owner, &self.directory)?;
        outside_state(&self.state, &self.path)
    }
    fn verify_file(&self, temp: &Temporary, path: &Path) -> io::Result<()> {
        let held = temp.file.as_ref().ok_or_else(invalid)?.metadata()?;
        let named = fs::symlink_metadata(path)?;
        private_file(&held, self.owner)?;
        private_file(&named, self.owner)?;
        if held.len() != 32
            || named.len() != 32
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
