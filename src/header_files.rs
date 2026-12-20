//! Files used by the legacy and contextual header snapshot stores.
use crate::hash::Sha256;
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

pub(crate) fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub(crate) fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

pub(crate) fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

pub(crate) fn write_hashed(
    writer: &mut impl Write,
    engine: &mut Sha256,
    bytes: &[u8],
) -> io::Result<()> {
    writer.write_all(bytes)?;
    engine.update(bytes);
    Ok(())
}

pub(crate) struct TemporaryFile {
    pub(crate) path: PathBuf,
    pub(crate) file: Option<File>,
    renamed: bool,
}

impl TemporaryFile {
    pub(crate) fn create(
        target: &Path,
        open: impl FnOnce(&Path) -> io::Result<File>,
    ) -> io::Result<Self> {
        let mut nonce = [0; 12];
        File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let nonce: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = suffixed(target, &format!(".tmp-{nonce}"));
        let file = open(&path)?;
        Ok(Self {
            path,
            file: Some(file),
            renamed: false,
        })
    }

    pub(crate) fn rename_into(&mut self, target: &Path) -> io::Result<()> {
        fs::rename(&self.path, target)?;
        self.renamed = true;
        Ok(())
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        self.file.take();
        if !self.renamed {
            let _ = fs::remove_file(&self.path);
        }
    }
}
