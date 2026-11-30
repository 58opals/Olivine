//! Shared bounded regular-file input for offline recovery creators.

use std::{
    fs::{self, File, Metadata},
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::Path,
};

pub(crate) const MAX_PACKAGE: usize = crate::custody::MAX_PLAINTEXT + 144;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid recovery package input")
}

fn same_file(left: &Metadata, right: &Metadata) -> bool {
    left.is_file()
        && right.is_file()
        && (left.dev(), left.ino(), left.uid(), left.mode())
            == (right.dev(), right.ino(), right.uid(), right.mode())
}

fn bounded(reader: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid());
    }
    Ok(bytes)
}

/// Read one bounded regular encrypted recovery package without modifying it.
pub fn read_recovery_package(path: &Path) -> io::Result<Vec<u8>> {
    read_regular_bounded(path, MAX_PACKAGE)
}

pub(crate) fn read_regular_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let before = fs::symlink_metadata(path)?;
    if !before.is_file() || before.len() > limit as u64 {
        return Err(invalid());
    }
    let file = File::open(path)?;
    let held = file.metadata()?;
    if !same_file(&before, &held) || held.len() > limit as u64 {
        return Err(invalid());
    }
    let bytes = bounded(&file, limit)?;
    let after = fs::symlink_metadata(path)?;
    if !same_file(&held, &after) || after.len() > limit as u64 {
        return Err(invalid());
    }
    Ok(bytes)
}

#[cfg(test)]
mod conformance;
