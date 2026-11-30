use std::{fs::Metadata, os::unix::fs::MetadataExt};

pub(crate) fn same_inode(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

fn same_owner_and_mode(left: &Metadata, right: &Metadata) -> bool {
    left.uid() == right.uid() && left.mode() == right.mode()
}

pub(crate) fn same_node(left: &Metadata, right: &Metadata) -> bool {
    same_inode(left, right) && same_owner_and_mode(left, right)
}

/// Compare an opened file with a read observation. Callers check file type.
pub(crate) fn same_read_metadata(left: &Metadata, right: &Metadata) -> bool {
    same_inode(left, right)
        && left.len() == right.len()
        && (left.mtime(), left.mtime_nsec()) == (right.mtime(), right.mtime_nsec())
        && (left.ctime(), left.ctime_nsec()) == (right.ctime(), right.ctime_nsec())
}

pub(crate) fn same_read(left: &Metadata, right: &Metadata) -> bool {
    same_owner_and_mode(left, right) && same_read_metadata(left, right)
}
