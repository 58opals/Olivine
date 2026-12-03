//! Short socket addresses within a process's checked working directory.

use std::{
    env, io,
    os::unix::net::SocketAddr,
    path::{Component, Path},
};

// Setup can check length before it creates the wallet directory. The actual
// bind and connect must independently verify the shortened parent directory.
pub(crate) fn address(path: &Path) -> io::Result<&Path> {
    let Err(absolute_error) = SocketAddr::from_pathname(path) else {
        return Ok(path);
    };
    let relative = path
        .strip_prefix(env::current_dir()?)
        .ok()
        .filter(|tail| {
            tail.components()
                .all(|part| matches!(part, Component::Normal(_)))
        })
        .ok_or(absolute_error)?;
    SocketAddr::from_pathname(relative)?;
    Ok(relative)
}

/// Bind or connect with the short address only while its parent names the held wallet directory.
pub(crate) fn with_address<T>(
    path: &Path,
    verify_parent: impl Fn(&Path) -> io::Result<()>,
    open: impl FnOnce(&Path) -> io::Result<T>,
) -> io::Result<T> {
    let name = address(path)?;
    if name == path {
        return open(name);
    }
    let parent = name
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    verify_parent(parent)?;
    let endpoint = open(name)?;
    verify_parent(parent)?;
    Ok(endpoint)
}
