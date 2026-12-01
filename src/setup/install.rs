//! Install a pinned local USTAR archive without starting its executable.

use super::{
    Result,
    connection::shell_quote,
    layout::{MacLocations, PrivateDirectory},
    output,
};
use crate::{
    hash::{Sha256, sha256},
    json::{self, Limits, Value},
    wallet::fresh_client_nonce,
    wallet_state::hex,
};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use std::process::{Command, Stdio};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, BufReader, Read, Seek, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MACOS: bool = cfg!(all(target_os = "macos", target_arch = "aarch64"));
const LINUX: bool = cfg!(all(target_os = "linux", target_arch = "x86_64"));
const MACOS_TARGET: &str = "aarch64-apple-darwin";
const LINUX_TARGET: &str = "x86_64-unknown-linux-gnu";
const BUILD_INFO: &str = "BUILD-INFO.txt";
const CHECKSUMS: &str = "FILE-SHA256SUMS";
const INSTALL_ID: &str = "olivine-archive-sha256";
const ARCHIVE_LIMIT: u64 = 32 * 1024 * 1024;
const MEMBER_LIMIT: usize = 256;
const INFO_LIMIT: u64 = 16 * 1024;
const BAD_PATH: &str = "Use an absolute Unicode path without parent traversal.";
const BAD_ARCHIVE: &str = "The local Olivine archive is unreadable or unsupported.";
const BAD_DIGEST: &str = "The local archive does not match its trusted SHA-256.";
const BAD_PACKAGE: &str = if MACOS {
    "The archive does not contain a valid package for this Olivine macOS version."
} else {
    "The archive does not contain a valid package for this Olivine Linux version."
};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const QUARANTINE_UNREADABLE: &str = "Could not read the archive's macOS quarantine metadata. Check that the original archive is readable on local APFS before retrying.";
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const QUARANTINED: &str = "macOS marked this archive as a download. Keep quarantine in place. Ask the publisher for its supported Developer ID-signed and notarized macOS installer.";
const BAD_DESTINATION: &str = "The installation directory is occupied or changed. Keep its files and select another destination.";
const STAGING_ERROR: &str = "Could not prepare or publish the local installation.";
const NO_DESTINATION: &str = "No verified installation occupies the selected destination.";

pub(super) fn install(
    archive: &Path,
    expected_sha256: [u8; 32],
    destination: Option<&Path>,
    text: bool,
) -> Result<()> {
    let (parent, destination) = destination_path(destination, &expected_sha256)?;
    let package = Package::open(archive, &expected_sha256, &parent)?;
    parent.verify().map_err(|_| BAD_DESTINATION)?;
    let status = if exists(&destination)? {
        package.check_existing(&destination, &expected_sha256)?;
        "existing"
    } else {
        let retired = retired_path(&parent, &destination, &expected_sha256)?;
        if exists(&retired)? {
            package.check_existing(&retired, &expected_sha256)?;
            publish(&parent, &retired, &destination)?;
            "reinstalled"
        } else {
            publish(&parent, &package.tree, &destination)?;
            "installed"
        }
    };
    if text {
        let executable = destination.join("olivine");
        let executable = executable.to_str().ok_or(BAD_PATH)?;
        if executable.chars().any(char::is_control) {
            return output(b"Olivine is installed. The executable path cannot be displayed safely here. Repeat setup install without --format text to use the structured path.\n");
        }
        if LINUX {
            return output(
                format!(
                    "Olivine is installed. Executable: {}\n",
                    shell_quote(executable)
                )
                .as_bytes(),
            );
        }
        return output(
            format!(
                "Olivine is installed. Executable: {}\nOpen Olivine.app for the native wallet.\n",
                shell_quote(executable)
            )
            .as_bytes(),
        );
    }
    report(
        status,
        &destination,
        &expected_sha256,
        package.executable_digest(),
    )
}

pub(super) fn uninstall(
    archive: &Path,
    expected_sha256: [u8; 32],
    destination: Option<&Path>,
) -> Result<()> {
    let (parent, destination) = destination_path(destination, &expected_sha256)?;
    let retired = retired_path(&parent, &destination, &expected_sha256)?;
    let package = Package::open(archive, &expected_sha256, &parent)?;
    parent.verify().map_err(|_| BAD_DESTINATION)?;
    let status = match (exists(&destination)?, exists(&retired)?) {
        (true, false) => {
            package.check_existing(&destination, &expected_sha256)?;
            publish(&parent, &destination, &retired)?;
            "retired"
        }
        (false, true) => {
            package.check_existing(&retired, &expected_sha256)?;
            "already_retired"
        }
        (true, true) => return Err(BAD_DESTINATION),
        (false, false) => return Err(NO_DESTINATION),
    };
    report(
        status,
        &retired,
        &expected_sha256,
        package.executable_digest(),
    )
}

fn retired_path(
    parent: &PrivateDirectory,
    destination: &Path,
    digest: &[u8; 32],
) -> Result<PathBuf> {
    let name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(BAD_PATH)?;
    if name.starts_with(".olivine-") {
        return Err(BAD_DESTINATION);
    }
    let identity = [name.as_bytes(), digest].concat();
    Ok(parent.child(&format!(".olivine-retired-{}", hex(&sha256(&identity)))))
}

fn publish(parent: &PrivateDirectory, from: &Path, to: &Path) -> Result<()> {
    parent.verify().map_err(|_| BAD_DESTINATION)?;
    if exists(to)? {
        return Err(BAD_DESTINATION);
    }
    fs::rename(from, to).map_err(|_| STAGING_ERROR)?;
    File::open(parent.path())
        .and_then(|directory| directory.sync_all())
        .map_err(|_| STAGING_ERROR)
}

fn report(status: &str, directory: &Path, digest: &[u8; 32], executable: &[u8; 32]) -> Result<()> {
    let record = Value::Object(vec![
        ("schema_version".into(), Value::Number("1".into())),
        ("status".into(), Value::String(status.into())),
        ("runtime_version".into(), Value::String(VERSION.into())),
        ("archive_sha256".into(), Value::String(hex(digest))),
        ("executable_sha256".into(), Value::String(hex(executable))),
        (
            "directory".into(),
            Value::String(directory.to_str().ok_or(BAD_PATH)?.into()),
        ),
        (
            "executable".into(),
            Value::String(directory.join("olivine").to_str().ok_or(BAD_PATH)?.into()),
        ),
    ]);
    let mut bytes = json::encode(&record, Limits::WIRE).map_err(|_| STAGING_ERROR)?;
    bytes.push(b'\n');
    output(&bytes)
}

fn absolute(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path.to_str().is_none()
        || path
            .components()
            .any(|component| component == Component::ParentDir)
    {
        return Err(BAD_PATH);
    }
    Ok(())
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(BAD_DESTINATION),
    }
}

fn destination_path(
    destination: Option<&Path>,
    digest: &[u8; 32],
) -> Result<(PrivateDirectory, PathBuf)> {
    if !MACOS && !LINUX {
        return Err("Managed installations require Apple silicon macOS or x86-64 Linux.");
    }
    let (mut parent, name) = if let Some(path) = destination {
        absolute(path)?;
        let name = path.file_name().ok_or(BAD_PATH)?.to_owned();
        let parent = path.parent().ok_or(BAD_PATH)?;
        let parent = fs::canonicalize(parent).map_err(|_| BAD_DESTINATION)?;
        absolute(&parent)?;
        (
            PrivateDirectory::open(parent).map_err(|_| BAD_DESTINATION)?,
            name,
        )
    } else if MACOS {
        let locations = MacLocations::current()?;
        let support = locations.support;
        let platform =
            fs::canonicalize(support.parent().ok_or(BAD_PATH)?).map_err(|_| BAD_DESTINATION)?;
        absolute(&platform)?;
        let support = PrivateDirectory::open_or_create(platform.join("Olivine"))
            .map_err(|_| BAD_DESTINATION)?;
        (
            PrivateDirectory::open_or_create(support.child("installs"))
                .map_err(|_| BAD_DESTINATION)?,
            format!("{VERSION}-{}", hex(digest)).into(),
        )
    } else {
        return Err("Select an installation directory on Linux with --destination ABS.");
    };
    parent
        .lock()
        .map_err(|_| "Another installation operation is in progress. Retry after it finishes.")?;
    let directory = parent.path().join(name);
    retired_path(&parent, &directory, digest)?;
    Ok((parent, directory))
}

struct Stage(PrivateDirectory);

impl Stage {
    fn new(parent: &PrivateDirectory) -> Result<Self> {
        let nonce = fresh_client_nonce().map_err(|_| STAGING_ERROR)?;
        let path = parent.child(&format!(".olivine-install-{}", hex(&nonce[..16])));
        PrivateDirectory::create(path)
            .map(Self)
            .map_err(|_| STAGING_ERROR)
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if self.0.verify().is_ok() {
            let _ = fs::remove_dir_all(self.0.path());
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Member {
    len: u64,
    mode: u32,
    digest: [u8; 32],
}

struct Package {
    _stage: Stage,
    tree: PathBuf,
    members: BTreeMap<String, Member>,
}

impl Package {
    fn open(archive: &Path, expected: &[u8; 32], parent: &PrivateDirectory) -> Result<Self> {
        absolute(archive)?;
        let mut source = open_archive(archive)?;
        let stage = Stage::new(parent)?;
        let mut staged = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(stage.0.child("archive"))
            .map_err(|_| STAGING_ERROR)?;
        let (len, digest) = copy_digest((&mut source).take(ARCHIVE_LIMIT + 1), &mut staged)
            .map_err(|_| BAD_ARCHIVE)?;
        if len > ARCHIVE_LIMIT || len == 0 {
            return Err(BAD_ARCHIVE);
        }
        if &digest != expected {
            return Err(BAD_DIGEST);
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            check_archive_identity(archive, &source)?;
            reject_quarantine(archive)?;
        }
        check_archive_identity(archive, &source)?;
        staged.rewind().map_err(|_| STAGING_ERROR)?;
        let tree = stage.0.child("install");
        let directory = PrivateDirectory::create(tree.clone()).map_err(|_| STAGING_ERROR)?;
        let members = unpack_tar(BufReader::new(staged), &tree)?;
        verify_package(&tree, &members)?;
        directory
            .publish(INSTALL_ID, expected)
            .map_err(|_| STAGING_ERROR)?;
        sync_tree(&tree).map_err(|_| STAGING_ERROR)?;
        stage.0.verify().map_err(|_| STAGING_ERROR)?;
        Ok(Self {
            _stage: stage,
            tree,
            members,
        })
    }

    fn check_existing(&self, installed: &Path, expected: &[u8; 32]) -> Result<()> {
        let directory =
            PrivateDirectory::open(installed.to_owned()).map_err(|_| BAD_DESTINATION)?;
        if directory
            .read::<32>(INSTALL_ID)
            .map_err(|_| BAD_DESTINATION)?
            .as_ref()
            != Some(expected)
        {
            return Err(BAD_DESTINATION);
        }
        let mut pending: BTreeSet<_> = self.members.keys().map(String::as_str).collect();
        let owner = fs::symlink_metadata(installed)
            .map_err(|_| BAD_DESTINATION)?
            .uid();
        check_tree(installed, installed, owner, &self.members, &mut pending)?;
        directory.verify().map_err(|_| BAD_DESTINATION)?;
        if !pending.is_empty() {
            return Err(BAD_DESTINATION);
        }
        Ok(())
    }

    fn executable_digest(&self) -> &[u8; 32] {
        // Construction requires the executable in the verified package.
        &self.members["olivine"].digest
    }
}

fn open_archive(path: &Path) -> Result<File> {
    let named = fs::symlink_metadata(path).map_err(|_| BAD_ARCHIVE)?;
    if !named.is_file()
        || named.len() == 0
        || named.len() > ARCHIVE_LIMIT
        || named.mode() & 0o022 != 0
    {
        return Err(BAD_ARCHIVE);
    }
    let file = File::open(path).map_err(|_| BAD_ARCHIVE)?;
    check_archive_identity(path, &file)?;
    if !same_file(&named, &file.metadata().map_err(|_| BAD_ARCHIVE)?) {
        return Err(BAD_ARCHIVE);
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    reject_quarantine(path)?;
    Ok(file)
}

fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.is_file() && b.is_file() && a.dev() == b.dev() && a.ino() == b.ino()
}

fn check_archive_identity(path: &Path, held: &File) -> Result<()> {
    let named = fs::symlink_metadata(path).map_err(|_| BAD_ARCHIVE)?;
    let opened = held.metadata().map_err(|_| BAD_ARCHIVE)?;
    if !same_file(&named, &opened) || opened.mode() & 0o022 != 0 {
        return Err(BAD_ARCHIVE);
    }
    Ok(())
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn reject_quarantine(path: &Path) -> Result<()> {
    // Rust's standard library does not expose macOS extended attributes.
    let attributes = Command::new("/usr/bin/xattr")
        .arg(path)
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .map_err(|_| QUARANTINE_UNREADABLE)?;
    if !attributes.status.success() {
        return Err(QUARANTINE_UNREADABLE);
    }
    if attributes
        .stdout
        .split(|&byte| byte == b'\n')
        .any(|name| name == b"com.apple.quarantine")
    {
        return Err(QUARANTINED);
    }
    Ok(())
}

fn unpack_tar(tar: impl Read, tree: &Path) -> Result<BTreeMap<String, Member>> {
    let mut tar = tar.take(ARCHIVE_LIMIT + 1);
    let mut members = BTreeMap::new();
    let mut lowercase = BTreeSet::new();
    let mut header = [0u8; 512];
    loop {
        tar.read_exact(&mut header).map_err(|_| BAD_PACKAGE)?;
        if header == [0; 512] {
            tar.read_exact(&mut header).map_err(|_| BAD_PACKAGE)?;
            if header != [0; 512] {
                return Err(BAD_PACKAGE);
            }
            check_trailing_zeros(&mut tar)?;
            if tar.limit() == 0 {
                return Err(BAD_PACKAGE);
            }
            return Ok(members);
        }
        let (name, len, mode) = parse_member(&header)?;
        if lowercase.len() == MEMBER_LIMIT
            || !lowercase.insert(name.to_ascii_lowercase())
            || len > tar.limit()
        {
            return Err(BAD_PACKAGE);
        }
        let target = tree.join(name);
        let parent = target.parent().ok_or(BAD_PACKAGE)?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|_| BAD_PACKAGE)?;
        let mut member = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&target)
            .map_err(|_| BAD_PACKAGE)?;
        let (copied, digest) =
            copy_digest((&mut tar).take(len), &mut member).map_err(|_| BAD_PACKAGE)?;
        if copied != len {
            return Err(BAD_PACKAGE);
        }
        member
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|_| STAGING_ERROR)?;
        member.sync_all().map_err(|_| STAGING_ERROR)?;
        let mut tail = [0; 512];
        let padding = (512 - len % 512) % 512;
        let padding = &mut tail[..padding as usize];
        tar.read_exact(padding).map_err(|_| BAD_PACKAGE)?;
        if padding.iter().any(|&byte| byte != 0) {
            return Err(BAD_PACKAGE);
        }
        members.insert(name.to_owned(), Member { len, mode, digest });
    }
}

fn parse_member(header: &[u8; 512]) -> Result<(&str, u64, u32)> {
    // The release uses short USTAR regular-file members. Links, path
    // prefixes, extended headers and archive-supplied directories are refused.
    if &header[257..265] != b"ustar\0\x30\x30"
        || header[156] != b'0'
        || header[157..257]
            .iter()
            .chain(&header[345..500])
            .any(|&byte| byte != 0)
    {
        return Err(BAD_PACKAGE);
    }
    let checksum: u64 = header
        .iter()
        .enumerate()
        .map(|(index, &byte)| {
            u64::from(if (148..156).contains(&index) {
                b' '
            } else {
                byte
            })
        })
        .sum();
    if octal(&header[148..156])? != checksum {
        return Err(BAD_PACKAGE);
    }
    let (name, padding) = header[..100].split_at(
        header[..100]
            .iter()
            .position(|&byte| byte == 0)
            .ok_or(BAD_PACKAGE)?,
    );
    if padding.iter().any(|&byte| byte != 0) {
        return Err(BAD_PACKAGE);
    }
    let name = std::str::from_utf8(name).map_err(|_| BAD_PACKAGE)?;
    let mode = match name {
        "olivine" => 0o755,
        "LICENSE" | "README.md" | "THIRD_PARTY_NOTICES.md" | BUILD_INFO | CHECKSUMS => 0o644,
        name if documentation_member(name) => 0o644,
        _ => return Err(BAD_PACKAGE),
    };
    if octal(&header[100..108])? != u64::from(mode) {
        return Err(BAD_PACKAGE);
    }
    Ok((name, octal(&header[124..136])?, mode))
}

fn documentation_member(name: &str) -> bool {
    name.strip_prefix("Documentation/").is_some_and(|suffix| {
        let name = suffix.strip_prefix("References/").unwrap_or(suffix);
        (name.ends_with(".md") || name.ends_with(".json"))
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    })
}

fn octal(field: &[u8]) -> Result<u64> {
    let end = field
        .iter()
        .rposition(|&byte| !matches!(byte, b' ' | 0))
        .ok_or(BAD_PACKAGE)?;
    let bytes = &field[..=end];
    bytes
        .strip_prefix(b" ")
        .unwrap_or(bytes)
        .iter()
        .try_fold(0u64, |value, &digit| {
            if !(b'0'..=b'7').contains(&digit) {
                return Err(BAD_PACKAGE);
            }
            Ok(value * 8 + u64::from(digit - b'0'))
        })
}

fn check_trailing_zeros(reader: &mut impl Read) -> Result<()> {
    let mut remainder = [0; 1024];
    let mut total = 0;
    loop {
        let count = reader.read(&mut remainder).map_err(|_| BAD_PACKAGE)?;
        if count == 0 {
            return Ok(());
        }
        total += count;
        if total > 16 * 1024 || remainder[..count].iter().any(|&byte| byte != 0) {
            return Err(BAD_PACKAGE);
        }
    }
}

fn copy_digest(mut source: impl Read, mut destination: impl Write) -> io::Result<(u64, [u8; 32])> {
    let mut sha = Sha256::new();
    let mut bytes = [0; 16 * 1024];
    let mut len = 0;
    loop {
        let count = match source.read(&mut bytes) {
            Ok(0) => return Ok((len, sha.finalize())),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        destination.write_all(&bytes[..count])?;
        sha.update(&bytes[..count]);
        len += count as u64;
    }
}

fn small_text(path: &Path) -> Result<String> {
    let mut content = String::new();
    File::open(path)
        .and_then(|file| file.take(INFO_LIMIT + 1).read_to_string(&mut content))
        .map_err(|_| BAD_PACKAGE)?;
    if content.len() as u64 > INFO_LIMIT {
        return Err(BAD_PACKAGE);
    }
    Ok(content)
}

fn verify_package(tree: &Path, members: &BTreeMap<String, Member>) -> Result<()> {
    for name in [
        CHECKSUMS,
        BUILD_INFO,
        "LICENSE",
        "README.md",
        "THIRD_PARTY_NOTICES.md",
        "Documentation/Install.md",
    ] {
        if !members.contains_key(name) {
            return Err(BAD_PACKAGE);
        }
    }
    let binary = members.get("olivine").ok_or(BAD_PACKAGE)?;
    let sums: String = members
        .iter()
        .filter(|(name, _)| *name != CHECKSUMS)
        .map(|(name, member)| format!("{}  {name}\n", hex(&member.digest)))
        .collect();
    if small_text(&tree.join(CHECKSUMS))? != sums {
        return Err(BAD_PACKAGE);
    }
    let build = small_text(&tree.join(BUILD_INFO))?;
    let version = format!("Runtime version: {VERSION}");
    let executable = format!("Executable SHA-256: {}", hex(&binary.digest));
    let target = format!(
        "Target: {}",
        if MACOS { MACOS_TARGET } else { LINUX_TARGET }
    );
    if !build.lines().any(|line| line == version)
        || !build.lines().any(|line| line == executable)
        || !build.lines().any(|line| {
            line.strip_prefix(&target).is_some_and(|suffix| {
                suffix.is_empty() || (MACOS && suffix.starts_with(['.', ' ']))
            })
        })
    {
        return Err(BAD_PACKAGE);
    }
    let mut executable = File::open(tree.join("olivine")).map_err(|_| BAD_PACKAGE)?;
    if LINUX {
        let mut elf = [0; 64];
        executable.read_exact(&mut elf).map_err(|_| BAD_PACKAGE)?;
        return verify_linux_elf(&elf, binary.len);
    }
    let mut mach = [0; 16];
    executable.read_exact(&mut mach).map_err(|_| BAD_PACKAGE)?;
    if mach[..8] != [0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0, 0, 0x01] || mach[12..] != [2, 0, 0, 0] {
        return Err(BAD_PACKAGE);
    }
    Ok(())
}

fn verify_linux_elf(header: &[u8; 64], len: u64) -> Result<()> {
    // ELF64, little endian, current version, System V or GNU OS ABI version 0.
    // A GNU Linux executable may be fixed-address (ET_EXEC) or position-independent (ET_DYN).
    let program_offset = u64::from_le_bytes(header[32..40].try_into().unwrap());
    let program_count = u16::from_le_bytes([header[56], header[57]]);
    if !header.starts_with(b"\x7fELF\x02\x01\x01")
        || !matches!(header[7], 0 | 3)
        || header[8] != 0
        || !matches!(header[16..18], [2 | 3, 0])
        || header[18..24] != [62, 0, 1, 0, 0, 0]
        || header[24..32] == [0; 8]
        || header[52..56] != [64, 0, 56, 0]
        || program_offset < 64
        || matches!(program_count, 0 | u16::MAX)
        || !program_offset
            .checked_add(u64::from(program_count) * 56)
            .is_some_and(|end| end <= len)
    {
        return Err(BAD_PACKAGE);
    }
    Ok(())
}

fn check_tree<'a>(
    root: &Path,
    directory: &Path,
    owner: u32,
    members: &'a BTreeMap<String, Member>,
    pending: &mut BTreeSet<&'a str>,
) -> Result<()> {
    for entry in fs::read_dir(directory).map_err(|_| BAD_DESTINATION)? {
        let path = entry.map_err(|_| BAD_DESTINATION)?.path();
        let name = path
            .strip_prefix(root)
            .ok()
            .and_then(Path::to_str)
            .ok_or(BAD_DESTINATION)?;
        let metadata = fs::symlink_metadata(&path).map_err(|_| BAD_DESTINATION)?;
        if metadata.uid() != owner {
            return Err(BAD_DESTINATION);
        }
        if metadata.is_dir() {
            let prefix = format!("{name}/");
            if metadata.mode() & 0o7777 != 0o700
                || !members
                    .range(prefix.clone()..)
                    .next()
                    .is_some_and(|(name, _)| name.starts_with(&prefix))
            {
                return Err(BAD_DESTINATION);
            }
            check_tree(root, &path, owner, members, pending)?;
            continue;
        }
        if name == INSTALL_ID {
            if !metadata.is_file() || metadata.nlink() != 1 {
                return Err(BAD_DESTINATION);
            }
            continue;
        }
        let member = members.get(name).ok_or(BAD_DESTINATION)?;
        if metadata.len() != member.len
            || metadata.mode() & 0o7777 != member.mode
            || metadata.nlink() != 1
            || !metadata.is_file()
        {
            return Err(BAD_DESTINATION);
        }
        let file = File::open(&path).map_err(|_| BAD_DESTINATION)?;
        let opened = file.metadata().map_err(|_| BAD_DESTINATION)?;
        if !same_file(&metadata, &opened) {
            return Err(BAD_DESTINATION);
        }
        let (len, digest) =
            copy_digest(file.take(member.len + 1), io::sink()).map_err(|_| BAD_DESTINATION)?;
        if len != member.len || digest != member.digest || !pending.remove(name) {
            return Err(BAD_DESTINATION);
        }
    }
    Ok(())
}

fn sync_tree(directory: &Path) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_tree(&entry.path())?;
        }
    }
    File::open(directory)?.sync_all()
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod tests {
    use super::*;

    fn scratch() -> Stage {
        let id = hex(&fresh_client_nonce().unwrap()[..8]);
        let path = std::env::temp_dir().join(format!("olivine install {id}"));
        Stage(PrivateDirectory::create(path).unwrap())
    }

    fn fixture(
        root: &PrivateDirectory,
        version: &str,
        extra_member: Option<&str>,
    ) -> (PathBuf, [u8; 32]) {
        let binary = [
            0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0, 0, 0x01, 0, 0, 0, 0, 2, 0, 0, 0,
        ];
        let build_info = format!(
            "Runtime version: {version}\nTarget: aarch64-apple-darwin\nExecutable SHA-256: {}\n",
            hex(&sha256(&binary))
        );
        let mut files = BTreeMap::from([
            ("olivine", binary.as_slice()),
            (BUILD_INFO, build_info.as_bytes()),
            ("LICENSE", b"license".as_slice()),
            ("README.md", b"readme".as_slice()),
            ("THIRD_PARTY_NOTICES.md", b"notices".as_slice()),
            ("Documentation/Install.md", b"guide".as_slice()),
            ("Documentation/References/chain.json", b"{}".as_slice()),
        ]);
        if let Some(name) = extra_member {
            files.insert(name, b"not a package member");
        }
        let manifest: String = files
            .iter()
            .map(|(name, data)| format!("{}  {name}\n", hex(&sha256(data))))
            .collect();
        files.insert(CHECKSUMS, manifest.as_bytes());
        let archive = root.child(&format!(
            "package {}.tar",
            hex(&fresh_client_nonce().unwrap()[..8])
        ));
        let mut tar = File::create_new(&archive).unwrap();
        for (name, data) in files {
            let mode = if name == "olivine" { 0o755 } else { 0o644 };
            let mut header = [0; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[100..107].copy_from_slice(format!("{mode:07o}").as_bytes());
            header[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
            header[148..156].fill(b' ');
            header[156] = b'0';
            header[257..265].copy_from_slice(b"ustar\0\x30\x30");
            let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
            header[148..154].copy_from_slice(format!("{sum:06o}").as_bytes());
            header[154] = 0;
            tar.write_all(&header).unwrap();
            tar.write_all(data).unwrap();
            tar.write_all(&[0; 512][..(512 - data.len() % 512) % 512])
                .unwrap();
        }
        tar.write_all(&[0; 1024]).unwrap();
        drop(tar);
        let digest = sha256(&fs::read(&archive).unwrap());
        (archive, digest)
    }

    #[test]
    fn refuses_quarantined_archive_even_with_trusted_digest() {
        let root = scratch();
        let (archive, digest) = fixture(&root.0, VERSION, None);
        let slot = root.0.child("never-created");
        let quarantine = "0081;00000000;Olivine Test;";
        let result = Command::new("/usr/bin/xattr")
            .args(["-w", "com.apple.quarantine", quarantine])
            .arg(&archive)
            .status()
            .unwrap();
        assert!(result.success());
        let error = install(&archive, digest, Some(&slot), false).unwrap_err();
        assert!(error.contains("Keep quarantine in place"));
        assert!(error.contains("Developer ID-signed and notarized macOS installer"));
        let attribute = Command::new("/usr/bin/xattr")
            .args(["-p", "com.apple.quarantine"])
            .arg(&archive)
            .output()
            .unwrap();
        assert!(attribute.status.success());
        assert_eq!(attribute.stdout, format!("{quarantine}\n").as_bytes());
        assert_eq!(sha256(&fs::read(&archive).unwrap()), digest);
        assert!(!slot.exists());
    }

    #[test]
    fn reports_quarantine_inspection_failure_separately() {
        let root = scratch();
        let error = reject_quarantine(&root.0.child("missing archive.tar")).unwrap_err();
        assert!(error.contains("Could not read the archive's macOS quarantine metadata"));
    }

    #[test]
    fn verified_install_retries_and_retires_only_its_own_files() {
        let root = scratch();
        let (archive, digest) = fixture(&root.0, VERSION, None);
        let slot = root.0.child("install with spaces");
        let wallet = root.0.child("wallet.oliv");
        fs::write(&wallet, b"keep these bytes").unwrap();

        install(&archive, digest, Some(&slot), false).unwrap();
        let initial = fs::metadata(&slot).unwrap();
        install(&archive, digest, Some(&slot), false).unwrap();
        assert_eq!(fs::metadata(&slot).unwrap().ino(), initial.ino());

        let unrelated = slot.join("wallet.oliv");
        fs::write(&unrelated, b"never move incidental state").unwrap();
        assert_eq!(
            uninstall(&archive, digest, Some(&slot)),
            Err(BAD_DESTINATION)
        );
        assert_eq!(
            fs::read(&unrelated).unwrap(),
            b"never move incidental state"
        );
        fs::remove_file(&unrelated).unwrap();

        uninstall(&archive, digest, Some(&slot)).unwrap();
        assert!(!slot.exists());
        uninstall(&archive, digest, Some(&slot)).unwrap();
        install(&archive, digest, Some(&slot), false).unwrap();
        assert_eq!(fs::metadata(&slot).unwrap().ino(), initial.ino());
        assert_eq!(fs::read(wallet).unwrap(), b"keep these bytes");
    }

    #[test]
    fn refuses_wrong_digest_wrong_version_and_malformed_inventory() {
        let root = scratch();
        let slot = root.0.child("never-created");
        let (archive, digest) = fixture(&root.0, VERSION, None);
        assert_eq!(
            install(&archive, [0; 32], Some(&slot), false),
            Err(BAD_DIGEST)
        );
        assert!(!slot.exists());

        let (incompatible, incompatible_digest) = fixture(&root.0, "999.0.0", None);
        assert_eq!(
            install(&incompatible, incompatible_digest, Some(&slot), false),
            Err(BAD_PACKAGE)
        );
        assert!(!slot.exists());

        let (malformed, malformed_digest) =
            fixture(&root.0, VERSION, Some("Documentation/../wallet.oliv"));
        assert_eq!(
            install(&malformed, malformed_digest, Some(&slot), false),
            Err(BAD_PACKAGE)
        );
        assert!(!slot.exists());
        assert!(!root.0.child("wallet.oliv").exists());

        install(&archive, digest, Some(&slot), false).unwrap();
        fs::write(slot.join("olivine"), b"corrupted binary").unwrap();
        assert_eq!(
            install(&archive, digest, Some(&slot), false),
            Err(BAD_DESTINATION)
        );
        assert_eq!(
            uninstall(&archive, digest, Some(&slot)),
            Err(BAD_DESTINATION)
        );
        assert_eq!(fs::read(slot.join("olivine")).unwrap(), b"corrupted binary");
    }
}
