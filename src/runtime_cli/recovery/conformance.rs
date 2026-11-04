use super::*;
use std::{
    fs::OpenOptions,
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt, symlink},
        net::UnixListener,
    },
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temporary(PathBuf);
impl Temporary {
    fn new() -> Self {
        loop {
            let path = PathBuf::from(format!(
                "/tmp/ov-recover-pkg-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("owned recovery test root: {e}"),
            }
        }
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn recovery_package_read_is_bounded_regular_and_preserves_its_source() {
    assert_eq!(MAX_PACKAGE, 67_109_008);
    let root = Temporary::new();
    let path = root.0.join("package");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(b"opaque encrypted input").unwrap();
    drop(file);
    let original = fs::read(&path).unwrap();
    let before = fs::symlink_metadata(&path).unwrap();
    assert_eq!(package(&path).unwrap(), original);
    assert!(same_file(&before, &fs::symlink_metadata(&path).unwrap()));
    assert_eq!(fs::read(&path).unwrap(), original);
    let alias = root.0.join("alias");
    symlink(&path, &alias).unwrap();
    assert!(package(&alias).is_err());
    assert!(package(&root.0).is_err());
    let socket = root.0.join("socket");
    let _listener = UnixListener::bind(&socket).unwrap();
    assert!(package(&socket).is_err());
    assert!(package(&root.0.join("missing")).is_err());
    let large = root.0.join("large");
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&large)
        .unwrap();
    file.set_len(MAX_PACKAGE as u64 + 1).unwrap();
    drop(file);
    assert!(
        package(&large).is_err(),
        "oversized metadata refuses before allocation"
    );
    let held = File::open(&path).unwrap().metadata().unwrap();
    fs::rename(&path, root.0.join("old")).unwrap();
    fs::write(&path, b"replacement").unwrap();
    assert!(
        !same_file(&held, &fs::symlink_metadata(&path).unwrap()),
        "replacement identity is independent of bytes"
    );
}

struct ReadError;
impl Read for ReadError {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("ordinary read failure"))
    }
}
#[test]
fn recovery_bounded_read_rejects_growth_and_error_without_a_partial_result() {
    assert_eq!(bounded(io::Cursor::new(b"four"), 4).unwrap(), b"four");
    assert!(bounded(io::Cursor::new(b"fifth"), 4).is_err());
    assert!(
        bounded(io::repeat(0), 4).is_err(),
        "finite overflow sentinel without draining"
    );
    assert!(bounded(io::Cursor::new(b"a").chain(ReadError), 4).is_err());
}

struct Prefix {
    limit: usize,
    bytes: Vec<u8>,
}
impl Write for Prefix {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = bytes.len().min(self.limit.saturating_sub(self.bytes.len()));
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "closed public output",
            ));
        }
        self.bytes.extend_from_slice(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[test]
fn recovery_output_failure_keeps_only_the_accepted_fixed_ack_prefix() {
    assert_eq!(RECOVERED, b"{\"ok\":true,\"data\":{\"recovered\":true}}\n");
    for limit in 0..RECOVERED.len() {
        let mut output = Prefix {
            limit,
            bytes: Vec::new(),
        };
        assert_eq!(finish(&mut output, Ok(())), ExitCode::FAILURE);
        assert_eq!(output.bytes, RECOVERED[..limit]);
    }
    let mut output = Vec::new();
    assert_eq!(finish(&mut output, Ok(())), ExitCode::SUCCESS);
    assert_eq!(output, RECOVERED);
    output.clear();
    assert_eq!(
        finish(&mut output, Err(local_client::ClientError)),
        ExitCode::FAILURE
    );
    assert_eq!(output, UNAVAILABLE);
}
