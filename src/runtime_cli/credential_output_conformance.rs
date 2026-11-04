//! Fixed CLI projection and output-failure kernels over independently frozen
//! reply inputs. No child/host backpressure or remote issuance is claimed here.
use super::*;
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    sync::atomic::{AtomicU64, Ordering},
};

const METADATA: &str = include_str!("../../tests/fixtures/runtime-cli-credential-metadata-v1.tsv");
const FILESYSTEM: &str =
    include_str!("../../tests/fixtures/runtime-cli-credential-filesystem-v1.tsv");
const LIFECYCLE: &str =
    include_str!("../../tests/fixtures/runtime-cli-credential-lifecycle-v1.tsv");
const OLD_REPLIES: &str = include_str!("../../tests/fixtures/local-wire-replies-v1.json");
static NEXT: AtomicU64 = AtomicU64::new(0);

fn bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn rows(table: &str) -> impl Iterator<Item = Vec<&str>> {
    table.lines().skip(1).map(|line| line.split('\t').collect())
}
fn row<'a>(table: &'a str, id: &str) -> Vec<&'a str> {
    rows(table)
        .find(|row| row[0] == id)
        .unwrap_or_else(|| panic!("missing input {id}"))
}
fn old_reply(id: &str) -> Reply {
    // Fixed fixture access, not a second JSON/credential decoder: take the
    // independently frozen framed bytes following this exact valid-row label.
    let label = format!("\"id\": \"{id}\",");
    let frame = OLD_REPLIES
        .lines()
        .skip_while(|line| line.trim() != label)
        .find(|line| line.trim().starts_with("\"frame_hex\": "))
        .unwrap();
    let frame = bytes(frame.split('"').nth(3).unwrap());
    let length = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
    assert_eq!(frame.len(), length + 4);
    wire::decode_reply(&frame[4..]).unwrap()
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "olivine-credential-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        DirBuilder::new()
            .mode(0o700)
            .create(path.join("state"))
            .unwrap();
        DirBuilder::new()
            .mode(0o700)
            .create(path.join("output"))
            .unwrap();
        Self(path)
    }
    fn sink(&self) -> CredentialOutput {
        CredentialOutput::prepare(
            &self.0.join("state"),
            &self.0.join("output"),
            CredentialName::new("credential.raw".into()).unwrap(),
        )
        .unwrap()
    }
    fn final_path(&self) -> PathBuf {
        self.0.join("output/credential.raw")
    }
    fn output_names(&self) -> Vec<OsString> {
        fs::read_dir(self.0.join("output"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn all_eight_frozen_metadata_projections_preserve_order_decimal_lf_and_key_omission() {
    let mut count = 0;
    for row in rows(METADATA) {
        assert_eq!(row.len(), 8);
        let mut issue = old_reply(if row[4] == "written" {
            "1-credential-delivered"
        } else {
            "1-credential-consumed"
        })
        .into_credential_issue()
        .unwrap();
        // These frozen formatter inputs include u64::MAX; they neither issue
        // credentials nor reinterpret the unchanged old wire delivery markers.
        issue.integration_id = bytes(row[1]).try_into().unwrap();
        issue.grant_id = bytes(row[2]).try_into().unwrap();
        issue.credential_generation = row[3].parse().unwrap();
        let actual = credential_metadata(&issue, row[4]);
        assert_eq!(actual, bytes(row[5]), "{}", row[0]);
        assert!(row[6].is_empty());
        assert_eq!(row[7], "0");
        assert_eq!(actual.last(), Some(&b'\n'));
        let text = std::str::from_utf8(&actual).unwrap();
        assert!(!text.contains("credential_key"));
        assert!(!text.contains("credential.raw"));
        assert!(
            !text.contains(&"00".repeat(32)),
            "exposed old wire key must not be printed"
        );
        count += 1;
    }
    assert_eq!(count, 8);
}

struct PrefixWriter {
    remaining: usize,
    bytes: Vec<u8>,
    calls: usize,
}
impl Write for PrefixWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.remaining == 0 {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let length = bytes.len().min(self.remaining);
        self.bytes.extend_from_slice(&bytes[..length]);
        self.remaining -= length;
        Ok(length)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn stdout_zero_and_five_byte_failure_keep_the_complete_file_without_suffix_or_retry() {
    let issued = row(LIFECYCLE, "mainnet/normal/enroll-written");
    let payload = bytes(issued[17]);
    assert_eq!(payload.len(), 32);
    for (id, limit) in [
        ("stdout-zero-progress-failure", 0),
        ("stdout-prefix-failure", 5),
    ] {
        let expected = row(FILESYSTEM, id);
        assert_eq!(expected[7], "1");
        let scratch = Scratch::new();
        let mut output = PrefixWriter {
            remaining: limit,
            bytes: Vec::new(),
            calls: 0,
        };
        let reply = wire::decode_reply(issued[12].as_bytes()).unwrap();
        assert_eq!(
            credential_client(&mut output, scratch.sink(), Ok(reply)),
            ExitCode::FAILURE
        );
        assert_eq!(output.bytes, bytes(expected[5]), "{id}");
        assert!(expected[6].is_empty());
        assert_eq!(
            output.calls,
            if limit == 0 { 1 } else { 2 },
            "no diagnostic write after failure"
        );
        let path = scratch.final_path();
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        assert_eq!(metadata.len(), 32);
        assert_eq!(fs::read(path).unwrap(), payload);
        assert_eq!(scratch.output_names(), [OsString::from("credential.raw")]);
    }
}

#[test]
fn unexpected_typed_success_is_unavailable_and_leaves_no_secret_temp_or_final() {
    let scratch = Scratch::new();
    let mut output = Vec::new();
    let unexpected = old_reply("1-status-locked");
    assert!(unexpected.error().is_none());
    assert_eq!(
        credential_client(&mut output, scratch.sink(), Ok(unexpected)),
        ExitCode::FAILURE
    );
    assert_eq!(output, UNAVAILABLE);
    assert!(scratch.output_names().is_empty());
    assert!(!scratch.final_path().exists());
}
