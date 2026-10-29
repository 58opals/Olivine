use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "olivine-verify-{}-{stamp}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    fn unchanged(
        &self,
        context: &Path,
        before_context: &[u8],
        headers: &Path,
        before_headers: &[u8],
    ) {
        assert_eq!(fs::read(context).unwrap(), before_context);
        assert_eq!(fs::read(headers).unwrap(), before_headers);
        assert_eq!(
            fs::read_dir(&self.0).unwrap().count(),
            2,
            "created an extra file/lock"
        );
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn decode(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn run(profile: &str, context: &Path, headers: &Path, format: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_olivine"))
        .args(["verify-headers", "--profile", profile, "--context"])
        .arg(context)
        .arg("--headers")
        .arg(headers)
        .args(["--format", format])
        .output()
        .unwrap()
}

#[test]
fn pinned_mainnet_and_chipnet_replay_hex_and_raw_without_a_peer() {
    for (profile, context_text, header_text, height, hash) in [
        (
            "mainnet",
            include_str!("fixtures/mainnet-970882-970892.headers.hex"),
            include_str!("fixtures/mainnet-970893-970900.hex"),
            970_900,
            "000000000000000001404b6e41143ed15e699ac14cf46225898e43071ff544c2",
        ),
        (
            "chipnet",
            include_str!("fixtures/chipnet-325617-325627.headers.hex"),
            include_str!("fixtures/chipnet-325628-325635.headers.hex"),
            325_635,
            "00000000036b2ba34ab1b8463cbf44a400a947af78b4c95c435dc5d0b69b2281",
        ),
    ] {
        for format in ["hex", "raw"] {
            let directory = Directory::new();
            let bytes = if format == "hex" {
                header_text.as_bytes().to_vec()
            } else {
                decode(header_text)
            };
            let context = directory.write("context.hex", context_text.as_bytes());
            let headers = directory.write("headers", &bytes);
            let output = run(profile, &context, &headers, format);
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                format!(
                    "Verified 8 contextual headers; height {height} hash {hash} (deterministic replay)\n"
                )
            );
            directory.unchanged(&context, context_text.as_bytes(), &headers, &bytes);
        }
    }
}

#[test]
fn legacy_snapshot_replays_read_only_and_checks_its_original_binding_and_checksum() {
    let context_text = include_str!("fixtures/mainnet-970882-970892.headers.hex");
    let snapshot = decode(include_str!("fixtures/olivhdr1-970893-970894.hex"));
    for corruption in [None, Some(0), Some(12), Some(snapshot.len() - 1)] {
        let directory = Directory::new();
        let context = directory.write("context.hex", context_text.as_bytes());
        let mut bytes = snapshot.clone();
        if let Some(index) = corruption {
            bytes[index] ^= 1;
        }
        let headers = directory.write("headers.dat", &bytes);
        let output = run("mainnet", &context, &headers, "olivhdr1");
        assert_eq!(output.status.success(), corruption.is_none());
        if corruption.is_none() {
            assert!(
                String::from_utf8(output.stdout)
                    .unwrap()
                    .starts_with("Verified 2 contextual headers; height 970894 ")
            );
        } else {
            assert!(
                output.stdout.is_empty(),
                "reported progress for a rejected snapshot"
            );
        }
        directory.unchanged(&context, context_text.as_bytes(), &headers, &bytes);
    }
}

#[test]
fn rejected_input_never_reports_success_or_replaces_source_files() {
    let context_text = include_str!("fixtures/mainnet-970882-970892.headers.hex");
    let raw = decode(include_str!("fixtures/mainnet-970893-970900.hex"));
    let mut bad_work = raw.clone();
    *bad_work.last_mut().unwrap() ^= 1;
    let mut bad_context = context_text.as_bytes().to_vec();
    bad_context[0] = if bad_context[0] == b'0' { b'1' } else { b'0' };
    for (profile, context_bytes, header_bytes, format) in [
        (
            "chipnet",
            context_text.as_bytes().to_vec(),
            raw.clone(),
            "raw",
        ),
        ("mainnet", bad_context, raw.clone(), "raw"),
        (
            "mainnet",
            context_text.as_bytes().to_vec(),
            raw[..raw.len() - 1].to_vec(),
            "raw",
        ),
        ("mainnet", context_text.as_bytes().to_vec(), bad_work, "raw"),
        (
            "mainnet",
            context_text.as_bytes().to_vec(),
            vec![b'0'; 163],
            "hex",
        ),
        (
            "mainnet",
            context_text.as_bytes().to_vec(),
            vec![b'z'; 160],
            "hex",
        ),
    ] {
        let directory = Directory::new();
        let context = directory.write("context.hex", &context_bytes);
        let headers = directory.write("headers", &header_bytes);
        let output = run(profile, &context, &headers, format);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        directory.unchanged(&context, &context_bytes, &headers, &header_bytes);
    }
}

#[test]
fn verifier_help_and_argument_failures_need_no_input_or_peer() {
    let output = Command::new(env!("CARGO_BIN_EXE_olivine"))
        .args(["verify-headers", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("Read-only deterministic")
    );
    for extra in [
        vec![],
        vec!["--profile", "testnet4"],
        vec!["--peer", "localhost:1"],
        vec!["--context"],
        vec!["--profile", "mainnet", "--profile", "chipnet"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_olivine"))
            .arg("verify-headers")
            .args(extra)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}
