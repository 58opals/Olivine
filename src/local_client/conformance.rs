//! Permanent exposed fixtures only. Public environment/stdin entry points run
//! solely in env_clear child processes; the parent never reads operator inputs.
use super::*;
use crate::{
    json::{self, Limits, Value},
    wallet::AuthRole,
};
use std::{
    fs::{self, OpenOptions},
    io::{Seek, Write},
    os::{
        fd::OwnedFd,
        unix::{
            fs::{DirBuilderExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Scratch(std::path::PathBuf);
impl Scratch {
    fn new() -> Self {
        let p = std::path::PathBuf::from(format!(
            "/tmp/o-e2c-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn data(mac: bool) -> Value {
    json::parse(
        if mac {
            include_bytes!("../../tests/fixtures/local-substrate-client-mac-v1.json")
        } else {
            include_bytes!("../../tests/fixtures/local-substrate-input-v1.json")
        },
        Limits::SNAPSHOT,
    )
    .unwrap()
}
fn field<'a>(v: &'a Value, k: &str) -> &'a Value {
    let Value::Object(f) = v else {
        panic!("object")
    };
    &f.iter().find(|(n, _)| n == k).unwrap().1
}
fn optional<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    let Value::Object(f) = v else {
        panic!("object")
    };
    f.iter().find(|(n, _)| n == k).map(|(_, v)| {
        let Value::String(s) = v else {
            panic!("string")
        };
        s.as_str()
    })
}
fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    optional(v, k).unwrap()
}
fn array(v: &Value) -> &[Value] {
    let Value::Array(a) = v else { panic!("array") };
    a
}
fn bytes(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn fixed<const N: usize>(v: &Value, k: &str) -> [u8; N] {
    bytes(text(v, k)).try_into().unwrap()
}
fn profile(v: &Value) -> Profile {
    let Value::Number(n) = field(v, "network") else {
        panic!("network")
    };
    match n.as_str() {
        "1" => Profile::Mainnet,
        "2" => Profile::Chipnet,
        _ => panic!("network"),
    }
}
fn hello(v: &Value) -> Hello {
    Hello {
        principal_id: fixed(v, "principal_id"),
        credential_generation: text(v, "credential_generation").parse().unwrap(),
        client_nonce: fixed(v, "client_nonce"),
    }
}
fn challenge(v: &Value) -> WireChallenge {
    WireChallenge {
        role: if text(v, "role") == "owner" {
            AuthRole::Owner
        } else {
            AuthRole::Integration
        },
        profile: profile(v),
        wallet_id: fixed(v, "wallet_id"),
        recovery_generation: fixed(v, "recovery_generation"),
        credential_generation: text(v, "credential_generation").parse().unwrap(),
        runtime_epoch: fixed(v, "runtime_epoch"),
        client_nonce: fixed(v, "client_nonce"),
        server_nonce: fixed(v, "server_nonce"),
        server_proof: fixed(v, "server_proof"),
    }
}
fn write_key(path: &Path, key: &[u8]) {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path.join("owner.bootstrap"))
        .unwrap();
    f.write_all(key).unwrap();
}
fn configured(v: &Value) -> Result<IntegrationCredentials> {
    IntegrationCredentials::from_values(
        optional(v, "OLIVINE_INTEGRATION_ID").map(OsString::from),
        optional(v, "OLIVINE_CREDENTIAL_GENERATION").map(OsString::from),
        optional(v, "OLIVINE_CREDENTIAL_KEY").map(OsString::from),
    )
}

#[test]
fn configured_roles_and_strict_proof_pins_match_independent_client_answers() {
    let input = data(false);
    let rows = array(field(&input, "integration_environment"));
    assert_eq!(rows.len(), 14);
    for row in rows {
        let result = configured(field(row, "values"));
        assert_eq!(
            result.is_ok(),
            text(row, "expected") == "ok",
            "{}",
            text(row, "id")
        );
        if let Ok(c) = result {
            assert_eq!(
                c.principal_id(),
                fixed(field(row, "values"), "OLIVINE_INTEGRATION_ID")
            );
            assert_eq!(
                c.credential_generation(),
                text(field(row, "values"), "OLIVINE_CREDENTIAL_GENERATION")
                    .parse::<u64>()
                    .unwrap()
            );
            assert_eq!(format!("{c:?}"), "IntegrationCredentials([REDACTED])");
        }
    }
    let mac = data(true);
    for row in array(field(&mac, "vectors"))
        .iter()
        .filter(|r| text(r, "id").ends_with("-known-answer"))
    {
        let h = hello(field(row, "hello"));
        let c = challenge(field(row, "challenge"));
        let pins = field(row, "expected_server");
        let p = profile(pins);
        let proof = if c.role == AuthRole::Owner {
            let scratch = Scratch::new();
            write_key(&scratch.0, &bytes(text(row, "key_hex")));
            let key = read_owner_bootstrap(&scratch.0).unwrap();
            assert_eq!(format!("{key:?}"), "OwnerBootstrapKey([REDACTED])");
            let generated = key.hello().unwrap();
            assert_eq!(generated.principal_id, [0; 16]);
            assert_eq!(generated.credential_generation, 1);
            if text(pins, "kind") == "locked_owner" {
                key.answer_locked_owner(p, &h, &c).unwrap()
            } else {
                key.answer_unlocked_owner(
                    p,
                    fixed(pins, "wallet_id"),
                    fixed(pins, "recovery_generation"),
                    &h,
                    &c,
                )
                .unwrap()
            }
        } else {
            let cfg = IntegrationCredentials::from_values(
                Some(text(field(row, "hello"), "principal_id").into()),
                Some(text(field(row, "hello"), "credential_generation").into()),
                Some(text(row, "key_hex").into()),
            )
            .unwrap();
            let generated = cfg.hello().unwrap();
            assert_eq!(generated.principal_id, h.principal_id);
            assert_eq!(generated.credential_generation, h.credential_generation);
            cfg.answer_server(
                p,
                fixed(pins, "wallet_id"),
                fixed(pins, "recovery_generation"),
                &h,
                &c,
            )
            .unwrap()
        };
        assert_eq!(proof.as_slice(), bytes(text(row, "client_proof_hex")));
    }
    for row in array(field(&mac, "configured_client_vectors")) {
        let cfg = IntegrationCredentials::from_values(
            Some(text(row, "configured_principal_id").into()),
            Some(text(row, "configured_generation").into()),
            Some(text(row, "key_hex").into()),
        )
        .unwrap();
        let p = field(row, "expected_server");
        assert!(
            cfg.answer_server(
                profile(p),
                fixed(p, "wallet_id"),
                fixed(p, "recovery_generation"),
                &hello(field(row, "hello")),
                &challenge(field(row, "challenge"))
            )
            .is_err(),
            "{}",
            text(row, "id")
        );
    }
    // The real environment wrapper is used only by an explicitly configured
    // child; a valid owner key file is never an integration source fallback.
    let scratch = Scratch::new();
    write_key(&scratch.0, &std::array::from_fn::<_, 32, _>(|i| i as u8));
    let good = array(field(&input, "integration_environment"))
        .iter()
        .find(|r| text(r, "id") == "exact-three-values")
        .unwrap();
    for missing_key in [false, true] {
        let mut child = child_command("environment");
        child.current_dir(&scratch.0);
        let Value::Object(values) = field(good, "values") else {
            unreachable!()
        };
        for (name, value) in values {
            let Value::String(value) = value else {
                unreachable!()
            };
            if !(missing_key && name == "OLIVINE_CREDENTIAL_KEY") {
                child.env(name, value);
            }
        }
        if missing_key {
            child
                .env(
                    "OLIVINE_CREDENTIAL_KEY_FILE",
                    scratch.0.join("owner.bootstrap"),
                )
                .env("OLIVINE_E2_EXPECT_ENV", "refuse");
        } else {
            child.env("OLIVINE_E2_EXPECT_ENV", "ok");
        }
        assert!(child.stdin(Stdio::null()).status().unwrap().success());
    }
}

struct Script {
    bytes: Vec<u8>,
    position: usize,
    interrupted: bool,
    eof: bool,
}
impl Read for Script {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.interrupted {
            self.interrupted = false;
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = (self.bytes.len() - self.position).min(out.len()).min(7);
        if n == 0 {
            self.eof = true;
        }
        out[..n].copy_from_slice(&self.bytes[self.position..self.position + n]);
        self.position += n;
        Ok(n)
    }
}
fn child_command(case: &str) -> Command {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args([
        "--exact",
        "local_client::conformance::controlled_client_child",
        "--nocapture",
    ])
    .env_clear()
    .env("OLIVINE_E2_CLIENT_CASE", case)
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    c
}
#[test]
fn held_fifo_raw_bytes_eof_sentinel_and_nonfifo_refusal() {
    let input = data(false);
    for row in array(field(&input, "protected_input"))
        .iter()
        .filter(|r| text(r, "descriptor_kind") == "fifo")
    {
        let mut source = Script {
            bytes: bytes(text(row, "bytes_hex")),
            position: 0,
            interrupted: text(row, "id") == "interrupted-short-read",
            eof: false,
        };
        let result = read_unlock_bytes::<1025>(&mut source, b"");
        assert_eq!(
            result.is_ok(),
            text(row, "expected") == "ok",
            "{}",
            text(row, "id")
        );
        if let Ok(material) = result {
            assert_eq!(material.as_bytes(), source.bytes);
            assert!(format!("{material:?}").len() < 80);
        }
        if source.bytes.len() <= 1024 {
            assert!(source.eof);
        } else {
            assert!(!source.eof);
            assert_eq!(source.position, 1025);
        }
    }
    let scratch = Scratch::new();
    let p = scratch.0.join("input");
    fs::write(&p, [0x41; 32]).unwrap();
    let file = File::open(&p).unwrap();
    let mut observer = file.try_clone().unwrap();
    assert!(read_unlock_file(file).is_err());
    assert_eq!(observer.stream_position().unwrap(), 0);
    let (socket, mut peer) = UnixStream::pair().unwrap();
    let mut observer = socket.try_clone().unwrap();
    peer.write_all(&[0x41; 32]).unwrap();
    peer.shutdown(std::net::Shutdown::Write).unwrap();
    assert!(read_unlock_file(File::from(OwnedFd::from(socket))).is_err());
    let mut b = [0; 32];
    observer.read_exact(&mut b).unwrap();
    assert_eq!(b, [0x41; 32]);
    assert!(read_unlock_file(File::open("/dev/null").unwrap()).is_err());
    for id in [
        "fifo-length-0",
        "nul-invalidutf8-final-newline",
        "fifo-length-1024",
        "oversize-writer-keeps-open",
    ] {
        let row = array(field(&input, "protected_input"))
            .iter()
            .find(|r| text(r, "id") == id)
            .unwrap();
        let mut child = child_command(id).stdin(Stdio::piped()).spawn().unwrap();
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(&bytes(text(row, "bytes_hex"))).unwrap();
        if id == "oversize-writer-keeps-open" {
            let until = Instant::now() + Duration::from_secs(10);
            let status = loop {
                if let Some(s) = child.try_wait().unwrap() {
                    break s;
                }
                if Instant::now() >= until {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("1025-byte sentinel waited for EOF");
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            assert!(status.success());
            drop(pipe);
        } else {
            drop(pipe);
            assert!(child.wait().unwrap().success());
        }
    }
    let observer = File::open(&p).unwrap();
    let mut position = observer.try_clone().unwrap();
    assert!(
        child_command("reject-regular_file")
            .stdin(Stdio::from(observer))
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(position.stream_position().unwrap(), 0);
}

#[test]
fn canonical_terminal_passphrase_requires_one_complete_bounded_record() {
    let mut phrase = vec![b'x'; 1024];
    phrase[..5].copy_from_slice(b" \0\\\xff ");
    let mut line = phrase.clone();
    line.push(b'\n');
    let material = read_terminal_passphrase(&mut line.as_slice(), true).unwrap();
    assert_eq!(material.as_bytes(), phrase);
    assert!(read_terminal_passphrase(&mut phrase.as_slice(), true).is_err());
    line.insert(0, b'x');
    assert!(read_terminal_passphrase(&mut line.as_slice(), true).is_err());

    let mut oversized = vec![b'x'; 4095];
    oversized.push(b'\n');
    let mut record = oversized.as_slice();
    assert!(read_terminal_passphrase(&mut record, true).is_err());
    assert!(
        record.is_empty(),
        "the oversized canonical record was consumed"
    );
}

#[test]
fn noncanonical_terminal_passphrase_preserves_bytes_and_a_pasted_confirmation() {
    let mut phrase = vec![b'x'; 1024];
    phrase[..5].copy_from_slice(b" \0\\\xff ");
    let paste = [phrase.as_slice(), b"\n", &phrase, b"\n"].concat();
    let mut queued = paste.as_slice();
    for _ in 0..2 {
        let material = read_terminal_passphrase(&mut queued, false).unwrap();
        assert_eq!(material.as_bytes(), phrase);
    }
    assert!(queued.is_empty());
}

#[test]
fn noncanonical_terminal_edits_and_cancels_without_accepting_overruns() {
    let edits = [
        b"discard\x15 terminal".as_slice(),
        "😀".as_bytes(),
        b"\x7f\xff\x7fX\x08 secret\n",
    ]
    .concat();
    let material = read_terminal_passphrase(&mut edits.as_slice(), false).unwrap();
    assert_eq!(material.as_bytes(), b" terminal secret");
    assert!(read_terminal_passphrase(&mut b" terminal secret\x04".as_slice(), false).is_err());
    assert!(read_terminal_passphrase(&mut b" terminal secret".as_slice(), false).is_err());

    let mut paste = vec![b'x'; 1025];
    paste.extend_from_slice(b"\x7f\x15 terminal secret\n terminal secret\n");
    let mut queued = paste.as_slice();
    assert!(read_terminal_passphrase(&mut queued, false).is_err());
    let material = read_terminal_passphrase(&mut queued, false).unwrap();
    assert_eq!(material.as_bytes(), b" terminal secret");
    assert!(queued.is_empty());
}

#[test]
fn controlled_client_child() {
    let Some(mode) = std::env::var_os("OLIVINE_E2_CLIENT_CASE") else {
        return;
    };
    assert!(
        std::env::args().any(|a| a == "--exact"),
        "controlled helper must be an explicitly selected child"
    );
    if mode == "environment" {
        let result = integration_credentials();
        assert_eq!(
            result.is_ok(),
            std::env::var_os("OLIVINE_E2_EXPECT_ENV").unwrap() == "ok"
        );
        return;
    }
    let input = data(false);
    let mode = mode.to_str().unwrap();
    let row = array(field(&input, "protected_input"))
        .iter()
        .find(|r| text(r, "id") == mode)
        .unwrap();
    let result = read_unlock_stdin();
    assert_eq!(result.is_ok(), text(row, "expected") == "ok");
    if let Ok(material) = result {
        assert_eq!(material.as_bytes(), bytes(text(row, "bytes_hex")));
    }
}
