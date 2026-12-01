//! Independent BCH address vectors through the ordinary protected setup CLI.

use olivine::{
    cashaddr::{self, Network},
    contextual::Profile,
    hash::sha256,
    schnorr, secp256k1,
    wallet::{Error as WalletError, Wallet},
};
use std::{
    fs, io,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

const VAULT: &str = "synthetic-only-ofa-vault-key";
const SEED: &str = "  \u{212b}\u{0315}\u{0300} airgapped-iris-cedar  ";
const NFKD_SEED: &str = "  A\u{030a}\u{0300}\u{0315} airgapped-iris-cedar  ";
const WORDS_12: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const ACCOUNT: &str = "m/44'/145'/7'/3";

// Public BIP39 inputs. The CashAddrs were calculated outside Olivine with
// Python NFKD/PBKDF2 and HMAC, LibreSSL secp256k1 and a separate CashAddr encoder.
const STANDARD_12: [&str; 2] = [
    "bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6",
    "bitcoincash:qr8aeharupyrmhfu0d4tdmsnc5y8cfk47y6qrsjsrx",
];
const CUSTOM_12: [&str; 2] = [
    "bitcoincash:qqjlgu872gja09q9s9dqgqpsl4yw9udcygpnhwelwd",
    "bitcoincash:qqveryf2psjlrpv5cz7l7alfvv60p38h9cfctqlp84",
];
const SEED_12: [&str; 2] = [
    "bitcoincash:qr9nqe6unrrfvqwvt5rueercpgznge0nzqzssmvhgz",
    "bitcoincash:qzjyyvk8jze5vm58g9350xhj2r92uqu39gnl8w8wxk",
];
const BOTH_12: [&str; 2] = [
    "bitcoincash:qzmsj2hpw5csy0jqrnp5ar23t7z6du6fccm9z99wwy",
    "bitcoincash:qz0ezrr7f80tv3mrwpe7qvkgz7zeyhg3lys2uj5zx5",
];

struct PrivateParent(PathBuf);

impl PrivateParent {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = PathBuf::from(format!("/tmp/olivine-hd-{}-{id}", std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create private test directory: {error}"),
            }
        }
    }
}

impl Drop for PrivateParent {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn setup(destination: &Path, action: &str, profile: Profile) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_olivine"));
    command
        .env_clear()
        .args(["setup", action, "--directory"])
        .arg(destination)
        .args(["--profile", profile.name()])
        .stdin(Stdio::null());
    command
}

fn framed(fields: &[&[u8]]) -> Vec<u8> {
    let mut input = Vec::new();
    for field in fields {
        input.extend_from_slice(&u16::try_from(field.len()).unwrap().to_le_bytes());
        input.extend_from_slice(field);
    }
    input
}

fn protected(mut command: Command, material: &[u8]) -> Output {
    // The short, fixed test records fit an anonymous pipe before the child reads.
    let (reader, mut writer) = io::pipe().unwrap();
    writer.write_all(material).unwrap();
    drop(writer);
    command.stdin(reader).output().unwrap()
}

fn restore(destination: &Path, profile: Profile) -> Command {
    let mut command = setup(destination, "restore-words", profile);
    command.arg("--passphrase-stdin");
    command
}

fn assert_private_output(output: &Output) {
    for channel in [&output.stdout, &output.stderr] {
        let text = std::str::from_utf8(channel).unwrap();
        for protected in ["abandon", VAULT, "airgapped-iris-cedar"] {
            assert!(
                !text.contains(protected),
                "private input appeared in CLI output"
            );
        }
    }
}

#[track_caller]
fn assert_restored(result: Output, [receive, change]: [&str; 2]) {
    assert_private_output(&result);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.stderr.is_empty());
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(stdout.contains("Restored a locked, restricted wallet."));
    for (branch, address) in [("receive", receive), ("change", change)] {
        let line = format!("First {branch} address (derived): {address}");
        assert!(stdout.lines().any(|actual| actual == line), "{stdout}");
    }
}

#[track_caller]
fn assert_refused(output: Output, status: i32, destination: &Path) {
    assert_private_output(&output);
    assert_eq!(
        output.status.code(),
        Some(status),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
    assert!(!destination.exists());
}

#[track_caller]
fn reopen(destination: &Path, profile: Profile, restricted: bool) {
    let mut wallet = Wallet::open(&destination.join("wallet"), profile).unwrap();
    assert!(wallet.is_locked());
    assert!(matches!(
        wallet.unlock(SEED.as_bytes()),
        Err(WalletError::Authentication)
    ));
    assert!(wallet.is_locked());
    wallet.unlock(VAULT.as_bytes()).unwrap();
    let info = wallet.info().unwrap();
    assert_eq!(info.profile, profile);
    assert_eq!(info.restricted, restricted);
    assert_eq!(info.authority_history_complete, !restricted);
}

#[test]
fn restore_words_derives_both_default_branches_for_each_standard_length() {
    let parent = PrivateParent::new();
    for (words, profile, addresses) in [
        (WORDS_12.into(), Profile::Mainnet, STANDARD_12),
        (
            "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math exhibit".into(),
            Profile::Chipnet,
            ["bchtest:qphd6p9fmagu6px3gmxy2dkpusvpdfx6z57w4mljjw", "bchtest:qqrr90hq7wle4hfw7e7clk4y4n5nf726q5h70l6ypq"],
        ),
        (
            "abandon ".repeat(17) + "agent",
            Profile::Mainnet,
            ["bitcoincash:qpc8vrk9p0z9a72rtacynt7wchpflkpt4clfkn4th7", "bitcoincash:qqj5mkpungmrzu2l62gmpzv3nhcnmg4dns6848sn0v"],
        ),
        (
            "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math era live bid rhythm alien crouch saddle".into(),
            Profile::Chipnet,
            ["bchtest:qqn23ymhpppa7mrv49x0rg9lqt8nf04tsg088vguuq", "bchtest:qrt2865nzgxprg79c4c6rjlqzslp5kffrqz7w77dss"],
        ),
        (
            "abandon ".repeat(23) + "art",
            Profile::Mainnet,
            ["bitcoincash:qzlpu4vqftmmufrt2zvh8v2l8kskjuwllcmx6mydzm", "bitcoincash:qq7aetu4lpkgr8ltsguwf7d2zs92gnq6ts5rg7dcwn"],
        ),
    ] {
        let destination = parent.0.join(words.split_ascii_whitespace().count().to_string());
        let result = protected(restore(&destination, profile), &framed(&[words.as_bytes(), VAULT.as_bytes()]));
        assert_restored(result, addresses);
    }
}

#[test]
fn restore_words_applies_path_and_seed_passphrase_independently_and_together() {
    let parent = PrivateParent::new();
    for (label, path, passphrase, addresses) in [
        ("path", Some(ACCOUNT), None, CUSTOM_12),
        ("seed", None, Some(SEED), SEED_12),
        ("both", Some(ACCOUNT), Some(SEED), BOTH_12),
        ("both-nfkd", Some(ACCOUNT), Some(NFKD_SEED), BOTH_12),
    ] {
        let destination = parent.0.join(label);
        let mut command = restore(&destination, Profile::Mainnet);
        command.args(["--expected-first-receive", addresses[0]]);
        if let Some(path) = path {
            command.args(["--account-path", path]);
        }
        let mut fields = vec![WORDS_12.as_bytes()];
        if let Some(passphrase) = passphrase {
            command.arg("--seed-passphrase");
            fields.push(passphrase.as_bytes());
        }
        fields.push(VAULT.as_bytes());
        assert_restored(protected(command, &framed(&fields)), addresses);
    }
    reopen(&parent.0.join("both-nfkd"), Profile::Mainnet, true);
}

#[test]
fn restore_words_refuses_mismatch_and_malformed_input_before_creation() {
    let parent = PrivateParent::new();
    let destination = parent.0.join("untouched");
    let advanced = || {
        let mut command = restore(&destination, Profile::Mainnet);
        command.args(["--account-path", ACCOUNT, "--seed-passphrase"]);
        command
    };
    let record = framed(&[WORDS_12.as_bytes(), SEED.as_bytes(), VAULT.as_bytes()]);

    let mut mismatch = advanced();
    mismatch.args(["--expected-first-receive", STANDARD_12[0]]);
    assert_refused(protected(mismatch, &record), 1, &destination);

    let invalid_utf8 = framed(&[WORDS_12.as_bytes(), b"\xff", VAULT.as_bytes()]);
    let mut trailing = record.clone();
    trailing.push(0);
    for input in [&record[..record.len() - 1], &invalid_utf8, &trailing] {
        assert_refused(protected(advanced(), input), 1, &destination);
    }

    let path = parent.0.join("redirected-input");
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap()
        .write_all(&record)
        .unwrap();
    let redirected = advanced()
        .stdin(fs::File::open(path).unwrap())
        .output()
        .unwrap();
    assert_refused(redirected, 1, &destination);

    let without_pipe = advanced().arg(SEED).output().unwrap();
    assert_refused(without_pipe, 2, &destination);
    let malformed_path = restore(&destination, Profile::Mainnet)
        .args(["--account-path", "44'/145'/0'"])
        .output()
        .unwrap();
    assert_refused(malformed_path, 2, &destination);
}

#[test]
fn init_requires_seed_confirmation_and_reopens_with_only_the_vault_passphrase() {
    let parent = PrivateParent::new();
    let destination = parent.0.join("owner");
    let init = || {
        let mut command = setup(&destination, "init", Profile::Chipnet);
        command.args(["--account-path", ACCOUNT, "--seed-passphrase"]);
        command
    };
    let mismatch = framed(&[
        VAULT.as_bytes(),
        SEED.as_bytes(),
        b"different private phrase",
    ]);
    assert_refused(protected(init(), &mismatch), 1, &destination);

    let confirmed = framed(&[VAULT.as_bytes(), SEED.as_bytes(), SEED.as_bytes()]);
    let output = protected(init(), &confirmed);
    assert_private_output(&output);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let expected_path = format!("Account path: {ACCOUNT}");
    assert!(stdout.lines().any(|line| line == expected_path), "{stdout}");
    reopen(&destination, Profile::Chipnet, false);
}

#[test]
fn prove_recovery_words_binds_the_configured_nonzero_receive_child() {
    const WORDS: &str = "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math era live bid rib";
    const PATH: &str = "m/2'/7/1'";
    const PHRASE: &str = "Caf\u{00e9} \u{212b} \u{d55c}\u{ae00}";
    const NFKD: &str = "Cafe\u{0301} A\u{030a} \u{1112}\u{1161}\u{11ab}\u{1100}\u{1173}\u{11af}";
    // Wallet's pinned Electron Cash 4.4.6 Unicode fixture, receive child 5.
    const INDEX: u32 = 5;
    const ADDRESS: &str = "bitcoincash:qpjran3yzzg0cn7jgv3qf5zva9n3m06qfyu9k4x5ez";
    let parent = PrivateParent::new();
    let destination = parent.0.join("restore");
    let pairing = parent.0.join("pairing");
    let mut restore = restore(&destination, Profile::Mainnet);
    restore.args(["--account-path", PATH, "--seed-passphrase"]);
    assert_restored(
        protected(
            restore,
            &framed(&[WORDS.as_bytes(), PHRASE.as_bytes(), VAULT.as_bytes()]),
        ),
        [
            "bitcoincash:qz8a6n67a70w7yrtyc68cf7gec675908cc292jap5e",
            "bitcoincash:qp0wgcwel8qee0dpy3qdka8t4r6f94slwsm8sqtf02",
        ],
    );

    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
    fs::DirBuilder::new().mode(0o700).create(&pairing).unwrap();
    let issuer = [3; 32];
    let owner = [4; 32];
    let issuer_public = secp256k1::public_key(&issuer).unwrap();
    let owner_public = secp256k1::public_key(&owner).unwrap();
    for (file, contents) in [
        ("signing.key", owner.as_slice()),
        ("peer.key", &issuer_public),
    ] {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(pairing.join(file))
            .unwrap()
            .write_all(contents)
            .unwrap();
    }
    let invitation = [&[1], &[9; 32][..]].concat();
    let hash = cashaddr::decode(Network::Mainnet, ADDRESS).unwrap();
    let signed = |index: u32| {
        let payload = [
            &[3],
            &invitation[1..],
            &[1],
            &[1; 16],
            &[2; 16],
            &[3; 16],
            &index.to_be_bytes(),
            &hash,
        ]
        .concat();
        let digest = sha256(
            &[
                b"olivine/backup-handoff/source-request/v3\0".as_slice(),
                &issuer_public,
                &owner_public,
                &payload,
            ]
            .concat(),
        );
        let signature = schnorr::sign(&issuer, &digest).unwrap();
        let proof_digest = sha256(
            &[
                b"olivine/backup-handoff/owner-words-proof/v1\0".as_slice(),
                &digest,
                &signature,
            ]
            .concat(),
        );
        let proof = [
            &invitation[..],
            &schnorr::sign(&owner, &proof_digest).unwrap(),
        ]
        .concat();
        ([payload, signature.to_vec()].concat(), proof)
    };
    let run = |request: &[u8], path: &str, phrase: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_olivine"));
        command
            .env_clear()
            .args(["setup", "prove-recovery-words", "--directory"])
            .arg(&destination)
            .arg("--pairing-directory")
            .arg(&pairing)
            .args([
                "--invitation",
                &hex(&invitation),
                "--signed-request",
                &hex(request),
            ])
            .args([
                "--account-path",
                path,
                "--seed-passphrase",
                "--passphrase-stdin",
            ]);
        protected(
            command,
            &framed(&[WORDS.as_bytes(), phrase.as_bytes(), VAULT.as_bytes()]),
        )
    };

    let snapshot = destination.join("wallet/wallet.oliv");
    let original = fs::read(&snapshot).unwrap();
    let (request, proof) = signed(INDEX);
    let expected = format!(
        "{{\"schema_version\":1,\"status\":\"wordsVerified\",\"proof\":\"{}\"}}\n",
        hex(&proof)
    );
    for (path, phrase) in [(PATH, PHRASE), ("m/2h/7/1h", NFKD)] {
        let result = run(&request, path, phrase);
        assert!(result.status.success());
        assert!(result.stderr.is_empty());
        assert_eq!(result.stdout, expected.as_bytes());
    }
    for refused in [
        run(&request, "m/2'/8/1'", PHRASE),
        run(&request, PATH, "wrong seed"),
        run(&signed(1).0, PATH, PHRASE),
    ] {
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert_eq!(
            refused.stderr,
            b"Could not verify the recovery words for this receive request.\n"
        );
    }
    assert_eq!(fs::read(snapshot).unwrap(), original);
}
