//! CLI export from a retained, independently specified Chipnet payment state.

use super::*;
use crate::{
    backup_handoff::{self, monitor},
    contextual::Profile,
    custody::{Header, Key, Kind},
    test_fixture::ScratchDirectory,
    wallet::{
        Enrollment, ordinary_publish,
        read_sync_conformance::{
            FixtureEntropy, PASS, auth_entropy, monitor as fixture_clock, open_locked_envelope,
            owner_session, sample,
        },
    },
    wallet_disk::publish_private_new,
    wallet_state::{hex, unhex},
};
use std::{
    fs, io,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output},
};

const PROFILE: Profile = Profile::Chipnet;
const WALLET: &str = "101112131415161718191a1b1c1d1e1f";
const ACCOUNT: &str = "202122232425262728292a2b2c2d2e2f";
const GENERATION: &str = "303132333435363738393a3b3c3d3e3f";
const FIRST: &str = "707172737475767778797a7b7c7d7e7f";
const PAYMENT: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const TXID: &str = "3e6f3c73268f1d8c15cf4b0e5a7b5abc7307a6db33a9934595df65c65dde9b3d";
const RECIPIENT: &str = "bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvqcw003ap";
const OBSERVED: u64 = 1_790_719_705;

fn setup(layout: &Path, action: &str) -> Command {
    let exe = std::env::current_exe().unwrap();
    let mut command = Command::new(exe.parent().unwrap().parent().unwrap().join("olivine"));
    command.args(["setup", action, "--directory"]).arg(layout);
    command
}

fn protected(mut command: Command) -> Output {
    let (reader, mut writer) = io::pipe().unwrap();
    writer.write_all(PASS).unwrap();
    drop(writer);
    command.stdin(reader).output().unwrap()
}

fn success(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn private(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn client(layout: &Path, name: &str, principal: u8, enrollment: u8, generation: u64) {
    let directory = layout.join("clients").join(name);
    private(&directory);
    let mut intent = unhex::<48>(&format!("{WALLET}{GENERATION}{ACCOUNT}"))
        .unwrap()
        .to_vec();
    intent.extend([enrollment; 32]);
    let mut connection = vec![principal; 16];
    connection.extend(generation.to_le_bytes());
    connection.extend([enrollment; 32]);
    publish_private_new(&directory, "enrollment", &intent).unwrap();
    publish_private_new(&directory, "connection", &connection).unwrap();
}

fn check_expiry(path: &Path, header: &Header) {
    let mut wallet = Wallet::open(path, PROFILE).unwrap();
    wallet.unlock(PASS).unwrap();
    let owner = owner_session(&mut wallet, &mut auth_entropy());
    let (mut clock, start) = fixture_clock(OBSERVED);
    let sample = sample(&mut clock, start, OBSERVED, 0, OBSERVED);
    let expiry = OBSERVED + 10;
    let account_id = unhex(ACCOUNT).unwrap();
    let request_key = [0x51; 32];
    let enrolled = wallet
        .enroll_integration_with(
            &owner,
            Enrollment {
                wallet_id: header.wallet_id,
                account_id,
                profile: PROFILE,
                request_key,
                capabilities: 5,
                expires_at: Some(expiry),
            },
            Some(&sample),
            &mut FixtureEntropy::new(),
            ordinary_publish,
        )
        .unwrap();
    let report = |clock| {
        Wallet::monitor_account(
            path,
            PROFILE,
            PASS,
            unhex(FIRST).unwrap(),
            (3, 1),
            Some(Client {
                wallet_id: header.wallet_id,
                account_id,
                generation: header.recovery_generation,
                principal: enrolled.integration_id,
                credential_generation: enrolled.credential_generation,
                enrollment_key: request_key,
            }),
            clock,
        )
        .unwrap()
        .permissions
    };
    let active = report(Clock::Healthy(expiry - 1)).unwrap();
    assert_eq!(
        (active.status, active.capabilities),
        (GrantStatus::Active, 5)
    );
    let expired = report(Clock::Healthy(expiry)).unwrap();
    assert_eq!(
        (expired.status, expired.capabilities),
        (GrantStatus::Expired, 0)
    );
    assert!(report(Clock::Unavailable).is_none());
}

#[test]
fn receipt_cli_retains_real_client_provenance_after_rotation_and_rejects_mismatches() {
    let root = ScratchDirectory::in_parent(Path::new("/tmp"), "olivine-monitor-receipt");
    let layout = root.path("setup");
    let fixture = root.path("fixture");
    let pairing = root.path("pairing");
    private(&pairing);
    let pin = backup_handoff::create_identity(&pairing).unwrap();
    let mut init = setup(&layout, "init");
    init.args(["--profile", PROFILE.name()]);
    success(protected(init));

    let header = Header {
        profile: PROFILE,
        wallet_id: unhex(WALLET).unwrap(),
        recovery_generation: unhex(GENERATION).unwrap(),
        salt: std::array::from_fn(|i| i as u8),
        nonce: [0x53; 24],
        sequence: 61,
        kind: Kind::Snapshot,
        plaintext_schema: 3,
    };
    let raw =
        include_bytes!("../../../tests/fixtures/confirmation-chipnet-confirmed-plaintext-v1.json");
    let sealed = Key::derive(PASS, &header.salt)
        .unwrap()
        .seal(&header, raw.strip_suffix(b"\n").unwrap_or(raw))
        .unwrap();
    drop(open_locked_envelope(&fixture, PROFILE, &sealed));
    for leaf in ["wallet.oliv", "owner.bootstrap"] {
        fs::copy(fixture.join(leaf), layout.join("wallet").join(leaf)).unwrap();
    }

    let offer = |name, principal, enrollment, generation| {
        client(&layout, name, principal, enrollment, generation);
        let outbox = root.path(name);
        private(&outbox);
        let mut command = setup(&layout, "monitor-offer");
        command
            .arg("--pairing-directory")
            .arg(&pairing)
            .arg("--outbox")
            .arg(&outbox)
            .args([
                "--installation",
                "Receipt fixture",
                "--operation-id",
                FIRST,
                "--receive-end",
                "3",
                "--change-end",
                "1",
                "--client",
                name,
            ]);
        success(protected(command));
        outbox.join(monitor::OFFER_FILE)
    };
    let active = offer("current", 0x11, 0x91, 2);
    let old = offer("rotated", 0x11, 0x91, 1);
    let revoked = offer("revoked", 0x22, 0x96, 2);
    let read = |file: &Path| monitor::Offer::verify(&fs::read(file).unwrap(), &pin).unwrap();
    let active_report = read(&active).permissions.unwrap();
    assert_eq!(active_report.status, GrantStatus::Active);
    assert_eq!(active_report.capabilities, 63);
    let outdated = read(&old).permissions.unwrap();
    assert_eq!(outdated.status, GrantStatus::Unavailable);
    assert_eq!(outdated.capabilities, 0);
    let revoked_report = read(&revoked).permissions.unwrap();
    assert_eq!(revoked_report.status, GrantStatus::Revoked);
    assert_eq!(revoked_report.capabilities, 0);

    let report_client = |principal, enrollment, credential_generation| Client {
        wallet_id: header.wallet_id,
        account_id: unhex(ACCOUNT).unwrap(),
        generation: header.recovery_generation,
        principal: [principal; 16],
        credential_generation,
        enrollment_key: [enrollment; 32],
    };
    {
        let mut wallet = Wallet::open(&layout.join("wallet"), PROFILE).unwrap();
        let current = report_client(0x11, 0x91, 2);
        let clock = Clock::Healthy(OBSERVED);
        assert!(matches!(
            wallet.monitor_observations(&current, clock, true, |_, _| false),
            Err(Error::Locked)
        ));
        wallet.unlock(PASS).unwrap();
        let (report, payment) = wallet
            .monitor_observations(&current, clock, true, |_, _| false)
            .unwrap();
        assert_eq!(report.unwrap().status, GrantStatus::Active);
        let (operation_id, payment) =
            payment.expect("the named client's retained admitted payment");
        assert_eq!(hex(&operation_id), PAYMENT);
        assert_eq!(hex(&payment.txid), TXID);
        assert_eq!(payment.recipient, RECIPIENT);
        assert_eq!((payment.amount_sat, payment.fee_sat), (1000, 360));
        let (report, newer_payment) = wallet
            .monitor_observations(&report_client(0x11, 0x91, 1), clock, true, |_, _| false)
            .unwrap();
        assert_eq!(report.unwrap().status, GrantStatus::Unavailable);
        assert!(newer_payment.is_none());
        let (report, remaining) = wallet
            .monitor_observations(&current, Clock::Unavailable, true, |id, txid| {
                id == operation_id && txid == payment.txid
            })
            .unwrap();
        assert!(report.is_none() && remaining.is_none());
        let (report, skipped) = wallet
            .monitor_observations(&current, clock, false, |_, _| {
                panic!("unexpected payment scan")
            })
            .unwrap();
        assert_eq!(report.unwrap().status, GrantStatus::Active);
        assert!(skipped.is_none());
        let (report, other_payment) = wallet
            .monitor_observations(&report_client(0x22, 0x96, 2), clock, true, |_, _| false)
            .unwrap();
        assert_eq!(report.unwrap().status, GrantStatus::Revoked);
        assert!(other_payment.is_none());
        assert!(matches!(
            wallet.monitor_observations(&report_client(0x11, 0x96, 2), clock, true, |_, _| false),
            Err(Error::AccountMismatch)
        ));
    }

    let mut different_account = Wallet::monitor_account(
        &layout.join("wallet"),
        PROFILE,
        PASS,
        unhex(FIRST).unwrap(),
        (3, 1),
        Some(report_client(0x11, 0x91, 2)),
        Clock::Healthy(OBSERVED),
    )
    .unwrap();
    different_account.account_id[0] ^= 1;
    let wrong = root.path("different-account");
    private(&wrong);
    monitor::export(
        &pairing,
        &wrong,
        PROFILE,
        "Receipt fixture",
        Some("current"),
        (3, 1),
        &different_account,
    )
    .unwrap();

    let receipts = root.path("receipts");
    private(&receipts);
    let receipt_file = receipts.join(monitor::RECEIPT_FILE);
    let receipt = |offer: &Path| {
        let mut command = setup(&layout, "monitor-receipt");
        command
            .arg("--pairing-directory")
            .arg(&pairing)
            .arg("--outbox")
            .arg(&receipts)
            .arg("--offer")
            .arg(offer)
            .args(["--operation-id", PAYMENT]);
        protected(command)
    };
    for mismatch in [&revoked, &wrong.join(monitor::OFFER_FILE)] {
        let rejected = receipt(mismatch);
        assert!(!rejected.status.success());
        assert!(rejected.stdout.is_empty() && !receipt_file.exists());
    }
    success(receipt(&active));
    let bytes = fs::read(&receipt_file).unwrap();
    let valid = read(&active).verify_receipt(&bytes).unwrap();
    assert_eq!(hex(&valid.txid), TXID);
    assert_eq!(hex(&valid.operation_id), PAYMENT);
    assert_eq!(valid.recipient, RECIPIENT);
    assert_eq!(valid.amount_sat, 1000);
    assert_eq!(valid.fee_sat, 360);
    assert!(read(&revoked).verify_receipt(&bytes).is_err());
    let mut altered = bytes;
    let txid = unhex::<32>(TXID).unwrap();
    let pos = altered
        .windows(txid.len())
        .position(|field| field == txid)
        .unwrap();
    altered[pos] ^= 1;
    assert!(read(&active).verify_receipt(&altered).is_err());

    fs::rename(&receipt_file, root.path("current-receipt")).unwrap();
    success(receipt(&old));
    let bytes = fs::read(&receipt_file).unwrap();
    let explicit = read(&old).verify_receipt(&bytes).unwrap();
    assert_eq!(hex(&explicit.txid), TXID);
    assert_eq!(hex(&explicit.operation_id), PAYMENT);
    check_expiry(&fixture, &header);
}
