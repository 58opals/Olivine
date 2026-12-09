use super::*;
use crate::{
    json::{object, string},
    test_fixture::ScratchDirectory,
};

const RUNNER: [u8; 32] = [7; 32];
const RECIPIENT: [u8; 32] = [8; 32];
const MAC: [u8; 32] = [9; 32];
const MAC_RECIPIENT: [u8; 32] = [10; 32];

fn scope_bytes(owner: u32, chat: u8) -> Vec<u8> {
    json::encode(
        &object([
            ("schema", string("1")),
            ("isolation", string("dedicated-uid")),
            ("network", string("chipnet")),
            ("owner", string(hex(&[1; 32]))),
            ("chat", string(hex(&[chat; 32]))),
            ("installation_id", string(hex(&[3; 32]))),
            ("launcher_sha256", string(hex(&[4; 32]))),
            ("client", string("wallet-client")),
            ("installation", string("Local Client")),
            ("isolated_uid", string(owner.to_string())),
            ("runner_peer", string("127.0.0.1:51837")),
            ("mac_peer", string("127.0.0.1:51838")),
            (
                "mac_signing",
                string(hex(&secp256k1::public_key(&MAC).unwrap())),
            ),
            (
                "mac_recipient",
                string(hex(&hpke::public_key(&MAC_RECIPIENT))),
            ),
            (
                "runner_signing",
                string(hex(&secp256k1::public_key(&RUNNER).unwrap())),
            ),
            (
                "runner_recipient",
                string(hex(&hpke::public_key(&RECIPIENT))),
            ),
            (
                "review_signing",
                string(hex(&secp256k1::public_key(&[11; 32]).unwrap())),
            ),
        ]),
        Limits::WIRE,
    )
    .unwrap()
}

#[test]
fn unactivated_runner_request_renews_under_one_lock_and_pins_the_record() {
    let scratch = ScratchDirectory::new("request-renewal");
    let mut directory = PrivateDirectory::open(scratch.0.clone()).unwrap();
    let owner = directory.owner().max(1);
    retain(&directory, SCOPE, &scope_bytes(owner, 2)).unwrap();
    let trust = Trust::read(&directory).unwrap();
    directory.lock().unwrap();
    let first =
        runner::installation_request(&directory, &trust, &RUNNER, 100, None, false).unwrap();
    let renewed = runner::installation_request(
        &directory,
        &trust,
        &RUNNER,
        86_500,
        Some(first.clone()),
        false,
    )
    .unwrap();
    assert_ne!(sha256(&first), sha256(&renewed));
    assert!(
        wire::verify_request(&renewed, &trust.id, &trust.runner_signing, 86_500, false).is_ok()
    );
    drop(directory);
    let mut restarted = PrivateDirectory::open(scratch.0.clone()).unwrap();
    restarted.lock().unwrap();
    let retained = read(&restarted, "pairing-request", wire::MAX_RECORD).unwrap();
    let replay =
        runner::installation_request(&restarted, &trust, &RUNNER, 200_000, retained, true).unwrap();
    assert_eq!(sha256(&replay), sha256(&renewed));
    let wrong_scope = sha256(&scope_bytes(owner, 5));
    let wrong_chat = wire::request(&wrong_scope, &RUNNER, 100).unwrap();
    assert!(
        runner::installation_request(&restarted, &trust, &RUNNER, 101, Some(wrong_chat), false)
            .is_err()
    );
}

#[test]
fn delegated_snapshot_reopens_the_dedicated_account_without_words() {
    let scratch = ScratchDirectory::new("delegated-account");
    let profile = Profile::Chipnet;
    let path: AccountPath = "m/44'/1/9'".parse().unwrap();
    let seed = Seed::from_mnemonic(
        crate::bip39::Entropy::from_slice(&[1; 32]).unwrap(),
        "é",
        Some(path),
        true,
    );
    let delegated = {
        let (path, expected) = seed.public_account(true).unwrap();
        let account = seed_for_delegation(&seed, path, expected);
        let delegated = Seed::Delegated(Box::new(account.clone()));
        assert!(!delegated.is_words());
        assert!(delegated.mnemonic().is_none());
        let ids = [[1; 16], [2; 16], [3; 16]];
        let owner = Reservation::derive(profile, ids, &seed).unwrap();
        let runner = Reservation::derive(profile, ids, &delegated).unwrap();
        assert!(owner == runner);
        account
    };
    let path = scratch.path("wallet");
    let passphrase = b"disposable wallet test vault";
    let wallet = crate::wallet::Wallet::create_delegated(
        &path,
        profile,
        passphrase,
        delegated,
        [[1; 16], [2; 16], [3; 16]],
        crate::authority::Policy::Autonomous,
    )
    .unwrap();
    drop(wallet);
    let mut reopened = crate::wallet::Wallet::open(&path, profile).unwrap();
    reopened.unlock(passphrase).unwrap();
    assert!(!reopened.is_locked());
}

fn seed_for_delegation(
    seed: &Seed,
    path: AccountPath,
    expected: PublicKey,
) -> crate::bip32::DelegatedAccount {
    let account = seed.delegate(true).unwrap();
    let encoded = account.bytes();
    let mut invalid = Secret::from_bytes([0; 64]);
    invalid.as_mut_bytes()[32..].copy_from_slice(&expected.chain_code());
    assert!(crate::bip32::DelegatedAccount::new(path, invalid.as_bytes()).is_err());
    assert!(crate::bip32::DelegatedAccount::new("m/1'/9".parse().unwrap(), encoded).is_err());
    account
}

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use crate::{local_protocol::UnlockMaterial, setup::owner_browser::http::ProtectedForm};

    struct Fixture {
        _scratch: ScratchDirectory,
        catalog: PrivateDirectory,
        scope: [u8; 32],
    }

    impl Fixture {
        fn new() -> Self {
            let scratch = ScratchDirectory::new("owner-enrollment");
            let catalog = PrivateDirectory::open(scratch.0.clone()).unwrap();
            let scopes = PrivateDirectory::create(catalog.child(".agent-trust")).unwrap();
            let scope = Self::add_scope(&scopes, catalog.owner().max(1), 2);
            Self {
                _scratch: scratch,
                catalog,
                scope,
            }
        }

        fn add_scope(scopes: &PrivateDirectory, owner: u32, chat: u8) -> [u8; 32] {
            let bytes = scope_bytes(owner, chat);
            let scope = sha256(&bytes);
            let directory = PrivateDirectory::create(scopes.child(&hex(&scope))).unwrap();
            retain(&directory, SCOPE, &bytes).unwrap();
            retain(&directory, "local-signing.key", &MAC).unwrap();
            retain(&directory, "local-recipient.key", &MAC_RECIPIENT).unwrap();
            scope
        }

        fn apply(
            &self,
            action: &str,
            fields: &[(&str, &str)],
        ) -> Result<Vec<(&'static str, Value)>> {
            self.apply_at(action, fields, now()?)
        }

        fn apply_at(
            &self,
            action: &str,
            fields: &[(&str, &str)],
            time: u64,
        ) -> Result<Vec<(&'static str, Value)>> {
            let mut fields = fields
                .iter()
                .map(|&(key, value)| (key, string(value)))
                .collect::<Vec<_>>();
            fields.push(("action", string(action)));
            let mut request = object(fields);
            let form = ProtectedForm::take_json(&mut request).map_err(|_| BAD_RECORD)?;
            let mut session = owner::Session::default();
            if time == now()? {
                session.apply(&self.catalog, action, &form)?;
            } else {
                session.apply_at(&self.catalog, action, &form, time)?;
            }
            let mut reply = Vec::new();
            session.snapshot(&self.catalog, &mut reply)?;
            Ok(reply)
        }

        fn pair(&self, request: &[u8]) -> Result<()> {
            self.apply(
                "monitor_enrollment_pair",
                &[("record", &wire::text(request))],
            )
            .map(drop)
        }
    }

    const PASSWORD: &str = "disposable recovery vault phrase";

    fn create(wallet: &Fixture, path: &str, seed: &str) {
        create_at(wallet, path, seed, now().unwrap());
    }

    fn create_at(wallet: &Fixture, path: &str, seed: &str, time: u64) {
        wallet
            .apply_at(
                "monitor_enrollment_create",
                &[
                    ("name", "Research Assistant 연구"),
                    ("platform", "Linux"),
                    ("vault", PASSWORD),
                    ("confirm-vault", PASSWORD),
                    ("seed-passphrase", seed),
                    ("confirm-seed-passphrase", seed),
                    ("path", path),
                ],
                time,
            )
            .unwrap();
    }

    fn verify(wallet: &Fixture, expected_path: &str) {
        verify_at(wallet, expected_path, now().unwrap());
    }

    fn verify_at(wallet: &Fixture, expected_path: &str, time: u64) {
        let reply = wallet
            .apply("monitor_enrollment_words", &[("vault", PASSWORD)])
            .unwrap();
        let words = reply
            .iter()
            .find(|(key, _)| *key == "enrollmentWords")
            .map(|(_, value)| value)
            .unwrap();
        assert_eq!(string_field(words, "path"), Some(expected_path));
        let phrase =
            UnlockMaterial::from_raw(string_field(words, "words").unwrap().as_bytes().to_vec())
                .unwrap();
        let parts = std::str::from_utf8(phrase.as_bytes())
            .unwrap()
            .split_ascii_whitespace()
            .collect::<Vec<_>>();
        assert_eq!(parts.len(), 24);
        let mut fields = [
            ("vault", PASSWORD),
            ("word4", parts[3]),
            ("word11", parts[10]),
            ("word19", parts[18]),
        ];
        fields[3].1 = "failure";
        assert!(
            wallet
                .apply_at("monitor_enrollment_verify", &fields, time)
                .is_err()
        );
        fields[3].1 = parts[18];
        let report = wallet
            .apply_at("monitor_enrollment_verify", &fields, time)
            .unwrap();
        assert!(
            report
                .iter()
                .all(|(key, _)| !matches!(*key, "enrollmentWords" | "enrollmentCopy"))
        );
    }

    #[test]
    fn expired_owner_request_renews_the_same_backup_and_requires_a_new_proof() {
        let wallet = Fixture::new();
        let current = now().unwrap();
        let yesterday = current - 86_400;
        let old = wire::request(&wallet.scope, &RUNNER, yesterday).unwrap();
        wallet
            .apply_at(
                "monitor_enrollment_pair",
                &[("record", &wire::text(&old))],
                yesterday,
            )
            .unwrap();
        create_at(&wallet, "", "", yesterday);
        verify_at(&wallet, "m/44'/1'/0'", yesterday);
        let allow = [("vault", PASSWORD), ("review", "no")];
        assert!(wallet.apply("monitor_enrollment_allow", &allow).is_err());
        let scopes = PrivateDirectory::open(wallet.catalog.child(".agent-trust")).unwrap();
        let other = Fixture::add_scope(&scopes, wallet.catalog.owner().max(1), 5);
        assert!(
            wallet
                .pair(&wire::request(&other, &RUNNER, current).unwrap())
                .is_err()
        );
        let fresh = wire::request(&wallet.scope, &RUNNER, current).unwrap();
        wallet.pair(&fresh).unwrap();
        let journal = PrivateDirectory::open(wallet.catalog.child(".agent-enrollment")).unwrap();
        let backup = |request: &[u8]| {
            let history = PrivateDirectory::open(journal.child(&hex(&sha256(request)))).unwrap();
            read(&history, owner::BACKUP, 8_192).unwrap().unwrap()
        };
        assert!(backup(&old) == backup(&fresh));
        assert!(wallet.apply("monitor_enrollment_allow", &allow).is_err());
        verify(&wallet, "m/44'/1'/0'");
        wallet.apply("monitor_enrollment_allow", &allow).unwrap();
        let next = current + 86_400;
        let latest = wire::request(&wallet.scope, &RUNNER, next).unwrap();
        assert!(
            wallet
                .apply_at(
                    "monitor_enrollment_pair",
                    &[("record", &wire::text(&latest))],
                    next
                )
                .is_err()
        );
        assert!(
            wallet
                .apply("monitor_enrollment_copy", &[])
                .unwrap()
                .iter()
                .any(|(key, _)| *key == "enrollmentCopy")
        );
    }

    #[test]
    fn mac_creation_reopens_each_supported_enrollment_profile_before_one_copy() {
        for (path, passphrase, expected) in [
            ("", "", "m/44'/1'/0'"),
            ("", "a\u{301}", "m/44'/1'/0'"),
            ("m/1/17'", "", "m/1/17'"),
            ("m/1/17'", "á", "m/1/17'"),
        ] {
            let wallet = Fixture::new();
            let pasting = wire::request(&wallet.scope, &RUNNER, now().unwrap()).unwrap();
            assert!(
                wallet
                    .pair(&wire::request(&[1; 32], &RUNNER, now().unwrap()).unwrap())
                    .is_err()
            );
            wallet.pair(&pasting).unwrap();
            create(&wallet, path, passphrase);
            assert!(
                wallet
                    .apply(
                        "monitor_enrollment_allow",
                        &[("vault", PASSWORD), ("review", "no")]
                    )
                    .is_err()
            );
            assert!(
                wallet
                    .apply(
                        "monitor_enrollment_words",
                        &[("vault", "invalid vault phrase")]
                    )
                    .is_err()
            );
            verify(&wallet, expected);
            let decision = wallet
                .apply(
                    "monitor_enrollment_allow",
                    &[("vault", PASSWORD), ("review", "no")],
                )
                .unwrap();
            let copied = decision
                .iter()
                .find(|(key, _)| *key == "enrollmentCopy")
                .map(|(_, value)| value)
                .unwrap();
            let Value::String(copied) = copied else {
                panic!("expected an encrypted record")
            };
            let activation = wire::parse_text(copied).unwrap();
            assert!(
                wire::open(
                    wire::ACTIVATION,
                    sha256(&pasting),
                    &activation,
                    &secp256k1::public_key(&MAC).unwrap(),
                    &[6; 32]
                )
                .is_err()
            );
            let replay = wallet.apply("monitor_enrollment_copy", &[]).unwrap();
            assert!(
                replay
                    .iter()
                    .any(|(key, value)| *key == "enrollmentCopy" && value == &string(copied))
            );
            assert!(
                wallet
                    .apply(
                        "monitor_enrollment_allow",
                        &[("vault", PASSWORD), ("review", "yes")]
                    )
                    .is_err()
            );
            assert!(
                wallet
                    .apply("monitor_enrollment_reply", &[("record", copied)])
                    .is_err()
            );
        }
    }
}
