use super::*;
use crate::{
    json::{object, string},
    test_fixture::ScratchDirectory,
};
use std::fs;

const RUNNER: [u8; 32] = [7; 32];
const RECIPIENT: [u8; 32] = [8; 32];
pub(super) const MAC: [u8; 32] = [9; 32];
const MAC_RECIPIENT: [u8; 32] = [10; 32];
pub(super) const ACCESS: [u8; 32] = [12; 32];

pub(super) fn platform_scope(owner: u32, chat: u8) -> Vec<u8> {
    let Value::Object(mut fields) = json::parse(&scope_bytes(owner, chat), Limits::WIRE).unwrap()
    else {
        unreachable!()
    };
    fields
        .iter_mut()
        .find(|(key, _)| key == "schema")
        .unwrap()
        .1 = string("2");
    fields.push(("platform_id".into(), string(hex(&[14; 32]))));
    fields.push((
        "access_signing".into(),
        string(hex(&secp256k1::public_key(&ACCESS).unwrap())),
    ));
    json::encode(&Value::Object(fields), Limits::WIRE).unwrap()
}

#[test]
fn platform_proof_pins_origin_payload_and_target() {
    let scratch = ScratchDirectory::new("platform-proof");
    let directory = PrivateDirectory::open(scratch.0.clone()).unwrap();
    retain(
        &directory,
        SCOPE,
        &platform_scope(directory.owner().max(1), 2),
    )
    .unwrap();
    let trust = Trust::read(&directory).unwrap();
    let platform = trust.platform.as_ref().unwrap();
    let action = "agent-enrollment-activate";
    let payload = [20; 32];
    let challenge = platform.challenge(
        trust.id,
        [15; 32],
        action,
        None,
        Some([19; 32]),
        Some(payload),
    );
    let response = |challenge: &[u8], channel, key: &[u8; 32]| -> [u8; 192] {
        let mut transcript = challenge.to_vec();
        for field in [[1; 32], [channel; 32], [3; 32], payload] {
            transcript.extend_from_slice(&field);
        }
        wire::signed(transcript, key).unwrap()[challenge.len()..]
            .try_into()
            .unwrap()
    };
    let proof = response(&challenge, 2, &ACCESS);
    assert!(
        platform
            .verify(trust.id, action, challenge.clone(), &proof, Some(payload))
            .is_ok()
    );
    for (offset, wrong) in [
        (4, "scope"),
        (36, "challenge"),
        (68, "owner"),
        (100, "platform"),
        (132, "installation"),
        (164, "enrollment channel"),
        (196, "action"),
        (228, "wallet activation"),
        (260, "payload"),
    ] {
        let mut changed = challenge.clone();
        changed[offset] ^= 1;
        assert!(
            platform
                .verify(trust.id, action, changed, &proof, Some(payload))
                .is_err(),
            "{wrong}"
        );
    }
    for invalid in [
        response(&challenge, 5, &ACCESS),
        response(&challenge, 2, &RUNNER),
    ] {
        assert!(
            platform
                .verify(trust.id, action, challenge.clone(), &invalid, Some(payload))
                .is_err()
        );
    }
}

#[test]
fn replacement_executable_cannot_reuse_the_pin() {
    let scratch = ScratchDirectory::new("launcher-pin");
    let path = scratch.path("launcher");
    fs::write(&path, b"enrolled launcher").unwrap();
    let pin = sha256(b"enrolled launcher");
    runner::verify_digest(&path, pin).unwrap();
    fs::write(&path, b"replacement launcher").unwrap();
    assert!(runner::verify_digest(&path, pin).is_err());
}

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

    #[test]
    fn only_an_authenticated_pairing_can_create_the_journal() {
        let wallet = Fixture::new();
        let journal = wallet.catalog.child(".agent-enrollment");
        wallet.apply("monitor_enrollment_start", &[]).unwrap();
        let now = now().unwrap();
        for impostor in [
            wire::request(&[42; 32], &RUNNER, now).unwrap(),
            wire::request(&wallet.scope, &MAC, now).unwrap(),
        ] {
            assert!(wallet.pair(&impostor).is_err());
            assert!(!journal.exists());
        }

        let request = wire::request(&wallet.scope, &RUNNER, now).unwrap();
        wallet.pair(&request).unwrap();
        wallet.pair(&request).unwrap();
        let active = sha256(&request);
        assert_eq!(fs::read(journal.join("current")).unwrap(), active);
        assert_eq!(
            fs::read(journal.join(hex(&active)).join("request")).unwrap(),
            request,
        );
        assert_eq!(fs::read_dir(journal).unwrap().count(), 2);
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
            Self::trust(scopes, &scope_bytes(owner, chat))
        }

        fn trust(scopes: &PrivateDirectory, bytes: &[u8]) -> [u8; 32] {
            let scope = sha256(bytes);
            let directory = PrivateDirectory::create(scopes.child(&hex(&scope))).unwrap();
            retain(&directory, SCOPE, bytes).unwrap();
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

    struct SignedEnrollment {
        request: [u8; 32],
        activation: [u8; 32],
        initial: [u8; 32],
        ids: [[u8; 16]; 3],
        offer: crate::backup_handoff::monitor::Offer,
        proof: [u8; 32],
    }

    fn signed_enrollment(wallet: &Fixture, scope: [u8; 32]) -> SignedEnrollment {
        use crate::{
            backup_handoff::monitor::delegated_offer,
            wallet::monitor::{Account, GrantStatus, Permissions, ReviewPreference},
        };

        let request = wire::request(&scope, &RUNNER, now().unwrap()).unwrap();
        wallet.pair(&request).unwrap();
        create(wallet, "", "");
        verify(wallet, "m/44'/1'/0'");
        let activation = wallet
            .apply(
                "monitor_enrollment_allow",
                &[
                    ("vault", PASSWORD),
                    ("review", "no"),
                    ("shared-scope", &hex(&scope)),
                ],
            )
            .unwrap();
        let record = activation
            .iter()
            .find(|(key, _)| *key == "enrollmentCopy")
            .unwrap();
        let Value::String(record) = &record.1 else {
            panic!("expected the encrypted activation");
        };
        let activation = wire::parse_text(record).unwrap();
        let approved = wire::open(
            wire::ACTIVATION,
            sha256(&request),
            &activation,
            &secp256k1::public_key(&MAC).unwrap(),
            &RECIPIENT,
        )
        .unwrap();
        let reservation = Reservation::decode(&approved.0[129..]).unwrap();
        let [wallet_id, generation, account_id] = reservation.ids;
        let operation_id = [21; 16];
        let checked_at = now().unwrap();
        let offer = delegated_offer(
            Secret::from_bytes(RUNNER),
            Profile::Chipnet,
            "Local Client",
            "wallet-client",
            &Account {
                wallet_id,
                generation,
                account_id,
                operation_id,
                child_index: 0,
                address_hash: reservation.receive,
                path: reservation.path,
                key: crate::bip32::PublicKey::new(reservation.public, reservation.chain_code)
                    .unwrap(),
                history_start: Some(Profile::Chipnet.checkpoint_height()),
                birth: None,
                principal: Some([22; 16]),
                permissions: Some(Permissions {
                    reported_at: checked_at,
                    policy: crate::authority::Policy::Autonomous,
                    status: GrantStatus::Active,
                    capabilities: crate::setup::connection::Scope::Payments.capabilities(),
                    review: Some(ReviewPreference::Default),
                }),
            },
        )
        .unwrap();
        let mut initial = [25; 32].to_vec();
        initial.extend_from_slice(&operation_id);
        initial.extend_from_slice(&[26; 32]);
        SignedEnrollment {
            request: sha256(&request),
            activation: sha256(&activation),
            initial: sha256(&initial),
            ids: reservation.ids,
            offer,
            proof: approved.0[..32].try_into().unwrap(),
        }
    }

    impl SignedEnrollment {
        fn paste(&self, wallet: &Fixture, signed_time: u64) {
            let mut body = self.proof.to_vec();
            body.extend_from_slice(&[23; 32]);
            body.extend_from_slice(&signed_time.to_be_bytes());
            body.extend_from_slice(&Profile::Chipnet.checkpoint_height().to_be_bytes());
            body.extend_from_slice(&[24; 32]);
            body.push(80);
            body.extend_from_slice(&[25; 32]);
            body.extend_from_slice(&self.offer.operation_id);
            body.extend_from_slice(&[26; 32]);
            body.extend_from_slice(self.offer.bytes());
            let reply = wire::seal(
                wire::REPLY,
                self.activation,
                &body,
                &RUNNER,
                &hpke::public_key(&MAC_RECIPIENT),
            )
            .unwrap();
            wallet
                .apply(
                    "monitor_enrollment_reply",
                    &[("record", &wire::text(&reply))],
                )
                .unwrap();
        }
    }

    #[test]
    fn platform_grant_expiry_blocks_enrollment_after_an_authenticated_reply() {
        let time = now().unwrap();
        let expires_at = time + 120;
        let wallet = Fixture::new();
        let scopes = PrivateDirectory::open(wallet.catalog.child(".agent-trust")).unwrap();
        let Value::Object(mut scope) = json::parse(
            &platform_scope(wallet.catalog.owner().max(1), 2),
            Limits::WIRE,
        )
        .unwrap() else {
            unreachable!()
        };
        scope.push(("grant_expires_at".into(), string(expires_at.to_string())));
        let scope = Fixture::trust(
            &scopes,
            &json::encode(&Value::Object(scope), Limits::WIRE).unwrap(),
        );
        let enrollment = signed_enrollment(&wallet, scope);
        let checked_at = now().unwrap();
        let mut session = owner::Session::default();
        enrollment.paste(&wallet, checked_at - 120);
        let aging = session
            .candidate(&wallet.catalog, Some(checked_at + 60))
            .unwrap()
            .unwrap();
        assert!(!session.complete(&aging, checked_at + 61).unwrap());
        assert!(!aging.directory.child("enrolled").exists());
        assert!(
            session
                .candidate(&wallet.catalog, Some(checked_at + 61))
                .unwrap()
                .is_none()
        );

        enrollment.paste(&wallet, checked_at);
        let last_live = session
            .candidate(&wallet.catalog, Some(expires_at - 1))
            .unwrap()
            .unwrap();
        assert!(!session.complete(&last_live, expires_at).unwrap());
        assert!(!last_live.directory.child("enrolled").exists());
        assert!(
            session
                .candidate(&wallet.catalog, Some(expires_at))
                .unwrap()
                .is_none()
        );
        let backup = wallet
            .apply("monitor_enrollment_words", &[("vault", PASSWORD)])
            .unwrap();
        assert!(backup.iter().any(|(key, _)| *key == "enrollmentWords"));
    }

    #[test]
    fn owner_retains_exact_executable_approval_for_the_protected_launch() {
        let wallet = Fixture::new();
        let scopes = PrivateDirectory::open(wallet.catalog.child(".agent-trust")).unwrap();
        let scope = Fixture::trust(&scopes, &platform_scope(wallet.catalog.owner().max(1), 2));
        let enrollment = signed_enrollment(&wallet, scope);
        enrollment.paste(&wallet, now().unwrap());
        let binding = runner::binding_digest(
            scope,
            enrollment.activation,
            enrollment.initial,
            enrollment.ids,
        );
        let enrollment_id = hex(&enrollment.request);
        let invoke = |action: &str, fields: &[(&str, &str)]| {
            let mut fields = fields
                .iter()
                .map(|&(key, value)| (key, string(value)))
                .collect::<Vec<_>>();
            fields.push(("action", string(action)));
            if action != "monitor_update_stage" {
                fields.push(("enrollment", string(&enrollment_id)));
            }
            let mut request = object(fields);
            let form = ProtectedForm::take_json(&mut request).unwrap();
            owner::apply_executable_update(&wallet.catalog, &enrollment.offer, action, &form)
        };
        let time = now().unwrap();
        let proposal =
            |parent, old, revision, new, route: [u8; 32], expires: u64, key: &[u8; 32]| {
                let mut body = b"OLUP".to_vec();
                body.extend_from_slice(&enrollment.request);
                body.extend_from_slice(&scope);
                body.extend_from_slice(&route);
                update::Transition {
                    previous: parent,
                    old: [old; 32],
                    revision,
                    new: [new; 32],
                }
                .append(&mut body);
                body.extend_from_slice(&(time - 20).to_be_bytes());
                body.extend_from_slice(&expires.to_be_bytes());
                body.extend_from_slice(&[42; 32]);
                wire::text(&wire::signed(body, key).unwrap())
            };
        let first = proposal(0, 4, 1, 5, binding, time + 900, &ACCESS);
        let stage = |record: &str| invoke("monitor_update_stage", &[("record", record)]);
        let status = || invoke("monitor_update_status", &[]);
        let approve = |review: &str, vault: &str| {
            invoke(
                "monitor_update_approve",
                &[("review", review), ("approve", "yes"), ("vault", vault)],
            )
        };
        assert!(stage(&first).is_err()); // Reply alone does not complete enrollment.
        let mut session = owner::Session::default();
        let candidate = session
            .candidate(&wallet.catalog, Some(time))
            .unwrap()
            .unwrap();
        let catalog = PrivateDirectory::create(wallet.catalog.child(".monitors")).unwrap();
        let monitor = PrivateDirectory::create(catalog.child(&candidate.id)).unwrap();
        retain(&monitor, "profile", b"fixture").unwrap();
        assert!(session.complete(&candidate, time).unwrap());
        // The original owner journal is usable after another Add Agent flow clears "current".
        session
            .apply(
                &wallet.catalog,
                "monitor_enrollment_start",
                &ProtectedForm::take_json(&mut object([(
                    "action",
                    string("monitor_enrollment_start"),
                )]))
                .unwrap(),
            )
            .unwrap();
        let preserved = [
            "request",
            "approved-activation",
            "dedicated-backup",
            "checked-reply",
            "enrolled",
        ]
        .map(|name| (name, fs::read(candidate.directory.child(name)).unwrap()));
        for invalid in [
            proposal(0, 4, 1, 5, binding, time + 900, &MAC),
            proposal(0, 4, 1, 5, [81; 32], time + 900, &ACCESS),
            proposal(0, 4, 1, 5, binding, time, &ACCESS),
            proposal(1, 5, 2, 6, binding, time + 900, &ACCESS),
        ] {
            assert!(stage(&invalid).is_err());
        }
        assert_eq!(status().unwrap(), Value::Null);
        let pending = stage(&first).unwrap();
        assert_eq!(string_field(&pending, "status"), Some("pending"));
        assert_eq!(
            string_field(&pending, "replacementSha256"),
            Some(hex(&[5; 32]).as_str())
        );
        assert!(field(&pending, "approval").is_none());
        assert_eq!(status().unwrap(), pending);
        assert_eq!(stage(&first).unwrap(), pending);
        let review = string_field(&pending, "review").unwrap();
        assert!(approve(&hex(&[9; 32]), PASSWORD).is_err());
        assert!(approve(review, "incorrect fixture passphrase").is_err());
        assert_eq!(status().unwrap(), pending);
        let approved = approve(review, PASSWORD).unwrap();
        assert_eq!(status().unwrap(), approved); // A lost response requires no new approval.
        assert!(approve(review, PASSWORD).is_err());
        assert_eq!(stage(&first).unwrap(), approved);

        let launch = |approved: &Value, executable, fresh| {
            let approval = wire::parse_text(string_field(approved, "approval").unwrap()).unwrap();
            let challenge = update::challenge(scope, binding, [executable; 32], [fresh; 32]);
            let mut answer = challenge.clone();
            answer.extend_from_slice(&approval[68..]);
            let signed = wire::signed(answer, &ACCESS).unwrap();
            let response = signed[challenge.len()..].try_into().unwrap();
            update::verify(
                &challenge,
                &response,
                [4; 32],
                &secp256k1::public_key(&MAC).unwrap(),
                &secp256k1::public_key(&ACCESS).unwrap(),
            )
        };
        assert!(launch(&approved, 5, 31).is_ok());
        assert!(launch(&approved, 5, 32).is_ok());
        assert!(launch(&approved, 6, 33).is_err());

        let wrong_predecessor = proposal(1, 8, 2, 6, binding, time + 900, &ACCESS);
        assert!(stage(&wrong_predecessor).is_err());
        let second = proposal(1, 5, 2, 6, binding, time + 900, &ACCESS);
        let pending = stage(&second).unwrap();
        assert!(approve(review, PASSWORD).is_err());
        assert!(stage(&first).is_err());
        let approved = approve(string_field(&pending, "review").unwrap(), PASSWORD).unwrap();
        assert!(launch(&approved, 6, 34).is_ok());
        assert!(stage(&proposal(2, 6, 3, 4, binding, time + 900, &ACCESS)).is_err());
        for (name, bytes) in preserved {
            assert_eq!(fs::read(candidate.directory.child(name)).unwrap(), bytes);
        }
    }

    #[test]
    fn protected_delivery_renews_an_expired_uncommitted_update_and_recovers_the_return() {
        use crate::custody::{Header, Key, Kind};
        use std::os::unix::fs::PermissionsExt;

        let wallet = Fixture::new();
        let owner_uid = wallet.catalog.owner();
        assert_ne!(owner_uid, 0, "use a disposable unprivileged test process");
        let install = ScratchDirectory::new("update-delivery");
        let control = PrivateDirectory::create(install.path("control")).unwrap();
        let images = PrivateDirectory::create(install.path("images")).unwrap();
        let image = |bytes: &[u8]| {
            let digest = sha256(bytes);
            let slot = PrivateDirectory::create(images.child(&hex(&digest))).unwrap();
            retain(&slot, "olivine", bytes).unwrap();
            fs::set_permissions(slot.child("olivine"), fs::Permissions::from_mode(0o755)).unwrap();
            digest
        };
        let old = image(b"initial installed image");
        let new = image(b"verified replacement image");
        let later = image(b"second verified replacement image");
        let Value::Object(mut scope) =
            json::parse(&platform_scope(owner_uid + 1, 2), Limits::WIRE).unwrap()
        else {
            unreachable!()
        };
        scope
            .iter_mut()
            .find(|(k, _)| k == "launcher_sha256")
            .unwrap()
            .1 = string(hex(&old));
        let scope = json::encode(&Value::Object(scope), Limits::WIRE).unwrap();
        let scopes = PrivateDirectory::open(wallet.catalog.child(".agent-trust")).unwrap();
        let scope_id = Fixture::trust(&scopes, &scope);
        let enrollment = signed_enrollment(&wallet, scope_id);
        let time = now().unwrap();
        enrollment.paste(&wallet, time);
        let mut session = owner::Session::default();
        let candidate = session
            .candidate(&wallet.catalog, Some(time))
            .unwrap()
            .unwrap();
        let catalog = PrivateDirectory::create(wallet.catalog.child(".monitors")).unwrap();
        let monitor = PrivateDirectory::create(catalog.child(&candidate.id)).unwrap();
        let profile = json::encode(
            &object([
                ("source", string(hex(&enrollment.offer.source_pin))),
                ("peer", string("")),
                ("offer", string(hex(enrollment.offer.bytes()))),
            ]),
            Limits::WIRE,
        )
        .unwrap();
        retain(&monitor, "profile", &profile).unwrap();
        assert!(session.complete(&candidate, time).unwrap());
        let binding = runner::binding_digest(
            scope_id,
            enrollment.activation,
            enrollment.initial,
            enrollment.ids,
        );
        let journal = [
            "request",
            "approved-activation",
            "dedicated-backup",
            "checked-reply",
            "enrolled",
        ]
        .map(|name| (name, fs::read(candidate.directory.child(name)).unwrap()));

        let trust = PrivateDirectory::open(scopes.child(&hex(&scope_id))).unwrap();
        let header = Header {
            profile: Profile::Chipnet,
            wallet_id: enrollment.ids[0],
            recovery_generation: enrollment.ids[1],
            salt: [51; 16],
            nonce: [52; 24],
            sequence: 1,
            kind: Kind::OwnerUpdateIdentity,
            plaintext_schema: 1,
        };
        let sealed = Key::derive(PASSWORD.as_bytes(), &header.salt)
            .unwrap()
            .seal(
                &header,
                [scope_id, enrollment.request, binding, MAC, MAC_RECIPIENT].as_flattened(),
            )
            .unwrap();
        retain(&trust, "sealed-update-identity", &sealed).unwrap();
        for key in ["local-signing.key", "local-recipient.key"] {
            fs::remove_file(trust.child(key)).unwrap();
        }

        retain(&control, SCOPE, &scope).unwrap();
        retain(
            &control,
            "enrollment-binding",
            [enrollment.request, binding].as_flattened(),
        )
        .unwrap();
        retain(&control, "writer-gid", &1u32.to_be_bytes()).unwrap();
        retain(&control, "writer-lease", b"").unwrap();
        retain(&control, "selections", b"").unwrap();
        let exchange = PrivateDirectory::create(install.path("owner-update")).unwrap();
        let return_path = exchange.child("return");
        PrivateDirectory::create(return_path.clone()).unwrap();
        let pins = [
            [scope_id, enrollment.request, binding, sha256(&sealed)].as_flattened(),
            owner_uid.to_be_bytes().as_slice(),
            (owner_uid + 2).to_be_bytes().as_slice(),
        ]
        .concat();
        fs::write(exchange.child("pins"), &pins).unwrap();
        fs::set_permissions(exchange.child("pins"), fs::Permissions::from_mode(0o644)).unwrap();
        let delivery = owner::UpdateDelivery::fixture(exchange.path().into(), owner_uid);
        let invoke = |selected: &crate::backup_handoff::monitor::Offer, fields: &[(&str, &str)]| {
            let mut request = object(fields.iter().map(|&(key, value)| (key, string(value))));
            let form = ProtectedForm::take_json(&mut request).unwrap();
            owner::apply_delivered_update(&wallet.catalog, selected, &delivery, &form)
        };
        let open = || invoke(&enrollment.offer, &[("action", "monitor_update_open")]);
        let approve = |review: &str, vault: &str| {
            invoke(
                &enrollment.offer,
                &[
                    ("action", "monitor_update_approve"),
                    ("enrollment", &hex(&enrollment.request)),
                    ("review", review),
                    ("approve", "yes"),
                    ("automatic", "yes"),
                    ("vault", vault),
                ],
            )
        };
        let signed = |parent: (u64, [u8; 32]),
                      replacement: [u8; 32],
                      issued: u64,
                      expires: u64,
                      nonce: u8| {
            let mut body = b"OLUP".to_vec();
            body.extend_from_slice([enrollment.request, scope_id, binding].as_flattened());
            update::Transition {
                previous: parent.0,
                old: parent.1,
                revision: parent.0 + 1,
                new: replacement,
            }
            .append(&mut body);
            body.extend_from_slice(&issued.to_be_bytes());
            body.extend_from_slice(&expires.to_be_bytes());
            body.extend_from_slice(&[nonce; 32]);
            wire::signed(body, &ACCESS).unwrap()
        };
        let publish = |proposal: &[u8]| selector::fixture::offer(&install.0, owner_uid, proposal);
        let commit = || selector::fixture::select(&install.0, owner_uid);
        assert_eq!(open().unwrap(), Value::Null);

        // Model the durable owner reply from before expiry with selection
        // still at revision zero. The installer cannot apply this approval now.
        let earlier = signed((0, old), new, time - 60, time - 1, 1);
        let checked = update::Proposal::verify(
            &earlier,
            &Trust::read(&trust).unwrap(),
            update::Binding {
                enrollment: enrollment.request,
                digest: binding,
            },
        )
        .unwrap();
        let expired = wire::signed(checked.message(), &MAC).unwrap();
        retain(
            &candidate.directory,
            "executable-update",
            &[earlier.as_slice(), &expired[expired.len() - 64..]].concat(),
        )
        .unwrap();
        assert!(publish(&earlier).is_err());
        fs::write(exchange.child("proposal"), &earlier).unwrap();
        fs::set_permissions(
            exchange.child("proposal"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert_eq!(string_field(&open().unwrap(), "status"), Some("approved"));
        assert_eq!(commit(), Err(update::EXPIRED_PROPOSAL));
        assert_eq!(fs::read(control.child("selections")).unwrap(), b"");

        let current = signed((0, old), new, time, time + 900, 2);
        publish(&current).unwrap();
        let pending = open().unwrap();
        assert_eq!(string_field(&pending, "status"), Some("pending"));
        let review = string_field(&pending, "review").unwrap();
        assert_ne!(review, hex(&checked.request));
        let other = Fixture::new();
        let other_trust = PrivateDirectory::open(other.catalog.child(".agent-trust")).unwrap();
        let other_enrollment = signed_enrollment(&other, Fixture::trust(&other_trust, &scope));
        assert!(
            invoke(
                &other_enrollment.offer,
                &[("action", "monitor_update_open")]
            )
            .is_err()
        );
        replace(&trust, "sealed-update-identity", b"untrusted identity").unwrap();
        assert!(approve(review, PASSWORD).is_err());
        replace(&trust, "sealed-update-identity", &sealed).unwrap();
        let replacement = signed((0, old), new, time, time + 900, 3);
        publish(&replacement).unwrap();
        assert!(approve(review, PASSWORD).is_err());
        // The outstanding review stays fixed until its own expiry.
        assert!(open().is_err());
        publish(&current).unwrap();
        assert!(approve(&hex(&checked.request), PASSWORD).is_err());
        assert!(approve(review, "incorrect fixture passphrase").is_err());
        for key in ["local-signing.key", "local-recipient.key"] {
            retain(&trust, key, b"unexpected raw identity").unwrap();
            assert!(open().is_err());
            fs::remove_file(trust.child(key)).unwrap();
        }
        let missing_return = exchange.child("held-return");
        fs::rename(&return_path, &missing_return).unwrap();
        assert!(approve(review, PASSWORD).is_err());
        assert!(commit().is_err());
        fs::rename(&missing_return, &return_path).unwrap();
        let recovered = open().unwrap();
        assert_eq!(string_field(&recovered, "status"), Some("approved"));
        assert!(field(&recovered, "approval").is_none());
        assert!(approve(review, PASSWORD).is_err());
        let returned = fs::read(return_path.join(review)).unwrap();
        assert_eq!(open().unwrap(), recovered);
        assert_eq!(fs::read(return_path.join(review)).unwrap(), returned);
        assert_eq!(fs::read(control.child("selections")).unwrap(), b"");
        commit().unwrap();
        let committed = fs::read(control.child("selections")).unwrap();
        assert_eq!(committed.len(), update::COMMIT);
        commit().unwrap();
        assert_eq!(fs::read(control.child("selections")).unwrap(), committed);
        assert!(publish(&current).is_err());
        publish(&signed((1, new), later, time, time + 900, 4)).unwrap();
        assert_eq!(
            string_field(&open().unwrap(), "previousRevision"),
            Some("1")
        );
        for (name, contents) in journal {
            assert_eq!(fs::read(candidate.directory.child(name)).unwrap(), contents);
        }
    }

    #[test]
    fn platform_activation_requires_the_reviewed_scope() {
        let wallet = Fixture::new();
        let scopes = PrivateDirectory::open(wallet.catalog.child(".agent-trust")).unwrap();
        let scope = Fixture::trust(&scopes, &platform_scope(wallet.catalog.owner().max(1), 2));
        let request = wire::request(&scope, &RUNNER, now().unwrap()).unwrap();
        wallet.pair(&request).unwrap();
        create(&wallet, "", "");
        verify(&wallet, "m/44'/1'/0'");
        let allow = [("vault", PASSWORD), ("review", "no")];
        assert!(wallet.apply("monitor_enrollment_allow", &allow).is_err());
        let confirm = |scope: &str| {
            wallet.apply(
                "monitor_enrollment_allow",
                &[allow[0], allow[1], ("shared-scope", scope)],
            )
        };
        assert!(confirm(&hex(&wallet.scope)).is_err());
        let approved = confirm(&hex(&scope)).unwrap();
        assert!(approved.iter().any(|(key, _)| *key == "enrollmentCopy"));
        assert!(confirm(&hex(&scope)).is_err());
        let repeated = wallet.apply("monitor_enrollment_copy", &[]).unwrap();
        assert_eq!(
            approved.iter().find(|(key, _)| *key == "enrollmentCopy"),
            repeated.iter().find(|(key, _)| *key == "enrollmentCopy"),
        );
        // Model a cleared selection after enrollment. The durable
        // installation claim must survive that selection and a new request.
        fs::remove_file(wallet.catalog.child(".agent-enrollment").join("current")).unwrap();
        let new_request = wire::request(&scope, &RUNNER, now().unwrap()).unwrap();
        assert_eq!(
            wallet.pair(&new_request).unwrap_err(),
            "This platform installation already has a wallet binding. Open its original wallet.",
        );
        let journal = wallet.catalog.child(".agent-enrollment");
        assert!(!journal.join(hex(&sha256(&new_request))).exists());
        assert!(!journal.join("current").exists());
        wallet.pair(&request).unwrap();
        let reopened = wallet.apply("monitor_enrollment_copy", &[]).unwrap();
        assert_eq!(
            reopened.iter().find(|(key, _)| *key == "enrollmentCopy"),
            approved.iter().find(|(key, _)| *key == "enrollmentCopy"),
        );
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
        let conflict = wire::request(&other, &RUNNER, current).unwrap();
        assert!(wallet.pair(&conflict).is_err());
        let journal_path = wallet.catalog.child(".agent-enrollment");
        assert!(!journal_path.join(hex(&sha256(&conflict))).exists());
        assert_eq!(
            fs::read(journal_path.join("current")).unwrap(),
            sha256(&old)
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
