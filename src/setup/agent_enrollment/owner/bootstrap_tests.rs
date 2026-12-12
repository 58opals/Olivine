use super::{bootstrap::Bootstrap, *};
use crate::{
    backup_handoff::monitor::delegated_offer,
    setup::agent_enrollment::{tests::platform_scope, update},
    test_fixture::ScratchDirectory,
    wallet::monitor::{Account, GrantStatus, Permissions},
};
use std::{
    fs,
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::Path,
    thread,
};

const VAULT_FIXTURE: &str = "isolated first enrollment test vault";
const RUNNER: [u8; 32] = [7; 32];
const RECIPIENT: [u8; 32] = [8; 32];

fn installed_write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

fn form(action: &str, values: &[(&str, &str)]) -> ProtectedForm {
    let mut fields = vec![("action", string(action))];
    fields.extend(values.iter().map(|&(key, value)| (key, string(value))));
    ProtectedForm::take_json(&mut object(fields)).unwrap()
}

#[test]
fn protected_first_enrollment_creates_only_vault_sealed_keys_and_can_review_an_update() {
    let scratch = ScratchDirectory::new("first-protected-owner");
    let root = PrivateDirectory::create(scratch.path("owner")).unwrap();
    let enrollment = PrivateDirectory::create(scratch.path("owner-enrollment")).unwrap();
    let owner = root.owner();
    assert_ne!(owner, 0);
    let client = owner + 2;
    let roles = [owner.to_be_bytes(), client.to_be_bytes()];
    installed_write(&enrollment.child("roles"), roles.as_flattened());
    let Value::Object(mut template) =
        json::parse(&platform_scope(owner + 1, 2), json::Limits::WIRE).unwrap()
    else {
        unreachable!()
    };
    for (name, value) in &mut template {
        if matches!(name.as_str(), "mac_signing" | "mac_recipient") {
            *value = string("");
        }
    }
    let template = json::encode(&Value::Object(template), json::Limits::WIRE).unwrap();
    installed_write(&enrollment.child("scope-template"), &template);
    let open = || Bootstrap::open(enrollment.path().into(), owner);
    let time = now().unwrap();
    let with_channel = |action: &dyn Fn(&Bootstrap) -> Result<()>| {
        let controller = open().unwrap();
        let mut owner = open().unwrap();
        let (parent, child) = UnixStream::pair().unwrap();
        owner.channel = Some(child);
        thread::scope(|scope| {
            let worker = scope.spawn(|| super::launch::serve(parent, &controller));
            let result = action(&owner);
            drop(owner);
            worker.join().unwrap().unwrap();
            result
        })
    };
    let apply = |action, values: &[(&str, &str)]| {
        with_channel(&|owner| {
            // Each command starts with an empty in-memory owner session.
            Session::default().apply_with_bootstrap(
                &root,
                action,
                &form(action, values),
                time,
                Some(owner),
            )
        })
    };
    let prepare = |phrase| {
        apply(
            "monitor_enrollment_identity",
            &[("vault", phrase), ("confirm-vault", phrase)],
        )
    };
    let poll = || apply("monitor_enrollment_start", &[]);
    let scope_path = enrollment.child("accepted-scope");
    assert!(
        Session::default()
            .apply_with_bootstrap(
                &root,
                "monitor_enrollment_identity",
                &form(
                    "monitor_enrollment_identity",
                    &[("vault", VAULT_FIXTURE), ("confirm-vault", VAULT_FIXTURE)]
                ),
                time,
                Some(&open().unwrap())
            )
            .is_err()
    );
    assert!(!scope_path.exists());
    installed_write(&scope_path, b"an unrelated prior result");
    assert!(prepare(VAULT_FIXTURE).is_err());
    let draft_path = root.child(".protected-enrollment").join("draft-identity");
    let draft = fs::read(&draft_path).unwrap();
    assert_eq!(fs::read(&scope_path).unwrap(), b"an unrelated prior result");
    fs::remove_file(&scope_path).unwrap();
    assert!(prepare("wrong synthetic passphrase").is_err());
    assert!(poll().is_err());
    prepare(VAULT_FIXTURE).unwrap();
    let scope = fs::read(&scope_path).unwrap();
    assert_eq!(fs::read(&draft_path).unwrap(), draft);
    assert!(Pending::load(&root).unwrap().is_none());
    let scope_id = sha256(&scope);
    let request = wire::request(&scope_id, &RUNNER, time).unwrap();
    installed_write(
        &enrollment.child("request"),
        &wire::request(&scope_id, &[29; 32], time).unwrap(),
    );
    assert!(poll().is_err());
    assert!(Pending::load(&root).unwrap().is_none());
    installed_write(&enrollment.child("request"), &request);
    assert!(
        apply(
            "monitor_enrollment_pair",
            &[("record", &wire::text(&request))]
        )
        .is_err()
    );
    poll().unwrap();
    let pending = Pending::load(&root).unwrap().unwrap();
    let request_id = pending.request;
    assert_eq!(request_id, sha256(&request));
    assert!(pending.protected().unwrap());
    for key in ["local-signing.key", "local-recipient.key"] {
        assert!(!pending.trust_directory.present(key).unwrap());
    }

    let create = |phrase| {
        apply(
            "monitor_enrollment_create",
            &[
                ("name", "Fictional Owner"),
                ("platform", ""),
                ("vault", phrase),
                ("confirm-vault", phrase),
                ("seed-passphrase", ""),
                ("confirm-seed-passphrase", ""),
                ("path", "m/44'/1'/8'"),
            ],
        )
    };
    assert!(create("wrong synthetic passphrase").is_err());
    create(VAULT_FIXTURE).unwrap();
    let backup = pending.backup().unwrap();
    let proof_words = backup
        .open(Profile::Chipnet, VAULT_FIXTURE.as_bytes())
        .unwrap()
        .mnemonic()
        .unwrap();
    let words = std::str::from_utf8(proof_words.as_bytes())
        .unwrap()
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    for key in ["local-signing.key", "local-recipient.key"] {
        retain(&pending.trust_directory, key, b"unexpected raw identity").unwrap();
        assert!(poll().is_err());
        fs::remove_file(pending.trust_directory.child(key)).unwrap();
    }
    apply(
        "monitor_enrollment_verify",
        &[
            ("vault", VAULT_FIXTURE),
            ("word4", words[3]),
            ("word11", words[10]),
            ("word19", words[18]),
        ],
    )
    .unwrap();
    let mut changed = template.clone();
    changed.push(b' ');
    installed_write(&enrollment.child("scope-template"), &changed);
    let allow = || {
        apply(
            "monitor_enrollment_allow",
            &[
                ("vault", VAULT_FIXTURE),
                ("review", "no"),
                ("shared-scope", &hex(&scope_id)),
            ],
        )
    };
    assert!(allow().is_err());
    installed_write(&enrollment.child("scope-template"), &template);

    let activation_path = enrollment.child("accepted-activation");
    installed_write(&activation_path, b"an unrelated prior result");
    assert!(allow().is_err());
    let retained = read(&pending.directory, ACTIVATION, wire::MAX_RECORD + 1)
        .unwrap()
        .unwrap();
    assert_eq!(
        fs::read(&activation_path).unwrap(),
        b"an unrelated prior result"
    );
    fs::remove_file(&activation_path).unwrap();
    poll().unwrap();
    let activation = fs::read(&activation_path).unwrap();
    assert_eq!(activation, retained[1..]);
    assert!(allow().is_err());
    assert!(apply("monitor_enrollment_copy", &[]).is_err());
    let expired = time + 86_400;
    assert!(
        wire::verify_request(
            &request,
            &scope_id,
            &pending.trust.runner_signing,
            expired,
            false
        )
        .is_err()
    );
    assert_eq!(
        wire::verify_request(
            &request,
            &scope_id,
            &pending.trust.runner_signing,
            expired,
            true
        ),
        Ok(request_id)
    );
    let late = wire::request(&scope_id, &RUNNER, expired).unwrap();
    installed_write(&enrollment.child("request"), &late);
    assert_eq!(
        with_channel(&|bootstrap| bootstrap.poll(&root, expired)),
        Err(bootstrap::AFTER_DEADLINE)
    );
    assert_eq!(Pending::load(&root).unwrap().unwrap().request, request_id);
    assert!(!root.child(JOURNAL).join(hex(&sha256(&late))).exists());
    assert_eq!(fs::read(&activation_path).unwrap(), activation);
    installed_write(&enrollment.child("request"), &request);
    let proof = wire::open(
        wire::ACTIVATION,
        request_id,
        &activation,
        &pending.trust.mac_signing,
        &RECIPIENT,
    )
    .unwrap();
    let reservation = &backup.reservation;
    let [wallet_id, generation, account_id] = reservation.ids;
    let operation = [23; 16];
    let account = Account {
        wallet_id,
        generation,
        account_id,
        operation_id: operation,
        child_index: 0,
        address_hash: reservation.receive,
        path: reservation.path.clone(),
        key: PublicKey::new(reservation.public, reservation.chain_code).unwrap(),
        history_start: Some(Profile::Chipnet.checkpoint_height()),
        birth: None,
        principal: Some([24; 16]),
        permissions: Some(Permissions {
            reported_at: time,
            policy: crate::authority::Policy::Autonomous,
            status: GrantStatus::Active,
            capabilities: crate::setup::connection::Scope::Payments.capabilities(),
            review: Some(ReviewPreference::Default),
        }),
    };
    let offer = delegated_offer(
        Secret::from_bytes(RUNNER),
        Profile::Chipnet,
        &pending.trust.installation,
        &pending.trust.client,
        &account,
    )
    .unwrap();
    let mut reply = proof.0[..32].to_vec();
    reply.extend_from_slice(&[25; 32]);
    reply.extend_from_slice(&time.to_be_bytes());
    reply.extend_from_slice(&Profile::Chipnet.checkpoint_height().to_be_bytes());
    reply.extend_from_slice(&[26; 32]);
    reply.push(80);
    let initial = [&[27; 32][..], &operation, &[28; 32]].concat();
    reply.extend_from_slice(&initial);
    reply.extend_from_slice(offer.bytes());
    let signed = |recipient: &[u8; 32]| {
        wire::seal(wire::REPLY, sha256(&activation), &reply, &RUNNER, recipient).unwrap()
    };
    let finish = |phrase| apply("monitor_enrollment_finish", &[("vault", phrase)]);
    installed_write(
        &enrollment.child("reply"),
        &signed(&hpke::public_key(&[29; 32])),
    );
    assert!(finish(VAULT_FIXTURE).is_err());
    installed_write(
        &enrollment.child("reply"),
        &signed(&pending.trust.mac_recipient),
    );
    assert!(finish("wrong synthetic passphrase").is_err());
    assert!(!pending.directory.present(PROTECTED_REPLY).unwrap());
    assert!(finish(VAULT_FIXTURE).is_err());
    let mut binding = b"OLB2".to_vec();
    binding.extend_from_slice([scope_id, sha256(&activation), sha256(&initial)].as_flattened());
    binding.extend_from_slice(reservation.ids.as_flattened());
    let binding_path = enrollment.child("runner-binding");
    installed_write(
        &binding_path,
        &wire::signed(binding.clone(), &[29; 32]).unwrap(),
    );
    assert!(finish(VAULT_FIXTURE).is_err());
    installed_write(&binding_path, &wire::signed(binding, &RUNNER).unwrap());
    finish(VAULT_FIXTURE).unwrap();
    let pin = fs::read(enrollment.child("accepted-identity")).unwrap();
    let sealed = fs::read(pending.trust_directory.child(update_delivery::IDENTITY)).unwrap();
    assert_eq!(pin.len(), 128);
    assert_eq!(pin[96..], sha256(&sealed));
    let verified = pending.retained_reply().unwrap().unwrap();
    assert_eq!(verified.offer.bytes(), offer.bytes());
    let binding = runner::binding_digest(
        scope_id,
        verified.activation,
        verified.session_binding,
        reservation.ids,
    );
    assert_eq!(pin[64..96], binding);

    let mut reopened = Session::default();
    assert!(
        reopened
            .candidate_with_bootstrap(&root, Some(time), || Ok(None))
            .unwrap()
            .is_none()
    );
    let candidate = reopened
        .candidate_with_bootstrap(&root, Some(time), || open().map(Some))
        .unwrap()
        .unwrap();
    let monitors = PrivateDirectory::create(root.child(".monitors")).unwrap();
    let monitor = PrivateDirectory::create(monitors.child(&candidate.id)).unwrap();
    let profile = json::encode(
        &object([
            ("source", string(hex(&offer.source_pin))),
            ("peer", string("")),
            ("offer", string(hex(offer.bytes()))),
        ]),
        json::Limits::WIRE,
    )
    .unwrap();
    retain(&monitor, "profile", &profile).unwrap();
    assert!(reopened.complete(&candidate, time).unwrap());
    assert!(
        Session::default()
            .candidate_with_bootstrap(&root, Some(time), || Ok(None))
            .unwrap()
            .is_none()
    );
    assert_eq!(pending.backup().unwrap().reservation.ids, reservation.ids);

    let exchange = PrivateDirectory::create(scratch.path("owner-update")).unwrap();
    let outbox = PrivateDirectory::create(exchange.child("return")).unwrap();
    installed_write(
        &exchange.child("pins"),
        &[pin.as_slice(), roles.as_flattened()].concat(),
    );
    let mut proposal = b"OLUP".to_vec();
    proposal.extend_from_slice([request_id, scope_id, binding].as_flattened());
    update::Transition {
        previous: 0,
        old: pending.trust.launcher,
        revision: 1,
        new: [31; 32],
    }
    .append(&mut proposal);
    proposal.extend_from_slice(&time.to_be_bytes());
    proposal.extend_from_slice(&(time + 900).to_be_bytes());
    proposal.extend_from_slice(&[32; 32]);
    let signed = wire::signed(proposal, &crate::setup::agent_enrollment::tests::ACCESS).unwrap();
    installed_write(&exchange.child("proposal"), &signed);
    let delivery = UpdateDelivery::fixture(exchange.path().into(), owner);
    let reviewed =
        apply_delivered_update(&root, &offer, &delivery, &form("monitor_update_open", &[]))
            .unwrap();
    let review = string_field(&reviewed, "review").unwrap();
    let approved = apply_delivered_update(
        &root,
        &offer,
        &delivery,
        &form(
            "monitor_update_approve",
            &[
                ("automatic", "yes"),
                ("approve", "yes"),
                ("vault", VAULT_FIXTURE),
                ("enrollment", &hex(&request_id)),
                ("review", review),
            ],
        ),
    )
    .unwrap();
    assert_eq!(string_field(&approved, "status"), Some("approved"));
    assert!(field(&approved, "approval").is_none());
    let returned = fs::read_to_string(outbox.child(review)).unwrap();
    let (_, approval) = returned.split_once('\n').unwrap();
    update::Proposal::verify(
        &signed,
        &pending.trust,
        update::Binding {
            enrollment: request_id,
            digest: binding,
        },
    )
    .unwrap()
    .verify_approval(&wire::parse_text(approval).unwrap(), &pending.trust)
    .unwrap();
}
