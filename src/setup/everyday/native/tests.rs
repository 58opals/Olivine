use super::*;
use crate::{
    authority::Policy,
    backup_handoff::monitor::local_offer,
    bip32::{AccountPath, Seed},
    bip39::{self, Entropy},
    cashaddr::hash160,
    contextual::Profile,
    setup::Layout,
    test_fixture::ScratchDirectory,
    wallet::{
        Secret, Wallet,
        monitor::{Account, GrantStatus, Permissions},
    },
    wallet_state::hex,
};
use std::path::Path;

#[test]
fn local_words_restore_keeps_the_monitor_and_creates_a_locked_grant_free_wallet() {
    let scratch = ScratchDirectory::in_parent(Path::new("/private/tmp"), "monitor-recovery");
    let mut session = Session::open(Some(scratch.0.clone().into_os_string())).unwrap();
    let mut monitors = monitor::Session::new(false);
    let mut local = onboarding::Session::default();
    let profile = Profile::Mainnet;
    let path: AccountPath = "m/44'/145'/7'".parse().unwrap();
    let entropy = Entropy::from_slice(&[11; 16]).unwrap();
    let words = bip39::mnemonic_from_entropy(&entropy);
    let words = std::str::from_utf8(words.as_bytes()).unwrap();
    let mut seed = Seed::configured_mnemonic(entropy, "é", path.clone());
    let (_, public) = seed.public_account(false).unwrap();
    let hash = hash160(&public.child(0).unwrap().child(0).unwrap().public_key());
    let account = Account {
        wallet_id: [1; 16],
        account_id: [2; 16],
        generation: [3; 16],
        operation_id: [4; 16],
        child_index: 0,
        address_hash: hash,
        path,
        key: public,
        history_start: None,
        birth: None,
        principal: Some([5; 16]),
        permissions: Some(Permissions {
            reported_at: 1,
            policy: Policy::Autonomous,
            status: GrantStatus::Active,
            capabilities: 5,
            review: None,
        }),
    };
    let offer = local_offer(Secret::from_bytes([6; 32]), profile, "mcp", &account, 1).unwrap();
    install_local_monitor(&session.root, offer).unwrap();
    let name = format!("local-{}", hex(&account.wallet_id));
    let run = |session: &mut Session,
               monitors: &mut monitor::Session,
               local: &mut onboarding::Session,
               fields: &[(&str, &str)],
               protected| {
        let frame = ProtectedBytes(
            json::encode(
                &object(fields.iter().map(|(key, value)| (*key, string(*value)))),
                Limits::WIRE,
            )
            .unwrap(),
        );
        apply(
            session,
            monitors,
            local,
            &frame.0,
            &mut ActionResult::default(),
            protected,
        )
    };
    run(
        &mut session,
        &mut monitors,
        &mut local,
        &[("action", "monitor_open"), ("name", &name)],
        false,
    )
    .unwrap();
    let phrase = "disposable restored wallet vault";
    let mut fields = [
        ("action", "monitor_local_recovery_verify"),
        ("monitor", name.as_str()),
        ("source", "words"),
        ("words", words),
        ("seed-passphrase", "e\u{301}"),
        ("name", "restored"),
        ("new-vault", phrase),
        ("new-vault-confirm", phrase),
    ];
    assert_eq!(
        run(&mut session, &mut monitors, &mut local, &fields[..5], true),
        Err(FORM)
    );
    run(&mut session, &mut monitors, &mut local, &fields[..5], false).unwrap();
    let reply = snapshot(
        &session,
        &mut monitors,
        &mut local,
        ActionResult::default(),
        None,
    );
    assert!(field(&reply, "recoveryProof").is_none());
    assert!(field(&reply, "backup").is_none());
    assert!(field(&reply, "messages").is_some_and(|messages| {
        matches!(messages, Value::Array(entries) if !entries.is_empty())
    }));

    let gate = local_receive_gate(
        scratch.0.clone(),
        profile,
        [account.wallet_id, account.generation, account.account_id],
        account.operation_id,
        account.principal.unwrap(),
    );
    let action = [
        ("action", "monitor_retire"),
        ("monitor", name.as_str()),
        ("confirm", "yes"),
    ];
    assert!(gate());
    assert_eq!(
        run(&mut session, &mut monitors, &mut local, &action[..2], false),
        Err(FORM)
    );
    assert_eq!(
        run(&mut session, &mut monitors, &mut local, &action, true),
        Err(FORM)
    );
    assert!(gate());
    run(&mut session, &mut monitors, &mut local, &action, false).unwrap();
    assert!(!gate());
    drop(monitors);
    let mut monitors = monitor::Session::new(false);
    run(
        &mut session,
        &mut monitors,
        &mut local,
        &[("action", "monitor_open"), ("name", &name)],
        false,
    )
    .unwrap();
    let reopened = snapshot(
        &session,
        &mut monitors,
        &mut local,
        ActionResult::default(),
        None,
    );
    let monitor = field(&reopened, "monitor").unwrap();
    assert_eq!(field(monitor, "retirement"), Some(&string("retired")));
    assert_eq!(field(monitor, "localAccess"), Some(&string("lastReported")));

    fields[0].1 = "monitor_local_recovery_restore";
    fields[1].1 = "unrelated";
    assert!(run(&mut session, &mut monitors, &mut local, &fields, false).is_err());
    fields[1].1 = &name;
    fields[4].1 = "";
    assert!(run(&mut session, &mut monitors, &mut local, &fields, false).is_err());
    let restored = session.root.child("restored");
    assert!(!restored.exists());
    fields[4].1 = "e\u{301}";
    run(&mut session, &mut monitors, &mut local, &fields, false).unwrap();
    assert!(run(&mut session, &mut monitors, &mut local, &fields, false).is_err());
    assert!(monitors.is_open());
    let layout = Layout::open(restored).unwrap();
    assert!(layout.endpoints_absent());
    let wallet = Wallet::open(&layout.wallet(), profile).unwrap();
    assert!(wallet.is_locked());
    wallet
        .verify_words_receive_address(phrase.as_bytes(), profile, 0, &hash, &seed)
        .unwrap();
    seed.clear();
    drop(wallet);
    // The existing Recover Wallet Funds flow authenticates only a restricted
    // source containing no installation records or grants.
    Wallet::authenticate_sweep_wallet(&layout.wallet(), phrase.as_bytes(), true).unwrap();
}
