use super::*;

#[test]
fn browser_reopens_a_legacy_vault_with_exact_raw_bytes() {
    const RAW: &[u8] = b"synthetic-raw-vault\r\n\xff\x80\0public";
    let wallets = Wallets::new();
    let path = wallets.path(ALPHA);
    let mut init = setup("init", &path);
    init.args(["--profile", "chipnet"]);
    let initialized = protected(init, RAW);
    assert!(initialized.status.success());
    let snapshot = path.join("wallet/wallet.oliv");
    let before = fs::read(&snapshot).unwrap();

    let browser = Browser::open(&wallets.0);
    let chooser = browser.get(&browser.address.to_string());
    assert!(chooser.contains(r#"name="vault" type="password""#));
    assert!(chooser.contains(r#"<option value="single-line">Single-line text</option><option value="raw-hex">Raw bytes hex</option>"#));
    let encoded = hex(RAW);
    let uppercase = encoded.to_ascii_uppercase();
    let assert_redacted = |page: &str| {
        assert!(!page.contains(&encoded));
        assert!(!page.contains(&uppercase));
        assert!(!page.contains("synthetic-raw-vault"));
        assert!(
            !page
                .as_bytes()
                .windows(RAW.len())
                .any(|window| window == RAW)
        );
    };

    let wrong = browser.post(
        csrf(&chooser),
        "open",
        &[("name", ALPHA), ("vault", &encoded)],
    );
    assert_redacted(&wrong);
    assert!(wrong.contains("Could not unlock the selected wallet"));
    assert!(!path.join("wallet/owner.sock").exists());
    assert_eq!(fs::read(snapshot).unwrap(), before);

    let opened = browser.post(
        csrf(&wrong),
        "open",
        &[
            ("name", ALPHA),
            ("vault", &uppercase),
            ("vault-format", "raw-hex"),
        ],
    );
    dashboard(&opened, ALPHA);
    assert_redacted(&opened);
    assert_eq!(
        owner(&path, Profile::Chipnet).process_state,
        ProcessState::Unlocked
    );

    let refused = browser.post(csrf(&opened), "backup", &[("vault", &encoded)]);
    assert!(refused.contains("Could not verify the vault"));
    assert!(!refused.contains("<h2>Recovery backup</h2>"));
    assert_redacted(&refused);
    let backup = browser.post(
        csrf(&refused),
        "backup",
        &[("vault", &encoded), ("vault-format", "raw-hex")],
    );
    assert!(backup.contains("<h2>Recovery backup</h2>"));
    assert_redacted(&backup);

    let locked = browser.post(csrf(&opened), "lock", &[]);
    let create = |confirmation: &str| {
        browser.post(
            csrf(&locked),
            "create",
            &[
                ("name", BRAVO),
                ("network", "chipnet"),
                ("vault", &encoded),
                ("vault-format", "raw-hex"),
                ("vault-confirm", confirmation),
            ],
        )
    };
    let refused = create(&(encoded.clone() + "00"));
    assert!(refused.contains("The vault passphrases did not match."));
    assert_redacted(&refused);
    assert!(!wallets.path(BRAVO).exists());
    let created = create(&uppercase);
    dashboard(&created, BRAVO);
    assert_redacted(&created);
    browser.close(csrf(&created));
    wallets.stop(ALPHA);
    wallets.stop(BRAVO);
}
