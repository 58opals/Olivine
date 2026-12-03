use super::*;
use std::os::unix::{fs::FileTypeExt, net::SocketAddr as UnixSocketAddr};

#[test]
fn native_wallet_pipe_opens_locks_and_retires_on_eof() {
    let wallets = Wallets::new();
    let path = wallets.path(ALPHA);
    with_app_session(&wallets.0, |request| {
        let chooser = r#"{"action":"snapshot"}"#;
        assert_eq!(request(chooser), r#"{"names":[],"messages":[]}"#);
        let invalid = request(r#"{"action":"create","name":7}"#);
        assert!(invalid.contains(r#""error":"The wallet form could not be verified."#));
        assert!(!path.exists());

        let create = format!(
            r#"{{"action":"create","name":"{ALPHA}","network":"chipnet","vault":"{ALPHA_VAULT}","vault-confirm":"{ALPHA_VAULT}","connection":"offline"}}"#
        );
        let opened = request(&create);
        assert!(opened.contains(r#""wallet":{"#) && opened.contains(r#""payment":{"#));
        assert!(opened.contains(r#""name":"alpha""#) && opened.contains(r#""isOffline":true"#));
        assert!(!opened.contains(r#""error":"#));
        assert_eq!(
            owner(&path, Profile::Chipnet).process_state,
            ProcessState::Unlocked
        );

        let rejected = request(r#"{"action":"lock","csrf":"injected"}"#);
        assert!(rejected.contains(r#""error":"#));
        assert_eq!(
            owner(&path, Profile::Chipnet).process_state,
            ProcessState::Unlocked
        );
        let backup = request(&format!(r#"{{"action":"backup","vault":"{ALPHA_VAULT}"}}"#));
        assert!(
            backup.contains(r#""backup":{"words":"#)
                && backup.contains(r#""seedPassphrase":false"#)
        );
        assert!(!request(chooser).contains(r#""backup":"#));

        let locked = request(r#"{"action":"lock"}"#);
        assert_eq!(locked, r#"{"names":["alpha"],"messages":[]}"#);
        assert_eq!(
            owner(&path, Profile::Chipnet).process_state,
            ProcessState::Locked
        );
        let refused =
            request(r#"{"action":"open","name":"alpha","vault":"synthetic-wrong-vault"}"#);
        assert!(refused.contains("Could not unlock the selected wallet"));
        assert!(!refused.contains("synthetic-wrong-vault"));
        let reopened = request(&format!(
            r#"{{"action":"open","name":"{ALPHA}","vault":"{ALPHA_VAULT}"}}"#
        ));
        assert!(reopened.contains(r#""wallet":{"#) && !reopened.contains(r#""error":"#));
        assert_eq!(
            owner(&path, Profile::Chipnet).process_state,
            ProcessState::Unlocked
        );
    });
    assert_eq!(
        owner(&path, Profile::Chipnet).process_state,
        ProcessState::Locked
    );
    wallets.stop(ALPHA);
}

#[test]
fn native_wallet_pipe_reopens_a_max_length_name_in_a_long_catalog() {
    let wallets = Wallets::new();
    let catalog = wallets.private_directory(&format!("catalog-{}", "x".repeat(64)));
    let name = "w".repeat(64);
    let path = catalog.join(&name);
    let sockets = [
        path.join("wallet/owner.sock"),
        path.join("wallet/agent.sock"),
    ];
    assert!(
        sockets
            .iter()
            .all(|socket| UnixSocketAddr::from_pathname(socket).is_err())
    );
    let authority = LongWalletAuthority(&path);
    let stop = || {
        let stopped = authority.stop().unwrap();
        assert!(stopped.status.success());
        let deadline = Instant::now() + TIMEOUT;
        while sockets.iter().any(|socket| socket.exists()) {
            assert!(
                Instant::now() < deadline,
                "long wallet sockets did not retire"
            );
            thread::sleep(Duration::from_millis(20));
        }
    };

    let chooser = r#"{"action":"snapshot"}"#;
    let selected = format!(r#""name":"{name}""#);
    let persisted = format!(r#"{{"names":["{name}"],"messages":[]}}"#);
    let assert_open = |reply: String| {
        assert!(
            reply.contains(r#""wallet":{"#) && reply.contains(&selected),
            "{reply}"
        );
        assert!(reply.contains(r#""isOffline":true"#) && !reply.contains(r#""error":"#));
        for socket in &sockets {
            assert!(
                fs::symlink_metadata(socket).is_ok_and(|meta| meta.file_type().is_socket()),
                "expected Unix socket at {}",
                socket.display()
            );
        }
    };
    with_app_session(&catalog, |request| {
        assert_eq!(request(chooser), r#"{"names":[],"messages":[]}"#);
        assert_open(request(&format!(
            r#"{{"action":"create","name":"{name}","network":"chipnet","vault":"{ALPHA_VAULT}","vault-confirm":"{ALPHA_VAULT}","connection":"offline"}}"#
        )));
    });
    stop();

    with_app_session(&catalog, |request| {
        assert_eq!(request(chooser), persisted);
        let wrong_vault = "synthetic-wrong-vault";
        let refused = request(&format!(
            r#"{{"action":"open","name":"{name}","vault":"{wrong_vault}"}}"#
        ));
        assert!(refused.contains("Could not unlock the selected wallet"));
        assert!(!refused.contains(wrong_vault) && !refused.contains(r#""wallet":{"#));
        assert_eq!(request(chooser), persisted);
        assert_open(request(&format!(
            r#"{{"action":"open","name":"{name}","vault":"{ALPHA_VAULT}"}}"#
        )));
    });
    stop();
}

struct LongWalletAuthority<'a>(&'a Path);

impl LongWalletAuthority<'_> {
    fn stop(&self) -> io::Result<Output> {
        setup("stop", self.0)
            .current_dir(self.0.parent().unwrap())
            .output()
    }
}

impl Drop for LongWalletAuthority<'_> {
    fn drop(&mut self) {
        if self.0.join("wallet/owner.sock").exists() {
            let _ = self.stop();
        }
    }
}

fn with_app_session(catalog: &Path, run: impl FnOnce(&mut dyn FnMut(&str) -> String)) {
    let child = setup("wallet", catalog)
        .arg("--app-session")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut process = SessionProcess(Some(child));
    let child = process.0.as_mut().unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let (send, receive) = mpsc::sync_channel(1);
    let reader = thread::spawn(move || {
        let mut prefix = [0; 4];
        while output.read_exact(&mut prefix).is_ok() {
            let length = u32::from_le_bytes(prefix) as usize;
            assert!((1..=128 * 1024).contains(&length));
            let mut frame = vec![0; length];
            output.read_exact(&mut frame).unwrap();
            if send.send(String::from_utf8(frame).unwrap()).is_err() {
                return;
            }
        }
    });

    let mut request = |text: &str| {
        input.write_all(&(text.len() as u32).to_le_bytes()).unwrap();
        input.write_all(text.as_bytes()).unwrap();
        let reply = receive.recv_timeout(TIMEOUT).expect("native wallet reply");
        assert!(!reply.contains(ALPHA_VAULT));
        if !reply.contains(r#""backup":{"#) {
            assert_private(&reply);
        }
        reply
    };
    run(&mut request);
    drop(input);
    let deadline = Instant::now() + TIMEOUT;
    while process.0.as_mut().unwrap().try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "native wallet did not exit on EOF"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let exited = process.0.take().unwrap().wait_with_output().unwrap();
    assert!(exited.status.success() && exited.stderr.is_empty());
    reader.join().unwrap();
}
