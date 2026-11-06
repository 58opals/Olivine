//! Actual creator/public restart compositions over independent exposed packages.
//! Hidden-state/seed/watch-policy correctness retains authenticated SDK conformance.
use super::*;
#[path = "recover_cases.rs"]
#[allow(
    dead_code,
    reason = "The library parity test checks every carrier field; executable tests use observable projections."
)]
pub(super) mod cases;
use super::initialize::{Store, Temporary, control};

const RECOVERED: &[u8] = b"{\"ok\":true,\"data\":{\"recovered\":true}}\n";
const USAGE: &[u8] = b"invalid runtime arguments; use 'olivine runtime --help'\n";

fn arguments(state: &Path, package: &Path, profile: &str) -> Vec<OsString> {
    vec![
        "runtime".into(),
        "recover".into(),
        "--profile".into(),
        profile.into(),
        "--state-dir".into(),
        state.as_os_str().to_owned(),
        "--recovery-package".into(),
        package.as_os_str().to_owned(),
    ]
}
fn feed(process: &mut Process, material: &[u8]) {
    process
        .child
        .stdin
        .take()
        .unwrap()
        .write_all(material)
        .unwrap();
}
fn recover(state: &Path, package: &Path, case: &cases::StateCase, new: &[u8]) -> Output {
    let mut cmd = command(&arguments(state, package, case.profile));
    cmd.stdin(Stdio::piped());
    let mut process = Process::spawn(cmd);
    feed(&mut process, &cases::pair(&case.recovery_phrase, new));
    process.finish()
}

#[test]
fn recover_executable_argv_and_pair_denials_precede_package_and_target_work() {
    let root = Temporary::new();
    let target = root.0.join("new");
    let package = root.0.join("package");
    let selected = cases::state_cases();
    private_file(&package, &selected[0].package);
    let before = export::tree(&root.0);
    let mut counts = [0; 3];
    for case in cases::cases() {
        let args = case
            .arguments
            .iter()
            .map(|a| match a.as_slice() {
                b"$STATE" => target.as_os_str().to_owned(),
                b"$PACKAGE" => package.as_os_str().to_owned(),
                b"$STATE-\xff" => root
                    .0
                    .join(OsString::from_vec(b"state-\xff".to_vec()))
                    .into_os_string(),
                b"$PACKAGE-\xff" => root
                    .0
                    .join(OsString::from_vec(b"package-\xff".to_vec()))
                    .into_os_string(),
                _ => OsString::from_vec(a.clone()),
            })
            .collect::<Vec<_>>();
        let mut cmd = command(&args);
        if case.parse_expected != "recover" {
            cmd.stdin(Stdio::piped());
        }
        let output = Process::spawn(cmd).finish();
        match case.parse_expected {
            "recover" => {
                assert_output(output, 1, UNAVAILABLE, b"", &case.id);
                counts[0] += 1;
            }
            "help" => {
                let help =
                    super::inspect::cases::recover_help(&case.id, &case.arguments, cases::HELP);
                assert_output(output, 0, &help, b"", &case.id);
                counts[1] += 1;
            }
            "usage2" => {
                assert_output(output, 2, b"", USAGE, &case.id);
                counts[2] += 1;
            }
            _ => panic!("closed fixture case"),
        }
        assert_eq!(
            export::tree(&root.0),
            before,
            "{} preserves selected nodes",
            case.id
        );
        assert!(!target.exists());
    }
    assert_eq!(counts, [5, 1, 40]);
    let args = arguments(&target, &package, "mainnet");
    let mut regular = command(&args);
    regular.stdin(Stdio::from(fs::File::open(&package).unwrap()));
    assert_output(
        Process::spawn(regular).finish(),
        1,
        UNAVAILABLE,
        b"",
        "regular input is not FIFO",
    );
    for frame in [
        Vec::new(),
        vec![0x10],
        cases::pair(&[0x41; 15], &[0x42; 16]),
        {
            let mut frame = cases::pair(&[0x41; 1024], &[0x42; 1024]);
            frame.push(0);
            frame
        },
    ] {
        let mut cmd = command(&args);
        cmd.stdin(Stdio::piped());
        let mut process = Process::spawn(cmd);
        process
            .child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(&frame)
            .unwrap();
        if frame.len() <= 2052 {
            drop(process.child.stdin.take());
        }
        assert_output(
            process.finish(),
            1,
            UNAVAILABLE,
            b"",
            "invalid pair before package",
        );
        assert_eq!(export::tree(&root.0), before);
        assert!(!target.exists());
    }
}

fn inspect(state: &Path, case: &cases::StateCase, new: &[u8]) {
    use olivine::wallet::{ChainAvailability, Wallet};
    let profile = if case.profile == "mainnet" {
        Profile::Mainnet
    } else {
        Profile::Chipnet
    };
    let mut wallet = Wallet::open(state, profile).unwrap();
    assert!(wallet.is_locked() && !wallet.durability_uncertain());
    assert!(wallet.unlock(&case.recovery_phrase).is_err());
    assert!(wallet.is_locked());
    wallet.unlock(new).unwrap();
    let info = wallet.info().unwrap();
    assert_eq!(info.wallet_id.as_slice(), bytes(case.wallet));
    assert_eq!(info.account_id.as_slice(), bytes(case.account));
    assert_eq!(info.sequence, case.result_sequence);
    assert_ne!(
        info.recovery_generation.as_slice(),
        bytes(case.source_generation)
    );
    assert_ne!(info.recovery_generation, [0; 16]);
    assert_ne!(info.recovery_generation, info.wallet_id);
    assert_ne!(info.recovery_generation, info.account_id);
    assert_eq!(
        (info.receive_next, info.change_next),
        (case.receive_next, case.change_next)
    );
    assert_eq!(
        (info.birthday_height, info.birthday_hash.as_slice()),
        (case.birthday_height, bytes(case.birthday_hash).as_slice())
    );
    assert_eq!(info.discovery_complete, case.discovery);
    assert!(info.restricted && !info.authority_history_complete && !info.scan_complete);
    assert_eq!(info.availability, ChainAvailability::Unavailable);
    assert!(
        wallet.scanned_utxos().unwrap().is_empty()
            && wallet.scanned_transactions().unwrap().is_empty()
    );
    let raw = fs::read(state.join("wallet.oliv")).unwrap();
    assert_eq!(
        u64::from_le_bytes(raw[104..112].try_into().unwrap()),
        case.result_sequence
    );
    assert_eq!(
        u32::from_le_bytes(raw[120..124].try_into().unwrap()),
        case.snapshot_schema
    );
    assert_ne!(&raw[64..80], &case.package[64..80]);
    assert_ne!(&raw[80..104], &case.package[80..104]);
    assert_eq!(
        fs::symlink_metadata(state).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    for file in ["wallet.oliv", "wallet.lock", "owner.bootstrap"] {
        let m = fs::symlink_metadata(state.join(file)).unwrap();
        assert!(m.is_file());
        assert_eq!(m.permissions().mode() & 0o7777, 0o600);
    }
    assert_eq!(fs::read(state.join("owner.bootstrap")).unwrap().len(), 32);
    // Authenticated SDK projections are distinct from independent full-State
    // expectations. No seed/policy/watch getter or ciphertext golden is added.
}

fn lifecycle(state: &Path, case: &cases::StateCase, new: &[u8]) {
    let profile = if case.profile == "mainnet" {
        Profile::Mainnet
    } else {
        Profile::Chipnet
    };
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let store = Store {
        state,
        profile,
        peer,
    };
    let raw = fs::read(state.join("wallet.oliv")).unwrap();
    for restart in 0..2 {
        let server = store.start();
        let locked = control(
            store.owner(None, "get_owner_status", None, None),
            profile,
            wire::ProcessState::Locked,
        );
        assert!(locked.wallet_id.is_none() && locked.recovery_generation.is_none());
        if restart == 0 {
            assert_output(store.owner(None,"unlock",None,Some(&case.recovery_phrase)),1,b"{\"ok\":false,\"error\":{\"code\":\"keyUnavailable\",\"message\":\"Key is unavailable.\",\"operation_id\":null}}\n",b"","old recovery phrase is not the new vault key");
            control(
                store.owner(None, "get_owner_status", None, None),
                profile,
                wire::ProcessState::Locked,
            );
        }
        let status = control(
            store.owner(None, "unlock", None, Some(new)),
            profile,
            wire::ProcessState::Unlocked,
        );
        // Only successful authenticated ACK operands become client pins.
        let pins = (
            status.wallet_id.unwrap(),
            status.recovery_generation.unwrap(),
        );
        assert_eq!(pins.0.as_slice(), bytes(case.wallet));
        assert_ne!(pins.1.as_slice(), bytes(case.source_generation));
        super::frontiers::restored(&store, pins, restart == 0);
        let params = format!("{{\"wallet_id\":\"{}\"}}", case.wallet);
        let generation = pins
            .1
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let expected = format!(
            "{{\"ok\":true,\"data\":{{\"wallet_id\":\"{}\",\"account_id\":\"{}\",\"network\":{},\"recovery_state\":\"restricted\",\"authority_history_complete\":false,\"discovery_complete\":{},\"recovery_generation\":\"{generation}\",\"liability_operation_ids\":[],\"blocker\":\"recoveryRequired\"}}}}\n",
            case.wallet,
            case.account,
            network(profile),
            case.discovery
        );
        assert_output(
            store.owner(Some(pins), "get_recovery_status", Some(&params), None),
            0,
            expected.as_bytes(),
            b"",
            "restricted recovery public facts",
        );
        assert_output(
            store.owner(Some(pins), "list_integrations", Some(&params), None),
            0,
            b"{\"ok\":true,\"data\":{\"integrations\":[]}}\n",
            b"",
            "no restored integration credentials",
        );
        control(
            store.owner(Some(pins), "get_owner_status", None, None),
            profile,
            wire::ProcessState::Unlocked,
        );
        control(
            store.owner(Some(pins), "shutdown", None, None),
            profile,
            wire::ProcessState::Stopping,
        );
        assert_output(server.finish(), 0, b"", b"", "clean cold runtime exit");
        store.no_peer();
        assert_eq!(
            fs::read(state.join("wallet.oliv")).unwrap(),
            raw,
            "public inspection/restart adds no restoration publication"
        );
    }
}

#[test]
fn recover_owned_profiles_create_restricted_locked_stores_and_reopen_with_new_phrases() {
    for (id, maximum) in [
        ("mainnet-required-some", false),
        ("chipnet-autonomous-none", true),
    ] {
        let root = Temporary::new();
        let case = cases::state_cases()
            .into_iter()
            .find(|c| c.id == id)
            .unwrap();
        let package = root.0.join("backup");
        private_file(&package, &case.package);
        let state = root.0.join("state");
        let new = cases::new_phrase(maximum);
        assert_output(
            recover(&state, &package, &case, &new),
            0,
            RECOVERED,
            b"",
            id,
        );
        assert_eq!(fs::read(&package).unwrap(), case.package);
        inspect(&state, &case, &new);
        lifecycle(&state, &case, &new);
        let before = export::tree(&state);
        assert_output(
            recover(&state, &package, &case, &new),
            1,
            UNAVAILABLE,
            b"",
            "existing complete target",
        );
        assert_eq!(export::tree(&state), before);
        assert_eq!(fs::read(&package).unwrap(), case.package);
    }
}

#[test]
fn recover_authentication_and_occupied_destination_failures_preserve_sources_and_nodes() {
    let root = Temporary::new();
    let case = cases::state_cases().remove(0);
    let new = cases::new_phrase(false);
    let path = root.0.join("package");
    private_file(&path, &case.package);
    for (id, mutation, profile, phrase) in [
        ("truncated", 1, "mainnet", case.recovery_phrase.clone()),
        ("wrong-kind", 2, "mainnet", case.recovery_phrase.clone()),
        ("tampered", 3, "mainnet", case.recovery_phrase.clone()),
        ("wrong-profile", 0, "chipnet", case.recovery_phrase.clone()),
        (
            "wrong-phrase",
            0,
            "mainnet",
            b"wrong public recovery phrase".to_vec(),
        ),
    ] {
        let mut input = case.package.clone();
        match mutation {
            1 => input.truncate(10),
            2 => input[51] = 1,
            3 => {
                let n = input.len();
                input[n - 1] ^= 1;
            }
            _ => {}
        }
        let source = root.0.join(id);
        private_file(&source, &input);
        let target = root.0.join(format!("{id}-target"));
        let mut cmd = command(&arguments(&target, &source, profile));
        cmd.stdin(Stdio::piped());
        let mut process = Process::spawn(cmd);
        feed(&mut process, &cases::pair(&phrase, &new));
        assert_output(process.finish(), 1, UNAVAILABLE, b"", id);
        assert!(!target.exists());
        assert_eq!(fs::read(source).unwrap(), input);
    }
    let file = root.0.join("occupied-file");
    private_file(&file, b"preserved");
    let partial = root.0.join("partial");
    fs::DirBuilder::new().mode(0o700).create(&partial).unwrap();
    private_file(&partial.join("sentinel"), b"preserved");
    let link = root.0.join("link");
    std::os::unix::fs::symlink(&partial, &link).unwrap();
    let before = export::tree(&root.0);
    for target in [&file, &partial, &link] {
        assert_output(
            recover(target, &path, &case, &new),
            1,
            UNAVAILABLE,
            b"",
            "occupied target",
        );
        assert_eq!(export::tree(&root.0), before);
    }
    assert_eq!(fs::read(partial.join("sentinel")).unwrap(), b"preserved");
}

#[test]
fn recover_closed_stdout_preserves_the_completed_store_and_releases_its_writer() {
    use std::os::fd::OwnedFd;
    let root = Temporary::new();
    let case = cases::state_cases().remove(0);
    let new = cases::new_phrase(false);
    let package = root.0.join("package");
    private_file(&package, &case.package);
    let state = root.0.join("state");
    let (writer, receiver) = UnixStream::pair().unwrap();
    drop(receiver);
    let mut cmd = command(&arguments(&state, &package, case.profile));
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    drop(cmd);
    let stderr = collect(child.stderr.take().unwrap());
    let mut process = Process {
        child,
        stdout: Some(collect(io::empty())),
        stderr: Some(stderr),
        exited: false,
    };
    feed(&mut process, &cases::pair(&case.recovery_phrase, &new));
    assert_output(process.finish(), 1, b"", b"", "closed recovery ACK output");
    inspect(&state, &case, &new);
    assert_eq!(fs::read(package).unwrap(), case.package);
}
