//! Executable creation of the contextual store used by the foreground runtime.

use super::{initialize::Temporary, *};

const CREATED: &[u8] = b"{\"ok\":true,\"data\":{\"chain_store_initialized\":true}}\n";
const HELP: &str = include_str!("../fixtures/runtime-initialize-chain-store-help-v1.txt");

#[test]
fn chain_store_creation_is_profile_bound_and_create_only() {
    for (profile, other, context_text) in [
        (
            Profile::Mainnet,
            Profile::Chipnet,
            include_str!("../fixtures/mainnet-970882-970892.headers.hex"),
        ),
        (
            Profile::Chipnet,
            Profile::Mainnet,
            include_str!("../fixtures/chipnet-325617-325627.headers.hex"),
        ),
    ] {
        let root = Temporary::new();
        let context_path = root.0.join("context.hex");
        private_file(&context_path, context_text.as_bytes());
        let store_path = root.0.join("headers.dat");
        let lock_path = root.0.join("headers.dat.lock");
        let args = |profile| {
            [
                "runtime".into(),
                "initialize-chain-store".into(),
                "--profile".into(),
                name(profile).into(),
                "--chain-store".into(),
                store_path.as_os_str().to_owned(),
                "--context".into(),
                context_path.as_os_str().to_owned(),
            ]
        };
        assert_output(
            Process::spawn(command(&args(other))).finish(),
            1,
            UNAVAILABLE,
            b"",
            "context from the other profile",
        );
        assert!(!store_path.exists() && !lock_path.exists());
        let mut extra = args(profile).to_vec();
        extra.extend([OsString::from("--state-dir"), root.0.join("wallet").into()]);
        assert_output(
            Process::spawn(command(&extra)).finish(),
            2,
            b"",
            b"invalid runtime arguments; use 'olivine runtime --help'\n",
            "chain-store creation rejects wallet operands",
        );
        assert!(!store_path.exists() && !lock_path.exists());

        assert_output(
            Process::spawn(command(&args(profile))).finish(),
            0,
            CREATED,
            b"",
            "create fresh contextual store",
        );
        let context = bytes(context_text);
        let reopened = ChainStore::open(&store_path, profile, context.as_chunks::<80>().0).unwrap();
        assert_eq!(reopened.sequence(), 1);
        assert_eq!(
            reopened.chain().selected_tip().height,
            profile.checkpoint_height()
        );
        drop(reopened);
        let before = fs::read(&store_path).unwrap();
        assert_output(
            Process::spawn(command(&args(profile))).finish(),
            1,
            UNAVAILABLE,
            b"",
            "refuse existing contextual store",
        );
        assert_eq!(fs::read(&store_path).unwrap(), before);
        assert_eq!(fs::read(&context_path).unwrap(), context_text.as_bytes());
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 3);
    }
}

#[test]
fn chain_store_help_is_an_additive_successor() {
    let previous = include_str!("../fixtures/runtime-endpoint-recovery-help-v1.txt");
    let new_usage = "  olivine runtime initialize-chain-store --profile PROFILE --chain-store PATH --context PATH\n";
    let new_detail = "Initialize-chain-store creates a new contextual store offline from the selected checkpoint context.\n";
    assert_eq!(
        HELP.strip_suffix(new_detail)
            .unwrap()
            .replacen(new_usage, "", 1),
        previous
    );
    for arguments in [
        vec!["runtime", "--help"],
        vec!["runtime", "initialize-chain-store", "--help"],
    ] {
        let arguments: Vec<_> = arguments.into_iter().map(OsString::from).collect();
        assert_output(
            Process::spawn(command(&arguments)).finish(),
            0,
            HELP.as_bytes(),
            b"",
            "discover contextual-store creation",
        );
    }
}
