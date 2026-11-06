//! Frozen frontier responses on the existing disposable cold owner lifecycles.
use super::initialize::{Store, Temporary, hex};
use super::*;
use std::os::fd::AsFd;

const CASES: &str = include_str!("../fixtures/runtime-owner-frontiers-cli-v1.tsv");
const METHOD: &str = "get_allocation_frontiers";
const WRONG_GENERATION: &str = "11111111111111111111111111111111";
pub(super) type Pins = ([u8; 16], [u8; 16]);

fn case(id: &str) -> Vec<&'static str> {
    rows(CASES).find(|row| row[0] == id).unwrap()
}

fn fixture_command(argv: &str, state: &Path, pins: Option<Pins>) -> Command {
    let pins = pins.map(|(wallet, generation)| (hex(&wallet), hex(&generation)));
    let args = argv
        .split('|')
        .map(|argument| {
            if argument == "@STATE_DIR@" {
                return state.as_os_str().to_owned();
            }
            if let Some((wallet, generation)) = &pins {
                let wrong_generation = if generation.as_str() == WRONG_GENERATION {
                    "22222222222222222222222222222222"
                } else {
                    WRONG_GENERATION
                };
                argument
                    .replace("@PIN_WALLET_ID@", wallet)
                    .replace("@PIN_RECOVERY_GENERATION@", generation)
                    .replace("@WRONG_RECOVERY_GENERATION@", wrong_generation)
                    .into()
            } else {
                argument.into()
            }
        })
        .collect::<Vec<_>>();
    command(&args)
}

fn line(text: &str) -> Vec<u8> {
    if text.is_empty() {
        Vec::new()
    } else {
        [text.as_bytes(), b"\n"].concat()
    }
}

fn assert_case(output: Output, row: &[&str], stdout_line: &str) {
    assert_eq!(row.len(), 6);
    assert_eq!(
        output.status.code(),
        Some(row[3].parse().unwrap()),
        "{}: exit",
        row[0]
    );
    // A disclosure regression must not dump unexpected output in the test log.
    assert!(output.stdout == line(stdout_line), "{}: stdout", row[0]);
    assert!(output.stderr == line(row[5]), "{}: stderr", row[0]);
}

fn state_bytes(state: &Path) -> [Vec<u8>; 2] {
    ["wallet.oliv", "owner.bootstrap"].map(|name| fs::read(state.join(name)).unwrap())
}

pub(super) fn restored(store: &Store<'_>, pins: Pins, first: bool) {
    let id = match store.profile {
        Profile::Mainnet => "mainnet-restored-process",
        Profile::Chipnet => "chipnet-restored-process",
    };
    let before = state_bytes(store.state);
    let success = case(id);
    let run = |row: &[&str]| {
        let cmd = fixture_command(row[2], store.state, Some(pins));
        assert_case(Process::spawn(cmd).finish(), row, row[4]);
    };
    run(&success);
    if first && store.profile == Profile::Mainnet {
        let denials = rows(CASES)
            .filter(|row| row[1] == "pinned-denial")
            .collect::<Vec<_>>();
        assert_eq!(denials.len(), 3);
        for row in denials {
            run(&row);
        }
    }
    assert!(
        state_bytes(store.state) == before,
        "quiescent restored reads preserve Snapshot/bootstrap"
    );
}

pub(super) fn fresh(store: &Store<'_>, pins: Pins, wallet: [u8; 16], account: [u8; 16]) {
    let before = state_bytes(store.state);
    let expected = case("mainnet-fresh-empty");
    let params = format!("{{\"wallet_id\":\"{}\"}}", hex(&pins.0));
    // Only the separately validated public identity operands are substituted.
    let expected_line = expected[4]
        .replacen(
            &format!("\"wallet_id\":\"{WALLET}\""),
            &format!("\"wallet_id\":\"{}\"", hex(&wallet)),
            1,
        )
        .replacen(
            &format!("\"account_id\":\"{ACCOUNT}\""),
            &format!("\"account_id\":\"{}\"", hex(&account)),
            1,
        );
    let output = store.owner(Some(pins), METHOD, Some(&params), None);
    assert_case(output, &expected, &expected_line);
    assert!(
        state_bytes(store.state) == before,
        "quiescent fresh read preserves Snapshot/bootstrap"
    );
}

#[test]
fn frontier_cli_syntax_refuses_before_socket_or_stdin_use() {
    let root = Temporary::new();
    private_file(&root.0.join("owner.bootstrap"), &OWNER);
    let listeners = ["owner.sock", "agent.sock"].map(|name| {
        let path = root.0.join(name);
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        listener
    });
    let before = export::tree(&root.0);
    let denials = rows(CASES)
        .filter(|row| row[1] == "parser")
        .collect::<Vec<_>>();
    assert_eq!(denials.len(), 11);
    for row in denials {
        let mut cmd = fixture_command(row[2], &root.0, None);
        cmd.env("OLIVINE_INTEGRATION_ID", AGENT_ID)
            .env("OLIVINE_CREDENTIAL_GENERATION", "2")
            .env("OLIVINE_CREDENTIAL_KEY", AGENT_KEY);
        let (reader, mut writer) = io::pipe().unwrap();
        let mut observer = fs::File::from(reader.as_fd().try_clone_to_owned().unwrap());
        cmd.stdin(Stdio::from(reader));
        let sentinel = b"owned frontier syntax sentinel";
        writer.write_all(sentinel).unwrap();
        // Keep EOF open until the child exits and retain a reader to verify every byte.
        assert_case(Process::spawn(cmd).finish(), &row, row[4]);
        drop(writer);
        let mut retained = Vec::new();
        observer.read_to_end(&mut retained).unwrap();
        assert_eq!(retained, sentinel, "{}: stdin untouched", row[0]);
        assert!(
            listeners.iter().all(
                |listener| matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
            ),
            "{}: no endpoint connection",
            row[0]
        );
        assert!(
            export::tree(&root.0) == before,
            "{}: selected state preserved",
            row[0]
        );
    }
}
