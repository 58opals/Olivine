//! Owning recovery-input proofs over frozen, permanently exposed raw bytes.
//! Parent stdin, operator terminals and truly closed fd0 are never borrowed.
use super::*;
use crate::json::{self, Limits, Value};
use std::{
    collections::VecDeque,
    fs::{self, OpenOptions},
    io::{Seek, Write},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        net::UnixStream,
    },
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Sender, TryRecvError},
    },
    time::Duration,
};

#[allow(
    dead_code,
    reason = "shared native test data also supplies executable HELP consumers"
)]
#[path = "../../tests/runtime_cli/recover_cases.rs"]
mod native;

fn inputs() -> Value {
    json::parse(
        include_bytes!("../../tests/fixtures/runtime-recover-inputs-v1.json"),
        Limits::WIRE,
    )
    .unwrap()
}
fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
    let Value::Object(fields) = value else {
        panic!("fixture object")
    };
    &fields.iter().find(|(key, _)| key == name).unwrap().1
}
fn optional<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    let Value::Object(fields) = value else {
        panic!("fixture object")
    };
    fields
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}
fn array(value: &Value) -> &[Value] {
    let Value::Array(values) = value else {
        panic!("fixture array")
    };
    values
}
fn string(value: &Value) -> &str {
    let Value::String(value) = value else {
        panic!("fixture string")
    };
    value
}
fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    string(field(value, name))
}
fn number(value: &Value) -> usize {
    let Value::Number(value) = value else {
        panic!("fixture number")
    };
    value.parse().unwrap()
}
fn uint(value: &Value) -> u64 {
    let (Value::Number(value) | Value::String(value)) = value else {
        panic!("fixture integer")
    };
    value.parse().unwrap()
}
fn bytes(value: &str) -> Vec<u8> {
    assert!(value.len().is_multiple_of(2));
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn named<'a>(data: &'a Value, group: &str, id: &str) -> &'a Value {
    array(field(data, group))
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap()
}
fn check_pair(row: &Value, result: Result<(UnlockMaterial, UnlockMaterial)>) {
    if text(row, "outcome") == "pair" {
        let (recovery, new) =
            result.unwrap_or_else(|error| panic!("{}: {error:?}", text(row, "id")));
        assert_eq!(recovery.as_bytes(), bytes(text(row, "recovery_hex")));
        assert_eq!(new.as_bytes(), bytes(text(row, "new_hex")));
    } else {
        assert_eq!(text(row, "outcome"), "unavailable");
        assert!(result.is_err(), "{}", text(row, "id"));
    }
}

#[test]
fn recovery_literal_frames_preserve_both_raw_phrases_and_refuse_malformed_input() {
    let data = inputs();
    let rows = array(field(&data, "frames"));
    assert_eq!(rows.len(), 24);
    assert_eq!(
        rows.iter()
            .filter(|row| text(row, "outcome") == "pair")
            .count(),
        6
    );
    for row in rows {
        let frame = bytes(text(row, "input_hex"));
        assert_eq!(frame.len(), number(field(row, "input_bytes")));
        check_pair(row, read_recovery_bytes(&mut frame.as_slice()));
    }
}

enum Step {
    Bytes(usize),
    Interrupted,
    Error,
    Eof,
}
struct Script {
    frame: Vec<u8>,
    position: usize,
    steps: VecDeque<Step>,
}
impl Read for Script {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        match self.steps.front_mut().expect("unexpected extra read") {
            Step::Bytes(remaining) => {
                let count = (*remaining).min(output.len());
                assert!(count > 0);
                output[..count].copy_from_slice(&self.frame[self.position..self.position + count]);
                self.position += count;
                *remaining -= count;
                if *remaining == 0 {
                    self.steps.pop_front();
                }
                Ok(count)
            }
            Step::Interrupted => {
                self.steps.pop_front();
                Err(io::ErrorKind::Interrupted.into())
            }
            Step::Error => {
                self.steps.pop_front();
                Err(io::Error::other("exposed recovery input read fault"))
            }
            Step::Eof => {
                self.steps.pop_front();
                Ok(0)
            }
        }
    }
}

#[test]
fn recovery_fragmented_interrupted_and_error_reads_follow_frozen_recipes() {
    let data = inputs();
    let mut covered = Vec::new();
    for recipe in array(field(&data, "read_recipes")) {
        let outcome = text(recipe, "outcome");
        if !matches!(outcome, "pair" | "unavailable") {
            continue;
        }
        let row = named(&data, "frames", text(recipe, "frame"));
        let steps = array(field(recipe, "steps"))
            .iter()
            .map(|value| match string(value) {
                "Interrupted" => Step::Interrupted,
                "Error" => Step::Error,
                "EOF" => Step::Eof,
                step => Step::Bytes(step.strip_prefix("bytes:").unwrap().parse().unwrap()),
            })
            .collect();
        let mut script = Script {
            frame: bytes(text(row, "input_hex")),
            position: 0,
            steps,
        };
        let result = read_recovery_bytes(&mut script);
        if outcome == "pair" {
            check_pair(row, result);
            assert_eq!(script.position, script.frame.len());
        } else {
            assert!(result.is_err(), "{}", text(recipe, "id"));
        }
        assert!(script.steps.is_empty(), "{}", text(recipe, "id"));
        covered.push(text(recipe, "id"));
    }
    assert_eq!(
        covered,
        [
            "fragmented-read",
            "interrupted-read",
            "error-before-input",
            "error-first-body",
            "error-second-body",
            "error-instead-of-final-EOF",
        ]
    );
}

// Observe the next real pipe read after every supplied byte has been consumed.
// This proves the extra EOF read was requested, without a sleep-based guess.
struct ObservedPipe {
    reader: io::PipeReader,
    remaining: usize,
    eof_requested: Option<Sender<()>>,
}
impl Read for ObservedPipe {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0
            && let Some(sender) = self.eof_requested.take()
        {
            let _ = sender.send(());
        }
        let count = self.reader.read(output)?;
        self.remaining -= count;
        Ok(count)
    }
}

#[test]
fn recovery_real_fifo_waits_for_minimum_and_maximum_eof_but_not_overflow_eof() {
    let data = inputs();
    for id in [
        "held-open-minimum",
        "held-open-maximum",
        "overflow-held-open",
    ] {
        let recipe = named(&data, "read_recipes", id);
        let row = named(&data, "frames", text(recipe, "frame"));
        let frame = bytes(text(row, "input_hex"));
        let (reader, mut writer) = io::pipe().unwrap();
        let (request_sender, request_receiver) = mpsc::channel();
        let (done_sender, done_receiver) = mpsc::channel();
        let size = frame.len();
        let worker = std::thread::spawn(move || {
            let mut input = ObservedPipe {
                reader,
                remaining: size,
                eof_requested: Some(request_sender),
            };
            let result = read_recovery_bytes(&mut input);
            let _ = done_sender.send((result, input.remaining));
        });
        writer.write_all(&frame).unwrap();
        let (result, remaining) = if text(recipe, "outcome") == "pending-then-pair" {
            request_receiver
                .recv_timeout(Duration::from_secs(10))
                .expect("in-range pair did not request EOF");
            assert!(matches!(done_receiver.try_recv(), Err(TryRecvError::Empty)));
            drop(writer);
            done_receiver
                .recv_timeout(Duration::from_secs(10))
                .expect("valid pair did not complete after EOF")
        } else {
            assert_eq!(
                text(recipe, "outcome"),
                "unavailable-without-waiting-for-EOF"
            );
            let result = done_receiver
                .recv_timeout(Duration::from_secs(10))
                .expect("2053-byte overflow waited for EOF");
            assert!(request_receiver.try_recv().is_err());
            drop(writer);
            result
        };
        worker.join().unwrap();
        assert_eq!(remaining, 0);
        check_pair(row, result);
    }
}

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Scratch(std::path::PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::path::PathBuf::from(format!(
            "/tmp/olivine-recovery-input-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn recovery_held_file_requires_fifo_before_consuming_any_input() {
    let data = inputs();
    let descriptor = named(&data, "descriptor_recipes", "fifo");
    assert_eq!(text(descriptor, "outcome"), "pair-after-EOF");
    let row = named(&data, "frames", text(descriptor, "frame"));
    let frame = bytes(text(row, "input_hex"));
    let (reader, mut writer) = io::pipe().unwrap();
    let file = File::from(reader.as_fd().try_clone_to_owned().unwrap());
    drop(reader);
    writer.write_all(&frame).unwrap();
    drop(writer);
    check_pair(row, read_recovery_file(file));

    let scratch = Scratch::new();
    let path = scratch.0.join("input");
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(&frame).unwrap();
    file.rewind().unwrap();
    let mut observer = file.try_clone().unwrap();
    assert_eq!(
        text(
            named(&data, "descriptor_recipes", "regular-file"),
            "outcome"
        ),
        "unavailable"
    );
    assert!(read_recovery_file(file).is_err());
    assert_eq!(observer.stream_position().unwrap(), 0);

    let (socket, mut peer) = UnixStream::pair().unwrap();
    let mut observer = socket.try_clone().unwrap();
    observer
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    peer.write_all(&frame).unwrap();
    peer.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(
        text(named(&data, "descriptor_recipes", "socket"), "outcome"),
        "unavailable"
    );
    assert!(read_recovery_file(File::from(socket.as_fd().try_clone_to_owned().unwrap())).is_err());
    let mut retained = vec![0; frame.len()];
    observer.read_exact(&mut retained).unwrap();
    assert_eq!(retained, frame);
    assert_eq!(
        text(named(&data, "descriptor_recipes", "devnull"), "outcome"),
        "unavailable"
    );
    assert!(read_recovery_file(File::open("/dev/null").unwrap()).is_err());
    // Terminal and actually closed-fd0 recipes remain unexecuted. Do not borrow
    // the operator terminal or substitute /dev/null for absent descriptor0.
}

#[test]
fn recovery_native_cli_and_state_transcriptions_match_all_frozen_reference_fields() {
    let argv = json::parse(
        include_bytes!("../../tests/fixtures/runtime-recover-argv-v1.json"),
        Limits::WIRE,
    )
    .unwrap();
    let rows = array(field(&argv, "cases"));
    let cases = native::cases();
    assert_eq!(rows.len(), 46);
    assert_eq!(cases.len(), rows.len());
    for (case, row) in cases.iter().zip(rows) {
        assert_eq!(case.id, text(row, "id"));
        assert_eq!(case.parse_expected, text(row, "parse_expected"));
        let encoded = bytes(text(row, "argv_hex"));
        let arguments: Vec<_> = encoded.split(|byte| *byte == 0x1f).collect();
        assert_eq!(
            case.arguments.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            arguments,
            "{}",
            case.id
        );
        if let Some(typed) = &case.typed {
            let expected = field(row, "typed");
            assert_eq!(text(expected, "action"), "Recover");
            assert_eq!(typed.profile, text(expected, "profile"));
            assert_eq!(
                typed.state_dir,
                bytes(text(expected, "state_dir_argument_hex"))
            );
            assert_eq!(
                typed.package,
                bytes(text(expected, "recovery_package_argument_hex"))
            );
        } else {
            assert!(optional(row, "typed").is_none());
        }
        let expected = field(row, "execution_output");
        if let Some(output) = &case.output {
            assert_eq!(
                output.stdout,
                optional(expected, "stdout_hex").map(|value| bytes(string(value)))
            );
            assert_eq!(
                output.stdout_file,
                optional(expected, "stdout_file").map(string)
            );
            assert_eq!(output.stderr, bytes(text(expected, "stderr_hex")));
            assert_eq!(
                output.exit_code,
                i32::try_from(number(field(expected, "exit_code"))).unwrap()
            );
        } else {
            assert_eq!(*expected, Value::Null);
        }
    }
    assert_eq!(
        native::HELP,
        include_bytes!("../../tests/fixtures/runtime-recover-help-v1.txt")
    );
    assert_eq!(
        native::QUALIFICATIONS,
        include_str!("../../tests/fixtures/runtime-recover-help-current-qualifications-v1.tsv")
    );
    let contract = json::parse(
        include_bytes!("../../tests/fixtures/runtime-recover-contract-v1.json"),
        Limits::WIRE,
    )
    .unwrap();
    let predecessor_bytes =
        include_bytes!("../../tests/fixtures/runtime-owner-passphrase-contract-v1.json");
    let diagnostic_bytes = include_bytes!("../../tests/fixtures/runtime-cli-v1.json");
    let initializer_bytes =
        include_bytes!("../../tests/fixtures/runtime-cli-initialize-argv-v1.tsv");
    let prior_help = include_bytes!("../../tests/fixtures/runtime-owner-passphrase-help-v1.txt");
    let acquisitions: [(&str, &[u8]); 4] = [
        (
            "tests/fixtures/runtime-owner-passphrase-contract-v1.json",
            predecessor_bytes,
        ),
        ("tests/fixtures/runtime-cli-v1.json", diagnostic_bytes),
        (
            "tests/fixtures/runtime-cli-initialize-argv-v1.tsv",
            initializer_bytes,
        ),
        (
            "tests/fixtures/runtime-owner-passphrase-help-v1.txt",
            prior_help,
        ),
    ];
    for (path, body) in acquisitions {
        let pin = array(field(&contract, "source_reference_inputs"))
            .iter()
            .find(|row| text(row, "path") == path)
            .unwrap();
        assert_eq!(body.len(), number(field(pin, "bytes")));
        assert_eq!(
            crate::hash::sha256(body).as_slice(),
            bytes(text(pin, "sha256"))
        );
    }
    let predecessor = json::parse(predecessor_bytes, Limits::WIRE).unwrap();
    let help = field(&contract, "help");
    let previous_help = field(&predecessor, "help");
    assert_eq!(
        text(field(help, "base"), "path"),
        "tests/fixtures/runtime-owner-passphrase-help-v1.txt"
    );
    assert_eq!(
        prior_help.len(),
        number(field(field(help, "base"), "bytes"))
    );
    assert_eq!(
        crate::hash::sha256(prior_help).as_slice(),
        bytes(text(field(help, "base"), "sha256"))
    );
    assert_eq!(
        text(help, "current_path"),
        "tests/fixtures/runtime-recover-help-v1.txt"
    );
    assert_eq!(native::HELP.len(), number(field(help, "current_bytes")));
    assert_eq!(
        crate::hash::sha256(native::HELP).as_slice(),
        bytes(text(help, "current_sha256"))
    );
    for name in ["initialize_help_successor", "diagnostic_successor"] {
        let edge = field(help, name);
        let old = field(previous_help, name);
        assert_eq!(
            text(edge, "prior_record"),
            format!("tests/fixtures/runtime-owner-passphrase-contract-v1.json#/help/{name}")
        );
        assert_eq!(
            text(edge, "prior_current_stdout_sha256"),
            text(field(help, "base"), "sha256")
        );
        assert_eq!(
            bytes(text(old, "current_stdout_hex")).as_slice(),
            prior_help.as_slice()
        );
        assert_eq!(
            text(edge, "current_stdout_file"),
            text(help, "current_path")
        );
        assert_eq!(text(edge, "stderr_hex"), "");
        assert_eq!(text(old, "stderr_hex"), "");
        assert_eq!(number(field(edge, "exit_code")), 0);
        assert_eq!(number(field(old, "exit_code")), 0);
    }
    let initialize = field(help, "initialize_help_successor");
    let old_initialize = field(previous_help, "initialize_help_successor");
    for key in ["corpus", "case_id", "condition", "argv_hex"] {
        assert_eq!(text(initialize, key), text(old_initialize, key));
    }
    assert_eq!(
        text(initialize, "corpus"),
        "tests/fixtures/runtime-cli-initialize-argv-v1.tsv"
    );
    assert_eq!(text(initialize, "case_id"), "initialize-help");
    assert_eq!(text(initialize, "condition"), "help-no-io");
    let captured_initialize: Vec<_> = std::str::from_utf8(initializer_bytes)
        .unwrap()
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .find(|row| row[0] == "initialize-help")
        .unwrap();
    assert_eq!(captured_initialize.len(), 7);
    assert_eq!(captured_initialize[1], "help");
    assert_eq!(captured_initialize[2], text(initialize, "condition"));
    assert_eq!(captured_initialize[3], text(initialize, "argv_hex"));
    assert_eq!(
        captured_initialize[4],
        text(old_initialize, "captured_stdout_hex")
    );
    assert_eq!(captured_initialize[5], "");
    assert_eq!(captured_initialize[6], "0");

    let diagnostic = field(help, "diagnostic_successor");
    let old_diagnostic = field(previous_help, "diagnostic_successor");
    for key in ["record", "record_id"] {
        assert_eq!(text(diagnostic, key), text(old_diagnostic, key));
    }
    assert_eq!(
        text(diagnostic, "record"),
        "tests/fixtures/runtime-cli-v1.json#/diagnostics/3"
    );
    assert_eq!(text(diagnostic, "record_id"), "help");
    assert_eq!(
        text(old_diagnostic, "historical_semantic_record_label"),
        "tests/fixtures/runtime-cli-v1.json#/diagnostics/help"
    );
    let original = json::parse(diagnostic_bytes, Limits::SNAPSHOT).unwrap();
    let diagnostics = array(field(&original, "diagnostics"));
    assert_eq!(diagnostics.len(), 5);
    assert_eq!(text(&diagnostics[3], "id"), "help");
    assert_eq!(
        text(&diagnostics[3], "stdout").as_bytes(),
        bytes(text(old_diagnostic, "captured_stdout_hex"))
    );
    assert_eq!(text(&diagnostics[3], "stderr"), "");
    assert_eq!(number(field(&diagnostics[3], "exit_code")), 0);
    let peers = array(field(old_diagnostic, "unchanged_other_records"));
    assert_eq!(peers.len(), 4);
    for (peer, index) in peers.iter().zip([0, 1, 2, 4]) {
        assert_eq!(number(field(peer, "array_index")), index);
        let captured = &diagnostics[index];
        assert_eq!(text(peer, "id"), text(captured, "id"));
        assert_eq!(
            bytes(text(peer, "stdout_hex")),
            text(captured, "stdout").as_bytes()
        );
        assert_eq!(
            bytes(text(peer, "stderr_hex")),
            text(captured, "stderr").as_bytes()
        );
        assert_eq!(field(peer, "exit_code"), field(captured, "exit_code"));
    }
    let input = inputs();
    for row in array(field(&input, "frames"))
        .iter()
        .filter(|row| text(row, "outcome") == "pair")
    {
        assert_eq!(
            native::pair(
                &bytes(text(row, "recovery_hex")),
                &bytes(text(row, "new_hex"))
            ),
            bytes(text(row, "input_hex"))
        );
    }

    let state = json::parse(
        include_bytes!("../../tests/fixtures/runtime-cli-recover-state-v1.json"),
        Limits::WIRE,
    )
    .unwrap();
    let rows = array(field(&state, "cases"));
    let cases = native::state_cases();
    assert_eq!(rows.len(), 7);
    assert_eq!(cases.len(), rows.len());
    for (case, row) in cases.iter().zip(rows) {
        assert_eq!(case.id, text(row, "id"));
        let package = field(row, "package");
        assert_eq!(case.package.len(), number(field(package, "bytes")));
        assert_eq!(
            crate::hash::sha256(&case.package).as_slice(),
            bytes(text(package, "sha256"))
        );
        assert_eq!(
            case.recovery_phrase,
            bytes(text(row, "recovery_phrase_hex"))
        );
        assert_eq!(
            case.recovery_phrase.len(),
            number(field(row, "recovery_phrase_bytes"))
        );
        let facts = field(row, "expected_restored_facts");
        assert_eq!(case.profile, text(facts, "profile"));
        for (actual, key) in [
            (case.wallet, "wallet_id"),
            (case.account, "account_id"),
            (case.seed, "seed_hex"),
            (case.source_generation, "source_recovery_generation"),
            (case.policy, "default_policy"),
            (case.source_hash, "source_snapshot_hash"),
        ] {
            assert_eq!(actual, text(facts, key), "{}/{key}", case.id);
        }
        let birthday = field(facts, "birthday");
        assert_eq!(
            u64::from(case.birthday_height),
            uint(field(birthday, "height"))
        );
        assert_eq!(case.birthday_hash, text(birthday, "hash"));
        assert_eq!(
            u64::from(case.receive_next),
            uint(field(facts, "receive_next"))
        );
        assert_eq!(
            u64::from(case.change_next),
            uint(field(facts, "change_next"))
        );
        let watch = match field(facts, "change_watch_next") {
            Value::Null => None,
            value => Some(u32::try_from(uint(value)).unwrap()),
        };
        assert_eq!(case.watch, watch);
        assert_eq!(case.policy_revision, uint(field(facts, "policy_revision")));
        assert_eq!(
            *field(facts, "discovery_complete"),
            Value::Bool(case.discovery)
        );
        assert_eq!(
            case.source_sequence,
            uint(field(facts, "source_snapshot_sequence"))
        );
        assert_eq!(case.result_sequence, uint(field(facts, "result_sequence")));
        assert_eq!(
            u64::from(case.snapshot_schema),
            uint(field(facts, "expected_snapshot_schema"))
        );
    }
    for world in array(field(&state, "actual_worlds")) {
        let length = number(field(world, "new_phrase_bytes"));
        assert!(matches!(length, 16 | 1024));
        assert_eq!(
            native::new_phrase(length == 1024),
            bytes(text(world, "new_phrase_hex"))
        );
    }
}
