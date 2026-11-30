//! Real process witnesses for protected input admission and output loss.
use super::super::*;
use std::{ffi::OsStr, os::fd::OwnedFd, os::unix::ffi::OsStrExt};

pub(crate) const USAGE: &[u8] = b"invalid runtime arguments; use 'olivine runtime --help'\n";

pub(crate) fn write_input(process: &mut Process, material: &[u8], eof: bool) {
    process
        .child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(material)
        .unwrap();
    if eof {
        drop(process.child.stdin.take());
    }
}

pub(crate) fn piped_input(mut command: Command, material: &[u8], eof: bool) -> Output {
    command.stdin(Stdio::piped());
    let mut process = Process::spawn(command);
    write_input(&mut process, material, eof);
    process.finish()
}

pub(crate) fn closed_stdout(mut command: Command, material: &[u8]) -> Output {
    let (writer, receiver) = UnixStream::pair().unwrap();
    drop(receiver); // No receiver exists before the child starts.
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    drop(command);
    let stderr = collect(child.stderr.take().unwrap());
    let mut process = Process {
        child,
        stdout: Some(collect(io::empty())),
        stderr: Some(stderr),
        exited: false,
    };
    write_input(&mut process, material, true);
    process.finish()
}

pub(crate) fn owner_listener(directory: &Path) -> UnixListener {
    let path = directory.join("owner.sock");
    let listener = UnixListener::bind(&path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();
    listener
}

#[track_caller]
pub(crate) fn assert_no_owner_connection(listener: &UnixListener, case: &str) {
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "{case}: no unexpected owner connection"
    );
}

#[track_caller]
pub(crate) fn assert_preserved_owner(
    directory: &Path,
    before: &[export::Entry],
    listener: &UnixListener,
    case: &str,
) {
    assert_eq!(export::tree(directory), before, "{case}");
    assert_no_owner_connection(listener, case);
}

pub(crate) fn bind_arguments(arguments: &[Vec<u8>], paths: &[(&[u8], &Path)]) -> Vec<OsString> {
    arguments
        .iter()
        .map(|argument| {
            paths
                .iter()
                .find(|(token, _)| *token == argument)
                .map_or(OsStr::from_bytes(argument), |(_, path)| path.as_os_str())
                .to_owned()
        })
        .collect()
}

pub(crate) fn owner_arguments(
    arguments: &[Vec<u8>],
    directory: &Path,
    opaque_token: &[u8],
    opaque_name: &[u8],
) -> Vec<OsString> {
    bind_arguments(
        arguments,
        &[
            (b"$STATE", directory),
            (
                opaque_token,
                &directory.join(OsStr::from_bytes(opaque_name)),
            ),
            (b"$OUT", &directory.join("uncreated-output")),
        ],
    )
}

pub(crate) fn syntax_output(arguments: &[OsString], admitted: bool) -> Output {
    let mut command = command(arguments);
    if !admitted {
        // Hold the writer open. A pre-input refusal that reads stdin stalls.
        command.stdin(Stdio::piped());
    }
    Process::spawn(command).finish()
}

#[track_caller]
pub(crate) fn assert_owner_syntax(arguments: &[OsString], admitted: bool, case: &str) {
    let output = syntax_output(arguments, admitted);
    if admitted {
        assert_output(output, 1, UNAVAILABLE, b"", case);
    } else {
        assert_output(output, 2, b"", USAGE, case);
    }
}
