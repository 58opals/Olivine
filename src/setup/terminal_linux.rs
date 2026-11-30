//! Foreground Linux terminal cleanup using the base OS signal and tty tools.

use super::{
    Result,
    first_run::{PRIVATE_INPUT, STTY, TERMINAL_CHILD},
};
use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    io::{self, IsTerminal},
    os::{
        fd::AsFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    process::{Child, Command, ExitCode, Stdio},
    thread,
    time::Duration,
};

pub(super) const SUPERVISOR: &str = "--terminal-guard-supervisor";
const ENV: &str = "/usr/bin/env";
const UNAVAILABLE: &str =
    "Protected terminal input on Linux requires GNU env, stty and process status in /proc.";
const CLEANUP_FAILED: &str =
    "Could not safely restore the terminal. Close this terminal before continuing.";
// Linux signal numbers for HUP, INT, QUIT and TERM.
const INT: u64 = 1 << (2 - 1);
const WATCHED: u64 = 1 | INT | (1 << 2) | (1 << 14);

pub(super) fn start<T>(args: &[OsString]) -> Result<T> {
    let executable = env::current_exe().map_err(|_| UNAVAILABLE)?;
    // Keep the caller's foreground PID until cleanup is complete. GNU env
    // can establish the signal mask before any terminal mode is changed.
    let _ = Command::new(ENV)
        .args([
            "--default-signal=HUP,INT,QUIT,TERM",
            "--block-signal=HUP,INT,QUIT,TERM",
        ])
        .arg(executable)
        .args(["setup", SUPERVISOR])
        .args(args)
        .exec();
    Err(UNAVAILABLE)
}

pub(super) fn supervise(args: &[OsString]) -> ExitCode {
    match read_under_guard(args) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn read_under_guard(args: &[OsString]) -> Result<u8> {
    if !io::stdin().is_terminal() {
        return Err(PRIVATE_INPUT);
    }
    let executable = env::current_exe().map_err(|_| UNAVAILABLE)?;
    let mut tty = File::from(
        io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|_| UNAVAILABLE)?,
    );
    let saved = stty(&["-g"]).map_err(|_| UNAVAILABLE)?;
    let saved = saved.trim();
    if saved.is_empty() {
        return Err(UNAVAILABLE);
    }
    let pending = pending_signals().map_err(|_| UNAVAILABLE)?;
    if pending != 0 {
        return Ok(interrupted(pending));
    }

    let result = stty(&[
        "icanon", "isig", "-echo", "-echonl", "-noflsh", "-istrip", "-parmrk",
    ])
    .and_then(|_| {
        // Keep QUIT blocked in the reader so it cannot dump secret input.
        // A foreground group QUIT is handled by this supervisor.
        Command::new(ENV)
            .arg("--default-signal=HUP,INT,TERM")
            .arg(executable)
            .args(["setup", TERMINAL_CHILD])
            .args(args)
            .spawn()
    });
    let code = match result {
        Ok(mut reader) => match wait_for_reader(&mut reader) {
            Ok(code) => Ok(code),
            Err(_) => {
                // Only restore echo after the reader has stopped.
                stop_reader(&mut reader).map_err(|_| CLEANUP_FAILED)?;
                Err(PRIVATE_INPUT)
            }
        },
        Err(_) => Err(PRIVATE_INPUT),
    };

    // A partial canonical line can stay queued after an interruption. Read
    // and discard it with echo still off, then restore the exact saved mode.
    stty(&["-icanon", "min", "0", "time", "0", "-echo", "-echonl"]).map_err(|_| CLEANUP_FAILED)?;
    crate::local_client::discard_terminal_input(&mut tty).map_err(|_| CLEANUP_FAILED)?;
    stty(&[saved]).map_err(|_| CLEANUP_FAILED)?;
    let pending = pending_signals().map_err(|_| PRIVATE_INPUT)?;
    if pending != 0 {
        return Ok(interrupted(pending));
    }
    code
}

fn stty(args: &[&str]) -> io::Result<String> {
    let output = Command::new(STTY)
        .args(args)
        .env_clear()
        .stdin(Stdio::inherit())
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other("terminal mode unavailable"));
    }
    String::from_utf8(output.stdout).map_err(io::Error::other)
}

fn pending_signals() -> io::Result<u64> {
    let status = fs::read_to_string("/proc/self/status")?;
    let field = |name| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .ok_or_else(|| io::Error::other("process signal status unavailable"))
            .and_then(|value| u64::from_str_radix(value.trim(), 16).map_err(io::Error::other))
    };
    if field("SigBlk:")? & WATCHED != WATCHED || field("SigIgn:")? & WATCHED != 0 {
        return Err(io::Error::other("terminal signal mask unavailable"));
    }
    Ok((field("SigPnd:")? | field("ShdPnd:")?) & WATCHED)
}

fn wait_for_reader(reader: &mut Child) -> io::Result<u8> {
    loop {
        let pending = pending_signals()?;
        if pending != 0 {
            stop_reader(reader)?;
            return Ok(interrupted(pending));
        }
        if let Some(status) = reader.try_wait()? {
            return Ok(if status.signal() == Some(2) {
                130
            } else {
                status
                    .code()
                    .and_then(|code| u8::try_from(code).ok())
                    .unwrap_or(1)
            });
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn stop_reader(reader: &mut Child) -> io::Result<()> {
    let _ = reader.kill();
    reader.wait()?;
    Ok(())
}

fn interrupted(pending: u64) -> u8 {
    if pending & INT != 0 { 130 } else { 1 }
}
