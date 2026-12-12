//! Private, bounded process pipe for the native macOS wallet.

use super::{
    ActionResult, FORM, ProtectedForm, Result, Session, UNAVAILABLE, field,
    http::{ProtectedBytes, clear},
    send, view,
};
use crate::json::{self, Limits, Value, object, string};
use crate::setup::agent_enrollment::local::onboarding;
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsFd, BorrowedFd},
        unix::fs::FileTypeExt,
    },
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

mod monitor;
mod recovery;
pub(in crate::setup) use monitor::{
    install_local_monitor, local_monitor_publisher, local_receive_gate,
};

#[cfg(test)]
mod tests;

const MAX_REQUEST: usize = 16 * 1024;
const MAX_RESPONSE: usize = 128 * 1024;
const PIPE: &str = "The wallet app session requires private input and output pipes.";
const WIRE: &str = "The private wallet app session ended unexpectedly.";

pub(super) fn open(directory: Option<OsString>) -> Result<()> {
    let mut input = descriptor(io::stdin().as_fd())?;
    let mut output = descriptor(io::stdout().as_fd())?;
    let protected_connection = !is_fifo(&input)? || !is_fifo(&output)?;
    if protected_connection {
        crate::setup::agent_enrollment::owner::launch::engine_streams(&input, &output)?;
    }
    let mut monitors = monitor::Session::new(directory.is_none());
    let mut local = onboarding::Session::default();
    let mut session = Session::open(directory)?;
    if protected_connection {
        crate::setup::agent_enrollment::owner::verify_presentation_session(&session.root)?;
    }
    // The dedicated native pipe process keeps this catalog as its working
    // directory before it starts a monitor worker or selects a wallet.
    session
        .root
        .use_as_working_directory()
        .map_err(|_| UNAVAILABLE)?;
    while let Some(frame) = read_frame(&mut input)? {
        let mut outcome = ActionResult::default();
        let error = apply(
            &mut session,
            &mut monitors,
            &mut local,
            &frame.0,
            &mut outcome,
            protected_connection,
        )
        .err();
        drop(frame);
        let done = outcome.done;
        let reply = ProtectedJson(snapshot(
            &session,
            &mut monitors,
            &mut local,
            outcome,
            error,
        ));
        write_frame(&mut output, &reply.0)?;
        if done {
            break;
        }
    }
    Ok(())
}

pub(super) fn open_recovery(directory: Option<OsString>) -> Result<()> {
    let mut input = pipe(io::stdin().as_fd())?;
    let mut output = pipe(io::stdout().as_fd())?;
    let catalog = Session::open(directory)?;
    let closed = Arc::new(AtomicBool::new(false));
    let input_closed = Arc::clone(&closed);
    let (sender, requests) = mpsc::sync_channel(1);
    // Keep reading the private pipe during verification and peer handshakes
    // so EOF can retire an approval before it reaches the signing boundary.
    thread::Builder::new()
        .spawn(move || {
            while let Ok(Some(frame)) = read_frame(&mut input) {
                if sender.try_send(frame).is_err() {
                    break;
                }
            }
            input_closed.store(true, Ordering::Release);
        })
        .map_err(|_| WIRE)?;
    let mut recovery = recovery::Session::new(&catalog.root, &closed);
    while let Ok(frame) = requests.recv() {
        if closed.load(Ordering::Acquire) {
            break;
        }
        let (reply, done) = recovery.apply(&frame.0);
        drop(frame);
        let reply = ProtectedJson(reply);
        if closed.load(Ordering::Acquire) {
            break;
        }
        write_frame(&mut output, &reply.0)?;
        if done {
            break;
        }
    }
    Ok(())
}

fn pipe(fd: BorrowedFd<'_>) -> Result<File> {
    let file = descriptor(fd)?;
    if !is_fifo(&file)? {
        return Err(PIPE);
    }
    Ok(file)
}

fn descriptor(fd: BorrowedFd<'_>) -> Result<File> {
    Ok(File::from(fd.try_clone_to_owned().map_err(|_| PIPE)?))
}

fn is_fifo(file: &File) -> Result<bool> {
    Ok(file.metadata().map_err(|_| PIPE)?.file_type().is_fifo())
}

fn read_frame(input: &mut File) -> Result<Option<ProtectedBytes>> {
    let mut size = [0; 4];
    loop {
        match input.read(&mut size[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(WIRE),
        }
    }
    input.read_exact(&mut size[1..]).map_err(|_| WIRE)?;
    let size = u32::from_le_bytes(size) as usize;
    if !(1..=MAX_REQUEST).contains(&size) {
        return Err(WIRE);
    }
    let mut body = ProtectedBytes(vec![0; size]);
    input.read_exact(&mut body.0).map_err(|_| WIRE)?;
    Ok(Some(body))
}

fn apply(
    session: &mut Session,
    monitors: &mut monitor::Session,
    local: &mut onboarding::Session,
    frame: &[u8],
    outcome: &mut ActionResult,
    protected_connection: bool,
) -> Result<()> {
    let mut value = ProtectedJson(json::parse(frame, Limits::WIRE).map_err(|_| FORM)?);
    let form = ProtectedForm::take_json(&mut value.0).map_err(|_| FORM)?;
    match form.get("action") {
        Some("protected_launch_check") if protected_connection && form.has_only(&["action"]) => {
            outcome.protected_launch = true;
            Ok(())
        }
        Some("snapshot") if form.has_only(&["action"]) => Ok(()),
        Some(action) if action.starts_with("local_enrollment_") => {
            outcome.local_enrollment = true;
            if protected_connection || session.selected.is_some() {
                return Err(FORM);
            }
            local.apply(&session.root, action, &form)
        }
        Some(
            "monitor_stop_access"
            | "monitor_retry_stop_cleanup"
            | "monitor_retire"
            | "monitor_local_recovery_verify"
            | "monitor_local_recovery_restore",
        ) if protected_connection => Err(FORM),
        Some(action) if action.starts_with("monitor_") && session.selected.is_none() => {
            monitors.apply(&session.root, action, &form)
        }
        Some("close") if form.has_only(&["action"]) => session.apply(&form, outcome),
        _ if !monitors.is_open() => session.apply(&form, outcome),
        _ => Err(FORM),
    }
}

fn snapshot(
    session: &Session,
    monitors: &mut monitor::Session,
    local: &mut onboarding::Session,
    mut outcome: ActionResult,
    mut error: Option<&'static str>,
) -> Value {
    let mut names = Vec::new();
    let mut fields = Vec::new();
    if outcome.protected_launch {
        fields.push(("protectedLaunch", Value::Bool(true)));
    }
    if !outcome.done {
        local.advance_preflight(&session.root, |check, matches| {
            monitors.local_funding_observation(
                &session.root,
                check.wallet,
                check.point,
                check.writer,
                check.unfunded,
                matches,
            )
        });
    }
    if !outcome.done
        && let Some(state) = local.state()
    {
        fields.push(("localEnrollment", state.clone()));
    }
    if !outcome.local_enrollment && !outcome.done {
        if let Some(notice) = monitors.take_notice() {
            outcome.messages.push(notice.into());
        }
        if let Err(message) = monitors.snapshot(&session.root, &mut fields) {
            error.get_or_insert(message);
        }
        match view::wallet_names(session) {
            Ok(wallets) => names = wallets.into_iter().map(string).collect(),
            Err(message) => {
                error.get_or_insert(message);
            }
        }
        if let Some(selected) = &session.selected {
            match view::native_snapshot(session, selected) {
                Ok(wallet) => {
                    if field(&wallet, "restricted") == Some(&Value::Bool(false)) {
                        match send::native_snapshot(selected) {
                            Ok(payment) => fields.push(("payment", payment)),
                            Err(message) => {
                                error.get_or_insert(message);
                            }
                        }
                    }
                    fields.push(("wallet", wallet));
                }
                Err(message) => {
                    error.get_or_insert(message);
                }
            }
        }
    }
    fields.push(("names", Value::Array(names)));
    fields.push((
        "messages",
        Value::Array(outcome.messages.into_iter().map(string).collect()),
    ));
    if let Some((profile, backup)) = outcome.backup {
        append_backup(&mut fields, &mut error, "backup", profile, &backup);
    }
    if let Some((profile, backup)) = local.take_words() {
        append_backup(
            &mut fields,
            &mut error,
            "localEnrollmentWords",
            profile,
            &backup,
        );
    }
    if let Some(error) = error {
        fields.push(("error", string(error)));
    }
    object(fields)
}

fn append_backup(
    fields: &mut Vec<(&'static str, Value)>,
    error: &mut Option<&'static str>,
    key: &'static str,
    profile: crate::contextual::Profile,
    backup: &crate::wallet::MnemonicBackup,
) {
    match std::str::from_utf8(backup.words.as_bytes()) {
        Ok(words) => fields.push((
            key,
            object([
                ("words", string(words)),
                ("network", string(profile.name())),
                ("path", string(backup.path.to_string())),
                ("seedPassphrase", Value::Bool(backup.uses_passphrase)),
            ]),
        )),
        Err(_) => {
            error.get_or_insert(UNAVAILABLE);
        }
    }
}

fn write_frame(output: &mut File, value: &Value) -> Result<()> {
    let body = ProtectedBytes(json::encode(value, Limits::WIRE).map_err(|_| WIRE)?);
    if body.0.len() > MAX_RESPONSE {
        return Err(WIRE);
    }
    output
        .write_all(&(body.0.len() as u32).to_le_bytes())
        .and_then(|()| output.write_all(&body.0))
        .map_err(|_| WIRE)
}

struct ProtectedJson(Value);

impl Drop for ProtectedJson {
    fn drop(&mut self) {
        fn erase(value: &mut Value) {
            match value {
                Value::String(text) | Value::Number(text) => {
                    clear(&mut std::mem::take(text).into_bytes());
                }
                Value::Array(items) => items.iter_mut().for_each(erase),
                Value::Object(fields) => {
                    for (key, value) in fields {
                        clear(&mut std::mem::take(key).into_bytes());
                        erase(value);
                    }
                }
                Value::Null | Value::Bool(_) => {}
            }
        }
        erase(&mut self.0);
    }
}
