//! Private, bounded process pipe for the native macOS wallet.

use super::{
    ActionResult, FORM, ProtectedForm, Result, Session, UNAVAILABLE, field,
    http::{ProtectedBytes, clear},
    send, view,
};
use crate::json::{self, Limits, Value, object, string};
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsFd, BorrowedFd},
        unix::fs::FileTypeExt,
    },
};

mod monitor;

const MAX_REQUEST: usize = 16 * 1024;
const MAX_RESPONSE: usize = 128 * 1024;
const PIPE: &str = "The wallet app session requires private input and output pipes.";
const WIRE: &str = "The private wallet app session ended unexpectedly.";

pub(super) fn open(directory: Option<OsString>) -> Result<()> {
    let mut input = pipe(io::stdin().as_fd())?;
    let mut output = pipe(io::stdout().as_fd())?;
    let mut monitors = monitor::Session::new(directory.is_none());
    let mut session = Session::open(directory)?;
    // The dedicated native pipe process keeps this catalog as its working
    // directory before it starts a monitor worker or selects a wallet.
    session
        .root
        .use_as_working_directory()
        .map_err(|_| UNAVAILABLE)?;
    while let Some(frame) = read_frame(&mut input)? {
        let mut outcome = ActionResult::default();
        let error = apply(&mut session, &mut monitors, &frame.0, &mut outcome).err();
        drop(frame);
        let done = outcome.done;
        let reply = ProtectedJson(snapshot(&session, &mut monitors, outcome, error));
        write_frame(&mut output, &reply.0)?;
        if done {
            break;
        }
    }
    Ok(())
}

fn pipe(descriptor: BorrowedFd<'_>) -> Result<File> {
    let file = File::from(descriptor.try_clone_to_owned().map_err(|_| PIPE)?);
    if !file.metadata().map_err(|_| PIPE)?.file_type().is_fifo() {
        return Err(PIPE);
    }
    Ok(file)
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
    frame: &[u8],
    outcome: &mut ActionResult,
) -> Result<()> {
    let mut value = ProtectedJson(json::parse(frame, Limits::WIRE).map_err(|_| FORM)?);
    let form = ProtectedForm::take_json(&mut value.0).map_err(|_| FORM)?;
    match form.get("action") {
        Some("snapshot") if form.has_only(&["action"]) => Ok(()),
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
    mut outcome: ActionResult,
    mut error: Option<&'static str>,
) -> Value {
    let mut names = Vec::new();
    let mut fields = Vec::new();
    if !outcome.done {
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
        match std::str::from_utf8(backup.words.as_bytes()) {
            Ok(words) => fields.push((
                "backup",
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
    if let Some(error) = error {
        fields.push(("error", string(error)));
    }
    object(fields)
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
