//! Verify and use the optional local host adapter carried by the app bundle.

use super::super::{super::runner::executable_digest, records::executable};
use crate::{
    file_metadata::same_read,
    json::{self, Limits, Value, object, string},
    macos_paths::{MacLocations, effective_uid},
    setup::{Result, connection::HostEntry},
    wallet_state::unhex,
};
use std::{
    env, fs,
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const ADAPTER: &str = "olivine-local-host";
const MANIFEST: &str = "olivine-local-host.json";
const NAME: &str = "olivine";
const LIMIT: usize = 16 * 1024;
const MANIFEST_LIMIT: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(30);
const TRUST: &str = "The app’s local registration adapter could not be verified.";
const UNAVAILABLE: &str =
    "The local client could not be reached. Open the client and retry registration.";
pub(super) const CONFLICT: &str = "The local client already has a different Olivine registration. Preserve its settings and use the intended installation.";

pub(super) struct Host {
    adapter: PathBuf,
    digest: [u8; 32],
    uid: u32,
    home: PathBuf,
    pub(super) label: String,
}

#[derive(PartialEq, Eq)]
pub(super) enum Registration {
    Missing,
    Conflict,
    Entry(HostEntry),
}

impl Host {
    pub(super) fn discover() -> Result<Option<Self>> {
        let executable = executable()?;
        let Some(macos) = executable
            .parent()
            .filter(|path| path.ends_with("Contents/MacOS"))
        else {
            return Ok(None);
        };
        let contents = macos.parent().ok_or(TRUST)?;
        let bundle = contents
            .parent()
            .filter(|path| path.extension().is_some_and(|ext| ext == "app"))
            .ok_or(TRUST)?;
        let adapter = macos.join(ADAPTER);
        let manifest = contents.join("Resources").join(MANIFEST);
        if !exists(&adapter)? && !exists(&manifest)? {
            return Ok(None);
        }
        let uid = effective_uid().map_err(|_| TRUST)?;
        for directory in [bundle, contents, macos, manifest.parent().ok_or(TRUST)?] {
            let metadata = fs::symlink_metadata(directory).map_err(|_| TRUST)?;
            if !metadata.is_dir()
                || !trusted_mode(&metadata, uid)
                || directory.canonicalize().map_err(|_| TRUST)? != directory
            {
                return Err(TRUST);
            }
        }
        let before = regular(&manifest, uid, false)?;
        let mut file = fs::File::open(&manifest).map_err(|_| TRUST)?;
        let mut data = Vec::new();
        (&mut file)
            .take((MANIFEST_LIMIT + 1) as u64)
            .read_to_end(&mut data)
            .map_err(|_| TRUST)?;
        if data.len() > MANIFEST_LIMIT
            || !same_read(&before, &file.metadata().map_err(|_| TRUST)?)
            || !same_read(&before, &regular(&manifest, uid, false)?)
        {
            return Err(TRUST);
        }
        let parsed = json::parse(&data, Limits::WIRE).map_err(|_| TRUST)?;
        let Value::Object(fields) = &parsed else {
            return Err(TRUST);
        };
        if fields.len() != 3 || !version_one(fields) {
            return Err(TRUST);
        }
        let label = text(fields, "label")?.to_owned();
        if label.trim() != label
            || label.is_empty()
            || label.len() > 96
            || label.chars().any(char::is_control)
        {
            return Err(TRUST);
        }
        let digest = unhex(text(fields, "sha256")?).map_err(|_| TRUST)?;
        let home = env::var_os("HOME").ok_or(UNAVAILABLE)?;
        let home = MacLocations::for_home(Path::new(&home))
            .map_err(|_| UNAVAILABLE)?
            .home;
        let host = Self {
            adapter,
            digest,
            uid,
            home,
            label,
        };
        let verified = Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(bundle)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if !verified || !same_read(&before, &regular(&manifest, uid, false)?) {
            return Err(TRUST);
        }
        host.check_adapter()?;
        Ok(Some(host))
    }

    fn check_adapter(&self) -> Result<fs::Metadata> {
        let before = regular(&self.adapter, self.uid, true)?;
        let mut signature = [0; 4];
        fs::File::open(&self.adapter)
            .and_then(|mut file| file.read_exact(&mut signature))
            .map_err(|_| TRUST)?;
        if !matches!(
            signature,
            [0xcf, 0xfa, 0xed, 0xfe] | [0xca, 0xfe, 0xba, 0xbe] | [0xca, 0xfe, 0xba, 0xbf]
        ) || executable_digest(&self.adapter).map_err(|_| TRUST)? != self.digest
            || !same_read(&before, &regular(&self.adapter, self.uid, true)?)
        {
            return Err(TRUST);
        }
        Ok(before)
    }

    pub(super) fn read(&self) -> Result<Registration> {
        self.call("read", None)
    }

    pub(super) fn ensure(&self, expected: &HostEntry) -> Result<()> {
        match self.read()? {
            Registration::Entry(entry) if entry == *expected => return Ok(()),
            Registration::Missing => (),
            _ => return Err(CONFLICT),
        }
        match self.call("ensure", Some(expected))? {
            Registration::Entry(entry) if entry == *expected => (),
            Registration::Missing => return Err(UNAVAILABLE),
            _ => return Err(CONFLICT),
        }
        match self.read()? {
            Registration::Entry(entry) if entry == *expected => Ok(()),
            Registration::Missing => Err(UNAVAILABLE),
            _ => Err(CONFLICT),
        }
    }

    pub(super) fn remove(&self, expected: &HostEntry) -> Result<()> {
        remove_matching(expected, |action, entry| self.call(action, entry))
    }

    fn call(&self, action: &str, entry: Option<&HostEntry>) -> Result<Registration> {
        let mut fields = vec![
            ("version", Value::Number("1".into())),
            ("action", string(action)),
            ("name", string(NAME)),
        ];
        if let Some(entry) = entry {
            fields.push(("entry", entry.clone().into_value()));
        }
        let bytes = json::encode(&object(fields), Limits::WIRE).map_err(|_| TRUST)?;
        if bytes.len() > LIMIT {
            return Err(TRUST);
        }
        let measured = self.check_adapter()?;
        let mut child = Command::new(&self.adapter)
            .env_clear()
            .env("HOME", &self.home)
            .current_dir(&self.home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| UNAVAILABLE)?;
        let reply = exchange(&mut child, bytes);
        if reply.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let bytes = reply?;
        if !same_read(&measured, &regular(&self.adapter, self.uid, true)?) {
            return Err(TRUST);
        }
        response(&bytes)
    }
}

fn remove_matching(
    expected: &HostEntry,
    mut call: impl FnMut(&str, Option<&HostEntry>) -> Result<Registration>,
) -> Result<()> {
    match call("read", None)? {
        Registration::Entry(entry) if entry == *expected => (),
        Registration::Missing => return Ok(()),
        _ => return Err(CONFLICT),
    }
    match call("remove", Some(expected))? {
        Registration::Missing => (),
        Registration::Conflict => return Err(CONFLICT),
        Registration::Entry(_) => return Err(UNAVAILABLE),
    }
    match call("read", None)? {
        Registration::Missing => Ok(()),
        Registration::Entry(entry) if entry == *expected => Err(UNAVAILABLE),
        _ => Err(CONFLICT),
    }
}

fn exchange(child: &mut Child, bytes: Vec<u8>) -> Result<Vec<u8>> {
    let mut input = child.stdin.take().ok_or(UNAVAILABLE)?;
    let mut output = child.stdout.take().ok_or(UNAVAILABLE)?;
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::Builder::new()
        .spawn(move || {
            let reply = (|| {
                input.write_all(&(bytes.len() as u32).to_le_bytes())?;
                input.write_all(&bytes)?;
                drop(input);
                let mut size = [0; 4];
                output.read_exact(&mut size)?;
                let size = u32::from_le_bytes(size) as usize;
                if !(1..=LIMIT).contains(&size) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let mut reply = vec![0; size];
                output.read_exact(&mut reply)?;
                if output.read(&mut [0])? != 0 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Ok::<_, io::Error>(reply)
            })();
            let _ = sender.send(reply);
        })
        .map_err(|_| UNAVAILABLE)?;
    let deadline = Instant::now() + TIMEOUT;
    let reply = receiver
        .recv_timeout(TIMEOUT)
        .map_err(|_| UNAVAILABLE)?
        .map_err(|_| UNAVAILABLE)?;
    loop {
        if let Some(status) = child.try_wait().map_err(|_| UNAVAILABLE)? {
            return if status.success() {
                Ok(reply)
            } else {
                Err(UNAVAILABLE)
            };
        }
        if Instant::now() >= deadline {
            return Err(UNAVAILABLE);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn response(bytes: &[u8]) -> Result<Registration> {
    let parsed = json::parse(bytes, Limits::WIRE).map_err(|_| UNAVAILABLE)?;
    let Value::Object(fields) = &parsed else {
        return Err(UNAVAILABLE);
    };
    if !version_one(fields) {
        return Err(UNAVAILABLE);
    }
    match (
        text(fields, "status").map_err(|_| UNAVAILABLE)?,
        fields.len(),
    ) {
        ("missing", 2) => Ok(Registration::Missing),
        ("conflict", 2) => Ok(Registration::Conflict),
        ("entry", 3) => {
            let Some(Value::Object(entry)) = value(fields, "entry") else {
                return Err(UNAVAILABLE);
            };
            if entry.len() != 2 {
                return Err(UNAVAILABLE);
            }
            let command = text(entry, "command").map_err(|_| UNAVAILABLE)?.to_owned();
            let Some(Value::Array(args)) = value(entry, "args") else {
                return Err(UNAVAILABLE);
            };
            let args = args
                .iter()
                .map(|arg| match arg {
                    Value::String(arg) => Ok(arg.clone()),
                    _ => Err(UNAVAILABLE),
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(Registration::Entry(HostEntry { command, args }))
        }
        _ => Err(UNAVAILABLE),
    }
}

fn version_one(fields: &[(String, Value)]) -> bool {
    matches!(value(fields, "version"), Some(Value::Number(version)) if version == "1")
}

fn text<'a>(fields: &'a [(String, Value)], name: &str) -> Result<&'a str> {
    match value(fields, name) {
        Some(Value::String(value)) => Ok(value),
        _ => Err(TRUST),
    }
}

fn value<'a>(fields: &'a [(String, Value)], name: &str) -> Option<&'a Value> {
    fields
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(TRUST),
    }
}

fn regular(path: &Path, uid: u32, execute: bool) -> Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path).map_err(|_| TRUST)?;
    if !metadata.is_file()
        || !trusted_mode(&metadata, uid)
        || metadata.nlink() != 1
        || (execute && metadata.mode() & 0o100 == 0)
        || path.canonicalize().map_err(|_| TRUST)? != path
    {
        return Err(TRUST);
    }
    Ok(metadata)
}

fn trusted_mode(metadata: &fs::Metadata, uid: u32) -> bool {
    (metadata.uid() == uid || metadata.uid() == 0) && metadata.mode() & 0o7022 == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn adapter_removal_checks_the_entry_and_reads_back_absence() {
        let expected = HostEntry {
            command: "/app/olivine".into(),
            args: vec!["setup".into(), "mcp".into()],
        };
        let mut replies = VecDeque::from([
            ("read", Registration::Entry(expected.clone())),
            ("remove", Registration::Missing),
            ("read", Registration::Missing),
        ]);
        remove_matching(&expected, |action, entry| {
            let (next, response) = replies.pop_front().unwrap();
            assert_eq!(action, next);
            assert!(entry == (next == "remove").then_some(&expected));
            Ok(response)
        })
        .unwrap();
        assert!(replies.is_empty());

        assert_eq!(
            remove_matching(&expected, |action, _| {
                assert_eq!(action, "read");
                Ok(Registration::Conflict)
            }),
            Err(CONFLICT),
        );
        assert!(
            remove_matching(&expected, |action, _| {
                assert_eq!(action, "read");
                Ok(Registration::Missing)
            })
            .is_ok()
        );
    }

    #[test]
    fn adapter_needs_an_exact_versioned_registration_projection() {
        assert!(matches!(
            response(br#"{"version":1,"status":"missing"}"#),
            Ok(Registration::Missing)
        ));
        assert!(matches!(
            response(br#"{"status":"conflict","version":1}"#),
            Ok(Registration::Conflict)
        ));
        let reply = br#"{"entry":{"args":["setup","mcp"],"command":"/app/olivine"},"status":"entry","version":1}"#;
        assert!(matches!(response(reply), Ok(Registration::Entry(entry))
            if entry.command == "/app/olivine" && entry.args == ["setup", "mcp"]));
        for refused in [
            &br#"{"version":2,"status":"missing"}"#[..],
            br#"{"version":1,"status":"missing","entry":null}"#,
            br#"{"version":1,"status":"entry","entry":{"command":"/app/olivine","args":[],"env":{}}}"#,
            br#"{"version":1,"status":"entry","entry":{"command":"/app/olivine","args":[0]}}"#,
        ] {
            assert!(response(refused).is_err());
        }
    }
}
