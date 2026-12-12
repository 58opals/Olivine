//! Owner enrollment records accepted from the measured child on its private pipe.

use super::{
    bootstrap::{Bootstrap, ERROR, INSTALL},
    *,
};
use crate::setup::agent_enrollment::{
    selector::{administrator_path, stable_node},
    update::Binding,
    update_exchange::{publish_regular, read_regular},
};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

const WAIT: Duration = Duration::from_secs(10);
const IMAGE: &str = "owner-engine-sha256";
const PRESENTATION: &str = "owner-presentation-sha256";
const CHANNEL: &str = "owner-channel";

#[derive(Clone, Copy)]
enum End {
    Presentation,
    Engine,
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum Record {
    Check = 0,
    Scope = 1,
    Activation = 2,
    Identity = 3,
}

impl Record {
    fn parse(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Check),
            1 => Ok(Self::Scope),
            2 => Ok(Self::Activation),
            3 => Ok(Self::Identity),
            _ => Err(ERROR),
        }
    }

    fn output(self) -> &'static str {
        match self {
            Self::Scope => "accepted-scope",
            Self::Activation => "accepted-activation",
            Self::Identity => "accepted-identity",
            Self::Check => unreachable!("a check has no durable record"),
        }
    }
}

pub(super) fn inherited() -> Option<UnixStream> {
    let file = File::from(io::stderr().as_fd().try_clone_to_owned().ok()?);
    file.metadata()
        .ok()?
        .file_type()
        .is_socket()
        .then(|| UnixStream::from(OwnedFd::from(file)))
}

pub(super) fn send(
    channel: &UnixStream,
    kind: Record,
    frame: impl FnOnce([u8; 32]) -> Result<Vec<u8>>,
) -> Result<()> {
    channel.set_read_timeout(Some(WAIT)).map_err(|_| ERROR)?;
    channel.set_write_timeout(Some(WAIT)).map_err(|_| ERROR)?;
    let mut pipe = channel;
    pipe.write_all(&[kind as u8]).map_err(|_| ERROR)?;
    let mut challenge = [0; 32];
    pipe.read_exact(&mut challenge).map_err(|_| ERROR)?;
    let bytes = frame(challenge)?;
    if challenge == [0; 32] || bytes.len() > wire::MAX_RECORD {
        return Err(ERROR);
    }
    let size = u16::try_from(bytes.len()).map_err(|_| ERROR)?;
    pipe.write_all(&challenge)
        .and_then(|()| pipe.write_all(&size.to_be_bytes()))
        .and_then(|()| pipe.write_all(&bytes))
        .map_err(|_| ERROR)?;
    let mut reply = [0];
    pipe.read_exact(&mut reply).map_err(|_| ERROR)?;
    if reply == [1] { Ok(()) } else { Err(ERROR) }
}

pub(in crate::setup) fn run(root: &Path) -> Result<()> {
    if !is_pipe(&io::stdin())? || !is_pipe(&io::stdout())? {
        return Err(ERROR);
    }
    let (bootstrap, _lease, command, _) = owner_process(root)?;
    supervise(command, &bootstrap)
}

pub(in crate::setup) fn present(root: &Path) -> Result<()> {
    let (bootstrap, _lease, mut engine, gid) = owner_process(root)?;
    let executable = measured(root, &bootstrap, "OlivineApp", PRESENTATION)?;
    let (front, back) = presentation_pair(&channel_path(root)?)?;
    engine
        .stdin(socket_stdio(&back)?)
        .stdout(socket_stdio(&back)?);
    let mut presentation = Command::new(executable)
        .arg("--protected-wallet-stream")
        .stdin(socket_stdio(&front)?)
        .stdout(socket_stdio(&front)?)
        .stderr(Stdio::null())
        .uid(bootstrap.owner)
        .gid(gid)
        .env_clear()
        .spawn()
        .map_err(|_| ERROR)?;
    drop((front, back));
    let result = supervise(engine, &bootstrap);
    if result.is_err() {
        let _ = presentation.kill();
        let _ = presentation.wait();
        return result;
    }
    if presentation
        .try_wait()
        .map_err(|_| ERROR)?
        .is_some_and(|status| !status.success())
    {
        return Err(ERROR);
    }
    // The window closes both descriptors to release the supervisor. The native
    // application may remain open without its single-use transport.
    Ok(())
}

pub(in crate::setup) fn presentation_check() -> Result<()> {
    let directory = super::update_delivery::installed_sibling(INSTALL)?.ok_or(ERROR)?;
    let bootstrap = Bootstrap::open(directory.clone(), 0)?;
    if crate::macos_paths::effective_uid().map_err(|_| ERROR)? != bootstrap.owner {
        return Err(ERROR);
    }
    let root = directory.parent().ok_or(ERROR)?;
    let engine = measured(root, &bootstrap, "olivine", IMAGE)?;
    if std::env::current_exe().map_err(|_| ERROR)? != engine {
        return Err(ERROR);
    }
    measured(root, &bootstrap, "OlivineApp", PRESENTATION)?;
    let path = channel_path(root)?;
    verify_end(io::stdin().as_fd(), &path, End::Presentation)?;
    verify_end(io::stdout().as_fd(), &path, End::Presentation)
}

pub(in crate::setup) fn engine_streams(input: &File, output: &File) -> Result<()> {
    let directory = super::update_delivery::installed_sibling(INSTALL)?.ok_or(ERROR)?;
    let path = channel_path(directory.parent().ok_or(ERROR)?)?;
    verify_end(input.as_fd(), &path, End::Engine)?;
    verify_end(output.as_fd(), &path, End::Engine)
}

fn channel_path(root: &Path) -> Result<PathBuf> {
    let directory = root.join(CHANNEL);
    administrator_path(&directory, true)?;
    if fs::symlink_metadata(&directory).map_err(|_| ERROR)?.mode() & 0o7777 != 0o700 {
        return Err(ERROR);
    }
    Ok(directory.join("session"))
}

fn presentation_pair(path: &Path) -> Result<(UnixStream, UnixStream)> {
    // The caller holds the owner lease and has verified the administrator-only
    // parent. A prior supervisor can exit between binding and removing the path.
    if let Some(metadata) = match fs::symlink_metadata(path) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(_) => return Err(ERROR),
    } {
        let parent = fs::symlink_metadata(path.parent().ok_or(ERROR)?).map_err(|_| ERROR)?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != parent.uid()
            || !UnixStream::connect(path)
                .is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused)
        {
            return Err(ERROR);
        }
        fs::remove_file(path).map_err(|_| ERROR)?;
    }
    let listener = UnixListener::bind(path).map_err(|_| ERROR)?;
    let pair = UnixStream::connect(path).and_then(|front| {
        let (back, _) = listener.accept()?;
        Ok((front, back))
    });
    drop(listener);
    fs::remove_file(path).map_err(|_| ERROR)?;
    pair.map_err(|_| ERROR)
}

fn socket_stdio(stream: &UnixStream) -> Result<Stdio> {
    Ok(Stdio::from(
        stream.as_fd().try_clone_to_owned().map_err(|_| ERROR)?,
    ))
}

fn verify_end(descriptor: BorrowedFd<'_>, path: &Path, end: End) -> Result<()> {
    let file = File::from(descriptor.try_clone_to_owned().map_err(|_| ERROR)?);
    if !file.metadata().map_err(|_| ERROR)?.file_type().is_socket() {
        return Err(ERROR);
    }
    let stream = UnixStream::from(OwnedFd::from(file));
    let local = stream.local_addr().map_err(|_| ERROR)?;
    let peer = stream.peer_addr().map_err(|_| ERROR)?;
    let (bound, anonymous) = match end {
        End::Presentation => (peer, local),
        End::Engine => (local, peer),
    };
    if bound.as_pathname().map(Path::as_os_str) != Some(path.as_os_str()) || !anonymous.is_unnamed()
    {
        return Err(ERROR);
    }
    Ok(())
}

fn owner_process(root: &Path) -> Result<(Bootstrap, File, Command, u32)> {
    administrator_path(root, true)?;
    let directory = root.join(INSTALL);
    administrator_path(&directory, true)?;
    let bootstrap = Bootstrap::open(directory.clone(), 0)?;
    let image = measured(root, &bootstrap, "olivine", IMAGE)?;
    let catalog = root.join("owner-catalog");
    let metadata = stable_node(&catalog, bootstrap.owner, true)?;
    let gid = bootstrap.installer_record("owner-gid")?.ok_or(ERROR)?;
    let gid = u32::from_be_bytes(gid.try_into().map_err(|_| ERROR)?);
    if metadata.mode() & 0o7777 != 0o700 || gid == 0 || metadata.gid() != gid {
        return Err(ERROR);
    }
    let mutex = directory.join("owner-lease");
    read_regular(&mutex, 0, &[0o600], 0)?.ok_or(ERROR)?;
    let mutex = File::open(mutex).map_err(|_| ERROR)?;
    mutex.try_lock().map_err(|_| ERROR)?;
    let mut command = Command::new(image);
    command
        .args(["setup", "wallet", "--app-session", "--directory"])
        .arg(&catalog)
        .current_dir(catalog)
        .uid(bootstrap.owner)
        .gid(gid)
        .env_clear();
    Ok((bootstrap, mutex, command, gid))
}

fn measured(
    root: &Path,
    bootstrap: &Bootstrap,
    name: &str,
    pin: &str,
) -> Result<std::path::PathBuf> {
    let image = root.join("Olivine.app/Contents/MacOS").join(name);
    administrator_path(&image, false)?;
    let expected = bootstrap.installer_record(pin)?.ok_or(ERROR)?;
    if expected != runner::executable_digest(&image)? {
        return Err(ERROR);
    }
    Ok(image)
}

pub(in crate::setup::agent_enrollment) fn is_pipe(handle: &impl AsFd) -> Result<bool> {
    let fd = handle.as_fd().try_clone_to_owned().map_err(|_| ERROR)?;
    Ok(File::from(fd)
        .metadata()
        .map_err(|_| ERROR)?
        .file_type()
        .is_fifo())
}

fn supervise(mut command: Command, bootstrap: &Bootstrap) -> Result<()> {
    let (parent, child) = UnixStream::pair().map_err(|_| ERROR)?;
    let mut child = command
        .stderr(Stdio::from(OwnedFd::from(child)))
        .spawn()
        .map_err(|_| ERROR)?;
    drop(command);
    let result = serve(parent, bootstrap);
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|_| ERROR)?;
    result?;
    if status.success() { Ok(()) } else { Err(ERROR) }
}

pub(super) fn serve(mut channel: UnixStream, bootstrap: &Bootstrap) -> Result<()> {
    loop {
        let mut operation = [0];
        match channel.read(&mut operation) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("The owner process record channel closed unexpectedly."),
        }
        let kind = Record::parse(operation[0])?;
        let challenge = nonce()?;
        channel
            .set_write_timeout(Some(WAIT))
            .map_err(|_| "The owner process challenge could not be bounded.")?;
        channel
            .write_all(&challenge)
            .map_err(|_| "The owner process did not receive the challenge.")?;
        channel
            .set_read_timeout(Some(WAIT))
            .map_err(|_| "The owner process record could not be bounded.")?;
        let bytes = receive(&mut channel, challenge)
            .map_err(|_| "The owner process record did not match the challenge.")?;
        let valid = accept(bootstrap, kind, challenge, &bytes).is_ok();
        channel
            .set_read_timeout(None)
            .map_err(|_| "The owner process channel could not wait for another record.")?;
        channel
            .write_all(&[u8::from(valid)])
            .map_err(|_| "The owner process did not receive the result.")?;
    }
}

fn receive(pipe: &mut impl Read, challenge: [u8; 32]) -> Result<Vec<u8>> {
    let mut header = [0; 34];
    pipe.read_exact(&mut header).map_err(|_| ERROR)?;
    let (echo, size) = header.split_at(32);
    let size = usize::from(u16::from_be_bytes(
        size.try_into().expect("fixed size field"),
    ));
    if echo != challenge || size > wire::MAX_RECORD {
        return Err(ERROR);
    }
    let mut bytes = vec![0; size];
    pipe.read_exact(&mut bytes).map_err(|_| ERROR)?;
    Ok(bytes)
}

fn proof(
    tag: &[u8; 4],
    bytes: &[u8],
    bootstrap: &Bootstrap,
    challenge: [u8; 32],
    key: &[u8; 33],
) -> Result<Vec<u8>> {
    let body = wire::authenticate(bytes, key)?;
    let mut fields = body.strip_prefix(tag).ok_or(ERROR)?;
    if *take(&mut fields)? != bootstrap.context || *take(&mut fields)? != challenge {
        return Err(ERROR);
    }
    Ok(fields.to_vec())
}

fn accept(bootstrap: &Bootstrap, kind: Record, challenge: [u8; 32], bytes: &[u8]) -> Result<()> {
    bootstrap.installed()?;
    let record = match kind {
        Record::Check => return if bytes.is_empty() { Ok(()) } else { Err(ERROR) },
        Record::Scope => {
            // The scope supplies only the verification key for its proof of
            // possession. The inherited channel supplies process identity.
            let scope = bytes
                .get(68..bytes.len().checked_sub(64).ok_or(ERROR)?)
                .ok_or(ERROR)?;
            let trust = Trust::parse(scope)?;
            if bootstrap.scope(trust.mac_signing, trust.mac_recipient)? != scope {
                return Err(ERROR);
            }
            proof(b"OLPK", bytes, bootstrap, challenge, &trust.mac_signing)?
        }
        Record::Activation | Record::Identity => {
            let scope = bootstrap.record(Record::Scope.output())?.ok_or(ERROR)?;
            let trust = Trust::parse(&scope)?;
            if bootstrap.scope(trust.mac_signing, trust.mac_recipient)? != scope {
                return Err(ERROR);
            }
            let request = bootstrap.record("request")?.ok_or(ERROR)?;
            let time = now()?;
            let existing = bootstrap.record(kind.output())?;
            let resume = matches!(kind, Record::Identity) || existing.as_deref() == Some(bytes);
            let request =
                wire::verify_request(&request, &trust.id, &trust.runner_signing, time, resume)?;
            match kind {
                Record::Activation => {
                    if !sealed_for(bytes, &trust.mac_signing, wire::ACTIVATION, request)? {
                        return Err(ERROR);
                    }
                    bytes.to_vec()
                }
                Record::Identity => {
                    let pin = proof(b"OLPI", bytes, bootstrap, challenge, &trust.mac_signing)?;
                    let activation = bootstrap
                        .record(Record::Activation.output())?
                        .ok_or(ERROR)?;
                    let binding = bootstrap.record("runner-binding")?.ok_or(ERROR)?;
                    let reply = bootstrap.record("reply")?.ok_or(ERROR)?;
                    verify_pin(&trust, request, &pin, &activation, &binding, &reply)?;
                    pin
                }
                _ => unreachable!(),
            }
        }
    };
    bootstrap.installed()?;
    if let Some(existing) = bootstrap.record(kind.output())? {
        return if existing == record {
            Ok(())
        } else {
            Err(ERROR)
        };
    }
    publish_regular(&bootstrap.path, kind.output(), &record)
}

fn sealed_for(bytes: &[u8], key: &[u8; 33], tag: [u8; 4], binding: [u8; 32]) -> Result<bool> {
    let body = wire::authenticate(bytes, key)?;
    Ok(body.len() > 68 && body.starts_with(&tag) && body.get(4..36) == Some(&binding))
}

fn verify_pin(
    trust: &Trust,
    request: [u8; 32],
    pin: &[u8],
    activation: &[u8],
    binding: &[u8],
    reply: &[u8],
) -> Result<()> {
    let ([scope, original, digest, identity], []) = pin.as_chunks::<32>() else {
        return Err(ERROR);
    };
    let activation_id = sha256(activation);
    let body = wire::authenticate(binding, &trust.runner_signing)?;
    if *scope != trust.id
        || *original != request
        || *identity == [0; 32]
        || *digest != sha256(body)
        || body.len() != 148
        || !body.starts_with(b"OLB2")
        || body.get(4..36) != Some(scope)
        || body.get(36..68) != Some(&activation_id)
        || !sealed_for(activation, &trust.mac_signing, wire::ACTIVATION, request)?
        || !sealed_for(reply, &trust.runner_signing, wire::REPLY, activation_id)?
    {
        return Err(ERROR);
    }
    Ok(())
}

pub(in crate::setup::agent_enrollment) fn require_commission(
    installation: &Path,
    runner: &Path,
    configured: &Trust,
    selection: Binding,
    authority: u32,
) -> Result<()> {
    let path = installation.join(INSTALL);
    stable_node(&path, authority, true)?;
    let bootstrap = Bootstrap::open(path, authority)?;
    let load = |name| bootstrap.record(name)?.ok_or(ERROR);
    let scope = load(Record::Scope.output())?;
    if sha256(&scope) != configured.id
        || bootstrap.scope(configured.mac_signing, configured.mac_recipient)? != scope
    {
        return Err(ERROR);
    }
    let request = load("request")?;
    let activation = load(Record::Activation.output())?;
    let binding = load("runner-binding")?;
    let pin = load(Record::Identity.output())?;
    if pin.get(64..96) != Some(&selection.digest) {
        return Err(ERROR);
    }
    let scope_request = wire::verify_request(
        &request,
        &configured.id,
        &configured.runner_signing,
        now()?,
        true,
    )?;
    if scope_request != selection.enrollment {
        return Err(ERROR);
    }
    verify_pin(
        configured,
        scope_request,
        &pin,
        &activation,
        &binding,
        &load("reply")?,
    )?;
    for (name, expected) in [
        ("scope.json", scope.as_slice()),
        ("pairing-request", &request),
        ("activation", &activation),
        ("platform-binding", &binding),
        ("ready", &sha256(&activation)),
    ] {
        let actual = read_regular(
            &runner.join(name),
            configured.uid,
            &[0o600],
            wire::MAX_RECORD,
        )?;
        if actual.as_deref() != Some(expected) {
            return Err(ERROR);
        }
    }
    bootstrap.installed()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        setup::agent_enrollment::tests::{MAC, platform_scope},
        test_fixture::ScratchDirectory,
    };
    use std::{fs, os::unix::fs::PermissionsExt, thread};

    #[test]
    fn presentation_streams_retain_the_exact_bound_end_after_unlink() {
        let scratch = crate::test_fixture::ScratchDirectory::new("owner-channel");
        let path = scratch.path("s");
        let (front, back) = presentation_pair(&path).unwrap();
        assert!(!path.exists());
        assert!(UnixStream::connect(&path).is_err());
        assert!(verify_end(front.as_fd(), &path, End::Presentation).is_ok());
        assert!(verify_end(back.as_fd(), &path, End::Engine).is_ok());
        assert!(verify_end(back.as_fd(), &path, End::Presentation).is_err());
        assert!(verify_end(front.as_fd(), &path, End::Engine).is_err());
        assert!(verify_end(front.as_fd(), &scratch.path("other"), End::Presentation).is_err());
        let (anonymous, _peer) = UnixStream::pair().unwrap();
        assert!(verify_end(anonymous.as_fd(), &path, End::Presentation).is_err());
        let (pipe, _writer) = io::pipe().unwrap();
        assert!(verify_end(pipe.as_fd(), &path, End::Presentation).is_err());
    }

    #[test]
    fn presentation_restart_recovers_only_the_stale_socket() {
        use std::{os::unix::fs::symlink, time::Instant};

        const LISTENER: &str = "OLIVINE_TEST_PRESENTATION_LISTENER";
        if let Some(path) = std::env::var_os(LISTENER) {
            let path = PathBuf::from(path);
            let _listener = UnixListener::bind(&path).unwrap();
            fs::write(path.with_extension("ready"), []).unwrap();
            assert_eq!(io::stdin().read(&mut [0]).unwrap(), 0);
            return;
        }

        let scratch = crate::test_fixture::ScratchDirectory::new("owner-restart");
        let path = scratch.path("s");
        // A sibling spawn in the test runner can inherit its descriptors
        // until exec. Wait for the actual listener process to exit to prove
        // the stale case, just as the supervisor's lifecycle requires.
        let mut active = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "setup::agent_enrollment::owner::launch::tests::presentation_restart_recovers_only_the_stale_socket",
            ])
            .env(LISTENER, &path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + WAIT;
        while !path.with_extension("ready").exists() {
            assert!(
                active.try_wait().unwrap().is_none(),
                "listener exited before it was ready"
            );
            assert!(Instant::now() < deadline, "listener was not ready");
            thread::sleep(Duration::from_millis(5));
        }
        assert!(presentation_pair(&path).is_err());
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());
        drop(active.stdin.take());
        assert!(active.wait().unwrap().success());
        let (front, back) = presentation_pair(&path).unwrap();
        assert!(!path.exists());
        assert!(verify_end(front.as_fd(), &path, End::Presentation).is_ok());
        drop((front, back));

        fs::write(&path, b"retained").unwrap();
        assert!(presentation_pair(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"retained");
        fs::remove_file(&path).unwrap();
        symlink(scratch.path("missing"), &path).unwrap();
        assert!(presentation_pair(&path).is_err());
        assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
    }

    #[test]
    fn an_owner_proof_cannot_be_rewrapped_for_another_challenge_or_replace_the_scope() {
        let scratch = ScratchDirectory::new("owner-origin");
        let uid = fs::metadata(&scratch.0).unwrap().uid();
        let write = |name, bytes: &[u8]| {
            let path = scratch.path(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        };
        write(
            "roles",
            &[uid.to_be_bytes(), (uid + 1).to_be_bytes()].concat(),
        );
        let Value::Object(mut fields) =
            json::parse(&platform_scope(uid + 2, 2), json::Limits::WIRE).unwrap()
        else {
            unreachable!()
        };
        for (key, value) in &mut fields {
            if matches!(key.as_str(), "mac_signing" | "mac_recipient") {
                *value = string("");
            }
        }
        write(
            "scope-template",
            &json::encode(&Value::Object(fields), json::Limits::WIRE).unwrap(),
        );
        let bootstrap = Bootstrap::open(scratch.0.clone(), uid).unwrap();
        let (unused, closed) = UnixStream::pair().unwrap();
        drop(closed);
        assert_eq!(serve(unused, &bootstrap), Ok(()));
        let expected = bootstrap
            .scope(
                secp256k1::public_key(&MAC).unwrap(),
                hpke::public_key(&[10; 32]),
            )
            .unwrap();
        let (parent, child) = UnixStream::pair().unwrap();
        thread::scope(|threads| {
            let server = threads.spawn(|| serve(parent, &bootstrap));
            let mut captured = Vec::new();
            let prove = |scope: &[u8], key: &[u8; 32], challenge: [u8; 32]| {
                wire::signed(
                    [b"OLPK".as_slice(), &bootstrap.context, &challenge, scope].concat(),
                    key,
                )
            };
            send(&child, Record::Scope, |challenge| {
                captured = prove(&expected, &MAC, challenge)?;
                Ok(captured.clone())
            })
            .unwrap();
            assert!(send(&child, Record::Scope, |_| Ok(captured)).is_err());
            assert!(
                send(&child, Record::Scope, |challenge| {
                    prove(&expected, &[11; 32], challenge)
                })
                .is_err()
            );
            let new_key = [31; 32];
            let replacement = bootstrap
                .scope(
                    secp256k1::public_key(&new_key).unwrap(),
                    hpke::public_key(&[32; 32]),
                )
                .unwrap();
            assert!(
                send(&child, Record::Scope, |challenge| {
                    prove(&replacement, &new_key, challenge)
                })
                .is_err()
            );
            assert_eq!(fs::read(scratch.path("accepted-scope")).unwrap(), expected);
            drop(child);
            server.join().unwrap().unwrap();
        });
    }
}
