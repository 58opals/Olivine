//! On-demand local authority startup and authenticated reuse.

use super::{
    AUTHORITY_UNAVAILABLE, Layout, Owner, OwnerContext, Result, checkpoint, open_authority, output,
};
use crate::local_protocol::{Command as OwnerCommand, ProcessState};
use std::{
    env, io,
    io::Read,
    net::SocketAddr,
    os::{
        fd::OwnedFd,
        unix::{net::UnixStream, process::CommandExt},
    },
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const START_TIMEOUT: Duration = Duration::from_secs(30);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const START_READY: u8 = b'R';
const LOCKED: u8 = b'L';
const UNLOCKED: u8 = b'U';
const BUSY: u8 = b'B';
const INCOMPATIBLE: u8 = b'I';
const UNAVAILABLE: u8 = b'X';

pub(super) const START_PENDING: &str = "Authority startup could not be confirmed. Check setup status before retrying. A starting authority may still finish.";
pub(super) const PROBE_FAILED: &str = "Could not verify the running authority. If it has stopped with stale endpoints, use setup recover-endpoints before restarting.";
pub(super) const AUTHORITY_BUSY: &str =
    "The authority is changing state. Wait for the action to finish, then retry.";
pub(super) const AUTHORITY_INCOMPATIBLE: &str = "The running authority's version does not match this executable. Check the installed version before an orderly restart.";
const CANNOT_LAUNCH: &str =
    "Could not launch a local Olivine process. Check the verified installation.";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Selection {
    Started(ProcessState),
    Reused(ProcessState),
}

pub(super) fn ensure(layout: &Layout, peer: SocketAddr) -> Result<Selection> {
    if !super::MANAGED_SETUP_AVAILABLE {
        return Err(
            "Background setup requires macOS or Linux. Use setup serve for foreground operation.",
        );
    }
    layout.check_existing()?;
    if !layout.endpoints_absent() {
        return check_running(layout).map(Selection::Reused);
    }
    if let Err(error) = layout.require_idle_writers() {
        if !layout.endpoints_absent() {
            return check_running(layout).map(Selection::Reused);
        }
        return Err(error);
    }

    let (mut authority, mut receipt) = spawn(layout, Some(peer))?;
    let ready = read_receipt(&mut receipt);
    drop(receipt);
    let selection = match ready {
        Ok(Some(START_READY)) => check_running(layout).map(Selection::Started),
        Ok(None) if !layout.endpoints_absent() => check_running(layout).map(Selection::Reused),
        Ok(None) => Err(checkpoint::startup_error(layout)),
        _ => Err(START_PENDING),
    };
    match authority.try_wait() {
        Ok(None) => {
            // An owner prompt may keep the launcher alive. Reap the child
            // if it exits before the launcher returns to its caller.
            reap_in_background(authority)?;
        }
        Ok(Some(_)) if matches!(selection, Ok(Selection::Started(_))) => {
            return Err(START_PENDING);
        }
        Err(_) => return Err(START_PENDING),
        Ok(Some(_)) => {}
    }
    selection
}

/// Starts the same locked authority as the foreground command. A caller that
/// times out or exits may use the ordinary authenticated startup retry.
pub(super) fn serve(layout: &Layout, peer: SocketAddr) -> Result<()> {
    let runtime = open_authority(layout, peer)?;
    let _ = output(&[START_READY]);
    runtime.run().map_err(|_| AUTHORITY_UNAVAILABLE)
}

/// Runs in its own short-lived process because connecting to a full Unix socket
/// backlog can block before client framing timeouts begin.
pub(super) fn probe(layout: &Layout) -> Result<()> {
    let Ok(status) = layout.status() else {
        return output(&[UNAVAILABLE]);
    };
    let context = match status.process_state {
        ProcessState::Locked => OwnerContext::Locked,
        ProcessState::Unlocked => Owner::unlocked(layout, status)?.context(),
        _ => return output(&[BUSY]),
    };
    let version = layout.request(context, OwnerCommand::GetRuntimeVersion);
    let marker = match version
        .as_ref()
        .ok()
        .and_then(|reply| reply.runtime_version().ok())
    {
        Some(env!("CARGO_PKG_VERSION")) => match status.process_state {
            ProcessState::Locked => LOCKED,
            ProcessState::Unlocked => UNLOCKED,
            _ => unreachable!("only a stable owner state has a context here"),
        },
        Some(_) => INCOMPATIBLE,
        None => UNAVAILABLE,
    };
    output(&[marker])
}

pub(super) fn check_running(layout: &Layout) -> Result<ProcessState> {
    let (mut probe, mut receipt) = spawn(layout, None)?;
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let marker = read_receipt(&mut receipt);
    if marker.as_ref().is_ok_and(Option::is_some) {
        while Instant::now() < deadline {
            match probe.try_wait() {
                Ok(Some(status)) if status.success() => {
                    layout.root.verify().map_err(|_| PROBE_FAILED)?;
                    return match marker {
                        Ok(Some(LOCKED)) => Ok(ProcessState::Locked),
                        Ok(Some(UNLOCKED)) => Ok(ProcessState::Unlocked),
                        Ok(Some(BUSY)) => Err(AUTHORITY_BUSY),
                        Ok(Some(INCOMPATIBLE)) => Err(AUTHORITY_INCOMPATIBLE),
                        _ => Err(PROBE_FAILED),
                    };
                }
                Ok(None) => thread::sleep(Duration::from_millis(5)),
                _ => break,
            }
        }
    }
    let _ = probe.kill();
    let _ = probe.wait();
    Err(PROBE_FAILED)
}

fn spawn(layout: &Layout, peer: Option<SocketAddr>) -> Result<(Child, UnixStream)> {
    let timeout = if peer.is_some() {
        START_TIMEOUT
    } else {
        PROBE_TIMEOUT
    };
    let action = if peer.is_some() {
        "__authority-serve"
    } else {
        "__authority-probe"
    };
    let work_dir = Path::new("/");
    #[cfg(target_os = "macos")]
    let work_dir =
        if std::os::unix::net::SocketAddr::from_pathname(layout.wallet().join("owner.sock"))
            .is_err()
        {
            layout.root.verify().map_err(|_| CANNOT_LAUNCH)?;
            layout.root.path()
        } else {
            work_dir
        };
    spawn_setup_child(layout.root.path(), work_dir, action, timeout, |command| {
        if let Some(peer) = peer {
            command.arg("--peer").arg(peer.to_string()).process_group(0);
        }
    })
}

fn spawn_setup_child(
    root: &Path,
    work_dir: &Path,
    action: &str,
    timeout: Duration,
    configure: impl FnOnce(&mut Command),
) -> Result<(Child, UnixStream)> {
    let executable = env::current_exe().map_err(|_| CANNOT_LAUNCH)?;
    let (reader, writer) = UnixStream::pair().map_err(|_| CANNOT_LAUNCH)?;
    // macOS can reject SO_RCVTIMEO after the child exits. Set it before spawn.
    reader
        .set_read_timeout(Some(timeout))
        .map_err(|_| CANNOT_LAUNCH)?;
    let mut command = Command::new(executable);
    command
        .env_clear()
        .current_dir(work_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .stderr(Stdio::null())
        .arg("setup")
        .arg(action)
        .arg("--directory")
        .arg(root);
    configure(&mut command);
    // The command keeps its stdout descriptor. Drop it before polling for
    // the child's readiness so an early exit reports EOF.
    let child = command.spawn().map_err(|_| CANNOT_LAUNCH)?;
    drop(command);
    Ok((child, reader))
}

fn reap_in_background(mut child: Child) -> Result<()> {
    thread::Builder::new()
        .spawn(move || {
            let _ = child.wait();
        })
        .map_err(|_| START_PENDING)?;
    Ok(())
}

fn read_receipt(stream: &mut UnixStream) -> io::Result<Option<u8>> {
    let mut byte = [0];
    let count = stream.read(&mut byte)?;
    Ok((count == 1).then_some(byte[0]))
}

/// The wake helper owns the startup lock. The writer survives its launcher
/// and stdio clients and uses the ordinary authority sockets and disk locks.
pub(super) fn wake_local(root: &Path, pin: [u8; 32]) -> Result<()> {
    run_local_child(root, pin, "__local-enrollment-wake", false)
}

pub(super) fn local_writer(root: &Path, pin: [u8; 32]) -> Result<()> {
    run_local_child(root, pin, "__local-enrollment-writer", true)
}

fn run_local_child(root: &Path, pin: [u8; 32], action: &str, detached: bool) -> Result<()> {
    let (mut child, mut receipt) =
        spawn_setup_child(root, root, action, START_TIMEOUT, |command| {
            command
                .arg("--expected-connection")
                .arg(crate::wallet_state::hex(&pin));
            if detached {
                command.process_group(0);
            }
        })?;
    if read_receipt(&mut receipt).ok().flatten() != Some(START_READY) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(START_PENDING);
    }
    if detached {
        reap_in_background(child)?;
    } else if !child.wait().is_ok_and(|status| status.success()) {
        return Err(START_PENDING);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn a_silent_child_cannot_hold_the_start_command_open() {
        let (mut observer, mut child) = UnixStream::pair().unwrap();
        observer
            .set_read_timeout(Some(Duration::from_millis(25)))
            .unwrap();
        let error = read_receipt(&mut observer).unwrap_err();
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "{error}"
        );
        child.write_all(&[START_READY]).unwrap();
        assert_eq!(read_receipt(&mut observer).unwrap(), Some(START_READY));
        drop(child);
        assert_eq!(read_receipt(&mut observer).unwrap(), None);
    }
}
