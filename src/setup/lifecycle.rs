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
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const START_TIMEOUT: Duration = Duration::from_secs(30);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const START_READY: u8 = b'R';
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
            thread::Builder::new()
                .spawn(move || {
                    let _ = authority.wait();
                })
                .map_err(|_| START_PENDING)?;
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
    let executable = env::current_exe().map_err(|_| CANNOT_LAUNCH)?;
    let (reader, writer) = UnixStream::pair().map_err(|_| CANNOT_LAUNCH)?;
    // Set the timeout while both endpoints are open. macOS can reject
    // SO_RCVTIMEO after the child has closed the other endpoint.
    let timeout = if peer.is_some() {
        START_TIMEOUT
    } else {
        PROBE_TIMEOUT
    };
    reader
        .set_read_timeout(Some(timeout))
        .map_err(|_| CANNOT_LAUNCH)?;
    let mut command = Command::new(executable);
    let work_dir = std::path::Path::new("/");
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
    command
        .env_clear()
        .current_dir(work_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .stderr(Stdio::null())
        .arg("setup")
        .arg(if peer.is_some() {
            "__authority-serve"
        } else {
            "__authority-probe"
        })
        .arg("--directory")
        .arg(layout.root.path());
    if let Some(peer) = peer {
        command.arg("--peer").arg(peer.to_string()).process_group(0);
    }
    command
        .spawn()
        .map(|child| (child, reader))
        .map_err(|_| CANNOT_LAUNCH)
}

fn read_receipt(stream: &mut UnixStream) -> io::Result<Option<u8>> {
    let mut byte = [0];
    let count = stream.read(&mut byte)?;
    Ok((count == 1).then_some(byte[0]))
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
