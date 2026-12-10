//! Protected executable selection and foreground authority supervision.

use super::update::{Binding, COMMIT, INVALID_PROPOSAL, Proposal};
use super::update_exchange::{EXCHANGE, EXCHANGE_ERROR, Exchange};
use super::{PrivateDirectory, Result, STORAGE, Trust, hex, now, read, replace, runner, wire};
use crate::{
    json::{self, Limits, Value, object, string},
    macos_paths::effective_uid,
    setup::{Layout, layout::check_socket_path, output, setup_path},
};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::{self, File, Metadata, TryLockError},
    io::{self, Read},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        process::CommandExt,
    },
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
};

const HISTORY: &str = "selections";
const MAX_HISTORY: usize = 1024 * 1024;
const PATH: &str =
    "The installation is outside protected administrator storage or its files changed.";
const BUSY: &str = "The previous writer is active or cannot be verified stopped.";
const ORDER: &str = "The update does not advance the current protected executable selection.";
const PROBE: &str = "__protected-writers-idle";
const HELD: u8 = 0xa2;

pub(in crate::setup) enum Action {
    Selection,
    Activate,
    OfferUpdate,
    ApplyDelivered,
    Writer,
    #[cfg(target_os = "macos")]
    Owner,
    #[cfg(target_os = "macos")]
    Presentation,
    #[cfg(target_os = "macos")]
    OpenWriter,
    #[cfg(target_os = "macos")]
    Bridge,
    IdleProbe,
}

impl Action {
    pub(in crate::setup) fn parse(text: &OsStr) -> Option<Self> {
        Some(match text.to_str()? {
            "protected-selection" => Self::Selection,
            "protected-update" => Self::Activate,
            "protected-offer-update" => Self::OfferUpdate,
            "protected-update-ready" => Self::ApplyDelivered,
            "protected-writer" => Self::Writer,
            #[cfg(target_os = "macos")]
            "protected-owner" => Self::Owner,
            #[cfg(target_os = "macos")]
            "protected-present" => Self::Presentation,
            #[cfg(target_os = "macos")]
            "protected-open-writer" => Self::OpenWriter,
            #[cfg(target_os = "macos")]
            "protected-bridge" => Self::Bridge,
            PROBE => Self::IdleProbe,
            _ => return None,
        })
    }

    pub(in crate::setup) fn run(self, root: &Path) -> Result<()> {
        let uid = effective_uid().map_err(|_| PATH)?;
        if matches!(self, Self::IdleProbe) {
            return if uid != 0 {
                idle_probe(root)
            } else {
                Err(PATH)
            };
        }
        if uid != 0 {
            return Err(PATH);
        }
        administrator_path(root, true)?;
        #[cfg(target_os = "macos")]
        if matches!(self, Self::Owner) {
            return super::owner::launch::run(root);
        }
        #[cfg(target_os = "macos")]
        if matches!(self, Self::Presentation) {
            return super::owner::launch::present(root);
        }
        let mut selector = Selector::open(root, 0)?;
        match self {
            Self::Selection => selector.report(&selector.history()?),
            Self::Activate => {
                if !fs::symlink_metadata(root.join(EXCHANGE))
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
                {
                    return Err(EXCHANGE_ERROR);
                }
                let (proposal, approval) = input()?;
                selector.activate(&proposal, &approval)
            }
            Self::OfferUpdate => {
                let text = read_input(2 * super::update::SIGNED_PROPOSAL + 64)?;
                selector.offer_update(&wire::parse_text(&text)?)
            }
            Self::ApplyDelivered => selector.apply_delivered(),
            Self::Writer => selector.run_writer(),
            #[cfg(target_os = "macos")]
            Self::OpenWriter => selector.run_commissioned(false),
            #[cfg(target_os = "macos")]
            Self::Bridge => selector.run_commissioned(true),
            #[cfg(target_os = "macos")]
            Self::Owner | Self::Presentation => unreachable!(),
            Self::IdleProbe => unreachable!(),
        }
    }
}

struct Selector {
    root: PathBuf,
    control: PrivateDirectory,
    trust: Trust,
    binding: Binding,
    gid: u32,
    owner: u32,
}

struct Selection {
    revision: u64,
    digest: [u8; 32],
    retired: BTreeSet<[u8; 32]>,
    approvals: Vec<u8>,
}

impl Selector {
    fn open(root: &Path, owner: u32) -> Result<Self> {
        let control = root.join("control");
        stable_node(&control, owner, true)?;
        let control = PrivateDirectory::open(control).map_err(|_| PATH)?;
        if control.owner() != owner {
            return Err(PATH);
        }
        let trust = Trust::read(&control)?;
        if trust.platform.is_none() {
            return Err(INVALID_PROPOSAL);
        }
        let bytes: [u8; 64] = control
            .read("enrollment-binding")
            .map_err(|_| STORAGE)?
            .ok_or(STORAGE)?;
        let (enrollment, digest) = (&bytes[..32], &bytes[32..]);
        let binding = Binding {
            enrollment: enrollment.try_into().expect("fixed binding length"),
            digest: digest.try_into().expect("fixed binding length"),
        };
        let gid = u32::from_be_bytes(
            control
                .read("writer-gid")
                .map_err(|_| STORAGE)?
                .ok_or(STORAGE)?,
        );
        if gid == 0 || [binding.enrollment, binding.digest].contains(&[0; 32]) {
            return Err(STORAGE);
        }
        Ok(Self {
            root: root.into(),
            control,
            trust,
            binding,
            gid,
            owner,
        })
    }

    fn history(&self) -> Result<Selection> {
        let approvals = read(&self.control, HISTORY, MAX_HISTORY)?.ok_or(STORAGE)?;
        let (records, tail) = approvals.as_chunks::<COMMIT>();
        if !tail.is_empty() {
            return Err(STORAGE);
        }
        let mut selection = Selection {
            revision: 0,
            digest: self.trust.launcher,
            retired: BTreeSet::new(),
            approvals: Vec::new(),
        };
        for record in records {
            let proposal = Proposal::verify(record, &self.trust, self.binding)?;
            selection.advance(&proposal)?;
        }
        selection.approvals = approvals;
        Ok(selection)
    }

    fn image(&self, digest: [u8; 32]) -> Result<PathBuf> {
        let images = self.root.join("images");
        stable_node(&images, self.owner, true)?;
        let selected = images.join(hex(&digest));
        stable_node(&selected, self.owner, true)?;
        let executable = selected.join("olivine");
        stable_node(&executable, self.owner, false)?;
        if runner::executable_digest(&executable)? != digest {
            return Err(PATH);
        }
        Ok(executable)
    }

    fn writer_directory(&self) -> Result<PathBuf> {
        let runner = self.root.join("runner");
        let wallet = runner.join("dedicated");
        for path in [&runner, &wallet] {
            let meta = stable_node(path, self.trust.uid, true)?;
            if meta.gid() != self.gid || meta.mode() & 0o7777 != 0o700 {
                return Err(PATH);
            }
        }
        check_socket_path(&wallet)?;
        Ok(wallet)
    }

    fn lease(&self) -> Result<File> {
        self.control.verify().map_err(|_| PATH)?;
        let path = self.control.child("writer-lease");
        let meta = fs::symlink_metadata(&path).map_err(|_| PATH)?;
        if !meta.is_file()
            || meta.uid() != self.owner
            || meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o600
            || meta.len() != 0
        {
            return Err(PATH);
        }
        no_acl(&path)?;
        let file = File::open(path).map_err(|_| PATH)?;
        file.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => BUSY,
            TryLockError::Error(_) => PATH,
        })?;
        Ok(file)
    }

    fn as_writer(&self, executable: &Path, operation: &str, directory: &Path) -> Command {
        let mut command = Command::new(executable);
        command
            .args(["setup", operation, "--directory"])
            .arg(directory)
            .current_dir(directory)
            .env_clear()
            .uid(self.trust.uid)
            .gid(self.gid);
        command
    }

    fn run_writer(&self) -> Result<()> {
        let lease = self.lease()?;
        let selection = self.history()?;
        let executable = self.image(selection.digest)?;
        let directory = self.writer_directory()?;
        #[cfg(target_os = "macos")]
        match fs::symlink_metadata(self.root.join("owner-enrollment")) {
            Ok(_) => self.require_commission(&directory)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(PATH),
        }
        let mut command = self.as_writer(&executable, "serve", &directory);
        command
            .arg("--peer")
            .arg(self.trust.runner_peer.to_string());
        launch_with_lease(&mut command, lease)?
            .wait()
            .map_err(|_| BUSY)?
            .success()
            .then_some(())
            .ok_or(BUSY)
    }

    #[cfg(target_os = "macos")]
    fn require_commission(&self, wallet: &Path) -> Result<()> {
        super::owner::launch::require_commission(
            &self.root,
            wallet.parent().ok_or(PATH)?,
            &self.trust,
            self.binding,
            self.owner,
        )
    }

    #[cfg(target_os = "macos")]
    fn run_commissioned(&self, bridge: bool) -> Result<()> {
        use super::owner::launch::is_pipe;

        let socket = self.root.join("access.sock");
        if !fs::symlink_metadata(&socket)
            .map_err(|_| PATH)?
            .file_type()
            .is_socket()
            || (bridge && (!is_pipe(&io::stdin())? || !is_pipe(&io::stdout())?))
        {
            return Err(PATH);
        }
        let wallet = self.writer_directory()?;
        self.require_commission(&wallet)?;
        let mut control =
            PrivateDirectory::open(self.control.path().to_owned()).map_err(|_| PATH)?;
        control.lock()?;
        let lease = self.lease();
        if !matches!(lease, Err(BUSY)) {
            return Err("Start the commissioned writer before opening its wallet or client.");
        }
        let executable = self.image(self.history()?.digest)?;
        let action = if bridge {
            "agent-enrollment-mcp"
        } else {
            "agent-enrollment-open-writer"
        };
        let mut command = self.as_writer(&executable, action, wallet.parent().ok_or(PATH)?);
        command.arg("--access-socket").arg(socket);
        if !bridge {
            command.stdin(Stdio::null());
        }
        let mut child = command.spawn().map_err(|_| PATH)?;
        drop(command);
        drop(control);
        if child.wait().map_err(|_| PATH)?.success() {
            Ok(())
        } else {
            Err("The commissioned writer or client did not complete the request.")
        }
    }

    fn activate(&mut self, signed: &[u8], approval: &[u8]) -> Result<()> {
        self.commit(signed, approval, None)
    }

    fn commit(
        &mut self,
        signed: &[u8],
        approval: &[u8],
        exchange: Option<&Exchange>,
    ) -> Result<()> {
        let _lease = self.lease()?;
        self.control.lock()?;
        verify_waiting(exchange, signed)?;
        let (selection, pending) = self.prepare_update(signed, approval)?;
        let Some(proposal) = pending else {
            return self.report(&selection);
        };
        let directory = self.writer_directory()?;
        let supervisor = std::env::current_exe().map_err(|_| PATH)?;
        administrator_path(&supervisor, false)?;
        let mut held = IdleChild::start(self.as_writer(&supervisor, PROBE, &directory))?;
        if held.0.try_wait().map_err(|_| BUSY)?.is_some() {
            return Err(BUSY);
        }
        verify_waiting(exchange, signed)?;
        self.publish(&selection, &proposal)?;
        drop(held);
        self.report(&selection)
    }

    fn exchange(&self) -> Result<Exchange> {
        let path = self.root.join(EXCHANGE);
        stable_node(&path, self.owner, true)?;
        let exchange = Exchange::open(path, self.owner)?;
        exchange.pins.check(&self.trust, self.binding)?;
        Ok(exchange)
    }

    fn offer_update(&mut self, bytes: &[u8]) -> Result<()> {
        self.control.lock()?;
        let exchange = self.exchange()?;
        let proposal = Proposal::verify(bytes, &self.trust, self.binding)?;
        if !proposal.approved.is_empty() {
            return Err(INVALID_PROPOSAL);
        }
        let mut selection = self.history()?;
        self.image(selection.digest)?;
        selection.advance(&proposal)?;
        proposal.current(now()?)?;
        self.image(selection.digest)?;
        exchange.publish_proposal(&proposal)
    }

    fn apply_delivered(&mut self) -> Result<()> {
        let exchange = self.exchange()?;
        let bytes = exchange.proposal()?.ok_or(EXCHANGE_ERROR)?;
        let request = Proposal::verify(&bytes, &self.trust, self.binding)?;
        let (proposal, approval) = exchange.response(&request)?;
        self.commit(&proposal, &approval, Some(&exchange))
    }

    fn prepare_update<'a>(
        &self,
        signed: &'a [u8],
        approval: &[u8],
    ) -> Result<(Selection, Option<Proposal<'a>>)> {
        let mut selection = self.history()?;
        let proposal = Proposal::verify(signed, &self.trust, self.binding)?;
        if !proposal.approved.is_empty() {
            return Err(INVALID_PROPOSAL);
        }
        let owner_signature = proposal.verify_approval(approval, &self.trust)?;
        let record = [signed, owner_signature.as_slice()].concat();
        if selection.approvals.ends_with(&record) {
            return Ok((selection, None));
        }
        proposal.current(now()?)?;
        selection.advance(&proposal)?;
        if selection.approvals.len() + COMMIT > MAX_HISTORY {
            return Err(STORAGE);
        }
        // Check the installed target only after authenticating the exact decision.
        self.image(selection.digest)?;
        selection.approvals.extend_from_slice(&record);
        Ok((selection, Some(proposal)))
    }

    fn publish(&self, selection: &Selection, proposal: &Proposal<'_>) -> Result<()> {
        proposal.current(now()?)?;
        replace(&self.control, HISTORY, &selection.approvals)
    }

    fn report(&self, selection: &Selection) -> Result<()> {
        let executable = self.image(selection.digest)?;
        let mut fields = vec![
            ("scope", string(hex(&self.trust.id))),
            ("binding", string(hex(&self.binding.digest))),
            ("revision", Value::Number(selection.revision.to_string())),
            ("executable", string(executable.to_str().ok_or(PATH)?)),
            ("executableSha256", string(hex(&selection.digest))),
        ];
        if let Some(record) = selection.approvals.rchunks_exact(COMMIT).next() {
            let approved = Proposal::verify(record, &self.trust, self.binding)?;
            fields.push(("approval", string(wire::text(&approved.approval_record()))));
        }
        let mut bytes = json::encode(&object(fields), Limits::WIRE).map_err(|_| STORAGE)?;
        bytes.push(b'\n');
        output(&bytes)
    }
}

fn verify_waiting(exchange: Option<&Exchange>, signed: &[u8]) -> Result<()> {
    if let Some(exchange) = exchange
        && exchange.proposal()?.as_deref() != Some(signed)
    {
        return Err(EXCHANGE_ERROR);
    }
    Ok(())
}

impl Selection {
    fn advance(&mut self, proposal: &Proposal<'_>) -> Result<()> {
        let transition = &proposal.transition;
        if transition.previous != self.revision
            || transition.old != self.digest
            || self.retired.contains(&transition.new)
        {
            return Err(ORDER);
        }
        self.retired.insert(self.digest);
        self.revision = transition.revision;
        self.digest = transition.new;
        Ok(())
    }
}

#[cfg(all(test, target_os = "macos"))]
pub(super) mod fixture {
    use super::*;

    pub(in crate::setup::agent_enrollment) fn offer(
        root: &Path,
        owner: u32,
        proposal: &[u8],
    ) -> Result<()> {
        Selector::open(root, owner)?.offer_update(proposal)
    }

    pub(in crate::setup::agent_enrollment) fn select(root: &Path, owner: u32) -> Result<()> {
        let selector = Selector::open(root, owner)?;
        let exchange = selector.exchange()?;
        let bytes = exchange.proposal()?.ok_or(EXCHANGE_ERROR)?;
        let request = Proposal::verify(&bytes, &selector.trust, selector.binding)?;
        let (proposal, approval) = exchange.response(&request)?;
        let _lease = selector.lease()?;
        let (current, pending) = selector.prepare_update(&proposal, &approval)?;
        if let Some(pending) = pending {
            selector.publish(&current, &pending)?;
        }
        Ok(())
    }
}

fn launch_with_lease(command: &mut Command, lease: File) -> Result<Child> {
    // Keep the open file description in the foreground authority. A killed
    // supervisor cannot free the lease while that authority still holds fd 0.
    command.stdin(Stdio::from(lease)).spawn().map_err(|_| PATH)
}

pub(super) fn administrator_path(path: &Path, directory: bool) -> Result<()> {
    if !path.is_absolute()
        || path.to_str().is_none()
        || path.components().any(|part| part == Component::ParentDir)
    {
        return Err(PATH);
    }
    for ancestor in path
        .ancestors()
        .skip(1)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        stable_node(ancestor, 0, true)?;
    }
    stable_node(path, 0, directory)?;
    Ok(())
}

pub(super) fn stable_node(path: &Path, owner: u32, directory: bool) -> Result<Metadata> {
    let meta = fs::symlink_metadata(path).map_err(|_| PATH)?;
    let mode = meta.mode() & 0o7777;
    let valid = if directory {
        meta.is_dir() && mode & 0o022 == 0
    } else {
        meta.is_file() && meta.nlink() == 1 && matches!(mode, 0o555 | 0o755)
    };
    if meta.uid() != owner || !valid {
        return Err(PATH);
    }
    no_acl(path)?;
    Ok(meta)
}

fn no_acl(_path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    crate::macos_paths::check_no_acl(_path).map_err(|_| PATH)?;
    Ok(())
}

fn pipe() -> Result<File> {
    let descriptor = std::os::fd::AsFd::as_fd(&io::stdin())
        .try_clone_to_owned()
        .map_err(|_| PATH)?;
    let file = File::from(descriptor);
    if !file.metadata().map_err(|_| PATH)?.file_type().is_fifo() {
        return Err(PATH);
    }
    Ok(file)
}

fn read_input(limit: usize) -> Result<String> {
    let mut text = String::new();
    pipe()?
        .take(limit as u64)
        .read_to_string(&mut text)
        .map_err(|_| INVALID_PROPOSAL)?;
    if text.len() == limit {
        return Err(INVALID_PROPOSAL);
    }
    Ok(text)
}

fn input() -> Result<(Vec<u8>, Vec<u8>)> {
    let text = read_input(4 * wire::MAX_RECORD + 64)?;
    let mut lines = text.lines();
    let proposal = wire::parse_text(lines.next().ok_or(INVALID_PROPOSAL)?)?;
    let approval = wire::parse_text(lines.next().ok_or(INVALID_PROPOSAL)?)?;
    if lines.next().is_some() {
        return Err(INVALID_PROPOSAL);
    }
    Ok((proposal, approval))
}

fn idle_probe(directory: &Path) -> Result<()> {
    let mut input = pipe()?;
    let layout = Layout::open(setup_path(directory.as_os_str())?)?;
    layout.check_existing()?;
    let _writers = layout.hold_idle_writers()?;
    if !layout.endpoints_absent() {
        return Err(BUSY);
    }
    output(&[HELD])?;
    // Keep both actual writer locks until the selecting parent closes the pipe.
    if input.read(&mut [0]).map_err(|_| BUSY)? != 0 {
        return Err(BUSY);
    }
    Ok(())
}

struct IdleChild(Child);

impl IdleChild {
    fn start(mut command: Command) -> Result<Self> {
        let mut child = Self(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|_| BUSY)?,
        );
        let mut marker = [0];
        child
            .0
            .stdout
            .as_mut()
            .ok_or(BUSY)?
            .read_exact(&mut marker)
            .map_err(|_| BUSY)?;
        if marker != [HELD] {
            return Err(BUSY);
        }
        Ok(child)
    }
}

impl Drop for IdleChild {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        hash::sha256,
        setup::agent_enrollment::tests::{ACCESS, MAC, platform_scope},
        test_fixture::ScratchDirectory,
    };
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn image(root: &Path, contents: &[u8]) -> ([u8; 32], PathBuf) {
        let digest = sha256(contents);
        let slot = root.join("images").join(hex(&digest));
        fs::create_dir(&slot).unwrap();
        let path = slot.join("olivine");
        fs::write(&path, contents).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        (digest, path)
    }

    #[test]
    fn protected_selection_rechecks_inputs_and_retains_the_latest_approval() {
        let scratch = ScratchDirectory::new("protected-selection");
        let root = &scratch.0;
        fs::create_dir(root.join("images")).unwrap();
        let control = PrivateDirectory::create(root.join("control")).unwrap();
        let (initial, _) = image(root, b"initial bytes");
        let (first, first_path) = image(root, b"first replacement");
        let (second, second_path) = image(root, b"second replacement");
        let owner = control.owner();
        let scope = json::parse(&platform_scope(owner.max(1), 2), Limits::WIRE).unwrap();
        let Value::Object(mut fields) = scope else {
            unreachable!()
        };
        fields
            .iter_mut()
            .find(|(key, _)| key == "launcher_sha256")
            .unwrap()
            .1 = string(hex(&initial));
        control
            .publish(
                super::super::SCOPE,
                &json::encode(&Value::Object(fields), Limits::WIRE).unwrap(),
            )
            .unwrap();
        control
            .publish("enrollment-binding", [[23; 32], [24; 32]].as_flattened())
            .unwrap();
        control.publish("writer-gid", &1u32.to_be_bytes()).unwrap();
        control.publish("writer-lease", b"").unwrap();
        assert!(Selector::open(root, owner).unwrap().history().is_err());
        control.publish(HISTORY, b"").unwrap();
        let mut selector = Selector::open(root, owner).unwrap();
        assert_eq!(selector.history().unwrap().digest, initial);
        let time = now().unwrap();
        let scope = selector.trust.id;
        let enrollment = selector.binding.enrollment;
        let record =
            |previous, old, revision, new, expires: u64, binding: [u8; 32], signer: [u8; 32]| {
                let mut body = b"OLUP".to_vec();
                body.extend_from_slice(&enrollment);
                body.extend_from_slice(&scope);
                body.extend_from_slice(&binding);
                super::super::update::Transition {
                    previous,
                    old,
                    revision,
                    new,
                }
                .append(&mut body);
                body.extend_from_slice(&(time - 20).to_be_bytes());
                body.extend_from_slice(&expires.to_be_bytes());
                body.extend_from_slice(&[42; 32]);
                let signed = wire::signed(body, &signer).unwrap();
                // An independent owner message layout binds the approved proposal.
                let mut owner_message = b"OLUA".to_vec();
                owner_message.extend_from_slice(&signed[36..180]);
                owner_message.extend_from_slice(&sha256(&signed[..signed.len() - 64]));
                (signed, wire::signed(owner_message, &MAC).unwrap())
            };
        let binding = selector.binding.digest;
        let (proposal, approval) = record(0, initial, 1, first, time + 900, binding, ACCESS);
        for (invalid, decision) in [
            record(0, initial, 1, first, time + 900, [41; 32], ACCESS),
            record(0, initial, 1, first, time + 900, binding, MAC),
            record(0, initial, 1, first, time, binding, ACCESS),
            (proposal.clone(), approval[..approval.len() - 1].to_vec()),
        ] {
            assert!(selector.prepare_update(&invalid, &decision).is_err());
        }

        // An actual process retains the inherited lease after the spawning
        // command has been dropped and no parent copy remains open.
        let mut command = Command::new("/bin/sleep");
        command.arg("30").env_clear();
        let mut child = launch_with_lease(&mut command, selector.lease().unwrap()).unwrap();
        drop(command);
        let refusal = selector.activate(&proposal, &approval);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(refusal, Err(BUSY));
        assert!(selector.history().unwrap().approvals.is_empty());
        assert!(selector.lease().is_ok());

        let commit = |selector: &Selector, signed: &[u8], approved: &[u8]| {
            let _lease = selector.lease().unwrap();
            let (selected, proposal) = selector.prepare_update(signed, approved).unwrap();
            selector.publish(&selected, &proposal.unwrap()).unwrap();
        };
        commit(&selector, &proposal, &approval);
        let reopened = Selector::open(root, owner).unwrap();
        assert_eq!(reopened.history().unwrap().digest, first);
        assert!(
            reopened
                .prepare_update(&proposal, &approval)
                .unwrap()
                .1
                .is_none()
        );
        let (next, authorized) = record(1, first, 2, second, time + 900, binding, ACCESS);
        assert!(reopened.prepare_update(&next, &approval).is_err());

        fs::set_permissions(&second_path, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(reopened.prepare_update(&next, &authorized).is_err());
        fs::remove_file(&second_path).unwrap();
        symlink(&first_path, &second_path).unwrap();
        assert!(reopened.prepare_update(&next, &authorized).is_err());
        fs::remove_file(&second_path).unwrap();
        fs::write(&second_path, b"not the approved bytes").unwrap();
        fs::set_permissions(&second_path, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(reopened.prepare_update(&next, &authorized).is_err());
        fs::write(&second_path, b"second replacement").unwrap();

        commit(&reopened, &next, &authorized);
        let current = Selector::open(root, owner).unwrap();
        assert_eq!(current.history().unwrap().digest, second);
        assert!(current.prepare_update(&proposal, &approval).is_err());
        let (retired, decision) = record(2, second, 3, first, time + 900, binding, ACCESS);
        assert!(current.prepare_update(&retired, &decision).is_err());
        // A missing history cannot silently select the enrollment pin.
        fs::remove_file(current.control.child(HISTORY)).unwrap();
        assert!(current.history().is_err());
    }
}
