//! Graphical owner pairing and encrypted backup handoff on macOS.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[cfg(target_os = "macos")]
fn main() -> ExitCode {
    macos::main()
}

#[cfg(not(target_os = "macos"))]
fn main() -> ExitCode {
    eprintln!("The Olivine Backup Handoff app is available on macOS.");
    ExitCode::FAILURE
}

#[cfg(target_os = "macos")]
mod macos {
    use olivine::backup_handoff::{
        Error as HandoffError, acknowledge_saved_backup_file, configure_pairing_https_stdin,
        confirm_https_recovery_code_check, confirm_recovery_code_check,
        confirm_sealed_recovery_code_check, owner_device_pairing,
        owner_device_pairing_ready_pinned, pair_on_owner_device, pair_on_owner_device_pinned,
        save_shared_for_owner,
    };
    use std::{
        ffi::OsString,
        fs::{self, File},
        io::{self, Read, Write},
        os::unix::fs::MetadataExt,
        path::{Component, Path, PathBuf},
        process::{Command, ExitCode, Output, Stdio},
    };

    const ACTIONS: &str = "Pair with Installation\nChoose another folder…\nConfirm Recovery Code Path\nSave Backup\nVerify Saved Backup\n";
    const HEADLESS_USAGE: &str = "Usage:\n  olivine-backup-handoff pair --installation-key ABS --sha256 HEX\n  olivine-backup-handoff pairing-status --installation-key ABS --sha256 HEX\n  olivine-backup-handoff confirm-code-check-sealed --runner-code-key ABS --offer ABS --output-directory ABS\n  olivine-backup-handoff confirm-code-check-https\n  olivine-backup-handoff configure-pairing-https\nHEX must contain 64 lowercase hexadecimal digits.\n";
    const CONFIRMATION_REFUSED: &str = "Could not confirm the sealed recovery code check.";
    const LIMIT: usize = 8192;
    const BACKUP_FOLDER: &str = "Olivine Backup";
    const RECOVERY_CODE_FOLDER: &str = "Olivine Recovery Code";
    const INVITATION_BYTES: usize = 33;
    const INVITATION_TEXT: usize = 2 * INVITATION_BYTES;

    #[derive(Debug, Eq, PartialEq)]
    enum Error {
        Unavailable,
        Invitation,
        InvitationMismatch,
        InstallationKey,
        PairingStorage,
        ActionSelection,
    }

    impl From<HandoffError> for Error {
        fn from(error: HandoffError) -> Self {
            match error {
                HandoffError::InvitationMismatch => Self::InvitationMismatch,
                HandoffError::InstallationKeyUnavailable => Self::InstallationKey,
                HandoffError::PairingStorageUnavailable => Self::PairingStorage,
                _ => Self::Unavailable,
            }
        }
    }

    fn run_command(mut command: Command, input: Option<&[u8]>) -> Result<Vec<u8>, Error> {
        let mut child = command
            .env_clear()
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::Unavailable)?;
        let reply = (|| -> io::Result<Output> {
            if let Some(bytes) = input {
                child
                    .stdin
                    .take()
                    .ok_or_else(|| io::Error::other("missing input pipe"))?
                    .write_all(bytes)?;
            }
            let mut stdout = Vec::new();
            child
                .stdout
                .take()
                .ok_or_else(|| io::Error::other("missing output pipe"))?
                .take((LIMIT + 1) as u64)
                .read_to_end(&mut stdout)?;
            if stdout.len() > LIMIT {
                return Err(io::Error::other("oversized helper reply"));
            }
            Ok(Output {
                status: child.wait()?,
                stdout,
                stderr: Vec::new(),
            })
        })();
        match reply {
            Ok(reply) if reply.status.success() => Ok(reply.stdout),
            Ok(_) => Err(Error::Unavailable),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(Error::Unavailable)
            }
        }
    }

    fn extract(plist: &[u8], key: &str, expected: &str) -> Result<Vec<u8>, Error> {
        let mut command = Command::new("/usr/bin/plutil");
        command.args([
            "-extract", key, "raw", "-expect", expected, "-n", "-o", "-", "-",
        ]);
        run_command(command, Some(plist))
    }

    fn single_choice(output: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        if output.is_empty() {
            return Ok(None);
        }
        if output.len() > LIMIT {
            return Err(Error::Unavailable);
        }
        // A nested array gives plutil a key path for the array itself. Its raw
        // array encoding is the count; raw string extraction keeps exact bytes.
        let mut plist = b"(\n".to_vec();
        plist.extend_from_slice(output);
        plist.extend_from_slice(b"\n)\n");
        match extract(&plist, "0", "array")?.as_slice() {
            b"0" => Ok(None),
            b"1" => extract(&plist, "0.0", "string").map(Some),
            _ => Err(Error::Unavailable),
        }
    }

    struct Dialogs(PathBuf);

    impl Dialogs {
        fn open() -> Result<Self, Error> {
            let binary = std::env::current_exe().map_err(|_| Error::Unavailable)?;
            let contents = binary
                .parent()
                .and_then(Path::parent)
                .ok_or(Error::Unavailable)?;
            let directory = contents.join("Resources/BackupHandoff-Workflows");
            if !directory.is_dir() {
                return Err(Error::Unavailable);
            }
            Ok(Self(directory))
        }

        fn execute(&self, name: &'static str, input: Option<&[u8]>) -> Result<Vec<u8>, Error> {
            let mut command = Command::new("/usr/bin/automator");
            if input.is_some() {
                command.args(["-i", "-"]);
            }
            command.arg(self.0.join(name));
            run_command(command, input)
        }

        fn choose_path(&self, name: &'static str, folder: bool) -> Result<Option<PathBuf>, Error> {
            let Some(path) = single_choice(&self.execute(name, None)?)? else {
                return Ok(None);
            };
            let path = checked_path(&path)?;
            check_kind(&path, folder)?;
            Ok(Some(path))
        }

        fn choose_file(&self, name: &'static str) -> Result<Option<PathBuf>, Error> {
            self.choose_path(name, false)
        }

        fn choose_folder(&self, name: &'static str) -> Result<Option<PathBuf>, Error> {
            self.choose_path(name, true)
        }

        fn notice(&self, name: &'static str) {
            let _ = self.execute(name, None);
        }
    }

    fn checked_path(bytes: &[u8]) -> Result<PathBuf, Error> {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Unavailable)?;
        let path = Path::new(text);
        if !path.is_absolute()
            || text.chars().any(char::is_control)
            || path.components().any(|part| part == Component::ParentDir)
        {
            return Err(Error::Unavailable);
        }
        Ok(path.to_path_buf())
    }

    fn check_kind(path: &Path, folder: bool) -> Result<(), Error> {
        let metadata = fs::symlink_metadata(path).map_err(|_| Error::Unavailable)?;
        if (folder && metadata.is_dir()) || (!folder && metadata.is_file()) {
            return Ok(());
        }
        Err(Error::Unavailable)
    }

    struct Invitation {
        path: PathBuf,
        bytes: [u8; INVITATION_BYTES],
    }

    impl Invitation {
        fn read(path: &Path) -> Result<Self, Error> {
            if !matches!(
                path.extension().and_then(|extension| extension.to_str()),
                Some("txt" | "olivine-invitation")
            ) {
                return Err(Error::Invitation);
            }
            let before = fs::symlink_metadata(path).map_err(|_| Error::Invitation)?;
            if !before.is_file() || !(66..=67).contains(&before.len()) {
                return Err(Error::Invitation);
            }
            let file = File::open(path).map_err(|_| Error::Invitation)?;
            let opened = file.metadata().map_err(|_| Error::Invitation)?;
            if !opened.is_file() || before.dev() != opened.dev() || before.ino() != opened.ino() {
                return Err(Error::Invitation);
            }
            let mut input = Vec::with_capacity(INVITATION_TEXT + 2);
            file.take((INVITATION_TEXT + 2) as u64)
                .read_to_end(&mut input)
                .map_err(|_| Error::Invitation)?;
            let bytes = decode_invitation(&input).ok_or(Error::Invitation)?;
            let path = path.canonicalize().map_err(|_| Error::Invitation)?;
            Ok(Self { path, bytes })
        }

        fn require_separate(&self, directory: &Path) -> Result<(), Error> {
            let directory = directory.canonicalize().map_err(|_| Error::Invitation)?;
            if self.path.starts_with(directory) {
                return Err(Error::Invitation);
            }
            Ok(())
        }
    }

    fn decode_invitation(text: &[u8]) -> Option<[u8; INVITATION_BYTES]> {
        decode_lower_hex(text.strip_suffix(b"\n").unwrap_or(text))
    }

    fn decode_lower_hex<const N: usize>(hex: &[u8]) -> Option<[u8; N]> {
        fn digit(byte: u8) -> Option<u8> {
            match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                _ => None,
            }
        }
        if hex.len() != N * 2 {
            return None;
        }
        let mut bytes = [0; N];
        for (pair, output) in hex.as_chunks::<2>().0.iter().zip(&mut bytes) {
            *output = (digit(pair[0])? << 4) | digit(pair[1])?;
        }
        Some(bytes)
    }

    fn pair(dialogs: &Dialogs, parent: Option<&Path>) -> Result<(), Error> {
        let Some(key) = dialogs
            .choose_file("ChooseInstallationKey.workflow")
            .map_err(|_| Error::InstallationKey)?
        else {
            return Ok(());
        };
        let home = std::env::home_dir().ok_or(Error::PairingStorage)?;
        pair_on_owner_device(&home, parent, &key)?;
        dialogs.notice("PairingReady.workflow");
        Ok(())
    }

    fn confirm_code_path(dialogs: &Dialogs, pairing: &Path) -> Result<(), Error> {
        let Some(offer) = dialogs.choose_file("ChooseCodeCheckOffer.workflow")? else {
            return Ok(());
        };
        let Some(output) = dialogs.choose_folder("ChooseCodeCheckOutput.workflow")? else {
            return Ok(());
        };
        confirm_recovery_code_check(pairing, &offer, &output)?;
        dialogs.notice("CodeCheckReady.workflow");
        Ok(())
    }

    fn save(dialogs: &Dialogs, pairing: &Path, invitation: &Invitation) -> Result<(), Error> {
        let Some(request) = dialogs.choose_file("ChooseRequest.workflow")? else {
            return Ok(());
        };
        let Some(backup) = dialogs.choose_file("ChooseBackup.workflow")? else {
            return Ok(());
        };
        let request_path = request.canonicalize().map_err(|_| Error::Unavailable)?;
        let backup_path = backup.canonicalize().map_err(|_| Error::Unavailable)?;
        if request_path == backup_path
            || request_path == invitation.path
            || backup_path == invitation.path
        {
            return Err(Error::Unavailable);
        }
        let Some(parent) = dialogs.choose_folder("ChooseSaveParent.workflow")? else {
            return Ok(());
        };
        let Some(code_parent) = dialogs.choose_folder("ChooseRecoveryCodeParent.workflow")? else {
            return Ok(());
        };
        if parent.canonicalize().map_err(|_| Error::Unavailable)?
            == code_parent.canonicalize().map_err(|_| Error::Unavailable)?
        {
            return Err(Error::Unavailable);
        }
        let destination = parent.join(BACKUP_FOLDER);
        if destination.exists() {
            invitation.require_separate(&destination)?;
        }
        save_shared_for_owner(
            pairing,
            invitation.bytes,
            &request,
            &backup,
            &destination,
            &code_parent.join(RECOVERY_CODE_FOLDER),
        )?;
        dialogs.notice("BackupSaved.workflow");
        Ok(())
    }

    fn verify(dialogs: &Dialogs, pairing: &Path, invitation: &Invitation) -> Result<(), Error> {
        let Some(saved) = dialogs.choose_folder("ChooseSaved.workflow")? else {
            return Ok(());
        };
        invitation.require_separate(&saved)?;
        let Some(code_file) = dialogs.choose_file("ChooseRecoveryCode.workflow")? else {
            return Ok(());
        };
        acknowledge_saved_backup_file(pairing, invitation.bytes, &saved, &code_file)?;
        dialogs.notice("BackupVerified.workflow");
        Ok(())
    }

    fn run(dialogs: &Dialogs) -> Result<(), Error> {
        let output = dialogs.execute("ChooseAction.workflow", Some(ACTIONS.as_bytes()))?;
        let Some(action) = single_choice(&output).map_err(|_| Error::ActionSelection)? else {
            return Ok(());
        };
        if action == b"Pair with Installation" {
            return pair(dialogs, None);
        }
        if action == "Choose another folder…".as_bytes() {
            let Some(parent) = dialogs
                .choose_folder("ChoosePairingLocation.workflow")
                .map_err(|_| Error::PairingStorage)?
            else {
                return Ok(());
            };
            return pair(dialogs, Some(&parent));
        }
        let home = std::env::home_dir().ok_or(Error::PairingStorage)?;
        let pairing = match owner_device_pairing(&home)? {
            Some(pairing) => pairing,
            None => {
                let Some(pairing) = dialogs.choose_folder("ChoosePairing.workflow")? else {
                    return Ok(());
                };
                pairing
            }
        };
        let act = match action.as_slice() {
            b"Confirm Recovery Code Path" => return confirm_code_path(dialogs, &pairing),
            b"Save Backup" => save,
            b"Verify Saved Backup" => verify,
            _ => return Err(Error::Unavailable),
        };
        let Some(path) = dialogs.choose_file("ChooseInvitation.workflow")? else {
            return Ok(());
        };
        let invitation = Invitation::read(&path)?;
        invitation.require_separate(&pairing)?;
        act(dialogs, &pairing, &invitation)
    }

    fn pairing_arguments(args: &[OsString]) -> Option<(bool, &Path, [u8; 32])> {
        let [action, key_flag, key, digest_flag, digest] = args else {
            return None;
        };
        let status = match action.to_str()? {
            "pair" => false,
            "pairing-status" => true,
            _ => return None,
        };
        let key = Path::new(key);
        if key_flag != "--installation-key" || digest_flag != "--sha256" || !key.is_absolute() {
            return None;
        }
        Some((status, key, decode_lower_hex(digest.as_encoded_bytes())?))
    }

    #[derive(Debug, Eq, PartialEq)]
    struct SealedConfirmation<'a> {
        runner_card: &'a Path,
        offer: &'a Path,
        output: &'a Path,
    }

    fn sealed_confirmation_arguments(args: &[OsString]) -> Option<SealedConfirmation<'_>> {
        let [
            action,
            runner_flag,
            runner_card,
            offer_flag,
            offer,
            output_flag,
            output,
        ] = args
        else {
            return None;
        };
        if action != "confirm-code-check-sealed"
            || runner_flag != "--runner-code-key"
            || offer_flag != "--offer"
            || output_flag != "--output-directory"
        {
            return None;
        }
        let [runner_card, offer, output] = [runner_card, offer, output].map(Path::new);
        [runner_card, offer, output]
            .iter()
            .all(|path| path.is_absolute())
            .then_some(SealedConfirmation {
                runner_card,
                offer,
                output,
            })
    }

    fn with_saved_pairing(
        operation: impl FnOnce(&Path) -> Result<(), HandoffError>,
        success: &str,
        refusal: &str,
    ) -> ExitCode {
        let Some(home) = std::env::home_dir() else {
            eprintln!("Could not locate the owner's home folder.");
            return ExitCode::FAILURE;
        };
        let pairing = match owner_device_pairing(&home) {
            Ok(Some(pairing)) => pairing,
            Ok(None) => {
                eprintln!("No established owner pairing is available.");
                return ExitCode::from(3);
            }
            Err(_) => {
                eprintln!("Could not verify the saved owner pairing.");
                return ExitCode::FAILURE;
            }
        };
        match operation(&pairing) {
            Ok(()) => {
                println!("{success}");
                ExitCode::SUCCESS
            }
            Err(_) => {
                eprintln!("{refusal}");
                ExitCode::FAILURE
            }
        }
    }

    fn headless(args: &[OsString]) -> ExitCode {
        if matches!(args, [help] if help == "--help" || help == "-h") {
            println!(
                "Open Olivine Backup Handoff in Finder to pair, check the recovery code path, or save and verify an encrypted backup."
            );
            print!("\n{HEADLESS_USAGE}");
            return ExitCode::SUCCESS;
        }
        if let Some(confirmation) = sealed_confirmation_arguments(args) {
            return with_saved_pairing(
                |pairing| {
                    confirm_sealed_recovery_code_check(
                        pairing,
                        confirmation.runner_card,
                        confirmation.offer,
                        confirmation.output,
                    )
                },
                "Sealed recovery code confirmation saved.",
                CONFIRMATION_REFUSED,
            );
        }
        if matches!(args, [action] if action == "confirm-code-check-https") {
            return with_saved_pairing(
                confirm_https_recovery_code_check,
                "Sealed recovery code confirmation delivered.",
                CONFIRMATION_REFUSED,
            );
        }
        if matches!(args, [action] if action == "configure-pairing-https") {
            return with_saved_pairing(
                configure_pairing_https_stdin,
                "Private pairing delivery configured.",
                "Could not configure private pairing delivery.",
            );
        }
        let Some((status, key, digest)) = pairing_arguments(args) else {
            eprint!("{HEADLESS_USAGE}");
            return ExitCode::from(2);
        };
        let Some(home) = std::env::home_dir() else {
            eprintln!("Could not locate the owner's home folder.");
            return ExitCode::FAILURE;
        };
        let outcome = if status {
            owner_device_pairing_ready_pinned(&home, key, &digest)
        } else {
            pair_on_owner_device_pinned(&home, None, key, &digest)
        };
        match outcome {
            Ok(()) => {
                println!("Owner pairing ready.");
                ExitCode::SUCCESS
            }
            Err(HandoffError::InstallationKeyUnavailable) => {
                eprintln!("Could not verify the installation key document.");
                ExitCode::FAILURE
            }
            Err(_) => {
                let message = if status {
                    "Could not verify the saved owner pairing."
                } else {
                    "Could not prepare the private owner pairing."
                };
                eprintln!("{message}");
                ExitCode::FAILURE
            }
        }
    }

    pub(super) fn main() -> ExitCode {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        if !args.is_empty() {
            return headless(&args);
        }
        let Ok(dialogs) = Dialogs::open() else {
            eprintln!("Open the complete Olivine Backup Handoff app bundle in Finder.");
            return ExitCode::FAILURE;
        };
        match run(&dialogs) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                dialogs.notice(match error {
                    Error::Unavailable => "ActionFailed.workflow",
                    Error::Invitation => "InvitationUnavailable.workflow",
                    Error::InvitationMismatch => "InvitationMismatch.workflow",
                    Error::InstallationKey => "PairingKeyUnavailable.workflow",
                    Error::PairingStorage => "PairingStorageUnavailable.workflow",
                    Error::ActionSelection => "ChooseOneAction.workflow",
                });
                ExitCode::FAILURE
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn headless_pairing_requires_one_absolute_document_and_exact_sha256() {
            let digest = "a4".repeat(32);
            let key = "/private/tmp/Installation Public Key.txt";
            let mut args =
                ["pair", "--installation-key", key, "--sha256", &digest].map(OsString::from);
            assert_eq!(
                pairing_arguments(&args),
                Some((false, Path::new(key), [0xa4; 32]))
            );
            args[0] = "pairing-status".into();
            assert_eq!(
                pairing_arguments(&args),
                Some((true, Path::new(key), [0xa4; 32]))
            );
            assert!(pairing_arguments(&args[..4]).is_none());
            for invalid in [
                digest.to_uppercase(),
                format!("{digest}\n"),
                "a4".repeat(31),
            ] {
                args[4] = invalid.into();
                assert!(pairing_arguments(&args).is_none());
            }
            args[4] = digest.into();
            args[2] = "relative.txt".into();
            assert!(pairing_arguments(&args).is_none());
            args[2] = key.into();
            args[1] = "--pairing-directory".into();
            assert!(pairing_arguments(&args).is_none());
        }

        #[test]
        fn headless_sealed_confirmation_uses_only_absolute_delivery_paths() {
            let mut args = [
                "confirm-code-check-sealed",
                "--runner-code-key",
                "/private/tmp/runner-code-key.txt",
                "--offer",
                "/private/tmp/check.oliv",
                "--output-directory",
                "/private/tmp/owner reply",
            ]
            .map(OsString::from);
            assert_eq!(
                sealed_confirmation_arguments(&args),
                Some(SealedConfirmation {
                    runner_card: Path::new("/private/tmp/runner-code-key.txt"),
                    offer: Path::new("/private/tmp/check.oliv"),
                    output: Path::new("/private/tmp/owner reply"),
                })
            );
            for index in [2, 4, 6] {
                let absolute = std::mem::replace(&mut args[index], "relative".into());
                assert!(sealed_confirmation_arguments(&args).is_none());
                args[index] = absolute;
            }
            let mut with_override = args.to_vec();
            with_override.extend([
                OsString::from("--pairing-directory"),
                OsString::from("/private/tmp/unrelated"),
            ]);
            assert!(sealed_confirmation_arguments(&with_override).is_none());
        }

        #[test]
        fn headless_https_confirmation_refuses_delivery_overrides() {
            for flag in ["--url", "--runner-code-key", "--output-directory"] {
                let args =
                    ["confirm-code-check-https", flag, "/private/tmp/override"].map(OsString::from);
                assert_eq!(headless(&args), ExitCode::from(2));
            }
        }

        #[test]
        fn plutil_preserves_a_single_selected_path_and_rejects_nonchoices() {
            let single = b"(\n  \"/tmp/folder with spaces/file.txt\"\n)\n";
            let expected = b"/tmp/folder with spaces/file.txt".to_vec();
            assert_eq!(single_choice(single), Ok(Some(expected)));
            assert_eq!(
                single_choice(br#"("Choose another folder\U2026")"#),
                Ok(Some("Choose another folder…".as_bytes().to_vec()))
            );
            assert_eq!(single_choice(b"()\n"), Ok(None));
            for output in [
                b"(one,two)\n".as_slice(),
                b"{a = one;}",
                b"({a = one;})",
                b"(a) trailing",
            ] {
                assert!(single_choice(output).is_err());
            }
        }

        #[test]
        fn accepts_only_the_canonical_invitation_text() {
            let hex = "01".to_owned() + &"a4".repeat(32);
            let mut expected = [0xa4; INVITATION_BYTES];
            expected[0] = 1;
            assert_eq!(decode_invitation(hex.as_bytes()), Some(expected));
            assert_eq!(
                decode_invitation(format!("{hex}\n").as_bytes()),
                Some(expected)
            );
            for malformed in [hex.to_uppercase(), format!(" {hex}"), format!("{hex}\r\n")] {
                assert_eq!(decode_invitation(malformed.as_bytes()), None);
            }
        }

        #[test]
        fn selected_paths_must_be_absolute_and_have_no_control_characters_or_traversal() {
            assert!(checked_path(b"/private/tmp/a folder").is_ok());
            for path in [b"relative".as_slice(), b"/a/../b", b"/tmp/new\nline"] {
                assert!(checked_path(path).is_err());
            }
        }

        #[test]
        fn selected_files_and_folders_are_checked_before_use() {
            let home =
                std::env::temp_dir().join(format!("olivine-pairing-path-{}", std::process::id()));
            fs::create_dir(&home).unwrap();
            let file = home.join("test file");
            fs::write(&file, []).unwrap();
            assert!(check_kind(&file, false).is_ok());
            assert!(check_kind(&file, true).is_err());
            assert!(check_kind(&home, true).is_ok());
            assert!(check_kind(&home, false).is_err());
            fs::remove_dir_all(home).unwrap();
        }
    }
}
