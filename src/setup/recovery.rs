//! Guided commands over authenticated export and offline, create-only restore.

use super::{
    Flags, Owner, Result, SeedSetup, USAGE, checkpoint, embedded, first_run,
    layout::{Layout, PrivateDirectory, checkpoint_context},
    output,
};
use crate::{
    backup_handoff::{self, SourceReceive},
    bip32,
    chain_store::ChainStore,
    contextual::{CONTEXT_HEADERS, Profile},
    local_client,
    local_protocol::{Command, UnlockMaterial},
    wallet::{self, Wallet},
    wallet_state::{hex, unhex},
};
use std::{
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};
#[cfg(not(target_os = "macos"))]
use std::{
    io::{self, IsTerminal},
    os::fd::AsFd,
};

pub(super) fn export(
    layout: &mut Layout,
    filename: String,
    source: Option<&embedded::Options>,
) -> Result<()> {
    const UNCONFIRMED: &str = "Could not confirm recovery export. Check the wallet directory for the selected filename. Keep any existing package.";
    embedded::with_owner(layout, source, |layout| {
        let owner = Owner::unlocked(layout, layout.status()?)?;
        let material = local_client::read_unlock_stdin().map_err(|_| {
            "Provide a separate recovery package passphrase through a protected FIFO on stdin. Use 16–1024 bytes."
        })?;
        let reply = owner
            .call(Command::ExportRecovery {
                filename: filename.clone(),
                material,
            })
            .map_err(|_| UNCONFIRMED)?;
        let receipt = reply.into_recovery_receipt().map_err(|_| UNCONFIRMED)?;
        if receipt.filename != filename {
            return Err(
                "The export receipt did not match the requested filename. Keep the existing files.",
            );
        }
        Ok(())
    })?;
    output(
        format!(
            "Created wallet/{} inside the setup directory. Keep the encrypted package and its passphrase separately. The package retains known address ranges. Preserve the original wallet and its payment history.\n",
            filename
        )
        .as_bytes(),
    )
}

pub(super) struct Handoff {
    receive: HandoffReceive,
    outbox: PathBuf,
    input: HandoffInput,
}

pub(super) struct HandoffReceive {
    pairing: PathBuf,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    account_id: [u8; 16],
    operation_id: [u8; 16],
    child_index: u32,
}

enum HandoffInput {
    RecoveryPackage(PathBuf),
    OwnerCodeCard(PathBuf),
}

impl HandoffReceive {
    pub(super) fn take(options: &mut Flags) -> Result<Self> {
        let child_index = options
            .take("--child-index")
            .and_then(|value| {
                let value = value.to_str()?;
                let index: u32 = value.parse().ok()?;
                (index < bip32::EXHAUSTED && index.to_string() == value).then_some(index)
            })
            .ok_or("Supply the exact non-hardened receive child index as a decimal number.")?;
        let mut id = |name| {
            options
                .take(name)
                .as_deref()
                .and_then(std::ffi::OsStr::to_str)
                .and_then(|text| unhex(text).ok())
                .filter(|id| *id != [0; 16])
                .ok_or(USAGE)
        };
        let wallet_id = id("--wallet-id")?;
        let recovery_generation = id("--recovery-generation")?;
        let account_id = id("--account-id")?;
        let operation_id = id("--operation-id")?;
        Ok(Self {
            pairing: checkpoint::absolute_file(options.take("--pairing-directory"))?,
            wallet_id,
            recovery_generation,
            account_id,
            operation_id,
            child_index,
        })
    }

    fn source<'a>(&self, directory: &'a Path, profile: Profile) -> SourceReceive<'a> {
        SourceReceive {
            directory,
            profile,
            wallet_id: self.wallet_id,
            recovery_generation: self.recovery_generation,
            account_id: self.account_id,
            operation_id: self.operation_id,
            child_index: self.child_index,
        }
    }
}

impl Handoff {
    pub(super) fn take(options: &mut Flags) -> Result<Self> {
        let receive = HandoffReceive::take(options)?;
        let input = match (
            options.take("--recovery-package"),
            options.take("--owner-code-key"),
        ) {
            (Some(package), None) => {
                HandoffInput::RecoveryPackage(checkpoint::absolute_file(Some(package))?)
            }
            (None, Some(card)) => {
                HandoffInput::OwnerCodeCard(checkpoint::absolute_file(Some(card))?)
            }
            _ => return Err("Supply either --owner-code-key or --recovery-package."),
        };
        Ok(Self {
            receive,
            outbox: checkpoint::absolute_file(options.take("--outbox"))?,
            input,
        })
    }
}

pub(super) fn issue(
    layout: &mut Layout,
    handoff: Handoff,
    embedded: Option<&embedded::Options>,
) -> Result<()> {
    let invitation = embedded::with_owner(layout, embedded, |layout| {
        let wallet = layout.wallet();
        let source = handoff.receive.source(&wallet, layout.profile);
        let authority = layout.embedded.as_ref();
        match &handoff.input {
            HandoffInput::RecoveryPackage(package) => backup_handoff::issue_for_source_via(
                &handoff.receive.pairing,
                source,
                package,
                &handoff.outbox,
                authority,
            ),
            HandoffInput::OwnerCodeCard(card) => backup_handoff::issue_shared_for_source_via(
                &handoff.receive.pairing,
                source,
                card,
                &handoff.outbox,
                authority,
            ),
        }
        .map_err(|_| "Could not confirm backup handoff. Keep the existing files and pairing.")
    })?;
    let mut line = hex(&invitation);
    line.push('\n');
    output(line.as_bytes())
}

pub(super) fn issue_words_request(
    layout: &mut Layout,
    receive: &HandoffReceive,
    embedded: Option<&embedded::Options>,
) -> Result<()> {
    let (invitation, request) = embedded::with_owner(layout, embedded, |layout| {
        backup_handoff::issue_words_for_source_via(
            &receive.pairing,
            receive.source(&layout.wallet(), layout.profile),
            layout.embedded.as_ref(),
        )
        .map_err(|_| "Could not issue the recovery words request. Check the original receive operation and pairing.")
    })?;
    output(
        format!(
            "{{\"schema_version\":1,\"status\":\"wordsRequestIssued\",\"invitation\":\"{}\",\"signed_request\":\"{}\"}}\n",
            hex(&invitation), hex(&request)
        )
        .as_bytes(),
    )
}

pub(super) fn require_fresh_destination(directory: &std::path::Path) -> Result<()> {
    match fs::symlink_metadata(directory) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        _ => Err(
            "Restore requires a new setup directory. Keep existing wallet files and choose a new path.",
        ),
    }
}

const PARTIAL: &str = "Restore could not complete. Preserve the input package and all existing files. Use a new destination after checking the failure.";
const WORDS_PARTIAL: &str = "Restore could not complete. Preserve the recovery words and any existing files. Use a new destination after checking the failure.";

pub(super) fn finish_restore(
    layout: Option<Layout>,
    profile: Profile,
    context: &[[u8; 80]; CONTEXT_HEADERS],
) -> Result<()> {
    let layout = layout.ok_or(PARTIAL)?;
    layout.root.verify().map_err(|_| PARTIAL)?;
    PrivateDirectory::create(layout.root.child("clients")).map_err(|_| PARTIAL)?;
    ChainStore::create(&layout.headers(), profile, context).map_err(|_| PARTIAL)?;
    layout.finish_initialization()
}

pub(super) fn restore(
    directory: PathBuf,
    profile: Profile,
    package: PathBuf,
    terminal: first_run::TerminalInput<'_>,
) -> Result<()> {
    require_fresh_destination(&directory)?;
    let context = checkpoint_context(profile)?;
    let (recovery, new) = recovery_input(terminal)?;
    let bytes = local_client::read_recovery_package(&package).map_err(|_| {
        "Could not read the selected recovery package. Use the path to an intact regular package file."
    })?;

    let mut layout = None;
    let restored = Wallet::recover_after_authentication(
        || {
            let root = PrivateDirectory::create(directory)?;
            let created = Layout::new(root, profile);
            let path = created.wallet();
            layout = Some(created);
            Ok(path)
        },
        profile,
        &bytes,
        recovery.as_bytes(),
        new.as_bytes(),
    );
    drop((recovery, new, bytes));
    restored.map(drop).map_err(|error| match error {
        wallet::Error::Authentication => "Could not authenticate the recovery package. Check its passphrase and integrity.",
        wallet::Error::InvalidFormat | wallet::Error::InvalidState | wallet::Error::ProfileMismatch => "The recovery package is invalid or belongs to another network. Check the file and profile.",
        _ => PARTIAL,
    })?;

    finish_restore(layout, profile, &context)?;

    output(b"Restored a locked, restricted wallet into the new setup. See the installation guide for local and socket-free status checks. Preserve the original wallet for payment and authorization history.\n")
}

fn recovery_input(
    terminal: first_run::TerminalInput<'_>,
) -> Result<(UnlockMaterial, UnlockMaterial)> {
    #[cfg(not(target_os = "macos"))]
    if super::MANAGED_SETUP_AVAILABLE && io::stdin().is_terminal() {
        if let first_run::TerminalInput::Unguarded(args) = terminal {
            return first_run::guard_terminal(args);
        }
        let recovery = first_run::read_hidden_line("Enter the backup recovery code: ")?;
        let new = first_run::read_private_terminal(true, terminal)?;
        return Ok((recovery, new));
    }
    #[cfg(target_os = "macos")]
    let _ = terminal;
    local_client::read_recovery_stdin().map_err(|_| {
        "Provide the recovery package passphrase and a new wallet passphrase through the protected restore input pipe. Each must contain 16–1024 bytes."
    })
}

#[cfg(not(target_os = "macos"))]
const OWNER_TERMINAL: &str = "Use an owner-controlled Terminal for recovery words.";

#[cfg(not(target_os = "macos"))]
fn owner_terminal() -> Result<fs::File> {
    let input = io::stdin();
    if !super::MANAGED_SETUP_AVAILABLE || !input.is_terminal() {
        return Err(OWNER_TERMINAL);
    }
    input
        .as_fd()
        .try_clone_to_owned()
        .map(fs::File::from)
        .map_err(|_| OWNER_TERMINAL)
}

#[cfg(target_os = "macos")]
pub(super) fn backup_words(
    _layout: &Layout,
    _terminal: first_run::TerminalInput<'_>,
) -> Result<()> {
    Err(
        "On macOS, open the selected wallet in Olivine.app and choose Back up recovery words. For a custom wallet location, run 'olivine setup wallet --print-url --directory ABS' with the parent of the wallet directory.",
    )
}

#[cfg(not(target_os = "macos"))]
pub(super) fn backup_words(layout: &Layout, terminal: first_run::TerminalInput<'_>) -> Result<()> {
    let mut tty = owner_terminal()?;
    if let first_run::TerminalInput::Unguarded(args) = terminal {
        return first_run::guard_terminal(args);
    }
    layout.check_existing()?;
    let mut wallet = Wallet::open(&layout.wallet(), layout.profile).map_err(
        |_| "Could not open the wallet locally. Stop its authority before showing recovery words.",
    )?;
    let phrase = first_run::read_private_terminal(false, terminal)?;
    wallet
        .unlock(phrase.as_bytes())
        .map_err(|_| "Could not unlock the selected wallet.")?;
    drop(phrase);
    let backup = wallet.recovery_words().map_err(|error| match error {
        wallet::Error::UnsupportedData => {
            "This wallet uses the original seed format. Use an encrypted recovery export."
        }
        wallet::Error::StaleState => {
            "Finish the wallet's initial chain selection before backing up recovery words."
        }
        _ => "Could not read recovery words from the selected wallet.",
    })?;
    drop(wallet);
    let words = backup.words.as_bytes();
    let count = words.split(|&byte| byte == b' ').count();
    let instructions = if backup.uses_passphrase {
        "Keep an exact private backup of the BIP39 seed passphrase you entered."
    } else {
        "Use an empty BIP39 passphrase."
    };
    writeln!(
        tty,
        "Write down these {count} English BIP39 recovery words privately. {instructions}"
    )
    .and_then(|()| tty.write_all(words))
    .and_then(|()| {
        writeln!(
            tty,
            "\nNetwork: {}\nAccount path: {}",
            layout.profile.name(),
            backup.path
        )
    })
    .and_then(|()| tty.flush())
    .map_err(|_| "Could not display the recovery words in the owner Terminal.")
}

pub(super) struct WordsProof {
    pairing: PathBuf,
    invitation: String,
    request: String,
    seed: SeedSetup,
}

pub(super) struct WordsFromBackup {
    pairing: PathBuf,
    backup: PathBuf,
    invitation: [u8; 33],
}

impl WordsFromBackup {
    pub(super) fn take(options: &mut Flags) -> Result<Self> {
        let mut path = |flag| checkpoint::absolute_file(options.take(flag));
        let pairing = path("--pairing-directory")?;
        let backup = path("--backup-directory")?;
        let invitation = options
            .take("--invitation")
            .and_then(|value| unhex(value.to_str()?).ok())
            .ok_or("Use the original backup invitation in hexadecimal.")?;
        Ok(Self {
            pairing,
            backup,
            invitation,
        })
    }
}

impl WordsProof {
    pub(super) fn take(options: &mut Flags) -> Result<Self> {
        let pairing = checkpoint::absolute_file(options.take("--pairing-directory"))?;
        let mut take = |name: &str| {
            options
                .take(name)
                .and_then(|value| value.into_string().ok())
                .ok_or(USAGE)
        };
        Ok(Self {
            pairing,
            invitation: take("--invitation")?,
            request: take("--signed-request")?,
            seed: SeedSetup::take(options)?,
        })
    }
}

fn read_protected_mnemonic(
    options: &SeedSetup,
    profile: Profile,
    input_error: &'static str,
    words_error: &'static str,
) -> Result<(bip32::Seed, UnlockMaterial)> {
    let derive = |words, phrase| {
        let entropy = crate::bip39::parse_entropy(words).map_err(|_| words_error)?;
        Ok::<_, &'static str>(options.input(phrase)?.seed(entropy, profile))
    };
    if options.passphrase {
        let framed = local_client::read_account_stdin().map_err(|_| input_error)?;
        let [words, seed_passphrase, vault] = framed.fields();
        let vault = UnlockMaterial::from_raw(vault.to_vec()).map_err(|_| input_error)?;
        return Ok((derive(words, seed_passphrase)?, vault));
    }
    let (words, vault) = local_client::read_recovery_stdin().map_err(|_| input_error)?;
    Ok((derive(words.as_bytes(), b"")?, vault))
}

#[cfg(not(target_os = "macos"))]
fn read_terminal_mnemonic(
    options: &SeedSetup,
    profile: Profile,
    words_error: &'static str,
) -> Result<bip32::Seed> {
    let words = first_run::read_hidden_line("Enter the English BIP39 recovery words: ")?;
    let entropy = crate::bip39::parse_entropy(words.as_bytes()).map_err(|_| words_error)?;
    drop(words);
    let passphrase = options
        .passphrase
        .then(first_run::read_seed_passphrase)
        .transpose()?;
    let bytes = passphrase
        .as_ref()
        .map_or(&[][..], local_client::PrivateLine::as_bytes);
    Ok(options.input(bytes)?.seed(entropy, profile))
}

pub(super) fn prove_words(
    layout: &Layout,
    proof: &WordsProof,
    protected_stdin: bool,
    terminal: first_run::TerminalInput<'_>,
) -> Result<()> {
    const INVALID_WORDS: &str = "The English recovery words failed BIP39 validation.";
    #[cfg(target_os = "macos")]
    const PROTECTED_ONLY: &str = "On macOS, use --passphrase-stdin and provide the recovery words and passphrases through a protected FIFO.";
    // Finish reading the framed input before acquiring the restored wallet.
    let input = if protected_stdin {
        Some(read_protected_mnemonic(
            &proof.seed,
            layout.profile,
            "Provide the recovery words and restored wallet passphrase through the protected input pipe.",
            INVALID_WORDS,
        )?)
    } else {
        #[cfg(target_os = "macos")]
        {
            let _ = terminal;
            return Err(PROTECTED_ONLY);
        }
        #[cfg(not(target_os = "macos"))]
        {
            owner_terminal()?;
            if let first_run::TerminalInput::Unguarded(args) = terminal {
                return first_run::guard_terminal(args);
            }
            None
        }
    };
    layout.check_existing()?;
    let wallet = Wallet::open(&layout.wallet(), layout.profile)
        .map_err(|_| "Could not open the restored wallet locally. Stop its authority before checking the recovery words.")?;
    let (mut seed, phrase) = match input {
        Some(input) => input,
        None => {
            #[cfg(target_os = "macos")]
            return Err(PROTECTED_ONLY);
            #[cfg(not(target_os = "macos"))]
            {
                let phrase = first_run::read_private_terminal(false, terminal)?;
                (
                    read_terminal_mnemonic(&proof.seed, layout.profile, INVALID_WORDS)?,
                    phrase,
                )
            }
        }
    };
    let proof = backup_handoff::prove_recovery_words(
        &proof.pairing,
        &proof.invitation,
        &proof.request,
        &wallet,
        phrase.as_bytes(),
        &seed,
    );
    seed.clear();
    let proof =
        proof.map_err(|_| "Could not verify the recovery words for this receive request.")?;
    drop((phrase, wallet));
    output_words_proof(&proof)
}

fn output_words_proof(proof: &str) -> Result<()> {
    output(
        format!("{{\"schema_version\":1,\"status\":\"wordsVerified\",\"proof\":\"{proof}\"}}\n")
            .as_bytes(),
    )
}

pub(super) fn restore_saved_words(directory: PathBuf, backup: WordsFromBackup) -> Result<()> {
    require_fresh_destination(&directory)?;
    for root in [&backup.pairing, &backup.backup] {
        let root = root
            .canonicalize()
            .map_err(|_| "Cannot locate the owner pairing or saved backup directory.")?;
        if directory.starts_with(root) {
            return Err("Choose a new wallet directory outside the pairing and saved backup.");
        }
    }
    let (code, phrase) = local_client::read_recovery_stdin().map_err(|_| {
        "Provide the saved backup recovery code and a new wallet passphrase through the protected restore input pipe. No wallet was created."
    })?;
    let saved = backup_handoff::saved_words(&backup.pairing, backup.invitation, &backup.backup, code.as_bytes())
        .map_err(|error| match error {
            backup_handoff::Error::InvitationMismatch => "The saved backup does not match this invitation. No wallet was created.",
            _ => "Could not authenticate a BIP39 backup for this request. Check the saved backup, pairing and recovery code. No wallet was created.",
        })?;
    drop(code);
    let profile = saved.profile();
    create_words_wallet(
        directory.clone(),
        profile,
        saved.seed_for_restore(),
        phrase.as_bytes(),
        None,
    )?;
    let layout = Layout::open(directory)?;
    layout.check_existing()?;
    let wallet = Wallet::open(&layout.wallet(), profile).map_err(|_| WORDS_PARTIAL)?;
    let proof = saved.prove(&wallet, phrase.as_bytes()).map_err(|_| {
        "The restricted wallet was restored. Could not prove the original receive request. Keep the backup and restored wallet."
    })?;
    drop((wallet, phrase));
    output_words_proof(&proof)
}

pub(super) fn restore_words(
    directory: PathBuf,
    profile: Profile,
    protected_stdin: bool,
    terminal: first_run::TerminalInput<'_>,
    options: SeedSetup,
    expected: Option<[u8; 20]>,
) -> Result<()> {
    const INVALID_WORDS: &str = "Use checksum-valid English BIP39 recovery words (12, 15, 18, 21 or 24 words). No wallet was created.";
    const INVALID_INPUT: &str = "Provide the recovery words and passphrases through the protected restore input pipe. No wallet was created.";
    require_fresh_destination(&directory)?;
    let (seed, vault, tty): (_, _, Option<fs::File>) = if protected_stdin {
        let (seed, vault) =
            read_protected_mnemonic(&options, profile, INVALID_INPUT, INVALID_WORDS)?;
        (seed, vault, None)
    } else {
        #[cfg(target_os = "macos")]
        {
            let _ = terminal;
            return Err(
                "On macOS, open Olivine.app to restore recovery words, or use --passphrase-stdin with a protected FIFO.",
            );
        }
        #[cfg(not(target_os = "macos"))]
        {
            let tty = owner_terminal()?;
            if let first_run::TerminalInput::Unguarded(args) = terminal {
                return first_run::guard_terminal(args);
            }
            let seed = read_terminal_mnemonic(&options, profile, INVALID_WORDS)?;
            let vault = first_run::read_private_terminal(true, terminal)?;
            (seed, vault, Some(tty))
        }
    };
    let configured = matches!(seed, bip32::Seed::Configured(_));
    let [receive, change] =
        create_words_wallet(directory, profile, seed, vault.as_bytes(), expected)?;
    drop(vault);
    let mut summary = format!(
        "Restored a locked, restricted wallet. Discovery and prior authority history are incomplete.\nFirst receive address (derived): {receive}\nFirst change address (derived): {change}\n"
    );
    if configured || options.is_advanced() {
        use std::fmt::Write as _;
        let _ = writeln!(
            summary,
            "Network: {}\nAccount path: {}",
            profile.name(),
            options.path_for(profile)
        );
    }
    if let Some(mut tty) = tty {
        tty.write_all(summary.as_bytes())
            .and_then(|()| tty.flush())
            .map_err(|_| "The restricted wallet was restored. Could not display its first addresses in the owner Terminal.")
    } else {
        output(summary.as_bytes())
    }
}

pub(super) fn create_words_wallet(
    directory: PathBuf,
    profile: Profile,
    seed: bip32::Seed,
    phrase: &[u8],
    expected: Option<[u8; 20]>,
) -> Result<[String; 2]> {
    let context = checkpoint_context(profile)?;
    let mut layout = None;
    let (wallet, addresses) = Wallet::recover_mnemonic_after_validation(
        || {
            let root = PrivateDirectory::create(directory)?;
            let created = Layout::new(root, profile);
            let path = created.wallet();
            layout = Some(created);
            Ok(path)
        },
        profile,
        seed,
        phrase,
        expected,
    )
    .map_err(|error| match error {
        wallet::Error::AccountMismatch => {
            "The first receive address did not match the supplied address. No wallet was created."
        }
        _ => WORDS_PARTIAL,
    })?;
    drop(wallet);
    finish_restore(layout, profile, &context).map_err(|_| WORDS_PARTIAL)?;
    Ok(addresses)
}
