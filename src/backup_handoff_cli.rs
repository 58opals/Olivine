//! Local commands for pairing and checking a separately saved backup.

use olivine::{backup_handoff, local_client};
use std::{
    ffi::{OsStr, OsString},
    io::{self, IsTerminal, Read, Write},
    path::Path,
    process::ExitCode,
};

const HELP: &str = "Olivine backup handoff

  olivine backup-handoff create-identity PAIRING_DIR
  olivine backup-handoff pin-peer PAIRING_DIR PEER_PUBLIC_KEY_HEX
  olivine backup-handoff pair-owner PAIRING_DIR INSTALLATION_KEY_DOCUMENT
  olivine backup-handoff pair-owner-verified PAIRING_DIR OWNER_KEY_DOCUMENT OWNER_RECIPIENT_CARD EXPECTED_OWNER_KEY_SHA256
  olivine backup-handoff offer-code-check PAIRING_DIR OWNER_CODE_KEY OUTPUT_DIR
  olivine backup-handoff confirm-code-check PAIRING_DIR OFFER_FILE OUTPUT_DIR
  olivine backup-handoff accept-code-check PAIRING_DIR CONFIRMATION_FILE
  olivine backup-handoff offer-code-check-sealed PAIRING_DIR OWNER_CODE_KEY OUTPUT_DIR
  olivine backup-handoff confirm-code-check-sealed PAIRING_DIR RUNNER_CODE_KEY OFFER_ENVELOPE OUTPUT_DIR
  olivine backup-handoff accept-code-check-sealed PAIRING_DIR CONFIRMATION_ENVELOPE
  olivine backup-handoff configure-pairing-https PAIRING_DIR
  olivine backup-handoff offer-code-check-https PAIRING_DIR
  olivine backup-handoff confirm-code-check-https PAIRING_DIR
  olivine backup-handoff accept-code-check-https PAIRING_DIR
  olivine backup-handoff publish-monitor-https PAIRING_DIR MONITOR_OFFER
  olivine backup-handoff publish-monitor-update-https PAIRING_DIR ORIGINAL_OFFER SEQUENCE permissions|receipt RECORD
  olivine backup-handoff publish-recovery-backup-https PAIRING_DIR BACKUP_OUTBOX
  olivine backup-handoff receive-words-proof-https PAIRING_DIR
  olivine backup-handoff save PAIRING_DIR INVITATION_HEX REQUEST_FILE BACKUP_FILE SAVED_DIR
  olivine backup-handoff save-shared PAIRING_DIR INVITATION_HEX REQUEST_FILE BACKUP_FILE SAVED_DIR CODE_DIR
  olivine backup-handoff acknowledge PAIRING_DIR INVITATION_HEX SAVED_DIR
  olivine backup-handoff acknowledge-file PAIRING_DIR INVITATION_HEX SAVED_DIR CODE_FILE
  olivine backup-handoff accept PAIRING_DIR ACKNOWLEDGMENT
  olivine backup-handoff verify PAIRING_DIR
  olivine backup-handoff verify-words PAIRING_DIR

Use existing owner-only directories and independently verified pairing keys.

The code-check commands confirm the independently paired devices derive the
same secret. They need no wallet or backup. The sealed commands protect the
signed offer and confirmation in transit. The HTTPS commands use the pairing's
configured private delivery.

Configure-pairing-https is for trusted setup. It reads the bounded delivery
configuration over a protected pipe and uses the established device pins.

Publish-monitor-https sends the signed monitor offer and the pairing's retained
original words request together. Publish-monitor-update-https sends one signed
permissions report or payment receipt for that enrollment. Start SEQUENCE at 1
and advance it after an acknowledgment. Retry with the same sequence and record.
Receive-words-proof-https prints a proof only after verifying it against the
original request.

On the issuing installation, use 'olivine setup issue-backup-handoff' to print a
public invitation and stage the request and backup.oliv files. Transfer those
files privately and save them in a separate owner-controlled directory.
For save and acknowledge, supply the original invitation independently of those
files. Acknowledge reopens the saved backup using its recovery passphrase. Supply
16–1024 raw bytes through a protected FIFO on stdin, followed by EOF. It records
the file named acknowledgment.txt in SAVED_DIR. Transfer only that file back.
Use acknowledge-file only with a separately kept code in an owner-private directory.
For a new export issued with --owner-code-key, save-shared authenticates the
backup before retaining the separate portable recovery code in CODE_DIR.
After accept, verify reads the expected binding as one JSON object on stdin,
followed by EOF. Supply network, wallet_id, account_id, operation_id, address,
and backup_sha256 as strings. Success returns a fixed JSON result.

Verify-words reads network, wallet_id, account_id, operation_id, child_index,
address and proof as strings in one JSON object on stdin, followed by EOF. Use
the same receive request and the result of setup prove-recovery-words. It checks
only the words proof and requires no encrypted backup or recovery words.
";

fn public_hex<const N: usize>(value: &OsStr) -> Option<[u8; N]> {
    let (pairs, extra) = value.as_encoded_bytes().as_chunks::<2>();
    if pairs.len() != N || !extra.is_empty() {
        return None;
    }
    let mut decoded = [0; N];
    let digit = |byte| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    for (byte, &[first, second]) in decoded.iter_mut().zip(pairs) {
        *byte = digit(first)? << 4 | digit(second)?;
    }
    Some(decoded)
}

fn hex_line(bytes: [u8; 33]) -> String {
    use std::fmt::Write as _;
    let mut line = String::with_capacity(67);
    for byte in bytes {
        let _ = write!(line, "{byte:02x}");
    }
    line.push('\n');
    line
}

fn output(bytes: &[u8]) -> ExitCode {
    if io::stdout().lock().write_all(bytes).is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn refused() -> ExitCode {
    let _ = writeln!(io::stderr().lock(), "Backup handoff could not complete.");
    ExitCode::FAILURE
}

fn usage() -> ExitCode {
    let _ = writeln!(
        io::stderr().lock(),
        "Invalid backup-handoff arguments. Use 'olivine backup-handoff --help'."
    );
    ExitCode::from(2)
}

fn status(result: Result<(), backup_handoff::Error>, message: &[u8]) -> ExitCode {
    match result {
        Ok(()) => output(message),
        Err(backup_handoff::Error::InvitationMismatch) => {
            let _ = writeln!(
                io::stderr().lock(),
                "Backup does not match this invitation."
            );
            ExitCode::FAILURE
        }
        Err(backup_handoff::Error::InstallationKeyUnavailable) => {
            let _ = writeln!(
                io::stderr().lock(),
                "Could not read or verify the installation key."
            );
            ExitCode::FAILURE
        }
        Err(backup_handoff::Error::PairingStorageUnavailable) => {
            let _ = writeln!(
                io::stderr().lock(),
                "Could not save the private owner pairing."
            );
            ExitCode::FAILURE
        }
        Err(backup_handoff::Error::Unavailable) => refused(),
    }
}

pub(super) fn run(args: impl Iterator<Item = OsString>) -> ExitCode {
    let args: Vec<_> = args.collect();
    let Some((command, args)) = args.split_first() else {
        return usage();
    };
    match (command.to_str(), args) {
        (Some("--help" | "-h"), []) => {
            let help = HELP;
            #[cfg(target_os = "macos")]
            let mac_help = format!(
                "{help}\nOn macOS, omit PAIRING_DIR for configure-pairing-https to use the verified saved owner pairing.\n"
            );
            #[cfg(target_os = "macos")]
            let help = mac_help.as_str();
            output(help.as_bytes())
        }
        (Some("create-identity"), [pairing]) => {
            match backup_handoff::create_identity(Path::new(pairing)) {
                Ok(key) => output(hex_line(key).as_bytes()),
                Err(_) => refused(),
            }
        }
        (Some("pin-peer"), [pairing, key]) => {
            let Some(key) = public_hex(key) else {
                return usage();
            };
            status(
                backup_handoff::pin_peer(Path::new(pairing), key),
                b"Peer pinned.\n",
            )
        }
        (Some("pair-owner"), [pairing, document]) => status(
            backup_handoff::prepare_owner_pairing(Path::new(pairing), Path::new(document)),
            b"Owner pairing prepared.\n",
        ),
        (Some("pair-owner-verified"), [pairing, document, card, digest]) => {
            let Some(digest) = public_hex(digest) else {
                return usage();
            };
            status(
                backup_handoff::accept_owner_recipient(
                    Path::new(pairing),
                    Path::new(document),
                    Path::new(card),
                    &digest,
                ),
                b"Verified owner pairing prepared.\n",
            )
        }
        (Some("offer-code-check"), [pairing, owner_card, output]) => status(
            backup_handoff::offer_recovery_code_check(
                Path::new(pairing),
                Path::new(owner_card),
                Path::new(output),
            ),
            b"Public recovery code check prepared.\n",
        ),
        (Some("confirm-code-check"), [pairing, offer, output]) => status(
            backup_handoff::confirm_recovery_code_check(
                Path::new(pairing),
                Path::new(offer),
                Path::new(output),
            ),
            b"Public recovery code confirmation saved.\n",
        ),
        (Some("accept-code-check"), [pairing, confirmation]) => status(
            backup_handoff::accept_recovery_code_check(Path::new(pairing), Path::new(confirmation)),
            b"Recovery code path confirmed.\n",
        ),
        (Some("offer-code-check-sealed"), [pairing, owner_card, output]) => status(
            backup_handoff::offer_sealed_recovery_code_check(
                Path::new(pairing),
                Path::new(owner_card),
                Path::new(output),
            ),
            b"Sealed recovery code check prepared.\n",
        ),
        (Some("confirm-code-check-sealed"), [pairing, runner_card, offer, output]) => status(
            backup_handoff::confirm_sealed_recovery_code_check(
                Path::new(pairing),
                Path::new(runner_card),
                Path::new(offer),
                Path::new(output),
            ),
            b"Sealed recovery code confirmation saved.\n",
        ),
        (Some("accept-code-check-sealed"), [pairing, confirmation]) => status(
            backup_handoff::accept_sealed_recovery_code_check(
                Path::new(pairing),
                Path::new(confirmation),
            ),
            b"Sealed recovery code path confirmed.\n",
        ),
        (Some("configure-pairing-https"), [pairing]) => status(
            backup_handoff::configure_pairing_https_stdin(Path::new(pairing)),
            b"Private pairing delivery configured.\n",
        ),
        #[cfg(target_os = "macos")]
        (Some("configure-pairing-https"), []) => {
            let Some(home) = std::env::home_dir() else {
                return refused();
            };
            status(
                backup_handoff::configure_saved_pairing_https_stdin(&home),
                b"Private pairing delivery configured.\n",
            )
        }
        (Some("offer-code-check-https"), [pairing]) => status(
            backup_handoff::offer_https_recovery_code_check(Path::new(pairing)),
            b"Sealed recovery code offer delivered.\n",
        ),
        (Some("confirm-code-check-https"), [pairing]) => status(
            backup_handoff::confirm_https_recovery_code_check(Path::new(pairing)),
            b"Sealed recovery code confirmation delivered.\n",
        ),
        (Some("accept-code-check-https"), [pairing]) => status(
            backup_handoff::accept_https_recovery_code_check(Path::new(pairing)),
            b"Sealed recovery code path confirmed.\n",
        ),
        (Some("publish-monitor-https"), [pairing, offer]) => status(
            backup_handoff::publish_monitor_https(Path::new(pairing), Path::new(offer)),
            b"Sealed monitor enrollment delivered.\n",
        ),
        (Some("publish-monitor-update-https"), [pairing, offer, sequence, kind, record]) => {
            let Some(sequence) = sequence
                .to_str()
                .filter(|digits| {
                    !digits.starts_with('0') && digits.bytes().all(|b| b.is_ascii_digit())
                })
                .and_then(|digits| digits.parse().ok())
            else {
                return usage();
            };
            let kind = match kind.to_str() {
                Some("permissions") => backup_handoff::MonitorUpdateKind::Permissions,
                Some("receipt") => backup_handoff::MonitorUpdateKind::Receipt,
                _ => return usage(),
            };
            status(
                backup_handoff::publish_monitor_update_https(
                    Path::new(pairing),
                    Path::new(offer),
                    sequence,
                    kind,
                    Path::new(record),
                ),
                b"Sealed monitor update delivered.\n",
            )
        }
        (Some("publish-recovery-backup-https"), [pairing, outbox]) => status(
            backup_handoff::publish_recovery_backup_https(Path::new(pairing), Path::new(outbox)),
            b"Sealed recovery backup delivered.\n",
        ),
        (Some("receive-words-proof-https"), [pairing]) => {
            let Ok(proof) = backup_handoff::receive_words_proof_https(Path::new(pairing)) else {
                return refused();
            };
            output(
                format!(
                    "{{\"schema_version\":1,\"status\":\"wordsVerified\",\"proof\":\"{proof}\"}}\n"
                )
                .as_bytes(),
            )
        }
        (Some("save"), [pairing, invitation, request, backup, saved]) => {
            let Some(invitation) = public_hex(invitation) else {
                return usage();
            };
            status(
                backup_handoff::save_selected_for_owner(
                    Path::new(pairing),
                    invitation,
                    Path::new(request),
                    Path::new(backup),
                    Path::new(saved),
                ),
                b"Backup saved.\n",
            )
        }
        (Some("acknowledge"), [pairing, invitation, saved]) => {
            let Some(invitation) = public_hex::<33>(invitation) else {
                return usage();
            };
            let Ok(phrase) = local_client::read_unlock_stdin() else {
                return refused();
            };
            let result = backup_handoff::acknowledge_saved_backup(
                Path::new(pairing),
                invitation,
                Path::new(saved),
                phrase.as_bytes(),
            );
            drop(phrase);
            status(result, b"Acknowledgment recorded.\n")
        }
        (Some("save-shared"), [pairing, invitation, request, backup, saved, code_directory]) => {
            let Some(invitation) = public_hex(invitation) else {
                return usage();
            };
            status(
                backup_handoff::save_shared_for_owner(
                    Path::new(pairing),
                    invitation,
                    Path::new(request),
                    Path::new(backup),
                    Path::new(saved),
                    Path::new(code_directory),
                ),
                b"Backup and separate recovery code saved.\n",
            )
        }
        (Some("acknowledge-file"), [pairing, invitation, saved, code]) => {
            let Some(invitation) = public_hex(invitation) else {
                return usage();
            };
            status(
                backup_handoff::acknowledge_saved_backup_file(
                    Path::new(pairing),
                    invitation,
                    Path::new(saved),
                    Path::new(code),
                ),
                b"Acknowledgment recorded.\n",
            )
        }
        (Some("accept"), [pairing, acknowledgment]) => status(
            backup_handoff::accept_acknowledgment(Path::new(pairing), Path::new(acknowledgment)),
            b"Backup verified.\n",
        ),
        (Some(command @ ("verify" | "verify-words")), [pairing]) => {
            let input = io::stdin().lock();
            if input.is_terminal() {
                return refused();
            }
            let mut expected = Vec::new();
            if input
                .take((backup_handoff::MAX_VERIFICATION_INPUT + 1) as u64)
                .read_to_end(&mut expected)
                .is_err()
            {
                return refused();
            }
            let pairing = Path::new(pairing);
            if command == "verify-words" {
                status(
                    backup_handoff::verify_words_proof(pairing, &expected),
                    b"{\"schema_version\":1,\"status\":\"wordsVerified\"}\n",
                )
            } else {
                status(
                    backup_handoff::verify_retained_acknowledgment(pairing, &expected),
                    b"{\"schema_version\":1,\"status\":\"verified\"}\n",
                )
            }
        }
        _ => usage(),
    }
}
