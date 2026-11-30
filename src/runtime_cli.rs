//! Foreground runtime and deliberately narrow one-shot executable clients.
use olivine::{
    chain_store::ChainStore,
    contextual::Profile,
    local_client,
    local_protocol::{self as wire, Command, CorrelationId, Reply, Request},
    runtime::{Config, Runtime},
    runtime_client::{self, CredentialName, CredentialOutput, OwnerContext},
};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
};

const HELP: &str = "Olivine runtime\nUsage:\n  olivine runtime initialize --profile PROFILE --state-dir DIR\n  olivine runtime initialize-chain-store --profile PROFILE --chain-store PATH --context PATH\n  olivine runtime recover --profile PROFILE --state-dir NEW_DIR --recovery-package PATH\n  olivine runtime recover-endpoints --profile PROFILE --state-dir DIR\n  olivine runtime serve --profile PROFILE --state-dir DIR --peer IP:PORT [--chain-store PATH --context PATH]\n  olivine runtime inspect-owner --profile PROFILE --state-dir DIR\n  olivine runtime owner --profile PROFILE --state-dir DIR (--locked | --wallet-id ID --recovery-generation ID) --method METHOD [--params JSON] [--credential-dir DIR --credential-name NAME]\n  olivine runtime agent --profile PROFILE --state-dir DIR --wallet-id ID --recovery-generation ID --method METHOD [--params JSON]\n  olivine runtime mcp --profile PROFILE --state-dir DIR --wallet-id ID --recovery-generation ID\nPROFILE is mainnet or chipnet. Owner unlock, export_recovery and rotate_passphrase read raw FIFO stdin.\nCredential output requires both --credential-dir DIR and --credential-name NAME with unlocked owner enroll_integration or rotate_integration only.\nInitialize creates a fresh locked wallet from raw FIFO stdin; the state directory must not exist.\nRecover requires a new state directory and FIFO stdin with two raw 16..1024-byte phrases: u16LE recovery length/bytes, u16LE new length/bytes, then EOF.\nInspect-owner authenticates the selected local owner-bootstrap key and reads current owner status without prior wallet identity pins.\nRecover-endpoints acquires a fresh locked writer and removes only recorded stale endpoints; active or ambiguous ownership is refused.\nInitialize-chain-store creates a new contextual store offline from the selected checkpoint context.\n";
const USAGE: &str = "invalid runtime arguments; use 'olivine runtime --help'\n";
const UNAVAILABLE:&[u8]=b"{\"ok\":false,\"error\":{\"code\":\"unavailable\",\"message\":\"Unavailable.\",\"operation_id\":null}}\n";
const INITIALIZED: &[u8] = b"{\"ok\":true,\"data\":{\"initialized\":true}}\n";
const CHAIN_STORE_INITIALIZED: &[u8] =
    b"{\"ok\":true,\"data\":{\"chain_store_initialized\":true}}\n";
const ENDPOINTS_RECOVERED: &[u8] = b"{\"ok\":true,\"data\":{\"endpoints_recovered\":true}}\n";
const RECOVERY_DISCOVERY_METHOD: &str = "inspect_recovery_discovery_block";
const RECOVERY_COVERAGE_METHOD: &str = "inspect_recovery_coverage_block";

#[cfg(test)]
mod export_conformance;
#[cfg(test)]
mod fee_rate_conformance;
mod recovery;

#[derive(Debug)]
struct Usage;
type Parsed<T> = Result<T, Usage>;
enum OwnerBody {
    Request(Request),
    RecoveryDiscovery(wire::RecoveryDiscoveryRequest),
    RecoveryCoverage(wire::RecoveryCoverageRequest),
    Unlock,
    RotatePassphrase,
    Export {
        filename: String,
    },
    Credential {
        request: Request,
        directory: PathBuf,
        name: CredentialName,
    },
}
enum Action {
    Help,
    VerifyRecoveryHelp,
    Initialize {
        profile: Profile,
        directory: PathBuf,
    },
    InitializeChainStore {
        profile: Profile,
        store: PathBuf,
        context: PathBuf,
    },
    Recover {
        profile: Profile,
        directory: PathBuf,
        package: PathBuf,
    },
    VerifyRecovery {
        profile: Profile,
        package: PathBuf,
        wallet_id: [u8; 16],
        account_id: [u8; 16],
        child_index: u32,
        expected_address: String,
    },
    RecoverEndpoints {
        profile: Profile,
        directory: PathBuf,
    },
    Serve {
        profile: Profile,
        directory: PathBuf,
        peer: SocketAddr,
        headers: Option<(PathBuf, PathBuf)>,
    },
    InspectOwner {
        profile: Profile,
        directory: PathBuf,
    },
    Owner {
        profile: Profile,
        directory: PathBuf,
        context: OwnerContext,
        body: OwnerBody,
    },
    Agent {
        profile: Profile,
        directory: PathBuf,
        wallet_id: [u8; 16],
        recovery_generation: [u8; 16],
        request: Request,
        show_fee_rate: bool,
    },
    Mcp {
        profile: Profile,
        directory: PathBuf,
        wallet_id: [u8; 16],
        recovery_generation: [u8; 16],
    },
}
fn required(fields: &mut BTreeMap<String, OsString>, name: &str) -> Parsed<OsString> {
    fields.remove(name).ok_or(Usage)
}
fn text(value: OsString) -> Parsed<String> {
    value.into_string().map_err(|_| Usage)
}
fn path(value: OsString) -> Parsed<PathBuf> {
    if value.is_empty() {
        Err(Usage)
    } else {
        Ok(PathBuf::from(value))
    }
}
fn identifier(value: OsString) -> Parsed<[u8; 16]> {
    let value = text(value)?;
    let b = value.as_bytes();
    if b.len() != 32
        || !b
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
    {
        return Err(Usage);
    }
    let mut id = [0; 16];
    for (out, pair) in id.iter_mut().zip(b.as_chunks::<2>().0) {
        *out = u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| Usage)?, 16)
            .map_err(|_| Usage)?;
    }
    if id == [0; 16] { Err(Usage) } else { Ok(id) }
}
fn read_method(method: &str) -> bool {
    matches!(
        method,
        "list_wallets"
            | "list_accounts"
            | "get_balance"
            | "list_transactions"
            | "list_utxos"
            | "list_incoming_payments"
            | "get_sync_status"
            | "get_operation"
    )
}
fn agent_method(method: &str) -> bool {
    read_method(method)
        || matches!(
            method,
            "create_receive_request"
                | "synchronize_account"
                | "prepare_payment"
                | "submit_payment"
                | "cancel_operation"
        )
}
fn parse(args: impl Iterator<Item = OsString>) -> Parsed<Action> {
    let mut args = args.collect::<Vec<_>>();
    if args == ["verify-recovery", "--help"] {
        return Ok(Action::VerifyRecoveryHelp);
    }
    if args == [OsString::from("--help")]
        || (args.len() == 2
            && matches!(
                args[0].to_str(),
                Some(
                    "initialize"
                        | "initialize-chain-store"
                        | "recover"
                        | "recover-endpoints"
                        | "serve"
                        | "inspect-owner"
                        | "owner"
                        | "agent"
                        | "mcp"
                )
            )
            && args[1] == "--help")
    {
        return Ok(Action::Help);
    }
    if args.is_empty() {
        return Err(Usage);
    }
    let kind = text(args.remove(0))?;
    if !matches!(
        kind.as_str(),
        "initialize"
            | "initialize-chain-store"
            | "recover"
            | "verify-recovery"
            | "recover-endpoints"
            | "serve"
            | "inspect-owner"
            | "owner"
            | "agent"
            | "mcp"
    ) {
        return Err(Usage);
    }
    let mut fields = BTreeMap::new();
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        let flag = text(flag)?;
        let allowed = matches!(flag.as_str(), "--profile" | "--state-dir")
            || match kind.as_str() {
                "recover" => flag == "--recovery-package",
                "verify-recovery" => matches!(
                    flag.as_str(),
                    "--recovery-package"
                        | "--wallet-id"
                        | "--account-id"
                        | "--child-index"
                        | "--expected-address"
                ),
                "initialize-chain-store" => matches!(flag.as_str(), "--chain-store" | "--context"),
                "serve" => matches!(flag.as_str(), "--peer" | "--chain-store" | "--context"),
                "owner" => matches!(
                    flag.as_str(),
                    "--locked"
                        | "--wallet-id"
                        | "--recovery-generation"
                        | "--method"
                        | "--params"
                        | "--credential-dir"
                        | "--credential-name"
                ),
                "agent" => matches!(
                    flag.as_str(),
                    "--wallet-id"
                        | "--recovery-generation"
                        | "--method"
                        | "--params"
                        | "--show-fee-rate"
                ),
                "mcp" => matches!(flag.as_str(), "--wallet-id" | "--recovery-generation"),
                _ => false,
            };
        if !allowed || fields.contains_key(&flag) {
            return Err(Usage);
        }
        let value = if matches!(flag.as_str(), "--locked" | "--show-fee-rate") {
            OsString::new()
        } else {
            args.next().ok_or(Usage)?
        };
        fields.insert(flag, value);
    }
    let profile = match text(required(&mut fields, "--profile")?)?.as_str() {
        "mainnet" => Profile::Mainnet,
        "chipnet" => Profile::Chipnet,
        _ => return Err(Usage),
    };
    if kind == "initialize-chain-store" {
        let store = path(required(&mut fields, "--chain-store")?)?;
        let context = path(required(&mut fields, "--context")?)?;
        if !fields.is_empty() {
            return Err(Usage);
        }
        return Ok(Action::InitializeChainStore {
            profile,
            store,
            context,
        });
    }
    if kind == "verify-recovery" {
        let package = path(required(&mut fields, "--recovery-package")?)?;
        let wallet_id = identifier(required(&mut fields, "--wallet-id")?)?;
        let account_id = identifier(required(&mut fields, "--account-id")?)?;
        let index = text(required(&mut fields, "--child-index")?)?;
        let child_index: u32 = index.parse().map_err(|_| Usage)?;
        let expected_address = text(required(&mut fields, "--expected-address")?)?;
        let network = match profile {
            Profile::Mainnet => olivine::cashaddr::Network::Mainnet,
            Profile::Chipnet => olivine::cashaddr::Network::Chipnet,
        };
        let hash = olivine::cashaddr::decode(network, &expected_address).map_err(|_| Usage)?;
        if !fields.is_empty() || child_index >= 1 << 31 || child_index.to_string() != index {
            return Err(Usage);
        }
        return Ok(Action::VerifyRecovery {
            profile,
            package,
            wallet_id,
            account_id,
            child_index,
            expected_address: olivine::cashaddr::encode(network, &hash),
        });
    }
    let directory = path(required(&mut fields, "--state-dir")?)?;
    if kind == "inspect-owner" {
        if !fields.is_empty() {
            return Err(Usage);
        }
        return Ok(Action::InspectOwner { profile, directory });
    }
    if kind == "recover-endpoints" {
        if !fields.is_empty() {
            return Err(Usage);
        }
        return Ok(Action::RecoverEndpoints { profile, directory });
    }
    if kind == "recover" {
        let package = path(required(&mut fields, "--recovery-package")?)?;
        if !fields.is_empty() {
            return Err(Usage);
        }
        return Ok(Action::Recover {
            profile,
            directory,
            package,
        });
    }
    if kind == "initialize" {
        if !fields.is_empty() {
            return Err(Usage);
        }
        return Ok(Action::Initialize { profile, directory });
    }
    if kind == "serve" {
        let peer = text(required(&mut fields, "--peer")?)?
            .parse()
            .map_err(|_| Usage)?;
        let headers = match (fields.remove("--chain-store"), fields.remove("--context")) {
            (None, None) => None,
            (Some(store), Some(context)) => Some((path(store)?, path(context)?)),
            _ => return Err(Usage),
        };
        if !fields.is_empty() {
            return Err(Usage);
        }
        return Ok(Action::Serve {
            profile,
            directory,
            peer,
            headers,
        });
    }
    if kind == "mcp" {
        let wallet_id = identifier(required(&mut fields, "--wallet-id")?)?;
        let recovery_generation = identifier(required(&mut fields, "--recovery-generation")?)?;
        if !fields.is_empty() {
            return Err(Usage);
        }
        return Ok(Action::Mcp {
            profile,
            directory,
            wallet_id,
            recovery_generation,
        });
    }
    let method = text(required(&mut fields, "--method")?)?;
    let params = fields.remove("--params").map(text).transpose()?;
    if kind == "owner" {
        let context = if fields.remove("--locked").is_some() {
            if fields.contains_key("--wallet-id")
                || fields.contains_key("--recovery-generation")
                || !matches!(
                    method.as_str(),
                    "get_owner_status" | "get_runtime_version" | "unlock" | "shutdown"
                )
            {
                return Err(Usage);
            }
            OwnerContext::Locked
        } else {
            OwnerContext::Unlocked {
                wallet_id: identifier(required(&mut fields, "--wallet-id")?)?,
                recovery_generation: identifier(required(&mut fields, "--recovery-generation")?)?,
            }
        };
        let credential = match (
            fields.remove("--credential-dir"),
            fields.remove("--credential-name"),
        ) {
            (None, None) => None,
            (Some(directory), Some(name))
                if matches!(context, OwnerContext::Unlocked { .. })
                    && matches!(method.as_str(), "enroll_integration" | "rotate_integration") =>
            {
                Some((
                    path(directory)?,
                    CredentialName::new(text(name)?).map_err(|_| Usage)?,
                ))
            }
            _ => return Err(Usage),
        };
        if !(credential.is_some()
            || read_method(&method)
            || matches!(
                method.as_str(),
                "list_integrations"
                    | "list_payments"
                    | "get_payment_relay_context"
                    | "get_recovery_status"
                    | "get_words_receive_operation"
                    | "get_allocation_frontiers"
                    | "verify_recovered_receive_address"
                    | "get_payment_policy"
                    | RECOVERY_DISCOVERY_METHOD
                    | RECOVERY_COVERAGE_METHOD
                    | "create_receive_request"
                    | "synchronize_account"
                    | "cancel_operation"
                    | "revoke_integration"
                    | "set_payment_policy"
                    | "approve_payment"
                    | "reject_payment"
                    | "enable_wallet"
                    | "authorize_payment_relay"
                    | "export_recovery"
                    | "rotate_passphrase"
                    | "get_owner_status"
                    | "get_runtime_version"
                    | "get_clock_status"
                    | "unlock"
                    | "lock"
                    | "shutdown"
            ))
            || !fields.is_empty()
        {
            return Err(Usage);
        }
        let body = if let Some((directory, name)) = credential {
            OwnerBody::Credential {
                request: request(profile, &method, params.as_deref().unwrap_or("{}"))?,
                directory,
                name,
            }
        } else if method == RECOVERY_DISCOVERY_METHOD {
            OwnerBody::RecoveryDiscovery(
                wire::recovery_discovery_from_params(params.as_deref().unwrap_or("{}").as_bytes())
                    .map_err(|_| Usage)?,
            )
        } else if method == RECOVERY_COVERAGE_METHOD {
            OwnerBody::RecoveryCoverage(
                wire::recovery_coverage_from_params(params.as_deref().unwrap_or("{}").as_bytes())
                    .map_err(|_| Usage)?,
            )
        } else if method == "export_recovery" {
            OwnerBody::Export {
                filename: wire::export_filename_from_params(
                    params.as_deref().unwrap_or("{}").as_bytes(),
                )
                .map_err(|_| Usage)?,
            }
        } else if method == "unlock" {
            if params.is_some() {
                return Err(Usage);
            }
            OwnerBody::Unlock
        } else if method == "rotate_passphrase" {
            // Reuse the existing closed empty-object schema before reading the
            // new phrase. This is pure parsing, not an owner status request.
            request(
                profile,
                "get_owner_status",
                params.as_deref().unwrap_or("{}"),
            )?;
            OwnerBody::RotatePassphrase
        } else {
            OwnerBody::Request(request(
                profile,
                &method,
                params.as_deref().unwrap_or("{}"),
            )?)
        };
        Ok(Action::Owner {
            profile,
            directory,
            context,
            body,
        })
    } else {
        let wallet_id = identifier(required(&mut fields, "--wallet-id")?)?;
        let recovery_generation = identifier(required(&mut fields, "--recovery-generation")?)?;
        let show_fee_rate = fields.remove("--show-fee-rate").is_some();
        if !agent_method(&method)
            || (show_fee_rate && method != "get_operation")
            || !fields.is_empty()
        {
            return Err(Usage);
        }
        let request = request(profile, &method, params.as_deref().unwrap_or("{}"))?;
        Ok(Action::Agent {
            profile,
            directory,
            wallet_id,
            recovery_generation,
            request,
            show_fee_rate,
        })
    }
}
fn request(profile: Profile, method: &str, params: &str) -> Parsed<Request> {
    wire::request_from_params(
        CorrelationId::new("cli").map_err(|_| Usage)?,
        method,
        params.as_bytes(),
        profile,
    )
    .map_err(|_| Usage)
}
fn stdout(bytes: &[u8]) -> bool {
    io::stdout().lock().write_all(bytes).is_ok()
}
fn client(result: Result<Reply, local_client::ClientError>) -> ExitCode {
    client_with(&mut io::stdout().lock(), result)
}
fn client_with(
    output: &mut impl Write,
    result: Result<Reply, local_client::ClientError>,
) -> ExitCode {
    if let Ok(reply) = result {
        let failed = reply.error().is_some();
        if let Ok(mut bytes) = reply.into_public_json() {
            bytes.push(b'\n');
            if output.write_all(&bytes).is_err() {
                return ExitCode::FAILURE;
            }
            return if failed {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
        }
    }
    let _ = output.write_all(UNAVAILABLE);
    ExitCode::FAILURE
}
fn client_with_fee_rate(
    output: &mut impl Write,
    fee_output: &mut impl Write,
    result: Result<Reply, local_client::ClientError>,
) -> ExitCode {
    let fee = result.as_ref().ok().and_then(Reply::payment_fee_and_size);
    let status = client_with(output, result);
    if status == ExitCode::SUCCESS
        && let Some((fee, size)) = fee
    {
        // The optional display must not change the status of the JSON delivery.
        let _ = writeln!(fee_output, "Effective fee rate is {fee}/{size} sat/B");
    }
    status
}
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|&byte| {
            [
                DIGITS[(byte >> 4) as usize] as char,
                DIGITS[(byte & 15) as usize] as char,
            ]
        })
        .collect()
}
fn credential_metadata(issue: &olivine::wallet::CredentialIssue, delivery: &str) -> Vec<u8> {
    format!(
        "{{\"ok\":true,\"data\":{{\"integration_id\":\"{}\",\"grant_id\":\"{}\",\"credential_generation\":\"{}\",\"credential_delivery\":\"{}\"}}}}\n",
        hex(&issue.integration_id),
        hex(&issue.grant_id),
        issue.credential_generation,
        delivery,
    )
    .into_bytes()
}
fn credential_client(
    output: &mut impl Write,
    sink: CredentialOutput,
    result: Result<Reply, local_client::ClientError>,
) -> ExitCode {
    let reply = match result {
        Ok(reply) if reply.error().is_some() => return client_with(output, Ok(reply)),
        Ok(reply) => reply,
        Err(error) => return client_with(output, Err(error)),
    };
    let issue = match reply.into_credential_issue() {
        Ok(issue) => issue,
        Err(_) => return client_with(output, Err(local_client::ClientError)),
    };
    let delivery = if let Some(key) = &issue.credential_key {
        if sink.write(key.as_bytes()).is_err() {
            return client_with(output, Err(local_client::ClientError));
        }
        "written"
    } else {
        "consumed"
    };
    if output
        .write_all(&credential_metadata(&issue, delivery))
        .is_ok()
    {
        ExitCode::SUCCESS
    } else {
        // Publication already happened. Never append an error after a partial
        // metadata write, remove the file, or retry the owner request.
        ExitCode::FAILURE
    }
}
pub(super) fn run(args: impl Iterator<Item = OsString>) -> ExitCode {
    let action = match parse(args) {
        Ok(a) => a,
        Err(_) => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match action {
        Action::Help => {
            if stdout(HELP.as_bytes()) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Action::VerifyRecoveryHelp => {
            if stdout(recovery::VERIFY_HELP.as_bytes()) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Action::Initialize { profile, directory } => {
            let initialized = {
                let material = match local_client::read_unlock_stdin() {
                    Ok(material) => material,
                    Err(error) => return client(Err(error)),
                };
                let wallet =
                    olivine::wallet::Wallet::create(&directory, profile, material.as_bytes());
                drop(material);
                // Release the short-lived writer before the first ACK byte.
                wallet.map(drop)
            };
            if initialized.is_err() {
                client(Err(local_client::ClientError))
            } else if stdout(INITIALIZED) {
                ExitCode::SUCCESS
            } else {
                // Creation completed. Output failure never rolls it back or
                // appends another result to an already accepted prefix.
                ExitCode::FAILURE
            }
        }
        Action::Recover {
            profile,
            directory,
            package,
        } => recovery::run(profile, &directory, &package),
        Action::VerifyRecovery {
            profile,
            package,
            wallet_id,
            account_id,
            child_index,
            expected_address,
        } => recovery::verify(
            profile,
            &package,
            wallet_id,
            account_id,
            child_index,
            &expected_address,
        ),
        Action::InitializeChainStore {
            profile,
            store,
            context,
        } => {
            let created = super::verify::load_context(&context).and_then(|headers| {
                ChainStore::create(&store, profile, &headers)
                    .map(drop)
                    .map_err(io::Error::other)
            });
            if created.is_err() {
                client(Err(local_client::ClientError))
            } else if stdout(CHAIN_STORE_INITIALIZED) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Action::RecoverEndpoints { profile, directory } => {
            if olivine::wallet::Wallet::recover_local_endpoints(&directory, profile).is_err() {
                client(Err(local_client::ClientError))
            } else if stdout(ENDPOINTS_RECOVERED) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Action::InspectOwner { profile, directory } => {
            let result = runtime_client::inspect_owner(&directory, profile);
            // The one-shot key and socket owners end before stdout is acquired.
            client(result)
        }
        Action::Owner {
            profile,
            directory,
            context,
            body,
        } => {
            let request = match body {
                OwnerBody::Request(r) => r,
                OwnerBody::RecoveryDiscovery(request) => {
                    let OwnerContext::Unlocked {
                        wallet_id,
                        recovery_generation,
                    } = context
                    else {
                        return client(Err(local_client::ClientError));
                    };
                    return client(runtime_client::owner_recovery_discovery(
                        &directory,
                        profile,
                        wallet_id,
                        recovery_generation,
                        CorrelationId::new("cli").expect("fixed ASCII id"),
                        request,
                    ));
                }
                OwnerBody::RecoveryCoverage(request) => {
                    let OwnerContext::Unlocked {
                        wallet_id,
                        recovery_generation,
                    } = context
                    else {
                        return client(Err(local_client::ClientError));
                    };
                    return client(runtime_client::owner_recovery_coverage(
                        &directory,
                        profile,
                        wallet_id,
                        recovery_generation,
                        CorrelationId::new("cli").expect("fixed ASCII id"),
                        request,
                    ));
                }
                OwnerBody::Credential {
                    request,
                    directory: output,
                    name,
                } => {
                    let sink = match CredentialOutput::prepare(&directory, &output, name) {
                        Ok(sink) => sink,
                        Err(_) => return client(Err(local_client::ClientError)),
                    };
                    let result =
                        runtime_client::owner_request(&directory, profile, context, request);
                    return credential_client(&mut io::stdout().lock(), sink, result);
                }
                body @ (OwnerBody::Unlock | OwnerBody::RotatePassphrase) => {
                    match local_client::read_unlock_stdin() {
                        Ok(material) => Request {
                            id: CorrelationId::new("cli").expect("fixed ASCII id"),
                            command: if matches!(body, OwnerBody::RotatePassphrase) {
                                Command::RotatePassphrase {
                                    passphrase: material,
                                }
                            } else {
                                Command::Unlock(material)
                            },
                        },
                        Err(error) => return client(Err(error)),
                    }
                }
                OwnerBody::Export { filename } => match local_client::read_unlock_stdin() {
                    Ok(material) => Request {
                        id: CorrelationId::new("cli").expect("fixed ASCII id"),
                        command: Command::ExportRecovery { filename, material },
                    },
                    Err(error) => return client(Err(error)),
                },
            };
            client(runtime_client::owner_request(
                &directory, profile, context, request,
            ))
        }
        Action::Agent {
            profile,
            directory,
            wallet_id,
            recovery_generation,
            request,
            show_fee_rate,
        } => {
            let result = runtime_client::integration_request(
                &directory,
                profile,
                wallet_id,
                recovery_generation,
                request,
            );
            if show_fee_rate {
                client_with_fee_rate(&mut io::stdout().lock(), &mut io::stderr().lock(), result)
            } else {
                client(result)
            }
        }
        Action::Mcp {
            profile,
            directory,
            wallet_id,
            recovery_generation,
        } => match wire::mcp::run_stdio(directory, profile, wallet_id, recovery_generation) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => {
                eprintln!("runtime unavailable");
                ExitCode::FAILURE
            }
        },
        Action::Serve {
            profile,
            directory,
            peer,
            headers,
        } => {
            let mut cold = false;
            let headers = headers.and_then(|(store, context)| {
                match super::verify::load_context(&context)
                    .and_then(|c| ChainStore::open(&store, profile, &c).map_err(io::Error::other))
                {
                    Ok(s) => Some(s),
                    Err(_) => {
                        cold = true;
                        None
                    }
                }
            });
            let runtime = match Runtime::open(Config {
                profile,
                state_dir: directory,
                peer,
                headers,
            }) {
                Ok(r) => r,
                Err(_) => {
                    eprintln!("runtime unavailable");
                    return ExitCode::FAILURE;
                }
            };
            if cold {
                eprintln!("header store unavailable; owner inspection remains available");
            }
            match runtime.run() {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => {
                    eprintln!("runtime unavailable");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

#[cfg(test)]
mod conformance;

#[cfg(test)]
mod credential_output_conformance;

#[cfg(test)]
mod passphrase_conformance;

#[cfg(test)]
mod recovery_conformance;

#[cfg(test)]
mod inspection_conformance;
