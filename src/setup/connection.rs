//! One durable enrollment intent per named client and a secret-free launcher.

use super::{Owner, Result, embedded, launcher, output, receipts, unlock_with};
use crate::{
    authority::Policy,
    hash::Sha256,
    json::Value,
    local_protocol::{Command, CorrelationId, Reply, Request, SetupGrant, SetupGrantStatus, mcp},
    runtime_client::{
        self, BridgeControl, ConnectionTarget, CredentialName, CredentialOutput,
        IntegrationCredentialFile,
    },
    wallet::{Enrollment, ReadRequest, Revocation, Secret, fresh_client_nonce},
    wallet_state::hex,
};
use std::{env, io::ErrorKind, path::Path, sync::mpsc, thread};

use super::layout::{Layout, PrivateDirectory};

const ENROLLMENT: &str = "enrollment";
const CONNECTION: &str = "connection";
pub(super) const KEY: &str = "credential";
const BAD_RECORD: &str =
    "The client setup files are incomplete or invalid. Keep them and inspect the selected setup.";
const KEY_MISSING: &str = "This grant's credential is missing. Run setup revoke for this client, then setup connect with a different --client name to create a replacement.";
const KEY_UNUSABLE: &str = "This grant's credential file cannot be safely read. Keep the file and check its owner and permissions, or revoke this client before creating a replacement.";
const DEFAULT_CLIENT: &str = "mcp";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Scope {
    Receive,
    Payments,
}

impl Scope {
    pub(super) fn capabilities(self) -> u32 {
        const READ_RECEIVE: u32 = 1 | 4;
        match self {
            Self::Receive => READ_RECEIVE,
            Self::Payments => READ_RECEIVE | 8 | 16 | 32, // prepare, submit, cancel
        }
    }

    fn check_embedded_source(self, options: Option<&embedded::Options>) -> Result<()> {
        if self == Self::Payments
            && options
                .is_some_and(|settings| matches!(settings.source, embedded::Source::Directory(_)))
        {
            return Err("An embedded receive directory requires a read-and-receive grant.");
        }
        Ok(())
    }
}

pub(super) fn default_client() -> String {
    DEFAULT_CLIENT.into()
}

pub(super) fn enrollment_key() -> Result<[u8; 32]> {
    fresh_client_nonce()
        .ok()
        .filter(|value| *value != [0; 32])
        .ok_or("Cannot create an enrollment request key.")
}

#[derive(Clone, Copy)]
struct Intent {
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    account_id: [u8; 16],
    request_key: [u8; 32],
    scope: Scope,
}

impl Intent {
    fn new(owner: &Owner<'_>, account_id: [u8; 16], scope: Scope, request_key: [u8; 32]) -> Self {
        Self {
            wallet_id: owner.wallet_id,
            recovery_generation: owner.recovery_generation,
            account_id,
            request_key,
            scope,
        }
    }

    fn read(client: &PrivateDirectory) -> Result<Option<Self>> {
        let (scope, bytes) = match client.read::<80>(ENROLLMENT) {
            Ok(Some(bytes)) => (Scope::Receive, bytes),
            Ok(None) => return Ok(None),
            Err(error) if error.kind() == ErrorKind::InvalidData => {
                let Some(bytes) = client.read::<81>(ENROLLMENT).map_err(|_| BAD_RECORD)? else {
                    return Err(BAD_RECORD);
                };
                let (&1, payload) = bytes.split_last().ok_or(BAD_RECORD)? else {
                    return Err(BAD_RECORD);
                };
                (Scope::Payments, payload.try_into().map_err(|_| BAD_RECORD)?)
            }
            Err(_) => return Err(BAD_RECORD),
        };
        let (identity, request_key) = bytes.split_at(48);
        let [wallet_id, recovery_generation, account_id] = identity
            .as_chunks::<16>()
            .0
            .try_into()
            .map_err(|_| BAD_RECORD)?;
        let request_key = request_key.try_into().map_err(|_| BAD_RECORD)?;
        if [wallet_id, recovery_generation, account_id].contains(&[0; 16]) || request_key == [0; 32]
        {
            return Err(BAD_RECORD);
        }
        Ok(Some(Self {
            wallet_id,
            recovery_generation,
            account_id,
            request_key,
            scope,
        }))
    }

    fn publish(self, client: &PrivateDirectory) -> Result<()> {
        let mut bytes = [0; 81];
        bytes[..16].copy_from_slice(&self.wallet_id);
        bytes[16..32].copy_from_slice(&self.recovery_generation);
        bytes[32..48].copy_from_slice(&self.account_id);
        bytes[48..80].copy_from_slice(&self.request_key);
        bytes[80] = 1;
        // Keep receive records compatible. Older clients refuse a payments
        // record at the same leaf before they can start another enrollment.
        let record = match self.scope {
            Scope::Receive => &bytes[..80],
            Scope::Payments => &bytes[..],
        };
        client.publish(ENROLLMENT, record).map_err(|_| {
            "Could not publish the enrollment intent. Keep the client files and repeat setup connect with the same client."
        })
    }

    fn check_owner(self, owner: &Owner<'_>) -> Result<()> {
        if self.wallet_id != owner.wallet_id
            || self.recovery_generation != owner.recovery_generation
        {
            return Err(
                "This client belongs to a different wallet or recovery generation. Select its original setup.",
            );
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct Binding {
    pub(super) id: [u8; 16],
    pub(super) generation: u64,
}
impl Binding {
    fn read(client: &PrivateDirectory, intent: Option<&Intent>) -> Result<Option<Self>> {
        let Some(bytes) = client.read::<56>(CONNECTION).map_err(|_| BAD_RECORD)? else {
            return Ok(None);
        };
        let (identity, request_key) = bytes.split_at(24);
        if request_key != intent.ok_or(BAD_RECORD)?.request_key {
            return Err(BAD_RECORD);
        }
        let (id, generation) = identity.split_at(16);
        let id = id.try_into().map_err(|_| BAD_RECORD)?;
        let generation = u64::from_le_bytes(generation.try_into().map_err(|_| BAD_RECORD)?);
        if id == [0; 16] || generation == 0 {
            return Err(BAD_RECORD);
        }
        Ok(Some(Self { id, generation }))
    }

    fn publish(self, client: &PrivateDirectory, intent: &Intent) -> Result<()> {
        let mut bytes = [0; 56];
        bytes[..16].copy_from_slice(&self.id);
        bytes[16..24].copy_from_slice(&self.generation.to_le_bytes());
        bytes[24..].copy_from_slice(&intent.request_key);
        client.publish(CONNECTION, &bytes).map_err(|_| {
            "Could not publish the connection record. Keep the client files and repeat setup connect with the same client."
        })
    }

    fn status(self, owner: &Owner<'_>) -> Result<SetupGrantStatus> {
        Ok(self.grant(owner)?.status)
    }

    pub(super) fn grant(self, owner: &Owner<'_>) -> Result<SetupGrant> {
        owner
            .call(Command::Read(ReadRequest::ListIntegrations {
                wallet_id: owner.wallet_id,
            }))?
            .into_setup_grant(self.id, self.generation)
            .map_err(
                |_| "Could not inspect the selected grant. Check the owner authority and retry.",
            )
    }
}

fn check_key(client: &PrivateDirectory) -> Result<()> {
    let key = client
        .read::<32>(KEY)
        .map_err(|_| KEY_UNUSABLE)?
        .map(Secret::from_bytes)
        .ok_or(KEY_MISSING)?;
    if key.as_bytes() == &[0; 32] {
        return Err(KEY_UNUSABLE);
    }
    Ok(())
}

fn executable() -> Result<String> {
    env::current_exe()
        .ok()
        .and_then(|path| path.into_os_string().into_string().ok())
        .ok_or("Cannot determine the executable path for the client.")
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct HostEntry {
    pub(super) command: String,
    pub(super) args: Vec<String>,
}

impl HostEntry {
    pub(super) fn into_value(self) -> Value {
        use super::first_run::{object, string};
        object([
            ("command", string(self.command)),
            (
                "args",
                Value::Array(self.args.into_iter().map(string).collect()),
            ),
        ])
    }
}

pub(super) fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn connection_pin(name: &str, intent: Intent, binding: Binding) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"olivine-setup-connection-v1\0");
    hash.update(&intent.wallet_id);
    hash.update(&intent.recovery_generation);
    hash.update(&intent.account_id);
    hash.update(&intent.scope.capabilities().to_le_bytes());
    hash.update(&binding.id);
    hash.update(&binding.generation.to_le_bytes());
    hash.update(name.as_bytes());
    hash.finalize()
}

fn source_arguments(options: &embedded::Options) -> Result<Vec<(&'static str, String)>> {
    let path = |path: &Path| {
        path.to_str()
            .map(str::to_owned)
            .ok_or("Cannot represent the embedded authority path.")
    };
    let mut args = vec![("--stdio-unlock-fifo", path(&options.unlock_fifo)?)];
    match &options.source {
        embedded::Source::Directory(directory) => {
            args.push(("--receive-directory", path(directory)?));
        }
        embedded::Source::Https(source, broadcast) => {
            let [tip, headers, block] = source.urls();
            args.extend([
                ("--https-tip", tip.to_owned()),
                (source.headers_argument(), headers.to_owned()),
                ("--https-block", block.to_owned()),
            ]);
            if let Some(broadcast) = broadcast {
                args.push(("--https-broadcast", broadcast.as_str().to_owned()));
            }
        }
        embedded::Source::Peer(peer) => args.push(("--peer", peer.to_string())),
    }
    Ok(args)
}

pub(super) fn host_entry(
    layout: &Layout,
    name: &str,
    options: Option<&embedded::Options>,
) -> Result<HostEntry> {
    let mut client = enrolled_client(layout, name)?;
    client.lock()?;
    host_entry_for(layout, name, options, &client)
}

fn host_entry_for(
    layout: &Layout,
    name: &str,
    options: Option<&embedded::Options>,
    client: &PrivateDirectory,
) -> Result<HostEntry> {
    let (intent, binding) = connection_records(client)?;
    intent.scope.check_embedded_source(options)?;
    let pin = hex(&connection_pin(name, intent, binding));
    let directory = layout
        .root
        .path()
        .to_str()
        .ok_or("Cannot represent the setup path for the client.")?;
    let mut args = [
        "setup",
        "mcp",
        "--directory",
        directory,
        "--client",
        name,
        "--expected-connection",
        &pin,
    ]
    .map(str::to_owned)
    .to_vec();
    if let Some(options) = options {
        for (flag, value) in source_arguments(options)? {
            args.extend([flag.to_owned(), value]);
        }
    }
    Ok(HostEntry {
        command: executable()?,
        args,
    })
}

pub(super) fn show_host_launcher(
    layout: &Layout,
    name: &str,
    options: Option<&embedded::Options>,
    json: bool,
) -> Result<()> {
    if let Some(options) = options {
        options.check(layout.profile)?;
    }
    if json || options.is_some_and(|options| matches!(options.source, embedded::Source::Peer(_))) {
        return super::first_run::emit(host_entry(layout, name, options)?.into_value());
    }
    let mut client = enrolled_client(layout, name)?;
    client.lock()?;
    let entry = host_entry_for(layout, name, options, &client)?;
    let path = launcher::prepare(&client, entry)?;
    output(format!("{path}\n").as_bytes())
}

fn require_active(binding: Binding, owner: &Owner<'_>) -> Result<()> {
    match binding.status(owner)? {
        SetupGrantStatus::Active => Ok(()),
        SetupGrantStatus::Revoked => {
            Err("This client is revoked. Choose a new --client name to create a replacement.")
        }
        SetupGrantStatus::Expired | SetupGrantStatus::Superseded => Err(
            "This client's credential is no longer current. Revoke this client before choosing a replacement.",
        ),
        SetupGrantStatus::Missing => {
            Err("This setup has no matching grant in the authenticated wallet.")
        }
    }
}

pub(super) fn connect(
    layout: &mut Layout,
    name: &str,
    scope: Option<Scope>,
    expected_mode: Option<Policy>,
    options: Option<&embedded::Options>,
) -> Result<()> {
    let command = embedded::with_owner(layout, options, |layout| {
        let owner = Owner::unlocked(layout, layout.status()?)?;
        let recovery = owner.recovery()?;
        if recovery.blocker().is_some() {
            return Err(
                "Wallet recovery is required. Use the owner recovery procedure before connecting a client.",
            );
        }
        ensure_grant(
            &owner,
            recovery.account_id,
            name,
            scope,
            expected_mode,
            None,
        )?;
        host_entry(layout, name, options)
    })?;
    super::first_run::emit(command.into_value())
}

pub(super) fn ensure_grant(
    owner: &Owner<'_>,
    account_id: [u8; 16],
    name: &str,
    scope: Option<Scope>,
    expected_mode: Option<Policy>,
    expected_request_key: Option<[u8; 32]>,
) -> Result<Binding> {
    ensure_grant_until(
        owner,
        account_id,
        name,
        scope,
        expected_mode,
        expected_request_key,
        None,
    )
}

pub(super) fn ensure_grant_until(
    owner: &Owner<'_>,
    account_id: [u8; 16],
    name: &str,
    scope: Option<Scope>,
    expected_mode: Option<Policy>,
    expected_request_key: Option<[u8; 32]>,
    expires_at: Option<u64>,
) -> Result<Binding> {
    let layout = owner.layout;
    let mut client = layout.client(name, true)?.ok_or(BAD_RECORD)?;
    client.lock()?;
    let key_present = client.present(KEY).map_err(|_| KEY_UNUSABLE)?;
    let intent = Intent::read(&client)?;
    if let (Some(intent), Some(expected)) = (intent, expected_request_key)
        && intent.request_key != expected
    {
        return Err(
            "The client records belong to a different enrollment. Preserve them and inspect the dedicated setup.",
        );
    }
    let binding = Binding::read(&client, intent.as_ref())?;
    let selected = intent
        .map(|intent| intent.scope)
        .or(scope)
        .unwrap_or(Scope::Receive);
    if scope.is_some_and(|scope| scope != selected) {
        return Err(
            "This client already has a different scope. Revoke it and choose a new client name to change scope.",
        );
    }
    if selected == Scope::Payments && (binding.is_none() || expected_mode.is_some()) {
        require_payment_mode(
            owner,
            account_id,
            expected_mode.unwrap_or(Policy::ApprovalRequired),
        )?;
    }
    let intent = match intent {
        Some(intent) => intent,
        None if !key_present && binding.is_none() => {
            let request_key = expected_request_key.map_or_else(enrollment_key, Ok)?;
            let intent = Intent::new(owner, account_id, selected, request_key);
            intent.publish(&client)?;
            intent
        }
        None => return Err(BAD_RECORD),
    };
    intent.check_owner(owner)?;
    if intent.account_id != account_id {
        return Err(
            "This client is bound to a different account. Keep its files and inspect the setup.",
        );
    }
    if let Some(binding) = binding {
        require_active(binding, owner)?;
        check_key(&client)?;
        return Ok(binding);
    }

    let output = if key_present {
        check_key(&client)?;
        None
    } else {
        let key_name = CredentialName::new(KEY.into()).map_err(|_| BAD_RECORD)?;
        Some(
            CredentialOutput::prepare(&layout.wallet(), client.path(), key_name)
                .map_err(|_| KEY_UNUSABLE)?,
        )
    };
    let reply = owner.call(Command::EnrollIntegration(Enrollment {
        wallet_id: intent.wallet_id,
        account_id: intent.account_id,
        profile: layout.profile,
        request_key: intent.request_key,
        capabilities: intent.scope.capabilities(),
        expires_at,
    }))?;
    let issue = reply
        .into_credential_issue()
        .map_err(|_| "Could not enroll this client. Keep the client files and repeat setup connect with the same client.")?;
    let binding = Binding {
        id: issue.integration_id,
        generation: issue.credential_generation,
    };
    // Publish the public identity before touching the key. A lost delivery can
    // then be revoked explicitly even when the private output did not complete.
    binding.publish(&client, &intent)?;
    if let Some(key) = issue.credential_key {
        output
            .ok_or("A credential already occupies this client's output. Revoke this client before choosing a replacement.")?
            .write(key.as_bytes())
            .map_err(|_| "Could not save the protected credential. Run setup status before trying again.")?;
    }
    require_active(binding, owner)?;
    check_key(&client)?;
    Ok(binding)
}

fn require_payment_mode(owner: &Owner<'_>, account_id: [u8; 16], expected: Policy) -> Result<()> {
    if owner.account(account_id)?.policy == expected {
        Ok(())
    } else {
        Err(match expected {
            Policy::ApprovalRequired => {
                "This wallet is in Yolo Mode. To grant autonomous payment access, deliberately select --scope payments --payment-mode yolo."
            }
            Policy::Autonomous => {
                "This wallet is in Owner Approval mode. Run setup status and use setup set-payment-mode in the owner Terminal if you want to enable Yolo Mode for the whole wallet."
            }
        })
    }
}

pub(super) fn status(
    layout: &Layout,
    name: &str,
    owner: &Owner<'_>,
    account: [u8; 16],
) -> Result<(String, &'static str)> {
    let Some(client) = layout.client(name, false)? else {
        return Ok((
            "not enrolled".into(),
            "Run setup connect to enroll this client.",
        ));
    };
    let intent = Intent::read(&client)?;
    let Some(binding) = Binding::read(&client, intent.as_ref())? else {
        return Ok((
            "enrollment incomplete".into(),
            "Repeat setup connect with the same client to resolve its enrollment.",
        ));
    };
    let intent = intent.ok_or(BAD_RECORD)?;
    intent.check_owner(owner)?;
    if intent.account_id != account {
        return Err("This client belongs to a different account.");
    }
    let grant = binding.grant(owner)?;
    let (state, next) = match grant.status {
        SetupGrantStatus::Active => {
            let key_error = check_key(&client).err();
            let credential = if key_error.is_none() {
                "present"
            } else {
                "unavailable"
            };
            let permissions = grant.capabilities.join(", ");
            return Ok((
                format!(
                    "active recorded grant. Permissions: {permissions}. Local credential: {credential}."
                ),
                key_error.unwrap_or(
                    "Use list_wallets from the client host to verify authenticated access.",
                ),
            ));
        }
        SetupGrantStatus::Revoked => (
            "revoked",
            "Disconnect this client from the host. Choose a new client name if you need a replacement.",
        ),
        SetupGrantStatus::Expired => (
            "expired",
            "Revoke this client before choosing a replacement.",
        ),
        SetupGrantStatus::Superseded => (
            "credential superseded",
            "Revoke this client before choosing a replacement.",
        ),
        SetupGrantStatus::Missing => (
            "grant missing",
            "Keep the setup files and check that you selected the intended wallet.",
        ),
    };
    Ok((state.into(), next))
}

pub(super) fn revoke(layout: &Layout, name: &str) -> Result<()> {
    let owner = Owner::unlocked(layout, layout.status()?)?;
    revoke_named(&owner, name)?;
    output(b"Client revoked. Disconnect it from the host. Wallet data remains available to the owner.\n")
}

pub(super) fn revoke_named(owner: &Owner<'_>, name: &str) -> Result<()> {
    let mut client = owner
        .layout
        .client(name, false)?
        .ok_or("No setup was found for this client.")?;
    client.lock()?;
    let intent = Intent::read(&client)?;
    let binding = Binding::read(&client, intent.as_ref())?
        .ok_or("This enrollment has no connection record yet. Repeat setup connect with the same client to resolve it.")?;
    let intent = intent.ok_or(BAD_RECORD)?;
    intent.check_owner(owner)?;
    if binding.status(owner)? != SetupGrantStatus::Revoked {
        // Durable effect tags namespace these keys. The enrollment intent
        // also supplies the fixed key for repeatable revocation of this client.
        let reply = owner.call(Command::RevokeIntegration(Revocation {
            wallet_id: intent.wallet_id,
            request_key: intent.request_key,
            integration_id: binding.id,
        }))?;
        if reply.into_acknowledged().map_err(|_| {
            "Could not confirm revocation. Repeat setup revoke with this client, or inspect its grant with setup status."
        })?.target_id != binding.id {
            return Err("The revocation reply did not match this client. Inspect its grant with setup status.");
        }
    }
    Ok(())
}

fn enrolled_client(layout: &Layout, name: &str) -> Result<PrivateDirectory> {
    layout
        .client(name, false)?
        .ok_or("Run setup connect to enroll this client first.")
}

pub(super) fn configured_scope(layout: &Layout, name: &str) -> Result<Scope> {
    let client = enrolled_client(layout, name)?;
    let (intent, _) = connection_records(&client)?;
    Ok(intent.scope)
}

fn connection_records(client: &PrivateDirectory) -> Result<(Intent, Binding)> {
    let intent = Intent::read(client)?.ok_or(BAD_RECORD)?;
    let binding = Binding::read(client, Some(&intent))?
        .ok_or("Repeat setup connect to resolve this client's enrollment.")?;
    Ok((intent, binding))
}

pub(super) fn monitor_client(
    layout: &Layout,
    name: &str,
) -> Result<Option<crate::wallet::monitor::Client>> {
    Ok(monitor_connection(layout, name)?.map(|(client, _)| client))
}

pub(super) fn monitor_connection(
    layout: &Layout,
    name: &str,
) -> Result<Option<(crate::wallet::monitor::Client, [u8; 32])>> {
    let Some(client) = layout.client(name, false)? else {
        return Ok(None);
    };
    let (intent, binding) = connection_records(&client)?;
    Ok(Some((
        crate::wallet::monitor::Client {
            wallet_id: intent.wallet_id,
            account_id: intent.account_id,
            generation: intent.recovery_generation,
            principal: binding.id,
            credential_generation: binding.generation,
            enrollment_key: intent.request_key,
        },
        connection_pin(name, intent, binding),
    )))
}

pub(super) fn credential_file(
    client: &PrivateDirectory,
    binding: Binding,
) -> Result<IntegrationCredentialFile> {
    let key_name = CredentialName::new(KEY.into()).map_err(|_| BAD_RECORD)?;
    IntegrationCredentialFile::new(
        client.path().to_owned(),
        key_name,
        binding.id,
        binding.generation,
    )
    .map_err(|_| BAD_RECORD)
}

pub(super) struct FundingClient<'a> {
    layout: &'a Layout,
    intent: Intent,
    binding: Binding,
    credential: IntegrationCredentialFile,
}

impl<'a> FundingClient<'a> {
    pub(super) fn open(owner: &Owner<'a>, account_id: [u8; 16], name: &str) -> Result<Self> {
        CredentialName::new(name.into()).map_err(|_| BAD_RECORD)?;
        let client = enrolled_client(owner.layout, name)?;
        let (intent, binding) = connection_records(&client)?;
        intent.check_owner(owner)?;
        if intent.account_id != account_id {
            return Err("This client belongs to a different account.");
        }
        Ok(Self {
            layout: owner.layout,
            intent,
            binding,
            credential: credential_file(&client, binding)?,
        })
    }

    pub(super) fn read(&self, request: ReadRequest) -> Result<Reply> {
        self.request(Command::Read(request))
    }

    pub(super) fn request(&self, command: Command) -> Result<Reply> {
        self.layout.root.verify().map_err(|_| BAD_RECORD)?;
        let wallet = self.layout.wallet();
        runtime_client::bridge_integration_with(
            ConnectionTarget::for_wallet(&wallet, self.layout.embedded.as_ref()),
            self.layout.profile,
            self.intent.wallet_id,
            self.intent.recovery_generation,
            || self.credential.read(&wallet),
            Request {
                id: CorrelationId::new("setup-funding").expect("fixed ASCII ID"),
                command,
            },
            BridgeControl {
                stopped: &|| false,
                claim_application: &|| true,
            },
        )
        .map(|reply| reply.into_reply())
        .map_err(|_| "Could not verify authenticated access for the selected client.")
    }

    pub(super) fn payment_granted(&self, owner: &Owner<'_>) -> Result<bool> {
        if !std::ptr::eq(self.layout, owner.layout) {
            return Err(BAD_RECORD);
        }
        self.intent.check_owner(owner)?;
        if self.intent.scope != Scope::Payments {
            return Ok(false);
        }
        let grant = self.binding.grant(owner)?;
        Ok(grant.status == SetupGrantStatus::Active
            && ["read", "receive", "prepare", "submit", "cancel"]
                .iter()
                .all(|required| grant.capabilities.iter().any(|enabled| enabled == required)))
    }
}

pub(super) fn serve_stdio(
    layout: &mut Layout,
    name: &str,
    expected: Option<[u8; 32]>,
    options: Option<&embedded::Options>,
    follow: bool,
) -> Result<()> {
    let client = enrolled_client(layout, name)?;
    let (intent, binding) = connection_records(&client)?;
    if expected.is_some_and(|pin| pin != connection_pin(name, intent, binding)) {
        return Err(
            "This MCP launcher targets a different wallet or client grant. Prepare a new launcher for the intended connection.",
        );
    }
    let credential = credential_file(&client, binding)?;
    let run = |layout: &Layout| {
        mcp::run_stdio_with_credential_file_via(
            layout.wallet(),
            layout.profile,
            intent.wallet_id,
            intent.recovery_generation,
            credential,
            layout.embedded.clone(),
        )
        .map_err(|_| "MCP bridge stopped. Restart the client connection and inspect the owner status if necessary.")
    };
    let Some(options) = options else {
        return run(layout);
    };
    intent.scope.check_embedded_source(Some(options))?;
    embedded::with_monitoring_authority(layout, options, expected.is_some(), |layout| {
        let owner = Owner::unlocked(layout, unlock_with(layout, options.unlock_material()?)?)?;
        intent.check_owner(&owner)?;
        require_active(binding, &owner)?;
        if !follow {
            return run(layout);
        }
        thread::scope(|scope| {
            let (stop, stopped) = mpsc::channel();
            thread::Builder::new()
                .name("olivine-receipts".into())
                .spawn_scoped(scope, move || {
                    if let Err(error) = receipts::follow_to_stderr(layout, None, stopped) {
                        use std::io::Write;
                        let _ = writeln!(std::io::stderr(), "Incoming payments stopped. {error}");
                    }
                })
                .map_err(|_| "Could not start the terminal receipt monitor.")?;
            let result = run(layout);
            drop(stop);
            result
        })
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn serve_enrollment_mcp(
    layout: &Layout,
    owner: &Owner<'_>,
    name: &str,
    expected: [u8; 32],
) -> Result<()> {
    let client = enrolled_client(layout, name)?;
    let (intent, binding) = connection_records(&client)?;
    intent.check_owner(owner)?;
    require_active(binding, owner)?;
    if intent.scope != Scope::Payments || connection_pin(name, intent, binding) != expected {
        return Err(BAD_RECORD);
    }
    mcp::run_stdio_with_credential_file_via(
        layout.wallet(),
        layout.profile,
        intent.wallet_id,
        intent.recovery_generation,
        credential_file(&client, binding)?,
        layout.embedded.clone(),
    )
    .map_err(|_| "The dedicated local client session ended.")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn serve_platform_mcp(
    layout: &Layout,
    name: &str,
    expected: [u8; 32],
    ids: [[u8; 16]; 3],
    authorize: Box<mcp::AuthorizeFrame>,
) -> Result<()> {
    let client = enrolled_client(layout, name)?;
    let (intent, binding) = connection_records(&client)?;
    if [
        intent.wallet_id,
        intent.recovery_generation,
        intent.account_id,
    ] != ids
        || intent.scope != Scope::Payments
        || connection_pin(name, intent, binding) != expected
    {
        return Err(BAD_RECORD);
    }
    mcp::run_stdio_protected(
        layout.wallet(),
        layout.profile,
        intent.wallet_id,
        intent.recovery_generation,
        credential_file(&client, binding)?,
        authorize,
    )
    .map_err(|_| "The shared local client session ended.")
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn serve_local_mcp(
    layout: &Layout,
    name: &str,
    ids: [[u8; 16]; 3],
    binding: Binding,
    connection: mcp::LocalConnection,
) -> Result<()> {
    let client = enrolled_client(layout, name)?;
    let credential = credential_file(&client, binding)?;
    read_local(
        layout,
        ids,
        &credential,
        ReadRequest::ListAccounts { wallet_id: ids[0] },
        &connection.check,
    )
    .ok()
    .and_then(|reply| {
        reply
            .into_setup_account(ids[0], ids[2], layout.profile)
            .ok()
    })
    .ok_or("The local registration could not authenticate its bound account.")?;
    mcp::run_stdio_local(layout.wallet(), layout.profile, ids, credential, connection)
        .map_err(|_| "The local client session ended.")
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn read_local(
    layout: &Layout,
    ids: [[u8; 16]; 3],
    credential: &IntegrationCredentialFile,
    request: ReadRequest,
    current: &dyn Fn() -> bool,
) -> Result<Reply> {
    let wallet = layout.wallet();
    runtime_client::bridge_integration_with(
        ConnectionTarget::for_wallet(&wallet, None),
        layout.profile,
        ids[0],
        ids[1],
        || credential.read(&wallet),
        Request {
            id: CorrelationId::new("local-enrollment").expect("fixed ASCII ID"),
            command: Command::Read(request),
        },
        BridgeControl {
            stopped: &|| false,
            claim_application: current,
        },
    )
    .map(|reply| reply.into_reply())
    .map_err(|_| "The local registration could not authenticate its bound account.")
}
