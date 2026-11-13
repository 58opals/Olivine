//! One durable enrollment intent per named client and a secret-free launcher.

use super::{Owner, Result, output};
use crate::{
    json::{self, Limits, Value},
    local_protocol::{Command, SetupGrantStatus, mcp},
    runtime_client::{CredentialName, CredentialOutput, IntegrationCredentialFile},
    wallet::{Enrollment, ReadRequest, Revocation, Secret, fresh_client_nonce},
};
use std::{env, io::ErrorKind, path::Path};

use super::layout::{Layout, PrivateDirectory};

const ENROLLMENT: &str = "enrollment";
const CONNECTION: &str = "connection";
const KEY: &str = "credential";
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
    fn capabilities(self) -> u32 {
        const READ_RECEIVE: u32 = 1 | 4;
        match self {
            Self::Receive => READ_RECEIVE,
            Self::Payments => READ_RECEIVE | 8 | 16 | 32, // prepare, submit, cancel
        }
    }
}

pub(super) fn default_client() -> String {
    DEFAULT_CLIENT.into()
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
    fn new(owner: &Owner<'_>, account_id: [u8; 16], scope: Scope) -> Result<Self> {
        let request_key = fresh_client_nonce()
            .ok()
            .filter(|value| *value != [0; 32])
            .ok_or("Cannot create an enrollment request key.")?;
        Ok(Self {
            wallet_id: owner.wallet_id,
            recovery_generation: owner.recovery_generation,
            account_id,
            request_key,
            scope,
        })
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
struct Binding {
    id: [u8; 16],
    generation: u64,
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
        owner
            .call(Command::Read(ReadRequest::ListIntegrations {
                wallet_id: owner.wallet_id,
            }))?
            .into_setup_grant_status(self.id, self.generation)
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

fn make_launcher(directory: &Path, client_name: &str) -> Result<()> {
    let binary = env::current_exe()
        .ok()
        .and_then(|path| path.into_os_string().into_string().ok())
        .ok_or("Cannot determine the executable path for the client.")?;
    let directory = directory
        .to_str()
        .ok_or("Cannot represent the setup path for the client.")?;
    let mut args: Vec<Value> = ["setup", "mcp", "--directory", directory]
        .into_iter()
        .map(|s| Value::String(s.into()))
        .collect();
    if client_name != DEFAULT_CLIENT {
        args.extend(["--client", client_name].map(|s| Value::String(s.into())));
    }
    let launcher = Value::Object(vec![
        ("command".into(), Value::String(binary)),
        ("args".into(), Value::Array(args)),
    ]);
    let mut bytes = json::encode(&launcher, Limits::WIRE)
        .map_err(|_| "Cannot encode the client launch configuration.")?;
    bytes.push(b'\n');
    output(&bytes)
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

pub(super) fn connect(layout: &Layout, name: &str, scope: Option<Scope>) -> Result<()> {
    let owner = Owner::unlocked(layout, layout.status()?)?;
    let recovery = owner.recovery()?;
    if recovery.blocker().is_some() {
        return Err(
            "Wallet recovery is required. Use the owner recovery procedure before connecting a client.",
        );
    }
    let account_id = recovery.account_id;
    let client = layout.client(name, true)?.ok_or(BAD_RECORD)?;
    client.lock()?;
    let key_present = client.present(KEY).map_err(|_| KEY_UNUSABLE)?;
    let intent = Intent::read(&client)?;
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
    if binding.is_none() && selected == Scope::Payments {
        require_owner_approval(&owner, account_id)?;
    }
    let intent = match intent {
        Some(intent) => intent,
        None if !key_present && binding.is_none() => {
            let intent = Intent::new(&owner, account_id, selected)?;
            intent.publish(&client)?;
            intent
        }
        None => return Err(BAD_RECORD),
    };
    intent.check_owner(&owner)?;
    if intent.account_id != account_id {
        return Err(
            "This client is bound to a different account. Keep its files and inspect the setup.",
        );
    }
    if let Some(binding) = binding {
        require_active(binding, &owner)?;
        check_key(&client)?;
        return make_launcher(layout.root.path(), name);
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
        expires_at: None,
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
    require_active(binding, &owner)?;
    check_key(&client)?;
    make_launcher(layout.root.path(), name)
}

fn require_owner_approval(owner: &Owner<'_>, account_id: [u8; 16]) -> Result<()> {
    const POLICY: &str = "The payments scope requires an account with owner approval enabled. Check the existing payment policy in the owner terminal.";
    let data = owner
        .call(Command::Read(ReadRequest::ListAccounts {
            wallet_id: owner.wallet_id,
        }))?
        .into_data()
        .map_err(|_| POLICY)?;
    let Value::Object(fields) = data else {
        return Err(POLICY);
    };
    let [(name, Value::Array(accounts))] = fields.as_slice() else {
        return Err(POLICY);
    };
    let [Value::Object(account)] = accounts.as_slice() else {
        return Err(POLICY);
    };
    let expected_id = crate::wallet_state::hex(&account_id);
    let has = |name: &str, value: &str| {
        account.iter().any(|(key, field)| {
            key == name && matches!(field, Value::String(actual) if actual == value)
        })
    };
    if name == "accounts" && has("account_id", &expected_id) && has("policy", "approvalRequired") {
        Ok(())
    } else {
        Err(POLICY)
    }
}

pub(super) fn status(layout: &Layout, name: &str, owner: &Owner<'_>) -> Result<()> {
    let recovery = owner.recovery()?;
    if let Some(checkpoint) = recovery.checkpoint
        && !checkpoint.activated
    {
        return super::checkpoint::status(checkpoint.point, recovery.liability_ids.len());
    }
    if !recovery.authority_complete {
        return output(b"Wallet access is restricted because authority history is incomplete. Client enrollment and spending are unavailable. Preserve the original wallet for payment and authorization history.\n");
    }
    if recovery.blocker().is_some() {
        return output(b"Wallet access is restricted. Inspect the recovery state and complete the owner recovery procedure before connecting a client. Spend readiness requires restored history and current chain evidence.\n");
    }
    let Some(client) = layout.client(name, false)? else {
        return output(b"Wallet is unlocked. Run setup connect to enroll the selected client for reads and receive requests.\n");
    };
    let intent = Intent::read(&client)?;
    let Some(binding) = Binding::read(&client, intent.as_ref())? else {
        return output(b"Wallet is unlocked. Run setup connect again with this client to resolve its enrollment.\n");
    };
    let intent = intent.ok_or(BAD_RECORD)?;
    intent.check_owner(owner)?;
    match binding.status(owner)? {
        SetupGrantStatus::Active => {
            check_key(&client)?;
            match intent.scope {
                Scope::Receive => output(b"Wallet is unlocked. The client grant is active for reads and receive requests. Use list_wallets to check the connection and get_sync_status to check coverage.\n"),
                Scope::Payments => output(b"Wallet is unlocked. The client grant also permits payment preparation, submission requests and cancellation. Use get_sync_status to check readiness and setup payment to review a retained preview.\n"),
            }
        }
        SetupGrantStatus::Revoked => output(b"This client is revoked. Disconnect it from the host. Choose a new client name if you need a replacement.\n"),
        SetupGrantStatus::Expired => output(b"This client grant is expired. Revoke it before choosing a replacement.\n"),
        SetupGrantStatus::Superseded => output(b"This client's credential was superseded. Revoke it before choosing a replacement.\n"),
        SetupGrantStatus::Missing => Err("This setup has no matching grant in the authenticated wallet."),
    }
}

pub(super) fn revoke(layout: &Layout, name: &str) -> Result<()> {
    let owner = Owner::unlocked(layout, layout.status()?)?;
    let client = layout
        .client(name, false)?
        .ok_or("No setup was found for this client.")?;
    client.lock()?;
    let intent = Intent::read(&client)?;
    let binding = Binding::read(&client, intent.as_ref())?
        .ok_or("This enrollment has no connection record yet. Repeat setup connect with the same client to resolve it.")?;
    let intent = intent.ok_or(BAD_RECORD)?;
    intent.check_owner(&owner)?;
    if binding.status(&owner)? != SetupGrantStatus::Revoked {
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
    output(b"Client revoked. Disconnect it from the host. Wallet data remains available to the owner.\n")
}

pub(super) fn serve_stdio(layout: &Layout, name: &str) -> Result<()> {
    let client = layout
        .client(name, false)?
        .ok_or("Run setup connect to enroll this client first.")?;
    let intent = Intent::read(&client)?.ok_or(BAD_RECORD)?;
    let binding = Binding::read(&client, Some(&intent))?
        .ok_or("Repeat setup connect to resolve this client's enrollment.")?;
    let key_name = CredentialName::new(KEY.into()).map_err(|_| BAD_RECORD)?;
    let credential = IntegrationCredentialFile::new(
        client.path().to_owned(),
        key_name,
        binding.id,
        binding.generation,
    )
    .map_err(|_| BAD_RECORD)?;
    mcp::run_stdio_with_credential_file(
        layout.wallet(),
        layout.profile,
        intent.wallet_id,
        intent.recovery_generation,
        credential,
    ).map_err(|_| "MCP bridge stopped. Restart the client connection and inspect the owner status if necessary.")
}
