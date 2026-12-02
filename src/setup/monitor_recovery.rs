//! Owner-authorized delivery of the original monitor and recovery records.

use super::{Flags, Layout, PrivateDirectory, Result, USAGE, checkpoint, connection, embedded};
use crate::{
    backup_handoff::{RecoveryDelivery, SourceReceive, monitor, monitor_publisher},
    contextual::Profile,
    hash::Sha256,
    json::{self, Limits, Value},
    runtime_client::CredentialName,
    wallet::{Wallet, monitor::Account, system_clock},
    wallet_scan::RECOVERY_BRANCH_LIMIT,
    wallet_state::{hex, unhex},
};
use std::{ffi::OsString, fs, io::ErrorKind, path::PathBuf, time::Duration};

const BINDING: &str =
    "Could not authenticate the paired delivery service, wallet or original receive operation.";
const APPROVAL: &str = "The approved plan does not match this recovery enrollment.";
const STAGE: &str = "Could not retain the original recovery enrollment. Keep the existing files and retry the same approved plan.";
const DELIVERY: &str = "Recovery delivery was not acknowledged. Keep the existing files and retry the same approved plan.";
const PROOF: &str =
    "Could not verify the paired owner's recovery reply. Keep the same approved enrollment.";

pub(super) struct Enrollment {
    directory: OsString,
    pairing: PathBuf,
    outbox: PathBuf,
    installation: String,
    client: String,
    operation: [u8; 16],
    bounds: (u32, u32),
    approval: Option<[u8; 32]>,
    proof_wait: Option<Duration>,
    embedded: embedded::Options,
}

impl Enrollment {
    pub(super) fn parse(mut flags: Flags) -> Result<Self> {
        let directory = flags.required("--directory")?;
        let pairing = checkpoint::absolute_file(flags.take("--pairing-directory"))?;
        let outbox = checkpoint::absolute_file(flags.take("--outbox"))?;
        let name = |flags: &mut Flags, flag| flags.required(flag)?.into_string().map_err(|_| USAGE);
        let installation = name(&mut flags, "--installation")?;
        let client = name(&mut flags, "--client")?;
        CredentialName::new(client.clone()).map_err(|_| USAGE)?;
        let operation =
            unhex(flags.required("--operation-id")?.to_str().ok_or(USAGE)?).map_err(|_| USAGE)?;
        let bounds = (
            super::monitor_offer::bound(&mut flags, "--receive-end")?,
            super::monitor_offer::bound(&mut flags, "--change-end")?,
        );
        let approval = flags
            .take("--approved-plan")
            .map(|value| unhex(value.to_str().ok_or(USAGE)?).map_err(|_| USAGE))
            .transpose()?;
        let proof_wait = flags.parse_optional("--wait-for-proof-seconds", |value| {
            value
                .to_str()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or(USAGE)
        })?;
        if proof_wait.is_some_and(|seconds| approval.is_none() || !(1..=900).contains(&seconds)) {
            return Err("Waiting for recovery requires --approved-plan and 1 to 900 seconds.");
        }
        let embedded = embedded::Options::take(&mut flags)?.ok_or(USAGE)?;
        if !flags.is_empty()
            || operation == [0; 16]
            || !monitor::valid_installation(&installation)
            || bounds.0 > RECOVERY_BRANCH_LIMIT
            || bounds.1 > RECOVERY_BRANCH_LIMIT
        {
            return Err(USAGE);
        }
        Ok(Self {
            directory,
            pairing,
            outbox,
            installation,
            client,
            operation,
            bounds,
            approval,
            proof_wait: proof_wait.map(Duration::from_secs),
            embedded,
        })
    }

    pub(super) fn run(mut self) -> Result<()> {
        let mut layout = Layout::open(super::setup_path(&self.directory)?)?;
        layout.check_existing()?;
        self.embedded.check(layout.profile)?;
        self.pairing = self.pairing.canonicalize().map_err(|_| BINDING)?;
        self.outbox = self.outbox.canonicalize().map_err(|_| BINDING)?;
        PrivateDirectory::open(self.outbox.clone()).map_err(|_| BINDING)?;
        for private in [layout.root.path(), self.pairing.as_path()] {
            if self.outbox.starts_with(private) || private.starts_with(&self.outbox) {
                return Err("Select a separate owner-private recovery outbox.");
            }
        }
        let delivery = RecoveryDelivery::load(&self.pairing).map_err(|_| BINDING)?;
        let (client, connection) =
            connection::monitor_connection(&layout, &self.client)?.ok_or(BINDING)?;
        let unlock = self.embedded.unlock_material()?;
        let wallet = layout.wallet();
        let offer = self.outbox.join(monitor::OFFER_FILE);
        let bounds = match fs::symlink_metadata(&offer) {
            Ok(_) => (RECOVERY_BRANCH_LIMIT, RECOVERY_BRANCH_LIMIT),
            Err(error) if error.kind() == ErrorKind::NotFound => self.bounds,
            Err(_) => return Err(STAGE),
        };
        let account = Wallet::monitor_account(
            &wallet,
            layout.profile,
            unlock.as_bytes(),
            self.operation,
            bounds,
            Some(client),
            system_clock(),
        )
        .map_err(|_| BINDING)?;
        let plan = self.plan(layout.profile, &account, connection, delivery.commitment());
        let Some(approval) = self.approval else {
            let pins = delivery.pins();
            return response(
                "awaitingOwnerApproval",
                plan,
                [
                    ("network", json::string(layout.profile.name())),
                    ("wallet_id", json::string(hex(&account.wallet_id))),
                    ("account_id", json::string(hex(&account.account_id))),
                    (
                        "recovery_generation",
                        json::string(hex(&account.generation)),
                    ),
                    ("operation_id", json::string(hex(&account.operation_id))),
                    (
                        "child_index",
                        Value::Number(account.child_index.to_string()),
                    ),
                    ("client_connection_sha256", json::string(hex(&connection))),
                    (
                        "source_signing_sha256",
                        json::string(hex(&pins.source_signing_sha256)),
                    ),
                    (
                        "owner_signing_sha256",
                        json::string(hex(&pins.owner_signing_sha256)),
                    ),
                    (
                        "owner_recipient_sha256",
                        json::string(hex(&pins.owner_recipient_sha256)),
                    ),
                    (
                        "service_url_sha256",
                        json::string(hex(&pins.service_url_sha256)),
                    ),
                    (
                        "service_ca_sha256",
                        pins.service_ca_sha256
                            .map_or(Value::Null, |pin| json::string(hex(&pin))),
                    ),
                ],
            );
        };
        if approval != plan {
            return Err(APPROVAL);
        }
        embedded::with_owner_unlock(&mut layout, &self.embedded, unlock, |layout| {
            self.stage(layout, &account, &delivery)
        })?;
        let request = delivery
            .publish_monitor(&self.pairing, &offer)
            .map_err(|_| DELIVERY)?;
        delivery
            .publish_backup(&self.pairing, &self.outbox)
            .map_err(|_| DELIVERY)?;
        // Enable the later observations only after both original records were acknowledged.
        let (client, current) =
            connection::monitor_connection(&layout, &self.client)?.ok_or(BINDING)?;
        if connection != current {
            return Err(BINDING);
        }
        monitor_publisher::enroll(
            &wallet,
            layout.profile,
            &self.pairing,
            &offer,
            &self.client,
            client,
            connection,
        )
        .map_err(|_| "Could not enable monitor updates. Retry the same approved plan.")?;
        let Some(wait) = self.proof_wait else {
            return response("monitorRecoveryDelivered", plan, []);
        };
        // The embedded authority has fully stopped before the owner uses Recovery.
        match delivery
            .wait_for_words_proof(&self.pairing, &request, wait)
            .map_err(|_| PROOF)?
        {
            Some(proof) => response("wordsVerified", plan, [("proof", json::string(proof))]),
            None => response("wordsProofPending", plan, []),
        }
    }

    fn plan(
        &self,
        profile: Profile,
        account: &Account,
        connection: [u8; 32],
        delivery: [u8; 32],
    ) -> [u8; 32] {
        let mut plan = Sha256::new();
        plan.update(b"Olivine monitor recovery enrollment v1\0");
        plan.update(&delivery);
        plan.update(&connection);
        plan.update(&account.wallet_id);
        plan.update(&account.account_id);
        plan.update(&account.generation);
        plan.update(&account.operation_id);
        plan.update(&account.child_index.to_be_bytes());
        plan.update(&account.address_hash);
        plan.update(&account.key.public_key());
        plan.update(&account.key.chain_code());
        plan.update(&self.bounds.0.to_be_bytes());
        plan.update(&self.bounds.1.to_be_bytes());
        for field in [
            profile.name().as_bytes(),
            account.path.to_string().as_bytes(),
            self.installation.as_bytes(),
            self.client.as_bytes(),
            self.pairing.as_os_str().as_encoded_bytes(),
            self.outbox.as_os_str().as_encoded_bytes(),
        ] {
            plan.update(&(field.len() as u64).to_be_bytes());
            plan.update(field);
        }
        plan.finalize()
    }

    fn stage(&self, layout: &Layout, account: &Account, delivery: &RecoveryDelivery) -> Result<()> {
        let wallet = layout.wallet();
        let source = || SourceReceive {
            directory: wallet.as_path(),
            profile: layout.profile,
            wallet_id: account.wallet_id,
            recovery_generation: account.generation,
            account_id: account.account_id,
            operation_id: account.operation_id,
            child_index: account.child_index,
        };
        delivery
            .issue_words(&self.pairing, source(), layout.embedded.as_ref())
            .map_err(|_| STAGE)?;
        monitor::export_enrollment(
            &self.pairing,
            &self.outbox,
            layout.profile,
            &self.installation,
            &self.client,
            self.bounds,
            account,
        )
        .map_err(|_| STAGE)?;
        delivery
            .issue_backup(
                &self.pairing,
                source(),
                &self.outbox,
                layout.embedded.as_ref(),
            )
            .map_err(|_| STAGE)
    }
}

fn response(
    status: &str,
    plan: [u8; 32],
    details: impl IntoIterator<Item = (&'static str, Value)>,
) -> Result<()> {
    let fields = [
        ("schema_version", Value::Number("1".into())),
        ("status", json::string(status)),
        ("plan_sha256", json::string(hex(&plan))),
    ];
    let mut bytes = json::encode(
        &json::object(fields.into_iter().chain(details)),
        Limits::WIRE,
    )
    .map_err(|_| "Could not format the monitor recovery result.")?;
    bytes.push(b'\n');
    super::output(&bytes)
}
