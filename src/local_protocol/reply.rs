//! Fixed local reply envelopes and typed owner data, without authority checks.
use super::*;
use crate::authority::{BlockerCode, ClosureReason, PaymentState, Policy};
use crate::transaction::{MAX_MONEY, Outpoint};
use crate::wallet::{
    Acknowledged, CheckpointProjection, CredentialIssue, CredentialKey, OwnerAcknowledged,
    ReadResponse, RecoveryProjection, RecoveryReceipt,
};
use crate::wallet_freshness::Blocker;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessState {
    Locked,
    Unlocking,
    Unlocked,
    Locking,
    Stopping,
}
impl ProcessState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::Unlocking => "unlocking",
            Self::Unlocked => "unlocked",
            Self::Locking => "locking",
            Self::Stopping => "stopping",
        }
    }
    fn parse(value: Value) -> Result<Self> {
        match text(value)?.as_str() {
            "locked" => Ok(Self::Locked),
            "unlocking" => Ok(Self::Unlocking),
            "unlocked" => Ok(Self::Unlocked),
            "locking" => Ok(Self::Locking),
            "stopping" => Ok(Self::Stopping),
            _ => Err(CodecError::InvalidArguments),
        }
    }
}

/// Syntactic process data only; constructing it establishes no live lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerStatus {
    pub process_state: ProcessState,
    pub profile: Profile,
    pub wallet_id: Option<[u8; 16]>,
    pub recovery_generation: Option<[u8; 16]>,
}
impl OwnerStatus {
    fn valid(self) -> bool {
        let absent = self.wallet_id.is_none() && self.recovery_generation.is_none();
        let present = self.wallet_id.is_some_and(|id| id != [0; 16])
            && self.recovery_generation.is_some_and(|id| id != [0; 16]);
        match self.process_state {
            ProcessState::Locked => absent,
            ProcessState::Unlocked | ProcessState::Locking => present,
            ProcessState::Unlocking | ProcessState::Stopping => absent || present,
        }
    }
    fn value(self) -> Result<Value> {
        if !self.valid() {
            return Err(CodecError::InvalidArguments);
        }
        Ok(object([
            ("process_state", string(self.process_state.as_str())),
            ("network", profile_value(self.profile)),
            ("wallet_id", optional_id(self.wallet_id)),
            ("recovery_generation", optional_id(self.recovery_generation)),
        ]))
    }
    fn decode(value: Value) -> Result<Self> {
        let mut fields = Obj::new(value)?;
        let status = Self {
            process_state: ProcessState::parse(fields.take("process_state")?)?,
            profile: network(fields.take("network")?)?,
            wallet_id: nullable_id(fields.take("wallet_id")?)?,
            recovery_generation: nullable_id(fields.take("recovery_generation")?)?,
        };
        fields.finish()?;
        if !status.valid() {
            return Err(CodecError::InvalidArguments);
        }
        Ok(status)
    }
}
fn optional_id(id: Option<[u8; 16]>) -> Value {
    id.map_or(Value::Null, |id| hex(&id))
}
fn nullable_id(value: Value) -> Result<Option<[u8; 16]>> {
    if value == Value::Null {
        Ok(None)
    } else {
        identifier(value).map(Some)
    }
}

/// Only the authority may attach a currently disclosable operation identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafeError {
    pub code: RefusalCode,
    pub operation_id: Option<[u8; 16]>,
}
impl SafeError {
    pub fn message(self) -> &'static str {
        safe_message(self.code)
    }
    pub(super) fn value(self) -> Result<Value> {
        if self.operation_id == Some([0; 16]) {
            return Err(CodecError::InvalidArguments);
        }
        Ok(object([
            ("code", string(self.code.as_str())),
            ("message", string(self.message())),
            ("operation_id", optional_id(self.operation_id)),
        ]))
    }
    fn decode(value: Value) -> Result<Self> {
        let mut fields = Obj::new(value)?;
        let code = RefusalCode::try_from(text(fields.take("code")?)?.as_str())
            .map_err(|_| CodecError::InvalidArguments)?;
        if text(fields.take("message")?)? != safe_message(code) {
            return Err(CodecError::InvalidArguments);
        }
        let operation_id = nullable_id(fields.take("operation_id")?)?;
        fields.finish()?;
        Ok(Self { code, operation_id })
    }
}

pub fn safe_message(code: RefusalCode) -> &'static str {
    match code {
        RefusalCode::Unavailable => "Unavailable.",
        RefusalCode::WalletLocked => "Wallet is locked.",
        RefusalCode::ClockUncertain => "Clock is uncertain.",
        RefusalCode::RecoveryRequired => "Recovery is required.",
        RefusalCode::StaleState => "State has changed.",
        RefusalCode::StaleCursor => "Cursor is stale.",
        RefusalCode::RequestConflict => "Request key conflicts.",
        RefusalCode::AccountRestricted => "Account is restricted.",
        RefusalCode::AuthorizationInvalidated => "Authorization is no longer valid.",
        RefusalCode::InvalidArguments => "Invalid arguments.",
        RefusalCode::Busy => "Authority is busy.",
        RefusalCode::IncompatibleVersion => "Incompatible version.",
        RefusalCode::Internal => "Internal error.",
        RefusalCode::NetworkUnavailable => "Network is unavailable.",
        RefusalCode::KeyUnavailable => "Key is unavailable.",
        RefusalCode::EntropyUnavailable => "Entropy is unavailable.",
        RefusalCode::InsufficientFunds => "Insufficient funds.",
        RefusalCode::FragmentedFunds => "Funds are too fragmented.",
        RefusalCode::PaymentLimitExceeded => "Payment exceeds the supplied limit.",
        RefusalCode::AllocationExhausted => "Address allocation is exhausted.",
        RefusalCode::UnsupportedData => "Unsupported data.",
        RefusalCode::ScanIncomplete => "Scan is incomplete.",
    }
}

/// A received reply is data, never a transferable session or disclosure permit.
pub struct Reply {
    id: CorrelationId,
    outcome: Outcome,
}
enum Outcome {
    Success(Value),
    Error(SafeError),
}
/// Selected grant facts from an authenticated owner reply.
#[derive(PartialEq, Eq)]
pub(crate) enum SetupGrantStatus {
    Active,
    Revoked,
    Expired,
    Superseded,
    Missing,
}

pub(crate) struct SetupGrant {
    pub(crate) status: SetupGrantStatus,
    pub(crate) capabilities: Vec<String>,
}

pub(crate) struct SetupAccount {
    pub(crate) policy: Policy,
    pub(crate) selected_height: u32,
    pub(crate) scan_height: Option<u32>,
    pub(crate) observed_at_utc: Option<u64>,
    pub(crate) scan_complete: bool,
    pub(crate) spend_ready: bool,
    pub(crate) blocker: Option<Blocker>,
}

pub(crate) struct FundingSync {
    pub(crate) selected: (u32, [u8; 32]),
    pub(crate) scanned: Option<(u32, [u8; 32])>,
    pub(crate) complete: bool,
    pub(crate) spend_ready: bool,
    pub(crate) spend_blocker: Option<Blocker>,
    pub(crate) peer_error: Option<PeerError>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SetupRecoveryBalance {
    Pending,
    Verified {
        confirmed_sat: u64,
        first_height: u32,
        last_height: u32,
        receive_end: u64,
        change_end: u64,
    },
}

pub(crate) struct SetupPayment {
    pub(crate) operation_id: [u8; 16],
    pub(crate) profile: Profile,
    pub(crate) state: PaymentState,
    pub(crate) closure_reason: Option<ClosureReason>,
    pub(crate) preview: Option<SetupPaymentPreview>,
    pub(crate) blocker: Option<BlockerCode>,
    pub(crate) liability_held: bool,
    pub(crate) txid: Option<[u8; 32]>,
}

pub(crate) struct SetupPaymentPreview {
    pub(crate) digest: [u8; 32],
    pub(crate) recovery_generation: [u8; 16],
    pub(crate) policy_revision: u64,
    pub(crate) recipient: String,
    pub(crate) amount_sat: u64,
    pub(crate) fee_sat: u64,
    pub(crate) change_sat: Option<u64>,
    pub(crate) expires_at_utc: u64,
}

impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Reply(..)")
    }
}
impl Reply {
    pub fn id(&self) -> &CorrelationId {
        &self.id
    }
    pub fn error(&self) -> Option<SafeError> {
        match self.outcome {
            Outcome::Error(error) => Some(error),
            Outcome::Success(_) => None,
        }
    }
    pub(crate) fn data(&self) -> Option<&Value> {
        match &self.outcome {
            Outcome::Success(data) => Some(data),
            Outcome::Error(_) => None,
        }
    }
    pub(crate) fn validate_recovery_discovery(
        &self,
        profile: Profile,
        request: &RecoveryDiscoveryRequest,
    ) -> Result<()> {
        match &self.outcome {
            Outcome::Success(result) => discovery::validate_result(result, profile, request),
            Outcome::Error(error) => validate_recovery_block_refusal(*error),
        }
    }
    pub(crate) fn validate_recovery_coverage(
        &self,
        profile: Profile,
        request: &RecoveryCoverageRequest,
    ) -> Result<()> {
        match &self.outcome {
            Outcome::Success(result) => {
                discovery::validate_coverage_result(result, profile, request)
            }
            Outcome::Error(error) => validate_recovery_block_refusal(*error),
        }
    }
    /// Returns the existing SDK/MCP public-result representation, not a frame.
    pub fn into_public_json(self) -> Result<Vec<u8>> {
        json::encode(&self.into_public_value()?, Limits::WIRE)
            .map_err(|_| CodecError::UnsupportedData)
    }

    pub(super) fn into_public_value(self) -> Result<Value> {
        Ok(match self.outcome {
            Outcome::Success(data) => object([("ok", Value::Bool(true)), ("data", data)]),
            Outcome::Error(error) => {
                object([("ok", Value::Bool(false)), ("error", error.value()?)])
            }
        })
    }

    /// Returns an already disclosed payment preview's fee in satoshis and size in bytes.
    /// No additional authority or current fee quote follows from this projection.
    pub fn payment_fee_and_size(&self) -> Option<(u64, u32)> {
        fn field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
            let Value::Object(fields) = value else {
                return None;
            };
            fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value)
        }

        let Outcome::Success(data) = &self.outcome else {
            return None;
        };
        let operation = field(data, "operation")?;
        if !matches!(field(operation, "kind"), Some(Value::String(kind)) if kind == "payment") {
            return None;
        }
        let preview = field(operation, "preview")?;
        let value = |name| {
            let Value::String(text) = field(preview, name)? else {
                return None;
            };
            decimal_text(text).ok()
        };
        let fee = value("fee_sat")?;
        let size = u32::try_from(value("serialized_size")?).ok()?;
        (fee > 0 && size > 0).then_some((fee, size))
    }

    pub fn into_owner_status(self) -> Result<OwnerStatus> {
        OwnerStatus::decode(self.into_data()?)
    }
    /// Reads the diagnostic's bounded display token from an exact success object.
    pub fn runtime_version(&self) -> Result<&str> {
        if let Outcome::Success(Value::Object(fields)) = &self.outcome
            && let [(name, Value::String(version))] = fields.as_slice()
            && name == "runtime_version"
            && version.len() <= 128
            && version.as_bytes().first().is_some_and(u8::is_ascii_digit)
            && version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
        {
            return Ok(version);
        }
        Err(CodecError::InvalidArguments)
    }
    pub(crate) fn into_clock_accepted(self) -> Result<bool> {
        let mut fields = Obj::new(self.into_data()?)?;
        let accepted = match text(fields.take("clock_status")?)?.as_str() {
            "accepted" => true,
            "notAccepted" => false,
            _ => return Err(CodecError::InvalidArguments),
        };
        fields.finish()?;
        Ok(accepted)
    }
    pub fn into_credential_issue(self) -> Result<CredentialIssue> {
        credential_data(self.into_data()?)
    }
    /// Public export metadata only; this is neither package access nor a
    /// guarantee that an exported artifact remains present or authoritative.
    pub fn into_recovery_receipt(self) -> Result<RecoveryReceipt> {
        export_receipt_data(self.into_data()?)
    }
    pub fn into_acknowledged(self) -> Result<Acknowledged> {
        let acknowledgment = self.into_owner_acknowledged()?;
        Ok(Acknowledged {
            target_id: acknowledgment
                .target_id
                .ok_or(CodecError::InvalidArguments)?,
            resulting_revision: acknowledgment.resulting_revision,
        })
    }
    /// An owner receipt may describe wallet policy rather than a named grant.
    /// Decoding this value does not authorize a transition or another replay.
    pub fn into_owner_acknowledged(self) -> Result<OwnerAcknowledged> {
        let mut fields = Obj::new(self.into_data()?)?;
        let result = OwnerAcknowledged {
            target_id: nullable_id(fields.take("target_id")?)?,
            resulting_revision: positive(fields.take("resulting_revision")?)?,
        };
        fields.finish()?;
        Ok(result)
    }
    /// Commits to canonical `get_recovery_status` DATA, excluding this reply's
    /// envelope and correlation. The digest conveys no authorization or freshness.
    pub fn into_recovery_state_commitment(self) -> Result<[u8; 32]> {
        recovery_data(self.into_data()?)?
            .commitment()
            .map_err(|_| CodecError::UnsupportedData)
    }
    pub(crate) fn into_setup_recovery(self) -> Result<RecoveryProjection> {
        recovery_data(self.into_data()?)
    }
    pub(crate) fn into_setup_payment_policy(
        self,
        expected_wallet: [u8; 16],
    ) -> Result<(Policy, u64)> {
        let mut data = Obj::new(self.into_data()?)?;
        if identifier(data.take("wallet_id")?)? != expected_wallet {
            return Err(CodecError::InvalidArguments);
        }
        let policy = Policy::try_from(text(data.take("policy")?)?.as_str())
            .map_err(|_| CodecError::InvalidArguments)?;
        let revision = positive(data.take("policy_revision")?)?;
        data.finish()?;
        Ok((policy, revision))
    }
    pub(crate) fn into_setup_payment(
        self,
        expected_profile: Profile,
        expected_wallet: [u8; 16],
        expected_operation: [u8; 16],
    ) -> Result<SetupPayment> {
        self.into_scoped_setup_payment(
            expected_profile,
            expected_wallet,
            None,
            Some(expected_operation),
        )
    }

    pub(crate) fn into_scoped_setup_payment(
        self,
        expected_profile: Profile,
        expected_wallet: [u8; 16],
        expected_account: Option<[u8; 16]>,
        expected_operation: Option<[u8; 16]>,
    ) -> Result<SetupPayment> {
        let mut data = Obj::new(self.into_data()?)?;
        let mut operation = Obj::new(data.take("operation")?)?;
        data.finish()?;
        let operation_id = identifier(operation.take("operation_id")?)?;
        let profile = network(operation.take("network")?)?;
        if text(operation.take("kind")?)? != "payment"
            || expected_operation.is_some_and(|expected| operation_id != expected)
            || profile != expected_profile
        {
            return Err(CodecError::InvalidArguments);
        }
        let account_id = identifier(operation.take("account_id")?)?;
        if expected_account.is_some_and(|expected| expected != account_id) {
            return Err(CodecError::InvalidArguments);
        }
        let state = PaymentState::try_from(text(operation.take("state")?)?.as_str())
            .map_err(|_| CodecError::InvalidArguments)?;
        let closure_reason = optional_enum(operation.take("closure_reason")?)?;
        let blocker = optional_enum(operation.take("blocker")?)?;
        let liability_held = boolean(operation.take("liability_held")?)?;
        let txid = optional_setup(operation.take("txid")?, fixed_hex)?;
        let preview = match (
            operation.take("preview")?,
            operation.take("preview_digest")?,
        ) {
            (Value::Null, Value::Null) => None,
            (value, digest) => {
                let mut preview = Obj::new(value)?;
                if identifier(preview.take("wallet_id")?)? != expected_wallet
                    || identifier(preview.take("operation_id")?)? != operation_id
                    || identifier(preview.take("account_id")?)? != account_id
                    || network(preview.take("network")?)? != profile
                {
                    return Err(CodecError::InvalidArguments);
                }
                let recipient = text(preview.take("recipient")?)?;
                let address_network = match profile {
                    Profile::Mainnet => crate::cashaddr::Network::Mainnet,
                    Profile::Chipnet => crate::cashaddr::Network::Chipnet,
                };
                let hash = crate::cashaddr::decode(address_network, &recipient)
                    .map_err(|_| CodecError::InvalidArguments)?;
                if fixed_hex(preview.take("recipient_script_hex")?)?
                    != crate::cashaddr::p2pkh_script(&hash)
                {
                    return Err(CodecError::InvalidArguments);
                }
                Some(SetupPaymentPreview {
                    digest: fixed_hex(digest)?,
                    recovery_generation: identifier(preview.take("recovery_generation")?)?,
                    policy_revision: positive(preview.take("policy_revision")?)?,
                    recipient,
                    amount_sat: positive(preview.take("amount_sat")?)?,
                    fee_sat: positive(preview.take("fee_sat")?)?,
                    change_sat: optional_setup(preview.take("change")?, |change| {
                        let mut fields = Obj::new(change)?;
                        let amount = positive(fields.take("amount_sat")?)?;
                        let _ = fixed_hex::<25>(fields.take("script_hex")?)?;
                        fields.finish()?;
                        Ok(amount)
                    })?,
                    expires_at_utc: positive(preview.take("expires_at_utc")?)?,
                })
            }
        };
        Ok(SetupPayment {
            operation_id,
            profile,
            state,
            closure_reason,
            preview,
            blocker,
            liability_held,
            txid,
        })
    }
    pub(crate) fn into_setup_account(
        self,
        expected_wallet: [u8; 16],
        expected_account: [u8; 16],
        profile: Profile,
    ) -> Result<SetupAccount> {
        let mut data = Obj::new(self.into_data()?)?;
        let Value::Array(accounts) = data.take("accounts")? else {
            return Err(CodecError::InvalidArguments);
        };
        data.finish()?;
        let [account] = accounts
            .try_into()
            .map_err(|_| CodecError::InvalidArguments)?;
        let mut account = Obj::new(account)?;
        check_account_scope(&mut account, expected_wallet, expected_account, profile)?;
        let policy = Policy::try_from(text(account.take("policy")?)?.as_str())
            .map_err(|_| CodecError::InvalidArguments)?;
        let mut view = Obj::new(account.take("view")?)?;
        account.finish()?;
        let selected_height = setup_height(view.take("selected_tip")?)?;
        let scan_height = optional_setup(view.take("scan_tip")?, setup_height)?;
        let observed_at_utc = optional_setup(view.take("observed_at_utc")?, decimal)?;
        let scan_complete = boolean(view.take("scan_complete")?)?;
        let spend_ready = boolean(view.take("spend_ready")?)?;
        let blocker = optional_setup(view.take("blocker")?, setup_blocker)?;
        view.finish()?;
        if spend_ready != blocker.is_none()
            || scan_height.is_some_and(|height| height > selected_height)
            || (scan_complete && scan_height != Some(selected_height))
        {
            return Err(CodecError::InvalidArguments);
        }
        Ok(SetupAccount {
            policy,
            selected_height,
            scan_height,
            observed_at_utc,
            scan_complete,
            spend_ready,
            blocker,
        })
    }

    pub(crate) fn into_setup_peer_error(
        self,
        expected_wallet: [u8; 16],
        expected_account: [u8; 16],
        profile: Profile,
    ) -> Result<Option<PeerError>> {
        let mut data = Obj::new(self.into_data()?)?;
        check_account_scope(&mut data, expected_wallet, expected_account, profile)?;
        data.take("view")?;
        let peer_error = setup_peer_error(data.optional("peer_error"))?;
        data.finish()?;
        Ok(peer_error)
    }

    pub(crate) fn into_funding_sync(
        self,
        wallet: [u8; 16],
        account: [u8; 16],
        profile: Profile,
    ) -> Result<FundingSync> {
        let mut data = Obj::new(self.into_data()?)?;
        check_account_scope(&mut data, wallet, account, profile)?;
        let mut view = Obj::new(data.take("view")?)?;
        let peer_error = setup_peer_error(data.optional("peer_error"))?;
        data.finish()?;
        let selected = setup_point(view.take("selected_tip")?)?;
        let scanned = optional_setup(view.take("scan_tip")?, setup_point)?;
        optional_setup(view.take("observed_at_utc")?, decimal)?;
        let complete = boolean(view.take("scan_complete")?)?;
        let spend_ready = boolean(view.take("spend_ready")?)?;
        let spend_blocker = optional_setup(view.take("blocker")?, setup_blocker)?;
        view.finish()?;
        if spend_ready != spend_blocker.is_none() || (complete && scanned != Some(selected)) {
            return Err(CodecError::InvalidArguments);
        }
        Ok(FundingSync {
            selected,
            scanned,
            complete,
            spend_ready,
            spend_blocker,
            peer_error,
        })
    }

    pub(crate) fn into_setup_recovery_balance(
        self,
        expected_wallet: [u8; 16],
        expected_account: [u8; 16],
        profile: Profile,
    ) -> Result<Option<SetupRecoveryBalance>> {
        let mut data = Obj::new(self.into_data()?)?;
        check_account_scope(&mut data, expected_wallet, expected_account, profile)?;
        let Some(recovery) = data.optional("recovery_scan") else {
            // Older authorities do not report the bounds needed for a subtotal.
            return Ok(None);
        };
        for name in [
            "confirmed_sat",
            "immature_sat",
            "reserved_sat",
            "spendable_sat",
            "unsupported_token_sat",
            "unsupported_token_output_count",
        ] {
            if data.take(name)? != Value::Null {
                return Err(CodecError::InvalidArguments);
            }
        }
        let mut view = Obj::new(data.take("view")?)?;
        data.finish()?;
        let selected = setup_point(view.take("selected_tip")?)?;
        let scanned = optional_setup(view.take("scan_tip")?, setup_point)?;
        let complete = boolean(view.take("scan_complete")?)?;
        if boolean(view.take("spend_ready")?)? || scanned.is_some_and(|point| point.0 > selected.0)
        {
            return Err(CodecError::InvalidArguments);
        }
        view.take("blocker")?;
        view.take("observed_at_utc")?;
        view.finish()?;

        let mut scope = Obj::new(recovery)?;
        let first = optional_setup(scope.take("first_block")?, setup_point)?;
        let receive_end = decimal(scope.take("receive_end_exclusive")?)?;
        let change_end = decimal(scope.take("change_end_exclusive")?)?;
        let subtotal = optional_setup(scope.take("confirmed_in_range_sat")?, decimal)?;
        scope.finish()?;
        let recovery_end = u64::from(crate::wallet_scan::RECOVERY_BRANCH_LIMIT);
        if receive_end.saturating_add(change_end) > crate::wallet_scan::MAX_WATCHES as u64
            && (receive_end, change_end) != (recovery_end, recovery_end)
        {
            return Err(CodecError::InvalidArguments);
        }
        match (complete, subtotal, first) {
            (false, None, _) => Ok(Some(SetupRecoveryBalance::Pending)),
            (true, Some(confirmed_sat), Some(first))
                if scanned == Some(selected)
                    && (first.0 < selected.0 || first == selected)
                    && confirmed_sat <= MAX_MONEY =>
            {
                Ok(Some(SetupRecoveryBalance::Verified {
                    confirmed_sat,
                    first_height: first.0,
                    last_height: selected.0,
                    receive_end,
                    change_end,
                }))
            }
            _ => Err(CodecError::InvalidArguments),
        }
    }

    pub(crate) fn into_setup_grant(self, target: [u8; 16], generation: u64) -> Result<SetupGrant> {
        let mut fields = Obj::new(self.into_data()?)?;
        let Value::Array(grants) = fields.take("integrations")? else {
            return Err(CodecError::InvalidArguments);
        };
        fields.finish()?;
        for grant in grants {
            let mut grant = Obj::new(grant)?;
            if identifier(grant.take("integration_id")?)? != target {
                continue;
            }
            let actual_generation = positive(grant.take("credential_generation")?)?;
            let revoked = boolean(grant.take("revoked")?)?;
            let expired = boolean(grant.take("expired")?)?;
            let status = if revoked {
                SetupGrantStatus::Revoked
            } else if expired {
                SetupGrantStatus::Expired
            } else if actual_generation != generation {
                SetupGrantStatus::Superseded
            } else {
                SetupGrantStatus::Active
            };
            let Value::Array(capabilities) = grant.take("capabilities")? else {
                return Err(CodecError::InvalidArguments);
            };
            let mut capabilities = capabilities
                .into_iter()
                .map(text)
                .collect::<Result<Vec<_>>>()?;
            if capabilities
                .iter()
                .any(|value| !request_fields::CAPABILITY_NAMES.contains(&value.as_str()))
            {
                return Err(CodecError::InvalidArguments);
            }
            if status != SetupGrantStatus::Active {
                capabilities.clear();
            }
            return Ok(SetupGrant {
                status,
                capabilities,
            });
        }
        Ok(SetupGrant {
            status: SetupGrantStatus::Missing,
            capabilities: Vec::new(),
        })
    }
    pub(crate) fn into_data(self) -> Result<Value> {
        match self.outcome {
            Outcome::Success(data) => Ok(data),
            Outcome::Error(_) => Err(CodecError::InvalidArguments),
        }
    }
}

fn check_account_scope(
    data: &mut Obj,
    wallet: [u8; 16],
    account: [u8; 16],
    profile: Profile,
) -> Result<()> {
    if identifier(data.take("wallet_id")?)? != wallet
        || identifier(data.take("account_id")?)? != account
        || network(data.take("network")?)? != profile
    {
        return Err(CodecError::InvalidArguments);
    }
    Ok(())
}

fn boolean(value: Value) -> Result<bool> {
    match value {
        Value::Bool(value) => Ok(value),
        _ => Err(CodecError::InvalidArguments),
    }
}

fn setup_blocker(value: Value) -> Result<Blocker> {
    let code = text(value)?;
    [
        Blocker::Unavailable,
        Blocker::ClockUncertain,
        Blocker::UnsupportedData,
        Blocker::StaleState,
        Blocker::ScanIncomplete,
        Blocker::RecoveryRequired,
        Blocker::AccountRestricted,
        Blocker::PendingReconciliation,
        Blocker::InsufficientFunds,
    ]
    .into_iter()
    .find(|blocker| blocker.as_str() == code)
    .ok_or(CodecError::InvalidArguments)
}

fn setup_peer_error(value: Option<Value>) -> Result<Option<PeerError>> {
    match value {
        None => Ok(None),
        Some(Value::String(code)) => PeerError::parse(&code)
            .map(Some)
            .ok_or(CodecError::InvalidArguments),
        Some(_) => Err(CodecError::InvalidArguments),
    }
}

fn setup_height(value: Value) -> Result<u32> {
    Ok(setup_point(value)?.0)
}

fn setup_point(value: Value) -> Result<(u32, [u8; 32])> {
    let mut point = Obj::new(value)?;
    let height =
        u32::try_from(decimal(point.take("height")?)?).map_err(|_| CodecError::InvalidArguments)?;
    let hash = fixed_hex::<32>(point.take("hash")?)?;
    point.finish()?;
    Ok((height, hash))
}

fn optional_setup<T>(value: Value, parse: impl FnOnce(Value) -> Result<T>) -> Result<Option<T>> {
    match value {
        Value::Null => Ok(None),
        value => parse(value).map(Some),
    }
}

fn optional_enum<T>(value: Value) -> Result<Option<T>>
where
    for<'a> T: TryFrom<&'a str>,
{
    if value == Value::Null {
        return Ok(None);
    }
    T::try_from(text(value)?.as_str())
        .map(Some)
        .map_err(|_| CodecError::InvalidArguments)
}

fn export_receipt_data(value: Value) -> Result<RecoveryReceipt> {
    let mut fields = Obj::new(value)?;
    let filename = text(fields.take("filename")?)?;
    if !crate::wallet::valid_filename(&filename) {
        return Err(CodecError::InvalidArguments);
    }
    let receipt = RecoveryReceipt {
        filename,
        source_sequence: positive(fields.take("source_sequence")?)?,
        source_snapshot_hash: fixed_hex(fields.take("source_snapshot_hash")?)?,
        package_hash: fixed_hex(fields.take("package_hash")?)?,
        authority_history_complete: false,
    };
    if fields.take("authority_history_complete")? != Value::Bool(false) {
        return Err(CodecError::InvalidArguments);
    }
    fields.finish()?;
    Ok(receipt)
}

fn recovery_data(value: Value) -> Result<RecoveryProjection> {
    let mut fields = Obj::new(value)?;
    let wallet_id = identifier(fields.take("wallet_id")?)?;
    let account_id = identifier(fields.take("account_id")?)?;
    let profile = network(fields.take("network")?)?;
    let restricted = match text(fields.take("recovery_state")?)?.as_str() {
        "restricted" => true,
        "enabled" => false,
        _ => return Err(CodecError::InvalidArguments),
    };
    let authority_complete = boolean(fields.take("authority_history_complete")?)?;
    let discovery_complete = boolean(fields.take("discovery_complete")?)?;
    let generation = identifier(fields.take("recovery_generation")?)?;
    let Value::Array(ids) = fields.take("liability_operation_ids")? else {
        return Err(CodecError::InvalidArguments);
    };
    let mut liability_ids = ids
        .into_iter()
        .map(identifier)
        .collect::<Result<Vec<_>>>()?;
    liability_ids.sort_unstable();
    if liability_ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(CodecError::InvalidArguments);
    }
    let checkpoint = fields
        .optional("checkpoint")
        .map(|value| {
            let mut fields = Obj::new(value)?;
            let point = fixed_hex(fields.take("point")?)?;
            let instance = identifier(fields.take("instance")?)?;
            let activated = boolean(fields.take("activated")?)?;
            fields.finish()?;
            if point == [0; 32]
                || !authority_complete
                || !discovery_complete
                || (!activated && !restricted)
            {
                return Err(CodecError::InvalidArguments);
            }
            Ok(CheckpointProjection {
                point,
                instance,
                activated,
            })
        })
        .transpose()?;
    let projection = RecoveryProjection {
        wallet_id,
        account_id,
        profile,
        restricted,
        authority_complete,
        discovery_complete,
        generation,
        liability_ids,
        checkpoint,
    };
    if fields.take("blocker")? != projection.blocker().map_or(Value::Null, string) {
        return Err(CodecError::InvalidArguments);
    }
    fields.finish()?;
    Ok(projection)
}

fn validate_recovery_block_refusal(error: SafeError) -> Result<()> {
    if error.operation_id.is_some()
        || !matches!(
            error.code,
            RefusalCode::InvalidArguments
                | RefusalCode::Unavailable
                | RefusalCode::Busy
                | RefusalCode::UnsupportedData
        )
    {
        return Err(CodecError::InvalidArguments);
    }
    Ok(())
}

pub fn decode_reply(payload: &[u8]) -> Result<Reply> {
    let value = json::parse(payload, Limits::WIRE).map_err(|_| CodecError::InvalidArguments)?;
    let mut fields = Obj::new(value)?;
    if !version(fields.take("version")?)? {
        return Err(CodecError::InvalidArguments);
    }
    let id = CorrelationId::new(text(fields.take("id")?)?)?;
    let outcome = match (fields.optional("result"), fields.optional("error")) {
        (Some(data @ Value::Object(_)), None) => Outcome::Success(data),
        (None, Some(error)) => Outcome::Error(SafeError::decode(error)?),
        _ => return Err(CodecError::InvalidArguments),
    };
    fields.finish()?;
    Ok(Reply { id, outcome })
}

pub fn encode_read_reply(id: &CorrelationId, response: ReadResponse) -> Result<Frame> {
    encode_data_reply(id, response.into_data())
}

pub(crate) fn encode_recovery_discovery_reply(
    id: &CorrelationId,
    observation: crate::wallet::DiscoveryBlockObservation,
) -> Result<Frame> {
    encode_data_reply(id, discovery::result_value(observation)?)
}
pub(crate) fn encode_recovery_coverage_reply(
    id: &CorrelationId,
    observation: crate::wallet::DiscoveryBlockObservation,
    spends: Vec<Outpoint>,
) -> Result<Frame> {
    encode_data_reply(id, discovery::coverage_result_value(observation, spends)?)
}
pub fn encode_owner_status_reply(id: &CorrelationId, status: OwnerStatus) -> Result<Frame> {
    encode_data_reply(id, status.value()?)
}
pub(crate) fn encode_runtime_version_reply(id: &CorrelationId) -> Result<Frame> {
    encode_data_reply(
        id,
        object([("runtime_version", string(env!("CARGO_PKG_VERSION")))]),
    )
}
pub(crate) fn encode_clock_status_reply(id: &CorrelationId, accepted: bool) -> Result<Frame> {
    let status = if accepted { "accepted" } else { "notAccepted" };
    encode_data_reply(id, object([("clock_status", string(status))]))
}
pub fn encode_export_recovery_reply(
    id: &CorrelationId,
    receipt: &RecoveryReceipt,
) -> Result<Frame> {
    if !crate::wallet::valid_filename(&receipt.filename)
        || receipt.source_sequence == 0
        || receipt.authority_history_complete
    {
        return Err(CodecError::InvalidArguments);
    }
    encode_data_reply(
        id,
        object([
            ("filename", string(&receipt.filename)),
            ("source_sequence", uint(receipt.source_sequence)),
            ("source_snapshot_hash", hex(&receipt.source_snapshot_hash)),
            ("package_hash", hex(&receipt.package_hash)),
            ("authority_history_complete", Value::Bool(false)),
        ]),
    )
}
pub fn encode_credential_reply(id: &CorrelationId, issue: &CredentialIssue) -> Result<Frame> {
    if issue.integration_id == [0; 16]
        || issue.integration_id != issue.grant_id
        || issue.credential_generation == 0
    {
        return Err(CodecError::InvalidArguments);
    }
    let mut fields = vec![
        ("integration_id".into(), hex(&issue.integration_id)),
        ("grant_id".into(), hex(&issue.grant_id)),
        (
            "credential_generation".into(),
            uint(issue.credential_generation),
        ),
        (
            "credential_delivery".into(),
            string(if issue.credential_key.is_some() {
                "delivered"
            } else {
                "consumed"
            }),
        ),
    ];
    if let Some(key) = issue.credential_key.as_ref() {
        fields.push(("credential_key".into(), hex(key.as_bytes())));
    }
    encode_data_reply(id, Value::Object(fields))
}
pub fn encode_acknowledged_reply(
    id: &CorrelationId,
    acknowledgment: Acknowledged,
) -> Result<Frame> {
    encode_owner_acknowledged_reply(
        id,
        OwnerAcknowledged {
            target_id: Some(acknowledgment.target_id),
            resulting_revision: acknowledgment.resulting_revision,
        },
    )
}
pub fn encode_owner_acknowledged_reply(
    id: &CorrelationId,
    acknowledgment: OwnerAcknowledged,
) -> Result<Frame> {
    if acknowledgment.target_id == Some([0; 16]) || acknowledgment.resulting_revision == 0 {
        return Err(CodecError::InvalidArguments);
    }
    encode_data_reply(
        id,
        object([
            ("target_id", optional_id(acknowledgment.target_id)),
            (
                "resulting_revision",
                uint(acknowledgment.resulting_revision),
            ),
        ]),
    )
}
pub fn encode_error_reply(id: &CorrelationId, error: SafeError) -> Result<Frame> {
    encode_value(
        object([
            ("version", Value::Number("1".into())),
            ("id", string(id.as_str())),
            ("error", error.value()?),
        ]),
        MAX_FRAME_BYTES,
    )
}
fn encode_data_reply(id: &CorrelationId, data: Value) -> Result<Frame> {
    if !matches!(data, Value::Object(_)) {
        return Err(CodecError::InvalidArguments);
    }
    encode_value(
        object([
            ("version", Value::Number("1".into())),
            ("id", string(id.as_str())),
            ("result", data),
        ]),
        MAX_FRAME_BYTES,
    )
}
fn credential_data(value: Value) -> Result<CredentialIssue> {
    let mut fields = Obj::new(value)?;
    let integration_id = identifier(fields.take("integration_id")?)?;
    let grant_id = identifier(fields.take("grant_id")?)?;
    let credential_generation = positive(fields.take("credential_generation")?)?;
    if integration_id != grant_id {
        return Err(CodecError::InvalidArguments);
    }
    let credential_key = match text(fields.take("credential_delivery")?)?.as_str() {
        "delivered" => Some(CredentialKey::from_wire_bytes(fixed_hex(
            fields.take("credential_key")?,
        )?)),
        "consumed" => None,
        _ => return Err(CodecError::InvalidArguments),
    };
    fields.finish()?;
    Ok(CredentialIssue {
        integration_id,
        grant_id,
        credential_generation,
        credential_key,
    })
}

#[cfg(test)]
mod conformance;

#[cfg(test)]
mod recovery_conformance;
