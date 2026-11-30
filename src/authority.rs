//! Canonical authority/payment records and fixed request-format primitives.
//!
//! These private records confer no access on their own. Authentication, current
//! disclosure/capability/time barriers and public effects remain separate work.

use std::fmt;

use crate::{
    contextual::Profile,
    hash::Sha256,
    transaction::{MAX_MONEY, Outpoint},
    wallet_scan::{ChainPoint, DerivationChain},
};

pub(crate) type Id = [u8; 16];
pub(crate) type Digest = [u8; 32];
pub(crate) type RequestKey = [u8; 32];
pub(crate) const REQUEST_FORMAT: u16 = 1;

/// One owned encrypted-state key buffer. Safe Rust clearing is best-effort
/// cleanup, not a guarantee of erasure of compiler/register/allocator copies.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct MacKey([u8; 32]);

impl MacKey {
    pub(crate) fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
impl Drop for MacKey {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}
impl fmt::Debug for MacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacKey([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u16)]
pub(crate) enum EffectTag {
    Synchronize = 1,
    Receive = 2,
    Prepare = 3,
    Submit = 4,
    Cancel = 5,
    EnrollIntegration = 32769,
    RotateIntegration = 32770,
    RevokeIntegration = 32771,
    SetPaymentPolicy = 32772,
    ApprovePayment = 32773,
    RejectPayment = 32774,
    EnableWallet = 32775,
    AuthorizePaymentRelay = 32776,
}
impl EffectTag {
    pub(crate) const fn as_u16(self) -> u16 {
        self as u16
    }
}
impl TryFrom<u16> for EffectTag {
    type Error = Error;
    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Synchronize),
            2 => Ok(Self::Receive),
            3 => Ok(Self::Prepare),
            4 => Ok(Self::Submit),
            5 => Ok(Self::Cancel),
            32769 => Ok(Self::EnrollIntegration),
            32770 => Ok(Self::RotateIntegration),
            32771 => Ok(Self::RevokeIntegration),
            32772 => Ok(Self::SetPaymentPolicy),
            32773 => Ok(Self::ApprovePayment),
            32774 => Ok(Self::RejectPayment),
            32775 => Ok(Self::EnableWallet),
            32776 => Ok(Self::AuthorizePaymentRelay),
            _ => Err(Error::Payload),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IntegrationStatus {
    Active,
    Retired,
}
impl IntegrationStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Retired => "retired",
        }
    }
}
impl TryFrom<&str> for IntegrationStatus {
    type Error = ();
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "active" => Ok(Self::Active),
            "retired" => Ok(Self::Retired),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Integration {
    pub(crate) integration_id: Id,
    pub(crate) credential_generation: u64,
    pub(crate) mac_key: Option<MacKey>,
    pub(crate) status: IntegrationStatus,
    pub(crate) recovery_generation: Id,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Grant {
    pub(crate) grant_id: Id,
    pub(crate) integration_id: Id,
    pub(crate) account_id: Id,
    pub(crate) network: Profile,
    pub(crate) capabilities: u32,
    pub(crate) expires_at: Option<u64>,
    pub(crate) expired: bool,
    pub(crate) revoked: bool,
    pub(crate) revision: u64,
    pub(crate) policy_revision_at_issue: u64,
    pub(crate) recovery_generation: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicErrorCode {
    Unavailable,
    WalletLocked,
    ClockUncertain,
    RecoveryRequired,
    StaleState,
    StaleCursor,
    RequestConflict,
    AccountRestricted,
    AuthorizationInvalidated,
    InvalidArguments,
    Busy,
    IncompatibleVersion,
    Internal,
    NetworkUnavailable,
    KeyUnavailable,
    EntropyUnavailable,
    InsufficientFunds,
    FragmentedFunds,
    PaymentLimitExceeded,
    AllocationExhausted,
    UnsupportedData,
    ScanIncomplete,
}
impl PublicErrorCode {
    const NAMES: [(Self, &'static str); 22] = [
        (Self::Unavailable, "unavailable"),
        (Self::WalletLocked, "walletLocked"),
        (Self::ClockUncertain, "clockUncertain"),
        (Self::RecoveryRequired, "recoveryRequired"),
        (Self::StaleState, "staleState"),
        (Self::StaleCursor, "staleCursor"),
        (Self::RequestConflict, "requestConflict"),
        (Self::AccountRestricted, "accountRestricted"),
        (Self::AuthorizationInvalidated, "authorizationInvalidated"),
        (Self::InvalidArguments, "invalidArguments"),
        (Self::Busy, "busy"),
        (Self::IncompatibleVersion, "incompatibleVersion"),
        (Self::Internal, "internal"),
        (Self::NetworkUnavailable, "networkUnavailable"),
        (Self::KeyUnavailable, "keyUnavailable"),
        (Self::EntropyUnavailable, "entropyUnavailable"),
        (Self::InsufficientFunds, "insufficientFunds"),
        (Self::FragmentedFunds, "fragmentedFunds"),
        (Self::PaymentLimitExceeded, "paymentLimitExceeded"),
        (Self::AllocationExhausted, "allocationExhausted"),
        (Self::UnsupportedData, "unsupportedData"),
        (Self::ScanIncomplete, "scanIncomplete"),
    ];
    pub fn as_str(self) -> &'static str {
        Self::NAMES
            .iter()
            .find(|(code, _)| *code == self)
            .expect("each closed error code has a name")
            .1
    }
}
impl TryFrom<&str> for PublicErrorCode {
    type Error = ();
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::NAMES
            .iter()
            .find(|(_, name)| *name == value)
            .map(|(code, _)| *code)
            .ok_or(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockerCode {
    Error(PublicErrorCode),
    ApprovalNeeded,
    PendingReconciliation,
    RelayBudgetExhausted,
}
impl BlockerCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error(code) => code.as_str(),
            Self::ApprovalNeeded => "approvalNeeded",
            Self::PendingReconciliation => "pendingReconciliation",
            Self::RelayBudgetExhausted => "relayBudgetExhausted",
        }
    }
}
impl TryFrom<&str> for BlockerCode {
    type Error = ();
    fn try_from(value: &str) -> Result<Self, ()> {
        match value {
            "approvalNeeded" => Ok(Self::ApprovalNeeded),
            "pendingReconciliation" => Ok(Self::PendingReconciliation),
            "relayBudgetExhausted" => Ok(Self::RelayBudgetExhausted),
            _ => PublicErrorCode::try_from(value).map(Self::Error),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BindingResult {
    Operation {
        operation_id: Id,
    },
    OwnerRelay {
        operation_id: Id,
        attempt_id: Id,
    },
    CredentialIssued {
        integration_id: Id,
        grant_id: Id,
        credential_generation: u64,
        delivery_consumed: bool,
    },
    Acknowledged {
        target_id: Option<Id>,
        resulting_revision: Option<u64>,
    },
    Refused {
        code: PublicErrorCode,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RequestBinding {
    pub(crate) principal_id: Id,
    pub(crate) effect_tag: EffectTag,
    pub(crate) request_key: RequestKey,
    pub(crate) request_format: u16,
    pub(crate) canonical_payload: Vec<u8>,
    pub(crate) payload_digest: Digest,
    pub(crate) result: BindingResult,
}
impl RequestBinding {
    pub(crate) fn namespace(&self) -> (Id, u16, RequestKey) {
        (
            self.principal_id,
            self.effect_tag.as_u16(),
            self.request_key,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncState {
    Queued,
    Running,
    Completed,
    Failed,
}
impl SyncState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }
}
impl TryFrom<&str> for SyncState {
    type Error = ();
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OperationDetail {
    Receive {
        allocation_id: Id,
        published_at_utc: u64,
    },
    Synchronize {
        state: SyncState,
        requested_from: Option<ChainPoint>,
        target_tip: Option<ChainPoint>,
        completed_tip: Option<ChainPoint>,
        blocker: Option<BlockerCode>,
    },
    Payment(PaymentDetail),
}
impl OperationDetail {
    pub(crate) const fn kind(&self) -> &'static str {
        match self {
            Self::Receive { .. } => "receive",
            Self::Synchronize { .. } => "synchronize",
            Self::Payment(_) => "payment",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PaymentState {
    Preparing,
    Prepared,
    PendingApproval,
    Ready,
    Submitting,
    Uncertain,
    Confirmed,
    Conflicted,
    ClosedUnsubmitted,
}
impl PaymentState {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::Prepared => "prepared",
            Self::PendingApproval => "pendingApproval",
            Self::Ready => "ready",
            Self::Submitting => "submitting",
            Self::Uncertain => "uncertain",
            Self::Confirmed => "confirmed",
            Self::Conflicted => "conflicted",
            Self::ClosedUnsubmitted => "closedUnsubmitted",
        }
    }
}
impl TryFrom<&str> for PaymentState {
    type Error = ();
    fn try_from(s: &str) -> Result<Self, ()> {
        match s {
            "preparing" => Ok(Self::Preparing),
            "prepared" => Ok(Self::Prepared),
            "pendingApproval" => Ok(Self::PendingApproval),
            "ready" => Ok(Self::Ready),
            "submitting" => Ok(Self::Submitting),
            "uncertain" => Ok(Self::Uncertain),
            "confirmed" => Ok(Self::Confirmed),
            "conflicted" => Ok(Self::Conflicted),
            "closedUnsubmitted" => Ok(Self::ClosedUnsubmitted),
            _ => Err(()),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClosureReason {
    Cancelled,
    Rejected,
    Expired,
    AuthorizationInvalidated,
    RestartInvalidated,
    FailedUnsubmitted,
}
impl ClosureReason {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::AuthorizationInvalidated => "authorizationInvalidated",
            Self::RestartInvalidated => "restartInvalidated",
            Self::FailedUnsubmitted => "failedUnsubmitted",
        }
    }
}
impl TryFrom<&str> for ClosureReason {
    type Error = ();
    fn try_from(s: &str) -> Result<Self, ()> {
        match s {
            "cancelled" => Ok(Self::Cancelled),
            "rejected" => Ok(Self::Rejected),
            "expired" => Ok(Self::Expired),
            "authorizationInvalidated" => Ok(Self::AuthorizationInvalidated),
            "restartInvalidated" => Ok(Self::RestartInvalidated),
            "failedUnsubmitted" => Ok(Self::FailedUnsubmitted),
            _ => Err(()),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SelectedInput {
    pub(crate) outpoint: Outpoint,
    pub(crate) amount_sat: u64,
    pub(crate) script: [u8; 25],
    pub(crate) chain: DerivationChain,
    pub(crate) child_index: u32,
    pub(crate) creation_point: ChainPoint,
    pub(crate) coinbase: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PaymentChange {
    pub(crate) allocation_id: Id,
    pub(crate) child_index: u32,
    pub(crate) public_key: [u8; 33],
    pub(crate) script: [u8; 25],
    pub(crate) amount_sat: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PaymentPreview {
    pub(crate) wallet_id: Id,
    pub(crate) account_id: Id,
    pub(crate) operation_id: Id,
    pub(crate) network: Profile,
    pub(crate) origin_principal_id: Id,
    pub(crate) origin_credential_generation: u64,
    pub(crate) recovery_generation: Id,
    pub(crate) recipient: String,
    pub(crate) recipient_script: [u8; 25],
    pub(crate) amount_sat: u64,
    pub(crate) inputs: Vec<SelectedInput>,
    pub(crate) change: Option<PaymentChange>,
    pub(crate) fee_sat: u64,
    pub(crate) serialized_size: u32,
    pub(crate) created_at_utc: u64,
    pub(crate) expires_at_utc: u64,
    pub(crate) policy_revision: u64,
}
impl PaymentPreview {
    /// The frozen selection and output order, shared by signing and decoding.
    pub(crate) fn transaction(
        &self,
    ) -> Result<crate::transaction::Transaction, crate::transaction::Error> {
        use crate::transaction::{AssetKind, Input, Output, Transaction};
        let inputs = self
            .inputs
            .iter()
            .map(|input| Input {
                previous_output: input.outpoint,
                amount_sat: input.amount_sat,
                script_pubkey: input.script.to_vec(),
                asset: AssetKind::PlainBch,
            })
            .collect();
        let mut outputs = vec![Output {
            amount_sat: self.amount_sat,
            script_pubkey: self.recipient_script.to_vec(),
        }];
        if let Some(change) = &self.change {
            outputs.push(Output {
                amount_sat: change.amount_sat,
                script_pubkey: change.script.to_vec(),
            });
        }
        Transaction::new(inputs, outputs)
    }
    pub(crate) fn value(&self) -> crate::json::Value {
        use crate::{json::Value, wallet_state::hex};
        fn object<const N: usize>(rows: [(&str, Value); N]) -> Value {
            Value::Object(rows.into_iter().map(|(k, v)| (k.into(), v)).collect())
        }
        fn hx(b: &[u8]) -> Value {
            Value::String(hex(b))
        }
        fn num(n: u64) -> Value {
            Value::String(n.to_string())
        }
        fn point(p: ChainPoint) -> Value {
            object([("height", num(p.height as u64)), ("hash", hx(&p.hash))])
        }
        let inputs = self
            .inputs
            .iter()
            .map(|r| {
                object([
                    (
                        "outpoint",
                        object([
                            ("txid", hx(&r.outpoint.txid)),
                            ("index", num(r.outpoint.index as u64)),
                        ]),
                    ),
                    ("amount_sat", num(r.amount_sat)),
                    ("script_hex", hx(&r.script)),
                    (
                        "chain",
                        Value::String(
                            match r.chain {
                                DerivationChain::Receive => "receive",
                                DerivationChain::Change => "change",
                            }
                            .into(),
                        ),
                    ),
                    ("child_index", num(r.child_index as u64)),
                    ("creation_point", point(r.creation_point)),
                    ("coinbase", Value::Bool(r.coinbase)),
                ])
            })
            .collect();
        let change = self
            .change
            .as_ref()
            .map(|r| {
                object([
                    ("allocation_id", hx(&r.allocation_id)),
                    ("child_index", num(r.child_index as u64)),
                    ("public_key", hx(&r.public_key)),
                    ("script_hex", hx(&r.script)),
                    ("amount_sat", num(r.amount_sat)),
                ])
            })
            .unwrap_or(Value::Null);
        object([
            ("wallet_id", hx(&self.wallet_id)),
            ("account_id", hx(&self.account_id)),
            ("operation_id", hx(&self.operation_id)),
            (
                "network",
                Value::Number(
                    if self.network == Profile::Mainnet {
                        "1"
                    } else {
                        "2"
                    }
                    .into(),
                ),
            ),
            ("origin_principal_id", hx(&self.origin_principal_id)),
            (
                "origin_credential_generation",
                num(self.origin_credential_generation),
            ),
            ("recovery_generation", hx(&self.recovery_generation)),
            ("recipient", Value::String(self.recipient.clone())),
            ("recipient_script_hex", hx(&self.recipient_script)),
            ("amount_sat", num(self.amount_sat)),
            ("inputs", Value::Array(inputs)),
            ("change", change),
            ("fee_sat", num(self.fee_sat)),
            ("serialized_size", num(self.serialized_size as u64)),
            ("target_fee_rate_sat_per_byte", num(1)),
            ("created_at_utc", num(self.created_at_utc)),
            ("expires_at_utc", num(self.expires_at_utc)),
            ("policy_revision", num(self.policy_revision)),
        ])
    }
    pub(crate) fn canonical_bytes(&self) -> Result<Vec<u8>, ()> {
        crate::json::encode(&self.value(), crate::json::Limits::SNAPSHOT).map_err(|_| ())
    }
    pub(crate) fn digest(&self) -> Result<Digest, ()> {
        let mut engine = Sha256::new();
        engine.update(b"OLIVINE-PREVIEW-V1\0");
        engine.update(&self.canonical_bytes()?);
        Ok(engine.finalize())
    }
}
/// Authority-private fixed signed bytes. No adapter receives this record.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SignedEvidence {
    pub(crate) bytes: Vec<u8>,
    pub(crate) digest: Digest,
    pub(crate) txid: Digest,
}
impl std::fmt::Debug for SignedEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignedEvidence(..)")
    }
}
impl Drop for SignedEvidence {
    fn drop(&mut self) {
        self.bytes.fill(0);
        self.digest.fill(0);
        self.txid.fill(0);
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttemptPhase {
    Admitted,
    HandedOff,
    Ended,
}
impl AttemptPhase {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::HandedOff => "handedOff",
            Self::Ended => "ended",
        }
    }
}
impl TryFrom<&str> for AttemptPhase {
    type Error = ();
    fn try_from(value: &str) -> Result<Self, ()> {
        match value {
            "admitted" => Ok(Self::Admitted),
            "handedOff" => Ok(Self::HandedOff),
            "ended" => Ok(Self::Ended),
            _ => Err(()),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransportOutcome {
    Pending,
    NoHandoffProven,
    LocalWriteComplete,
    TransportError,
    Unknown,
}
impl TransportOutcome {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::NoHandoffProven => "noHandoffProven",
            Self::LocalWriteComplete => "localWriteComplete",
            Self::TransportError => "transportError",
            Self::Unknown => "unknown",
        }
    }
}
impl TryFrom<&str> for TransportOutcome {
    type Error = ();
    fn try_from(value: &str) -> Result<Self, ()> {
        match value {
            "pending" => Ok(Self::Pending),
            "noHandoffProven" => Ok(Self::NoHandoffProven),
            "localWriteComplete" => Ok(Self::LocalWriteComplete),
            "transportError" => Ok(Self::TransportError),
            "unknown" => Ok(Self::Unknown),
            _ => Err(()),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttemptKind {
    Ordinary,
    Owner,
}
impl AttemptKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::Owner => "owner",
        }
    }
}
impl TryFrom<&str> for AttemptKind {
    type Error = ();
    fn try_from(value: &str) -> Result<Self, ()> {
        match value {
            "ordinary" => Ok(Self::Ordinary),
            "owner" => Ok(Self::Owner),
            _ => Err(()),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AttemptAuthority {
    pub(crate) principal_id: Id,
    pub(crate) credential_generation: u64,
    pub(crate) grant_id: Option<Id>,
    pub(crate) policy_revision: u64,
    pub(crate) recovery_generation: Id,
    pub(crate) approval_binding_digest: Option<Digest>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Attempt {
    pub(crate) attempt_id: Id,
    pub(crate) number: u32,
    pub(crate) kind: AttemptKind,
    pub(crate) owner_request_binding_digest: Option<Digest>,
    pub(crate) signed_transaction_digest: Digest,
    pub(crate) admitted_at_utc: u64,
    pub(crate) authority: AttemptAuthority,
    pub(crate) phase: AttemptPhase,
    pub(crate) transport_outcome: TransportOutcome,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResolutionKind {
    Confirmed,
    Conflicted(Outpoint),
}
/// Verified support is append-only; invalidation is its sole mutable fact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Resolution {
    pub(crate) kind: ResolutionKind,
    pub(crate) supporting_point: ChainPoint,
    pub(crate) transaction_id: Digest,
    pub(crate) account_scan_tip: ChainPoint,
    pub(crate) observed_at_utc: u64,
    pub(crate) invalidated_at_view: Option<ChainPoint>,
}
impl Resolution {
    pub(crate) const fn valid(&self) -> bool {
        self.invalidated_at_view.is_none()
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ApprovalStatus {
    Active,
    Invalidated,
}
impl ApprovalStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Invalidated => "invalidated",
        }
    }
}
impl TryFrom<&str> for ApprovalStatus {
    type Error = ();
    fn try_from(value: &str) -> Result<Self, ()> {
        match value {
            "active" => Ok(Self::Active),
            "invalidated" => Ok(Self::Invalidated),
            _ => Err(()),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Approval {
    pub(crate) owner_request_binding_digest: Digest,
    pub(crate) preview_digest: Digest,
    pub(crate) policy_revision: u64,
    pub(crate) recovery_generation: Id,
    pub(crate) origin_principal_id: Id,
    pub(crate) origin_credential_generation: u64,
    pub(crate) approved_at_utc: u64,
    pub(crate) status: ApprovalStatus,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PaymentDetail {
    pub(crate) state: PaymentState,
    pub(crate) closure_reason: Option<ClosureReason>,
    pub(crate) preview: Option<Box<PaymentPreview>>,
    pub(crate) preview_digest: Option<Digest>,
    pub(crate) preparation_created_at_utc: u64,
    pub(crate) preparation_expires_at_utc: u64,
    pub(crate) policy_revision: u64,
    pub(crate) submission_requested: bool,
    pub(crate) approval: Option<Box<Approval>>,
    pub(crate) signed: Option<SignedEvidence>,
    pub(crate) attempts: Vec<Attempt>,
    pub(crate) resolution_history: Vec<Resolution>,
    pub(crate) blocker: Option<BlockerCode>,
}
impl PaymentDetail {
    pub(crate) fn ordinary_admissions(&self) -> u32 {
        self.attempts
            .iter()
            .filter(|attempt| attempt.kind == AttemptKind::Ordinary)
            .count()
            .try_into()
            .expect("bounded attempts")
    }
    pub(crate) fn owner_admissions(&self) -> u32 {
        self.attempts
            .iter()
            .filter(|attempt| attempt.kind == AttemptKind::Owner)
            .count()
            .try_into()
            .expect("bounded attempts")
    }
    pub(crate) fn last_ordinary_attempt(&self) -> Option<&Attempt> {
        self.attempts
            .iter()
            .rev()
            .find(|attempt| attempt.kind == AttemptKind::Ordinary)
    }
    pub(crate) fn next_attempt_number(&self) -> Result<u32, ()> {
        let count = u32::try_from(self.attempts.len()).map_err(|_| ())?;
        count.checked_add(1).ok_or(())
    }
    pub(crate) const fn liability_held(&self) -> bool {
        matches!(
            self.state,
            PaymentState::Submitting | PaymentState::Uncertain
        )
    }
    pub(crate) fn ordinary_eligibility_retired(&self) -> bool {
        !self.resolution_history.is_empty()
    }
    pub(crate) fn valid_resolution(&self) -> Option<&Resolution> {
        self.resolution_history.last().filter(|row| row.valid())
    }
    pub(crate) fn next_ordinary_relay_at_utc(&self) -> Result<Option<u64>, ()> {
        if self.ordinary_eligibility_retired() {
            return Ok(None);
        }
        match (self.ordinary_admissions(), self.last_ordinary_attempt()) {
            (0, None) | (3, Some(_)) => Ok(None),
            (count @ 1..=2, Some(last)) => last
                .admitted_at_utc
                .checked_add(if count == 1 { 30 } else { 120 })
                .map(Some)
                .ok_or(()),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Operation {
    pub(crate) operation_id: Id,
    pub(crate) origin_principal_id: Id,
    pub(crate) origin_grant_id: Option<Id>,
    pub(crate) origin_credential_generation: u64,
    pub(crate) origin_recovery_generation: Id,
    pub(crate) account_id: Id,
    pub(crate) request_binding_digest: Digest,
    pub(crate) detail: OperationDetail,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AuthorityState {
    pub(crate) approval_at_creation: bool,
    pub(crate) integrations: Vec<Integration>,
    pub(crate) grants: Vec<Grant>,
    pub(crate) request_bindings: Vec<RequestBinding>,
    pub(crate) operations: Vec<Operation>,
}
impl AuthorityState {
    pub(crate) fn initial_policy_revision(&self) -> u64 {
        if self.approval_at_creation { 2 } else { 1 }
    }

    /// Lookup preserves the full namespace even before canonical sorting of a
    /// newly constructed candidate. Generations are deliberately not identity.
    pub(crate) fn find_binding(
        &self,
        principal: &Id,
        tag: EffectTag,
        key: &RequestKey,
    ) -> Option<&RequestBinding> {
        self.request_bindings.iter().find(|binding| {
            binding.principal_id == *principal
                && binding.effect_tag == tag
                && binding.request_key == *key
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Policy {
    Autonomous,
    ApprovalRequired,
}
impl Policy {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Autonomous => "autonomous",
            Self::ApprovalRequired => "approvalRequired",
        }
    }

    /// Scalar consistency only; retained receipts establish complete history.
    pub(crate) const fn at_revision(revision: u64) -> Option<Self> {
        if revision == 0 {
            None
        } else if revision % 2 == 1 {
            Some(Self::Autonomous)
        } else {
            Some(Self::ApprovalRequired)
        }
    }
}
impl TryFrom<&str> for Policy {
    type Error = ();
    fn try_from(value: &str) -> Result<Self, ()> {
        match value {
            "autonomous" => Ok(Self::Autonomous),
            "approvalRequired" => Ok(Self::ApprovalRequired),
            _ => Err(()),
        }
    }
}

/// Optional satoshi ceilings bound to a single payment preparation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymentLimits {
    pub max_fee_sat: Option<u64>,
    pub max_total_debit_sat: Option<u64>,
}

impl PaymentLimits {
    fn values(self) -> [Option<u64>; 2] {
        [self.max_fee_sat, self.max_total_debit_sat]
    }

    fn in_range(self) -> bool {
        self.values()
            .into_iter()
            .flatten()
            .all(|sat| sat <= MAX_MONEY)
    }

    pub(crate) fn append_to(self, payload: &mut Vec<u8>) -> Result<(), Error> {
        if !self.in_range() {
            return Err(Error::Payload);
        }
        // Preserve the original format-1 payload when no ceiling is supplied.
        let mask = u8::from(self.max_fee_sat.is_some())
            | (u8::from(self.max_total_debit_sat.is_some()) << 1);
        if mask != 0 {
            payload.push(mask);
            for sat in self.values().into_iter().flatten() {
                payload.extend_from_slice(&sat.to_le_bytes());
            }
        }
        Ok(())
    }

    fn parse(input: &mut Input<'_>) -> Result<Self, Error> {
        if input.0.is_empty() {
            return Ok(Self::default());
        }
        let [mask] = input.array()?;
        if !(1..=3).contains(&mask) {
            return Err(Error::Payload);
        }
        let limits = Self {
            max_fee_sat: (mask & 1 != 0).then(|| input.u64()).transpose()?,
            max_total_debit_sat: (mask & 2 != 0).then(|| input.u64()).transpose()?,
        };
        if !limits.in_range() {
            return Err(Error::Payload);
        }
        Ok(limits)
    }

    pub(crate) fn permits(self, amount_sat: u64, fee_sat: u64) -> bool {
        self.max_fee_sat.is_none_or(|cap| fee_sat <= cap)
            && self.max_total_debit_sat.is_none_or(|cap| {
                amount_sat
                    .checked_add(fee_sat)
                    .is_some_and(|debit| debit <= cap)
            })
    }
}

/// Fixed binary grammar only. Parsing a payment-related intention does not
/// implement its effect, result, operation, authentication or authorization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Payload {
    Account {
        account_id: Id,
        network: Profile,
    },
    Prepare {
        account_id: Id,
        network: Profile,
        script: [u8; 25],
        amount_sat: u64,
        limits: PaymentLimits,
    },
    Operation {
        operation_id: Id,
    },
    Enroll {
        account_id: Id,
        network: Profile,
        capabilities: u32,
        expires_at: Option<u64>,
    },
    Rotate {
        integration_id: Id,
        expected_credential_generation: u64,
    },
    Revoke {
        integration_id: Id,
    },
    Policy {
        expected_policy_revision: u64,
        policy: Policy,
        client: Option<(Id, u64)>,
    },
    Approval {
        operation_id: Id,
        preview_digest: Digest,
        expected_policy_revision: u64,
        expected_recovery_generation: Id,
    },
    Enable {
        expected_recovery_generation: Id,
        expected_state_commitment: Digest,
    },
    OwnerRelay {
        operation_id: Id,
        transaction_digest: Digest,
        expected_policy_revision: u64,
        expected_recovery_generation: Id,
        expected_account_restriction_revision: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Format,
    Payload,
}

pub(crate) fn account_payload(account: &Id, profile: Profile) -> [u8; 20] {
    let mut payload = [0; 20];
    payload[..16].copy_from_slice(account);
    payload[16..].copy_from_slice(
        &match profile {
            Profile::Mainnet => 1u32,
            Profile::Chipnet => 2u32,
        }
        .to_le_bytes(),
    );
    payload
}

pub(crate) fn parse_payload(tag: EffectTag, payload: &[u8]) -> Result<Payload, Error> {
    let mut input = Input(payload);
    let parsed = match tag {
        EffectTag::Synchronize | EffectTag::Receive => Payload::Account {
            account_id: input.id()?,
            network: input.network()?,
        },
        EffectTag::Prepare => {
            let account_id = input.id()?;
            let network = input.network()?;
            if input.u32()? != 25 {
                return Err(Error::Payload);
            }
            let script: [u8; 25] = input.array()?;
            if script[..3] != [0x76, 0xa9, 0x14] || script[23..] != [0x88, 0xac] {
                return Err(Error::Payload);
            }
            let amount_sat = input.u64()?;
            if amount_sat == 0 || amount_sat > MAX_MONEY || input.u64()? != 1 || input.u32()? != 300
            {
                return Err(Error::Payload);
            }
            Payload::Prepare {
                account_id,
                network,
                script,
                amount_sat,
                limits: PaymentLimits::parse(&mut input)?,
            }
        }
        EffectTag::Submit | EffectTag::Cancel => Payload::Operation {
            operation_id: input.id()?,
        },
        EffectTag::EnrollIntegration => {
            let account_id = input.id()?;
            let network = input.network()?;
            let capabilities = input.u32()?;
            if capabilities & !63 != 0 {
                return Err(Error::Payload);
            }
            let present = input.array::<1>()?[0];
            let seconds = input.u64()?;
            let expires_at = match (present, seconds) {
                (0, 0) => None,
                (1, value) => Some(value),
                _ => return Err(Error::Payload),
            };
            Payload::Enroll {
                account_id,
                network,
                capabilities,
                expires_at,
            }
        }
        EffectTag::RotateIntegration => Payload::Rotate {
            integration_id: input.id()?,
            expected_credential_generation: input.positive()?,
        },
        EffectTag::RevokeIntegration => Payload::Revoke {
            integration_id: input.id()?,
        },
        EffectTag::SetPaymentPolicy => {
            let expected_policy_revision = input.positive()?;
            let policy = match input.array::<1>()?[0] {
                0 => Policy::Autonomous,
                1 => Policy::ApprovalRequired,
                _ => return Err(Error::Payload),
            };
            let client = if input.0.is_empty() {
                None
            } else if policy == Policy::Autonomous {
                Some((input.id()?, input.positive()?))
            } else {
                return Err(Error::Payload);
            };
            Payload::Policy {
                expected_policy_revision,
                policy,
                client,
            }
        }
        EffectTag::ApprovePayment | EffectTag::RejectPayment => Payload::Approval {
            operation_id: input.id()?,
            preview_digest: input.array()?,
            expected_policy_revision: input.positive()?,
            expected_recovery_generation: input.id()?,
        },
        EffectTag::EnableWallet => Payload::Enable {
            expected_recovery_generation: input.id()?,
            expected_state_commitment: input.array()?,
        },
        EffectTag::AuthorizePaymentRelay => Payload::OwnerRelay {
            operation_id: input.id()?,
            transaction_digest: input.array()?,
            expected_policy_revision: input.positive()?,
            expected_recovery_generation: input.id()?,
            expected_account_restriction_revision: input.u64()?,
        },
    };
    if !input.0.is_empty() {
        return Err(Error::Payload);
    }
    Ok(parsed)
}

/// Content identity, not authentication. Current actor/context checks belong to
/// the record validator and later authority barrier, not to this digest.
pub(crate) fn binding_digest(
    wallet: &Id,
    principal: &Id,
    tag: EffectTag,
    key: &RequestKey,
    request_format: u16,
    payload: &[u8],
) -> Result<Digest, Error> {
    if request_format != REQUEST_FORMAT {
        return Err(Error::Format);
    }
    parse_payload(tag, payload)?;
    let length = u32::try_from(payload.len()).map_err(|_| Error::Payload)?;
    let mut engine = Sha256::new();
    engine.update(b"OLIVINE-REQUEST-V1\0");
    engine.update(wallet);
    engine.update(principal);
    engine.update(&tag.as_u16().to_le_bytes());
    engine.update(key);
    engine.update(&request_format.to_le_bytes());
    engine.update(&length.to_le_bytes());
    engine.update(payload);
    Ok(engine.finalize())
}

struct Input<'a>(&'a [u8]);
impl Input<'_> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let bytes = self.0.get(..N).ok_or(Error::Payload)?;
        let value = bytes.try_into().expect("checked fixed payload width");
        self.0 = &self.0[N..];
        Ok(value)
    }
    fn id(&mut self) -> Result<Id, Error> {
        let id = self.array()?;
        if id == [0; 16] {
            return Err(Error::Payload);
        }
        Ok(id)
    }
    fn u32(&mut self) -> Result<u32, Error> {
        self.array().map(u32::from_le_bytes)
    }
    fn u64(&mut self) -> Result<u64, Error> {
        self.array().map(u64::from_le_bytes)
    }
    fn positive(&mut self) -> Result<u64, Error> {
        let value = self.u64()?;
        if value == 0 {
            return Err(Error::Payload);
        }
        Ok(value)
    }
    fn network(&mut self) -> Result<Profile, Error> {
        match self.u32()? {
            1 => Ok(Profile::Mainnet),
            2 => Ok(Profile::Chipnet),
            _ => Err(Error::Payload),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn hex(text: &str) -> Vec<u8> {
        let (pairs, tail) = text.as_bytes().as_chunks::<2>();
        assert!(tail.is_empty());
        pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn all_frozen_effect_digests_match_independent_literal_transcripts() {
        // The first13rows reproduce the frozen interfaces.json input/preimage
        // and digest answers; all21 were independently verified before this
        // source existed. Shared-key rows vary actor/tag/network namespaces.
        let mut tags = BTreeSet::new();
        let mut count = 0;
        for line in include_str!("../tests/fixtures/authority-request-digests-v1.tsv")
            .lines()
            .skip(1)
        {
            let row: Vec<_> = line.split('\t').collect();
            assert_eq!(row.len(), 9);
            let wallet: Id = hex(row[1]).try_into().unwrap();
            let principal: Id = hex(row[2]).try_into().unwrap();
            let tag = EffectTag::try_from(row[3].parse::<u16>().unwrap()).unwrap();
            let key: RequestKey = hex(row[4]).try_into().unwrap();
            let payload = hex(row[6]);
            let expected: Digest = hex(row[8]).try_into().unwrap();
            assert_eq!(
                binding_digest(
                    &wallet,
                    &principal,
                    tag,
                    &key,
                    row[5].parse().unwrap(),
                    &payload
                )
                .unwrap(),
                expected,
                "{}",
                row[0]
            );
            // Also retain the independent complete-transcript oracle identity.
            assert_eq!(
                crate::hash::sha256(&hex(row[7])),
                expected,
                "{} transcript",
                row[0]
            );
            if let Payload::Account {
                account_id,
                network,
            } = parse_payload(tag, &payload).unwrap()
            {
                assert_eq!(account_payload(&account_id, network).as_slice(), payload);
            }
            for unsupported in [0, 2, u16::MAX] {
                assert_eq!(
                    binding_digest(&wallet, &principal, tag, &key, unsupported, &payload),
                    Err(Error::Format)
                );
            }
            tags.insert(tag.as_u16());
            count += 1;
        }
        assert_eq!(count, 21);
        assert_eq!(
            tags,
            BTreeSet::from([
                1, 2, 3, 4, 5, 32769, 32770, 32771, 32772, 32773, 32774, 32775, 32776
            ])
        );
    }

    #[test]
    fn fixed_payload_grammar_matches_independent_validity_and_boundary_literals() {
        let mut count = 0;
        for line in include_str!("../tests/fixtures/authority-payloads-v1.tsv")
            .lines()
            .skip(1)
        {
            let row: Vec<_> = line.split('\t').collect();
            assert_eq!(row.len(), 4);
            let valid = EffectTag::try_from(row[1].parse::<u16>().unwrap())
                .and_then(|tag| parse_payload(tag, &hex(row[2])))
                .is_ok();
            assert_eq!(valid, row[3].parse::<bool>().unwrap(), "{}", row[0]);
            count += 1;
        }
        assert_eq!(count, 60);
    }

    #[test]
    fn owned_keys_remain_redacted_in_nested_record_debug() {
        let raw = std::array::from_fn(|index| index as u8 + 17);
        let key = MacKey::new(raw);
        assert_eq!(key.as_bytes(), &raw);
        assert_eq!(key.clone().as_bytes(), &raw);
        assert_eq!(format!("{key:?}"), "MacKey([REDACTED])");
        let integration = Integration {
            integration_id: [1; 16],
            credential_generation: 1,
            mac_key: Some(key),
            status: IntegrationStatus::Active,
            recovery_generation: [2; 16],
        };
        let nested = format!("{integration:?}");
        assert!(nested.contains("MacKey([REDACTED])"));
        assert!(!nested.contains(&format!("{raw:?}")));
        // Drop clearing is source-enforced best-effort cleanup; this test does
        // not claim to inspect freed memory or prove compiler-level erasure.
    }
}
