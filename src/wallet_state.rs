//! Closed wallet state schemas and explicit requested receive/change scope.
use crate::{
    authority::{AuthorityState, EffectTag, OperationDetail, Policy},
    bip32, block, cashaddr,
    contextual::Profile,
    custody::{Header, Kind, PAIRED_SNAPSHOT_SCHEMA, network},
    hash::sha256,
    json::{self, Limits, Value, object as obj, string},
    transaction::{AssetKind, Outpoint},
    wallet::Secret,
    wallet_freshness::{self, Availability, Observation},
    wallet_scan::{
        ChainPoint, DerivationChain, PriorObservation, ScanStart, ScanState, TransactionRecord,
        Undo, Utxo,
    },
};
use std::collections::{BTreeMap, BTreeSet};

mod authority;
pub(crate) mod paired_allocation;
mod payment;
mod receipts;
mod recovery_sweep;

use paired_allocation::{AllocationPlan, BranchPlan, PairedAllocation, Role};
pub(crate) use recovery_sweep::{MAX_RECOVERY_SWEEP_ATTEMPTS, MAX_RECOVERY_SWEEPS, RecoverySweep};

#[cfg(test)]
pub(crate) mod approval_conformance;
#[cfg(test)]
mod conformance;
#[cfg(test)]
mod coverage_conformance;
#[cfg(test)]
pub(crate) mod fixture_support;
#[cfg(test)]
pub(crate) mod owner_relay_conformance;
#[cfg(test)]
mod payment_conformance;
#[cfg(test)]
mod policy_conformance;
#[cfg(test)]
mod submission_conformance;

pub(crate) type Result<T> = std::result::Result<T, ()>;
#[derive(Clone)]
pub(crate) struct Allocation {
    pub id: [u8; 16],
    pub chain: DerivationChain,
    pub index: u32,
    pub public_key: [u8; 33],
    pub script: [u8; 25],
    pub binding_digest: [u8; 32],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RestoreActivation {
    pub request_key: [u8; 32],
    pub commitment: [u8; 32],
    pub base_commitment: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RestoreContext {
    pub point: [u8; 32],
    pub instance: [u8; 16],
    pub activation: Option<RestoreActivation>,
}

impl RestoreContext {
    pub(crate) fn bind_commitment(self, base: [u8; 32]) -> [u8; 32] {
        Self::bind_point(&self.point, &self.instance, base)
    }

    pub(crate) fn bind_point(point: &[u8; 32], instance: &[u8; 16], base: [u8; 32]) -> [u8; 32] {
        let mut digest = crate::hash::Sha256::new();
        digest.update(b"olivine/recovery-activation/v1\0");
        digest.update(point);
        digest.update(instance);
        digest.update(&base);
        digest.finalize()
    }

    pub(crate) fn request_key(self, commitment: [u8; 32]) -> [u8; 32] {
        Self::request_key_for(&self.point, &self.instance, commitment)
    }

    pub(crate) fn request_key_for(
        point: &[u8; 32],
        instance: &[u8; 16],
        commitment: [u8; 32],
    ) -> [u8; 32] {
        let mut digest = crate::hash::Sha256::new();
        digest.update(b"olivine/recovery-activation/request/v1\0");
        digest.update(point);
        digest.update(instance);
        digest.update(&commitment);
        digest.finalize()
    }

    fn encode(self, approval_at_creation: bool) -> Value {
        obj([
            ("point", hx(&self.point)),
            ("instance", hx(&self.instance)),
            ("approval_at_creation", Value::Bool(approval_at_creation)),
            (
                "activation",
                self.activation.map_or(Value::Null, |receipt| {
                    obj([
                        ("request_key", hx(&receipt.request_key)),
                        ("commitment", hx(&receipt.commitment)),
                        ("base_commitment", hx(&receipt.base_commitment)),
                    ])
                }),
            ),
        ])
    }

    fn decode(value: Value) -> Result<(Self, bool)> {
        let mut record = Object::new(value)?;
        let point = record.id("point")?;
        let instance = record.id("instance")?;
        let approval_at_creation = record.boolean("approval_at_creation")?;
        let activation = match record.take("activation")? {
            Value::Null => None,
            value => {
                let mut receipt = Object::new(value)?;
                let activation = RestoreActivation {
                    request_key: receipt.id("request_key")?,
                    commitment: receipt.id("commitment")?,
                    base_commitment: receipt.id("base_commitment")?,
                };
                receipt.finish()?;
                Some(activation)
            }
        };
        record.finish()?;
        Ok((
            Self {
                point,
                instance,
                activation,
            },
            approval_at_creation,
        ))
    }
}

#[derive(Clone)]
pub(crate) struct State {
    pub profile: Profile,
    pub wallet_id: [u8; 16],
    pub generation: [u8; 16],
    pub sequence: u64,
    pub account: [u8; 16],
    pub seed: bip32::Seed,
    pub receive_next: u32,
    pub receive_watch_next: Option<u32>,
    pub change_next: u32,
    pub change_watch_next: Option<u32>,
    pub pairing: Option<PairedAllocation>,
    pub discovery_complete: bool,
    pub authority_complete: bool,
    pub restricted: bool,
    pub restore: Option<RestoreContext>,
    pub default_policy: Policy,
    pub policy_revision: u64,
    pub last_effect: u64,
    pub restriction_revision: u64,
    pub owner_commitment: [u8; 32],
    pub allocations: Vec<Allocation>,
    pub authority: AuthorityState,
    pub recovery_sweeps: Vec<RecoverySweep>,
    pub scan: ScanState,
    pub observation: Option<Observation>,
    pub availability: Availability,
}
impl Drop for State {
    fn drop(&mut self) {
        self.seed.clear();
    }
}
pub(crate) fn address_network(p: Profile) -> cashaddr::Network {
    match p {
        Profile::Mainnet => cashaddr::Network::Mainnet,
        Profile::Chipnet => cashaddr::Network::Chipnet,
    }
}
pub(crate) fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        text.push(D[(b >> 4) as usize] as char);
        text.push(D[(b & 15) as usize] as char);
    }
    text
}
pub(crate) fn unhex<const N: usize>(s: &str) -> Result<[u8; N]> {
    let mut out = [0; N];
    unhex_into(s, &mut out)?;
    Ok(out)
}
fn unhex_into(s: &str, out: &mut [u8]) -> Result<()> {
    if s.len() != out.len() * 2
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(());
    }
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| ())?;
    }
    Ok(())
}
fn uint(n: impl Into<u64>) -> Value {
    string(n.into().to_string())
}
fn hx(b: &[u8]) -> Value {
    string(hex(b))
}
fn array(rows: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(rows.into_iter().collect())
}
fn empty() -> Value {
    Value::Array(Vec::new())
}
fn point(profile: Profile) -> Value {
    chain_point(ChainPoint {
        height: profile.checkpoint_height(),
        hash: profile.checkpoint_hash(),
    })
}
fn chain_point(point: ChainPoint) -> Value {
    obj([("height", uint(point.height)), ("hash", hx(&point.hash))])
}
fn outpoint(point: Outpoint) -> Value {
    obj([("txid", hx(&point.txid)), ("index", uint(point.index))])
}
fn utxo(row: &Utxo, reserver: Option<[u8; 16]>) -> Value {
    obj([
        ("outpoint", outpoint(row.outpoint)),
        ("amount_sat", uint(row.amount_sat)),
        (
            "asset_kind",
            string(match row.asset_kind {
                AssetKind::PlainBch => "plainBCH",
                AssetKind::TokenBearing => "tokenBearing",
            }),
        ),
        ("script_hex", hx(&row.script)),
        (
            "chain",
            string(match row.chain {
                DerivationChain::Receive => "receive",
                DerivationChain::Change => "change",
            }),
        ),
        ("child_index", uint(row.child_index)),
        ("creation_point", chain_point(row.creation_point)),
        ("coinbase", Value::Bool(row.coinbase)),
        (
            "reserving_operation_id",
            reserver.map(|id| hx(&id)).unwrap_or(Value::Null),
        ),
    ])
}
pub(crate) fn owner_commitment(key: &[u8; 32]) -> [u8; 32] {
    let mut b = b"olivine/owner-bootstrap/v1\0".to_vec();
    b.extend_from_slice(key);
    let out = sha256(&b);
    b.fill(0);
    out
}

impl State {
    pub(crate) fn receive_watch_end(&self) -> u32 {
        self.receive_watch_next.unwrap_or(self.receive_next)
    }

    pub(crate) fn change_watch_end(&self) -> u32 {
        self.change_watch_next.unwrap_or(self.change_next)
    }

    pub(crate) fn paired_branch(&self, chain: DerivationChain) -> Option<(BranchPlan, Role)> {
        self.pairing
            .map(|pairing| (pairing.plan().branch(chain), pairing.role()))
    }

    pub(crate) fn recovery_scan_is_limited(&self) -> bool {
        self.restricted && !self.authority_complete
    }

    pub(crate) fn needs_recovery_watch_scan(&self) -> bool {
        // An encrypted backup can know the frontiers at export without
        // accounting for addresses issued by the source after that point.
        self.recovery_scan_is_limited() && self.seed.is_words()
    }

    pub(crate) fn has_full_recovery_scope(&self) -> bool {
        self.needs_recovery_watch_scan()
            && self.receive_watch_end() == crate::wallet_scan::RECOVERY_BRANCH_LIMIT
            && self.change_watch_end() == crate::wallet_scan::RECOVERY_BRANCH_LIMIT
    }

    pub(crate) fn can_expand_recovery_scope(&self) -> bool {
        let end = crate::wallet_scan::RECOVERY_BRANCH_LIMIT;
        self.needs_recovery_watch_scan()
            && self.receive_watch_end() <= end
            && self.change_watch_end() <= end
            && !self.has_full_recovery_scope()
    }

    pub(crate) fn snapshot_schema(&self) -> u32 {
        if self.pairing.is_some() {
            PAIRED_SNAPSHOT_SCHEMA
        } else {
            self.snapshot_schema_without_pairing()
        }
    }

    fn snapshot_schema_without_pairing(&self) -> u32 {
        if self.recovery_sweeps.is_empty() {
            self.snapshot_schema_without_recovery_sweeps()
        } else {
            9
        }
    }

    fn snapshot_schema_without_recovery_sweeps(&self) -> u32 {
        if self.scan.start == ScanStart::Checkpoint {
            self.legacy_snapshot_schema()
        } else {
            8
        }
    }

    fn legacy_snapshot_schema(&self) -> u32 {
        if self.scan.receipts.is_some() {
            7
        } else {
            self.base_snapshot_schema()
        }
    }

    fn base_snapshot_schema(&self) -> u32 {
        if self.restore.is_some() {
            6
        } else if self.authority.approval_at_creation {
            5
        } else if self.receive_watch_next.is_some() {
            4
        } else if self.change_watch_next.is_some() {
            3
        } else {
            2
        }
    }

    fn encode_scan_start(&self) -> Option<Value> {
        let schema = || Value::Number(self.legacy_snapshot_schema().to_string());
        match self.scan.start {
            ScanStart::Checkpoint => None,
            ScanStart::Pending => Some(obj([
                ("snapshot_schema", schema()),
                ("state", string("pending")),
            ])),
            ScanStart::Bound { original, first } => Some(obj([
                ("snapshot_schema", schema()),
                ("state", string("bound")),
                ("original", chain_point(original)),
                ("first", chain_point(first)),
            ])),
        }
    }

    fn validate_scan_start(&self) -> Result<()> {
        match self.scan.start {
            ScanStart::Checkpoint => return Ok(()),
            ScanStart::Pending => {
                if self.restore.is_some()
                    || self.restricted
                    || !self.authority_complete
                    || !self.discovery_complete
                    || self.receive_next != 0
                    || self.change_next != 0
                    || !self.allocations.is_empty()
                    || self.authority.operations.iter().any(|operation| {
                        matches!(
                            operation.detail,
                            OperationDetail::Receive { .. } | OperationDetail::Payment(_)
                        )
                    })
                    || self.scan.receipts.as_ref().is_some_and(|book| {
                        book.position != 0
                            || !book.rows.is_empty()
                            || !book.tracked_inputs.is_empty()
                    })
                {
                    return Err(());
                }
            }
            ScanStart::Bound { .. } => (),
        }
        Ok(())
    }

    fn validate_pairing(&self) -> Result<()> {
        let Some(pairing) = self.pairing else {
            return Ok(());
        };
        if self.restricted
            || !self.discovery_complete
            || !self.authority_complete
            || !self.recovery_sweeps.is_empty()
            || self.scan.start == ScanStart::Pending
        {
            return Err(());
        }
        for (chain, candidate, watched) in [
            (
                DerivationChain::Receive,
                self.receive_next,
                self.receive_watch_next,
            ),
            (
                DerivationChain::Change,
                self.change_next,
                self.change_watch_next,
            ),
        ] {
            let branch = pairing.plan().branch(chain);
            if watched != Some(branch.watch_end())
                || (candidate != branch.watch_end()
                    && !branch.is_local_candidate(pairing.role(), candidate))
            {
                return Err(());
            }
        }
        Ok(())
    }

    fn validate_allocation_frontiers(
        &self,
        receive: &bip32::Key,
        change: &bip32::Key,
    ) -> Result<()> {
        if !self.authority_complete {
            return Ok(());
        }
        for (chain, derived, frontier) in [
            (DerivationChain::Receive, receive, self.receive_next),
            (DerivationChain::Change, change, self.change_next),
        ] {
            let mut ordered: Vec<_> = self
                .allocations
                .iter()
                .filter(|a| a.chain == chain)
                .collect();
            ordered.sort_by_key(|a| a.index);
            let lane = self.paired_branch(chain);
            let mut candidate = lane.map_or(0, |(branch, role)| branch.replay_start(role));
            for allocation in ordered {
                let (_, index, next) = match lane {
                    Some((branch, role)) => branch
                        .replay_child(role, candidate, derived)
                        .map_err(|_| ())?
                        .ok_or(())?,
                    None => derived.next(candidate).map_err(|_| ())?,
                };
                if index != allocation.index {
                    return Err(());
                }
                candidate = next;
            }
            if candidate != frontier {
                return Err(());
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.policy_revision < self.authority.initial_policy_revision()
            || Policy::at_revision(self.policy_revision) != Some(self.default_policy)
        {
            return Err(());
        }
        self.validate_scan_start()?;
        self.validate_pairing()?;
        authority::validate_restore(self)?;
        for operation in &self.authority.operations {
            if let crate::authority::OperationDetail::Payment(payment) = &operation.detail {
                payment.next_ordinary_relay_at_utc()?;
            }
        }
        let mut allocations: Vec<_> = self.allocations.iter().collect();
        allocations.sort_by_key(|a| a.id);
        let arows = allocations.iter().map(|a| {
            obj([
                ("allocation_id", hx(&a.id)),
                ("account_id", hx(&self.account)),
                (
                    "chain",
                    string(match a.chain {
                        DerivationChain::Receive => "receive",
                        DerivationChain::Change => "change",
                    }),
                ),
                ("child_index", uint(a.index)),
                ("public_key", hx(&a.public_key)),
                ("script_hex", hx(&a.script)),
                ("request_binding_digest", hx(&a.binding_digest)),
            ])
        });
        let both_watch_fields =
            self.receive_watch_next.is_some() || self.base_snapshot_schema() >= 5;
        let mut wallet = Vec::new();
        append_account_fields(
            &mut wallet,
            self.profile,
            &self.account,
            &self.seed,
            (
                self.receive_next,
                watch_value(self.receive_watch_next, both_watch_fields),
            ),
            (
                self.change_next,
                watch_value(self.change_watch_next, both_watch_fields),
            ),
        );
        wallet.extend([
            ("discovery_complete", Value::Bool(self.discovery_complete)),
            (
                "authority_history_complete",
                Value::Bool(self.authority_complete),
            ),
            ("default_policy", string(self.default_policy.as_str())),
            ("policy_revision", uint(self.policy_revision)),
            ("last_effect_utc", uint(self.last_effect)),
            (
                "account_restriction_revision",
                uint(self.restriction_revision),
            ),
            (
                "spending_gate",
                obj([
                    (
                        "unsubmitted_operation_id",
                        crate::wallet::payments::active_id(self)
                            .map(|id| hx(&id))
                            .unwrap_or(Value::Null),
                    ),
                    (
                        "liability_operation_ids",
                        array(
                            crate::wallet::payments::liability_ids(self)
                                .iter()
                                .map(|id| hx(id)),
                        ),
                    ),
                ]),
            ),
            (
                "recovery_state",
                string(if self.restricted {
                    "restricted"
                } else {
                    "enabled"
                }),
            ),
        ]);
        let mut chain_view = vec![
            ("selected_tip", chain_point(self.scan.selected_tip)),
            (
                "wallet_scan_tip",
                self.scan.scan_tip.map(chain_point).unwrap_or(Value::Null),
            ),
        ];
        if let Some(activation) = self.scan.chipnet_activation_height {
            chain_view.push(("rule_profile_id", string("olivine-bch-agent-chain-v2")));
            chain_view.push(("chipnet_activation_height", uint(activation)));
        } else {
            chain_view.push(("rule_profile_id", string("olivine-bch-agent-chain-v1")));
        }
        chain_view.extend([
            (
                "last_peer_observation",
                self.observation
                    .as_ref()
                    .map(|observation| {
                        obj([
                            ("tip", chain_point(observation.tip)),
                            ("observed_utc", uint(observation.observed_utc)),
                        ])
                    })
                    .unwrap_or(Value::Null),
            ),
            ("scan_complete", Value::Bool(self.scan.complete())),
            ("availability", string(self.availability.as_str())),
        ]);
        let mut root = vec![
            (
                "schema_version",
                Value::Number(self.snapshot_schema().to_string()),
            ),
            ("wallet", obj(wallet)),
            ("chain_view", obj(chain_view)),
            (
                "owner_reference",
                obj([
                    ("credential_id", hx(&[0; 16])),
                    ("generation", uint(1u64)),
                    ("key_commitment", hx(&self.owner_commitment)),
                ]),
            ),
            (
                "integrations",
                authority::encode_integrations(&self.authority),
            ),
            ("grants", authority::encode_grants(&self.authority)),
            (
                "request_bindings",
                authority::encode_bindings(&self.authority),
            ),
            ("address_allocations", array(arows)),
            (
                "utxos",
                array(self.scan.utxos.iter().map(|row| {
                    utxo(
                        row,
                        crate::wallet::payments::reserved_outpoint(self, &row.outpoint),
                    )
                })),
            ),
            ("operations", authority::encode_operations(&self.authority)),
            (
                "block_undo",
                array(self.scan.undo.iter().map(|undo| {
                    obj([
                        ("block", chain_point(undo.block)),
                        (
                            "created_outpoints",
                            array(undo.created_outpoints.iter().copied().map(outpoint)),
                        ),
                        (
                            "spent_utxos",
                            array(undo.spent_utxos.iter().map(|row| {
                                utxo(
                                    row,
                                    crate::wallet::payments::reserved_outpoint(self, &row.outpoint),
                                )
                            })),
                        ),
                        (
                            "operation_observations",
                            array(undo.operation_observations.iter().map(|entry| {
                                obj([
                                    ("operation_id", hx(&entry.operation_id)),
                                    (
                                        "previous_confirmation",
                                        match entry.prior {
                                            Some(PriorObservation::Confirmed {
                                                point,
                                                transaction_id,
                                            }) => prior_tuple(point, transaction_id),
                                            _ => Value::Null,
                                        },
                                    ),
                                    (
                                        "previous_conflict",
                                        match entry.prior {
                                            Some(PriorObservation::Conflicted {
                                                point,
                                                transaction_id,
                                            }) => prior_tuple(point, transaction_id),
                                            _ => Value::Null,
                                        },
                                    ),
                                ])
                            })),
                        ),
                    ])
                })),
            ),
            (
                "transaction_history",
                array(self.scan.transaction_history.iter().map(|row| {
                    obj([
                        ("txid", hx(&row.txid)),
                        ("chain_point", chain_point(row.chain_point)),
                        ("incoming_sat", uint(row.incoming_sat)),
                        ("outgoing_sat", uint(row.outgoing_sat)),
                        ("fee_sat", row.fee_sat.map(uint).unwrap_or(Value::Null)),
                    ])
                })),
            ),
        ];
        if let Some(restore) = self.restore {
            root.push((
                "restore",
                restore.encode(self.authority.approval_at_creation),
            ));
        }
        if let Some(receipts) = &self.scan.receipts {
            root.push((
                "incoming_receipts",
                receipts::encode(receipts, self.base_snapshot_schema()),
            ));
        }
        if let Some(start) = self.encode_scan_start() {
            root.push(("body_scan_start", start));
        }
        if !self.recovery_sweeps.is_empty() {
            root.push((
                "recovery_sweeps",
                recovery_sweep::encode(
                    self.snapshot_schema_without_recovery_sweeps(),
                    &self.recovery_sweeps,
                ),
            ));
        }
        if let Some(pairing) = self.pairing {
            root.push((
                "paired_allocation",
                encode_paired_allocation(self.snapshot_schema_without_pairing(), pairing),
            ));
        }
        let mut bytes = json::encode(&obj(root), Limits::SNAPSHOT).map_err(|_| ())?;
        let payments =
            self.authority
                .operations
                .iter()
                .filter_map(|operation| match &operation.detail {
                    crate::authority::OperationDetail::Payment(payment) => Some(payment),
                    _ => None,
                });
        if !payment::publication_headroom(
            payments,
            self.sequence,
            self.restriction_revision,
            self.authority.request_bindings.len(),
            bytes.len(),
        ) {
            bytes.fill(0);
            return Err(());
        }
        Ok(bytes)
    }

    /// Canonical feasibility of an optional candidate's next publication.
    pub(crate) fn payment_publication_fits(&self) -> bool {
        let Ok(bytes) = self.encode() else {
            return false;
        };
        let Some(sequence) = self.sequence.checked_add(1) else {
            return false;
        };
        self.scan
            .record_count()
            .is_ok_and(|count| count <= crate::wallet_scan::MAX_RETAINED_RECORDS)
            && payment::publication_headroom(
                self.authority
                    .operations
                    .iter()
                    .filter_map(|op| match &op.detail {
                        crate::authority::OperationDetail::Payment(payment) => Some(payment),
                        _ => None,
                    }),
                sequence,
                self.restriction_revision,
                self.authority.request_bindings.len(),
                bytes.len(),
            )
    }

    /// The actual next admission candidate additionally preserves
    /// one optional settlement and its mandatory restoration. The canonical
    /// writer already reserves the attempt's phase/end and every other hold.
    pub(crate) fn first_admission_fits(&self, operation_id: [u8; 16]) -> bool {
        let Some(crate::authority::Operation {
            detail: crate::authority::OperationDetail::Payment(payment),
            ..
        }) = self.authority.find_operation(&operation_id)
        else {
            return false;
        };
        let Some(preview) = &payment.preview else {
            return false;
        };
        if payment.state != crate::authority::PaymentState::Submitting
            || !(1..=3).contains(&payment.ordinary_admissions())
            || payment.attempts.last().is_none_or(|attempt| {
                attempt.phase != crate::authority::AttemptPhase::Admitted
                    || attempt.transport_outcome != crate::authority::TransportOutcome::Pending
            })
            || (payment.ordinary_eligibility_retired()
                && payment
                    .attempts
                    .last()
                    .is_none_or(|attempt| attempt.kind != crate::authority::AttemptKind::Owner))
            || !self
                .scan
                .record_count()
                .is_ok_and(|count| count < crate::wallet_scan::MAX_RETAINED_RECORDS)
        {
            return false;
        }
        let Ok(bytes) = self.encode() else {
            return false;
        };
        payment::first_admission_headroom(
            self.authority
                .operations
                .iter()
                .filter_map(|op| match &op.detail {
                    crate::authority::OperationDetail::Payment(payment) => Some(payment),
                    _ => None,
                }),
            self.sequence,
            self.restriction_revision,
            self.authority.request_bindings.len(),
            bytes.len(),
            preview.inputs.len(),
        )
    }

    pub fn decode(bytes: &[u8], header: &Header) -> Result<Self> {
        if header.kind != Kind::Snapshot
            || !matches!(header.plaintext_schema, 1..=PAIRED_SNAPSHOT_SCHEMA)
        {
            return Err(());
        }
        let mut root = Object::new(json::parse(bytes, Limits::SNAPSHOT).map_err(|_| ())?)?;
        if root.take("schema_version")? != Value::Number(header.plaintext_schema.to_string()) {
            return Err(());
        }
        let (inner_schema, pairing) = if header.plaintext_schema == PAIRED_SNAPSHOT_SCHEMA {
            let (inner, pairing) = decode_paired_allocation(root.take("paired_allocation")?)?;
            (inner, Some(pairing))
        } else {
            (header.plaintext_schema, None)
        };
        let (snapshot_schema, recovery_sweeps) = if inner_schema == 9 {
            recovery_sweep::decode(root.take("recovery_sweeps")?)?
        } else {
            (inner_schema, Vec::new())
        };
        let (wrapped_schema, scan_start) = if snapshot_schema == 8 {
            decode_scan_start(root.take("body_scan_start")?)?
        } else {
            (snapshot_schema, ScanStart::Checkpoint)
        };
        let (base_schema, receipt_history) = if wrapped_schema == 7 {
            let (base, book) = receipts::decode(root.take("incoming_receipts")?)?;
            (base, Some(book))
        } else {
            (wrapped_schema, None)
        };
        let mut w = Object::new(root.take("wallet")?)?;
        let account = w.id("account_id")?;
        if account == [0; 16] {
            return Err(());
        }
        let seed = w.seed()?;
        w.exact("birthday", point(header.profile))?;
        let receive_next = w.u32("receive_next")?;
        let receive_watch_next = match base_schema {
            4 => Some(w.u32("receive_watch_next")?),
            5 | 6 => w.nullable("receive_watch_next", decode_u32)?,
            _ => None,
        };
        let change_next = w.u32("change_next")?;
        let change_watch_next = match base_schema {
            3 => Some(w.u32("change_watch_next")?),
            4..=6 => w.nullable("change_watch_next", decode_u32)?,
            _ => None,
        };
        if !valid_frontier(receive_next, receive_watch_next)
            || !valid_frontier(change_next, change_watch_next)
        {
            return Err(());
        }
        let discovery_complete = w.boolean("discovery_complete")?;
        let authority_complete = w.boolean("authority_history_complete")?;
        let default_policy = Policy::try_from(w.text("default_policy")?.as_str())?;
        let policy_revision = w.u64("policy_revision")?;
        if Policy::at_revision(policy_revision) != Some(default_policy)
            || (base_schema == 1 && (default_policy != Policy::Autonomous || policy_revision != 1))
        {
            return Err(());
        }
        let last_effect = w.u64("last_effect_utc")?;
        let restriction_revision = w.u64("account_restriction_revision")?;
        let mut gate = Object::new(w.take("spending_gate")?)?;
        let unsubmitted = gate.nullable_id("unsubmitted_operation_id")?;
        let liabilities = gate
            .array("liability_operation_ids")?
            .into_iter()
            .map(decode_id)
            .collect::<Result<Vec<[u8; 16]>>>()?;
        if !liabilities.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(());
        }
        gate.finish()?;
        let restricted = match w.text("recovery_state")?.as_str() {
            "enabled" => false,
            "restricted" => true,
            _ => return Err(()),
        };
        w.finish()?;
        if (!restricted && !authority_complete) || (authority_complete && !discovery_complete) {
            return Err(());
        }
        let DecodedScan {
            scan,
            observation,
            availability,
            reservations,
        } = if base_schema == 1 {
            root.exact(
                "chain_view",
                obj([
                    ("selected_tip", point(header.profile)),
                    ("wallet_scan_tip", Value::Null),
                    ("rule_profile_id", string("olivine-bch-agent-chain-v1")),
                    ("last_peer_observation", Value::Null),
                    ("scan_complete", Value::Bool(false)),
                    ("availability", string("unavailable")),
                ]),
            )?;
            root.exact("utxos", empty())?;
            root.exact("block_undo", empty())?;
            DecodedScan {
                scan: ScanState::new(header.profile),
                observation: None,
                availability: Availability::Unavailable,
                reservations: Vec::new(),
            }
        } else {
            decode_scan(&mut root, header.profile, scan_start, receipt_history)?
        };
        wallet_freshness::validate_stored(
            header.profile,
            &scan,
            discovery_complete,
            observation.as_ref(),
            availability,
            last_effect,
        )?;
        let mut owner = Object::new(root.take("owner_reference")?)?;
        owner.exact("credential_id", hx(&[0; 16]))?;
        owner.exact("generation", uint(1u64))?;
        let owner_commitment = owner.id("key_commitment")?;
        owner.finish()?;
        let (restore, approval_at_creation) = if base_schema == 6 {
            let (restore, approval_at_creation) = RestoreContext::decode(root.take("restore")?)?;
            (Some(restore), approval_at_creation)
        } else {
            (None, base_schema == 5)
        };
        let authority = authority::decode(&mut root, base_schema, approval_at_creation)?;
        let branch = seed
            .account(header.profile == Profile::Chipnet, false)
            .map_err(|_| ())?;
        let change = seed
            .account(header.profile == Profile::Chipnet, true)
            .map_err(|_| ())?;
        let mut allocations = Vec::new();
        let mut indices = BTreeSet::new();
        let mut previous_allocation = None;
        for v in root.array("address_allocations")? {
            let mut a = Object::new(v)?;
            let id = a.id("allocation_id")?;
            if base_schema >= 2 && previous_allocation.is_some_and(|previous| previous >= id) {
                return Err(());
            }
            previous_allocation = Some(id);
            if id == [0; 16] {
                return Err(());
            }
            a.exact("account_id", hx(&account))?;
            let chain = match a.text("chain")?.as_str() {
                "receive" => DerivationChain::Receive,
                "change" if base_schema >= 2 => DerivationChain::Change,
                _ => return Err(()),
            };
            let index = a.u32("child_index")?;
            let (derived, frontier) = match chain {
                DerivationChain::Receive => (&branch, receive_next),
                DerivationChain::Change => (&change, change_next),
            };
            if index >= frontier || !indices.insert((chain, index)) {
                return Err(());
            }
            let public_key = a.id("public_key")?;
            let script = a.id("script_hex")?;
            let binding_digest = a.id("request_binding_digest")?;
            a.finish()?;
            let expected = derived.child(index).map_err(|_| ())?.public_key();
            if public_key != expected
                || script != cashaddr::p2pkh_script(&cashaddr::hash160(&public_key))
            {
                return Err(());
            }
            allocations.push(Allocation {
                id,
                chain,
                index,
                public_key,
                script,
                binding_digest,
            });
        }
        validate_scan_paths(
            &scan,
            &branch,
            &change,
            receive_watch_next.unwrap_or(receive_next),
            change_watch_next.unwrap_or(change_next),
        )?;
        root.finish()?;
        let state = Self {
            profile: header.profile,
            wallet_id: header.wallet_id,
            generation: header.recovery_generation,
            sequence: header.sequence,
            account,
            seed,
            receive_next,
            receive_watch_next,
            change_next,
            change_watch_next,
            pairing,
            discovery_complete,
            authority_complete,
            restricted,
            restore,
            default_policy,
            policy_revision,
            last_effect,
            restriction_revision,
            owner_commitment,
            allocations,
            authority,
            recovery_sweeps,
            scan,
            observation,
            availability,
        };
        if (wrapped_schema == 7 && state.base_snapshot_schema() != base_schema)
            || (snapshot_schema == 8 && state.legacy_snapshot_schema() != wrapped_schema)
            || (inner_schema == 9
                && state.snapshot_schema_without_recovery_sweeps() != snapshot_schema)
            || (pairing.is_some() && state.snapshot_schema_without_pairing() != inner_schema)
        {
            return Err(());
        }
        state.validate_scan_start()?;
        state.validate_pairing()?;
        state.validate_allocation_frontiers(&branch, &change)?;
        authority::validate(&state, base_schema)?;
        payment::validate(&state, &branch, &change)?;
        recovery_sweep::validate(&state, &branch, &change)?;
        if liabilities != crate::wallet::payments::liability_ids(&state)
            || unsubmitted != crate::wallet::payments::active_id(&state)
            || reservations
                .iter()
                .any(|(point, id)| *id != crate::wallet::payments::reserved_outpoint(&state, point))
        {
            return Err(());
        }
        Ok(state)
    }
}

fn encode_paired_allocation(schema: u32, pairing: PairedAllocation) -> Value {
    let branch = |chain| {
        let plan = pairing.plan().branch(chain);
        obj([
            ("cutover", uint(plan.cutover())),
            ("watch_end", uint(plan.watch_end())),
        ])
    };
    obj([
        ("snapshot_schema", Value::Number(schema.to_string())),
        ("transcript_digest", hx(&pairing.transcript_digest())),
        (
            "role",
            string(match pairing.role() {
                Role::Runner => "runner",
                Role::Owner => "owner",
            }),
        ),
        ("receive", branch(DerivationChain::Receive)),
        ("change", branch(DerivationChain::Change)),
    ])
}

fn decode_paired_allocation(value: Value) -> Result<(u32, PairedAllocation)> {
    let mut row = Object::new(value)?;
    let Value::Number(schema_text) = row.take("snapshot_schema")? else {
        return Err(());
    };
    let schema: u32 = schema_text.parse().map_err(|_| ())?;
    if !(1..PAIRED_SNAPSHOT_SCHEMA).contains(&schema) || schema.to_string() != schema_text {
        return Err(());
    }
    let digest = row.id("transcript_digest")?;
    let role = match row.text("role")?.as_str() {
        "runner" => Role::Runner,
        "owner" => Role::Owner,
        _ => return Err(()),
    };
    let branch = |value| -> Result<BranchPlan> {
        let mut row = Object::new(value)?;
        let plan = BranchPlan::new(row.u32("cutover")?, row.u32("watch_end")?).ok_or(())?;
        row.finish()?;
        Ok(plan)
    };
    let plan = AllocationPlan::new(branch(row.take("receive")?)?, branch(row.take("change")?)?)
        .ok_or(())?;
    row.finish()?;
    Ok((schema, PairedAllocation::new(plan, role, digest).ok_or(())?))
}

fn decode_scan_start(value: Value) -> Result<(u32, ScanStart)> {
    let mut row = Object::new(value)?;
    let Value::Number(schema) = row.take("snapshot_schema")? else {
        return Err(());
    };
    let schema: u32 = schema.parse().map_err(|_| ())?;
    if !(2..=7).contains(&schema) {
        return Err(());
    }
    let start = match row.text("state")?.as_str() {
        "pending" => ScanStart::Pending,
        "bound" => ScanStart::Bound {
            original: decode_point(row.take("original")?)?,
            first: decode_point(row.take("first")?)?,
        },
        _ => return Err(()),
    };
    row.finish()?;
    Ok((schema, start))
}

fn valid_point(profile: Profile, point: ChainPoint) -> bool {
    point.height >= profile.checkpoint_height()
        && point.height <= i32::MAX as u32
        && (point.height != profile.checkpoint_height() || point.hash == profile.checkpoint_hash())
}

fn decode_point(value: Value) -> Result<ChainPoint> {
    let mut row = Object::new(value)?;
    let point = ChainPoint {
        height: row.u32("height")?,
        hash: row.id("hash")?,
    };
    row.finish()?;
    Ok(point)
}

fn decode_outpoint(value: Value) -> Result<Outpoint> {
    let mut row = Object::new(value)?;
    let point = Outpoint {
        txid: row.id("txid")?,
        index: row.u32("index")?,
    };
    row.finish()?;
    Ok(point)
}

fn decode_script(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| ()))
        .collect()
}

fn decode_utxo(value: Value) -> Result<(Utxo, Option<[u8; 16]>)> {
    let mut row = Object::new(value)?;
    let outpoint = decode_outpoint(row.take("outpoint")?)?;
    let amount_sat = row.u64("amount_sat")?;
    let asset_kind = match row.text("asset_kind")?.as_str() {
        "plainBCH" => AssetKind::PlainBch,
        "tokenBearing" => AssetKind::TokenBearing,
        _ => return Err(()),
    };
    let script = decode_script(&row.text("script_hex")?)?;
    let chain = match row.text("chain")?.as_str() {
        "receive" => DerivationChain::Receive,
        "change" => DerivationChain::Change,
        _ => return Err(()),
    };
    let child_index = row.u32("child_index")?;
    let creation_point = decode_point(row.take("creation_point")?)?;
    let coinbase = row.boolean("coinbase")?;
    let reserver = row.nullable_id("reserving_operation_id")?;
    row.finish()?;
    Ok((
        Utxo {
            outpoint,
            amount_sat,
            asset_kind,
            script,
            chain,
            child_index,
            creation_point,
            coinbase,
        },
        reserver,
    ))
}

struct DecodedScan {
    scan: ScanState,
    observation: Option<Observation>,
    availability: Availability,
    reservations: Vec<(Outpoint, Option<[u8; 16]>)>,
}

fn decode_scan(
    root: &mut Object,
    profile: Profile,
    start: ScanStart,
    receipts: Option<crate::wallet_scan::ReceiptBook>,
) -> Result<DecodedScan> {
    let mut view = Object::new(root.take("chain_view")?)?;
    let selected_tip = decode_point(view.take("selected_tip")?)?;
    let scan_tip = view.nullable("wallet_scan_tip", decode_point)?;
    let chipnet_activation_height = match view.text("rule_profile_id")?.as_str() {
        "olivine-bch-agent-chain-v1" => None,
        "olivine-bch-agent-chain-v2" if profile == Profile::Chipnet => {
            Some(view.u32("chipnet_activation_height")?)
        }
        _ => return Err(()),
    };
    let observation = match view.take("last_peer_observation")? {
        Value::Null => None,
        value => {
            let mut row = Object::new(value)?;
            let observation = Observation {
                tip: decode_point(row.take("tip")?)?,
                observed_utc: row.u64("observed_utc")?,
            };
            row.finish()?;
            Some(observation)
        }
    };
    let complete = view.boolean("scan_complete")?;
    let availability = Availability::try_from(view.text("availability")?.as_str())?;
    view.finish()?;
    let decoded = root
        .array("utxos")?
        .into_iter()
        .map(decode_utxo)
        .collect::<Result<Vec<_>>>()?;
    let mut reservations: Vec<_> = decoded
        .iter()
        .map(|(row, reserver)| (row.outpoint, *reserver))
        .collect();
    let utxos = decoded.into_iter().map(|(row, _)| row).collect();
    let mut transaction_history = Vec::new();
    for value in root.array("transaction_history")? {
        let mut row = Object::new(value)?;
        let txid = row.id("txid")?;
        let chain_point = decode_point(row.take("chain_point")?)?;
        let incoming_sat = row.u64("incoming_sat")?;
        let outgoing_sat = row.u64("outgoing_sat")?;
        let fee_sat = row.nullable("fee_sat", decode_uint)?;
        row.finish()?;
        transaction_history.push(TransactionRecord {
            txid,
            chain_point,
            incoming_sat,
            outgoing_sat,
            fee_sat,
        });
    }
    let mut undo = Vec::new();
    for value in root.array("block_undo")? {
        let mut row = Object::new(value)?;
        let block = decode_point(row.take("block")?)?;
        let created_outpoints = row
            .array("created_outpoints")?
            .into_iter()
            .map(decode_outpoint)
            .collect::<Result<Vec<_>>>()?;
        let decoded = row
            .array("spent_utxos")?
            .into_iter()
            .map(decode_utxo)
            .collect::<Result<Vec<_>>>()?;
        reservations.extend(
            decoded
                .iter()
                .map(|(row, reserver)| (row.outpoint, *reserver)),
        );
        let spent_utxos = decoded.into_iter().map(|(row, _)| row).collect();
        let operation_observations = row
            .array("operation_observations")?
            .into_iter()
            .map(|value| {
                let mut observation = Object::new(value)?;
                let operation_id = observation.id("operation_id")?;
                let confirmation = decode_prior_tuple(observation.take("previous_confirmation")?)?;
                let conflict = decode_prior_tuple(observation.take("previous_conflict")?)?;
                let prior = match (confirmation, conflict) {
                    (None, None) => None,
                    (Some((point, transaction_id)), None) => Some(PriorObservation::Confirmed {
                        point,
                        transaction_id,
                    }),
                    (None, Some((point, transaction_id))) => Some(PriorObservation::Conflicted {
                        point,
                        transaction_id,
                    }),
                    (Some(_), Some(_)) => return Err(()),
                };
                observation.finish()?;
                Ok(crate::wallet_scan::OperationObservation {
                    operation_id,
                    prior,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        row.finish()?;
        undo.push(Undo {
            block,
            created_outpoints,
            spent_utxos,
            operation_observations,
        });
    }
    let scan = ScanState {
        start,
        selected_tip,
        chipnet_activation_height,
        scan_tip,
        utxos,
        transaction_history,
        undo,
        receipts,
        ownership: None,
    };
    if complete != scan.complete() {
        return Err(());
    }
    scan.validate_structural(profile).map_err(|_| ())?;
    Ok(DecodedScan {
        scan,
        observation,
        availability,
        reservations,
    })
}

fn validate_scan_paths(
    scan: &ScanState,
    receive: &bip32::Key,
    change: &bip32::Key,
    receive_next: u32,
    change_next: u32,
) -> Result<()> {
    if scan.receipts.as_ref().is_some_and(|book| {
        book.rows.values().any(|row| {
            row.child_index
                >= match row.chain {
                    DerivationChain::Receive => receive_next,
                    DerivationChain::Change => change_next,
                }
        })
    }) {
        return Err(());
    }
    let mut scripts = BTreeMap::new();
    for row in scan
        .utxos
        .iter()
        .chain(scan.undo.iter().flat_map(|undo| &undo.spent_utxos))
    {
        let (branch, frontier) = match row.chain {
            DerivationChain::Receive => (receive, receive_next),
            DerivationChain::Change => (change, change_next),
        };
        if row.child_index >= frontier || row.child_index >= bip32::EXHAUSTED {
            return Err(());
        }
        let expected = if let Some(script) = scripts.get(&(row.chain, row.child_index)) {
            *script
        } else {
            let public = branch.child(row.child_index).map_err(|_| ())?.public_key();
            let script = cashaddr::p2pkh_script(&cashaddr::hash160(&public));
            scripts.insert((row.chain, row.child_index), script);
            script
        };
        let (token, locking) = block::decode_output_script(&row.script).map_err(|_| ())?;
        if locking != expected
            || token.is_some() != (row.asset_kind == AssetKind::TokenBearing)
            || (row.coinbase && token.is_some())
        {
            return Err(());
        }
    }
    Ok(())
}

pub(crate) struct Recovery {
    pub account: [u8; 16],
    pub seed: bip32::Seed,
    pub receive_next: u32,
    pub receive_watch_next: Option<u32>,
    pub change_next: u32,
    pub change_watch_next: Option<u32>,
    pub default_policy: Policy,
    pub policy_revision: u64,
    pub frontiers_complete: bool,
    pub source_sequence: u64,
    pub source_hash: [u8; 32],
}
impl Drop for Recovery {
    fn drop(&mut self) {
        self.seed.clear();
    }
}
impl Recovery {
    pub(crate) fn receive_watch_end(&self) -> u32 {
        self.receive_watch_next.unwrap_or(self.receive_next)
    }

    pub(crate) fn change_watch_end(&self) -> u32 {
        self.change_watch_next.unwrap_or(self.change_next)
    }

    pub(crate) fn recovery_schema(&self) -> u32 {
        if self.receive_watch_next.is_some() {
            4
        } else if self.default_policy != Policy::Autonomous || self.policy_revision != 1 {
            3
        } else if self.change_watch_next.is_some() {
            2
        } else {
            1
        }
    }

    pub fn encode(&self, profile: Profile) -> Result<Vec<u8>> {
        if Policy::at_revision(self.policy_revision) != Some(self.default_policy) {
            return Err(());
        }
        let schema = self.recovery_schema();
        let receive_watch = (schema == 4).then(|| uint(self.receive_watch_end()));
        let change_watch = match schema {
            2 => Some(uint(self.change_watch_end())),
            3 | 4 => Some(self.change_watch_next.map_or(Value::Null, uint)),
            _ => None,
        };
        let mut rows = vec![("schema_version", Value::Number(schema.to_string()))];
        append_account_fields(
            &mut rows,
            profile,
            &self.account,
            &self.seed,
            (self.receive_next, receive_watch),
            (self.change_next, change_watch),
        );
        if schema >= 3 {
            rows.extend([
                ("default_policy", string(self.default_policy.as_str())),
                ("policy_revision", uint(self.policy_revision)),
            ]);
        }
        rows.extend([
            ("frontiers_complete", Value::Bool(self.frontiers_complete)),
            ("source_snapshot_sequence", uint(self.source_sequence)),
            ("source_snapshot_hash", hx(&self.source_hash)),
            ("authority_history_complete", Value::Bool(false)),
        ]);
        json::encode(&obj(rows), Limits::SNAPSHOT).map_err(|_| ())
    }
    pub fn decode(bytes: &[u8], header: &Header) -> Result<Self> {
        if header.kind != Kind::Recovery || !matches!(header.plaintext_schema, 1..=4) {
            return Err(());
        }
        let mut o = Object::new(json::parse(bytes, Limits::SNAPSHOT).map_err(|_| ())?)?;
        o.exact(
            "schema_version",
            Value::Number(header.plaintext_schema.to_string()),
        )?;
        let account = o.id("account_id")?;
        let seed = o.seed()?;
        if account == [0; 16] {
            return Err(());
        }
        o.exact("birthday", point(header.profile))?;
        let receive_next = o.u32("receive_next")?;
        let receive_watch_next = if header.plaintext_schema == 4 {
            Some(o.u32("receive_watch_next")?)
        } else {
            None
        };
        let change_next = o.u32("change_next")?;
        let change_watch_next = match header.plaintext_schema {
            1 => None,
            2 => Some(o.u32("change_watch_next")?),
            3 | 4 => o.nullable("change_watch_next", decode_u32)?,
            _ => return Err(()),
        };
        let (default_policy, policy_revision) = if header.plaintext_schema >= 3 {
            let policy = Policy::try_from(o.text("default_policy")?.as_str())?;
            let revision = o.u64("policy_revision")?;
            if Policy::at_revision(revision) != Some(policy)
                || (header.plaintext_schema == 3 && policy == Policy::Autonomous && revision == 1)
            {
                return Err(());
            }
            (policy, revision)
        } else {
            (Policy::Autonomous, 1)
        };
        if !valid_frontier(receive_next, receive_watch_next)
            || !valid_frontier(change_next, change_watch_next)
        {
            return Err(());
        }
        let frontiers_complete = o.boolean("frontiers_complete")?;
        let source_sequence = o.u64("source_snapshot_sequence")?;
        let source_hash = o.id("source_snapshot_hash")?;
        o.exact("authority_history_complete", Value::Bool(false))?;
        o.finish()?;
        if source_sequence != header.sequence {
            return Err(());
        }
        seed.account(header.profile == Profile::Chipnet, false)
            .map_err(|_| ())?;
        Ok(Self {
            account,
            seed,
            receive_next,
            receive_watch_next,
            change_next,
            change_watch_next,
            default_policy,
            policy_revision,
            frontiers_complete,
            source_sequence,
            source_hash,
        })
    }
}

fn watch_value(watched: Option<u32>, include_null: bool) -> Option<Value> {
    watched.map(uint).or(include_null.then_some(Value::Null))
}

fn append_account_fields(
    rows: &mut Vec<(&'static str, Value)>,
    profile: Profile,
    account: &[u8; 16],
    seed: &bip32::Seed,
    (receive_next, receive_watch): (u32, Option<Value>),
    (change_next, change_watch): (u32, Option<Value>),
) {
    rows.extend([
        ("account_id", hx(account)),
        ("seed", hx(seed.bytes())),
        ("derivation_profile", string(seed.profile())),
        ("birthday", point(profile)),
        ("receive_next", uint(receive_next)),
    ]);
    if let bip32::Seed::Configured(configured) = seed {
        rows.push((
            "hd_account",
            obj([
                ("account_path", string(configured.path.to_string())),
                ("seed_passphrase", Value::Bool(configured.uses_passphrase)),
                ("bip39_seed", hx(&configured.derived)),
            ]),
        ));
    }
    if let bip32::Seed::Delegated(account) = seed {
        rows.push(("delegated_path", string(account.path.to_string())));
    }
    if let Some(watch) = receive_watch {
        rows.push(("receive_watch_next", watch));
    }
    rows.push(("change_next", uint(change_next)));
    if let Some(watch) = change_watch {
        rows.push(("change_watch_next", watch));
    }
}

fn valid_frontier(next: u32, watched: Option<u32>) -> bool {
    next <= bip32::EXHAUSTED && watched.is_none_or(|end| next <= end && end <= bip32::EXHAUSTED)
}

fn prior_tuple(point: ChainPoint, transaction_id: [u8; 32]) -> Value {
    obj([
        ("point", chain_point(point)),
        ("transaction_id", hx(&transaction_id)),
    ])
}
fn decode_prior_tuple(value: Value) -> Result<Option<(ChainPoint, [u8; 32])>> {
    if value == Value::Null {
        return Ok(None);
    }
    let mut row = Object::new(value)?;
    let point = decode_point(row.take("point")?)?;
    let transaction_id = row.id("transaction_id")?;
    row.finish()?;
    Ok(Some((point, transaction_id)))
}

struct Object(Vec<(String, Value)>);

fn decode_text(value: Value) -> Result<String> {
    match value {
        Value::String(text) => Ok(text),
        _ => Err(()),
    }
}

fn decode_id<const N: usize>(value: Value) -> Result<[u8; N]> {
    unhex(&decode_text(value)?)
}

fn decode_u32(value: Value) -> Result<u32> {
    decode_uint(value)?.try_into().map_err(|_| ())
}

fn decode_uint(value: Value) -> Result<u64> {
    let Value::String(s) = value else {
        return Err(());
    };
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(());
    }
    s.parse().map_err(|_| ())
}
impl Object {
    fn new(v: Value) -> Result<Self> {
        if let Value::Object(rows) = v {
            Ok(Self(rows))
        } else {
            Err(())
        }
    }
    fn take(&mut self, key: &str) -> Result<Value> {
        let i = self.0.iter().position(|(k, _)| k == key).ok_or(())?;
        Ok(self.0.remove(i).1)
    }
    fn nullable<T>(
        &mut self,
        key: &str,
        decode: impl FnOnce(Value) -> Result<T>,
    ) -> Result<Option<T>> {
        match self.take(key)? {
            Value::Null => Ok(None),
            value => decode(value).map(Some),
        }
    }
    fn nullable_id<const N: usize>(&mut self, key: &str) -> Result<Option<[u8; N]>> {
        self.nullable(key, decode_id)
    }
    fn network(&mut self, key: &str) -> Result<Profile> {
        match self.take(key)? {
            Value::Number(code) if code == "1" => Ok(Profile::Mainnet),
            Value::Number(code) if code == "2" => Ok(Profile::Chipnet),
            _ => Err(()),
        }
    }
    fn finish(self) -> Result<()> {
        if self.0.is_empty() { Ok(()) } else { Err(()) }
    }
    fn exact(&mut self, key: &str, expected: Value) -> Result<()> {
        if equivalent(&self.take(key)?, &expected) {
            Ok(())
        } else {
            Err(())
        }
    }
    fn text(&mut self, key: &str) -> Result<String> {
        decode_text(self.take(key)?)
    }
    fn id<const N: usize>(&mut self, key: &str) -> Result<[u8; N]> {
        decode_id(self.take(key)?)
    }
    fn seed(&mut self) -> Result<bip32::Seed> {
        let profile = self.text("derivation_profile")?;
        if profile == bip32::DELEGATED_PROFILE {
            let path_text = self.text("delegated_path")?;
            let path: bip32::AccountPath = path_text.parse().map_err(|_| ())?;
            if path.to_string() != path_text {
                return Err(());
            }
            let mut text = self.text("seed")?.into_bytes();
            let material = std::str::from_utf8(&text).map_err(|_| ()).and_then(unhex);
            text.fill(0);
            let material = Secret::from_bytes(material?);
            let account =
                bip32::DelegatedAccount::new(path, material.as_bytes()).map_err(|_| ())?;
            return Ok(bip32::Seed::Delegated(Box::new(account)));
        }
        if profile != bip32::CONFIGURED_PROFILE {
            return bip32::Seed::from_profile(&profile, self.id("seed")?).ok_or(());
        }
        let mut material = Object::new(self.take("hd_account")?)?;
        let path_text = material.text("account_path")?;
        let path: bip32::AccountPath = path_text.parse().map_err(|_| ())?;
        if path.to_string() != path_text {
            return Err(());
        }
        let uses_passphrase = material.boolean("seed_passphrase")?;
        let mut text = self.text("seed")?.into_bytes();
        let entropy = std::str::from_utf8(&text).map_err(|_| ()).and_then(|hex| {
            let mut bytes = Secret::from_bytes([0; 32]);
            let buffer = bytes.as_mut_bytes().get_mut(..hex.len() / 2).ok_or(())?;
            unhex_into(hex, buffer)?;
            crate::bip39::Entropy::from_slice(buffer)
        });
        text.fill(0);
        let entropy = entropy?;
        let mut derived_text = material.text("bip39_seed")?.into_bytes();
        let derived = std::str::from_utf8(&derived_text)
            .map_err(|_| ())
            .and_then(unhex);
        derived_text.fill(0);
        let derived = Secret::from_bytes(derived?);
        material.finish()?;
        Ok(bip32::Seed::Configured(Box::new(bip32::ConfiguredSeed {
            entropy,
            path,
            uses_passphrase,
            derived: *derived.as_bytes(),
        })))
    }
    fn u64(&mut self, key: &str) -> Result<u64> {
        decode_uint(self.take(key)?)
    }
    fn u32(&mut self, key: &str) -> Result<u32> {
        decode_u32(self.take(key)?)
    }
    fn boolean(&mut self, key: &str) -> Result<bool> {
        if let Value::Bool(b) = self.take(key)? {
            Ok(b)
        } else {
            Err(())
        }
    }
    fn array(&mut self, key: &str) -> Result<Vec<Value>> {
        if let Value::Array(a) = self.take(key)? {
            Ok(a)
        } else {
            Err(())
        }
    }
}

fn equivalent(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter().all(|(k, v)| {
                    b.iter()
                        .find(|(key, _)| key == k)
                        .is_some_and(|(_, other)| equivalent(v, other))
                })
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| equivalent(x, y))
        }
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn sample() -> (State, Header) {
        let line = include_str!("../tests/fixtures/custody-envelope-v1.tsv")
            .lines()
            .find(|s| s.starts_with("mainnet-snapshot\t"))
            .unwrap();
        let c: Vec<_> = line.split_ascii_whitespace().collect();
        let mut header = Header::parse(&bytes(c[11]), Profile::Mainnet, Kind::Snapshot).unwrap();
        let state = State::decode(&bytes(c[10]), &header).unwrap();
        header.plaintext_schema = 2;
        (state, header)
    }
    fn add_allocation(state: &mut State, index: u32) {
        let (public, script) = if index == 0 {
            (
                "02639c3528b682137e6f955a0b53424bfc34d962767409117423ce05e9167754af",
                "76a914cd5895f02d29d6a777ade8f21f1213344a5cef4788ac",
            )
        } else {
            (
                "03c1256390b51d9c980a24b79920cc3b8f5db836158e803448259853340239ac60",
                "76a9140421fb6da4ee8dd58d55fdd77b0013fb1d25cc5e88ac",
            )
        };
        use crate::authority::{BindingResult, Operation, OperationDetail, RequestBinding};
        let id = [index as u8 + 1; 16];
        let operation_id = [index as u8 + 10; 16];
        let request_key = [index as u8 + 20; 32];
        let canonical_payload =
            crate::authority::account_payload(&state.account, state.profile).to_vec();
        let digest = crate::authority::binding_digest(
            &state.wallet_id,
            &[0; 16],
            EffectTag::Receive,
            &request_key,
            1,
            &canonical_payload,
        )
        .unwrap();
        state.allocations.push(Allocation {
            id,
            chain: DerivationChain::Receive,
            index,
            public_key: unhex(public).unwrap(),
            script: unhex(script).unwrap(),
            binding_digest: digest,
        });
        state.authority.operations.push(Operation {
            operation_id,
            origin_principal_id: [0; 16],
            origin_grant_id: None,
            origin_credential_generation: 1,
            origin_recovery_generation: state.generation,
            account_id: state.account,
            request_binding_digest: digest,
            detail: OperationDetail::Receive {
                allocation_id: id,
                published_at_utc: 1790790309,
            },
        });
        state.authority.request_bindings.push(RequestBinding {
            principal_id: [0; 16],
            effect_tag: EffectTag::Receive,
            request_key,
            request_format: 1,
            canonical_payload,
            payload_digest: digest,
            result: BindingResult::Operation { operation_id },
        });
    }
    fn reverse_objects(v: &mut Value) {
        match v {
            Value::Object(rows) => {
                rows.reverse();
                for (_, v) in rows {
                    reverse_objects(v);
                }
            }
            Value::Array(rows) => {
                for v in rows {
                    reverse_objects(v);
                }
            }
            _ => {}
        }
    }
    fn field<'a>(value: &'a mut Value, key: &str) -> &'a mut Value {
        let Value::Object(rows) = value else {
            panic!("expected object")
        };
        &mut rows.iter_mut().find(|(k, _)| k == key).unwrap().1
    }
    fn row(value: &mut Value, index: usize) -> &mut Value {
        let Value::Array(rows) = value else {
            panic!("expected array")
        };
        &mut rows[index]
    }

    #[test]
    fn paired_snapshot_replays_runner_prefix_and_opens_owner_in_its_own_lane() {
        let (mut runner, mut header) = sample();
        let (mut owner, _) = sample();
        add_allocation(&mut runner, 0);
        add_allocation(&mut runner, 1);
        let plan = AllocationPlan::new(
            BranchPlan::new(1, 8).unwrap(),
            BranchPlan::new(0, 7).unwrap(),
        )
        .unwrap();
        for (state, role, receive_next, change_next) in [
            (&mut runner, Role::Runner, 3, 0),
            (&mut owner, Role::Owner, 2, 1),
        ] {
            state.pairing = PairedAllocation::new(plan, role, [0x4d; 32]);
            state.receive_watch_next = Some(8);
            state.change_watch_next = Some(7);
            state.receive_next = receive_next;
            state.change_next = change_next;
            header.plaintext_schema = 10;
            let encoded = state.encode().unwrap();
            let restored = State::decode(&encoded, &header).unwrap();
            assert_eq!(restored.pairing, state.pairing);
            assert_eq!(restored.encode().unwrap(), encoded);
            assert_eq!(
                (restored.receive_next, restored.change_next),
                (receive_next, change_next)
            );
            let value = json::parse(&encoded, Limits::SNAPSHOT).unwrap();
            let wrapper = fixture_support::field(&value, "paired_allocation").unwrap();
            assert_eq!(
                fixture_support::field(wrapper, "snapshot_schema"),
                Ok(&Value::Number("4".into()))
            );
        }

        // Index 1 is a real derivation with a valid retained operation. A
        // putative runner with cutover zero may issue only 0, 2, 4, and so on.
        let mut invalid = json::parse(&runner.encode().unwrap(), Limits::SNAPSHOT).unwrap();
        *field(field(&mut invalid, "wallet"), "receive_next") = uint(2u32);
        let pairing = field(&mut invalid, "paired_allocation");
        *field(field(pairing, "receive"), "cutover") = uint(0u32);
        assert!(
            State::decode(&json::encode(&invalid, Limits::SNAPSHOT).unwrap(), &header).is_err()
        );

        // A new owner must never import an otherwise valid legacy allocation.
        add_allocation(&mut owner, 0);
        assert!(State::decode(&owner.encode().unwrap(), &header).is_err());
    }

    #[test]
    fn paired_snapshot_wrapper_is_closed_and_requires_both_complete_watch_ends() {
        let (mut state, mut header) = sample();
        let plan = AllocationPlan::new(
            BranchPlan::new(0, 8).unwrap(),
            BranchPlan::new(0, 7).unwrap(),
        )
        .unwrap();
        state.pairing = PairedAllocation::new(plan, Role::Runner, [0x4d; 32]);
        state.receive_watch_next = Some(8);
        state.change_watch_next = Some(7);
        header.plaintext_schema = 10;
        let encoded = state.encode().unwrap();
        assert!(State::decode(&encoded, &header).is_ok());

        for (key, replacement) in [
            ("snapshot_schema", Value::Number("10".into())),
            ("snapshot_schema", Value::Number("4.0".into())),
            ("transcript_digest", hx(&[0; 32])),
            ("role", string("other")),
        ] {
            let mut value = json::parse(&encoded, Limits::SNAPSHOT).unwrap();
            *field(field(&mut value, "paired_allocation"), key) = replacement;
            assert!(
                State::decode(&json::encode(&value, Limits::SNAPSHOT).unwrap(), &header).is_err()
            );
        }
        for (key, replacement) in [
            ("receive_watch_next", uint(9u32)),
            ("change_watch_next", uint(6u32)),
            ("recovery_state", string("restricted")),
            ("discovery_complete", Value::Bool(false)),
            ("authority_history_complete", Value::Bool(false)),
        ] {
            let mut value = json::parse(&encoded, Limits::SNAPSHOT).unwrap();
            *field(field(&mut value, "wallet"), key) = replacement;
            assert!(
                State::decode(&json::encode(&value, Limits::SNAPSHOT).unwrap(), &header).is_err()
            );
        }
        let mut value = json::parse(&encoded, Limits::SNAPSHOT).unwrap();
        let Value::Object(rows) = field(&mut value, "paired_allocation") else {
            unreachable!();
        };
        rows.push(("unknown".into(), Value::Null));
        assert!(State::decode(&json::encode(&value, Limits::SNAPSHOT).unwrap(), &header).is_err());

        let mut legacy = header.clone();
        legacy.plaintext_schema = 4;
        let mut value = json::parse(&encoded, Limits::SNAPSHOT).unwrap();
        *field(&mut value, "schema_version") = Value::Number("4".into());
        assert!(State::decode(&json::encode(&value, Limits::SNAPSHOT).unwrap(), &legacy).is_err());
        state.pairing = None;
        let unpaired = state.encode().unwrap();
        assert!(State::decode(&unpaired, &legacy).is_ok());
        assert!(State::decode(&unpaired, &header).is_err());
    }

    #[test]
    fn chipnet_scan_start_round_trips_with_and_without_receipt_history() {
        let line = include_str!("../tests/fixtures/custody-envelope-v1.tsv")
            .lines()
            .find(|line| line.starts_with("chipnet-snapshot\t"))
            .unwrap();
        let columns: Vec<_> = line.split_ascii_whitespace().collect();
        let mut header =
            Header::parse(&bytes(columns[11]), Profile::Chipnet, Kind::Snapshot).unwrap();
        let mut state = State::decode(&bytes(columns[10]), &header).unwrap();
        assert_eq!(state.scan.start, ScanStart::Checkpoint);
        assert_eq!(state.snapshot_schema(), 2);

        header.plaintext_schema = 8;
        state.scan.start = ScanStart::Pending;
        let pending = state.encode().unwrap();
        assert_eq!(
            State::decode(&pending, &header).unwrap().scan.start,
            ScanStart::Pending
        );

        let mut bad = json::parse(&pending, Limits::SNAPSHOT).unwrap();
        *field(field(&mut bad, "wallet"), "recovery_state") = string("restricted");
        assert!(State::decode(&json::encode(&bad, Limits::SNAPSHOT).unwrap(), &header).is_err());

        let first = ChainPoint {
            height: state.scan.selected_tip.height + 1,
            hash: [17; 32],
        };
        state.scan.selected_tip = first;
        state.scan.start = ScanStart::Bound {
            original: first,
            first,
        };
        assert!(state.scan.enable_receipts());
        let bound = state.encode().unwrap();
        let restored = State::decode(&bound, &header).unwrap();
        assert_eq!(
            restored.scan.start,
            ScanStart::Bound {
                original: first,
                first
            }
        );
        assert!(restored.scan.receipts.is_some());
        assert_eq!(restored.encode().unwrap(), bound);

        let mut bad = json::parse(&bound, Limits::SNAPSHOT).unwrap();
        *field(field(&mut bad, "body_scan_start"), "snapshot_schema") = Value::Number("2".into());
        assert!(State::decode(&json::encode(&bad, Limits::SNAPSHOT).unwrap(), &header).is_err());

        let issued = include_bytes!("../tests/fixtures/authority-chipnet-plaintext-v1.json");
        header.sequence = 9;
        header.plaintext_schema = 2;
        assert_eq!(State::decode(issued, &header).unwrap().receive_next, 3);
        let mut issued = json::parse(issued, Limits::SNAPSHOT).unwrap();
        *field(&mut issued, "schema_version") = Value::Number("8".into());
        let Value::Object(fields) = &mut issued else {
            unreachable!();
        };
        fields.push((
            "body_scan_start".into(),
            obj([
                ("snapshot_schema", Value::Number("2".into())),
                ("state", string("pending")),
            ]),
        ));
        header.plaintext_schema = 8;
        let issued_pending = json::encode(&issued, Limits::SNAPSHOT).unwrap();
        assert!(State::decode(&issued_pending, &header).is_err());
    }

    #[test]
    fn independent_observation_states_are_closed_and_do_not_encode_live_proof() {
        let mut cases = 0;
        for line in include_str!("../tests/fixtures/freshness-custody-envelope-v1.tsv")
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let columns: Vec<_> = line.split('\t').collect();
            let plaintext = bytes(columns[10]);
            let header =
                Header::parse(&bytes(columns[11]), Profile::Mainnet, Kind::Snapshot).unwrap();
            let state = State::decode(&plaintext, &header).unwrap();
            assert_eq!(state.encode().unwrap(), plaintext);
            if state.availability == Availability::Current {
                assert_eq!(state.observation.unwrap().observed_utc, 1_794_000_000);
                let original = json::parse(&plaintext, Limits::SNAPSHOT).unwrap();
                for case in 0..7 {
                    let mut invalid = original.clone();
                    let view = field(&mut invalid, "chain_view");
                    match case {
                        0 => *field(view, "last_peer_observation") = Value::Null,
                        1 => {
                            *field(field(view, "last_peer_observation"), "observed_utc") =
                                uint(state.last_effect + 1)
                        }
                        2 => {
                            *field(field(view, "last_peer_observation"), "observed_utc") =
                                string("01794000000")
                        }
                        3 => {
                            *field(field(field(view, "last_peer_observation"), "tip"), "hash") =
                                hx(&[0; 32])
                        }
                        4 => *field(view, "availability") = string("ready"),
                        5 => {
                            let Value::Object(rows) = field(view, "last_peer_observation") else {
                                unreachable!()
                            };
                            rows.push(("proof".into(), Value::Null));
                        }
                        _ => *field(view, "scan_complete") = Value::Bool(false),
                    }
                    assert!(
                        State::decode(&json::encode(&invalid, Limits::SNAPSHOT).unwrap(), &header)
                            .is_err(),
                        "malformed observation case {case}"
                    );
                }
                let mut historical = state.clone();
                historical.availability = Availability::Unavailable;
                historical.observation.as_mut().unwrap().tip = ChainPoint {
                    height: state.profile.checkpoint_height() + 1,
                    hash: [0x55; 32],
                };
                assert!(State::decode(&historical.encode().unwrap(), &header).is_ok());
            } else {
                assert_eq!(state.last_effect, u64::MAX);
                assert!(state.observation.is_none());
            }
            cases += 1;
        }
        assert_eq!(cases, 2);
    }
    #[test]
    fn independent_schema2_state_binds_header_paths_tokens_and_closed_records() {
        let line = include_str!("../tests/fixtures/schema2-custody-envelope-v1.tsv")
            .lines()
            .find(|line| !line.is_empty() && !line.starts_with('#'))
            .unwrap();
        let columns: Vec<_> = line.split_ascii_whitespace().collect();
        assert_eq!(columns.len(), 13);
        let plaintext = bytes(columns[10]);
        let header = Header::parse(&bytes(columns[11]), Profile::Mainnet, Kind::Snapshot).unwrap();
        assert_eq!(header.plaintext_schema, 2);
        let state = State::decode(&plaintext, &header).unwrap();
        assert_eq!(state.encode().unwrap(), plaintext);
        assert_eq!(state.scan.utxos.len(), 2);
        assert_eq!(state.scan.utxos[0].amount_sat, 100_000);
        assert_eq!(state.scan.utxos[1].amount_sat, 800);
        assert_eq!(state.scan.utxos[1].asset_kind, AssetKind::TokenBearing);
        assert_eq!(state.scan.transaction_history[0].incoming_sat, 100_800);
        let mut old_header = header.clone();
        old_header.plaintext_schema = 1;
        assert!(State::decode(&plaintext, &old_header).is_err());
        let original = json::parse(&plaintext, Limits::SNAPSHOT).unwrap();
        for case in 0..15 {
            let mut invalid = original.clone();
            match case {
                0 => *field(&mut invalid, "schema_version") = Value::Number("1".into()),
                1 | 2 => {
                    *field(row(field(&mut invalid, "utxos"), 0), "amount_sat") = if case == 1 {
                        string("0100000")
                    } else {
                        Value::Number("100000".into())
                    };
                }
                3 => {
                    let Value::String(script) =
                        field(row(field(&mut invalid, "utxos"), 0), "script_hex")
                    else {
                        unreachable!()
                    };
                    *script = script.to_ascii_uppercase();
                }
                4 => {
                    *field(row(field(&mut invalid, "utxos"), 1), "script_hex") = string("ef22");
                }
                5 => {
                    *field(row(field(&mut invalid, "utxos"), 1), "asset_kind") = string("plainBCH");
                }
                6 => {
                    *field(row(field(&mut invalid, "utxos"), 0), "child_index") = uint(1u64);
                }
                7 => {
                    let Value::String(script) =
                        field(row(field(&mut invalid, "utxos"), 0), "script_hex")
                    else {
                        unreachable!()
                    };
                    script.replace_range(6..8, "00");
                }
                8 => {
                    *field(
                        row(field(&mut invalid, "utxos"), 0),
                        "reserving_operation_id",
                    ) = hx(&[1; 16]);
                }
                9 => {
                    *field(
                        row(field(&mut invalid, "block_undo"), 0),
                        "operation_observations",
                    ) = Value::Array(vec![Value::Null]);
                }
                10 => {
                    let Value::Object(fields) = row(field(&mut invalid, "transaction_history"), 0)
                    else {
                        unreachable!()
                    };
                    fields.push(("unknown".into(), Value::Null));
                }
                11 => {
                    *field(field(&mut invalid, "chain_view"), "scan_complete") = Value::Bool(false);
                }
                12 => {
                    *field(field(&mut invalid, "chain_view"), "availability") = string("current");
                }
                13 => *field(&mut invalid, "block_undo") = empty(),
                _ => {
                    *field(row(field(&mut invalid, "utxos"), 1), "coinbase") = Value::Bool(true);
                }
            }
            assert!(
                State::decode(&json::encode(&invalid, Limits::SNAPSHOT).unwrap(), &header).is_err(),
                "schema2 malformed case {case}"
            );
        }
        let mut null_output = state.clone();
        for coin in &mut null_output.scan.utxos {
            coin.outpoint.txid = [0; 32];
            if coin.outpoint.index == 0 {
                coin.outpoint.index = u32::MAX;
            }
        }
        null_output.scan.utxos.sort_by_key(|coin| coin.outpoint);
        for point in &mut null_output.scan.undo[0].created_outpoints {
            point.txid = [0; 32];
            if point.index == 0 {
                point.index = u32::MAX;
            }
        }
        null_output.scan.undo[0].created_outpoints.sort();
        null_output.scan.transaction_history[0].txid = [0; 32];
        assert!(State::decode(&null_output.encode().unwrap(), &header).is_err());
        // A hypothetical later spend makes the token row undo-only. The
        // decoder must still validate its derivation and full script.
        let mut spent = state;
        let token = spent.scan.utxos.remove(1);
        let later = ChainPoint {
            height: token.creation_point.height + 1,
            hash: [0x55; 32],
        };
        spent.scan.selected_tip = later;
        spent.scan.scan_tip = Some(later);
        spent.scan.transaction_history.insert(
            0,
            TransactionRecord {
                txid: [0x55; 32],
                chain_point: later,
                incoming_sat: 0,
                outgoing_sat: 800,
                fee_sat: None,
            },
        );
        spent.scan.undo.push(Undo {
            block: later,
            created_outpoints: Vec::new(),
            spent_utxos: vec![token],
            operation_observations: Vec::new(),
        });
        assert!(State::decode(&spent.encode().unwrap(), &header).is_ok());
        spent.scan.undo[1].spent_utxos[0].child_index = 1;
        assert!(State::decode(&spent.encode().unwrap(), &header).is_err());
        spent.scan.undo[1].spent_utxos[0].child_index = 0;
        spent.scan.undo[1].spent_utxos[0].asset_kind = AssetKind::PlainBch;
        assert!(State::decode(&spent.encode().unwrap(), &header).is_err());
    }
    #[test]
    fn closed_state_validates_complete_history_and_all_cross_record_bindings() {
        let (mut state, header) = sample();
        state.receive_next = 2;
        add_allocation(&mut state, 0);
        add_allocation(&mut state, 1);
        let complete = state.encode().unwrap();
        assert!(State::decode(&complete, &header).is_ok());
        let mut reordered = json::parse(&complete, Limits::SNAPSHOT).unwrap();
        reverse_objects(&mut reordered);
        assert!(
            State::decode(
                &json::encode(&reordered, Limits::SNAPSHOT).unwrap(),
                &header
            )
            .is_ok()
        );
        for key in ["request_bindings", "operations", "address_allocations"] {
            let mut unordered = json::parse(&complete, Limits::SNAPSHOT).unwrap();
            let Value::Object(rows) = &mut unordered else {
                unreachable!()
            };
            let Value::Array(records) = &mut rows.iter_mut().find(|(k, _)| k == key).unwrap().1
            else {
                unreachable!()
            };
            records.reverse();
            assert!(
                State::decode(
                    &json::encode(&unordered, Limits::SNAPSHOT).unwrap(),
                    &header
                )
                .is_err(),
                "unordered {key}"
            );
        }
        let mut missing = state.clone();
        missing.allocations.remove(0);
        assert!(State::decode(&missing.encode().unwrap(), &header).is_err());
        // Restriction gates admission; it cannot waive a complete-history claim.
        missing.restricted = true;
        assert!(State::decode(&missing.encode().unwrap(), &header).is_err());
        let mut complete_restricted = state.clone();
        complete_restricted.restricted = true;
        assert!(State::decode(&complete_restricted.encode().unwrap(), &header).is_ok());
        complete_restricted.discovery_complete = false;
        assert!(State::decode(&complete_restricted.encode().unwrap(), &header).is_err());
        for mutate in [0, 1, 2, 3] {
            let mut bad = state.clone();
            match mutate {
                0 => bad.allocations[0].public_key[1] ^= 1,
                1 => bad.allocations[0].script[4] ^= 1,
                2 => {
                    bad.authority.request_bindings[1].request_key =
                        bad.authority.request_bindings[0].request_key
                }
                _ => bad.receive_next = 1,
            }
            assert!(State::decode(&bad.encode().unwrap(), &header).is_err());
        }
        let mut unknown = json::parse(&complete, Limits::SNAPSHOT).unwrap();
        if let Value::Object(rows) = &mut unknown {
            rows.push(("unknown".into(), Value::Null));
        }
        assert!(
            State::decode(&json::encode(&unknown, Limits::SNAPSHOT).unwrap(), &header).is_err()
        );
        let duplicate =
            String::from_utf8(complete)
                .unwrap()
                .replacen("{", "{\"schema_version\":1,", 1);
        assert!(State::decode(duplicate.as_bytes(), &header).is_err());
        let mut restricted = state.clone();
        restricted.restricted = true;
        restricted.authority_complete = false;
        restricted.allocations.clear();
        restricted.authority = AuthorityState::default();
        assert!(State::decode(&restricted.encode().unwrap(), &header).is_ok());
        restricted.restricted = false;
        assert!(State::decode(&restricted.encode().unwrap(), &header).is_err());
        restricted.restricted = true;
        restricted.receive_next = bip32::EXHAUSTED;
        restricted.change_next = bip32::EXHAUSTED;
        // Empty referenced state does not require deriving the retained ranges.
        assert!(State::decode(&restricted.encode().unwrap(), &header).is_ok());
    }
    #[test]
    fn restore_schema_binds_activation_without_rewriting_prior_authority() {
        use crate::authority::{BindingResult, RequestBinding};
        let (mut state, mut header) = sample();
        let legacy = state.encode().unwrap();
        assert_eq!(state.snapshot_schema(), 2);

        // A real first owner-policy transition preserves the legacy initial
        // policy in schema 6, including the existing complete-history check.
        let policy = vec![1, 0, 0, 0, 0, 0, 0, 0, 1];
        let policy_key = [0x23; 32];
        state.authority.request_bindings.push(RequestBinding {
            principal_id: [0; 16],
            effect_tag: EffectTag::SetPaymentPolicy,
            request_key: policy_key,
            request_format: 1,
            payload_digest: crate::authority::binding_digest(
                &state.wallet_id,
                &[0; 16],
                EffectTag::SetPaymentPolicy,
                &policy_key,
                1,
                &policy,
            )
            .unwrap(),
            canonical_payload: policy,
            result: BindingResult::Acknowledged {
                target_id: None,
                resulting_revision: Some(2),
            },
        });
        state.default_policy = Policy::ApprovalRequired;
        state.policy_revision = 2;
        state.restricted = true;
        state.restore = Some(RestoreContext {
            point: [0x31; 32],
            instance: [0x41; 16],
            activation: None,
        });
        state.sequence += 1;
        header.sequence = state.sequence;
        header.plaintext_schema = 6;

        let pending = state.encode().unwrap();
        let decoded = State::decode(&pending, &header).unwrap();
        assert_eq!(decoded.restore, state.restore);
        assert!(!decoded.authority.approval_at_creation);
        assert_eq!(decoded.encode().unwrap(), pending);
        assert!(State::decode(&legacy, &header).is_err());

        let mut invalid = json::parse(&pending, Limits::SNAPSHOT).unwrap();
        *field(field(&mut invalid, "wallet"), "recovery_state") = string("enabled");
        assert!(
            State::decode(&json::encode(&invalid, Limits::SNAPSHOT).unwrap(), &header).is_err()
        );
        let mut invalid = json::parse(&pending, Limits::SNAPSHOT).unwrap();
        *field(field(&mut invalid, "restore"), "approval_at_creation") = Value::Bool(true);
        assert!(
            State::decode(&json::encode(&invalid, Limits::SNAPSHOT).unwrap(), &header).is_err()
        );

        let base_commitment = [0x52; 32];
        let commitment = state.restore.unwrap().bind_commitment(base_commitment);
        let request_key = [0x62; 32];
        let mut payload = state.generation.to_vec();
        payload.extend_from_slice(&commitment);
        state.sequence += 1;
        header.sequence = state.sequence;
        state.restore.as_mut().unwrap().activation = Some(RestoreActivation {
            request_key,
            commitment,
            base_commitment,
        });
        state.restricted = false;
        state.authority.request_bindings.push(RequestBinding {
            principal_id: [0; 16],
            effect_tag: EffectTag::EnableWallet,
            request_key,
            request_format: 1,
            payload_digest: crate::authority::binding_digest(
                &state.wallet_id,
                &[0; 16],
                EffectTag::EnableWallet,
                &request_key,
                1,
                &payload,
            )
            .unwrap(),
            canonical_payload: payload,
            result: BindingResult::Acknowledged {
                target_id: None,
                resulting_revision: Some(state.sequence),
            },
        });
        let active = state.encode().unwrap();
        assert_eq!(
            State::decode(&active, &header).unwrap().encode().unwrap(),
            active
        );
        for member in [
            "point",
            "instance",
            "request_key",
            "commitment",
            "base_commitment",
        ] {
            let mut invalid = json::parse(&active, Limits::SNAPSHOT).unwrap();
            let restore = field(&mut invalid, "restore");
            let parent = if matches!(member, "point" | "instance") {
                restore
            } else {
                field(restore, "activation")
            };
            *field(parent, member) = if member == "instance" {
                hx(&[0x44; 16])
            } else {
                hx(&[0x44; 32])
            };
            assert!(
                State::decode(&json::encode(&invalid, Limits::SNAPSHOT).unwrap(), &header).is_err(),
                "{member}"
            );
        }
        let mut no_receipt = json::parse(&active, Limits::SNAPSHOT).unwrap();
        let Value::Array(bindings) = field(&mut no_receipt, "request_bindings") else {
            unreachable!();
        };
        bindings.pop();
        assert!(
            State::decode(
                &json::encode(&no_receipt, Limits::SNAPSHOT).unwrap(),
                &header
            )
            .is_err()
        );

        // Continuing ordinary publications does not downgrade the envelope.
        state.sequence += 1;
        header.sequence = state.sequence;
        assert_eq!(state.snapshot_schema(), 6);
        assert!(State::decode(&state.encode().unwrap(), &header).is_ok());
    }

    #[test]
    fn request_digest_matches_frozen_protocol_input() {
        assert_eq!(
            hex(&crate::authority::binding_digest(
                &std::array::from_fn(|i| i as u8),
                &std::array::from_fn(|i| (i + 32) as u8),
                EffectTag::Receive,
                &std::array::from_fn(|i| (i + 160) as u8),
                1,
                &crate::authority::account_payload(
                    &std::array::from_fn(|i| (i + 16) as u8),
                    Profile::Mainnet
                )
            )
            .unwrap()),
            "1313cbc2f84ab24bfca4986d7231ef7e31222e1fcbdb41d9dc1872ea427945e4"
        );
    }
}
