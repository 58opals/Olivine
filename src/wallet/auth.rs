//! Keyless, instance-bound authentication evidence for the owner authority.
//! Endpoint factories select the role; caller metadata cannot mint a session.

use std::{
    fmt,
    time::{Duration, Instant},
};

use super::*;
use crate::{
    authority::{IntegrationStatus, MacKey},
    hmac::HmacSha256,
    runtime_clock::ClockMonitor,
};

const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const TRANSCRIPT_BYTES: usize = 179;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthRole {
    Owner,
    Integration,
}
impl AuthRole {
    fn byte(self) -> u8 {
        match self {
            Self::Owner => 0,
            Self::Integration => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntegrationHello {
    pub principal_id: [u8; 16],
    pub credential_generation: u64,
    pub client_nonce: [u8; 32],
}

/// Public challenge data, never a reusable session token or a MAC key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub role: AuthRole,
    pub profile: Profile,
    pub wallet_id: [u8; 16],
    pub recovery_generation: [u8; 16],
    pub principal_id: [u8; 16],
    pub credential_generation: u64,
    pub runtime_epoch: [u8; 32],
    pub client_nonce: [u8; 32],
    pub server_nonce: [u8; 32],
    pub server_proof: [u8; 32],
}

impl Challenge {
    /// Pure client-side MAC answering. Expected context is checked by the
    /// first-party wire helper; this creates no session or time evidence.
    pub(crate) fn client_proof_after_server_check(&self, key: &[u8; 32]) -> Result<[u8; 32]> {
        if !equal(&self.server_proof, &proof(key, b"server\0", self)) {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(proof(key, b"client\0", self))
    }
}

/// A connection's sole attempt, started before reading its hello.
pub struct AuthAttempt {
    role: AuthRole,
    epoch: [u8; 32],
    context: u64,
    profile: Profile,
    window: AuthWindow,
}

#[derive(Clone, Copy)]
struct AuthWindow {
    started: Instant,
    deadline: Instant,
}

impl AuthWindow {
    fn contains(self, now: Instant) -> bool {
        self.started <= now && now < self.deadline
    }
}

/// Consumed by the completion method on either success or failure.
pub struct PendingChallenge {
    attempt: AuthAttempt,
    binding: Binding,
    challenge: Challenge,
}
impl PendingChallenge {
    pub fn challenge(&self) -> &Challenge {
        &self.challenge
    }

    fn verify_at(
        self,
        current: Binding,
        key: &[u8; 32],
        response: &[u8; 32],
        now: Instant,
    ) -> Result<Binding> {
        if self.binding != current
            || !self.attempt.window.contains(now)
            || !equal(&proof(key, b"client\0", &self.challenge), response)
        {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(current)
    }
}

pub struct OwnerSession {
    binding: Binding,
}
/// Captured only by a live owner command after validation. Unlike a keyless
/// run target this binds the admitted sender to that actual owner lifecycle.
#[derive(Clone, Copy)]
pub(super) struct OwnerCapture {
    binding: Binding,
}
pub struct IntegrationSession {
    binding: Binding,
}
impl IntegrationSession {
    pub(super) fn principal_id(&self) -> [u8; 16] {
        self.binding.principal_id
    }
    pub(super) fn credential_generation(&self) -> u64 {
        self.binding.credential_generation
    }
}

macro_rules! opaque_debug {
    ($($kind:ident),+ $(,)?) => {$ (
        impl fmt::Debug for $kind {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(concat!(stringify!($kind), "(..)")) }
        }
    )+};
}
opaque_debug!(
    AuthAttempt,
    PendingChallenge,
    OwnerSession,
    IntegrationSession,
    RuntimeContext
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Binding {
    role: AuthRole,
    epoch: [u8; 32],
    context: u64,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    principal_id: [u8; 16],
    credential_generation: u64,
    owner_commitment: Option<[u8; 32]>,
}

/// Keyless instance/lifecycle evidence, not an authentication or readiness token.
#[derive(Clone)]
pub(crate) struct RuntimeContext {
    epoch: [u8; 32],
    context: u64,
    profile: Profile,
}

impl RuntimeContext {
    pub(super) fn subscription_scope(&self, principal: [u8; 16], generation: u64) -> [u8; 32] {
        let mut digest = crate::hash::Sha256::new();
        digest.update(b"olivine/incoming-receipts/subscription/v1\0");
        digest.update(&self.epoch);
        digest.update(&self.context.to_be_bytes());
        digest.update(&principal);
        digest.update(&generation.to_be_bytes());
        digest.finalize()
    }
}

pub(super) struct Authentication {
    epoch: Option<[u8; 32]>,
    context: Option<u64>,
}
impl Default for Authentication {
    fn default() -> Self {
        Self {
            epoch: None,
            context: Some(0),
        }
    }
}
impl Authentication {
    pub(super) fn invalidate(&mut self) {
        self.context = self.context.and_then(|context| context.checked_add(1));
    }
    fn ensure_epoch(&mut self, entropy: &mut dyn Entropy) -> Result<[u8; 32]> {
        self.context.ok_or(Error::AuthorityUnavailable)?;
        if self.epoch.is_none() {
            self.epoch = Some(unavailable(random::<32>(entropy))?.0);
        }
        Ok(self.epoch.expect("initialized runtime epoch"))
    }
    fn matches(&self, epoch: &[u8; 32], context: u64) -> bool {
        self.epoch.as_ref() == Some(epoch) && self.context == Some(context)
    }
}

fn equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b)
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}
fn unavailable<T>(result: Result<T>) -> Result<T> {
    result.map_err(|_| Error::AuthorityUnavailable)
}

fn transcript(challenge: &Challenge) -> [u8; TRANSCRIPT_BYTES] {
    let mut bytes = [0; TRANSCRIPT_BYTES];
    let mut offset = 0;
    for field in [
        b"OLIVINE-LOCAL-AUTH-V1\0".as_slice(),
        &[challenge.role.byte()],
        &match challenge.profile {
            Profile::Mainnet => 1u32,
            Profile::Chipnet => 2u32,
        }
        .to_le_bytes(),
        &challenge.wallet_id,
        &challenge.recovery_generation,
        &challenge.principal_id,
        &challenge.credential_generation.to_le_bytes(),
        &challenge.runtime_epoch,
        &challenge.client_nonce,
        &challenge.server_nonce,
    ] {
        bytes[offset..offset + field.len()].copy_from_slice(field);
        offset += field.len();
    }
    bytes
}
fn proof(key: &[u8; 32], direction: &[u8], challenge: &Challenge) -> [u8; 32] {
    let mut mac = HmacSha256::new(key);
    mac.update(direction);
    mac.update(&transcript(challenge));
    mac.finalize()
}

impl AuthAttempt {
    fn check(&self, wallet: &Wallet, role: AuthRole, now: Instant) -> Result<()> {
        if self.role != role
            || self.profile != wallet.profile
            || !wallet.authentication.matches(&self.epoch, self.context)
            || !self.window.contains(now)
        {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(())
    }
}
fn owner_key(wallet: &Wallet) -> Result<Secret<32>> {
    unavailable(current_owner_key(wallet))
}
fn current_owner_key(wallet: &Wallet) -> Result<Secret<32>> {
    wallet.current_bytes()?;
    let key = bootstrap(&wallet.directory)?;
    if let Some(unlocked) = &wallet.unlocked
        && !equal(
            &wallet_state::owner_commitment(&key.0),
            &unlocked.state.owner_commitment,
        )
    {
        return Err(Error::OwnerMismatch);
    }
    Ok(key)
}

/// Unmasked current source check for the owning runtime. Protocol factories
/// intentionally retain their generic unavailable verdict above.
pub(super) fn runtime_commitment(wallet: &Wallet) -> Result<[u8; 32]> {
    current_owner_key(wallet).map(|key| wallet_state::owner_commitment(&key.0))
}

/// The particular post-transition response only. This is never returned as an
/// owner session, and it retains no key or permission to execute another call.
pub(crate) struct ControlStamp {
    admitted: Binding,
    after: RuntimeContext,
    snapshot: [u8; 32],
}
pub(super) fn control_stamp(wallet: &mut Wallet, owner: &OwnerSession) -> Result<ControlStamp> {
    let key = current_owner_key(wallet)?;
    if owner.binding.role != AuthRole::Owner
        || owner.binding.profile != wallet.profile
        || owner.binding.owner_commitment != Some(wallet_state::owner_commitment(&key.0))
        || wallet.authentication.epoch != Some(owner.binding.epoch)
    {
        return Err(Error::AuthorityUnavailable);
    }
    Ok(ControlStamp {
        admitted: owner.binding,
        after: wallet.capture_runtime_context()?,
        snapshot: wallet.disk_hash,
    })
}
pub(super) fn check_control_stamp(
    wallet: &Wallet,
    owner: &OwnerSession,
    stamp: &ControlStamp,
) -> Result<()> {
    let key = current_owner_key(wallet)?;
    wallet.validate_runtime_context(&stamp.after)?;
    if owner.binding != stamp.admitted
        || wallet.disk_hash != stamp.snapshot
        || stamp.admitted.owner_commitment != Some(wallet_state::owner_commitment(&key.0))
    {
        return Err(Error::AuthorityUnavailable);
    }
    Ok(())
}

pub(super) fn check_pending(
    wallet: &mut Wallet,
    pending: &PendingChallenge,
    store: Option<&ChainStore>,
    now: Option<&Sample>,
    entropy: &mut dyn Entropy,
) -> Result<()> {
    let role = pending.challenge.role;
    pending.attempt.check(wallet, role, Instant::now())?;
    match role {
        AuthRole::Owner => {
            let key = owner_key(wallet)?;
            if pending.binding != owner_binding(wallet, &key.0)? {
                return Err(Error::AuthorityUnavailable);
            }
        }
        AuthRole::Integration => {
            let now = now.ok_or(Error::AuthorityUnavailable)?;
            let store = store.ok_or(Error::AuthorityUnavailable)?;
            wallet.maintain_expiry_with(now, entropy, ordinary_publish)?;
            validate_integration_binding(wallet, store, &pending.binding, now, 0)?;
        }
    }
    pending.attempt.check(wallet, role, Instant::now())
}
fn owner_binding(wallet: &Wallet, key: &[u8; 32]) -> Result<Binding> {
    owner_binding_commitment(wallet, wallet_state::owner_commitment(key))
}
fn owner_binding_commitment(wallet: &Wallet, commitment: [u8; 32]) -> Result<Binding> {
    let (wallet_id, recovery_generation) = wallet
        .unlocked
        .as_ref()
        .map_or(([0; 16], [0; 16]), |unlocked| {
            (unlocked.state.wallet_id, unlocked.state.generation)
        });
    Ok(Binding {
        role: AuthRole::Owner,
        epoch: wallet
            .authentication
            .epoch
            .ok_or(Error::AuthorityUnavailable)?,
        context: wallet
            .authentication
            .context
            .ok_or(Error::AuthorityUnavailable)?,
        profile: wallet.profile,
        wallet_id,
        recovery_generation,
        principal_id: [0; 16],
        credential_generation: 1,
        owner_commitment: Some(commitment),
    })
}
fn integration_binding(wallet: &Wallet, principal: [u8; 16], generation: u64) -> Result<Binding> {
    let unlocked = unavailable(wallet.authority())?;
    Ok(Binding {
        role: AuthRole::Integration,
        epoch: wallet
            .authentication
            .epoch
            .ok_or(Error::AuthorityUnavailable)?,
        context: wallet
            .authentication
            .context
            .ok_or(Error::AuthorityUnavailable)?,
        profile: wallet.profile,
        wallet_id: unlocked.state.wallet_id,
        recovery_generation: unlocked.state.generation,
        principal_id: principal,
        credential_generation: generation,
        owner_commitment: None,
    })
}
fn make_challenge(
    attempt: AuthAttempt,
    binding: Binding,
    client_nonce: [u8; 32],
    server_nonce: [u8; 32],
    key: &[u8; 32],
) -> PendingChallenge {
    let mut challenge = Challenge {
        role: binding.role,
        profile: binding.profile,
        wallet_id: binding.wallet_id,
        recovery_generation: binding.recovery_generation,
        principal_id: binding.principal_id,
        credential_generation: binding.credential_generation,
        runtime_epoch: binding.epoch,
        client_nonce,
        server_nonce,
        server_proof: [0; 32],
    };
    challenge.server_proof = proof(key, b"server\0", &challenge);
    PendingChallenge {
        attempt,
        binding,
        challenge,
    }
}

pub(super) fn validate_owner(wallet: &Wallet, session: &OwnerSession) -> Result<()> {
    unavailable(wallet.authority())?;
    let key = owner_key(wallet)?;
    if session.binding != owner_binding(wallet, &key.0)? {
        return Err(Error::AuthorityUnavailable);
    }
    Ok(())
}

pub(super) fn capture_owner(wallet: &Wallet, session: &OwnerSession) -> Result<OwnerCapture> {
    validate_owner(wallet, session)?;
    Ok(OwnerCapture {
        binding: session.binding,
    })
}

/// The runtime has checked the actual sources before accepting `now`. Final
/// sender currentness uses only the admitted binding and current memory.
pub(super) fn validate_owner_capture(
    wallet: &Wallet,
    capture: &OwnerCapture,
    now: &Sample,
) -> Result<()> {
    unavailable(wallet.authority())?;
    if capture.binding.role != AuthRole::Owner {
        return Err(Error::AuthorityUnavailable);
    }
    current_binding_time(wallet, &capture.binding, Some(now))
}

/// Fixed incoming process controls, not a general owner permission object.
#[allow(
    dead_code,
    reason = "internal prerequisite for the later concrete dispatcher"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnerControl {
    Status,
    Unlock,
    Lock,
    Shutdown,
}

#[allow(
    dead_code,
    reason = "internal prerequisite for the later concrete dispatcher"
)]
pub(crate) fn validate_owner_control(
    wallet: &Wallet,
    session: &OwnerSession,
    control: OwnerControl,
) -> Result<()> {
    if !wallet.is_locked() {
        return validate_owner(wallet, session);
    }
    if !matches!(
        control,
        OwnerControl::Status | OwnerControl::Unlock | OwnerControl::Shutdown
    ) {
        return Err(Error::AuthorityUnavailable);
    }
    let key = owner_key(wallet)?;
    if session.binding != owner_binding(wallet, &key.0)? {
        return Err(Error::AuthorityUnavailable);
    }
    Ok(())
}

/// Pure current-source barrier; authentication never repairs or downloads.
pub(super) fn validate_sources(wallet: &Wallet, store: &ChainStore) -> Result<()> {
    unavailable(wallet.current_bytes())?;
    store
        .verify_current()
        .map_err(|_| Error::AuthorityUnavailable)?;
    let state = &unavailable(wallet.authority())?.state;
    let chain = store.chain();
    let selected = chain.selected_tip();
    if chain.profile() != state.profile
        || state.scan.selected_tip
            != (ChainPoint {
                height: selected.height,
                hash: selected.hash,
            })
    {
        return Err(Error::AuthorityUnavailable);
    }
    let path = chain.selected_path();
    for point in state
        .scan
        .scan_tip
        .into_iter()
        .chain(state.scan.undo.iter().map(|row| row.block))
    {
        let offset = point
            .height
            .checked_sub(state.profile.checkpoint_height())
            .ok_or(Error::AuthorityUnavailable)? as usize;
        if path.get(offset) != Some(&point.hash)
            || chain
                .tip(&point.hash)
                .is_none_or(|tip| tip.height != point.height)
        {
            return Err(Error::AuthorityUnavailable);
        }
    }
    Ok(())
}

pub(super) fn validate_integration(
    wallet: &Wallet,
    store: &ChainStore,
    session: &IntegrationSession,
    now: &Sample,
    capabilities: u32,
) -> Result<()> {
    validate_integration_binding(wallet, store, &session.binding, now, capabilities)
}

// The descriptor owner has just verified the external sources. These final
// handoff checks do no IO or publication, so the accepted time is not made stale
// by repeating a source scan after it was sampled.
pub(super) fn current_session_time(
    wallet: &Wallet,
    actor: ReadSession<'_>,
    now: Option<&Sample>,
) -> Result<()> {
    match actor {
        ReadSession::Owner(owner) => current_binding_time(wallet, &owner.binding, now),
        ReadSession::Integration(session) => current_binding_time(wallet, &session.binding, now),
    }
}
pub(super) fn current_pending_time(
    wallet: &Wallet,
    pending: &PendingChallenge,
    now: Option<&Sample>,
) -> Result<()> {
    pending
        .attempt
        .check(wallet, pending.challenge.role, Instant::now())?;
    current_binding_time(wallet, &pending.binding, now)
}
fn current_binding_time(wallet: &Wallet, binding: &Binding, now: Option<&Sample>) -> Result<()> {
    unavailable(wallet.available())?;
    match binding.role {
        AuthRole::Owner => {
            let commitment = binding
                .owner_commitment
                .ok_or(Error::AuthorityUnavailable)?;
            if *binding != owner_binding_commitment(wallet, commitment)?
                || wallet
                    .unlocked
                    .as_ref()
                    .is_some_and(|unlocked| unlocked.state.owner_commitment != commitment)
            {
                return Err(Error::AuthorityUnavailable);
            }
            Ok(())
        }
        AuthRole::Integration => {
            if *binding
                != integration_binding(wallet, binding.principal_id, binding.credential_generation)?
            {
                return Err(Error::AuthorityUnavailable);
            }
            validate_current_integration(
                &wallet.authority()?.state,
                binding.principal_id,
                binding.credential_generation,
                now.ok_or(Error::AuthorityUnavailable)?,
                0,
            )
        }
    }
}
fn validate_integration_binding(
    wallet: &Wallet,
    store: &ChainStore,
    binding: &Binding,
    now: &Sample,
    capabilities: u32,
) -> Result<()> {
    validate_sources(wallet, store)?;
    if *binding != integration_binding(wallet, binding.principal_id, binding.credential_generation)?
    {
        return Err(Error::AuthorityUnavailable);
    }
    validate_current_integration(
        &unavailable(wallet.authority())?.state,
        binding.principal_id,
        binding.credential_generation,
        now,
        capabilities,
    )
}

/// Current stored eligibility shared by runtime sessions and retained work.
/// The callers own source/lifecycle or operation-provenance checks; this pure
/// helper never loads a key, repairs state, samples time or grants a role.
pub(super) fn validate_current_integration(
    state: &State,
    principal: [u8; 16],
    expected_generation: u64,
    now: &Sample,
    capabilities: u32,
) -> Result<()> {
    if state.restricted
        || !state.authority_complete
        || !state.discovery_complete
        || now.utc() < state.last_effect
    {
        return Err(Error::AuthorityUnavailable);
    }
    let grant = current_integration_grant(state, principal, expected_generation, capabilities)?;
    if grant.expires_at.is_some_and(|expires| now.utc() >= expires) {
        return Err(Error::AuthorityUnavailable);
    }
    Ok(())
}

pub(in crate::wallet) fn current_integration_grant(
    state: &State,
    principal: [u8; 16],
    expected_generation: u64,
    capabilities: u32,
) -> Result<&crate::authority::Grant> {
    if capabilities & !63 != 0 {
        return Err(Error::AuthorityUnavailable);
    }
    let integration = state
        .authority
        .find_integration(&principal)
        .ok_or(Error::AuthorityUnavailable)?;
    let grant = state
        .authority
        .grants
        .iter()
        .find(|row| row.grant_id == integration.integration_id)
        .ok_or(Error::AuthorityUnavailable)?;
    if integration.status != IntegrationStatus::Active
        || integration.mac_key.is_none()
        || integration.credential_generation != expected_generation
        || integration.recovery_generation != state.generation
        || grant.integration_id != integration.integration_id
        || grant.account_id != state.account
        || grant.network != state.profile
        || grant.recovery_generation != state.generation
        || grant.expired
        || grant.revoked
        || grant.capabilities & capabilities != capabilities
    {
        return Err(Error::AuthorityUnavailable);
    }
    Ok(grant)
}

/// Existing-session safety admission only. It creates no authentication or
/// spending authority and deliberately does not require a healthy clock.
pub(super) fn validate_cancellation(
    wallet: &Wallet,
    store: Option<&ChainStore>,
    actor: ReadSession<'_>,
    now: Option<&Sample>,
) -> Result<()> {
    match actor {
        ReadSession::Owner(owner) => validate_owner(wallet, owner)?,
        ReadSession::Integration(_) => {
            validate_sources(wallet, store.ok_or(Error::AuthorityUnavailable)?)?;
        }
    }
    validate_cancellation_time(wallet, actor, now)
}

/// Final safety predicate after the descriptor owner checked actual sources.
/// No filesystem IO, maintenance, session construction or clock sampling.
pub(super) fn validate_cancellation_time(
    wallet: &Wallet,
    actor: ReadSession<'_>,
    now: Option<&Sample>,
) -> Result<()> {
    unavailable(wallet.available())?;
    match actor {
        ReadSession::Owner(owner) => current_binding_time(wallet, &owner.binding, now),
        ReadSession::Integration(session) => {
            let binding = &session.binding;
            if *binding
                != integration_binding(wallet, binding.principal_id, binding.credential_generation)?
            {
                return Err(Error::AuthorityUnavailable);
            }
            let state = &wallet.authority()?.state;
            let grant = current_integration_grant(
                state,
                binding.principal_id,
                binding.credential_generation,
                32,
            )?;
            let lower_bound = now.map_or(state.last_effect, |sample| {
                state.last_effect.max(sample.utc())
            });
            if grant.expires_at.is_some_and(|expiry| expiry <= lower_bound) {
                return Err(Error::AuthorityUnavailable);
            }
            Ok(())
        }
    }
}
fn integration_key<'a>(wallet: &'a Wallet, principal: &[u8; 16]) -> Result<&'a MacKey> {
    wallet
        .authority()?
        .state
        .authority
        .find_integration(principal)
        .and_then(|row| row.mac_key.as_ref())
        .ok_or(Error::AuthorityUnavailable)
}
fn sample(wallet: &Wallet, clock: &mut ClockMonitor) -> Result<Sample> {
    let floor = unavailable(wallet.effect_floor())?;
    clock.sample(floor).map_err(|_| Error::AuthorityUnavailable)
}

impl Wallet {
    pub(crate) fn capture_runtime_context(&mut self) -> Result<RuntimeContext> {
        self.capture_runtime_context_with(&mut OsEntropy)
    }
    pub(super) fn capture_runtime_context_with(
        &mut self,
        entropy: &mut dyn Entropy,
    ) -> Result<RuntimeContext> {
        unavailable(self.available())?;
        let epoch = self.authentication.ensure_epoch(entropy)?;
        Ok(RuntimeContext {
            epoch,
            context: self
                .authentication
                .context
                .ok_or(Error::AuthorityUnavailable)?,
            profile: self.profile,
        })
    }
    pub(crate) fn validate_runtime_context(&self, context: &RuntimeContext) -> Result<()> {
        unavailable(self.available())?;
        if context.profile != self.profile
            || !self.authentication.matches(&context.epoch, context.context)
        {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(())
    }

    pub fn owner_auth_attempt(&mut self) -> Result<AuthAttempt> {
        self.auth_attempt_with(AuthRole::Owner, &mut OsEntropy, Instant::now())
    }

    pub(crate) fn local_owner_session(&mut self) -> Result<OwnerSession> {
        let key = owner_key(self)?;
        let attempt = self.owner_auth_attempt()?;
        let pending = self.owner_challenge(attempt, fresh_client_nonce()?)?;
        let response = pending
            .challenge()
            .client_proof_after_server_check(&key.0)?;
        self.authenticate_owner(pending, response)
    }
    pub fn integration_auth_attempt(&mut self) -> Result<AuthAttempt> {
        self.auth_attempt_with(AuthRole::Integration, &mut OsEntropy, Instant::now())
    }
    pub(super) fn auth_attempt_with(
        &mut self,
        role: AuthRole,
        entropy: &mut dyn Entropy,
        started: Instant,
    ) -> Result<AuthAttempt> {
        let deadline = started
            .checked_add(AUTH_TIMEOUT)
            .ok_or(Error::AuthorityUnavailable)?;
        self.auth_attempt_in(role, entropy, AuthWindow { started, deadline })
    }
    /// Keep the original connection's authentication deadline across wallet checks.
    pub(crate) fn runtime_auth_attempt_before(
        &mut self,
        role: AuthRole,
        deadline: Instant,
    ) -> Result<AuthAttempt> {
        let started = Instant::now();
        if started >= deadline {
            return Err(Error::AuthorityUnavailable);
        }
        self.auth_attempt_in(role, &mut OsEntropy, AuthWindow { started, deadline })
    }
    fn auth_attempt_in(
        &mut self,
        role: AuthRole,
        entropy: &mut dyn Entropy,
        window: AuthWindow,
    ) -> Result<AuthAttempt> {
        unavailable(self.available())?;
        let context = self
            .authentication
            .context
            .ok_or(Error::AuthorityUnavailable)?;
        let epoch = self.authentication.ensure_epoch(entropy)?;
        let attempt = AuthAttempt {
            role,
            epoch,
            context,
            profile: self.profile,
            window,
        };
        attempt.check(self, role, Instant::now())?;
        Ok(attempt)
    }
    pub fn owner_challenge(
        &mut self,
        attempt: AuthAttempt,
        client_nonce: [u8; 32],
    ) -> Result<PendingChallenge> {
        self.owner_challenge_with(attempt, client_nonce, &mut OsEntropy)
    }
    pub(super) fn owner_challenge_with(
        &mut self,
        attempt: AuthAttempt,
        client_nonce: [u8; 32],
        entropy: &mut dyn Entropy,
    ) -> Result<PendingChallenge> {
        attempt.check(self, AuthRole::Owner, Instant::now())?;
        let key = owner_key(self)?;
        let binding = owner_binding(self, &key.0)?;
        let nonce = unavailable(random::<32>(entropy))?.0;
        attempt.check(self, AuthRole::Owner, Instant::now())?;
        let pending = make_challenge(attempt, binding, client_nonce, nonce, &key.0);
        pending
            .attempt
            .check(self, AuthRole::Owner, Instant::now())?;
        Ok(pending)
    }
    pub fn authenticate_owner(
        &mut self,
        pending: PendingChallenge,
        client_proof: [u8; 32],
    ) -> Result<OwnerSession> {
        pending
            .attempt
            .check(self, AuthRole::Owner, Instant::now())?;
        let key = owner_key(self)?;
        let current = owner_binding(self, &key.0)?;
        let window = pending.attempt.window;
        let binding = pending.verify_at(current, &key.0, &client_proof, Instant::now())?;
        let latest = owner_key(self)?;
        if binding != owner_binding(self, &latest.0)? || !window.contains(Instant::now()) {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(OwnerSession { binding })
    }
    pub fn integration_challenge(
        &mut self,
        attempt: AuthAttempt,
        store: &ChainStore,
        hello: IntegrationHello,
        clock: &mut ClockMonitor,
    ) -> Result<PendingChallenge> {
        let now = sample(self, clock)?;
        let pending = self.integration_challenge_with(
            attempt,
            store,
            hello,
            &now,
            &mut OsEntropy,
            ordinary_publish,
        )?;
        let latest = sample(self, clock)?;
        self.disclose_challenge_with(pending, store, &latest, &mut OsEntropy, ordinary_publish)
    }
    pub(super) fn disclose_challenge_with(
        &mut self,
        pending: PendingChallenge,
        store: &ChainStore,
        now: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<PendingChallenge> {
        pending
            .attempt
            .check(self, AuthRole::Integration, Instant::now())?;
        unavailable(self.maintain_expiry_with(now, entropy, publish))?;
        validate_integration_binding(self, store, &pending.binding, now, 0)?;
        pending
            .attempt
            .check(self, AuthRole::Integration, Instant::now())?;
        Ok(pending)
    }
    pub(super) fn integration_challenge_with(
        &mut self,
        attempt: AuthAttempt,
        store: &ChainStore,
        hello: IntegrationHello,
        now: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<PendingChallenge> {
        attempt.check(self, AuthRole::Integration, Instant::now())?;
        unavailable(self.maintain_expiry_with(now, entropy, publish))?;
        let binding = integration_binding(self, hello.principal_id, hello.credential_generation)?;
        validate_integration_binding(self, store, &binding, now, 0)?;
        let nonce = unavailable(random::<32>(entropy))?.0;
        let pending = make_challenge(
            attempt,
            binding,
            hello.client_nonce,
            nonce,
            integration_key(self, &hello.principal_id)?.as_bytes(),
        );
        validate_integration_binding(self, store, &binding, now, 0)?;
        pending
            .attempt
            .check(self, AuthRole::Integration, Instant::now())?;
        Ok(pending)
    }
    pub fn authenticate_integration(
        &mut self,
        pending: PendingChallenge,
        client_proof: [u8; 32],
        store: &ChainStore,
        clock: &mut ClockMonitor,
    ) -> Result<IntegrationSession> {
        let window = pending.attempt.window;
        let now = sample(self, clock)?;
        let session = self.authenticate_integration_with(
            pending,
            client_proof,
            store,
            &now,
            &mut OsEntropy,
            ordinary_publish,
        )?;
        let latest = sample(self, clock)?;
        unavailable(self.maintain_expiry_with(&latest, &mut OsEntropy, ordinary_publish))?;
        validate_integration(self, store, &session, &latest, 0)?;
        if !window.contains(Instant::now()) {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(session)
    }
    pub(super) fn authenticate_integration_with(
        &mut self,
        pending: PendingChallenge,
        client_proof: [u8; 32],
        store: &ChainStore,
        now: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<IntegrationSession> {
        pending
            .attempt
            .check(self, AuthRole::Integration, Instant::now())?;
        unavailable(self.maintain_expiry_with(now, entropy, publish))?;
        validate_integration_binding(self, store, &pending.binding, now, 0)?;
        let current = integration_binding(
            self,
            pending.binding.principal_id,
            pending.binding.credential_generation,
        )?;
        let principal_id = pending.binding.principal_id;
        let window = pending.attempt.window;
        let binding = pending.verify_at(
            current,
            integration_key(self, &principal_id)?.as_bytes(),
            &client_proof,
            Instant::now(),
        )?;
        validate_integration_binding(self, store, &binding, now, 0)?;
        if !window.contains(Instant::now()) {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(IntegrationSession { binding })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTEXTS: &str = include_str!("../../tests/fixtures/auth-context-v1.tsv");

    fn hex(text: &str) -> Vec<u8> {
        let (pairs, tail) = text.as_bytes().as_chunks::<2>();
        assert!(tail.is_empty());
        pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }
    fn row(id: &str) -> Vec<&'static str> {
        CONTEXTS
            .lines()
            .skip(1)
            .find(|line| line.split('\t').next() == Some(id))
            .unwrap()
            .split('\t')
            .collect()
    }
    fn challenge(row: &[&str]) -> Challenge {
        Challenge {
            role: match row[2] {
                "0" => AuthRole::Owner,
                "1" => AuthRole::Integration,
                _ => panic!("unknown fixture role"),
            },
            profile: match row[3] {
                "1" => Profile::Mainnet,
                "2" => Profile::Chipnet,
                _ => panic!("unknown fixture network"),
            },
            wallet_id: hex(row[4]).try_into().unwrap(),
            recovery_generation: hex(row[5]).try_into().unwrap(),
            principal_id: hex(row[6]).try_into().unwrap(),
            credential_generation: row[7].parse().unwrap(),
            runtime_epoch: hex(row[8]).try_into().unwrap(),
            client_nonce: hex(row[9]).try_into().unwrap(),
            server_nonce: hex(row[10]).try_into().unwrap(),
            server_proof: hex(row[12]).try_into().unwrap(),
        }
    }
    fn binding(challenge: &Challenge) -> Binding {
        Binding {
            role: challenge.role,
            epoch: challenge.runtime_epoch,
            context: 1,
            profile: challenge.profile,
            wallet_id: challenge.wallet_id,
            recovery_generation: challenge.recovery_generation,
            principal_id: challenge.principal_id,
            credential_generation: challenge.credential_generation,
            owner_commitment: None,
        }
    }

    #[test]
    fn frozen_transcripts_and_direction_proofs_match_independent_literals() {
        // Pure transcript vectors include deliberately ineligible role/context
        // combinations. Matching their bytes does not authorize a session.
        let mut count = 0;
        for line in CONTEXTS.lines().skip(1) {
            let row: Vec<_> = line.split('\t').collect();
            assert_eq!(row.len(), 14);
            let challenge = challenge(&row);
            let key = hex(row[1]).try_into().unwrap();
            assert_eq!(
                transcript(&challenge).as_slice(),
                hex(row[11]),
                "{}",
                row[0]
            );
            assert_eq!(
                proof(&key, b"server\0", &challenge).as_slice(),
                hex(row[12]),
                "{} server",
                row[0]
            );
            assert_eq!(
                proof(&key, b"client\0", &challenge).as_slice(),
                hex(row[13]),
                "{} client",
                row[0]
            );
            count += 1;
        }
        assert_eq!(count, 15);
    }

    #[test]
    fn consumed_pending_evidence_obeys_frozen_deadline_context_and_proof_refusals() {
        let original = row("original-published-integration");
        let current = binding(&challenge(&original));
        let started = Instant::now();
        let mut count = 0;
        for line in include_str!("../../tests/fixtures/auth-attempt-v1.tsv")
            .lines()
            .skip(1)
        {
            let f: Vec<_> = line.split('\t').collect();
            assert_eq!(f.len(), 6);
            let changed = if f[2] == "none" {
                original.clone()
            } else {
                row(&format!("mutated-{}", f[2]))
            };
            let challenge = challenge(&changed);
            let key = hex(changed[1]).try_into().unwrap();
            let mut response: [u8; 32] = match f[3] {
                "client" | "original-client" | "flipped-client" => {
                    hex(original[13]).try_into().unwrap()
                }
                "server" => hex(original[12]).try_into().unwrap(),
                "zero" => [0; 32],
                _ => panic!("unknown fixture proof kind"),
            };
            if f[3] == "flipped-client" {
                response[0] ^= 1;
            }
            let attempt = AuthAttempt {
                role: challenge.role,
                epoch: challenge.runtime_epoch,
                context: 1,
                profile: challenge.profile,
                window: AuthWindow {
                    started,
                    deadline: started.checked_add(AUTH_TIMEOUT).unwrap(),
                },
            };
            let mut pending = Some(PendingChallenge {
                attempt,
                binding: binding(&challenge),
                challenge,
            });
            let now = started
                .checked_add(Duration::from_nanos(f[1].parse().unwrap()))
                .unwrap();
            let result = pending
                .take()
                .unwrap()
                .verify_at(current, &key, &response, now);
            assert_eq!(
                if result.is_ok() { "ok" } else { "unavailable" },
                f[4],
                "{}",
                f[0]
            );
            // Completion consumed the actual non-Clone pending value on both
            // paths. There is no value left to submit again; future adapters
            // must retain this single connection-owned slot, not recreate it.
            assert!(pending.is_none());
            assert_eq!(f[5], "unavailable");
            count += 1;
        }
        assert_eq!(count, 17);
    }

    #[test]
    fn consumed_pending_proof_uses_the_transport_deadline() {
        let original = row("original-published-integration");
        let challenge = challenge(&original);
        let current = binding(&challenge);
        let key = hex(original[1]).try_into().unwrap();
        let response = hex(original[13]).try_into().unwrap();
        let started = Instant::now();
        let early_deadline = started + Duration::from_secs(2);
        let later_deadline = started + Duration::from_secs(8);
        for (deadline, now, accepted) in [
            (later_deadline, started - Duration::from_nanos(1), false),
            (later_deadline, started + Duration::from_secs(6), true),
            (later_deadline, later_deadline, false),
            (early_deadline, started + Duration::from_secs(3), false),
        ] {
            let pending = PendingChallenge {
                attempt: AuthAttempt {
                    role: challenge.role,
                    epoch: challenge.runtime_epoch,
                    context: 1,
                    profile: challenge.profile,
                    window: AuthWindow { started, deadline },
                },
                binding: current,
                challenge: challenge.clone(),
            };
            assert_eq!(
                pending.verify_at(current, &key, &response, now).is_ok(),
                accepted
            );
        }
    }

    #[test]
    fn invalidation_keeps_epoch_and_fails_closed_at_context_exhaustion() {
        let mut authentication = Authentication {
            epoch: Some([7; 32]),
            context: Some(u64::MAX),
        };
        authentication.invalidate();
        assert_eq!(authentication.epoch, Some([7; 32]));
        assert_eq!(authentication.context, None);
        assert!(!authentication.matches(&[7; 32], u64::MAX));
        authentication.invalidate();
        assert_eq!(authentication.context, None);
    }
}

#[cfg(test)]
mod control_conformance;
