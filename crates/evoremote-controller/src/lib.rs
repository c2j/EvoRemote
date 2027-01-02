//! Durable controller skeleton for remote handoff.
//!
//! Invariants enforced here (see docs/03 and docs/04):
//! - Migrations are keyed by `(tenant_id, migration_id)`. A caller can only see
//!   or touch rows of its own tenant; a row of another tenant is reported
//!   exactly like a missing one, so there is no cross-tenant existence oracle.
//! - Portability gates are evaluated from controller-owned agent profiles and
//!   recorded verifications. Requests carry no evidence. `loadSession=true`
//!   alone never opens a handoff: the profile must also enable
//!   `resume_session` and every verifiable gate must be recorded for the exact
//!   agent id, version and target image digest.
//! - Every mutation is computed on a copy of the state, persisted atomically
//!   (write temp file, fsync, rename), and only then applied in memory. A failed
//!   write leaves memory and disk unchanged.
//! - Every phase change, including `commit` and `abort`, goes through
//!   [`Controller::transition`] and the protocol transition table. Rejected
//!   transitions are audited.
//! - Concurrency control is optimistic versioning: callers pass the
//!   `state_version` they read and the write is rejected if it changed. This is
//!   not content-addressed storage.
//! - Idempotency records are tenant scoped, checked before the portability
//!   gate, fingerprinted by the controller from the canonical request body,
//!   and expire after a retention window.
//! - One writer per data directory: `open` takes `flock(LOCK_EX | LOCK_NB)` on
//!   `owner.lock`, whose contents record the [`OwnerInfo`] of the holder. A
//!   second instance gets [`ControllerError::Conflict`] instead of overwriting
//!   confirmed writes, and a holder that dies releases the lock with its
//!   descriptor, so there is no takeover path left to race. A record written
//!   by a pre-flock instance is the one exception: it never held a kernel
//!   lock, so it is replaced only when its pid is provably dead. Temporary
//!   state files are written in a scratch directory private to the owner.
//!   This is a same-host guard, not cross-host fencing.
//! - A flock protects a descriptor, never a path name: an external `rm
//!   owner.lock` leaves the holder locking an orphan inode while a new instance
//!   creates and locks a fresh file, which is two owners again. Every persist
//!   therefore re-checks that `owner.lock` still names the file this controller
//!   locked and refuses to write otherwise
//!   ([`ControllerError::OwnerLockReplaced`]), latching into a needs-review
//!   state that only a fresh `open` clears. See docs/08.
//! - State, lock and scratch files are created owner-only (0600/0700 on Unix).
//! - The audit log keeps the newest [`DEFAULT_AUDIT_RETENTION_EVENTS`] events
//!   (configurable). Older events are dropped, not archived; `next_sequence`
//!   stays monotonic so trimming is visible as a gap. Production needs an
//!   append-only export before trimming.
//! - Known limit: `agent_id`/`agent_version` in a request are self-reported by
//!   the caller. The gate binds verifications to that pair, but nothing yet
//!   proves the connected agent is that pair. Binding profiles to an
//!   authenticated agent identity is P4 work (docs/03).
//!
//! The session portability adapter ([`session_portability`]) implements the
//! state-package obligations of docs/07 §PR#4: explicit path-reference
//! migration, import-side session-id/subpath safety, and hash-verified
//! artifact rebuild. See the module documentation for the exact contract.

use evoremote_protocol::{
    AgentId, AgentVersion, AuthenticatedPrincipal, CreateHandoffBody, IdempotencyKey, MigrationId,
    MigrationPhase, MigrationSnapshot, PortabilityGate, TenantId, UserId, valid_sha256,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const STATE_SCHEMA_VERSION: u32 = 2;
pub const DEFAULT_IDEMPOTENCY_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;
pub const DEFAULT_AUDIT_RETENTION_EVENTS: usize = 10_000;
pub const OWNER_LOCK_FILE: &str = "owner.lock";

pub mod session_portability;
pub mod reverse;
pub mod handback;
pub mod handback_coordinator;
pub mod registry;
pub mod package;
pub mod execution;
pub mod approval;
pub mod production;
pub mod profile;
pub mod daemon;

/// Persisted controller state. Private: callers can only change it through
/// the checked operations on [`Controller`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControllerState {
    schema_version: u32,
    incarnation: String,
    next_sequence: u64,
    profiles: Vec<AgentProfile>,
    #[serde(deserialize_with = "deserialize_migrations")]
    migrations: Vec<MigrationSnapshot>,
    idempotency: Vec<IdempotencyRecord>,
    audit: Vec<AuditEvent>,
}

/// `MigrationSnapshot` is serialize-only on the wire so clients can never
/// submit one. The controller reads its own state file through this private
/// mirror, which also rejects unknown fields.
#[allow(dead_code)]
#[derive(Deserialize)]
#[serde(remote = "MigrationSnapshot", deny_unknown_fields)]
struct StoredMigration {
    tenant_id: TenantId,
    task_id: evoremote_protocol::TaskId,
    execution_id: evoremote_protocol::ExecutionId,
    migration_id: MigrationId,
    phase: MigrationPhase,
    review_origin: Option<MigrationPhase>,
    owner: evoremote_protocol::ExecutionOwner,
    state_version: u64,
    manifest_digest: Option<String>,
    image_digest: String,
    current_attempt: Option<evoremote_protocol::AttemptId>,
}

fn deserialize_migrations<'de, D>(deserializer: D) -> Result<Vec<MigrationSnapshot>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct Row(#[serde(with = "StoredMigration")] MigrationSnapshot);
    Ok(Vec::<Row>::deserialize(deserializer)?
        .into_iter()
        .map(|row| row.0)
        .collect())
}

/// Controller-side portability profile for one agent id and version.
/// Verifications can only be added with [`Controller::record_verification`].
///
/// Limitation: profiles are looked up by the `agent_id`/`agent_version` the
/// request declares. The principal carries no agent identity, so a caller can
/// name any certified pair. Until profiles are keyed by an authenticated agent
/// identity (P4), a satisfied gate means "this declared pair was verified", not
/// "the running agent is that pair".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProfile {
    pub agent_id: AgentId,
    pub agent_version: AgentVersion,
    /// The provider declares ACP `loadSession`. Necessary, never sufficient.
    pub load_session_declared: bool,
    /// docs/04 keeps this `false` until the P0 experiment passes.
    pub resume_session: bool,
    verifications: Vec<Verification>,
}

impl AgentProfile {
    pub fn new(
        agent_id: AgentId,
        agent_version: AgentVersion,
        load_session_declared: bool,
        resume_session: bool,
    ) -> Self {
        Self {
            agent_id,
            agent_version,
            load_session_declared,
            resume_session,
            verifications: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Verification {
    image_digest: String,
    gate: PortabilityGate,
    recorded_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdempotencyRecord {
    tenant_id: TenantId,
    key: IdempotencyKey,
    /// Canonical JSON of the request body, computed by the controller. Compared
    /// byte for byte, so there is no hash-collision surface.
    request_fingerprint: String,
    migration_id: MigrationId,
    created_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Applied,
    Rejected(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub sequence: u64,
    pub tenant_id: TenantId,
    pub actor: UserId,
    pub migration_id: MigrationId,
    pub from: Option<MigrationPhase>,
    pub to: MigrationPhase,
    pub outcome: AuditOutcome,
    pub reason: String,
    pub occurred_at_unix_ms: u64,
}

/// Which protocol the writer of an `owner.lock` record used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockKind {
    /// Pre-flock record: the file itself was the lock, published with
    /// `O_EXCL` semantics. Nothing proves the writer is gone, so the recorded
    /// pid has to be probed before the record may be replaced.
    #[default]
    Legacy,
    /// The writer holds `flock(LOCK_EX)` on the file. The kernel lock, not the
    /// file, is the mutual exclusion, so a record left behind by a dead
    /// process is replaced without any liveness probe.
    Flock,
}

/// Contents of `owner.lock`. `owner_id` is random per open; the pid alone is
/// not an identity because pids are reused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerInfo {
    pub owner_id: String,
    pub pid: u32,
    pub started_at_unix_ms: u64,
    pub state_schema_version: u32,
    /// Absent in records written before the flock switch; those parse as
    /// [`LockKind::Legacy`].
    #[serde(default)]
    pub lock_kind: LockKind,
}

#[derive(Debug)]
pub enum ControllerError {
    Io(std::io::Error),
    Corrupt(String),
    /// Another live controller owns the data directory.
    Conflict {
        existing: OwnerInfo,
    },
    /// `owner.lock` exists but cannot be parsed. It is never taken over.
    OwnerLockUnreadable,
    /// `owner.lock` no longer names the file this controller locked: it was
    /// removed or replaced from outside. The lock we hold protects an orphan
    /// inode, so another instance may own the directory and its confirmed
    /// writes must not be overwritten. Recovery is a fresh `open`.
    OwnerLockReplaced,
    MigrationNotFound(MigrationId),
    MigrationExists(MigrationId),
    ActiveMigrationExists(MigrationId),
    IdempotencyConflict,
    PortabilityBlocked(Vec<PortabilityGate>),
    UnknownAgentProfile,
    InvalidVerification(PortabilityGate),
    InvalidImageDigest,
    /// Optimistic version check failed: the row changed since it was read.
    VersionConflict {
        expected: u64,
        actual: u64,
    },
    InvalidTransition {
        from: MigrationPhase,
        to: MigrationPhase,
    },
    NotAbortable(MigrationPhase),
    NotCommittable(MigrationPhase),
}

impl ControllerError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "io",
            Self::Corrupt(_) => "corrupt",
            Self::Conflict { .. } => "owner_conflict",
            Self::OwnerLockUnreadable => "owner_lock_unreadable",
            Self::OwnerLockReplaced => "owner_lock_replaced",
            Self::MigrationNotFound(_) => "migration_not_found",
            Self::MigrationExists(_) => "migration_exists",
            Self::ActiveMigrationExists(_) => "active_migration_exists",
            Self::IdempotencyConflict => "idempotency_conflict",
            Self::PortabilityBlocked(_) => "portability_blocked",
            Self::UnknownAgentProfile => "unknown_agent_profile",
            Self::InvalidVerification(_) => "invalid_verification",
            Self::InvalidImageDigest => "invalid_image_digest",
            Self::VersionConflict { .. } => "version_conflict",
            Self::InvalidTransition { .. } => "invalid_transition",
            Self::NotAbortable(_) => "not_abortable",
            Self::NotCommittable(_) => "not_committable",
        }
    }
}

impl std::fmt::Display for ControllerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "controller io: {error}"),
            Self::Corrupt(reason) => write!(f, "controller state corrupt: {reason}"),
            Self::Conflict { existing } => write!(
                f,
                "data directory already owned by pid {} (owner {}, started {})",
                existing.pid, existing.owner_id, existing.started_at_unix_ms
            ),
            Self::OwnerLockUnreadable => f.write_str("owner.lock exists but is unreadable"),
            Self::OwnerLockReplaced => f.write_str(
                "owner.lock was removed or replaced from outside; refusing to write",
            ),
            Self::MigrationNotFound(id) => write!(f, "migration {id} not found"),
            Self::MigrationExists(id) => write!(f, "migration {id} already exists"),
            Self::ActiveMigrationExists(id) => {
                write!(f, "execution already has active migration {id}")
            }
            Self::IdempotencyConflict => {
                f.write_str("idempotency key conflicts with a different request")
            }
            Self::PortabilityBlocked(gates) => {
                write!(f, "handoff blocked by portability gates {gates:?}")
            }
            Self::UnknownAgentProfile => f.write_str("no controller profile for agent"),
            Self::InvalidVerification(gate) => {
                write!(f, "gate {gate:?} cannot be recorded as a verification")
            }
            Self::InvalidImageDigest => f.write_str("image digest must be a pinned sha256"),
            Self::VersionConflict { expected, actual } => write!(
                f,
                "state version conflict: expected {expected}, actual {actual}"
            ),
            Self::InvalidTransition { from, to } => {
                write!(f, "invalid migration transition: {from:?} -> {to:?}")
            }
            Self::NotAbortable(phase) => {
                write!(f, "migration in phase {phase:?} cannot be aborted")
            }
            Self::NotCommittable(phase) => {
                write!(f, "migration in phase {phase:?} cannot be committed")
            }
        }
    }
}

impl ControllerError {
    /// Rejections of `create_handoff` that are written to the audit log.
    fn is_create_rejection(&self) -> bool {
        matches!(
            self,
            Self::PortabilityBlocked(_)
                | Self::MigrationExists(_)
                | Self::ActiveMigrationExists(_)
                | Self::IdempotencyConflict
        )
    }
}

impl std::error::Error for ControllerError {}
impl From<std::io::Error> for ControllerError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

pub type Clock = Box<dyn Fn() -> u64 + Send + Sync>;

/// The state is private; every change goes through a checked operation.
///
/// ```compile_fail
/// let controller = evoremote_controller::Controller::open("/tmp/evr-doc").unwrap();
/// let _ = &controller.state;
/// ```
///
/// ```compile_fail
/// let _state: evoremote_controller::ControllerState;
/// ```
pub struct Controller {
    path: PathBuf,
    state: ControllerState,
    clock: Clock,
    idempotency_retention_ms: u64,
    audit_retention_events: usize,
    owner: OwnerGuard,
    /// Latched once `owner.lock` stopped naming the file this controller
    /// locked. A controller that lost its lock never writes again.
    needs_review: bool,
}

impl Controller {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, ControllerError> {
        Self::open_with_clock(path, Box::new(system_now_ms))
    }

    pub fn open_with_clock(path: impl Into<PathBuf>, clock: Clock) -> Result<Self, ControllerError> {
        let path = path.into();
        let dir = data_dir(&path).to_path_buf();
        std::fs::create_dir_all(&dir)?;
        // Own the directory before reading, so no other instance can write
        // between our read and our first persist.
        let owner = acquire_owner(&dir)?;
        let state = if path.exists() {
            let bytes = std::fs::read(&path)?;
            let state: ControllerState = serde_json::from_slice(&bytes)
                .map_err(|error| ControllerError::Corrupt(error.to_string()))?;
            validate_state(&state)?;
            state
        } else {
            ControllerState {
                schema_version: STATE_SCHEMA_VERSION,
                incarnation: new_incarnation(),
                next_sequence: 1,
                profiles: Vec::new(),
                migrations: Vec::new(),
                idempotency: Vec::new(),
                audit: Vec::new(),
            }
        };
        Ok(Self {
            path,
            state,
            clock,
            idempotency_retention_ms: DEFAULT_IDEMPOTENCY_RETENTION_MS,
            audit_retention_events: DEFAULT_AUDIT_RETENTION_EVENTS,
            owner,
            needs_review: false,
        })
    }

    /// Keeps at most `events` audit events (minimum 1). Applied on the next
    /// write.
    pub fn with_audit_retention_events(mut self, events: usize) -> Self {
        self.audit_retention_events = events.max(1);
        self
    }

    pub fn owner(&self) -> &OwnerInfo {
        &self.owner.info
    }

    /// True once this controller saw `owner.lock` removed or replaced from
    /// outside. It refuses every write from then on; recovery is to drop it
    /// and `open` again, which takes a fresh lock.
    pub fn needs_review(&self) -> bool {
        self.needs_review
    }

    pub fn with_idempotency_retention_ms(mut self, retention_ms: u64) -> Self {
        self.idempotency_retention_ms = retention_ms;
        self
    }

    pub fn incarnation(&self) -> &str {
        &self.state.incarnation
    }

    /// Operator configuration. Updates the flags of an existing profile and
    /// keeps its recorded verifications.
    pub fn upsert_agent_profile(&mut self, profile: AgentProfile) -> Result<(), ControllerError> {
        let mut candidate = self.state.clone();
        match candidate.profiles.iter_mut().find(|existing| {
            existing.agent_id == profile.agent_id && existing.agent_version == profile.agent_version
        }) {
            Some(existing) => {
                existing.load_session_declared = profile.load_session_declared;
                existing.resume_session = profile.resume_session;
            }
            None => candidate.profiles.push(profile),
        }
        self.commit_state(candidate)
    }

    /// Records a P0 verification for an exact agent id, version and image.
    /// Only gates in [`PortabilityGate::VERIFIABLE`] can be recorded.
    pub fn record_verification(
        &mut self,
        agent_id: &AgentId,
        agent_version: &AgentVersion,
        image_digest: &str,
        gate: PortabilityGate,
    ) -> Result<(), ControllerError> {
        if !gate.is_verifiable() {
            return Err(ControllerError::InvalidVerification(gate));
        }
        if !valid_sha256(image_digest) {
            return Err(ControllerError::InvalidImageDigest);
        }
        let now = (self.clock)();
        let mut candidate = self.state.clone();
        let profile = candidate
            .profiles
            .iter_mut()
            .find(|profile| profile.agent_id == *agent_id && profile.agent_version == *agent_version)
            .ok_or(ControllerError::UnknownAgentProfile)?;
        if profile
            .verifications
            .iter()
            .any(|verification| verification.gate == gate && verification.image_digest == image_digest)
        {
            return Ok(());
        }
        profile.verifications.push(Verification {
            image_digest: image_digest.to_owned(),
            gate,
            recorded_at_unix_ms: now,
        });
        self.commit_state(candidate)
    }

    /// Gates that block this request, evaluated only from controller state.
    pub fn unmet_gates(&self, body: &CreateHandoffBody) -> Vec<PortabilityGate> {
        let Some(profile) = self.state.profiles.iter().find(|profile| {
            profile.agent_id == body.agent_id && profile.agent_version == body.agent_version
        }) else {
            return vec![PortabilityGate::AgentIdentity];
        };
        let mut unmet = Vec::new();
        if !profile.load_session_declared {
            unmet.push(PortabilityGate::LoadSessionNotDeclared);
        }
        if !profile.resume_session {
            unmet.push(PortabilityGate::ResumeSessionDisabled);
        }
        if !valid_sha256(&body.target_image_digest) {
            unmet.push(PortabilityGate::TargetImageDigest);
        }
        for gate in PortabilityGate::VERIFIABLE {
            if !profile.verifications.iter().any(|verification| {
                verification.gate == gate && verification.image_digest == body.target_image_digest
            }) {
                unmet.push(gate);
            }
        }
        unmet
    }

    /// Rejections (gate, duplicate id, active migration, idempotency
    /// conflict) are audited like rejected transitions.
    pub fn create_handoff(
        &mut self,
        principal: &AuthenticatedPrincipal,
        idempotency_key: &IdempotencyKey,
        body: CreateHandoffBody,
    ) -> Result<MigrationSnapshot, ControllerError> {
        let now = (self.clock)();
        let migration_id = body.migration_id.clone();
        match self.create_handoff_at(principal, idempotency_key, body, now) {
            Err(error) if error.is_create_rejection() => {
                self.audit_rejection(
                    principal,
                    &migration_id,
                    None,
                    MigrationPhase::Preparing,
                    &error,
                    "handoff create rejected",
                    now,
                )?;
                Err(error)
            }
            other => other,
        }
    }

    fn create_handoff_at(
        &mut self,
        principal: &AuthenticatedPrincipal,
        idempotency_key: &IdempotencyKey,
        body: CreateHandoffBody,
        now: u64,
    ) -> Result<MigrationSnapshot, ControllerError> {
        let fingerprint = serde_json::to_string(&body)
            .map_err(|error| ControllerError::Corrupt(error.to_string()))?;
        let mut candidate = self.state.clone();
        let retention = self.idempotency_retention_ms;
        candidate
            .idempotency
            .retain(|record| now.saturating_sub(record.created_at_unix_ms) < retention);

        // Replay is decided before the gate, so a profile change after the
        // first success cannot turn a retry into a different answer.
        if let Some(existing) = candidate.idempotency.iter().find(|record| {
            record.tenant_id == principal.tenant_id && record.key == *idempotency_key
        }) {
            if existing.request_fingerprint != fingerprint {
                return Err(ControllerError::IdempotencyConflict);
            }
            return candidate
                .migrations
                .iter()
                .find(|migration| {
                    migration.tenant_id == principal.tenant_id
                        && migration.migration_id == existing.migration_id
                })
                .cloned()
                .ok_or_else(|| ControllerError::Corrupt("idempotency target missing".into()));
        }

        let unmet = self.unmet_gates(&body);
        if !unmet.is_empty() {
            return Err(ControllerError::PortabilityBlocked(unmet));
        }
        if candidate.migrations.iter().any(|migration| {
            migration.tenant_id == principal.tenant_id && migration.migration_id == body.migration_id
        }) {
            return Err(ControllerError::MigrationExists(body.migration_id));
        }
        if let Some(active) = candidate.migrations.iter().find(|migration| {
            migration.tenant_id == principal.tenant_id
                && migration.execution_id == body.execution_id
                && !migration.phase.is_terminal()
        }) {
            return Err(ControllerError::ActiveMigrationExists(
                active.migration_id.clone(),
            ));
        }

        let snapshot = MigrationSnapshot {
            tenant_id: principal.tenant_id.clone(),
            task_id: body.task_id,
            execution_id: body.execution_id,
            migration_id: body.migration_id.clone(),
            phase: MigrationPhase::Preparing,
            review_origin: None,
            owner: body.owner,
            state_version: 1,
            manifest_digest: None,
            image_digest: body.target_image_digest,
            current_attempt: None,
        };
        push_audit(
            &mut candidate,
            principal,
            &body.migration_id,
            None,
            MigrationPhase::Preparing,
            AuditOutcome::Applied,
            "handoff created",
            now,
        );
        candidate.migrations.push(snapshot.clone());
        candidate.idempotency.push(IdempotencyRecord {
            tenant_id: principal.tenant_id.clone(),
            key: idempotency_key.clone(),
            request_fingerprint: fingerprint,
            migration_id: body.migration_id,
            created_at_unix_ms: now,
        });
        self.commit_state(candidate)?;
        Ok(snapshot)
    }

    /// The single checked path for every phase change.
    pub fn transition(
        &mut self,
        principal: &AuthenticatedPrincipal,
        migration_id: &MigrationId,
        expected_version: u64,
        next: MigrationPhase,
        reason: impl Into<String>,
    ) -> Result<MigrationSnapshot, ControllerError> {
        let reason = reason.into();
        let now = (self.clock)();
        let Some(index) = self.index_of(principal, migration_id) else {
            let error = ControllerError::MigrationNotFound(migration_id.clone());
            self.audit_rejection(principal, migration_id, None, next, &error, &reason, now)?;
            return Err(error);
        };
        let current = self.state.migrations[index].clone();
        let rejection = if current.state_version != expected_version {
            Some(ControllerError::VersionConflict {
                expected: expected_version,
                actual: current.state_version,
            })
        } else if !current.phase.allows(current.review_origin, next) {
            Some(ControllerError::InvalidTransition {
                from: current.phase,
                to: next,
            })
        } else {
            None
        };
        if let Some(error) = rejection {
            self.audit_rejection(
                principal,
                migration_id,
                Some(current.phase),
                next,
                &error,
                &reason,
                now,
            )?;
            return Err(error);
        }

        let mut candidate = self.state.clone();
        let migration = &mut candidate.migrations[index];
        migration.review_origin =
            MigrationPhase::next_review_origin(current.phase, current.review_origin, next);
        migration.phase = next;
        migration.state_version += 1;
        let updated = migration.clone();
        push_audit(
            &mut candidate,
            principal,
            migration_id,
            Some(current.phase),
            next,
            AuditOutcome::Applied,
            &reason,
            now,
        );
        self.commit_state(candidate)?;
        Ok(updated)
    }

    pub fn abort(
        &mut self,
        principal: &AuthenticatedPrincipal,
        migration_id: &MigrationId,
        expected_version: u64,
    ) -> Result<MigrationSnapshot, ControllerError> {
        self.transition(
            principal,
            migration_id,
            expected_version,
            MigrationPhase::Aborted,
            "explicit abort",
        )
        .map_err(|error| match error {
            ControllerError::InvalidTransition { from, .. } => ControllerError::NotAbortable(from),
            other => other,
        })
    }

    pub fn commit(
        &mut self,
        principal: &AuthenticatedPrincipal,
        migration_id: &MigrationId,
        expected_version: u64,
    ) -> Result<MigrationSnapshot, ControllerError> {
        self.transition(
            principal,
            migration_id,
            expected_version,
            MigrationPhase::Committed,
            "owner commit",
        )
        .map_err(|error| match error {
            ControllerError::InvalidTransition { from, .. } => ControllerError::NotCommittable(from),
            other => other,
        })
    }

    pub fn get(
        &self,
        principal: &AuthenticatedPrincipal,
        migration_id: &MigrationId,
    ) -> Result<MigrationSnapshot, ControllerError> {
        self.index_of(principal, migration_id)
            .map(|index| self.state.migrations[index].clone())
            .ok_or_else(|| ControllerError::MigrationNotFound(migration_id.clone()))
    }

    /// Audit events of the caller's tenant only.
    pub fn audit_events(&self, principal: &AuthenticatedPrincipal) -> Vec<AuditEvent> {
        self.state
            .audit
            .iter()
            .filter(|event| event.tenant_id == principal.tenant_id)
            .cloned()
            .collect()
    }

    fn index_of(&self, principal: &AuthenticatedPrincipal, migration_id: &MigrationId) -> Option<usize> {
        self.state.migrations.iter().position(|migration| {
            migration.tenant_id == principal.tenant_id && migration.migration_id == *migration_id
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_rejection(
        &mut self,
        principal: &AuthenticatedPrincipal,
        migration_id: &MigrationId,
        from: Option<MigrationPhase>,
        to: MigrationPhase,
        error: &ControllerError,
        reason: &str,
        now: u64,
    ) -> Result<(), ControllerError> {
        let mut candidate = self.state.clone();
        push_audit(
            &mut candidate,
            principal,
            migration_id,
            from,
            to,
            AuditOutcome::Rejected(error.code().to_owned()),
            reason,
            now,
        );
        self.commit_state(candidate)
    }

    /// Persist first, then apply. On failure memory keeps the previous state.
    fn commit_state(&mut self, mut candidate: ControllerState) -> Result<(), ControllerError> {
        let excess = candidate.audit.len().saturating_sub(self.audit_retention_events);
        candidate.audit.drain(..excess);
        // Nothing is written, not even a temp file, once the lock stopped
        // protecting the path: another instance may own the directory now and
        // its confirmed writes are not ours to replace.
        if self.needs_review || !self.owner.still_owns_path() {
            self.needs_review = true;
            return Err(ControllerError::OwnerLockReplaced);
        }
        if let Err(error) = persist(&self.path, &self.owner, &candidate) {
            if matches!(error, ControllerError::OwnerLockReplaced) {
                self.needs_review = true;
            }
            return Err(error);
        }
        self.state = candidate;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn push_audit(
    state: &mut ControllerState,
    principal: &AuthenticatedPrincipal,
    migration_id: &MigrationId,
    from: Option<MigrationPhase>,
    to: MigrationPhase,
    outcome: AuditOutcome,
    reason: &str,
    now: u64,
) {
    let sequence = state.next_sequence;
    state.next_sequence += 1;
    state.audit.push(AuditEvent {
        sequence,
        tenant_id: principal.tenant_id.clone(),
        actor: principal.subject.clone(),
        migration_id: migration_id.clone(),
        from,
        to,
        outcome,
        reason: reason.to_owned(),
        occurred_at_unix_ms: now,
    });
}

fn validate_state(state: &ControllerState) -> Result<(), ControllerError> {
    let corrupt = |reason: &str| Err(ControllerError::Corrupt(reason.into()));
    if state.schema_version != STATE_SCHEMA_VERSION || state.next_sequence == 0 {
        return corrupt("unsupported schema or sequence");
    }
    if state.audit.iter().any(|event| event.sequence >= state.next_sequence) {
        return corrupt("audit sequence ahead of next_sequence");
    }
    if state.audit.windows(2).any(|pair| pair[0].sequence >= pair[1].sequence) {
        return corrupt("audit sequence not strictly increasing");
    }
    for migration in &state.migrations {
        let consistent = match (migration.phase.is_escalation(), migration.review_origin) {
            (false, origin) => origin.is_none(),
            (true, None) => false,
            (true, Some(origin)) => {
                !origin.is_escalation()
                    && !origin.is_terminal()
                    && (migration.phase != MigrationPhase::Blocked || !origin.source_released())
            }
        };
        if !consistent {
            return corrupt("migration phase and review_origin are inconsistent");
        }
        if migration.state_version == 0 {
            return corrupt("migration state_version must start at 1");
        }
    }
    for (index, migration) in state.migrations.iter().enumerate() {
        if state.migrations[..index].iter().any(|other| {
            other.tenant_id == migration.tenant_id && other.migration_id == migration.migration_id
        }) {
            return corrupt("duplicate tenant-scoped migration id");
        }
    }
    for (index, record) in state.idempotency.iter().enumerate() {
        if state.idempotency[..index]
            .iter()
            .any(|other| other.tenant_id == record.tenant_id && other.key == record.key)
        {
            return corrupt("duplicate tenant-scoped idempotency key");
        }
        if !state.migrations.iter().any(|migration| {
            migration.tenant_id == record.tenant_id && migration.migration_id == record.migration_id
        }) {
            return corrupt("idempotency record without migration");
        }
    }
    Ok(())
}

fn data_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn persist(
    path: &Path,
    owner: &OwnerGuard,
    state: &ControllerState,
) -> Result<(), ControllerError> {
    let parent = data_dir(path);
    let scratch_dir = &owner.scratch_dir;
    create_private_dir(scratch_dir)?;
    let file_name = path.file_name().unwrap_or_else(|| std::ffi::OsStr::new("state"));
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(".tmp");
    let tmp = scratch_dir.join(tmp_name);
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|error| ControllerError::Corrupt(error.to_string()))?;
    {
        use std::io::Write;
        let mut file = private_file_options().create(true).truncate(true).open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    // The caller's check and the rename are not atomic, and an external
    // unlink can land while the temp file is being written. Re-checking here
    // leaves only the rename itself in the window.
    if !owner.still_owns_path() {
        let _ = std::fs::remove_file(&tmp);
        return Err(ControllerError::OwnerLockReplaced);
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error.into());
    }
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Held for the controller's lifetime. Dropping removes the private scratch
/// directory and releases the lock.
#[derive(Debug)]
struct OwnerGuard {
    lock_path: PathBuf,
    scratch_dir: PathBuf,
    info: OwnerInfo,
    /// Descriptor holding `flock(LOCK_EX)`. Closing it is what releases the
    /// lock, so a flock owner never removes `owner.lock`: unlinking a locked
    /// file lets the next instance create a fresh inode and lock that one
    /// while a concurrent opener still holds the old inode, which is two
    /// owners again. `None` only on the pre-flock fallback path.
    held: Option<std::fs::File>,
}

impl OwnerGuard {
    /// True while `owner.lock` on disk is still the file this guard locked.
    /// With flock the descriptor is the proof; on the pre-flock fallback the
    /// published record is the only evidence there is.
    fn still_owns_path(&self) -> bool {
        match &self.held {
            Some(file) => same_file(file, &self.lock_path),
            None => read_owner(&self.lock_path).as_ref() == Some(&self.info),
        }
    }
}

impl Drop for OwnerGuard {
    fn drop(&mut self) {
        #[cfg(test)]
        note_owner_released(&self.lock_path);
        let _ = std::fs::remove_dir_all(&self.scratch_dir);
        if self.info.lock_kind == LockKind::Legacy
            && read_owner(&self.lock_path).is_some_and(|owner| owner.owner_id == self.info.owner_id)
        {
            let _ = std::fs::remove_file(&self.lock_path);
        }
        // Closing the descriptor is what releases the flock.
        drop(self.held.take());
    }
}

fn private_file_options() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

fn read_owner(lock_path: &Path) -> Option<OwnerInfo> {
    serde_json::from_slice(&std::fs::read(lock_path).ok()?).ok()
}

/// Publishes a complete lock file atomically: the contents are written and
/// synced under a unique name, then hard-linked to `owner.lock`. The link
/// fails with `AlreadyExists` like `O_EXCL`, but a concurrent reader never
/// sees an empty or half-written lock. Used by the pre-flock fallback only.
fn write_owner(lock_path: &Path, info: &OwnerInfo) -> std::io::Result<()> {
    use std::io::Write;
    let staged = lock_path.with_file_name(format!(".{OWNER_LOCK_FILE}.{}", info.owner_id));
    let result = (|| {
        let mut file = private_file_options().create_new(true).open(&staged)?;
        file.write_all(&serde_json::to_vec(info).map_err(std::io::Error::other)?)?;
        file.sync_all()?;
        std::fs::hard_link(&staged, lock_path)
    })();
    let _ = std::fs::remove_file(&staged);
    result
}

/// `Some(false)` only when the pid provably does not exist.
fn pid_alive(pid: u32) -> Option<bool> {
    if pid == 0 {
        return Some(false);
    }
    #[cfg(unix)]
    {
        let Ok(raw) = i32::try_from(pid) else {
            return Some(false);
        };
        // SAFETY: kill with signal 0 only probes for existence.
        if unsafe { libc::kill(raw, 0) } == 0 {
            return Some(true);
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => Some(false),
            Some(libc::EPERM) => Some(true),
            _ => None,
        }
    }
    #[cfg(not(unix))]
    {
        None
    }
}

enum FlockOutcome {
    Acquired,
    HeldByOther,
    Unsupported,
}

#[cfg(unix)]
fn try_flock_exclusive(file: &std::fs::File) -> FlockOutcome {
    use std::os::unix::io::AsRawFd;
    // SAFETY: `file` owns a live descriptor for the whole call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return FlockOutcome::Acquired;
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => FlockOutcome::HeldByOther,
        _ => FlockOutcome::Unsupported,
    }
}

#[cfg(not(unix))]
fn try_flock_exclusive(_file: &std::fs::File) -> FlockOutcome {
    FlockOutcome::Unsupported
}

/// True when `path` still names the file behind `file`. A flock is held on an
/// inode, so a path that has been replaced since the open means the lock we
/// hold protects nothing.
#[cfg(unix)]
fn same_file(file: &std::fs::File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (file.metadata(), std::fs::metadata(path)) {
        (Ok(held), Ok(current)) => held.dev() == current.dev() && held.ino() == current.ino(),
        _ => false,
    }
}

#[cfg(not(unix))]
fn same_file(_file: &std::fs::File, _path: &Path) -> bool {
    false
}

/// Opens `owner.lock` for reading and writing, creating it when missing. The
/// second value says whether this call created it, which the pre-flock
/// fallback needs to know.
fn open_lock_file(lock_path: &Path) -> std::io::Result<(std::fs::File, bool)> {
    let options = || {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
    };
    match options().create_new(true).open(lock_path) {
        Ok(file) => Ok((file, true)),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok((options().open(lock_path)?, false))
        }
        Err(error) => Err(error),
    }
}

enum LockRecord {
    /// Nothing published yet, or a writer killed between truncating and
    /// writing. Never a valid record, and never a reason to refuse: whoever
    /// holds the flock owns the file.
    Empty,
    Owner(OwnerInfo),
    Unreadable,
}

/// Reads the record through the descriptor we hold the lock on, so it cannot
/// observe a different inode than the one we locked.
fn read_lock_record(file: &mut std::fs::File) -> LockRecord {
    use std::io::{Read, Seek, SeekFrom};
    let mut bytes = Vec::new();
    if file.seek(SeekFrom::Start(0)).is_err() || file.read_to_end(&mut bytes).is_err() {
        return LockRecord::Unreadable;
    }
    if bytes.is_empty() {
        return LockRecord::Empty;
    }
    serde_json::from_slice(&bytes).map_or(LockRecord::Unreadable, LockRecord::Owner)
}

/// Rewrites the record in place. Only ever called while holding the flock, so
/// no other owner can be reading or writing the file.
///
/// The record cannot be published by rename: replacing the file would swap the
/// inode the lock is held on. A holder killed between the truncate and the
/// write therefore leaves an unparseable record, and the next open refuses it
/// with [`ControllerError::OwnerLockUnreadable`] instead of guessing.
fn write_owner_in_place(file: &mut std::fs::File, info: &OwnerInfo) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let bytes = serde_json::to_vec(info).map_err(std::io::Error::other)?;
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&bytes)?;
    file.sync_all()
}

/// A loser reads the record of the instance that holds the lock, which that
/// instance publishes in place after locking. Retry briefly so a loser that
/// reads mid-write reports the real owner instead of `OwnerLockUnreadable`.
fn read_owner_with_retry(lock_path: &Path) -> Option<OwnerInfo> {
    for attempt in 0..50 {
        if let Some(owner) = read_owner(lock_path) {
            return Some(owner);
        }
        if attempt < 49 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    None
}

fn acquire_owner(dir: &Path) -> Result<OwnerGuard, ControllerError> {
    let lock_path = dir.join(OWNER_LOCK_FILE);
    let mut info = OwnerInfo {
        owner_id: random_token("own"),
        pid: std::process::id(),
        started_at_unix_ms: system_now_ms(),
        state_schema_version: STATE_SCHEMA_VERSION,
        lock_kind: LockKind::Flock,
    };
    let (mut file, created) = open_lock_file(&lock_path)?;
    match try_flock_exclusive(&file) {
        FlockOutcome::Acquired => {
            if !same_file(&file, &lock_path) {
                // Only the pre-flock path replaces `owner.lock`, so a path that
                // moved under us means someone else owns the directory now and
                // the lock we hold is on an orphan. Writing our record there
                // would be invisible to everyone else.
                return Err(ControllerError::Conflict {
                    existing: read_owner(&lock_path).ok_or(ControllerError::OwnerLockUnreadable)?,
                });
            }
            match read_lock_record(&mut file) {
                LockRecord::Empty => {}
                LockRecord::Owner(existing) => {
                    // A flock record proves nothing is holding the file: the
                    // kernel drops the lock with the holder's descriptor. A
                    // pre-flock record proves only that a file exists, so it
                    // is left alone unless its pid is provably dead.
                    if existing.lock_kind == LockKind::Legacy
                        && pid_alive(existing.pid) != Some(false)
                    {
                        return Err(ControllerError::Conflict { existing });
                    }
                }
                LockRecord::Unreadable => return Err(ControllerError::OwnerLockUnreadable),
            }
            write_owner_in_place(&mut file, &info)?;
            let scratch_dir = dir.join(format!(".scratch-{}", info.owner_id));
            create_private_dir(&scratch_dir)?;
            let guard = OwnerGuard {
                lock_path,
                scratch_dir,
                info,
                held: Some(file),
            };
            #[cfg(test)]
            note_owner_acquired(&guard.lock_path);
            Ok(guard)
        }
        FlockOutcome::HeldByOther => {
            let existing =
                read_owner_with_retry(&lock_path).ok_or(ControllerError::OwnerLockUnreadable)?;
            Err(ControllerError::Conflict { existing })
        }
        FlockOutcome::Unsupported => acquire_legacy(&lock_path, &mut info, file, created),
    }
}

/// Fallback for platforms and filesystems without `flock`: the file itself is
/// the lock, published atomically with a hard link.
///
/// Residual window, stated plainly: the takeover below re-reads the record
/// and then renames it away, so two starters that both see a dead pid can
/// interleave, and the loser of the rename can carry off the record the winner
/// has just published. The rename keeps the removal atomic (no reader sees a
/// half-removed lock) and the retry fails with `Conflict` when the record is
/// already gone, but two instances can still both believe they own the
/// directory. Only a kernel lock closes that window, which is why the flock
/// path above does no takeover at all.
fn acquire_legacy(
    lock_path: &Path,
    info: &mut OwnerInfo,
    mut file: std::fs::File,
    created: bool,
) -> Result<OwnerGuard, ControllerError> {
    info.lock_kind = LockKind::Legacy;
    if created {
        // `create_new` already gave us the exclusivity the hard link would.
        if let Err(error) = write_owner_in_place(&mut file, info) {
            let _ = std::fs::remove_file(lock_path);
            return Err(error.into());
        }
    } else {
        let conflict_or = |error: std::io::Error, existing: OwnerInfo| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                ControllerError::Conflict {
                    existing: read_owner(lock_path).unwrap_or(existing),
                }
            } else {
                error.into()
            }
        };
        match write_owner(lock_path, info) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let existing = read_owner(lock_path).ok_or(ControllerError::OwnerLockUnreadable)?;
                if pid_alive(existing.pid) != Some(false) {
                    return Err(ControllerError::Conflict { existing });
                }
                if read_owner(lock_path).as_ref() != Some(&existing) {
                    return Err(ControllerError::Conflict {
                        existing: read_owner(lock_path).unwrap_or(existing),
                    });
                }
                let stale = lock_path
                    .with_file_name(format!(".{OWNER_LOCK_FILE}.stale-{}", info.owner_id));
                if std::fs::rename(lock_path, &stale).is_err() {
                    return Err(ControllerError::Conflict { existing });
                }
                let _ = std::fs::remove_file(&stale);
                write_owner(lock_path, info).map_err(|error| conflict_or(error, existing))?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    let scratch_dir = data_dir(lock_path).join(format!(".scratch-{}", info.owner_id));
    create_private_dir(&scratch_dir)?;
    let guard = OwnerGuard {
        lock_path: lock_path.to_path_buf(),
        scratch_dir,
        info: info.clone(),
        held: None,
    };
    #[cfg(test)]
    note_owner_acquired(&guard.lock_path);
    Ok(guard)
}

/// Live owners per lock path, so a concurrency probe can assert that two
/// instances never hold one directory at once. Keyed by path because the test
/// binary runs its tests in parallel.
#[cfg(test)]
static LIVE_OWNERS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<PathBuf, (usize, usize)>>,
> = std::sync::OnceLock::new();

#[cfg(test)]
fn live_owners() -> &'static std::sync::Mutex<std::collections::HashMap<PathBuf, (usize, usize)>> {
    LIVE_OWNERS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Called while the lock is held, before the guard exists.
#[cfg(test)]
fn note_owner_acquired(lock_path: &Path) {
    let mut live = live_owners().lock().unwrap();
    let entry = live.entry(lock_path.to_path_buf()).or_insert((0, 0));
    entry.0 += 1;
    entry.1 = entry.1.max(entry.0);
}

/// Called from `Drop` before the descriptor closes, so the count still covers
/// the interval during which the lock is held.
#[cfg(test)]
fn note_owner_released(lock_path: &Path) {
    let mut live = live_owners().lock().unwrap();
    if let Some(entry) = live.get_mut(lock_path) {
        entry.0 = entry.0.saturating_sub(1);
    }
}

#[cfg(test)]
fn peak_live_owners(lock_path: &Path) -> usize {
    live_owners()
        .lock()
        .unwrap()
        .get(lock_path)
        .map_or(0, |entry| entry.1)
}

fn random_token(prefix: &str) -> String {
    use std::hash::{BuildHasher, Hasher};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut words = [0u64; 2];
    for word in &mut words {
        // RandomState is seeded from OS randomness per process.
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        hasher.write_u128(nanos);
        hasher.write_u32(std::process::id());
        *word = hasher.finish();
    }
    format!("{prefix}_{:016x}{:016x}", words[0], words[1])
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

fn new_incarnation() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("controller-{now:x}-{}", std::process::id())
}

#[cfg(test)]
mod tests {
    use super::*;
    use evoremote_protocol::{ExecutionOwner, OwnerKind, WireError};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use MigrationPhase::*;

    fn id<T: TryFrom<String, Error = WireError>>(value: &str) -> T {
        T::try_from(value.to_owned()).unwrap()
    }

    fn image() -> String {
        format!("sha256:{}", "a".repeat(64))
    }

    struct Fixture {
        path: PathBuf,
        clock: Arc<AtomicU64>,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "evoremote-controller-{name}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self {
                path: dir.join("state.json"),
                clock: Arc::new(AtomicU64::new(1_000)),
            }
        }

        fn try_open(&self) -> Result<Controller, ControllerError> {
            let clock = self.clock.clone();
            Controller::open_with_clock(&self.path, Box::new(move || clock.load(Ordering::SeqCst)))
        }

        fn open(&self) -> Controller {
            self.try_open().unwrap()
        }

        fn dir(&self) -> PathBuf {
            self.path.parent().unwrap().to_path_buf()
        }

        fn advance(&self, ms: u64) {
            self.clock.fetch_add(ms, Ordering::SeqCst);
        }
    }

    fn principal(tenant: &str) -> AuthenticatedPrincipal {
        AuthenticatedPrincipal {
            tenant_id: id(tenant),
            subject: id("user_1"),
            roles: vec!["operator".into()],
        }
    }

    fn body(execution: &str, migration: &str) -> CreateHandoffBody {
        CreateHandoffBody {
            task_id: id("task_1"),
            execution_id: id(execution),
            migration_id: id(migration),
            owner: ExecutionOwner {
                kind: OwnerKind::LocalRunner,
                runner_id: id("runner_1"),
                attempt_id: id("attempt_1"),
                execution_epoch: 1,
            },
            agent_id: id("opencode"),
            agent_version: id("2.5.1"),
            target_image_digest: image(),
        }
    }

    fn profile(resume_session: bool) -> AgentProfile {
        AgentProfile::new(id("opencode"), id("2.5.1"), true, resume_session)
    }

    fn record_all(controller: &mut Controller, digest: &str) {
        for gate in PortabilityGate::VERIFIABLE {
            controller
                .record_verification(&id("opencode"), &id("2.5.1"), digest, gate)
                .unwrap();
        }
    }

    fn certify(controller: &mut Controller) {
        controller.upsert_agent_profile(profile(true)).unwrap();
        record_all(controller, &image());
    }

    fn create(
        controller: &mut Controller,
        tenant: &str,
        key: &str,
        execution: &str,
        migration: &str,
    ) -> Result<MigrationSnapshot, ControllerError> {
        controller.create_handoff(&principal(tenant), &id(key), body(execution, migration))
    }

    fn drive(
        controller: &mut Controller,
        tenant: &str,
        mut migration: MigrationSnapshot,
        phases: &[MigrationPhase],
    ) -> MigrationSnapshot {
        for &next in phases {
            migration = controller
                .transition(
                    &principal(tenant),
                    &migration.migration_id,
                    migration.state_version,
                    next,
                    "drive",
                )
                .unwrap();
        }
        migration
    }

    const TO_READY: [MigrationPhase; 4] = [Quiescing, Exporting, Validating, Ready];

    // P1-1
    #[test]
    fn migration_ids_are_tenant_scoped_without_existence_oracle() {
        let fixture = Fixture::new("tenant");
        let mut controller = fixture.open();
        certify(&mut controller);
        let a = create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        let b = create(&mut controller, "tenant_b", "idem-1", "exec_1", "migration_1").unwrap();
        assert_eq!(a.tenant_id, id::<TenantId>("tenant_a"));
        assert_eq!(b.tenant_id, id::<TenantId>("tenant_b"));

        let b = drive(&mut controller, "tenant_b", b, &[Quiescing]);
        assert_eq!(b.state_version, 2);
        let a_now = controller.get(&principal("tenant_a"), &a.migration_id).unwrap();
        assert_eq!(a_now, a);

        let existing = controller.get(&principal("tenant_c"), &id("migration_1"));
        let missing = controller.get(&principal("tenant_c"), &id("migration_9"));
        assert!(matches!(existing, Err(ControllerError::MigrationNotFound(_))));
        assert!(matches!(missing, Err(ControllerError::MigrationNotFound(_))));
        assert_eq!(existing.unwrap_err().code(), missing.unwrap_err().code());
        assert!(matches!(
            controller.transition(&principal("tenant_c"), &a.migration_id, 1, Aborted, "probe"),
            Err(ControllerError::MigrationNotFound(_))
        ));
        assert_eq!(controller.get(&principal("tenant_a"), &a.migration_id).unwrap(), a);
    }

    // P1-2
    #[test]
    fn portability_gate_uses_controller_profiles_and_load_session_alone_is_insufficient() {
        let fixture = Fixture::new("gate");
        let mut controller = fixture.open();
        assert!(matches!(
            create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1"),
            Err(ControllerError::PortabilityBlocked(gates)) if gates == vec![PortabilityGate::AgentIdentity]
        ));
        assert!(controller.get(&principal("tenant_a"), &id("migration_1")).is_err());

        controller.upsert_agent_profile(profile(false)).unwrap();
        let Err(ControllerError::PortabilityBlocked(gates)) =
            create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1")
        else {
            panic!("loadSession alone must not open a handoff");
        };
        assert!(gates.contains(&PortabilityGate::ResumeSessionDisabled));
        assert!(!gates.contains(&PortabilityGate::LoadSessionNotDeclared));
        for gate in PortabilityGate::VERIFIABLE {
            assert!(gates.contains(&gate));
        }

        record_all(&mut controller, &image());
        assert!(matches!(
            create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1"),
            Err(ControllerError::PortabilityBlocked(gates)) if gates == vec![PortabilityGate::ResumeSessionDisabled]
        ));

        controller.upsert_agent_profile(profile(true)).unwrap();
        let mut other_image = body("exec_1", "migration_1");
        other_image.target_image_digest = format!("sha256:{}", "b".repeat(64));
        let gates = controller.unmet_gates(&other_image);
        assert_eq!(gates, PortabilityGate::VERIFIABLE.to_vec());
        let mut placeholder = body("exec_1", "migration_1");
        placeholder.target_image_digest = format!("sha256:{}", "0".repeat(64));
        assert!(controller.unmet_gates(&placeholder).contains(&PortabilityGate::TargetImageDigest));

        for gate in [
            PortabilityGate::AgentIdentity,
            PortabilityGate::ResumeSessionDisabled,
            PortabilityGate::LoadSessionNotDeclared,
            PortabilityGate::TargetImageDigest,
        ] {
            assert!(matches!(
                controller.record_verification(&id("opencode"), &id("2.5.1"), &image(), gate),
                Err(ControllerError::InvalidVerification(_))
            ));
        }
        assert!(matches!(
            controller.record_verification(
                &id("opencode"),
                &id("9.9.9"),
                &image(),
                PortabilityGate::SameHostResume
            ),
            Err(ControllerError::UnknownAgentProfile)
        ));
        assert!(create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").is_ok());
    }

    // P1-3
    #[test]
    fn failed_persist_leaves_memory_and_disk_unchanged() {
        let fixture = Fixture::new("persist");
        let mut controller = fixture.open();
        certify(&mut controller);
        let migration = create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        let audit_before = controller.audit_events(&principal("tenant_a")).len();

        std::fs::remove_file(&fixture.path).unwrap();
        std::fs::create_dir(&fixture.path).unwrap();
        std::fs::write(fixture.path.join("blocker"), b"x").unwrap();

        assert!(matches!(
            controller.transition(&principal("tenant_a"), &migration.migration_id, 1, Quiescing, "q"),
            Err(ControllerError::Io(_))
        ));
        assert_eq!(controller.get(&principal("tenant_a"), &migration.migration_id).unwrap(), migration);
        assert!(matches!(
            create(&mut controller, "tenant_a", "idem-2", "exec_2", "migration_2"),
            Err(ControllerError::Io(_))
        ));
        assert!(matches!(
            controller.get(&principal("tenant_a"), &id("migration_2")),
            Err(ControllerError::MigrationNotFound(_))
        ));
        assert_eq!(controller.audit_events(&principal("tenant_a")).len(), audit_before);

        std::fs::remove_dir_all(&fixture.path).unwrap();
        let moved = controller
            .transition(&principal("tenant_a"), &migration.migration_id, 1, Quiescing, "q")
            .unwrap();
        assert_eq!(moved.state_version, 2);
        let second = create(&mut controller, "tenant_a", "idem-2", "exec_2", "migration_2").unwrap();
        assert_eq!(second.state_version, 1);
        drop(controller);
        let reopened = fixture.open();
        assert_eq!(reopened.get(&principal("tenant_a"), &migration.migration_id).unwrap(), moved);
    }

    // P1-4 (visibility is pinned by the compile_fail doc tests on `Controller`)
    #[test]
    fn commit_abort_and_generic_transition_share_one_table() {
        let fixture = Fixture::new("bypass");
        let mut controller = fixture.open();
        certify(&mut controller);
        let tenant = principal("tenant_a");
        let migration = create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        let ready = drive(&mut controller, "tenant_a", migration, &TO_READY);
        for next in [Committed, Resumed] {
            assert!(matches!(
                controller.transition(&tenant, &ready.migration_id, ready.state_version, next, "skip"),
                Err(ControllerError::InvalidTransition { from: Ready, .. })
            ));
        }
        assert!(matches!(
            controller.commit(&tenant, &ready.migration_id, ready.state_version),
            Err(ControllerError::NotCommittable(Ready))
        ));
        let released = drive(&mut controller, "tenant_a", ready, &[SourceReleased]);
        assert!(matches!(
            controller.abort(&tenant, &released.migration_id, released.state_version),
            Err(ControllerError::NotAbortable(SourceReleased))
        ));
        assert!(matches!(
            controller.transition(&tenant, &released.migration_id, released.state_version, Aborted, "generic"),
            Err(ControllerError::InvalidTransition { from: SourceReleased, to: Aborted })
        ));
        let committed = controller
            .commit(&tenant, &released.migration_id, released.state_version)
            .unwrap();
        assert_eq!(committed.phase, Committed);
        assert!(matches!(
            controller.transition(&tenant, &committed.migration_id, committed.state_version, Blocked, "late"),
            Err(ControllerError::InvalidTransition { from: Committed, to: Blocked })
        ));
        assert!(matches!(
            controller.abort(&tenant, &committed.migration_id, committed.state_version),
            Err(ControllerError::NotAbortable(Committed))
        ));
    }

    // P2-1
    #[test]
    fn rejected_transitions_are_audited_durably_and_per_tenant() {
        let fixture = Fixture::new("audit");
        let mut controller = fixture.open();
        certify(&mut controller);
        let migration = create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        let tenant = principal("tenant_a");
        assert!(matches!(
            controller.transition(&tenant, &migration.migration_id, 99, Quiescing, "stale"),
            Err(ControllerError::VersionConflict { expected: 99, actual: 1 })
        ));
        assert!(controller
            .transition(&tenant, &migration.migration_id, 1, Committed, "jump")
            .is_err());
        assert!(controller
            .transition(&principal("tenant_b"), &migration.migration_id, 1, Aborted, "probe")
            .is_err());

        drop(controller);
        let reopened = fixture.open();
        let outcomes: Vec<AuditOutcome> = reopened
            .audit_events(&tenant)
            .into_iter()
            .map(|event| event.outcome)
            .collect();
        assert_eq!(
            outcomes,
            vec![
                AuditOutcome::Applied,
                AuditOutcome::Rejected("version_conflict".into()),
                AuditOutcome::Rejected("invalid_transition".into()),
            ]
        );
        let probe = reopened.audit_events(&principal("tenant_b"));
        assert_eq!(probe.len(), 1);
        assert_eq!(probe[0].outcome, AuditOutcome::Rejected("migration_not_found".into()));
        assert_eq!(probe[0].from, None);
    }

    // P2-2
    #[test]
    fn escalations_resolve_without_handing_back_a_released_source() {
        let fixture = Fixture::new("escalation");
        let mut controller = fixture.open();
        certify(&mut controller);
        let tenant = principal("tenant_a");

        let early = create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        let review = drive(&mut controller, "tenant_a", early, &[Quiescing, Blocked, NeedsReview]);
        assert_eq!(review.review_origin, Some(Quiescing));
        let aborted = controller
            .abort(&tenant, &review.migration_id, review.state_version)
            .unwrap();
        assert_eq!((aborted.phase, aborted.review_origin), (Aborted, None));

        let late = create(&mut controller, "tenant_a", "idem-2", "exec_2", "migration_2").unwrap();
        let late = drive(&mut controller, "tenant_a", late, &TO_READY);
        let review = drive(&mut controller, "tenant_a", late, &[SourceReleased, NeedsReview]);
        assert_eq!(review.review_origin, Some(SourceReleased));
        assert!(matches!(
            controller.abort(&tenant, &review.migration_id, review.state_version),
            Err(ControllerError::NotAbortable(NeedsReview))
        ));
        let committed = controller
            .commit(&tenant, &review.migration_id, review.state_version)
            .unwrap();
        let review = drive(&mut controller, "tenant_a", committed, &[NeedsReview]);
        assert_eq!(review.review_origin, Some(Committed));
        assert!(matches!(
            controller.transition(&tenant, &review.migration_id, review.state_version, Committed, "again"),
            Err(ControllerError::InvalidTransition { .. })
        ));
        let resumed = drive(&mut controller, "tenant_a", review, &[Resumed]);
        assert_eq!(resumed.phase, Resumed);
    }

    // P2-3 (replay before gate, controller-computed fingerprint, tenant scope)
    #[test]
    fn idempotent_replay_precedes_gate_and_fingerprint_is_internal() {
        let fixture = Fixture::new("idempotency");
        let mut controller = fixture.open();
        certify(&mut controller);
        let first = create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        let moved = drive(&mut controller, "tenant_a", first, &[Quiescing]);

        controller.upsert_agent_profile(profile(false)).unwrap();
        let replay = create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        assert_eq!(replay, moved);
        assert!(matches!(
            create(&mut controller, "tenant_a", "idem-2", "exec_2", "migration_2"),
            Err(ControllerError::PortabilityBlocked(_))
        ));
        assert!(matches!(
            create(&mut controller, "tenant_a", "idem-1", "exec_2", "migration_2"),
            Err(ControllerError::IdempotencyConflict)
        ));

        controller.upsert_agent_profile(profile(true)).unwrap();
        let other_tenant = create(&mut controller, "tenant_b", "idem-1", "exec_1", "migration_1").unwrap();
        assert_eq!(other_tenant.tenant_id, id::<TenantId>("tenant_b"));
        assert_eq!(other_tenant.phase, Preparing);
    }

    // P2-3 (no parallel migrations per execution, retention window)
    #[test]
    fn one_active_migration_per_execution_and_records_expire() {
        let fixture = Fixture::new("retention");
        let mut controller = fixture.open().with_idempotency_retention_ms(1_000);
        certify(&mut controller);
        let first = create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        assert!(matches!(
            create(&mut controller, "tenant_a", "idem-2", "exec_1", "migration_2"),
            Err(ControllerError::ActiveMigrationExists(active)) if active == first.migration_id
        ));
        let aborted = controller
            .abort(&principal("tenant_a"), &first.migration_id, first.state_version)
            .unwrap();
        create(&mut controller, "tenant_a", "idem-2", "exec_1", "migration_2").unwrap();

        fixture.advance(999);
        assert_eq!(
            create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap(),
            aborted
        );
        fixture.advance(1);
        assert!(matches!(
            create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1"),
            Err(ControllerError::MigrationExists(_))
        ));
        create(&mut controller, "tenant_a", "idem-9", "exec_9", "migration_9").unwrap();
        assert_eq!(controller.state.idempotency.len(), 1);
        drop(controller);
        assert_eq!(fixture.open().state.idempotency.len(), 1);
    }

    // P2-5 naming: the version check is optimistic versioning, not CAS storage.
    #[test]
    fn stale_state_version_is_rejected_without_side_effects() {
        let fixture = Fixture::new("version");
        let mut controller = fixture.open();
        certify(&mut controller);
        let migration = create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        let moved = drive(&mut controller, "tenant_a", migration.clone(), &[Quiescing]);
        let error = controller
            .transition(&principal("tenant_a"), &migration.migration_id, 1, Exporting, "stale")
            .unwrap_err();
        assert_eq!(error.code(), "version_conflict");
        assert_eq!(controller.get(&principal("tenant_a"), &migration.migration_id).unwrap(), moved);
    }

    #[test]
    fn state_survives_reopen_and_rejects_tampered_files() {
        let fixture = Fixture::new("reopen");
        let (migration_id, incarnation) = {
            let mut controller = fixture.open();
            certify(&mut controller);
            let migration = create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
            (migration.migration_id, controller.incarnation().to_owned())
        };
        let reopened = fixture.open();
        assert_eq!(reopened.incarnation(), incarnation);
        assert_eq!(reopened.get(&principal("tenant_a"), &migration_id).unwrap().phase, Preparing);
        drop(reopened);

        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&fixture.path).unwrap()).unwrap();
        value["injected"] = serde_json::json!(true);
        std::fs::write(&fixture.path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(matches!(
            Controller::open(&fixture.path),
            Err(ControllerError::Corrupt(_))
        ));

        value.as_object_mut().unwrap().remove("injected");
        let duplicate = value["migrations"][0].clone();
        value["migrations"].as_array_mut().unwrap().push(duplicate);
        std::fs::write(&fixture.path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(matches!(
            Controller::open(&fixture.path),
            Err(ControllerError::Corrupt(_))
        ));
    }

    fn phase_json(phase: MigrationPhase) -> serde_json::Value {
        serde_json::to_value(phase).unwrap()
    }

    // r2 P2: one writer per data directory
    #[test]
    fn concurrent_second_instance_gets_conflict_and_confirmed_writes_survive() {
        let fixture = Fixture::new("owner-conflict");
        let barrier = std::sync::Barrier::new(2);
        let (first, second) = std::thread::scope(|scope| {
            let open = || {
                barrier.wait();
                fixture.try_open()
            };
            let a = scope.spawn(open);
            let b = scope.spawn(open);
            (a.join().unwrap(), b.join().unwrap())
        });
        let (mut winner, loser) = match (first, second) {
            (Ok(winner), Err(loser)) | (Err(loser), Ok(winner)) => (winner, loser),
            (Ok(_), Ok(_)) => panic!("two controllers own the same directory"),
            (Err(a), Err(b)) => panic!("both opens failed: {a} / {b}"),
        };
        let ControllerError::Conflict { existing } = loser else {
            panic!("expected Conflict, got {loser}");
        };
        assert_eq!(existing, *winner.owner());
        assert_eq!(existing.pid, std::process::id());

        certify(&mut winner);
        let confirmed = create(&mut winner, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        // A late opener (the stale-state writer of the r2 probe) is refused
        // and cannot overwrite the confirmed write.
        assert!(matches!(fixture.try_open(), Err(ControllerError::Conflict { .. })));
        let moved = drive(&mut winner, "tenant_a", confirmed, &[Quiescing]);
        let winner_owner_id = winner.owner().owner_id.clone();
        drop(winner);
        // `owner.lock` stays behind: with flock the file is not the lock, and
        // unlinking it would let the next instance create a fresh inode and
        // lock that while a concurrent opener still holds the old one. The
        // reopen below proves the descriptor close released the lock.
        assert_eq!(
            read_owner(&fixture.dir().join(OWNER_LOCK_FILE)).unwrap().owner_id,
            winner_owner_id
        );

        let reopened = fixture.open();
        assert_eq!(reopened.get(&principal("tenant_a"), &id("migration_1")).unwrap(), moved);
    }

    #[test]
    fn stale_lock_is_taken_over_but_live_or_unreadable_locks_are_not() {
        let fixture = Fixture::new("owner-stale");
        let lock = fixture.dir().join(OWNER_LOCK_FILE);
        let forged = |pid: u32, owner_id: &str| OwnerInfo {
            owner_id: owner_id.into(),
            pid,
            started_at_unix_ms: 1,
            state_schema_version: STATE_SCHEMA_VERSION,
            lock_kind: LockKind::Legacy,
        };

        let live = forged(std::process::id(), "own_other_live");
        std::fs::write(&lock, serde_json::to_vec(&live).unwrap()).unwrap();
        assert!(matches!(
            fixture.try_open(),
            Err(ControllerError::Conflict { existing }) if existing == live
        ));
        assert_eq!(read_owner(&lock), Some(live));

        std::fs::write(&lock, b"not json").unwrap();
        assert!(matches!(fixture.try_open(), Err(ControllerError::OwnerLockUnreadable)));
        assert_eq!(std::fs::read(&lock).unwrap(), b"not json");

        let dead = forged(0x3fff_fff0, "own_dead");
        std::fs::write(&lock, serde_json::to_vec(&dead).unwrap()).unwrap();
        match fixture.try_open() {
            Ok(controller) => {
                assert_ne!(controller.owner().owner_id, dead.owner_id);
                assert_eq!(read_owner(&lock).as_ref(), Some(controller.owner()));
            }
            // Off Unix liveness cannot be probed, so the lock is kept.
            Err(ControllerError::Conflict { existing }) if cfg!(not(unix)) => {
                assert_eq!(existing, dead)
            }
            Err(error) => panic!("unexpected {error}"),
        }
    }

    // r3: a flock record is not a claim on the file. Nothing holds the kernel
    // lock, so it is replaced without probing the pid it names.
    #[test]
    fn flock_record_without_a_holder_is_replaced_without_a_pid_probe() {
        let fixture = Fixture::new("owner-flock-record");
        let lock = fixture.dir().join(OWNER_LOCK_FILE);
        let orphaned = OwnerInfo {
            owner_id: "own_orphaned".into(),
            pid: std::process::id(),
            started_at_unix_ms: 1,
            state_schema_version: STATE_SCHEMA_VERSION,
            lock_kind: LockKind::Flock,
        };
        std::fs::write(&lock, serde_json::to_vec(&orphaned).unwrap()).unwrap();

        let controller = fixture.open();
        assert_eq!(controller.owner().lock_kind, LockKind::Flock);
        assert_ne!(controller.owner().owner_id, orphaned.owner_id);
        assert_eq!(read_owner(&lock).as_ref(), Some(controller.owner()));
    }

    // r4 issue #2: an external `rm owner.lock` leaves the flock holder on an
    // orphan inode while a new instance locks a fresh file, which is two
    // owners. The stale holder must stop instead of overwriting the writes the
    // new owner confirmed.
    #[test]
    fn external_lock_deletion_stops_the_stale_holder_and_keeps_the_new_owners_writes() {
        let fixture = Fixture::new("owner-external-rm");
        let lock = fixture.dir().join(OWNER_LOCK_FILE);
        let mut stale = fixture.open();
        certify(&mut stale);
        let confirmed = create(&mut stale, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        assert!(!stale.needs_review());

        // Exactly what the probe did: unlink the lock from outside.
        std::fs::remove_file(&lock).unwrap();

        assert!(matches!(
            stale.transition(
                &principal("tenant_a"),
                &confirmed.migration_id,
                confirmed.state_version,
                Quiescing,
                "stale write"
            ),
            Err(ControllerError::OwnerLockReplaced)
        ));
        assert!(stale.needs_review());

        // A second instance owns the directory now and confirms its own write.
        let mut fresh = fixture.open();
        assert_ne!(fresh.owner().owner_id, stale.owner().owner_id);
        let fresh_migration =
            create(&mut fresh, "tenant_a", "idem-2", "exec_2", "migration_2").unwrap();

        // Every later write of the stale holder is refused, ...
        assert!(matches!(
            create(&mut stale, "tenant_a", "idem-3", "exec_3", "migration_3"),
            Err(ControllerError::OwnerLockReplaced)
        ));
        assert!(matches!(
            stale.upsert_agent_profile(profile(true)),
            Err(ControllerError::OwnerLockReplaced)
        ));
        assert!(matches!(
            stale.transition(
                &principal("tenant_a"),
                &confirmed.migration_id,
                confirmed.state_version,
                Quiescing,
                "stale retry"
            ),
            Err(ControllerError::OwnerLockReplaced)
        ));

        // ... and the probe's lost write cannot happen: what is on disk is the
        // new owner's state, untouched by the stale holder.
        let on_disk: ControllerState =
            serde_json::from_slice(&std::fs::read(&fixture.path).unwrap()).unwrap();
        assert_eq!(on_disk, fresh.state, "the stale holder overwrote the new owner");
        assert_eq!(on_disk.next_sequence, 3);
        assert!(
            on_disk
                .migrations
                .iter()
                .any(|migration| migration.migration_id == fresh_migration.migration_id)
        );

        // The new owner is unaffected and keeps writing.
        let moved = drive(&mut fresh, "tenant_a", fresh_migration, &[Quiescing]);
        assert_eq!(moved.state_version, 2);
        drop(stale);
        drop(fresh);
        let reopened = fixture.open();
        assert_eq!(reopened.get(&principal("tenant_a"), &id("migration_2")).unwrap(), moved);
    }

    // r4 issue #2: the same detection covers a lock replaced by a different
    // file at the same path — same name, new inode, so the flock protects
    // nothing.
    #[test]
    fn an_external_lock_replacement_is_detected_like_a_deletion() {
        let fixture = Fixture::new("owner-external-replace");
        let lock = fixture.dir().join(OWNER_LOCK_FILE);
        let mut stale = fixture.open();
        certify(&mut stale);
        let confirmed = create(&mut stale, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        let before: ControllerState =
            serde_json::from_slice(&std::fs::read(&fixture.path).unwrap()).unwrap();

        let elsewhere = fixture.dir().join("replacement");
        std::fs::write(&elsewhere, b"{}").unwrap();
        std::fs::rename(&elsewhere, &lock).unwrap();

        assert!(matches!(
            stale.transition(
                &principal("tenant_a"),
                &confirmed.migration_id,
                confirmed.state_version,
                Quiescing,
                "stale write"
            ),
            Err(ControllerError::OwnerLockReplaced)
        ));
        assert!(stale.needs_review());
        let after: ControllerState =
            serde_json::from_slice(&std::fs::read(&fixture.path).unwrap()).unwrap();
        assert_eq!(after, before);
    }

    // r4 issue #2: the stop is latched. Putting the original inode back at the
    // path satisfies `same_file` again, and a controller that already lost its
    // lock must still refuse to write.
    #[test]
    fn a_lost_lock_stays_lost_even_when_the_original_inode_returns() {
        let fixture = Fixture::new("owner-latch");
        let lock = fixture.dir().join(OWNER_LOCK_FILE);
        let backup = fixture.dir().join("lock-backup");
        let mut stale = fixture.open();
        certify(&mut stale);
        let confirmed = create(&mut stale, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        std::fs::hard_link(&lock, &backup).unwrap();

        std::fs::remove_file(&lock).unwrap();
        assert!(matches!(
            stale.transition(
                &principal("tenant_a"),
                &confirmed.migration_id,
                confirmed.state_version,
                Quiescing,
                "stale write"
            ),
            Err(ControllerError::OwnerLockReplaced)
        ));

        // The same inode, so `same_file` alone would let the write through.
        std::fs::hard_link(&backup, &lock).unwrap();
        let before: ControllerState =
            serde_json::from_slice(&std::fs::read(&fixture.path).unwrap()).unwrap();
        assert!(matches!(
            stale.transition(
                &principal("tenant_a"),
                &confirmed.migration_id,
                confirmed.state_version,
                Quiescing,
                "stale retry"
            ),
            Err(ControllerError::OwnerLockReplaced)
        ));
        assert!(stale.needs_review());
        let after: ControllerState =
            serde_json::from_slice(&std::fs::read(&fixture.path).unwrap()).unwrap();
        assert_eq!(after, before);
    }

    // probe13: 16 threads x 1200 rounds of concurrent acquire. The r3 probe
    // saw two live owners and a confirmed write disappear with them.
    #[test]
    fn probe13_concurrent_acquire_never_yields_two_live_owners() {
        const THREADS: usize = 16;
        const ROUNDS: usize = 1200;
        let fixture = Fixture::new("owner-probe13");
        let lock = fixture.dir().join(OWNER_LOCK_FILE);
        let confirmed_writes = AtomicU64::new(0);
        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    for _ in 0..ROUNDS {
                        match fixture.try_open() {
                            Ok(controller) => {
                                // One confirmed write per owner: a rejected
                                // create is audited and persisted before the
                                // error returns. Retention keeps the state
                                // file small; next_sequence still counts
                                // every applied write.
                                let mut controller = controller.with_audit_retention_events(1);
                                assert!(
                                    create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1")
                                        .is_err()
                                );
                                confirmed_writes.fetch_add(1, Ordering::SeqCst);
                            }
                            Err(ControllerError::Conflict { .. }) => {}
                            Err(error) => panic!("unexpected {error}"),
                        }
                    }
                });
            }
        });

        assert_eq!(
            peak_live_owners(&lock),
            1,
            "two instances held the directory at the same time"
        );
        assert!(confirmed_writes.load(Ordering::SeqCst) > 0);
        let reopened = fixture.open();
        assert_eq!(
            reopened.state.next_sequence,
            1 + confirmed_writes.load(Ordering::SeqCst),
            "a confirmed write was lost"
        );
    }

    // r3: a holder killed with SIGKILL must not wedge the directory. The kernel
    // drops the flock with the descriptor, so the next open owns the directory
    // without any takeover path.
    #[test]
    #[cfg(unix)]
    fn lock_is_released_when_the_holder_is_killed() {
        let fixture = Fixture::new("owner-kill");
        let ready = fixture.dir().join("holder-ready");
        let mut holder = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::owner_lock_holder_helper", "--ignored"])
            .env("EVOREMOTE_HOLDER_STATE", &fixture.path)
            .env("EVOREMOTE_HOLDER_READY", &ready)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !ready.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "holder never took the lock"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        let held = read_owner(&fixture.dir().join(OWNER_LOCK_FILE)).unwrap();
        assert_ne!(held.pid, std::process::id());
        assert!(matches!(
            fixture.try_open(),
            Err(ControllerError::Conflict { existing }) if existing == held
        ));

        holder.kill().unwrap();
        assert!(!holder.wait().unwrap().success());

        let reopened = fixture.open();
        assert_ne!(reopened.owner().owner_id, held.owner_id);
        assert_eq!(reopened.owner().lock_kind, LockKind::Flock);
    }

    #[test]
    #[ignore = "spawned by lock_is_released_when_the_holder_is_killed"]
    fn owner_lock_holder_helper() {
        let (Ok(state), Ok(ready)) = (
            std::env::var("EVOREMOTE_HOLDER_STATE"),
            std::env::var("EVOREMOTE_HOLDER_READY"),
        ) else {
            return;
        };
        let controller = Controller::open(state).unwrap();
        std::fs::write(ready, controller.owner().owner_id.clone()).unwrap();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    }

    #[test]
    fn temp_writes_stay_in_private_scratch_and_files_are_owner_only() {
        let fixture = Fixture::new("owner-scratch");
        let mut controller = fixture.open();
        certify(&mut controller);
        create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        let scratch = fixture.dir().join(format!(".scratch-{}", controller.owner().owner_id));
        assert!(scratch.is_dir());
        assert!(!fixture.path.with_extension("tmp").exists());
        assert!(std::fs::read_dir(&scratch).unwrap().next().is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&fixture.path), 0o600);
            assert_eq!(mode(&fixture.dir().join(OWNER_LOCK_FILE)), 0o600);
            assert_eq!(mode(&scratch), 0o700);
        }
        drop(controller);
        assert!(!scratch.exists());
    }

    // r2 Comment: create rejections are audited
    #[test]
    fn rejected_creates_are_audited() {
        let fixture = Fixture::new("create-audit");
        let mut controller = fixture.open();
        assert!(create(&mut controller, "tenant_a", "idem-0", "exec_1", "migration_0").is_err());
        certify(&mut controller);
        create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        assert!(create(&mut controller, "tenant_a", "idem-1", "exec_2", "migration_2").is_err());
        assert!(create(&mut controller, "tenant_a", "idem-2", "exec_2", "migration_1").is_err());
        assert!(create(&mut controller, "tenant_a", "idem-3", "exec_1", "migration_3").is_err());
        // A replay is not a rejection.
        create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        drop(controller);

        let reopened = fixture.open();
        let events = reopened.audit_events(&principal("tenant_a"));
        let outcomes: Vec<(String, AuditOutcome)> = events
            .iter()
            .map(|event| (event.migration_id.to_string(), event.outcome.clone()))
            .collect();
        assert_eq!(
            outcomes,
            vec![
                ("migration_0".into(), AuditOutcome::Rejected("portability_blocked".into())),
                ("migration_1".into(), AuditOutcome::Applied),
                ("migration_2".into(), AuditOutcome::Rejected("idempotency_conflict".into())),
                ("migration_1".into(), AuditOutcome::Rejected("migration_exists".into())),
                ("migration_3".into(), AuditOutcome::Rejected("active_migration_exists".into())),
            ]
        );
        assert!(events.iter().all(|event| event.to == Preparing));
        assert!(reopened.audit_events(&principal("tenant_b")).is_empty());
    }

    // r2 Comment: audit retention
    #[test]
    fn audit_log_is_capped_and_sequence_stays_monotonic() {
        let fixture = Fixture::new("audit-retention");
        let mut controller = fixture.open().with_audit_retention_events(3);
        certify(&mut controller);
        let migration = create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        drive(&mut controller, "tenant_a", migration, &TO_READY);
        let sequences: Vec<u64> = controller
            .audit_events(&principal("tenant_a"))
            .iter()
            .map(|event| event.sequence)
            .collect();
        assert_eq!(sequences, vec![3, 4, 5]);
        assert_eq!(controller.state.next_sequence, 6);
        drop(controller);
        let reopened = fixture.open();
        assert_eq!(reopened.state.audit.len(), 3);
        assert_eq!(reopened.state.audit.last().unwrap().to, Ready);
    }

    // r2 Comment: validator checks review_origin and audit ordering
    #[test]
    fn validator_rejects_inconsistent_review_origin_and_audit_order() {
        let fixture = Fixture::new("validator");
        {
            let mut controller = fixture.open();
            certify(&mut controller);
            create(&mut controller, "tenant_a", "idem-1", "exec_1", "migration_1").unwrap();
        }
        let good: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&fixture.path).unwrap()).unwrap();
        let null = serde_json::Value::Null;
        let cases = [
            (Blocked, null.clone()),
            (NeedsReview, null.clone()),
            (Blocked, phase_json(SourceReleased)),
            (NeedsReview, phase_json(Blocked)),
            (NeedsReview, phase_json(Aborted)),
            (Preparing, phase_json(Ready)),
        ];
        for (phase, origin) in cases {
            let mut value = good.clone();
            value["migrations"][0]["phase"] = phase_json(phase);
            value["migrations"][0]["review_origin"] = origin.clone();
            std::fs::write(&fixture.path, serde_json::to_vec(&value).unwrap()).unwrap();
            assert!(
                matches!(fixture.try_open(), Err(ControllerError::Corrupt(_))),
                "accepted {phase:?} with origin {origin}"
            );
        }
        for (phase, origin) in [(Blocked, Ready), (NeedsReview, SourceReleased), (NeedsReview, Committed)] {
            let mut value = good.clone();
            value["migrations"][0]["phase"] = phase_json(phase);
            value["migrations"][0]["review_origin"] = phase_json(origin);
            std::fs::write(&fixture.path, serde_json::to_vec(&value).unwrap()).unwrap();
            assert!(fixture.try_open().is_ok(), "rejected {phase:?} with origin {origin:?}");
        }

        let mut value = good.clone();
        let audit = value["audit"].as_array_mut().unwrap();
        let last = audit.last().unwrap().clone();
        audit.push(last);
        std::fs::write(&fixture.path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(matches!(fixture.try_open(), Err(ControllerError::Corrupt(_))));
    }
}
