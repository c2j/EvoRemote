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

use evoremote_protocol::{
    AgentId, AgentVersion, AuthenticatedPrincipal, CreateHandoffBody, IdempotencyKey, MigrationId,
    MigrationPhase, MigrationSnapshot, PortabilityGate, TenantId, UserId, valid_sha256,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const STATE_SCHEMA_VERSION: u32 = 2;
pub const DEFAULT_IDEMPOTENCY_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;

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

#[derive(Debug)]
pub enum ControllerError {
    Io(std::io::Error),
    Corrupt(String),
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
}

impl Controller {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, ControllerError> {
        Self::open_with_clock(path, Box::new(system_now_ms))
    }

    pub fn open_with_clock(path: impl Into<PathBuf>, clock: Clock) -> Result<Self, ControllerError> {
        let path = path.into();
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
        })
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

    pub fn create_handoff(
        &mut self,
        principal: &AuthenticatedPrincipal,
        idempotency_key: &IdempotencyKey,
        body: CreateHandoffBody,
    ) -> Result<MigrationSnapshot, ControllerError> {
        let now = (self.clock)();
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
    fn commit_state(&mut self, candidate: ControllerState) -> Result<(), ControllerError> {
        persist(&self.path, &candidate)?;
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

fn persist(path: &Path, state: &ControllerState) -> Result<(), ControllerError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let tmp = path.with_extension("tmp");
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|error| ControllerError::Corrupt(error.to_string()))?;
    {
        use std::io::Write;
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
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

        fn open(&self) -> Controller {
            let clock = self.clock.clone();
            Controller::open_with_clock(&self.path, Box::new(move || clock.load(Ordering::SeqCst)))
                .unwrap()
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
        assert!(!fixture.path.exists());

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
}
