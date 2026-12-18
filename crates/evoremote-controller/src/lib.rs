use evoremote_protocol::{
    AuthenticatedPrincipal, ExecutionOwner, MigrationId, MigrationPhase, MigrationSnapshot,
    PortabilityEvidence, TaskId, TenantId,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const STATE_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerState {
    pub schema_version: u32,
    pub incarnation: String,
    pub next_sequence: u64,
    pub migrations: Vec<MigrationSnapshot>,
    pub idempotency: Vec<IdempotencyRecord>,
    pub audit: Vec<AuditEvent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub tenant_id: TenantId,
    pub key: String,
    pub request_fingerprint: String,
    pub migration_id: MigrationId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub sequence: u64,
    pub tenant_id: TenantId,
    pub migration_id: MigrationId,
    pub from: Option<MigrationPhase>,
    pub to: MigrationPhase,
    pub reason: String,
}

#[derive(Debug)]
pub enum ControllerError {
    Io(std::io::Error),
    Corrupt(String),
    TenantMismatch,
    MigrationNotFound(MigrationId),
    IdempotencyConflict,
    PortabilityBlocked(Vec<evoremote_protocol::PortabilityGate>),
    CasConflict {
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

impl std::fmt::Display for ControllerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "controller io: {error}"),
            Self::Corrupt(reason) => write!(f, "controller state corrupt: {reason}"),
            Self::TenantMismatch => f.write_str("resource does not belong to authenticated tenant"),
            Self::MigrationNotFound(id) => write!(f, "migration {id} not found"),
            Self::IdempotencyConflict => {
                f.write_str("idempotency key conflicts with a different request")
            }
            Self::PortabilityBlocked(gates) => {
                write!(f, "handoff blocked by {} portability gates", gates.len())
            }
            Self::CasConflict { expected, actual } => write!(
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

pub struct Controller {
    path: PathBuf,
    pub state: ControllerState,
}

impl Controller {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, ControllerError> {
        let path = path.into();
        let state = if path.exists() {
            let bytes = std::fs::read(&path)?;
            let state: ControllerState = serde_json::from_slice(&bytes)
                .map_err(|error| ControllerError::Corrupt(error.to_string()))?;
            if state.schema_version != STATE_SCHEMA_VERSION || state.next_sequence == 0 {
                return Err(ControllerError::Corrupt(
                    "unsupported schema or sequence".into(),
                ));
            }
            state
        } else {
            ControllerState {
                schema_version: STATE_SCHEMA_VERSION,
                incarnation: new_incarnation(),
                next_sequence: 1,
                migrations: Vec::new(),
                idempotency: Vec::new(),
                audit: Vec::new(),
            }
        };
        Ok(Self { path, state })
    }

    pub fn create_handoff(
        &mut self,
        principal: &AuthenticatedPrincipal,
        task_id: TaskId,
        execution_id: evoremote_protocol::ExecutionId,
        migration_id: MigrationId,
        owner: ExecutionOwner,
        request_fingerprint: String,
        idempotency_key: String,
        evidence: &PortabilityEvidence,
    ) -> Result<MigrationSnapshot, ControllerError> {
        if !evidence.permits_handoff() {
            return Err(ControllerError::PortabilityBlocked(evidence.unmet_gates()));
        }
        if let Some(existing) =
            self.state.idempotency.iter().find(|record| {
                record.tenant_id == principal.tenant_id && record.key == idempotency_key
            })
        {
            if existing.request_fingerprint != request_fingerprint {
                return Err(ControllerError::IdempotencyConflict);
            }
            return self
                .state
                .migrations
                .iter()
                .find(|migration| migration.migration_id == existing.migration_id)
                .cloned()
                .ok_or_else(|| ControllerError::Corrupt("idempotency target missing".into()));
        }
        let snapshot = MigrationSnapshot {
            tenant_id: principal.tenant_id.clone(),
            task_id,
            execution_id,
            migration_id: migration_id.clone(),
            phase: MigrationPhase::Preparing,
            owner,
            state_version: 1,
            manifest_digest: None,
            image_digest: Some(evidence.target_image_digest.clone()),
            current_attempt: None,
        };
        self.state.migrations.push(snapshot.clone());
        self.state.idempotency.push(IdempotencyRecord {
            tenant_id: principal.tenant_id.clone(),
            key: idempotency_key,
            request_fingerprint,
            migration_id,
        });
        self.persist()?;
        Ok(snapshot)
    }

    pub fn transition(
        &mut self,
        principal: &AuthenticatedPrincipal,
        migration_id: &MigrationId,
        expected_version: u64,
        next: MigrationPhase,
        reason: impl Into<String>,
    ) -> Result<MigrationSnapshot, ControllerError> {
        let index = self.find_owned(principal, migration_id)?;
        let current = self.state.migrations[index].clone();
        if current.state_version != expected_version {
            return Err(ControllerError::CasConflict {
                expected: expected_version,
                actual: current.state_version,
            });
        }
        if !current.phase.allows(next) {
            return Err(ControllerError::InvalidTransition {
                from: current.phase,
                to: next,
            });
        }
        self.state.migrations[index].phase = next;
        self.state.migrations[index].state_version += 1;
        self.state.next_sequence += 1;
        self.state.audit.push(AuditEvent {
            sequence: self.state.next_sequence - 1,
            tenant_id: current.tenant_id,
            migration_id: current.migration_id,
            from: Some(current.phase),
            to: next,
            reason: reason.into(),
        });
        let updated = self.state.migrations[index].clone();
        self.persist()?;
        Ok(updated)
    }

    pub fn abort(
        &mut self,
        principal: &AuthenticatedPrincipal,
        migration_id: &MigrationId,
        expected_version: u64,
    ) -> Result<MigrationSnapshot, ControllerError> {
        let phase = self.find_owned(principal, migration_id)?;
        let current = self.state.migrations[phase].phase;
        if !matches!(
            current,
            MigrationPhase::Preparing
                | MigrationPhase::Quiescing
                | MigrationPhase::Exporting
                | MigrationPhase::Validating
                | MigrationPhase::Ready
        ) {
            return Err(ControllerError::NotAbortable(current));
        }
        self.transition(
            principal,
            migration_id,
            expected_version,
            MigrationPhase::Aborted,
            "explicit abort",
        )
    }

    pub fn commit(
        &mut self,
        principal: &AuthenticatedPrincipal,
        migration_id: &MigrationId,
        expected_version: u64,
    ) -> Result<MigrationSnapshot, ControllerError> {
        let index = self.find_owned(principal, migration_id)?;
        let current = &self.state.migrations[index];
        if current.phase != MigrationPhase::SourceReleased {
            return Err(ControllerError::NotCommittable(current.phase));
        }
        self.transition(
            principal,
            migration_id,
            expected_version,
            MigrationPhase::Committed,
            "owner commit",
        )
    }

    pub fn get(
        &self,
        principal: &AuthenticatedPrincipal,
        migration_id: &MigrationId,
    ) -> Result<MigrationSnapshot, ControllerError> {
        self.find_owned(principal, migration_id)
            .map(|index| self.state.migrations[index].clone())
    }

    fn find_owned(
        &self,
        principal: &AuthenticatedPrincipal,
        migration_id: &MigrationId,
    ) -> Result<usize, ControllerError> {
        let index = self
            .state
            .migrations
            .iter()
            .position(|migration| migration.migration_id == *migration_id)
            .ok_or_else(|| ControllerError::MigrationNotFound(migration_id.clone()))?;
        if self.state.migrations[index].tenant_id != principal.tenant_id {
            return Err(ControllerError::TenantMismatch);
        }
        Ok(index)
    }

    fn persist(&self) -> Result<(), ControllerError> {
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let tmp = self.path.with_extension("tmp");
        let bytes = serde_json::to_vec_pretty(&self.state)
            .map_err(|error| ControllerError::Corrupt(error.to_string()))?;
        {
            let mut file = std::fs::File::create(&tmp)?;
            use std::io::Write;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        std::fs::rename(tmp, &self.path)?;
        Ok(())
    }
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

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "evoremote-controller-{name}-{}",
            std::process::id()
        ))
    }

    fn principal(tenant: &str) -> AuthenticatedPrincipal {
        AuthenticatedPrincipal {
            tenant_id: TenantId(tenant.into()),
            subject: evoremote_protocol::UserId("user_1".into()),
            roles: vec!["operator".into()],
        }
    }

    fn evidence() -> PortabilityEvidence {
        PortabilityEvidence {
            agent_id: "opencode".into(),
            agent_version: "2.5.1".into(),
            target_image_digest: format!("sha256:{}", "a".repeat(64)),
            native_state_export_verified: true,
            same_host_resume_verified: true,
            cross_directory_resume_verified: true,
            cross_host_resume_verified: true,
            target_linux_resume_verified: true,
            workspace_consistency_verified: true,
            quiescence_and_process_exit_verified: true,
            secret_boundary_reviewed: true,
        }
    }

    fn owner() -> ExecutionOwner {
        ExecutionOwner {
            kind: evoremote_protocol::OwnerKind::LocalRunner,
            runner_id: evoremote_protocol::RunnerId("runner_1".into()),
            attempt_id: evoremote_protocol::AttemptId("attempt_1".into()),
            execution_epoch: 1,
        }
    }

    fn create(controller: &mut Controller, tenant: &str) -> MigrationSnapshot {
        controller
            .create_handoff(
                &principal(tenant),
                TaskId("task_1".into()),
                evoremote_protocol::ExecutionId("exec_1".into()),
                MigrationId("migration_1".into()),
                owner(),
                "request-v1".into(),
                "idem-1".into(),
                &evidence(),
            )
            .unwrap()
    }

    #[test]
    fn portability_gate_blocks_handoff_before_any_state_is_written() {
        let path = temp_path("blocked");
        let _ = std::fs::remove_file(&path);
        let mut controller = Controller::open(&path).unwrap();
        let mut bad = evidence();
        bad.cross_directory_resume_verified = false;
        let result = controller.create_handoff(
            &principal("tenant_a"),
            TaskId("task_1".into()),
            evoremote_protocol::ExecutionId("exec_1".into()),
            MigrationId("migration_1".into()),
            owner(),
            "request-v1".into(),
            "idem-1".into(),
            &bad,
        );
        assert!(matches!(
            result,
            Err(ControllerError::PortabilityBlocked(_))
        ));
        assert!(!path.exists());
    }

    #[test]
    fn idempotency_replays_same_request_and_rejects_changed_body() {
        let path = temp_path("idempotency");
        let _ = std::fs::remove_file(&path);
        let mut controller = Controller::open(&path).unwrap();
        let first = create(&mut controller, "tenant_a");
        let replay = controller
            .create_handoff(
                &principal("tenant_a"),
                TaskId("other".into()),
                evoremote_protocol::ExecutionId("other".into()),
                MigrationId("other".into()),
                owner(),
                "request-v1".into(),
                "idem-1".into(),
                &evidence(),
            )
            .unwrap();
        assert_eq!(replay, first);
        let conflict = controller.create_handoff(
            &principal("tenant_a"),
            TaskId("task_2".into()),
            evoremote_protocol::ExecutionId("exec_2".into()),
            MigrationId("migration_2".into()),
            owner(),
            "request-v2".into(),
            "idem-1".into(),
            &evidence(),
        );
        assert!(matches!(
            conflict,
            Err(ControllerError::IdempotencyConflict)
        ));
    }

    #[test]
    fn cas_and_tenant_checks_prevent_stale_or_cross_tenant_writes() {
        let path = temp_path("cas");
        let _ = std::fs::remove_file(&path);
        let mut controller = Controller::open(&path).unwrap();
        let migration = create(&mut controller, "tenant_a");
        assert!(matches!(
            controller.transition(
                &principal("tenant_a"),
                &migration.migration_id,
                99,
                MigrationPhase::Quiescing,
                "stale"
            ),
            Err(ControllerError::CasConflict { .. })
        ));
        assert!(matches!(
            controller.transition(
                &principal("tenant_b"),
                &migration.migration_id,
                1,
                MigrationPhase::Quiescing,
                "cross tenant"
            ),
            Err(ControllerError::TenantMismatch)
        ));
    }

    #[test]
    fn commit_and_abort_are_mutually_exclusive_at_phase_boundary() {
        let path = temp_path("boundary");
        let _ = std::fs::remove_file(&path);
        let mut controller = Controller::open(&path).unwrap();
        let migration = create(&mut controller, "tenant_a");
        let principal = principal("tenant_a");
        let migration = controller
            .transition(
                &principal,
                &migration.migration_id,
                1,
                MigrationPhase::Quiescing,
                "quiesce",
            )
            .unwrap();
        let migration = controller
            .transition(
                &principal,
                &migration.migration_id,
                2,
                MigrationPhase::Exporting,
                "export",
            )
            .unwrap();
        let migration = controller
            .transition(
                &principal,
                &migration.migration_id,
                3,
                MigrationPhase::Validating,
                "validate",
            )
            .unwrap();
        let migration = controller
            .transition(
                &principal,
                &migration.migration_id,
                4,
                MigrationPhase::Ready,
                "ready",
            )
            .unwrap();
        let migration = controller
            .transition(
                &principal,
                &migration.migration_id,
                5,
                MigrationPhase::SourceReleased,
                "release",
            )
            .unwrap();
        assert!(matches!(
            controller.abort(&principal, &migration.migration_id, 6),
            Err(ControllerError::NotAbortable(
                MigrationPhase::SourceReleased
            ))
        ));
        let committed = controller
            .commit(&principal, &migration.migration_id, 6)
            .unwrap();
        assert_eq!(committed.phase, MigrationPhase::Committed);
        assert!(matches!(
            controller.abort(&principal, &migration.migration_id, 7),
            Err(ControllerError::NotAbortable(MigrationPhase::Committed))
        ));
    }

    #[test]
    fn state_survives_reopen_and_preserves_incarnation() {
        let path = temp_path("reopen");
        let _ = std::fs::remove_file(&path);
        let (migration_id, incarnation) = {
            let mut controller = Controller::open(&path).unwrap();
            let migration = create(&mut controller, "tenant_a");
            (migration.migration_id, controller.state.incarnation.clone())
        };
        let reopened = Controller::open(&path).unwrap();
        assert_eq!(reopened.state.incarnation, incarnation);
        assert_eq!(
            reopened
                .get(&principal("tenant_a"), &migration_id)
                .unwrap()
                .phase,
            MigrationPhase::Preparing
        );
    }
}
