use crate::client::ClientError;
use crate::runtime::RuntimeState;

#[derive(Clone, Debug)]
pub enum EffectError {
    LocalFrozen {
        operation_id: String,
    },
    Rejected {
        operation_id: String,
        code: String,
        message: String,
    },
    SimulatedCrash {
        operation_id: String,
        class: String,
    },
    ApplyFailed {
        operation_id: String,
        code: String,
        message: String,
    },
    Persistence {
        message: String,
    },
}

impl EffectError {
    pub fn code(&self) -> &str {
        match self {
            EffectError::LocalFrozen { .. } => "runner_locally_frozen",
            EffectError::Rejected { code, .. } => code,
            EffectError::SimulatedCrash { .. } => "simulated_crash",
            EffectError::ApplyFailed { code, .. } => code,
            EffectError::Persistence { .. } => "persistence_failed",
        }
    }

    pub fn operation_id(&self) -> Option<&str> {
        match self {
            EffectError::LocalFrozen { operation_id }
            | EffectError::Rejected { operation_id, .. }
            | EffectError::SimulatedCrash { operation_id, .. }
            | EffectError::ApplyFailed { operation_id, .. } => Some(operation_id),
            EffectError::Persistence { .. } => None,
        }
    }

    pub fn is_simulated_crash(&self) -> bool {
        matches!(self, EffectError::SimulatedCrash { .. })
    }

    pub fn message(&self) -> String {
        match self {
            EffectError::LocalFrozen { .. } => "effect rejected locally: runner frozen".to_string(),
            EffectError::Rejected { code, message, .. } => format!("{code}: {message}"),
            EffectError::SimulatedCrash {
                operation_id,
                class,
            } => {
                format!("simulated crash after {class} apply for {operation_id}")
            }
            EffectError::ApplyFailed { code, message, .. } => format!("{code}: {message}"),
            EffectError::Persistence { message } => format!("persistence_failed: {message}"),
        }
    }
}

impl std::fmt::Display for EffectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for EffectError {}

#[derive(Clone, Debug)]
pub enum RunnerError {
    Io(String),
    Persistence(String),
    PersistenceBlocked,
    OwnerConflict {
        dir: String,
    },
    StateCorrupt(String),
    IdentityMismatch(String),
    IllegalTransition {
        from: RuntimeState,
        to: RuntimeState,
    },
    AttemptNotFound(String),
    AttemptConflict(String),
    BlockedForReview(String),
    NoActiveAttempt,
    Controller(ClientError),
    Restore {
        code: String,
        message: String,
    },
    PackageRejected {
        code: String,
        message: String,
    },
    EffectRejected {
        code: String,
        operation_id: String,
        message: String,
    },
    Protocol(String),
    Acp(String),
    Effect(EffectError),
    ArtifactMissing(Vec<String>),
    InvalidConfig(String),
}

impl RunnerError {
    pub fn code(&self) -> String {
        match self {
            RunnerError::Io(_) => "io_error".to_string(),
            RunnerError::Persistence(_) => "persistence_failed".to_string(),
            RunnerError::PersistenceBlocked => "persistence_blocked".to_string(),
            RunnerError::OwnerConflict { .. } => "owner_conflict".to_string(),
            RunnerError::StateCorrupt(_) => "state_corrupt".to_string(),
            RunnerError::IdentityMismatch(_) => "runner_identity_mismatch".to_string(),
            RunnerError::IllegalTransition { .. } => "runtime_transition_denied".to_string(),
            RunnerError::AttemptNotFound(_) => "attempt_not_found".to_string(),
            RunnerError::AttemptConflict(_) => "attempt_conflict".to_string(),
            RunnerError::BlockedForReview(_) => "blocked_for_review".to_string(),
            RunnerError::NoActiveAttempt => "no_active_attempt".to_string(),
            RunnerError::Controller(err) => err.code(),
            RunnerError::Restore { code, .. } => code.clone(),
            RunnerError::PackageRejected { code, .. } => code.clone(),
            RunnerError::EffectRejected { code, .. } => code.clone(),
            RunnerError::Protocol(_) => "protocol_error".to_string(),
            RunnerError::Acp(_) => "acp_error".to_string(),
            RunnerError::Effect(err) => err.code().to_string(),
            RunnerError::ArtifactMissing(_) => "artifact_missing".to_string(),
            RunnerError::InvalidConfig(_) => "invalid_config".to_string(),
        }
    }
}

impl std::fmt::Display for RunnerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunnerError::Io(msg) => write!(f, "io_error: {msg}"),
            RunnerError::Persistence(msg) => write!(f, "persistence_failed: {msg}"),
            RunnerError::PersistenceBlocked => {
                write!(
                    f,
                    "persistence_blocked: runner state store is latched blocked"
                )
            }
            RunnerError::OwnerConflict { dir } => {
                write!(f, "owner_conflict: another runner instance owns {dir}")
            }
            RunnerError::StateCorrupt(msg) => write!(f, "state_corrupt: {msg}"),
            RunnerError::IdentityMismatch(msg) => write!(f, "runner_identity_mismatch: {msg}"),
            RunnerError::IllegalTransition { from, to } => {
                write!(f, "runtime_transition_denied: {from} -> {to}")
            }
            RunnerError::AttemptNotFound(id) => write!(f, "attempt_not_found: {id}"),
            RunnerError::AttemptConflict(msg) => write!(f, "attempt_conflict: {msg}"),
            RunnerError::BlockedForReview(msg) => write!(f, "blocked_for_review: {msg}"),
            RunnerError::NoActiveAttempt => write!(f, "no_active_attempt"),
            RunnerError::Controller(err) => write!(f, "controller_error: {err}"),
            RunnerError::Restore { code, message } => {
                write!(f, "restore_rejected: {code}: {message}")
            }
            RunnerError::PackageRejected { code, message } => {
                write!(f, "package_rejected: {code}: {message}")
            }
            RunnerError::EffectRejected {
                code,
                operation_id,
                message,
            } => write!(f, "effect_rejected: {code} ({operation_id}): {message}"),
            RunnerError::Protocol(msg) => write!(f, "protocol_error: {msg}"),
            RunnerError::Acp(msg) => write!(f, "acp_error: {msg}"),
            RunnerError::Effect(err) => write!(f, "effect_error: {err}"),
            RunnerError::ArtifactMissing(paths) => {
                write!(f, "artifact_missing: {}", paths.join(","))
            }
            RunnerError::InvalidConfig(msg) => write!(f, "invalid_config: {msg}"),
        }
    }
}

impl std::error::Error for RunnerError {}

impl From<std::io::Error> for RunnerError {
    fn from(err: std::io::Error) -> Self {
        RunnerError::Io(err.to_string())
    }
}

impl From<ClientError> for RunnerError {
    fn from(err: ClientError) -> Self {
        RunnerError::Controller(err)
    }
}

impl From<EffectError> for RunnerError {
    fn from(err: EffectError) -> Self {
        match err {
            EffectError::Persistence { message } => RunnerError::Persistence(message),
            other => RunnerError::Effect(other),
        }
    }
}
