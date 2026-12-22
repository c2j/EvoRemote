use serde::{Deserialize, Serialize};

/// Runner-side attempt runtime states. These are independent of Controller
/// `MigrationPhase` and have their own strict transition table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeState {
    Running,
    WaitingApproval,
    Blocked,
    Stopping,
    Stopped,
}

impl RuntimeState {
    pub fn as_str(self) -> &'static str {
        match self {
            RuntimeState::Running => "running",
            RuntimeState::WaitingApproval => "waiting_approval",
            RuntimeState::Blocked => "blocked",
            RuntimeState::Stopping => "stopping",
            RuntimeState::Stopped => "stopped",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "running" => Some(RuntimeState::Running),
            "waiting_approval" => Some(RuntimeState::WaitingApproval),
            "blocked" => Some(RuntimeState::Blocked),
            "stopping" => Some(RuntimeState::Stopping),
            "stopped" => Some(RuntimeState::Stopped),
            _ => None,
        }
    }

    pub fn allows(self, next: RuntimeState) -> bool {
        use RuntimeState::*;
        matches!(
            (self, next),
            (Running, WaitingApproval)
                | (Running, Blocked)
                | (Running, Stopping)
                | (WaitingApproval, Running)
                | (WaitingApproval, Blocked)
                | (WaitingApproval, Stopping)
                | (Blocked, Running)
                | (Blocked, Stopping)
                | (Stopping, Stopped)
        )
    }

    pub fn allowed_next(self) -> Vec<RuntimeState> {
        use RuntimeState::*;
        [Running, WaitingApproval, Blocked, Stopping, Stopped]
            .into_iter()
            .filter(|next| self.allows(*next))
            .collect()
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, RuntimeState::Stopped)
    }
}

impl std::fmt::Display for RuntimeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// All runtime transitions must go through this check. Callers persist the
/// rejection audit before surfacing the error.
pub fn check_transition(from: RuntimeState, to: RuntimeState) -> Result<(), RuntimeTransitionError> {
    if from.allows(to) {
        Ok(())
    } else {
        Err(RuntimeTransitionError { from, to })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeTransitionError {
    pub from: RuntimeState,
    pub to: RuntimeState,
}

impl std::fmt::Display for RuntimeTransitionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "runtime_transition_denied: {} -> {}",
            self.from, self.to
        )
    }
}

impl std::error::Error for RuntimeTransitionError {}
