//! EvoRemote Runner: restore a handed-off task from persisted state, resume
//! the ACP session, execute tool effects under the E2 execution-right
//! transaction, and produce verifiable results.
//!
//! Invariants:
//! - One writer per runner state directory: `flock(LOCK_EX | LOCK_NB)` on
//!   `owner.lock`, held for the process lifetime and never unlinked; the kernel
//!   releases it on process death.
//! - All state mutations are persist-first: a candidate copy is written to a
//!   private 0700 temp directory, fsynced, renamed, parent fsynced, and only
//!   then swapped into memory. A failed persist latches the store blocked and
//!   leaves memory unchanged.
//! - Runtime attempt transitions go through `runtime::check_transition` and
//!   every rejection is persisted as an audit record.
//! - Side effects are gated: local freeze check -> persist dispatch intent ->
//!   controller dispatch accept -> persist applying -> apply -> persist
//!   completion. Effects left applying across a runner restart become
//!   `unknown_requires_review` with `zero_increment_claim=false` and are never
//!   replayed.
//! - Terminal processes run in their own process group (`setpgid(0,0)`) and
//!   stop evidence records tracked descendants, killed pids, alive-after and a
//!   `stop_confirmed` verdict.

pub mod acp;
pub mod client;
pub mod effects;
pub mod error;
pub mod fsutil;
pub mod restore;
pub mod runner;
pub mod runtime;
pub mod state;
pub mod terminal;
pub mod toolhost;

pub use client::{
    AckStartView, ApprovalCreateView, BarrierView, ClientError, ControllerClient, DispatchView,
    EventAck, HeartbeatView, LeaseBeginView, LeaseSettleView, LeaseView, ReconcileView,
    Registration, StartClaimView,
};
pub use effects::{EffectGate, FaultTarget, FsWriteOutcome, NetworkOutcome};
pub use error::{EffectError, RunnerError};
pub use restore::{
    HANDOFF_PAYLOAD_SCHEMA_VERSION, HandoffPayloadV1, RestoreReport, WorkspaceSnapshotFile,
    restore_handoff, session_state_digest, workspace_files_digest,
};
pub use runner::{
    AttemptInfo, AttemptStart, BeginRequest, CancelOutcome, PromptOutcome, Runner, RunnerConfig,
    RunnerShared, StartAssignment, artifacts_digest, read_workspace_snapshot, snapshot_artifacts,
};
pub use runtime::{RuntimeState, RuntimeTransitionError, check_transition};
pub use state::{
    ApprovalRecoveryReport, ApprovalTrackingRecord, AttemptContext, AttemptRecord,
    BarrierTrackingRecord, EffectRecord, EffectReview, EffectState, ExecutionResult,
    LeaseTrackingRecord, LocalEvent, RecoveryReport, RecoveryResult, RunnerAudit, RunnerState,
    RunnerStore,
};
pub use terminal::{
    ReleaseOutcome, StopEvidence, TerminalError, TerminalExit, TerminalHandle, TerminalManager,
    TerminalOutput, TerminalSpec, process_alive, terminate_orphaned_tree,
};
pub use toolhost::{
    ApprovalAnswerDelivery, ConsumedApproval, ControllerApprovalConfig, LeaseSettlement,
    PermissionMode, RpcError, ToolHost,
};
