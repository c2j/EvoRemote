use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use evoremote_controller::session_portability::PackagePolicy;
use evoremote_protocol::e2::{
    CancelStatusBody, CancelStatusReport, LeaseSettleBody, ReconcileBody, RunnerHeartbeatBody,
    SideEffectClass, StartAckBody, StartClaimBody,
};
use evoremote_protocol::{
    AttemptId, ExecutionId, IdempotencyKey, IntentId, MigrationId, PlatformInstanceId, RunnerId,
    TaskId,
};
use serde_json::{Value, json};

use crate::acp::AcpSession;
use crate::client::{
    AckStartView, ControllerClient, HeartbeatView, LeaseSettleView, ReconcileView, StartClaimView,
};
use crate::effects::{EffectGate, FsWriteOutcome, NetworkOutcome};
use crate::error::{EffectError, RunnerError};
use crate::fsutil::{now_unix_ms, sha256_prefixed};
use crate::restore::{HandoffPayloadV1, RestoreReport, prepare_attempt_workspace, restore_handoff};
use crate::runtime::RuntimeState;
use crate::state::{
    ApprovalRecoveryReport, AttemptContext, AttemptRecord, BarrierTrackingRecord, Clock,
    EffectReview, EffectState, ExecutionResult, LeaseTrackingRecord, RecoveryResult, RunnerStore,
    StopBoundaryKind, side_effect_class_str,
};
use crate::terminal::{StopEvidence, TerminalManager};
use crate::toolhost::{
    ApprovalAnswerDelivery, ConsumedApproval, ControllerApprovalConfig, LeaseSettlement,
    PermissionMode, RpcError, ToolHost, event_body,
};

pub fn system_clock() -> Clock {
    Arc::new(now_unix_ms)
}

pub struct RunnerConfig {
    pub controller_addr: SocketAddr,
    pub runner_id: RunnerId,
    pub runner_token: String,
    pub state_dir: PathBuf,
    pub agent_program: String,
    pub agent_args: Vec<String>,
    pub freeze_lease_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub http_timeout_ms: u64,
    pub acp_timeout_ms: u64,
    pub permission_mode: PermissionMode,
    pub controller_approval: Option<ControllerApprovalConfig>,
    pub auto_heartbeat: bool,
    pub allow_non_loopback: bool,
    pub clock: Clock,
}

impl RunnerConfig {
    pub fn new(
        controller_addr: SocketAddr,
        runner_id: RunnerId,
        runner_token: String,
        state_dir: PathBuf,
    ) -> Self {
        Self {
            controller_addr,
            runner_id,
            runner_token,
            state_dir,
            agent_program: "evoremote-fake-acp-agent".to_string(),
            agent_args: Vec::new(),
            freeze_lease_ms: 10_000,
            heartbeat_interval_ms: 1_000,
            http_timeout_ms: 5_000,
            acp_timeout_ms: 10_000,
            permission_mode: PermissionMode::FailClosed,
            controller_approval: None,
            auto_heartbeat: false,
            allow_non_loopback: false,
            clock: system_clock(),
        }
    }

    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }
}

#[derive(Clone, Debug)]
pub struct StartAssignment {
    pub task_id: TaskId,
    pub execution_id: ExecutionId,
    pub migration_id: MigrationId,
    pub attempt_id: AttemptId,
    pub platform_instance_id: PlatformInstanceId,
    pub execution_epoch: u64,
    pub expected_manifest_digest: String,
    pub policy_version: u64,
}

impl StartAssignment {
    pub fn context(&self) -> AttemptContext {
        AttemptContext {
            task_id: self.task_id.clone(),
            execution_id: self.execution_id.clone(),
            migration_id: self.migration_id.clone(),
            attempt_id: self.attempt_id.clone(),
            execution_epoch: self.execution_epoch,
            platform_instance_id: self.platform_instance_id.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct BeginRequest {
    pub assignment: StartAssignment,
    pub package_bytes: Vec<u8>,
    pub payload: HandoffPayloadV1,
    pub goal: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AttemptInfo {
    pub attempt_id: AttemptId,
    pub session_id: String,
    pub workspace: String,
    pub execution_epoch: u64,
    pub intent_id: IntentId,
    pub restore_report: Option<Value>,
}

#[derive(Clone, Debug)]
pub enum AttemptStart {
    Running(AttemptInfo),
    BlockedForReview {
        attempt_id: AttemptId,
        reviews: Vec<EffectReview>,
    },
    AlreadyCompleted(ExecutionResult),
}

#[derive(Clone, Debug)]
pub struct PromptOutcome {
    pub stop_reason: Option<String>,
    pub updates: Vec<Value>,
}

#[derive(Clone, Debug)]
pub struct CancelOutcome {
    pub attempt_id: AttemptId,
    pub stop_evidences: Vec<StopEvidence>,
    pub exit_status: Option<CancelStatusReport>,
    pub pending_reviews: Vec<EffectReview>,
}

struct HeartbeatState {
    last_ok_unix_ms: Option<u64>,
    started_at_unix_ms: u64,
    last_error: Option<String>,
}

pub struct RunnerShared {
    pub store: Arc<RunnerStore>,
    pub client: Arc<ControllerClient>,
    pub effects: Arc<EffectGate>,
    pub terminals: Arc<TerminalManager>,
    pub freeze_lease_ms: u64,
    pub clock: Clock,
    heartbeat: Mutex<HeartbeatState>,
    active: Mutex<Option<Arc<ToolHost>>>,
}

impl RunnerShared {
    fn active_host(&self) -> Option<Arc<ToolHost>> {
        self.active.lock().expect("active attempt mutex").clone()
    }

    pub fn heartbeat_tick(&self) -> Result<HeartbeatView, RunnerError> {
        let now = (self.clock)();
        let epoch = self.store.attempt().map(|attempt| attempt.execution_epoch);
        let request = RunnerHeartbeatBody {
            execution_epoch: epoch,
        };
        match self.client.heartbeat(request) {
            Ok(view) => {
                {
                    let mut heartbeat = self.heartbeat.lock().expect("heartbeat mutex");
                    heartbeat.last_ok_unix_ms = Some(now);
                    heartbeat.last_error = None;
                }
                if view.frozen || view.requires_reconcile {
                    self.store.freeze_locally("controller_requires_reconcile")?;
                }
                Ok(view)
            }
            Err(err) => {
                let freeze_now = {
                    let mut heartbeat = self.heartbeat.lock().expect("heartbeat mutex");
                    heartbeat.last_error = Some(err.to_string());
                    if err.is_transport() {
                        let base = heartbeat
                            .last_ok_unix_ms
                            .unwrap_or(heartbeat.started_at_unix_ms);
                        now.saturating_sub(base) >= self.freeze_lease_ms
                    } else {
                        // Controller reachable but rejected the heartbeat
                        // (unknown runner, invalid credential, etc.): fail
                        // closed immediately rather than waiting out the lease.
                        true
                    }
                };
                if freeze_now {
                    let reason = if err.is_transport() {
                        format!(
                            "controller_unreachable_freeze_lease_expired:{}ms",
                            self.freeze_lease_ms
                        )
                    } else {
                        format!("controller_rejected_heartbeat:{}", err.code)
                    };
                    self.store.freeze_locally(&reason)?;
                }
                Err(RunnerError::Controller(err))
            }
        }
    }

    fn reconcile_for(
        &self,
        ctx: &AttemptContext,
        requested_epoch: u64,
    ) -> Result<ReconcileView, RunnerError> {
        let body = ReconcileBody {
            task_id: ctx.task_id.clone(),
            execution_epoch: requested_epoch,
            attempt_id: ctx.attempt_id.clone(),
            platform_instance_id: ctx.platform_instance_id.clone(),
        };
        match self.client.reconcile(&body) {
            Ok(view) => {
                let mismatch = if !view.reconciled {
                    Some("reconcile response reconciled=false".to_string())
                } else if view.frozen {
                    Some("reconcile response still frozen=true".to_string())
                } else if view.authoritative_epoch != requested_epoch
                    || view.authoritative_epoch != ctx.execution_epoch
                {
                    Some(format!(
                        "reconcile response authoritative_epoch {} does not match requested/attempt epoch {} (attempt {})",
                        view.authoritative_epoch, requested_epoch, ctx.execution_epoch
                    ))
                } else if view.attempt_id != ctx.attempt_id {
                    Some(format!(
                        "reconcile response attempt_id {} does not match local attempt {}",
                        view.attempt_id, ctx.attempt_id
                    ))
                } else {
                    None
                };
                if let Some(detail) = mismatch {
                    let _ = self.store.record_audit(
                        Some(ctx.attempt_id.clone()),
                        "reconcile",
                        "rejected:reconcile_response_mismatch",
                        detail.clone(),
                    );
                    return Err(RunnerError::Protocol(detail));
                }
                self.store.clear_frozen("reconciled")?;
                let mut heartbeat = self.heartbeat.lock().expect("heartbeat mutex");
                heartbeat.last_ok_unix_ms = Some((self.clock)());
                heartbeat.last_error = None;
                Ok(view)
            }
            Err(err) => {
                let code = err.code();
                let message = err.message.clone();
                let _ = self.store.record_audit(
                    Some(ctx.attempt_id.clone()),
                    "reconcile",
                    &format!("rejected:{code}"),
                    message,
                );
                Err(RunnerError::Controller(err))
            }
        }
    }

    pub fn recover_in_flight(&self) -> Result<RecoveryResult, RunnerError> {
        let applying = self.store.effects_with_state(EffectState::Applying);
        let mut evidence_map: BTreeMap<String, Value> = BTreeMap::new();
        for record in &applying {
            if record.class == SideEffectClass::TerminalCommand {
                if let Some(pid) = record.root_pid {
                    let pgid = record.pgid.unwrap_or(pid as i32);
                    let evidence = crate::terminal::terminate_orphaned_tree(pid, pgid);
                    if let Ok(value) = serde_json::to_value(&evidence) {
                        evidence_map.insert(record.operation_id.to_string(), value);
                    }
                }
            }
        }
        let result = self.store.recover_in_flight(&evidence_map)?;
        if let Some(attempt) = result.attempt.as_ref() {
            for review in &result.report.newly_flagged {
                let review_value = serde_json::to_value(review).unwrap_or(Value::Null);
                emit_event_for_attempt(
                    &self.client,
                    &self.store,
                    attempt,
                    "effect_unknown_requires_review",
                    json!({
                        "review": review_value,
                        "effect_status": "unknown_requires_review",
                        "review_decision": "pending_operator_review",
                        "zero_increment_claim": false,
                        "replayed": false,
                    }),
                );
            }
            for record in &result.report.unapplied {
                emit_event_for_attempt(
                    &self.client,
                    &self.store,
                    attempt,
                    "effect_not_applied_after_restart",
                    json!({
                        "operation_id": record.operation_id,
                        "class": record.class,
                        "effect_status": record.effect_status,
                        "replayed": false,
                    }),
                );
            }
            if !result.report.attempts_blocked.is_empty() {
                emit_event_for_attempt(
                    &self.client,
                    &self.store,
                    attempt,
                    "attempt_blocked",
                    json!({
                        "reason": "unknown_effect_review",
                        "reviews": result.report.reviews.len(),
                        "zero_increment_claim": false,
                    }),
                );
            }
        }
        Ok(result)
    }
}

pub fn emit_event_for_attempt(
    client: &Arc<ControllerClient>,
    store: &Arc<RunnerStore>,
    attempt: &AttemptRecord,
    event_type: &str,
    payload: Value,
) {
    let _ = store.record_event(
        Some(attempt.attempt_id.clone()),
        event_type,
        payload.clone(),
    );
    let body = event_body(&attempt.context(), event_type, payload);
    let _ = client.report_event(&body);
}

pub struct Runner {
    shared: Arc<RunnerShared>,
    config: RunnerConfig,
    session: Option<AcpSession>,
    heartbeat: Option<HeartbeatHandle>,
    session_quiescence_unconfirmed: bool,
}

struct HeartbeatHandle {
    stop: Arc<(Mutex<bool>, Condvar)>,
    join: JoinHandle<()>,
}

impl HeartbeatHandle {
    fn stop(self) {
        let (lock, cv) = &*self.stop;
        *lock.lock().expect("heartbeat stop mutex") = true;
        cv.notify_all();
        let _ = self.join.join();
    }
}

impl Runner {
    pub fn open(config: RunnerConfig) -> Result<Self, RunnerError> {
        if !config.controller_addr.ip().is_loopback() && !config.allow_non_loopback {
            return Err(RunnerError::InvalidConfig(format!(
                "controller_addr {} is not loopback; v1 requires loopback unless allow_non_loopback is enabled",
                config.controller_addr
            )));
        }
        if config.permission_mode == PermissionMode::AutoApprove
            && !config
                .controller_approval
                .as_ref()
                .is_some_and(|cfg| cfg.allow_local_auto_approve)
        {
            return Err(RunnerError::InvalidConfig(
                "local PermissionMode::AutoApprove is forbidden without explicit legacy opt-in"
                    .to_string(),
            ));
        }
        if config.permission_mode == PermissionMode::ControllerEnforced
            && config.controller_approval.is_none()
        {
            return Err(RunnerError::InvalidConfig(
                "PermissionMode::ControllerEnforced requires controller_approval configuration"
                    .to_string(),
            ));
        }
        let store = RunnerStore::open_with_clock(
            &config.state_dir,
            config.runner_id.clone(),
            Arc::clone(&config.clock),
        )?;
        let client = Arc::new(ControllerClient::new_with_loopback_opt_in(
            config.controller_addr,
            config.runner_id.clone(),
            config.runner_token.clone(),
            config.http_timeout_ms,
            config.allow_non_loopback,
        ));
        let effects = Arc::new(EffectGate::new(Arc::clone(&store), Arc::clone(&client)));
        let terminals = Arc::new(TerminalManager::new());
        let now = (config.clock)();
        let shared = Arc::new(RunnerShared {
            store,
            client,
            effects,
            terminals,
            freeze_lease_ms: config.freeze_lease_ms,
            clock: Arc::clone(&config.clock),
            heartbeat: Mutex::new(HeartbeatState {
                last_ok_unix_ms: None,
                started_at_unix_ms: now,
                last_error: None,
            }),
            active: Mutex::new(None),
        });
        Ok(Self {
            shared,
            config,
            session: None,
            heartbeat: None,
            session_quiescence_unconfirmed: false,
        })
    }

    pub fn store(&self) -> Arc<RunnerStore> {
        Arc::clone(&self.shared.store)
    }

    pub fn client(&self) -> Arc<ControllerClient> {
        Arc::clone(&self.shared.client)
    }

    pub fn effects(&self) -> Arc<EffectGate> {
        Arc::clone(&self.shared.effects)
    }

    pub fn terminals(&self) -> Arc<TerminalManager> {
        Arc::clone(&self.shared.terminals)
    }

    pub fn config(&self) -> &RunnerConfig {
        &self.config
    }

    pub fn session_id(&self) -> Option<String> {
        self.session
            .as_ref()
            .and_then(|session| session.session_id())
    }

    pub fn session_updates(&self) -> Vec<Value> {
        self.session
            .as_ref()
            .map(|session| session.updates())
            .unwrap_or_default()
    }

    pub fn active_context(&self) -> Option<AttemptContext> {
        self.shared.active_host().map(|host| host.ctx.clone())
    }

    pub fn heartbeat_tick(&self) -> Result<HeartbeatView, RunnerError> {
        self.shared.heartbeat_tick()
    }

    pub fn freeze_report(&self) -> Result<Value, RunnerError> {
        self.shared
            .client
            .freeze_report()
            .map_err(RunnerError::Controller)
    }

    pub fn recover_in_flight(&self) -> Result<RecoveryResult, RunnerError> {
        let _ = self.reconcile_approvals_on_restart()?;
        self.shared.recover_in_flight()
    }

    /// Reconcile persisted approvals, execution leases, and G3 revocation
    /// barriers after a restart. Any `active` lease left unsettled across the
    /// restart is never replayed or fabricated as not-applied; it is settled as
    /// `unknown` using its immutable `fence_token` when the Controller is
    /// reachable, or flagged for unknown-effect review and the attempt is blocked.
    pub fn reconcile_approvals_on_restart(&self) -> Result<ApprovalRecoveryReport, RunnerError> {
        let report = self.shared.store.reconcile_approvals_and_barriers_on_restart()?;
        if !report.active_leases_needing_settle.is_empty() {
            let mut blocked_any = false;
            for lease_id in &report.active_leases_needing_settle {
                let Some(tracked) = self.shared.store.lease(lease_id) else {
                    continue;
                };
                let settle_key = tracked
                    .settle_idempotency_key
                    .clone()
                    .unwrap_or_else(|| format!("restart-settle-{lease_id}-unknown"));
                let body = LeaseSettleBody {
                    task_id: tracked.task_id.clone(),
                    attempt_id: tracked.attempt_id.clone(),
                    execution_epoch: tracked.execution_epoch,
                    fence_token: tracked.fence_token,
                    settlement: "unknown".to_string(),
                    idempotency_key: IdempotencyKey::new(settle_key.clone()).ok(),
                };
                match self.shared.client.settle_lease(lease_id, &body) {
                    Ok(settled) => {
                        let updated = LeaseTrackingRecord {
                            state: settled.lease.state.clone(),
                            settlement: settled.lease.settlement.clone(),
                            settled_at_unix_ms: settled.lease.settled_at_unix_ms,
                            settle_idempotency_key: Some(settle_key),
                            unknown_effect_review_id: settled.lease.unknown_effect_review_id.clone(),
                            ..tracked.clone()
                        };
                        self.shared.store.upsert_lease(updated)?;
                        if !settled.barriers.is_empty() {
                            let barriers: Vec<BarrierTrackingRecord> = settled
                                .barriers
                                .iter()
                                .map(|b| BarrierTrackingRecord {
                                    barrier_id: b.barrier_id.clone(),
                                    task_id: b.task_id.clone(),
                                    migration_id: b.migration_id.clone(),
                                    attempt_id: b.attempt_id.clone(),
                                    triggered_by: b.triggered_by.clone(),
                                    fence_at_trigger: b.fence_at_trigger,
                                    state: b.state.clone(),
                                    pending_lease_ids: b.pending_lease_ids.clone(),
                                    started_at_unix_ms: b.started_at_unix_ms,
                                    deadline_unix_ms: b.deadline_unix_ms,
                                    unknown_effect_review_ids: b.unknown_effect_review_ids.clone(),
                                })
                                .collect();
                            self.shared
                                .store
                                .replace_barriers_for_attempt(&tracked.attempt_id, barriers)?;
                        }
                        self.shared.store.record_audit(
                            Some(tracked.attempt_id.clone()),
                            "lease_reconcile",
                            "applied:settled_unknown",
                            format!(
                                "lease {lease_id} settled as unknown on restart immutable_fence={}",
                                tracked.fence_token
                            ),
                        )?;
                    }
                    Err(err) => {
                        blocked_any = true;
                        self.shared.store.record_audit(
                            Some(tracked.attempt_id.clone()),
                            "lease_reconcile",
                            &format!("rejected:{}", err.code),
                            format!(
                                "lease {lease_id} could not settle unknown on restart: {}",
                                err.message
                            ),
                        )?;
                        if err.is_transport() || err.is_frozen_response() {
                            self.shared.store.freeze_locally(&format!(
                                "restart_active_lease_settle_failed:{}",
                                err.code
                            ))?;
                        }
                    }
                }
            }
            if blocked_any {
                if let Some(attempt) = self.shared.store.attempt() {
                    if matches!(
                        attempt.state,
                        RuntimeState::Running | RuntimeState::WaitingApproval
                    ) {
                        self.shared
                            .store
                            .transition_attempt(&attempt.attempt_id, RuntimeState::Blocked)?;
                    }
                }
            }
        }
        Ok(report)
    }

    pub fn consume_approval_answer(
        &self,
        answer: &ApprovalAnswerDelivery,
    ) -> Result<ConsumedApproval, RpcError> {
        let host = self
            .shared
            .active_host()
            .ok_or_else(|| RpcError::new(-32000, "no_active_attempt"))?;
        host.consume_approval_answer(answer)
    }

    pub fn settle_active_lease(
        &self,
        lease_id: &str,
        settlement: LeaseSettlement,
    ) -> Result<LeaseSettleView, RpcError> {
        let host = self
            .shared
            .active_host()
            .ok_or_else(|| RpcError::new(-32000, "no_active_attempt"))?;
        host.settle_active_lease(lease_id, settlement)
    }

    pub fn reconcile(&self) -> Result<ReconcileView, RunnerError> {
        let attempt = self
            .shared
            .store
            .attempt()
            .ok_or(RunnerError::NoActiveAttempt)?;
        self.shared
            .reconcile_for(&attempt.context(), attempt.execution_epoch)
    }

    pub fn reconcile_epoch(&self, requested_epoch: u64) -> Result<ReconcileView, RunnerError> {
        let attempt = self
            .shared
            .store
            .attempt()
            .ok_or(RunnerError::NoActiveAttempt)?;
        self.shared
            .reconcile_for(&attempt.context(), requested_epoch)
    }

    fn require_active_host(&self) -> Result<Arc<ToolHost>, EffectError> {
        self.shared
            .active_host()
            .ok_or_else(|| EffectError::Rejected {
                operation_id: String::new(),
                code: "no_active_attempt".to_string(),
                message: "runner has no active running attempt".to_string(),
            })
    }

    pub fn fs_write_effect(
        &self,
        path: &str,
        content: &str,
    ) -> Result<FsWriteOutcome, EffectError> {
        let host = self.require_active_host()?;
        let (outcome, record) =
            host.effects
                .fs_write(&host.ctx, &host.workspace, path, content.as_bytes())?;
        host.emit_event(
            "fs_write",
            json!({
                "path": outcome.path,
                "sha256": outcome.sha256,
                "bytes": outcome.bytes,
                "operation_id": record.operation_id,
                "operation": "fs_write",
            }),
        );
        Ok(outcome)
    }

    pub fn network_effect(
        &self,
        endpoint: SocketAddr,
        payload: &[u8],
    ) -> Result<NetworkOutcome, EffectError> {
        let host = self.require_active_host()?;
        let (outcome, record) = host.effects.network_request(&host.ctx, endpoint, payload)?;
        host.emit_event(
            "network_effect",
            json!({
                "endpoint": outcome.endpoint,
                "bytes_sent": outcome.bytes_sent,
                "sha256": outcome.sha256,
                "operation_id": record.operation_id,
                "operation": "network_request",
            }),
        );
        Ok(outcome)
    }

    fn start_heartbeat(&mut self) {
        if !self.config.auto_heartbeat || self.heartbeat.is_some() {
            return;
        }
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let stop_clone = Arc::clone(&stop);
        let shared = Arc::clone(&self.shared);
        let interval = Duration::from_millis(self.config.heartbeat_interval_ms.max(10));
        let join = thread::spawn(move || {
            loop {
                let (lock, cv) = &*stop_clone;
                let guard = lock.lock().expect("heartbeat stop mutex");
                if *guard {
                    break;
                }
                let (guard, _) = cv
                    .wait_timeout_while(guard, interval, |stop| !*stop)
                    .expect("heartbeat stop mutex");
                if *guard {
                    break;
                }
                drop(guard);
                let _ = shared.heartbeat_tick();
            }
        });
        self.heartbeat = Some(HeartbeatHandle { stop, join });
    }

    fn stop_heartbeat(&mut self) {
        if let Some(handle) = self.heartbeat.take() {
            handle.stop();
        }
    }

    fn fail_attempt_before_running(&self, attempt_id: &AttemptId, reason: &str) {
        let _ = self
            .shared
            .store
            .set_attempt_error(attempt_id, reason.to_string());
        let _ = self.shared.store.record_audit(
            Some(attempt_id.clone()),
            "start",
            "rejected:start_failed",
            reason.to_string(),
        );
        let state = self.shared.store.attempt().map(|attempt| attempt.state);
        if state == Some(RuntimeState::Running) {
            let _ = self
                .shared
                .store
                .transition_attempt(attempt_id, RuntimeState::Stopping);
            let _ = self
                .shared
                .store
                .transition_attempt(attempt_id, RuntimeState::Stopped);
        }
    }

    fn report_not_resumed(&self, assignment: &StartAssignment, intent_id: &IntentId) {
        let body = StartAckBody {
            migration_id: assignment.migration_id.clone(),
            intent_id: intent_id.clone(),
            execution_epoch: assignment.execution_epoch,
            attempt_id: assignment.attempt_id.clone(),
            platform_instance_id: assignment.platform_instance_id.clone(),
            confirmed_resumed: false,
        };
        let detail = match self.shared.client.ack_start(&body) {
            Ok(_) => "confirmed_resumed=false unexpectedly accepted".to_string(),
            Err(err) => format!("{}: {}", err.code, err.message),
        };
        let _ = self.shared.store.record_audit(
            Some(assignment.attempt_id.clone()),
            "start_ack",
            "rejected:start_not_resumed",
            detail,
        );
    }

    fn verify_claim(
        &self,
        claim: &StartClaimView,
        assignment: &StartAssignment,
    ) -> Result<(), RunnerError> {
        if claim.migration_id != assignment.migration_id
            || claim.attempt_id != assignment.attempt_id
            || claim.platform_instance_id != assignment.platform_instance_id
            || claim.execution_epoch != assignment.execution_epoch
        {
            let detail = format!(
                "claim mismatch: migration={} attempt={} platform={} epoch={}",
                claim.migration_id,
                claim.attempt_id,
                claim.platform_instance_id,
                claim.execution_epoch
            );
            let _ = self.shared.store.record_audit(
                Some(assignment.attempt_id.clone()),
                "start_claim",
                "rejected:claim_identity_mismatch",
                detail.clone(),
            );
            return Err(RunnerError::Protocol(detail));
        }
        Ok(())
    }

    fn claim_start(&self, assignment: &StartAssignment) -> Result<StartClaimView, RunnerError> {
        let body = StartClaimBody {
            migration_id: assignment.migration_id.clone(),
            execution_epoch: assignment.execution_epoch,
            attempt_id: assignment.attempt_id.clone(),
            platform_instance_id: assignment.platform_instance_id.clone(),
        };
        match self.shared.client.claim_start(&body) {
            Ok(claim) => {
                self.verify_claim(&claim, assignment)?;
                Ok(claim)
            }
            Err(err) => {
                let code = err.code();
                let message = err.message.clone();
                let _ = self.shared.store.record_audit(
                    Some(assignment.attempt_id.clone()),
                    "start_claim",
                    &format!("rejected:{code}"),
                    message,
                );
                if err.is_frozen_response() {
                    let _ = self
                        .shared
                        .store
                        .freeze_locally(&format!("controller_{code}"));
                }
                Err(RunnerError::Controller(err))
            }
        }
    }

    fn ack_resumed(
        &self,
        assignment: &StartAssignment,
        intent_id: &IntentId,
    ) -> Result<AckStartView, RunnerError> {
        let body = StartAckBody {
            migration_id: assignment.migration_id.clone(),
            intent_id: intent_id.clone(),
            execution_epoch: assignment.execution_epoch,
            attempt_id: assignment.attempt_id.clone(),
            platform_instance_id: assignment.platform_instance_id.clone(),
            confirmed_resumed: true,
        };
        match self.shared.client.ack_start(&body) {
            Ok(ack) => {
                if &ack.intent_id != intent_id || ack.start_state != "confirmed" {
                    let detail = format!(
                        "ack response unexpected: intent={} state={}",
                        ack.intent_id, ack.start_state
                    );
                    let _ = self.shared.store.record_audit(
                        Some(assignment.attempt_id.clone()),
                        "start_ack",
                        "rejected:ack_identity_mismatch",
                        detail.clone(),
                    );
                    return Err(RunnerError::Protocol(detail));
                }
                Ok(ack)
            }
            Err(err) => {
                let code = err.code();
                let message = err.message.clone();
                let _ = self.shared.store.record_audit(
                    Some(assignment.attempt_id.clone()),
                    "start_ack",
                    &format!("rejected:{code}"),
                    message,
                );
                if err.is_frozen_response() {
                    let _ = self
                        .shared
                        .store
                        .freeze_locally(&format!("controller_{code}"));
                }
                Err(RunnerError::Controller(err))
            }
        }
    }

    pub fn begin_attempt(&mut self, request: BeginRequest) -> Result<AttemptStart, RunnerError> {
        if self.session.is_some() {
            return Err(RunnerError::AttemptConflict(
                "runner already has an active acp session".to_string(),
            ));
        }
        let existing = self.shared.store.attempt();
        match existing {
            Some(existing) => self.resume_existing(existing, request),
            None => self.begin_new(request),
        }
    }

    fn begin_new(&mut self, request: BeginRequest) -> Result<AttemptStart, RunnerError> {
        let assignment = request.assignment.clone();
        let claim = match self.claim_start(&assignment) {
            Ok(claim) => claim,
            Err(err) => {
                // No local attempt or side effect is created when the
                // controller refuses to bind the epoch/start intent.
                return Err(err);
            }
        };
        let intent_id = claim.intent_id.clone();
        let ctx = assignment.context();
        let workspaces_dir = self.config.state_dir.join("workspaces");
        let sessions_dir = self.config.state_dir.join("sessions");
        let workspace = prepare_attempt_workspace(&workspaces_dir, assignment.attempt_id.as_str())?;
        let goal = request
            .goal
            .clone()
            .unwrap_or_else(|| request.payload.goal.clone());
        let record = AttemptRecord {
            task_id: assignment.task_id.clone(),
            execution_id: assignment.execution_id.clone(),
            migration_id: assignment.migration_id.clone(),
            attempt_id: assignment.attempt_id.clone(),
            execution_epoch: assignment.execution_epoch,
            platform_instance_id: assignment.platform_instance_id.clone(),
            expected_manifest_digest: assignment.expected_manifest_digest.clone(),
            policy_version: assignment.policy_version,
            state: RuntimeState::Running,
            intent_id: Some(intent_id.clone()),
            goal,
            workspace: workspace.to_string_lossy().into_owned(),
            session_id: None,
            session_package_path: None,
            restore_summary: None,
            execution_result: None,
            created_at_unix_ms: 0,
            updated_at_unix_ms: 0,
            last_error: None,
        };
        let _record = self.shared.store.create_attempt(record)?;

        let policy = PackagePolicy::default();
        let existing_ids = self.shared.store.snapshot().imported_sessions;
        let report = match restore_handoff(
            &request.package_bytes,
            &request.payload,
            &assignment.expected_manifest_digest,
            assignment.policy_version,
            &workspace,
            &existing_ids,
            &sessions_dir,
            &policy,
        ) {
            Ok(report) => report,
            Err(err) => {
                self.report_not_resumed(&assignment, &intent_id);
                let _ = self.shared.store.record_audit(
                    Some(assignment.attempt_id.clone()),
                    "restore",
                    &format!("rejected:{}", err.code()),
                    err.to_string(),
                );
                self.fail_attempt_before_running(&assignment.attempt_id, &err.to_string());
                return Err(err);
            }
        };
        let report_summary = serde_json::to_value(&report)
            .map_err(|e| RunnerError::Protocol(format!("serialize restore report failed: {e}")))?;
        self.shared.store.complete_restore(
            &assignment.attempt_id,
            &report.session_id,
            Some(report.session_package_path.clone()),
            report_summary.clone(),
        )?;

        let mut host_builder = ToolHost::new(
            workspace.clone(),
            ctx.clone(),
            Arc::clone(&self.shared.store),
            Arc::clone(&self.shared.client),
            Arc::clone(&self.shared.effects),
            Arc::clone(&self.shared.terminals),
            self.config.permission_mode,
        );
        if let Some(cfg) = self.config.controller_approval.clone() {
            host_builder = host_builder.with_controller_approval(cfg);
        }
        let host = Arc::new(host_builder);
        let mut session = match AcpSession::spawn(
            &self.config.agent_program,
            &self.config.agent_args,
            Arc::clone(&host),
            self.config.acp_timeout_ms,
        ) {
            Ok(session) => session,
            Err(err) => {
                self.report_not_resumed(&assignment, &intent_id);
                self.fail_attempt_before_running(&assignment.attempt_id, &err.to_string());
                return Err(err);
            }
        };
        if let Err(err) = session
            .initialize()
            .and_then(|_| session.session_load(&report.session_id))
        {
            session.shutdown();
            self.report_not_resumed(&assignment, &intent_id);
            self.block_before_running(
                &assignment.attempt_id,
                &format!("acp initialization failed: {err}"),
            );
            return Err(err);
        }
        if let Err(err) = self.ack_resumed(&assignment, &intent_id) {
            session.shutdown();
            self.fail_attempt_before_running(&assignment.attempt_id, &err.to_string());
            return Err(err);
        }
        if self.shared.store.is_frozen() {
            if let Err(err) = self.shared.reconcile_for(&ctx, ctx.execution_epoch) {
                session.shutdown();
                self.fail_attempt_before_running(&assignment.attempt_id, &err.to_string());
                return Err(err);
            }
        }
        self.session = Some(session);
        *self.shared.active.lock().expect("active attempt mutex") = Some(Arc::clone(&host));
        self.start_heartbeat();
        host.emit_event(
            "attempt_started",
            json!({
                "attempt_id": assignment.attempt_id,
                "migration_id": assignment.migration_id,
                "execution_epoch": assignment.execution_epoch,
                "platform_instance_id": assignment.platform_instance_id,
                "intent_id": intent_id,
                "session_id": report.session_id,
                "workspace": report.target_workspace,
            }),
        );
        host.emit_event(
            "session_resumed",
            json!({
                "session_id": report.session_id,
                "mode": "session/load",
                "session_package_path": report.session_package_path,
                "restore_mode": report.restore_mode,
                "replayed": false,
            }),
        );
        host.emit_event(
            "restore_completed",
            json!({
                "session_id": report.session_id,
                "snapshot_files": report.snapshot_files,
                "rebuilt": report.rebuilt,
                "missing": report.missing,
                "artifact_hashes": report.artifact_hashes,
                "workspace_digest": report.workspace_digest,
                "session_digest": report.session_digest,
            }),
        );
        Ok(AttemptStart::Running(AttemptInfo {
            attempt_id: assignment.attempt_id,
            session_id: report.session_id,
            workspace: report.target_workspace,
            execution_epoch: assignment.execution_epoch,
            intent_id,
            restore_report: Some(report_summary),
        }))
    }

    fn resume_existing(
        &mut self,
        existing: AttemptRecord,
        request: BeginRequest,
    ) -> Result<AttemptStart, RunnerError> {
        let assignment = request.assignment.clone();
        let identity_match = existing.task_id == assignment.task_id
            && existing.execution_id == assignment.execution_id
            && existing.migration_id == assignment.migration_id
            && existing.attempt_id == assignment.attempt_id
            && existing.execution_epoch == assignment.execution_epoch
            && existing.platform_instance_id == assignment.platform_instance_id
            && existing.expected_manifest_digest == assignment.expected_manifest_digest
            && existing.policy_version == assignment.policy_version;
        if !identity_match {
            let detail = format!(
                "runner bound to attempt {} epoch {} (task {})",
                existing.attempt_id, existing.execution_epoch, existing.task_id
            );
            let _ = self.shared.store.record_audit(
                Some(existing.attempt_id.clone()),
                "start",
                "rejected:attempt_conflict",
                detail.clone(),
            );
            return Err(RunnerError::AttemptConflict(detail));
        }
        let _approval_report = self.reconcile_approvals_on_restart()?;
        let existing = self.shared.store.attempt().unwrap_or(existing);
        let recovery = self.shared.recover_in_flight()?;
        if !recovery.report.reviews.is_empty() {
            return Ok(AttemptStart::BlockedForReview {
                attempt_id: existing.attempt_id.clone(),
                reviews: recovery.report.reviews,
            });
        }
        if existing.result_ready() {
            let claim = self.claim_start(&assignment)?;
            let _ack = self.ack_resumed(&assignment, &claim.intent_id)?;
            return Ok(AttemptStart::AlreadyCompleted(
                existing.execution_result.expect("result_ready checked"),
            ));
        }
        if matches!(
            existing.state,
            RuntimeState::Stopping | RuntimeState::Stopped | RuntimeState::Blocked
        ) {
            if existing.state == RuntimeState::Blocked {
                return Ok(AttemptStart::BlockedForReview {
                    attempt_id: existing.attempt_id.clone(),
                    reviews: recovery.report.reviews,
                });
            }
            let detail = format!(
                "attempt {} is {} without a persisted result",
                existing.attempt_id, existing.state
            );
            let _ = self.shared.store.record_audit(
                Some(existing.attempt_id.clone()),
                "start",
                "rejected:attempt_terminal_without_result",
                detail.clone(),
            );
            return Err(RunnerError::AttemptConflict(detail));
        }
        let claim = self.claim_start(&assignment)?;
        let intent_id = claim.intent_id.clone();
        if existing.intent_id.as_ref() != Some(&intent_id) {
            if existing.intent_id.is_some() {
                let detail = format!(
                    "persisted intent {:?} differs from controller intent {}",
                    existing.intent_id.as_ref().map(ToString::to_string),
                    intent_id
                );
                let _ = self.shared.store.record_audit(
                    Some(existing.attempt_id.clone()),
                    "start_claim",
                    "rejected:claim_identity_mismatch",
                    detail.clone(),
                );
                return Err(RunnerError::Protocol(detail));
            }
            self.shared
                .store
                .set_attempt_intent(&assignment.attempt_id, intent_id.clone())?;
        }
        let ctx = existing.context();
        let workspace = existing.workspace_path();
        let (session_id, restore_summary) = if let Some(session_id) = existing.session_id.clone() {
            (session_id, existing.restore_summary.clone())
        } else {
            let policy = PackagePolicy::default();
            let sessions_dir = self.config.state_dir.join("sessions");
            let existing_ids = self.shared.store.snapshot().imported_sessions;
            let report = match restore_handoff(
                &request.package_bytes,
                &request.payload,
                &assignment.expected_manifest_digest,
                assignment.policy_version,
                &workspace,
                &existing_ids,
                &sessions_dir,
                &policy,
            ) {
                Ok(report) => report,
                Err(err) => {
                    self.report_not_resumed(&assignment, &intent_id);
                    self.fail_attempt_before_running(&assignment.attempt_id, &err.to_string());
                    return Err(err);
                }
            };
            let summary = serde_json::to_value(&report).map_err(|e| {
                RunnerError::Protocol(format!("serialize restore report failed: {e}"))
            })?;
            self.shared.store.complete_restore(
                &assignment.attempt_id,
                &report.session_id,
                Some(report.session_package_path.clone()),
                summary.clone(),
            )?;
            (report.session_id, Some(summary))
        };
        let mut host_builder = ToolHost::new(
            workspace.clone(),
            ctx.clone(),
            Arc::clone(&self.shared.store),
            Arc::clone(&self.shared.client),
            Arc::clone(&self.shared.effects),
            Arc::clone(&self.shared.terminals),
            self.config.permission_mode,
        );
        if let Some(cfg) = self.config.controller_approval.clone() {
            host_builder = host_builder.with_controller_approval(cfg);
        }
        let host = Arc::new(host_builder);
        let mut session = match AcpSession::spawn(
            &self.config.agent_program,
            &self.config.agent_args,
            Arc::clone(&host),
            self.config.acp_timeout_ms,
        ) {
            Ok(session) => session,
            Err(err) => {
                self.fail_attempt_before_running(&assignment.attempt_id, &err.to_string());
                return Err(err);
            }
        };
        if let Err(err) = session
            .initialize()
            .and_then(|_| session.session_load(&session_id))
        {
            session.shutdown();
            self.block_before_running(
                &assignment.attempt_id,
                &format!("acp initialization failed: {err}"),
            );
            return Err(err);
        }
        if let Err(err) = self.ack_resumed(&assignment, &intent_id) {
            session.shutdown();
            self.fail_attempt_before_running(&assignment.attempt_id, &err.to_string());
            return Err(err);
        }
        let current_state = self
            .shared
            .store
            .attempt()
            .map(|attempt| attempt.state)
            .unwrap_or(RuntimeState::Running);
        if current_state == RuntimeState::WaitingApproval {
            let keep_waiting = self
                .shared
                .store
                .has_unresolved_pending_approval(
                    &assignment.attempt_id,
                    assignment.execution_epoch,
                )
                || self
                    .shared
                    .store
                    .has_draining_barriers(&assignment.attempt_id);
            if !keep_waiting {
                self.shared
                    .store
                    .transition_attempt(&assignment.attempt_id, RuntimeState::Running)?;
            }
        }
        if self.shared.store.is_frozen() {
            if let Err(err) = self.shared.reconcile_for(&ctx, ctx.execution_epoch) {
                session.shutdown();
                self.fail_attempt_before_running(&assignment.attempt_id, &err.to_string());
                return Err(err);
            }
        }
        self.session = Some(session);
        *self.shared.active.lock().expect("active attempt mutex") = Some(Arc::clone(&host));
        self.start_heartbeat();
        host.emit_event(
            "attempt_resumed",
            json!({
                "attempt_id": assignment.attempt_id,
                "migration_id": assignment.migration_id,
                "execution_epoch": assignment.execution_epoch,
                "intent_id": intent_id,
                "session_id": session_id,
                "replayed": true,
            }),
        );
        host.emit_event(
            "session_resumed",
            json!({
                "session_id": session_id,
                "mode": "session/load",
                "replayed": true,
            }),
        );
        Ok(AttemptStart::Running(AttemptInfo {
            attempt_id: assignment.attempt_id,
            session_id,
            workspace: workspace.to_string_lossy().into_owned(),
            execution_epoch: assignment.execution_epoch,
            intent_id,
            restore_report: restore_summary,
        }))
    }

    fn block_before_running(&self, attempt_id: &AttemptId, reason: &str) {
        if let Some(attempt) = self.shared.store.attempt() {
            let _ =
                self.shared
                    .store
                    .enter_stop_boundary(attempt_id, StopBoundaryKind::Fault, reason);
            emit_event_for_attempt(
                &self.shared.client,
                &self.shared.store,
                &attempt,
                "attempt_blocked",
                json!({
                    "reason": reason,
                    "reviews": self.shared.store.pending_reviews().len(),
                    "zero_increment_claim": false,
                    "replayed": false,
                }),
            );
        }
    }

    fn block_active_attempt(
        &mut self,
        host: &Arc<ToolHost>,
        reason: &str,
    ) -> Result<(), RunnerError> {
        let attempt_id = host.ctx.attempt_id.clone();
        let boundary =
            self.shared
                .store
                .enter_stop_boundary(&attempt_id, StopBoundaryKind::Fault, reason)?;
        host.mark_stop_boundary();
        let stop_evidences = host.terminate_all_terminals(reason);
        let requests_quiescent = host.wait_requests_quiescent(Duration::from_millis(5_000));
        if let Some(session) = self.session.as_ref() {
            let _ = session.session_cancel();
        }
        let mut session_shutdown_confirmed = true;
        if let Some(mut session) = self.session.take() {
            session_shutdown_confirmed = session.shutdown();
            if !session_shutdown_confirmed || !session.is_quiescent() {
                session_shutdown_confirmed = false;
                self.session_quiescence_unconfirmed = true;
            }
        }
        let pending_reviews = self.shared.store.pending_reviews();
        if !requests_quiescent || !session_shutdown_confirmed {
            let _ = self.shared.store.record_audit(
                Some(attempt_id.clone()),
                "runtime_fault",
                "warning:quiescence_unconfirmed",
                format!(
                    "reason={reason} requests_quiescent={requests_quiescent} session_shutdown_confirmed={session_shutdown_confirmed} terminal_evidence={}",
                    stop_evidences.len()
                ),
            );
        }
        host.emit_event(
            "attempt_blocked",
            json!({
                "reason": reason,
                "reviews": pending_reviews.len(),
                "zero_increment_claim": false,
                "stop_evidences": stop_evidences,
                "requests_quiescent": requests_quiescent,
                "session_shutdown_confirmed": session_shutdown_confirmed,
                "unknown_effects": boundary.unknown_effects.len(),
                "runtime_state": "blocked",
            }),
        );
        *self.shared.active.lock().expect("active attempt mutex") = None;
        self.stop_heartbeat();
        Ok(())
    }

    pub fn run_prompt(&mut self) -> Result<PromptOutcome, RunnerError> {
        let attempt = self
            .shared
            .store
            .attempt()
            .ok_or(RunnerError::NoActiveAttempt)?;
        if attempt.state != RuntimeState::Running {
            return Err(RunnerError::AttemptConflict(format!(
                "attempt runtime state {} is not running",
                attempt.state
            )));
        }
        if !self.shared.store.pending_reviews().is_empty() {
            return Err(RunnerError::BlockedForReview(
                "attempt has pending unknown effects requiring review".to_string(),
            ));
        }
        let host = self
            .shared
            .active_host()
            .ok_or(RunnerError::NoActiveAttempt)?;
        let reply_result = {
            let session = self
                .session
                .as_ref()
                .ok_or_else(|| RunnerError::Acp("no active acp session".to_string()))?;
            session.session_prompt(&attempt.goal)
        };
        let reply = match reply_result {
            Ok(reply) => reply,
            Err(err) => {
                let reason = format!("acp runtime fault: {err}");
                self.block_active_attempt(&host, &reason)?;
                return Err(RunnerError::BlockedForReview(reason));
            }
        };
        let pending_reviews = self.shared.store.pending_reviews();
        let state = self
            .shared
            .store
            .attempt()
            .map(|record| record.state)
            .unwrap_or(RuntimeState::Blocked);
        if !pending_reviews.is_empty() || state == RuntimeState::Blocked {
            let reason = format!(
                "agent completed prompt with {} effect(s) requiring review",
                pending_reviews.len()
            );
            self.block_active_attempt(&host, &reason)?;
            return Err(RunnerError::BlockedForReview(reason));
        }
        host.emit_event(
            "session_prompt_completed",
            json!({
                "stop_reason": reply.stop_reason,
                "updates": reply.updates.len(),
            }),
        );
        Ok(PromptOutcome {
            stop_reason: reply.stop_reason,
            updates: reply.updates,
        })
    }

    pub fn run_prompt_text(&mut self, text: &str) -> Result<PromptOutcome, RunnerError> {
        let attempt = self
            .shared
            .store
            .attempt()
            .ok_or(RunnerError::NoActiveAttempt)?;
        self.shared
            .store
            .set_attempt_goal(&attempt.attempt_id, text.to_string())?;
        self.run_prompt()
    }

    fn shutdown_agent_session(&mut self) -> bool {
        let mut confirmed = true;
        if let Some(mut session) = self.session.take() {
            confirmed = session.shutdown();
            if !confirmed || !session.is_quiescent() {
                confirmed = false;
                self.session_quiescence_unconfirmed = true;
            }
        }
        confirmed
    }

    pub fn finish_attempt(&mut self) -> Result<ExecutionResult, RunnerError> {
        let attempt = self
            .shared
            .store
            .attempt()
            .ok_or(RunnerError::NoActiveAttempt)?;
        let pending = self.shared.store.pending_reviews();
        if attempt.state == RuntimeState::Blocked || !pending.is_empty() {
            return Err(RunnerError::BlockedForReview(format!(
                "attempt {} is {} with {} pending review(s); finish forbidden until operator review",
                attempt.attempt_id,
                attempt.state,
                pending.len()
            )));
        }
        if attempt.state == RuntimeState::Stopped {
            if let Some(result) = attempt.execution_result.clone() {
                return Ok(result);
            }
        }
        if self.session_quiescence_unconfirmed {
            return Err(RunnerError::Protocol(
                "acp_session_quiescence_unconfirmed: refusing to snapshot workspace".to_string(),
            ));
        }
        let host = self
            .shared
            .active_host()
            .ok_or(RunnerError::NoActiveAttempt)?;
        let boundary = self.shared.store.enter_stop_boundary(
            &attempt.attempt_id,
            StopBoundaryKind::Finish,
            "finish_requested",
        )?;
        host.mark_stop_boundary();
        let stop_evidences = host.terminate_all_terminals("finish_attempt");
        if boundary.attempt.state == RuntimeState::Blocked {
            let requests_quiescent = host.wait_requests_quiescent(Duration::from_millis(5_000));
            let session_shutdown_confirmed = self.shutdown_agent_session();
            let pending_reviews = self.shared.store.pending_reviews();
            if !requests_quiescent || !session_shutdown_confirmed {
                let _ = self.shared.store.record_audit(
                    Some(attempt.attempt_id.clone()),
                    "runtime_fault",
                    "warning:quiescence_unconfirmed",
                    format!(
                        "finish blocked requests_quiescent={requests_quiescent} session_shutdown_confirmed={session_shutdown_confirmed}"
                    ),
                );
            }
            host.emit_event(
                "attempt_blocked",
                json!({
                    "reason": "finish_boundary_unknown_effect_review",
                    "reviews": pending_reviews.len(),
                    "zero_increment_claim": false,
                    "stop_evidences": stop_evidences,
                    "requests_quiescent": requests_quiescent,
                    "session_shutdown_confirmed": session_shutdown_confirmed,
                    "unknown_effects": boundary.unknown_effects.len(),
                    "runtime_state": "blocked",
                }),
            );
            *self.shared.active.lock().expect("active attempt mutex") = None;
            self.stop_heartbeat();
            return Err(RunnerError::BlockedForReview(format!(
                "finish blocked: {} in-flight effect(s) now require operator review",
                boundary.unknown_effects.len()
            )));
        }
        let requests_quiescent = host.wait_requests_quiescent(Duration::from_millis(5_000));
        if !requests_quiescent {
            let _ = self.shared.store.record_audit(
                Some(attempt.attempt_id.clone()),
                "stop_boundary",
                "rejected:agent_requests_not_quiescent",
                format!("active_requests={} during finish", host.active_requests()),
            );
            return Err(RunnerError::Protocol(
                "agent_requests_not_quiescent: active tool request did not drain".to_string(),
            ));
        }
        let active_terminals = self.shared.terminals.active_terminals();
        if !active_terminals.is_empty() {
            let detail = format!(
                "terminals_not_quiescent: {} active terminal(s)",
                active_terminals.len()
            );
            let _ = self.shared.store.record_audit(
                Some(attempt.attempt_id.clone()),
                "stop_boundary",
                "rejected:terminals_not_quiescent",
                detail.clone(),
            );
            return Err(RunnerError::Protocol(detail));
        }
        let session_shutdown_confirmed = self.shutdown_agent_session();
        if !session_shutdown_confirmed {
            let _ = self.shared.store.record_audit(
                Some(attempt.attempt_id.clone()),
                "stop_boundary",
                "rejected:agent_session_not_quiescent",
                "agent process/readers did not confirm shutdown before snapshot".to_string(),
            );
            return Err(RunnerError::Protocol(
                "agent_session_not_quiescent: refused to snapshot workspace".to_string(),
            ));
        }
        let workspace = attempt.workspace_path();
        if let Err(err) = validate_workspace_no_symlinks(&workspace) {
            let _ = self.shared.store.record_audit(
                Some(attempt.attempt_id.clone()),
                "stop_boundary",
                "rejected:workspace_symlink_denied",
                err.to_string(),
            );
            return Err(err);
        }
        if let Err(err) = validate_workspace_no_writers(&workspace) {
            let _ = self.shared.store.record_audit(
                Some(attempt.attempt_id.clone()),
                "stop_boundary",
                "rejected:workspace_writer_denied",
                err.to_string(),
            );
            return Err(err);
        }
        let snapshot = match read_workspace_snapshot(&workspace) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                let _ = self.shared.store.record_audit(
                    Some(attempt.attempt_id.clone()),
                    "stop_boundary",
                    "rejected:workspace_snapshot_failed",
                    err.to_string(),
                );
                return Err(err);
            }
        };
        if let Err(err) = validate_workspace_no_symlinks(&workspace) {
            let _ = self.shared.store.record_audit(
                Some(attempt.attempt_id.clone()),
                "stop_boundary",
                "rejected:workspace_symlink_denied",
                err.to_string(),
            );
            return Err(err);
        }
        if let Err(err) = validate_workspace_no_writers(&workspace) {
            let _ = self.shared.store.record_audit(
                Some(attempt.attempt_id.clone()),
                "stop_boundary",
                "rejected:workspace_writer_denied",
                err.to_string(),
            );
            return Err(err);
        }
        let snapshot_again = match read_workspace_snapshot(&workspace) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                let _ = self.shared.store.record_audit(
                    Some(attempt.attempt_id.clone()),
                    "stop_boundary",
                    "rejected:workspace_snapshot_failed",
                    err.to_string(),
                );
                return Err(err);
            }
        };
        if snapshot != snapshot_again {
            let _ = self.shared.store.record_audit(
                Some(attempt.attempt_id.clone()),
                "stop_boundary",
                "rejected:workspace_changed_during_snapshot",
                "workspace snapshot changed between consecutive stable reads".to_string(),
            );
            return Err(RunnerError::Protocol(
                "workspace_changed_during_snapshot".to_string(),
            ));
        }
        let artifacts = snapshot_artifacts(&snapshot);
        let workspace_digest = artifacts_digest(&artifacts);
        let current = self
            .shared
            .store
            .attempt()
            .map(|record| record.state)
            .unwrap_or(RuntimeState::Stopping);
        if current != RuntimeState::Stopped {
            if current != RuntimeState::Stopping {
                self.shared
                    .store
                    .transition_attempt(&attempt.attempt_id, RuntimeState::Stopping)?;
            }
            self.shared
                .store
                .transition_attempt(&attempt.attempt_id, RuntimeState::Stopped)?;
        }
        let session_id = attempt.session_id.clone().unwrap_or_default();
        let result = ExecutionResult {
            attempt_id: attempt.attempt_id.clone(),
            execution_epoch: attempt.execution_epoch,
            session_id,
            workspace: attempt.workspace.clone(),
            artifacts,
            workspace_digest,
            completed_at_unix_ms: (self.config.clock)(),
        };
        self.shared
            .store
            .set_attempt_result(&attempt.attempt_id, result.clone())?;
        host.emit_event(
            "attempt_completed",
            json!({
                "result": result,
                "runtime_state": "stopped",
                "terminal_stop_evidences": stop_evidences,
            }),
        );
        *self.shared.active.lock().expect("active attempt mutex") = None;
        self.stop_heartbeat();
        Ok(result)
    }

    pub fn cancel_attempt(
        &mut self,
        reason: &str,
        report_to_controller: bool,
    ) -> Result<CancelOutcome, RunnerError> {
        let attempt = self
            .shared
            .store
            .attempt()
            .ok_or(RunnerError::NoActiveAttempt)?;
        let host = self.shared.active_host();
        let boundary = self.shared.store.enter_stop_boundary(
            &attempt.attempt_id,
            StopBoundaryKind::Cancel,
            &format!("runner_cancel_attempt: {reason}"),
        )?;
        let stop_evidences = match host.as_ref() {
            Some(host) => {
                host.mark_stop_boundary();
                host.terminate_all_terminals(&format!("runner_cancel_attempt: {reason}"))
            }
            None => self.shared.terminals.kill_all(),
        };
        let requests_quiescent = match host.as_ref() {
            Some(host) => host.wait_requests_quiescent(Duration::from_millis(5_000)),
            None => true,
        };
        if let Some(session) = self.session.as_ref() {
            let _ = session.session_cancel();
        }
        let session_shutdown_confirmed = self.shutdown_agent_session();
        if !requests_quiescent || !session_shutdown_confirmed {
            let _ = self.shared.store.record_audit(
                Some(attempt.attempt_id.clone()),
                "stop_boundary",
                "warning:cancel_quiescence_unconfirmed",
                format!(
                    "requests_quiescent={requests_quiescent} session_shutdown_confirmed={session_shutdown_confirmed}"
                ),
            );
        }
        let mut report_error: Option<crate::client::ClientError> = None;
        if report_to_controller {
            let body = CancelStatusBody {
                task_id: attempt.task_id.clone(),
                execution_epoch: attempt.execution_epoch,
                attempt_id: attempt.attempt_id.clone(),
                status: CancelStatusReport::Acknowledged,
            };
            if let Err(err) = self.shared.client.report_cancel_status(&body) {
                let _ = self.shared.store.record_audit(
                    Some(attempt.attempt_id.clone()),
                    "cancel_status",
                    &format!("rejected:{}", err.code),
                    err.message.clone(),
                );
                report_error = Some(err);
            }
        }
        let pending_reviews = self.shared.store.pending_reviews();
        let active_terminals = self.shared.terminals.active_terminals().len();
        let all_stopped = stop_evidences
            .iter()
            .all(|evidence| evidence.stop_confirmed)
            && requests_quiescent
            && session_shutdown_confirmed
            && active_terminals == 0;
        let status = if all_stopped && pending_reviews.is_empty() {
            CancelStatusReport::ExitConfirmed
        } else {
            CancelStatusReport::ExitUnconfirmed
        };
        if report_to_controller && report_error.is_none() {
            let body = CancelStatusBody {
                task_id: attempt.task_id.clone(),
                execution_epoch: attempt.execution_epoch,
                attempt_id: attempt.attempt_id.clone(),
                status,
            };
            if let Err(err) = self.shared.client.report_cancel_status(&body) {
                let _ = self.shared.store.record_audit(
                    Some(attempt.attempt_id.clone()),
                    "cancel_status",
                    &format!("rejected:{}", err.code),
                    err.message.clone(),
                );
                report_error = Some(err);
            }
        }
        if let Some(host) = host.as_ref() {
            host.emit_event(
                "attempt_cancelled",
                json!({
                    "reason": reason,
                    "status": status,
                    "stop_evidences": stop_evidences,
                    "pending_reviews": pending_reviews.len(),
                    "unknown_effects": boundary.unknown_effects.len(),
                    "requests_quiescent": requests_quiescent,
                    "session_shutdown_confirmed": session_shutdown_confirmed,
                }),
            );
        }
        let current = self
            .shared
            .store
            .attempt()
            .map(|record| record.state)
            .unwrap_or(RuntimeState::Stopping);
        if current != RuntimeState::Stopped {
            self.shared
                .store
                .transition_attempt(&attempt.attempt_id, RuntimeState::Stopped)?;
        }
        *self.shared.active.lock().expect("active attempt mutex") = None;
        self.stop_heartbeat();
        if let Some(err) = report_error {
            return Err(RunnerError::Controller(err));
        }
        Ok(CancelOutcome {
            attempt_id: attempt.attempt_id,
            stop_evidences,
            exit_status: if report_to_controller {
                Some(status)
            } else {
                None
            },
            pending_reviews,
        })
    }

    /// Exports the simulated reverse-handoff bundle from the runner side:
    /// quiescent workspace snapshot bytes (UTF-8), artifact hashes, session
    /// package path and completion metadata. The test harness feeds this into
    /// the controller's reverse-migration flow.
    pub fn export_reverse_bundle(&self) -> Result<Value, RunnerError> {
        let attempt = self
            .shared
            .store
            .attempt()
            .ok_or(RunnerError::NoActiveAttempt)?;
        let result = attempt
            .execution_result
            .clone()
            .ok_or_else(|| RunnerError::Protocol("attempt has no result to export".to_string()))?;
        let workspace = Path::new(&result.workspace);
        if let Err(err) = validate_workspace_no_symlinks(workspace) {
            let _ = self.shared.store.record_audit(
                Some(attempt.attempt_id.clone()),
                "export",
                "rejected:workspace_symlink_denied",
                err.to_string(),
            );
            return Err(err);
        }
        if let Err(err) = validate_workspace_no_writers(workspace) {
            let _ = self.shared.store.record_audit(
                Some(attempt.attempt_id.clone()),
                "export",
                "rejected:workspace_writer_denied",
                err.to_string(),
            );
            return Err(err);
        }
        let snapshot = match read_workspace_snapshot(workspace) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                let _ = self.shared.store.record_audit(
                    Some(attempt.attempt_id.clone()),
                    "export",
                    "rejected:workspace_snapshot_failed",
                    err.to_string(),
                );
                return Err(err);
            }
        };
        let mut files = serde_json::Map::new();
        for (path, bytes) in snapshot {
            let text = String::from_utf8(bytes).map_err(|_| {
                RunnerError::Protocol(format!("export file {path} is not valid utf-8"))
            })?;
            files.insert(path, Value::String(text));
        }
        Ok(json!({
            "schema_version": 1,
            "attempt_id": attempt.attempt_id,
            "migration_id": attempt.migration_id,
            "execution_epoch": attempt.execution_epoch,
            "session_id": result.session_id,
            "session_package_path": attempt.session_package_path,
            "workspace": result.workspace,
            "workspace_digest": result.workspace_digest,
            "artifacts": result.artifacts,
            "files": Value::Object(files),
            "quiescent": true,
            "zero_increment_claim": false,
        }))
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        if let Some(mut session) = self.session.take() {
            session.shutdown();
        }
        self.stop_heartbeat();
    }
}

pub fn read_workspace_snapshot(workspace: &Path) -> Result<BTreeMap<String, Vec<u8>>, RunnerError> {
    validate_workspace_no_symlinks(workspace)?;
    let mut out = BTreeMap::new();
    let root = workspace.to_path_buf();
    walk_workspace(&root, workspace, &mut out)?;
    Ok(out)
}

pub fn validate_workspace_no_symlinks(workspace: &Path) -> Result<(), RunnerError> {
    let root_meta = std::fs::symlink_metadata(workspace)
        .map_err(|e| RunnerError::Io(format!("stat {}: {e}", workspace.display())))?;
    if root_meta.file_type().is_symlink() {
        return Err(RunnerError::Io(format!(
            "workspace_symlink_denied: {}",
            workspace.display()
        )));
    }
    fn recurse(current: &Path) -> Result<(), RunnerError> {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(current)
            .map_err(|e| RunnerError::Io(format!("read_dir {}: {e}", current.display())))?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .collect();
        entries.sort();
        for path in entries {
            let metadata = std::fs::symlink_metadata(&path)
                .map_err(|e| RunnerError::Io(format!("stat {}: {e}", path.display())))?;
            if metadata.file_type().is_symlink() {
                return Err(RunnerError::Io(format!(
                    "workspace_symlink_denied: {}",
                    path.display()
                )));
            }
            if metadata.is_dir() {
                recurse(&path)?;
            }
        }
        Ok(())
    }
    recurse(workspace)
}

pub fn validate_workspace_no_writers(workspace: &Path) -> Result<(), RunnerError> {
    let root = std::fs::canonicalize(workspace)
        .map_err(|e| RunnerError::Io(format!("canonicalize {}: {e}", workspace.display())))?;
    let pids = workspace_writer_pids(&root)?;
    if !pids.is_empty() {
        return Err(RunnerError::Protocol(format!(
            "workspace_writer_denied: pids={pids:?}"
        )));
    }
    Ok(())
}

fn path_within_root(target: &Path, root: &Path) -> bool {
    target == root || target.starts_with(root)
}

#[cfg(target_os = "linux")]
fn workspace_writer_pids(root: &Path) -> Result<Vec<u32>, RunnerError> {
    let self_pid = std::process::id();
    let mut pids = Vec::new();
    let proc_dir = std::fs::read_dir("/proc")
        .map_err(|e| RunnerError::Protocol(format!("workspace_quiescence_check_failed: {e}")))?;
    for entry in proc_dir.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        // Skip zombies and kernel threads which cannot hold workspace writers.
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            if let Some(state) = stat
                .rsplit_once(')')
                .and_then(|(_, rest)| rest.trim().chars().next())
            {
                if state == 'Z' {
                    continue;
                }
            }
        }
        let mut matched = false;
        if let Ok(cwd) = std::fs::read_link(format!("/proc/{pid}/cwd")) {
            if path_within_root(&cwd, root) {
                matched = true;
            }
        }
        if !matched {
            if let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
                for fd in fds.flatten() {
                    if let Ok(target) = std::fs::read_link(fd.path()) {
                        if path_within_root(&target, root) {
                            matched = true;
                            break;
                        }
                    }
                }
            }
        }
        if matched {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids.dedup();
    Ok(pids)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn workspace_writer_pids(root: &Path) -> Result<Vec<u32>, RunnerError> {
    let self_pid = std::process::id();
    let output = std::process::Command::new("/usr/sbin/lsof")
        .arg("-nP")
        .arg("-F")
        .arg("pcn")
        .arg("+D")
        .arg(root)
        .output()
        .or_else(|_| {
            std::process::Command::new("lsof")
                .arg("-nP")
                .arg("-F")
                .arg("pcn")
                .arg("+D")
                .arg(root)
                .output()
        })
        .map_err(|e| {
            RunnerError::Protocol(format!(
                "workspace_quiescence_check_failed: lsof unavailable: {e}"
            ))
        })?;
    let status_one_ok = output.status.code() == Some(1) && output.stderr.is_empty();
    if !output.status.success() && !status_one_ok {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(RunnerError::Protocol(format!(
            "workspace_quiescence_check_failed: lsof status {} {stderr}",
            output.status
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut current_pid: Option<u32> = None;
    let mut pids = Vec::new();
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix('p') {
            current_pid = rest.parse::<u32>().ok();
        } else if let Some(path) = line.strip_prefix('n') {
            if let Some(pid) = current_pid {
                if pid != self_pid && path_within_root(Path::new(path), root) {
                    pids.push(pid);
                }
            }
        }
    }
    pids.sort_unstable();
    pids.dedup();
    Ok(pids)
}

#[cfg(not(unix))]
fn workspace_writer_pids(_root: &Path) -> Result<Vec<u32>, RunnerError> {
    Err(RunnerError::Protocol(
        "workspace_quiescence_check_failed: unsupported platform".to_string(),
    ))
}

fn walk_workspace(
    root: &Path,
    current: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), RunnerError> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(current)
        .map_err(|e| RunnerError::Io(format!("read_dir {}: {e}", current.display())))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    entries.sort();
    for path in entries {
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|e| RunnerError::Io(format!("stat {}: {e}", path.display())))?;
        if metadata.file_type().is_symlink() {
            return Err(RunnerError::Io(format!(
                "workspace_symlink_denied: {}",
                path.display()
            )));
        }
        if metadata.is_dir() {
            walk_workspace(root, &path, out)?;
        } else if metadata.is_file() {
            let relative = path
                .strip_prefix(root)
                .map_err(|_| RunnerError::Io(format!("workspace path escape: {}", path.display())))?
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = std::fs::read(&path)
                .map_err(|e| RunnerError::Io(format!("read {}: {e}", path.display())))?;
            out.insert(relative, bytes);
        }
    }
    Ok(())
}

pub fn snapshot_artifacts(snapshot: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, String> {
    snapshot
        .iter()
        .map(|(path, bytes)| (path.clone(), sha256_prefixed(bytes)))
        .collect()
}

pub fn artifacts_digest(artifacts: &BTreeMap<String, String>) -> String {
    let mut canonical = Vec::new();
    for (path, digest) in artifacts {
        canonical.extend_from_slice(path.as_bytes());
        canonical.push(0);
        canonical.extend_from_slice(digest.as_bytes());
        canonical.push(b'\n');
    }
    sha256_prefixed(&canonical)
}

pub fn restore_report_from_value(value: &Value) -> Option<RestoreReport> {
    serde_json::from_value(value.clone()).ok()
}

pub fn side_effect_class_label(class: SideEffectClass) -> &'static str {
    side_effect_class_str(class)
}
