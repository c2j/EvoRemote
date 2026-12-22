use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use evoremote_protocol::OperationId;
use evoremote_protocol::e2::RunnerEventBody;
use serde_json::{Value, json};

use crate::client::ControllerClient;
use crate::effects::{ApplyError, EffectGate};
use crate::error::RunnerError;
use crate::fsutil::{resolve_workspace_path, sha256_prefixed};
use crate::runtime::RuntimeState;
use crate::state::{AttemptContext, EffectState, RunnerStore};
use crate::terminal::{TerminalExit, TerminalHandle, TerminalManager, TerminalSpec};

pub const MAX_FS_READ_BYTES: usize = 1024 * 1024;

#[derive(Default)]
struct HostLifecycle {
    boundary: bool,
    active: usize,
}

type LifecycleHandle = Arc<(Mutex<HostLifecycle>, Condvar)>;

struct ActiveRequestGuard {
    lifecycle: LifecycleHandle,
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        let (lock, condvar) = &*self.lifecycle;
        let mut guard = lock.lock().expect("lifecycle mutex");
        guard.active = guard.active.saturating_sub(1);
        if guard.active == 0 {
            condvar.notify_all();
        }
    }
}

fn with_lifecycle_gate<T>(lifecycle: &LifecycleHandle, f: impl FnOnce() -> T) -> Option<T> {
    let (lock, _) = &**lifecycle;
    let guard = lock.lock().expect("lifecycle mutex");
    if guard.boundary { None } else { Some(f()) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpPermissionOptionKind {
    AllowOnce,
    AllowAlways,
    RejectOnce,
    RejectAlways,
}

impl AcpPermissionOptionKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "allow_once" => Some(Self::AllowOnce),
            "allow_always" => Some(Self::AllowAlways),
            "reject_once" => Some(Self::RejectOnce),
            "reject_always" => Some(Self::RejectAlways),
            _ => None,
        }
    }

    pub fn is_allow(self) -> bool {
        matches!(self, Self::AllowOnce | Self::AllowAlways)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionMode {
    FailClosed,
    AutoApprove,
    Deny,
}

#[derive(Clone, Debug)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(-32602, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(-32000, message)
    }
}

pub struct ToolHost {
    pub workspace: PathBuf,
    pub ctx: AttemptContext,
    pub store: Arc<RunnerStore>,
    pub client: Arc<ControllerClient>,
    pub effects: Arc<EffectGate>,
    pub terminals: Arc<TerminalManager>,
    pub permission_mode: PermissionMode,
    terminal_effects: Arc<Mutex<BTreeMap<String, OperationId>>>,
    lifecycle: LifecycleHandle,
}

impl ToolHost {
    pub fn new(
        workspace: PathBuf,
        ctx: AttemptContext,
        store: Arc<RunnerStore>,
        client: Arc<ControllerClient>,
        effects: Arc<EffectGate>,
        terminals: Arc<TerminalManager>,
        permission_mode: PermissionMode,
    ) -> Self {
        Self {
            workspace,
            ctx,
            store,
            client,
            effects,
            terminals,
            permission_mode,
            terminal_effects: Arc::new(Mutex::new(BTreeMap::new())),
            lifecycle: Arc::new((Mutex::new(HostLifecycle::default()), Condvar::new())),
        }
    }

    pub fn mark_stop_boundary(&self) {
        let (lock, _) = &*self.lifecycle;
        lock.lock().expect("lifecycle mutex").boundary = true;
    }

    pub fn is_stop_boundary(&self) -> bool {
        let (lock, _) = &*self.lifecycle;
        lock.lock().expect("lifecycle mutex").boundary
    }

    pub fn active_requests(&self) -> usize {
        let (lock, _) = &*self.lifecycle;
        lock.lock().expect("lifecycle mutex").active
    }

    pub fn wait_requests_quiescent(&self, timeout: Duration) -> bool {
        let (lock, condvar) = &*self.lifecycle;
        let deadline = Instant::now() + timeout;
        let mut guard = lock.lock().expect("lifecycle mutex");
        while guard.active > 0 {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, wait) = condvar
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .expect("lifecycle condvar");
            guard = next;
            if wait.timed_out() && guard.active > 0 {
                return false;
            }
        }
        true
    }

    fn begin_request(&self) -> Option<ActiveRequestGuard> {
        let (lock, _) = &*self.lifecycle;
        let mut guard = lock.lock().expect("lifecycle mutex");
        if guard.boundary {
            return None;
        }
        guard.active += 1;
        Some(ActiveRequestGuard {
            lifecycle: Arc::clone(&self.lifecycle),
        })
    }

    pub fn emit_event(&self, event_type: &str, payload: Value) {
        match self.store.record_event(
            Some(self.ctx.attempt_id.clone()),
            event_type,
            payload.clone(),
        ) {
            Ok(_) => {}
            Err(RunnerError::Protocol(reason)) => {
                let detail = format!("{event_type}: {reason}");
                let _ = self.store.record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "event",
                    "rejected:event_payload_limit",
                    detail,
                );
                return;
            }
            Err(_) => {}
        }
        let body = RunnerEventBody {
            task_id: self.ctx.task_id.clone(),
            execution_id: self.ctx.execution_id.clone(),
            attempt_id: self.ctx.attempt_id.clone(),
            execution_epoch: self.ctx.execution_epoch,
            event_type: event_type.to_string(),
            payload,
        };
        let _ = self.client.report_event(&body);
    }

    pub fn handle_request(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let _active = self
            .begin_request()
            .ok_or_else(|| RpcError::new(-32000, "runner_stop_boundary"))?;
        match method {
            "fs/read_text_file" => self.handle_fs_read(&params),
            "fs/write_text_file" => self.handle_fs_write(&params),
            "terminal/create" => self.handle_terminal_create(&params),
            "terminal/output" => self.handle_terminal_output(&params),
            "terminal/wait_for_exit" => self.handle_terminal_wait(&params),
            "terminal/kill" => self.handle_terminal_kill(&params),
            "terminal/release" => self.handle_terminal_release(&params),
            "session/request_permission" => self.handle_permission(&params),
            other => Err(RpcError::new(
                -32601,
                format!("acp client method not supported: {other}"),
            )),
        }
    }

    fn resolve_for_agent(&self, raw: &str) -> Result<String, RpcError> {
        resolve_workspace_path(&self.workspace, raw)
            .map_err(|code| RpcError::new(-32000, format!("path_denied: {code}")))
    }

    fn handle_fs_read(&self, params: &Value) -> Result<Value, RpcError> {
        let raw = params
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("fs/read_text_file requires path"))?;
        let relative = self.resolve_for_agent(raw)?;
        let root = std::fs::canonicalize(&self.workspace)
            .map_err(|e| RpcError::new(-32000, format!("workspace_unavailable: {e}")))?;
        let target = std::fs::canonicalize(self.workspace.join(&relative))
            .map_err(|e| RpcError::new(-32000, format!("file_not_found: {e}")))?;
        if !target.starts_with(&root) {
            return Err(RpcError::new(-32000, "path_escape_denied"));
        }
        let metadata = std::fs::metadata(&target)
            .map_err(|e| RpcError::new(-32000, format!("fs_read_failed: {e}")))?;
        if metadata.len() > MAX_FS_READ_BYTES as u64 {
            return Err(RpcError::new(
                -32000,
                format!(
                    "fs_read_limit_exceeded: {} bytes (limit {MAX_FS_READ_BYTES})",
                    metadata.len()
                ),
            ));
        }
        let content = std::fs::read_to_string(&target)
            .map_err(|e| RpcError::new(-32000, format!("fs_read_failed: {e}")))?;
        let line = params
            .get("line")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .max(1) as usize;
        let limit = params
            .get("limit")
            .and_then(Value::as_u64)
            .map(|v| v as usize);
        let sliced = if params.get("line").is_some() || params.get("limit").is_some() {
            let lines: Vec<&str> = content.split_inclusive('\n').collect();
            let start = line.saturating_sub(1).min(lines.len());
            let end = match limit {
                Some(limit) => (start + limit).min(lines.len()),
                None => lines.len(),
            };
            lines[start..end].concat()
        } else {
            content
        };
        Ok(json!({"content": sliced}))
    }

    fn handle_fs_write(&self, params: &Value) -> Result<Value, RpcError> {
        let raw = params
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("fs/write_text_file requires path"))?;
        let content = params
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("fs/write_text_file requires content"))?;
        let relative = self.resolve_for_agent(raw)?;
        match self
            .effects
            .fs_write(&self.ctx, &self.workspace, &relative, content.as_bytes())
        {
            Ok((outcome, record)) => {
                self.emit_event(
                    "fs_write",
                    json!({
                        "path": outcome.path,
                        "sha256": outcome.sha256,
                        "bytes": outcome.bytes,
                        "operation_id": record.operation_id,
                        "operation": "fs_write",
                    }),
                );
                Ok(Value::Null)
            }
            Err(err) => Err(RpcError::new(
                -32000,
                format!("effect_error:{}: {}", err.code(), err.message()),
            )),
        }
    }

    fn handle_terminal_create(&self, params: &Value) -> Result<Value, RpcError> {
        let command = params
            .get("command")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty())
            .ok_or_else(|| RpcError::invalid_params("terminal/create requires command"))?
            .to_string();
        let mut args = Vec::new();
        if let Some(list) = params.get("args") {
            let array = list
                .as_array()
                .ok_or_else(|| RpcError::invalid_params("terminal/create args must be an array"))?;
            for item in array {
                let text = item
                    .as_str()
                    .ok_or_else(|| RpcError::invalid_params("terminal args must be strings"))?;
                args.push(text.to_string());
            }
        }
        let cwd = match params.get("cwd").and_then(Value::as_str) {
            Some(raw) if !raw.is_empty() => {
                let workspace_text = self.workspace.to_string_lossy().into_owned();
                let trimmed_workspace = workspace_text.trim_end_matches('/');
                let trimmed_raw = raw.trim_end_matches('/');
                if trimmed_raw == trimmed_workspace {
                    self.workspace.clone()
                } else {
                    let relative = self.resolve_for_agent(raw)?;
                    let candidate = self.workspace.join(&relative);
                    let root = std::fs::canonicalize(&self.workspace).map_err(|e| {
                        RpcError::new(-32000, format!("workspace_unavailable: {e}"))
                    })?;
                    let canonical = std::fs::canonicalize(&candidate)
                        .map_err(|e| RpcError::new(-32000, format!("terminal_cwd_invalid: {e}")))?;
                    if !canonical.starts_with(&root) {
                        return Err(RpcError::new(-32000, "terminal_cwd_escape_denied"));
                    }
                    canonical
                }
            }
            _ => self.workspace.clone(),
        };
        let mut env = Vec::new();
        if let Some(value) = params.get("env") {
            match value {
                Value::Array(items) => {
                    for item in items {
                        let name = item
                            .get("name")
                            .or_else(|| item.get("key"))
                            .and_then(Value::as_str);
                        let val = item.get("value").and_then(Value::as_str);
                        if let (Some(name), Some(val)) = (name, val) {
                            if name.contains('=') || name.is_empty() {
                                return Err(RpcError::invalid_params("invalid terminal env name"));
                            }
                            env.push((name.to_string(), val.to_string()));
                        } else {
                            return Err(RpcError::invalid_params(
                                "terminal env entries require name and value",
                            ));
                        }
                    }
                }
                Value::Object(map) => {
                    for (name, val) in map {
                        if let Some(val) = val.as_str() {
                            env.push((name.clone(), val.to_string()));
                        }
                    }
                }
                _ => {
                    return Err(RpcError::invalid_params(
                        "terminal env must be array or object",
                    ));
                }
            }
        }
        let output_byte_limit = params
            .get("outputByteLimit")
            .and_then(Value::as_u64)
            .map(|v| v as usize);
        let spec = TerminalSpec {
            command: command.clone(),
            args,
            cwd: Some(cwd.to_string_lossy().into_owned()),
            env,
            output_byte_limit,
        };
        let description = format!("terminal:{command}");
        let mapping = Arc::clone(&self.terminal_effects);
        let terminals = Arc::clone(&self.terminals);
        let store = Arc::clone(&self.store);
        let lifecycle = Arc::clone(&self.lifecycle);
        let ctx = self.ctx.clone();
        let result = self
            .effects
            .terminal_execute(&self.ctx, &description, move |record| {
                let gated = with_lifecycle_gate(&lifecycle, || {
                    let handle: TerminalHandle = terminals
                        .spawn(spec)
                        .map_err(|e| ApplyError::NotApplied(e.to_string()))?;
                    mapping
                        .lock()
                        .expect("terminal mapping mutex")
                        .insert(handle.terminal_id.clone(), record.operation_id.clone());
                    if let Err(err) = store.set_effect_process(
                        &record.operation_id,
                        handle.pid,
                        handle.pgid,
                        Some(handle.terminal_id.clone()),
                    ) {
                        let _ = terminals.kill(&handle.terminal_id);
                        return Err(ApplyError::MaybeApplied(format!(
                            "terminal spawned but process binding failed to persist: {err}"
                        )));
                    }
                    let _ = ctx;
                    Ok((
                        handle.clone(),
                        json!({
                            "terminal_id": handle.terminal_id,
                            "pid": handle.pid,
                            "pgid": handle.pgid,
                            "spawned": true,
                        }),
                    ))
                });
                match gated {
                    Some(result) => result,
                    None => Err(ApplyError::NotApplied(
                        "runner stop boundary rejected terminal spawn".to_string(),
                    )),
                }
            });
        match result {
            Ok((handle, record)) => {
                self.emit_event(
                    "terminal_spawned",
                    json!({
                        "terminal_id": handle.terminal_id,
                        "pid": handle.pid,
                        "pgid": handle.pgid,
                        "operation_id": record.operation_id,
                        "command": command,
                    }),
                );
                Ok(json!({"terminalId": handle.terminal_id}))
            }
            Err(err) => Err(RpcError::new(
                -32000,
                format!("effect_error:{}: {}", err.code(), err.message()),
            )),
        }
    }

    fn record_terminal_effect_unknown(
        &self,
        operation_id: &OperationId,
        reason: &str,
        evidence_value: Value,
    ) {
        match self
            .store
            .mark_effect_unknown(operation_id, reason, Some(evidence_value.clone()))
        {
            Ok(_) => {}
            Err(RunnerError::Protocol(message)) if message.contains("not applying") => {
                if let Err(err) = self
                    .store
                    .attach_unknown_stop_evidence(operation_id, evidence_value)
                {
                    let _ = self.store.record_audit(
                        Some(self.ctx.attempt_id.clone()),
                        "effect_review",
                        "rejected:stop_evidence_attach_failed",
                        format!("{operation_id}: {err}"),
                    );
                }
            }
            Err(err) => {
                let _ = self.store.record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "effect_review",
                    "rejected:terminal_unknown_mark_failed",
                    format!("{operation_id}: {err}"),
                );
            }
        }
    }

    pub fn terminate_all_terminals(&self, reason: &str) -> Vec<crate::terminal::StopEvidence> {
        let mut ids: Vec<String> = self
            .terminal_effects
            .lock()
            .expect("terminal mapping mutex")
            .keys()
            .cloned()
            .collect();
        for handle in self.terminals.active_terminals() {
            if !ids.contains(&handle.terminal_id) {
                ids.push(handle.terminal_id);
            }
        }
        let mut evidences = Vec::new();
        for terminal_id in ids {
            let mapped_operation = self
                .terminal_effects
                .lock()
                .expect("terminal mapping mutex")
                .remove(&terminal_id);
            let evidence = match self.terminals.kill(&terminal_id) {
                Ok(evidence) => evidence,
                Err(_) => {
                    if let Some(operation_id) = mapped_operation {
                        let mut mapping = self
                            .terminal_effects
                            .lock()
                            .expect("terminal mapping mutex");
                        mapping.entry(terminal_id).or_insert(operation_id);
                    }
                    continue;
                }
            };
            let operation_id = mapped_operation.or_else(|| {
                self.store
                    .effects()
                    .into_iter()
                    .find(|record| {
                        record.terminal_id.as_deref() == Some(terminal_id.as_str())
                            && matches!(
                                record.state,
                                EffectState::Applying | EffectState::UnknownRequiresReview
                            )
                    })
                    .map(|record| record.operation_id)
            });
            if let Ok(evidence_value) = serde_json::to_value(&evidence) {
                self.emit_event(
                    "terminal_stop_evidence",
                    json!({
                        "terminal_id": terminal_id,
                        "reason": reason,
                        "evidence": evidence_value,
                        "operation_id": operation_id,
                    }),
                );
                if let Some(op) = operation_id.as_ref() {
                    let detail = format!("terminated by runner ({reason})");
                    self.record_terminal_effect_unknown(op, &detail, evidence_value);
                }
            }
            evidences.push(evidence);
        }
        evidences
    }

    fn handle_terminal_output(&self, params: &Value) -> Result<Value, RpcError> {
        let terminal_id = params
            .get("terminalId")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("terminal/output requires terminalId"))?;
        let output = self
            .terminals
            .output(terminal_id)
            .map_err(|e| RpcError::new(-32000, e.to_string()))?;
        let mut value = json!({
            "output": output.output,
            "truncated": output.truncated,
        });
        if let Some(exit) = output.exit {
            value["exitStatus"] = acp_exit_json(exit);
        }
        Ok(value)
    }

    fn handle_terminal_wait(&self, params: &Value) -> Result<Value, RpcError> {
        let terminal_id = params
            .get("terminalId")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("terminal/wait_for_exit requires terminalId"))?
            .to_string();
        let timeout_ms = params
            .get("timeoutMs")
            .and_then(Value::as_u64)
            .unwrap_or(30_000);
        let exit = self
            .terminals
            .wait_for_exit(&terminal_id, Some(Duration::from_millis(timeout_ms)))
            .map_err(|e| RpcError::new(-32000, e.to_string()))?;
        let operation_id = self
            .terminal_effects
            .lock()
            .expect("terminal mapping mutex")
            .remove(&terminal_id);
        if let Some(op) = operation_id.as_ref() {
            let outcome = json!({
                "terminal_id": terminal_id,
                "exit": exit,
                "killed": false,
            });
            if let Err(err) = self.effects.complete_effect(op, outcome, None) {
                let _ = self.store.record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "effect",
                    "rejected:terminal_exit_completion_failed",
                    format!("{op}: {err}"),
                );
            }
        }
        self.emit_event(
            "terminal_exit",
            json!({
                "terminal_id": terminal_id,
                "exit": exit,
                "operation_id": operation_id,
            }),
        );
        Ok(acp_exit_json(exit))
    }

    fn handle_terminal_kill(&self, params: &Value) -> Result<Value, RpcError> {
        let terminal_id = params
            .get("terminalId")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("terminal/kill requires terminalId"))?
            .to_string();
        let evidence = self
            .terminals
            .kill(&terminal_id)
            .map_err(|e| RpcError::new(-32000, e.to_string()))?;
        let evidence_value = serde_json::to_value(&evidence)
            .map_err(|e| RpcError::internal(format!("stop evidence encode failed: {e}")))?;
        self.emit_event(
            "terminal_stop_evidence",
            json!({
                "terminal_id": terminal_id,
                "reason": "kill",
                "evidence": evidence_value,
                "operation_id": self
                    .terminal_effects
                    .lock()
                    .expect("terminal mapping mutex")
                    .get(&terminal_id)
                    .cloned(),
            }),
        );
        let operation_id = self
            .terminal_effects
            .lock()
            .expect("terminal mapping mutex")
            .remove(&terminal_id);
        if let Some(op) = operation_id.as_ref() {
            self.record_terminal_effect_unknown(
                op,
                "terminal killed by agent; outcome requires review",
                evidence_value,
            );
        }
        Ok(Value::Null)
    }

    fn handle_terminal_release(&self, params: &Value) -> Result<Value, RpcError> {
        let terminal_id = params
            .get("terminalId")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("terminal/release requires terminalId"))?
            .to_string();
        let evidence = self
            .terminals
            .release(&terminal_id)
            .map_err(|e| RpcError::new(-32000, e.to_string()))?;
        if let Some(evidence) = evidence {
            let evidence_value = serde_json::to_value(&evidence)
                .map_err(|e| RpcError::internal(format!("stop evidence encode failed: {e}")))?;
            self.emit_event(
                "terminal_stop_evidence",
                json!({
                    "terminal_id": terminal_id,
                    "reason": "release",
                    "evidence": evidence_value,
                }),
            );
            let operation_id = self
                .terminal_effects
                .lock()
                .expect("terminal mapping mutex")
                .remove(&terminal_id);
            if let Some(op) = operation_id.as_ref() {
                self.record_terminal_effect_unknown(
                    op,
                    "terminal killed by release; outcome requires review",
                    evidence_value,
                );
            }
        }
        Ok(Value::Null)
    }

    fn handle_permission(&self, params: &Value) -> Result<Value, RpcError> {
        let tool_call = params.get("toolCall").cloned().unwrap_or(Value::Null);
        let options = params
            .get("options")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if self
            .store
            .transition_attempt(&self.ctx.attempt_id, RuntimeState::WaitingApproval)
            .is_err()
        {
            // Rejected transition is already persisted as an audit entry; fail
            // closed without granting the tool call.
            return Ok(json!({"outcome": {"outcome": "cancelled"}}));
        }
        self.emit_event(
            "approval_waiting",
            json!({
                "tool_call": tool_call,
                "options": options,
                "policy_mode": format!("{:?}", self.permission_mode),
            }),
        );
        let mut unknown_kinds: Vec<String> = Vec::new();
        let mut parsed_options: Vec<(AcpPermissionOptionKind, Option<String>)> = Vec::new();
        for option in &options {
            let raw_kind = option.get("kind").and_then(Value::as_str).unwrap_or("");
            match AcpPermissionOptionKind::parse(raw_kind) {
                Some(kind) => {
                    let option_id = option
                        .get("optionId")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|id| !id.is_empty())
                        .map(str::to_string);
                    parsed_options.push((kind, option_id));
                }
                None => unknown_kinds.push(raw_kind.to_string()),
            }
        }
        let selected_option = match self.permission_mode {
            PermissionMode::AutoApprove => {
                if unknown_kinds.is_empty() {
                    parsed_options
                        .iter()
                        .find(|(kind, option_id)| kind.is_allow() && option_id.is_some())
                        .and_then(|(_, option_id)| option_id.clone())
                } else {
                    None
                }
            }
            PermissionMode::Deny | PermissionMode::FailClosed => None,
        };
        let resume = self
            .store
            .transition_attempt(&self.ctx.attempt_id, RuntimeState::Running);
        let resume_ok = resume.is_ok();
        if !unknown_kinds.is_empty() {
            for kind in &unknown_kinds {
                let _ = self.store.record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "permission",
                    "rejected:unknown_permission_kind",
                    format!(
                        "unknown ACP permission kind {}",
                        if kind.is_empty() { "<missing>" } else { kind }
                    ),
                );
            }
        }
        let response = if resume_ok {
            if let Some(option_id) = selected_option {
                self.emit_event(
                    "approval_resolved",
                    json!({"decision": "selected", "option_id": option_id, "tool_call": tool_call}),
                );
                json!({"outcome": {"outcome": "selected", "optionId": option_id}})
            } else {
                let mut payload = json!({"decision": "cancelled", "tool_call": tool_call});
                if !unknown_kinds.is_empty() {
                    payload["reason"] = Value::String("unknown_permission_kind".to_string());
                }
                self.emit_event("approval_resolved", payload);
                json!({"outcome": {"outcome": "cancelled"}})
            }
        } else {
            json!({"outcome": {"outcome": "cancelled"}})
        };
        let _ = params;
        Ok(response)
    }
}

fn acp_exit_json(exit: TerminalExit) -> Value {
    match exit {
        TerminalExit::Code { exit_code } => json!({"exitCode": exit_code}),
        TerminalExit::Signal { signal } => json!({"signal": signal}),
    }
}

pub fn event_body(ctx: &AttemptContext, event_type: &str, payload: Value) -> RunnerEventBody {
    RunnerEventBody {
        task_id: ctx.task_id.clone(),
        execution_id: ctx.execution_id.clone(),
        attempt_id: ctx.attempt_id.clone(),
        execution_epoch: ctx.execution_epoch,
        event_type: event_type.to_string(),
        payload,
    }
}

pub fn fs_output_digest(content: &[u8]) -> String {
    sha256_prefixed(content)
}
