use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
#[cfg(feature = "fault-injection")]
use std::sync::Mutex;
use std::time::Duration;

use evoremote_protocol::OperationId;
use evoremote_protocol::e2::{DispatchBody, SideEffectClass};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::client::ControllerClient;
use crate::error::EffectError;
use crate::fsutil::{normalize_relative_path, sha256_prefixed, write_workspace_file};
use crate::state::{AttemptContext, EffectRecord, RunnerStore, side_effect_class_str};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultTarget {
    FsWrite,
    Network,
    TerminalCommand,
}

#[cfg(feature = "fault-injection")]
#[derive(Default)]
struct FaultInjection {
    crash_after_apply: Option<FaultTarget>,
    fail_terminal_process_bind: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsWriteOutcome {
    pub path: String,
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkOutcome {
    pub endpoint: String,
    pub bytes_sent: usize,
    pub sha256: String,
}

pub enum ApplyError {
    NotApplied(String),
    MaybeApplied(String),
}

pub struct EffectGate {
    store: Arc<RunnerStore>,
    client: Arc<ControllerClient>,
    #[cfg(feature = "fault-injection")]
    fault: Mutex<FaultInjection>,
}

impl EffectGate {
    pub fn new(store: Arc<RunnerStore>, client: Arc<ControllerClient>) -> Self {
        Self {
            store,
            client,
            #[cfg(feature = "fault-injection")]
            fault: Mutex::new(FaultInjection::default()),
        }
    }

    pub fn store(&self) -> &Arc<RunnerStore> {
        &self.store
    }

    #[cfg(feature = "fault-injection")]
    pub fn arm_crash_after_apply(&self, target: FaultTarget) {
        self.fault.lock().expect("fault mutex").crash_after_apply = Some(target);
    }

    #[cfg(feature = "fault-injection")]
    pub fn clear_fault(&self) {
        *self.fault.lock().expect("fault mutex") = FaultInjection::default();
    }

    /// Test-only: make the next `terminal/create` fail right after the process
    /// was spawned, at the point where the process binding is persisted. This
    /// exercises the real `ApplyError::MaybeApplied` path
    /// (`apply_outcome_unknown`), which has no natural trigger in tests.
    #[cfg(feature = "fault-injection")]
    pub fn arm_fail_terminal_process_bind(&self) {
        self.fault.lock().expect("fault mutex").fail_terminal_process_bind = true;
    }

    pub(crate) fn take_fail_terminal_process_bind(&self) -> bool {
        #[cfg(feature = "fault-injection")]
        {
            std::mem::take(
                &mut self
                    .fault
                    .lock()
                    .expect("fault mutex")
                    .fail_terminal_process_bind,
            )
        }
        #[cfg(not(feature = "fault-injection"))]
        {
            false
        }
    }

    #[cfg(feature = "fault-injection")]
    fn take_fault(&self, target: FaultTarget) -> bool {
        let mut guard = self.fault.lock().expect("fault mutex");
        if guard.crash_after_apply == Some(target) {
            guard.crash_after_apply = None;
            true
        } else {
            false
        }
    }

    #[cfg(not(feature = "fault-injection"))]
    fn take_fault(&self, _target: FaultTarget) -> bool {
        false
    }

    fn prepare_and_dispatch(
        &self,
        ctx: &AttemptContext,
        class: SideEffectClass,
        description: &str,
    ) -> Result<EffectRecord, EffectError> {
        let record = match self
            .store
            .prepare_effect(ctx, class, description.to_string())
        {
            Ok(record) => record,
            Err(crate::error::RunnerError::EffectRejected {
                code,
                operation_id,
                message,
            }) if code == "runner_locally_frozen" => {
                let _ = message;
                return Err(EffectError::LocalFrozen { operation_id });
            }
            Err(crate::error::RunnerError::EffectRejected {
                code,
                operation_id,
                message,
            }) => {
                return Err(EffectError::Rejected {
                    operation_id,
                    code,
                    message,
                });
            }
            Err(err) => {
                return Err(EffectError::Persistence {
                    message: err.to_string(),
                });
            }
        };
        let dispatch = DispatchBody {
            task_id: ctx.task_id.clone(),
            attempt_id: ctx.attempt_id.clone(),
            platform_instance_id: ctx.platform_instance_id.clone(),
            execution_epoch: ctx.execution_epoch,
            operation_id: record.operation_id.clone(),
            class,
        };
        match self.client.dispatch(&dispatch) {
            Ok(view) => {
                if !view.accepted {
                    let code = "dispatch_not_accepted".to_string();
                    let message = format!("controller disposition {}", view.disposition);
                    let _ = self
                        .store
                        .reject_effect(&record.operation_id, &code, &message);
                    return Err(EffectError::Rejected {
                        operation_id: record.operation_id.to_string(),
                        code,
                        message,
                    });
                }
            }
            Err(err) => {
                let code = err.code.clone();
                let message = err.message.clone();
                let _ = self
                    .store
                    .reject_effect(&record.operation_id, &code, &message);
                if err.is_frozen_response() {
                    let _ = self.store.freeze_locally(&format!("controller_{code}"));
                }
                return Err(EffectError::Rejected {
                    operation_id: record.operation_id.to_string(),
                    code,
                    message,
                });
            }
        }
        match self.store.set_effect_accepted(&record.operation_id) {
            Ok(applying) => Ok(applying),
            Err(crate::error::RunnerError::Protocol(message))
                if message.contains("stop boundary")
                    || message.contains("not dispatch_pending") =>
            {
                Err(EffectError::Rejected {
                    operation_id: record.operation_id.to_string(),
                    code: "attempt_stop_boundary".to_string(),
                    message,
                })
            }
            Err(err) => Err(EffectError::Persistence {
                message: err.to_string(),
            }),
        }
    }

    fn execute_completed<T, F>(
        &self,
        ctx: &AttemptContext,
        class: SideEffectClass,
        description: &str,
        fault_target: FaultTarget,
        apply: F,
    ) -> Result<(T, EffectRecord), EffectError>
    where
        F: FnOnce(&EffectRecord) -> Result<(T, Value), ApplyError>,
    {
        let applying = self.prepare_and_dispatch(ctx, class, description)?;
        match apply(&applying) {
            Ok((value, outcome)) => {
                if self.take_fault(fault_target) {
                    // Effect landed but completion was not persisted; the
                    // record stays Applying, which restart recovery turns into
                    // unknown_requires_review with no replay.
                    return Err(EffectError::SimulatedCrash {
                        operation_id: applying.operation_id.to_string(),
                        class: side_effect_class_str(class).to_string(),
                    });
                }
                let completed =
                    match self
                        .store
                        .complete_effect(&applying.operation_id, outcome, None)
                    {
                        Ok(completed) => completed,
                        Err(crate::error::RunnerError::Protocol(message))
                            if message.contains("not applying") =>
                        {
                            // Apply already landed before complete_effect failed, so
                            // outcome is unknown (not not_applied).
                            return Err(EffectError::ApplyFailed {
                                operation_id: applying.operation_id.to_string(),
                                code: "apply_outcome_unknown".to_string(),
                                message,
                            });
                        }
                        Err(err) => {
                            return Err(EffectError::Persistence {
                                message: err.to_string(),
                            });
                        }
                    };
                Ok((value, completed))
            }
            Err(ApplyError::NotApplied(message)) => {
                let _ = self
                    .store
                    .reject_effect(&applying.operation_id, "apply_failed", &message);
                Err(EffectError::ApplyFailed {
                    operation_id: applying.operation_id.to_string(),
                    code: "apply_failed".to_string(),
                    message,
                })
            }
            Err(ApplyError::MaybeApplied(message)) => {
                let reason = format!("apply outcome uncertain after partial apply: {message}");
                let _ = self
                    .store
                    .mark_effect_unknown(&applying.operation_id, &reason, None);
                Err(EffectError::ApplyFailed {
                    operation_id: applying.operation_id.to_string(),
                    code: "apply_outcome_unknown".to_string(),
                    message: reason,
                })
            }
        }
    }

    fn execute_deferred<T, F>(
        &self,
        ctx: &AttemptContext,
        class: SideEffectClass,
        description: &str,
        fault_target: Option<FaultTarget>,
        apply: F,
    ) -> Result<(T, EffectRecord), EffectError>
    where
        F: FnOnce(&EffectRecord) -> Result<(T, Value), ApplyError>,
    {
        let applying = self.prepare_and_dispatch(ctx, class, description)?;
        match apply(&applying) {
            Ok((value, outcome)) => {
                if let Some(target) = fault_target {
                    if self.take_fault(target) {
                        return Err(EffectError::SimulatedCrash {
                            operation_id: applying.operation_id.to_string(),
                            class: side_effect_class_str(class).to_string(),
                        });
                    }
                }
                let mut record = applying;
                record.outcome = outcome;
                Ok((value, record))
            }
            Err(ApplyError::NotApplied(message)) => {
                let _ = self
                    .store
                    .reject_effect(&applying.operation_id, "apply_failed", &message);
                Err(EffectError::ApplyFailed {
                    operation_id: applying.operation_id.to_string(),
                    code: "apply_failed".to_string(),
                    message,
                })
            }
            Err(ApplyError::MaybeApplied(message)) => {
                let reason = format!("apply outcome uncertain after partial apply: {message}");
                let _ = self
                    .store
                    .mark_effect_unknown(&applying.operation_id, &reason, None);
                Err(EffectError::ApplyFailed {
                    operation_id: applying.operation_id.to_string(),
                    code: "apply_outcome_unknown".to_string(),
                    message: reason,
                })
            }
        }
    }

    pub fn fs_write(
        &self,
        ctx: &AttemptContext,
        workspace: &Path,
        path: &str,
        content: &[u8],
    ) -> Result<(FsWriteOutcome, EffectRecord), EffectError> {
        let normalized =
            normalize_relative_path(path).map_err(|code| EffectError::ApplyFailed {
                operation_id: String::new(),
                code: "path_invalid".to_string(),
                message: code,
            })?;
        let description = format!("fs_write:{normalized}");
        let normalized_for_apply = normalized.clone();
        self.execute_completed(
            ctx,
            SideEffectClass::FileOrNetwork,
            &description,
            FaultTarget::FsWrite,
            move |_record| {
                write_workspace_file(workspace, &normalized_for_apply, content)
                    .map_err(ApplyError::NotApplied)?;
                let outcome = FsWriteOutcome {
                    path: normalized_for_apply,
                    sha256: sha256_prefixed(content),
                    bytes: content.len(),
                };
                let value = serde_json::to_value(&outcome)
                    .map_err(|e| ApplyError::NotApplied(e.to_string()))?;
                Ok((outcome.clone(), json!({"fs_write": value})))
            },
        )
    }

    pub fn network_request(
        &self,
        ctx: &AttemptContext,
        endpoint: SocketAddr,
        payload: &[u8],
    ) -> Result<(NetworkOutcome, EffectRecord), EffectError> {
        let description = format!("network_request:{endpoint}");
        let payload_owned = payload.to_vec();
        self.execute_completed(
            ctx,
            SideEffectClass::FileOrNetwork,
            &description,
            FaultTarget::Network,
            move |_record| {
                let timeout = Duration::from_millis(500);
                let mut stream = TcpStream::connect_timeout(&endpoint, timeout)
                    .map_err(|e| ApplyError::NotApplied(format!("connect failed: {e}")))?;
                let _ = stream.set_write_timeout(Some(timeout));
                stream
                    .write_all(&payload_owned)
                    .map_err(|e| ApplyError::MaybeApplied(format!("write failed: {e}")))?;
                stream
                    .flush()
                    .map_err(|e| ApplyError::MaybeApplied(format!("flush failed: {e}")))?;
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let outcome = NetworkOutcome {
                    endpoint: endpoint.to_string(),
                    bytes_sent: payload_owned.len(),
                    sha256: sha256_prefixed(&payload_owned),
                };
                let value = serde_json::to_value(&outcome)
                    .map_err(|e| ApplyError::NotApplied(e.to_string()))?;
                Ok((outcome.clone(), json!({"network": value})))
            },
        )
    }

    pub fn terminal_execute<T, F>(
        &self,
        ctx: &AttemptContext,
        description: &str,
        apply: F,
    ) -> Result<(T, EffectRecord), EffectError>
    where
        F: FnOnce(&EffectRecord) -> Result<(T, Value), ApplyError>,
    {
        self.execute_deferred(
            ctx,
            SideEffectClass::TerminalCommand,
            description,
            Some(FaultTarget::TerminalCommand),
            apply,
        )
    }

    pub fn complete_effect(
        &self,
        operation_id: &OperationId,
        outcome: Value,
        stop_evidence: Option<Value>,
    ) -> Result<EffectRecord, crate::error::RunnerError> {
        self.store
            .complete_effect(operation_id, outcome, stop_evidence)
    }

    pub fn mark_effect_unknown(
        &self,
        operation_id: &OperationId,
        reason: &str,
        stop_evidence: Option<Value>,
    ) -> Result<EffectRecord, crate::error::RunnerError> {
        self.store
            .mark_effect_unknown(operation_id, reason, stop_evidence)
    }

    pub fn reject_effect(
        &self,
        operation_id: &OperationId,
        code: &str,
        message: &str,
    ) -> Result<EffectRecord, crate::error::RunnerError> {
        self.store.reject_effect(operation_id, code, message)
    }
}
