//! M3-A production expansion: tenant quota admission, read-only
//! observability/alerting and the validated deployment checklist.
//!
//! All tenant-visible counters and storage estimates are scoped to the
//! authenticated tenant; no cross-tenant aggregates are exposed.

use crate::execution::{DEFAULT_IDEMPOTENCY_RETENTION_MS, ProtocolError};
use evoremote_protocol::TenantId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

pub const PRODUCTION_SCHEMA_VERSION: u32 = 1;
pub const CHECKLIST_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MAX_ACTIVE_MIGRATIONS_PER_TENANT: usize = 64;
pub const DEFAULT_MAX_ACTIVE_TASKS_PER_TENANT: usize = 64;
pub const DEFAULT_QUOTA_WARN_PERCENT: u64 = 80;
pub const DEFAULT_STORAGE_WARN_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_STORAGE_CRITICAL_BYTES: u64 = 1024 * 1024 * 1024;
pub const MIN_IDEMPOTENCY_RETENTION_MS: u64 = 60_000;
pub const MAX_IDEMPOTENCY_RETENTION_MS: u64 = 365 * 24 * 60 * 60 * 1000;
pub const MAX_TENANT_LIMIT: usize = 100_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductionLimits {
    pub max_active_migrations_per_tenant: usize,
    pub max_active_tasks_per_tenant: usize,
}

impl Default for ProductionLimits {
    fn default() -> Self {
        Self {
            max_active_migrations_per_tenant: DEFAULT_MAX_ACTIVE_MIGRATIONS_PER_TENANT,
            max_active_tasks_per_tenant: DEFAULT_MAX_ACTIVE_TASKS_PER_TENANT,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservabilityConfig {
    pub quota_warn_percent: u64,
    pub storage_warn_bytes: u64,
    pub storage_critical_bytes: u64,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            quota_warn_percent: DEFAULT_QUOTA_WARN_PERCENT,
            storage_warn_bytes: DEFAULT_STORAGE_WARN_BYTES,
            storage_critical_bytes: DEFAULT_STORAGE_CRITICAL_BYTES,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProductionPolicy {
    pub limits: ProductionLimits,
    pub observability: ObservabilityConfig,
    pub idempotency_retention_ms: u64,
}

impl Default for ProductionPolicy {
    fn default() -> Self {
        Self {
            limits: ProductionLimits::default(),
            observability: ObservabilityConfig::default(),
            idempotency_retention_ms: DEFAULT_IDEMPOTENCY_RETENTION_MS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChecklistError {
    pub code: &'static str,
    pub detail: String,
}

impl ChecklistError {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for ChecklistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for ChecklistError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    Loopback,
    PrivateTunnel,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionPolicy {
    pub idempotency_retention_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerRestart {
    pub method: String,
    pub orchestration: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestartOrchestration {
    pub daemon_kill9: String,
    pub runner_process_restart: String,
    pub server_restart: ServerRestart,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductionChecklist {
    pub schema_version: u32,
    pub deployment_id: String,
    pub bind: String,
    pub exposure: Exposure,
    #[serde(deserialize_with = "deserialize_optional_string")]
    pub tunnel: Option<String>,
    pub data_dir: String,
    pub limits: ProductionLimits,
    pub observability: ObservabilityConfig,
    pub retention: RetentionPolicy,
    pub restart_orchestration: RestartOrchestration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedChecklist {
    pub bind: SocketAddr,
    pub data_dir: PathBuf,
    pub policy: ProductionPolicy,
}

fn deserialize_optional_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(value.filter(|item| !item.is_empty()))
}

fn reject_conditional(field: &str, value: &str) -> Result<(), ChecklistError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(ChecklistError::new(
            "invalid_restart_orchestration",
            format!("{field} must be a non-empty fixed procedure (1..=2048 bytes)"),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("conditional")
        || lower.contains("if available")
        || trimmed.contains("条件允许")
    {
        return Err(ChecklistError::new(
            "conditional_restart_orchestration",
            format!("{field} must not contain conditional wording; all three restart forms are mandatory"),
        ));
    }
    Ok(())
}

impl ProductionChecklist {
    pub fn from_json_str(raw: &str) -> Result<Self, ChecklistError> {
        let checklist: Self = serde_json::from_str(raw)
            .map_err(|error| ChecklistError::new("malformed_checklist", error.to_string()))?;
        Ok(checklist)
    }

    pub fn from_path(path: &Path) -> Result<Self, ChecklistError> {
        let raw = std::fs::read_to_string(path).map_err(|error| {
            ChecklistError::new(
                "checklist_read_failed",
                format!("failed to read {}: {error}", path.display()),
            )
        })?;
        Self::from_json_str(&raw)
    }

    pub fn validate(&self) -> Result<ValidatedChecklist, ChecklistError> { // m3-mutation:checklist-gate
        if self.schema_version != CHECKLIST_SCHEMA_VERSION {
            return Err(ChecklistError::new(
                "unsupported_schema_version",
                format!(
                    "deployment checklist schema_version must be {CHECKLIST_SCHEMA_VERSION}, got {}",
                    self.schema_version
                ),
            ));
        }
        let deployment_id = self.deployment_id.trim();
        if deployment_id.is_empty()
            || deployment_id.len() > 128
            || !deployment_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(ChecklistError::new(
                "invalid_deployment_id",
                "deployment_id must be 1..=128 characters of [A-Za-z0-9._-]",
            ));
        }
        let bind = self.bind.parse::<SocketAddr>().map_err(|error| {
            ChecklistError::new(
                "invalid_bind",
                format!("bind must be an IP:PORT socket address: {error}"),
            )
        })?;
        match self.exposure {
            Exposure::Loopback => {
                if !bind.ip().is_loopback() {
                    return Err(ChecklistError::new(
                        "loopback_bind_required",
                        "loopback exposure requires a loopback bind address",
                    ));
                }
                if self.tunnel.is_some() {
                    return Err(ChecklistError::new(
                        "unexpected_tunnel",
                        "loopback exposure must not declare a tunnel",
                    ));
                }
            }
            Exposure::PrivateTunnel => {
                if bind.ip().is_unspecified() {
                    return Err(ChecklistError::new(
                        "unspecified_bind_denied",
                        "private_tunnel exposure must not bind an unspecified address",
                    ));
                }
                let tunnel = self.tunnel.as_deref().unwrap_or_default().trim();
                if tunnel.is_empty() || tunnel.len() > 256 {
                    return Err(ChecklistError::new(
                        "tunnel_required",
                        "private_tunnel exposure requires a non-empty tunnel declaration",
                    ));
                }
            }
        }
        if self.data_dir.contains('\0') {
            return Err(ChecklistError::new(
                "invalid_data_dir",
                "data_dir must not contain NUL bytes",
            ));
        }
        let data_dir = Path::new(&self.data_dir);
        if self.data_dir.is_empty()
            || self.data_dir.len() > 4096
            || !data_dir.is_absolute()
            || data_dir == Path::new("/")
            || data_dir
                .components()
                .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
        {
            return Err(ChecklistError::new(
                "invalid_data_dir",
                "data_dir must be an absolute normalized path other than /",
            ));
        }
        self.validate_limits()?;
        self.validate_observability()?;
        let retention = self.retention.idempotency_retention_ms;
        if !(MIN_IDEMPOTENCY_RETENTION_MS..=MAX_IDEMPOTENCY_RETENTION_MS).contains(&retention) {
            return Err(ChecklistError::new(
                "invalid_retention",
                format!(
                    "idempotency_retention_ms must be within {MIN_IDEMPOTENCY_RETENTION_MS}..={MAX_IDEMPOTENCY_RETENTION_MS}"
                ),
            ));
        }
        reject_conditional(
            "restart_orchestration.daemon_kill9",
            &self.restart_orchestration.daemon_kill9,
        )?;
        reject_conditional(
            "restart_orchestration.runner_process_restart",
            &self.restart_orchestration.runner_process_restart,
        )?;
        let server = &self.restart_orchestration.server_restart;
        match server.method.as_str() {
            "container_kill9_recreate" | "vm_snapshot_restore" => {}
            other => {
                return Err(ChecklistError::new(
                    "unsupported_restart_method",
                    format!(
                        "server_restart.method must be container_kill9_recreate or vm_snapshot_restore, got {other}"
                    ),
                ));
            }
        }
        reject_conditional(
            "restart_orchestration.server_restart.orchestration",
            &server.orchestration,
        )?;
        Ok(ValidatedChecklist {
            bind,
            data_dir: data_dir.to_path_buf(),
            policy: ProductionPolicy {
                limits: self.limits.clone(),
                observability: self.observability.clone(),
                idempotency_retention_ms: retention,
            },
        })
    }

    fn validate_limits(&self) -> Result<(), ChecklistError> {
        let limits = &self.limits;
        if limits.max_active_migrations_per_tenant == 0
            || limits.max_active_migrations_per_tenant > MAX_TENANT_LIMIT
            || limits.max_active_tasks_per_tenant == 0
            || limits.max_active_tasks_per_tenant > MAX_TENANT_LIMIT
        {
            return Err(ChecklistError::new(
                "invalid_limits",
                format!("tenant limits must be within 1..={MAX_TENANT_LIMIT}"),
            ));
        }
        Ok(())
    }

    fn validate_observability(&self) -> Result<(), ChecklistError> {
        let observability = &self.observability;
        if !(1..=99).contains(&observability.quota_warn_percent)
            || observability.storage_warn_bytes == 0
            || observability.storage_critical_bytes <= observability.storage_warn_bytes
        {
            return Err(ChecklistError::new(
                "invalid_observability",
                "quota_warn_percent must be 1..=99 and storage_critical_bytes must exceed storage_warn_bytes > 0",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TenantCounters {
    pub migrations_total: u64,
    pub active_migrations: u64,
    pub active_tasks: u64,
    pub active_executions: u64,
    pub migrations_by_phase: BTreeMap<String, u64>,
    pub active_uploads: u64,
    pub unconsumed_ready_credentials: u64,
    pub pending_approvals: u64,
    pub unknown_effect_reviews: u64,
    pub active_fences: u64,
    pub frozen_runners: u64,
    pub pending_cancels: u64,
    pub dispatches_total: u64,
    pub events_total: u64,
    pub audits_total: u64,
    pub idempotency_records: u64,
    pub approval_idempotency_records: u64,
    pub tenant_storage_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Alert {
    pub code: String,
    pub severity: String,
    pub detail: String,
}

fn push_quota_alert(
    alerts: &mut Vec<Alert>,
    scope: &str,
    used: u64,
    limit: u64,
    warn_percent: u64,
) {
    if used >= limit {
        alerts.push(Alert {
            code: format!("quota_critical_{scope}"),
            severity: "critical".to_owned(),
            detail: format!("{scope} quota saturated: {used}/{limit}"),
        });
    } else if used.saturating_mul(100) >= limit.saturating_mul(warn_percent) {
        alerts.push(Alert {
            code: format!("quota_warning_{scope}"),
            severity: "warning".to_owned(),
            detail: format!(
                "{scope} quota at {used}/{limit} (warning threshold {warn_percent}%)"
            ),
        });
    }
}

pub fn build_observability(
    tenant_id: &TenantId,
    counters: &TenantCounters,
    policy: &ProductionPolicy,
    service_blocked: bool,
    incarnation: &str,
    now: u64,
) -> Value {
    let observability = &policy.observability;
    let migration_limit = policy.limits.max_active_migrations_per_tenant as u64;
    let task_limit = policy.limits.max_active_tasks_per_tenant as u64;

    let mut alerts = Vec::new();
    if service_blocked {
        alerts.push(Alert {
            code: "service_blocked".to_owned(),
            severity: "critical".to_owned(),
            detail: "controller is latched blocked after a persistence failure; writes fail closed"
                .to_owned(),
        });
    }
    push_quota_alert(
        &mut alerts,
        "active_migrations",
        counters.active_migrations,
        migration_limit,
        observability.quota_warn_percent,
    );
    push_quota_alert(
        &mut alerts,
        "active_tasks",
        counters.active_tasks,
        task_limit,
        observability.quota_warn_percent,
    );
    if counters.tenant_storage_bytes >= observability.storage_critical_bytes {
        alerts.push(Alert {
            code: "storage_critical".to_owned(),
            severity: "critical".to_owned(),
            detail: format!(
                "tenant record storage {} bytes reached critical threshold {} bytes",
                counters.tenant_storage_bytes, observability.storage_critical_bytes
            ),
        });
    } else if counters.tenant_storage_bytes >= observability.storage_warn_bytes {
        alerts.push(Alert {
            code: "storage_warning".to_owned(),
            severity: "warning".to_owned(),
            detail: format!(
                "tenant record storage {} bytes reached warning threshold {} bytes",
                counters.tenant_storage_bytes, observability.storage_warn_bytes
            ),
        });
    }
    if counters.unknown_effect_reviews > 0 {
        alerts.push(Alert {
            code: "unknown_effect_reviews_pending".to_owned(),
            severity: "warning".to_owned(),
            detail: format!(
                "{} unknown-effect review(s) require manual disposition",
                counters.unknown_effect_reviews
            ),
        });
    }
    if counters.pending_approvals > 0 {
        alerts.push(Alert {
            code: "approvals_pending".to_owned(),
            severity: "info".to_owned(),
            detail: format!("{} approval(s) waiting for a decision", counters.pending_approvals),
        });
    }
    if counters.frozen_runners > 0 {
        alerts.push(Alert {
            code: "runners_frozen".to_owned(),
            severity: "warning".to_owned(),
            detail: format!(
                "{} runner control record(s) are frozen pending reconcile",
                counters.frozen_runners
            ),
        });
    }

    json!({
        "schema_version": PRODUCTION_SCHEMA_VERSION,
        "generated_at_unix_ms": now,
        "tenant_id": tenant_id,
        "service": {
            "incarnation": incarnation,
            "service_blocked": service_blocked,
        },
        "counters": counters,
        "quotas": {
            "active_migrations": {
                "used": counters.active_migrations,
                "limit": migration_limit,
                "remaining": migration_limit.saturating_sub(counters.active_migrations),
                "warn_percent": observability.quota_warn_percent,
            },
            "active_tasks": {
                "used": counters.active_tasks,
                "limit": task_limit,
                "remaining": task_limit.saturating_sub(counters.active_tasks),
                "warn_percent": observability.quota_warn_percent,
            },
            "storage_bytes": {
                "used": counters.tenant_storage_bytes,
                "warn_bytes": observability.storage_warn_bytes,
                "critical_bytes": observability.storage_critical_bytes,
            },
        },
        "alerts": alerts,
    })
}

pub fn check_quota( // m3-mutation:quota-gate
    limits: &ProductionLimits,
    active_migrations: usize,
    active_tasks: usize,
    operation: &str,
) -> Result<(), ProtocolError> {
    if active_migrations >= limits.max_active_migrations_per_tenant {
        let limit = limits.max_active_migrations_per_tenant;
        return Err(ProtocolError::new(
            "quota_exceeded",
            429,
            format!(
                "tenant active migration quota exceeded ({active_migrations}/{limit})"
            ),
            false,
            json!({
                "scope": "active_migrations",
                "used": active_migrations,
                "limit": limit,
                "operation": operation,
            }),
        ));
    }
    if active_tasks >= limits.max_active_tasks_per_tenant {
        let limit = limits.max_active_tasks_per_tenant;
        return Err(ProtocolError::new(
            "quota_exceeded",
            429,
            format!("tenant active task quota exceeded ({active_tasks}/{limit})"),
            false,
            json!({
                "scope": "active_tasks",
                "used": active_tasks,
                "limit": limit,
                "operation": operation,
            }),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checklist_value() -> Value {
        json!({
            "schema_version": 1,
            "deployment_id": "mars-prod-v1",
            "bind": "127.0.0.1:7443",
            "exposure": "loopback",
            "tunnel": null,
            "data_dir": "/var/lib/evoremote",
            "limits": {
                "max_active_migrations_per_tenant": 32,
                "max_active_tasks_per_tenant": 64
            },
            "observability": {
                "quota_warn_percent": 80,
                "storage_warn_bytes": 268435456,
                "storage_critical_bytes": 1073741824
            },
            "retention": {"idempotency_retention_ms": 86400000},
            "restart_orchestration": {
                "daemon_kill9": "kill -9 <daemon_pid>",
                "runner_process_restart": "restart runner process and replay old epoch/credential",
                "server_restart": {
                    "method": "container_kill9_recreate",
                    "orchestration": "docker kill -s KILL evoremote-m1-server-node; recreate with same volume"
                }
            }
        })
    }

    fn parse_with(mutate: impl FnOnce(&mut Value)) -> Result<ValidatedChecklist, ChecklistError> {
        let mut value = checklist_value();
        mutate(&mut value);
        ProductionChecklist::from_json_str(&value.to_string())?.validate()
    }

    #[test]
    fn deployment_checklist_accepts_valid_and_derives_policy() {
        let validated = parse_with(|_| {}).expect("valid checklist");
        assert!(validated.bind.ip().is_loopback());
        assert_eq!(validated.data_dir, PathBuf::from("/var/lib/evoremote"));
        assert_eq!(validated.policy.limits.max_active_migrations_per_tenant, 32);
        assert_eq!(validated.policy.observability.quota_warn_percent, 80);
        assert_eq!(validated.policy.idempotency_retention_ms, 86_400_000);

        let tunneled = parse_with(|value| {
            value["bind"] = json!("10.0.0.5:7443");
            value["exposure"] = json!("private_tunnel");
            value["tunnel"] = json!("tailscale");
        })
        .expect("private tunnel checklist valid");
        assert_eq!(tunneled.bind.port(), 7443);
    }

    #[test]
    fn deployment_checklist_rejects_unsafe_or_incomplete_manifests_fail_closed() {
        let cases: Vec<(&str, Box<dyn FnOnce(&mut Value)>)> = vec![
            (
                "malformed_checklist",
                Box::new(|value| value["unexpected_field"] = json!(true)),
            ),
            (
                "unsupported_schema_version",
                Box::new(|value| value["schema_version"] = json!(2)),
            ),
            (
                "invalid_deployment_id",
                Box::new(|value| value["deployment_id"] = json!("bad id!")),
            ),
            (
                "malformed_checklist",
                Box::new(|value| value["exposure"] = json!("public")),
            ),
            (
                "loopback_bind_required",
                Box::new(|value| value["bind"] = json!("10.0.0.5:7443")),
            ),
            (
                "unspecified_bind_denied",
                Box::new(|value| {
                    value["exposure"] = json!("private_tunnel");
                    value["tunnel"] = json!("tailscale");
                    value["bind"] = json!("0.0.0.0:7443");
                }),
            ),
            (
                "tunnel_required",
                Box::new(|value| value["exposure"] = json!("private_tunnel")),
            ),
            (
                "unexpected_tunnel",
                Box::new(|value| value["tunnel"] = json!("tailscale")),
            ),
            (
                "invalid_data_dir",
                Box::new(|value| value["data_dir"] = json!("relative/path")),
            ),
            (
                "invalid_data_dir",
                Box::new(|value| value["data_dir"] = json!("/")),
            ),
            (
                "invalid_data_dir",
                Box::new(|value| value["data_dir"] = json!("/var/lib/../evoremote")),
            ),
            (
                "invalid_limits",
                Box::new(|value| value["limits"]["max_active_migrations_per_tenant"] = json!(0)),
            ),
            (
                "invalid_observability",
                Box::new(|value| value["observability"]["quota_warn_percent"] = json!(100)),
            ),
            (
                "invalid_observability",
                Box::new(|value| {
                    value["observability"]["storage_critical_bytes"] =
                        json!(value["observability"]["storage_warn_bytes"].clone())
                }),
            ),
            (
                "invalid_retention",
                Box::new(|value| value["retention"]["idempotency_retention_ms"] = json!(1000)),
            ),
            (
                "malformed_checklist",
                Box::new(|value| {
                    let server = value["restart_orchestration"].as_object_mut().unwrap();
                    server.remove("daemon_kill9");
                }),
            ),
            (
                "unsupported_restart_method",
                Box::new(|value| {
                    value["restart_orchestration"]["server_restart"]["method"] =
                        json!("container_restart_conditional")
                }),
            ),
            (
                "conditional_restart_orchestration",
                Box::new(|value| {
                    value["restart_orchestration"]["server_restart"]["orchestration"] =
                        json!("restart host if available")
                }),
            ),
            (
                "invalid_restart_orchestration",
                Box::new(|value| {
                    value["restart_orchestration"]["runner_process_restart"] = json!("   ")
                }),
            ),
        ];
        for (expected_code, mutate) in cases {
            let error = parse_with(mutate).expect_err("unsafe checklist must be rejected");
            assert_eq!(error.code, expected_code, "detail={}", error.detail);
        }
    }

    fn counters() -> TenantCounters {
        TenantCounters {
            migrations_total: 2,
            active_migrations: 1,
            active_tasks: 1,
            active_executions: 1,
            pending_approvals: 0,
            unknown_effect_reviews: 0,
            frozen_runners: 0,
            tenant_storage_bytes: 10,
            ..TenantCounters::default()
        }
    }

    fn policy_with(limits: (usize, usize), warn: u64, storage: (u64, u64)) -> ProductionPolicy {
        ProductionPolicy {
            limits: ProductionLimits {
                max_active_migrations_per_tenant: limits.0,
                max_active_tasks_per_tenant: limits.1,
            },
            observability: ObservabilityConfig {
                quota_warn_percent: warn,
                storage_warn_bytes: storage.0,
                storage_critical_bytes: storage.1,
            },
            idempotency_retention_ms: DEFAULT_IDEMPOTENCY_RETENTION_MS,
        }
    }

    fn alert_codes(value: &Value) -> Vec<String> {
        value["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|alert| alert["code"].as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn observability_alerts_cover_quota_storage_review_and_service_state() {
        let tenant = TenantId::try_from("tenant-a".to_owned()).unwrap();
        let base = build_observability(
            &tenant,
            &counters(),
            &policy_with((2, 2), 50, (10, 11)),
            false,
            "inc-1",
            1000,
        );
        // 1/2 active is at 50% warning threshold; storage 10/10 is warning.
        let codes = alert_codes(&base);
        assert!(codes.contains(&"quota_warning_active_migrations".to_owned()));
        assert!(codes.contains(&"quota_warning_active_tasks".to_owned()));
        assert!(codes.contains(&"storage_warning".to_owned()));
        assert!(!codes.contains(&"storage_critical".to_owned()));

        let mut saturated = counters();
        saturated.active_migrations = 2;
        saturated.active_tasks = 2;
        saturated.unknown_effect_reviews = 1;
        saturated.pending_approvals = 3;
        saturated.frozen_runners = 1;
        saturated.tenant_storage_bytes = 12;
        let full = build_observability(
            &tenant,
            &saturated,
            &policy_with((2, 2), 50, (10, 11)),
            true,
            "inc-1",
            1000,
        );
        let codes = alert_codes(&full);
        for expected in [
            "service_blocked",
            "quota_critical_active_migrations",
            "quota_critical_active_tasks",
            "storage_critical",
            "unknown_effect_reviews_pending",
            "approvals_pending",
            "runners_frozen",
        ] {
            assert!(codes.contains(&expected.to_owned()), "missing {expected}: {codes:?}");
        }
        assert_eq!(full["quotas"]["active_migrations"]["remaining"], 0);
        assert_eq!(full["tenant_id"], "tenant-a");
    }
}
