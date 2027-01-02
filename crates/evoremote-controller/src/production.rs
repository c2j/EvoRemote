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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

pub const PRODUCTION_SCHEMA_VERSION: u32 = 1;
pub const CHECKLIST_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MAX_ACTIVE_MIGRATIONS_PER_TENANT: usize = 64;
pub const DEFAULT_MAX_ACTIVE_TASKS_PER_TENANT: usize = 64;
pub const DEFAULT_QUOTA_WARN_PERCENT: u64 = 80;
pub const DEFAULT_STORAGE_WARN_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_STORAGE_CRITICAL_BYTES: u64 = 1024 * 1024 * 1024;
pub const MIN_IDEMPOTENCY_RETENTION_MS: u64 = 60_000;
pub const MAX_IDEMPOTENCY_RETENTION_MS: u64 = 365 * 24 * 60 * 60 * 1000;
pub const MAX_AUDIT_RETENTION_MS: u64 = 10 * 365 * 24 * 60 * 60 * 1000;
pub const DEFAULT_AUDIT_RETENTION_MS: u64 = 180 * 24 * 60 * 60 * 1000;
pub const DEFAULT_EVENT_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub const DEFAULT_ALERT_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub const MAX_TENANT_LIMIT: usize = 100_000;

/// M3-B1 executable data retention / cleanup policy (docs/01 §10.5).
///
/// Separates retention windows for idempotency keys, non-security operational
/// audit metadata, replayable task events for terminal migrations, and
/// acknowledged failure alerts. Authoritative security records (migrations,
/// fences, epochs, live leases, policy ceilings, pending approvals, security
/// rejections, and unacknowledged alerts) are never deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionGovernanceConfig {
    pub idempotency_retention_ms: u64,
    pub audit_retention_ms: u64,
    pub event_retention_ms: u64,
    pub alert_retention_ms: u64,
    #[serde(default)]
    pub dry_run: bool,
}

impl Default for RetentionGovernanceConfig {
    fn default() -> Self {
        Self {
            idempotency_retention_ms: DEFAULT_IDEMPOTENCY_RETENTION_MS,
            audit_retention_ms: DEFAULT_AUDIT_RETENTION_MS,
            event_retention_ms: DEFAULT_EVENT_RETENTION_MS,
            alert_retention_ms: DEFAULT_ALERT_RETENTION_MS,
            dry_run: false,
        }
    }
}

impl RetentionGovernanceConfig {
    pub fn validate(&self) -> Result<(), ChecklistError> {
        validate_retention(self.idempotency_retention_ms)?;
        if !(MIN_IDEMPOTENCY_RETENTION_MS..=MAX_AUDIT_RETENTION_MS).contains(&self.audit_retention_ms)
        {
            return Err(ChecklistError::new(
                "invalid_retention",
                format!(
                    "audit_retention_ms must be between {MIN_IDEMPOTENCY_RETENTION_MS} and {MAX_AUDIT_RETENTION_MS}"
                ),
            ));
        }
        if !(MIN_IDEMPOTENCY_RETENTION_MS..=MAX_IDEMPOTENCY_RETENTION_MS)
            .contains(&self.event_retention_ms)
        {
            return Err(ChecklistError::new(
                "invalid_retention",
                format!(
                    "event_retention_ms must be between {MIN_IDEMPOTENCY_RETENTION_MS} and {MAX_IDEMPOTENCY_RETENTION_MS}"
                ),
            ));
        }
        if !(MIN_IDEMPOTENCY_RETENTION_MS..=MAX_IDEMPOTENCY_RETENTION_MS)
            .contains(&self.alert_retention_ms)
        {
            return Err(ChecklistError::new(
                "invalid_retention",
                format!(
                    "alert_retention_ms must be between {MIN_IDEMPOTENCY_RETENTION_MS} and {MAX_IDEMPOTENCY_RETENTION_MS}"
                ),
            ));
        }
        Ok(())
    }
}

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

pub const PRIVATE_TUNNEL_TOKENS: &[&str] = &[
    "cloudflare-tunnel",
    "headscale",
    "nebula",
    "ssh",
    "tailscale",
    "wireguard",
    "zerotier",
];

pub(crate) const CONDITIONAL_ASCII_PHRASES: &[&str] = &[
    "as appropriate",
    "as needed",
    "as necessary",
    "conditional",
    "depending on",
    "if available",
    "if needed",
    "if necessary",
    "if required",
    "if so",
    "only if",
    "optional",
    "when needed",
    "when necessary",
    "when required",
];

pub(crate) const CONDITIONAL_CJK_PHRASES: &[&str] = &[
    "条件",
    "允许时",
    "如果需要",
    "如需",
    "必要时",
    "需要时",
    "可选",
    "视情况",
];

fn reject_conditional(field: &str, value: &str) -> Result<(), ChecklistError> {
    if value.trim().is_empty() || value.len() > 2048 {
        return Err(ChecklistError::new(
            "invalid_restart_orchestration",
            format!("{field} must be a non-empty fixed procedure (1..=2048 bytes)"),
        ));
    }
    let lower = value.to_ascii_lowercase();
    let normalized = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    if CONDITIONAL_ASCII_PHRASES
        .iter()
        .any(|phrase| normalized.contains(phrase))
        || CONDITIONAL_CJK_PHRASES
            .iter()
            .any(|phrase| value.contains(phrase))
    {
        return Err(ChecklistError::new(
            "conditional_restart_orchestration",
            format!("{field} must not contain conditional wording; all three restart forms are mandatory"),
        ));
    }
    Ok(())
}

fn ipv4_is_private_or_loopback(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
    let rfc1918 = octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168);
    let link_local = octets[0] == 169 && octets[1] == 254;
    (octets[0] == 127) || rfc1918 || link_local || cgnat
}

fn ipv6_is_private_or_loopback(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    let segments = ip.segments();
    // IPv4-mapped addresses follow the IPv4 allowlist.
    if segments[..6] == [0, 0, 0, 0, 0, 0xffff] {
        let mapped = Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            segments[6] as u8,
            (segments[7] >> 8) as u8,
            segments[7] as u8,
        );
        return ipv4_is_private_or_loopback(mapped);
    }
    let unique_local = (segments[0] & 0xfe00) == 0xfc00; // fc00::/7
    let link_local = (segments[0] & 0xffc0) == 0xfe80; // fe80::/10
    unique_local || link_local
}

fn is_unspecified_or_mapped_unspecified(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified(),
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return true;
            }
            let segments = v6.segments();
            segments[..6] == [0, 0, 0, 0, 0, 0xffff]
                && segments[6] == 0
                && segments[7] == 0
        }
    }
}

fn is_private_or_loopback_bind(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_is_private_or_loopback(v4),
        IpAddr::V6(v6) => ipv6_is_private_or_loopback(v6),
    }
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
        let deployment_id = &self.deployment_id;
        if deployment_id.is_empty()
            || deployment_id.len() > 128
            || !deployment_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(ChecklistError::new(
                "invalid_deployment_id",
                "deployment_id must be 1..=128 normalized bytes of [A-Za-z0-9._-]",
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
                        "loopback exposure must not declare a tunnel (tunnel: null)",
                    ));
                }
            }
            Exposure::PrivateTunnel => {
                if is_unspecified_or_mapped_unspecified(bind.ip()) {
                    return Err(ChecklistError::new(
                        "unspecified_bind_denied",
                        "private_tunnel exposure must not bind an unspecified address",
                    ));
                }
                if !is_private_or_loopback_bind(bind.ip()) {
                    return Err(ChecklistError::new(
                        "non_private_bind_denied",
                        "private_tunnel exposure requires a loopback, RFC1918, link-local, CGNAT or IPv6 ULA address",
                    ));
                }
                let Some(tunnel) = self.tunnel.as_deref() else {
                    return Err(ChecklistError::new(
                        "tunnel_required",
                        "private_tunnel exposure requires a tunnel declaration",
                    ));
                };
                if tunnel.is_empty() {
                    return Err(ChecklistError::new(
                        "tunnel_required",
                        "private_tunnel exposure requires a non-empty tunnel declaration",
                    ));
                }
                if tunnel.len() > 256 {
                    return Err(ChecklistError::new(
                        "invalid_tunnel",
                        "tunnel declaration must be <=256 raw bytes",
                    ));
                }
                if !PRIVATE_TUNNEL_TOKENS.contains(&tunnel) {
                    return Err(ChecklistError::new(
                        "unsupported_tunnel",
                        format!(
                            "tunnel must be one of the explicit private transports {:?}",
                            PRIVATE_TUNNEL_TOKENS
                        ),
                    ));
                }
            }
        }
        let raw_dir = &self.data_dir;
        if raw_dir.contains('\0')
            || raw_dir.is_empty()
            || raw_dir.len() > 4096
            || !raw_dir.starts_with('/')
            || raw_dir == "/"
            || raw_dir.ends_with('/')
            || raw_dir.contains("//")
            || raw_dir
                .split('/')
                .skip(1)
                .any(|segment| segment.is_empty() || segment == "." || segment == "..")
        {
            return Err(ChecklistError::new(
                "invalid_data_dir",
                "data_dir must be a canonical absolute path other than / (no '.', '..', '//' or trailing slash)",
            ));
        }
        let data_dir = PathBuf::from(raw_dir);
        validate_limits(&self.limits)?;
        validate_observability(&self.observability)?;
        let retention = self.retention.idempotency_retention_ms;
        validate_retention(retention)?;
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
            data_dir,
            policy: ProductionPolicy {
                limits: self.limits.clone(),
                observability: self.observability.clone(),
                idempotency_retention_ms: retention,
            },
        })
    }
}

impl ProductionPolicy {
    pub fn validate(&self) -> Result<(), ChecklistError> {
        validate_limits(&self.limits)?;
        validate_observability(&self.observability)?;
        validate_retention(self.idempotency_retention_ms)
    }
}

fn validate_limits(limits: &ProductionLimits) -> Result<(), ChecklistError> {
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

fn validate_observability(observability: &ObservabilityConfig) -> Result<(), ChecklistError> {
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

fn validate_retention(retention: u64) -> Result<(), ChecklistError> {
    if !(MIN_IDEMPOTENCY_RETENTION_MS..=MAX_IDEMPOTENCY_RETENTION_MS).contains(&retention) {
        return Err(ChecklistError::new(
            "invalid_retention",
            format!(
                "idempotency_retention_ms must be within {MIN_IDEMPOTENCY_RETENTION_MS}..={MAX_IDEMPOTENCY_RETENTION_MS}"
            ),
        ));
    }
    Ok(())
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

    #[test]
    fn deployment_checklist_private_tunnel_bind_and_transport_are_fail_closed() {
        for bind in [
            "127.0.0.1:7443",
            "10.0.0.5:7443",
            "172.16.0.1:7443",
            "192.168.1.10:7443",
            "169.254.10.10:7443",
            "100.64.0.1:7443",
            "[::1]:7443",
            "[fd00::1]:7443",
            "[fe80::1]:7443",
            "[::ffff:10.0.0.5]:7443",
        ] {
            let validated = parse_with(|value| {
                value["bind"] = json!(bind);
                value["exposure"] = json!("private_tunnel");
                value["tunnel"] = json!("tailscale");
            })
            .unwrap_or_else(|error| panic!("bind {bind} should be private enough: {error}"));
            assert_eq!(validated.bind.port(), 7443);
        }
        for token in PRIVATE_TUNNEL_TOKENS {
            parse_with(|value| {
                value["bind"] = json!("10.0.0.5:7443");
                value["exposure"] = json!("private_tunnel");
                value["tunnel"] = json!(token);
            })
            .unwrap_or_else(|error| panic!("allowlisted tunnel {token} rejected: {error}"));
        }
        let invalid_binds = [
            ("8.8.8.8:7443", "non_private_bind_denied"),
            ("1.1.1.1:7443", "non_private_bind_denied"),
            ("172.32.0.1:7443", "non_private_bind_denied"),
            ("100.128.0.1:7443", "non_private_bind_denied"),
            ("192.169.0.1:7443", "non_private_bind_denied"),
            ("169.255.0.1:7443", "non_private_bind_denied"),
            ("[2001:4860:4860::8888]:7443", "non_private_bind_denied"),
            ("[::ffff:8.8.8.8]:7443", "non_private_bind_denied"),
            ("0.0.0.0:7443", "unspecified_bind_denied"),
            ("[::]:7443", "unspecified_bind_denied"),
            ("[::ffff:0.0.0.0]:7443", "unspecified_bind_denied"),
        ];
        for (bind, expected_code) in invalid_binds {
            let error = parse_with(|value| {
                value["bind"] = json!(bind);
                value["exposure"] = json!("private_tunnel");
                value["tunnel"] = json!("tailscale");
            })
            .expect_err("non-private bind must be rejected");
            assert_eq!(error.code, expected_code, "bind={bind} detail={}", error.detail);
        }
        let invalid_tunnels = [
            ("public internet port-forward".to_owned(), "unsupported_tunnel"),
            ("cloudflare".to_owned(), "unsupported_tunnel"),
            (" tailscale".to_owned(), "unsupported_tunnel"),
            ("tailscale ".to_owned(), "unsupported_tunnel"),
            ("tailscale\n".to_owned(), "unsupported_tunnel"),
            ("Tailscale".to_owned(), "unsupported_tunnel"),
            (format!("tailscale{}", " ".repeat(300)), "invalid_tunnel"),
            (String::new(), "tunnel_required"),
        ];
        for (tunnel, expected_code) in invalid_tunnels {
            let error = parse_with(|value| {
                value["bind"] = json!("10.0.0.5:7443");
                value["exposure"] = json!("private_tunnel");
                value["tunnel"] = json!(tunnel);
            })
            .expect_err("untrusted or malformed tunnel must be rejected");
            assert_eq!(error.code, expected_code, "tunnel={tunnel:?} detail={}", error.detail);
        }
        let missing = parse_with(|value| {
            value["bind"] = json!("10.0.0.5:7443");
            value["exposure"] = json!("private_tunnel");
            value["tunnel"] = json!(null);
        })
        .expect_err("missing tunnel must be rejected");
        assert_eq!(missing.code, "tunnel_required");
    }

    #[test]
    fn deployment_checklist_rejects_unnormalized_edge_values_fail_closed() {
        let long_restart = format!("kill -9{}", " ".repeat(2042));
        assert!(long_restart.len() > 2048);
        let cases: Vec<(&str, Box<dyn FnOnce(&mut Value)>)> = vec![
            (
                "invalid_deployment_id",
                Box::new(|value| value["deployment_id"] = json!(" mars-prod-v1 ")),
            ),
            (
                "invalid_deployment_id",
                Box::new(|value| value["deployment_id"] = json!("mars-prod-v1\t")),
            ),
            (
                "unexpected_tunnel",
                Box::new(|value| value["tunnel"] = json!("")),
            ),
            (
                "invalid_data_dir",
                Box::new(|value| value["data_dir"] = json!("//var/lib/evoremote")),
            ),
            (
                "invalid_data_dir",
                Box::new(|value| value["data_dir"] = json!("/var/lib//evoremote")),
            ),
            (
                "invalid_data_dir",
                Box::new(|value| value["data_dir"] = json!("/var/lib/evoremote/")),
            ),
            (
                "invalid_data_dir",
                Box::new(|value| value["data_dir"] = json!("/var/lib/./evoremote")),
            ),
            (
                "invalid_data_dir",
                Box::new(|value| value["data_dir"] = json!("/var/lib/evoremote/.")),
            ),
            (
                "invalid_data_dir",
                Box::new(|value| value["data_dir"] = json!("/var/lib/evoremote/..")),
            ),
            (
                "conditional_restart_orchestration",
                Box::new(|value| {
                    value["restart_orchestration"]["daemon_kill9"] = json!("restart daemon if needed")
                }),
            ),
            (
                "conditional_restart_orchestration",
                Box::new(|value| {
                    value["restart_orchestration"]["runner_process_restart"] =
                        json!("restart runner if necessary")
                }),
            ),
            (
                "conditional_restart_orchestration",
                Box::new(|value| {
                    value["restart_orchestration"]["server_restart"]["orchestration"] =
                        json!("recreate container when needed")
                }),
            ),
            (
                "conditional_restart_orchestration",
                Box::new(|value| {
                    value["restart_orchestration"]["daemon_kill9"] = json!("restart daemon as needed")
                }),
            ),
            (
                "conditional_restart_orchestration",
                Box::new(|value| {
                    value["restart_orchestration"]["daemon_kill9"] = json!("restart daemon if   needed")
                }),
            ),
            (
                "conditional_restart_orchestration",
                Box::new(|value| {
                    value["restart_orchestration"]["daemon_kill9"] = json!("必要时重启守护进程")
                }),
            ),
            (
                "conditional_restart_orchestration",
                Box::new(|value| {
                    value["restart_orchestration"]["runner_process_restart"] =
                        json!("如果需要则重启 runner")
                }),
            ),
            (
                "invalid_restart_orchestration",
                Box::new(move |value| {
                    value["restart_orchestration"]["daemon_kill9"] = json!(long_restart)
                }),
            ),
            (
                "invalid_restart_orchestration",
                Box::new(|value| {
                    value["restart_orchestration"]["runner_process_restart"] =
                        json!(format!("kill -9{}", " ".repeat(2050)))
                }),
            ),
        ];
        for (expected_code, mutate) in cases {
            let error = parse_with(mutate).expect_err("unnormalized checklist must be rejected");
            assert_eq!(error.code, expected_code, "detail={}", error.detail);
        }
        // The raw edge values must remain visible after deserialization rather
        // than being silently normalized to None/empty before validation.
        let raw = checklist_value().to_string().replace(
            "\"tunnel\":null",
            "\"tunnel\":\"\"",
        );
        let parsed = ProductionChecklist::from_json_str(&raw).expect("empty tunnel parses verbatim");
        assert_eq!(parsed.tunnel.as_deref(), Some(""));
    }

    #[test]
    fn production_policy_validation_rejects_unbounded_or_inconsistent_values() {
        ProductionPolicy::default().validate().expect("default policy valid");
        for (limits, expected_code) in [
            ((0, 64), "invalid_limits"),
            ((64, 0), "invalid_limits"),
            ((100_001, 64), "invalid_limits"),
            ((64, 100_001), "invalid_limits"),
        ] {
            let error = policy_with(limits, 80, (1, 2))
                .validate()
                .expect_err("out-of-range limits rejected");
            assert_eq!(error.code, expected_code);
        }
        for (warn, storage, expected_code) in [
            (0, (1, 2), "invalid_observability"),
            (100, (1, 2), "invalid_observability"),
            (80, (0, 2), "invalid_observability"),
            (80, (2, 2), "invalid_observability"),
            (80, (2, 1), "invalid_observability"),
        ] {
            let error = policy_with((64, 64), warn, storage)
                .validate()
                .expect_err("invalid observability config rejected");
            assert_eq!(error.code, expected_code);
        }
        for retention in [
            MIN_IDEMPOTENCY_RETENTION_MS - 1,
            MAX_IDEMPOTENCY_RETENTION_MS + 1,
        ] {
            let mut policy = ProductionPolicy::default();
            policy.idempotency_retention_ms = retention;
            let error = policy.validate().expect_err("out-of-range retention rejected");
            assert_eq!(error.code, "invalid_retention");
        }
        let mut bounds_ok = ProductionPolicy::default();
        bounds_ok.idempotency_retention_ms = MIN_IDEMPOTENCY_RETENTION_MS;
        bounds_ok.validate().expect("minimum retention valid");
        bounds_ok.idempotency_retention_ms = MAX_IDEMPOTENCY_RETENTION_MS;
        bounds_ok.validate().expect("maximum retention valid");
    }
}
