//! M3-B1 integration tests:
//! - A1: tenant-scoped alerts isolation & no existence oracle (incl. concurrency)
//! - A2: bounded atomic 0600 rotation of `failure-audit.jsonl` & restart reload
//! - A3: strict numeric cap rejection on `PolicyCeiling` (default fail-closed)
//! - A4: operator-only `/admin/v1/*` policy ceiling & alert routes
//! - B:  profile matrix & upgrade/rollback checklist fail-closed validation
//! - C:  executable data retention / cleanup policy preserving security records

use evoremote_controller::approval::{NumericCapMode, parse_bounded_policy};
use evoremote_controller::daemon::{DaemonConfig, RunningDaemon};
use evoremote_controller::execution::{
    Authority, FailureAuditConfig, HARD_CAP_FAILURE_AUDIT_MAX_BYTES,
    HARD_CAP_FAILURE_AUDIT_MAX_ENTRIES,
};
use evoremote_controller::production::RetentionGovernanceConfig;
use evoremote_controller::profile::{
    AdmissionStatus, EvidenceStatus, ProfileMatrix, UpgradeRollbackChecklist,
};
use evoremote_protocol::e2::*;
use evoremote_protocol::TenantId;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

const EGRESS_PROFILE_ID: &str = "mars-egress-v1";
const EGRESS_POLICY_DIGEST: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const POLICY_VERSION: u64 = 7;

fn id<T>(raw: &str) -> T
where
    T: TryFrom<String>,
    T::Error: std::fmt::Debug,
{
    T::try_from(raw.to_owned()).unwrap()
}

fn sha256_tag(label: &str) -> String {
    format!(
        "sha256:{}",
        evoremote_controller::session_portability::sha256_hex(label.as_bytes())
    )
}

fn unique_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "evoremote-m3b1-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct TestEnv {
    dir: PathBuf,
    clock: Arc<AtomicU64>,
    tenant_a: TenantId,
    tenant_b: TenantId,
    token_a: String,
    token_b: String,
    pairing_a: String,
    admin_token: String,
}

impl TestEnv {
    fn new(label: &str) -> Self {
        Self {
            dir: unique_dir(label),
            clock: Arc::new(AtomicU64::new(1_700_000_000_000)),
            tenant_a: id("tenant-a"),
            tenant_b: id("tenant-b"),
            token_a: "tok-device-a".to_owned(),
            token_b: "tok-device-b".to_owned(),
            pairing_a: "tok-pairing-a".to_owned(),
            admin_token: "tok-operator-admin".to_owned(),
        }
    }

    fn data_path(&self) -> PathBuf {
        self.dir.join("authority.json")
    }

    fn base_config(&self, include_admin: bool) -> DaemonConfig {
        let mut config = DaemonConfig::loopback(self.data_path());
        config.add_device_token(&self.token_a, self.tenant_a.clone(), id("dev-a"), id("user-a"));
        config.add_device_token(&self.token_b, self.tenant_b.clone(), id("dev-b"), id("user-b"));
        config.add_pairing_token(&self.pairing_a, self.tenant_a.clone());
        if include_admin {
            config.add_admin_token(&self.admin_token);
        }
        config.add_egress_profile(EGRESS_PROFILE_ID, EGRESS_POLICY_DIGEST, "test", true);
        let clock = self.clock.clone();
        config = config.with_clock(Box::new(move || clock.load(Ordering::SeqCst)));
        config
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct HttpResp {
    status: u16,
    body: String,
}

impl HttpResp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|e| panic!("invalid JSON ({e}): {}", self.body))
    }
}

fn http_raw(addr: SocketAddr, method: &str, path: &str, token: Option<&str>, body: &[u8]) -> HttpResp {
    let header = token.map(|tok| format!("Bearer {tok}"));
    http_raw_auth(addr, method, path, header.as_deref(), body)
}

/// Raw `Authorization` header value (not forced into the `Bearer <tok>` shape)
/// so malformed / non-bearer credentials can be exercised.
fn http_raw_auth(
    addr: SocketAddr,
    method: &str,
    path: &str,
    authorization: Option<&str>,
    body: &[u8],
) -> HttpResp {
    let mut stream = TcpStream::connect(addr).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(value) = authorization {
        req.push_str(&format!("Authorization: {value}\r\n"));
    }
    if !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut buf = String::new();
    stream.read_to_string(&mut buf).unwrap();
    let (head, resp_body) = buf.split_once("\r\n\r\n").unwrap_or((&buf, ""));
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    HttpResp {
        status,
        body: resp_body.to_owned(),
    }
}

fn post_json(addr: SocketAddr, path: &str, token: Option<&str>, value: Value) -> HttpResp {
    let bytes = serde_json::to_vec(&value).unwrap();
    http_raw(addr, "POST", path, token, &bytes)
}

fn envelope(task_id: Option<&str>, migration_id: Option<&str>, key: Option<&str>, body: Value) -> Value {
    static REQ_COUNTER: AtomicU64 = AtomicU64::new(1);
    let serial = REQ_COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut v = json!({
        "protocol_version": 1,
        "request_id": format!("req-{serial}"),
        "body": body,
    });
    if let Some(t) = task_id {
        v["task_id"] = json!(t);
    }
    if let Some(m) = migration_id {
        v["migration_id"] = json!(m);
    }
    if let Some(k) = key {
        v["idempotency_key"] = json!(k);
    }
    v
}

fn sample_policy_json(max_ttl: u64, max_wall: u64, max_calls: u64) -> Value {
    json!({
        "schema_version": 1,
        "default_decision": "require_approval",
        "tools": [
            {"tool_class": "terminal", "logical_path_prefix": null, "decision": "pre_grantable"},
            {"tool_class": "fs_write", "logical_path_prefix": "secret/", "decision": "denied"}
        ],
        "network": {
            "egress_profile_id": EGRESS_PROFILE_ID,
            "egress_policy_digest": EGRESS_POLICY_DIGEST
        },
        "grant_policy": {"max_ttl_seconds": max_ttl},
        "resources": {"max_wall_clock_seconds": max_wall, "max_tool_calls": max_calls}
    })
}

fn create_and_validate_migration(
    addr: SocketAddr,
    token: &str,
    prefix: &str,
    policy: Value,
) -> (HttpResp, String) {
    let task_id = format!("{prefix}-task");
    let exec_id = format!("{prefix}-exec");
    let mig_id = format!("{prefix}-mig");
    let created = post_json(
        addr,
        "/v1/migrations",
        Some(token),
        envelope(
            Some(&task_id),
            Some(&mig_id),
            Some(&format!("{prefix}-create")),
            json!({
                "task_id": task_id,
                "execution_id": exec_id,
                "migration_id": mig_id,
                "source_runner_id": format!("{prefix}-src"),
                "source_attempt_id": format!("{prefix}-src-a"),
                "source_epoch": 1,
                "target_runner_id": format!("{prefix}-tgt"),
                "target_attempt_id": format!("{prefix}-tgt-a"),
                "platform_instance_id": "plat-1",
                "image_digest": sha256_tag("image"),
                "policy_version": POLICY_VERSION
            }),
        ),
    );
    assert_eq!(created.status, 200, "create failed: {}", created.body);

    let workspace_digest = sha256_tag(&format!("workspace-{prefix}"));
    let provider_digest = sha256_tag(&format!("provider-{prefix}"));
    let events_digest = sha256_tag(&format!("events-{prefix}"));
    let policy_digest = evoremote_controller::approval::policy_digest(
        &parse_bounded_policy(&serde_json::to_vec(&policy).unwrap()).unwrap(),
    )
    .unwrap();
    let pkg = json!({
        "schema_version": 1,
        "capture_id": prefix,
        "manifest": {
            "authority": AUTHORITY_MANIFEST,
            "digest": sha256_tag(&format!("manifest-{prefix}")),
            "capture_id": prefix,
            "barrier": {
                "workspace_digest": workspace_digest,
                "provider_digest": provider_digest,
                "events_digest": events_digest,
                "events_from": 0,
                "events_to": 2
            }
        },
        "task_state": {
            "authority": AUTHORITY_TASK_STATE,
            "digest": sha256_tag(&format!("task-state-{prefix}"))
        },
        "provider_state": {
            "authority": AUTHORITY_PROVIDER_STATE,
            "capture_id": prefix,
            "digest": provider_digest
        },
        "workspace": {
            "authority": AUTHORITY_WORKSPACE,
            "capture_id": prefix,
            "digest": workspace_digest
        },
        "policy": {
            "authority": AUTHORITY_POLICY,
            "digest": policy_digest,
            "policy_version": POLICY_VERSION,
            "requested_host_invoke": [],
            "approval_policy": policy
        },
        "events": {
            "authority": AUTHORITY_EVENTS,
            "capture_id": prefix,
            "digest": events_digest,
            "from_sequence": 0,
            "to_sequence": 2,
            "tool_call_segment": true,
            "tool_calls": [
                {
                    "tool_call_id": "tool-call-1",
                    "tool_class": "terminal",
                    "exit_status": 0,
                    "effect_confirmed": true,
                    "retry_allowed": false
                }
            ]
        }
    });
    let pkg_bytes = serde_json::to_vec(&pkg).unwrap();
    let pkg_digest = format!(
        "sha256:{}",
        evoremote_controller::session_portability::sha256_hex(&pkg_bytes)
    );

    let upload_init = post_json(
        addr,
        &format!("/v1/migrations/{mig_id}/uploads"),
        Some(token),
        envelope(
            Some(&task_id),
            Some(&mig_id),
            Some(&format!("{prefix}-up-init")),
            json!({
                "manifest_digest": pkg_digest,
                "total_size": pkg_bytes.len()
            }),
        ),
    );
    assert_eq!(upload_init.status, 200, "upload init: {}", upload_init.body);
    let upload_id = upload_init.json()["upload_id"].as_str().unwrap().to_owned();

    let put = http_raw(
        addr,
        "PUT",
        &format!("/v1/migrations/{mig_id}/uploads/{upload_id}/chunks/0"),
        Some(token),
        &pkg_bytes,
    );
    assert_eq!(put.status, 200, "upload chunk: {}", put.body);

    let done = post_json(
        addr,
        &format!("/v1/migrations/{mig_id}/uploads/{upload_id}/complete"),
        Some(token),
        envelope(
            Some(&task_id),
            Some(&mig_id),
            Some(&format!("{prefix}-up-done")),
            json!({}),
        ),
    );
    assert_eq!(done.status, 200, "upload complete: {}", done.body);

    let validated = post_json(
        addr,
        &format!("/v1/migrations/{mig_id}/validate"),
        Some(token),
        envelope(
            Some(&task_id),
            Some(&mig_id),
            Some(&format!("{prefix}-validate")),
            json!({}),
        ),
    );
    (validated, mig_id)
}

fn force_persist_failure(addr: SocketAddr, token: &str, env: &TestEnv, prefix: &str) {
    let state_path = env.data_path();
    let backup = env.dir.join("authority.json.bak");
    std::fs::rename(&state_path, &backup).unwrap();
    std::fs::create_dir(&state_path).unwrap();
    let resp = post_json(
        addr,
        "/v1/migrations",
        Some(token),
        envelope(
            Some(&format!("{prefix}-task")),
            Some(&format!("{prefix}-mig")),
            Some(&format!("{prefix}-create")),
            json!({
                "task_id": format!("{prefix}-task"),
                "execution_id": format!("{prefix}-exec"),
                "migration_id": format!("{prefix}-mig"),
                "source_runner_id": "src",
                "source_attempt_id": "src-a",
                "source_epoch": 1,
                "target_runner_id": "tgt",
                "target_attempt_id": "tgt-a",
                "platform_instance_id": "plat-1",
                "image_digest": sha256_tag("image"),
                "policy_version": POLICY_VERSION
            }),
        ),
    );
    assert!(resp.status >= 500, "expected persist failure, got {}: {}", resp.status, resp.body);
}

fn restore_state_file(env: &TestEnv) {
    let state_path = env.data_path();
    let backup = env.dir.join("authority.json.bak");
    if state_path.is_dir() && backup.exists() {
        let _ = std::fs::remove_dir(&state_path);
        std::fs::rename(&backup, &state_path).unwrap();
    }
}

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

fn failure_audit_log(env: &TestEnv) -> PathBuf {
    env.dir.join("failure-audit.jsonl")
}

/// Parsed non-empty lines of `failure-audit.jsonl` (`Value::Null` for an unparsable line).
fn alert_lines(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap_or(Value::Null))
        .collect()
}

fn file_mode(path: &Path) -> u32 {
    std::fs::metadata(path)
        .map(|meta| meta.permissions().mode() & 0o777)
        .unwrap_or(0)
}

fn tmp_residue(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .filter(|name| name.ends_with(".tmp"))
        .collect()
}

fn tenant_alerts(addr: SocketAddr, token: &str) -> Value {
    let resp = http_raw(addr, "GET", "/v1/alerts", Some(token), &[]);
    assert_eq!(resp.status, 200, "GET /v1/alerts: {}", resp.body);
    resp.json()
}

fn admin_alerts(addr: SocketAddr, token: &str) -> Value {
    let resp = http_raw(addr, "GET", "/admin/v1/alerts", Some(token), &[]);
    assert_eq!(resp.status, 200, "GET /admin/v1/alerts: {}", resp.body);
    resp.json()
}

fn tenant_audit(addr: SocketAddr, token: &str) -> Vec<Value> {
    let resp = http_raw(addr, "GET", "/v1/audit", Some(token), &[]);
    assert_eq!(resp.status, 200, "GET /v1/audit: {}", resp.body);
    resp.json()["audit"].as_array().cloned().unwrap_or_default()
}

fn rejected_ceiling_audits(addr: SocketAddr, token: &str) -> usize {
    tenant_audit(addr, token)
        .iter()
        .filter(|e| {
            e["operation"] == "policy_ceiling_register"
                && e["outcome"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("rejected:"))
        })
        .count()
}

fn retention_cleanup_audits(addr: SocketAddr, token: &str) -> Vec<String> {
    tenant_audit(addr, token)
        .iter()
        .filter(|e| e["operation"] == "retention_cleanup")
        .map(|e| e["detail"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// Retention config that only ever removes acknowledged, expired alerts.
fn alert_only_cleanup_config(alert_retention_ms: u64, dry_run: bool) -> Value {
    json!({
        "idempotency_retention_ms": 365 * DAY_MS,
        "audit_retention_ms": 365 * DAY_MS,
        "event_retention_ms": 365 * DAY_MS,
        "alert_retention_ms": alert_retention_ms,
        "dry_run": dry_run
    })
}

fn run_cleanup(addr: SocketAddr, admin_token: &str, tenant: Option<&str>, config: Value) -> HttpResp {
    let body = match tenant {
        Some(t) => json!({"tenant_id": t, "config": config}),
        None => json!({"config": config}),
    };
    post_json(addr, "/admin/v1/retention/cleanup", Some(admin_token), body)
}

fn ceiling_body(tenant: &str, scope: Value, ceiling_id: Value, note: Value, policy: Value) -> Value {
    json!({"tenant_id": tenant, "scope": scope, "ceiling_id": ceiling_id, "note": note, "policy": policy})
}

fn ack_alert(addr: SocketAddr, token: &str, alert_id: &str) -> HttpResp {
    post_json(
        addr,
        &format!("/v1/alerts/{alert_id}/ack"),
        Some(token),
        envelope(None, None, None, json!({})),
    )
}

/// Creates exactly one persisted tenant-scoped persistence-failure alert for
/// `token`'s tenant, restarts the daemon so `blocked` clears, and returns the
/// restarted daemon. The alert is the tenant's only alert.
fn start_with_one_alert(env: &TestEnv, token: &str, prefix: &str) -> RunningDaemon {
    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    force_persist_failure(daemon.addr(), token, env, prefix);
    restore_state_file(env);
    drop(daemon);
    RunningDaemon::start(env.base_config(true)).unwrap()
}

fn repo_deploy_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy")
        .join(name)
}

// =========================================================================
// A1: alerts tenant isolation & concurrency
// =========================================================================

#[test]
fn alerts_are_strictly_isolated_per_tenant_and_no_existence_oracle() {
    let env = TestEnv::new("a1-alerts");
    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    let addr = daemon.addr();

    force_persist_failure(addr, &env.token_a, &env, "a1");

    // Tenant A sees its own alert.
    let a_resp = http_raw(addr, "GET", "/v1/alerts", Some(&env.token_a), &[]);
    assert_eq!(a_resp.status, 200);
    let a_json = a_resp.json();
    assert_eq!(a_json["blocked"], true);
    assert_eq!(a_json["total"], 1);
    assert_eq!(a_json["unacknowledged"], 1);
    assert_eq!(a_json["alerts"][0]["tenant_id"], "tenant-a");
    let alert_id = a_json["alerts"][0]["alert_id"].as_str().unwrap().to_owned();

    // Tenant B sees ZERO alerts and no Tenant A content.
    let b_resp = http_raw(addr, "GET", "/v1/alerts", Some(&env.token_b), &[]);
    assert_eq!(b_resp.status, 200);
    assert_eq!(b_resp.json()["total"], 0);
    assert_eq!(b_resp.json()["unacknowledged"], 0);
    assert!(!b_resp.body.contains("tenant-a"));
    assert!(!b_resp.body.contains(&alert_id));

    // Tenant B ACK of Tenant A's alert returns 404 alert_not_found (no existence oracle).
    let cross_ack = post_json(
        addr,
        &format!("/v1/alerts/{alert_id}/ack"),
        Some(&env.token_b),
        envelope(None, None, None, json!({})),
    );
    assert_eq!(cross_ack.status, 404, "cross-tenant ack: {}", cross_ack.body);
    assert_eq!(cross_ack.json()["code"], "alert_not_found");

    // Concurrent reads across both tenants while blocked never leak.
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let tok = if i % 2 == 0 {
                env.token_a.clone()
            } else {
                env.token_b.clone()
            };
            let is_a = i % 2 == 0;
            let aid = alert_id.clone();
            thread::spawn(move || {
                for _ in 0..20 {
                    let r = http_raw(addr, "GET", "/v1/alerts", Some(&tok), &[]);
                    assert_eq!(r.status, 200);
                    let j = r.json();
                    if is_a {
                        assert_eq!(j["total"], 1);
                    } else {
                        assert_eq!(j["total"], 0);
                        assert!(!r.body.contains(&aid));
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    // Tenant B observability alerts do not contain Tenant A identifiers.
    let obs_b = http_raw(addr, "GET", "/v1/observability", Some(&env.token_b), &[]);
    assert_eq!(obs_b.status, 200);
    assert!(!obs_b.body.contains("tenant-a"));
    assert!(!obs_b.body.contains(&alert_id));

    // Operator admin route sees all alerts across tenants.
    let admin_alerts = http_raw(addr, "GET", "/admin/v1/alerts", Some(&env.admin_token), &[]);
    assert_eq!(admin_alerts.status, 200);
    assert_eq!(admin_alerts.json()["total"], 1);

    drop(daemon);
    restore_state_file(&env);
}

// =========================================================================
// A2: failure-audit.jsonl bounded rotation & hard caps
// =========================================================================

#[test]
fn failure_audit_config_enforces_bounds_and_rotates_atomically() {
    let bad_low = FailureAuditConfig {
        max_bytes: 100,
        max_entries: 10,
    };
    assert!(bad_low.validate().is_err());

    let bad_high_bytes = FailureAuditConfig {
        max_bytes: HARD_CAP_FAILURE_AUDIT_MAX_BYTES + 1,
        max_entries: 10,
    };
    assert!(bad_high_bytes.validate().is_err());

    let bad_high_entries = FailureAuditConfig {
        max_bytes: 4096,
        max_entries: HARD_CAP_FAILURE_AUDIT_MAX_ENTRIES + 1,
    };
    assert!(bad_high_entries.validate().is_err());

    let env = TestEnv::new("a2-rotate");
    let config = env
        .base_config(false)
        .with_failure_audit_config(FailureAuditConfig {
            max_bytes: 2048,
            max_entries: 3,
        })
        .unwrap();
    let daemon = RunningDaemon::start(config).unwrap();
    let addr = daemon.addr();

    force_persist_failure(addr, &env.token_a, &env, "a2");
    let log_path = env.dir.join("failure-audit.jsonl");

    // Pre-seed 6 older entries into failure-audit.jsonl to verify rotation on next append.
    let mut existing = String::new();
    for i in 0..6 {
        existing.push_str(&format!(
            "{{\"event\":\"alert\",\"alert\":{{\"alert_id\":\"old-{i}\",\"tenant_id\":\"tenant-a\",\"scope\":\"tenant:tenant-a\",\"reason\":\"state_persist_failed\",\"error\":\"disk full\",\"occurred_at_unix_ms\":{},\"acknowledged\":false,\"acknowledged_at_unix_ms\":null,\"acknowledged_by\":null}}}}\n",
            1_700_000_000_000u64 + i
        ));
    }
    std::fs::write(&log_path, existing).unwrap();

    // Ack triggers an append + atomic rotation keeping at most max_entries=3 newest lines.
    let alerts = http_raw(addr, "GET", "/v1/alerts", Some(&env.token_a), &[]).json();
    let alert_id = alerts["alerts"][0]["alert_id"].as_str().unwrap().to_owned();
    let ack = post_json(
        addr,
        &format!("/v1/alerts/{alert_id}/ack"),
        Some(&env.token_a),
        envelope(None, None, None, json!({})),
    );
    assert_eq!(ack.status, 200);
    assert_eq!(ack.json()["blocked"], true);

    let raw = std::fs::read_to_string(&log_path).unwrap();
    let lines: Vec<&str> = raw.lines().filter(|l| !l.is_empty()).collect();
    assert!(lines.len() <= 3, "expected <=3 lines after rotation, got {}", lines.len());
    assert!(raw.contains(&alert_id), "newest ack must be kept");
    let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "rotated failure-audit.jsonl must remain 0600");

    drop(daemon);
    restore_state_file(&env);
}

// =========================================================================
// A3: PolicyCeiling strict numeric cap rejection (default fail-closed)
// =========================================================================

#[test]
fn policy_ceiling_strict_reject_denies_numeric_cap_relaxation_by_default() {
    let env = TestEnv::new("a3-strict-cap");
    {
        let mut auth = Authority::open_with_clock(
            env.data_path(),
            Box::new({
                let c = env.clock.clone();
                move || c.load(Ordering::SeqCst)
            }),
        )
        .unwrap();
        let cap_policy =
            parse_bounded_policy(&serde_json::to_vec(&sample_policy_json(900, 1800, 20)).unwrap())
                .unwrap();
        auth.register_policy_ceiling(
            &env.tenant_a,
            evoremote_controller::approval::CeilingScope::Tenant,
            cap_policy,
            "org-strict-cap",
            "strict numeric caps",
        )
        .unwrap();
    }

    // Default daemon mode is StrictReject.
    let daemon = RunningDaemon::start(env.base_config(false)).unwrap();
    let addr = daemon.addr();

    // Higher max_ttl_seconds -> 422 policy_ceiling_violation & audited.
    let (r_ttl, _) =
        create_and_validate_migration(addr, &env.token_a, "ttl", sample_policy_json(3600, 1800, 20));
    assert_eq!(r_ttl.status, 422, "expected strict reject for TTL: {}", r_ttl.body);
    assert!(r_ttl.body.contains("policy_ceiling_violation"));

    // Higher max_wall_clock_seconds -> 422 policy_ceiling_violation.
    let (r_wall, _) =
        create_and_validate_migration(addr, &env.token_a, "wall", sample_policy_json(900, 7200, 20));
    assert_eq!(r_wall.status, 422, "expected strict reject for wall clock: {}", r_wall.body);
    assert!(r_wall.body.contains("policy_ceiling_violation"));

    // Higher max_tool_calls -> 422 policy_ceiling_violation.
    let (r_calls, _) =
        create_and_validate_migration(addr, &env.token_a, "calls", sample_policy_json(900, 1800, 200));
    assert_eq!(r_calls.status, 422, "expected strict reject for tool calls: {}", r_calls.body);
    assert!(r_calls.body.contains("policy_ceiling_violation"));

    // Legal tightening passes!
    let (r_ok, _) =
        create_and_validate_migration(addr, &env.token_a, "tight", sample_policy_json(600, 900, 10));
    assert_eq!(r_ok.status, 200, "tightening should pass: {}", r_ok.body);

    let audit = http_raw(addr, "GET", "/v1/audit", Some(&env.token_a), &[]);
    assert_eq!(audit.status, 200);
    assert!(audit.body.contains("policy_ceiling_violation"));
    drop(daemon);

    // Explicit opt-in IntersectMin accepts and clamps.
    let daemon_min = RunningDaemon::start(
        env.base_config(false)
            .with_numeric_cap_mode(NumericCapMode::IntersectMin),
    )
    .unwrap();
    let (r_min, _) = create_and_validate_migration(
        daemon_min.addr(),
        &env.token_a,
        "min",
        sample_policy_json(3600, 1800, 20),
    );
    assert_eq!(r_min.status, 200, "opt-in min mode: {}", r_min.body);
}

// =========================================================================
// A4: Operator-only admin ceiling registration routes
// =========================================================================

#[test]
fn admin_ceiling_routes_require_operator_auth_audit_and_persist_across_restart() {
    let env = TestEnv::new("a4-admin");

    // Without admin token configured, endpoint is disabled (fail-closed 401).
    let no_admin = RunningDaemon::start(env.base_config(false)).unwrap();
    let r = http_raw(
        no_admin.addr(),
        "GET",
        "/admin/v1/policy-ceilings",
        Some(&env.admin_token),
        &[],
    );
    assert_eq!(r.status, 401);
    drop(no_admin);

    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    let addr = daemon.addr();

    // Device token & pairing token CANNOT access admin routes.
    assert_eq!(
        http_raw(addr, "GET", "/admin/v1/policy-ceilings", Some(&env.token_a), &[]).status,
        401
    );
    assert_eq!(
        http_raw(addr, "GET", "/admin/v1/policy-ceilings", Some(&env.pairing_a), &[]).status,
        401
    );
    assert_eq!(
        http_raw(addr, "GET", "/admin/v1/policy-ceilings", None, &[]).status,
        401
    );

    // Unknown field rejected fail-closed (400).
    let bad_body = post_json(
        addr,
        "/admin/v1/policy-ceilings",
        Some(&env.admin_token),
        json!({
            "tenant_id": "tenant-a",
            "scope": "tenant",
            "ceiling_id": "org-a",
            "policy": sample_policy_json(600, 900, 10),
            "unexpected": true
        }),
    );
    assert_eq!(bad_body.status, 400);

    // Valid operator registration succeeds and is listed.
    let reg = post_json(
        addr,
        "/admin/v1/policy-ceilings",
        Some(&env.admin_token),
        json!({
            "tenant_id": "tenant-a",
            "scope": "tenant",
            "ceiling_id": "org-a",
            "note": "registered via admin api",
            "policy": sample_policy_json(600, 900, 10)
        }),
    );
    assert_eq!(reg.status, 200, "admin register: {}", reg.body);
    assert_eq!(reg.json()["ceiling_id"], "org-a");

    let list = http_raw(
        addr,
        "GET",
        "/admin/v1/policy-ceilings?tenant_id=tenant-a",
        Some(&env.admin_token),
        &[],
    );
    assert_eq!(list.status, 200);
    assert_eq!(list.json()["total"], 1);
    drop(daemon);

    // Restart persists the ceiling and enforces it on subsequent validations.
    let restarted = RunningDaemon::start(env.base_config(true)).unwrap();
    let list_after = http_raw(
        restarted.addr(),
        "GET",
        "/admin/v1/policy-ceilings",
        Some(&env.admin_token),
        &[],
    );
    assert_eq!(list_after.status, 200);
    assert_eq!(list_after.json()["total"], 1);

    let (rejected, _) = create_and_validate_migration(
        restarted.addr(),
        &env.token_a,
        "post-restart",
        sample_policy_json(3600, 900, 10),
    );
    assert_eq!(rejected.status, 422);
    assert!(rejected.body.contains("policy_ceiling_violation"));
}

// =========================================================================
// B: Profile matrix & upgrade/rollback checklist validation
// =========================================================================

#[test]
fn profile_matrix_and_upgrade_rollback_validation_fail_closed() {
    let matrix = ProfileMatrix::from_path(&repo_deploy_path("profile-matrix.json")).unwrap();
    matrix.validate().expect("canonical matrix schema valid");

    // Without E4 spike freeze-capability evidence, admission MUST fail closed.
    let err = matrix.validate_for_admission("opencode-v1").unwrap_err();
    assert_eq!(err.code, "missing_freeze_capability_evidence");

    // With verified evidence, admission passes.
    let mut admitted = matrix.clone();
    admitted.profiles[0].admission_status = AdmissionStatus::Admitted;
    admitted.profiles[0].capabilities.freeze_capability_evidence.status = EvidenceStatus::Verified;
    admitted.profiles[0].capabilities.freeze_capability_evidence.reference =
        Some("docs/e4-spike-freeze-evidence.md".to_owned());
    admitted.profiles[0].capabilities.freeze_capability_evidence.sha256_digest =
        Some(sha256_tag("e4-evidence"));
    admitted.profiles[0]
        .capabilities
        .freeze_capability_evidence
        .terminal_wait_and_kill_verified = true;
    admitted.profiles[0]
        .capabilities
        .freeze_capability_evidence
        .process_tree_stop_verified = true;
    admitted
        .validate_for_admission("opencode-v1")
        .expect("verified profile admitted");

    // Mutable tag digest rejected.
    let mut bad = admitted.clone();
    bad.profiles[0].image_digest = "opencode:latest".to_owned();
    assert_eq!(bad.validate().unwrap_err().code, "invalid_image_digest");

    // Missing docs/24 secret ref rejected.
    let mut bad = admitted.clone();
    bad.profiles[0].secret_injection_scope.doc_ref = "docs/other.md".to_owned();
    assert_eq!(bad.validate().unwrap_err().code, "missing_secret_doc_ref");

    // Privileged container rejected.
    let mut bad = admitted.clone();
    bad.profiles[0].container_policy.privileged = true;
    assert_eq!(bad.validate().unwrap_err().code, "insecure_container_policy");

    // Upgrade/rollback canonical passes; conditional wording & same digest rejected.
    let upgrade = UpgradeRollbackChecklist::from_path(&repo_deploy_path(
        "upgrade-rollback-checklist.json",
    ))
    .unwrap();
    upgrade.validate().expect("canonical upgrade/rollback valid");

    let mut bad_u = upgrade.clone();
    bad_u.rollback_steps[0] = "If needed, roll back to from_digest.".to_owned();
    assert_eq!(bad_u.validate().unwrap_err().code, "conditional_upgrade_rollback_step");

    let mut bad_u = upgrade.clone();
    bad_u.upgrade_steps[0] = "必要时回退镜像。".to_owned();
    assert_eq!(bad_u.validate().unwrap_err().code, "conditional_upgrade_rollback_step");

    let mut bad_u = upgrade.clone();
    bad_u.to_digest = bad_u.from_digest.clone();
    assert_eq!(bad_u.validate().unwrap_err().code, "digest_drift_invalid");
}

// =========================================================================
// C: Data retention / cleanup policy
// =========================================================================

#[test]
fn retention_cleanup_is_idempotent_per_tenant_preserves_security_records_and_validates_config() {
    let bad_cfg = RetentionGovernanceConfig {
        idempotency_retention_ms: 0,
        ..RetentionGovernanceConfig::default()
    };
    assert!(bad_cfg.validate().is_err());

    let env = TestEnv::new("c-retention");
    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    let addr = daemon.addr();

    // Create a migration for tenant-a and tenant-b at t=0.
    let (v_a, _) = create_and_validate_migration(
        addr,
        &env.token_a,
        "ret-a",
        sample_policy_json(600, 900, 10),
    );
    assert_eq!(v_a.status, 200);
    let (v_b, _) = create_and_validate_migration(
        addr,
        &env.token_b,
        "ret-b",
        sample_policy_json(600, 900, 10),
    );
    assert_eq!(v_b.status, 200);

    // Advance clock by 2 days so general idempotency keys expire.
    env.clock.fetch_add(2 * 24 * 60 * 60 * 1000, Ordering::SeqCst);

    // Dry run reports removable records without mutating state.
    let dry = post_json(
        addr,
        "/admin/v1/retention/cleanup",
        Some(&env.admin_token),
        json!({
            "config": {
                "idempotency_retention_ms": 86_400_000,
                "audit_retention_ms": 86_400_000,
                "event_retention_ms": 86_400_000,
                "alert_retention_ms": 86_400_000,
                "dry_run": true
            }
        }),
    );
    assert_eq!(dry.status, 200, "dry run: {}", dry.body);
    assert_eq!(dry.json()["dry_run"], true);
    assert!(dry.json()["removed"]["idempotency"].as_u64().unwrap() > 0);

    // Real run removes expired idempotency per tenant while preserving active migrations & security audits.
    let run1 = post_json(
        addr,
        "/admin/v1/retention/cleanup",
        Some(&env.admin_token),
        json!({
            "config": {
                "idempotency_retention_ms": 86_400_000,
                "audit_retention_ms": 86_400_000,
                "event_retention_ms": 86_400_000,
                "alert_retention_ms": 86_400_000,
                "dry_run": false
            }
        }),
    );
    assert_eq!(run1.status, 200, "cleanup run1: {}", run1.body);
    let r1 = run1.json();
    assert!(r1["removed"]["idempotency"].as_u64().unwrap() > 0);
    assert!(r1["by_tenant"]["tenant-a"]["idempotency"].as_u64().unwrap() > 0);
    assert!(r1["by_tenant"]["tenant-b"]["idempotency"].as_u64().unwrap() > 0);
    // Active migration audits must NOT be pruned.
    assert_eq!(r1["removed"]["audits"], 0);

    // Second run at same timestamp is strictly idempotent (removes 0).
    let run2 = post_json(
        addr,
        "/admin/v1/retention/cleanup",
        Some(&env.admin_token),
        json!({
            "config": {
                "idempotency_retention_ms": 86_400_000,
                "audit_retention_ms": 86_400_000,
                "event_retention_ms": 86_400_000,
                "alert_retention_ms": 86_400_000,
                "dry_run": false
            }
        }),
    );
    assert_eq!(run2.status, 200);
    assert_eq!(run2.json()["removed"]["idempotency"], 0);
    assert_eq!(run2.json()["removed"]["audits"], 0);

    // Active migrations remain intact, and retention_cleanup audit exists.
    let audit_a = http_raw(addr, "GET", "/v1/audit", Some(&env.token_a), &[]);
    assert_eq!(audit_a.status, 200);
    assert!(audit_a.body.contains("retention_cleanup"));

    // Invalid config via HTTP fails closed with 400.
    let bad = post_json(
        addr,
        "/admin/v1/retention/cleanup",
        Some(&env.admin_token),
        json!({
            "config": {
                "idempotency_retention_ms": 1,
                "audit_retention_ms": 86_400_000,
                "event_retention_ms": 86_400_000,
                "alert_retention_ms": 86_400_000,
                "dry_run": false
            }
        }),
    );
    assert_eq!(bad.status, 400);

    // Non-admin caller rejected 401.
    let unauth = post_json(
        addr,
        "/admin/v1/retention/cleanup",
        Some(&env.token_a),
        json!({
            "config": {
                "idempotency_retention_ms": 86_400_000,
                "audit_retention_ms": 86_400_000,
                "event_retention_ms": 86_400_000,
                "alert_retention_ms": 86_400_000,
                "dry_run": false
            }
        }),
    );
    assert_eq!(unauth.status, 401);
}

// =========================================================================
// r1 review regression suite (Majors C-1/C-2/A4-1/A3-1/C-3 + Minors)
// =========================================================================

#[test]
fn alert_retention_cleanup_is_persistent_across_restart_and_fail_closed_on_rewrite_error() {
    let env = TestEnv::new("r1-alert-persist");
    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    let addr = daemon.addr();

    // Trigger persistence failure for tenant-a, then restore state file and restart.
    force_persist_failure(addr, &env.token_a, &env, "r1a");
    restore_state_file(&env);
    drop(daemon);

    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    let addr = daemon.addr();
    let alerts = http_raw(addr, "GET", "/v1/alerts", Some(&env.token_a), &[]);
    assert_eq!(alerts.status, 200);
    let a_json = alerts.json();
    assert_eq!(a_json["total"], 1);
    let alert_id = a_json["alerts"][0]["alert_id"].as_str().unwrap().to_owned();

    // Advance past alert_retention_ms while UNACKNOWLEDGED -> must NOT prune (kills M13).
    env.clock.fetch_add(2 * 24 * 60 * 60 * 1000, Ordering::SeqCst);
    let state_before = std::fs::read(env.data_path()).unwrap();
    let noop = post_json(
        addr,
        "/admin/v1/retention/cleanup",
        Some(&env.admin_token),
        json!({
            "config": {
                "idempotency_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "audit_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "event_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "alert_retention_ms": 86_400_000u64,
                "dry_run": false
            }
        }),
    );
    assert_eq!(noop.status, 200, "noop cleanup: {}", noop.body);
    assert_eq!(noop.json()["removed"]["alerts"], 0);
    // Minor-C-3: no-op cleanup must NOT rewrite authority.json.
    assert_eq!(std::fs::read(env.data_path()).unwrap(), state_before);

    // Acknowledge the alert, then advance past retention.
    let ack = post_json(
        addr,
        &format!("/v1/alerts/{alert_id}/ack"),
        Some(&env.token_a),
        envelope(None, None, None, json!({})),
    );
    assert_eq!(ack.status, 200, "ack: {}", ack.body);
    env.clock.fetch_add(2 * 24 * 60 * 60 * 1000, Ordering::SeqCst);

    // Inject failure-audit rewrite failure (replace file with directory).
    let audit_log = env.dir.join("failure-audit.jsonl");
    let backup_audit = std::fs::read(&audit_log).unwrap();
    std::fs::remove_file(&audit_log).unwrap();
    std::fs::create_dir_all(&audit_log).unwrap();

    let fail_cleanup = post_json(
        addr,
        "/admin/v1/retention/cleanup",
        Some(&env.admin_token),
        json!({
            "config": {
                "idempotency_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "audit_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "event_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "alert_retention_ms": 86_400_000u64,
                "dry_run": false
            }
        }),
    );
    assert_eq!(fail_cleanup.status, 503, "expected 503: {}", fail_cleanup.body);
    // In-memory alert MUST remain intact (persist-first, kills M12).
    let still_there = http_raw(addr, "GET", "/v1/alerts", Some(&env.token_a), &[]);
    assert_eq!(still_there.json()["total"], 1);

    // Restore failure-audit.jsonl; now inject authority.json commit failure so
    // commit_state_for_tenant fails AFTER rewrite (kills M12).
    std::fs::remove_dir_all(&audit_log).unwrap();
    std::fs::write(&audit_log, &backup_audit).unwrap();
    let backup_state = std::fs::read(env.data_path()).unwrap();
    std::fs::remove_file(env.data_path()).unwrap();
    std::fs::create_dir_all(env.data_path()).unwrap();

    let state_fail_cleanup = post_json(
        addr,
        "/admin/v1/retention/cleanup",
        Some(&env.admin_token),
        json!({
            "config": {
                "idempotency_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "audit_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "event_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "alert_retention_ms": 86_400_000u64,
                "dry_run": false
            }
        }),
    );
    assert_eq!(state_fail_cleanup.status, 503, "expected 503 on state persist fail: {}", state_fail_cleanup.body);
    assert_eq!(state_fail_cleanup.json()["code"], "persistence_failed");
    assert_eq!(state_fail_cleanup.json()["authoritative_state_required"], true);
    assert_eq!(
        http_raw(addr, "GET", "/v1/alerts", Some(&env.token_a), &[]).json()["total"],
        1,
        "in-memory alert must remain intact when commit_state fails"
    );

    // r2 Minor-R2-1: the log rewrite had already pruned the alert from disk when
    // the commit failed, so the failed commit must roll the pruned (still
    // acknowledged) alert back into failure-audit.jsonl instead of leaving a
    // restart to drop it with no `retention_cleanup` audit on record.
    let rolled_back = alert_lines(&audit_log);
    let restored = rolled_back
        .iter()
        .find(|line| line["event"] == "alert" && line["alert"]["alert_id"] == alert_id);
    assert!(
        restored.is_some(),
        "pruned alert must be restored to failure-audit.jsonl after a failed commit: {rolled_back:?}"
    );
    assert_eq!(restored.unwrap()["alert"]["acknowledged"], true);
    let persist_alerts: Vec<&Value> = rolled_back
        .iter()
        .filter(|line| line["event"] == "alert" && line["alert"]["tenant_id"].is_null())
        .collect();
    assert_eq!(persist_alerts.len(), 1, "the failed commit records one system-scoped alert: {rolled_back:?}");
    assert_eq!(persist_alerts[0]["alert"]["reason"], "state_persist_failed");
    assert_eq!(persist_alerts[0]["alert"]["scope"], "system");
    assert!(tmp_residue(&env.dir).is_empty());

    // Restore ONLY authority.json and keep the rolled-back failure-audit.jsonl.
    // The previous failure latched blocked=true, so restart; the alert must
    // have survived on disk.
    std::fs::remove_dir_all(env.data_path()).unwrap();
    std::fs::write(env.data_path(), &backup_state).unwrap();
    drop(daemon);
    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    let addr = daemon.addr();
    let survived = tenant_alerts(addr, &env.token_a);
    assert_eq!(survived["total"], 1, "pruned-then-restored alert must reappear after restart");
    assert_eq!(survived["alerts"][0]["alert_id"], alert_id);
    assert_eq!(survived["alerts"][0]["acknowledged"], true);

    // Loosen the log's mode so only the cleanup rewrite can be credited for 0600 (r2 N2).
    std::fs::set_permissions(&audit_log, std::fs::Permissions::from_mode(0o644)).unwrap();
    let ok_cleanup = post_json(
        addr,
        "/admin/v1/retention/cleanup",
        Some(&env.admin_token),
        json!({
            "config": {
                "idempotency_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "audit_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "event_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "alert_retention_ms": 86_400_000u64,
                "dry_run": false
            }
        }),
    );
    assert_eq!(ok_cleanup.status, 200, "ok cleanup: {}", ok_cleanup.body);
    assert_eq!(ok_cleanup.json()["removed"]["alerts"], 1);
    assert_eq!(ok_cleanup.json()["by_tenant"]["tenant-a"]["alerts"], 1);
    assert_eq!(tenant_alerts(addr, &env.token_a)["total"], 0);
    assert_eq!(file_mode(&audit_log), 0o600, "rewritten failure-audit.jsonl must be 0600");
    assert!(tmp_residue(&env.dir).is_empty());
    let cleanup_audits = retention_cleanup_audits(addr, &env.token_a);
    assert_eq!(cleanup_audits.len(), 1, "exactly one retention_cleanup audit: {cleanup_audits:?}");
    assert!(cleanup_audits[0].contains("alerts=1"));
    drop(daemon);

    // Restart: pruned alert MUST stay gone (total=0) and repeat cleanup removes 0.
    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    let addr = daemon.addr();
    assert_eq!(tenant_alerts(addr, &env.token_a)["total"], 0);
    assert_eq!(file_mode(&audit_log), 0o600);

    let repeat = post_json(
        addr,
        "/admin/v1/retention/cleanup",
        Some(&env.admin_token),
        json!({
            "config": {
                "idempotency_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "audit_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "event_retention_ms": 365 * 24 * 60 * 60 * 1000u64,
                "alert_retention_ms": 86_400_000u64,
                "dry_run": false
            }
        }),
    );
    assert_eq!(repeat.status, 200);
    assert_eq!(repeat.json()["removed"]["alerts"], 0);
    assert_eq!(retention_cleanup_audits(addr, &env.token_a).len(), 1, "no duplicate retention_cleanup audit");
}

// r2 Minor-R2-11 (N4/N5) + Minor-R2-2: system-level alerts (`tenant_id: null`) sit
// outside every tenant scope. They have no ack route in this PR, so the fixture
// seeds one out-of-band as ACKNOWLEDGED and long expired (the only way the
// branch is reachable today).
#[test]
fn system_level_alerts_survive_tenant_scoped_cleanup_and_are_counted_globally() {
    let env = TestEnv::new("r2-system-alert");
    let audit_log = failure_audit_log(&env);
    let t0 = 1_700_000_000_000u64;
    let seed = json!({
        "event": "alert",
        "alert": {
            "alert_id": "seed-system-1",
            "tenant_id": null,
            "scope": "system",
            "reason": "seed",
            "error": "seed",
            "occurred_at_unix_ms": t0,
            "acknowledged": true,
            "acknowledged_at_unix_ms": t0,
            "acknowledged_by": "seed"
        }
    });
    std::fs::write(&audit_log, format!("{seed}\n")).unwrap();

    let daemon = start_with_one_alert(&env, &env.token_a, "r2sys");
    let addr = daemon.addr();
    let view = admin_alerts(addr, &env.admin_token);
    assert_eq!(view["total"], 2, "one seeded system alert + one tenant-a alert: {}", view);
    let system: Vec<&Value> = view["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|alert| alert["tenant_id"].is_null())
        .collect();
    assert_eq!(system.len(), 1);
    assert_eq!(system[0]["alert_id"], "seed-system-1");
    assert_eq!(system[0]["acknowledged"], true);
    // The system alert is invisible to tenant devices (no ack path either).
    let a_view = tenant_alerts(addr, &env.token_a);
    assert_eq!(a_view["total"], 1);
    let alert_id = a_view["alerts"][0]["alert_id"].as_str().unwrap().to_owned();
    assert!(!http_raw(addr, "GET", "/v1/alerts", Some(&env.token_b), &[]).body.contains("seed-system-1"));
    assert_eq!(ack_alert(addr, &env.token_a, "seed-system-1").status, 404);
    assert_eq!(ack_alert(addr, &env.token_a, &alert_id).status, 200);
    env.clock.fetch_add(2 * DAY_MS, Ordering::SeqCst);

    // Tenant-b scope: nothing of tenant-b is pruned, so nothing at all happens.
    let run_b = run_cleanup(addr, &env.admin_token, Some("tenant-b"), alert_only_cleanup_config(DAY_MS, false));
    assert_eq!(run_b.status, 200, "tenant-b cleanup: {}", run_b.body);
    assert_eq!(run_b.json()["removed"]["alerts"], 0);
    assert_eq!(run_b.json()["removed"]["system_alerts"], 0);
    assert_eq!(admin_alerts(addr, &env.admin_token)["total"], 2);

    // Tenant-a scope removes tenant-a's alert ONLY; the expired system alert survives (N4).
    let run_a = run_cleanup(addr, &env.admin_token, Some("tenant-a"), alert_only_cleanup_config(DAY_MS, false));
    assert_eq!(run_a.status, 200, "tenant-a cleanup: {}", run_a.body);
    assert_eq!(run_a.json()["removed"]["alerts"], 1);
    assert_eq!(run_a.json()["removed"]["system_alerts"], 0);
    assert_eq!(run_a.json()["by_tenant"]["tenant-a"]["alerts"], 1);
    assert!(run_a.json()["by_tenant"].get("tenant-b").is_none());
    let after_a = admin_alerts(addr, &env.admin_token);
    assert_eq!(after_a["total"], 1, "system alert must not be pruned by a tenant-scoped cleanup: {after_a}");
    assert_eq!(after_a["alerts"][0]["alert_id"], "seed-system-1");
    let lines = alert_lines(&audit_log);
    assert_eq!(lines.len(), 1, "only the system alert line remains on disk: {lines:?}");
    assert_eq!(lines[0]["alert"]["alert_id"], "seed-system-1");

    // Dry run reports the system alert without removing it.
    let dry = run_cleanup(addr, &env.admin_token, None, alert_only_cleanup_config(DAY_MS, true));
    assert_eq!(dry.status, 200);
    assert_eq!(dry.json()["removed"]["alerts"], 1);
    assert_eq!(dry.json()["removed"]["system_alerts"], 1);
    assert_eq!(admin_alerts(addr, &env.admin_token)["total"], 1);

    // Global cleanup removes the system alert and reports it under both counters (N5):
    // removed.alerts == sum(by_tenant[*].alerts) + removed.system_alerts.
    let run_all = run_cleanup(addr, &env.admin_token, None, alert_only_cleanup_config(DAY_MS, false));
    assert_eq!(run_all.status, 200, "global cleanup: {}", run_all.body);
    assert_eq!(run_all.json()["removed"]["system_alerts"], 1);
    assert_eq!(run_all.json()["removed"]["alerts"], 1);
    assert!(run_all.json()["by_tenant"].as_object().unwrap().is_empty());
    assert_eq!(admin_alerts(addr, &env.admin_token)["total"], 0);
    assert!(alert_lines(&audit_log).is_empty());
    assert_eq!(file_mode(&audit_log), 0o600);
    assert!(tmp_residue(&env.dir).is_empty());
    drop(daemon);

    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    let addr = daemon.addr();
    assert_eq!(admin_alerts(addr, &env.admin_token)["total"], 0, "pruned system alert stays gone");
    let repeat = run_cleanup(addr, &env.admin_token, None, alert_only_cleanup_config(DAY_MS, false));
    assert_eq!(repeat.json()["removed"]["alerts"], 0);
    assert_eq!(repeat.json()["removed"]["system_alerts"], 0);
}

// r2 Minor-R2-1: the failure-audit rewrite shares the owner-lock guard with
// `persist_state`; an instance whose `owner.lock` was replaced out-of-band
// (docs/08) must not rewrite the log.
#[test]
fn retention_cleanup_refuses_to_rewrite_failure_audit_once_the_owner_lock_is_replaced() {
    let env = TestEnv::new("r2-owner-lock");
    let audit_log = failure_audit_log(&env);
    let daemon = start_with_one_alert(&env, &env.token_a, "r2own");
    let addr = daemon.addr();
    let alert_id = tenant_alerts(addr, &env.token_a)["alerts"][0]["alert_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(ack_alert(addr, &env.token_a, &alert_id).status, 200);
    env.clock.fetch_add(2 * DAY_MS, Ordering::SeqCst);
    let bytes_before = std::fs::read(&audit_log).unwrap();
    let lines_before = alert_lines(&audit_log).len();

    let lock = env.dir.join("owner.lock");
    std::fs::remove_file(&lock).unwrap();
    std::fs::write(&lock, b"replaced out-of-band").unwrap();

    let replaced = run_cleanup(addr, &env.admin_token, None, alert_only_cleanup_config(DAY_MS, false));
    assert_eq!(replaced.status, 503, "owner-lock replaced cleanup: {}", replaced.body);
    assert_eq!(replaced.json()["code"], "persistence_failed");
    assert!(replaced.json()["message"].as_str().unwrap().contains("owner lock replaced"));
    let view = tenant_alerts(addr, &env.token_a);
    assert_eq!(view["blocked"], true);
    assert_eq!(view["total"], 1);
    // The log was NOT rewritten: the pre-cleanup bytes are still a prefix of the
    // file (a rewrite would have dropped the Ack line). Only the system-scoped
    // owner_lock_replaced alert was appended.
    let bytes_after = std::fs::read(&audit_log).unwrap();
    assert!(
        bytes_after.starts_with(&bytes_before),
        "failure-audit.jsonl must stay append-only once the owner lock is replaced"
    );
    let lines = alert_lines(&audit_log);
    assert_eq!(lines.len(), lines_before + 1, "{lines:?}");
    assert!(lines.iter().any(|line| line["event"] == "alert" && line["alert"]["alert_id"] == alert_id));
    assert!(lines.iter().any(|line| line["event"] == "ack"), "Ack line must survive: a rewrite would drop it");
    let owner_alerts: Vec<&Value> = lines
        .iter()
        .filter(|line| line["event"] == "alert" && line["alert"]["reason"] == "owner_lock_replaced")
        .collect();
    assert_eq!(owner_alerts.len(), 1);
    assert_eq!(owner_alerts[0]["alert"]["tenant_id"], Value::Null);
    assert!(tmp_residue(&env.dir).is_empty());
    // Latched: while blocked no further cleanup runs.
    let again = run_cleanup(addr, &env.admin_token, None, alert_only_cleanup_config(DAY_MS, false));
    assert_eq!(again.status, 503);
    assert_eq!(again.json()["code"], "service_blocked");
}

#[test]
fn failure_audit_append_recovers_from_truncated_tail_and_tightens_0600() {
    let env = TestEnv::new("r1-trunc-tail");
    let audit_log = env.dir.join("failure-audit.jsonl");
    std::fs::write(&audit_log, "{\"alert_id\":\"trunc").unwrap();
    std::fs::set_permissions(&audit_log, std::fs::Permissions::from_mode(0o644)).unwrap();

    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    let addr = daemon.addr();
    force_persist_failure(addr, &env.token_b, &env, "r1b");

    // Existing 0644 file must be tightened to 0600.
    let mode = std::fs::metadata(&audit_log).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "expected 0600, got {:o}", mode);

    restore_state_file(&env);
    drop(daemon);

    // Restart must NOT lose tenant-b's real alert behind the truncated tail line.
    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    let alerts_b = http_raw(daemon.addr(), "GET", "/v1/alerts", Some(&env.token_b), &[]);
    assert_eq!(alerts_b.status, 200);
    assert_eq!(alerts_b.json()["total"], 1);
}

#[test]
fn admin_ceiling_http_rejections_are_audited_and_blocked_returns_503() {
    // 1. No admin tokens configured -> unified 401 message (no config-state disclosure).
    let env_no_admin = TestEnv::new("r1-no-admin");
    let daemon_no_admin = RunningDaemon::start(env_no_admin.base_config(false)).unwrap();
    let resp_no_admin = http_raw(
        daemon_no_admin.addr(),
        "GET",
        "/admin/v1/policy-ceilings",
        Some("bad-token"),
        &[],
    );
    assert_eq!(resp_no_admin.status, 401);
    assert!(!resp_no_admin.body.contains("no admin token configured"));
    drop(daemon_no_admin);

    // 2. With admin configured, ADMIN_ROUTES are not exposed on /v1/capabilities.
    let env = TestEnv::new("r1-admin-audit");
    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    let addr = daemon.addr();
    let caps = http_raw(addr, "GET", "/v1/capabilities", Some(&env.token_a), &[]);
    assert_eq!(caps.status, 200);
    for route in evoremote_controller::daemon::ADMIN_ROUTES {
        assert!(!caps.body.contains(route), "admin route leaked in capabilities: {route}");
    }

    // Wrong token produces identical 401 message.
    let resp_wrong = http_raw(addr, "GET", "/admin/v1/policy-ceilings", Some("bad-token"), &[]);
    assert_eq!(resp_wrong.status, 401);
    assert_eq!(resp_no_admin.json()["message"], resp_wrong.json()["message"]);

    // r2 Minor-R2-10: a request WITHOUT an Authorization header used to reveal whether
    // admin tokens were configured ("missing bearer credential" vs "unknown operator admin
    // credential"). Every unauthenticated admin request on every admin route must now
    // share one message, with and without admin tokens configured.
    {
        let env_cfg = TestEnv::new("r2-401-configured");
        let env_off = TestEnv::new("r2-401-unconfigured");
        let d_cfg = RunningDaemon::start(env_cfg.base_config(true)).unwrap();
        let d_off = RunningDaemon::start(env_off.base_config(false)).unwrap();
        let routes = [
            ("GET", "/admin/v1/policy-ceilings"),
            ("POST", "/admin/v1/policy-ceilings"),
            ("GET", "/admin/v1/alerts"),
            ("POST", "/admin/v1/retention/cleanup"),
        ];
        let mut messages = std::collections::BTreeSet::new();
        for (method, path) in routes {
            let body: &[u8] = if method == "POST" { b"{}" } else { &[] };
            let callers: Vec<(SocketAddr, Option<String>)> = vec![
                (d_cfg.addr(), None),
                (d_cfg.addr(), Some("bad-token".to_owned())),
                (d_cfg.addr(), Some(env_cfg.token_a.clone())),
                (d_cfg.addr(), Some(env_cfg.pairing_a.clone())),
                (d_off.addr(), None),
                (d_off.addr(), Some("bad-token".to_owned())),
                (d_off.addr(), Some(env_cfg.token_a.clone())),
            ];
            // Malformed / non-bearer Authorization header values on the configured daemon.
            for raw in ["", "Bearer", "Bearer ", "Basic abc", "BEARER bad-token", "Bearer  bad-token"] {
                let r = http_raw_auth(d_cfg.addr(), method, path, Some(raw), body);
                assert_eq!(r.status, 401, "{method} {path} auth={raw:?}: {}", r.body);
                messages.insert(r.json()["message"].as_str().unwrap().to_owned());
            }
            for (caller_addr, token) in callers {
                let r = http_raw(caller_addr, method, path, token.as_deref(), body);
                assert_eq!(r.status, 401, "{method} {path} token={token:?}: {}", r.body);
                messages.insert(r.json()["message"].as_str().unwrap().to_owned());
            }
        }
        assert_eq!(
            messages.len(),
            1,
            "every unauthenticated admin request must share one 401 message: {messages:?}"
        );
        assert_eq!(
            messages.iter().next().unwrap(),
            &resp_wrong.json()["message"].as_str().unwrap().to_owned(),
            "same message as the wrong-token case on the primary daemon"
        );
    }

    // Invalid ceiling_id (kills M15 + r2 M15b: empty and 129-byte branches), >512 note
    // (kills M16), invalid scope, invalid policy -> all audited!
    let bad_cases = vec![
        json!({"tenant_id": "tenant-a", "scope": "tenant", "ceiling_id": "", "note": "", "policy": sample_policy_json(600, 900, 10)}),
        json!({"tenant_id": "tenant-a", "scope": "tenant", "ceiling_id": "a".repeat(129), "note": "", "policy": sample_policy_json(600, 900, 10)}),
        json!({"tenant_id": "tenant-a", "scope": "tenant", "ceiling_id": "bad/id", "note": "", "policy": sample_policy_json(600, 900, 10)}),
        json!({"tenant_id": "tenant-a", "scope": "tenant", "ceiling_id": "ok-id", "note": "x".repeat(513), "policy": sample_policy_json(600, 900, 10)}),
        json!({"tenant_id": "tenant-a", "scope": "task", "ceiling_id": "ok-id-2", "note": "", "policy": sample_policy_json(600, 900, 10)}),
        json!({"tenant_id": "tenant-a", "scope": {"task": 5}, "ceiling_id": "ok-id-3", "note": "", "policy": sample_policy_json(600, 900, 10)}),
        json!({"tenant_id": "tenant-a", "scope": "tenant", "ceiling_id": "ok-id-4", "note": "", "policy": {"bad": true}}),
    ];
    for payload in &bad_cases {
        let r = post_json(addr, "/admin/v1/policy-ceilings", Some(&env.admin_token), payload.clone());
        assert!(r.status == 400 || r.status == 422, "expected 4xx, got {}: {}", r.status, r.body);
    }
    let audit = http_raw(addr, "GET", "/v1/audit", Some(&env.token_a), &[]);
    assert_eq!(audit.status, 200);
    let rej_count = audit.json()["audit"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| {
            e["operation"] == "policy_ceiling_register"
                && e["outcome"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("rejected:"))
        })
        .count();
    assert_eq!(rej_count, bad_cases.len(), "every HTTP rejection must be audited");

    // r2 M15b boundary: 128 normalized bytes is the accepted maximum and registers.
    let ceiling_128 = "a".repeat(128);
    let ok_128 = post_json(
        addr,
        "/admin/v1/policy-ceilings",
        Some(&env.admin_token),
        ceiling_body("tenant-a", json!("tenant"), json!(ceiling_128), json!(""), sample_policy_json(600, 900, 10)),
    );
    assert_eq!(ok_128.status, 200, "128-byte ceiling_id must be accepted: {}", ok_128.body);
    assert_eq!(ok_128.json()["ceiling_id"], ceiling_128);

    // r2 Minor-R2-9 / Minor-R2-5: precise boundary of "every rejection is audited".
    // Structural rejections are answered 400 BEFORE any tenant-scoped audit branch
    // runs, so they never add a `policy_ceiling_register` audit. Duplicate keys
    // nested inside the free-form `policy` / `scope` values used to be collapsed
    // last-wins (200); they are now structural 400s as well.
    let structural: Vec<(&str, &str, Vec<u8>)> = vec![
        ("policy missing", "invalid_request", br#"{"tenant_id":"tenant-a","scope":"tenant","ceiling_id":"st-1","note":""}"#.to_vec()),
        ("scope missing", "invalid_request", br#"{"tenant_id":"tenant-a","ceiling_id":"st-2","note":"","policy":{}}"#.to_vec()),
        ("ceiling_id missing", "invalid_request", br#"{"tenant_id":"tenant-a","scope":"tenant","note":"","policy":{}}"#.to_vec()),
        ("unknown field", "invalid_request", br#"{"tenant_id":"tenant-a","scope":"tenant","ceiling_id":"st-3","note":"","policy":{},"extra":1}"#.to_vec()),
        ("body array", "invalid_request", b"[]".to_vec()),
        ("body string", "invalid_request", b"\"tenant-a\"".to_vec()),
        ("invalid json", "invalid_request", br#"{"tenant_id":"tenant-a","scope":"tenant""#.to_vec()),
        ("top-level duplicate key", "invalid_request", br#"{"tenant_id":"tenant-a","scope":"tenant","ceiling_id":"a","ceiling_id":"b","note":"","policy":{}}"#.to_vec()),
        (
            "duplicate key inside policy",
            "invalid_request",
            br#"{"tenant_id":"tenant-a","scope":"tenant","ceiling_id":"dup-pol","note":"","policy":{"schema_version":1,"default_decision":"require_approval","tools":[],"network":{"egress_profile_id":"mars-egress-v1","egress_policy_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"grant_policy":{"max_ttl_seconds":100,"max_ttl_seconds":900},"resources":{"max_wall_clock_seconds":900,"max_tool_calls":10}}}"#.to_vec(),
        ),
        (
            "duplicate key inside scope",
            "invalid_request",
            br#"{"tenant_id":"tenant-a","scope":{"task":"task-dup","task":"task-dup-2"},"ceiling_id":"dup-scope","note":"","policy":{"schema_version":1,"default_decision":"require_approval","tools":[],"network":{"egress_profile_id":"mars-egress-v1","egress_policy_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"grant_policy":{"max_ttl_seconds":600},"resources":{"max_wall_clock_seconds":900,"max_tool_calls":10}}}"#.to_vec(),
        ),
        ("tenant_id missing", "invalid_request", br#"{"scope":"tenant","ceiling_id":"st-4","note":"","policy":{}}"#.to_vec()),
        ("tenant_id int", "invalid_request", br#"{"tenant_id":5,"scope":"tenant","ceiling_id":"st-5","note":"","policy":{}}"#.to_vec()),
        (
            "tenant_id invalid",
            "invalid_id",
            serde_json::to_vec(&ceiling_body("bad id", json!("tenant"), json!("st-6"), json!(""), sample_policy_json(600, 900, 10))).unwrap(),
        ),
    ];
    for (label, code, body) in &structural {
        let before = rejected_ceiling_audits(addr, &env.token_a);
        let r = http_raw(addr, "POST", "/admin/v1/policy-ceilings", Some(&env.admin_token), body);
        assert_eq!(r.status, 400, "{label}: {}", r.body);
        assert_eq!(r.json()["code"], *code, "{label}");
        assert_eq!(
            rejected_ceiling_audits(addr, &env.token_a),
            before,
            "{label}: structural rejection must not add a tenant-scoped audit"
        );
    }
    let list = http_raw(
        addr,
        "GET",
        "/admin/v1/policy-ceilings?tenant_id=tenant-a",
        Some(&env.admin_token),
        &[],
    );
    assert_eq!(list.status, 200);
    assert_eq!(list.json()["total"], 1, "only the 128-byte ceiling was registered: {}", list.body);

    // 3. When blocked, ceiling register (including conflicting ceiling, kills M21)
    // and retention cleanup dry_run (kills M10) return 503.
    let seed_tight = post_json(
        addr,
        "/admin/v1/policy-ceilings",
        Some(&env.admin_token),
        json!({"tenant_id": "tenant-a", "scope": "tenant", "ceiling_id": "tight-pre", "note": "", "policy": sample_policy_json(600, 900, 10)}),
    );
    assert_eq!(seed_tight.status, 200);
    force_persist_failure(addr, &env.token_a, &env, "r1-blk");
    let reg_blk = post_json(
        addr,
        "/admin/v1/policy-ceilings",
        Some(&env.admin_token),
        json!({"tenant_id": "tenant-a", "scope": {"task": "task-conflict"}, "ceiling_id": "blk-id", "note": "", "policy": sample_policy_json(900, 900, 10)}),
    );
    assert_eq!(reg_blk.status, 503, "blocked register must 503: {}", reg_blk.body);

    // r2 Minor-R2-3: while blocked an HTTP-layer rejection cannot be made durable
    // either; it used to be answered 400 and silently not audited.
    let rej_blk = post_json(
        addr,
        "/admin/v1/policy-ceilings",
        Some(&env.admin_token),
        ceiling_body("tenant-a", json!("tenant"), json!("bad/id"), json!(""), sample_policy_json(600, 900, 10)),
    );
    assert_eq!(rej_blk.status, 503, "blocked HTTP-layer rejection must 503: {}", rej_blk.body);
    assert_eq!(rej_blk.json()["code"], "service_blocked");
    assert_eq!(rej_blk.json()["authoritative_state_required"], true);

    let cln_blk = post_json(
        addr,
        "/admin/v1/retention/cleanup",
        Some(&env.admin_token),
        json!({
            "config": {
                "idempotency_retention_ms": 86_400_000u64,
                "audit_retention_ms": 86_400_000u64,
                "event_retention_ms": 86_400_000u64,
                "alert_retention_ms": 86_400_000u64,
                "dry_run": true
            }
        }),
    );
    assert_eq!(cln_blk.status, 503, "blocked cleanup must 503: {}", cln_blk.body);

    // r2 Minor-R2-3: the rejection audit itself fails to persist. The operator gets
    // 503 (authoritative_state_required=true) instead of a misleading 400, `blocked`
    // latches, and the alert is system-scoped rather than blamed on the body's tenant.
    restore_state_file(&env);
    drop(daemon);
    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    let addr = daemon.addr();
    let admin_before = admin_alerts(addr, &env.admin_token)["total"].as_u64().unwrap();
    let tenant_a_before = tenant_alerts(addr, &env.token_a)["total"].as_u64().unwrap();
    let rejected_before = rejected_ceiling_audits(addr, &env.token_a);

    let state_path = env.data_path();
    let backup = env.dir.join("authority.json.bak");
    std::fs::rename(&state_path, &backup).unwrap();
    std::fs::create_dir(&state_path).unwrap();
    let bad_body = ceiling_body("tenant-a", json!("tenant"), json!("bad/id"), json!(""), sample_policy_json(600, 900, 10));
    let audit_fail = post_json(addr, "/admin/v1/policy-ceilings", Some(&env.admin_token), bad_body.clone());
    assert_eq!(audit_fail.status, 503, "rejection whose audit cannot be persisted must 503: {}", audit_fail.body);
    assert_eq!(audit_fail.json()["code"], "persistence_failed");
    assert_eq!(audit_fail.json()["authoritative_state_required"], true);
    // blocked is latched: the same rejection and a valid registration both answer 503 now.
    let again = post_json(addr, "/admin/v1/policy-ceilings", Some(&env.admin_token), bad_body.clone());
    assert_eq!(again.status, 503, "{}", again.body);
    assert_eq!(again.json()["code"], "service_blocked");
    let valid = post_json(
        addr,
        "/admin/v1/policy-ceilings",
        Some(&env.admin_token),
        ceiling_body("tenant-a", json!("tenant"), json!("after-audit-fail"), json!(""), sample_policy_json(600, 900, 10)),
    );
    assert_eq!(valid.status, 503, "{}", valid.body);
    assert_eq!(valid.json()["code"], "service_blocked");

    // Alert attribution: exactly one new alert, system-scoped.
    let admin_after = admin_alerts(addr, &env.admin_token);
    assert_eq!(admin_after["total"].as_u64().unwrap(), admin_before + 1, "{admin_after}");
    assert_eq!(admin_after["blocked"], true);
    let newest = &admin_after["alerts"].as_array().unwrap().last().unwrap();
    assert_eq!(newest["reason"], "state_persist_failed");
    assert_eq!(newest["tenant_id"], Value::Null, "operator-caused persist failure is not a tenant alert");
    assert_eq!(newest["scope"], "system");
    assert_eq!(
        tenant_alerts(addr, &env.token_a)["total"].as_u64().unwrap(),
        tenant_a_before,
        "tenant-a must not inherit an alert from an operator request"
    );

    // The rejected registration was never recorded; after the state file is restored
    // and the daemon reopens, the audit trail is exactly what it was before.
    drop(daemon);
    std::fs::remove_dir(&state_path).unwrap();
    std::fs::rename(&backup, &state_path).unwrap();
    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    let addr = daemon.addr();
    assert_eq!(rejected_ceiling_audits(addr, &env.token_a), rejected_before);
    let list_after = http_raw(addr, "GET", "/admin/v1/policy-ceilings?tenant_id=tenant-a", Some(&env.admin_token), &[]);
    // `tight-pre` replaced the 128-byte ceiling (same tenant + tenant scope); the
    // registrations attempted after the failed audit were never persisted.
    assert_eq!(list_after.json()["total"], 1, "{}", list_after.body);
    assert_eq!(list_after.json()["ceilings"][0]["ceiling_id"], "tight-pre");
    assert_eq!(tenant_alerts(addr, &env.token_a)["blocked"], false);
}

#[test]
fn intersect_ceilings_rejects_numeric_relaxation_even_under_intersect_min() {
    use evoremote_controller::approval::{CeilingScope, PolicyCeiling, intersect_ceilings, policy_digest};
    let tight_policy = parse_bounded_policy(serde_json::to_string(&sample_policy_json(600, 900, 10)).unwrap().as_bytes()).unwrap();
    let loose_policy = parse_bounded_policy(serde_json::to_string(&sample_policy_json(900, 900, 10)).unwrap().as_bytes()).unwrap();
    let upper = PolicyCeiling {
        ceiling_id: "tenant-tight".to_owned(),
        tenant_id: id("tenant-a"),
        scope: CeilingScope::Tenant,
        policy_digest: policy_digest(&tight_policy).unwrap(),
        policy: tight_policy,
        registered_at_unix_ms: 0,
        note: String::new(),
    };
    let lower = PolicyCeiling {
        ceiling_id: "task-loose".to_owned(),
        tenant_id: id("tenant-a"),
        scope: CeilingScope::Task(id("task-1")),
        policy_digest: policy_digest(&loose_policy).unwrap(),
        policy: loose_policy,
        registered_at_unix_ms: 0,
        note: String::new(),
    };
    let err = intersect_ceilings(&upper, &lower).unwrap_err();
    assert_eq!(err.detail, "policy_ceiling_conflict");
}

#[test]
fn retention_cleanup_protects_terminal_rejected_and_named_ops_and_enforces_tenant_scope() {
    // Upper bound validation on audit_retention_ms (kills M14).
    let over_cfg = RetentionGovernanceConfig {
        audit_retention_ms: u64::MAX,
        ..RetentionGovernanceConfig::default()
    };
    assert!(over_cfg.validate().is_err());

    let env = TestEnv::new("r1-ret-protect");
    let daemon = RunningDaemon::start(env.base_config(true)).unwrap();
    let addr = daemon.addr();

    // Register a ceiling for tenant-a (protected audit).
    let reg = post_json(
        addr,
        "/admin/v1/policy-ceilings",
        Some(&env.admin_token),
        json!({"tenant_id": "tenant-a", "scope": "tenant", "ceiling_id": "t-a-ceil", "note": "", "policy": sample_policy_json(600, 900, 10)}),
    );
    assert_eq!(reg.status, 200);

    // Create a migration for tenant-a, trigger a Rejected validate (exceeds ceiling), then abort it (terminal).
    let (v_a, mig_a) = create_and_validate_migration(
        addr,
        &env.token_a,
        "ret-prot-a",
        sample_policy_json(601, 900, 10),
    );
    assert_eq!(v_a.status, 422);
    let abort_a = post_json(
        addr,
        &format!("/v1/migrations/{mig_a}/abort"),
        Some(&env.token_a),
        envelope(Some("task-ret-prot-a"), Some(&mig_a), Some("abort-ret-prot-a"), json!({})),
    );
    assert_eq!(abort_a.status, 200, "abort: {}", abort_a.body);

    // Create a migration for tenant-b and abort it so it ALSO has expired terminal
    // non-protected audits (ensuring M20 tenant_scope removal is strictly caught).
    let (v_b, mig_b) = create_and_validate_migration(
        addr,
        &env.token_b,
        "ret-prot-b",
        sample_policy_json(600, 900, 10),
    );
    assert_eq!(v_b.status, 200);
    let abort_b = post_json(
        addr,
        &format!("/v1/migrations/{mig_b}/abort"),
        Some(&env.token_b),
        envelope(Some("task-ret-prot-b"), Some(&mig_b), Some("abort-ret-prot-b"), json!({})),
    );
    assert_eq!(abort_b.status, 200, "abort_b: {}", abort_b.body);

    // Advance 200 days.
    env.clock.fetch_add(200 * 24 * 60 * 60 * 1000, Ordering::SeqCst);

    // dry_run must NOT mutate state (kills M22).
    let before_bytes = std::fs::read(env.data_path()).unwrap();
    let dry = post_json(
        addr,
        "/admin/v1/retention/cleanup",
        Some(&env.admin_token),
        json!({
            "tenant_id": "tenant-a",
            "config": {
                "idempotency_retention_ms": 86_400_000u64,
                "audit_retention_ms": 86_400_000u64,
                "event_retention_ms": 86_400_000u64,
                "alert_retention_ms": 86_400_000u64,
                "dry_run": true
            }
        }),
    );
    assert_eq!(dry.status, 200);
    assert_eq!(std::fs::read(env.data_path()).unwrap(), before_bytes);

    // Real tenant-a scoped cleanup.
    let audit_b_before = http_raw(addr, "GET", "/v1/audit", Some(&env.token_b), &[]).json();
    let run_a = post_json(
        addr,
        "/admin/v1/retention/cleanup",
        Some(&env.admin_token),
        json!({
            "tenant_id": "tenant-a",
            "config": {
                "idempotency_retention_ms": 86_400_000u64,
                "audit_retention_ms": 86_400_000u64,
                "event_retention_ms": 86_400_000u64,
                "alert_retention_ms": 86_400_000u64,
                "dry_run": false
            }
        }),
    );
    assert_eq!(run_a.status, 200, "run_a: {}", run_a.body);
    assert!(run_a.json()["removed"]["audits"].as_u64().unwrap() > 0);
    assert!(run_a.json()["by_tenant"]["tenant-a"]["audits"].as_u64().unwrap() > 0);
    assert!(run_a.json()["by_tenant"].get("tenant-b").is_none());

    // Tenant-a: Rejected audit (kills M6a), abort & policy_ceiling_register (kills M6b) MUST remain.
    let audit_a = http_raw(addr, "GET", "/v1/audit", Some(&env.token_a), &[]).json();
    let entries_a = audit_a["audit"].as_array().unwrap();
    assert!(
        entries_a
            .iter()
            .any(|e| e["outcome"].as_str().is_some_and(|s| s.starts_with("rejected:"))),
        "Rejected audit must be kept"
    );
    assert!(entries_a.iter().any(|e| e["operation"] == "abort"), "abort audit must be kept");
    assert!(entries_a.iter().any(|e| e["operation"] == "policy_ceiling_register"), "ceiling audit must be kept");

    // Tenant-b MUST be completely untouched (kills M20).
    let audit_b_after = http_raw(addr, "GET", "/v1/audit", Some(&env.token_b), &[]).json();
    assert_eq!(
        audit_b_before["audit"].as_array().unwrap().len(),
        audit_b_after["audit"].as_array().unwrap().len()
    );
}

#[test]
fn profile_matrix_cross_check_strict_rules_and_admission_status() {
    let matrix = ProfileMatrix::from_path(&repo_deploy_path("profile-matrix.json")).unwrap();
    let mut verified_blocked = matrix.clone();
    verified_blocked.profiles[0].capabilities.freeze_capability_evidence.status =
        EvidenceStatus::Verified;
    verified_blocked.profiles[0].capabilities.freeze_capability_evidence.reference =
        Some("docs/e4-spike-freeze-evidence.md".to_owned());
    verified_blocked.profiles[0].capabilities.freeze_capability_evidence.sha256_digest =
        Some(sha256_tag("e4-ev"));
    verified_blocked.profiles[0]
        .capabilities
        .freeze_capability_evidence
        .terminal_wait_and_kill_verified = true;
    verified_blocked.profiles[0]
        .capabilities
        .freeze_capability_evidence
        .process_tree_stop_verified = true;
    // admission_status is still BlockedPendingEvidence -> must fail on validate_for_admission.
    assert_eq!(
        verified_blocked.validate_for_admission("opencode-v1").unwrap_err().code,
        "profile_not_admitted"
    );

    let mut bad = matrix.clone();
    bad.profiles[0].user = "Root".to_owned();
    assert_eq!(bad.validate().unwrap_err().code, "root_user_denied");

    let mut bad = matrix.clone();
    bad.profiles[0].protocol_version = "banana".to_owned();
    assert_eq!(bad.validate().unwrap_err().code, "invalid_protocol_version");

    let mut bad = matrix.clone();
    bad.profiles[0].egress_whitelist = vec!["*:*".to_owned()];
    assert_eq!(bad.validate().unwrap_err().code, "invalid_egress_whitelist");

    let mut bad = matrix.clone();
    bad.profiles[0].secret_injection_scope.doc_ref = "docs/2400".to_owned();
    assert_eq!(bad.validate().unwrap_err().code, "missing_secret_doc_ref");

    let mut bad = matrix.clone();
    bad.profiles[0].secret_injection_scope.allowed_secret_namespaces = vec!["*".to_owned()];
    assert_eq!(bad.validate().unwrap_err().code, "invalid_secret_namespaces");

    let mut bad = matrix.clone();
    bad.profiles[0].directories.workspace = "/work/state/ws".to_owned();
    assert_eq!(bad.validate().unwrap_err().code, "nested_profile_directory");

    // ---- r2 Minor-R2-6 (Rust half of the parity): byte-exact ids/digests and the
    // u64 bound on protocol_version. The Python gate now rejects the same inputs.
    let good_digest = format!("sha256:{}", "a".repeat(64));
    let mut bad = matrix.clone();
    bad.profiles[0].image_digest = format!("{good_digest}\n");
    assert_eq!(bad.validate().unwrap_err().code, "invalid_image_digest");
    let mut bad = matrix.clone();
    bad.profiles[0].profile_id = "opencode-v1\n".to_owned();
    assert_eq!(bad.validate().unwrap_err().code, "invalid_profile_id");
    let mut bad = matrix.clone();
    bad.profiles[0].protocol_version = "18446744073709551616".to_owned();
    assert_eq!(bad.validate().unwrap_err().code, "invalid_protocol_version");
    let mut bad = matrix.clone();
    bad.profiles[0].protocol_version = "9".repeat(32);
    assert_eq!(bad.validate().unwrap_err().code, "invalid_protocol_version");
    let mut ok = matrix.clone();
    ok.profiles[0].protocol_version = "18446744073709551615".to_owned();
    ok.validate().expect("u64::MAX protocol_version accepted");
    let mut ok = matrix.clone();
    ok.profiles[0].protocol_version = format!("{}7", "0".repeat(40));
    ok.validate().expect("leading zeros are parsed like Rust parse::<u64>");

    // ---- r2 Minor-R2-7: root is decided on the account before the first colon.
    for user in ["root:root", "root:0", "root:x", "ROOT:wheel", "Root:root", "root:wheel", "0:0", "00:wheel", "ROOT"] {
        let mut bad = matrix.clone();
        bad.profiles[0].user = user.to_owned();
        assert_eq!(bad.validate().unwrap_err().code, "root_user_denied", "user {user:?}");
    }
    // ...and the user grammar itself rejects every non `name[:group]` spelling. The
    // whitespace / format-character forms would otherwise be ACCEPTED outright.
    for user in [
        " root:wheel",
        "root :wheel",
        "root\t:wheel",
        "root\n",
        "evoremote ",
        "root\u{200b}",
        "root\u{0}",
        "root:",
        "root:root:root",
        ":wheel",
        "user@host",
        "evoremote: ",
    ] {
        let mut bad = matrix.clone();
        bad.profiles[0].user = user.to_owned();
        assert_eq!(bad.validate().unwrap_err().code, "invalid_user", "user {user:?}");
    }
    let mut bad = matrix.clone();
    bad.profiles[0].user = "a".repeat(33);
    assert_eq!(bad.validate().unwrap_err().code, "invalid_user");
    for user in ["evoremote", "evoremote:evoremote", "1000:1000", "root0", "sudo", "0root", "r0ot", "wheel:root", "_svc"] {
        let mut ok = matrix.clone();
        ok.profiles[0].user = user.to_owned();
        ok.validate().unwrap_or_else(|e| panic!("user {user:?} must be accepted: {}", e.code));
    }

    // ---- r2 Minor-R2-7: glob variants in allowed_secret_namespaces.
    for ns in ["evoremote/*", "evoremote/provider/opencode/*", "**", "*.*", "*/*", "*evoremote", "evoremote/?", "evoremote/[a]", "evoremote\\x"] {
        let mut bad = matrix.clone();
        bad.profiles[0].secret_injection_scope.allowed_secret_namespaces = vec!["evoremote/provider/opencode".to_owned(), ns.to_owned()];
        assert_eq!(bad.validate().unwrap_err().code, "invalid_secret_namespaces", "namespace {ns:?}");
    }

    // ---- r2 Minor-R2-7: egress host syntax (ASCII hostname or canonical IPv4).
    for entry in [
        "user@host:443",
        "host..:443",
        "-host:443",
        "host-:443",
        ".host:443",
        "host.:443",
        "host_:443",
        "api?.com:443",
        "127.1:443",
        "0177.0.0.1:443",
        "0x7f.0.0.1:443",
        "2130706433:443",
        "01.2.3.4:443",
        "10.0.0.256:443",
        "host:443?",
        "host:443,other:443",
        "münchen.de:443",
        "host:0",
        "host:65536",
    ] {
        let mut bad = matrix.clone();
        bad.profiles[0].egress_whitelist = vec![entry.to_owned()];
        assert_eq!(bad.validate().unwrap_err().code, "invalid_egress_whitelist", "entry {entry:?}");
    }
    for entry in ["api.openai.com:443", "10.0.0.1:443", "h:1", "HOST.Example.COM:443", "host:65535", "host:000443"] {
        let mut ok = matrix.clone();
        ok.profiles[0].egress_whitelist = vec![entry.to_owned()];
        ok.validate().unwrap_or_else(|e| panic!("egress {entry:?} must be accepted: {}", e.code));
    }

    // ---- r2 Minor-R2-6 (Rust half): hostile files fail with a structured code.
    let deep = format!(
        r#"{{"schema_version": 1, "profiles": {}{}{}"#,
        "[".repeat(100_000),
        "]".repeat(100_000),
        "}"
    );
    assert_eq!(ProfileMatrix::from_json_str(&deep).unwrap_err().code, "malformed_profile_matrix");
    assert_eq!(
        ProfileMatrix::from_json_str(r#"{"schema_version": 1, "schema_version": 2, "profiles": []}"#)
            .unwrap_err()
            .code,
        "malformed_profile_matrix"
    );
    let dir = unique_dir("xcheck-hostile");
    let invalid_utf8 = dir.join("matrix.json");
    std::fs::write(&invalid_utf8, [0xff, 0xfe, b'{']).unwrap();
    assert_eq!(ProfileMatrix::from_path(&invalid_utf8).unwrap_err().code, "profile_matrix_read_failed");
    let upgrade_bad = dir.join("upgrade.json");
    std::fs::write(&upgrade_bad, [0xff, 0xfe, b'{']).unwrap();
    assert_eq!(UpgradeRollbackChecklist::from_path(&upgrade_bad).unwrap_err().code, "upgrade_rollback_read_failed");
    let missing = dir.join("missing.json");
    assert_eq!(ProfileMatrix::from_path(&missing).unwrap_err().code, "profile_matrix_read_failed");
    let _ = std::fs::remove_dir_all(&dir);
}
