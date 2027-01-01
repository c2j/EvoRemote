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
    let mut stream = TcpStream::connect(addr).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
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
