//! Integration tests for Fifth-Echelon Line 2 M2 Controller hardening:
//! 1. Pending approval queue listing (filterable by attempt, cross-tenant isolated)
//!    and next-day batch answer route (per-item independent validation, partial
//!    failure reporting, per-item idempotent replay, batch size bound).
//! 2. Server-side policy ceiling intersection (docs/17 A2): fail-closed rejection
//!    of package relaxation with audit, legitimate tightening, silent ceiling
//!    intersection enforced at `issue_grant`, and task-ceiling conflict rejection.
//! 3. `ApprovalDomain::cleanup_idempotency` / `release_idempotency` 30-day retention
//!    wiring in `execution.rs`: respects both age and terminal state.
//! 4. Persistence-failure next-day visible alert queue (`GET /v1/alerts`,
//!    `POST /v1/alerts/{id}/ack`) and out-of-band `failure-audit.jsonl` channel
//!    (survives reopen; real Linux ENOSPC remains pending Mars verification).

use evoremote_controller::approval::{
    parse_bounded_policy, CeilingScope, POLICY_DIGEST_RETENTION_MS,
};
use evoremote_controller::daemon::{DaemonConfig, RunningDaemon};
use evoremote_controller::execution::Authority;
use evoremote_controller::session_portability::sha256_hex;
use evoremote_protocol::e2::*;
use evoremote_protocol::{TenantId, WireError};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const POLICY_VERSION: u64 = 7;
const IMAGE_DIGEST_SEED: &str = "evoremote-m2-hardening-image-v1";
const EGRESS_PROFILE_ID: &str = "opencode-v1-m1-isolated";
const EGRESS_POLICY_DIGEST: &str =
    "sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871";

static DIR_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn id<T: TryFrom<String, Error = WireError>>(value: &str) -> T {
    T::try_from(value.to_owned()).unwrap_or_else(|error| panic!("invalid id {value}: {error}"))
}

fn digest(label: &str) -> String {
    format!("sha256:{}", sha256_hex(label.as_bytes()))
}

fn image_digest() -> String {
    digest(IMAGE_DIGEST_SEED)
}

fn proof(label: &str) -> String {
    digest(&format!("stop-proof:{label}"))
}

struct TestEnv {
    dir: PathBuf,
    clock: Arc<AtomicU64>,
    tenant: TenantId,
    token: String,
    pairing_token: String,
}

impl TestEnv {
    fn new(label: &str) -> Self {
        let serial = DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "evoremote-m2-{label}-{}-{serial}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Self {
            dir,
            clock: Arc::new(AtomicU64::new(1_700_000_000_000)),
            tenant: id("tenant-a"),
            token: "device-token-a".to_owned(),
            pairing_token: "pairing-token-a".to_owned(),
        }
    }

    fn data_path(&self) -> PathBuf {
        self.dir.join("authority.json")
    }

    fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn advance(&self, ms: u64) -> u64 {
        self.clock.fetch_add(ms, Ordering::SeqCst) + ms
    }

    fn config(&self) -> DaemonConfig {
        let mut config = DaemonConfig::loopback(self.data_path());
        config.add_device_token(
            &self.token,
            self.tenant.clone(),
            id("device-a"),
            id("user-a"),
        );
        config.add_device_token(
            "device-token-b",
            id("tenant-b"),
            id("device-b"),
            id("user-b"),
        );
        config.add_pairing_token(&self.pairing_token, self.tenant.clone());
        let clock = self.clock.clone();
        config.with_clock(Box::new(move || clock.load(Ordering::SeqCst)))
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Debug)]
struct Resp {
    status: u16,
    body: String,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|err| panic!("response not json ({}): {err}: {}", self.status, self.body))
    }
}

fn http(addr: SocketAddr, method: &str, target: &str, token: Option<&str>, body: &[u8]) -> Resp {
    let mut stream = TcpStream::connect(addr).expect("connect daemon");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw);
    let (head, rest) = text.split_once("\r\n\r\n").expect("http response framing");
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let mut headers = HashMap::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.contains("chunked"))
    {
        let mut out = String::new();
        let mut rem = rest;
        loop {
            let Some((len_str, after)) = rem.split_once("\r\n") else {
                break;
            };
            let len = usize::from_str_radix(len_str.trim(), 16).unwrap_or(0);
            if len == 0 {
                break;
            }
            out.push_str(&after[..len]);
            rem = &after[len + 2..];
        }
        out
    } else {
        rest.to_owned()
    };
    Resp { status, body }
}

fn post_json(addr: SocketAddr, target: &str, token: &str, body: Value) -> Resp {
    let bytes = serde_json::to_vec(&body).unwrap();
    http(addr, "POST", target, Some(token), &bytes)
}

fn sample_approval_policy() -> Value {
    json!({
        "schema_version": 1,
        "default_decision": "require_approval",
        "tools": [
            {"tool_class": "terminal", "logical_path_prefix": null, "decision": "pre_grantable"},
            {"tool_class": "browser", "logical_path_prefix": null, "decision": "requires_approval"},
            {"tool_class": "network", "logical_path_prefix": null, "decision": "denied"}
        ],
        "network": {
            "egress_profile_id": EGRESS_PROFILE_ID,
            "egress_policy_digest": EGRESS_POLICY_DIGEST
        },
        "grant_policy": {"max_ttl_seconds": 3600},
        "resources": {"max_wall_clock_seconds": 3600, "max_tool_calls": 100}
    })
}

fn sample_package(capture: &str, policy: Value) -> Value {
    let workspace_digest = digest(&format!("workspace-{capture}"));
    let provider_digest = digest(&format!("provider-{capture}"));
    let events_digest = digest(&format!("events-{capture}"));
    let policy_digest = evoremote_controller::approval::policy_digest(
        &parse_bounded_policy(&serde_json::to_vec(&policy).unwrap()).unwrap(),
    )
    .unwrap();
    json!({
        "schema_version": 1,
        "capture_id": capture,
        "manifest": {
            "authority": AUTHORITY_MANIFEST,
            "digest": digest(&format!("manifest-{capture}")),
            "capture_id": capture,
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
            "digest": digest(&format!("task-state-{capture}"))
        },
        "provider_state": {
            "authority": AUTHORITY_PROVIDER_STATE,
            "capture_id": capture,
            "digest": provider_digest
        },
        "workspace": {
            "authority": AUTHORITY_WORKSPACE,
            "capture_id": capture,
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
            "capture_id": capture,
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
    })
}

fn envelope(task_id: Option<&str>, migration_id: Option<&str>, key: Option<&str>, body: Value) -> Value {
    let serial = DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
    json!({
        "protocol_version": 1,
        "request_id": format!("req-{serial}"),
        "task_id": task_id,
        "migration_id": migration_id,
        "idempotency_key": key,
        "body": body,
    })
}

fn create_and_validate(
    addr: SocketAddr,
    token: &str,
    prefix: &str,
    policy: Value,
) -> (Resp, Value) {
    let task_id = format!("{prefix}-task");
    let migration_id = format!("{prefix}-mig");
    let create = post_json(
        addr,
        "/v1/migrations",
        token,
        envelope(
            Some(&task_id),
            Some(&migration_id),
            Some(&format!("{prefix}-create")),
            json!({
                "task_id": task_id,
                "execution_id": format!("{prefix}-exec"),
                "migration_id": migration_id,
                "source_runner_id": format!("{prefix}-source"),
                "source_attempt_id": format!("{prefix}-src-attempt"),
                "source_epoch": 1,
                "target_runner_id": format!("{prefix}-target"),
                "target_attempt_id": format!("{prefix}-tgt-attempt"),
                "platform_instance_id": "plat-1",
                "image_digest": image_digest(),
                "policy_version": POLICY_VERSION
            }),
        ),
    );
    assert_eq!(create.status, 200, "create: {}", create.body);

    let pkg = sample_package(prefix, policy);
    let pkg_bytes = serde_json::to_vec(&pkg).unwrap();
    let pkg_digest = format!("sha256:{}", sha256_hex(&pkg_bytes));
    let upload = post_json(
        addr,
        &format!("/v1/migrations/{migration_id}/uploads"),
        token,
        envelope(
            None,
            Some(&migration_id),
            Some(&format!("{prefix}-upload")),
            json!({
                "manifest_digest": pkg_digest,
                "total_size": pkg_bytes.len(),
            }),
        ),
    );
    assert_eq!(upload.status, 200, "upload: {}", upload.body);
    let upload_id = upload.json()["upload_id"].as_str().unwrap().to_owned();
    let chunk = http(
        addr,
        "PUT",
        &format!("/v1/migrations/{migration_id}/uploads/{upload_id}/chunks/0"),
        Some(token),
        &pkg_bytes,
    );
    assert_eq!(chunk.status, 200, "chunk: {}", chunk.body);
    let complete = post_json(
        addr,
        &format!("/v1/migrations/{migration_id}/uploads/{upload_id}/complete"),
        token,
        envelope(
            None,
            Some(&migration_id),
            Some(&format!("{prefix}-complete")),
            json!({}),
        ),
    );
    assert_eq!(complete.status, 200, "complete: {}", complete.body);

    let validate = post_json(
        addr,
        &format!("/v1/migrations/{migration_id}/validate"),
        token,
        envelope(
            None,
            Some(&migration_id),
            Some(&format!("{prefix}-validate")),
            json!({}),
        ),
    );
    (validate, pkg)
}

fn commit_ready(addr: SocketAddr, token: &str, pairing_token: &str, prefix: &str, validate_json: &Value, pkg_digest: &str) -> (String, u64) {
    let migration_id = format!("{prefix}-mig");
    let grant = post_json(
        addr,
        &format!("/v1/migrations/{migration_id}/grant"),
        token,
        envelope(
            None,
            Some(&migration_id),
            Some(&format!("{prefix}-grant")),
            json!({
                "scope": [{"tool_class": "terminal", "logical_path_prefix": null}],
                "ttl_seconds": 3600
            }),
        ),
    );
    assert_eq!(grant.status, 200, "grant: {}", grant.body);
    let grant_json = grant.json();
    let grant_id = grant_json["grant"]["grant_id"].as_str().unwrap().to_owned();
    let grant_version = grant_json["grant"]["grant_version"].as_u64().unwrap();

    let source_release = post_json(
        addr,
        &format!("/v1/migrations/{migration_id}/source-release"),
        token,
        envelope(
            None,
            Some(&migration_id),
            Some(&format!("{prefix}-release")),
            json!({
                "source_runner_id": format!("{prefix}-source"),
                "source_epoch": 1,
                "manifest_digest": pkg_digest,
                "stop_proof_digest": proof(prefix),
            }),
        ),
    );
    assert_eq!(source_release.status, 200, "source-release: {}", source_release.body);

    let reg = post_json(
        addr,
        "/internal/runners/register",
        pairing_token,
        json!({
            "runner_id": format!("{prefix}-target"),
        }),
    );
    assert_eq!(reg.status, 200, "register runner: {}", reg.body);
    let reg_json = reg.json();
    let target_token = reg_json["runner_credential"]
        .as_str()
        .or_else(|| reg_json["runner_credential"]["token"].as_str())
        .or_else(|| reg_json["token"].as_str())
        .unwrap_or_else(|| panic!("no runner token in {}", reg.body))
        .to_owned();

    let commit = post_json(
        addr,
        &format!("/v1/migrations/{migration_id}/commit"),
        token,
        envelope(
            None,
            Some(&migration_id),
            Some(&format!("{prefix}-commit")),
            json!({
                "ready_credential": validate_json["ready_credential"],
                "grant_id": grant_id,
                "grant_version": grant_version,
            }),
        ),
    );
    assert_eq!(commit.status, 200, "commit: {}", commit.body);
    (target_token, grant_version)
}

fn create_approval_via_runner(
    addr: SocketAddr,
    target_token: &str,
    prefix: &str,
    approval_id: &str,
    attempt_id: &str,
    grant_version: u64,
    expires_at_unix_ms: u64,
    idempotency_key: &str,
) -> Resp {
    post_json(
        addr,
        &format!("/internal/runners/{prefix}-target/approvals"),
        target_token,
        json!({
            "approval_id": approval_id,
            "task_id": format!("{prefix}-task"),
            "attempt_id": attempt_id,
            "execution_epoch": 2,
            "grant_version": grant_version,
            "idempotency_key": idempotency_key,
            "scope": {"tool_class": "browser", "logical_path_prefix": null},
            "description": format!("approval {approval_id}"),
            "options": [
                {"option_id": "allow_once", "label": "Allow once", "kind": "allow_once"},
                {"option_id": "reject_once", "label": "Reject", "kind": "reject_once"}
            ],
            "expires_at_unix_ms": expires_at_unix_ms,
        }),
    )
}

#[test]
fn pending_approval_queue_query_filters_by_attempt_and_isolates_tenants() {
    let env = TestEnv::new("queue-query");
    let daemon = RunningDaemon::start(env.config()).unwrap();
    let addr = daemon.addr();
    let prefix = "q1";
    let (validate, pkg) = create_and_validate(addr, &env.token, prefix, sample_approval_policy());
    assert_eq!(validate.status, 200, "validate: {}", validate.body);
    let pkg_digest = format!("sha256:{}", sha256_hex(&serde_json::to_vec(&pkg).unwrap()));
    let (target_token, grant_version) = commit_ready(addr, &env.token, &env.pairing_token, prefix, &validate.json(), &pkg_digest);
    let task_id = format!("{prefix}-task");
    let expires = env.now() + 600_000;

    let a1 = create_approval_via_runner(
        addr,
        &target_token,
        prefix,
        "q1-ap-1",
        "q1-tgt-attempt",
        grant_version,
        expires,
        "q1-ap-k1",
    );
    assert_eq!(a1.status, 200, "approval 1: {}", a1.body);
    let a2 = create_approval_via_runner(
        addr,
        &target_token,
        prefix,
        "q1-ap-2",
        "q1-tgt-attempt",
        grant_version,
        expires,
        "q1-ap-k2",
    );
    assert_eq!(a2.status, 200, "approval 2: {}", a2.body);

    // Cross-tenant query is rejected with 404 (no existence oracle).
    let cross = http(
        addr,
        "GET",
        &format!("/v1/tasks/{task_id}/approvals"),
        Some("device-token-b"),
        &[],
    );
    assert_eq!(cross.status, 404, "cross-tenant: {}", cross.body);
    assert_eq!(cross.json()["code"], "task_not_found");

    // Same-tenant unfiltered query returns both pending approvals.
    let all = http(
        addr,
        "GET",
        &format!("/v1/tasks/{task_id}/approvals"),
        Some(&env.token),
        &[],
    );
    assert_eq!(all.status, 200, "list all: {}", all.body);
    assert_eq!(all.json()["count"], 2);
    let all_json = all.json();
    let ids: Vec<&str> = all_json["pending"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["approval_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["q1-ap-1", "q1-ap-2"]);

    // Filtering by matching attempt returns both; non-matching returns 0.
    let filtered = http(
        addr,
        "GET",
        &format!("/v1/tasks/{task_id}/approvals?attempt_id=q1-tgt-attempt"),
        Some(&env.token),
        &[],
    );
    assert_eq!(filtered.status, 200);
    assert_eq!(filtered.json()["count"], 2);

    let other = http(
        addr,
        "GET",
        &format!("/v1/tasks/{task_id}/approvals?attempt_id=nonexistent-attempt"),
        Some(&env.token),
        &[],
    );
    assert_eq!(other.status, 200);
    assert_eq!(other.json()["count"], 0);

    // Answering one removes it from the pending list.
    let answer = post_json(
        addr,
        &format!("/v1/tasks/{task_id}/approvals/q1-ap-1/answer"),
        &env.token,
        envelope(
            Some(&task_id),
            None,
            Some("q1-ans-1"),
            json!({
                "option_id": "allow_once",
                "execution_epoch": 2,
                "attempt_id": "q1-tgt-attempt",
                "grant_version": grant_version,
            }),
        ),
    );
    assert_eq!(answer.status, 200, "answer: {}", answer.body);

    let after = http(
        addr,
        "GET",
        &format!("/v1/tasks/{task_id}/approvals"),
        Some(&env.token),
        &[],
    );
    assert_eq!(after.status, 200);
    assert_eq!(after.json()["count"], 1);
    assert_eq!(after.json()["pending"][0]["approval_id"], "q1-ap-2");
}

#[test]
fn batch_answer_approvals_validates_per_item_reports_partial_failures_and_replays() {
    let env = TestEnv::new("batch-answer");
    let daemon = RunningDaemon::start(env.config()).unwrap();
    let addr = daemon.addr();
    let prefix = "b1";
    let (validate, pkg) = create_and_validate(addr, &env.token, prefix, sample_approval_policy());
    assert_eq!(validate.status, 200);
    let pkg_digest = format!("sha256:{}", sha256_hex(&serde_json::to_vec(&pkg).unwrap()));
    let (target_token, grant_version) = commit_ready(addr, &env.token, &env.pairing_token, prefix, &validate.json(), &pkg_digest);
    let task_id = format!("{prefix}-task");
    let expires = env.now() + 600_000;

    for i in 1..=4 {
        let resp = create_approval_via_runner(
            addr,
            &target_token,
            prefix,
            &format!("b1-ap-{i}"),
            "b1-tgt-attempt",
            grant_version,
            expires,
            &format!("b1-ap-k{i}"),
        );
        assert_eq!(resp.status, 200, "create ap {i}: {}", resp.body);
    }

    let batch_body = json!({
        "answers": [
            {
                "approval_id": "b1-ap-1",
                "option_id": "allow_once",
                "execution_epoch": 2,
                "attempt_id": "b1-tgt-attempt",
                "grant_version": grant_version,
                "idempotency_key": "batch-k1"
            },
            {
                "approval_id": "b1-ap-2",
                "option_id": "allow_once",
                "execution_epoch": 1, // stale epoch
                "attempt_id": "b1-tgt-attempt",
                "grant_version": grant_version,
                "idempotency_key": "batch-k2"
            },
            {
                "approval_id": "b1-ap-3",
                "option_id": "unknown_option",
                "execution_epoch": 2,
                "attempt_id": "b1-tgt-attempt",
                "grant_version": grant_version,
                "idempotency_key": "batch-k3"
            },
            {
                "approval_id": "b1-ap-4",
                "option_id": "reject_once",
                "execution_epoch": 2,
                "attempt_id": "b1-tgt-attempt",
                "grant_version": grant_version,
                "idempotency_key": "batch-k4"
            }
        ]
    });

    // Cross-tenant batch answer is rejected.
    let cross = post_json(
        addr,
        &format!("/v1/tasks/{task_id}/approvals/batch-answer"),
        "device-token-b",
        envelope(Some(&task_id), None, None, batch_body.clone()),
    );
    assert_eq!(cross.status, 404);

    // Same-tenant batch commits valid items and reports failures per item.
    let batch = post_json(
        addr,
        &format!("/v1/tasks/{task_id}/approvals/batch-answer"),
        &env.token,
        envelope(Some(&task_id), None, None, batch_body.clone()),
    );
    assert_eq!(batch.status, 200, "batch: {}", batch.body);
    let parsed = batch.json();
    assert_eq!(parsed["total"], 4);
    assert_eq!(parsed["succeeded"], 2);
    assert_eq!(parsed["failed"], 2);
    let results = parsed["results"].as_array().unwrap();
    assert_eq!(results[0]["ok"], true);
    assert_eq!(results[0]["approval_id"], "b1-ap-1");
    assert_eq!(results[1]["ok"], false);
    assert_eq!(results[1]["approval_id"], "b1-ap-2");
    assert_eq!(results[2]["ok"], false);
    assert_eq!(results[2]["approval_id"], "b1-ap-3");
    assert_eq!(results[3]["ok"], true);
    assert_eq!(results[3]["approval_id"], "b1-ap-4");

    // Failed items remain pending; succeeded items are no longer pending.
    let remaining = http(
        addr,
        "GET",
        &format!("/v1/tasks/{task_id}/approvals"),
        Some(&env.token),
        &[],
    );
    let rem_json = remaining.json();
    let rem_ids: Vec<&str> = rem_json["pending"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["approval_id"].as_str().unwrap())
        .collect();
    assert_eq!(rem_ids, vec!["b1-ap-2", "b1-ap-3"]);

    // Exact replay returns the same per-item outcomes idempotently.
    let replay = post_json(
        addr,
        &format!("/v1/tasks/{task_id}/approvals/batch-answer"),
        &env.token,
        envelope(Some(&task_id), None, None, batch_body),
    );
    assert_eq!(replay.status, 200);
    let r = replay.json();
    assert_eq!(r["succeeded"], 2);
    assert_eq!(r["failed"], 2);
    assert_eq!(r["results"][0]["ok"], true);
    assert_eq!(r["results"][1]["ok"], false);
    assert_eq!(r["results"][2]["ok"], false);
    assert_eq!(r["results"][3]["ok"], true);

    // Oversized batch is rejected before evaluating any item.
    let oversized_items: Vec<Value> = (0..=MAX_BATCH_APPROVAL_ANSWERS)
        .map(|i| {
            json!({
                "approval_id": "b1-ap-2",
                "option_id": "allow_once",
                "execution_epoch": 2,
                "attempt_id": "b1-tgt-attempt",
                "grant_version": 0,
                "idempotency_key": format!("over-{i}")
            })
        })
        .collect();
    let over = post_json(
        addr,
        &format!("/v1/tasks/{task_id}/approvals/batch-answer"),
        &env.token,
        envelope(Some(&task_id), None, None, json!({"answers": oversized_items})),
    );
    assert_eq!(over.status, 400, "oversized: {}", over.body);
    assert_eq!(over.json()["code"], "batch_too_large");
}

#[test]
fn server_policy_ceiling_rejects_relaxation_allows_tightening_and_enforces_effective_grant() {
    let env = TestEnv::new("policy-ceiling");
    // Pre-register a tenant ceiling that denies `terminal`.
    {
        let mut authority = Authority::open_with_clock(
            env.data_path(),
            Box::new({
                let c = env.clock.clone();
                move || c.load(Ordering::SeqCst)
            }),
        )
        .unwrap();
        let mut deny_terminal_json = sample_approval_policy();
        deny_terminal_json["tools"][0]["decision"] = json!("denied");
        let deny_terminal =
            parse_bounded_policy(&serde_json::to_vec(&deny_terminal_json).unwrap()).unwrap();
        authority
            .register_policy_ceiling(
                &env.tenant,
                CeilingScope::Tenant,
                deny_terminal,
                "org-deny-terminal",
                "block terminal",
            )
            .expect("register tenant ceiling");

        // A relaxing task-scope ceiling under the tenant ceiling is rejected and audited.
        let relaxing_task =
            parse_bounded_policy(&serde_json::to_vec(&sample_approval_policy()).unwrap()).unwrap();
        let err = authority
            .register_policy_ceiling(
                &env.tenant,
                CeilingScope::Task(id("c1-task")),
                relaxing_task,
                "task-relax",
                "must fail",
            )
            .unwrap_err();
        assert_eq!(err.code, "policy_ceiling_conflict");
    }

    let daemon = RunningDaemon::start(env.config()).unwrap();
    let addr = daemon.addr();
    // Package declaring `terminal: pre_grantable` relaxes tenant ceiling -> rejected & audited.
    let (rejected, _) = create_and_validate(addr, &env.token, "c1", sample_approval_policy());
    assert_eq!(rejected.status, 422, "ceiling reject: {}", rejected.body);
    assert!(
        rejected.body.contains("policy_ceiling_violation"),
        "body: {}",
        rejected.body
    );
    let audit = http(addr, "GET", "/v1/audit", Some(&env.token), &[]);
    assert_eq!(audit.status, 200);
    assert!(
        audit.body.contains("policy_ceiling_violation")
            && audit.body.contains("policy_ceiling_register"),
        "audit missing ceiling records: {}",
        audit.body
    );
    drop(daemon);

    // Replace tenant ceiling with one that allows `terminal: pre_grantable`
    // but caps `grant_policy.max_ttl_seconds` at 900 and denies `fs_write:secret/`.
    {
        let mut authority = Authority::open_with_clock(
            env.data_path(),
            Box::new({
                let c = env.clock.clone();
                move || c.load(Ordering::SeqCst)
            }),
        )
        .unwrap();
        let mut cap_json = sample_approval_policy();
        cap_json["grant_policy"]["max_ttl_seconds"] = json!(900);
        cap_json["tools"].as_array_mut().unwrap().push(json!({
            "tool_class": "fs_write",
            "logical_path_prefix": "secret/",
            "decision": "denied"
        }));
        let cap_policy = parse_bounded_policy(&serde_json::to_vec(&cap_json).unwrap()).unwrap();
        authority
            .register_policy_ceiling(
                &env.tenant,
                CeilingScope::Tenant,
                cap_policy,
                "org-ttl-900",
                "cap ttl and deny secret writes",
            )
            .expect("replace tenant ceiling");
    }

    // Explicit opt-in IntersectMin preserves legacy min-intersection behavior.
    let daemon = RunningDaemon::start(
        env.config()
            .with_numeric_cap_mode(evoremote_controller::approval::NumericCapMode::IntersectMin),
    )
    .unwrap();
    let addr = daemon.addr();
    // Package is silent on fs_write:secret/ and declares max_ttl_seconds=3600;
    // validate succeeds with ceiling intersection recorded.
    let (accepted, _) = create_and_validate(addr, &env.token, "c2", sample_approval_policy());
    assert_eq!(accepted.status, 200, "ceiling intersect: {}", accepted.body);
    assert_eq!(accepted.json()["policy_ceiling"]["applied"], true);
    let tightened = accepted.json()["policy_ceiling"]["tightened_by"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        tightened
            .iter()
            .any(|v| v.as_str() == Some("grant_policy.max_ttl_seconds=900")),
        "tightened_by: {tightened:?}"
    );
    assert!(
        tightened
            .iter()
            .any(|v| v.as_str() == Some("fs_write:secret/=denied")),
        "tightened_by: {tightened:?}"
    );

    // Grant issuance MUST enforce the effective ceiling TTL (900), not declared (3600).
    let grant_too_long = post_json(
        addr,
        "/v1/migrations/c2-mig/grant",
        &env.token,
        envelope(
            None,
            Some("c2-mig"),
            Some("c2-grant-long"),
            json!({
                "scope": [{"tool_class": "terminal", "logical_path_prefix": null}],
                "ttl_seconds": 1200
            }),
        ),
    );
    assert_eq!(
        grant_too_long.status, 409,
        "grant > ceiling ttl must fail: {}",
        grant_too_long.body
    );
    assert_eq!(grant_too_long.json()["code"], "grant_ttl_exceeds_bound");

    // Grant within effective ceiling succeeds.
    let grant_ok = post_json(
        addr,
        "/v1/migrations/c2-mig/grant",
        &env.token,
        envelope(
            None,
            Some("c2-mig"),
            Some("c2-grant-ok"),
            json!({
                "scope": [{"tool_class": "terminal", "logical_path_prefix": null}],
                "ttl_seconds": 600
            }),
        ),
    );
    assert_eq!(grant_ok.status, 200, "grant <= ceiling ttl: {}", grant_ok.body);
}

#[test]
fn approval_idempotency_cleanup_respects_retention_and_terminal_state() {
    let env = TestEnv::new("idem-cleanup");
    let daemon = RunningDaemon::start(env.config()).unwrap();
    let addr = daemon.addr();

    // Migration 1: validate, issue grant (records approval idempotency), then abort (terminal).
    let (v1, _) = create_and_validate(addr, &env.token, "cl1", sample_approval_policy());
    assert_eq!(v1.status, 200);
    let g1 = post_json(
        addr,
        "/v1/migrations/cl1-mig/grant",
        &env.token,
        envelope(
            None,
            Some("cl1-mig"),
            Some("cl1-grant-key"),
            json!({
                "scope": [{"tool_class": "terminal", "logical_path_prefix": null}],
                "ttl_seconds": 600
            }),
        ),
    );
    assert_eq!(g1.status, 200, "g1: {}", g1.body);
    let abort1 = post_json(
        addr,
        "/v1/migrations/cl1-mig/abort",
        &env.token,
        envelope(None, Some("cl1-mig"), Some("cl1-abort"), json!({})),
    );
    assert_eq!(abort1.status, 200, "abort1: {}", abort1.body);

    // Just before 30 days: cleanup runs during create_migration but does NOT remove cl1-grant-key.
    env.advance(POLICY_DIGEST_RETENTION_MS - 1_000);
    let trigger_early = post_json(
        addr,
        "/v1/migrations",
        &env.token,
        envelope(
            Some("cl-trig1-task"),
            Some("cl-trig1-mig"),
            Some("cl-trig1-create"),
            json!({
                "task_id": "cl-trig1-task",
                "execution_id": "cl-trig1-exec",
                "migration_id": "cl-trig1-mig",
                "source_runner_id": "cl-trig1-src",
                "source_attempt_id": "cl-trig1-src-a",
                "source_epoch": 1,
                "target_runner_id": "cl-trig1-tgt",
                "target_attempt_id": "cl-trig1-tgt-a",
                "platform_instance_id": "plat-1",
                "image_digest": image_digest(),
                "policy_version": POLICY_VERSION
            }),
        ),
    );
    assert_eq!(trigger_early.status, 200);
    let audit_early = http(addr, "GET", "/v1/audit", Some(&env.token), &[]);
    assert!(
        !audit_early.body.contains("approval_idempotency_cleanup"),
        "cleanup fired too early: {}",
        audit_early.body
    );

    // Past 30 days: cleanup releases the terminal migration's approval idempotency record
    // and emits an audit event.
    env.advance(2_000);
    let trigger_late = post_json(
        addr,
        "/v1/migrations",
        &env.token,
        envelope(
            Some("cl-trig2-task"),
            Some("cl-trig2-mig"),
            Some("cl-trig2-create"),
            json!({
                "task_id": "cl-trig2-task",
                "execution_id": "cl-trig2-exec",
                "migration_id": "cl-trig2-mig",
                "source_runner_id": "cl-trig2-src",
                "source_attempt_id": "cl-trig2-src-a",
                "source_epoch": 1,
                "target_runner_id": "cl-trig2-tgt",
                "target_attempt_id": "cl-trig2-tgt-a",
                "platform_instance_id": "plat-1",
                "image_digest": image_digest(),
                "policy_version": POLICY_VERSION
            }),
        ),
    );
    assert_eq!(trigger_late.status, 200);
    let audit_late = http(addr, "GET", "/v1/audit", Some(&env.token), &[]);
    assert!(
        audit_late.body.contains("approval_idempotency_cleanup"),
        "cleanup audit missing after 30d: {}",
        audit_late.body
    );
}

#[test]
fn persistence_failure_populates_alert_queue_and_out_of_band_audit_log() {
    let env = TestEnv::new("persist-alert");
    let daemon = RunningDaemon::start(env.config()).unwrap();
    let addr = daemon.addr();

    // Initially no alerts and not blocked.
    let initial = http(addr, "GET", "/v1/alerts", Some(&env.token), &[]);
    assert_eq!(initial.status, 200);
    assert_eq!(initial.json()["blocked"], false);
    assert_eq!(initial.json()["total"], 0);

    // Inject a deterministic state-persistence failure: replace state file with a directory
    // so rename onto `authority.json` fails while `failure-audit.jsonl` in the sibling
    // data dir stays writable.
    let state_path = env.data_path();
    let backup_path = env.dir.join("authority.json.bak");
    std::fs::rename(&state_path, &backup_path).unwrap();
    std::fs::create_dir(&state_path).unwrap();

    let failed = post_json(
        addr,
        "/v1/migrations",
        &env.token,
        envelope(
            Some("pf-task"),
            Some("pf-mig"),
            Some("pf-create"),
            json!({
                "task_id": "pf-task",
                "execution_id": "pf-exec",
                "migration_id": "pf-mig",
                "source_runner_id": "pf-src",
                "source_attempt_id": "pf-src-a",
                "source_epoch": 1,
                "target_runner_id": "pf-tgt",
                "target_attempt_id": "pf-tgt-a",
                "platform_instance_id": "plat-1",
                "image_digest": image_digest(),
                "policy_version": POLICY_VERSION
            }),
        ),
    );
    assert!(
        failed.status >= 500,
        "expected persist failure, got {}: {}",
        failed.status,
        failed.body
    );

    // Authority is blocked, alert is visible immediately, and out-of-band log exists (0600).
    let alerts_resp = http(addr, "GET", "/v1/alerts", Some(&env.token), &[]);
    assert_eq!(alerts_resp.status, 200);
    let alerts_json = alerts_resp.json();
    assert_eq!(alerts_json["blocked"], true);
    assert_eq!(alerts_json["total"], 1);
    assert_eq!(alerts_json["unacknowledged"], 1);
    let alert_id = alerts_json["alerts"][0]["alert_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(alerts_json["alerts"][0]["reason"], "state_persist_failed");

    let log_path = env.dir.join("failure-audit.jsonl");
    assert!(log_path.exists(), "out-of-band failure-audit.jsonl missing");
    let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "failure-audit.jsonl should be 0600, got {mode:o}");

    // Acknowledge the alert (idempotent); `blocked` remains true.
    let ack1 = post_json(
        addr,
        &format!("/v1/alerts/{alert_id}/ack"),
        &env.token,
        envelope(None, None, None, json!({})),
    );
    assert_eq!(ack1.status, 200, "ack1: {}", ack1.body);
    assert_eq!(ack1.json()["replayed"], false);
    assert_eq!(ack1.json()["blocked"], true);
    assert_eq!(ack1.json()["alert"]["acknowledged"], true);

    let ack2 = post_json(
        addr,
        &format!("/v1/alerts/{alert_id}/ack"),
        &env.token,
        envelope(None, None, None, json!({})),
    );
    assert_eq!(ack2.status, 200);
    assert_eq!(ack2.json()["replayed"], true);
    drop(daemon);

    // Restore state file and reopen: the out-of-band alert + ack survive restart.
    std::fs::remove_dir(&state_path).unwrap();
    std::fs::rename(&backup_path, &state_path).unwrap();
    let reopened = Authority::open_with_clock(
        env.data_path(),
        Box::new({
            let c = env.clock.clone();
            move || c.load(Ordering::SeqCst)
        }),
    )
    .unwrap();
    let dummy_device = DevicePrincipal {
        tenant_id: env.tenant.clone(),
        device_id: id("device-a"),
        subject: id("user-a"),
    };
    let after_reopen = reopened.list_alerts(&dummy_device).unwrap();
    assert_eq!(after_reopen["total"], 1);
    assert_eq!(after_reopen["unacknowledged"], 0);
    assert_eq!(after_reopen["alerts"][0]["alert_id"], alert_id);
    assert_eq!(after_reopen["alerts"][0]["acknowledged"], true);
}
