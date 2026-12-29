//! M3-A production-expansion integration tests:
//! - configurable per-tenant quota admission (429 + audited rejection) under
//!   16-thread concurrent pressure;
//! - read-only tenant-scoped observability/alerting with an explicit
//!   cross-tenant non-leak probe;
//! - fail-closed deployment checklist schema and checklist-booted daemon.

use evoremote_controller::daemon::{DaemonConfig, RunningDaemon, EXTERNAL_ROUTES};
use evoremote_controller::production::{
    Exposure, ObservabilityConfig, ProductionChecklist, ProductionLimits, ProductionPolicy,
};
use evoremote_controller::session_portability::sha256_hex;
use evoremote_protocol::e2::*;
use evoremote_protocol::TenantId;
use evoremote_protocol::WireError;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const NOW_MS: u64 = 1_700_000_000_000;
static DIR_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn id<T: TryFrom<String, Error = WireError>>(value: &str) -> T {
    T::try_from(value.to_owned()).unwrap_or_else(|error| panic!("invalid id {value}: {error}"))
}

fn image_digest() -> String {
    format!("sha256:{}", sha256_hex(b"evoremote-e2-image-v1"))
}

fn temp_dir(label: &str) -> PathBuf {
    let serial = DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "evoremote-m3-{label}-{}-{serial}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn policy(limits: (usize, usize), warn_percent: u64, storage: (u64, u64)) -> ProductionPolicy {
    ProductionPolicy {
        limits: ProductionLimits {
            max_active_migrations_per_tenant: limits.0,
            max_active_tasks_per_tenant: limits.1,
        },
        observability: ObservabilityConfig {
            quota_warn_percent: warn_percent,
            storage_warn_bytes: storage.0,
            storage_critical_bytes: storage.1,
        },
        idempotency_retention_ms: evoremote_controller::execution::DEFAULT_IDEMPOTENCY_RETENTION_MS,
    }
}

struct TestEnv {
    dir: PathBuf,
    clock: Arc<AtomicU64>,
    tenant: TenantId,
    token: String,
    pairing_token: String,
    policy: ProductionPolicy,
}

impl TestEnv {
    fn new(label: &str, policy: ProductionPolicy) -> Self {
        Self {
            dir: temp_dir(label),
            clock: Arc::new(AtomicU64::new(NOW_MS)),
            tenant: id("tenant-a"),
            token: "device-token-a".to_owned(),
            pairing_token: "pairing-token-a".to_owned(),
            policy,
        }
    }

    fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn data_path(&self) -> PathBuf {
        self.dir.join("authority.json")
    }

    fn config_with_policy(&self, policy: ProductionPolicy) -> DaemonConfig {
        let mut config = DaemonConfig::loopback(self.data_path())
            .with_production_policy(policy)
            .expect("valid production policy");
        config.add_device_token(
            &self.token,
            self.tenant.clone(),
            id("device-a"),
            id("user-a"),
        );
        config.add_pairing_token(&self.pairing_token, self.tenant.clone());
        let clock = self.clock.clone();
        config.with_clock(Box::new(move || clock.load(Ordering::SeqCst)))
    }

    fn config(&self) -> DaemonConfig {
        self.config_with_policy(self.policy.clone())
    }

    fn start(&self) -> RunningDaemon {
        RunningDaemon::start(self.config()).expect("start daemon")
    }

    fn start_with_second_tenant(&self, token: &str, tenant: &str) -> RunningDaemon {
        let mut config = self.config();
        config.add_device_token(token, id(tenant), id("device-b"), id("user-b"));
        RunningDaemon::start(config).expect("start daemon")
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Debug, Clone)]
struct Resp {
    status: u16,
    status_line: String,
    text: String,
    json: Value,
}

impl Resp {
    fn code(&self) -> &str {
        self.json
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("<no-code>")
    }

    fn assert_ok(&self) -> &Self {
        assert_eq!(
            self.status, 200,
            "expected 200, got {} body={}",
            self.status, self.text
        );
        self
    }

    fn assert_error(&self, status: u16, code: &str) -> &Self {
        assert_eq!(
            self.status, status,
            "expected {status}, got {} body={}",
            self.status, self.text
        );
        assert_eq!(self.code(), code, "unexpected code body={}", self.text);
        self
    }
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Resp {
    let mut stream = TcpStream::connect(addr).expect("connect daemon");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(token) = token {
        head.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if !body.is_empty() || method == "POST" || method == "PUT" {
        head.push_str("Content-Type: application/json\r\n");
    }
    for (name, value) in extra_headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).expect("write head");
    stream.write_all(body).expect("write body");
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let header_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "no header terminator in response: {:?}",
                String::from_utf8_lossy(&raw)
            )
        });
    let header_text = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    let status_line = status_line.to_owned();
    let body_bytes = &raw[header_end + 4..];
    let text = String::from_utf8_lossy(body_bytes).into_owned();
    let json = serde_json::from_slice::<Value>(body_bytes).unwrap_or(Value::Null);
    Resp {
        status,
        status_line,
        text,
        json,
    }
}

fn http_json(addr: SocketAddr, method: &str, path: &str, token: Option<&str>, body: Value) -> Resp {
    let bytes = serde_json::to_vec(&body).unwrap();
    http_request(addr, method, path, token, &[], &bytes)
}

fn create_request(prefix: &str) -> Value {
    let body = json!({
        "task_id": format!("{prefix}-task"),
        "execution_id": format!("{prefix}-exec"),
        "migration_id": format!("{prefix}-mig"),
        "source_runner_id": format!("{prefix}-source"),
        "source_attempt_id": format!("{prefix}-src-attempt"),
        "source_epoch": 1,
        "target_runner_id": format!("{prefix}-target"),
        "target_attempt_id": format!("{prefix}-tgt-attempt"),
        "platform_instance_id": format!("{prefix}-platform"),
        "image_digest": image_digest(),
        "policy_version": 7,
    });
    json!({
        "protocol_version": 1,
        "request_id": format!("req-{prefix}"),
        "idempotency_key": format!("create-{prefix}"),
        "task_id": format!("{prefix}-task"),
        "execution_id": format!("{prefix}-exec"),
        "migration_id": format!("{prefix}-mig"),
        "execution_epoch": null,
        "expected_state_version": null,
        "body": body,
    })
}

fn create_migration(addr: SocketAddr, token: &str, prefix: &str) -> Resp {
    post_create(addr, token, &create_request(prefix))
}

fn post_create(addr: SocketAddr, token: &str, request: &Value) -> Resp {
    http_json(addr, "POST", "/v1/migrations", Some(token), request.clone())
}

fn observability(addr: SocketAddr, token: &str) -> Resp {
    http_request(addr, "GET", "/v1/observability", Some(token), &[], &[])
}

fn audit(addr: SocketAddr, token: &str) -> Vec<Value> {
    let response = http_request(addr, "GET", "/v1/audit", Some(token), &[], &[]);
    response.assert_ok();
    response.json["audit"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn alert_codes(snapshot: &Value) -> HashSet<String> {
    snapshot["alerts"]
        .as_array()
        .expect("alerts array")
        .iter()
        .map(|alert| alert["code"].as_str().expect("alert code").to_owned())
        .collect()
}

fn digest_label(label: &str) -> String {
    format!("sha256:{}", sha256_hex(label.as_bytes()))
}

fn proof(label: &str) -> String {
    digest_label(&format!("stop-proof:{label}"))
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
            "egress_profile_id": "opencode-v1-m1-isolated",
            "egress_policy_digest": "sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871"
        },
        "grant_policy": {"max_ttl_seconds": 3600},
        "resources": {"max_wall_clock_seconds": 3600, "max_tool_calls": 100}
    })
}

fn sample_policy_digest() -> String {
    let value = sample_approval_policy();
    let policy = evoremote_controller::approval::parse_bounded_policy(
        &serde_json::to_vec(&value).unwrap(),
    )
    .expect("sample approval policy valid");
    evoremote_controller::approval::policy_digest(&policy).expect("sample policy digest")
}

fn sample_package() -> Value {
    let capture = "capture-1";
    let workspace_digest = digest_label("workspace-1");
    let provider_digest = digest_label("provider-1");
    let events_digest = digest_label("events-1");
    json!({
        "schema_version": 1,
        "capture_id": capture,
        "manifest": {
            "authority": AUTHORITY_MANIFEST,
            "digest": digest_label("manifest-1"),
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
            "digest": digest_label("task-state-1")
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
            "digest": sample_policy_digest(),
            "policy_version": 7,
            "requested_host_invoke": [],
            "approval_policy": sample_approval_policy()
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

fn package_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn control_envelope(
    body: Value,
    idempotency_key: Option<&str>,
    task_id: Option<&str>,
    migration_id: Option<&str>,
    execution_id: Option<&str>,
    execution_epoch: Option<u64>,
) -> Value {
    json!({
        "protocol_version": 1,
        "request_id": "req-1",
        "idempotency_key": idempotency_key,
        "task_id": task_id,
        "execution_id": execution_id,
        "migration_id": migration_id,
        "execution_epoch": execution_epoch,
        "expected_state_version": null,
        "body": body,
    })
}

fn control(body: Value, idempotency_key: Option<&str>) -> Value {
    control_envelope(body, idempotency_key, None, None, None, None)
}

fn post_control(addr: SocketAddr, token: &str, path: &str, envelope: Value) -> Resp {
    http_json(addr, "POST", path, Some(token), envelope)
}

fn register_runner(addr: SocketAddr, pairing_token: &str, runner_id: &str) -> String {
    let response = http_json(
        addr,
        "POST",
        "/internal/runners/register",
        Some(pairing_token),
        json!({"runner_id": runner_id}),
    );
    response.assert_ok();
    response.json["runner_credential"]
        .as_str()
        .expect("runner credential")
        .to_owned()
}

fn internal_post(addr: SocketAddr, runner_token: &str, path: &str, body: Value) -> Resp {
    http_json(addr, "POST", path, Some(runner_token), body)
}

struct ReadyFlow {
    prefix: String,
    task_id: String,
    execution_id: String,
    migration_id: String,
    source_runner_id: String,
    target_runner_id: String,
    target_attempt_id: String,
    platform_instance_id: String,
    manifest_digest: String,
    ready_credential: Value,
    target_token: String,
    grant_id: String,
    grant_version: u64,
}

fn upload_chunk(
    addr: SocketAddr,
    token: &str,
    migration_id: &str,
    upload_id: &str,
    index: u64,
    bytes: &[u8],
    claimed_digest: Option<&str>,
) -> Resp {
    let path = format!("/v1/migrations/{migration_id}/uploads/{upload_id}/chunks/{index}");
    let headers: Vec<(&str, &str)> = claimed_digest
        .map(|digest| vec![("X-Chunk-Sha256", digest)])
        .unwrap_or_default();
    http_request(addr, "PUT", &path, Some(token), &headers, bytes)
}

fn upload_and_complete(
    addr: SocketAddr,
    token: &str,
    migration_id: &str,
    bytes: &[u8],
) -> (Resp, String) {
    let manifest = format!("sha256:{}", sha256_hex(bytes));
    let create = post_control(
        addr,
        token,
        &format!("/v1/migrations/{migration_id}/uploads"),
        control(
            json!({"manifest_digest": manifest, "total_size": bytes.len()}),
            None,
        ),
    );
    if create.status != 200 {
        return (create, manifest);
    }
    let upload_id = create
        .json
        .get("upload_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .expect("upload_id");
    for (index, chunk) in bytes.chunks(64 * 1024).enumerate() {
        let response = upload_chunk(
            addr,
            token,
            migration_id,
            &upload_id,
            index as u64,
            chunk,
            Some(&format!("sha256:{}", sha256_hex(chunk))),
        );
        if response.status != 200 {
            return (response, manifest);
        }
    }
    let complete = post_control(
        addr,
        token,
        &format!("/v1/migrations/{migration_id}/uploads/{upload_id}/complete"),
        control(json!({}), None),
    );
    (complete, manifest)
}

fn validate_migration(addr: SocketAddr, token: &str, migration_id: &str) -> Resp {
    post_control(
        addr,
        token,
        &format!("/v1/migrations/{migration_id}/validate"),
        control(json!({}), None),
    )
}

fn issue_grant_req(
    addr: SocketAddr,
    token: &str,
    task_id: &str,
    migration_id: &str,
    prefix: &str,
) -> Resp {
    post_control(
        addr,
        token,
        &format!("/v1/migrations/{migration_id}/grant"),
        control_envelope(
            json!({
                "scope": [{"tool_class": "terminal", "logical_path_prefix": null}],
                "ttl_seconds": 3600
            }),
            Some(&format!("grant-{prefix}")),
            Some(task_id),
            Some(migration_id),
            None,
            None,
        ),
    )
}

fn source_release_req(addr: SocketAddr, token: &str, flow: &ReadyFlow, key: &str) -> Resp {
    post_control(
        addr,
        token,
        &format!("/v1/migrations/{}/source-release", flow.migration_id),
        control(
            json!({
                "source_runner_id": flow.source_runner_id,
                "source_epoch": 1,
                "manifest_digest": flow.manifest_digest,
                "stop_proof_digest": proof(&flow.prefix),
            }),
            Some(key),
        ),
    )
}

fn commit_req(
    addr: SocketAddr,
    token: &str,
    flow: &ReadyFlow,
    credential: &Value,
    key: &str,
) -> Resp {
    post_control(
        addr,
        token,
        &format!("/v1/migrations/{}/commit", flow.migration_id),
        control_envelope(
            json!({
                "ready_credential": credential,
                "grant_id": flow.grant_id,
                "grant_version": flow.grant_version
            }),
            Some(key),
            None,
            None,
            None,
            None,
        ),
    )
}

fn claim_start_req(
    addr: SocketAddr,
    runner_token: &str,
    runner_id: &str,
    migration_id: &str,
    epoch: u64,
    attempt_id: &str,
    platform_instance_id: &str,
) -> Resp {
    internal_post(
        addr,
        runner_token,
        &format!("/internal/runners/{runner_id}/start/claim"),
        json!({
            "migration_id": migration_id,
            "execution_epoch": epoch,
            "attempt_id": attempt_id,
            "platform_instance_id": platform_instance_id,
        }),
    )
}

fn ack_start_req(
    addr: SocketAddr,
    runner_token: &str,
    runner_id: &str,
    migration_id: &str,
    intent_id: &str,
    epoch: u64,
    attempt_id: &str,
    platform_instance_id: &str,
) -> Resp {
    internal_post(
        addr,
        runner_token,
        &format!("/internal/runners/{runner_id}/start/ack"),
        json!({
            "migration_id": migration_id,
            "intent_id": intent_id,
            "execution_epoch": epoch,
            "attempt_id": attempt_id,
            "platform_instance_id": platform_instance_id,
            "confirmed_resumed": true,
        }),
    )
}

fn resumed_flow(addr: SocketAddr, token: &str, pairing_token: &str, prefix: &str) -> ReadyFlow {
    post_create(addr, token, &create_request(prefix)).assert_ok();
    let migration_id = format!("{prefix}-mig");
    let task_id = format!("{prefix}-task");
    let bytes = package_bytes(&sample_package());
    let (complete, manifest) = upload_and_complete(addr, token, &migration_id, &bytes);
    complete.assert_ok();
    let validated = validate_migration(addr, token, &migration_id);
    validated.assert_ok();
    assert_eq!(validated.json["needs_review"], false, "{}", validated.text);
    let ready_credential = validated.json["ready_credential"].clone();
    assert!(ready_credential.is_object(), "{}", validated.text);
    let grant = issue_grant_req(addr, token, &task_id, &migration_id, prefix);
    grant.assert_ok();
    let grant_id = grant.json["grant"]["grant_id"]
        .as_str()
        .expect("grant id")
        .to_owned();
    let grant_version = grant.json["grant"]["grant_version"]
        .as_u64()
        .expect("grant version");
    let target_runner_id = format!("{prefix}-target");
    let target_token = register_runner(addr, pairing_token, &target_runner_id);
    let flow = ReadyFlow {
        prefix: prefix.to_owned(),
        task_id,
        execution_id: format!("{prefix}-exec"),
        migration_id,
        source_runner_id: format!("{prefix}-source"),
        target_runner_id,
        target_attempt_id: format!("{prefix}-tgt-attempt"),
        platform_instance_id: format!("{prefix}-platform"),
        manifest_digest: manifest,
        ready_credential,
        target_token,
        grant_id,
        grant_version,
    };
    source_release_req(addr, token, &flow, &format!("release-{prefix}")).assert_ok();
    commit_req(
        addr,
        token,
        &flow,
        &flow.ready_credential,
        &format!("commit-{prefix}"),
    )
    .assert_ok();
    let claim = claim_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
    );
    claim.assert_ok();
    let intent_id = claim.json["intent_id"]
        .as_str()
        .expect("intent id")
        .to_owned();
    let ack = ack_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        &intent_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
    );
    ack.assert_ok();
    assert_eq!(ack.json["phase"], "resumed", "{}", ack.text);
    flow
}

fn reverse_migration_request(flow: &ReadyFlow, reverse_migration_id: &str) -> Value {
    let body = json!({
        "migration_id": reverse_migration_id,
        "target_runner_id": format!("{reverse_migration_id}-target"),
        "target_attempt_id": format!("{reverse_migration_id}-attempt"),
        "platform_instance_id": format!("{reverse_migration_id}-platform"),
        "image_digest": image_digest(),
        "policy_version": 7,
    });
    control_envelope(
        body,
        Some(&format!("reverse-{reverse_migration_id}")),
        Some(&flow.task_id),
        Some(reverse_migration_id),
        Some(&flow.execution_id),
        None,
    )
}

fn checklist_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/production-checklist.json")
}

fn checklist_json() -> Value {
    let raw = std::fs::read_to_string(checklist_path()).expect("read deploy checklist");
    serde_json::from_str(&raw).expect("deploy checklist json")
}

#[test]
fn quota_admission_is_audited_and_atomic_under_16_thread_concurrency() {
    let env = TestEnv::new("quota-concurrency", policy((4, 64), 80, (1 << 30, 2 << 30)));
    let daemon = env.start();
    let addr = daemon.addr();

    let requests: Vec<Value> = (0..16)
        .map(|index| {
            let request = create_request(&format!("quota-{index}"));
            assert_eq!(
                request["idempotency_key"],
                json!(format!("create-quota-{index}"))
            );
            request
        })
        .collect();
    let barrier = Arc::new(Barrier::new(requests.len()));
    let mut handles = Vec::new();
    for request in requests.clone() {
        let barrier = barrier.clone();
        let token = env.token.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let response = post_create(addr, &token, &request);
            (request, response)
        }));
    }
    let mut accepted: Vec<(Value, Resp)> = Vec::new();
    let mut rejected: Vec<(Value, Resp)> = Vec::new();
    for handle in handles {
        let (request, response) = handle.join().expect("worker thread");
        match response.status {
            200 => accepted.push((request, response)),
            429 => rejected.push((request, response)),
            other => panic!(
                "unexpected status {other} for request {} body={}",
                request["migration_id"], response.text
            ),
        }
    }
    assert_eq!(accepted.len(), 4, "exactly the configured limit is admitted");
    assert_eq!(rejected.len(), 12, "all excess admissions are rejected");

    for (_, response) in &rejected {
        response.assert_error(429, "quota_exceeded");
        assert_eq!(response.json["details"]["scope"], "active_migrations");
        assert_eq!(response.json["details"]["limit"], 4);
        assert_eq!(response.json["details"]["used"], 4);
        assert_eq!(response.json["details"]["operation"], "create_migration");
        assert_eq!(response.json["details"]["tenant_id"], "tenant-a");
        assert_eq!(
            response.json["details"]["occurred_at_unix_ms"],
            json!(env.now())
        );
    }

    let events = audit(addr, &env.token);
    assert_eq!(events.len(), 16, "every admission attempt is audited");
    let mut applied_ids = HashSet::new();
    let mut rejected_ids = HashSet::new();
    for event in &events {
        assert_eq!(event["tenant_id"], "tenant-a");
        assert_eq!(event["operation"], "create_migration");
        assert_eq!(event["occurred_at_unix_ms"], json!(env.now()));
        let task_id = event["task_id"].as_str().expect("task id");
        let migration_id = event["migration_id"].as_str().expect("migration id");
        match event["outcome"].as_str().unwrap_or_default() {
            "applied" => {
                assert!(applied_ids.insert((task_id.to_owned(), migration_id.to_owned())));
            }
            "rejected:quota_exceeded" => {
                assert!(
                    event["detail"]
                        .as_str()
                        .unwrap_or_default()
                        .contains("quota exceeded"),
                    "quota rejection detail must name the reason: {event}"
                );
                assert!(rejected_ids.insert((task_id.to_owned(), migration_id.to_owned())));
            }
            other => panic!("unexpected audit outcome {other}: {event}"),
        }
    }
    assert_eq!(applied_ids.len(), 4);
    assert_eq!(rejected_ids.len(), 12);
    assert!(applied_ids.is_disjoint(&rejected_ids));

    let snapshot = observability(addr, &env.token);
    snapshot.assert_ok();
    assert_eq!(snapshot.json["counters"]["migrations_total"], 4);
    assert_eq!(snapshot.json["counters"]["active_migrations"], 4);
    assert_eq!(snapshot.json["counters"]["active_tasks"], 4);
    assert_eq!(snapshot.json["counters"]["audits_total"], 16);
    assert_eq!(snapshot.json["counters"]["events_total"], 4);
    assert_eq!(snapshot.json["counters"]["idempotency_records"], 4);
    assert_eq!(snapshot.json["quotas"]["active_migrations"]["used"], 4);
    assert_eq!(snapshot.json["quotas"]["active_migrations"]["limit"], 4);
    assert_eq!(snapshot.json["quotas"]["active_migrations"]["remaining"], 0);
    assert!(alert_codes(&snapshot.json).contains("quota_critical_active_migrations"));
    assert_eq!(
        snapshot.json["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|alert| alert["code"] == "quota_critical_active_migrations")
            .unwrap()["severity"],
        "critical"
    );

    // Idempotent replay is resolved before quota admission, so replaying an
    // admitted request still returns its stored response at saturation.
    let (accepted_request, accepted_response) = &accepted[0];
    let replay = post_create(addr, &env.token, accepted_request);
    replay.assert_ok();
    assert_eq!(replay.json, accepted_response.json);
    let after_replay = observability(addr, &env.token);
    after_replay.assert_ok();
    assert_eq!(after_replay.json["counters"]["migrations_total"], 4);
    assert_eq!(after_replay.json["counters"]["active_migrations"], 4);
    assert_eq!(after_replay.json["counters"]["audits_total"], 16);

    // A rejected request never earned an idempotency record; retrying stays
    // rejected and produces a fresh audit entry.
    let (rejected_request, _) = &rejected[0];
    post_create(addr, &env.token, rejected_request)
        .assert_error(429, "quota_exceeded");
    let after_retry = observability(addr, &env.token);
    after_retry.assert_ok();
    assert_eq!(after_retry.json["counters"]["active_migrations"], 4);
    assert_eq!(after_retry.json["counters"]["audits_total"], 17);

    daemon.shutdown();

    // Restart on the same data path: quota counters, audit and alerts persist.
    let restarted = env.start();
    let snapshot = observability(restarted.addr(), &env.token);
    snapshot.assert_ok();
    assert_eq!(snapshot.json["counters"]["active_migrations"], 4);
    assert_eq!(snapshot.json["quotas"]["active_migrations"]["limit"], 4);
    assert_eq!(snapshot.json["quotas"]["active_migrations"]["remaining"], 0);
    assert!(alert_codes(&snapshot.json).contains("quota_critical_active_migrations"));
    let events = audit(restarted.addr(), &env.token);
    assert_eq!(
        events
            .iter()
            .filter(|event| event["outcome"] == "rejected:quota_exceeded")
            .count(),
        13
    );
}

#[test]
fn task_quota_rejects_at_limit_and_replay_precedes_quota() {
    let env = TestEnv::new("task-quota", policy((64, 1), 80, (1 << 30, 2 << 30)));
    let daemon = env.start();
    let addr = daemon.addr();

    let first_request = create_request("task-a");
    create_migration(addr, &env.token, "task-a").assert_ok();

    let overflow = create_migration(addr, &env.token, "task-b");
    overflow.assert_error(429, "quota_exceeded");
    assert_eq!(overflow.json["details"]["scope"], "active_tasks");
    assert_eq!(overflow.json["details"]["limit"], 1);
    assert_eq!(overflow.json["details"]["used"], 1);
    assert_eq!(overflow.json["details"]["operation"], "create_migration");
    assert_eq!(overflow.json["details"]["tenant_id"], "tenant-a");
    assert_eq!(
        overflow.json["details"]["occurred_at_unix_ms"],
        json!(env.now())
    );

    // The admitted task's replay returns its stored response despite the
    // saturated task quota.
    let replay = post_create(addr, &env.token, &first_request);
    replay.assert_ok();
    assert_eq!(replay.json["migration"]["migration_id"], "task-a-mig");

    let events = audit(addr, &env.token);
    let rejected: Vec<&Value> = events
        .iter()
        .filter(|event| event["outcome"] == "rejected:quota_exceeded")
        .collect();
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0]["tenant_id"], "tenant-a");
    assert_eq!(rejected[0]["operation"], "create_migration");
    assert_eq!(rejected[0]["occurred_at_unix_ms"], json!(env.now()));
    assert_eq!(rejected[0]["task_id"], "task-b-task");
    assert_eq!(rejected[0]["migration_id"], "task-b-mig");

    let snapshot = observability(addr, &env.token);
    snapshot.assert_ok();
    assert_eq!(snapshot.json["counters"]["active_tasks"], 1);
    assert_eq!(snapshot.json["counters"]["active_migrations"], 1);
    assert_eq!(snapshot.json["quotas"]["active_tasks"]["limit"], 1);
    assert_eq!(snapshot.json["quotas"]["active_tasks"]["remaining"], 0);
    assert_eq!(snapshot.json["quotas"]["active_migrations"]["limit"], 64);
    let alerts = alert_codes(&snapshot.json);
    assert!(alerts.contains("quota_critical_active_tasks"));
    assert!(!alerts.contains("quota_critical_active_migrations"));
}

#[test]
fn observability_requires_auth_and_does_not_leak_across_tenants() {
    let env = TestEnv::new("observability-isolation", policy((4, 4), 80, (1 << 30, 2 << 30)));
    let daemon = env.start_with_second_tenant("device-token-b", "tenant-b");
    let addr = daemon.addr();

    http_request(addr, "GET", "/v1/observability", None, &[], &[])
        .assert_error(401, "unauthenticated");
    http_request(
        addr,
        "GET",
        "/v1/observability",
        Some("bogus-token"),
        &[],
        &[],
    )
    .assert_error(401, "unauthenticated");

    let capabilities = http_request(addr, "GET", "/v1/capabilities", Some(&env.token), &[], &[]);
    capabilities.assert_ok();
    assert_eq!(capabilities.json["routes"], json!(EXTERNAL_ROUTES));
    assert!(
        capabilities.json["routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|route| route == "GET /v1/observability")
    );

    create_migration(addr, &env.token, "a1").assert_ok();
    let before = observability(addr, &env.token);
    before.assert_ok();
    assert_eq!(before.json["schema_version"], 1);
    assert_eq!(before.json["tenant_id"], "tenant-a");
    assert_eq!(before.json["generated_at_unix_ms"], json!(env.now()));
    assert_eq!(before.json["service"]["service_blocked"], false);
    assert!(
        !before.json["service"]["incarnation"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );
    assert_eq!(before.json["counters"]["migrations_total"], 1);
    assert_eq!(before.json["counters"]["active_migrations"], 1);
    assert_eq!(before.json["counters"]["active_tasks"], 1);
    assert_eq!(before.json["counters"]["active_executions"], 1);
    assert_eq!(before.json["counters"]["migrations_by_phase"]["preparing"], 1);
    assert_eq!(before.json["counters"]["events_total"], 1);
    assert_eq!(before.json["counters"]["audits_total"], 1);
    assert_eq!(before.json["counters"]["idempotency_records"], 1);
    assert!(before.json["counters"]["tenant_storage_bytes"].as_u64().unwrap() > 0);
    assert_eq!(before.json["quotas"]["active_migrations"]["limit"], 4);
    assert_eq!(before.json["quotas"]["active_migrations"]["remaining"], 3);
    assert_eq!(before.json["quotas"]["active_tasks"]["limit"], 4);
    assert_eq!(before.json["quotas"]["active_tasks"]["remaining"], 3);
    assert!(alert_codes(&before.json).is_empty());

    let token_b = "device-token-b";
    for index in 1..=4 {
        create_migration(addr, token_b, &format!("b{index}")).assert_ok();
    }
    let overflow = create_migration(addr, token_b, "b5");
    overflow.assert_error(429, "quota_exceeded");
    assert_eq!(overflow.json["details"]["scope"], "active_migrations");
    assert_eq!(overflow.json["details"]["tenant_id"], "tenant-b");

    let after = observability(addr, &env.token);
    after.assert_ok();
    assert_eq!(
        after.json, before.json,
        "tenant B activity must not perturb tenant A's snapshot"
    );
    assert_eq!(after.text, before.text);
    assert!(!after.text.contains("tenant-b"));
    assert!(!after.text.contains("b1-task"));
    assert!(!after.text.contains("b1-mig"));

    let tenant_b = observability(addr, token_b);
    tenant_b.assert_ok();
    assert_eq!(tenant_b.json["tenant_id"], "tenant-b");
    assert_eq!(tenant_b.json["counters"]["migrations_total"], 4);
    assert_eq!(tenant_b.json["counters"]["active_migrations"], 4);
    assert_eq!(tenant_b.json["counters"]["active_tasks"], 4);
    assert_eq!(tenant_b.json["counters"]["events_total"], 4);
    assert_eq!(tenant_b.json["counters"]["audits_total"], 5);
    assert_eq!(tenant_b.json["quotas"]["active_migrations"]["remaining"], 0);
    assert_eq!(tenant_b.json["quotas"]["active_tasks"]["remaining"], 0);
    let alerts_b = alert_codes(&tenant_b.json);
    assert!(alerts_b.contains("quota_critical_active_migrations"));
    assert!(alerts_b.contains("quota_critical_active_tasks"));
    assert!(!tenant_b.text.contains("tenant-a"));
    assert!(!tenant_b.text.contains("a1-task"));
    assert!(!tenant_b.text.contains("a1-mig"));

    let events_a = audit(addr, &env.token);
    assert_eq!(events_a.len(), 1, "tenant A audit never shows tenant B rejections");
    assert_eq!(events_a[0]["tenant_id"], "tenant-a");
    let events_b = audit(addr, token_b);
    assert_eq!(events_b.len(), 5);
    assert!(events_b.iter().all(|event| event["tenant_id"] == "tenant-b"));
}

#[test]
fn observability_reports_warning_thresholds_within_tenant() {
    let env = TestEnv::new("observability-warn", policy((4, 4), 50, (1, 1_000_000_000)));
    let daemon = env.start();
    let addr = daemon.addr();

    create_migration(addr, &env.token, "w1").assert_ok();
    create_migration(addr, &env.token, "w2").assert_ok();

    let snapshot = observability(addr, &env.token);
    snapshot.assert_ok();
    assert_eq!(snapshot.json["quotas"]["active_migrations"]["warn_percent"], 50);
    assert_eq!(snapshot.json["quotas"]["active_migrations"]["used"], 2);
    let alerts = alert_codes(&snapshot.json);
    assert!(alerts.contains("quota_warning_active_migrations"));
    assert!(alerts.contains("quota_warning_active_tasks"));
    assert!(alerts.contains("storage_warning"));
    assert!(!alerts.contains("quota_critical_active_migrations"));
    assert!(!alerts.contains("quota_critical_active_tasks"));
    assert!(!alerts.contains("storage_critical"));
    let storage = &snapshot.json["quotas"]["storage_bytes"];
    assert_eq!(storage["warn_bytes"], 1);
    assert_eq!(storage["critical_bytes"], 1_000_000_000);
    assert!(storage["used"].as_u64().unwrap() >= 1);
}

#[test]
fn deployment_checklist_is_fixed_restart_fail_closed() {
    let checklist = ProductionChecklist::from_path(&checklist_path())
        .expect("deploy/production-checklist.json parses");
    let validated = checklist.validate().expect("canonical checklist validates");
    assert!(validated.bind.ip().is_loopback());
    assert_eq!(checklist.exposure, Exposure::Loopback);
    assert_eq!(checklist.tunnel, None);
    assert_eq!(validated.data_dir, PathBuf::from("/var/lib/evoremote"));
    assert_eq!(validated.policy.limits.max_active_migrations_per_tenant, 32);
    assert_eq!(validated.policy.limits.max_active_tasks_per_tenant, 64);
    assert_eq!(validated.policy.observability.quota_warn_percent, 80);
    assert_eq!(
        validated.policy.observability.storage_warn_bytes,
        268_435_456
    );
    assert_eq!(
        validated.policy.observability.storage_critical_bytes,
        1_073_741_824
    );
    assert_eq!(validated.policy.idempotency_retention_ms, 86_400_000);
    let restart = &checklist.restart_orchestration;
    for field in [
        &restart.daemon_kill9,
        &restart.runner_process_restart,
        &restart.server_restart.orchestration,
    ] {
        assert!(!field.trim().is_empty());
        let lower = field.to_ascii_lowercase();
        assert!(!lower.contains("conditional"));
        assert!(!lower.contains("if available"));
        assert!(!field.contains("条件允许"));
    }
    assert!(
        matches!(
            restart.server_restart.method.as_str(),
            "container_kill9_recreate" | "vm_snapshot_restore"
        ),
        "server restart must use one of the fixed forms"
    );

    let value = checklist_json();
    let config = DaemonConfig::from_production_checklist(&checklist).expect("derive daemon config");
    assert_eq!(config.data_path, PathBuf::from("/var/lib/evoremote/authority.json"));
    assert!(!config.allow_non_loopback);

    // Each unsafe/incomplete manifest must fail closed both in schema
    // validation and in daemon config derivation.
    let cases: Vec<(&str, Box<dyn FnOnce(&mut Value)>)> = vec![
        (
            "malformed_checklist",
            Box::new(|value| value["unknown_field"] = json!(true)),
        ),
        (
            "unsupported_schema_version",
            Box::new(|value| value["schema_version"] = json!(0)),
        ),
        (
            "loopback_bind_required",
            Box::new(|value| {
                value["bind"] = json!("10.0.0.5:7443");
                value["exposure"] = json!("loopback");
                value["tunnel"] = json!(null);
            }),
        ),
        (
            "tunnel_required",
            Box::new(|value| {
                value["exposure"] = json!("private_tunnel");
                value["tunnel"] = json!(null);
            }),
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
            "unexpected_tunnel",
            Box::new(|value| {
                value["bind"] = json!("127.0.0.1:7443");
                value["exposure"] = json!("loopback");
                value["tunnel"] = json!("tailscale");
            }),
        ),
        (
            "invalid_data_dir",
            Box::new(|value| value["data_dir"] = json!("relative/evoremote")),
        ),
        (
            "invalid_data_dir",
            Box::new(|value| value["data_dir"] = json!("/var/lib/../evoremote")),
        ),
        (
            "invalid_limits",
            Box::new(|value| value["limits"]["max_active_tasks_per_tenant"] = json!(0)),
        ),
        (
            "invalid_observability",
            Box::new(|value| value["observability"]["quota_warn_percent"] = json!(100)),
        ),
        (
            "invalid_observability",
            Box::new(|value| {
                let warn = value["observability"]["storage_warn_bytes"].clone();
                value["observability"]["storage_critical_bytes"] = warn;
            }),
        ),
        (
            "invalid_retention",
            Box::new(|value| value["retention"]["idempotency_retention_ms"] = json!(1)),
        ),
        (
            "unsupported_restart_method",
            Box::new(|value| {
                value["restart_orchestration"]["server_restart"]["method"] =
                    json!("host_reboot");
            }),
        ),
        (
            "conditional_restart_orchestration",
            Box::new(|value| {
                value["restart_orchestration"]["daemon_kill9"] =
                    json!("kill -9 daemon if available");
            }),
        ),
        (
            "conditional_restart_orchestration",
            Box::new(|value| {
                value["restart_orchestration"]["runner_process_restart"] =
                    json!("restart runner when conditional health check passes");
            }),
        ),
        (
            "conditional_restart_orchestration",
            Box::new(|value| {
                value["restart_orchestration"]["server_restart"]["orchestration"] =
                    json!("recreate container 条件允许时");
            }),
        ),
        (
            "invalid_restart_orchestration",
            Box::new(|value| {
                value["restart_orchestration"]["server_restart"]["orchestration"] =
                    json!("  ");
            }),
        ),
        (
            "malformed_checklist",
            Box::new(|value| {
                value["restart_orchestration"]
                    .as_object_mut()
                    .unwrap()
                    .remove("runner_process_restart");
            }),
        ),
        (
            "non_private_bind_denied",
            Box::new(|value| {
                value["bind"] = json!("8.8.8.8:7443");
                value["exposure"] = json!("private_tunnel");
                value["tunnel"] = json!("tailscale");
            }),
        ),
        (
            "non_private_bind_denied",
            Box::new(|value| {
                value["bind"] = json!("[::ffff:8.8.8.8]:7443");
                value["exposure"] = json!("private_tunnel");
                value["tunnel"] = json!("tailscale");
            }),
        ),
        (
            "unspecified_bind_denied",
            Box::new(|value| {
                value["bind"] = json!("[::ffff:0.0.0.0]:7443");
                value["exposure"] = json!("private_tunnel");
                value["tunnel"] = json!("tailscale");
            }),
        ),
        (
            "unsupported_tunnel",
            Box::new(|value| {
                value["bind"] = json!("10.0.0.5:7443");
                value["exposure"] = json!("private_tunnel");
                value["tunnel"] = json!("public internet port-forward");
            }),
        ),
        (
            "invalid_tunnel",
            Box::new(|value| {
                value["bind"] = json!("10.0.0.5:7443");
                value["exposure"] = json!("private_tunnel");
                value["tunnel"] = json!(format!("tailscale{}", " ".repeat(300)));
            }),
        ),
        (
            "unexpected_tunnel",
            Box::new(|value| value["tunnel"] = json!("")),
        ),
        (
            "invalid_deployment_id",
            Box::new(|value| value["deployment_id"] = json!(" mars-prod-v1 ")),
        ),
        (
            "conditional_restart_orchestration",
            Box::new(|value| {
                value["restart_orchestration"]["daemon_kill9"] =
                    json!("restart daemon if needed")
            }),
        ),
        (
            "invalid_data_dir",
            Box::new(|value| value["data_dir"] = json!("//var/lib/evoremote")),
        ),
        (
            "invalid_restart_orchestration",
            Box::new(|value| {
                value["restart_orchestration"]["runner_process_restart"] =
                    json!(format!("kill -9{}", " ".repeat(2050)));
            }),
        ),
    ];
    for (index, (expected_code, mutate)) in cases.into_iter().enumerate() {
        let mut candidate = value.clone();
        mutate(&mut candidate);
        let raw = candidate.to_string();
        let parsed = ProductionChecklist::from_json_str(&raw)
            .and_then(|parsed| parsed.validate().map(|_| parsed));
        let error = parsed.expect_err(&format!(
            "case {index} expected {expected_code}; manifest must be rejected: {candidate}"
        ));
        assert_eq!(error.code, expected_code, "case {index} detail={}", error.detail);
        let config_error = ProductionChecklist::from_json_str(&raw)
            .and_then(|parsed| DaemonConfig::from_production_checklist(&parsed).map(|_| ()))
            .expect_err(&format!("config derivation must reject: {candidate}"));
        assert_eq!(config_error.code, expected_code, "detail={}", config_error.detail);
    }

    // A private tunnel manifest opts into a non-loopback bind; the canonical
    // loopback+tunnel manifest does not.
    let mut tunnel_value = checklist_json();
    tunnel_value["bind"] = json!("10.0.0.5:7443");
    tunnel_value["exposure"] = json!("private_tunnel");
    tunnel_value["tunnel"] = json!("tailscale");
    let tunnel_checklist =
        ProductionChecklist::from_json_str(&tunnel_value.to_string()).expect("tunnel checklist");
    let tunnel_config =
        DaemonConfig::from_production_checklist(&tunnel_checklist).expect("tunnel config");
    assert!(tunnel_config.allow_non_loopback);
    assert_eq!(tunnel_config.bind.port(), 7443);

    // Booted-from-checklist daemon applies checklist limits and writes state
    // under the declared data directory.
    let env = TestEnv::new("checklist-boot", policy((32, 64), 80, (1 << 30, 2 << 30)));
    let mut boot_value = checklist_json();
    boot_value["bind"] = json!("127.0.0.1:0");
    boot_value["data_dir"] = json!(env.dir.to_string_lossy());
    boot_value["limits"]["max_active_migrations_per_tenant"] = json!(2);
    boot_value["limits"]["max_active_tasks_per_tenant"] = json!(2);
    boot_value["observability"]["quota_warn_percent"] = json!(50);
    boot_value["observability"]["storage_warn_bytes"] = json!(1);
    boot_value["observability"]["storage_critical_bytes"] = json!(1_000_000_000);
    let boot_checklist = ProductionChecklist::from_json_str(&boot_value.to_string())
        .expect("boot checklist");
    let mut config = DaemonConfig::from_production_checklist(&boot_checklist)
        .expect("boot checklist config");
    config.add_device_token(&env.token, env.tenant.clone(), id("device-a"), id("user-a"));
    let clock = env.clock.clone();
    config = config.with_clock(Box::new(move || clock.load(Ordering::SeqCst)));
    let daemon = RunningDaemon::start(config).expect("start daemon from checklist");
    let addr = daemon.addr();

    create_migration(addr, &env.token, "boot-1").assert_ok();
    create_migration(addr, &env.token, "boot-2").assert_ok();
    let overflow = create_migration(addr, &env.token, "boot-3");
    overflow.assert_error(429, "quota_exceeded");
    assert_eq!(overflow.json["details"]["scope"], "active_migrations");
    assert_eq!(overflow.json["details"]["limit"], 2);

    let snapshot = observability(addr, &env.token);
    snapshot.assert_ok();
    assert_eq!(snapshot.json["quotas"]["active_migrations"]["limit"], 2);
    assert_eq!(snapshot.json["quotas"]["active_tasks"]["limit"], 2);
    assert_eq!(snapshot.json["quotas"]["active_migrations"]["warn_percent"], 50);
    assert_eq!(snapshot.json["quotas"]["storage_bytes"]["warn_bytes"], 1);
    assert_eq!(
        snapshot.json["quotas"]["storage_bytes"]["critical_bytes"],
        1_000_000_000
    );
    let alerts = alert_codes(&snapshot.json);
    assert!(alerts.contains("quota_critical_active_migrations"));
    assert!(alerts.contains("storage_warning"));

    daemon.shutdown();
    assert!(env.data_path().exists(), "state file lives under checklist data_dir");
    assert!(env.dir.join("owner.lock").exists());
}

#[test]
fn daemon_config_rejects_invalid_production_policy() {
    let env = TestEnv::new("invalid-policy", policy((1, 64), 80, (1 << 30, 2 << 30)));
    let cases: Vec<(&str, ProductionPolicy)> = vec![
        ("invalid_limits", policy((0, 64), 80, (1 << 30, 2 << 30))),
        ("invalid_limits", policy((64, 0), 80, (1 << 30, 2 << 30))),
        ("invalid_limits", policy((100_001, 64), 80, (1 << 30, 2 << 30))),
        ("invalid_observability", policy((64, 64), 0, (1 << 30, 2 << 30))),
        ("invalid_observability", policy((64, 64), 100, (1 << 30, 2 << 30))),
        ("invalid_observability", policy((64, 64), 80, (0, 2 << 30))),
        ("invalid_observability", policy((64, 64), 80, (2 << 30, 2 << 30))),
        ("invalid_observability", policy((64, 64), 80, (2 << 30, 1 << 30))),
        (
            "invalid_retention",
            ProductionPolicy {
                idempotency_retention_ms: 1000,
                ..policy((64, 64), 80, (1 << 30, 2 << 30))
            },
        ),
    ];
    for (expected_code, invalid) in cases {
        let error = match DaemonConfig::loopback(env.data_path()).with_production_policy(invalid) {
            Ok(_) => panic!("invalid production policy must be rejected by DaemonConfig"),
            Err(error) => error,
        };
        assert_eq!(error.code, expected_code, "detail={}", error.detail);
    }
    let mut authority = evoremote_controller::execution::Authority::open(env.dir.join("policy.json"))
        .expect("open authority");
    let error = authority
        .set_production_policy(policy((0, 64), 80, (1 << 30, 2 << 30)))
        .expect_err("invalid production policy must be rejected by Authority");
    assert_eq!(error.code, "invalid_limits");
}

#[test]
fn quota_429_http_status_line_and_envelope_match_docs() {
    let env = TestEnv::new("quota-429-schema", policy((1, 64), 80, (1 << 30, 2 << 30)));
    let daemon = env.start();
    let addr = daemon.addr();
    create_migration(addr, &env.token, "first").assert_ok();
    let rejected = create_migration(addr, &env.token, "second");
    rejected.assert_error(429, "quota_exceeded");
    assert_eq!(
        rejected.status_line, "HTTP/1.1 429 Too Many Requests",
        "429 reason phrase must be Too Many Requests"
    );
    let object = rejected.json.as_object().expect("json object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "authoritative_state_required",
            "code",
            "details",
            "message",
            "operation_id",
            "status"
        ],
        "429 envelope must match docs/20; body={}",
        rejected.text
    );
    assert!(!object.contains_key("service_blocked"));
    assert_eq!(rejected.json["code"], "quota_exceeded");
    assert_eq!(rejected.json["status"], 429);
    assert_eq!(
        rejected.json["message"],
        "tenant active migration quota exceeded (1/1)"
    );
    assert_eq!(rejected.json["operation_id"], Value::Null);
    assert_eq!(rejected.json["authoritative_state_required"], false);
    let details = rejected.json["details"].as_object().expect("details object");
    let mut detail_keys: Vec<&str> = details.keys().map(String::as_str).collect();
    detail_keys.sort_unstable();
    assert_eq!(
        detail_keys,
        vec![
            "limit",
            "occurred_at_unix_ms",
            "operation",
            "scope",
            "tenant_id",
            "used"
        ],
        "details schema mismatch; body={}",
        rejected.text
    );
    assert_eq!(rejected.json["details"]["scope"], "active_migrations");
    assert_eq!(rejected.json["details"]["used"], 1);
    assert_eq!(rejected.json["details"]["limit"], 1);
    assert_eq!(rejected.json["details"]["operation"], "create_migration");
    assert_eq!(rejected.json["details"]["tenant_id"], "tenant-a");
    assert_eq!(
        rejected.json["details"]["occurred_at_unix_ms"],
        json!(env.now())
    );
    let events = audit(addr, &env.token);
    let rejection: Vec<&Value> = events
        .iter()
        .filter(|event| event["outcome"] == "rejected:quota_exceeded")
        .collect();
    assert_eq!(rejection.len(), 1);
    assert_eq!(rejection[0]["tenant_id"], "tenant-a");
    assert_eq!(rejection[0]["operation"], "create_migration");
    assert_eq!(rejection[0]["occurred_at_unix_ms"], json!(env.now()));
    assert_eq!(rejection[0]["migration_id"], "second-mig");
}

#[test]
fn reverse_migration_quota_counts_resumed_source_and_audits_rejection() {
    let env = TestEnv::new("reverse-quota", policy((1, 64), 80, (1 << 30, 2 << 30)));
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = resumed_flow(addr, &env.token, &env.pairing_token, "forward");

    let task = http_request(
        addr,
        "GET",
        &format!("/v1/tasks/{}", flow.task_id),
        Some(&env.token),
        &[],
        &[],
    );
    task.assert_ok();
    assert_eq!(task.json["task"]["phase"], "resumed");

    let before = observability(addr, &env.token);
    before.assert_ok();
    assert_eq!(before.json["counters"]["migrations_total"], 1);
    assert_eq!(before.json["counters"]["migrations_by_phase"]["resumed"], 1);
    assert_eq!(before.json["counters"]["active_migrations"], 0);
    assert_eq!(before.json["quotas"]["active_migrations"]["used"], 0);
    assert_eq!(before.json["quotas"]["active_migrations"]["limit"], 1);
    assert_eq!(before.json["quotas"]["active_migrations"]["remaining"], 1);

    let reverse_request = reverse_migration_request(&flow, "reverse-mig");
    let rejected = post_control(
        addr,
        &env.token,
        &format!("/v1/tasks/{}/reverse-migrations", flow.task_id),
        reverse_request.clone(),
    );
    rejected.assert_error(429, "quota_exceeded");
    assert_eq!(rejected.status_line, "HTTP/1.1 429 Too Many Requests");
    assert_eq!(rejected.json["details"]["scope"], "active_migrations");
    assert_eq!(rejected.json["details"]["used"], 1);
    assert_eq!(rejected.json["details"]["limit"], 1);
    assert_eq!(rejected.json["details"]["operation"], "reverse_migration");
    assert_eq!(rejected.json["details"]["tenant_id"], "tenant-a");
    assert_eq!(
        rejected.json["details"]["occurred_at_unix_ms"],
        json!(env.now())
    );

    let events = audit(addr, &env.token);
    let quota_rejections: Vec<&Value> = events
        .iter()
        .filter(|event| {
            event["outcome"] == "rejected:quota_exceeded"
                && event["operation"] == "reverse_migration"
        })
        .collect();
    assert_eq!(quota_rejections.len(), 1, "reverse quota rejection must be audited");
    assert_eq!(quota_rejections[0]["tenant_id"], "tenant-a");
    assert_eq!(quota_rejections[0]["operation"], "reverse_migration");
    assert_eq!(quota_rejections[0]["occurred_at_unix_ms"], json!(env.now()));
    assert_eq!(quota_rejections[0]["migration_id"], "reverse-mig");
    assert_eq!(quota_rejections[0]["task_id"], flow.task_id);

    let after_reject = observability(addr, &env.token);
    after_reject.assert_ok();
    assert_eq!(after_reject.json["counters"]["migrations_total"], 1);
    assert_eq!(after_reject.json["counters"]["active_migrations"], 0);
    assert_eq!(after_reject.json["quotas"]["active_migrations"]["used"], 0);

    daemon.shutdown();
    let restarted = RunningDaemon::start(
        env.config_with_policy(policy((2, 64), 80, (1 << 30, 2 << 30))),
    )
    .expect("restart with limit 2");
    let retry = post_control(
        restarted.addr(),
        &env.token,
        &format!("/v1/tasks/{}/reverse-migrations", flow.task_id),
        reverse_request,
    );
    retry.assert_ok();
    assert_eq!(retry.json["migration"]["phase"], "preparing");
    assert_eq!(retry.json["migration"]["direction"], "reverse");
    assert_eq!(retry.json["migration"]["migration_id"], "reverse-mig");

    let events_after = audit(restarted.addr(), &env.token);
    assert!(
        events_after.iter().any(|event| {
            event["operation"] == "reverse_migration" && event["outcome"] == "applied"
        }),
        "admitted reverse migration must be audited"
    );
    assert_eq!(
        events_after
            .iter()
            .filter(|event| event["outcome"] == "rejected:quota_exceeded")
            .count(),
        1
    );
    let after_admit = observability(restarted.addr(), &env.token);
    after_admit.assert_ok();
    assert_eq!(after_admit.json["counters"]["migrations_total"], 2);
    assert_eq!(after_admit.json["counters"]["migrations_by_phase"]["resumed"], 1);
    assert_eq!(after_admit.json["counters"]["migrations_by_phase"]["preparing"], 1);
    assert_eq!(after_admit.json["counters"]["active_migrations"], 1);
    assert_eq!(after_admit.json["counters"]["active_tasks"], 1);
    assert_eq!(after_admit.json["quotas"]["active_migrations"]["used"], 1);
    assert_eq!(after_admit.json["quotas"]["active_migrations"]["limit"], 2);
    assert_eq!(after_admit.json["quotas"]["active_migrations"]["remaining"], 1);
}

/// Scratch-copy mutation probes. Each probe copies the controller crate to a
/// fresh temp directory, plants one defect, and runs one anchor test as its
/// own package. The product tree is never edited. A zero exit means the probe
/// did not catch the defect.
#[test]
fn m3_mutation_probes_turn_red_on_scratch_copies() {
    let probes = [
        MutationProbe {
            name: "quota-admit-all",
            file: "src/production.rs",
            needle: "pub fn check_quota( // m3-mutation:quota-gate",
            replacement: "pub fn check_quota( // m3-mutation:quota-gate\n    limits: &ProductionLimits,\n    _active_migrations: usize,\n    _active_tasks: usize,\n    _operation: &str,\n) -> Result<(), ProtocolError> {\n    let _ = limits;\n    return Ok(());\n}\nfn check_quota_replaced(",
            anchor: "quota_admission_is_audited_and_atomic_under_16_thread_concurrency",
        },
        MutationProbe {
            name: "observability-cross-tenant",
            file: "src/execution.rs",
            needle: ".filter(|migration| migration.tenant_id == *tenant_id) // m3-mutation:tenant-scope",
            replacement: ".filter(|_migration| true) // m3-mutation:tenant-scope",
            anchor: "observability_requires_auth_and_does_not_leak_across_tenants",
        },
        MutationProbe {
            name: "checklist-admit-all",
            file: "src/production.rs",
            needle: "pub fn validate(&self) -> Result<ValidatedChecklist, ChecklistError> { // m3-mutation:checklist-gate",
            replacement: "pub fn validate(&self) -> Result<ValidatedChecklist, ChecklistError> { // m3-mutation:checklist-gate\n        return Ok(ValidatedChecklist {\n            bind: \"127.0.0.1:1\".parse().expect(\"loopback\"),\n            data_dir: PathBuf::from(\"/var/lib/evoremote\"),\n            policy: ProductionPolicy::default(),\n        });",
            anchor: "deployment_checklist_is_fixed_restart_fail_closed",
        },
        MutationProbe {
            name: "private-bind-admit-all",
            file: "src/production.rs",
            needle: "fn is_private_or_loopback_bind(ip: IpAddr) -> bool {",
            replacement: "fn is_private_or_loopback_bind(_ip: IpAddr) -> bool {\n    return true;\n}\nfn is_private_or_loopback_bind_original(ip: IpAddr) -> bool {",
            anchor: "deployment_checklist_is_fixed_restart_fail_closed",
        },
        MutationProbe {
            name: "reverse-source-not-counted",
            file: "src/execution.rs",
            needle: "            // m3-mutation:reverse-source-occupancy\n            active_migrations += 1;\n            active_tasks.insert(task_id.clone());",
            replacement: "            // m3-mutation:reverse-source-occupancy\n            let _ = task_id;",
            anchor: "reverse_migration_quota_counts_resumed_source_and_audits_rejection",
        },
        MutationProbe {
            name: "429-error-reason",
            file: "src/daemon.rs",
            needle: "429 => \"Too Many Requests\",",
            replacement: "429 => \"Error\",",
            anchor: "quota_429_http_status_line_and_envelope_match_docs",
        },
    ];
    for probe in probes {
        let output = run_mutation_probe(&probe);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "mutation {} must fail its anchor {}; mutating the product tree is the control that the anchor is real; stdout={stdout} stderr={stderr}",
            probe.name, probe.anchor
        );
        assert!(
            stdout.contains(&format!("test {} ... FAILED", probe.anchor)),
            "mutation {} must make the anchor test itself run and fail, not fail to compile; stdout={stdout} stderr={stderr}",
            probe.name
        );
        assert!(
            stdout.contains("test result: FAILED"),
            "mutation {} must produce a failed test run, not a compile or harness error; stdout={stdout} stderr={stderr}",
            probe.name
        );
        assert!(
            !stderr.contains("could not compile"),
            "mutation {} must fail an assertion instead of failing to compile; stderr={stderr}",
            probe.name
        );
    }
}

struct MutationProbe {
    name: &'static str,
    file: &'static str,
    needle: &'static str,
    replacement: &'static str,
    anchor: &'static str,
}

fn run_mutation_probe(probe: &MutationProbe) -> std::process::Output {
    let serial = DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
    let scratch = std::env::temp_dir().join(format!(
        "evoremote-m3-mutation-{}-{}-{serial}",
        probe.name,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&scratch);
    let crate_src = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_src = crate_src
        .parent()
        .and_then(Path::parent)
        .expect("repo root");
    copy_tree(&repo_src.join("crates/evoremote-protocol"), &scratch.join("crates/evoremote-protocol"));
    copy_tree(&crate_src, &scratch.join("crates/evoremote-controller"));
    std::fs::write(
        scratch.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/evoremote-protocol\", \"crates/evoremote-controller\"]\nresolver = \"2\"\n",
    )
    .expect("write scratch workspace");
    // Keep the mutation package building only the files it needs. The copy
    // still contains tests that pull sibling crates; drop those tests.
    let tests_dir = scratch.join("crates/evoremote-controller/tests");
    for entry in std::fs::read_dir(&tests_dir).expect("list tests") {
        let entry = entry.expect("test entry");
        if entry.file_name() != "m3_production.rs" {
            let path = entry.path();
            if path.is_file() {
                std::fs::remove_file(&path).expect("drop sibling test");
            }
        }
    }

    let target = scratch.join("crates/evoremote-controller").join(probe.file);
    let source = std::fs::read_to_string(&target).expect("read mutation target");
    let count = source.matches(probe.needle).count();
    assert_eq!(
        count, 1,
        "mutation {} needle must match exactly once in {}",
        probe.name, probe.file
    );
    std::fs::write(&target, source.replacen(probe.needle, probe.replacement, 1))
        .expect("plant mutation");

    let output = std::process::Command::new("cargo")
        .args([
            "test",
            "-p",
            "evoremote-controller",
            "--test",
            "m3_production",
            probe.anchor,
            "--",
            "--exact",
            "--test-threads=1",
        ])
        .current_dir(&scratch)
        .env("CARGO_TARGET_DIR", scratch.join("target"))
        .output()
        .expect("run mutated cargo test");
    let _ = std::fs::remove_dir_all(&scratch);
    output
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create copy dest");
    for entry in std::fs::read_dir(from).expect("read copy source") {
        let entry = entry.expect("copy entry");
        let name = entry.file_name();
        if name == "target" {
            continue;
        }
        let dest = to.join(&name);
        if entry.file_type().expect("file type").is_dir() {
            copy_tree(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), dest).expect("copy file");
        }
    }
}
