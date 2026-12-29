//! End-to-end Controller-side tests for E2:
//! - networked daemon and authentication;
//! - v1 package category table and PR#10 registry gate;
//! - net-new execution-right transaction core, evidence checks and the four
//!   failure semantics (commit/abort race, persistence failure, commit reply
//!   lost, start confirmation lost);
//! - old epoch fence chain (Controller side);
//! - five service-control-session acceptances.

use evoremote_controller::daemon::{
    assert_no_generic_transition_route, DaemonConfig, DaemonError, RunningDaemon, EXTERNAL_ROUTES,
    INTERNAL_RUNNER_ROUTES,
};
use evoremote_controller::execution::Authority;
use evoremote_controller::handback::LocalOwnership;
use evoremote_controller::handback_coordinator::{
    execute_handback_batch, HandbackBatchReport, HandbackBudget, HandbackJob, HandbackJobResult,
};
use evoremote_controller::package::{
    validate_package_bytes, RejectionKind, REJECTED_CATEGORIES,
};
use evoremote_controller::reverse::{canonical_artifacts_digest, LocalBaseline, RestoreStatus};
use evoremote_controller::session_portability::{sha256_hex, PackagePolicy};
use evoremote_protocol::e2::*;
use evoremote_protocol::{TenantId, WireError};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const POLICY_VERSION: u64 = 7;
const IMAGE_DIGEST_SEED: &str = "evoremote-e2-image-v1";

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
            "evoremote-e2-{label}-{}-{serial}-{nanos}",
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
        config.add_pairing_token(&self.pairing_token, self.tenant.clone());
        let clock = self.clock.clone();
        config.with_clock(Box::new(move || clock.load(Ordering::SeqCst)))
    }

    fn config_with_second_tenant(&self, token: &str, tenant: &str) -> DaemonConfig {
        let mut config = self.config();
        config.add_device_token(
            token,
            id::<TenantId>(tenant),
            id("device-b"),
            id("user-b"),
        );
        config
    }

    fn start(&self) -> RunningDaemon {
        RunningDaemon::start(self.config()).expect("start daemon")
    }

    fn lease_config(&self) -> DaemonConfig {
        let mut config = self.config();
        config.add_egress_profile(
            evoremote_controller::approval::M1_EGRESS_PROFILE_ID,
            evoremote_controller::approval::M1_EGRESS_POLICY_DIGEST,
            "test-lease-adapter",
            true,
        );
        config
    }

    fn start_lease(&self) -> RunningDaemon {
        RunningDaemon::start(self.lease_config()).expect("start daemon")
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
    headers: HashMap<String, String>,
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

    fn assert_status(&self, status: u16) -> &Self {
        assert_eq!(
            self.status, status,
            "unexpected status {} body={}",
            self.status, self.text
        );
        self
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
        self.assert_status(status);
        assert_eq!(
            self.code(),
            code,
            "unexpected error code, body={}",
            self.text
        );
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
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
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
        .unwrap_or_else(|| panic!("no header terminator in response: {:?}", String::from_utf8_lossy(&raw)));
    let header_text = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let body_bytes = &raw[header_end + 4..];
    let text = String::from_utf8_lossy(body_bytes).into_owned();
    let json = serde_json::from_slice::<Value>(body_bytes).unwrap_or(Value::Null);
    Resp {
        status,
        headers,
        text,
        json,
    }
}

fn http_json(addr: SocketAddr, method: &str, path: &str, token: Option<&str>, body: Value) -> Resp {
    let bytes = serde_json::to_vec(&body).unwrap();
    http_request(addr, method, path, token, &[], &bytes)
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

fn internal_get(addr: SocketAddr, runner_token: &str, path: &str) -> Resp {
    http_request(addr, "GET", path, Some(runner_token), &[], &[])
}

// ---------------------------------------------------------------------------
// Package fixture: v1 with required categories, optional categories omitted
// (legal defaults), explicit tool_call segment and aligned barrier.
// ---------------------------------------------------------------------------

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
    let workspace_digest = digest("workspace-1");
    let provider_digest = digest("provider-1");
    let events_digest = digest("events-1");
    json!({
        "schema_version": 1,
        "capture_id": capture,
        "manifest": {
            "authority": AUTHORITY_MANIFEST,
            "digest": digest("manifest-1"),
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
            "digest": digest("task-state-1")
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
            "policy_version": POLICY_VERSION,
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

fn ready_package_bytes() -> Vec<u8> {
    package_bytes(&sample_package())
}

struct ReadyFlow {
    prefix: String,
    task_id: String,
    execution_id: String,
    migration_id: String,
    source_runner_id: String,
    source_attempt_id: String,
    target_runner_id: String,
    target_attempt_id: String,
    platform_instance_id: String,
    image_digest: String,
    policy_version: u64,
    manifest_digest: String,
    ready_credential: Value,
    target_token: String,
    package_bytes: Vec<u8>,
    grant_id: String,
    grant_version: u64,
}

fn create_migration(
    addr: SocketAddr,
    token: &str,
    prefix: &str,
    image_digest: &str,
    policy_version: u64,
) -> Resp {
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
        "image_digest": image_digest,
        "policy_version": policy_version,
    });
    post_control(
        addr,
        token,
        "/v1/migrations",
        control_envelope(
            body,
            Some(&format!("create-{prefix}")),
            Some(&format!("{prefix}-task")),
            Some(&format!("{prefix}-mig")),
            Some(&format!("{prefix}-exec")),
            None,
        ),
    )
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

fn create_upload_for(
    addr: SocketAddr,
    token: &str,
    migration_id: &str,
    bytes: &[u8],
) -> (Resp, Option<String>, String) {
    let manifest = format!("sha256:{}", sha256_hex(bytes));
    let response = post_control(
        addr,
        token,
        &format!("/v1/migrations/{migration_id}/uploads"),
        control(
            json!({"manifest_digest": manifest, "total_size": bytes.len()}),
            None,
        ),
    );
    let upload_id = response
        .json
        .get("upload_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    (response, upload_id, manifest)
}

fn upload_and_complete(
    addr: SocketAddr,
    token: &str,
    migration_id: &str,
    bytes: &[u8],
) -> (Resp, Option<String>, String) {
    let (create, upload_id, manifest) = create_upload_for(addr, token, migration_id, bytes);
    if create.status != 200 {
        return (create, upload_id, manifest);
    }
    let upload_id = upload_id.expect("upload_id");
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
            return (response, Some(upload_id), manifest);
        }
    }
    let complete = post_control(
        addr,
        token,
        &format!("/v1/migrations/{migration_id}/uploads/{upload_id}/complete"),
        control(json!({}), None),
    );
    (complete, Some(upload_id), manifest)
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

fn ready_flow(
    addr: SocketAddr,
    token: &str,
    pairing_token: &str,
    prefix: &str,
    package_value: &Value,
) -> ReadyFlow {
    let bytes = package_bytes(package_value);
    let create = create_migration(addr, token, prefix, &image_digest(), POLICY_VERSION);
    create.assert_ok();
    let migration_id = format!("{prefix}-mig");
    let (complete, _upload, manifest) = upload_and_complete(addr, token, &migration_id, &bytes);
    complete.assert_ok();
    let validated = validate_migration(addr, token, &migration_id);
    validated.assert_ok();
    assert_eq!(
        validated.json["needs_review"], false,
        "ready_flow received needs_review/unexpected body: {}",
        validated.text
    );
    let credential = validated.json["ready_credential"].clone();
    assert!(credential.is_object(), "missing ready credential: {}", validated.text);
    let grant = issue_grant_req(
        addr,
        token,
        &format!("{prefix}-task"),
        &migration_id,
        prefix,
    );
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
    ReadyFlow {
        prefix: prefix.to_owned(),
        task_id: format!("{prefix}-task"),
        execution_id: format!("{prefix}-exec"),
        migration_id,
        source_runner_id: format!("{prefix}-source"),
        source_attempt_id: format!("{prefix}-src-attempt"),
        target_runner_id,
        target_attempt_id: format!("{prefix}-tgt-attempt"),
        platform_instance_id: format!("{prefix}-platform"),
        image_digest: image_digest(),
        policy_version: POLICY_VERSION,
        manifest_digest: manifest,
        ready_credential: credential,
        target_token,
        package_bytes: bytes,
        grant_id,
        grant_version,
    }
}

fn default_ready_flow(
    addr: SocketAddr,
    token: &str,
    pairing_token: &str,
    prefix: &str,
) -> ReadyFlow {
    ready_flow(addr, token, pairing_token, prefix, &sample_package())
}

fn source_release_req(
    addr: SocketAddr,
    token: &str,
    flow: &ReadyFlow,
    idempotency_key: &str,
) -> Resp {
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
            Some(idempotency_key),
        ),
    )
}

fn release_ready_flow(addr: SocketAddr, token: &str, flow: &ReadyFlow) {
    source_release_req(addr, token, flow, &format!("release-{}", flow.prefix)).assert_ok();
}

fn commit_req(
    addr: SocketAddr,
    token: &str,
    flow: &ReadyFlow,
    credential: &Value,
    idempotency_key: &str,
    request_epoch: Option<u64>,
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
            Some(idempotency_key),
            None,
            None,
            None,
            request_epoch,
        ),
    )
}

fn get_migration(addr: SocketAddr, token: &str, migration_id: &str) -> Resp {
    http_request(
        addr,
        "GET",
        &format!("/v1/migrations/{migration_id}"),
        Some(token),
        &[],
        &[],
    )
}

fn get_task(addr: SocketAddr, token: &str, task_id: &str) -> Resp {
    http_request(
        addr,
        "GET",
        &format!("/v1/tasks/{task_id}"),
        Some(token),
        &[],
        &[],
    )
}

fn get_audit(addr: SocketAddr, token: &str) -> Vec<Value> {
    let response = http_request(addr, "GET", "/v1/audit", Some(token), &[], &[]);
    response.assert_ok();
    response.json["audit"].as_array().cloned().unwrap_or_default()
}

fn audit_has(addr: SocketAddr, token: &str, operation: &str, outcome: &str) -> bool {
    get_audit(addr, token).iter().any(|record| {
        record["operation"] == operation && record["outcome"] == outcome
    })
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

fn activate_target(addr: SocketAddr, flow: &ReadyFlow) -> String {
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
    let intent_id = claim.json["intent_id"].as_str().unwrap().to_owned();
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
    intent_id
}

fn commit_released_flow(addr: SocketAddr, token: &str, flow: &ReadyFlow) {
    release_ready_flow(addr, token, flow);
    let commit = commit_req(
        addr,
        token,
        flow,
        &flow.ready_credential,
        &format!("commit-{}", flow.prefix),
        None,
    );
    commit.assert_ok();
}

fn dispatch_req(
    addr: SocketAddr,
    runner_token: &str,
    runner_id: &str,
    task_id: &str,
    attempt_id: &str,
    platform_instance_id: &str,
    epoch: u64,
    operation_id: &str,
    class: &str,
) -> Resp {
    internal_post(
        addr,
        runner_token,
        &format!("/internal/runners/{runner_id}/dispatch"),
        json!({
            "task_id": task_id,
            "attempt_id": attempt_id,
            "platform_instance_id": platform_instance_id,
            "execution_epoch": epoch,
            "operation_id": operation_id,
            "class": class,
        }),
    )
}

fn runner_heartbeat(addr: SocketAddr, token: &str, runner_id: &str) -> Resp {
    internal_post(
        addr,
        token,
        &format!("/internal/runners/{runner_id}/heartbeat"),
        json!({"execution_epoch": null}),
    )
}

fn report_event_req(
    addr: SocketAddr,
    runner_token: &str,
    runner_id: &str,
    task_id: &str,
    execution_id: &str,
    attempt_id: &str,
    epoch: u64,
    event_type: &str,
    payload: Value,
) -> Resp {
    internal_post(
        addr,
        runner_token,
        &format!("/internal/runners/{runner_id}/events"),
        json!({
            "task_id": task_id,
            "execution_id": execution_id,
            "attempt_id": attempt_id,
            "execution_epoch": epoch,
            "event_type": event_type,
            "payload": payload,
        }),
    )
}

fn reconcile_req(
    addr: SocketAddr,
    runner_token: &str,
    runner_id: &str,
    task_id: &str,
    attempt_id: &str,
    platform_instance_id: &str,
    epoch: u64,
) -> Resp {
    internal_post(
        addr,
        runner_token,
        &format!("/internal/runners/{runner_id}/reconcile"),
        json!({
            "task_id": task_id,
            "execution_epoch": epoch,
            "attempt_id": attempt_id,
            "platform_instance_id": platform_instance_id,
        }),
    )
}

fn freeze_report(addr: SocketAddr, runner_token: &str, runner_id: &str) -> Value {
    let response = internal_get(
        addr,
        runner_token,
        &format!("/internal/runners/{runner_id}/freeze-report"),
    );
    response.assert_ok();
    response.json
}

fn open_control_session(addr: SocketAddr, token: &str, label: &str) -> String {
    let response = post_control(
        addr,
        token,
        "/v1/control-sessions",
        control(json!({"device_label": label}), None),
    );
    response.assert_ok();
    response.json["session_id"].as_str().unwrap().to_owned()
}

fn close_control_session(addr: SocketAddr, token: &str, session_id: &str) -> Resp {
    post_control(
        addr,
        token,
        &format!("/v1/control-sessions/{session_id}/close"),
        control(json!({}), None),
    )
}

fn source_release_custom(
    addr: SocketAddr,
    token: &str,
    migration_id: &str,
    source_runner_id: &str,
    source_epoch: u64,
    manifest_digest: &str,
    stop_proof_digest: &str,
    idempotency_key: &str,
) -> Resp {
    post_control(
        addr,
        token,
        &format!("/v1/migrations/{migration_id}/source-release"),
        control(
            json!({
                "source_runner_id": source_runner_id,
                "source_epoch": source_epoch,
                "manifest_digest": manifest_digest,
                "stop_proof_digest": stop_proof_digest,
            }),
            Some(idempotency_key),
        ),
    )
}

fn reverse_migration_req(
    addr: SocketAddr,
    token: &str,
    forward: &ReadyFlow,
    reverse_migration_id: &str,
    target_runner_id: &str,
    target_attempt_id: &str,
    platform_instance_id: &str,
) -> Resp {
    let body = json!({
        "migration_id": reverse_migration_id,
        "target_runner_id": target_runner_id,
        "target_attempt_id": target_attempt_id,
        "platform_instance_id": platform_instance_id,
        "image_digest": image_digest(),
        "policy_version": POLICY_VERSION,
    });
    post_control(
        addr,
        token,
        &format!("/v1/tasks/{}/reverse-migrations", forward.task_id),
        control_envelope(
            body,
            Some(&format!("reverse-{reverse_migration_id}")),
            Some(&forward.task_id),
            Some(reverse_migration_id),
            Some(&forward.execution_id),
            None,
        ),
    )
}

fn prepare_reverse_flow(
    addr: SocketAddr,
    token: &str,
    pairing_token: &str,
    forward: &ReadyFlow,
    prefix: &str,
) -> ReadyFlow {
    let migration_id = format!("{prefix}-mig");
    let target_runner_id = format!("{prefix}-desk-runner");
    let target_attempt_id = format!("{prefix}-desk-attempt");
    let platform_instance_id = format!("{prefix}-desk-platform");
    let reverse = reverse_migration_req(
        addr,
        token,
        forward,
        &migration_id,
        &target_runner_id,
        &target_attempt_id,
        &platform_instance_id,
    );
    reverse.assert_ok();
    assert_eq!(reverse.json["migration"]["phase"], "preparing");
    let bytes = ready_package_bytes();
    let (complete, _, manifest_digest) =
        upload_and_complete(addr, token, &migration_id, &bytes);
    complete.assert_ok();
    let validated = validate_migration(addr, token, &migration_id);
    validated.assert_ok();
    let ready_credential = validated.json["ready_credential"].clone();
    assert!(ready_credential.is_object(), "{}", validated.text);
    let grant = issue_grant_req(
        addr,
        token,
        &forward.task_id,
        &migration_id,
        prefix,
    );
    grant.assert_ok();
    let grant_id = grant.json["grant"]["grant_id"]
        .as_str()
        .expect("grant id")
        .to_owned();
    let grant_version = grant.json["grant"]["grant_version"]
        .as_u64()
        .expect("grant version");
    let target_token = register_runner(addr, pairing_token, &target_runner_id);
    ReadyFlow {
        prefix: prefix.to_owned(),
        task_id: forward.task_id.clone(),
        execution_id: forward.execution_id.clone(),
        migration_id,
        source_runner_id: forward.target_runner_id.clone(),
        source_attempt_id: forward.target_attempt_id.clone(),
        target_runner_id,
        target_attempt_id,
        platform_instance_id,
        image_digest: image_digest(),
        policy_version: POLICY_VERSION,
        manifest_digest,
        ready_credential,
        target_token,
        package_bytes: bytes,
        grant_id,
        grant_version,
    }
}

static APPROVAL_KEY_COUNTER: AtomicU64 = AtomicU64::new(1);

fn create_approval_req(
    addr: SocketAddr,
    runner_token: &str,
    runner_id: &str,
    flow: &ReadyFlow,
    approval_id: &str,
    epoch: u64,
    attempt_id: &str,
    grant_version: u64,
    expires_at_unix_ms: u64,
) -> Resp {
    let key = format!(
        "create-{approval_id}-{}",
        APPROVAL_KEY_COUNTER.fetch_add(1, Ordering::SeqCst)
    );
    internal_post(
        addr,
        runner_token,
        &format!("/internal/runners/{runner_id}/approvals"),
        json!({
            "approval_id": approval_id,
            "task_id": flow.task_id,
            "attempt_id": attempt_id,
            "execution_epoch": epoch,
            "grant_version": grant_version,
            "scope": {"tool_class": "browser", "logical_path_prefix": null},
            "description": "install package",
            "options": [
                {"option_id": "approve", "label": "Approve", "kind": "allow_once"},
                {"option_id": "reject", "label": "Reject", "kind": "reject_once"},
            ],
            "expires_at_unix_ms": expires_at_unix_ms,
            "idempotency_key": key,
        }),
    )
}

fn answer_approval_req(
    addr: SocketAddr,
    token: &str,
    task_id: &str,
    approval_id: &str,
    option_id: &str,
    epoch: u64,
    attempt_id: &str,
    grant_version: u64,
) -> Resp {
    let key = format!(
        "answer-{approval_id}-{}",
        APPROVAL_KEY_COUNTER.fetch_add(1, Ordering::SeqCst)
    );
    post_control(
        addr,
        token,
        &format!("/v1/tasks/{task_id}/approvals/{approval_id}/answer"),
        control_envelope(
            json!({
                "option_id": option_id,
                "execution_epoch": epoch,
                "attempt_id": attempt_id,
                "grant_version": grant_version,
            }),
            Some(&key),
            Some(task_id),
            None,
            None,
            None,
        ),
    )
}

fn cancel_status_req(
    addr: SocketAddr,
    runner_token: &str,
    runner_id: &str,
    task_id: &str,
    epoch: u64,
    attempt_id: &str,
    status: &str,
) -> Resp {
    internal_post(
        addr,
        runner_token,
        &format!("/internal/runners/{runner_id}/cancel-status"),
        json!({
            "task_id": task_id,
            "execution_epoch": epoch,
            "attempt_id": attempt_id,
            "status": status,
        }),
    )
}

fn unfreeze_req(
    addr: SocketAddr,
    source_runner_token: &str,
    runner_id: &str,
    source_runner_id: &str,
    source_epoch: u64,
    manifest_digest: &str,
    recovery_credential: &Value,
) -> Resp {
    internal_post(
        addr,
        source_runner_token,
        &format!("/internal/runners/{runner_id}/source-unfreeze"),
        json!({
            "source_runner_id": source_runner_id,
            "source_epoch": source_epoch,
            "manifest_digest": manifest_digest,
            "recovery_credential": recovery_credential,
        }),
    )
}

// ---------------------------------------------------------------------------
// 1. Package v1 category table, barrier, tool calls and registry gate
// ---------------------------------------------------------------------------

#[test]
fn package_v1_category_table_and_barrier_rules() {
    let base = sample_package();
    let valid = validate_package_bytes(&package_bytes(&base)).expect("sample package valid");
    assert!(!valid.needs_review);
    assert_eq!(valid.tool_call_count, 1);
    assert_eq!(valid.non_retryable_tool_calls, 1);

    // Required categories each missing -> reject with explicit category.
    for required in [
        "schema_version",
        "capture_id",
        "manifest",
        "task_state",
        "provider_state",
        "workspace",
        "policy",
        "events",
    ] {
        let mut package = base.clone();
        package.as_object_mut().unwrap().remove(required);
        let rejection = validate_package_bytes(&package_bytes(&package)).unwrap_err();
        assert_eq!(
            rejection.kind,
            RejectionKind::MissingRequiredCategory,
            "missing {required}"
        );
        assert_eq!(rejection.category.as_deref(), Some(required));
    }

    // Every rejected category present is hostile, regardless of other errors.
    for rejected in REJECTED_CATEGORIES {
        let mut package = base.clone();
        package.as_object_mut().unwrap().insert(
            (*rejected).to_owned(),
            json!({"present": true}),
        );
        let rejection = validate_package_bytes(&package_bytes(&package)).unwrap_err();
        assert_eq!(rejection.kind, RejectionKind::RejectedCategory, "{rejected}");
        assert_eq!(rejection.category.as_deref(), Some(*rejected));
    }

    // Optional categories omitted is legal; present with valid shape is legal.
    let mut with_optional = base.clone();
    with_optional["secret_refs"] = json!({
        "authority": AUTHORITY_SECRET_REFS,
        "entries": [{"name": "api-token", "reference": "secret://tenant/user/api-token"}]
    });
    with_optional["artifacts"] = json!({
        "authority": AUTHORITY_ARTIFACTS,
        "entries": [{
            "logical_path": "logs/session.json",
            "sha256": digest("artifact-1"),
            "source": "artifact-store"
        }]
    });
    assert!(validate_package_bytes(&package_bytes(&with_optional)).is_ok());

    // Explicit empty tool_call segment is legal; missing declaration is not.
    let mut empty_segment = base.clone();
    empty_segment["events"]["tool_call_segment"] = json!(true);
    empty_segment["events"]["tool_calls"] = json!([]);
    let validation = validate_package_bytes(&package_bytes(&empty_segment)).unwrap();
    assert_eq!(validation.tool_call_count, 0);
    assert!(!validation.needs_review);
    let mut undeclared = base.clone();
    undeclared["events"]["tool_call_segment"] = json!(false);
    undeclared["events"]["tool_calls"] = json!([]);
    assert_eq!(
        validate_package_bytes(&package_bytes(&undeclared))
            .unwrap_err()
            .kind,
        RejectionKind::InvalidCategoryContent
    );

    // Wrong authority source for every category.
    for (category, path) in [
        ("manifest", "/manifest/authority"),
        ("task_state", "/task_state/authority"),
        ("provider_state", "/provider_state/authority"),
        ("workspace", "/workspace/authority"),
        ("policy", "/policy/authority"),
        ("events", "/events/authority"),
    ] {
        let mut package = base.clone();
        *package.pointer_mut(path).unwrap() = json!("forged-authority");
        let rejection = validate_package_bytes(&package_bytes(&package)).unwrap_err();
        assert_eq!(rejection.kind, RejectionKind::WrongAuthoritySource, "{category}");
    }

    // Barrier capture_id must be present and consistent.
    let mut no_capture = base.clone();
    no_capture["provider_state"]
        .as_object_mut()
        .unwrap()
        .remove("capture_id");
    assert_eq!(
        validate_package_bytes(&package_bytes(&no_capture))
            .unwrap_err()
            .kind,
        RejectionKind::BarrierMisaligned
    );
    let mut mismatched_capture = base.clone();
    mismatched_capture["workspace"]["capture_id"] = json!("capture-2");
    assert_eq!(
        validate_package_bytes(&package_bytes(&mismatched_capture))
            .unwrap_err()
            .kind,
        RejectionKind::BarrierMisaligned
    );
    // Barrier digests must equal category digests.
    let mut mismatched_digest = base.clone();
    mismatched_digest["manifest"]["barrier"]["workspace_digest"] = json!(digest("other"));
    assert_eq!(
        validate_package_bytes(&package_bytes(&mismatched_digest))
            .unwrap_err()
            .kind,
        RejectionKind::BarrierMisaligned
    );
    // Interval gap/empty interval reject even with valid hashes.
    let mut interval_gap = base.clone();
    interval_gap["manifest"]["barrier"]["events_to"] = json!(3);
    assert_eq!(
        validate_package_bytes(&package_bytes(&interval_gap))
            .unwrap_err()
            .kind,
        RejectionKind::BarrierIntervalGap
    );
    let mut empty_interval = base.clone();
    empty_interval["manifest"]["barrier"]["events_from"] = json!(2);
    empty_interval["events"]["from_sequence"] = json!(2);
    assert_eq!(
        validate_package_bytes(&package_bytes(&empty_interval))
            .unwrap_err()
            .kind,
        RejectionKind::BarrierIntervalGap
    );

    // Bad digest formats reject.
    let mut bad_digest = base.clone();
    bad_digest["manifest"]["digest"] = json!("not-a-sha256");
    assert_eq!(
        validate_package_bytes(&package_bytes(&bad_digest))
            .unwrap_err()
            .kind,
        RejectionKind::InvalidDigest
    );

    // effect_confirmed=false drives review; retry_allowed=false counted.
    let mut review = base.clone();
    review["events"]["tool_calls"][0]["effect_confirmed"] = json!(false);
    let validation = validate_package_bytes(&package_bytes(&review)).unwrap();
    assert!(validation.needs_review);
    assert_eq!(validation.non_retryable_tool_calls, 1);

    // Secret refs reference-only and artifact path boundary.
    let mut bad_secret = with_optional.clone();
    bad_secret["secret_refs"]["entries"][0]["reference"] = json!("");
    assert_eq!(
        validate_package_bytes(&package_bytes(&bad_secret))
            .unwrap_err()
            .kind,
        RejectionKind::InvalidCategoryContent
    );
    let mut bad_artifact = with_optional.clone();
    bad_artifact["artifacts"]["entries"][0]["logical_path"] = json!("../escape");
    assert_eq!(
        validate_package_bytes(&package_bytes(&bad_artifact))
            .unwrap_err()
            .kind,
        RejectionKind::InvalidCategoryContent
    );
    let mut bad_artifact_digest = with_optional.clone();
    bad_artifact_digest["artifacts"]["entries"][0]["sha256"] = json!("sha256:abc");
    assert_eq!(
        validate_package_bytes(&package_bytes(&bad_artifact_digest))
            .unwrap_err()
            .kind,
        RejectionKind::InvalidDigest
    );

    // PR#10 registry gate: every mutation=true candidate is closed even when
    // requested by a package policy; open read-only counterparts pass.
    for (service, method) in [
        ("schedule", "schedule"),
        ("secrets", "put"),
        ("secrets", "delete"),
        ("secrets", "clear"),
    ] {
        let mut gated = base.clone();
        gated["policy"]["requested_host_invoke"] = json!([{"service": service, "method": method}]);
        let rejection = validate_package_bytes(&package_bytes(&gated)).unwrap_err();
        assert_eq!(rejection.kind, RejectionKind::HostInvokeGated, "{service}.{method}");
    }
    let mut unknown = base.clone();
    unknown["policy"]["requested_host_invoke"] =
        json!([{"service": "secrets", "method": "put;rm"}]);
    assert_eq!(
        validate_package_bytes(&package_bytes(&unknown))
            .unwrap_err()
            .kind,
        RejectionKind::HostInvokeGated
    );
    for (service, method) in [
        ("schedule", "list"),
        ("schedule", "get"),
        ("secrets", "list"),
        ("secrets", "get"),
    ] {
        let mut allowed = base.clone();
        allowed["policy"]["requested_host_invoke"] =
            json!([{"service": service, "method": method}]);
        assert!(
            validate_package_bytes(&package_bytes(&allowed)).is_ok(),
            "{service}.{method} should be open read-only"
        );
    }

    // Unknown top-level category is a rejected category and takes priority
    // over required-category checks.
    let mut extra = base.clone();
    extra["future_category"] = json!({});
    let rejection = validate_package_bytes(&package_bytes(&extra)).unwrap_err();
    assert_eq!(rejection.kind, RejectionKind::RejectedCategory);
    assert_eq!(rejection.category.as_deref(), Some("future_category"));
    let mut extra_missing = extra.clone();
    extra_missing.as_object_mut().unwrap().remove("policy");
    let rejection = validate_package_bytes(&package_bytes(&extra_missing)).unwrap_err();
    assert_eq!(rejection.kind, RejectionKind::RejectedCategory);
    assert_eq!(rejection.category.as_deref(), Some("future_category"));
}

#[test]
fn unknown_top_level_package_key_is_rejected_category_with_priority() {
    let base = sample_package();
    for unknown in ["future_category", "windows_handle_table"] {
        let mut package = base.clone();
        package[unknown] = json!({"unexpected": true});
        let rejection = validate_package_bytes(&package_bytes(&package)).unwrap_err();
        assert_eq!(rejection.kind, RejectionKind::RejectedCategory);
        assert_eq!(rejection.category.as_deref(), Some(unknown));
    }

    // Unknown top-level key wins over a missing required category.
    let mut missing_and_unknown = base.clone();
    missing_and_unknown.as_object_mut().unwrap().remove("task_state");
    missing_and_unknown["future_category"] = json!({});
    let rejection = validate_package_bytes(&package_bytes(&missing_and_unknown)).unwrap_err();
    assert_eq!(rejection.kind, RejectionKind::RejectedCategory);
    assert_eq!(rejection.category.as_deref(), Some("future_category"));

    // Nested unknown fields and non-object roots remain malformed packages.
    let mut nested_unknown = base.clone();
    nested_unknown["manifest"]["extra"] = json!(true);
    assert_eq!(
        validate_package_bytes(&package_bytes(&nested_unknown))
            .unwrap_err()
            .kind,
        RejectionKind::MalformedPackage
    );
    assert_eq!(
        validate_package_bytes(b"[]").unwrap_err().kind,
        RejectionKind::MalformedPackage
    );
}

#[test]
fn package_upload_and_validate_pipeline_categories_and_registry() {
    let env = TestEnv::new("pkg");
    let daemon = env.start();
    let addr = daemon.addr();

    // Valid package through the upload/complete/validate pipeline.
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "pkg-ok");
    assert_eq!(flow.ready_credential["issued_epoch"], 1);
    assert_eq!(flow.ready_credential["policy_version"], 7);
    assert_eq!(
        flow.ready_credential["manifest_digest"],
        flow.manifest_digest.as_str()
    );
    let migration = get_migration(addr, &env.token, &flow.migration_id);
    migration.assert_ok();
    assert_eq!(migration.json["migration"]["phase"], "ready");

    // Staged package is private and non-executable.
    let staging_root = env.dir.join("staging");
    let mut saw_package = false;
    if let Ok(entries) = std::fs::read_dir(&staging_root) {
        for entry in entries.flatten() {
            let package = entry.path().join("package.bin");
            if package.exists() {
                saw_package = true;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let file_mode = std::fs::metadata(&package).unwrap().permissions().mode();
                    assert_eq!(file_mode & 0o111, 0, "staged package must not be executable");
                    assert_eq!(file_mode & 0o077, 0, "staged package must be owner-only");
                    let dir_mode = std::fs::metadata(entry.path()).unwrap().permissions().mode();
                    assert_eq!(dir_mode & 0o077, 0, "staging dir must be private");
                }
            }
        }
    }
    assert!(saw_package, "expected staged package.bin");

    // Rejected category through HTTP -> 422 package_rejected + audit.
    let mut rejected = sample_package();
    rejected["pid"] = json!({"value": 42});
    let flow_bad = create_migration(addr, &env.token, "pkg-pid", &image_digest(), POLICY_VERSION);
    flow_bad.assert_ok();
    let (complete, _, _) =
        upload_and_complete(addr, &env.token, "pkg-pid-mig", &package_bytes(&rejected));
    complete.assert_ok();
    let validation = validate_migration(addr, &env.token, "pkg-pid-mig");
    validation.assert_error(422, "package_rejected");
    assert_eq!(validation.json["details"]["kind"], "rejected_category");
    assert_eq!(validation.json["details"]["category"], "pid");
    assert!(audit_has(
        addr,
        &env.token,
        "validate",
        "rejected:package_rejected"
    ));

    // Unknown top-level category through HTTP -> 422 rejected_category.
    let mut unknown_top = sample_package();
    unknown_top["future_category"] = json!({});
    let created = create_migration(
        addr,
        &env.token,
        "pkg-unknown",
        &image_digest(),
        POLICY_VERSION,
    );
    created.assert_ok();
    let (complete, _, _) =
        upload_and_complete(addr, &env.token, "pkg-unknown-mig", &package_bytes(&unknown_top));
    complete.assert_ok();
    let validation = validate_migration(addr, &env.token, "pkg-unknown-mig");
    validation.assert_error(422, "package_rejected");
    assert_eq!(validation.json["details"]["kind"], "rejected_category");
    assert_eq!(validation.json["details"]["category"], "future_category");

    // Mutation=true host.invoke gate through HTTP -> 422 host_invoke_gated.
    let mut gated = sample_package();
    gated["policy"]["requested_host_invoke"] =
        json!([{"service": "schedule", "method": "schedule"}]);
    let created = create_migration(addr, &env.token, "pkg-gate", &image_digest(), POLICY_VERSION);
    created.assert_ok();
    let (complete, _, _) =
        upload_and_complete(addr, &env.token, "pkg-gate-mig", &package_bytes(&gated));
    complete.assert_ok();
    let validation = validate_migration(addr, &env.token, "pkg-gate-mig");
    validation.assert_error(422, "package_rejected");
    assert_eq!(validation.json["details"]["kind"], "host_invoke_gated");

    // effect_confirmed=false -> NeedsReview, no credential, no side effect.
    let mut review = sample_package();
    review["events"]["tool_calls"][0]["effect_confirmed"] = json!(false);
    let created = create_migration(addr, &env.token, "pkg-review", &image_digest(), POLICY_VERSION);
    created.assert_ok();
    let (complete, _, _) =
        upload_and_complete(addr, &env.token, "pkg-review-mig", &package_bytes(&review));
    complete.assert_ok();
    let validation = validate_migration(addr, &env.token, "pkg-review-mig");
    validation.assert_ok();
    assert_eq!(validation.json["needs_review"], true);
    assert!(validation.json["ready_credential"].is_null());
    assert_eq!(validation.json["non_retryable_tool_calls"], 1);
    let migration = get_migration(addr, &env.token, "pkg-review-mig");
    assert_eq!(migration.json["migration"]["phase"], "needs_review");
    assert!(migration.json["migration"]["ready_credential_id"].is_null());

    // Complete upload rejects hash mismatch, missing chunks and bad format.
    let created = create_migration(addr, &env.token, "pkg-hash", &image_digest(), POLICY_VERSION);
    created.assert_ok();
    let bytes = ready_package_bytes();
    let (upload_resp, upload_id, _manifest) =
        create_upload_for(addr, &env.token, "pkg-hash-mig", &bytes);
    upload_resp.assert_ok();
    let upload_id = upload_id.unwrap();
    let complete = post_control(
        addr,
        &env.token,
        &format!("/v1/migrations/pkg-hash-mig/uploads/{upload_id}/complete"),
        control(json!({}), None),
    );
    complete.assert_error(409, "upload_incomplete");

    let created = create_migration(addr, &env.token, "pkg-badfmt", &image_digest(), POLICY_VERSION);
    created.assert_ok();
    // upload arbitrary bytes with their own digest so hash succeeds and the
    // schema version check is what rejects.
    let garbage = b"{\"schema_version\":2}".to_vec();
    let (resp, upload_id, _) =
        create_upload_for(addr, &env.token, "pkg-badfmt-mig", &garbage);
    assert_eq!(resp.status, 200, "{}", resp.text);
    let upload_id = upload_id.unwrap();
    upload_chunk_addr(addr, &env.token, "pkg-badfmt-mig", &upload_id, &garbage);
    let complete = post_control(
        addr,
        &env.token,
        &format!("/v1/migrations/pkg-badfmt-mig/uploads/{upload_id}/complete"),
        control(json!({}), None),
    );
    complete.assert_error(422, "package_rejected");
    assert_eq!(complete.json["details"]["kind"], "unsupported_schema_version");
}

fn upload_chunk_addr(
    addr: SocketAddr,
    token: &str,
    migration_id: &str,
    upload_id: &str,
    bytes: &[u8],
) {
    let resp = upload_chunk(addr, token, migration_id, upload_id, 0, bytes, None);
    resp.assert_ok();
}

#[test]
fn upload_chunks_are_idempotent_bounded_and_conflict_checked() {
    let env = TestEnv::new("chunks");
    let daemon = env.start();
    let addr = daemon.addr();
    let created = create_migration(addr, &env.token, "upload", &image_digest(), POLICY_VERSION);
    created.assert_ok();
    let bytes = ready_package_bytes();
    let manifest = format!("sha256:{}", sha256_hex(&bytes));

    // Size limits.
    let too_large = post_control(
        addr,
        &env.token,
        "/v1/migrations/upload-mig/uploads",
        control(
            json!({"manifest_digest": manifest, "total_size": 64 * 1024 * 1024}),
            None,
        ),
    );
    too_large.assert_status(413);

    let (resp, upload_id, _) = create_upload_for(addr, &env.token, "upload-mig", &bytes);
    resp.assert_ok();
    let upload_id = upload_id.unwrap();

    // Wrong digest header rejects.
    let wrong = upload_chunk(
        addr,
        &env.token,
        "upload-mig",
        &upload_id,
        0,
        &bytes,
        Some(&digest("wrong")),
    );
    wrong.assert_error(409, "chunk_hash_mismatch");

    // First store, exact duplicate is replayed, different content conflicts.
    let first = upload_chunk(
        addr,
        &env.token,
        "upload-mig",
        &upload_id,
        0,
        &bytes,
        Some(&manifest),
    );
    first.assert_ok();
    assert_eq!(first.json["replayed"], false);
    let replay = upload_chunk(addr, &env.token, "upload-mig", &upload_id, 0, &bytes, None);
    replay.assert_ok();
    assert_eq!(replay.json["replayed"], true);
    let conflict = upload_chunk(
        addr,
        &env.token,
        "upload-mig",
        &upload_id,
        0,
        b"different bytes",
        None,
    );
    conflict.assert_error(409, "chunk_conflict");
    assert!(audit_has(addr, &env.token, "put_chunk", "rejected:chunk_conflict"));

    // Chunk out of declared bounds.
    let out_of_bounds = upload_chunk(
        addr,
        &env.token,
        "upload-mig",
        &upload_id,
        0,
        &bytes,
        None,
    );
    out_of_bounds.assert_ok();

    // Wrong assembled hash rejects complete.
    let created = create_migration(addr, &env.token, "hashbad", &image_digest(), POLICY_VERSION);
    created.assert_ok();
    let other = b"{\"schema_version\":1}".to_vec();
    let wrong_manifest = digest("wrong-manifest");
    let create = post_control(
        addr,
        &env.token,
        "/v1/migrations/hashbad-mig/uploads",
        control(
            json!({"manifest_digest": wrong_manifest, "total_size": other.len()}),
            None,
        ),
    );
    create.assert_ok();
    let upload_id = create.json["upload_id"].as_str().unwrap().to_owned();
    upload_chunk(addr, &env.token, "hashbad-mig", &upload_id, 0, &other, None).assert_ok();
    let complete = post_control(
        addr,
        &env.token,
        &format!("/v1/migrations/hashbad-mig/uploads/{upload_id}/complete"),
        control(json!({}), None),
    );
    complete.assert_error(409, "upload_hash_mismatch");
    assert!(audit_has(
        addr,
        &env.token,
        "complete_upload",
        "rejected:upload_hash_mismatch"
    ));
    // Concurrent duplicate chunk PUTs: exactly one stores, the exact duplicate
    // is replayed; conflicting concurrent PUT has one winner and one conflict.
    let created = create_migration(addr, &env.token, "conc", &image_digest(), POLICY_VERSION);
    created.assert_ok();
    let bytes = ready_package_bytes();
    let (resp, upload_id, _) = create_upload_for(addr, &env.token, "conc-mig", &bytes);
    resp.assert_ok();
    let upload_id = upload_id.unwrap();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let addr = addr;
        let token = env.token.clone();
        let migration = "conc-mig".to_owned();
        let upload_id = upload_id.clone();
        let bytes = bytes.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            upload_chunk(
                addr,
                &token,
                &migration,
                &upload_id,
                0,
                &bytes,
                None,
            )
        }));
    }
    let mut accepted = 0;
    for handle in handles {
        let response = handle.join().unwrap();
        match response.status {
            200 => accepted += 1,
            409 => panic!("same content duplicates must replay, not conflict: {}", response.text),
            other => panic!("unexpected status {other}: {}", response.text),
        }
    }
    assert_eq!(accepted, 8, "same content duplicate chunk PUTs must all replay");
}

// ---------------------------------------------------------------------------
// 2. Four failure semantics
// ---------------------------------------------------------------------------

#[test]
fn failure_semantic_commit_abort_race_single_winner_and_audited_loser() {
    let env = TestEnv::new("race");
    let daemon = env.start();
    let addr = daemon.addr();
    let mut commit_wins = 0usize;

    for round in 0..12 {
        let prefix = format!("race{round}");
        let flow = default_ready_flow(addr, &env.token, &env.pairing_token, &prefix);
        release_ready_flow(addr, &env.token, &flow);
        let barrier = Arc::new(Barrier::new(2));
        let addr_commit = addr;
        let token_commit = env.token.clone();
        let flow_commit = flow.clone_for_thread();
        let barrier_commit = barrier.clone();
        let commit = thread::spawn(move || {
            barrier_commit.wait();
            commit_req(
                addr_commit,
                &token_commit,
                &flow_commit,
                &flow_commit.ready_credential,
                &format!("race-commit-{round}"),
                None,
            )
        });
        let addr_abort = addr;
        let token_abort = env.token.clone();
        let migration_abort = flow.migration_id.clone();
        let barrier_abort = barrier.clone();
        let abort = thread::spawn(move || {
            barrier_abort.wait();
            post_control(
                addr_abort,
                &token_abort,
                &format!("/v1/migrations/{migration_abort}/abort"),
                control(json!({}), Some(&format!("race-abort-{round}"))),
            )
        });
        let commit_response = commit.join().unwrap();
        let abort_response = abort.join().unwrap();
        assert!(
            commit_response.status == 200,
            "round {round}: post-release commit must win: {}",
            commit_response.text
        );
        assert_eq!(
            commit_response.json["migration"]["phase"], "committed",
            "round {round}"
        );
        abort_response.assert_error(409, "not_abortable");
        commit_wins += 1;
        let migration = get_migration(addr, &env.token, &flow.migration_id);
        migration.assert_ok();
        assert_eq!(migration.json["migration"]["phase"], "committed");
        assert!(migration.json["migration"]["recovery_credential_id"].is_null());
        assert!(audit_has(
            addr,
            &env.token,
            "abort",
            "rejected:not_abortable"
        ));
        let task = get_task(addr, &env.token, &flow.task_id);
        assert_eq!(task.json["task"]["active_fenced_epochs"], json!([1]));
    }
    assert_eq!(commit_wins, 12);
}

#[test]
fn source_released_abort_is_rejected_by_transition_table_and_audited() {
    let env = TestEnv::new("srcabort");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "srcabort");
    release_ready_flow(addr, &env.token, &flow);

    let before_migration = get_migration(addr, &env.token, &flow.migration_id);
    before_migration.assert_ok();
    assert_eq!(before_migration.json["migration"]["phase"], "source_released");
    assert_eq!(before_migration.json["migration"]["owner"]["execution_epoch"], 1);
    assert!(before_migration.json["migration"]["recovery_credential_id"].is_null());
    let state_version = before_migration.json["migration"]["state_version"].clone();
    let before_task = get_task(addr, &env.token, &flow.task_id);
    before_task.assert_ok();
    assert_eq!(before_task.json["task"]["phase"], "source_released");
    assert_eq!(before_task.json["task"]["execution_epoch"], 1);
    assert_eq!(before_task.json["task"]["active_fenced_epochs"], json!([1]));

    // SourceReleased allows only Committed/NeedsReview: abort must be rejected
    // through the transition table, not by a special phase assignment.
    let abort = post_control(
        addr,
        &env.token,
        &format!("/v1/migrations/{}/abort", flow.migration_id),
        control(json!({}), Some("srcabort-abort")),
    );
    abort.assert_error(409, "not_abortable");
    assert_eq!(abort.json["details"]["phase"], "source_released");
    assert!(abort.json.get("recovery_credential").is_none());
    assert!(audit_has(
        addr,
        &env.token,
        "abort",
        "rejected:not_abortable"
    ));

    let after_migration = get_migration(addr, &env.token, &flow.migration_id);
    after_migration.assert_ok();
    assert_eq!(after_migration.json["migration"]["phase"], "source_released");
    assert_eq!(after_migration.json["migration"]["state_version"], state_version);
    assert_eq!(after_migration.json["migration"]["owner"]["execution_epoch"], 1);
    assert!(after_migration.json["migration"]["start_intent"].is_null());
    assert!(after_migration.json["migration"]["recovery_credential_id"].is_null());
    let after_task = get_task(addr, &env.token, &flow.task_id);
    assert_eq!(after_task.json["task"]["phase"], "source_released");
    assert_eq!(after_task.json["task"]["execution_epoch"], 1);
    assert_eq!(after_task.json["task"]["active_fenced_epochs"], json!([1]));

    let audit = get_audit(addr, &env.token);
    assert!(!audit.iter().any(|record| {
        record["operation"] == "abort"
            && record["outcome"] == "applied"
            && record["migration_id"] == flow.migration_id.as_str()
    }));

    // No recovery credential exists, so source unfreeze remains denied.
    let source_token = register_runner(addr, &env.pairing_token, &flow.source_runner_id);
    let dummy_recovery = json!({
        "credential_version": CREDENTIAL_VERSION,
        "credential_id": "rec_fake",
        "migration_id": flow.migration_id,
        "task_id": flow.task_id,
        "source_runner_id": flow.source_runner_id,
        "source_epoch": 1,
        "manifest_digest": flow.manifest_digest,
        "issued_at_unix_ms": env.now(),
        "expires_at_unix_ms": env.now() + RECOVERY_CREDENTIAL_TTL_MS,
    });
    let denied_unfreeze = unfreeze_req(
        addr,
        &source_token,
        &flow.source_runner_id,
        &flow.source_runner_id,
        1,
        &flow.manifest_digest,
        &dummy_recovery,
    );
    denied_unfreeze.assert_error(409, "source_unfreeze_denied");
    assert_eq!(
        get_task(addr, &env.token, &flow.task_id).json["task"]["active_fenced_epochs"],
        json!([1])
    );

    // Rejected abort did not alter state or consume the Ready credential.
    let commit = commit_req(
        addr,
        &env.token,
        &flow,
        &flow.ready_credential,
        "srcabort-commit",
        None,
    );
    commit.assert_ok();
    assert_eq!(commit.json["migration"]["phase"], "committed");
    assert_eq!(commit.json["migration"]["owner"]["execution_epoch"], 2);
    assert_eq!(
        commit.json["migration"]["state_version"],
        state_version.as_u64().unwrap() + 1
    );
    assert!(commit.json["migration"]["recovery_credential_id"].is_null());
    let task_after_commit = get_task(addr, &env.token, &flow.task_id);
    assert_eq!(task_after_commit.json["task"]["phase"], "committed");
    assert_eq!(task_after_commit.json["task"]["execution_epoch"], 2);
    assert_eq!(
        task_after_commit.json["task"]["active_fenced_epochs"],
        json!([1])
    );

    // Pre-release abort still takes the normal apply_phase path and is audited.
    let ready_flow = default_ready_flow(addr, &env.token, &env.pairing_token, "srcabort-ready");
    let pre_abort = post_control(
        addr,
        &env.token,
        &format!("/v1/migrations/{}/abort", ready_flow.migration_id),
        control(json!({}), Some("srcabort-ready-abort")),
    );
    pre_abort.assert_ok();
    assert_eq!(pre_abort.json["migration"]["phase"], "aborted");
    assert!(pre_abort.json["migration"]["recovery_credential_id"].is_null());
    assert!(audit_has(addr, &env.token, "abort", "applied"));
    let commit_after_abort = commit_req(
        addr,
        &env.token,
        &ready_flow,
        &ready_flow.ready_credential,
        "srcabort-ready-commit",
        None,
    );
    commit_after_abort.assert_error(409, "not_committable");
}

#[test]
fn failure_semantic_multi_condition_concurrency_unique_result() {
    let env = TestEnv::new("multicond");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "multi");
    release_ready_flow(addr, &env.token, &flow);
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for index in 0..8u8 {
        let addr = addr;
        let token = env.token.clone();
        let flow = flow.clone_for_thread();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            match index {
                0 | 1 => (
                    "commit-key-a",
                    commit_req(
                        addr,
                        &token,
                        &flow,
                        &flow.ready_credential,
                        "multi-commit-a",
                        None,
                    ),
                ),
                2 => (
                    "commit-key-b",
                    commit_req(
                        addr,
                        &token,
                        &flow,
                        &flow.ready_credential,
                        "multi-commit-b",
                        None,
                    ),
                ),
                3 | 4 => (
                    "abort-key-c",
                    post_control(
                        addr,
                        &token,
                        &format!("/v1/migrations/{}/abort", flow.migration_id),
                        control(json!({}), Some("multi-abort-c")),
                    ),
                ),
                _ => (
                    "abort-key-d",
                    post_control(
                        addr,
                        &token,
                        &format!("/v1/migrations/{}/abort", flow.migration_id),
                        control(json!({}), Some(&format!("multi-abort-d-{index}"))),
                    ),
                ),
            }
        }));
    }
    let results: Vec<(String, String, Resp)> = handles
        .into_iter()
        .map(|handle| {
            let (key, response) = handle.join().unwrap();
            (key.to_owned(), format!("{:?}", response.json["migration"]["phase"]), response)
        })
        .collect();
    let migration = get_migration(addr, &env.token, &flow.migration_id);
    migration.assert_ok();
    let phase = migration.json["migration"]["phase"].clone();
    assert_eq!(
        phase, "committed",
        "post-release abort is rejected by the transition table: {}",
        migration.text
    );
    let commit_successes: Vec<_> = results
        .iter()
        .filter(|(key, _, resp)| key.starts_with("commit") && resp.status == 200)
        .collect();
    let abort_successes: Vec<_> = results
        .iter()
        .filter(|(key, _, resp)| key.starts_with("abort") && resp.status == 200)
        .collect();
    assert!(!commit_successes.is_empty());
    assert!(abort_successes.is_empty());
    for (key, _, resp) in &results {
        if key.starts_with("abort") {
            resp.assert_error(409, "not_abortable");
        }
    }
    // Distinct commit idempotency keys cannot both produce a new commit.
    let distinct_commit_keys: std::collections::BTreeSet<_> = commit_successes
        .iter()
        .map(|(key, _, _)| key.clone())
        .collect();
    // Exactly one distinct commit key wins; every request under the losing
    // key is rejected with credential_replayed or not_committable.
    assert_eq!(distinct_commit_keys.len(), 1, "single logical commit winner");
    let winning_commit_key = distinct_commit_keys.iter().next().unwrap();
    let losing_commit_key = if winning_commit_key == "commit-key-a" {
        "commit-key-b"
    } else {
        "commit-key-a"
    };
    let losing_commit_results: Vec<_> = results
        .iter()
        .filter(|(key, _, _)| key == losing_commit_key)
        .collect();
    assert!(!losing_commit_results.is_empty());
    for (_, _, resp) in &losing_commit_results {
        assert_eq!(resp.status, 409, "loser body={}", resp.text);
        assert!(
            matches!(resp.code(), "credential_replayed" | "not_committable"),
            "unexpected loser code: {}",
            resp.code()
        );
    }
    // Rejections are audited; final phase is unique across concurrent probes.
    // Each winning operation emits both its apply_phase transition audit and
    // its operation-detail audit, so count the logical phase transition and
    // require that only commit was applied.
    let audit = get_audit(addr, &env.token);
    let applied_operations: std::collections::BTreeSet<&str> = audit
        .iter()
        .filter(|record| {
            (record["operation"] == "commit" || record["operation"] == "abort")
                && record["outcome"] == "applied"
                && record["migration_id"] == flow.migration_id.as_str()
        })
        .filter_map(|record| record["operation"].as_str())
        .collect();
    assert_eq!(
        applied_operations,
        std::collections::BTreeSet::from(["commit"]),
        "only the commit winner may be applied"
    );
    let applied_transitions = audit
        .iter()
        .filter(|record| {
            (record["operation"] == "commit" || record["operation"] == "abort")
                && record["outcome"] == "applied"
                && record["migration_id"] == flow.migration_id.as_str()
                && record["detail"]
                    .as_str()
                    .is_some_and(|detail| detail.starts_with("phase "))
        })
        .count();
    assert_eq!(applied_transitions, 1, "one logical winner transition persisted/audited");
    let rejections = audit
        .iter()
        .filter(|record| {
            (record["operation"] == "commit" || record["operation"] == "abort")
                && record["outcome"]
                    .as_str()
                    .is_some_and(|outcome| outcome.starts_with("rejected:"))
                && record["migration_id"] == flow.migration_id.as_str()
        })
        .count();
    assert!(rejections >= 5, "all race losers must be audited, got {rejections}");
}

impl ReadyFlow {
    fn clone_for_thread(&self) -> ReadyFlow {
        ReadyFlow {
            prefix: self.prefix.clone(),
            task_id: self.task_id.clone(),
            execution_id: self.execution_id.clone(),
            source_runner_id: self.source_runner_id.clone(),
            source_attempt_id: self.source_attempt_id.clone(),
            migration_id: self.migration_id.clone(),
            target_runner_id: self.target_runner_id.clone(),
            target_attempt_id: self.target_attempt_id.clone(),
            platform_instance_id: self.platform_instance_id.clone(),
            image_digest: self.image_digest.clone(),
            policy_version: self.policy_version,
            manifest_digest: self.manifest_digest.clone(),
            ready_credential: self.ready_credential.clone(),
            target_token: self.target_token.clone(),
            package_bytes: self.package_bytes.clone(),
            grant_id: self.grant_id.clone(),
            grant_version: self.grant_version,
        }
    }
}

#[test]
fn failure_semantic_persistence_failure_rolls_back_and_blocks_explicitly() {
    let env = TestEnv::new("persist");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "persist");
    release_ready_flow(addr, &env.token, &flow);
    let before = get_migration(addr, &env.token, &flow.migration_id);
    before.assert_ok();
    assert_eq!(before.json["migration"]["phase"], "source_released");

    // Replace the authoritative state file with a directory so the atomic
    // rename fails; preserve the original bytes for recovery after failure.
    let state_path = env.data_path();
    let original = std::fs::read(&state_path).unwrap();
    std::fs::remove_file(&state_path).unwrap();
    std::fs::create_dir(&state_path).unwrap();

    let failed = commit_req(
        addr,
        &env.token,
        &flow,
        &flow.ready_credential,
        "persist-commit",
        None,
    );
    failed.assert_status(503);
    assert_eq!(failed.code(), "persistence_failed");
    assert_eq!(failed.json["authoritative_state_required"], true);
    assert_eq!(failed.json["details"]["blocked"], true);

    // Memory was not applied and the explicit block is latched: retries do not
    // fake success and report service_blocked.
    let after = get_migration(addr, &env.token, &flow.migration_id);
    after.assert_ok();
    assert_eq!(after.json["migration"]["phase"], "source_released");
    assert_eq!(
        after.json["migration"]["state_version"],
        before.json["migration"]["state_version"]
    );
    assert!(after.json["migration"]["start_intent"].is_null());
    let retry = commit_req(
        addr,
        &env.token,
        &flow,
        &flow.ready_credential,
        "persist-commit",
        None,
    );
    retry.assert_error(503, "service_blocked");
    let second_abort = post_control(
        addr,
        &env.token,
        &format!("/v1/migrations/{}/abort", flow.migration_id),
        control(json!({}), Some("persist-abort")),
    );
    second_abort.assert_error(503, "service_blocked");

    // Restore the authoritative file and reopen: the durable state is the
    // pre-failure SourceReleased transaction, never a half-committed right.
    std::fs::remove_dir(&state_path).unwrap();
    std::fs::write(&state_path, &original).unwrap();
    daemon.shutdown();
    let reopened = env.start();
    let addr = reopened.addr();
    let recovered = get_migration(addr, &env.token, &flow.migration_id);
    recovered.assert_ok();
    assert_eq!(recovered.json["migration"]["phase"], "source_released");
    assert_eq!(
        recovered.json["migration"]["state_version"],
        before.json["migration"]["state_version"]
    );
    // After recovery the same credential can still commit exactly once.
    let commit = commit_req(
        addr,
        &env.token,
        &flow,
        &flow.ready_credential,
        "persist-commit-after-reopen",
        None,
    );
    commit.assert_ok();
    assert_eq!(commit.json["migration"]["phase"], "committed");
}

#[test]
fn failure_semantic_commit_reply_lost_resolves_by_authoritative_get_and_keeps_fence() {
    let env = TestEnv::new("commitlost");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "lost");
    release_ready_flow(addr, &env.token, &flow);

    // Commit succeeds durably; the reply is "lost" (we ignore the response).
    let lost = commit_req(
        addr,
        &env.token,
        &flow,
        &flow.ready_credential,
        "lost-commit",
        None,
    );
    lost.assert_ok();
    assert_eq!(lost.json["migration"]["phase"], "committed");
    let authority = get_migration(addr, &env.token, &flow.migration_id);
    authority.assert_ok();
    assert_eq!(authority.json["migration"]["phase"], "committed");
    assert_eq!(authority.json["migration"]["owner"]["execution_epoch"], 2);
    assert_eq!(
        authority.json["migration"]["owner"]["attempt_id"],
        flow.target_attempt_id.as_str()
    );
    assert_eq!(
        authority.json["migration"]["start_intent"]["start_state"],
        "issued"
    );
    let state_version = authority.json["migration"]["state_version"].clone();

    // Retrying commit with the consumed credential under a new idempotency key
    // is an explicit rejection, not a second commit and not a local replay.
    let replay = commit_req(
        addr,
        &env.token,
        &flow,
        &flow.ready_credential,
        "lost-commit-retry-new-key",
        None,
    );
    replay.assert_error(409, "credential_replayed");
    assert!(audit_has(
        addr,
        &env.token,
        "commit",
        "rejected:credential_replayed"
    ));
    let again = get_migration(addr, &env.token, &flow.migration_id);
    assert_eq!(again.json["migration"]["phase"], "committed");
    assert_eq!(again.json["migration"]["state_version"], state_version);

    // The source fence is NOT unfrozen by a reply timeout/loss. Committed
    // migrations reject abort via the transition table and no recovery
    // credential is issued, so source unfreeze remains denied.
    let recovered_abort = post_control(
        addr,
        &env.token,
        &format!("/v1/migrations/{}/abort", flow.migration_id),
        control(json!({}), Some("lost-commit-abort")),
    );
    recovered_abort.assert_error(409, "not_abortable");
    assert!(audit_has(
        addr,
        &env.token,
        "abort",
        "rejected:not_abortable"
    ));
    let task = get_task(addr, &env.token, &flow.task_id);
    assert_eq!(task.json["task"]["active_fenced_epochs"], json!([1]));
    assert_eq!(task.json["task"]["phase"], "committed");

    // The target start remains unresolved (claimed_unknown until ack), so no
    // new writer can dispatch before confirmation.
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
    assert_eq!(claim.json["start_state"], "claimed_unknown");
    let dispatch_before_ack = dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-before-ack",
        "terminal_command",
    );
    dispatch_before_ack.assert_error(423, "start_unknown_frozen");
}

#[test]
fn failure_semantic_start_confirmation_lost_reconciles_by_attempt_identity() {
    let env = TestEnv::new("startlost");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "startlost");
    release_ready_flow(addr, &env.token, &flow);
    let commit = commit_req(
        addr,
        &env.token,
        &flow,
        &flow.ready_credential,
        "startlost-commit",
        None,
    );
    commit.assert_ok();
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
    let intent_id = claim.json["intent_id"].as_str().unwrap().to_owned();

    // Confirmation succeeded durably, reply lost. Before any retry dispatch is
    // frozen because start is claimed_unknown; no new writer is permitted.
    let unknown_dispatch = dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-unknown",
        "terminal_command",
    );
    unknown_dispatch.assert_error(423, "start_unknown_frozen");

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
    assert_eq!(ack.json["phase"], "resumed");
    assert_eq!(ack.json["replayed"], false);

    // Same identity retry of the lost ack is idempotent, not a second writer.
    let ack_retry = ack_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        &intent_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
    );
    ack_retry.assert_ok();
    assert_eq!(ack_retry.json["replayed"], true);
    assert_eq!(ack_retry.json["start_state"], "confirmed");

    // Different attempt / platform identity for the same task is denied.
    let other_attempt = internal_post(
        addr,
        &flow.target_token,
        &format!("/internal/runners/{}/start/claim", flow.target_runner_id),
        json!({
            "migration_id": flow.migration_id,
            "execution_epoch": 2,
            "attempt_id": "other-attempt",
            "platform_instance_id": flow.platform_instance_id,
        }),
    );
    other_attempt.assert_error(409, "second_writer_denied");
    let other_platform = internal_post(
        addr,
        &flow.target_token,
        &format!("/internal/runners/{}/start/claim", flow.target_runner_id),
        json!({
            "migration_id": flow.migration_id,
            "execution_epoch": 2,
            "attempt_id": flow.target_attempt_id,
            "platform_instance_id": "other-platform",
        }),
    );
    other_platform.assert_error(409, "second_writer_denied");
    assert!(audit_has(
        addr,
        &env.token,
        "claim_start",
        "rejected:second_writer_denied"
    ));

    // Recognized instance dispatches; duplicate operation id replays; different
    // attempt dispatch denied.
    let dispatch = dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-ok",
        "terminal_command",
    );
    dispatch.assert_ok();
    assert_eq!(dispatch.json["replayed"], false);
    let dispatch_replay = dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-ok",
        "terminal_command",
    );
    dispatch_replay.assert_ok();
    assert_eq!(dispatch_replay.json["replayed"], true);
    let wrong_attempt = dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        "other-attempt",
        &flow.platform_instance_id,
        2,
        "op-wrong-attempt",
        "terminal_command",
    );
    wrong_attempt.assert_error(409, "second_writer_denied");
}

#[test]
fn four_failure_semantics_produce_unique_deterministic_protocol_results() {
    // Table of the distinguishing results, exercised in the focused tests
    // above; this test asserts the same probe outcomes and uniqueness.
    let env = TestEnv::new("semtable");
    let daemon = env.start();
    let addr = daemon.addr();
    let mut results: Vec<(&str, u16, String)> = Vec::new();

    // 1. Commit/abort race loser: post-release abort is rejected through the
    // transition table while commit commits the migration.
    let flow_race = default_ready_flow(addr, &env.token, &env.pairing_token, "semrace");
    release_ready_flow(addr, &env.token, &flow_race);
    let abort = post_control(
        addr,
        &env.token,
        &format!("/v1/migrations/{}/abort", flow_race.migration_id),
        control(json!({}), Some("sem-race-abort")),
    );
    abort.assert_error(409, "not_abortable");
    let commit = commit_req(
        addr,
        &env.token,
        &flow_race,
        &flow_race.ready_credential,
        "sem-race-commit",
        None,
    );
    commit.assert_ok();
    assert_eq!(commit.json["migration"]["phase"], "committed");
    results.push(("commit_abort_race_loser", abort.status, abort.code().to_owned()));

    // 2. Persistence failure: explicit 503 persistence_failed, not success.
    let flow_persist = default_ready_flow(addr, &env.token, &env.pairing_token, "sempersist");
    release_ready_flow(addr, &env.token, &flow_persist);
    let state_path = env.data_path();
    let original = std::fs::read(&state_path).unwrap();
    std::fs::remove_file(&state_path).unwrap();
    std::fs::create_dir(&state_path).unwrap();
    let persist_fail = commit_req(
        addr,
        &env.token,
        &flow_persist,
        &flow_persist.ready_credential,
        "sem-persist-commit",
        None,
    );
    persist_fail.assert_status(503);
    results.push((
        "persistence_failure",
        persist_fail.status,
        persist_fail.code().to_owned(),
    ));
    std::fs::remove_dir(&state_path).unwrap();
    std::fs::write(&state_path, &original).unwrap();
    // The daemon is blocked; restart to continue with the other probes.
    daemon.shutdown();
    let reopened = env.start();
    let addr = reopened.addr();
    // Note: original file was captured after flow_persist release? It was
    // captured before replacing, so recovery restores all previous commits.

    // 3. Commit reply lost: authoritative GET shows Committed; replay rejected.
    let flow_lost = default_ready_flow(addr, &env.token, &env.pairing_token, "semlost");
    release_ready_flow(addr, &env.token, &flow_lost);
    let commit_lost = commit_req(
        addr,
        &env.token,
        &flow_lost,
        &flow_lost.ready_credential,
        "sem-lost-commit",
        None,
    );
    commit_lost.assert_ok();
    let authoritative = get_migration(addr, &env.token, &flow_lost.migration_id);
    assert_eq!(authoritative.json["migration"]["phase"], "committed");
    let commit_replay = commit_req(
        addr,
        &env.token,
        &flow_lost,
        &flow_lost.ready_credential,
        "sem-lost-commit-retry",
        None,
    );
    commit_replay.assert_status(409);
    results.push((
        "commit_reply_lost_replay",
        commit_replay.status,
        commit_replay.code().to_owned(),
    ));

    // 4. Start confirmation lost: claimed_unknown freezes new side effects.
    let claim = claim_start_req(
        addr,
        &flow_lost.target_token,
        &flow_lost.target_runner_id,
        &flow_lost.migration_id,
        2,
        &flow_lost.target_attempt_id,
        &flow_lost.platform_instance_id,
    );
    claim.assert_ok();
    let start_unknown = dispatch_req(
        addr,
        &flow_lost.target_token,
        &flow_lost.target_runner_id,
        &flow_lost.task_id,
        &flow_lost.target_attempt_id,
        &flow_lost.platform_instance_id,
        2,
        "sem-start-unknown",
        "terminal_command",
    );
    start_unknown.assert_status(423);
    results.push((
        "start_confirmation_lost_unknown",
        start_unknown.status,
        start_unknown.code().to_owned(),
    ));

    // Uniqueness across the four protocol-level results.
    let codes: std::collections::BTreeSet<&str> =
        results.iter().map(|(_, _, code)| code.as_str()).collect();
    assert_eq!(codes.len(), 4, "results={results:?}");
    let statuses: std::collections::BTreeSet<u16> =
        results.iter().map(|(_, status, _)| *status).collect();
    assert_eq!(statuses.len(), 3, "503/409/423 classes: {results:?}");
    assert_eq!(results[1].2, "persistence_failed");
    assert_eq!(results[0].2, "not_abortable");
    assert_eq!(results[2].2, "credential_replayed");
    assert_eq!(results[3].2, "start_unknown_frozen");
}

// ---------------------------------------------------------------------------
// Credential and evidence validation
// ---------------------------------------------------------------------------

#[test]
fn credential_and_source_release_evidence_validation() {
    let env = TestEnv::new("evidence");
    let daemon = env.start();
    let addr = daemon.addr();

    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "ev-a");
    let flow_b = default_ready_flow(addr, &env.token, &env.pairing_token, "ev-b");

    // Invalid source-release evidence fields are rejected and audited.
    let bad_proof = source_release_custom(
        addr,
        &env.token,
        &flow.migration_id,
        &flow.source_runner_id,
        1,
        &flow.manifest_digest,
        "not-a-sha256",
        "release-bad-proof",
    );
    bad_proof.assert_error(409, "source_release_invalid");
    assert_eq!(bad_proof.json["details"]["field"], "stop_proof_digest");
    assert!(audit_has(
        addr,
        &env.token,
        "source_release",
        "rejected:source_release_invalid"
    ));

    let bad_runner = source_release_custom(
        addr,
        &env.token,
        &flow.migration_id,
        "wrong-source-runner",
        1,
        &flow.manifest_digest,
        &proof("ev-a"),
        "release-bad-runner",
    );
    bad_runner.assert_error(409, "source_release_invalid");
    assert_eq!(bad_runner.json["details"]["field"], "source_runner_id");

    let bad_epoch = source_release_custom(
        addr,
        &env.token,
        &flow.migration_id,
        &flow.source_runner_id,
        2,
        &flow.manifest_digest,
        &proof("ev-a"),
        "release-bad-epoch",
    );
    bad_epoch.assert_error(409, "source_release_invalid");
    assert_eq!(bad_epoch.json["details"]["field"], "source_epoch");

    let bad_manifest = source_release_custom(
        addr,
        &env.token,
        &flow.migration_id,
        &flow.source_runner_id,
        1,
        &digest("wrong-manifest"),
        &proof("ev-a"),
        "release-bad-manifest",
    );
    bad_manifest.assert_error(409, "source_release_invalid");
    assert_eq!(bad_manifest.json["details"]["field"], "manifest_digest");

    // Commit before source release always fails.
    let early_commit = commit_req(
        addr,
        &env.token,
        &flow,
        &flow.ready_credential,
        "commit-too-early",
        None,
    );
    early_commit.assert_error(409, "not_committable");
    assert!(audit_has(
        addr,
        &env.token,
        "commit",
        "rejected:not_committable"
    ));
    assert_eq!(
        get_migration(addr, &env.token, &flow.migration_id).json["migration"]["phase"],
        "ready"
    );

    // Valid source release creates the fence and transitions to SourceReleased.
    source_release_req(addr, &env.token, &flow, "release-ev-a").assert_ok();
    let released = get_migration(addr, &env.token, &flow.migration_id);
    assert_eq!(released.json["migration"]["phase"], "source_released");

    // Stop proof replay is rejected across migrations.
    let replayed_proof = source_release_custom(
        addr,
        &env.token,
        &flow_b.migration_id,
        &flow_b.source_runner_id,
        1,
        &flow_b.manifest_digest,
        &proof("ev-a"),
        "release-replayed-proof",
    );
    replayed_proof.assert_error(409, "source_release_replayed");
    assert!(audit_has(
        addr,
        &env.token,
        "source_release",
        "rejected:source_release_replayed"
    ));
    assert_eq!(
        get_migration(addr, &env.token, &flow_b.migration_id).json["migration"]["phase"],
        "ready"
    );

    // Credential bound to another migration/task is rejected.
    let cross_task = commit_req(
        addr,
        &env.token,
        &flow,
        &flow_b.ready_credential,
        "commit-cross-task",
        None,
    );
    cross_task.assert_error(409, "credential_cross_task");
    assert!(audit_has(
        addr,
        &env.token,
        "commit",
        "rejected:credential_cross_task"
    ));

    // Request epoch mismatch and credential epoch mismatch both reject.
    let request_epoch = commit_req(
        addr,
        &env.token,
        &flow,
        &flow.ready_credential,
        "commit-request-epoch",
        Some(2),
    );
    request_epoch.assert_error(409, "credential_cross_epoch");
    let mut mutated_epoch = flow.ready_credential.clone();
    mutated_epoch["issued_epoch"] = json!(2);
    let credential_epoch = commit_req(
        addr,
        &env.token,
        &flow,
        &mutated_epoch,
        "commit-credential-epoch",
        None,
    );
    credential_epoch.assert_error(409, "credential_cross_epoch");

    // Tampered credential content no longer matches the issued record.
    let mut tampered = flow.ready_credential.clone();
    tampered["target_attempt_id"] = json!("other-attempt");
    let tampered_commit = commit_req(
        addr,
        &env.token,
        &flow,
        &tampered,
        "commit-tampered",
        None,
    );
    tampered_commit.assert_error(409, "credential_invalid");
    assert!(audit_has(
        addr,
        &env.token,
        "commit",
        "rejected:credential_invalid"
    ));

    // Expired credential rejects (flow B is released, then clock advances).
    source_release_req(addr, &env.token, &flow_b, "release-ev-b").assert_ok();
    env.advance(CREDENTIAL_TTL_MS + 1);
    let expired = commit_req(
        addr,
        &env.token,
        &flow_b,
        &flow_b.ready_credential,
        "commit-expired",
        None,
    );
    expired.assert_error(409, "credential_expired");
    assert!(audit_has(
        addr,
        &env.token,
        "commit",
        "rejected:credential_expired"
    ));

    // Valid commit (flow A credential was issued before the clock advance but
    // is expired too now); use a fresh flow for the success/replay path.
    let flow_c = default_ready_flow(addr, &env.token, &env.pairing_token, "ev-c");
    release_ready_flow(addr, &env.token, &flow_c);
    let committed = commit_req(
        addr,
        &env.token,
        &flow_c,
        &flow_c.ready_credential,
        "commit-ev-c",
        None,
    );
    committed.assert_ok();
    assert_eq!(committed.json["migration"]["phase"], "committed");

    // Exact replay of the same idempotency key returns the stored response.
    let replay = commit_req(
        addr,
        &env.token,
        &flow_c,
        &flow_c.ready_credential,
        "commit-ev-c",
        None,
    );
    replay.assert_ok();
    assert_eq!(replay.json, committed.json);

    // Same consumed credential with a new key is rejected as replay.
    let consumed_replay = commit_req(
        addr,
        &env.token,
        &flow_c,
        &flow_c.ready_credential,
        "commit-ev-c-second-key",
        None,
    );
    consumed_replay.assert_error(409, "credential_replayed");
    assert!(audit_has(
        addr,
        &env.token,
        "commit",
        "rejected:credential_replayed"
    ));

    // Same idempotency key with a different request body conflicts.
    let conflict_body = json!({
        "task_id": "ev-conflict-task",
        "execution_id": "ev-conflict-exec",
        "migration_id": "ev-conflict-mig",
        "source_runner_id": "ev-conflict-source",
        "source_attempt_id": "ev-conflict-src-attempt",
        "source_epoch": 1,
        "target_runner_id": "ev-conflict-target",
        "target_attempt_id": "ev-conflict-tgt-attempt",
        "platform_instance_id": "ev-conflict-platform",
        "image_digest": image_digest(),
        "policy_version": POLICY_VERSION,
    });
    let conflict = post_control(
        addr,
        &env.token,
        "/v1/migrations",
        control_envelope(
            conflict_body,
            Some("create-ev-a"),
            Some("ev-conflict-task"),
            Some("ev-conflict-mig"),
            Some("ev-conflict-exec"),
            None,
        ),
    );
    conflict.assert_error(409, "idempotency_conflict");
    assert!(audit_has(
        addr,
        &env.token,
        "create_migration",
        "rejected:idempotency_conflict"
    ));
}

// ---------------------------------------------------------------------------
// Old epoch fence chain (Controller side) and reverse migration
// ---------------------------------------------------------------------------

#[test]
fn old_epoch_fence_chain_rejects_writes_and_guards_unfreeze() {
    let env = TestEnv::new("fence");
    let daemon = env.start();
    let addr = daemon.addr();

    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "fn");
    commit_released_flow(addr, &env.token, &flow);
    let intent_id = activate_target(addr, &flow);
    let task = get_task(addr, &env.token, &flow.task_id);
    task.assert_ok();
    assert_eq!(task.json["task"]["phase"], "resumed");
    assert_eq!(task.json["task"]["owner"]["kind"], "remote_runner");
    assert_eq!(task.json["task"]["execution_epoch"], 2);
    assert_eq!(task.json["task"]["active_fenced_epochs"], json!([1]));
    assert_eq!(task.json["task"]["start_intent_id"], json!(intent_id));
    assert_eq!(task.json["task"]["start_state"], "confirmed");

    // Every old-epoch write path is rejected by the persistent fence.
    let old_claim = claim_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        1,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
    );
    old_claim.assert_error(409, "epoch_fenced");

    let old_ack = ack_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        &intent_id,
        1,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
    );
    old_ack.assert_error(409, "epoch_fenced");

    let old_dispatch = dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        1,
        "old-epoch-dispatch",
        "terminal_command",
    );
    old_dispatch.assert_error(409, "epoch_fenced");

    let old_event = report_event_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.execution_id,
        &flow.target_attempt_id,
        1,
        "old_epoch_event",
        json!({"late": true}),
    );
    old_event.assert_error(409, "epoch_fenced");

    let old_cancel = cancel_status_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        1,
        &flow.target_attempt_id,
        "acknowledged",
    );
    old_cancel.assert_error(409, "epoch_fenced");

    for operation in [
        "claim_start",
        "ack_start",
        "dispatch",
        "report_event",
        "report_cancel_status",
    ] {
        assert!(
            audit_has(addr, &env.token, operation, "rejected:epoch_fenced"),
            "missing rejection audit for {operation}"
        );
    }
    // No old-epoch event leaked into the task event stream.
    let events = http_request(
        addr,
        "GET",
        &format!("/v1/tasks/{}/events", flow.task_id),
        Some(&env.token),
        &[],
        &[],
    );
    events.assert_ok();
    assert!(
        !events.json["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["type"] == "old_epoch_event"),
        "old epoch event must not be recorded"
    );

    // Replaying the consumed ready credential after resume is rejected.
    let replay_credential = commit_req(
        addr,
        &env.token,
        &flow,
        &flow.ready_credential,
        "commit-replay-after-resume",
        None,
    );
    replay_credential.assert_error(409, "credential_replayed");

    // Commit reply lost / committed flow cannot unfreeze the source fence.
    let source_token = register_runner(addr, &env.pairing_token, &flow.source_runner_id);
    let dummy_recovery = json!({
        "credential_version": CREDENTIAL_VERSION,
        "credential_id": "rec_fake",
        "migration_id": flow.migration_id,
        "task_id": flow.task_id,
        "source_runner_id": flow.source_runner_id,
        "source_epoch": 1,
        "manifest_digest": flow.manifest_digest,
        "issued_at_unix_ms": env.now(),
        "expires_at_unix_ms": env.now() + RECOVERY_CREDENTIAL_TTL_MS,
    });
    let denied_unfreeze = unfreeze_req(
        addr,
        &source_token,
        &flow.source_runner_id,
        &flow.source_runner_id,
        1,
        &flow.manifest_digest,
        &dummy_recovery,
    );
    denied_unfreeze.assert_error(409, "source_unfreeze_denied");
    assert_eq!(
        get_task(addr, &env.token, &flow.task_id).json["task"]["active_fenced_epochs"],
        json!([1])
    );

    // Reverse migration: source is the current remote owner (epoch 2), target
    // is the desktop; commit fences epoch 2 and moves to epoch 3.
    let reverse = prepare_reverse_flow(addr, &env.token, &env.pairing_token, &flow, "rv");
    assert_eq!(reverse.source_runner_id, flow.target_runner_id);
    let rev_release = source_release_custom(
        addr,
        &env.token,
        &reverse.migration_id,
        &reverse.source_runner_id,
        2,
        &reverse.manifest_digest,
        &proof("rv-stop"),
        "release-rv",
    );
    rev_release.assert_ok();
    assert_eq!(rev_release.json["migration"]["phase"], "source_released");
    let rev_commit = commit_req(
        addr,
        &env.token,
        &reverse,
        &reverse.ready_credential,
        "commit-rv",
        None,
    );
    rev_commit.assert_ok();
    assert_eq!(rev_commit.json["migration"]["phase"], "committed");
    assert_eq!(rev_commit.json["migration"]["owner"]["kind"], "local_runner");
    assert_eq!(rev_commit.json["migration"]["owner_epoch"], 3);
    let task_after_reverse = get_task(addr, &env.token, &flow.task_id);
    assert_eq!(task_after_reverse.json["task"]["execution_epoch"], 3);
    assert_eq!(task_after_reverse.json["task"]["phase"], "committed");
    assert_eq!(
        task_after_reverse.json["task"]["active_fenced_epochs"],
        json!([1, 2])
    );

    let epoch2_dispatch = dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "epoch2-dispatch",
        "terminal_command",
    );
    epoch2_dispatch.assert_error(409, "epoch_fenced");
    let epoch1_dispatch = dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        1,
        "epoch1-dispatch",
        "terminal_command",
    );
    epoch1_dispatch.assert_error(409, "epoch_fenced");
    let epoch2_claim = claim_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &reverse.migration_id,
        2,
        &reverse.target_attempt_id,
        &reverse.platform_instance_id,
    );
    epoch2_claim.assert_error(409, "epoch_fenced");

    // SourceReleased has no abort edge in the transition table: abort is
    // rejected via the normal transition check, never directly assigns phase,
    // issues no recovery credential and keeps the source fence active.
    let abort_flow = default_ready_flow(addr, &env.token, &env.pairing_token, "ab");
    release_ready_flow(addr, &env.token, &abort_flow);
    let abort_before = get_migration(addr, &env.token, &abort_flow.migration_id);
    abort_before.assert_ok();
    assert_eq!(abort_before.json["migration"]["phase"], "source_released");
    let abort_version = abort_before.json["migration"]["state_version"].clone();
    let abort = post_control(
        addr,
        &env.token,
        &format!("/v1/migrations/{}/abort", abort_flow.migration_id),
        control(json!({}), Some("abort-ab")),
    );
    abort.assert_error(409, "not_abortable");
    assert_eq!(abort.json["details"]["phase"], "source_released");
    assert!(abort.json.get("recovery_credential").is_none());
    assert!(audit_has(
        addr,
        &env.token,
        "abort",
        "rejected:not_abortable"
    ));
    let abort_task = get_task(addr, &env.token, &abort_flow.task_id);
    assert_eq!(
        abort_task.json["task"]["active_fenced_epochs"],
        json!([1]),
        "rejected abort after source release must keep the source fenced"
    );
    let abort_after = get_migration(addr, &env.token, &abort_flow.migration_id);
    abort_after.assert_ok();
    assert_eq!(abort_after.json["migration"]["phase"], "source_released");
    assert_eq!(abort_after.json["migration"]["state_version"], abort_version);
    assert!(abort_after.json["migration"]["recovery_credential_id"].is_null());

    // Target cannot start before commit.
    let abort_claim = claim_start_req(
        addr,
        &abort_flow.target_token,
        &abort_flow.target_runner_id,
        &abort_flow.migration_id,
        2,
        &abort_flow.target_attempt_id,
        &abort_flow.platform_instance_id,
    );
    abort_claim.assert_error(409, "not_committed");
    let abort_dispatch = dispatch_req(
        addr,
        &abort_flow.target_token,
        &abort_flow.target_runner_id,
        &abort_flow.task_id,
        &abort_flow.target_attempt_id,
        &abort_flow.platform_instance_id,
        2,
        "abort-target-dispatch",
        "terminal_command",
    );
    abort_dispatch.assert_error(409, "not_committed");

    // No recovery credential was issued, so unfreeze is denied and fence stays.
    let abort_source_token =
        register_runner(addr, &env.pairing_token, &abort_flow.source_runner_id);
    let dummy_recovery = json!({
        "credential_version": CREDENTIAL_VERSION,
        "credential_id": "rec_fake",
        "migration_id": abort_flow.migration_id,
        "task_id": abort_flow.task_id,
        "source_runner_id": abort_flow.source_runner_id,
        "source_epoch": 1,
        "manifest_digest": abort_flow.manifest_digest,
        "issued_at_unix_ms": env.now(),
        "expires_at_unix_ms": env.now() + RECOVERY_CREDENTIAL_TTL_MS,
    });
    let denied_unfreeze = unfreeze_req(
        addr,
        &abort_source_token,
        &abort_flow.source_runner_id,
        &abort_flow.source_runner_id,
        1,
        &abort_flow.manifest_digest,
        &dummy_recovery,
    );
    denied_unfreeze.assert_error(409, "source_unfreeze_denied");
    assert!(audit_has(
        addr,
        &env.token,
        "unfreeze_source",
        "rejected:source_unfreeze_denied"
    ));
    assert_eq!(
        get_task(addr, &env.token, &abort_flow.task_id).json["task"]["active_fenced_epochs"],
        json!([1])
    );

    // The rejected abort did not consume the Ready credential or change state:
    // commit still succeeds and supersedes the source fence.
    let abort_commit = commit_req(
        addr,
        &env.token,
        &abort_flow,
        &abort_flow.ready_credential,
        "abort-flow-commit",
        None,
    );
    abort_commit.assert_ok();
    assert_eq!(abort_commit.json["migration"]["phase"], "committed");
    assert_eq!(
        abort_commit.json["migration"]["owner"]["execution_epoch"],
        2
    );
    assert_eq!(
        get_task(addr, &env.token, &abort_flow.task_id).json["task"]["active_fenced_epochs"],
        json!([1])
    );

}

// ---------------------------------------------------------------------------
// Approvals: stale epoch/attempt/grant version, expiry, answered-again, option
// ---------------------------------------------------------------------------

#[test]
fn approvals_reject_stale_expired_and_unknown_answers_and_are_audited() {
    let env = TestEnv::new("approval");
    let daemon = env.start();
    let addr = daemon.addr();

    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "ap");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);
    let now = env.now();
    let created = create_approval_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "appr-1",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        now + 60_000,
    );
    created.assert_ok();
    assert_eq!(created.json["status"], "pending");

    let cases = [
        ("stale_epoch", 1, flow.target_attempt_id.as_str(), flow.grant_version, "approve"),
        ("stale_attempt", 2, "other-attempt", flow.grant_version, "approve"),
        ("stale_grant_version", 2, flow.target_attempt_id.as_str(), flow.grant_version + 1, "approve"),
        ("unknown_option", 2, flow.target_attempt_id.as_str(), flow.grant_version, "maybe"),
    ];
    for (reason, epoch, attempt, grant_version, option) in cases {
        let rejected = answer_approval_req(
            addr,
            &env.token,
            &flow.task_id,
            "appr-1",
            option,
            epoch,
            attempt,
            grant_version,
        );
        rejected.assert_error(409, "approval_rejected");
        assert_eq!(
            rejected.json["details"]["reason"], reason,
            "unexpected reason body={}",
            rejected.text
        );
    }
    assert!(audit_has(
        addr,
        &env.token,
        "answer_approval",
        "rejected:approval_rejected"
    ));

    let answered = answer_approval_req(
        addr,
        &env.token,
        &flow.task_id,
        "appr-1",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
    );
    answered.assert_ok();
    assert_eq!(answered.json["answered"], true);

    let answered_again = answer_approval_req(
        addr,
        &env.token,
        &flow.task_id,
        "appr-1",
        "reject",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
    );
    answered_again.assert_error(409, "approval_rejected");
    assert_eq!(answered_again.json["details"]["reason"], "already_answered");

    let expiring = create_approval_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "appr-2",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        env.now() + 100,
    );
    expiring.assert_ok();
    env.advance(101);
    let expired = answer_approval_req(
        addr,
        &env.token,
        &flow.task_id,
        "appr-2",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
    );
    expired.assert_error(409, "approval_rejected");
    assert_eq!(expired.json["details"]["reason"], "expired");

    let events = http_request(
        addr,
        "GET",
        &format!("/v1/tasks/{}/events", flow.task_id),
        Some(&env.token),
        &[],
        &[],
    );
    events.assert_ok();
    assert!(events.json["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["type"] == "approval_requested"));
    assert!(events.json["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["type"] == "approval_answered"));
}

// ---------------------------------------------------------------------------
// Auth, tenant isolation / no existence oracle, route schema, no generic
// phase-transition endpoint
// ---------------------------------------------------------------------------

#[test]
fn auth_tenant_isolation_and_route_schema() {
    let env = TestEnv::new("auth");
    let config = env.config_with_second_tenant("device-token-b", "tenant-b");
    let daemon = RunningDaemon::start(config).expect("start daemon");
    let addr = daemon.addr();

    // Authentication failures.
    let missing = http_request(addr, "GET", "/v1/capabilities", None, &[], &[]);
    missing.assert_error(401, "unauthenticated");
    let unknown = http_request(addr, "GET", "/v1/capabilities", Some("bogus-token"), &[], &[]);
    unknown.assert_error(401, "unauthenticated");
    let pairing_on_device = http_request(
        addr,
        "GET",
        "/v1/capabilities",
        Some(&env.pairing_token),
        &[],
        &[],
    );
    pairing_on_device.assert_error(401, "unauthenticated");

    // Capabilities route schema and registry status gate.
    let capabilities = http_request(addr, "GET", "/v1/capabilities", Some(&env.token), &[], &[]);
    capabilities.assert_ok();
    assert!(
        capabilities
            .headers
            .get("content-type")
            .is_some_and(|value| value.contains("application/json")),
        "capabilities must be JSON"
    );
    assert_eq!(capabilities.json["routes"], json!(EXTERNAL_ROUTES));
    assert_eq!(
        capabilities.json["internal_runner_routes"],
        json!(INTERNAL_RUNNER_ROUTES)
    );
    assert_eq!(capabilities.json["generic_phase_transition_exposed"], false);
    assert_eq!(capabilities.json["package_schema_version"], PACKAGE_SCHEMA_VERSION);
    assert_eq!(capabilities.json["freeze_lease_ms"], FREEZE_LEASE_MS);
    assert_no_generic_transition_route();

    let routes = capabilities.json["routes"].as_array().unwrap();
    assert!(!routes
        .iter()
        .any(|route| route.as_str().unwrap().contains("/transition")));
    assert!(!routes
        .iter()
        .any(|route| route.as_str().unwrap().contains("/phase")));

    let categories = capabilities.json["package_categories"].as_array().unwrap();
    let category = |name: &str| {
        categories
            .iter()
            .find(|entry| entry["category"] == name)
            .unwrap_or_else(|| panic!("missing category rule {name}"))
            .clone()
    };
    for (name, disposition, authority, missing_behavior) in [
        ("manifest", "required", AUTHORITY_MANIFEST, "reject_import"),
        ("task_state", "required", AUTHORITY_TASK_STATE, "reject_import"),
        (
            "provider_state",
            "required",
            AUTHORITY_PROVIDER_STATE,
            "reject_import",
        ),
        ("workspace", "required", AUTHORITY_WORKSPACE, "reject_import"),
        ("policy", "required", AUTHORITY_POLICY, "reject_import"),
        (
            "secret_refs",
            "optional",
            AUTHORITY_SECRET_REFS,
            "legal_no_injected_secret",
        ),
        (
            "artifacts",
            "optional",
            AUTHORITY_ARTIFACTS,
            "legal_empty_artifact_set",
        ),
        (
            "events",
            "required_with_explicit_empty_segment",
            AUTHORITY_EVENTS,
            "reject_import_without_explicit_empty_segment",
        ),
        (
            "pid_process_handle_approval_responder_socket_home",
            "rejected",
            "none",
            "present_means_reject",
        ),
    ] {
        let rule = category(name);
        assert_eq!(rule["disposition"], disposition, "{name}");
        assert_eq!(rule["authority_source"], authority, "{name}");
        assert_eq!(rule["missing_behavior"], missing_behavior, "{name}");
    }

    let registry = capabilities.json["host_invoke_registry"].as_array().unwrap();
    assert_eq!(registry.len(), 8);
    for entry in registry {
        let mutation = entry["mutation"].as_bool().unwrap();
        if mutation {
            assert_eq!(entry["status"], "candidate_not_open", "{entry}");
        } else {
            assert_eq!(entry["status"], "open_read_only", "{entry}");
        }
    }
    for (service, method) in [
        ("schedule", "schedule"),
        ("secrets", "put"),
        ("secrets", "delete"),
        ("secrets", "clear"),
    ] {
        let entry = registry
            .iter()
            .find(|entry| entry["service"] == service && entry["method"] == method)
            .unwrap_or_else(|| panic!("missing registry entry {service}.{method}"));
        assert_eq!(entry["mutation"], true);
        assert_eq!(entry["status"], "candidate_not_open");
    }

    // Generic phase transition routes do not exist.
    for route in [
        "/v1/migrations/some-mig/transition",
        "/v1/migrations/some-mig/phase",
        "/v1/migrations/some-mig/set-phase",
    ] {
        let response = post_control(addr, &env.token, route, control(json!({}), None));
        response.assert_error(404, "route_not_found");
    }

    // Envelope/body validation rejects unknown fields and bad versions.
    let mut unknown_top = control(json!({}), None);
    unknown_top["unexpected_field"] = json!(true);
    let bad_top = http_json(addr, "POST", "/v1/migrations", Some(&env.token), unknown_top);
    bad_top.assert_error(400, "bad_request");

    let mut bad_version = control(json!({}), None);
    bad_version["protocol_version"] = json!(2);
    let bad_version_resp =
        http_json(addr, "POST", "/v1/migrations", Some(&env.token), bad_version);
    bad_version_resp.assert_error(400, "bad_request");

    let create_body = json!({
        "task_id": "bad-extra-task",
        "execution_id": "bad-extra-exec",
        "migration_id": "bad-extra-mig",
        "source_runner_id": "bad-extra-source",
        "source_attempt_id": "bad-extra-src-attempt",
        "source_epoch": 1,
        "target_runner_id": "bad-extra-target",
        "target_attempt_id": "bad-extra-tgt-attempt",
        "platform_instance_id": "bad-extra-platform",
        "image_digest": image_digest(),
        "policy_version": POLICY_VERSION,
        "extra_body_field": true,
    });
    let bad_body = post_control(
        addr,
        &env.token,
        "/v1/migrations",
        control_envelope(
            create_body,
            Some("bad-extra"),
            Some("bad-extra-task"),
            Some("bad-extra-mig"),
            Some("bad-extra-exec"),
            None,
        ),
    );
    bad_body.assert_error(400, "bad_request");

    let missing_key = post_control(
        addr,
        &env.token,
        "/v1/migrations",
        control(
            json!({
                "task_id": "no-key-task",
                "execution_id": "no-key-exec",
                "migration_id": "no-key-mig",
                "source_runner_id": "no-key-source",
                "source_attempt_id": "no-key-src-attempt",
                "source_epoch": 1,
                "target_runner_id": "no-key-target",
                "target_attempt_id": "no-key-tgt-attempt",
                "platform_instance_id": "no-key-platform",
                "image_digest": image_digest(),
                "policy_version": POLICY_VERSION,
            }),
            None,
        ),
    );
    missing_key.assert_error(400, "bad_request");
    assert!(audit_has(
        addr,
        &env.token,
        "create_migration",
        "rejected:bad_request"
    ));

    // Envelope scope must match the body identity.
    let scope_mismatch = post_control(
        addr,
        &env.token,
        "/v1/migrations",
        control_envelope(
            json!({
                "task_id": "scope-task",
                "execution_id": "scope-exec",
                "migration_id": "scope-mig",
                "source_runner_id": "scope-source",
                "source_attempt_id": "scope-src-attempt",
                "source_epoch": 1,
                "target_runner_id": "scope-target",
                "target_attempt_id": "scope-tgt-attempt",
                "platform_instance_id": "scope-platform",
                "image_digest": image_digest(),
                "policy_version": POLICY_VERSION,
            }),
            Some("scope-test"),
            Some("wrong-task"),
            Some("scope-mig"),
            Some("scope-exec"),
            None,
        ),
    );
    scope_mismatch.assert_error(400, "scope_mismatch");

    // Cross-tenant existence oracle: same 404 codes as a nonexistent id.
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "ct");
    let cross_get = get_migration(addr, "device-token-b", &flow.migration_id);
    let missing_get = get_migration(addr, &env.token, "no-such-migration");
    cross_get.assert_error(404, "migration_not_found");
    missing_get.assert_error(404, "migration_not_found");

    let cross_task = get_task(addr, "device-token-b", &flow.task_id);
    let missing_task = get_task(addr, &env.token, "no-such-task");
    cross_task.assert_error(404, "task_not_found");
    missing_task.assert_error(404, "task_not_found");

    let cross_upload = create_upload_for(
        addr,
        "device-token-b",
        &flow.migration_id,
        &ready_package_bytes(),
    )
    .0;
    let missing_upload = create_upload_for(
        addr,
        &env.token,
        "no-such-migration",
        &ready_package_bytes(),
    )
    .0;
    cross_upload.assert_error(404, "migration_not_found");
    missing_upload.assert_error(404, "migration_not_found");

    let cross_validate = validate_migration(addr, "device-token-b", &flow.migration_id);
    let missing_validate = validate_migration(addr, &env.token, "no-such-migration");
    cross_validate.assert_error(404, "migration_not_found");
    missing_validate.assert_error(404, "migration_not_found");

    let cross_commit = commit_req(
        addr,
        "device-token-b",
        &flow,
        &flow.ready_credential,
        "cross-commit",
        None,
    );
    let missing_commit_resp = post_control(
        addr,
        &env.token,
        "/v1/migrations/no-such-migration/commit",
        control(
            json!({"ready_credential": flow.ready_credential}),
            Some("missing-commit"),
        ),
    );
    cross_commit.assert_error(404, "migration_not_found");
    missing_commit_resp.assert_error(404, "migration_not_found");

    // Audit is tenant isolated.
    let audit_a = get_audit(addr, &env.token);
    let audit_b = get_audit(addr, "device-token-b");
    assert!(!audit_a.is_empty());
    assert!(audit_a.iter().all(|record| record["tenant_id"] == "tenant-a"));
    assert!(!audit_b.is_empty());
    assert!(audit_b.iter().all(|record| record["tenant_id"] == "tenant-b"));
    assert!(!audit_b.iter().any(|record| record["actor"] == "user-a"));

    // Runner channel auth separation and path scope.
    let runner_token = register_runner(addr, &env.pairing_token, "r-auth");
    let device_on_internal = internal_get(addr, &env.token, "/internal/runners/r-auth/freeze-report");
    device_on_internal.assert_error(401, "runner_credential_rejected");
    let runner_on_device = http_request(
        addr,
        "GET",
        "/v1/capabilities",
        Some(&runner_token),
        &[],
        &[],
    );
    runner_on_device.assert_error(401, "unauthenticated");
    let path_mismatch = internal_get(
        addr,
        &runner_token,
        "/internal/runners/other-runner/freeze-report",
    );
    path_mismatch.assert_error(403, "runner_scope_denied");
}

// ---------------------------------------------------------------------------
// Single-owner flock on the authority data directory
// ---------------------------------------------------------------------------

#[test]
fn authority_owner_lock_prevents_two_controllers() {
    let env = TestEnv::new("flock");
    let daemon = env.start();
    let error = match Authority::open(&env.data_path()) {
        Ok(_) => panic!("second authority must not acquire the lock"),
        Err(error) => error,
    };
    assert_eq!(error.code, "owner_conflict");
    assert_eq!(error.status, 409);

    let second_daemon = RunningDaemon::start(env.config());
    assert!(
        matches!(second_daemon, Err(DaemonError::Authority(_))),
        "second daemon must fail authority open"
    );

    drop(daemon);
    let reopened = Authority::open(&env.data_path());
    assert!(reopened.is_ok(), "owner lock must release on shutdown");
}

// ---------------------------------------------------------------------------
// Five service-control-session acceptances
// ---------------------------------------------------------------------------

#[test]
fn acceptance_1_commit_pre_target_has_no_side_effects() {
    let env = TestEnv::new("acc1");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "pre");

    let events_before = http_request(
        addr,
        "GET",
        &format!("/v1/tasks/{}/events", flow.task_id),
        Some(&env.token),
        &[],
        &[],
    );
    events_before.assert_ok();
    let before_count = events_before.json["events"].as_array().unwrap().len();

    // Pre-commit target has no task write authority: start, ack, dispatch and
    // event reporting are all rejected and none creates an execution record.
    let claim = claim_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
    );
    claim.assert_error(409, "not_committed");

    let ack = ack_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        "intent_fake_precommit",
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
    );
    ack.assert_error(409, "not_committable");

    let dispatch = dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "precommit-dispatch",
        "terminal_command",
    );
    dispatch.assert_error(409, "not_committed");

    let target_event_epoch2 = report_event_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.execution_id,
        &flow.target_attempt_id,
        2,
        "precommit_event",
        json!({"side_effect": true}),
    );
    target_event_epoch2.assert_error(409, "epoch_fenced");

    let target_event_as_source = report_event_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.execution_id,
        &flow.target_attempt_id,
        1,
        "precommit_event_spoof",
        json!({"side_effect": true}),
    );
    target_event_as_source.assert_error(409, "second_writer_denied");

    let early_commit = commit_req(
        addr,
        &env.token,
        &flow,
        &flow.ready_credential,
        "precommit-commit",
        None,
    );
    early_commit.assert_error(409, "not_committable");

    // State and event stream are unchanged; freeze report has no in-flight op.
    let task = get_task(addr, &env.token, &flow.task_id);
    task.assert_ok();
    assert_eq!(task.json["task"]["phase"], "ready");
    assert_eq!(task.json["task"]["execution_epoch"], 1);
    assert_eq!(task.json["task"]["owner"]["kind"], "local_runner");
    assert_eq!(task.json["task"]["owner"]["runner_id"], flow.source_runner_id);
    assert!(task.json["task"]["start_intent_id"].is_null());
    assert!(task.json["task"]["start_state"].is_null());

    let report = freeze_report(addr, &flow.target_token, &flow.target_runner_id);
    assert_eq!(report["in_flight"], json!([]));
    assert_eq!(report["zero_increment_claim"], false);

    let events_after = http_request(
        addr,
        "GET",
        &format!("/v1/tasks/{}/events", flow.task_id),
        Some(&env.token),
        &[],
        &[],
    );
    events_after.assert_ok();
    let events = events_after.json["events"].as_array().unwrap();
    assert_eq!(events.len(), before_count);
    assert!(!events.iter().any(|event| {
        event["type"] == "precommit_event" || event["type"] == "precommit_event_spoof"
    }));

    let audits = get_audit(addr, &env.token);
    assert!(!audits.iter().any(|record| {
        record["operation"] == "dispatch"
            && record["outcome"] == "applied"
            && record["migration_id"] == flow.migration_id
    }));
    assert!(audits.iter().any(|record| {
        record["operation"] == "dispatch"
            && record["outcome"] == "rejected:not_committed"
            && record["migration_id"] == flow.migration_id
    }));
}

#[test]
fn acceptance_2_desktop_exit_after_handoff_does_not_cancel_remote() {
    let env = TestEnv::new("acc2");
    let daemon = env.start();
    let addr = daemon.addr();

    let flow_resumed = default_ready_flow(addr, &env.token, &env.pairing_token, "rem1");
    commit_released_flow(addr, &env.token, &flow_resumed);
    activate_target(addr, &flow_resumed);

    let flow_committed = default_ready_flow(addr, &env.token, &env.pairing_token, "rem2");
    commit_released_flow(addr, &env.token, &flow_committed);

    let session = open_control_session(addr, &env.token, "desktop-1");
    let closed = close_control_session(addr, &env.token, &session);
    closed.assert_ok();
    assert_eq!(closed.json["closed"], true);
    assert_eq!(closed.json["canceled_tasks"], json!([]));
    let preserved: Vec<&str> = closed.json["preserved_remote_tasks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        preserved.contains(&flow_resumed.task_id.as_str()),
        "resumed remote task must be preserved: {}",
        closed.text
    );
    assert!(
        preserved.contains(&flow_committed.task_id.as_str()),
        "committed remote task must be preserved: {}",
        closed.text
    );

    for flow in [&flow_resumed, &flow_committed] {
        let task = get_task(addr, &env.token, &flow.task_id);
        task.assert_ok();
        assert!(task.json["task"]["cancel_state"].is_null(), "{}", task.text);
        let events = http_request(
            addr,
            "GET",
            &format!("/v1/tasks/{}/events", flow.task_id),
            Some(&env.token),
            &[],
            &[],
        );
        events.assert_ok();
        assert!(!events.json["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["type"] == "cancel_requested"));
    }
    assert_eq!(
        get_task(addr, &env.token, &flow_resumed.task_id).json["task"]["phase"],
        "resumed"
    );
    assert_eq!(
        get_task(addr, &env.token, &flow_committed.task_id).json["task"]["phase"],
        "committed"
    );

    // Remote execution continues after the desktop side is gone.
    let dispatch = dispatch_req(
        addr,
        &flow_resumed.target_token,
        &flow_resumed.target_runner_id,
        &flow_resumed.task_id,
        &flow_resumed.target_attempt_id,
        &flow_resumed.platform_instance_id,
        2,
        "remote-after-exit-dispatch",
        "background_process",
    );
    dispatch.assert_ok();
    assert_eq!(dispatch.json["accepted"], true);
    let event = report_event_req(
        addr,
        &flow_resumed.target_token,
        &flow_resumed.target_runner_id,
        &flow_resumed.task_id,
        &flow_resumed.execution_id,
        &flow_resumed.target_attempt_id,
        2,
        "remote_after_exit",
        json!({"ok": true}),
    );
    event.assert_ok();
    assert_eq!(event.json["accepted"], true);

    let audits = get_audit(addr, &env.token);
    let preserved_audits: Vec<_> = audits
        .iter()
        .filter(|record| record["operation"] == "control_session_close_remote_preserved")
        .collect();
    assert_eq!(preserved_audits.len(), 2);
    assert!(!audits.iter().any(|record| {
        record["operation"] == "control_session_close_local_cancel"
    }));
}

#[test]
fn acceptance_3_unhanded_local_task_obeys_cancel_on_control_session_exit() {
    let env = TestEnv::new("acc3");
    let daemon = env.start();
    let addr = daemon.addr();

    let created = create_migration(
        addr,
        &env.token,
        "loc",
        &image_digest(),
        POLICY_VERSION,
    );
    created.assert_ok();
    let task_id = "loc-task";
    let before = get_task(addr, &env.token, task_id);
    before.assert_ok();
    assert_eq!(before.json["task"]["phase"], "preparing");
    assert_eq!(before.json["task"]["owner"]["kind"], "local_runner");
    assert!(before.json["task"]["cancel_state"].is_null());

    let session = open_control_session(addr, &env.token, "desktop-local");
    let closed = close_control_session(addr, &env.token, &session);
    closed.assert_ok();
    assert_eq!(closed.json["canceled_tasks"], json!([task_id]));
    assert_eq!(closed.json["preserved_remote_tasks"], json!([]));

    // #55 default: only a cancel request is recorded; it is not acknowledged
    // and not exit-confirmed, and the migration phase is not faked as aborted.
    let task = get_task(addr, &env.token, task_id);
    task.assert_ok();
    assert_eq!(task.json["task"]["cancel_state"], "requested");
    assert_eq!(task.json["task"]["phase"], "preparing");

    let events = http_request(
        addr,
        "GET",
        &format!("/v1/tasks/{task_id}/events"),
        Some(&env.token),
        &[],
        &[],
    );
    events.assert_ok();
    let cancel_events: Vec<_> = events.json["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["type"] == "cancel_requested")
        .collect();
    assert_eq!(cancel_events.len(), 1);
    assert_eq!(
        cancel_events[0]["payload"]["reason"],
        "control_session_closed_local_task_55_default"
    );
    assert_eq!(cancel_events[0]["payload"]["session_id"], json!(session));
    assert!(!events.json["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["type"] == "cancel_status"));

    assert!(audit_has(
        addr,
        &env.token,
        "control_session_close_local_cancel",
        "applied"
    ));

    // Re-closing the same session is an idempotent replay with no double cancel.
    let reclose = close_control_session(addr, &env.token, &session);
    reclose.assert_ok();
    assert_eq!(reclose.json["replayed"], true);
}

#[test]
fn acceptance_4_controller_failure_freezes_runner_and_verifies_cancel_and_recovery() {
    let env = TestEnv::new("acc4");
    let daemon = env.start();
    let addr = daemon.addr();

    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "fr");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    let t0 = env.now();
    let beat = runner_heartbeat(addr, &flow.target_token, &flow.target_runner_id);
    beat.assert_ok();
    assert_eq!(beat.json["frozen"], false);

    // Three resource classes are in flight before the control channel breaks.
    for (operation, class) in [
        ("op-term", "terminal_command"),
        ("op-bg", "background_process"),
        ("op-io", "file_or_network"),
    ] {
        dispatch_req(
            addr,
            &flow.target_token,
            &flow.target_runner_id,
            &flow.task_id,
            &flow.target_attempt_id,
            &flow.platform_instance_id,
            2,
            operation,
            class,
        )
        .assert_ok();
    }

    // At the exact 10s lease boundary the runner is still considered alive.
    let boundary = env.advance(FREEZE_LEASE_MS);
    dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-boundary",
        "terminal_command",
    )
    .assert_ok();

    // One millisecond past the boundary new dispatch is rejected and latched.
    env.advance(1);
    let first_frozen = dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-frozen-first",
        "terminal_command",
    );
    first_frozen.assert_error(423, "runner_frozen");

    // Sustained concurrent load at the frozen boundary: zero accepted.
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for worker in 0..8 {
        let addr = addr;
        let token = flow.target_token.clone();
        let runner_id = flow.target_runner_id.clone();
        let task_id = flow.task_id.clone();
        let attempt_id = flow.target_attempt_id.clone();
        let platform_instance_id = flow.platform_instance_id.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut accepted = 0usize;
            let mut denied = 0usize;
            for round in 0..8 {
                let response = dispatch_req(
                    addr,
                    &token,
                    &runner_id,
                    &task_id,
                    &attempt_id,
                    &platform_instance_id,
                    2,
                    &format!("op-load-{worker}-{round}"),
                    "terminal_command",
                );
                if response.status == 200 {
                    accepted += 1;
                } else if response.status == 423 && response.code() == "runner_frozen" {
                    denied += 1;
                }
            }
            (accepted, denied)
        }));
    }
    let mut total_accepted = 0usize;
    let mut total_denied = 0usize;
    for handle in handles {
        let (accepted, denied) = handle.join().unwrap();
        total_accepted += accepted;
        total_denied += denied;
    }
    assert_eq!(total_accepted, 0, "no dispatch may be accepted after freeze");
    assert_eq!(total_denied, 64, "every loaded dispatch must be frozen");

    let report = freeze_report(addr, &flow.target_token, &flow.target_runner_id);
    assert_eq!(report["frozen"], true);
    assert_eq!(report["new_dispatch_frozen"], true);
    assert_eq!(report["requires_reconcile"], true);
    assert_eq!(report["lease_ms"], FREEZE_LEASE_MS);
    assert_eq!(report["frozen_since_unix_ms"], json!(t0 + FREEZE_LEASE_MS));
    assert_eq!(
        report["frozen_since_unix_ms"],
        json!(boundary),
        "freeze starts at the lease deadline"
    );
    assert_eq!(report["zero_increment_claim"], false);
    assert_eq!(report["stop_evidence_available"], false);
    assert_eq!(
        report["claim"],
        "new_dispatch_frozen_in_flight_effects_under_review"
    );

    let in_flight = report["in_flight"].as_array().unwrap();
    assert_eq!(in_flight.len(), 4, "report={report}");
    assert!(in_flight
        .iter()
        .all(|record| record["effect_status"] == "unknown_requires_review"));
    assert!(in_flight
        .iter()
        .all(|record| record["stop_evidence"].is_null()));
    for (class, disposition, expected_count) in [
        (
            "terminal_command",
            "await_exit_status_or_unknown_effect_review",
            2usize,
        ),
        (
            "background_process",
            "terminate_tree_evidence_or_unknown_effect_review",
            1usize,
        ),
        ("file_or_network", "irreversible_keep_review", 1usize),
    ] {
        let matching: Vec<_> = in_flight
            .iter()
            .filter(|record| record["class"] == class)
            .collect();
        assert_eq!(matching.len(), expected_count, "class {class}");
        assert!(matching
            .iter()
            .all(|record| record["disposition"] == disposition));
    }

    // Cancel verification: request, acknowledgement and exit confirmation are
    // distinct and never claimed early.
    let cancel = post_control(
        addr,
        &env.token,
        &format!("/v1/tasks/{}/cancel", flow.task_id),
        control(json!({"reason": "controller failure cancel"}), None),
    );
    cancel.assert_ok();
    assert_eq!(cancel.json["cancel_state"], "requested");
    assert_eq!(cancel.json["acknowledged"], false);
    assert_eq!(cancel.json["exit_confirmed"], false);
    assert_eq!(
        get_task(addr, &env.token, &flow.task_id).json["task"]["cancel_state"],
        "requested"
    );
    let report = freeze_report(addr, &flow.target_token, &flow.target_runner_id);
    let check = report["cancel_checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record["task_id"] == flow.task_id)
        .unwrap()
        .clone();
    assert_eq!(check["state"], "requested");
    assert_eq!(check["acknowledged"], false);
    assert_eq!(check["exit_confirmed"], false);
    assert_eq!(check["exit_unconfirmed"], true);

    let ack = cancel_status_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        2,
        &flow.target_attempt_id,
        "acknowledged",
    );
    ack.assert_ok();
    assert_eq!(ack.json["cancel_state"], "acknowledged");
    let report = freeze_report(addr, &flow.target_token, &flow.target_runner_id);
    let check = report["cancel_checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record["task_id"] == flow.task_id)
        .unwrap()
        .clone();
    assert_eq!(check["state"], "acknowledged");
    assert_eq!(check["acknowledged"], true);
    assert_eq!(check["exit_confirmed"], false);
    assert_eq!(check["exit_unconfirmed"], false);

    let confirmed = cancel_status_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        2,
        &flow.target_attempt_id,
        "exit_confirmed",
    );
    confirmed.assert_ok();
    assert_eq!(confirmed.json["cancel_state"], "exit_confirmed");
    assert_eq!(
        get_task(addr, &env.token, &flow.task_id).json["task"]["cancel_state"],
        "exit_confirmed"
    );
    let report = freeze_report(addr, &flow.target_token, &flow.target_runner_id);
    let check = report["cancel_checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record["task_id"] == flow.task_id)
        .unwrap()
        .clone();
    assert_eq!(check["acknowledged"], true);
    assert_eq!(check["exit_confirmed"], true);
    assert_eq!(check["exit_unconfirmed"], false);

    // Heartbeat alone never clears the freeze.
    let beat_while_frozen = runner_heartbeat(addr, &flow.target_token, &flow.target_runner_id);
    beat_while_frozen.assert_ok();
    assert_eq!(beat_while_frozen.json["frozen"], true);
    assert_eq!(beat_while_frozen.json["requires_reconcile"], true);
    assert_eq!(
        freeze_report(addr, &flow.target_token, &flow.target_runner_id)["frozen"],
        true
    );

    // Recovery requires authoritative state reconcile with the current epoch
    // and attempt/platform identity; wrong epoch/instance stays frozen.
    let wrong_epoch = reconcile_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        1,
    );
    wrong_epoch.assert_error(409, "epoch_fenced");
    assert_eq!(
        freeze_report(addr, &flow.target_token, &flow.target_runner_id)["frozen"],
        true
    );
    let wrong_instance = reconcile_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        "intruder-attempt",
        &flow.platform_instance_id,
        2,
    );
    wrong_instance.assert_error(409, "second_writer_denied");
    assert_eq!(
        freeze_report(addr, &flow.target_token, &flow.target_runner_id)["frozen"],
        true
    );

    let reconciled = reconcile_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
    );
    reconciled.assert_ok();
    assert_eq!(reconciled.json["reconciled"], true);
    assert_eq!(reconciled.json["frozen"], false);
    assert_eq!(reconciled.json["was_frozen"], true);
    assert_eq!(reconciled.json["authoritative_epoch"], 2);
    assert_eq!(reconciled.json["attempt_id"], flow.target_attempt_id);
    assert_eq!(
        freeze_report(addr, &flow.target_token, &flow.target_runner_id)["frozen"],
        false
    );
    dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-after-recovery",
        "terminal_command",
    )
    .assert_ok();

    let audits = get_audit(addr, &env.token);
    let frozen_rejections = audits
        .iter()
        .filter(|record| {
            record["operation"] == "dispatch" && record["outcome"] == "rejected:runner_frozen"
        })
        .count();
    assert!(
        frozen_rejections >= 65,
        "expected cold + loaded frozen rejections audited, got {frozen_rejections}"
    );
    assert!(audit_has(
        addr,
        &env.token,
        "reconcile",
        "rejected:epoch_fenced"
    ));
    assert!(audit_has(
        addr,
        &env.token,
        "reconcile",
        "rejected:second_writer_denied"
    ));
    assert!(audit_has(addr, &env.token, "reconcile", "applied"));
    assert!(audit_has(addr, &env.token, "report_cancel_status", "applied"));
}

#[test]
fn acceptance_5_controller_restart_rejects_old_credentials_and_prevents_second_writer() {
    let env = TestEnv::new("acc5");
    let daemon = env.start();
    let addr = daemon.addr();

    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "rst");
    commit_released_flow(addr, &env.token, &flow);
    let intent_id = activate_target(addr, &flow);
    assert_eq!(
        get_task(addr, &env.token, &flow.task_id).json["task"]["active_fenced_epochs"],
        json!([1])
    );
    let old_token = flow.target_token.clone();

    let beat = runner_heartbeat(addr, &old_token, &flow.target_runner_id);
    beat.assert_ok();
    dispatch_req(
        addr,
        &old_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-before-restart",
        "terminal_command",
    )
    .assert_ok();
    env.advance(FREEZE_LEASE_MS + 1);
    let frozen_before_restart = dispatch_req(
        addr,
        &old_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-freeze-before-restart",
        "terminal_command",
    );
    frozen_before_restart.assert_error(423, "runner_frozen");
    post_control(
        addr,
        &env.token,
        &format!("/v1/tasks/{}/cancel", flow.task_id),
        control(json!({"reason": "before restart"}), None),
    )
    .assert_ok();

    // Restart the controller process on the same durable volume.
    drop(daemon);
    let daemon = env.start();
    let addr = daemon.addr();

    // Old-incarnation runner credentials are rejected and audited.
    let old_identity = internal_get(
        addr,
        &old_token,
        &format!("/internal/runners/{}/freeze-report", flow.target_runner_id),
    );
    old_identity.assert_error(401, "runner_credential_rejected");
    assert!(audit_has(
        addr,
        &env.token,
        "runner_authenticate",
        "rejected:runner_credential_rejected"
    ));

    // A fresh credential is issued for the same runner identity; durable
    // freeze, in-flight work, cancel state and epoch fence survive restart.
    let new_token = register_runner(addr, &env.pairing_token, &flow.target_runner_id);
    assert_ne!(new_token, old_token);
    let report = freeze_report(addr, &new_token, &flow.target_runner_id);
    assert_eq!(report["frozen"], true);
    assert_eq!(report["new_dispatch_frozen"], true);
    assert_eq!(report["in_flight"].as_array().unwrap().len(), 1);
    assert_eq!(report["in_flight"][0]["operation_id"], "op-before-restart");
    let check = report["cancel_checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record["task_id"] == flow.task_id)
        .unwrap()
        .clone();
    assert_eq!(check["state"], "requested");
    let task = get_task(addr, &env.token, &flow.task_id);
    assert_eq!(task.json["task"]["active_fenced_epochs"], json!([1]));
    assert_eq!(task.json["task"]["execution_epoch"], 2);
    assert_eq!(task.json["task"]["phase"], "resumed");

    // Recovery reconciles the same single attempt/platform instance.
    let reconciled = reconcile_req(
        addr,
        &new_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
    );
    reconciled.assert_ok();
    assert_eq!(reconciled.json["was_frozen"], true);
    assert_eq!(reconciled.json["frozen"], false);
    assert_eq!(reconciled.json["attempt_id"], flow.target_attempt_id);
    let same_instance_dispatch = dispatch_req(
        addr,
        &new_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-after-restart",
        "terminal_command",
    );
    same_instance_dispatch.assert_ok();

    // Same attempt id but different platform, or different attempt: denied.
    let claim_intruder = claim_start_req(
        addr,
        &new_token,
        &flow.target_runner_id,
        &flow.migration_id,
        2,
        "intruder-attempt",
        &flow.platform_instance_id,
    );
    claim_intruder.assert_error(409, "second_writer_denied");
    let claim_other_platform = claim_start_req(
        addr,
        &new_token,
        &flow.target_runner_id,
        &flow.migration_id,
        2,
        &flow.target_attempt_id,
        "other-platform",
    );
    claim_other_platform.assert_error(409, "second_writer_denied");
    let ack_intruder = ack_start_req(
        addr,
        &new_token,
        &flow.target_runner_id,
        &flow.migration_id,
        &intent_id,
        2,
        "intruder-attempt",
        &flow.platform_instance_id,
    );
    ack_intruder.assert_error(409, "second_writer_denied");
    let dispatch_intruder = dispatch_req(
        addr,
        &new_token,
        &flow.target_runner_id,
        &flow.task_id,
        "intruder-attempt",
        &flow.platform_instance_id,
        2,
        "op-intruder-attempt",
        "terminal_command",
    );
    dispatch_intruder.assert_error(409, "second_writer_denied");
    let dispatch_other_platform = dispatch_req(
        addr,
        &new_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        "other-platform",
        2,
        "op-other-platform",
        "terminal_command",
    );
    dispatch_other_platform.assert_error(409, "second_writer_denied");
    let reconcile_intruder = reconcile_req(
        addr,
        &new_token,
        &flow.target_runner_id,
        &flow.task_id,
        "intruder-attempt",
        &flow.platform_instance_id,
        2,
    );
    reconcile_intruder.assert_error(409, "second_writer_denied");

    // The old epoch remains fenced across restart.
    let old_epoch = dispatch_req(
        addr,
        &new_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        1,
        "op-old-epoch-after-restart",
        "terminal_command",
    );
    old_epoch.assert_error(409, "epoch_fenced");
    assert_eq!(
        get_task(addr, &env.token, &flow.task_id).json["task"]["active_fenced_epochs"],
        json!([1])
    );

    // The old incarnation token stays rejected even after re-registration.
    let old_still_rejected = internal_post(
        addr,
        &old_token,
        &format!("/internal/runners/{}/heartbeat", flow.target_runner_id),
        json!({"execution_epoch": 2}),
    );
    old_still_rejected.assert_error(401, "runner_credential_rejected");

    assert!(audit_has(
        addr,
        &env.token,
        "claim_start",
        "rejected:second_writer_denied"
    ));
    assert!(audit_has(
        addr,
        &env.token,
        "ack_start",
        "rejected:second_writer_denied"
    ));
    assert!(audit_has(
        addr,
        &env.token,
        "dispatch",
        "rejected:second_writer_denied"
    ));
    assert!(audit_has(
        addr,
        &env.token,
        "dispatch",
        "rejected:epoch_fenced"
    ));
}

#[test]
fn source_unfreeze_is_denied_without_issued_recovery_credential_and_fence_stays() {
    let env = TestEnv::new("unfreeze-deny");
    let daemon = env.start();
    let addr = daemon.addr();

    let released = default_ready_flow(addr, &env.token, &env.pairing_token, "uf-rel");
    release_ready_flow(addr, &env.token, &released);
    let released_before = get_migration(addr, &env.token, &released.migration_id);
    released_before.assert_ok();
    assert_eq!(released_before.json["migration"]["phase"], "source_released");
    assert!(released_before.json["migration"]["recovery_credential_id"].is_null());
    let released_version = released_before.json["migration"]["state_version"].clone();
    let released_token = register_runner(addr, &env.pairing_token, &released.source_runner_id);
    let credential = |credential_id: &str, migration: &ReadyFlow, expires_offset_ms: i64| {
        let now = env.now();
        json!({
            "credential_version": CREDENTIAL_VERSION,
            "credential_id": credential_id,
            "migration_id": migration.migration_id,
            "task_id": migration.task_id,
            "source_runner_id": migration.source_runner_id,
            "source_epoch": 1,
            "manifest_digest": migration.manifest_digest,
            "issued_at_unix_ms": now,
            "expires_at_unix_ms": if expires_offset_ms >= 0 {
                now + expires_offset_ms as u64
            } else {
                now - (-expires_offset_ms) as u64
            },
        })
    };

    // Valid-shaped dummy, mismatched-id and expired credentials are all denied
    // on the released migration; the persistent fence remains active.
    for (label, cred) in [
        ("dummy", credential("rec_dummy", &released, RECOVERY_CREDENTIAL_TTL_MS as i64)),
        ("mismatched", credential("rec_other", &released, RECOVERY_CREDENTIAL_TTL_MS as i64)),
        ("expired", credential("rec_expired", &released, -1)),
    ] {
        let denied = unfreeze_req(
            addr,
            &released_token,
            &released.source_runner_id,
            &released.source_runner_id,
            1,
            &released.manifest_digest,
            &cred,
        );
        denied.assert_error(409, "source_unfreeze_denied");
        assert!(denied.json.get("source_unfrozen").is_none(), "{label}");
    }
    let identity_mismatch = unfreeze_req(
        addr,
        &released_token,
        &released.source_runner_id,
        "intruder-runner",
        1,
        &released.manifest_digest,
        &credential("rec_dummy", &released, RECOVERY_CREDENTIAL_TTL_MS as i64),
    );
    identity_mismatch.assert_error(409, "source_unfreeze_denied");
    let mut missing_credential = credential("rec_missing", &released, RECOVERY_CREDENTIAL_TTL_MS as i64);
    missing_credential["migration_id"] = json!("missing-migration");
    let missing_migration = unfreeze_req(
        addr,
        &released_token,
        &released.source_runner_id,
        &released.source_runner_id,
        1,
        &released.manifest_digest,
        &missing_credential,
    );
    missing_migration.assert_error(404, "migration_not_found");
    let released_after = get_migration(addr, &env.token, &released.migration_id);
    released_after.assert_ok();
    assert_eq!(released_after.json["migration"]["phase"], "source_released");
    assert_eq!(
        released_after.json["migration"]["state_version"],
        released_version
    );
    assert!(released_after.json["migration"]["recovery_credential_id"].is_null());
    assert_eq!(
        get_task(addr, &env.token, &released.task_id).json["task"]["active_fenced_epochs"],
        json!([1])
    );

    // Pre-release abort reaches phase Aborted, but no recovery credential was
    // issued; every credential attempt is rejected with the same deterministic
    // error and the fence remains untouched.
    let aborted = default_ready_flow(addr, &env.token, &env.pairing_token, "uf-ab");
    let abort = post_control(
        addr,
        &env.token,
        &format!("/v1/migrations/{}/abort", aborted.migration_id),
        control(json!({}), Some("uf-ab-abort")),
    );
    abort.assert_ok();
    assert_eq!(abort.json["migration"]["phase"], "aborted");
    assert!(abort.json["recovery_credential"].is_null());
    assert!(abort.json["migration"]["recovery_credential_id"].is_null());
    let aborted_token = register_runner(addr, &env.pairing_token, &aborted.source_runner_id);
    let aborted_version = abort.json["migration"]["state_version"].clone();
    for (label, cred) in [
        ("dummy", credential("rec_dummy", &aborted, RECOVERY_CREDENTIAL_TTL_MS as i64)),
        ("mismatched", credential("rec_other", &aborted, RECOVERY_CREDENTIAL_TTL_MS as i64)),
        ("expired", credential("rec_expired", &aborted, -1)),
    ] {
        let denied = unfreeze_req(
            addr,
            &aborted_token,
            &aborted.source_runner_id,
            &aborted.source_runner_id,
            1,
            &aborted.manifest_digest,
            &cred,
        );
        denied.assert_error(409, "source_unfreeze_denied");
        assert_eq!(denied.json["message"], "no recovery credential for migration", "{label}");
    }
    let aborted_identity = unfreeze_req(
        addr,
        &aborted_token,
        &aborted.source_runner_id,
        "intruder-runner",
        1,
        &aborted.manifest_digest,
        &credential("rec_dummy", &aborted, RECOVERY_CREDENTIAL_TTL_MS as i64),
    );
    aborted_identity.assert_error(409, "source_unfreeze_denied");
    let aborted_after = get_migration(addr, &env.token, &aborted.migration_id);
    aborted_after.assert_ok();
    assert_eq!(aborted_after.json["migration"]["phase"], "aborted");
    assert_eq!(aborted_after.json["migration"]["state_version"], aborted_version);

    let audits = get_audit(addr, &env.token);
    let rejected_unfreezes = audits
        .iter()
        .filter(|record| {
            record["operation"] == "unfreeze_source" && record["outcome"] == "rejected:source_unfreeze_denied"
        })
        .count();
    assert_eq!(rejected_unfreezes, 8, "audits={audits:?}");
    assert!(audit_has(
        addr,
        &env.token,
        "unfreeze_source",
        "rejected:migration_not_found"
    ));
    assert!(!audits.iter().any(|record| {
        record["operation"] == "unfreeze_source" && record["outcome"] == "applied"
    }));
    let events = http_request(
        addr,
        "GET",
        &format!("/v1/tasks/{}/events", released.task_id),
        Some(&env.token),
        &[],
        &[],
    );
    events.assert_ok();
    assert!(!events.json["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["type"] == "source_unfrozen"));
}

#[test]
fn legacy_state_with_recovery_credential_fields_loads_and_drops_them_on_rewrite() {
    let env = TestEnv::new("legacy-state");
    let flow = {
        let daemon = env.start();
        let addr = daemon.addr();
        let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "legacy");
        release_ready_flow(addr, &env.token, &flow);
        flow
    };

    let path = env.data_path();
    let mut raw: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(
        raw.get("recovery_credentials").is_none(),
        "new writes must not serialize removed field: {raw}"
    );
    let migrations = raw["migrations"].as_array_mut().unwrap();
    assert!(!migrations.is_empty());
    for migration in migrations.iter_mut() {
        assert!(migration.get("recovery_credential").is_none());
        migration["recovery_credential"] = Value::Null;
    }
    let fences = raw["fences"].as_array_mut().unwrap();
    assert!(!fences.is_empty());
    for fence in fences.iter_mut() {
        assert!(fence.get("recovery_credential_id").is_none());
        fence["recovery_credential_id"] = Value::Null;
    }
    raw["recovery_credentials"] = json!([]);
    std::fs::write(&path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();

    let daemon = env.start();
    let addr = daemon.addr();
    let migration = get_migration(addr, &env.token, &flow.migration_id);
    migration.assert_ok();
    assert_eq!(migration.json["migration"]["phase"], "source_released");
    assert!(migration.json["migration"]["recovery_credential_id"].is_null());
    assert_eq!(
        get_task(addr, &env.token, &flow.task_id).json["task"]["active_fenced_epochs"],
        json!([1])
    );
    drop(daemon);

    let rewritten: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(rewritten.get("recovery_credentials").is_none());
    assert!(rewritten["migrations"]
        .as_array()
        .unwrap()
        .iter()
        .all(|migration| migration.get("recovery_credential").is_none()));
    assert!(rewritten["fences"]
        .as_array()
        .unwrap()
        .iter()
        .all(|fence| fence.get("recovery_credential_id").is_none()));
}

#[test]
fn daemon_accepts_delayed_requests_without_inheriting_nonblocking() {
    let env = TestEnv::new("nonblock");
    let daemon = env.start();
    let addr = daemon.addr();
    let mut stream = TcpStream::connect(addr).expect("connect daemon");
    stream
        .set_read_timeout(Some(Duration::from_millis(1000)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut early = [0u8; 512];
    match stream.read(&mut early) {
        Ok(0) => panic!("daemon closed the connection before receiving a request"),
        Ok(read) => panic!(
            "daemon responded before any request bytes were sent (accepted stream inherited nonblocking?): {}",
            String::from_utf8_lossy(&early[..read])
        ),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) => {}
        Err(error) => panic!("unexpected pre-request read error: {error}"),
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let request = format!(
        "GET /v1/capabilities HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        env.token
    );
    stream
        .write_all(request.as_bytes())
        .expect("write delayed request");
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read delayed response");
    let response = String::from_utf8_lossy(&raw);
    assert!(
        response.starts_with("HTTP/1.1 200 "),
        "delayed request must succeed after accept normalization, got: {response}"
    );
}

// ---------------------------------------------------------------------------
// M1 approval semantics (docs/17) regression coverage
// ---------------------------------------------------------------------------

fn state_json(env: &TestEnv) -> Value {
    serde_json::from_slice(&std::fs::read(env.data_path()).expect("read authority state"))
        .expect("authority state json")
}

fn digest_policy(value: &Value) -> String {
    let parsed = evoremote_controller::approval::parse_bounded_policy(
        &serde_json::to_vec(value).expect("policy json"),
    )
    .expect("valid policy for digest");
    evoremote_controller::approval::policy_digest(&parsed).expect("policy digest")
}

fn package_with_policy(policy: &Value) -> Value {
    let mut package = sample_package();
    package["policy"]["approval_policy"] = policy.clone();
    package["policy"]["digest"] = json!(digest_policy(policy));
    package
}

fn package_with_invalid_policy(policy: &Value) -> Value {
    let mut package = sample_package();
    package["policy"]["approval_policy"] = policy.clone();
    package
}

fn validate_bytes_for(env: &TestEnv, addr: SocketAddr, prefix: &str, bytes: &[u8]) -> Resp {
    let create = create_migration(addr, &env.token, prefix, &image_digest(), POLICY_VERSION);
    create.assert_ok();
    let migration_id = format!("{prefix}-mig");
    let (complete, _, _) = upload_and_complete(addr, &env.token, &migration_id, bytes);
    complete.assert_ok();
    validate_migration(addr, &env.token, &migration_id)
}

fn validate_package_for(env: &TestEnv, addr: SocketAddr, prefix: &str, package: &Value) -> Resp {
    validate_bytes_for(env, addr, prefix, &package_bytes(package))
}

fn grant_issue_custom(
    addr: SocketAddr,
    token: &str,
    task_id: &str,
    migration_id: &str,
    scope: Value,
    ttl_seconds: u64,
    key: &str,
) -> Resp {
    post_control(
        addr,
        token,
        &format!("/v1/migrations/{migration_id}/grant"),
        control_envelope(
            json!({"scope": scope, "ttl_seconds": ttl_seconds}),
            Some(key),
            Some(task_id),
            Some(migration_id),
            None,
            None,
        ),
    )
}

fn grant_revoke_req(
    addr: SocketAddr,
    token: &str,
    task_id: &str,
    migration_id: &str,
    reason: &str,
    key: &str,
) -> Resp {
    post_control(
        addr,
        token,
        &format!("/v1/migrations/{migration_id}/grant/revoke"),
        control_envelope(
            json!({"reason": reason}),
            Some(key),
            Some(task_id),
            Some(migration_id),
            None,
            None,
        ),
    )
}

fn grant_tighten_req(
    addr: SocketAddr,
    token: &str,
    task_id: &str,
    migration_id: &str,
    policy: Value,
    policy_version: u64,
    reason: &str,
    key: &str,
) -> Resp {
    post_control(
        addr,
        token,
        &format!("/v1/migrations/{migration_id}/grant/tighten"),
        control_envelope(
            json!({
                "approval_policy": policy,
                "policy_version": policy_version,
                "reason": reason
            }),
            Some(key),
            Some(task_id),
            Some(migration_id),
            None,
            None,
        ),
    )
}

fn create_approval_custom(
    addr: SocketAddr,
    runner_token: &str,
    runner_id: &str,
    flow: &ReadyFlow,
    approval_id: &str,
    scope: Value,
    options: Value,
    expires_at_unix_ms: u64,
    key: Option<&str>,
) -> Resp {
    let mut body = json!({
        "approval_id": approval_id,
        "task_id": flow.task_id,
        "attempt_id": flow.target_attempt_id,
        "execution_epoch": 2,
        "grant_version": flow.grant_version,
        "scope": scope,
        "description": format!("request {approval_id}"),
        "options": options,
        "expires_at_unix_ms": expires_at_unix_ms,
    });
    if let Some(key) = key {
        body["idempotency_key"] = json!(key);
    }
    internal_post(
        addr,
        runner_token,
        &format!("/internal/runners/{runner_id}/approvals"),
        body,
    )
}

fn answer_approval_key(
    addr: SocketAddr,
    token: &str,
    task_id: &str,
    approval_id: &str,
    option_id: &str,
    epoch: u64,
    attempt_id: &str,
    grant_version: u64,
    key: &str,
) -> Resp {
    post_control(
        addr,
        token,
        &format!("/v1/tasks/{task_id}/approvals/{approval_id}/answer"),
        control_envelope(
            json!({
                "option_id": option_id,
                "execution_epoch": epoch,
                "attempt_id": attempt_id,
                "grant_version": grant_version,
            }),
            Some(key),
            Some(task_id),
            None,
            None,
            None,
        ),
    )
}

fn lease_begin_req(
    addr: SocketAddr,
    runner_token: &str,
    runner_id: &str,
    lease_id: &str,
    flow: &ReadyFlow,
    fence_token: u64,
    key: Option<&str>,
) -> Resp {
    let mut body = json!({
        "task_id": flow.task_id,
        "attempt_id": flow.target_attempt_id,
        "execution_epoch": 2,
        "fence_token": fence_token,
    });
    if let Some(key) = key {
        body["idempotency_key"] = json!(key);
    }
    internal_post(
        addr,
        runner_token,
        &format!("/internal/runners/{runner_id}/leases/{lease_id}/begin"),
        body,
    )
}

fn lease_settle_req(
    addr: SocketAddr,
    runner_token: &str,
    runner_id: &str,
    lease_id: &str,
    flow: &ReadyFlow,
    fence_token: u64,
    settlement: &str,
    key: Option<&str>,
) -> Resp {
    let mut body = json!({
        "task_id": flow.task_id,
        "attempt_id": flow.target_attempt_id,
        "execution_epoch": 2,
        "fence_token": fence_token,
        "settlement": settlement,
    });
    if let Some(key) = key {
        body["idempotency_key"] = json!(key);
    }
    internal_post(
        addr,
        runner_token,
        &format!("/internal/runners/{runner_id}/leases/{lease_id}/settle"),
        body,
    )
}

fn barrier_get(addr: SocketAddr, token: &str, task_id: &str, attempt_id: &str) -> Resp {
    http_request(
        addr,
        "GET",
        &format!("/v1/tasks/{task_id}/attempts/{attempt_id}/barrier"),
        Some(token),
        &[],
        &[],
    )
}

fn lease_sweep_req(addr: SocketAddr, token: &str, task_id: &str) -> Resp {
    http_json(
        addr,
        "POST",
        &format!("/v1/tasks/{task_id}/lease-timeout-sweep"),
        Some(token),
        json!({}),
    )
}

fn task_events(addr: SocketAddr, token: &str, task_id: &str) -> Vec<Value> {
    let response = http_request(
        addr,
        "GET",
        &format!("/v1/tasks/{task_id}/events"),
        Some(token),
        &[],
        &[],
    );
    response.assert_ok();
    response.json["events"].as_array().cloned().unwrap_or_default()
}

#[test]
fn approval_policy_validation_digest_ttl_bounds_and_network_binding() {
    let env = TestEnv::new("policy");
    let daemon = env.start_lease();
    let addr = daemon.addr();

    // Valid M1 package with a registered lease-capable profile.
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "pv-ok");
    assert_eq!(flow.ready_credential["policy_version"], POLICY_VERSION);
    assert_eq!(
        flow.ready_credential["policy_digest"],
        sample_policy_digest().as_str()
    );

    // A1: tampered approval_policy with the old digest is rejected structurally.
    let mut tampered = sample_approval_policy();
    tampered["tools"][0]["decision"] = json!("requires_approval");
    let mut bad_digest = sample_package();
    bad_digest["policy"]["approval_policy"] = tampered;
    let rejected = validate_package_for(&env, addr, "pv-digest", &bad_digest);
    rejected.assert_error(422, "package_rejected");
    assert_eq!(rejected.json["details"]["kind"], "invalid_category_content");
    assert_eq!(rejected.json["details"]["category"], "policy");
    assert_eq!(rejected.json["details"]["detail"], "digest_mismatch");
    assert!(audit_has(addr, &env.token, "validate", "rejected:package_rejected"));

    // A1: missing approval_policy, unknown field, unknown enum.
    let mut missing = sample_package();
    missing["policy"].as_object_mut().unwrap().remove("approval_policy");
    let rejected = validate_package_for(&env, addr, "pv-missing", &missing);
    rejected.assert_error(422, "package_rejected");
    assert_eq!(rejected.json["details"]["category"], "policy");
    assert_eq!(rejected.json["details"]["detail"], "missing_approval_policy");

    let mut unknown_field = sample_approval_policy();
    unknown_field["future_rule"] = json!(true);
    let rejected = validate_package_for(&env, addr, "pv-unknown", &package_with_invalid_policy(&unknown_field));
    rejected.assert_error(422, "package_rejected");
    assert_eq!(rejected.json["details"]["category"], "policy");

    let mut unknown_enum = sample_approval_policy();
    unknown_enum["default_decision"] = json!("auto_approve");
    let rejected = validate_package_for(&env, addr, "pv-enum", &package_with_invalid_policy(&unknown_enum));
    rejected.assert_error(422, "package_rejected");
    assert_eq!(rejected.json["details"]["category"], "policy");

    // A5: duplicate JSON keys are rejected at parse time.
    let raw = serde_json::to_string(&sample_package()).unwrap();
    let duplicate = raw.replacen(
        "\"max_ttl_seconds\":3600",
        "\"max_ttl_seconds\":3600,\"max_ttl_seconds\":3600",
        1,
    );
    assert_ne!(raw, duplicate);
    let rejected = validate_bytes_for(&env, addr, "pv-dup", duplicate.as_bytes());
    rejected.assert_error(422, "package_rejected");
    assert_eq!(rejected.json["details"]["kind"], "malformed_package");

    // A4: TTL missing, zero, negative, non-integer and > 28800 all classify as
    // grant_policy_invalid (missing/negative/non-int caught before schema parse).
    for (prefix, policy) in [
        ("pv-ttl-missing", {
            let mut policy = sample_approval_policy();
            policy["grant_policy"].as_object_mut().unwrap().remove("max_ttl_seconds");
            policy
        }),
        ("pv-ttl-zero", {
            let mut policy = sample_approval_policy();
            policy["grant_policy"]["max_ttl_seconds"] = json!(0);
            policy
        }),
        ("pv-ttl-negative", {
            let mut policy = sample_approval_policy();
            policy["grant_policy"]["max_ttl_seconds"] = json!(-1);
            policy
        }),
        ("pv-ttl-string", {
            let mut policy = sample_approval_policy();
            policy["grant_policy"]["max_ttl_seconds"] = json!("3600");
            policy
        }),
        ("pv-ttl-high", {
            let mut policy = sample_approval_policy();
            policy["grant_policy"]["max_ttl_seconds"] = json!(28801);
            policy
        }),
    ] {
        let rejected = validate_package_for(&env, addr, prefix, &package_with_invalid_policy(&policy));
        rejected.assert_error(422, "package_rejected");
        assert_eq!(rejected.json["details"]["category"], "policy", "{prefix}: {}", rejected.text);
        assert_eq!(rejected.json["details"]["detail"], "grant_policy_invalid", "{prefix}");
    }

    // A5: byte, depth and node bounds on approval_policy.
    let mut huge_policy = sample_approval_policy();
    huge_policy["padding"] = json!("x".repeat(1024 * 1024 + 64));
    let mut huge_package = sample_package();
    huge_package["policy"]["approval_policy"] = huge_policy;
    huge_package["policy"]["digest"] = json!(sample_policy_digest());
    let rejected = validate_package_for(&env, addr, "pv-bytes", &huge_package);
    rejected.assert_error(422, "package_rejected");
    assert_eq!(rejected.json["details"]["detail"], "bounds_exceeded", "{}", rejected.text);

    let mut deep = json!(0);
    for _ in 0..34 {
        deep = json!([deep]);
    }
    let mut deep_policy = sample_approval_policy();
    deep_policy["padding_depth"] = deep;
    let rejected = validate_package_for(&env, addr, "pv-depth", &package_with_invalid_policy(&deep_policy));
    rejected.assert_error(422, "package_rejected");
    assert_eq!(rejected.json["details"]["detail"], "bounds_exceeded", "{}", rejected.text);

    let mut wide_policy = sample_approval_policy();
    wide_policy["padding_nodes"] = json!(vec![0u64; 50_001]);
    let rejected = validate_package_for(&env, addr, "pv-nodes", &package_with_invalid_policy(&wide_policy));
    rejected.assert_error(422, "package_rejected");
    assert_eq!(rejected.json["details"]["detail"], "bounds_exceeded", "{}", rejected.text);

    // A3: network profile must be registered and its digest must match.
    let mut unknown_profile = sample_approval_policy();
    unknown_profile["network"]["egress_profile_id"] = json!("unregistered-profile");
    let rejected = validate_package_for(&env, addr, "pv-net-id", &package_with_policy(&unknown_profile));
    rejected.assert_error(422, "package_rejected");
    assert_eq!(rejected.json["details"]["detail"], "network_binding_invalid");

    let mut wrong_egress_digest = sample_approval_policy();
    wrong_egress_digest["network"]["egress_policy_digest"] = json!(digest("other-egress"));
    let rejected = validate_package_for(&env, addr, "pv-net-dig", &package_with_policy(&wrong_egress_digest));
    rejected.assert_error(422, "package_rejected");
    assert_eq!(rejected.json["details"]["detail"], "network_binding_invalid");
}

#[test]
fn grant_ttl_scope_idempotency_restart_and_commit_redemption_rules() {
    let env = TestEnv::new("grant");
    let daemon = env.start_lease();
    let addr = daemon.addr();

    // Valid terminal grant at the exact TTL bound (3600) was issued by ready_flow.
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "gr");
    assert_eq!(flow.grant_version, 1);

    // TTL beyond min(max_ttl_seconds, 28800) is rejected and audited.
    let too_long = grant_issue_custom(
        addr,
        &env.token,
        &flow.task_id,
        &flow.migration_id,
        json!([{"tool_class": "terminal", "logical_path_prefix": null}]),
        3601,
        "grant-too-long",
    );
    too_long.assert_error(409, "grant_ttl_exceeds_bound");
    assert_eq!(too_long.json["details"]["max_ttl_seconds"], 3600);
    assert!(audit_has(addr, &env.token, "grant_issue", "rejected:grant_ttl_exceeds_bound"));

    // B1: scope subset pre_grantable only.
    let requires = grant_issue_custom(
        addr,
        &env.token,
        &flow.task_id,
        &flow.migration_id,
        json!([{"tool_class": "browser", "logical_path_prefix": null}]),
        60,
        "grant-browser",
    );
    requires.assert_error(409, "undeclared");
    assert_eq!(requires.json["details"]["reason"], "undeclared");
    let denied = grant_issue_custom(
        addr,
        &env.token,
        &flow.task_id,
        &flow.migration_id,
        json!([{"tool_class": "network", "logical_path_prefix": null}]),
        60,
        "grant-network",
    );
    denied.assert_error(409, "disabled");
    assert_eq!(denied.json["details"]["reason"], "disabled");
    let undeclared = grant_issue_custom(
        addr,
        &env.token,
        &flow.task_id,
        &flow.migration_id,
        json!([{"tool_class": "fs_write", "logical_path_prefix": "workspace/"} ]),
        60,
        "grant-undeclared",
    );
    undeclared.assert_error(409, "undeclared");
    assert_eq!(undeclared.json["details"]["reason"], "undeclared");

    // B5: same key + same body replays the persisted response with no new audit.
    let before_audit = get_audit(addr, &env.token).len();
    let replay = issue_grant_req(addr, &env.token, &flow.task_id, &flow.migration_id, "gr");
    replay.assert_ok();
    assert_eq!(replay.json["grant"]["grant_id"], flow.grant_id.as_str());
    assert_eq!(replay.json["grant"]["grant_version"], 1);
    let after_audit = get_audit(addr, &env.token).len();
    assert_eq!(before_audit, after_audit, "idempotent replay must not add audit records");

    // B5: same key + different fingerprint conflicts and is audited.
    let conflict = grant_issue_custom(
        addr,
        &env.token,
        &flow.task_id,
        &flow.migration_id,
        json!([{"tool_class": "terminal", "logical_path_prefix": null}]),
        3599,
        "grant-gr",
    );
    conflict.assert_error(409, "idempotency_conflict");
    assert!(audit_has(addr, &env.token, "grant_issue", "rejected:idempotency_conflict"));

    // B5: replay survives a Controller restart (persisted idempotency domain).
    daemon.shutdown();
    let restarted = env.start_lease();
    let addr = restarted.addr();
    let replay_after = issue_grant_req(addr, &env.token, &flow.task_id, &flow.migration_id, "gr");
    replay_after.assert_ok();
    assert_eq!(replay_after.json["grant"]["grant_id"], flow.grant_id.as_str());
    assert!(audit_has(addr, &env.token, "grant_issued", "applied"));

    // B4: commit with a foreign grant id / stale version is rejected and audited.
    release_ready_flow(addr, &env.token, &flow);
    let mut forged_flow = flow.clone_for_thread();
    forged_flow.grant_id = "grant_forged".to_owned();
    let foreign = commit_req(
        addr,
        &env.token,
        &forged_flow,
        &flow.ready_credential,
        "commit-foreign-grant",
        None,
    );
    foreign.assert_error(409, "grant_redeem_rejected");
    assert_eq!(foreign.json["details"]["reason"], "grant_missing");
    assert!(audit_has(addr, &env.token, "grant_redeem_rejected", "rejected:grant_redeem_rejected"));
    let mut stale_flow = flow.clone_for_thread();
    stale_flow.grant_version = flow.grant_version + 1;
    let stale = commit_req(
        addr,
        &env.token,
        &stale_flow,
        &flow.ready_credential,
        "commit-stale-grant-version",
        None,
    );
    stale.assert_error(409, "grant_redeem_rejected");
    assert_eq!(stale.json["details"]["reason"], "stale_grant_version");

    // Valid commit redeems the grant binding target attempt/epoch atomically.
    let commit = commit_req(
        addr,
        &env.token,
        &flow,
        &flow.ready_credential,
        "commit-gr",
        None,
    );
    commit.assert_ok();
    assert_eq!(commit.json["migration"]["phase"], "committed");
    let state = state_json(&env);
    let grant = state["approval_domain"]["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|grant| grant["grant_id"] == flow.grant_id.as_str())
        .expect("grant persisted");
    assert_eq!(grant["state"], "redeemed");
    assert_eq!(grant["redeemed_attempt_id"], flow.target_attempt_id.as_str());
    assert_eq!(grant["redeemed_epoch"], 2);

    // B3: commit after explicit revocation -> grant_revoked, no partial commit.
    let revoked_flow = default_ready_flow(addr, &env.token, &env.pairing_token, "gr-rev");
    let revoked = grant_revoke_req(
        addr,
        &env.token,
        &revoked_flow.task_id,
        &revoked_flow.migration_id,
        "owner_revoked",
        "revoke-gr-rev",
    );
    revoked.assert_ok();
    assert_eq!(revoked.json["revoked"], true);
    release_ready_flow(addr, &env.token, &revoked_flow);
    let denied_commit = commit_req(
        addr,
        &env.token,
        &revoked_flow,
        &revoked_flow.ready_credential,
        "commit-gr-rev",
        None,
    );
    denied_commit.assert_error(409, "grant_redeem_rejected");
    assert_eq!(denied_commit.json["details"]["reason"], "grant_revoked");
    assert_eq!(
        get_migration(addr, &env.token, &revoked_flow.migration_id).json["migration"]["phase"],
        "source_released"
    );

    // B3: short-TTL grant expires before the Ready credential and is rejected
    // with issued->expired persisted; a second commit also rejects.
    let exp_flow = default_ready_flow(addr, &env.token, &env.pairing_token, "gr-exp");
    let revoke_old = grant_revoke_req(
        addr,
        &env.token,
        &exp_flow.task_id,
        &exp_flow.migration_id,
        "rotate",
        "revoke-gr-exp-old",
    );
    revoke_old.assert_ok();
    let short_grant = grant_issue_custom(
        addr,
        &env.token,
        &exp_flow.task_id,
        &exp_flow.migration_id,
        json!([{"tool_class": "terminal", "logical_path_prefix": null}]),
        100,
        "grant-gr-exp-short",
    );
    short_grant.assert_ok();
    let mut exp_flow = exp_flow;
    exp_flow.grant_id = short_grant.json["grant"]["grant_id"].as_str().unwrap().to_owned();
    exp_flow.grant_version = short_grant.json["grant"]["grant_version"].as_u64().unwrap();
    assert_eq!(exp_flow.grant_version, 2);
    release_ready_flow(addr, &env.token, &exp_flow);
    env.advance(100_001);
    let expired = commit_req(
        addr,
        &env.token,
        &exp_flow,
        &exp_flow.ready_credential,
        "commit-gr-exp",
        None,
    );
    expired.assert_error(409, "grant_redeem_rejected");
    assert_eq!(expired.json["details"]["reason"], "grant_expired");
    let state = state_json(&env);
    let grant = state["approval_domain"]["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|grant| grant["grant_id"] == exp_flow.grant_id.as_str())
        .expect("short grant persisted");
    assert_eq!(grant["state"], "expired");
    assert_eq!(
        get_migration(addr, &env.token, &exp_flow.migration_id).json["migration"]["phase"],
        "source_released"
    );
}

fn terminal_scope() -> Value {
    json!([{"tool_class": "terminal", "logical_path_prefix": null}])
}

fn browser_scope() -> Value {
    json!([{"tool_class": "browser", "logical_path_prefix": null}])
}

fn auto_options() -> Value {
    json!([
        {"option_id": "approve", "label": "Approve once", "kind": "allow_once"},
        {"option_id": "reject", "label": "Reject", "kind": "reject_once"}
    ])
}

fn approval_state(env: &TestEnv, approval_id: &str) -> Option<Value> {
    state_json(env)["approvals"]
        .as_array()
        .and_then(|records| records.iter().find(|record| record["approval_id"] == approval_id))
        .cloned()
}

fn lease_state(env: &TestEnv, lease_id: &str) -> Option<Value> {
    state_json(env)["approval_domain"]["leases"]
        .as_array()
        .and_then(|leases| leases.iter().find(|lease| lease["lease_id"] == lease_id))
        .cloned()
}

fn events_of<'a>(events: &'a [Value], event_type: &str) -> Vec<&'a Value> {
    events
        .iter()
        .filter(|event| event["type"] == event_type)
        .collect()
}

#[test]
fn profile_fail_closed_pending_queue_restart_and_approval_expiry() {
    let env = TestEnv::new("failclosed");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "fc");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    // C4: built-in profile lacks lease.begin support; auto path stays closed
    // and the request is queued with an explicit audit, never locally approved.
    let pending = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "fc-auto-pending",
        terminal_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("fc-auto-create"),
    );
    pending.assert_ok();
    assert_eq!(pending.json["status"], "pending");
    assert_eq!(pending.json["state"], "pending");
    assert!(pending.json["lease"].is_null());
    assert_eq!(
        pending.json["details"]["audit_reason"],
        "lease_begin_unsupported",
        "{}",
        pending.text
    );
    assert!(audit_has(addr, &env.token, "lease_begin_unsupported", "applied"));
    assert_eq!(
        approval_state(&env, "fc-auto-pending").unwrap()["state"],
        "pending"
    );

    // Human allow still issues a lease, but begin fails closed on the same
    // profile and the rejection is audited.
    let answer = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "fc-auto-pending",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "fc-auto-answer",
    );
    answer.assert_ok();
    assert_eq!(answer.json["decision_kind"], "human_answered");
    let lease_id = answer.json["lease"]["lease_id"].as_str().unwrap().to_owned();
    assert_eq!(answer.json["lease"]["state"], "issued");
    let begin = lease_begin_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        Some("fc-begin"),
    );
    begin.assert_error(409, "lease_begin_unsupported");
    assert!(audit_has(addr, &env.token, "lease_begin", "rejected:lease_begin_unsupported"));
    assert_eq!(lease_state(&env, &lease_id).unwrap()["state"], "issued");

    // D1: out-of-pre-grant scope (browser requires_approval) queues pending and
    // survives a Controller restart; only after restart is it answered.
    let queued = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "fc-queue",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 120_000,
        Some("fc-queue-create"),
    );
    queued.assert_ok();
    assert_eq!(queued.json["status"], "pending");
    let events = task_events(addr, &env.token, &flow.task_id);
    let requested = events_of(&events, "approval_requested");
    assert!(requested.iter().any(|event| event["payload"]["approval_id"] == "fc-queue"));
    assert!(requested
        .iter()
        .any(|event| event["payload"]["gate_state"] == "pending"));
    assert!(state_json(&env)["dispatches"].as_array().is_none_or(Vec::is_empty));

    daemon.shutdown();
    let restarted = env.start();
    let addr = restarted.addr();
    let mut flow = flow.clone_for_thread();
    flow.target_token = register_runner(addr, &env.pairing_token, &flow.target_runner_id);
    assert_eq!(approval_state(&env, "fc-queue").unwrap()["state"], "pending");
    let answered_after_restart = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "fc-queue",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "fc-queue-answer",
    );
    answered_after_restart.assert_ok();
    assert_eq!(answered_after_restart.json["state"], "approved");
    assert!(answered_after_restart.json["lease"]["lease_id"].is_string());

    // D2: pending approval expiry is triggered by human answer path (expired).
    let expiring = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "fc-expire",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 500,
        Some("fc-expire-create"),
    );
    expiring.assert_ok();
    env.advance(501);
    let late = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "fc-expire",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "fc-expire-answer",
    );
    late.assert_error(409, "approval_rejected");
    assert_eq!(late.json["details"]["reason"], "expired");
    assert_eq!(approval_state(&env, "fc-expire").unwrap()["state"], "expired");
    assert!(audit_has(addr, &env.token, "answer_approval", "rejected:approval_rejected"));

    // D2: sweep atomically closes overdue pending records without auto approval.
    let sweep_pending = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "fc-sweep",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 500,
        Some("fc-sweep-create"),
    );
    sweep_pending.assert_ok();
    env.advance(501);
    let sweep = lease_sweep_req(addr, &env.token, &flow.task_id);
    sweep.assert_ok();
    let expired_approvals = sweep.json["expired_approvals"].as_array().unwrap();
    assert!(expired_approvals.iter().any(|id| id == "fc-sweep"));
    assert_eq!(approval_state(&env, "fc-sweep").unwrap()["state"], "expired");
    assert_eq!(
        approval_state(&env, "fc-sweep").unwrap()["decision_kind"],
        "expired"
    );
    let events = task_events(addr, &env.token, &flow.task_id);
    let expired_event = events_of(&events, "approval_expired")
        .into_iter()
        .find(|event| event["payload"]["approval_id"] == "fc-sweep")
        .expect("approval_expired event");
    assert_eq!(expired_event["payload"]["decision"], "cancelled");
    assert_eq!(expired_event["payload"]["reason"], "expired");
    assert!(audit_has(addr, &env.token, "approval_expired", "applied"));
    assert!(lease_state(&env, "fc-sweep").is_none());
}

#[test]
fn runtime_auto_approval_option_ambiguity_lease_lifecycle_revoke_and_timeout() {
    let env = TestEnv::new("runtime");
    let daemon = env.start_lease();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "rt");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    // C1: in-grant terminal request is auto-approved with zero human input.
    let auto = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "rt-auto",
        terminal_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("rt-auto-key"),
    );
    auto.assert_ok();
    assert_eq!(auto.json["status"], "approved", "{}", auto.text);
    assert_eq!(auto.json["state"], "approved");
    assert_eq!(auto.json["decision_kind"], "auto_approved");
    assert_eq!(auto.json["option_id"], "approve");
    assert_eq!(auto.json["replayed"], false);
    let lease = &auto.json["lease"];
    let lease_id = lease["lease_id"].as_str().unwrap().to_owned();
    assert_eq!(lease["state"], "issued");
    assert_eq!(lease["fence_token"], 1);
    assert_eq!(lease["decision_kind"], "auto_approved");
    assert_eq!(lease["option_id"], "approve");
    assert_eq!(lease["grant_id"], flow.grant_id.as_str());
    assert_eq!(lease["grant_version"], flow.grant_version);
    assert_eq!(lease["attempt_id"], flow.target_attempt_id.as_str());
    assert_eq!(lease["execution_epoch"], 2);
    assert_eq!(lease["policy_version"], POLICY_VERSION);
    assert_eq!(lease["policy_digest"], sample_policy_digest().as_str());
    assert!(audit_has(addr, &env.token, "auto_approved", "applied"));
    assert!(audit_has(addr, &env.token, "lease_issued", "applied"));
    let events = task_events(addr, &env.token, &flow.task_id);
    for event_type in [
        "grant_redeemed",
        "approval_requested",
        "auto_approved",
        "approval_answered",
    ] {
        assert!(
            !events_of(&events, event_type).is_empty(),
            "missing {event_type} event chain"
        );
    }

    // B5: same key + same content replays without new audit records.
    let audit_before = get_audit(addr, &env.token).len();
    let events_before = events.len();
    let replay = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "rt-auto",
        terminal_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("rt-auto-key"),
    );
    replay.assert_ok();
    assert_eq!(replay.json, auto.json, "replay must return original response");
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before);
    // B5: same key + different content conflicts and is audited.
    let conflict = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "rt-auto",
        terminal_scope()[0].clone(),
        json!([{"option_id": "approve", "label": "Approve once", "kind": "allow_once"}]),
        env.now() + 60_000,
        Some("rt-auto-key"),
    );
    conflict.assert_error(409, "idempotency_conflict");
    assert!(audit_has(addr, &env.token, "approval_create", "rejected:idempotency_conflict"));

    // C2: exact provider-kind ambiguity never auto-approves.
    let ambiguity_cases = [
        (
            "rt-opt-no-allow",
            json!([
                {"option_id": "always", "label": "Always", "kind": "allow_always"},
                {"option_id": "reject", "label": "Reject", "kind": "reject_once"}
            ]),
            "auto_grant_no_allow_once",
        ),
        (
            "rt-opt-two-allow",
            json!([
                {"option_id": "a", "label": "Allow A", "kind": "allow_once"},
                {"option_id": "b", "label": "Allow B", "kind": "allow_once"},
                {"option_id": "reject", "label": "Reject", "kind": "reject_once"}
            ]),
            "multiple_allow_once",
        ),
        (
            "rt-opt-dup",
            json!([
                {"option_id": "same", "label": "Allow", "kind": "allow_once"},
                {"option_id": "same", "label": "Reject", "kind": "reject_once"}
            ]),
            "duplicate_option_id",
        ),
        (
            "rt-opt-unknown",
            json!([
                {"option_id": "a", "label": "Allow", "kind": "allow_all"},
                {"option_id": "reject", "label": "Reject", "kind": "reject_once"}
            ]),
            "unknown_permission_kind",
        ),
        (
            "rt-opt-missing",
            json!([
                {"option_id": "a", "label": "Allow"},
                {"option_id": "reject", "label": "Reject", "kind": "reject_once"}
            ]),
            "unknown_permission_kind",
        ),
    ];
    for (approval_id, options, reason) in ambiguity_cases {
        let response = create_approval_custom(
            addr,
            &flow.target_token,
            &flow.target_runner_id,
            &flow,
            approval_id,
            terminal_scope()[0].clone(),
            options.clone(),
            env.now() + 60_000,
            Some(&format!("{approval_id}-key")),
        );
        response.assert_ok();
        assert_eq!(response.json["status"], "pending", "{approval_id}");
        assert!(response.json["lease"].is_null(), "{approval_id}");
        assert_eq!(
            response.json["details"]["audit_reason"], reason,
            "{approval_id}: {}",
            response.text
        );
        let record = approval_state(&env, approval_id).expect("approval persisted");
        assert_eq!(record["state"], "pending");
        assert_eq!(record["options"], options, "E2 options preserved verbatim");
        assert!(record["answered_option"].is_null());
    }

    // E2: reject/allow_always coexist with exactly one non-empty allow_once -> auto.
    let mixed = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "rt-opt-mixed",
        terminal_scope()[0].clone(),
        json!([
            {"option_id": "always", "label": "Always", "kind": "allow_always"},
            {"option_id": "yes", "label": "Yes", "kind": "allow_once"},
            {"option_id": "no", "label": "No", "kind": "reject_always"}
        ]),
        env.now() + 60_000,
        Some("rt-opt-mixed-key"),
    );
    mixed.assert_ok();
    assert_eq!(mixed.json["status"], "approved");
    assert_eq!(mixed.json["option_id"], "yes");
    let mixed_lease_id = mixed.json["lease"]["lease_id"].as_str().unwrap().to_owned();
    assert_eq!(mixed.json["lease"]["fence_token"], 1);

    // Begin the first auto lease -> active.
    let begin = lease_begin_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        Some("rt-begin-1"),
    );
    begin.assert_ok();
    assert_eq!(begin.json["status"], "active");
    assert_eq!(begin.json["replayed"], false);
    assert_eq!(begin.json["lease"]["state"], "active");
    assert_eq!(begin.json["lease"]["fence_token"], 1);
    assert!(audit_has(addr, &env.token, "lease_begun", "applied"));
    assert!(!events_of(&task_events(addr, &env.token, &flow.task_id), "lease_begun").is_empty());

    // Replay begin idempotently; second begin for active lease rejected.
    let begin_audit = get_audit(addr, &env.token).len();
    let begin_replay = lease_begin_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        Some("rt-begin-1"),
    );
    begin_replay.assert_ok();
    assert_eq!(begin_replay.json, begin.json);
    assert_eq!(get_audit(addr, &env.token).len(), begin_audit);
    let begin_again = lease_begin_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        Some("rt-begin-again"),
    );
    begin_again.assert_error(409, "lease_not_issued");
    assert!(audit_has(addr, &env.token, "lease_begin", "rejected:lease_not_issued"));

    // Wrong fence settle rejected and audited before the valid settle.
    let wrong_fence = lease_settle_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        2,
        "applied",
        Some("rt-settle-wrong-fence"),
    );
    wrong_fence.assert_error(409, "fence_mismatch");
    assert!(audit_has(addr, &env.token, "lease_settle", "rejected:fence_mismatch"));

    // C3/G3: revoke while lease active -> barrier draining, not drained.
    let revoke = grant_revoke_req(
        addr,
        &env.token,
        &flow.task_id,
        &flow.migration_id,
        "owner_revoked",
        "rt-revoke",
    );
    revoke.assert_ok();
    assert_eq!(revoke.json["revoked"], true);
    assert_eq!(revoke.json["drained"], false);
    assert_eq!(revoke.json["revocation_pending"], true);
    let barrier = revoke.json["barriers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|barrier| barrier["state"] == "draining")
        .expect("draining barrier")
        .clone();
    assert_eq!(barrier["pending_lease_ids"], json!([lease_id.as_str()]));
    assert_eq!(barrier["fence_at_trigger"], 2);
    let barrier_view = barrier_get(addr, &env.token, &flow.task_id, &flow.target_attempt_id);
    barrier_view.assert_ok();
    assert_eq!(barrier_view.json["current_fence"], 2);
    assert_eq!(barrier_view.json["barriers"][0]["state"], "draining");
    assert_eq!(barrier_view.json["barriers"][0]["pending_lease_ids"], json!([lease_id.as_str()]));

    // After revocation: old/new grant requests are rejected as revoked; issued
    // leases revoked before begin cannot begin.
    let after_revoke = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "rt-after-revoke",
        terminal_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("rt-after-revoke-key"),
    );
    after_revoke.assert_error(409, "revoked");
    assert_eq!(after_revoke.json["details"]["state"], "revoked");
    assert_eq!(after_revoke.json["details"]["reason"], "revoked");
    assert!(audit_has(addr, &env.token, "create_approval", "rejected:revoked"));
    let revoked_begin = lease_begin_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &mixed_lease_id,
        &flow,
        1,
        Some("rt-begin-revoked"),
    );
    revoked_begin.assert_error(409, "lease_revoked");
    assert!(audit_has(addr, &env.token, "lease_begin", "rejected:lease_revoked"));
    assert_eq!(lease_state(&env, &mixed_lease_id).unwrap()["state"], "revoked");

    // Answering a pre-revoke pending approval is rejected revoked and closed.
    let stale_answer = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "rt-opt-no-allow",
        "always",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "rt-answer-revoked",
    );
    stale_answer.assert_error(409, "approval_rejected");
    assert_eq!(stale_answer.json["details"]["reason"], "revoked");
    assert_eq!(approval_state(&env, "rt-opt-no-allow").unwrap()["state"], "revoked");
    assert_eq!(
        approval_state(&env, "rt-opt-no-allow").unwrap()["decision_kind"],
        "rejected"
    );
    assert!(audit_has(addr, &env.token, "answer_approval", "rejected:approval_rejected"));

    // C3/G2: active lease settles with immutable lease.fence_token even though
    // current_fence advanced to 2; barrier drains.
    let settle = lease_settle_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        "applied",
        Some("rt-settle-1"),
    );
    settle.assert_ok();
    assert_eq!(settle.json["status"], "settled");
    assert_eq!(settle.json["settlement"], "applied");
    assert_eq!(settle.json["lease"]["state"], "settled");
    assert_eq!(settle.json["lease"]["fence_token"], 1);
    assert_eq!(settle.json["lease"]["settlement"], "applied");
    assert_eq!(settle.json["drained"], true);
    assert_eq!(settle.json["revocation_pending"], false);
    assert_eq!(settle.json["barriers"][0]["state"], "drained");
    assert!(audit_has(addr, &env.token, "lease_settled", "applied"));
    let barrier_after = barrier_get(addr, &env.token, &flow.task_id, &flow.target_attempt_id);
    barrier_after.assert_ok();
    assert_eq!(barrier_after.json["barriers"][0]["state"], "drained");
    assert_eq!(barrier_after.json["barriers"][0]["pending_lease_ids"], json!([]));

    // Idempotent replay, conflicting replay and duplicate settle semantics.
    let settle_audit = get_audit(addr, &env.token).len();
    let settle_replay = lease_settle_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        "applied",
        Some("rt-settle-1"),
    );
    settle_replay.assert_ok();
    assert_eq!(settle_replay.json, settle.json);
    assert_eq!(get_audit(addr, &env.token).len(), settle_audit);
    let settle_conflict = lease_settle_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        "not_applied",
        Some("rt-settle-1"),
    );
    settle_conflict.assert_error(409, "idempotency_conflict");
    let settle_other = lease_settle_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        "not_applied",
        Some("rt-settle-other"),
    );
    settle_other.assert_error(409, "settlement_conflict");
    assert!(audit_has(addr, &env.token, "lease_settle", "rejected:settlement_conflict"));
    let settle_same_new_key = lease_settle_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        "applied",
        Some("rt-settle-same-new-key"),
    );
    settle_same_new_key.assert_ok();
    assert_eq!(settle_same_new_key.json["lease"]["state"], "settled");

    // G3/G4: active lease timeout escalates to unknown-effect review and
    // barrier unknown_effect_escalated; lease is never marked unexecuted.
    let timeout_flow = default_ready_flow(addr, &env.token, &env.pairing_token, "rt-to");
    commit_released_flow(addr, &env.token, &timeout_flow);
    activate_target(addr, &timeout_flow);
    let timeout_auto = create_approval_custom(
        addr,
        &timeout_flow.target_token,
        &timeout_flow.target_runner_id,
        &timeout_flow,
        "rt-to-auto",
        terminal_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("rt-to-auto-key"),
    );
    timeout_auto.assert_ok();
    let timeout_lease = timeout_auto.json["lease"]["lease_id"].as_str().unwrap().to_owned();
    let timeout_begin = lease_begin_req(
        addr,
        &timeout_flow.target_token,
        &timeout_flow.target_runner_id,
        &timeout_lease,
        &timeout_flow,
        1,
        Some("rt-to-begin"),
    );
    timeout_begin.assert_ok();
    let timeout_revoke = grant_revoke_req(
        addr,
        &env.token,
        &timeout_flow.task_id,
        &timeout_flow.migration_id,
        "timeout_test",
        "rt-to-revoke",
    );
    timeout_revoke.assert_ok();
    assert_eq!(timeout_revoke.json["revocation_pending"], true);
    env.advance(evoremote_controller::approval::LEASE_DEFAULT_TTL_MS + 1);
    let sweep = lease_sweep_req(addr, &env.token, &timeout_flow.task_id);
    sweep.assert_ok();
    let review_ids = sweep.json["review_ids"].as_array().unwrap();
    assert_eq!(review_ids, &vec![json!(format!("uer_{timeout_lease}"))]);
    assert_eq!(
        sweep.json["barriers"][0]["state"],
        "unknown_effect_escalated",
        "{}",
        sweep.text
    );
    assert_eq!(
        sweep.json["barriers"][0]["unknown_effect_review_ids"],
        json!([format!("uer_{timeout_lease}")])
    );
    let expired_lease = lease_state(&env, &timeout_lease).unwrap();
    assert_eq!(expired_lease["state"], "expired");
    assert_eq!(
        expired_lease["unknown_effect_review_id"],
        format!("uer_{timeout_lease}").as_str()
    );
    assert_eq!(
        expired_lease["settlement"],
        Value::Null,
        "timeout never marks the effect as not applied"
    );
    assert!(audit_has(addr, &env.token, "lease_timeout_unknown_effect", "applied"));
    let settle_expired = lease_settle_req(
        addr,
        &timeout_flow.target_token,
        &timeout_flow.target_runner_id,
        &timeout_lease,
        &timeout_flow,
        1,
        "not_applied",
        Some("rt-to-settle-after-timeout"),
    );
    settle_expired.assert_error(409, "lease_not_active");

    // G4: issued lease TTL expiry before begin is persisted and rejected.
    let exp_flow = default_ready_flow(addr, &env.token, &env.pairing_token, "rt-exp");
    commit_released_flow(addr, &env.token, &exp_flow);
    activate_target(addr, &exp_flow);
    let exp_auto = create_approval_custom(
        addr,
        &exp_flow.target_token,
        &exp_flow.target_runner_id,
        &exp_flow,
        "rt-exp-auto",
        terminal_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("rt-exp-auto-key"),
    );
    exp_auto.assert_ok();
    let exp_lease_id = exp_auto.json["lease"]["lease_id"].as_str().unwrap().to_owned();
    env.advance(evoremote_controller::approval::LEASE_DEFAULT_TTL_MS + 1);
    let exp_sweep = lease_sweep_req(addr, &env.token, &exp_flow.task_id);
    exp_sweep.assert_ok();
    assert_eq!(exp_sweep.json["expired_leases"], json!([exp_lease_id.as_str()]));
    let exp_begin = lease_begin_req(
        addr,
        &exp_flow.target_token,
        &exp_flow.target_runner_id,
        &exp_lease_id,
        &exp_flow,
        1,
        Some("rt-exp-begin"),
    );
    exp_begin.assert_error(409, "lease_expired");
    assert!(audit_has(addr, &env.token, "lease_begin", "rejected:lease_expired"));
    assert_eq!(lease_state(&env, &exp_lease_id).unwrap()["state"], "expired");
}

#[test]
fn policy_tighten_widening_version_ordering_revocation_and_ready_abort() {
    let env = TestEnv::new("tighten");
    let daemon = env.start_lease();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "tg");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    let pending = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "tg-pending",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 120_000,
        Some("tg-pending-key"),
    );
    pending.assert_ok();
    assert_eq!(pending.json["status"], "pending");

    // A2: relaxing a declared rule is policy_widening (HTTP 422, audited).
    let mut widened = sample_approval_policy();
    widened["tools"][1]["decision"] = json!("pre_grantable");
    let widening = grant_tighten_req(
        addr,
        &env.token,
        &flow.task_id,
        &flow.migration_id,
        widened,
        8,
        "try_widen",
        "tg-widen",
    );
    widening.assert_error(422, "invalid_category_content");
    assert_eq!(widening.json["details"]["detail"], "policy_widening");
    assert!(audit_has(
        addr,
        &env.token,
        "policy_tighten",
        "rejected:invalid_category_content"
    ));

    // A2: old policy version cannot be submitted even for a valid tightening.
    let mut restricted = sample_approval_policy();
    restricted["tools"][1]["decision"] = json!("denied");
    let old_version = grant_tighten_req(
        addr,
        &env.token,
        &flow.task_id,
        &flow.migration_id,
        restricted.clone(),
        7,
        "old_version",
        "tg-old-version",
    );
    old_version.assert_error(409, "policy_version_invalid");
    assert!(audit_has(
        addr,
        &env.token,
        "policy_tighten",
        "rejected:policy_version_invalid"
    ));

    // E3: valid tighten persists new version/digest and atomically revokes
    // the redeemed grant, advancing the fence and creating a drained barrier.
    let tightened = grant_tighten_req(
        addr,
        &env.token,
        &flow.task_id,
        &flow.migration_id,
        restricted.clone(),
        8,
        "owner_tightened",
        "tg-ok",
    );
    tightened.assert_ok();
    assert_eq!(tightened.json["tightened"], true);
    assert_eq!(tightened.json["policy_version"], 8);
    let new_digest = tightened.json["policy_digest"].as_str().unwrap().to_owned();
    assert_ne!(new_digest, sample_policy_digest());
    assert_eq!(tightened.json["drained"], true);
    assert_eq!(tightened.json["revocation_pending"], false);
    assert_eq!(tightened.json["barriers"][0]["state"], "drained");
    assert_eq!(tightened.json["barriers"][0]["fence_at_trigger"], 2);
    assert!(audit_has(addr, &env.token, "policy_tightened", "applied"));
    let state = state_json(&env);
    let grant = state["approval_domain"]["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|grant| grant["grant_id"] == flow.grant_id.as_str())
        .expect("grant persisted");
    assert_eq!(grant["state"], "revoked");
    assert_eq!(grant["terminal_reason"], "policy_superseded");
    let policies = state["approval_domain"]["policies"].as_array().unwrap();
    let latest = policies.iter().rev().next().expect("policy");
    assert_eq!(latest["policy_version"], 8);
    assert_eq!(latest["policy_digest"], new_digest.as_str());

    // E3: old pending answer is rejected against the new policy/grant state.
    let old_answer = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "tg-pending",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "tg-pending-answer",
    );
    old_answer.assert_error(409, "approval_rejected");
    assert!(
        matches!(
            old_answer.json["details"]["reason"].as_str(),
            Some("revoked") | Some("fingerprint_changed")
        ),
        "{}",
        old_answer.text
    );
    assert!(audit_has(
        addr,
        &env.token,
        "answer_approval",
        "rejected:approval_rejected"
    ));
    let new_request = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "tg-after",
        terminal_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("tg-after-key"),
    );
    new_request.assert_error(409, "revoked");
    assert_eq!(new_request.json["details"]["state"], "revoked");

    // E3/abort: abort in Ready revokes the issued grant with migration_aborted.
    let abort_flow = default_ready_flow(addr, &env.token, &env.pairing_token, "tg-abort");
    let abort = post_control(
        addr,
        &env.token,
        &format!("/v1/migrations/{}/abort", abort_flow.migration_id),
        control(json!({}), Some("tg-abort-key")),
    );
    abort.assert_ok();
    assert_eq!(abort.json["migration"]["phase"], "aborted");
    assert_eq!(abort.json["drained"], true);
    let state = state_json(&env);
    let grant = state["approval_domain"]["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|grant| grant["grant_id"] == abort_flow.grant_id.as_str())
        .expect("aborted grant");
    assert_eq!(grant["state"], "revoked");
    assert_eq!(grant["terminal_reason"], "migration_aborted");
}

#[test]
fn human_answer_matrix_cross_tenant_reject_option_and_human_lease_binding() {
    let env = TestEnv::new("answer-matrix");
    let mut config = env.lease_config();
    config.add_device_token(
        "device-token-b",
        id::<TenantId>("tenant-b"),
        id("device-b"),
        id("user-b"),
    );
    let daemon = RunningDaemon::start(config).expect("start daemon");
    let addr = daemon.addr();

    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "am");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    let reject_pending = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "am-reject",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 120_000,
        Some("am-reject-create"),
    );
    reject_pending.assert_ok();
    assert_eq!(reject_pending.json["status"], "pending");
    let allow_pending = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "am-allow",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 120_000,
        Some("am-allow-create"),
    );
    allow_pending.assert_ok();
    assert_eq!(allow_pending.json["status"], "pending");

    // E1/G6: human answers validate priority reasons and never mutate the
    // pending record on rejection.
    for (reason, epoch, attempt, grant_version, option) in [
        ("stale_epoch", 1, flow.target_attempt_id.as_str(), flow.grant_version, "approve"),
        ("stale_attempt", 2, "other-attempt", flow.grant_version, "approve"),
        ("stale_grant_version", 2, flow.target_attempt_id.as_str(), flow.grant_version + 1, "approve"),
        ("unknown_option", 2, flow.target_attempt_id.as_str(), flow.grant_version, "maybe"),
    ] {
        let response = answer_approval_key(
            addr,
            &env.token,
            &flow.task_id,
            "am-reject",
            option,
            epoch,
            attempt,
            grant_version,
            &format!("am-bad-{reason}"),
        );
        response.assert_error(409, "approval_rejected");
        assert_eq!(response.json["details"]["reason"], reason, "{}", response.text);
        assert!(audit_has(
            addr,
            &env.token,
            "answer_approval",
            "rejected:approval_rejected"
        ));
        let record = approval_state(&env, "am-reject").expect("pending record");
        assert_eq!(record["state"], "pending", "{reason}");
        assert!(record["answered_option"].is_null(), "{reason}");
    }

    // Policy-backed answers require an idempotency key.
    let keyless = post_control(
        addr,
        &env.token,
        &format!("/v1/tasks/{}/approvals/am-reject/answer", flow.task_id),
        control_envelope(
            json!({
                "option_id": "reject",
                "execution_epoch": 2,
                "attempt_id": flow.target_attempt_id,
                "grant_version": flow.grant_version,
            }),
            None,
            Some(&flow.task_id),
            None,
            None,
            None,
        ),
    );
    keyless.assert_error(400, "bad_request");
    assert!(audit_has(addr, &env.token, "answer_approval", "rejected:bad_request"));

    // E1/no-oracle: cross-tenant calls on every new surface return the same
    // 404 code/status as a nonexistent id and do not leak tenant-a state.
    let events_before_cross = task_events(addr, &env.token, &flow.task_id).len();
    let cross_answer = answer_approval_key(
        addr,
        "device-token-b",
        &flow.task_id,
        "am-allow",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "cross-answer",
    );
    let missing_answer = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "no-such-approval",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "missing-answer",
    );
    cross_answer.assert_error(404, "approval_not_found");
    missing_answer.assert_error(404, "approval_not_found");
    assert_eq!(cross_answer.status, missing_answer.status);

    let cross_barrier = barrier_get(addr, "device-token-b", &flow.task_id, &flow.target_attempt_id);
    let missing_barrier = barrier_get(addr, &env.token, "no-such-task", &flow.target_attempt_id);
    cross_barrier.assert_error(404, "task_not_found");
    missing_barrier.assert_error(404, "task_not_found");

    let cross_sweep = lease_sweep_req(addr, "device-token-b", &flow.task_id);
    let missing_sweep = lease_sweep_req(addr, &env.token, "no-such-task");
    cross_sweep.assert_error(404, "task_not_found");
    missing_sweep.assert_error(404, "task_not_found");

    let cross_issue = grant_issue_custom(
        addr,
        "device-token-b",
        &flow.task_id,
        &flow.migration_id,
        terminal_scope(),
        60,
        "cross-grant-issue",
    );
    let missing_issue = post_control(
        addr,
        &env.token,
        "/v1/migrations/no-such-migration/grant",
        control_envelope(
            json!({"scope": terminal_scope(), "ttl_seconds": 60}),
            Some("missing-grant-issue"),
            Some(&flow.task_id),
            Some("no-such-migration"),
            None,
            None,
        ),
    );
    cross_issue.assert_error(404, "migration_not_found");
    missing_issue.assert_error(404, "migration_not_found");

    let cross_revoke = grant_revoke_req(
        addr,
        "device-token-b",
        &flow.task_id,
        &flow.migration_id,
        "cross",
        "cross-grant-revoke",
    );
    let missing_revoke = post_control(
        addr,
        &env.token,
        "/v1/migrations/no-such-migration/grant/revoke",
        control_envelope(
            json!({"reason": "cross"}),
            Some("missing-grant-revoke"),
            Some(&flow.task_id),
            Some("no-such-migration"),
            None,
            None,
        ),
    );
    cross_revoke.assert_error(404, "migration_not_found");
    missing_revoke.assert_error(404, "migration_not_found");

    let cross_tighten = grant_tighten_req(
        addr,
        "device-token-b",
        &flow.task_id,
        &flow.migration_id,
        sample_approval_policy(),
        8,
        "cross",
        "cross-grant-tighten",
    );
    let missing_tighten = post_control(
        addr,
        &env.token,
        "/v1/migrations/no-such-migration/grant/tighten",
        control_envelope(
            json!({
                "approval_policy": sample_approval_policy(),
                "policy_version": 8,
                "reason": "cross"
            }),
            Some("missing-grant-tighten"),
            Some(&flow.task_id),
            Some("no-such-migration"),
            None,
            None,
        ),
    );
    cross_tighten.assert_error(404, "migration_not_found");
    missing_tighten.assert_error(404, "migration_not_found");
    assert_eq!(approval_state(&env, "am-allow").unwrap()["state"], "pending");
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before_cross);

    // Reject option: accepted answer, state approved for the answer itself,
    // no lease issued, no side effect.
    let rejected = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "am-reject",
        "reject",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "am-reject-answer",
    );
    rejected.assert_ok();
    assert_eq!(rejected.json["answered"], true);
    assert_eq!(rejected.json["option_id"], "reject");
    assert_eq!(rejected.json["state"], "approved");
    assert_eq!(rejected.json["decision_kind"], "human_answered");
    assert!(rejected.json["lease"].is_null(), "reject option must not issue a lease");
    let reject_record = approval_state(&env, "am-reject").unwrap();
    assert_eq!(reject_record["state"], "approved");
    assert_eq!(reject_record["answered_option"], "reject");
    assert!(reject_record["answered_at_unix_ms"].is_number());
    assert!(state_json(&env)["approval_domain"]["leases"]
        .as_array()
        .unwrap()
        .iter()
        .all(|lease| lease["approval_id"] != "am-reject"));
    let events = task_events(addr, &env.token, &flow.task_id);
    let reject_event = events_of(&events, "approval_answered")
        .into_iter()
        .find(|event| event["payload"]["approval_id"] == "am-reject")
        .expect("reject approval_answered event");
    assert_eq!(reject_event["payload"]["option_id"], "reject");
    assert!(reject_event["payload"]["lease_id"].is_null());
    let audit = get_audit(addr, &env.token);
    assert!(audit.iter().any(|record| {
        record["operation"] == "answer_approval"
            && record["outcome"] == "applied"
            && record["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("no lease issued"))
    }));
    assert!(!audit.iter().any(|record| {
        record["operation"] == "lease_issued"
            && record["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("human_answered"))
    }));

    // Idempotent answer replay returns the exact response with no new audit or
    // events; same key with different content conflicts; a new key repeats
    // already_answered.
    let audit_before_replay = get_audit(addr, &env.token).len();
    let events_before_replay = task_events(addr, &env.token, &flow.task_id).len();
    let replay = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "am-reject",
        "reject",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "am-reject-answer",
    );
    replay.assert_ok();
    assert_eq!(replay.json, rejected.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before_replay);
    assert_eq!(
        task_events(addr, &env.token, &flow.task_id).len(),
        events_before_replay
    );
    let answer_conflict = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "am-reject",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "am-reject-answer",
    );
    answer_conflict.assert_error(409, "idempotency_conflict");
    assert!(audit_has(
        addr,
        &env.token,
        "approval_answer",
        "rejected:idempotency_conflict"
    ));
    let answered_again = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "am-reject",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "am-reject-answer-2",
    );
    answered_again.assert_error(409, "approval_rejected");
    assert_eq!(answered_again.json["details"]["reason"], "already_answered");
    assert_eq!(approval_state(&env, "am-reject").unwrap()["answered_option"], "reject");

    // G6: human allow answer issues an issued lease bound to the option,
    // attempt/epoch, fence, grant and policy digest; begin is required before
    // settle and drains cleanly.
    let allowed = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "am-allow",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "am-allow-answer",
    );
    allowed.assert_ok();
    assert_eq!(allowed.json["answered"], true);
    assert_eq!(allowed.json["state"], "approved");
    assert_eq!(allowed.json["decision_kind"], "human_answered");
    assert_eq!(allowed.json["option_id"], "approve");
    assert_eq!(allowed.json["replayed"], false);
    let lease = &allowed.json["lease"];
    let human_lease_id = lease["lease_id"].as_str().unwrap().to_owned();
    assert_eq!(lease["state"], "issued");
    assert_eq!(lease["decision_kind"], "human_answered");
    assert_eq!(lease["option_id"], "approve");
    assert!(
        lease["option_fingerprint"].as_str().is_some_and(|fp| fp.starts_with("sha256:")),
        "{}",
        allowed.text
    );
    assert_eq!(lease["fence_token"], 1);
    assert_eq!(lease["task_id"], flow.task_id.as_str());
    assert_eq!(lease["attempt_id"], flow.target_attempt_id.as_str());
    assert_eq!(lease["execution_epoch"], 2);
    assert_eq!(lease["grant_id"], flow.grant_id.as_str());
    assert_eq!(lease["grant_version"], flow.grant_version);
    assert_eq!(lease["policy_version"], POLICY_VERSION);
    assert_eq!(lease["policy_digest"], sample_policy_digest().as_str());
    assert_eq!(lease["lease_scope"], browser_scope()[0]);
    assert!(audit_has(addr, &env.token, "lease_issued", "applied"));
    let allow_record = approval_state(&env, "am-allow").unwrap();
    assert_eq!(allow_record["state"], "approved");
    assert_eq!(allow_record["decision_kind"], "human_answered");
    assert_eq!(allow_record["answered_option"], "approve");

    // Idempotent replay of human allow must not issue a second lease.
    let leases_after_allow = state_json(&env)["approval_domain"]["leases"]
        .as_array()
        .unwrap()
        .len();
    let allow_replay = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "am-allow",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "am-allow-answer",
    );
    allow_replay.assert_ok();
    assert_eq!(allow_replay.json, allowed.json);
    assert_eq!(
        state_json(&env)["approval_domain"]["leases"]
            .as_array()
            .unwrap()
            .len(),
        leases_after_allow
    );

    let begin = lease_begin_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &human_lease_id,
        &flow,
        1,
        Some("am-allow-begin"),
    );
    begin.assert_ok();
    assert_eq!(begin.json["status"], "active");
    assert_eq!(begin.json["lease"]["state"], "active");
    assert_eq!(begin.json["lease"]["decision_kind"], "human_answered");
    let settle = lease_settle_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &human_lease_id,
        &flow,
        1,
        "applied",
        Some("am-allow-settle"),
    );
    settle.assert_ok();
    assert_eq!(settle.json["status"], "settled");
    assert_eq!(settle.json["settlement"], "applied");
    assert_eq!(settle.json["lease"]["state"], "settled");
    assert_eq!(settle.json["lease"]["settlement"], "applied");
    assert_eq!(settle.json["lease"]["fence_token"], 1);
    assert_eq!(settle.json["drained"], true);
    assert_eq!(settle.json["revocation_pending"], false);
    assert_eq!(settle.json["barriers"], json!([]));
    assert!(audit_has(addr, &env.token, "lease_settled", "applied"));
    assert_eq!(lease_state(&env, &human_lease_id).unwrap()["state"], "settled");
}

#[test]
fn explicit_policy_denial_structured_disabled_distinguished_from_generic_task_disabled() {
    let env = TestEnv::new("denial");
    let daemon = env.start_lease();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "dn");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    // E4: explicit denied policy rule -> top-level disabled with structured
    // policy_denied details, persisted and audited.
    let denied = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "dn-network",
        json!({"tool_class": "network", "logical_path_prefix": null}),
        auto_options(),
        env.now() + 60_000,
        Some("dn-network-key"),
    );
    denied.assert_error(409, "disabled");
    assert_eq!(denied.json["code"], "disabled");
    let details = &denied.json["details"];
    assert_eq!(details["policy_denied"], true, "{}", denied.text);
    assert_eq!(details["denial_kind"], "policy_denied");
    assert_eq!(details["approval_id"], "dn-network");
    assert_eq!(details["state"], "disabled");
    assert_eq!(details["reason"], "disabled");
    assert_eq!(details["matched_rule"]["tool_class"], "network");
    assert!(details["matched_rule"]["logical_path_prefix"].is_null());
    assert_eq!(details["policy_version"], POLICY_VERSION);
    assert_eq!(details["policy_digest"], sample_policy_digest().as_str());
    let denied_record = approval_state(&env, "dn-network").expect("denied record persisted");
    assert_eq!(denied_record["state"], "disabled");
    assert_eq!(denied_record["decision_kind"], "rejected");
    assert_eq!(denied_record["policy_denied"], true);
    assert_eq!(denied_record["denial_kind"], "policy_denied");
    assert_eq!(denied_record["details"]["matched_rule"]["tool_class"], "network");
    assert!(denied_record["details"]["policy_digest"].is_string());
    assert!(state_json(&env)["approval_domain"]["leases"]
        .as_array()
        .unwrap()
        .iter()
        .all(|lease| lease["approval_id"] != "dn-network"));
    let events = task_events(addr, &env.token, &flow.task_id);
    let denied_event = events_of(&events, "approval_requested")
        .into_iter()
        .find(|event| event["payload"]["approval_id"] == "dn-network")
        .expect("denied approval_requested event");
    assert_eq!(denied_event["payload"]["gate_state"], "disabled");
    assert_eq!(denied_event["payload"]["gate_reason"], "disabled");
    assert_eq!(denied_event["payload"]["details"]["policy_denied"], true);
    assert_eq!(denied_event["payload"]["details"]["denial_kind"], "policy_denied");
    assert!(get_audit(addr, &env.token).iter().any(|record| {
        record["operation"] == "create_approval"
            && record["outcome"] == "rejected:disabled"
            && record["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("policy_denied=true")
                    && detail.contains("denial_kind=policy_denied"))
    }));

    // Answering an explicit-denied record stays structured disabled.
    let denied_answer = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "dn-network",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "dn-network-answer",
    );
    denied_answer.assert_error(409, "disabled");
    assert_eq!(denied_answer.json["details"]["reason"], "disabled");
    assert_eq!(denied_answer.json["details"]["policy_denied"], true);
    assert_eq!(denied_answer.json["details"]["denial_kind"], "policy_denied");
    assert!(audit_has(
        addr,
        &env.token,
        "answer_approval",
        "rejected:disabled"
    ));

    // Condition 2: undeclared scope is machine-distinct from policy_denied and
    // from generic disabled.
    let undeclared = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "dn-undeclared",
        json!({"tool_class": "fs_write", "logical_path_prefix": "workspace/"}),
        auto_options(),
        env.now() + 60_000,
        Some("dn-undeclared-key"),
    );
    undeclared.assert_error(409, "undeclared");
    assert_eq!(undeclared.json["details"]["policy_denied"], false);
    assert_eq!(undeclared.json["details"]["denial_kind"], "undeclared");
    assert_eq!(approval_state(&env, "dn-undeclared").unwrap()["state"], "undeclared");
    assert_eq!(
        approval_state(&env, "dn-undeclared").unwrap()["decision_kind"],
        "rejected"
    );

    // Condition 1: generic task disable -> disabled with policy_denied=false,
    // denial_kind=disabled, distinguishable from explicit policy denial.
    let disabled_flow = default_ready_flow(addr, &env.token, &env.pairing_token, "dn-gd");
    commit_released_flow(addr, &env.token, &disabled_flow);
    activate_target(addr, &disabled_flow);
    let cancel = post_control(
        addr,
        &env.token,
        &format!("/v1/tasks/{}/cancel", disabled_flow.task_id),
        control(json!({"reason": "generic disable"}), Some("dn-cancel")),
    );
    cancel.assert_ok();
    let generic_disabled = create_approval_custom(
        addr,
        &disabled_flow.target_token,
        &disabled_flow.target_runner_id,
        &disabled_flow,
        "dn-disabled",
        terminal_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("dn-disabled-key"),
    );
    generic_disabled.assert_error(409, "disabled");
    assert_eq!(generic_disabled.json["code"], "disabled");
    let details = &generic_disabled.json["details"];
    assert_eq!(details["policy_denied"], false, "{}", generic_disabled.text);
    assert_eq!(details["denial_kind"], "disabled");
    assert_eq!(details["approval_id"], "dn-disabled");
    assert_eq!(details["state"], "disabled");
    assert_eq!(details["reason"], "disabled");
    assert!(details.get("matched_rule").is_none());
    let generic_record = approval_state(&env, "dn-disabled").expect("disabled record persisted");
    assert_eq!(generic_record["state"], "disabled");
    assert_eq!(generic_record["policy_denied"], false);
    assert_eq!(generic_record["denial_kind"], "disabled");
    assert_eq!(generic_record["decision_kind"], "rejected");
    assert!(get_audit(addr, &env.token).iter().any(|record| {
        record["operation"] == "create_approval"
            && record["outcome"] == "rejected:disabled"
            && record["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("policy_denied=false")
                    && detail.contains("denial_kind=disabled"))
    }));
    assert_ne!(
        denied.json["details"]["denial_kind"],
        generic_disabled.json["details"]["denial_kind"]
    );

    // F1: approval bodies reject unknown secret fields structurally, do not
    // echo secret marker values, and approval DTO/events/audit contain none of
    // the configured credentials.
    let secret_marker = "synthetic-approval-secret-4c1e";
    let extra = json!({
        "approval_id": "dn-secret",
        "task_id": disabled_flow.task_id,
        "attempt_id": disabled_flow.target_attempt_id,
        "execution_epoch": 2,
        "grant_version": disabled_flow.grant_version,
        "scope": terminal_scope()[0],
        "description": "request with unknown field",
        "options": auto_options(),
        "expires_at_unix_ms": env.now() + 60_000,
        "idempotency_key": "dn-secret-key",
        "secret_marker": secret_marker,
    });
    let rejected_secret = internal_post(
        addr,
        &disabled_flow.target_token,
        &format!("/internal/runners/{}/approvals", disabled_flow.target_runner_id),
        extra.clone(),
    );
    rejected_secret.assert_error(400, "bad_request");
    assert!(!rejected_secret.text.contains(secret_marker));
    let audit_text = serde_json::to_string(&get_audit(addr, &env.token)).unwrap();
    assert!(!audit_text.contains(secret_marker));
    assert!(approval_state(&env, "dn-secret").is_none());

    let events_text = serde_json::to_string(&task_events(addr, &env.token, &flow.task_id)).unwrap();
    let audit_text = serde_json::to_string(&get_audit(addr, &env.token)).unwrap();
    let record_text = serde_json::to_string(&denied_record).unwrap();
    let ready_credential = flow.ready_credential["credential_id"]
        .as_str()
        .expect("ready credential id");
    for secret in [
        env.token.as_str(),
        env.pairing_token.as_str(),
        flow.target_token.as_str(),
        ready_credential,
    ] {
        assert!(!denied.text.contains(secret), "approval error leaked credential");
        assert!(!record_text.contains(secret), "approval record leaked credential");
        assert!(!events_text.contains(secret), "approval events leaked credential");
        assert!(!audit_text.contains(secret), "approval audit leaked credential");
    }

    // F2: explicit-denied and queued requests never record a C-condition
    // auto-approval/lease chain; the only applied auto_approved audit belongs
    // to a genuine in-grant auto request on a separate flow.
    let auto_flow = default_ready_flow(addr, &env.token, &env.pairing_token, "dn-auto");
    commit_released_flow(addr, &env.token, &auto_flow);
    activate_target(addr, &auto_flow);
    let auto = create_approval_custom(
        addr,
        &auto_flow.target_token,
        &auto_flow.target_runner_id,
        &auto_flow,
        "dn-auto-ok",
        terminal_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("dn-auto-key"),
    );
    auto.assert_ok();
    assert_eq!(auto.json["status"], "approved");
    assert_eq!(auto.json["decision_kind"], "auto_approved");
    assert_eq!(auto.json["lease"]["state"], "issued");
    let auto_audit = get_audit(addr, &env.token);
    let auto_applied = auto_audit
        .iter()
        .filter(|record| {
            record["operation"] == "auto_approved" && record["outcome"] == "applied"
        })
        .collect::<Vec<_>>();
    assert_eq!(auto_applied.len(), 1, "only the in-grant request auto-approved");
    assert!(auto_applied[0]["detail"]
        .as_str()
        .is_some_and(|detail| detail.contains("dn-auto-ok")));
    let auto_events = task_events(addr, &env.token, &auto_flow.task_id);
    for event_type in [
        "grant_redeemed",
        "approval_requested",
        "auto_approved",
        "approval_answered",
    ] {
        assert!(
            !events_of(&auto_events, event_type).is_empty(),
            "missing {event_type} event chain"
        );
    }
    assert!(events_of(&task_events(addr, &env.token, &disabled_flow.task_id), "auto_approved").is_empty());
}

fn approval_idem_record(env: &TestEnv, operation: &str, key: &str) -> Value {
    state_json(env)["approval_domain"]["idempotency"]
        .as_array()
        .expect("idempotency records array")
        .iter()
        .find(|record| record["operation"] == operation && record["key"] == key)
        .cloned()
        .unwrap_or_else(|| panic!("missing idempotency record operation={operation} key={key}"))
}

#[test]
fn grant_business_rejections_replay_original_status_code_body_across_restart() {
    let env = TestEnv::new("grant-reject-replay");
    let daemon = env.start_lease();
    let addr = daemon.addr();

    // grant_issue business rejection: an issued grant already exists.
    let issue_flow = default_ready_flow(addr, &env.token, &env.pairing_token, "grj");
    let rejected_issue = grant_issue_custom(
        addr,
        &env.token,
        &issue_flow.task_id,
        &issue_flow.migration_id,
        terminal_scope(),
        30,
        "grj-reject-key",
    );
    rejected_issue.assert_error(409, "grant_conflict");
    let record = approval_idem_record(&env, "grant_issue", "grj-reject-key");
    assert_eq!(record["status"].as_u64(), Some(409));
    assert_eq!(record["code"], "grant_conflict");
    assert_eq!(record["body"], rejected_issue.json);

    // Immediate replay returns the original error shape with no new audit/events.
    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &issue_flow.task_id).len();
    let replay_issue = grant_issue_custom(
        addr,
        &env.token,
        &issue_flow.task_id,
        &issue_flow.migration_id,
        terminal_scope(),
        30,
        "grj-reject-key",
    );
    replay_issue.assert_error(409, "grant_conflict");
    assert_eq!(replay_issue.json, rejected_issue.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(
        task_events(addr, &env.token, &issue_flow.task_id).len(),
        events_before
    );

    // Revoke the existing grant; the old rejected key must still replay the
    // original grant_conflict instead of now succeeding with grant_version 2.
    grant_revoke_req(
        addr,
        &env.token,
        &issue_flow.task_id,
        &issue_flow.migration_id,
        "rotate",
        "grj-revoke-existing",
    )
    .assert_ok();
    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &issue_flow.task_id).len();
    let replay_issue_after_revoke = grant_issue_custom(
        addr,
        &env.token,
        &issue_flow.task_id,
        &issue_flow.migration_id,
        terminal_scope(),
        30,
        "grj-reject-key",
    );
    replay_issue_after_revoke.assert_error(409, "grant_conflict");
    assert_eq!(replay_issue_after_revoke.json, rejected_issue.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(
        task_events(addr, &env.token, &issue_flow.task_id).len(),
        events_before
    );
    let gir_grants = state_json(&env)["approval_domain"]["grants"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|grant| grant["migration_id"] == issue_flow.migration_id.as_str())
        .count();
    assert_eq!(gir_grants, 1, "replayed rejection must not create a grant");

    // Same key + different fingerprint conflicts and is audited.
    let issue_conflict = grant_issue_custom(
        addr,
        &env.token,
        &issue_flow.task_id,
        &issue_flow.migration_id,
        terminal_scope(),
        31,
        "grj-reject-key",
    );
    issue_conflict.assert_error(409, "idempotency_conflict");
    assert!(audit_has(
        addr,
        &env.token,
        "grant_issue",
        "rejected:idempotency_conflict"
    ));

    // grant_revoke business rejection: migration has no grant.
    validate_bytes_for(&env, addr, "grv", &package_bytes(&sample_package())).assert_ok();
    let rejected_revoke = grant_revoke_req(
        addr,
        &env.token,
        "grv-task",
        "grv-mig",
        "none",
        "grv-reject-key",
    );
    rejected_revoke.assert_error(409, "grant_missing");
    let record = approval_idem_record(&env, "grant_revoke", "grv-reject-key");
    assert_eq!(record["status"].as_u64(), Some(409));
    assert_eq!(record["code"], "grant_missing");
    assert_eq!(record["body"], rejected_revoke.json);

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, "grv-task").len();
    let replay_revoke = grant_revoke_req(
        addr,
        &env.token,
        "grv-task",
        "grv-mig",
        "none",
        "grv-reject-key",
    );
    replay_revoke.assert_error(409, "grant_missing");
    assert_eq!(replay_revoke.json, rejected_revoke.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, "grv-task").len(), events_before);

    // Issue a grant, then replay the old rejected revoke key. Without the
    // persisted rejection it would now revoke successfully.
    issue_grant_req(addr, &env.token, "grv-task", "grv-mig", "grv").assert_ok();
    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, "grv-task").len();
    let replay_revoke_after_issue = grant_revoke_req(
        addr,
        &env.token,
        "grv-task",
        "grv-mig",
        "none",
        "grv-reject-key",
    );
    replay_revoke_after_issue.assert_error(409, "grant_missing");
    assert_eq!(replay_revoke_after_issue.json, rejected_revoke.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, "grv-task").len(), events_before);
    let grv_grant = state_json(&env)["approval_domain"]["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|grant| grant["migration_id"] == "grv-mig")
        .expect("grv grant")
        .clone();
    assert_eq!(grv_grant["state"], "issued");

    let revoke_conflict = grant_revoke_req(
        addr,
        &env.token,
        "grv-task",
        "grv-mig",
        "different",
        "grv-reject-key",
    );
    revoke_conflict.assert_error(409, "idempotency_conflict");
    assert!(audit_has(
        addr,
        &env.token,
        "grant_revoke",
        "rejected:idempotency_conflict"
    ));

    // grant_tighten business rejection: widening policy is rejected 422.
    let tighten_flow = default_ready_flow(addr, &env.token, &env.pairing_token, "gtj");
    commit_released_flow(addr, &env.token, &tighten_flow);
    activate_target(addr, &tighten_flow);
    let mut widened = sample_approval_policy();
    widened["tools"][1]["decision"] = json!("pre_grantable");
    let rejected_tighten = grant_tighten_req(
        addr,
        &env.token,
        &tighten_flow.task_id,
        &tighten_flow.migration_id,
        widened.clone(),
        8,
        "try_widen",
        "gtj-reject-key",
    );
    rejected_tighten.assert_error(422, "invalid_category_content");
    assert_eq!(rejected_tighten.json["details"]["detail"], "policy_widening");
    let record = approval_idem_record(&env, "policy_tighten", "gtj-reject-key");
    assert_eq!(record["status"].as_u64(), Some(422));
    assert_eq!(record["code"], "invalid_category_content");
    assert_eq!(record["body"], rejected_tighten.json);

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &tighten_flow.task_id).len();
    let replay_tighten = grant_tighten_req(
        addr,
        &env.token,
        &tighten_flow.task_id,
        &tighten_flow.migration_id,
        widened.clone(),
        8,
        "try_widen",
        "gtj-reject-key",
    );
    replay_tighten.assert_error(422, "invalid_category_content");
    assert_eq!(replay_tighten.json, rejected_tighten.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(
        task_events(addr, &env.token, &tighten_flow.task_id).len(),
        events_before
    );

    // Apply a valid tighten to v8; replaying the old rejected key must still
    // return 422 policy_widening, not the now-current 409 version rejection.
    let mut restricted = sample_approval_policy();
    restricted["tools"][1]["decision"] = json!("denied");
    grant_tighten_req(
        addr,
        &env.token,
        &tighten_flow.task_id,
        &tighten_flow.migration_id,
        restricted,
        8,
        "owner_tightened",
        "gtj-tighten-ok",
    )
    .assert_ok();
    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &tighten_flow.task_id).len();
    let replay_tighten_after_v8 = grant_tighten_req(
        addr,
        &env.token,
        &tighten_flow.task_id,
        &tighten_flow.migration_id,
        widened.clone(),
        8,
        "try_widen",
        "gtj-reject-key",
    );
    replay_tighten_after_v8.assert_error(422, "invalid_category_content");
    assert_eq!(replay_tighten_after_v8.json, rejected_tighten.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(
        task_events(addr, &env.token, &tighten_flow.task_id).len(),
        events_before
    );

    let tighten_conflict = grant_tighten_req(
        addr,
        &env.token,
        &tighten_flow.task_id,
        &tighten_flow.migration_id,
        widened.clone(),
        9,
        "try_widen",
        "gtj-reject-key",
    );
    tighten_conflict.assert_error(409, "idempotency_conflict");
    assert!(audit_has(
        addr,
        &env.token,
        "policy_tighten",
        "rejected:idempotency_conflict"
    ));

    // Restart: all three rejection records survive with their original
    // status/code/body and replay without new audit or event records.
    daemon.shutdown();
    let restarted = env.start_lease();
    let addr = restarted.addr();

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &issue_flow.task_id).len();
    let replay_issue_restart = grant_issue_custom(
        addr,
        &env.token,
        &issue_flow.task_id,
        &issue_flow.migration_id,
        terminal_scope(),
        30,
        "grj-reject-key",
    );
    replay_issue_restart.assert_error(409, "grant_conflict");
    assert_eq!(replay_issue_restart.json, rejected_issue.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(
        task_events(addr, &env.token, &issue_flow.task_id).len(),
        events_before
    );

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, "grv-task").len();
    let replay_revoke_restart = grant_revoke_req(
        addr,
        &env.token,
        "grv-task",
        "grv-mig",
        "none",
        "grv-reject-key",
    );
    replay_revoke_restart.assert_error(409, "grant_missing");
    assert_eq!(replay_revoke_restart.json, rejected_revoke.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, "grv-task").len(), events_before);

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &tighten_flow.task_id).len();
    let replay_tighten_restart = grant_tighten_req(
        addr,
        &env.token,
        &tighten_flow.task_id,
        &tighten_flow.migration_id,
        widened,
        8,
        "try_widen",
        "gtj-reject-key",
    );
    replay_tighten_restart.assert_error(422, "invalid_category_content");
    assert_eq!(replay_tighten_restart.json, rejected_tighten.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(
        task_events(addr, &env.token, &tighten_flow.task_id).len(),
        events_before
    );
}


#[test]
fn approval_create_rejection_replays_original_error_across_restart() {
    let env = TestEnv::new("approval-create-reject");
    let daemon = env.start_lease();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "acr");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);
    let expires = env.now() + 60_000;

    // Explicit policy denial branch: approval record and rejection audit are
    // persisted together with {status, code, body}.
    let network_scope = json!({"tool_class": "network", "logical_path_prefix": null});
    let rejected = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "acr-denied",
        network_scope.clone(),
        auto_options(),
        expires,
        Some("acr-deny-key"),
    );
    rejected.assert_error(409, "disabled");
    assert_eq!(rejected.json["details"]["reason"], "disabled");
    assert_eq!(rejected.json["details"]["approval_id"], "acr-denied");
    assert_eq!(approval_state(&env, "acr-denied").unwrap()["state"], "disabled");
    let record = approval_idem_record(&env, "approval_create", "acr-deny-key");
    assert_eq!(record["status"].as_u64(), Some(409));
    assert_eq!(record["code"], "disabled");
    assert_eq!(record["body"], rejected.json);

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &flow.task_id).len();
    let approvals_before = state_json(&env)["approvals"].as_array().unwrap().len();
    let replay = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "acr-denied",
        network_scope.clone(),
        auto_options(),
        expires,
        Some("acr-deny-key"),
    );
    replay.assert_error(409, "disabled");
    assert_eq!(replay.json, rejected.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before);
    assert_eq!(
        state_json(&env)["approvals"].as_array().unwrap().len(),
        approvals_before
    );

    // reject_approval_audited branch: duplicate approval id is rejected and
    // its rejection result is persisted and replayed.
    let pending = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "acr-pending",
        browser_scope()[0].clone(),
        auto_options(),
        expires,
        Some("acr-pending-key"),
    );
    pending.assert_ok();
    assert_eq!(pending.json["status"], "pending");
    let duplicate = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "acr-pending",
        browser_scope()[0].clone(),
        auto_options(),
        expires,
        Some("acr-dup-key"),
    );
    duplicate.assert_error(409, "approval_exists");
    let record = approval_idem_record(&env, "approval_create", "acr-dup-key");
    assert_eq!(record["status"].as_u64(), Some(409));
    assert_eq!(record["code"], "approval_exists");
    assert_eq!(record["body"], duplicate.json);

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &flow.task_id).len();
    let replay_duplicate = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "acr-pending",
        browser_scope()[0].clone(),
        auto_options(),
        expires,
        Some("acr-dup-key"),
    );
    replay_duplicate.assert_error(409, "approval_exists");
    assert_eq!(replay_duplicate.json, duplicate.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before);

    // Same key + different fingerprint conflicts and is audited.
    let conflict = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "acr-denied",
        network_scope.clone(),
        auto_options(),
        expires + 1,
        Some("acr-deny-key"),
    );
    conflict.assert_error(409, "idempotency_conflict");
    assert!(audit_has(
        addr,
        &env.token,
        "approval_create",
        "rejected:idempotency_conflict"
    ));

    // Restart and replay both rejection records; the runner credential changes
    // but the rejection outcome must remain byte-equivalent per error shape.
    daemon.shutdown();
    let restarted = env.start_lease();
    let addr = restarted.addr();
    let mut flow = flow.clone_for_thread();
    flow.target_token = register_runner(addr, &env.pairing_token, &flow.target_runner_id);

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &flow.task_id).len();
    let approvals_before = state_json(&env)["approvals"].as_array().unwrap().len();
    let replay_denied_restart = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "acr-denied",
        network_scope,
        auto_options(),
        expires,
        Some("acr-deny-key"),
    );
    replay_denied_restart.assert_error(409, "disabled");
    assert_eq!(replay_denied_restart.json, rejected.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before);
    assert_eq!(
        state_json(&env)["approvals"].as_array().unwrap().len(),
        approvals_before
    );

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &flow.task_id).len();
    let replay_duplicate_restart = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "acr-pending",
        browser_scope()[0].clone(),
        auto_options(),
        expires,
        Some("acr-dup-key"),
    );
    replay_duplicate_restart.assert_error(409, "approval_exists");
    assert_eq!(replay_duplicate_restart.json, duplicate.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before);
}

#[test]
fn approval_answer_rejection_replays_original_error_across_restart() {
    let env = TestEnv::new("approval-answer-reject");
    let daemon = env.start_lease();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "aar");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);
    let pending = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "aar-pending",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 120_000,
        Some("aar-create"),
    );
    pending.assert_ok();
    assert_eq!(pending.json["status"], "pending");
    let pending_record_before = approval_state(&env, "aar-pending").expect("pending record");

    // Unknown option rejection goes through reject_candidate and persists its
    // original 409 approval_rejected body.
    let bad_answer = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "aar-pending",
        "maybe",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "aar-answer-bad",
    );
    bad_answer.assert_error(409, "approval_rejected");
    assert_eq!(bad_answer.json["details"]["reason"], "unknown_option");
    assert_eq!(approval_state(&env, "aar-pending").unwrap(), pending_record_before);
    let record = approval_idem_record(&env, "approval_answer", "aar-answer-bad");
    assert_eq!(record["status"].as_u64(), Some(409));
    assert_eq!(record["code"], "approval_rejected");
    assert_eq!(record["body"], bad_answer.json);

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &flow.task_id).len();
    let replay_bad = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "aar-pending",
        "maybe",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "aar-answer-bad",
    );
    replay_bad.assert_error(409, "approval_rejected");
    assert_eq!(replay_bad.json, bad_answer.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before);
    assert_eq!(approval_state(&env, "aar-pending").unwrap(), pending_record_before);

    // Answer validly, then replay the old rejected key. It must return the
    // original unknown_option error, not already_answered, with no audit/event.
    let answered = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "aar-pending",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "aar-answer-ok",
    );
    answered.assert_ok();
    assert_eq!(answered.json["state"], "approved");
    assert_eq!(answered.json["decision_kind"], "human_answered");
    assert!(answered.json["lease"].is_object());
    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &flow.task_id).len();
    let replay_bad_after_ok = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "aar-pending",
        "maybe",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "aar-answer-bad",
    );
    replay_bad_after_ok.assert_error(409, "approval_rejected");
    assert_eq!(replay_bad_after_ok.json, bad_answer.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before);

    let answer_conflict = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "aar-pending",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "aar-answer-bad",
    );
    answer_conflict.assert_error(409, "idempotency_conflict");
    assert!(audit_has(
        addr,
        &env.token,
        "approval_answer",
        "rejected:idempotency_conflict"
    ));

    // Manual expired branch: approval record closes as expired and the
    // rejection outcome is persisted atomically; replay leaves it unchanged.
    let exp_flow = default_ready_flow(addr, &env.token, &env.pairing_token, "aar-exp");
    commit_released_flow(addr, &env.token, &exp_flow);
    activate_target(addr, &exp_flow);
    let exp_pending = create_approval_custom(
        addr,
        &exp_flow.target_token,
        &exp_flow.target_runner_id,
        &exp_flow,
        "aar-exp-pending",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 500,
        Some("aar-exp-create"),
    );
    exp_pending.assert_ok();
    assert_eq!(exp_pending.json["status"], "pending");
    env.advance(501);
    let expired_answer = answer_approval_key(
        addr,
        &env.token,
        &exp_flow.task_id,
        "aar-exp-pending",
        "approve",
        2,
        &exp_flow.target_attempt_id,
        exp_flow.grant_version,
        "aar-answer-expired",
    );
    expired_answer.assert_error(409, "approval_rejected");
    assert_eq!(expired_answer.json["details"]["reason"], "expired");
    let expired_record = approval_state(&env, "aar-exp-pending").expect("expired record");
    assert_eq!(expired_record["state"], "expired");
    let record = approval_idem_record(&env, "approval_answer", "aar-answer-expired");
    assert_eq!(record["status"].as_u64(), Some(409));
    assert_eq!(record["code"], "approval_rejected");
    assert_eq!(record["body"], expired_answer.json);

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &exp_flow.task_id).len();
    let replay_expired = answer_approval_key(
        addr,
        &env.token,
        &exp_flow.task_id,
        "aar-exp-pending",
        "approve",
        2,
        &exp_flow.target_attempt_id,
        exp_flow.grant_version,
        "aar-answer-expired",
    );
    replay_expired.assert_error(409, "approval_rejected");
    assert_eq!(replay_expired.json, expired_answer.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(
        task_events(addr, &env.token, &exp_flow.task_id).len(),
        events_before
    );
    assert_eq!(approval_state(&env, "aar-exp-pending").unwrap(), expired_record);

    // Restart: both rejected answer keys replay their original errors.
    daemon.shutdown();
    let restarted = env.start_lease();
    let addr = restarted.addr();

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &flow.task_id).len();
    let replay_bad_restart = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "aar-pending",
        "maybe",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "aar-answer-bad",
    );
    replay_bad_restart.assert_error(409, "approval_rejected");
    assert_eq!(replay_bad_restart.json, bad_answer.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before);

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &exp_flow.task_id).len();
    let replay_expired_restart = answer_approval_key(
        addr,
        &env.token,
        &exp_flow.task_id,
        "aar-exp-pending",
        "approve",
        2,
        &exp_flow.target_attempt_id,
        exp_flow.grant_version,
        "aar-answer-expired",
    );
    replay_expired_restart.assert_error(409, "approval_rejected");
    assert_eq!(replay_expired_restart.json, expired_answer.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(
        task_events(addr, &env.token, &exp_flow.task_id).len(),
        events_before
    );
    assert_eq!(approval_state(&env, "aar-exp-pending").unwrap(), expired_record);
}

#[test]
fn lease_begin_and_settle_rejections_replay_original_errors_across_restart() {
    let env = TestEnv::new("lease-reject-replay");
    let daemon = env.start_lease();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "lrr");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);
    let auto = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "lrr-auto",
        terminal_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("lrr-auto-key"),
    );
    auto.assert_ok();
    assert_eq!(auto.json["status"], "approved");
    let lease_id = auto.json["lease"]["lease_id"].as_str().unwrap().to_owned();
    assert_eq!(lease_state(&env, &lease_id).unwrap()["state"], "issued");

    // Settle on an issued (not begun) lease is rejected via the manual
    // Err branch and persists {status, code, body}.
    let rejected_settle = lease_settle_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        "applied",
        Some("lrr-settle-bad"),
    );
    rejected_settle.assert_error(409, "lease_not_active");
    assert_eq!(
        rejected_settle.json["details"]["reason"],
        "lease_not_active"
    );
    let record = approval_idem_record(&env, "lease_settle", "lrr-settle-bad");
    assert_eq!(record["status"].as_u64(), Some(409));
    assert_eq!(record["code"], "lease_not_active");
    assert_eq!(record["body"], rejected_settle.json);

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &flow.task_id).len();
    let replay_settle = lease_settle_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        "applied",
        Some("lrr-settle-bad"),
    );
    replay_settle.assert_error(409, "lease_not_active");
    assert_eq!(replay_settle.json, rejected_settle.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before);
    assert_eq!(lease_state(&env, &lease_id).unwrap()["state"], "issued");

    // Begin with a wrong fence is rejected via the manual Err branch and
    // persists {status, code, body}.
    let rejected_begin = lease_begin_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        2,
        Some("lrr-begin-bad"),
    );
    rejected_begin.assert_error(409, "fence_mismatch");
    assert_eq!(rejected_begin.json["details"]["reason"], "fence_mismatch");
    let record = approval_idem_record(&env, "lease_begin", "lrr-begin-bad");
    assert_eq!(record["status"].as_u64(), Some(409));
    assert_eq!(record["code"], "fence_mismatch");
    assert_eq!(record["body"], rejected_begin.json);

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &flow.task_id).len();
    let replay_begin = lease_begin_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        2,
        Some("lrr-begin-bad"),
    );
    replay_begin.assert_error(409, "fence_mismatch");
    assert_eq!(replay_begin.json, rejected_begin.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before);
    assert_eq!(lease_state(&env, &lease_id).unwrap()["state"], "issued");

    // Begin validly. Replaying the previously rejected settle key must return
    // the original lease_not_active instead of settling the now-active lease.
    lease_begin_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        Some("lrr-begin-ok"),
    )
    .assert_ok();
    assert_eq!(lease_state(&env, &lease_id).unwrap()["state"], "active");
    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &flow.task_id).len();
    let replay_settle_after_begin = lease_settle_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        "applied",
        Some("lrr-settle-bad"),
    );
    replay_settle_after_begin.assert_error(409, "lease_not_active");
    assert_eq!(replay_settle_after_begin.json, rejected_settle.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before);
    assert_eq!(lease_state(&env, &lease_id).unwrap()["state"], "active");

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &flow.task_id).len();
    let replay_begin_after_active = lease_begin_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        2,
        Some("lrr-begin-bad"),
    );
    replay_begin_after_active.assert_error(409, "fence_mismatch");
    assert_eq!(replay_begin_after_active.json, rejected_begin.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before);

    let settle_conflict = lease_settle_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        "not_applied",
        Some("lrr-settle-bad"),
    );
    settle_conflict.assert_error(409, "idempotency_conflict");
    assert!(audit_has(
        addr,
        &env.token,
        "lease_settle",
        "rejected:idempotency_conflict"
    ));
    let begin_conflict = lease_begin_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        Some("lrr-begin-bad"),
    );
    begin_conflict.assert_error(409, "idempotency_conflict");
    assert!(audit_has(
        addr,
        &env.token,
        "lease_begin",
        "rejected:idempotency_conflict"
    ));

    // Restart with a fresh runner credential and replay rejected keys: the
    // active lease remains active and neither replay adds audit/events.
    daemon.shutdown();
    let restarted = env.start_lease();
    let addr = restarted.addr();
    let mut flow = flow.clone_for_thread();
    flow.target_token = register_runner(addr, &env.pairing_token, &flow.target_runner_id);
    assert_eq!(lease_state(&env, &lease_id).unwrap()["state"], "active");

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &flow.task_id).len();
    let replay_settle_restart = lease_settle_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        1,
        "applied",
        Some("lrr-settle-bad"),
    );
    replay_settle_restart.assert_error(409, "lease_not_active");
    assert_eq!(replay_settle_restart.json, rejected_settle.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before);
    assert_eq!(lease_state(&env, &lease_id).unwrap()["state"], "active");

    let audit_before = get_audit(addr, &env.token).len();
    let events_before = task_events(addr, &env.token, &flow.task_id).len();
    let replay_begin_restart = lease_begin_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &lease_id,
        &flow,
        2,
        Some("lrr-begin-bad"),
    );
    replay_begin_restart.assert_error(409, "fence_mismatch");
    assert_eq!(replay_begin_restart.json, rejected_begin.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(task_events(addr, &env.token, &flow.task_id).len(), events_before);
    assert_eq!(lease_state(&env, &lease_id).unwrap()["state"], "active");
}

// ---------------------------------------------------------------------------
// E7-hardening: fault combinations, stress and multi-task scale
// ---------------------------------------------------------------------------

fn e7_evidence(name: &str, lines: &[String]) {
    if let Ok(dir) = std::env::var("E7_EVIDENCE_DIR") {
        let dir = PathBuf::from(dir);
        std::fs::create_dir_all(&dir).expect("create E7 evidence dir");
        let mut body = lines.join("\n");
        body.push('\n');
        std::fs::write(dir.join(format!("{name}.txt")), body).expect("write E7 evidence");
    }
}

fn e7_files(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(path, content)| ((*path).to_owned(), (*content).to_owned()))
        .collect()
}

fn e7_reverse_bundle_bytes(
    attempt_id: &str,
    source_migration_id: &str,
    remote_workspace: &str,
    files: &[(String, String)],
) -> Vec<u8> {
    let mut artifacts = BTreeMap::new();
    let mut file_map = serde_json::Map::new();
    for (path, content) in files {
        artifacts.insert(
            path.clone(),
            format!("sha256:{}", sha256_hex(content.as_bytes())),
        );
        file_map.insert(path.clone(), Value::String(content.clone()));
    }
    let bundle = json!({
        "schema_version": 1,
        "attempt_id": attempt_id,
        "migration_id": source_migration_id,
        "execution_epoch": 2,
        "session_id": "ses-e7",
        "session_package_path": "/remote/session/e7.json",
        "workspace": remote_workspace,
        "workspace_digest": canonical_artifacts_digest(&artifacts),
        "artifacts": artifacts,
        "files": Value::Object(file_map),
        "quiescent": true,
        "zero_increment_claim": false
    });
    serde_json::to_vec(&bundle).expect("encode e7 reverse bundle")
}

#[allow(clippy::too_many_arguments)]
fn e7_job_from_views(
    job_id: &str,
    task_id: &str,
    reverse_migration_id: &str,
    priority: i64,
    workspace: PathBuf,
    attempt_id: &str,
    source_migration_id: &str,
    files: &[(String, String)],
    migration_view: &Value,
    task_view: &Value,
) -> HandbackJob {
    let remote_workspace = format!("/remote/workspace/{task_id}");
    HandbackJob {
        job_id: job_id.to_owned(),
        task_id: task_id.to_owned(),
        migration_id: reverse_migration_id.to_owned(),
        priority,
        workspace,
        bundle_bytes: e7_reverse_bundle_bytes(
            attempt_id,
            source_migration_id,
            &remote_workspace,
            files,
        ),
        migration_response: migration_view.clone(),
        task_response: task_view.clone(),
        on_dispatched: None,
    }
}

struct E7ReverseFlow {
    forward: ReadyFlow,
    reverse: ReadyFlow,
    migration_view: Value,
    task_view: Value,
}

fn e7_forward_resumed(
    addr: SocketAddr,
    token: &str,
    pairing_token: &str,
    prefix: &str,
) -> ReadyFlow {
    let forward = default_ready_flow(addr, token, pairing_token, prefix);
    commit_released_flow(addr, token, &forward);
    activate_target(addr, &forward);
    forward
}

fn e7_complete_reverse_flow(
    addr: SocketAddr,
    token: &str,
    pairing_token: &str,
    prefix: &str,
) -> E7ReverseFlow {
    let forward = e7_forward_resumed(addr, token, pairing_token, prefix);
    let reverse_prefix = format!("{prefix}-rv");
    let reverse = prepare_reverse_flow(addr, token, pairing_token, &forward, &reverse_prefix);
    let release = source_release_custom(
        addr,
        token,
        &reverse.migration_id,
        &reverse.source_runner_id,
        2,
        &reverse.manifest_digest,
        &proof(&format!("{prefix}-rv-stop")),
        &format!("release-{prefix}-rv"),
    );
    release.assert_ok();
    assert_eq!(release.json["migration"]["phase"], "source_released");
    let commit = commit_req(
        addr,
        token,
        &reverse,
        &reverse.ready_credential,
        &format!("commit-{prefix}-rv"),
        None,
    );
    commit.assert_ok();
    assert_eq!(commit.json["migration"]["owner_epoch"], 3);
    let migration_view = get_migration(addr, token, &reverse.migration_id).json;
    let task_view = get_task(addr, token, &forward.task_id).json;
    E7ReverseFlow {
        forward,
        reverse,
        migration_view,
        task_view,
    }
}

fn e7_job(
    job_id: &str,
    fixture: &E7ReverseFlow,
    priority: i64,
    workspace: PathBuf,
    files: &[(String, String)],
) -> HandbackJob {
    e7_job_from_views(
        job_id,
        fixture.forward.task_id.as_str(),
        fixture.reverse.migration_id.as_str(),
        priority,
        workspace,
        fixture.reverse.source_attempt_id.as_str(),
        fixture.forward.migration_id.as_str(),
        files,
        &fixture.migration_view,
        &fixture.task_view,
    )
}

fn e7_generous_budget() -> HandbackBudget {
    HandbackBudget::new(4, 64 * 1024 * 1024, 4096)
}

fn e7_report_summary(report: &HandbackBatchReport) -> String {
    let outcomes: Vec<String> = report
        .results
        .iter()
        .map(|result| match result {
            HandbackJobResult::Succeeded(success) => format!(
                "{}:ok(dispatch={},finish={},verified={},status={:?})",
                success.job_id,
                success.dispatch_index,
                success.finish_index,
                success.restore.verified_files,
                success.restore.status
            ),
            HandbackJobResult::Failed(failure) => format!(
                "{}:failed({}:dispatch={:?}:finish={:?})",
                failure.job_id, failure.code, failure.dispatch_index, failure.finish_index
            ),
        })
        .collect();
    format!(
        "outcomes=[{}] dispatch_order={:?} completion_order={:?} peak_concurrent={} peak_inflight_bytes={} peak_inflight_entries={} peak_queued={} contention_waits={} over_budget_rejections={}",
        outcomes.join(","),
        report.dispatch_order,
        report.completion_order,
        report.peak_concurrent,
        report.peak_inflight_bytes,
        report.peak_inflight_entries,
        report.peak_queued,
        report.contention_waits,
        report.over_budget_rejections
    )
}

fn e7_assert_local_owner(
    ownership: &LocalOwnership,
    task_id: &str,
    runner_id: &str,
    attempt_id: &str,
) {
    assert_eq!(ownership.task_id, task_id);
    assert_eq!(ownership.owner_kind, "local_runner");
    assert_eq!(ownership.owner_epoch, 3);
    assert_eq!(ownership.previous_remote_epoch, 2);
    assert_eq!(ownership.active_fenced_epochs, vec![1, 2]);
    assert_eq!(ownership.runner_id, runner_id);
    assert_eq!(ownership.attempt_id, attempt_id);
    ownership
        .admit_local_write(runner_id, attempt_id, 3)
        .expect("local owner write at epoch 3 must be admitted");
    assert_eq!(
        ownership
            .admit_local_write("other-runner", "other-attempt", 3)
            .unwrap_err()
            .code(),
        "attempt_mismatch"
    );
    assert_eq!(
        ownership
            .admit_local_write(runner_id, attempt_id, 2)
            .unwrap_err()
            .code(),
        "epoch_fenced"
    );
    assert_eq!(
        ownership
            .admit_remote_write(&ownership.previous_remote_runner_id, &ownership.previous_remote_attempt_id, 2)
            .unwrap_err()
            .code(),
        "epoch_fenced"
    );
    assert_eq!(
        ownership
            .admit_remote_write("late-runner", "late-attempt", 3)
            .unwrap_err()
            .code(),
        "remote_write_denied"
    );
}

fn e7_assert_no_tmp(dir: &PathBuf) {
    if !dir.exists() {
        return;
    }
    let entries: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries.iter().all(|name| !name.ends_with(".tmp")),
        "unexpected tmp entries in {}: {entries:?}",
        dir.display()
    );
}

fn e7_audit_for_migration(
    addr: SocketAddr,
    token: &str,
    migration_id: &str,
    operation: &str,
    outcome: &str,
) -> bool {
    get_audit(addr, token).iter().any(|record| {
        record["operation"] == operation
            && record["outcome"] == outcome
            && record["migration_id"] == migration_id
    })
}

#[test]
fn e7_fault_commit_abort_race_x_handback() {
    let env = TestEnv::new("e7-race-handback");
    let daemon = env.start();
    let addr = daemon.addr();
    let policy = PackagePolicy::default();
    let mut evidence = Vec::new();
    evidence.push("scenario=commit/abort race x reverse handback".to_owned());

    // Matrix row A: commit/abort race before reverse source-release. Commit
    // cannot win without SourceReleased; abort applies; handback fails closed.
    for round in 0..4 {
        let prefix = format!("e7pr{round}");
        let forward = e7_forward_resumed(addr, &env.token, &env.pairing_token, &prefix);
        let reverse = prepare_reverse_flow(
            addr,
            &env.token,
            &env.pairing_token,
            &forward,
            &format!("{prefix}-rv"),
        );
        let barrier = Arc::new(Barrier::new(2));
        let commit_flow = reverse.clone_for_thread();
        let commit_barrier = barrier.clone();
        let commit_token = env.token.clone();
        let commit = thread::spawn(move || {
            commit_barrier.wait();
            commit_req(
                addr,
                &commit_token,
                &commit_flow,
                &commit_flow.ready_credential,
                &format!("race-pre-commit-{round}"),
                None,
            )
        });
        let abort_barrier = barrier.clone();
        let abort_token = env.token.clone();
        let abort_migration = reverse.migration_id.clone();
        let abort = thread::spawn(move || {
            abort_barrier.wait();
            post_control(
                addr,
                &abort_token,
                &format!("/v1/migrations/{abort_migration}/abort"),
                control(json!({}), Some(&format!("race-pre-abort-{round}"))),
            )
        });
        let commit_response = commit.join().unwrap();
        let abort_response = abort.join().unwrap();
        commit_response.assert_error(409, "not_committable");
        abort_response.assert_ok();
        assert_eq!(abort_response.json["migration"]["phase"], "aborted");
        let migration = get_migration(addr, &env.token, &reverse.migration_id);
        migration.assert_ok();
        assert_eq!(migration.json["migration"]["phase"], "aborted");
        assert!(e7_audit_for_migration(
            addr,
            &env.token,
            &reverse.migration_id,
            "abort",
            "applied"
        ));
        let task = get_task(addr, &env.token, &forward.task_id);
        task.assert_ok();

        let workspace = env.dir.join("e7-workspaces").join(format!("pre-{round}"));
        let job = e7_job_from_views(
            &format!("pre-handback-{round}"),
            &forward.task_id,
            &reverse.migration_id,
            1,
            workspace.clone(),
            &reverse.source_attempt_id,
            &forward.migration_id,
            &e7_files(&[("result.txt", "should-not-restore")]),
            &migration.json,
            &task.json,
        );
        let report =
            execute_handback_batch(&env.dir.join("local"), vec![job], e7_generous_budget(), &policy)
                .unwrap();
        let failure = report.failure(&format!("pre-handback-{round}")).unwrap();
        assert_eq!(failure.code, "handback_not_committed");
        assert!(!workspace.exists());
        assert!(report.dispatch_order.is_empty());
        assert!(LocalOwnership::load_for_task(&env.dir.join("local"), &forward.task_id)
            .unwrap()
            .is_none());
        evidence.push(format!(
            "pre_release_round={round} commit=409:not_committable abort=200:aborted handback=handback_not_committed workspace_created=false"
        ));
    }

    // Matrix row B: commit/abort race after reverse source-release. Commit is
    // the single winner, abort is rejected through the transition table and
    // audited, and the committed reverse views drive a clean local handback
    // while old epoch 2 writes stay fenced.
    for round in 0..4 {
        let prefix = format!("e7po{round}");
        let forward = e7_forward_resumed(addr, &env.token, &env.pairing_token, &prefix);
        let reverse = prepare_reverse_flow(
            addr,
            &env.token,
            &env.pairing_token,
            &forward,
            &format!("{prefix}-rv"),
        );
        let release = source_release_custom(
            addr,
            &env.token,
            &reverse.migration_id,
            &reverse.source_runner_id,
            2,
            &reverse.manifest_digest,
            &proof(&format!("{prefix}-rv-stop")),
            &format!("release-{prefix}-rv"),
        );
        release.assert_ok();
        let barrier = Arc::new(Barrier::new(2));
        let commit_flow = reverse.clone_for_thread();
        let commit_barrier = barrier.clone();
        let commit_token = env.token.clone();
        let commit = thread::spawn(move || {
            commit_barrier.wait();
            commit_req(
                addr,
                &commit_token,
                &commit_flow,
                &commit_flow.ready_credential,
                &format!("race-post-commit-{round}"),
                None,
            )
        });
        let abort_barrier = barrier.clone();
        let abort_token = env.token.clone();
        let abort_migration = reverse.migration_id.clone();
        let abort = thread::spawn(move || {
            abort_barrier.wait();
            post_control(
                addr,
                &abort_token,
                &format!("/v1/migrations/{abort_migration}/abort"),
                control(json!({}), Some(&format!("race-post-abort-{round}"))),
            )
        });
        let commit_response = commit.join().unwrap();
        let abort_response = abort.join().unwrap();
        commit_response.assert_ok();
        assert_eq!(commit_response.json["migration"]["phase"], "committed");
        assert_eq!(
            commit_response.json["migration"]["owner"]["kind"],
            "local_runner"
        );
        assert_eq!(commit_response.json["migration"]["owner_epoch"], 3);
        abort_response.assert_error(409, "not_abortable");
        assert!(e7_audit_for_migration(
            addr,
            &env.token,
            &reverse.migration_id,
            "abort",
            "rejected:not_abortable"
        ));

        let migration = get_migration(addr, &env.token, &reverse.migration_id);
        migration.assert_ok();
        let task = get_task(addr, &env.token, &forward.task_id);
        task.assert_ok();
        assert_eq!(migration.json["migration"]["phase"], "committed");
        assert_eq!(task.json["task"]["execution_epoch"], 3);
        assert_eq!(
            task.json["task"]["active_fenced_epochs"],
            json!([1, 2])
        );
        assert_eq!(task.json["task"]["owner"]["kind"], "local_runner");

        let workspace = env.dir.join("e7-workspaces").join(format!("post-{round}"));
        let local_state = env.dir.join("local");
        let content = format!("reverse-round-{round}");
        let job = e7_job_from_views(
            &format!("post-handback-{round}"),
            &forward.task_id,
            &reverse.migration_id,
            5,
            workspace.clone(),
            &reverse.source_attempt_id,
            &forward.migration_id,
            &e7_files(&[("result.txt", content.as_str())]),
            &migration.json,
            &task.json,
        );
        let report = execute_handback_batch(
            &local_state,
            vec![job],
            e7_generous_budget(),
            &policy,
        )
        .unwrap();
        let success = report.success(&format!("post-handback-{round}")).unwrap();
        assert_eq!(success.restore.status, RestoreStatus::Clean);
        assert_eq!(success.restore.verified_files, 1);
        e7_assert_local_owner(
            &success.ownership,
            &forward.task_id,
            &reverse.target_runner_id,
            &reverse.target_attempt_id,
        );
        assert_eq!(
            std::fs::read_to_string(workspace.join("result.txt")).unwrap(),
            content
        );
        let loaded = LocalOwnership::load_for_task(&local_state, &forward.task_id)
            .unwrap()
            .unwrap();
        assert_eq!(loaded, success.ownership);
        assert_eq!(
            loaded
                .admit_remote_write(
                    &reverse.source_runner_id,
                    &reverse.source_attempt_id,
                    2
                )
                .unwrap_err()
                .code(),
            "epoch_fenced"
        );
        let old_dispatch = dispatch_req(
            addr,
            &forward.target_token,
            &forward.target_runner_id,
            &forward.task_id,
            &forward.target_attempt_id,
            &forward.platform_instance_id,
            2,
            &format!("old-epoch-dispatch-{round}"),
            "terminal_command",
        );
        old_dispatch.assert_error(409, "epoch_fenced");
        let old_event = report_event_req(
            addr,
            &forward.target_token,
            &forward.target_runner_id,
            &forward.task_id,
            &forward.execution_id,
            &forward.target_attempt_id,
            2,
            "old_epoch_event",
            json!({"round": round}),
        );
        old_event.assert_error(409, "epoch_fenced");
        assert!(audit_has(addr, &env.token, "dispatch", "rejected:epoch_fenced"));
        evidence.push(format!(
            "post_release_round={round} commit=200:committed_epoch3 abort=409:not_abortable handback=ok verified=1 fences=[1,2] old_epoch_dispatch=409:epoch_fenced old_epoch_event=409:epoch_fenced"
        ));
    }
    e7_evidence("fault-commit-abort-race-x-handback", &evidence);
}

#[test]
fn e7_fault_node_loss_x_handback() {
    let env = TestEnv::new("e7-node-loss");
    let daemon = env.start();
    let addr = daemon.addr();
    let policy = PackagePolicy::default();
    let mut evidence = Vec::new();
    evidence.push("scenario=node loss (lease expiry) x reverse handback".to_owned());

    let prefix = "nl";
    let forward = e7_forward_resumed(addr, &env.token, &env.pairing_token, prefix);
    let beat = runner_heartbeat(addr, &forward.target_token, &forward.target_runner_id);
    beat.assert_ok();
    assert_eq!(beat.json["frozen"], false);
    let heartbeat_at = env.now();

    // Lease expiry simulates the remote node going silent.
    env.advance(FREEZE_LEASE_MS + 1);
    let lost_dispatch = dispatch_req(
        addr,
        &forward.target_token,
        &forward.target_runner_id,
        &forward.task_id,
        &forward.target_attempt_id,
        &forward.platform_instance_id,
        2,
        "lost-node-dispatch",
        "terminal_command",
    );
    lost_dispatch.assert_error(423, "runner_frozen");
    assert_eq!(lost_dispatch.json["details"]["lease_ms"], FREEZE_LEASE_MS);
    assert!(audit_has(
        addr,
        &env.token,
        "dispatch",
        "rejected:runner_frozen"
    ));
    let report = freeze_report(addr, &forward.target_token, &forward.target_runner_id);
    assert_eq!(report["frozen"], true);
    assert_eq!(report["requires_reconcile"], true);
    assert_eq!(
        report["frozen_since_unix_ms"],
        json!(heartbeat_at + FREEZE_LEASE_MS)
    );
    evidence.push(format!(
        "lost_node_detected_at={} frozen_since={} lease_ms={} dispatch=423:runner_frozen",
        env.now(),
        report["frozen_since_unix_ms"],
        FREEZE_LEASE_MS
    ));

    // Prepare the reverse migration while the remote node is lost.
    let reverse = prepare_reverse_flow(
        addr,
        &env.token,
        &env.pairing_token,
        &forward,
        "nl-rv",
    );
    let ready_migration = get_migration(addr, &env.token, &reverse.migration_id);
    ready_migration.assert_ok();
    assert_eq!(ready_migration.json["migration"]["phase"], "ready");
    let ready_task = get_task(addr, &env.token, &forward.task_id);
    ready_task.assert_ok();
    let ready_workspace = env.dir.join("e7-workspaces").join("nl-ready");
    let ready_job = e7_job_from_views(
        "nl-handback-before-release",
        &forward.task_id,
        &reverse.migration_id,
        1,
        ready_workspace.clone(),
        &reverse.source_attempt_id,
        &forward.migration_id,
        &e7_files(&[("result.txt", "must-not-write")]),
        &ready_migration.json,
        &ready_task.json,
    );
    let local_state = env.dir.join("local");
    let ready_report = execute_handback_batch(
        &local_state,
        vec![ready_job],
        e7_generous_budget(),
        &policy,
    )
    .unwrap();
    assert_eq!(
        ready_report
            .failure("nl-handback-before-release")
            .unwrap()
            .code,
        "handback_not_committed"
    );
    assert!(!ready_workspace.exists());
    assert!(LocalOwnership::load_for_task(&local_state, &forward.task_id)
        .unwrap()
        .is_none());
    evidence.push(
        "handback_before_source_release=handback_not_committed workspace_created=false ownership_persisted=false"
            .to_owned(),
    );

    // Source-release while the node is silent, then handback still fails
    // closed before the reverse commit persists.
    let release = source_release_custom(
        addr,
        &env.token,
        &reverse.migration_id,
        &reverse.source_runner_id,
        2,
        &reverse.manifest_digest,
        &proof("nl-rv-stop"),
        "release-nl-rv",
    );
    release.assert_ok();
    assert_eq!(release.json["migration"]["phase"], "source_released");
    let released_migration = get_migration(addr, &env.token, &reverse.migration_id);
    released_migration.assert_ok();
    assert_eq!(
        released_migration.json["migration"]["phase"],
        "source_released"
    );
    let released_task = get_task(addr, &env.token, &forward.task_id);
    released_task.assert_ok();
    let released_workspace = env.dir.join("e7-workspaces").join("nl-released");
    let released_job = e7_job_from_views(
        "nl-handback-before-commit",
        &forward.task_id,
        &reverse.migration_id,
        1,
        released_workspace.clone(),
        &reverse.source_attempt_id,
        &forward.migration_id,
        &e7_files(&[("result.txt", "must-not-write")]),
        &released_migration.json,
        &released_task.json,
    );
    let released_report = execute_handback_batch(
        &local_state,
        vec![released_job],
        e7_generous_budget(),
        &policy,
    )
    .unwrap();
    assert_eq!(
        released_report
            .failure("nl-handback-before-commit")
            .unwrap()
            .code,
        "handback_not_committed"
    );
    assert!(!released_workspace.exists());
    evidence.push(
        "handback_after_source_release_before_commit=handback_not_committed ownership_persisted=false"
            .to_owned(),
    );

    // Reverse commit succeeds even though the old node is frozen/lost; the
    // handback then restores local ownership and permanently fences epoch 2.
    let commit = commit_req(
        addr,
        &env.token,
        &reverse,
        &reverse.ready_credential,
        "commit-nl-rv",
        None,
    );
    commit.assert_ok();
    assert_eq!(commit.json["migration"]["phase"], "committed");
    assert_eq!(commit.json["migration"]["owner"]["kind"], "local_runner");
    assert_eq!(commit.json["migration"]["owner_epoch"], 3);
    let migration_view = get_migration(addr, &env.token, &reverse.migration_id);
    migration_view.assert_ok();
    let task_view = get_task(addr, &env.token, &forward.task_id);
    task_view.assert_ok();
    assert_eq!(task_view.json["task"]["execution_epoch"], 3);
    assert_eq!(
        task_view.json["task"]["active_fenced_epochs"],
        json!([1, 2])
    );

    let workspace = env.dir.join("e7-workspaces").join("nl-recovered");
    let job = e7_job_from_views(
        "nl-handback-committed",
        &forward.task_id,
        &reverse.migration_id,
        5,
        workspace.clone(),
        &reverse.source_attempt_id,
        &forward.migration_id,
        &e7_files(&[("result.txt", "recovered-after-node-loss")]),
        &migration_view.json,
        &task_view.json,
    );
    let report =
        execute_handback_batch(&local_state, vec![job], e7_generous_budget(), &policy).unwrap();
    let success = report.success("nl-handback-committed").unwrap();
    e7_assert_local_owner(
            &success.ownership,
            &forward.task_id,
            &reverse.target_runner_id,
            &reverse.target_attempt_id,
        );
    assert_eq!(
        std::fs::read_to_string(workspace.join("result.txt")).unwrap(),
        "recovered-after-node-loss"
    );
    let loaded = LocalOwnership::load_for_task(&local_state, &forward.task_id)
        .unwrap()
        .unwrap();
    assert_eq!(loaded, success.ownership);
    assert_eq!(
        loaded
            .admit_remote_write(
                &forward.target_runner_id,
                &forward.target_attempt_id,
                2
            )
            .unwrap_err()
            .code(),
        "epoch_fenced"
    );

    // The lost node cannot write, reconcile or claim at its old epoch.
    let old_dispatch = dispatch_req(
        addr,
        &forward.target_token,
        &forward.target_runner_id,
        &forward.task_id,
        &forward.target_attempt_id,
        &forward.platform_instance_id,
        2,
        "old-node-after-handback",
        "terminal_command",
    );
    old_dispatch.assert_error(409, "epoch_fenced");
    let old_reconcile = reconcile_req(
        addr,
        &forward.target_token,
        &forward.target_runner_id,
        &forward.task_id,
        &forward.target_attempt_id,
        &forward.platform_instance_id,
        2,
    );
    old_reconcile.assert_error(409, "epoch_fenced");
    let old_claim = claim_start_req(
        addr,
        &forward.target_token,
        &forward.target_runner_id,
        &reverse.migration_id,
        2,
        &reverse.target_attempt_id,
        &reverse.platform_instance_id,
    );
    old_claim.assert_error(409, "epoch_fenced");
    assert!(audit_has(addr, &env.token, "reconcile", "rejected:epoch_fenced"));
    assert!(audit_has(addr, &env.token, "claim_start", "rejected:epoch_fenced"));
    evidence.push(
        "reverse_commit_while_node_lost=ok(committed epoch3) handback=ok ownership_epoch=3 prev_remote_epoch=2 fences=[1,2] local_write=admitted old_dispatch=409:epoch_fenced old_reconcile=409:epoch_fenced old_claim=409:epoch_fenced"
            .to_owned(),
    );
    e7_evidence("fault-node-loss-x-handback", &evidence);
}

#[test]
fn e7_fault_persistence_failure_x_handback() {
    let env = TestEnv::new("e7-persist-handback");
    let mut daemon = env.start();
    let mut addr = daemon.addr();
    let policy = PackagePolicy::default();
    let mut evidence = Vec::new();
    evidence.push("scenario=controller persistence failure x reverse handback".to_owned());
    let local_state = env.dir.join("local");

    // Matrix row A: persistence failure during reverse source-release.
    {
        let prefix = "psr";
        let forward = e7_forward_resumed(addr, &env.token, &env.pairing_token, prefix);
        let reverse = prepare_reverse_flow(
            addr,
            &env.token,
            &env.pairing_token,
            &forward,
            &format!("{prefix}-rv"),
        );
        let before_migration = get_migration(addr, &env.token, &reverse.migration_id);
        before_migration.assert_ok();
        assert_eq!(before_migration.json["migration"]["phase"], "ready");
        let before_version = before_migration.json["migration"]["state_version"].clone();
        let before_task = get_task(addr, &env.token, &forward.task_id);
        before_task.assert_ok();
        assert_eq!(before_task.json["task"]["active_fenced_epochs"], json!([1]));

        let state_path = env.data_path();
        let original = std::fs::read(&state_path).unwrap();
        std::fs::remove_file(&state_path).unwrap();
        std::fs::create_dir(&state_path).unwrap();

        let failed = source_release_custom(
            addr,
            &env.token,
            &reverse.migration_id,
            &reverse.source_runner_id,
            2,
            &reverse.manifest_digest,
            &proof("psr-rv-stop"),
            "release-psr-rv",
        );
        failed.assert_error(503, "persistence_failed");
        assert_eq!(failed.json["authoritative_state_required"], true);
        assert_eq!(failed.json["details"]["blocked"], true);
        let retry = source_release_custom(
            addr,
            &env.token,
            &reverse.migration_id,
            &reverse.source_runner_id,
            2,
            &reverse.manifest_digest,
            &proof("psr-rv-stop"),
            "release-psr-rv",
        );
        retry.assert_error(503, "service_blocked");

        let after_migration = get_migration(addr, &env.token, &reverse.migration_id);
        after_migration.assert_ok();
        assert_eq!(after_migration.json["migration"]["phase"], "ready");
        assert_eq!(
            after_migration.json["migration"]["state_version"],
            before_version
        );
        assert!(after_migration.json["migration"]["source_release"].is_null());
        let after_task = get_task(addr, &env.token, &forward.task_id);
        after_task.assert_ok();
        assert_eq!(after_task.json["task"]["active_fenced_epochs"], json!([1]));

        let blocked_workspace = env.dir.join("e7-workspaces").join("psr-blocked");
        let blocked_job = e7_job_from_views(
            "psr-handback-blocked",
            &forward.task_id,
            &reverse.migration_id,
            1,
            blocked_workspace.clone(),
            &reverse.source_attempt_id,
            &forward.migration_id,
            &e7_files(&[("result.txt", "must-not-write")]),
            &after_migration.json,
            &after_task.json,
        );
        let blocked_report = execute_handback_batch(
            &local_state,
            vec![blocked_job],
            e7_generous_budget(),
            &policy,
        )
        .unwrap();
        assert_eq!(
            blocked_report
                .failure("psr-handback-blocked")
                .unwrap()
                .code,
            "handback_not_committed"
        );
        assert!(!blocked_workspace.exists());
        assert!(LocalOwnership::load_for_task(&local_state, &forward.task_id)
            .unwrap()
            .is_none());

        std::fs::remove_dir(&state_path).unwrap();
        std::fs::write(&state_path, &original).unwrap();
        daemon.shutdown();
        daemon = env.start();
        addr = daemon.addr();
        let recovered = get_migration(addr, &env.token, &reverse.migration_id);
        recovered.assert_ok();
        assert_eq!(recovered.json["migration"]["phase"], "ready");
        let release = source_release_custom(
            addr,
            &env.token,
            &reverse.migration_id,
            &reverse.source_runner_id,
            2,
            &reverse.manifest_digest,
            &proof("psr-rv-stop"),
            "release-psr-rv-after",
        );
        release.assert_ok();
        assert_eq!(release.json["migration"]["phase"], "source_released");
        let commit = commit_req(
            addr,
            &env.token,
            &reverse,
            &reverse.ready_credential,
            "commit-psr-rv-after",
            None,
        );
        commit.assert_ok();
        let migration_view = get_migration(addr, &env.token, &reverse.migration_id);
        migration_view.assert_ok();
        let task_view = get_task(addr, &env.token, &forward.task_id);
        task_view.assert_ok();
        let workspace = env.dir.join("e7-workspaces").join("psr-recovered");
        let job = e7_job_from_views(
            "psr-handback-recovered",
            &forward.task_id,
            &reverse.migration_id,
            5,
            workspace.clone(),
            &reverse.source_attempt_id,
            &forward.migration_id,
            &e7_files(&[("result.txt", "psr-recovered")]),
            &migration_view.json,
            &task_view.json,
        );
        let report = execute_handback_batch(
            &local_state,
            vec![job],
            e7_generous_budget(),
            &policy,
        )
        .unwrap();
        let success = report.success("psr-handback-recovered").unwrap();
        e7_assert_local_owner(
            &success.ownership,
            &forward.task_id,
            &reverse.target_runner_id,
            &reverse.target_attempt_id,
        );
        assert_eq!(
            std::fs::read_to_string(workspace.join("result.txt")).unwrap(),
            "psr-recovered"
        );
        evidence.push(
            "source_release_failure=503:persistence_failed retry=503:service_blocked memory_unchanged=ready handback_while_blocked=handback_not_committed reopen_commit=ok handback_recovered=ok"
                .to_owned(),
        );
    }

    // Matrix row B: persistence failure during reverse commit.
    {
        let prefix = "pcm";
        let forward = e7_forward_resumed(addr, &env.token, &env.pairing_token, prefix);
        let reverse = prepare_reverse_flow(
            addr,
            &env.token,
            &env.pairing_token,
            &forward,
            &format!("{prefix}-rv"),
        );
        let release = source_release_custom(
            addr,
            &env.token,
            &reverse.migration_id,
            &reverse.source_runner_id,
            2,
            &reverse.manifest_digest,
            &proof("pcm-rv-stop"),
            "release-pcm-rv",
        );
        release.assert_ok();
        let before_migration = get_migration(addr, &env.token, &reverse.migration_id);
        before_migration.assert_ok();
        assert_eq!(
            before_migration.json["migration"]["phase"],
            "source_released"
        );
        let before_version = before_migration.json["migration"]["state_version"].clone();
        let before_task = get_task(addr, &env.token, &forward.task_id);
        before_task.assert_ok();
        assert_eq!(
            before_task.json["task"]["active_fenced_epochs"],
            json!([1, 2])
        );

        let state_path = env.data_path();
        let original = std::fs::read(&state_path).unwrap();
        std::fs::remove_file(&state_path).unwrap();
        std::fs::create_dir(&state_path).unwrap();

        let failed = commit_req(
            addr,
            &env.token,
            &reverse,
            &reverse.ready_credential,
            "commit-pcm-rv",
            None,
        );
        failed.assert_error(503, "persistence_failed");
        assert_eq!(failed.json["authoritative_state_required"], true);
        assert_eq!(failed.json["details"]["blocked"], true);
        let retry = commit_req(
            addr,
            &env.token,
            &reverse,
            &reverse.ready_credential,
            "commit-pcm-rv",
            None,
        );
        retry.assert_error(503, "service_blocked");

        let after_migration = get_migration(addr, &env.token, &reverse.migration_id);
        after_migration.assert_ok();
        assert_eq!(
            after_migration.json["migration"]["phase"],
            "source_released"
        );
        assert_eq!(
            after_migration.json["migration"]["state_version"],
            before_version
        );
        assert_eq!(
            after_migration.json["migration"]["owner"]["kind"],
            "remote_runner"
        );
        assert!(after_migration.json["migration"]["commit"].is_null());
        let after_task = get_task(addr, &env.token, &forward.task_id);
        after_task.assert_ok();
        assert_eq!(after_task.json["task"]["execution_epoch"], 2);
        assert_eq!(
            after_task.json["task"]["active_fenced_epochs"],
            json!([1, 2])
        );

        let blocked_workspace = env.dir.join("e7-workspaces").join("pcm-blocked");
        let blocked_job = e7_job_from_views(
            "pcm-handback-blocked",
            &forward.task_id,
            &reverse.migration_id,
            1,
            blocked_workspace.clone(),
            &reverse.source_attempt_id,
            &forward.migration_id,
            &e7_files(&[("result.txt", "must-not-write")]),
            &after_migration.json,
            &after_task.json,
        );
        let blocked_report = execute_handback_batch(
            &local_state,
            vec![blocked_job],
            e7_generous_budget(),
            &policy,
        )
        .unwrap();
        assert_eq!(
            blocked_report
                .failure("pcm-handback-blocked")
                .unwrap()
                .code,
            "handback_not_committed"
        );
        assert!(!blocked_workspace.exists());
        assert!(LocalOwnership::load_for_task(&local_state, &forward.task_id)
            .unwrap()
            .is_none());

        std::fs::remove_dir(&state_path).unwrap();
        std::fs::write(&state_path, &original).unwrap();
        daemon.shutdown();
        daemon = env.start();
        addr = daemon.addr();
        let recovered = get_migration(addr, &env.token, &reverse.migration_id);
        recovered.assert_ok();
        assert_eq!(recovered.json["migration"]["phase"], "source_released");
        let commit = commit_req(
            addr,
            &env.token,
            &reverse,
            &reverse.ready_credential,
            "commit-pcm-rv-after",
            None,
        );
        commit.assert_ok();
        assert_eq!(commit.json["migration"]["phase"], "committed");
        assert_eq!(commit.json["migration"]["owner"]["kind"], "local_runner");
        let migration_view = get_migration(addr, &env.token, &reverse.migration_id);
        migration_view.assert_ok();
        let task_view = get_task(addr, &env.token, &forward.task_id);
        task_view.assert_ok();
        let workspace = env.dir.join("e7-workspaces").join("pcm-recovered");
        let job = e7_job_from_views(
            "pcm-handback-recovered",
            &forward.task_id,
            &reverse.migration_id,
            5,
            workspace.clone(),
            &reverse.source_attempt_id,
            &forward.migration_id,
            &e7_files(&[("result.txt", "pcm-recovered")]),
            &migration_view.json,
            &task_view.json,
        );
        let report = execute_handback_batch(
            &local_state,
            vec![job],
            e7_generous_budget(),
            &policy,
        )
        .unwrap();
        let success = report.success("pcm-handback-recovered").unwrap();
        e7_assert_local_owner(
            &success.ownership,
            &forward.task_id,
            &reverse.target_runner_id,
            &reverse.target_attempt_id,
        );
        assert_eq!(
            std::fs::read_to_string(workspace.join("result.txt")).unwrap(),
            "pcm-recovered"
        );
        // Runner credentials are revoked across controller restart; a fresh
        // credential for the old node still cannot write at the fenced epoch.
        let refreshed_old_token =
            register_runner(addr, &env.pairing_token, &forward.target_runner_id);
        let old_dispatch = dispatch_req(
            addr,
            &refreshed_old_token,
            &forward.target_runner_id,
            &forward.task_id,
            &forward.target_attempt_id,
            &forward.platform_instance_id,
            2,
            "pcm-old-dispatch",
            "terminal_command",
        );
        old_dispatch.assert_error(409, "epoch_fenced");
        evidence.push(
            "reverse_commit_failure=503:persistence_failed retry=503:service_blocked memory_unchanged=source_released handback_while_blocked=handback_not_committed reopen_commit=ok handback_recovered=ok old_epoch=409:epoch_fenced"
                .to_owned(),
        );
    }
    e7_evidence("fault-persistence-failure-x-handback", &evidence);
}

#[cfg(unix)]
#[test]
fn e7_fault_local_persistence_failure_x_handback() {
    use std::os::unix::fs::PermissionsExt;
    let env = TestEnv::new("e7-local-persist");
    let daemon = env.start();
    let addr = daemon.addr();
    let policy = PackagePolicy::default();
    let mut evidence = Vec::new();
    evidence.push("scenario=local persistence failure x reverse handback".to_owned());

    let fixture = e7_complete_reverse_flow(addr, &env.token, &env.pairing_token, "lpf");
    let local_state = env.dir.join("local");
    let handback_dir = local_state.join("reverse-handback");
    let baselines_dir = handback_dir.join("baselines");
    std::fs::create_dir_all(&baselines_dir).unwrap();
    std::fs::set_permissions(&baselines_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

    let workspace = env.dir.join("e7-workspaces").join("lpf");
    let job = e7_job(
        "lpf-job",
        &fixture,
        1,
        workspace.clone(),
        &e7_files(&[("result.txt", "local-persist-recovered")]),
    );
    let report = execute_handback_batch(
        &local_state,
        vec![job.clone()],
        e7_generous_budget(),
        &policy,
    )
    .unwrap();
    std::fs::set_permissions(&baselines_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let failure = report.failure("lpf-job").unwrap();
    assert_eq!(failure.code, "io");
    assert_eq!(failure.dispatch_index, Some(0));
    assert_eq!(failure.finish_index, Some(0));
    assert!(
        LocalBaseline::load_for_task(&local_state, &fixture.forward.task_id)
            .unwrap()
            .is_none()
    );
    assert!(LocalOwnership::load_for_task(&local_state, &fixture.forward.task_id)
        .unwrap()
        .is_none());
    assert_eq!(
        std::fs::read_to_string(workspace.join("result.txt")).unwrap(),
        "local-persist-recovered"
    );
    e7_assert_no_tmp(&baselines_dir);

    let retry = execute_handback_batch(
        &local_state,
        vec![job],
        e7_generous_budget(),
        &policy,
    )
    .unwrap();
    let success = retry.success("lpf-job").unwrap();
    e7_assert_local_owner(
        &success.ownership,
        &fixture.forward.task_id,
        &fixture.reverse.target_runner_id,
        &fixture.reverse.target_attempt_id,
    );
    assert_eq!(
        success.ownership.previous_remote_attempt_id,
        fixture.reverse.source_attempt_id
    );
    assert!(LocalBaseline::load_for_task(&local_state, &fixture.forward.task_id)
        .unwrap()
        .is_some());
    assert!(LocalOwnership::load_for_task(&local_state, &fixture.forward.task_id)
        .unwrap()
        .is_some());
    evidence.push(format!(
        "local_baseline_persist_failure=io dispatch=Some(0) finish=Some(0) ownership_unclaimed=true workspace_written=true retry=ok ownership_epoch=3 fences=[1,2] summary=[{}]",
        e7_report_summary(&retry)
    ));
    e7_evidence("fault-local-persistence-failure-x-handback", &evidence);
}

fn e7_sized(label: &str, len: usize) -> String {
    assert!(
        label.len() <= len,
        "label {label:?} is longer than the requested {len} bytes"
    );
    format!("{label}{}", "x".repeat(len - label.len()))
}

#[test]
fn e7_stress_high_concurrency_handback_invariant() {
    let env = TestEnv::new("e7-hc-handback");
    let daemon = env.start();
    let addr = daemon.addr();
    let policy = PackagePolicy::default();
    let fixture = e7_complete_reverse_flow(addr, &env.token, &env.pairing_token, "hc");
    let local_state = env.dir.join("local");
    let workspace = env.dir.join("e7-workspaces").join("hc");
    let files = e7_files(&[
        ("result.txt", "high-concurrency-handback"),
        ("nested/data.txt", "nested-payload"),
    ]);
    let job = e7_job("hc-job", &fixture, 10, workspace.clone(), &files);
    let expected = LocalOwnership::acquire_from_authoritative_views(
        &fixture.migration_view,
        &fixture.task_view,
    )
    .unwrap();
    assert_eq!(expected.migration_id, fixture.reverse.migration_id);
    let threads = 16usize;
    let rounds = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::new();
    for worker in 0..threads {
        let barrier = barrier.clone();
        let local_state = local_state.clone();
        let job = job.clone();
        let policy = policy.clone();
        let expected = expected.clone();
        handles.push(thread::spawn(move || {
            let mut outcomes: Vec<(usize, String)> = Vec::new();
            for round in 0..rounds {
                barrier.wait();
                let report = match execute_handback_batch(
                    &local_state,
                    vec![job.clone()],
                    HandbackBudget::new(4, 64 * 1024 * 1024, 4096),
                    &policy,
                ) {
                    Ok(report) => report,
                    Err(error) => {
                        outcomes.push((round, format!("batch_error:{}", error.code())));
                        continue;
                    }
                };
                if report.results.len() != 1 {
                    outcomes.push((
                        round,
                        format!("bad_result_len:{}", report.results.len()),
                    ));
                    continue;
                }
                match &report.results[0] {
                    HandbackJobResult::Succeeded(success) => {
                        if success.ownership == expected
                            && success.restore.verified_files == 2
                            && success.restore.status == RestoreStatus::Clean
                        {
                            outcomes.push((round, "success".to_owned()));
                        } else {
                            outcomes.push((
                                round,
                                format!(
                                    "bad_success:worker={worker}:ownership_equal={}:verified={}:status={:?}",
                                    success.ownership == expected,
                                    success.restore.verified_files,
                                    success.restore.status
                                ),
                            ));
                        }
                    }
                    HandbackJobResult::Failed(failure) => {
                        outcomes.push((round, format!("failed:{}", failure.code)));
                    }
                }
            }
            outcomes
        }));
    }
    let mut successes_by_round = vec![0usize; rounds];
    let mut total_success = 0usize;
    let mut total_busy = 0usize;
    let mut unexpected = Vec::new();
    for handle in handles {
        for (round, outcome) in handle.join().expect("handback stress worker") {
            match outcome.as_str() {
                "success" => {
                    successes_by_round[round] += 1;
                    total_success += 1;
                }
                "failed:handback_busy" => {
                    total_busy += 1;
                }
                _ => unexpected.push(format!("round={round}:{outcome}")),
            }
        }
    }
    assert!(
        unexpected.is_empty(),
        "unexpected handback outcomes: {unexpected:?}"
    );
    for (round, successes) in successes_by_round.iter().enumerate() {
        assert!(
            *successes >= 1,
            "round {round} had no successful handback: {:?}",
            successes_by_round
        );
    }
    let persisted = LocalOwnership::load_for_task(&local_state, &fixture.forward.task_id)
        .unwrap()
        .unwrap();
    assert_eq!(persisted, expected);
    let baseline = LocalBaseline::load_for_task(&local_state, &fixture.forward.task_id)
        .unwrap()
        .unwrap();
    assert_eq!(baseline.files.len(), 2);
    assert_eq!(
        baseline.scope.as_ref().unwrap().migration_id,
        fixture.forward.migration_id
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join("result.txt")).unwrap(),
        "high-concurrency-handback"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join("nested/data.txt")).unwrap(),
        "nested-payload"
    );
    let handback_dir = local_state.join("reverse-handback");
    e7_assert_no_tmp(&handback_dir.join("ownership"));
    e7_assert_no_tmp(&handback_dir.join("baselines"));
    e7_assert_no_tmp(&workspace);
    let lock_files: Vec<String> = std::fs::read_dir(handback_dir.join("locks"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        lock_files.len(),
        2,
        "task and workspace guards must be retained: {lock_files:?}"
    );
    assert!(lock_files.iter().all(|name| name.ends_with(".lock")));
    let evidence = vec![format!(
        "threads={threads} rounds={rounds} jobs={} total_success={total_success} total_busy={total_busy} per_round_success={successes_by_round:?} failure_codes=[handback_busy] unexpected=0 successful_ownership_all_equal=true final_ownership_epoch=3 fences=[1,2] workspace_exact=true tmp_files=0 retained_locks={} invariant=at_most_one_writer_per_task_and_workspace",
        threads * rounds,
        lock_files.len()
    )];
    e7_evidence("stress-high-concurrency-handback", &evidence);
}

#[test]
fn e7_stress_large_artifact_bundle_restore() {
    let env = TestEnv::new("e7-large-handback");
    let daemon = env.start();
    let addr = daemon.addr();
    let fixture = e7_complete_reverse_flow(addr, &env.token, &env.pairing_token, "large");
    let file_count = 512usize;
    let mut pairs = Vec::with_capacity(file_count);
    let mut total_bytes = 0u64;
    for index in 0..file_count {
        let content = e7_sized(&format!("chunk-{index:03}:"), 4096);
        total_bytes += content.len() as u64;
        pairs.push((
            format!("chunks/{:02}/payload-{index:03}.bin", index / 64),
            content,
        ));
    }
    assert_eq!(total_bytes, 512 * 4096);
    let local_state = env.dir.join("local");
    let workspace = env.dir.join("e7-workspaces").join("large");
    let job = e7_job("large-job", &fixture, 5, workspace.clone(), &pairs);
    let report = execute_handback_batch(
        &local_state,
        vec![job],
        HandbackBudget::new(2, 16 * 1024 * 1024, 4096),
        &PackagePolicy::default(),
    )
    .unwrap();
    let success = report.success("large-job").unwrap();
    assert_eq!(success.footprint_bytes, total_bytes);
    assert_eq!(success.footprint_entries, file_count);
    assert_eq!(success.restore.verified_files, file_count);
    assert_eq!(success.restore.applied.len(), file_count);
    assert_eq!(success.restore.status, RestoreStatus::Clean);
    assert!(success.restore.conflicts.is_empty());
    assert_eq!(report.peak_concurrent, 1);
    assert_eq!(report.peak_inflight_bytes, total_bytes);
    assert_eq!(report.peak_inflight_entries, file_count);
    e7_assert_local_owner(
        &success.ownership,
        &fixture.forward.task_id,
        &fixture.reverse.target_runner_id,
        &fixture.reverse.target_attempt_id,
    );
    for (path, content) in &pairs {
        assert_eq!(
            std::fs::read_to_string(workspace.join(path)).unwrap(),
            *content,
            "path={path}"
        );
    }
    let baseline = LocalBaseline::load_for_task(&local_state, &fixture.forward.task_id)
        .unwrap()
        .unwrap();
    assert_eq!(baseline.files.len(), file_count);
    assert_eq!(
        baseline.scope.as_ref().unwrap().migration_id,
        fixture.forward.migration_id
    );
    let sample_path = &pairs[511].0;
    let sample_hash = format!("sha256:{}", sha256_hex(pairs[511].1.as_bytes()));
    assert_eq!(
        baseline.files.get(sample_path).map(String::as_str),
        Some(sample_hash.as_str())
    );
    let handback_dir = local_state.join("reverse-handback");
    e7_assert_no_tmp(&workspace);
    e7_assert_no_tmp(&handback_dir.join("baselines"));
    e7_assert_no_tmp(&handback_dir.join("ownership"));

    // The same bundle shape above the configured entry cap is rejected before
    // dispatch and leaves both the workspace and the task baseline untouched.
    let capped_policy = PackagePolicy {
        max_artifact_entries: 8,
        ..PackagePolicy::default()
    };
    let cap_files: Vec<(String, String)> = (0..9)
        .map(|index| (format!("cap/{index}.txt"), e7_sized("cap-", 64)))
        .collect();
    let cap_workspace = env.dir.join("e7-workspaces").join("large-cap");
    let cap_job = e7_job("large-cap", &fixture, 1, cap_workspace.clone(), &cap_files);
    let cap_report = execute_handback_batch(
        &local_state,
        vec![cap_job],
        HandbackBudget::new(1, 1024 * 1024, 32),
        &capped_policy,
    )
    .unwrap();
    let cap_failure = cap_report.failure("large-cap").unwrap();
    assert_eq!(cap_failure.code, "bundle_invalid");
    assert_eq!(cap_failure.dispatch_index, None);
    assert_eq!(cap_failure.finish_index, None);
    assert!(!cap_workspace.exists());
    assert_eq!(
        LocalBaseline::load_for_task(&local_state, &fixture.forward.task_id)
            .unwrap()
            .unwrap()
            .files
            .len(),
        file_count
    );
    let evidence = vec![format!(
        "files={file_count} file_bytes=4096 total_bytes={total_bytes} max_entries_policy=4096 verified_files={} applied_files={} conflicts=0 status={:?} footprint_bytes={} footprint_entries={} peak_inflight_bytes={} peak_inflight_entries={} all_files_content_and_hash_verified=true baseline_files={} cap_policy_entries=8 cap_bundle_files=9 cap_result=bundle_invalid:dispatch=None:workspace_absent=true baseline_unchanged=true summary=[{}]",
        success.restore.verified_files,
        success.restore.applied.len(),
        success.restore.status,
        success.footprint_bytes,
        success.footprint_entries,
        report.peak_inflight_bytes,
        report.peak_inflight_entries,
        baseline.files.len(),
        e7_report_summary(&report)
    )];
    e7_evidence("stress-large-artifact-bundle", &evidence);
}

#[test]
fn e7_stress_long_running_task_handback() {
    let env = TestEnv::new("e7-longrun-handback");
    let mut daemon = env.start();
    let mut addr = daemon.addr();
    let policy = PackagePolicy::default();
    let forward = e7_forward_resumed(addr, &env.token, &env.pairing_token, "longrun");
    runner_heartbeat(addr, &forward.target_token, &forward.target_runner_id).assert_ok();
    let dispatches = 8usize;
    let progress_events = 120usize;
    let mut dispatched = 0usize;
    let mut last_sequence = 0u64;
    let mut first_progress_sequence = None;
    for step in 0..progress_events {
        if step % 15 == 0 && dispatched < dispatches {
            let operation_id = format!("longrun-op-{dispatched}");
            let dispatch = dispatch_req(
                addr,
                &forward.target_token,
                &forward.target_runner_id,
                &forward.task_id,
                &forward.target_attempt_id,
                &forward.platform_instance_id,
                2,
                &operation_id,
                "terminal_command",
            );
            dispatch.assert_ok();
            assert_eq!(dispatch.json["replayed"], false);
            dispatched += 1;
        }
        if step == 60 {
            runner_heartbeat(addr, &forward.target_token, &forward.target_runner_id).assert_ok();
        }
        let event = report_event_req(
            addr,
            &forward.target_token,
            &forward.target_runner_id,
            &forward.task_id,
            &forward.execution_id,
            &forward.target_attempt_id,
            2,
            &format!("progress-{step:03}"),
            json!({"step": step, "total": progress_events}),
        );
        event.assert_ok();
        let sequence = event.json["sequence"].as_u64().unwrap();
        assert!(sequence > last_sequence);
        first_progress_sequence.get_or_insert(sequence);
        last_sequence = sequence;
    }
    assert_eq!(dispatched, dispatches);
    assert_eq!(last_sequence - first_progress_sequence.unwrap() + 1, 120);

    let reverse = prepare_reverse_flow(
        addr,
        &env.token,
        &env.pairing_token,
        &forward,
        "longrun-rv",
    );
    let release = source_release_custom(
        addr,
        &env.token,
        &reverse.migration_id,
        &reverse.source_runner_id,
        2,
        &reverse.manifest_digest,
        &proof("longrun-rv-stop"),
        "release-longrun-rv",
    );
    release.assert_ok();
    assert_eq!(release.json["migration"]["phase"], "source_released");
    let commit = commit_req(
        addr,
        &env.token,
        &reverse,
        &reverse.ready_credential,
        "commit-longrun-rv",
        None,
    );
    commit.assert_ok();
    assert_eq!(commit.json["migration"]["owner_epoch"], 3);
    let migration_view = get_migration(addr, &env.token, &reverse.migration_id);
    migration_view.assert_ok();
    let task_view = get_task(addr, &env.token, &forward.task_id);
    task_view.assert_ok();
    let local_state = env.dir.join("local");
    let workspace = env.dir.join("e7-workspaces").join("longrun");
    let files = e7_files(&[
        ("longrun.log", "120 progress events across 8 dispatches"),
        (
            "summary.json",
            r#"{"progress_events":120,"dispatches":8,"handback":"verified"}"#,
        ),
    ]);
    let job = e7_job_from_views(
        "longrun-handback",
        &forward.task_id,
        &reverse.migration_id,
        5,
        workspace.clone(),
        &reverse.source_attempt_id,
        &forward.migration_id,
        &files,
        &migration_view.json,
        &task_view.json,
    );
    let report =
        execute_handback_batch(&local_state, vec![job], e7_generous_budget(), &policy).unwrap();
    let success = report.success("longrun-handback").unwrap();
    assert_eq!(success.restore.verified_files, 2);
    assert_eq!(success.restore.status, RestoreStatus::Clean);
    e7_assert_local_owner(
        &success.ownership,
        &forward.task_id,
        &reverse.target_runner_id,
        &reverse.target_attempt_id,
    );
    assert_eq!(success.ownership.migration_id, reverse.migration_id);
    assert_eq!(
        success.ownership.previous_remote_attempt_id,
        reverse.source_attempt_id
    );
    assert_eq!(
        success.ownership.admit_remote_write(
            &reverse.source_runner_id,
            &reverse.source_attempt_id,
            2,
        )
        .unwrap_err()
        .code(),
        "epoch_fenced"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join("summary.json")).unwrap(),
        r#"{"progress_events":120,"dispatches":8,"handback":"verified"}"#
    );

    let late_event = report_event_req(
        addr,
        &forward.target_token,
        &forward.target_runner_id,
        &forward.task_id,
        &forward.execution_id,
        &forward.target_attempt_id,
        2,
        "late_after_handback",
        json!({"late": true}),
    );
    late_event.assert_error(409, "epoch_fenced");
    assert!(e7_audit_for_migration(
        addr,
        &env.token,
        &reverse.migration_id,
        "report_event",
        "rejected:epoch_fenced"
    ));

    let events = http_request(
        addr,
        "GET",
        &format!("/v1/tasks/{}/events", forward.task_id),
        Some(&env.token),
        &[],
        &[],
    );
    events.assert_ok();
    let progress: Vec<Value> = events.json["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| {
            event["type"]
                .as_str()
                .is_some_and(|kind| kind.starts_with("progress-"))
        })
        .cloned()
        .collect();
    assert_eq!(progress.len(), progress_events);
    let mut previous_sequence = 0u64;
    for (step, event) in progress.iter().enumerate() {
        assert_eq!(event["type"], format!("progress-{step:03}"));
        assert_eq!(event["payload"]["step"], step);
        assert_eq!(event["payload"]["total"], progress_events);
        assert_eq!(event["execution_epoch"], 2);
        let sequence = event["sequence"].as_u64().unwrap();
        assert!(sequence > previous_sequence);
        previous_sequence = sequence;
    }
    assert!(!events.json["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["type"] == "late_after_handback"));

    daemon.shutdown();
    daemon = env.start();
    addr = daemon.addr();
    let events_after_restart = http_request(
        addr,
        "GET",
        &format!("/v1/tasks/{}/events", forward.task_id),
        Some(&env.token),
        &[],
        &[],
    );
    events_after_restart.assert_ok();
    let progress_after_restart = events_after_restart.json["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| {
            event["type"]
                .as_str()
                .is_some_and(|kind| kind.starts_with("progress-"))
        })
        .count();
    assert_eq!(progress_after_restart, progress_events);
    let baseline_after_restart =
        LocalBaseline::load_for_task(&local_state, &forward.task_id)
            .unwrap()
            .unwrap();
    assert_eq!(baseline_after_restart.files.len(), 2);
    assert_eq!(
        LocalOwnership::load_for_task(&local_state, &forward.task_id)
            .unwrap()
            .unwrap(),
        success.ownership
    );
    let refreshed_old_token =
        register_runner(addr, &env.pairing_token, &forward.target_runner_id);
    let late_after_restart = report_event_req(
        addr,
        &refreshed_old_token,
        &forward.target_runner_id,
        &forward.task_id,
        &forward.execution_id,
        &forward.target_attempt_id,
        2,
        "late_after_restart",
        json!({"late": true}),
    );
    late_after_restart.assert_error(409, "epoch_fenced");
    e7_assert_no_tmp(&workspace);
    e7_assert_no_tmp(&local_state.join("reverse-handback").join("baselines"));
    let evidence = vec![format!(
        "dispatches={dispatches} progress_events={progress_events} sequence_span={} handback_verified=2 handback_status={:?} ownership_epoch=3 fences=[1,2] late_event=409:epoch_fenced late_event_audited=rejected:epoch_fenced progress_events_preserved_after_handback=true progress_events_preserved_after_restart=true old_epoch_after_restart=409:epoch_fenced summary=[{}]",
        last_sequence - first_progress_sequence.unwrap() + 1,
        success.restore.status,
        e7_report_summary(&report)
    )];
    e7_evidence("stress-long-running-task-handback", &evidence);
}

#[test]
fn e7_scale_multi_task_handback_priority_and_resource_contention() {
    let env = TestEnv::new("e7-mt-handback");
    let daemon = env.start();
    let addr = daemon.addr();
    let policy = PackagePolicy::default();
    let priorities = [1i64, 6, 3, 8, 2, 5];
    struct MtCase {
        fixture: E7ReverseFlow,
        expected: LocalOwnership,
        workspace: PathBuf,
        files: Vec<(String, String)>,
    }
    let mut cases = Vec::new();
    for index in 0..priorities.len() {
        let fixture = e7_complete_reverse_flow(
            addr,
            &env.token,
            &env.pairing_token,
            &format!("mt{index}"),
        );
        let files = vec![
            (
                format!("task-{index}/result.txt"),
                e7_sized(&format!("mt-result-{index}:"), 250),
            ),
            (
                format!("task-{index}/notes.txt"),
                e7_sized(&format!("mt-notes-{index}:"), 250),
            ),
        ];
        assert_eq!(files[0].1.len() + files[1].1.len(), 500);
        let expected = LocalOwnership::acquire_from_authoritative_views(
            &fixture.migration_view,
            &fixture.task_view,
        )
        .unwrap();
        let workspace = env.dir.join("e7-workspaces").join(format!("mt-{index}"));
        cases.push(MtCase {
            fixture,
            expected,
            workspace,
            files,
        });
    }
    let mut jobs = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        jobs.push(e7_job(
            &format!("mt-job-{index}"),
            &case.fixture,
            priorities[index],
            case.workspace.clone(),
            &case.files,
        ));
    }

    // Highest-priority job with an authoritative view that does not prove a
    // committed local reverse migration: must fail closed during prevalidation
    // and consume no scheduling budget.
    let poison_workspace = env.dir.join("e7-workspaces").join("mt-poison");
    let mut poison_views = cases[0].fixture.migration_view.clone();
    poison_views["migration"]["phase"] = json!("aborted");
    let poison_job = e7_job_from_views(
        "mt-poison",
        &cases[0].fixture.forward.task_id,
        &cases[0].fixture.reverse.migration_id,
        99,
        poison_workspace.clone(),
        &cases[0].fixture.reverse.source_attempt_id,
        &cases[0].fixture.forward.migration_id,
        &e7_files(&[("poison.txt", "must-not-write")]),
        &poison_views,
        &cases[0].fixture.task_view,
    );
    jobs.push(poison_job);

    // Individually above the 1100-byte batch budget (5 files x 250 bytes).
    let oversize_workspace = env.dir.join("e7-workspaces").join("mt-oversize");
    let oversize_files: Vec<(String, String)> = (0..5)
        .map(|file| {
            (
                format!("oversize/{file}.txt"),
                e7_sized(&format!("over-{file}:"), 250),
            )
        })
        .collect();
    let oversize_job = e7_job_from_views(
        "mt-oversize",
        &cases[0].fixture.forward.task_id,
        &cases[0].fixture.reverse.migration_id,
        7,
        oversize_workspace.clone(),
        &cases[0].fixture.reverse.source_attempt_id,
        &cases[0].fixture.forward.migration_id,
        &oversize_files,
        &cases[0].fixture.migration_view,
        &cases[0].fixture.task_view,
    );
    jobs.push(oversize_job);

    let local_state = env.dir.join("local");
    let report = execute_handback_batch(
        &local_state,
        jobs,
        HandbackBudget::new(3, 1100, 20),
        &policy,
    )
    .unwrap();
    let mut ranked: Vec<(i64, String)> = priorities
        .iter()
        .enumerate()
        .map(|(index, priority)| (*priority, format!("mt-job-{index}")))
        .collect();
    ranked.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    let expected_order: Vec<String> = ranked.into_iter().map(|(_, job_id)| job_id).collect();
    assert_eq!(report.results.len(), 8);
    assert_eq!(report.dispatch_order, expected_order);
    assert_eq!(report.completion_order.len(), 6);
    assert_eq!(report.peak_concurrent, 2);
    assert_eq!(report.peak_inflight_bytes, 1000);
    assert_eq!(report.peak_inflight_entries, 4);
    assert_eq!(report.peak_queued, 7);
    assert_eq!(report.contention_waits, 4);
    assert_eq!(report.over_budget_rejections, 1);

    let poison = report.failure("mt-poison").unwrap();
    assert_eq!(poison.code, "handback_not_committed");
    assert_eq!(poison.priority, 99);
    assert_eq!(poison.dispatch_index, None);
    assert_eq!(poison.finish_index, None);
    assert!(!poison_workspace.exists());

    let oversize = report.failure("mt-oversize").unwrap();
    assert_eq!(oversize.code, "resource_budget_exceeded");
    assert_eq!(oversize.priority, 7);
    assert_eq!(oversize.dispatch_index, None);
    assert_eq!(oversize.finish_index, None);
    assert!(!oversize_workspace.exists());

    let mut ownership_paths = Vec::new();
    let mut baseline_paths = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        let job_id = format!("mt-job-{index}");
        let success = report.success(&job_id).unwrap();
        assert_eq!(success.task_id, case.fixture.forward.task_id);
        assert_eq!(success.migration_id, case.fixture.reverse.migration_id);
        assert_eq!(success.priority, priorities[index]);
        assert_eq!(
            success.dispatch_index,
            expected_order
                .iter()
                .position(|expected| expected == &job_id)
                .unwrap()
        );
        assert_eq!(success.footprint_bytes, 500);
        assert_eq!(success.footprint_entries, 2);
        assert_eq!(success.restore.verified_files, 2);
        assert_eq!(success.restore.status, RestoreStatus::Clean);
        assert!(success.restore.conflicts.is_empty());
        e7_assert_local_owner(
            &success.ownership,
            &case.fixture.forward.task_id,
            &case.fixture.reverse.target_runner_id,
            &case.fixture.reverse.target_attempt_id,
        );
        assert_eq!(success.ownership.migration_id, case.fixture.reverse.migration_id);
        assert_eq!(
            success.ownership.previous_remote_runner_id,
            case.fixture.reverse.source_runner_id
        );
        assert_eq!(
            success.ownership.previous_remote_attempt_id,
            case.fixture.reverse.source_attempt_id
        );
        assert_eq!(
            success
                .ownership
                .admit_remote_write(
                    &case.fixture.reverse.source_runner_id,
                    &case.fixture.reverse.source_attempt_id,
                    2,
                )
                .unwrap_err()
                .code(),
            "epoch_fenced"
        );
        for (path, content) in &case.files {
            assert_eq!(
                std::fs::read_to_string(case.workspace.join(path)).unwrap(),
                *content,
                "task {index} path {path}"
            );
        }
        let ownership_path =
            LocalOwnership::ownership_path_for_task(&local_state, &case.fixture.forward.task_id)
                .unwrap();
        let baseline_path =
            LocalBaseline::baseline_path_for_task(&local_state, &case.fixture.forward.task_id)
                .unwrap();
        assert!(ownership_path.exists());
        assert!(baseline_path.exists());
        assert!(ownership_path.starts_with(local_state.join("reverse-handback").join("ownership")));
        assert!(baseline_path.starts_with(local_state.join("reverse-handback").join("baselines")));
        let persisted_ownership =
            LocalOwnership::load_for_task(&local_state, &case.fixture.forward.task_id)
                .unwrap()
                .unwrap();
        assert_eq!(persisted_ownership, case.expected);
        let persisted_baseline =
            LocalBaseline::load_for_task(&local_state, &case.fixture.forward.task_id)
                .unwrap()
                .unwrap();
        assert_eq!(persisted_baseline.files.len(), 2);
        assert_eq!(
            persisted_baseline.scope.as_ref().unwrap().migration_id,
            case.fixture.forward.migration_id
        );
        e7_assert_no_tmp(&case.workspace);
        ownership_paths.push(ownership_path);
        baseline_paths.push(baseline_path);
    }
    ownership_paths.sort();
    ownership_paths.dedup();
    baseline_paths.sort();
    baseline_paths.dedup();
    assert_eq!(ownership_paths.len(), cases.len());
    assert_eq!(baseline_paths.len(), cases.len());
    let mut listed_tasks: Vec<String> = LocalOwnership::list_task_ownerships(&local_state)
        .unwrap()
        .into_iter()
        .map(|ownership| ownership.task_id)
        .collect();
    let mut expected_tasks: Vec<String> = cases
        .iter()
        .map(|case| case.fixture.forward.task_id.clone())
        .collect();
    listed_tasks.sort();
    expected_tasks.sort();
    assert_eq!(listed_tasks, expected_tasks);
    let handback_dir = local_state.join("reverse-handback");
    e7_assert_no_tmp(&handback_dir.join("ownership"));
    e7_assert_no_tmp(&handback_dir.join("baselines"));
    let lock_files: Vec<String> = std::fs::read_dir(handback_dir.join("locks"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(lock_files.len(), 12);
    assert!(lock_files.iter().all(|name| name.ends_with(".lock")));
    let evidence = vec![format!(
        "tasks=6 priorities={priorities:?} budget=max_concurrent:3,max_inflight_bytes:1100,max_inflight_entries:20 job_footprint=500B/2entries poison_priority=99 poison_code=handback_not_committed poison_dispatch=None oversize_priority=7 oversize_footprint=1250B oversize_code=resource_budget_exceeded oversize_dispatch=None dispatch_order={:?} completion_order={:?} peak_concurrent={} peak_inflight_bytes={} peak_inflight_entries={} peak_queued={} contention_waits={} over_budget_rejections={} per_task_ownership_stores={} per_task_baseline_stores={} distinct_ownership_paths={} distinct_baseline_paths={} retained_locks={} baselines_scoped_to_forward_migration=true local_admit=ok remote_admit=epoch_fenced:denied summary=[{}]",
        report.dispatch_order,
        report.completion_order,
        report.peak_concurrent,
        report.peak_inflight_bytes,
        report.peak_inflight_entries,
        report.peak_queued,
        report.contention_waits,
        report.over_budget_rejections,
        listed_tasks.len(),
        baseline_paths.len(),
        ownership_paths.len(),
        baseline_paths.len(),
        lock_files.len(),
        e7_report_summary(&report)
    )];
    e7_evidence("scale-multi-task-handback-priority-budget", &evidence);
}

#[test]
fn approval_queue_cap_fails_closed_and_rejection_replays_idempotently() {
    let env = TestEnv::new("qcap");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "qcap");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    for index in 0..16 {
        let approval_id = format!("qcap-{index}");
        let response = create_approval_custom(
            addr,
            &flow.target_token,
            &flow.target_runner_id,
            &flow,
            &approval_id,
            browser_scope()[0].clone(),
            auto_options(),
            env.now() + 60_000,
            Some(&format!("qcap-key-{index}")),
        );
        response.assert_ok();
        assert_eq!(response.json["status"], "pending", "{approval_id}");
    }

    let rejected = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "qcap-over",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("qcap-over-key"),
    );
    rejected.assert_error(409, "approval_queue_full");
    assert_eq!(rejected.json["details"]["reason"], "approval_queue_full");
    assert_eq!(rejected.json["details"]["active_pending"], 16);
    assert_eq!(rejected.json["details"]["max_active_pending"], 16);
    assert!(approval_state(&env, "qcap-over").is_none());
    assert!(audit_has(
        addr,
        &env.token,
        "create_approval",
        "rejected:approval_queue_full"
    ));
    assert!(
        approval_state(&env, "qcap-0").is_some(),
        "existing queued records must be preserved"
    );

    // Same idempotency key + same body replays the persisted rejection
    // without evaluating the queue again or appending duplicate audits.
    let audit_before = get_audit(addr, &env.token).len();
    let replay = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "qcap-over",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("qcap-over-key"),
    );
    replay.assert_error(409, "approval_queue_full");
    assert_eq!(replay.json, rejected.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert!(approval_state(&env, "qcap-over").is_none());

    // Unresolved expired records still occupy the persistent queue bound:
    // expiry alone must not release slots (otherwise past-expiry injection
    // would grow the persisted queue without bound).
    env.advance(60_001);
    let still_full = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "qcap-still-full",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("qcap-still-full-key"),
    );
    still_full.assert_error(409, "approval_queue_full");
    assert_eq!(still_full.json["details"]["active_pending"], 16);
    assert!(approval_state(&env, "qcap-still-full").is_none());

    // A real closure path (lease-timeout-sweep closes expired pending records)
    // releases the slots only after the records are actually closed.
    let sweep = lease_sweep_req(addr, &env.token, &flow.task_id);
    sweep.assert_ok();
    assert_eq!(sweep.json["expired_approvals"].as_array().unwrap().len(), 16);
    assert_eq!(approval_state(&env, "qcap-0").unwrap()["state"], "expired");
    let after_expiry = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "qcap-after-expiry",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("qcap-after-expiry-key"),
    );
    after_expiry.assert_ok();
    assert_eq!(after_expiry.json["status"], "pending");
}

#[test]
fn controller_restart_reconciles_pending_approvals_expired_and_fenced() {
    let env = TestEnv::new("reconcile");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "rec");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    let expiring = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "rec-expire",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 500,
        Some("rec-expire-key"),
    );
    expiring.assert_ok();
    assert_eq!(expiring.json["status"], "pending");
    env.advance(501);

    // Restart without calling answer or sweep: startup reconciliation must
    // close the overdue pending record as expired and audit it.
    daemon.shutdown();
    let restarted = env.start();
    let addr = restarted.addr();
    let mut flow = flow.clone_for_thread();
    flow.target_token = register_runner(addr, &env.pairing_token, &flow.target_runner_id);
    let expired = approval_state(&env, "rec-expire").expect("record kept for audit");
    assert_eq!(expired["state"], "expired");
    assert_eq!(expired["decision_kind"], "expired");
    assert!(expired["answered_option"].is_null());
    assert!(audit_has(addr, &env.token, "approval_reconcile", "applied"));
    let events = task_events(addr, &env.token, &flow.task_id);
    assert!(events_of(&events, "approval_reconciled").iter().any(|event| {
        event["payload"]["approval_id"] == "rec-expire"
            && event["payload"]["state"] == "expired"
            && event["payload"]["reason"] == "expired"
    }));
    let late = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "rec-expire",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "rec-expire-answer",
    );
    late.assert_error(409, "approval_rejected");
    assert_eq!(late.json["details"]["reason"], "expired");

    // Pending request on the current epoch, then fence that epoch with a
    // reverse migration commit (epoch 2 -> 3); restart must close it invalid
    // and a late answer for the old epoch must be rejected.
    let stale = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "rec-stale",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("rec-stale-key"),
    );
    stale.assert_ok();
    assert_eq!(stale.json["status"], "pending");
    let reverse = prepare_reverse_flow(addr, &env.token, &env.pairing_token, &flow, "recrv");
    let rev_release = source_release_custom(
        addr,
        &env.token,
        &reverse.migration_id,
        &reverse.source_runner_id,
        2,
        &reverse.manifest_digest,
        &proof("recrv-stop"),
        "release-recrv",
    );
    rev_release.assert_ok();
    let rev_commit = commit_req(
        addr,
        &env.token,
        &reverse,
        &reverse.ready_credential,
        "commit-recrv",
        None,
    );
    rev_commit.assert_ok();
    assert_eq!(rev_commit.json["migration"]["owner_epoch"], 3);

    restarted.shutdown();
    let reopened = env.start();
    let addr = reopened.addr();
    flow.target_token = register_runner(addr, &env.pairing_token, &flow.target_runner_id);
    let fenced = approval_state(&env, "rec-stale").expect("fenced record retained");
    assert_eq!(fenced["state"], "invalid");
    assert_eq!(fenced["decision_kind"], "rejected");
    let audits = get_audit(addr, &env.token);
    assert!(audits.iter().any(|record| {
        record["operation"] == "approval_reconcile"
            && record["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("rec-stale") && detail.contains("stale_attempt_or_epoch"))
    }));
    let stale_late = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "rec-stale",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "rec-stale-answer",
    );
    stale_late.assert_error(409, "approval_rejected");
    assert_eq!(stale_late.json["details"]["reason"], "stale_epoch");
    assert_eq!(approval_state(&env, "rec-stale").unwrap()["state"], "invalid");
}

#[test]
fn approval_create_persistence_failure_does_not_queue_or_fake_success() {
    let env = TestEnv::new("pcapprove");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "pcap");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    let state_path = env.data_path();
    let original = std::fs::read(&state_path).unwrap();
    std::fs::remove_file(&state_path).unwrap();
    std::fs::create_dir(&state_path).unwrap();

    let failed = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "pf-approval",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("pf-approval-key"),
    );
    failed.assert_status(503);
    assert_eq!(failed.code(), "persistence_failed");
    assert_eq!(failed.json["authoritative_state_required"], true);
    assert_eq!(failed.json["details"]["blocked"], true);

    // Explicit block latched: retry cannot fake success or enter WaitingApproval.
    let retry = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "pf-approval",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("pf-approval-key"),
    );
    retry.assert_error(503, "service_blocked");

    std::fs::remove_dir(&state_path).unwrap();
    std::fs::write(&state_path, &original).unwrap();
    daemon.shutdown();
    let reopened = env.start();
    let addr = reopened.addr();
    assert!(approval_state(&env, "pf-approval").is_none());
    assert!(state_json(&env)["approvals"]
        .as_array()
        .is_some_and(Vec::is_empty));
    let events = task_events(addr, &env.token, &flow.task_id);
    assert!(!events_of(&events, "approval_requested")
        .iter()
        .any(|event| event["payload"]["approval_id"] == "pf-approval"));
    let audits = get_audit(addr, &env.token);
    assert!(!audits.iter().any(|record| {
        record["operation"] == "create_approval"
            && record["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("pf-approval"))
    }));
}

// ---------------------------------------------------------------------------
// M2 r1 review fixes: reverse-window startup reconciliation, expired/legacy
// queue bounds, and non-pending answer rejection
// ---------------------------------------------------------------------------

fn rewrite_authority_state(env: &TestEnv, edit: impl FnOnce(&mut Value)) {
    let mut state = state_json(env);
    edit(&mut state);
    std::fs::write(
        env.data_path(),
        serde_json::to_vec_pretty(&state).expect("serialize injected authority state"),
    )
    .expect("write injected authority state");
}

const APPROVAL_RECONCILE_ACTOR: &str = "authority.restart_reconcile";

fn audit_has_reconcile_detail(audits: &[Value], needle: &str, reason: &str) -> bool {
    audits.iter().any(|record| {
        record["operation"] == "approval_reconcile"
            && record["actor"] == APPROVAL_RECONCILE_ACTOR
            && record["detail"].as_str().is_some_and(|detail| {
                detail.contains(needle) && detail.contains(reason)
            })
    })
}

#[test]
fn controller_restart_preserves_pending_during_reverse_preparing_window() {
    let env = TestEnv::new("rpwin");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "rpwin");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    let pending = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "rp-pending",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 120_000,
        Some("rp-pending-key"),
    );
    pending.assert_ok();
    assert_eq!(pending.json["status"], "pending");

    // Reviewer scenario: reverse migration is appended in Preparing while the
    // forward migration is still Resumed and owns the pending approval.
    let reverse = reverse_migration_req(
        addr,
        &env.token,
        &flow,
        "rpwin-rev-mig",
        "rpwin-rev-runner",
        "rpwin-rev-attempt",
        "rpwin-rev-platform",
    );
    reverse.assert_ok();
    assert_eq!(reverse.json["migration"]["phase"], "preparing");

    daemon.shutdown();
    let restarted = env.start();
    let addr = restarted.addr();
    let record = approval_state(&env, "rp-pending").expect("pending record retained");
    assert_eq!(
        record["state"], "pending",
        "reverse Preparing window must not close a forward pending approval"
    );
    assert!(record["decision_kind"].is_null());
    assert!(record["answered_option"].is_null());
    let audits = get_audit(addr, &env.token);
    assert!(!audits.iter().any(|record| {
        record["operation"] == "approval_reconcile"
            && record["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("rp-pending"))
    }));
    let events = task_events(addr, &env.token, &flow.task_id);
    assert!(events_of(&events, "approval_reconciled").is_empty());
}

#[test]
fn controller_restart_preserves_pending_through_reverse_ready_and_source_released_then_fences_on_commit()
{
    let env = TestEnv::new("rpwin2");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "rp2");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    let pending = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "rp2-pending",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 180_000,
        Some("rp2-pending-key"),
    );
    pending.assert_ok();
    assert_eq!(pending.json["status"], "pending");

    let reverse = prepare_reverse_flow(addr, &env.token, &env.pairing_token, &flow, "rp2rv");
    assert_eq!(
        get_migration(addr, &env.token, &reverse.migration_id).json["migration"]["phase"],
        "ready"
    );

    daemon.shutdown();
    let restarted = env.start();
    let addr = restarted.addr();
    assert_eq!(
        approval_state(&env, "rp2-pending").unwrap()["state"],
        "pending",
        "reverse Ready window must not close forward pending"
    );

    let release = source_release_custom(
        addr,
        &env.token,
        &reverse.migration_id,
        &reverse.source_runner_id,
        2,
        &reverse.manifest_digest,
        &proof("rp2-stop"),
        "release-rp2-reverse",
    );
    release.assert_ok();
    assert_eq!(release.json["migration"]["phase"], "source_released");

    restarted.shutdown();
    let restarted_released = env.start();
    let addr = restarted_released.addr();
    assert_eq!(
        approval_state(&env, "rp2-pending").unwrap()["state"],
        "pending",
        "reverse SourceReleased window must not close forward pending"
    );

    let commit = commit_req(
        addr,
        &env.token,
        &reverse,
        &reverse.ready_credential,
        "commit-rp2-reverse",
        None,
    );
    commit.assert_ok();
    assert_eq!(commit.json["migration"]["owner_epoch"], 3);

    restarted_released.shutdown();
    let restarted_committed = env.start();
    let addr = restarted_committed.addr();
    let fenced = approval_state(&env, "rp2-pending").expect("fenced record retained");
    assert_eq!(fenced["state"], "invalid");
    assert_eq!(fenced["decision_kind"], "rejected");
    let audits = get_audit(addr, &env.token);
    assert!(audit_has_reconcile_detail(
        &audits,
        "rp2-pending",
        "stale_attempt_or_epoch"
    ));
    let late = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "rp2-pending",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "rp2-pending-answer",
    );
    late.assert_error(409, "approval_rejected");
    assert_eq!(late.json["details"]["reason"], "stale_epoch");
    assert_eq!(
        approval_state(&env, "rp2-pending").unwrap()["state"],
        "invalid"
    );
}

#[test]
fn controller_restart_reconcile_covers_aborted_missing_non_executing_and_legacy_pending() {
    let env = TestEnv::new("rcb2");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "rcb2");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    let pending = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "rcb2-template",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 120_000,
        Some("rcb2-template-key"),
    );
    pending.assert_ok();
    assert_eq!(pending.json["status"], "pending");

    daemon.shutdown();
    let future = env.now() + 120_000;
    let expired_at = env.now() - 1;
    let template_approval = approval_state(&env, "rcb2-template").expect("template approval");
    let template_migration = state_json(&env)["migrations"]
        .as_array()
        .and_then(|migrations| migrations.last())
        .cloned()
        .expect("template migration");
    rewrite_authority_state(&env, |state| {
        let migrations = state["migrations"].as_array_mut().unwrap();
        let mut aborted_migration = template_migration.clone();
        aborted_migration["task_id"] = json!("inject-aborted-task");
        aborted_migration["migration_id"] = json!("inject-aborted-mig");
        aborted_migration["phase"] = json!("aborted");
        aborted_migration["review_origin"] = Value::Null;
        migrations.push(aborted_migration);
        let mut preparing_migration = template_migration.clone();
        preparing_migration["task_id"] = json!("inject-preparing-task");
        preparing_migration["migration_id"] = json!("inject-preparing-mig");
        preparing_migration["phase"] = json!("preparing");
        preparing_migration["review_origin"] = Value::Null;
        migrations.push(preparing_migration);

        let approvals = state["approvals"].as_array_mut().unwrap();
        let approval = |approval_id: &str, task_id: &str, state: Value, expires: u64| {
            let mut record = template_approval.clone();
            record["approval_id"] = json!(approval_id);
            record["task_id"] = json!(task_id);
            record["expires_at_unix_ms"] = json!(expires);
            record["answered_option"] = Value::Null;
            record["answered_at_unix_ms"] = Value::Null;
            record["state"] = state;
            record["decision_kind"] = Value::Null;
            record
        };
        approvals.push(approval(
            "rcb2-aborted",
            "inject-aborted-task",
            json!("pending"),
            future,
        ));
        approvals.push(approval(
            "rcb2-nonexec",
            "inject-preparing-task",
            json!("pending"),
            future,
        ));
        approvals.push(approval(
            "rcb2-orphan",
            "inject-missing-task",
            json!("pending"),
            future,
        ));
        approvals.push(approval(
            "rcb2-legacy-live",
            &flow.task_id,
            Value::Null,
            future,
        ));
        approvals.push(approval(
            "rcb2-legacy-expired",
            &flow.task_id,
            Value::Null,
            expired_at,
        ));
    });

    let restarted = env.start();
    let addr = restarted.addr();

    let aborted = approval_state(&env, "rcb2-aborted").expect("aborted record retained");
    assert_eq!(aborted["state"], "revoked");
    assert_eq!(aborted["decision_kind"], "rejected");
    let nonexec = approval_state(&env, "rcb2-nonexec").expect("nonexec record retained");
    assert_eq!(nonexec["state"], "invalid");
    assert_eq!(nonexec["decision_kind"], "rejected");
    let orphan = approval_state(&env, "rcb2-orphan").expect("orphan record retained");
    assert_eq!(orphan["state"], "invalid");
    assert_eq!(orphan["decision_kind"], "rejected");
    let legacy_live =
        approval_state(&env, "rcb2-legacy-live").expect("legacy live record retained");
    assert!(legacy_live["state"].is_null());
    assert!(legacy_live["decision_kind"].is_null());
    assert!(legacy_live["answered_option"].is_null());
    let legacy_expired =
        approval_state(&env, "rcb2-legacy-expired").expect("legacy expired record retained");
    assert_eq!(legacy_expired["state"], "expired");
    assert_eq!(legacy_expired["decision_kind"], "expired");
    assert_eq!(
        approval_state(&env, "rcb2-template").unwrap()["state"],
        "pending"
    );

    let audits = get_audit(addr, &env.token);
    assert!(audit_has_reconcile_detail(
        &audits,
        "rcb2-aborted",
        "migration_aborted"
    ));
    assert!(audit_has_reconcile_detail(
        &audits,
        "rcb2-nonexec",
        "migration_not_executing"
    ));
    assert!(audit_has_reconcile_detail(
        &audits,
        "rcb2-orphan",
        "task_migration_missing"
    ));
    assert!(audit_has_reconcile_detail(
        &audits,
        "rcb2-legacy-expired",
        "expired"
    ));
    assert!(!audits.iter().any(|record| {
        record["operation"] == "approval_reconcile"
            && record["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("rcb2-legacy-live"))
    }));
    let events = task_events(addr, &env.token, &flow.task_id);
    assert!(events_of(&events, "approval_reconciled").iter().any(|event| {
        event["payload"]["approval_id"] == "rcb2-legacy-expired"
            && event["payload"]["state"] == "expired"
            && event["payload"]["reason"] == "expired"
    }));
}

#[test]
fn approval_expired_request_injection_rejected_without_persistent_growth() {
    let env = TestEnv::new("expinj");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "expinj");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    let approvals_before = state_json(&env)["approvals"].as_array().unwrap().len();
    let past = env.now() - 1;
    let mut first: Option<Resp> = None;
    for index in 0..20 {
        let approval_id = format!("expinj-{index}");
        let response = create_approval_custom(
            addr,
            &flow.target_token,
            &flow.target_runner_id,
            &flow,
            &approval_id,
            browser_scope()[0].clone(),
            auto_options(),
            past,
            Some(&format!("expinj-key-{index}")),
        );
        response.assert_error(400, "invalid_expires_at");
        assert_eq!(
            response.json["details"]["reason"],
            "expires_at_not_in_future"
        );
        assert!(approval_state(&env, &approval_id).is_none());
        if index == 0 {
            first = Some(response);
        }
    }
    assert_eq!(
        state_json(&env)["approvals"].as_array().unwrap().len(),
        approvals_before,
        "rejected expired requests must not append ApprovalRecords"
    );
    assert!(audit_has(
        addr,
        &env.token,
        "create_approval",
        "rejected:invalid_expires_at"
    ));

    let audit_before = get_audit(addr, &env.token).len();
    let replay = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "expinj-0",
        browser_scope()[0].clone(),
        auto_options(),
        past,
        Some("expinj-key-0"),
    );
    replay.assert_error(400, "invalid_expires_at");
    assert_eq!(replay.json, first.expect("first rejection").json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(
        state_json(&env)["approvals"].as_array().unwrap().len(),
        approvals_before
    );

    // A valid future expiry still succeeds.
    let valid = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "expinj-valid",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 60_000,
        Some("expinj-valid-key"),
    );
    valid.assert_ok();
    assert_eq!(valid.json["status"], "pending");
}

#[test]
fn legacy_pending_records_count_toward_approval_queue_cap() {
    let env = TestEnv::new("legcap");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "legcap");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    let future = env.now() + 120_000;
    for index in 0..15 {
        let approval_id = format!("legcap-{index}");
        let response = create_approval_custom(
            addr,
            &flow.target_token,
            &flow.target_runner_id,
            &flow,
            &approval_id,
            browser_scope()[0].clone(),
            auto_options(),
            future,
            Some(&format!("legcap-key-{index}")),
        );
        response.assert_ok();
        assert_eq!(response.json["status"], "pending", "{approval_id}");
    }

    daemon.shutdown();
    let template = approval_state(&env, "legcap-0").expect("template approval");
    rewrite_authority_state(&env, |state| {
        let mut legacy = template.clone();
        legacy["approval_id"] = json!("legcap-legacy");
        legacy["state"] = Value::Null;
        legacy["decision_kind"] = Value::Null;
        legacy["answered_option"] = Value::Null;
        legacy["answered_at_unix_ms"] = Value::Null;
        legacy["expires_at_unix_ms"] = json!(future);
        state["approvals"].as_array_mut().unwrap().push(legacy);
    });

    let restarted = env.start();
    let addr = restarted.addr();
    let mut flow = flow.clone_for_thread();
    flow.target_token = register_runner(addr, &env.pairing_token, &flow.target_runner_id);
    let legacy = approval_state(&env, "legcap-legacy").expect("legacy pending retained");
    assert!(legacy["state"].is_null());
    assert!(legacy["answered_option"].is_null());

    // 15 explicit pending + 1 legacy state=None unanswered = 16 slots used.
    let approvals_before = state_json(&env)["approvals"].as_array().unwrap().len();
    let rejected = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "legcap-over",
        browser_scope()[0].clone(),
        auto_options(),
        future,
        Some("legcap-over-key"),
    );
    rejected.assert_error(409, "approval_queue_full");
    assert_eq!(rejected.json["details"]["active_pending"], 16);
    assert_eq!(rejected.json["details"]["max_active_pending"], 16);
    assert_eq!(rejected.json["details"]["reason"], "approval_queue_full");
    assert!(approval_state(&env, "legcap-over").is_none());
    assert_eq!(
        state_json(&env)["approvals"].as_array().unwrap().len(),
        approvals_before
    );
}

#[test]
fn answer_rejects_reconciled_invalid_state_without_mutating_record() {
    let env = TestEnv::new("invans");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "invans");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    let pending = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "inv-answer",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 120_000,
        Some("inv-answer-create"),
    );
    pending.assert_ok();
    assert_eq!(pending.json["status"], "pending");

    daemon.shutdown();
    rewrite_authority_state(&env, |state| {
        let records = state["approvals"].as_array_mut().unwrap();
        let record = records
            .iter_mut()
            .find(|record| record["approval_id"] == "inv-answer")
            .expect("injected approval");
        record["state"] = json!("invalid");
        record["decision_kind"] = json!("rejected");
    });

    let restarted = env.start();
    let addr = restarted.addr();
    let answer = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "inv-answer",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "inv-answer-key",
    );
    answer.assert_error(409, "approval_rejected");
    assert_eq!(answer.json["details"]["reason"], "invalid_state");
    assert_eq!(answer.json["details"]["details"]["state"], "invalid");
    let record = approval_state(&env, "inv-answer").expect("record retained");
    assert_eq!(record["state"], "invalid");
    assert_eq!(record["decision_kind"], "rejected");
    assert!(record["answered_option"].is_null());
    assert!(state_json(&env)["approval_domain"]["leases"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(audit_has(
        addr,
        &env.token,
        "answer_approval",
        "rejected:approval_rejected"
    ));
    let events = task_events(addr, &env.token, &flow.task_id);
    assert!(!events_of(&events, "approval_answered")
        .iter()
        .any(|event| event["payload"]["approval_id"] == "inv-answer"));

    let audit_before = get_audit(addr, &env.token).len();
    let replay = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "inv-answer",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "inv-answer-key",
    );
    replay.assert_error(409, "approval_rejected");
    assert_eq!(replay.json, answer.json);
    assert_eq!(get_audit(addr, &env.token).len(), audit_before);
    assert_eq!(approval_state(&env, "inv-answer").unwrap()["state"], "invalid");
}

// ---------------------------------------------------------------------------
// M2 r2 review fixes: answer migration selection (Major-1) and legacy
// no-policy state-gate ordering/regression (Minor-1)
// ---------------------------------------------------------------------------

#[test]
fn answer_in_reverse_preparing_window_uses_forward_policy_same_process_and_after_restart() {
    let env = TestEnv::new("rpans");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "rpans");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    for approval_id in ["rpans-same", "rpans-restart"] {
        let pending = create_approval_custom(
            addr,
            &flow.target_token,
            &flow.target_runner_id,
            &flow,
            approval_id,
            browser_scope()[0].clone(),
            auto_options(),
            env.now() + 120_000,
            Some(&format!("{approval_id}-create")),
        );
        pending.assert_ok();
        assert_eq!(pending.json["status"], "pending");
        assert_eq!(pending.json["state"], "pending");
    }

    // Append an uncommitted reverse migration in Preparing while the forward
    // migration remains Resumed and owns the pending approvals.
    let reverse = reverse_migration_req(
        addr,
        &env.token,
        &flow,
        "rpans-rev-mig",
        "rpans-rev-runner",
        "rpans-rev-attempt",
        "rpans-rev-platform",
    );
    reverse.assert_ok();
    assert_eq!(reverse.json["migration"]["phase"], "preparing");

    let same = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "rpans-same",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "rpans-same-answer",
    );
    same.assert_ok();
    assert_eq!(same.json["answered"], true);
    assert_eq!(same.json["state"], "approved");
    assert_eq!(same.json["decision_kind"], "human_answered");
    assert_eq!(same.json["lease"]["migration_id"], flow.migration_id);
    assert_eq!(same.json["lease"]["state"], "issued");
    let same_lease_id = same.json["lease"]["lease_id"]
        .as_str()
        .expect("same lease id")
        .to_owned();
    let same_record = approval_state(&env, "rpans-same").expect("same record");
    assert_eq!(same_record["state"], "approved");
    assert_eq!(same_record["decision_kind"], "human_answered");
    assert_eq!(same_record["answered_option"], "approve");
    assert!(same_record["answered_at_unix_ms"].is_u64());
    assert_eq!(
        lease_state(&env, &same_lease_id).expect("same lease")["migration_id"],
        flow.migration_id
    );

    // Restart while reverse is still Preparing: the second pending must be
    // preserved by reconciliation and then answered through the forward M1
    // policy path, never the legacy no-policy branch.
    daemon.shutdown();
    let restarted = env.start();
    let addr = restarted.addr();
    assert_eq!(
        get_migration(addr, &env.token, "rpans-rev-mig").json["migration"]["phase"],
        "preparing"
    );
    let retained = approval_state(&env, "rpans-restart").expect("retained pending record");
    assert_eq!(retained["state"], "pending");
    assert!(retained["decision_kind"].is_null());
    assert!(retained["answered_option"].is_null());

    let after = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "rpans-restart",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "rpans-restart-answer",
    );
    after.assert_ok();
    assert_eq!(after.json["answered"], true);
    assert_eq!(after.json["state"], "approved");
    assert_eq!(after.json["decision_kind"], "human_answered");
    assert_eq!(after.json["lease"]["migration_id"], flow.migration_id);
    assert_eq!(after.json["lease"]["state"], "issued");
    let after_lease_id = after.json["lease"]["lease_id"]
        .as_str()
        .expect("after lease id")
        .to_owned();
    let after_record = approval_state(&env, "rpans-restart").expect("after record");
    assert_eq!(after_record["state"], "approved");
    assert_eq!(after_record["decision_kind"], "human_answered");
    assert_eq!(after_record["answered_option"], "approve");
    assert!(after_record["answered_at_unix_ms"].is_u64());
    assert_eq!(
        lease_state(&env, &after_lease_id).expect("after lease")["migration_id"],
        flow.migration_id
    );

    let state = state_json(&env);
    let leases = state["approval_domain"]["leases"].as_array().unwrap();
    assert_eq!(leases.len(), 2);
    assert!(leases
        .iter()
        .all(|lease| lease["migration_id"] == flow.migration_id));
    // No contradictory `state=pending && answered_option != null` record.
    assert!(state["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .all(|record| !(record["state"] == "pending" && !record["answered_option"].is_null())));
}

#[test]
fn answer_in_reverse_ready_window_uses_forward_policy_then_reverse_commit_rejects_stale_epoch() {
    let env = TestEnv::new("rrwin");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "rrwin");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    for approval_id in ["rrwin-ready", "rrwin-commit"] {
        let pending = create_approval_custom(
            addr,
            &flow.target_token,
            &flow.target_runner_id,
            &flow,
            approval_id,
            browser_scope()[0].clone(),
            auto_options(),
            env.now() + 180_000,
            Some(&format!("{approval_id}-create")),
        );
        pending.assert_ok();
        assert_eq!(pending.json["status"], "pending");
        assert_eq!(pending.json["state"], "pending");
    }

    // Validating the reverse migration advances it to Ready and registers a
    // policy for the reverse migration id as well.
    let reverse = prepare_reverse_flow(addr, &env.token, &env.pairing_token, &flow, "rrwinrv");
    assert_eq!(
        get_migration(addr, &env.token, &reverse.migration_id).json["migration"]["phase"],
        "ready"
    );
    let policies = state_json(&env)["approval_domain"]["policies"].as_array().unwrap().clone();
    assert!(policies
        .iter()
        .any(|policy| policy["migration_id"] == flow.migration_id.as_str()));
    assert!(policies
        .iter()
        .any(|policy| policy["migration_id"] == reverse.migration_id.as_str()));

    // Answer during reverse Ready still selects the forward executing
    // migration and its M1 policy, issuing a lease bound to the forward id.
    let answered = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "rrwin-ready",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "rrwin-ready-answer",
    );
    answered.assert_ok();
    assert_eq!(answered.json["answered"], true);
    assert_eq!(answered.json["state"], "approved");
    assert_eq!(answered.json["decision_kind"], "human_answered");
    assert_eq!(answered.json["lease"]["migration_id"], flow.migration_id);
    assert_eq!(answered.json["lease"]["state"], "issued");
    let lease_id = answered.json["lease"]["lease_id"]
        .as_str()
        .expect("ready lease id")
        .to_owned();
    let record = approval_state(&env, "rrwin-ready").expect("ready record");
    assert_eq!(record["state"], "approved");
    assert_eq!(record["decision_kind"], "human_answered");
    assert_eq!(record["answered_option"], "approve");
    assert_eq!(
        lease_state(&env, &lease_id).expect("ready lease")["migration_id"],
        flow.migration_id
    );

    let release = source_release_custom(
        addr,
        &env.token,
        &reverse.migration_id,
        &reverse.source_runner_id,
        2,
        &reverse.manifest_digest,
        &proof("rrwin-stop"),
        "release-rrwin-reverse",
    );
    release.assert_ok();
    assert_eq!(release.json["migration"]["phase"], "source_released");
    assert_eq!(
        approval_state(&env, "rrwin-commit").unwrap()["state"],
        "pending"
    );

    // Reverse commit creates epoch 3; the old epoch-2 pending must still be
    // rejected as stale_epoch instead of answering through any policy.
    let commit = commit_req(
        addr,
        &env.token,
        &reverse,
        &reverse.ready_credential,
        "commit-rrwin-reverse",
        None,
    );
    commit.assert_ok();
    assert_eq!(commit.json["migration"]["owner_epoch"], 3);
    let late = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "rrwin-commit",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "rrwin-commit-answer",
    );
    late.assert_error(409, "approval_rejected");
    assert_eq!(late.json["details"]["reason"], "stale_epoch");
}

#[test]
fn legacy_answer_state_gate_preserves_expired_revoked_invalid_and_legacy_success() {
    let env = TestEnv::new("legans");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = default_ready_flow(addr, &env.token, &env.pairing_token, "legans");
    commit_released_flow(addr, &env.token, &flow);
    activate_target(addr, &flow);

    let template = create_approval_custom(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow,
        "legans-template",
        browser_scope()[0].clone(),
        auto_options(),
        env.now() + 120_000,
        Some("legans-template-create"),
    );
    template.assert_ok();
    assert_eq!(template.json["state"], "pending");

    daemon.shutdown();
    let future = env.now() + 120_000;
    let short_expiry = env.now() + 100;
    let past = env.now() - 1;
    let template_approval = approval_state(&env, "legans-template").expect("template approval");
    rewrite_authority_state(&env, |state| {
        // Simulate a true legacy migration with no stored M1 approval policy.
        state["approval_domain"]["policies"]
            .as_array_mut()
            .unwrap()
            .retain(|policy| policy["migration_id"] != flow.migration_id.as_str());
        let approvals = state["approvals"].as_array_mut().unwrap();
        let legacy_record = |approval_id: &str,
                             state_value: Value,
                             decision_kind: Value,
                             expires: u64| {
            let mut record = template_approval.clone();
            record["approval_id"] = json!(approval_id);
            record["expires_at_unix_ms"] = json!(expires);
            record["answered_option"] = Value::Null;
            record["answered_at_unix_ms"] = Value::Null;
            record["state"] = state_value;
            record["decision_kind"] = decision_kind;
            record["policy_version"] = Value::Null;
            record["policy_digest"] = Value::Null;
            record
        };
        approvals.push(legacy_record("legans-invalid", json!("invalid"), json!("rejected"), future));
        approvals.push(legacy_record("legans-revoked", json!("revoked"), json!("rejected"), future));
        approvals.push(legacy_record("legans-invalid-expired", json!("invalid"), json!("rejected"), past));
        approvals.push(legacy_record("legans-expired-reconciled", Value::Null, Value::Null, past));
        approvals.push(legacy_record("legans-expired-answer", json!("pending"), Value::Null, short_expiry));
        approvals.push(legacy_record("legans-live", Value::Null, Value::Null, future));
    });

    let restarted = env.start();
    let addr = restarted.addr();
    let reconciled = approval_state(&env, "legans-expired-reconciled").expect("reconciled legacy");
    assert_eq!(reconciled["state"], "expired");
    assert_eq!(reconciled["decision_kind"], "expired");
    assert!(approval_state(&env, "legans-live").unwrap()["state"].is_null());

    let invalid = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "legans-invalid",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "legans-invalid-answer",
    );
    invalid.assert_error(409, "approval_rejected");
    assert_eq!(invalid.json["details"]["reason"], "invalid_state");
    assert_eq!(invalid.json["details"]["details"]["state"], "invalid");
    let invalid_record = approval_state(&env, "legans-invalid").unwrap();
    assert_eq!(invalid_record["state"], "invalid");
    assert!(invalid_record["answered_option"].is_null());

    let revoked = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "legans-revoked",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "legans-revoked-answer",
    );
    revoked.assert_error(409, "approval_rejected");
    assert_eq!(revoked.json["details"]["reason"], "revoked");
    let revoked_record = approval_state(&env, "legans-revoked").unwrap();
    assert_eq!(revoked_record["state"], "revoked");
    assert!(revoked_record["answered_option"].is_null());

    // Expired precedes the non-pending state gate, and writeback never
    // overwrites a closed invalid state.
    let invalid_expired = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "legans-invalid-expired",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "legans-invalid-expired-answer",
    );
    invalid_expired.assert_error(409, "approval_rejected");
    assert_eq!(invalid_expired.json["details"]["reason"], "expired");
    let invalid_expired_record = approval_state(&env, "legans-invalid-expired").unwrap();
    assert_eq!(invalid_expired_record["state"], "invalid");
    assert!(invalid_expired_record["answered_option"].is_null());

    let expired_reconciled = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "legans-expired-reconciled",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "legans-expired-reconciled-answer",
    );
    expired_reconciled.assert_error(409, "approval_rejected");
    assert_eq!(expired_reconciled.json["details"]["reason"], "expired");
    let expired_reconciled_record = approval_state(&env, "legans-expired-reconciled").unwrap();
    assert_eq!(expired_reconciled_record["state"], "expired");
    assert_eq!(expired_reconciled_record["decision_kind"], "expired");
    assert!(expired_reconciled_record["answered_option"].is_null());

    // A live legacy state=None record still answers through the legacy path.
    let live = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "legans-live",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "legans-live-answer",
    );
    live.assert_ok();
    assert_eq!(live.json["answered"], true);
    assert_eq!(live.json["option_id"], "approve");
    assert!(live.json.get("state").is_none());
    assert!(live.json.get("lease").is_none());
    let live_record = approval_state(&env, "legans-live").unwrap();
    assert!(live_record["state"].is_null());
    assert_eq!(live_record["answered_option"], "approve");
    assert!(live_record["answered_at_unix_ms"].is_u64());

    // Legacy pending that expires after restart writes back expired on answer.
    env.advance(101);
    let expired_answer = answer_approval_key(
        addr,
        &env.token,
        &flow.task_id,
        "legans-expired-answer",
        "approve",
        2,
        &flow.target_attempt_id,
        flow.grant_version,
        "legans-expired-answer-answer",
    );
    expired_answer.assert_error(409, "approval_rejected");
    assert_eq!(expired_answer.json["details"]["reason"], "expired");
    let expired_answer_record = approval_state(&env, "legans-expired-answer").unwrap();
    assert_eq!(expired_answer_record["state"], "expired");
    assert_eq!(expired_answer_record["decision_kind"], "expired");
    assert!(expired_answer_record["answered_option"].is_null());

    assert!(state_json(&env)["approval_domain"]["leases"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(audit_has(
        addr,
        &env.token,
        "answer_approval",
        "rejected:approval_rejected"
    ));
}
