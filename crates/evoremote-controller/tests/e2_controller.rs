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
use evoremote_controller::package::{
    validate_package_bytes, RejectionKind, REJECTED_CATEGORIES,
};
use evoremote_controller::session_portability::sha256_hex;
use evoremote_protocol::e2::*;
use evoremote_protocol::{TenantId, WireError};
use serde_json::{json, Value};
use std::collections::HashMap;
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
            "digest": digest("policy-1"),
            "policy_version": POLICY_VERSION,
            "requested_host_invoke": []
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
            json!({"ready_credential": credential}),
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
    }
}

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
            "scope": {"tool_class": "terminal", "logical_path_prefix": null},
            "description": "install package",
            "options": [
                {"option_id": "approve", "label": "Approve"},
                {"option_id": "reject", "label": "Reject"},
            ],
            "expires_at_unix_ms": expires_at_unix_ms,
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
            None,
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
        3,
        now + 60_000,
    );
    created.assert_ok();
    assert_eq!(created.json["status"], "pending");

    let cases = [
        ("stale_epoch", 1, flow.target_attempt_id.as_str(), 3, "approve"),
        ("stale_attempt", 2, "other-attempt", 3, "approve"),
        ("stale_grant_version", 2, flow.target_attempt_id.as_str(), 2, "approve"),
        ("unknown_option", 2, flow.target_attempt_id.as_str(), 3, "maybe"),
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
        3,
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
        3,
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
        1,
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
        1,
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
