#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use evoremote_controller::daemon::{DaemonConfig, RunningDaemon};
use evoremote_controller::session_portability::sha256_hex;
use evoremote_protocol::e2::{
    AUTHORITY_EVENTS, AUTHORITY_MANIFEST, AUTHORITY_POLICY, AUTHORITY_PROVIDER_STATE,
    AUTHORITY_TASK_STATE, AUTHORITY_WORKSPACE,
};
use evoremote_protocol::{TenantId, WireError};
use evoremote_runner::{
    HandoffPayloadV1, Runner, RunnerConfig, RunnerStore, StartAssignment, WorkspaceSnapshotFile,
    session_state_digest, workspace_files_digest,
};
use serde_json::{Value, json};

pub const POLICY_VERSION: u64 = 7;
pub const TENANT: &str = "tenant-a";
pub const DEVICE_TOKEN: &str = "device-token-a";
pub const PAIRING_TOKEN: &str = "pairing-token-a";

static DIR_COUNTER: AtomicUsize = AtomicUsize::new(1);

pub fn id<T: TryFrom<String, Error = WireError>>(value: &str) -> T {
    T::try_from(value.to_owned()).unwrap_or_else(|error| panic!("invalid id {value}: {error}"))
}

pub fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

pub fn digest(label: &str) -> String {
    sha256_prefixed(label.as_bytes())
}

pub fn proof(label: &str) -> String {
    digest(&format!("stop-proof:{label}"))
}

pub fn test_approval_policy() -> Value {
    json!({
        "schema_version": 1,
        "default_decision": "require_approval",
        "tools": [
            {"tool_class": "terminal", "logical_path_prefix": null, "decision": "pre_grantable"},
            {"tool_class": "fs_write", "logical_path_prefix": null, "decision": "requires_approval"},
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

pub fn test_approval_policy_digest() -> String {
    let bytes = serde_json::to_vec(&test_approval_policy()).unwrap();
    let policy = evoremote_controller::approval::parse_bounded_policy(&bytes)
        .expect("test approval policy valid");
    evoremote_controller::approval::policy_digest(&policy).expect("test policy digest")
}

pub fn issue_grant_req(
    addr: SocketAddr,
    task_id: &str,
    migration_id: &str,
    prefix: &str,
) -> (String, u64) {
    let response = post_control(
        addr,
        DEVICE_TOKEN,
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
        ),
    );
    response.assert_ok();
    let grant_id = response.json["grant"]["grant_id"]
        .as_str()
        .expect("grant id")
        .to_owned();
    let grant_version = response.json["grant"]["grant_version"]
        .as_u64()
        .expect("grant version");
    (grant_id, grant_version)
}

pub struct TestEnv {
    pub dir: PathBuf,
    pub clock: Arc<AtomicU64>,
    pub keep_dir: bool,
}

impl TestEnv {
    pub fn new(label: &str) -> Self {
        let serial = DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "evoremote-e3-{label}-{}-{serial}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Self {
            dir,
            clock: Arc::new(AtomicU64::new(1_700_000_000_000)),
            keep_dir: false,
        }
    }

    pub fn data_path(&self) -> PathBuf {
        self.dir.join("authority.json")
    }

    pub fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    pub fn advance(&self, ms: u64) -> u64 {
        self.clock.fetch_add(ms, Ordering::SeqCst) + ms
    }

    pub fn runner_clock(&self) -> evoremote_runner::state::Clock {
        let clock = Arc::clone(&self.clock);
        Arc::new(move || clock.load(Ordering::SeqCst))
    }

    pub fn config(&self) -> DaemonConfig {
        let mut config = DaemonConfig::loopback(self.data_path());
        config.add_device_token(
            DEVICE_TOKEN,
            id::<TenantId>(TENANT),
            id("device-a"),
            id("user-a"),
        );
        config.add_pairing_token(PAIRING_TOKEN, id::<TenantId>(TENANT));
        let clock = Arc::clone(&self.clock);
        config.with_clock(Box::new(move || clock.load(Ordering::SeqCst)))
    }

    pub fn start(&self) -> RunningDaemon {
        RunningDaemon::start(self.config()).expect("start daemon")
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        if !self.keep_dir {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub text: String,
    pub json: Value,
}

impl Resp {
    pub fn code(&self) -> &str {
        self.json
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("<no-code>")
    }

    pub fn assert_status(&self, status: u16) -> &Self {
        assert_eq!(
            self.status, status,
            "unexpected status {} body={}",
            self.status, self.text
        );
        self
    }

    pub fn assert_ok(&self) -> &Self {
        assert_eq!(
            self.status, 200,
            "expected 200, got {} body={}",
            self.status, self.text
        );
        self
    }

    pub fn assert_error(&self, status: u16, code: &str) -> &Self {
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

pub fn http_request(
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
        .unwrap_or_else(|| panic!("no header terminator in response"));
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

pub fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Value,
) -> Resp {
    let bytes = serde_json::to_vec(&body).unwrap();
    http_request(addr, method, path, token, &[], &bytes)
}

pub fn control_envelope(
    body: Value,
    idempotency_key: Option<&str>,
    task_id: Option<&str>,
    migration_id: Option<&str>,
    execution_id: Option<&str>,
) -> Value {
    json!({
        "protocol_version": 1,
        "request_id": "req-1",
        "idempotency_key": idempotency_key,
        "task_id": task_id,
        "execution_id": execution_id,
        "migration_id": migration_id,
        "execution_epoch": null,
        "expected_state_version": null,
        "body": body,
    })
}

pub fn control(body: Value, idempotency_key: Option<&str>) -> Value {
    control_envelope(body, idempotency_key, None, None, None)
}

pub fn post_control(addr: SocketAddr, token: &str, path: &str, envelope: Value) -> Resp {
    http_json(addr, "POST", path, Some(token), envelope)
}

pub fn register_runner(addr: SocketAddr, runner_id: &str) -> String {
    let response = http_json(
        addr,
        "POST",
        "/internal/runners/register",
        Some(PAIRING_TOKEN),
        json!({"runner_id": runner_id}),
    );
    response.assert_ok();
    response.json["runner_credential"]
        .as_str()
        .expect("runner credential")
        .to_owned()
}

pub fn internal_post(addr: SocketAddr, runner_token: &str, path: &str, body: Value) -> Resp {
    http_json(addr, "POST", path, Some(runner_token), body)
}

pub fn internal_get(addr: SocketAddr, runner_token: &str, path: &str) -> Resp {
    http_request(addr, "GET", path, Some(runner_token), &[], &[])
}

pub fn get_task(addr: SocketAddr, task_id: &str) -> Resp {
    http_request(
        addr,
        "GET",
        &format!("/v1/tasks/{task_id}"),
        Some(DEVICE_TOKEN),
        &[],
        &[],
    )
}

pub fn get_migration(addr: SocketAddr, migration_id: &str) -> Resp {
    http_request(
        addr,
        "GET",
        &format!("/v1/migrations/{migration_id}"),
        Some(DEVICE_TOKEN),
        &[],
        &[],
    )
}

pub fn get_audit(addr: SocketAddr) -> Vec<Value> {
    let response = http_request(addr, "GET", "/v1/audit", Some(DEVICE_TOKEN), &[], &[]);
    response.assert_ok();
    response.json["audit"].as_array().cloned().unwrap_or_default()
}

pub fn audit_has(addr: SocketAddr, operation: &str, outcome: &str) -> bool {
    get_audit(addr).iter().any(|record| {
        record["operation"] == operation && record["outcome"] == outcome
    })
}

pub fn task_events(addr: SocketAddr, task_id: &str) -> Vec<Value> {
    let response = http_request(
        addr,
        "GET",
        &format!("/v1/tasks/{task_id}/events"),
        Some(DEVICE_TOKEN),
        &[],
        &[],
    );
    response.assert_ok();
    response.json["events"].as_array().cloned().unwrap_or_default()
}

pub fn claim_start_req(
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

pub fn ack_start_req(
    addr: SocketAddr,
    runner_token: &str,
    runner_id: &str,
    migration_id: &str,
    intent_id: &str,
    epoch: u64,
    attempt_id: &str,
    platform_instance_id: &str,
    confirmed_resumed: bool,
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
            "confirmed_resumed": confirmed_resumed,
        }),
    )
}

pub fn dispatch_req(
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

pub fn reconcile_req(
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

pub fn runner_heartbeat(addr: SocketAddr, runner_token: &str, runner_id: &str) -> Resp {
    internal_post(
        addr,
        runner_token,
        &format!("/internal/runners/{runner_id}/heartbeat"),
        json!({"execution_epoch": null}),
    )
}

pub fn freeze_report(addr: SocketAddr, runner_token: &str, runner_id: &str) -> Value {
    let response = internal_get(
        addr,
        runner_token,
        &format!("/internal/runners/{runner_id}/freeze-report"),
    );
    response.assert_ok();
    response.json
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Flow {
    pub prefix: String,
    pub task_id: String,
    pub execution_id: String,
    pub migration_id: String,
    pub source_runner_id: String,
    pub source_attempt_id: String,
    pub target_runner_id: String,
    pub target_attempt_id: String,
    pub platform_instance_id: String,
    pub policy_version: u64,
    pub manifest_digest: String,
    pub ready_credential: Value,
    pub target_token: String,
    pub package_bytes: Vec<u8>,
    pub payload: HandoffPayloadV1,
    pub session_id: String,
    pub source_root: String,
    pub prebuilt_content: String,
}

pub fn sample_handoff(
    prefix: &str,
    variant: &str,
) -> (Value, HandoffPayloadV1, Vec<u8>, String, String) {
    let source_root = format!("/tmp/evoremote-e3-handoff-{prefix}");
    let session_id = format!("ses-{prefix}-{variant}");
    let notes = format!("handoff notes for {prefix} {variant}\n");
    let prebuilt = format!("rebuilt from transcript {prefix} {variant}\n");
    let artifact_sha = sha256_hex(prebuilt.as_bytes());
    let files = vec![WorkspaceSnapshotFile {
        path: "notes.txt".to_string(),
        content: notes,
    }];
    let workspace_digest = workspace_files_digest(&files);
    let session_state = json!({
        "info": {
            "id": session_id,
            "directory": source_root,
            "subpath": "work",
        },
        "messages": [
            {
                "id": "msg-user-1",
                "type": "user",
                "content": [
                    {"type": "text", "text": format!("continue task using {source_root}/notes.txt")}
                ]
            },
            {
                "id": "msg-assistant-1",
                "type": "assistant",
                "content": [
                    {
                        "type": "tool",
                        "name": "write",
                        "state": {
                            "status": "completed",
                            "input": {
                                "path": "prebuilt.txt",
                                "content": prebuilt.clone()
                            }
                        }
                    }
                ]
            }
        ]
    });
    let provider_digest = session_state_digest(&session_state).expect("session digest");
    let events_digest = sha256_prefixed(format!("events-{prefix}-{variant}").as_bytes());
    let capture = format!("capture-{prefix}-{variant}");
    let artifact_manifest = json!({
        "schema_version": 1,
        "source_root": source_root,
        "entries": [
            {
                "path": "prebuilt.txt",
                "sha256": artifact_sha,
                "bytes": prebuilt.len()
            }
        ],
        "skipped": []
    });
    let package = json!({
        "schema_version": 1,
        "capture_id": capture,
        "manifest": {
            "authority": AUTHORITY_MANIFEST,
            "digest": digest(&format!("manifest-{prefix}-{variant}")),
            "capture_id": capture,
            "barrier": {
                "workspace_digest": workspace_digest,
                "provider_digest": provider_digest,
                "events_digest": events_digest,
                "events_from": 0,
                "events_to": 1
            }
        },
        "task_state": {
            "authority": AUTHORITY_TASK_STATE,
            "digest": digest(&format!("task-{prefix}-{variant}"))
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
            "digest": test_approval_policy_digest(),
            "policy_version": POLICY_VERSION,
            "requested_host_invoke": [],
            "approval_policy": test_approval_policy()
        },
        "events": {
            "authority": AUTHORITY_EVENTS,
            "capture_id": capture,
            "digest": events_digest,
            "from_sequence": 0,
            "to_sequence": 1,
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
    let payload = HandoffPayloadV1 {
        schema_version: evoremote_runner::HANDOFF_PAYLOAD_SCHEMA_VERSION,
        source_root: source_root.clone(),
        goal: "continue the handed-off task".to_string(),
        workspace_files: files,
        session_state,
        artifact_manifest: Some(artifact_manifest),
    };
    let bytes = serde_json::to_vec(&package).unwrap();
    (package, payload, bytes, session_id, source_root)
}

pub fn create_flow(
    addr: SocketAddr,
    prefix: &str,
    variant: &str,
    release_commit: bool,
) -> Flow {
    let (_package, payload, package_bytes, session_id, source_root) =
        sample_handoff(prefix, variant);
    let create = post_control(
        addr,
        DEVICE_TOKEN,
        "/v1/migrations",
        control_envelope(
            json!({
                "task_id": format!("{prefix}-task"),
                "execution_id": format!("{prefix}-exec"),
                "migration_id": format!("{prefix}-mig"),
                "source_runner_id": format!("{prefix}-source"),
                "source_attempt_id": format!("{prefix}-src-attempt"),
                "source_epoch": 1,
                "target_runner_id": format!("{prefix}-target"),
                "target_attempt_id": format!("{prefix}-tgt-attempt"),
                "platform_instance_id": format!("{prefix}-platform"),
                "image_digest": digest("image-v1"),
                "policy_version": POLICY_VERSION,
            }),
            Some(&format!("create-{prefix}")),
            Some(&format!("{prefix}-task")),
            Some(&format!("{prefix}-mig")),
            Some(&format!("{prefix}-exec")),
        ),
    );
    create.assert_ok();
    let migration_id = format!("{prefix}-mig");
    let manifest_digest = sha256_prefixed(&package_bytes);
    let upload_create = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{migration_id}/uploads"),
        control(
            json!({"manifest_digest": manifest_digest, "total_size": package_bytes.len()}),
            None,
        ),
    );
    upload_create.assert_ok();
    let upload_id = upload_create.json["upload_id"].as_str().unwrap().to_owned();
    for (index, chunk) in package_bytes.chunks(64 * 1024).enumerate() {
        let response = http_request(
            addr,
            "PUT",
            &format!("/v1/migrations/{migration_id}/uploads/{upload_id}/chunks/{index}"),
            Some(DEVICE_TOKEN),
            &[("X-Chunk-Sha256", &sha256_prefixed(chunk))],
            chunk,
        );
        response.assert_ok();
    }
    post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{migration_id}/uploads/{upload_id}/complete"),
        control(json!({}), None),
    )
    .assert_ok();
    let validated = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{migration_id}/validate"),
        control(json!({}), None),
    );
    validated.assert_ok();
    assert_eq!(validated.json["needs_review"], false, "{}", validated.text);
    let ready_credential = validated.json["ready_credential"].clone();
    assert!(ready_credential.is_object(), "{}", validated.text);
    let target_runner_id = format!("{prefix}-target");
    let target_token = register_runner(addr, &target_runner_id);
    if release_commit {
        let (grant_id, grant_version) =
            issue_grant_req(addr, &format!("{prefix}-task"), &migration_id, prefix);
        post_control(
            addr,
            DEVICE_TOKEN,
            &format!("/v1/migrations/{migration_id}/source-release"),
            control(
                json!({
                    "source_runner_id": format!("{prefix}-source"),
                    "source_epoch": 1,
                    "manifest_digest": manifest_digest,
                    "stop_proof_digest": proof(prefix),
                }),
                Some(&format!("release-{prefix}")),
            ),
        )
        .assert_ok();
        let commit = post_control(
            addr,
            DEVICE_TOKEN,
            &format!("/v1/migrations/{migration_id}/commit"),
            control_envelope(
                json!({
                    "ready_credential": ready_credential,
                    "grant_id": grant_id,
                    "grant_version": grant_version
                }),
                Some(&format!("commit-{prefix}")),
                None,
                None,
                None,
            ),
        );
        commit.assert_ok();
        assert_eq!(commit.json["migration"]["phase"], "committed");
    }
    Flow {
        prefix: prefix.to_string(),
        task_id: format!("{prefix}-task"),
        execution_id: format!("{prefix}-exec"),
        migration_id,
        source_runner_id: format!("{prefix}-source"),
        source_attempt_id: format!("{prefix}-src-attempt"),
        target_runner_id,
        target_attempt_id: format!("{prefix}-tgt-attempt"),
        platform_instance_id: format!("{prefix}-platform"),
        policy_version: POLICY_VERSION,
        manifest_digest,
        ready_credential,
        target_token,
        package_bytes,
        payload,
        session_id,
        source_root,
        prebuilt_content: format!("rebuilt from transcript {prefix} {variant}\n"),
    }
}

pub fn assignment(flow: &Flow) -> StartAssignment {
    StartAssignment {
        task_id: id(&flow.task_id),
        execution_id: id(&flow.execution_id),
        migration_id: id(&flow.migration_id),
        attempt_id: id(&flow.target_attempt_id),
        platform_instance_id: id(&flow.platform_instance_id),
        execution_epoch: 2,
        expected_manifest_digest: flow.manifest_digest.clone(),
        policy_version: flow.policy_version,
    }
}

pub fn begin_request(flow: &Flow) -> evoremote_runner::BeginRequest {
    evoremote_runner::BeginRequest {
        assignment: assignment(flow),
        package_bytes: flow.package_bytes.clone(),
        payload: flow.payload.clone(),
        goal: None,
    }
}

pub fn runner_config(
    controller_addr: SocketAddr,
    flow: &Flow,
    state_dir: PathBuf,
    clock: evoremote_runner::state::Clock,
) -> RunnerConfig {
    let mut config = RunnerConfig::new(
        controller_addr,
        id(&flow.target_runner_id),
        flow.target_token.clone(),
        state_dir,
    );
    config.agent_program = env!("CARGO_BIN_EXE_evoremote-fake-acp-agent").to_string();
    config.http_timeout_ms = 2_000;
    config.acp_timeout_ms = 8_000;
    config.heartbeat_interval_ms = 40;
    config.freeze_lease_ms = 10_000;
    config.with_clock(clock)
}

pub fn open_runner(
    controller_addr: SocketAddr,
    flow: &Flow,
    env: &TestEnv,
    state_dir: PathBuf,
) -> Runner {
    let config = runner_config(controller_addr, flow, state_dir, env.runner_clock());
    Runner::open(config).expect("open runner")
}

/// Toggleable loopback TCP proxy used to make the controller unreachable
/// without moving its listening address.
pub struct ToggleProxy {
    pub addr: SocketAddr,
    target: Arc<Mutex<Option<SocketAddr>>>,
    stop: Arc<AtomicBool>,
    _handle: thread::JoinHandle<()>,
}

impl ToggleProxy {
    pub fn start(target: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let target = Arc::new(Mutex::new(Some(target)));
        let stop = Arc::new(AtomicBool::new(false));
        let target_clone = Arc::clone(&target);
        let stop_clone = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let forward = *target_clone.lock().unwrap();
                        thread::spawn(move || {
                            let Some(forward) = forward else {
                                drop(client);
                                return;
                            };
                            let Ok(upstream) = TcpStream::connect(forward) else {
                                return;
                            };
                            let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
                            let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = upstream.set_write_timeout(Some(Duration::from_secs(5)));
                            let mut c_read = client.try_clone().unwrap();
                            let mut u_write = upstream.try_clone().unwrap();
                            let mut c_write = client;
                            let mut u_read = upstream;
                            let t = thread::spawn(move || {
                                let _ = std::io::copy(&mut c_read, &mut u_write);
                                let _ = u_write.shutdown(std::net::Shutdown::Write);
                            });
                            let _ = std::io::copy(&mut u_read, &mut c_write);
                            let _ = c_write.shutdown(std::net::Shutdown::Write);
                            let _ = t.join();
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            target,
            stop,
            _handle: handle,
        }
    }

    pub fn set_target(&self, target: Option<SocketAddr>) {
        *self.target.lock().unwrap() = target;
    }
}

impl Drop for ToggleProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

pub struct TcpCountingServer {
    pub addr: SocketAddr,
    pub connections: Arc<AtomicUsize>,
    pub total_bytes: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    _handle: thread::JoinHandle<()>,
}

impl TcpCountingServer {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind counting server");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let total_bytes = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let connections_clone = Arc::clone(&connections);
        let total_clone = Arc::clone(&total_bytes);
        let stop_clone = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        connections_clone.fetch_add(1, Ordering::SeqCst);
                        let total = Arc::clone(&total_clone);
                        thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                            let mut buffer = [0u8; 4096];
                            loop {
                                match stream.read(&mut buffer) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        total.fetch_add(n, Ordering::SeqCst);
                                    }
                                    Err(_) => break,
                                }
                            }
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            connections,
            total_bytes,
            stop,
            _handle: handle,
        }
    }
}

impl Drop for TcpCountingServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

pub fn open_store(
    dir: &std::path::Path,
    runner_id: &str,
) -> Result<Arc<RunnerStore>, evoremote_runner::RunnerError> {
    RunnerStore::open(dir, id(runner_id))
}

pub fn upload_package(addr: SocketAddr, migration_id: &str, bytes: &[u8]) -> String {
    let manifest_digest = sha256_prefixed(bytes);
    let upload_create = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{migration_id}/uploads"),
        control(
            json!({"manifest_digest": manifest_digest, "total_size": bytes.len()}),
            None,
        ),
    );
    upload_create.assert_ok();
    let upload_id = upload_create.json["upload_id"].as_str().unwrap().to_owned();
    for (index, chunk) in bytes.chunks(64 * 1024).enumerate() {
        http_request(
            addr,
            "PUT",
            &format!("/v1/migrations/{migration_id}/uploads/{upload_id}/chunks/{index}"),
            Some(DEVICE_TOKEN),
            &[("X-Chunk-Sha256", &sha256_prefixed(chunk))],
            chunk,
        )
        .assert_ok();
    }
    post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{migration_id}/uploads/{upload_id}/complete"),
        control(json!({}), None),
    )
    .assert_ok();
    post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{migration_id}/validate"),
        control(json!({}), None),
    )
    .assert_ok();
    manifest_digest
}

/// Builds a new v1 handoff package whose workspace digest binds the runner's
/// exported reverse-handoff files, simulating the back-migration upload.
pub fn reverse_package_from_bundle(prefix: &str, bundle: &Value) -> Vec<u8> {
    let files_map = bundle["files"].as_object().expect("bundle files");
    let mut files: Vec<WorkspaceSnapshotFile> = Vec::new();
    for (path, content) in files_map {
        files.push(WorkspaceSnapshotFile {
            path: path.clone(),
            content: content.as_str().expect("utf-8 export file").to_owned(),
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let workspace_digest = workspace_files_digest(&files);
    let capture = format!("capture-reverse-{prefix}");
    let session_state = json!({
        "info": {
            "id": format!("ses-reverse-{prefix}"),
            "directory": format!("/tmp/evoremote-e3-reverse-{prefix}"),
            "subpath": "work",
        },
        "messages": [
            {
                "id": "msg-reverse-1",
                "type": "user",
                "content": [
                    {
                        "type": "text",
                        "text": format!(
                            "reverse bundle from attempt {} epoch {} workspace_digest {} artifacts {}",
                            bundle["attempt_id"], bundle["execution_epoch"],
                            bundle["workspace_digest"], bundle["artifacts"]
                        )
                    }
                ]
            }
        ]
    });
    let provider_digest = session_state_digest(&session_state).expect("reverse session digest");
    let events_digest = sha256_prefixed(format!("reverse-events-{prefix}").as_bytes());
    let artifacts = bundle["artifacts"].as_object().expect("bundle artifacts");
    let mut entries = Vec::new();
    for (path, hash) in artifacts {
        let content = files_map
            .get(path)
            .and_then(Value::as_str)
            .unwrap_or_default();
        let sha = hash.as_str().unwrap_or_default().trim_start_matches("sha256:");
        entries.push(json!({"path": path, "sha256": sha, "bytes": content.len()}));
    }
    let artifact_manifest = json!({
        "schema_version": 1,
        "source_root": format!("/tmp/evoremote-e3-reverse-{prefix}"),
        "entries": entries,
        "skipped": []
    });
    let package = json!({
        "schema_version": 1,
        "capture_id": capture,
        "manifest": {
            "authority": AUTHORITY_MANIFEST,
            "digest": digest(&format!("reverse-manifest-{prefix}-{}", bundle["workspace_digest"].as_str().unwrap_or(""))),
            "capture_id": capture,
            "barrier": {
                "workspace_digest": workspace_digest,
                "provider_digest": provider_digest,
                "events_digest": events_digest,
                "events_from": 0,
                "events_to": 1
            }
        },
        "task_state": {
            "authority": AUTHORITY_TASK_STATE,
            "digest": digest(&format!("reverse-task-{prefix}"))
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
            "digest": test_approval_policy_digest(),
            "policy_version": POLICY_VERSION,
            "requested_host_invoke": [],
            "approval_policy": test_approval_policy()
        },
        "events": {
            "authority": AUTHORITY_EVENTS,
            "capture_id": capture,
            "digest": events_digest,
            "from_sequence": 0,
            "to_sequence": 1,
            "tool_call_segment": true,
            "tool_calls": []
        }
    });
    let _ = artifact_manifest;
    serde_json::to_vec(&package).unwrap()
}
