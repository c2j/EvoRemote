use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use evoremote_protocol::e2::{
    CancelStatusBody, CreateApprovalBody, DispatchBody, LeaseBeginBody, LeaseSettleBody,
    ReconcileBody, RegisterRunnerBody, RunnerEventBody, RunnerHeartbeatBody, SideEffectClass,
    StartAckBody, StartClaimBody,
};
use evoremote_protocol::{
    ApprovalId, ApprovalScope, AttemptId, IntentId, MigrationId, OperationId, PlatformInstanceId,
    RunnerId, TaskId, TenantId,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug)]
pub struct ClientError {
    pub status: Option<u16>,
    pub code: String,
    pub message: String,
    pub details: Value,
    pub transport: bool,
    pub authoritative_state_required: bool,
}

impl ClientError {
    pub fn code(&self) -> String {
        self.code.clone()
    }

    pub fn is_transport(&self) -> bool {
        self.transport
    }

    pub fn status(&self) -> Option<u16> {
        self.status
    }

    pub fn is_frozen_response(&self) -> bool {
        self.status == Some(423)
            || matches!(
                self.code.as_str(),
                "runner_frozen" | "start_unknown_frozen" | "epoch_fenced"
            )
    }

    pub fn is_start_frozen_response(&self) -> bool {
        self.status == Some(423) || self.code == "start_unknown_frozen"
    }
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            Some(status) => write!(f, "controller {} ({}): {}", status, self.code, self.message),
            None => write!(
                f,
                "controller transport error ({}): {}",
                self.code, self.message
            ),
        }
    }
}

impl std::error::Error for ClientError {}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub tenant_id: evoremote_protocol::TenantId,
    pub runner_id: RunnerId,
    pub incarnation: String,
    pub runner_credential: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatView {
    pub runner_id: RunnerId,
    pub frozen: bool,
    pub requires_reconcile: bool,
    pub last_heartbeat_unix_ms: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartClaimView {
    pub intent_id: IntentId,
    pub migration_id: MigrationId,
    pub attempt_id: AttemptId,
    pub platform_instance_id: PlatformInstanceId,
    pub execution_epoch: u64,
    pub start_state: String,
    pub replayed: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AckStartView {
    pub intent_id: IntentId,
    pub start_state: String,
    pub phase: String,
    pub replayed: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchView {
    pub operation_id: OperationId,
    pub accepted: bool,
    pub disposition: String,
    pub replayed: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventAck {
    pub sequence: u64,
    pub stream_epoch: u64,
    pub accepted: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileView {
    pub reconciled: bool,
    pub frozen: bool,
    pub was_frozen: bool,
    pub authoritative_epoch: u64,
    pub attempt_id: AttemptId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseView {
    pub lease_id: String,
    pub tenant_id: TenantId,
    pub task_id: TaskId,
    pub migration_id: MigrationId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub approval_id: ApprovalId,
    pub decision_kind: String,
    #[serde(default)]
    pub grant_id: Option<String>,
    pub grant_version: u64,
    pub policy_version: u64,
    pub policy_digest: String,
    pub option_id: String,
    pub option_fingerprint: String,
    pub lease_scope: ApprovalScope,
    pub fence_token: u64,
    pub state: String,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    #[serde(default)]
    pub begun_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub settled_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub settlement: Option<String>,
    #[serde(default)]
    pub revoke_requested_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub outstanding_timeout_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub unknown_effect_review_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BarrierView {
    pub barrier_id: String,
    pub tenant_id: TenantId,
    pub task_id: TaskId,
    pub migration_id: MigrationId,
    pub attempt_id: AttemptId,
    pub triggered_by: String,
    pub fence_at_trigger: u64,
    pub state: String,
    #[serde(default)]
    pub pending_lease_ids: Vec<String>,
    pub started_at_unix_ms: u64,
    pub deadline_unix_ms: u64,
    #[serde(default)]
    pub unknown_effect_review_ids: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalCreateView {
    pub approval_id: ApprovalId,
    pub status: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub decision_kind: Option<String>,
    #[serde(default)]
    pub option_id: Option<String>,
    #[serde(default)]
    pub lease: Option<LeaseView>,
    #[serde(default)]
    pub details: Option<Value>,
    #[serde(default)]
    pub replayed: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseBeginView {
    pub lease: LeaseView,
    pub status: String,
    #[serde(default)]
    pub replayed: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseSettleView {
    pub lease: LeaseView,
    pub status: String,
    pub settlement: String,
    #[serde(default)]
    pub barriers: Vec<BarrierView>,
    #[serde(default)]
    pub drained: bool,
    #[serde(default)]
    pub revocation_pending: bool,
    #[serde(default)]
    pub replayed: bool,
}

#[derive(Clone, Debug)]
struct HttpReply {
    status: u16,
    body: Vec<u8>,
}

pub struct ControllerClient {
    addr: SocketAddr,
    runner_id: RunnerId,
    token: String,
    timeout_ms: u64,
    allow_non_loopback: bool,
}

fn ensure_loopback(addr: SocketAddr, allow_non_loopback: bool) -> Result<(), ClientError> {
    if addr.ip().is_loopback() || allow_non_loopback {
        return Ok(());
    }
    Err(ClientError {
        status: None,
        code: "non_loopback_controller_denied".to_string(),
        message: format!(
            "controller address {addr} is not loopback; v1 requires loopback or explicit opt-in"
        ),
        details: Value::Null,
        transport: false,
        authoritative_state_required: false,
    })
}

impl ControllerClient {
    pub fn new(addr: SocketAddr, runner_id: RunnerId, token: String, timeout_ms: u64) -> Self {
        Self::new_with_loopback_opt_in(addr, runner_id, token, timeout_ms, false)
    }

    pub fn new_with_loopback_opt_in(
        addr: SocketAddr,
        runner_id: RunnerId,
        token: String,
        timeout_ms: u64,
        allow_non_loopback: bool,
    ) -> Self {
        Self {
            addr,
            runner_id,
            token,
            timeout_ms,
            allow_non_loopback,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn runner_id(&self) -> &RunnerId {
        &self.runner_id
    }

    pub fn register(
        addr: SocketAddr,
        pairing_token: &str,
        runner_id: &RunnerId,
        timeout_ms: u64,
    ) -> Result<Registration, ClientError> {
        Self::register_with_loopback_opt_in(addr, pairing_token, runner_id, timeout_ms, false)
    }

    pub fn register_with_loopback_opt_in(
        addr: SocketAddr,
        pairing_token: &str,
        runner_id: &RunnerId,
        timeout_ms: u64,
        allow_non_loopback: bool,
    ) -> Result<Registration, ClientError> {
        ensure_loopback(addr, allow_non_loopback)?;
        let body = RegisterRunnerBody {
            runner_id: runner_id.clone(),
        };
        let bytes = serde_json::to_vec(&body).map_err(protocol_client_error)?;
        let reply = http_request_raw(
            addr,
            "POST",
            "/internal/runners/register",
            pairing_token,
            Some(&bytes),
            timeout_ms,
        )?;
        let value = parse_reply(reply)?;
        serde_json::from_value(value).map_err(|e| ClientError {
            status: None,
            code: "invalid_response".to_string(),
            message: format!("register response parse failed: {e}"),
            details: Value::Null,
            transport: false,
            authoritative_state_required: false,
        })
    }

    fn runner_path(&self, suffix: &str) -> String {
        format!("/internal/runners/{}/{}", self.runner_id, suffix)
    }

    fn post_internal(&self, suffix: &str, body: &impl Serialize) -> Result<Value, ClientError> {
        ensure_loopback(self.addr, self.allow_non_loopback)?;
        let bytes = serde_json::to_vec(body).map_err(protocol_client_error)?;
        let path = self.runner_path(suffix);
        let reply = http_request_raw(
            self.addr,
            "POST",
            &path,
            &self.token,
            Some(&bytes),
            self.timeout_ms,
        )?;
        parse_reply(reply)
    }

    fn decode<T: DeserializeOwned>(value: Value, what: &str) -> Result<T, ClientError> {
        serde_json::from_value(value).map_err(|e| ClientError {
            status: None,
            code: "invalid_response".to_string(),
            message: format!("{what} response parse failed: {e}"),
            details: Value::Null,
            transport: false,
            authoritative_state_required: false,
        })
    }

    pub fn heartbeat(&self, body: RunnerHeartbeatBody) -> Result<HeartbeatView, ClientError> {
        let value = self.post_internal("heartbeat", &body)?;
        Self::decode(value, "heartbeat")
    }

    pub fn claim_start(&self, body: &StartClaimBody) -> Result<StartClaimView, ClientError> {
        let value = self.post_internal("start/claim", body)?;
        Self::decode(value, "start_claim")
    }

    pub fn ack_start(&self, body: &StartAckBody) -> Result<AckStartView, ClientError> {
        let value = self.post_internal("start/ack", body)?;
        Self::decode(value, "start_ack")
    }

    pub fn dispatch(&self, body: &DispatchBody) -> Result<DispatchView, ClientError> {
        let value = self.post_internal("dispatch", body)?;
        Self::decode(value, "dispatch")
    }

    pub fn report_event(&self, body: &RunnerEventBody) -> Result<EventAck, ClientError> {
        let value = self.post_internal("events", body)?;
        Self::decode(value, "events")
    }

    pub fn report_cancel_status(&self, body: &CancelStatusBody) -> Result<Value, ClientError> {
        self.post_internal("cancel-status", body)
    }

    pub fn reconcile(&self, body: &ReconcileBody) -> Result<ReconcileView, ClientError> {
        let value = self.post_internal("reconcile", body)?;
        Self::decode(value, "reconcile")
    }

    pub fn freeze_report(&self) -> Result<Value, ClientError> {
        ensure_loopback(self.addr, self.allow_non_loopback)?;
        let path = self.runner_path("freeze-report");
        let reply = http_request_raw(self.addr, "GET", &path, &self.token, None, self.timeout_ms)?;
        parse_reply(reply)
    }

    pub fn create_approval(
        &self,
        body: &CreateApprovalBody,
    ) -> Result<ApprovalCreateView, ClientError> {
        let value = self.post_internal("approvals", body)?;
        Self::decode(value, "create_approval")
    }

    pub fn begin_lease(
        &self,
        lease_id: &str,
        body: &LeaseBeginBody,
    ) -> Result<LeaseBeginView, ClientError> {
        let encoded = encode_path_segment(lease_id);
        let value = self.post_internal(&format!("leases/{encoded}/begin"), body)?;
        Self::decode(value, "lease_begin")
    }

    pub fn settle_lease(
        &self,
        lease_id: &str,
        body: &LeaseSettleBody,
    ) -> Result<LeaseSettleView, ClientError> {
        let encoded = encode_path_segment(lease_id);
        let value = self.post_internal(&format!("leases/{encoded}/settle"), body)?;
        Self::decode(value, "lease_settle")
    }

    pub fn dispatch_body(
        &self,
        task_id: TaskId,
        attempt_id: AttemptId,
        platform_instance_id: PlatformInstanceId,
        execution_epoch: u64,
        operation_id: OperationId,
        class: SideEffectClass,
    ) -> DispatchBody {
        DispatchBody {
            task_id,
            attempt_id,
            platform_instance_id,
            execution_epoch,
            operation_id,
            class,
        }
    }
}

fn encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

fn protocol_client_error(err: serde_json::Error) -> ClientError {
    ClientError {
        status: None,
        code: "protocol_serialize_error".to_string(),
        message: err.to_string(),
        details: Value::Null,
        transport: false,
        authoritative_state_required: false,
    }
}

fn parse_reply(reply: HttpReply) -> Result<Value, ClientError> {
    if (200..300).contains(&reply.status) {
        if reply.body.is_empty() {
            return Ok(Value::Null);
        }
        return serde_json::from_slice(&reply.body).map_err(|e| ClientError {
            status: Some(reply.status),
            code: "invalid_response".to_string(),
            message: format!("controller response is not valid json: {e}"),
            details: Value::Null,
            transport: false,
            authoritative_state_required: false,
        });
    }
    let parsed: Value = serde_json::from_slice(&reply.body).unwrap_or(Value::Null);
    let code = parsed
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("http_error")
        .to_string();
    let message = parsed
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| {
            String::from_utf8_lossy(&reply.body)
                .chars()
                .take(512)
                .collect::<String>()
        });
    let details = parsed.get("details").cloned().unwrap_or(Value::Null);
    let authoritative_state_required = parsed
        .get("authoritative_state_required")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Err(ClientError {
        status: Some(reply.status),
        code,
        message,
        details,
        transport: false,
        authoritative_state_required,
    })
}

fn transport_error(message: String) -> ClientError {
    ClientError {
        status: None,
        code: "controller_unreachable".to_string(),
        message,
        details: Value::Null,
        transport: true,
        authoritative_state_required: false,
    }
}

fn http_request_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    body: Option<&[u8]>,
    timeout_ms: u64,
) -> Result<HttpReply, ClientError> {
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| transport_error(format!("connect {addr} failed: {e}")))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_nodelay(true);
    let payload = body.unwrap_or(&[]);
    let mut request = String::new();
    request.push_str(&format!("{method} {path} HTTP/1.1\r\n"));
    request.push_str(&format!("Host: {addr}\r\n"));
    request.push_str("Connection: close\r\n");
    request.push_str("Accept: application/json\r\n");
    request.push_str("Content-Type: application/json\r\n");
    if !token.is_empty() {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if body.is_some() {
        request.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.write_all(payload))
        .and_then(|_| stream.flush())
        .map_err(|e| transport_error(format!("write {addr}{path} failed: {e}")))?;
    let mut raw = Vec::new();
    let max_response = 16 * 1024 * 1024;
    {
        let mut limited = (&mut stream).take((max_response + 1) as u64);
        limited
            .read_to_end(&mut raw)
            .map_err(|e| transport_error(format!("read {addr}{path} failed: {e}")))?;
    }
    if raw.len() > max_response {
        return Err(ClientError {
            status: None,
            code: "response_too_large".to_string(),
            message: "controller response exceeded 16MB".to_string(),
            details: Value::Null,
            transport: false,
            authoritative_state_required: false,
        });
    }
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            transport_error("malformed http response: no header terminator".to_string())
        })?;
    let header_text = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    let _version = parts.next();
    let status = parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| transport_error(format!("malformed status line: {status_line}")))?;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            }
        }
    }
    let body_start = header_end + 4;
    let body = if let Some(length) = content_length {
        let available = raw.len().saturating_sub(body_start);
        let take = length.min(available);
        raw[body_start..body_start + take].to_vec()
    } else {
        raw[body_start..].to_vec()
    };
    Ok(HttpReply { status, body })
}
