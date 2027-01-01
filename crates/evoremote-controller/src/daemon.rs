//! Minimal std-only HTTP/1.1 daemon exposing the E2 controller surface.
//!
//! No generic migration phase-transition route exists. The route table below
//! is the complete external and internal command surface; every mutation is a
//! named operation with evidence checks and persisted idempotency.

use crate::execution::{Authority, Clock, ProtocolError, UPLOAD_CHUNK_SIZE};
use crate::production::{ChecklistError, ProductionChecklist, ProductionPolicy};
use crate::registry;
use evoremote_protocol::e2::*;
use evoremote_protocol::{
    ApprovalId, ControlRequest, DeviceId, ExecutionId, MigrationId, RunnerId, TaskId, TenantId,
    UserId, WireError,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_REQUEST_BYTES: usize = 1024 * 1024;

pub const EXTERNAL_ROUTES: &[&str] = &[
    "GET /v1/capabilities",
    "GET /v1/observability",
    "GET /v1/alerts",
    "POST /v1/alerts/{id}/ack",
    "POST /v1/migrations",
    "GET /v1/migrations/{id}",
    "POST /v1/migrations/{id}/uploads",
    "PUT /v1/migrations/{id}/uploads/{upload}/chunks/{index}",
    "POST /v1/migrations/{id}/uploads/{upload}/complete",
    "POST /v1/migrations/{id}/validate",
    "POST /v1/migrations/{id}/source-release",
    "POST /v1/migrations/{id}/commit",
    "POST /v1/migrations/{id}/abort",
    "POST /v1/migrations/{id}/grant",
    "POST /v1/migrations/{id}/grant/revoke",
    "POST /v1/migrations/{id}/grant/tighten",
    "GET /v1/tasks/{id}",
    "GET /v1/tasks/{id}/events",
    "POST /v1/tasks/{id}/messages",
    "POST /v1/tasks/{id}/cancel",
    "GET /v1/tasks/{id}/approvals",
    "POST /v1/tasks/{id}/approvals/batch-answer",
    "POST /v1/tasks/{id}/approvals/{approval}/answer",
    "GET /v1/tasks/{id}/attempts/{attempt}/barrier",
    "POST /v1/tasks/{id}/lease-timeout-sweep",
    "POST /v1/tasks/{id}/reverse-migrations",
    "POST /v1/control-sessions",
    "POST /v1/control-sessions/{id}/close",
    "GET /v1/audit",
];

pub const INTERNAL_RUNNER_ROUTES: &[&str] = &[
    "POST /internal/runners/register",
    "POST /internal/runners/{id}/heartbeat",
    "POST /internal/runners/{id}/start/claim",
    "POST /internal/runners/{id}/start/ack",
    "POST /internal/runners/{id}/dispatch",
    "POST /internal/runners/{id}/reconcile",
    "POST /internal/runners/{id}/events",
    "POST /internal/runners/{id}/cancel-status",
    "POST /internal/runners/{id}/approvals",
    "POST /internal/runners/{id}/leases/{lease}/begin",
    "POST /internal/runners/{id}/leases/{lease}/settle",
    "GET /internal/runners/{id}/freeze-report",
    "POST /internal/runners/{id}/source-unfreeze",
];

pub const ADMIN_ROUTES: &[&str] = &[
    "GET /admin/v1/policy-ceilings",
    "POST /admin/v1/policy-ceilings",
    "GET /admin/v1/alerts",
    "POST /admin/v1/retention/cleanup",
];

pub struct DaemonConfig {
    pub bind: SocketAddr,
    pub data_path: PathBuf,
    pub allow_non_loopback: bool,
    device_tokens: Vec<(String, DevicePrincipal)>,
    pairing_tokens: Vec<(String, TenantId)>,
    admin_tokens: Vec<String>,
    egress_profiles: Vec<(String, String, String, bool)>,
    clock: Option<Clock>,
    production: ProductionPolicy,
    numeric_cap_mode: crate::approval::NumericCapMode,
    failure_audit_config: crate::execution::FailureAuditConfig,
}

impl DaemonConfig {
    pub fn new(bind: SocketAddr, data_path: impl Into<PathBuf>) -> Self {
        Self {
            bind,
            data_path: data_path.into(),
            allow_non_loopback: false,
            device_tokens: Vec::new(),
            pairing_tokens: Vec::new(),
            admin_tokens: Vec::new(),
            egress_profiles: Vec::new(),
            clock: None,
            production: ProductionPolicy::default(),
            numeric_cap_mode: crate::approval::NumericCapMode::StrictReject,
            failure_audit_config: crate::execution::FailureAuditConfig::default(),
        }
    }

    pub fn from_production_checklist(
        checklist: &ProductionChecklist,
    ) -> Result<Self, ChecklistError> {
        let validated = checklist.validate()?;
        let mut config = Self::new(validated.bind, validated.data_dir.join("authority.json"));
        config.allow_non_loopback = !validated.bind.ip().is_loopback();
        config.production = validated.policy;
        Ok(config)
    }

    pub fn with_production_policy(
        mut self,
        policy: ProductionPolicy,
    ) -> Result<Self, ChecklistError> {
        policy.validate()?;
        self.production = policy;
        Ok(self)
    }

    pub fn loopback(data_path: impl Into<PathBuf>) -> Self {
        Self::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            data_path,
        )
    }

    pub fn add_device_token(
        &mut self,
        token: impl Into<String>,
        tenant_id: TenantId,
        device_id: DeviceId,
        subject: UserId,
    ) {
        self.device_tokens.push((
            token.into(),
            DevicePrincipal {
                tenant_id,
                device_id,
                subject,
            },
        ));
    }

    pub fn add_pairing_token(&mut self, token: impl Into<String>, tenant_id: TenantId) {
        self.pairing_tokens.push((token.into(), tenant_id));
    }

    pub fn add_admin_token(&mut self, token: impl Into<String>) {
        self.admin_tokens.push(token.into());
    }

    pub fn with_numeric_cap_mode(mut self, mode: crate::approval::NumericCapMode) -> Self {
        self.numeric_cap_mode = mode;
        self
    }

    pub fn with_failure_audit_config(
        mut self,
        config: crate::execution::FailureAuditConfig,
    ) -> Result<Self, ProtocolError> {
        config.validate()?;
        self.failure_audit_config = config;
        Ok(self)
    }

    pub fn add_egress_profile(
        &mut self,
        profile_id: impl Into<String>,
        policy_digest: impl Into<String>,
        adapter: impl Into<String>,
        lease_begin_supported: bool,
    ) {
        self.egress_profiles.push((
            profile_id.into(),
            policy_digest.into(),
            adapter.into(),
            lease_begin_supported,
        ));
    }

    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = Some(clock);
        self
    }

    pub fn allow_non_loopback(mut self) -> Self {
        self.allow_non_loopback = true;
        self
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub enum DaemonError {
    NonLoopbackBindDenied,
    Bind(String),
    Authority(String),
}

impl std::fmt::Display for DaemonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonLoopbackBindDenied => {
                write!(f, "refusing non-loopback bind without explicit opt-in")
            }
            Self::Bind(message) => write!(f, "bind failed: {message}"),
            Self::Authority(message) => write!(f, "authority open failed: {message}"),
        }
    }
}

impl std::error::Error for DaemonError {}

struct DeviceCredential {
    token_hash: String,
    principal: DevicePrincipal,
}

struct PairingCredential {
    token_hash: String,
    tenant_id: TenantId,
}

struct AdminCredential {
    token_hash: String,
}

struct AppState {
    authority: Mutex<Authority>,
    devices: Vec<DeviceCredential>,
    pairings: Vec<PairingCredential>,
    admins: Vec<AdminCredential>,
    started_at_unix_ms: u64,
}

pub struct RunningDaemon {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RunningDaemon {
    pub fn start(config: DaemonConfig) -> Result<Self, DaemonError> {
        if !config.bind.ip().is_loopback() && !config.allow_non_loopback {
            return Err(DaemonError::NonLoopbackBindDenied);
        }
        let mut authority = match config.clock {
            Some(clock) => Authority::open_with_clock(config.data_path, clock),
            None => Authority::open(config.data_path),
        }
        .map_err(|error| DaemonError::Authority(error.to_string()))?;
        authority
            .set_production_policy(config.production)
            .map_err(|error| DaemonError::Authority(error.to_string()))?;
        authority.set_numeric_cap_mode(config.numeric_cap_mode);
        authority
            .set_failure_audit_config(config.failure_audit_config)
            .map_err(|error| DaemonError::Authority(error.to_string()))?;
        for (profile_id, digest, adapter, supported) in &config.egress_profiles {
            authority.register_egress_profile(profile_id, digest, adapter, *supported);
        }
        let started_at_unix_ms = authority.now();
        let devices = config
            .device_tokens
            .into_iter()
            .map(|(token, principal)| DeviceCredential {
                token_hash: crate::session_portability::sha256_hex(token.as_bytes()),
                principal,
            })
            .collect();
        let pairings = config
            .pairing_tokens
            .into_iter()
            .map(|(token, tenant_id)| PairingCredential {
                token_hash: crate::session_portability::sha256_hex(token.as_bytes()),
                tenant_id,
            })
            .collect();
        let admins = config
            .admin_tokens
            .into_iter()
            .map(|token| AdminCredential {
                token_hash: crate::session_portability::sha256_hex(token.as_bytes()),
            })
            .collect();
        let state = Arc::new(AppState {
            authority: Mutex::new(authority),
            devices,
            pairings,
            admins,
            started_at_unix_ms,
        });
        let listener = TcpListener::bind(config.bind).map_err(|error| DaemonError::Bind(error.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| DaemonError::Bind(error.to_string()))?;
        let addr = listener
            .local_addr()
            .map_err(|error| DaemonError::Bind(error.to_string()))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_for_thread = stop.clone();
        let handle = thread::Builder::new()
            .name("evoremote-daemon".into())
            .spawn(move || {
                while !stop_for_thread.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            // BSD/macOS accepted sockets inherit the nonblocking
                            // listener flag; clear it before blocking HTTP reads.
                            if stream.set_nonblocking(false).is_err() {
                                continue;
                            }
                            let state = state.clone();
                            let _ = thread::Builder::new()
                                .name("evoremote-http".into())
                                .spawn(move || handle_connection(stream, state));
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(3));
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|error| DaemonError::Bind(error.to_string()))?;
        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct HttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    content_type: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, value: &Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            headers: Vec::new(),
            body: serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    fn from_error(error: ProtocolError) -> Self {
        let value = json!({
            "code": error.code,
            "message": error.message,
            "operation_id": Value::Null,
            "authoritative_state_required": error.authoritative_state_required,
            "details": error.details,
            "status": error.status,
        });
        Self::json(error.status, &value)
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        423 => "Locked",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn handle_connection(mut stream: TcpStream, state: Arc<AppState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let response = match read_request(&mut stream) {
        Ok(request) => route(&state, &request),
        Err(error) => HttpResponse::from_error(error),
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n{}\r\n",
        response.status,
        status_reason(response.status),
        response.content_type,
        response.body.len(),
        response
            .headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}\r\n"))
            .collect::<String>(),
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&response.body);
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, ProtocolError> {
    let mut buffer = Vec::with_capacity(4096);
    let mut scratch = [0u8; 4096];
    let header_end = loop {
        if let Some(position) = buffer
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            break position;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(ProtocolError::new(
                "request_too_large",
                413,
                "request headers exceed limit",
                false,
                json!({}),
            ));
        }
        let read = stream
            .read(&mut scratch)
            .map_err(|error| ProtocolError::bad_request(format!("read failed: {error}")))?;
        if read == 0 {
            return Err(ProtocolError::bad_request("connection closed before headers"));
        }
        buffer.extend_from_slice(&scratch[..read]);
    };
    let header_text = String::from_utf8(buffer[..header_end].to_vec())
        .map_err(|_| ProtocolError::bad_request("headers are not UTF-8"))?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| ProtocolError::bad_request("missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| ProtocolError::bad_request("missing method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| ProtocolError::bad_request("missing target"))?
        .to_owned();
    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(ProtocolError::bad_request("malformed header"));
        };
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
    }
    if headers.contains_key("transfer-encoding") {
        return Err(ProtocolError::bad_request(
            "transfer-encoding is not supported; send Content-Length",
        ));
    }
    let content_length = match headers.get("content-length") {
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| ProtocolError::bad_request("invalid Content-Length"))?,
        None => 0,
    };
    if content_length > MAX_REQUEST_BYTES {
        return Err(ProtocolError::new(
            "request_too_large",
            413,
            format!("request body exceeds {MAX_REQUEST_BYTES} bytes"),
            false,
            json!({}),
        ));
    }
    let mut body = buffer[header_end + 4..].to_vec();
    while body.len() < content_length {
        let read = stream
            .read(&mut scratch)
            .map_err(|error| ProtocolError::bad_request(format!("read body failed: {error}")))?;
        if read == 0 {
            return Err(ProtocolError::bad_request("connection closed before body"));
        }
        body.extend_from_slice(&scratch[..read]);
    }
    body.truncate(content_length);
    Ok(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn route(state: &AppState, request: &HttpRequest) -> HttpResponse {
    match route_inner(state, request) {
        Ok(response) => response,
        Err(error) => HttpResponse::from_error(error),
    }
}

fn bearer_token(headers: &HashMap<String, String>) -> Option<String> {
    let value = headers.get("authorization")?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))?;
    Some(token.to_owned())
}

fn hash_presented(token: &str) -> String {
    crate::session_portability::sha256_hex(token.as_bytes())
}

fn authenticate_device(
    headers: &HashMap<String, String>,
    devices: &[DeviceCredential],
) -> Result<DevicePrincipal, ProtocolError> {
    let token = bearer_token(headers).ok_or_else(|| {
        ProtocolError::unauthenticated("missing bearer credential")
    })?;
    let hash = hash_presented(&token);
    devices
        .iter()
        .find(|entry| entry.token_hash == hash)
        .map(|entry| entry.principal.clone())
        .ok_or_else(|| ProtocolError::unauthenticated("unknown device credential"))
}

fn authenticate_pairing(
    headers: &HashMap<String, String>,
    pairings: &[PairingCredential],
) -> Result<TenantId, ProtocolError> {
    let token = bearer_token(headers).ok_or_else(|| {
        ProtocolError::unauthenticated("missing bearer credential")
    })?;
    let hash = hash_presented(&token);
    pairings
        .iter()
        .find(|entry| entry.token_hash == hash)
        .map(|entry| entry.tenant_id.clone())
        .ok_or_else(|| ProtocolError::unauthenticated("unknown pairing credential"))
}

fn parse_id<T: TryFrom<String, Error = WireError>>(raw: &str) -> Result<T, ProtocolError> {
    let decoded = percent_decode(raw)?;
    T::try_from(decoded).map_err(|error| {
        ProtocolError::new(
            "invalid_id",
            400,
            format!("invalid path identifier: {error}"),
            false,
            json!({}),
        )
    })
}

fn percent_decode(raw: &str) -> Result<String, ProtocolError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(ProtocolError::bad_request("truncated percent escape"));
            }
            let high = (bytes[index + 1] as char).to_digit(16);
            let low = (bytes[index + 2] as char).to_digit(16);
            match (high, low) {
                (Some(high), Some(low)) => out.push(((high << 4) | low) as u8),
                _ => return Err(ProtocolError::bad_request("invalid percent escape")),
            }
            index += 3;
        } else {
            if bytes[index] == b'+' {
                out.push(b'+');
            } else {
                out.push(bytes[index]);
            }
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ProtocolError::bad_request("path is not UTF-8"))
}

fn parse_control<T: DeserializeOwned>(
    body: &[u8],
) -> Result<ControlRequest<T>, ProtocolError> {
    serde_json::from_slice(body).map_err(|error| {
        ProtocolError::new(
            "bad_request",
            400,
            format!("invalid control request: {error}"),
            false,
            json!({}),
        )
    })
}

fn parse_internal<T: DeserializeOwned>(body: &[u8]) -> Result<T, ProtocolError> {
    serde_json::from_slice(body).map_err(|error| {
        ProtocolError::new(
            "bad_request",
            400,
            format!("invalid internal request: {error}"),
            false,
            json!({}),
        )
    })
}

fn check_any_migration_scope<T>(
    envelope: &ControlRequest<T>,
    migration_id: &MigrationId,
) -> Result<(), ProtocolError> {
    if let Some(scope) = &envelope.migration_id {
        if scope != migration_id {
            return Err(ProtocolError::new(
                "scope_mismatch",
                400,
                "envelope migration_id differs from path",
                false,
                json!({}),
            ));
        }
    }
    Ok(())
}

fn check_any_task_scope<T>(
    envelope: &ControlRequest<T>,
    task_id: &TaskId,
) -> Result<(), ProtocolError> {
    if let Some(scope) = &envelope.task_id {
        if scope != task_id {
            return Err(ProtocolError::new(
                "scope_mismatch",
                400,
                "envelope task_id differs from path",
                false,
                json!({}),
            ));
        }
    }
    Ok(())
}

fn query_params(target: &str) -> HashMap<String, String> {
    let Some((_, query)) = target.split_once('?') else {
        return HashMap::new();
    };
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            Some((key.to_owned(), value.to_owned()))
        })
        .collect()
}

/// Single 401 message for every caller that fails operator admin
/// authentication. Whether admin tokens are configured, whether a bearer
/// credential was presented at all, and whether the presented one is known
/// are deliberately indistinguishable to the caller (no configuration-state
/// oracle; r2 Minor-R2-10 closed the missing-header case).
const ADMIN_AUTH_DENIED: &str = "unknown operator admin credential";

fn authenticate_admin(
    headers: &HashMap<String, String>,
    admins: &[AdminCredential],
) -> Result<(), ProtocolError> {
    let denied = || ProtocolError::unauthenticated(ADMIN_AUTH_DENIED);
    let token = bearer_token(headers).ok_or_else(denied)?;
    if admins.is_empty() {
        return Err(denied());
    }
    let hash = hash_presented(&token);
    if admins.iter().any(|entry| entry.token_hash == hash) {
        Ok(())
    } else {
        Err(denied())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminRegisterCeilingBody {
    tenant_id: String,
    scope: Value,
    ceiling_id: Value,
    #[serde(default)]
    note: Option<Value>,
    policy: Value,
}

fn parse_admin_ceiling_scope(raw: Value) -> Result<crate::approval::CeilingScope, ProtocolError> {
    match raw {
        Value::String(s) if s == "tenant" => Ok(crate::approval::CeilingScope::Tenant),
        Value::Object(map) if map.len() == 1 => {
            if let Some(Value::String(task_raw)) = map.get("task") {
                let task_id = TaskId::try_from(task_raw.clone()).map_err(|e| {
                    ProtocolError::new(
                        "invalid_id",
                        400,
                        format!("invalid task_id: {e}"),
                        false,
                        json!({}),
                    )
                })?;
                Ok(crate::approval::CeilingScope::Task(task_id))
            } else {
                Err(ProtocolError::new(
                    "invalid_request",
                    400,
                    "scope must be \"tenant\" or {\"task\": \"<task_id>\"}",
                    false,
                    json!({}),
                ))
            }
        }
        _ => Err(ProtocolError::new(
            "invalid_request",
            400,
            "scope must be \"tenant\" or {\"task\": \"<task_id>\"}",
            false,
            json!({}),
        )),
    }
}

fn validate_admin_ceiling_id(value: &str) -> Result<(), ProtocolError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ProtocolError::new(
            "invalid_ceiling_id",
            400,
            "ceiling_id must be 1..=128 normalized bytes of [A-Za-z0-9._-]",
            false,
            json!({}),
        ));
    }
    Ok(())
}

fn parse_admin_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, ProtocolError> {
    let invalid = |detail: String| {
        ProtocolError::new(
            "invalid_request",
            400,
            format!("invalid admin JSON payload: {detail}"),
            false,
            json!({}),
        )
    };
    if body.len() > MAX_REQUEST_BYTES {
        return Err(ProtocolError::new(
            "request_too_large",
            413,
            "request body exceeds limit",
            false,
            json!({}),
        ));
    }
    // Strict parse first: duplicate object keys are rejected at EVERY nesting
    // depth, including inside free-form `Value` fields (`policy`, `scope`,
    // `note`). serde_json's default last-wins collapse would otherwise let
    // `{"max_ttl_seconds":100,"max_ttl_seconds":900}` register ttl=900 (r2
    // Minor-R2-5) and contradicts the strict wire-type parsing used for task
    // packages (AGENTS.md rule 15). The typed pass then applies
    // `deny_unknown_fields` / field-type checks to the duplicate-free tree.
    let value = crate::approval::parse_strict_value(body)
        .map_err(|error| invalid(error.message))?;
    serde_json::from_value::<T>(value).map_err(|error| invalid(error.to_string()))
}

fn route_inner(state: &AppState, request: &HttpRequest) -> Result<HttpResponse, ProtocolError> {
    let (path, query) = request
        .target
        .split_once('?')
        .map_or((request.target.as_str(), ""), |(path, query)| (path, query));
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    let method = request.method.as_str();

    // ---- operator admin routes (never callable with device/pairing tokens)
    if segments.first() == Some(&"admin") {
        authenticate_admin(&request.headers, &state.admins)?;
        if method == "GET" && segments == ["admin", "v1", "policy-ceilings"] {
            let tenant_filter = query
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .find(|(k, _)| *k == "tenant_id")
                .map(|(_, v)| parse_id::<TenantId>(v))
                .transpose()?;
            let guard = state.authority.lock().unwrap();
            let value = guard.list_policy_ceilings(tenant_filter.as_ref());
            return Ok(HttpResponse::json(200, &value));
        }
        if method == "POST" && segments == ["admin", "v1", "policy-ceilings"] {
            let body: AdminRegisterCeilingBody = parse_admin_json(&request.body)?;
            let tenant_id = TenantId::try_from(body.tenant_id).map_err(|e| {
                ProtocolError::new("invalid_id", 400, format!("invalid tenant_id: {e}"), false, json!({}))
            })?;
            // Every HTTP-layer rejection below is made durable BEFORE it is
            // returned. `audit_policy_ceiling_rejection` fails with 503 when
            // the audit cannot be persisted (or while `blocked`), and that 503
            // replaces the 4xx: an operator must not be told "400 rejected"
            // when the controller could not record the rejection and latched
            // `blocked` (r2 Minor-R2-3).
            let audited = |task_id: Option<&TaskId>, err: &ProtocolError| -> Result<(), ProtocolError> {
                let mut guard = state.authority.lock().unwrap();
                guard.audit_policy_ceiling_rejection(&tenant_id, task_id, err)
            };
            let ceiling_id = match body.ceiling_id {
                Value::String(s) => match validate_admin_ceiling_id(&s) {
                    Ok(()) => s,
                    Err(err) => {
                        audited(None, &err)?;
                        return Err(err);
                    }
                },
                _ => {
                    let err = ProtocolError::new(
                        "invalid_ceiling_id",
                        400,
                        "ceiling_id must be a string",
                        false,
                        json!({}),
                    );
                    audited(None, &err)?;
                    return Err(err);
                }
            };
            let note = match body.note {
                None => String::new(),
                Some(Value::String(s)) if s.len() <= 512 => s,
                Some(Value::String(_)) => {
                    let err = ProtocolError::new(
                        "invalid_note",
                        400,
                        "note must be <=512 bytes",
                        false,
                        json!({}),
                    );
                    audited(None, &err)?;
                    return Err(err);
                }
                Some(_) => {
                    let err = ProtocolError::new(
                        "invalid_note",
                        400,
                        "note must be a string",
                        false,
                        json!({}),
                    );
                    audited(None, &err)?;
                    return Err(err);
                }
            };
            let scope = match parse_admin_ceiling_scope(body.scope) {
                Ok(s) => s,
                Err(err) => {
                    audited(None, &err)?;
                    return Err(err);
                }
            };
            let task_ref = match &scope {
                crate::approval::CeilingScope::Tenant => None,
                crate::approval::CeilingScope::Task(t) => Some(t),
            };
            let policy_bytes = match serde_json::to_vec(&body.policy) {
                Ok(b) => b,
                Err(e) => {
                    let err = ProtocolError::new(
                        "invalid_policy",
                        400,
                        format!("policy encode failed: {e}"),
                        false,
                        json!({}),
                    );
                    audited(task_ref, &err)?;
                    return Err(err);
                }
            };
            let policy = match crate::approval::parse_bounded_policy(&policy_bytes) {
                Ok(p) => p,
                Err(e) => {
                    let err = ProtocolError::new(
                        e.detail,
                        422,
                        e.message,
                        false,
                        json!({"policy_error": e.code}),
                    );
                    audited(task_ref, &err)?;
                    return Err(err);
                }
            };
            let mut guard = state.authority.lock().unwrap();
            let value = guard.register_policy_ceiling(
                &tenant_id,
                scope,
                policy,
                &ceiling_id,
                note,
            )?;
            return Ok(HttpResponse::json(200, &value));
        }
        if method == "GET" && segments == ["admin", "v1", "alerts"] {
            let guard = state.authority.lock().unwrap();
            let value = guard.list_all_alerts_operator();
            return Ok(HttpResponse::json(200, &value));
        }
        if method == "POST" && segments == ["admin", "v1", "retention", "cleanup"] {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct AdminRetentionCleanupBody {
                #[serde(default)]
                tenant_id: Option<String>,
                config: crate::production::RetentionGovernanceConfig,
            }
            let body: AdminRetentionCleanupBody = parse_admin_json(&request.body)?;
            let tenant_scope = body
                .tenant_id
                .map(|raw| {
                    TenantId::try_from(raw).map_err(|e| {
                        ProtocolError::new(
                            "invalid_id",
                            400,
                            format!("invalid tenant_id: {e}"),
                            false,
                            json!({}),
                        )
                    })
                })
                .transpose()?;
            let mut guard = state.authority.lock().unwrap();
            let now = guard.now();
            let value = guard.run_retention_cleanup(
                &body.config,
                tenant_scope.as_ref(),
                "operator:admin",
                now,
            )?;
            return Ok(HttpResponse::json(200, &value));
        }
        return Err(ProtocolError::not_found("route_not_found", "unknown admin route"));
    }

    // ---- capabilities -------------------------------------------------
    if method == "GET" && segments == ["v1", "capabilities"] {
        let device = authenticate_device(&request.headers, &state.devices)?;
        let guard = state.authority.lock().unwrap();
        let value = json!({
            "protocol_version": 1,
            "package_schema_version": PACKAGE_SCHEMA_VERSION,
            "tenant_id": device.tenant_id,
            "incarnation": guard.incarnation(),
            "routes": EXTERNAL_ROUTES,
            "internal_runner_routes": INTERNAL_RUNNER_ROUTES,
            "generic_phase_transition_exposed": false,
            "package_categories": category_rules(),
            "host_invoke_registry": registry::views(),
            "credential_ttl_ms": CREDENTIAL_TTL_MS,
            "recovery_credential_ttl_ms": RECOVERY_CREDENTIAL_TTL_MS,
            "freeze_lease_ms": FREEZE_LEASE_MS,
            "chunk_size_bytes": UPLOAD_CHUNK_SIZE,
            "started_at_unix_ms": state.started_at_unix_ms,
        });
        return Ok(HttpResponse::json(200, &value));
    }

    // ---- observability -----------------------------------------------
    if method == "GET" && segments == ["v1", "observability"] {
        let device = authenticate_device(&request.headers, &state.devices)?;
        let guard = state.authority.lock().unwrap();
        let value = guard.observability(&device);
        return Ok(HttpResponse::json(200, &value));
    }

    // ---- persistence failure alerts -----------------------------------
    if method == "GET" && segments == ["v1", "alerts"] {
        let device = authenticate_device(&request.headers, &state.devices)?;
        let guard = state.authority.lock().unwrap();
        let value = guard.list_alerts(&device)?;
        return Ok(HttpResponse::json(200, &value));
    }
    if method == "POST" && segments.len() == 4 && segments[0] == "v1" && segments[1] == "alerts" && segments[3] == "ack" {
        let device = authenticate_device(&request.headers, &state.devices)?;
        let _envelope: ControlRequest<evoremote_protocol::e2::AcknowledgeAlertBody> =
            parse_control(&request.body)?;
        let mut guard = state.authority.lock().unwrap();
        let value = guard.acknowledge_alert(&device, segments[2])?;
        return Ok(HttpResponse::json(200, &value));
    }

    // ---- audit --------------------------------------------------------
    if method == "GET" && segments == ["v1", "audit"] {
        let device = authenticate_device(&request.headers, &state.devices)?;
        let guard = state.authority.lock().unwrap();
        let value = json!({"audit": guard.audit_events(&device)});
        return Ok(HttpResponse::json(200, &value));
    }

    // ---- migrations create / get -------------------------------------
    if method == "POST" && segments == ["v1", "migrations"] {
        let device = authenticate_device(&request.headers, &state.devices)?;
        let envelope: ControlRequest<CreateMigrationBody> = parse_control(&request.body)?;
        let body = envelope.body.clone();
        if envelope.task_id.as_ref().is_some_and(|v| v != &body.task_id)
            || envelope
                .migration_id
                .as_ref()
                .is_some_and(|v| v != &body.migration_id)
            || envelope
                .execution_id
                .as_ref()
                .is_some_and(|v| v != &body.execution_id)
        {
            return Err(ProtocolError::new(
                "scope_mismatch",
                400,
                "envelope identity differs from body identity",
                false,
                json!({}),
            ));
        }
        let mut guard = state.authority.lock().unwrap();
        let value = guard.create_migration(
            &device,
            envelope.idempotency_key.as_ref(),
            body,
        )?;
        return Ok(HttpResponse::json(200, &value));
    }

    if segments.len() == 3 && segments[0] == "v1" && segments[1] == "migrations" {
        let migration_id: MigrationId = parse_id(segments[2])?;
        if method == "GET" {
            let device = authenticate_device(&request.headers, &state.devices)?;
            let guard = state.authority.lock().unwrap();
            let value = guard.get_migration(&device, &migration_id)?;
            return Ok(HttpResponse::json(200, &value));
        }
    }

    if segments.len() >= 4 && segments[0] == "v1" && segments[1] == "migrations" {
        let migration_id: MigrationId = parse_id(segments[2])?;
        match (method, &segments[3..]) {
            ("POST", ["uploads"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let envelope: ControlRequest<CreateUploadBody> = parse_control(&request.body)?;
                check_any_migration_scope(&envelope, &migration_id)?;
                let mut guard = state.authority.lock().unwrap();
                let value = guard.create_upload(&device, &migration_id, envelope.body)?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("PUT", ["uploads", upload, "chunks", index]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let upload_id: evoremote_protocol::UploadId = parse_id(upload)?;
                let chunk_index = index.parse::<u64>().map_err(|_| {
                    ProtocolError::bad_request("chunk index must be an unsigned integer")
                })?;
                let claimed = request
                    .headers
                    .get("x-chunk-sha256")
                    .map(String::as_str);
                let mut guard = state.authority.lock().unwrap();
                let value = guard.put_chunk(
                    &device,
                    &migration_id,
                    &upload_id,
                    chunk_index,
                    &request.body,
                    claimed,
                )?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("POST", ["uploads", upload, "complete"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let upload_id: evoremote_protocol::UploadId = parse_id(upload)?;
                let envelope: ControlRequest<CompleteUploadBody> = parse_control(&request.body)?;
                check_any_migration_scope(&envelope, &migration_id)?;
                let mut guard = state.authority.lock().unwrap();
                let value = guard.complete_upload(&device, &migration_id, &upload_id)?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("POST", ["validate"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let envelope: ControlRequest<ValidateBody> = parse_control(&request.body)?;
                check_any_migration_scope(&envelope, &migration_id)?;
                let mut guard = state.authority.lock().unwrap();
                let value = guard.validate(&device, &migration_id)?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("POST", ["source-release"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let envelope: ControlRequest<SourceReleaseBody> = parse_control(&request.body)?;
                check_any_migration_scope(&envelope, &migration_id)?;
                let mut guard = state.authority.lock().unwrap();
                let value = guard.source_release(
                    &device,
                    &migration_id,
                    envelope.idempotency_key.as_ref(),
                    envelope.body,
                )?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("POST", ["commit"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let envelope: ControlRequest<CommitBody> = parse_control(&request.body)?;
                check_any_migration_scope(&envelope, &migration_id)?;
                let mut guard = state.authority.lock().unwrap();
                let value = guard.commit(
                    &device,
                    &migration_id,
                    envelope.idempotency_key.as_ref(),
                    envelope.execution_epoch,
                    envelope.body,
                )?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("POST", ["abort"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let envelope: ControlRequest<AbortBody> = parse_control(&request.body)?;
                check_any_migration_scope(&envelope, &migration_id)?;
                let mut guard = state.authority.lock().unwrap();
                let value = guard.abort(
                    &device,
                    &migration_id,
                    envelope.idempotency_key.as_ref(),
                )?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("POST", ["grant"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let envelope: ControlRequest<GrantIssueBody> = parse_control(&request.body)?;
                check_any_migration_scope(&envelope, &migration_id)?;
                let mut guard = state.authority.lock().unwrap();
                let value = guard.issue_grant(
                    &device,
                    &migration_id,
                    envelope.idempotency_key.as_ref(),
                    envelope.body,
                )?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("POST", ["grant", "revoke"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let envelope: ControlRequest<GrantRevokeBody> = parse_control(&request.body)?;
                check_any_migration_scope(&envelope, &migration_id)?;
                let mut guard = state.authority.lock().unwrap();
                let value = guard.revoke_grant(
                    &device,
                    &migration_id,
                    envelope.idempotency_key.as_ref(),
                    envelope.body,
                )?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("POST", ["grant", "tighten"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let envelope: ControlRequest<GrantTightenBody> = parse_control(&request.body)?;
                check_any_migration_scope(&envelope, &migration_id)?;
                let mut guard = state.authority.lock().unwrap();
                let value = guard.tighten_grant_policy(
                    &device,
                    &migration_id,
                    envelope.idempotency_key.as_ref(),
                    envelope.body,
                )?;
                return Ok(HttpResponse::json(200, &value));
            }
            _ => {}
        }
    }
    // Reject any generic transition route explicitly (no such named operation).
    if segments.len() >= 4
        && segments[0] == "v1"
        && segments[1] == "migrations"
        && matches!(
            segments[3],
            "transition" | "phase" | "state" | "set-phase"
        )
    {
        return Err(ProtocolError::not_found(
            "route_not_found",
            "generic phase transition is not part of the command surface",
        ));
    }

    // ---- tasks --------------------------------------------------------
    if segments.len() >= 3 && segments[0] == "v1" && segments[1] == "tasks" {
        let task_id: TaskId = parse_id(segments[2])?;
        match (method, &segments[3..]) {
            ("GET", []) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let guard = state.authority.lock().unwrap();
                let value = guard.get_task(&device, &task_id)?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("GET", ["events"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let query = query_params(&request.target);
                let after = match query.get("after") {
                    Some(raw) => Some(raw.parse::<u64>().map_err(|_| {
                        ProtocolError::bad_request("after cursor must be an unsigned integer")
                    })?),
                    None => None,
                };
                let stream_epoch = query.get("stream_epoch").map(String::as_str);
                let guard = state.authority.lock().unwrap();
                let (stream, events) = guard.task_events(&device, &task_id, after, stream_epoch)?;
                let wants_sse = request
                    .headers
                    .get("accept")
                    .is_some_and(|value| value.contains("text/event-stream"));
                if wants_sse {
                    let mut body = String::new();
                    for event in &events {
                        let sequence = event
                            .get("sequence")
                            .and_then(Value::as_u64)
                            .unwrap_or_default();
                        body.push_str(&format!("id: {sequence}\nevent: task_event\n"));
                        body.push_str(&format!(
                            "data: {}\n\n",
                            serde_json::to_string(event).unwrap_or_else(|_| "{}".into())
                        ));
                    }
                    body.push_str(": replay-complete\n\n");
                    return Ok(HttpResponse {
                        status: 200,
                        content_type: "text/event-stream",
                        headers: vec![
                            ("Cache-Control".into(), "no-cache".into()),
                            ("X-Stream-Epoch".into(), stream),
                        ],
                        body: body.into_bytes(),
                    });
                }
                let value = json!({"stream_epoch": stream, "events": events});
                return Ok(HttpResponse::json(200, &value));
            }
            ("POST", ["messages"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let envelope: ControlRequest<MessageBody> = parse_control(&request.body)?;
                check_any_task_scope(&envelope, &task_id)?;
                let mut guard = state.authority.lock().unwrap();
                let value = guard.post_message(&device, &task_id, &envelope.body.text)?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("POST", ["cancel"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let envelope: ControlRequest<CancelTaskBody> = parse_control(&request.body)?;
                check_any_task_scope(&envelope, &task_id)?;
                let mut guard = state.authority.lock().unwrap();
                let value = guard.cancel_task(&device, &task_id, &envelope.body.reason)?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("POST", ["reverse-migrations"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let envelope: ControlRequest<ReverseMigrationBody> = parse_control(&request.body)?;
                check_any_task_scope(&envelope, &task_id)?;
                if envelope
                    .migration_id
                    .as_ref()
                    .is_some_and(|value| value != &envelope.body.migration_id)
                {
                    return Err(ProtocolError::new(
                        "scope_mismatch",
                        400,
                        "envelope migration_id differs from reverse migration body",
                        false,
                        json!({}),
                    ));
                }
                let mut guard = state.authority.lock().unwrap();
                let value = guard.reverse_migration(
                    &device,
                    &task_id,
                    envelope.idempotency_key.as_ref(),
                    envelope.body,
                )?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("GET", ["approvals"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let query = query_params(&request.target);
                let attempt_filter = match query.get("attempt_id") {
                    Some(raw) => Some(parse_id::<evoremote_protocol::AttemptId>(raw)?),
                    None => None,
                };
                let guard = state.authority.lock().unwrap();
                let value =
                    guard.list_pending_approvals(&device, &task_id, attempt_filter.as_ref())?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("POST", ["approvals", "batch-answer"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let envelope: ControlRequest<evoremote_protocol::e2::BatchAnswerApprovalsBody> =
                    parse_control(&request.body)?;
                check_any_task_scope(&envelope, &task_id)?;
                let mut guard = state.authority.lock().unwrap();
                let value = guard.batch_answer_approvals(&device, &task_id, envelope.body)?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("POST", ["approvals", approval, "answer"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let approval_id: ApprovalId = parse_id(approval)?;
                let envelope: ControlRequest<AnswerApprovalBody> = parse_control(&request.body)?;
                check_any_task_scope(&envelope, &task_id)?;
                let mut guard = state.authority.lock().unwrap();
                let value = guard.answer_approval_with_key(
                    &device,
                    &task_id,
                    &approval_id,
                    envelope.body,
                    envelope.idempotency_key.as_ref(),
                )?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("GET", ["attempts", attempt, "barrier"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let attempt_id: evoremote_protocol::AttemptId = parse_id(attempt)?;
                let guard = state.authority.lock().unwrap();
                let value = guard.attempt_barriers(&device, &task_id, &attempt_id)?;
                return Ok(HttpResponse::json(200, &value));
            }
            ("POST", ["lease-timeout-sweep"]) => {
                let device = authenticate_device(&request.headers, &state.devices)?;
                let mut guard = state.authority.lock().unwrap();
                let value = guard.sweep_lease_timeouts(&device, &task_id)?;
                return Ok(HttpResponse::json(200, &value));
            }
            _ => {}
        }
    }

    // ---- control sessions --------------------------------------------
    if method == "POST" && segments == ["v1", "control-sessions"] {
        let device = authenticate_device(&request.headers, &state.devices)?;
        let envelope: ControlRequest<OpenControlSessionBody> = parse_control(&request.body)?;
        let mut guard = state.authority.lock().unwrap();
        let value = guard.open_control_session(&device, envelope.body)?;
        return Ok(HttpResponse::json(200, &value));
    }
    if method == "POST"
        && segments.len() == 4
        && segments[0] == "v1"
        && segments[1] == "control-sessions"
        && segments[3] == "close"
    {
        let device = authenticate_device(&request.headers, &state.devices)?;
        let session_id: evoremote_protocol::ControlSessionId = parse_id(segments[2])?;
        let envelope: ControlRequest<CloseControlSessionBody> = parse_control(&request.body)?;
        let mut guard = state.authority.lock().unwrap();
        let _ = envelope;
        let value = guard.close_control_session(&device, &session_id)?;
        return Ok(HttpResponse::json(200, &value));
    }

    // ---- internal runner channel -------------------------------------
    if segments.len() >= 3 && segments[0] == "internal" && segments[1] == "runners" {
        if segments.len() == 3 && segments[2] == "register" && method == "POST" {
            let tenant_id = authenticate_pairing(&request.headers, &state.pairings)?;
            let body: RegisterRunnerBody = parse_internal(&request.body)?;
            let mut guard = state.authority.lock().unwrap();
            let (principal, token) = guard.register_runner(&tenant_id, &body.runner_id)?;
            let value = json!({
                "tenant_id": principal.tenant_id,
                "runner_id": principal.runner_id,
                "incarnation": principal.incarnation,
                "runner_credential": token,
            });
            return Ok(HttpResponse::json(200, &value));
        }
        if segments.len() >= 4 {
            let runner_id: RunnerId = parse_id(segments[2])?;
            let header_token = bearer_token(&request.headers).ok_or_else(|| {
                ProtocolError::unauthenticated("missing runner bearer credential")
            })?;
            let mut guard = state.authority.lock().unwrap();
            let runner = guard.authenticate_runner(&header_token)?;
            if runner.runner_id != runner_id {
                return Err(ProtocolError::new(
                    "runner_scope_denied",
                    403,
                    "runner credential does not match path runner id",
                    false,
                    json!({}),
                ));
            }
            match (method, &segments[3..]) {
                ("GET", ["freeze-report"]) => {
                    let value = guard.freeze_report(&runner)?;
                    return Ok(HttpResponse::json(200, &value));
                }
                ("POST", ["heartbeat"]) => {
                    let body: RunnerHeartbeatBody = parse_internal(&request.body)?;
                    let value = guard.heartbeat(&runner, body)?;
                    return Ok(HttpResponse::json(200, &value));
                }
                ("POST", ["start", "claim"]) => {
                    let body: StartClaimBody = parse_internal(&request.body)?;
                    let value = guard.claim_start(&runner, body)?;
                    return Ok(HttpResponse::json(200, &value));
                }
                ("POST", ["start", "ack"]) => {
                    let body: StartAckBody = parse_internal(&request.body)?;
                    let value = guard.ack_start(&runner, body)?;
                    return Ok(HttpResponse::json(200, &value));
                }
                ("POST", ["dispatch"]) => {
                    let body: DispatchBody = parse_internal(&request.body)?;
                    let value = guard.dispatch(&runner, body)?;
                    return Ok(HttpResponse::json(200, &value));
                }
                ("POST", ["reconcile"]) => {
                    let body: ReconcileBody = parse_internal(&request.body)?;
                    let value = guard.reconcile(&runner, body)?;
                    return Ok(HttpResponse::json(200, &value));
                }
                ("POST", ["events"]) => {
                    let body: RunnerEventBody = parse_internal(&request.body)?;
                    let value = guard.report_event(&runner, body)?;
                    return Ok(HttpResponse::json(200, &value));
                }
                ("POST", ["cancel-status"]) => {
                    let body: CancelStatusBody = parse_internal(&request.body)?;
                    let value = guard.report_cancel_status(&runner, body)?;
                    return Ok(HttpResponse::json(200, &value));
                }
                ("POST", ["approvals"]) => {
                    let body: CreateApprovalBody = parse_internal(&request.body)?;
                    let value = guard.create_approval(&runner, body)?;
                    return Ok(HttpResponse::json(200, &value));
                }
                ("POST", ["leases", lease_id, "begin"]) => {
                    let body: LeaseBeginBody = parse_internal(&request.body)?;
                    let lease_id = percent_decode(lease_id)?;
                    let value = guard.begin_lease(&runner, &lease_id, body)?;
                    return Ok(HttpResponse::json(200, &value));
                }
                ("POST", ["leases", lease_id, "settle"]) => {
                    let body: LeaseSettleBody = parse_internal(&request.body)?;
                    let lease_id = percent_decode(lease_id)?;
                    let value = guard.settle_lease(&runner, &lease_id, body)?;
                    return Ok(HttpResponse::json(200, &value));
                }
                ("POST", ["source-unfreeze"]) => {
                    let body: UnfreezeBody = parse_internal(&request.body)?;
                    let value = guard.unfreeze_source(&runner, body)?;
                    return Ok(HttpResponse::json(200, &value));
                }
                _ => {}
            }
        }
    }

    Err(ProtocolError::not_found(
        "route_not_found",
        format!("no route for {} {}", request.method, path),
    ))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageBody {
    text: String,
}

/// Schema audit helper used by tests: there is deliberately no generic phase
/// transition path in the exposed route table.
pub fn assert_no_generic_transition_route() {
    for route in EXTERNAL_ROUTES.iter().chain(INTERNAL_RUNNER_ROUTES.iter()) {
        let lower = route.to_ascii_lowercase();
        assert!(!lower.contains("/transition"));
        assert!(!lower.contains("/phase"));
    }
}

#[allow(dead_code)]
fn _unused(_: Option<ExecutionId>) {}
