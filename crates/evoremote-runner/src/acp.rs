use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::error::RunnerError;
use crate::fsutil::json_depth;
use crate::toolhost::ToolHost;

pub const MAX_ACP_LINE_BYTES: usize = 1024 * 1024;
pub const MAX_ACP_MESSAGE_BYTES: usize = 1024 * 1024;
pub const MAX_ACP_JSON_DEPTH: usize = 48;
pub const MAX_ACP_UPDATES: usize = 256;
pub const MAX_ACP_UPDATE_BYTES: usize = 128 * 1024;
pub const MAX_ACP_NOTIFICATIONS: usize = 256;
pub const MAX_ACP_NOTIFICATION_BYTES: usize = 128 * 1024;
const MAX_ACP_STDERR_BYTES: usize = 65_536;

#[derive(Clone, Debug)]
pub struct PromptReply {
    pub stop_reason: Option<String>,
    pub updates: Vec<Value>,
}

#[derive(Default)]
struct BoundedLog {
    items: Vec<Value>,
    bytes: usize,
}

impl BoundedLog {
    fn len(&self) -> usize {
        self.items.len()
    }

    fn push(
        &mut self,
        item: Value,
        bytes: usize,
        max_items: usize,
        max_bytes: usize,
    ) -> Result<(), String> {
        if self.items.len() >= max_items {
            return Err(format!("acp event count limit exceeded ({max_items})"));
        }
        if self.bytes.saturating_add(bytes) > max_bytes {
            return Err(format!("acp event byte limit exceeded ({max_bytes})"));
        }
        self.bytes = self.bytes.saturating_add(bytes);
        self.items.push(item);
        Ok(())
    }
}

pub struct AcpSession {
    child: Option<Child>,
    child_pid: Option<u32>,
    stdin: Arc<Mutex<Option<ChildStdin>>>,
    pending: Arc<Mutex<HashMap<u64, mpsc::Sender<Result<Value, String>>>>>,
    next_id: AtomicU64,
    closed: Arc<AtomicBool>,
    fatal: Arc<Mutex<Option<String>>>,
    updates: Arc<Mutex<BoundedLog>>,
    notifications: Arc<Mutex<BoundedLog>>,
    load_supported: AtomicBool,
    session_id: Mutex<Option<String>>,
    workspace: PathBuf,
    reader: Option<JoinHandle<()>>,
    stderr_reader: Option<JoinHandle<()>>,
    stderr_text: Arc<Mutex<String>>,
    timeout_ms: u64,
    shutdown_confirmed: bool,
}

fn write_message(
    stdin: &Arc<Mutex<Option<ChildStdin>>>,
    message: &Value,
) -> Result<(), RunnerError> {
    if json_depth(message) > MAX_ACP_JSON_DEPTH {
        return Err(RunnerError::Acp(format!(
            "outgoing acp message depth limit exceeded ({MAX_ACP_JSON_DEPTH})"
        )));
    }
    let mut bytes = serde_json::to_vec(message)
        .map_err(|e| RunnerError::Acp(format!("encode acp message failed: {e}")))?;
    if bytes.len() > MAX_ACP_MESSAGE_BYTES {
        return Err(RunnerError::Acp(format!(
            "outgoing acp message size limit exceeded ({MAX_ACP_MESSAGE_BYTES})"
        )));
    }
    bytes.push(b'\n');
    let mut guard = stdin.lock().expect("acp stdin mutex");
    let Some(pipe) = guard.as_mut() else {
        return Err(RunnerError::Acp("agent stdin is closed".to_string()));
    };
    pipe.write_all(&bytes)
        .and_then(|_| pipe.flush())
        .map_err(|e| RunnerError::Acp(format!("write to agent failed: {e}")))
}

enum LineRead {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> io::Result<LineRead> {
    let mut bytes: Vec<u8> = Vec::new();
    loop {
        let (found_newline, consumed, too_long) = {
            let buf = reader.fill_buf()?;
            if buf.is_empty() {
                if bytes.is_empty() {
                    return Ok(LineRead::Eof);
                }
                return Ok(LineRead::Line(bytes));
            }
            match buf.iter().position(|byte| *byte == b'\n') {
                Some(pos) => {
                    if bytes.len().saturating_add(pos).saturating_add(1) > limit {
                        (false, 0, true)
                    } else {
                        bytes.extend_from_slice(&buf[..=pos]);
                        (true, pos + 1, false)
                    }
                }
                None => {
                    if bytes.len().saturating_add(buf.len()) > limit {
                        (false, 0, true)
                    } else {
                        bytes.extend_from_slice(buf);
                        (false, buf.len(), false)
                    }
                }
            }
        };
        if too_long {
            return Ok(LineRead::TooLong);
        }
        reader.consume(consumed);
        if found_newline {
            return Ok(LineRead::Line(bytes));
        }
    }
}

fn trim_line_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

impl AcpSession {
    pub fn spawn(
        program: &str,
        args: &[String],
        host: Arc<ToolHost>,
        timeout_ms: u64,
    ) -> Result<Self, RunnerError> {
        let workspace = host.workspace.clone();
        let mut command = Command::new(program);
        command
            .args(args)
            .current_dir(&workspace)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|e| RunnerError::Acp(format!("spawn agent {program} failed: {e}")))?;
        let child_pid = Some(child.id());
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| RunnerError::Acp("agent stdin unavailable".to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RunnerError::Acp("agent stdout unavailable".to_string()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| RunnerError::Acp("agent stderr unavailable".to_string()))?;
        let stdin_shared: Arc<Mutex<Option<ChildStdin>>> = Arc::new(Mutex::new(Some(stdin)));
        let pending: Arc<Mutex<HashMap<u64, mpsc::Sender<Result<Value, String>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let fatal: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let updates: Arc<Mutex<BoundedLog>> = Arc::new(Mutex::new(BoundedLog::default()));
        let notifications: Arc<Mutex<BoundedLog>> = Arc::new(Mutex::new(BoundedLog::default()));
        let stderr_text = Arc::new(Mutex::new(String::new()));

        let stderr_reader = {
            let buffer = Arc::clone(&stderr_text);
            thread::spawn(move || {
                let mut reader = BufReader::new(stderr);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            let mut guard = buffer.lock().expect("stderr mutex");
                            if guard.len() < MAX_ACP_STDERR_BYTES {
                                let remaining = MAX_ACP_STDERR_BYTES - guard.len();
                                let take = line.len().min(remaining);
                                guard.push_str(&line[..take]);
                            }
                        }
                        Err(_) => break,
                    }
                }
            })
        };

        let reader = {
            let stdin_for_reader = Arc::clone(&stdin_shared);
            let pending_for_reader = Arc::clone(&pending);
            let closed_for_reader = Arc::clone(&closed);
            let fatal_for_reader = Arc::clone(&fatal);
            let updates_for_reader = Arc::clone(&updates);
            let notifications_for_reader = Arc::clone(&notifications);
            let host_for_reader = Arc::clone(&host);
            thread::spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    let line_bytes = match read_bounded_line(&mut reader, MAX_ACP_LINE_BYTES) {
                        Ok(LineRead::Eof) => break,
                        Ok(LineRead::TooLong) => {
                            *fatal_for_reader.lock().expect("fatal mutex") =
                                Some(format!("acp line exceeded {MAX_ACP_LINE_BYTES} bytes"));
                            break;
                        }
                        Ok(LineRead::Line(bytes)) => bytes,
                        Err(err) => {
                            *fatal_for_reader.lock().expect("fatal mutex") =
                                Some(format!("acp stdout read failed: {err}"));
                            break;
                        }
                    };
                    let trimmed = trim_line_bytes(&line_bytes);
                    if trimmed.is_empty() {
                        continue;
                    }
                    let message = match serde_json::from_slice::<Value>(trimmed) {
                        Ok(value) => value,
                        Err(err) => {
                            *fatal_for_reader.lock().expect("fatal mutex") =
                                Some(format!("invalid acp json: {err}"));
                            break;
                        }
                    };
                    if json_depth(&message) > MAX_ACP_JSON_DEPTH {
                        *fatal_for_reader.lock().expect("fatal mutex") = Some(format!(
                            "acp message depth limit exceeded ({MAX_ACP_JSON_DEPTH})"
                        ));
                        break;
                    }
                    let method = message
                        .get("method")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let id = message.get("id").cloned();
                    match (method, id) {
                        (Some(method), Some(id)) => {
                            let params = message.get("params").cloned().unwrap_or(Value::Null);
                            let response = match host_for_reader.handle_request(&method, params) {
                                Ok(result) => json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": result,
                                }),
                                Err(err) => json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": {
                                        "code": err.code,
                                        "message": err.message,
                                    }
                                }),
                            };
                            if let Err(err) = write_message(&stdin_for_reader, &response) {
                                *fatal_for_reader.lock().expect("fatal mutex") =
                                    Some(format!("acp response write failed: {err}"));
                                break;
                            }
                        }
                        (Some(method), None) => {
                            let params = message.get("params").cloned().unwrap_or(Value::Null);
                            if method == "session/update" {
                                let push = updates_for_reader.lock().expect("updates mutex").push(
                                    params.clone(),
                                    line_bytes.len(),
                                    MAX_ACP_UPDATES,
                                    MAX_ACP_UPDATE_BYTES,
                                );
                                if let Err(reason) = push {
                                    *fatal_for_reader.lock().expect("fatal mutex") = Some(reason);
                                    break;
                                }
                                host_for_reader.emit_event("session_update", params);
                            }
                            let push = notifications_for_reader
                                .lock()
                                .expect("notifications mutex")
                                .push(
                                    message,
                                    line_bytes.len(),
                                    MAX_ACP_NOTIFICATIONS,
                                    MAX_ACP_NOTIFICATION_BYTES,
                                );
                            if let Err(reason) = push {
                                *fatal_for_reader.lock().expect("fatal mutex") = Some(reason);
                                break;
                            }
                        }
                        (None, Some(id)) => {
                            let Some(key) = id.as_u64() else { continue };
                            let sender = pending_for_reader
                                .lock()
                                .expect("pending mutex")
                                .remove(&key);
                            if let Some(sender) = sender {
                                let outcome = if let Some(error) = message.get("error") {
                                    Err(format!("{error}"))
                                } else {
                                    Ok(message.get("result").cloned().unwrap_or(Value::Null))
                                };
                                let _ = sender.send(outcome);
                            }
                        }
                        (None, None) => {}
                    }
                }
                closed_for_reader.store(true, Ordering::SeqCst);
                let reason = fatal_for_reader
                    .lock()
                    .expect("fatal mutex")
                    .clone()
                    .unwrap_or_else(|| "agent closed stdout".to_string());
                let mut guard = pending_for_reader.lock().expect("pending mutex");
                let keys: Vec<u64> = guard.keys().copied().collect();
                for key in keys {
                    if let Some(sender) = guard.remove(&key) {
                        let _ = sender.send(Err(reason.clone()));
                    }
                }
            })
        };

        Ok(Self {
            child: Some(child),
            child_pid,
            stdin: stdin_shared,
            pending,
            next_id: AtomicU64::new(1),
            closed,
            fatal,
            updates,
            notifications,
            load_supported: AtomicBool::new(false),
            session_id: Mutex::new(None),
            workspace,
            reader: Some(reader),
            stderr_reader: Some(stderr_reader),
            stderr_text,
            timeout_ms,
            shutdown_confirmed: false,
        })
    }

    pub fn workspace(&self) -> &PathBuf {
        &self.workspace
    }

    pub fn session_id(&self) -> Option<String> {
        self.session_id.lock().expect("session id mutex").clone()
    }

    pub fn updates(&self) -> Vec<Value> {
        self.updates.lock().expect("updates mutex").items.clone()
    }

    pub fn notifications(&self) -> Vec<Value> {
        self.notifications
            .lock()
            .expect("notifications mutex")
            .items
            .clone()
    }

    pub fn stderr_text(&self) -> String {
        self.stderr_text.lock().expect("stderr mutex").clone()
    }

    pub fn load_supported(&self) -> bool {
        self.load_supported.load(Ordering::SeqCst)
    }

    pub fn shutdown_confirmed(&self) -> bool {
        self.shutdown_confirmed
    }

    pub fn is_quiescent(&self) -> bool {
        self.child.is_none() && self.shutdown_confirmed
    }

    pub fn request(&self, method: &str, params: Value) -> Result<Value, RunnerError> {
        let fatal = self.fatal.lock().expect("fatal mutex").clone();
        if let Some(message) = fatal {
            return Err(RunnerError::Acp(format!("{method} failed: {message}")));
        }
        if self.closed.load(Ordering::SeqCst) {
            return Err(RunnerError::Acp(format!(
                "{method} failed: agent stdout closed"
            )));
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (sender, receiver) = mpsc::channel();
        self.pending
            .lock()
            .expect("pending mutex")
            .insert(id, sender);
        let message = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        if let Err(err) = write_message(&self.stdin, &message) {
            self.pending.lock().expect("pending mutex").remove(&id);
            return Err(err);
        }
        match receiver.recv_timeout(Duration::from_millis(self.timeout_ms.max(1))) {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(message)) => Err(RunnerError::Acp(format!("{method} failed: {message}"))),
            Err(RecvTimeoutError::Timeout) => {
                self.pending.lock().expect("pending mutex").remove(&id);
                Err(RunnerError::Acp(format!(
                    "{method} timed out after {}ms",
                    self.timeout_ms
                )))
            }
            Err(RecvTimeoutError::Disconnected) => {
                Err(RunnerError::Acp(format!("{method} connection closed")))
            }
        }
    }

    pub fn notification(&self, method: &str, params: Value) -> Result<(), RunnerError> {
        let message = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        write_message(&self.stdin, &message)
    }

    pub fn initialize(&self) -> Result<Value, RunnerError> {
        let result = self.request(
            "initialize",
            json!({
                "protocolVersion": 1,
                "clientCapabilities": {
                    "fs": {"readTextFile": true, "writeTextFile": true},
                    "terminal": true
                },
                "clientInfo": {
                    "name": "evoremote-runner",
                    "version": "0.1.0",
                    "title": "EvoRemote Runner"
                }
            }),
        )?;
        let version = result.get("protocolVersion").and_then(Value::as_u64);
        if version != Some(1) {
            return Err(RunnerError::Acp(format!(
                "unsupported agent protocolVersion {version:?}"
            )));
        }
        let load_supported = result
            .pointer("/agentCapabilities/loadSession")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        self.load_supported.store(load_supported, Ordering::SeqCst);
        Ok(result)
    }

    pub fn session_new(&self) -> Result<String, RunnerError> {
        let result = self.request(
            "session/new",
            json!({"cwd": self.workspace, "mcpServers": []}),
        )?;
        let session_id = result
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| RunnerError::Acp("session/new response missing sessionId".to_string()))?
            .to_string();
        *self.session_id.lock().expect("session id mutex") = Some(session_id.clone());
        Ok(session_id)
    }

    pub fn session_load(&self, session_id: &str) -> Result<Value, RunnerError> {
        if !self.load_supported.load(Ordering::SeqCst) {
            return Err(RunnerError::Acp(
                "agent does not advertise loadSession capability".to_string(),
            ));
        }
        let result = self.request(
            "session/load",
            json!({
                "sessionId": session_id,
                "cwd": self.workspace,
                "mcpServers": []
            }),
        )?;
        *self.session_id.lock().expect("session id mutex") = Some(session_id.to_string());
        Ok(result)
    }

    pub fn session_prompt(&self, text: &str) -> Result<PromptReply, RunnerError> {
        let session_id = self
            .session_id
            .lock()
            .expect("session id mutex")
            .clone()
            .ok_or_else(|| RunnerError::Acp("no active acp session".to_string()))?;
        let before = self.updates.lock().expect("updates mutex").len();
        let result = self.request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": text}]
            }),
        )?;
        let stop_reason = result
            .get("stopReason")
            .and_then(Value::as_str)
            .map(str::to_string);
        let updates = {
            let guard = self.updates.lock().expect("updates mutex");
            guard.items.iter().skip(before).cloned().collect()
        };
        Ok(PromptReply {
            stop_reason,
            updates,
        })
    }

    pub fn session_cancel(&self) -> Result<(), RunnerError> {
        let Some(session_id) = self.session_id.lock().expect("session id mutex").clone() else {
            return Ok(());
        };
        self.notification("session/cancel", json!({"sessionId": session_id}))
    }

    pub fn shutdown(&mut self) -> bool {
        if self.child.is_none() {
            return self.shutdown_confirmed;
        }
        {
            let mut guard = self.stdin.lock().expect("acp stdin mutex");
            guard.take();
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut reaped = false;
        if let Some(child) = self.child.as_mut() {
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => {
                        reaped = true;
                        break;
                    }
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            let _ = child.kill();
                            reaped = child.wait().is_ok();
                            break;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        let _ = child.kill();
                        reaped = child.wait().is_ok();
                        break;
                    }
                }
            }
        }
        self.closed.store(true, Ordering::SeqCst);
        {
            let mut guard = self.pending.lock().expect("pending mutex");
            guard.clear();
        }
        let reader_ok = self
            .reader
            .take()
            .map(|handle| handle.join().is_ok())
            .unwrap_or(true);
        let stderr_ok = self
            .stderr_reader
            .take()
            .map(|handle| handle.join().is_ok())
            .unwrap_or(true);
        let child_gone = self
            .child_pid
            .map(|pid| !crate::terminal::process_alive(pid))
            .unwrap_or(false);
        self.child.take();
        self.shutdown_confirmed = reaped && reader_ok && stderr_ok && child_gone;
        self.shutdown_confirmed
    }
}

impl Drop for AcpSession {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
