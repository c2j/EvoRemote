use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::error::RunnerError;
use crate::toolhost::ToolHost;

#[derive(Clone, Debug)]
pub struct PromptReply {
    pub stop_reason: Option<String>,
    pub updates: Vec<Value>,
}

pub struct AcpSession {
    child: Option<Child>,
    stdin: Arc<Mutex<Option<ChildStdin>>>,
    pending: Arc<Mutex<HashMap<u64, mpsc::Sender<Result<Value, String>>>>>,
    next_id: AtomicU64,
    closed: Arc<AtomicBool>,
    updates: Arc<Mutex<Vec<Value>>>,
    notifications: Arc<Mutex<Vec<Value>>>,
    load_supported: AtomicBool,
    session_id: Mutex<Option<String>>,
    workspace: PathBuf,
    reader: Option<JoinHandle<()>>,
    stderr_reader: Option<JoinHandle<()>>,
    stderr_text: Arc<Mutex<String>>,
    timeout_ms: u64,
}

fn write_message(
    stdin: &Arc<Mutex<Option<ChildStdin>>>,
    message: &Value,
) -> Result<(), RunnerError> {
    let mut bytes = serde_json::to_vec(message)
        .map_err(|e| RunnerError::Acp(format!("encode acp message failed: {e}")))?;
    bytes.push(b'\n');
    let mut guard = stdin.lock().expect("acp stdin mutex");
    let Some(pipe) = guard.as_mut() else {
        return Err(RunnerError::Acp("agent stdin is closed".to_string()));
    };
    pipe.write_all(&bytes)
        .and_then(|_| pipe.flush())
        .map_err(|e| RunnerError::Acp(format!("write to agent failed: {e}")))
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
        let updates = Arc::new(Mutex::new(Vec::new()));
        let notifications = Arc::new(Mutex::new(Vec::new()));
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
                            if guard.len() < 65_536 {
                                guard.push_str(&line);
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
            let updates_for_reader = Arc::clone(&updates);
            let notifications_for_reader = Arc::clone(&notifications);
            let host_for_reader = Arc::clone(&host);
            thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines() {
                    let Ok(line) = line else { break };
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(message) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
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
                            let _ = write_message(&stdin_for_reader, &response);
                        }
                        (Some(method), None) => {
                            let params = message.get("params").cloned().unwrap_or(Value::Null);
                            if method == "session/update" {
                                updates_for_reader
                                    .lock()
                                    .expect("updates mutex")
                                    .push(params.clone());
                                host_for_reader.emit_event("session_update", params);
                            }
                            notifications_for_reader
                                .lock()
                                .expect("notifications mutex")
                                .push(message);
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
                let mut guard = pending_for_reader.lock().expect("pending mutex");
                let keys: Vec<u64> = guard.keys().copied().collect();
                for key in keys {
                    if let Some(sender) = guard.remove(&key) {
                        let _ = sender.send(Err("agent closed stdout".to_string()));
                    }
                }
            })
        };

        Ok(Self {
            child: Some(child),
            stdin: stdin_shared,
            pending,
            next_id: AtomicU64::new(1),
            closed,
            updates,
            notifications,
            load_supported: AtomicBool::new(false),
            session_id: Mutex::new(None),
            workspace,
            reader: Some(reader),
            stderr_reader: Some(stderr_reader),
            stderr_text,
            timeout_ms,
        })
    }

    pub fn workspace(&self) -> &PathBuf {
        &self.workspace
    }

    pub fn session_id(&self) -> Option<String> {
        self.session_id.lock().expect("session id mutex").clone()
    }

    pub fn updates(&self) -> Vec<Value> {
        self.updates.lock().expect("updates mutex").clone()
    }

    pub fn notifications(&self) -> Vec<Value> {
        self.notifications
            .lock()
            .expect("notifications mutex")
            .clone()
    }

    pub fn stderr_text(&self) -> String {
        self.stderr_text.lock().expect("stderr mutex").clone()
    }

    pub fn load_supported(&self) -> bool {
        self.load_supported.load(Ordering::SeqCst)
    }

    pub fn request(&self, method: &str, params: Value) -> Result<Value, RunnerError> {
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
            guard.iter().skip(before).cloned().collect()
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

    pub fn shutdown(&mut self) {
        if self.child.is_none() {
            return;
        }
        {
            let mut guard = self.stdin.lock().expect("acp stdin mutex");
            guard.take();
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        if let Some(child) = self.child.as_mut() {
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            break;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        }
        self.closed.store(true, Ordering::SeqCst);
        {
            let mut guard = self.pending.lock().expect("pending mutex");
            guard.clear();
        }
        if let Some(handle) = self.reader.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_reader.take() {
            let _ = handle.join();
        }
        self.child.take();
    }
}

impl Drop for AcpSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}
