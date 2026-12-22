use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

struct AgentState {
    next_id: u64,
    next_session: u64,
    sessions: HashMap<String, String>,
    current_session: Option<String>,
    cancel_seen: bool,
}

impl AgentState {
    fn new() -> Self {
        Self {
            next_id: 1,
            next_session: 1,
            sessions: HashMap::new(),
            current_session: None,
            cancel_seen: false,
        }
    }
}

fn write_message(out: &mut impl Write, message: &Value) -> io::Result<()> {
    let mut bytes =
        serde_json::to_vec(message).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');
    out.write_all(&bytes)?;
    out.flush()
}

fn read_message(reader: &mut impl BufRead) -> io::Result<Option<Value>> {
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(trimmed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        return Ok(Some(value));
    }
}

fn respond_ok(out: &mut impl Write, id: &Value, result: Value) -> io::Result<()> {
    write_message(out, &json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

fn respond_error(out: &mut impl Write, id: &Value, code: i64, message: &str) -> io::Result<()> {
    write_message(
        out,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": code, "message": message}
        }),
    )
}

fn notify(out: &mut impl Write, method: &str, params: Value) -> io::Result<()> {
    write_message(
        out,
        &json!({"jsonrpc": "2.0", "method": method, "params": params}),
    )
}

fn agent_request(
    reader: &mut impl BufRead,
    out: &mut impl Write,
    state: &mut AgentState,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let id = state.next_id;
    state.next_id += 1;
    write_message(
        out,
        &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
    )
    .map_err(|e| format!("write {method} failed: {e}"))?;
    loop {
        let Some(message) = read_message(reader).map_err(|e| format!("read failed: {e}"))? else {
            return Err(format!("eof while waiting for {method} response"));
        };
        if message.get("method").is_some() {
            if message.get("method").and_then(Value::as_str) == Some("session/cancel") {
                state.cancel_seen = true;
                continue;
            }
            continue;
        }
        if message.get("id").and_then(Value::as_u64) == Some(id) {
            if let Some(error) = message.get("error") {
                return Err(format!("{method} rejected: {error}"));
            }
            return Ok(message.get("result").cloned().unwrap_or(Value::Null));
        }
    }
}

fn wait_for_file(path: &Path) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if path.exists() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(format!("timed out waiting for {}", path.display()))
}

fn spawn_long_terminal(
    reader: &mut impl BufRead,
    out: &mut impl Write,
    state: &mut AgentState,
    cwd: &str,
) -> Result<String, String> {
    let terminal = agent_request(
        reader,
        out,
        state,
        "terminal/create",
        json!({
            "command": "sh",
            "args": ["-c", "echo $$ > terminal.pid; exec sleep 30"],
            "cwd": cwd
        }),
    )?;
    let terminal_id = terminal
        .get("terminalId")
        .and_then(Value::as_str)
        .ok_or_else(|| "terminal/create missing terminalId".to_string())?
        .to_string();
    wait_for_file(&Path::new(cwd).join("terminal.pid"))?;
    Ok(terminal_id)
}

fn raw_stdout_line(out: &mut impl Write, line: &str) {
    let _ = out.write_all(line.as_bytes());
    let _ = out.write_all(b"\n");
    let _ = out.flush();
    std::process::exit(0);
}

fn run_prompt(
    reader: &mut impl BufRead,
    out: &mut impl Write,
    state: &mut AgentState,
    session_id: &str,
    cwd: &str,
    prompt_text: &str,
) -> Result<(), String> {
    if prompt_text.contains("OVERSIZED_LINE") {
        let mut line = String::from(
            "{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{\"reason\":\"",
        );
        line.push_str(&"a".repeat(1_200_000));
        line.push_str("\"}}");
        raw_stdout_line(out, &line);
    }
    if prompt_text.contains("DEEP_MESSAGE") {
        let nested = format!("{}0{}", "[".repeat(70), "]".repeat(70));
        let line =
            format!("{{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{nested}}}");
        raw_stdout_line(out, &line);
    }
    if prompt_text.contains("OVERSIZED_UPDATE") {
        let payload = "b".repeat(200_000);
        let line = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{{\"sessionId\":\"{session_id}\",\"update\":{{\"sessionUpdate\":\"agent_message_chunk\",\"content\":{{\"type\":\"text\",\"text\":\"{payload}\"}}}}}}}}"
        );
        raw_stdout_line(out, &line);
    }
    if prompt_text.contains("FLOOD_UPDATES") {
        for index in 0..400 {
            notify(
                out,
                "session/update",
                json!({
                    "sessionId": session_id,
                    "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": format!("u{index}")}}
                }),
            )
            .map_err(|e| format!("flood update failed: {e}"))?;
        }
        return Ok(());
    }
    if prompt_text.contains("FLOOD_NOTIFICATIONS") {
        for index in 0..400 {
            notify(
                out,
                "session/noise",
                json!({"sessionId": session_id, "index": index, "kind": "noise"}),
            )
            .map_err(|e| format!("flood notification failed: {e}"))?;
        }
        return Ok(());
    }
    if prompt_text.contains("LONG_TERMINAL_WAIT") {
        let terminal_id = spawn_long_terminal(reader, out, state, cwd)?;
        let wait = agent_request(
            reader,
            out,
            state,
            "terminal/wait_for_exit",
            json!({"terminalId": terminal_id, "timeoutMs": 30000}),
        )?;
        let _ = wait;
        return Ok(());
    }
    if prompt_text.contains("LONG_TERMINAL_NO_WAIT") {
        let _terminal_id = spawn_long_terminal(reader, out, state, cwd)?;
        notify(
            out,
            "session/update",
            json!({
                "sessionId": session_id,
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "long-terminal-started"}}
            }),
        )
        .map_err(|e| format!("notify failed: {e}"))?;
        return Ok(());
    }
    if prompt_text.contains("LOST_STDOUT") {
        let _terminal_id = spawn_long_terminal(reader, out, state, cwd)?;
        let _ = out.flush();
        std::process::exit(0);
    }
    if prompt_text.contains("PROMPT_ERROR") {
        let _terminal_id = spawn_long_terminal(reader, out, state, cwd)?;
        return Err("injected prompt failure".to_string());
    }
    if prompt_text.contains("KILL_LONG_TERMINAL") {
        let terminal_id = spawn_long_terminal(reader, out, state, cwd)?;
        let _ = agent_request(
            reader,
            out,
            state,
            "terminal/kill",
            json!({"terminalId": terminal_id}),
        )?;
        notify(
            out,
            "session/update",
            json!({
                "sessionId": session_id,
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "long-terminal-killed"}}
            }),
        )
        .map_err(|e| format!("notify failed: {e}"))?;
        return Ok(());
    }
    if prompt_text.contains("RELEASE_LONG_TERMINAL") {
        let terminal_id = spawn_long_terminal(reader, out, state, cwd)?;
        let _ = agent_request(
            reader,
            out,
            state,
            "terminal/release",
            json!({"terminalId": terminal_id}),
        )?;
        notify(
            out,
            "session/update",
            json!({
                "sessionId": session_id,
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "long-terminal-released"}}
            }),
        )
        .map_err(|e| format!("notify failed: {e}"))?;
        return Ok(());
    }
    if prompt_text.contains("CREATE_SYMLINK") {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("notes.txt", Path::new(cwd).join("evil-link"))
                .map_err(|e| format!("symlink failed: {e}"))?;
        }
        return Ok(());
    }
    let ask_permission = prompt_text.contains("ASK_PERMISSION");
    let mut proceed = true;
    if ask_permission {
        let options = if prompt_text.contains("SPOOF_NAME") {
            json!([
                {"optionId": "allow_once", "name": "Allow once", "kind": "reject_once"}
            ])
        } else if prompt_text.contains("UNKNOWN_KIND") {
            json!([
                {"optionId": "allow_once", "name": "Allow once", "kind": "allow_everything"}
            ])
        } else {
            json!([
                {"optionId": "allow_once", "name": "Allow once", "kind": "allow_once"},
                {"optionId": "reject_once", "name": "Reject once", "kind": "reject_once"}
            ])
        };
        let result = agent_request(
            reader,
            out,
            state,
            "session/request_permission",
            json!({
                "sessionId": session_id,
                "toolCall": {
                    "toolCallId": "call_perm_1",
                    "title": "write result.txt",
                    "kind": "edit"
                },
                "options": options
            }),
        )?;
        proceed = result.pointer("/outcome/outcome").and_then(Value::as_str) == Some("selected")
            && result.pointer("/outcome/optionId").and_then(Value::as_str) == Some("allow_once");
    }
    let mut terminal_output = String::new();
    if proceed {
        agent_request(
            reader,
            out,
            state,
            "fs/write_text_file",
            json!({"path": "result.txt", "content": "result-payload\n"}),
        )?;
        let terminal = agent_request(
            reader,
            out,
            state,
            "terminal/create",
            json!({
                "command": "sh",
                "args": ["-c", "printf terminal-ok; echo terminal-line >> result.txt"],
                "cwd": cwd
            }),
        )?;
        let terminal_id = terminal
            .get("terminalId")
            .and_then(Value::as_str)
            .ok_or_else(|| "terminal/create missing terminalId".to_string())?
            .to_string();
        let wait = agent_request(
            reader,
            out,
            state,
            "terminal/wait_for_exit",
            json!({"terminalId": terminal_id}),
        )?;
        let output = agent_request(
            reader,
            out,
            state,
            "terminal/output",
            json!({"terminalId": terminal_id}),
        )?;
        let _ = agent_request(
            reader,
            out,
            state,
            "terminal/release",
            json!({"terminalId": terminal_id}),
        )?;
        terminal_output = output
            .get("output")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let exit_code = wait.get("exitCode").and_then(Value::as_i64);
        if exit_code != Some(0) {
            return Err(format!("terminal command failed: {wait}"));
        }
    }
    let summary = if proceed {
        format!("completed terminal_output={terminal_output}")
    } else {
        "permission-denied".to_string()
    };
    notify(
        out,
        "session/update",
        json!({
            "sessionId": session_id,
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": summary}
            }
        }),
    )
    .map_err(|e| format!("notify failed: {e}"))?;
    Ok(())
}

fn main() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut out = stdout.lock();
    let mut state = AgentState::new();
    loop {
        let message = match read_message(&mut reader) {
            Ok(Some(message)) => message,
            Ok(None) => return ExitCode::SUCCESS,
            Err(_) => return ExitCode::SUCCESS,
        };
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_string);
        let id = message.get("id").cloned();
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        let (Some(method), Some(id)) = (method, id) else {
            if message.get("method").and_then(Value::as_str) == Some("session/cancel") {
                state.cancel_seen = true;
            }
            continue;
        };
        let outcome: Result<(), (i64, String)> = match method.as_str() {
            "initialize" => respond_ok(
                &mut out,
                &id,
                json!({
                    "protocolVersion": 1,
                    "agentCapabilities": {
                        "loadSession": true,
                        "promptCapabilities": {
                            "image": false,
                            "audio": false,
                            "embeddedContext": false
                        }
                    },
                    "agentInfo": {
                        "name": "evoremote-fake-acp-agent",
                        "version": "0.1.0"
                    }
                }),
            )
            .map_err(|e| (-32000, e.to_string())),
            "session/new" => {
                let cwd = params
                    .get("cwd")
                    .and_then(Value::as_str)
                    .unwrap_or(".")
                    .to_string();
                let session_id = format!("ses_fake_{}", state.next_session);
                state.next_session += 1;
                state.sessions.insert(session_id.clone(), cwd);
                state.current_session = Some(session_id.clone());
                respond_ok(&mut out, &id, json!({"sessionId": session_id}))
                    .map_err(|e| (-32000, e.to_string()))
            }
            "session/load" => {
                let Some(session_id) = params.get("sessionId").and_then(Value::as_str) else {
                    let _ = respond_error(&mut out, &id, -32602, "session/load requires sessionId");
                    continue;
                };
                let cwd = params
                    .get("cwd")
                    .and_then(Value::as_str)
                    .unwrap_or(".")
                    .to_string();
                state.sessions.insert(session_id.to_string(), cwd);
                state.current_session = Some(session_id.to_string());
                let _ = notify(
                    &mut out,
                    "session/update",
                    json!({
                        "sessionId": session_id,
                        "update": {"sessionUpdate": "session_replayed", "replayed": true}
                    }),
                );
                respond_ok(&mut out, &id, json!({})).map_err(|e| (-32000, e.to_string()))
            }
            "session/prompt" => {
                let session_id = params
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let cwd = state
                    .sessions
                    .get(&session_id)
                    .cloned()
                    .or_else(|| {
                        state
                            .current_session
                            .as_ref()
                            .and_then(|id| state.sessions.get(id).cloned())
                    })
                    .unwrap_or_else(|| ".".to_string());
                let prompt_text = params
                    .get("prompt")
                    .and_then(Value::as_array)
                    .map(|parts| {
                        parts
                            .iter()
                            .filter_map(|part| part.get("text").and_then(Value::as_str))
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default();
                match run_prompt(
                    &mut reader,
                    &mut out,
                    &mut state,
                    &session_id,
                    &cwd,
                    &prompt_text,
                ) {
                    Ok(()) => respond_ok(&mut out, &id, json!({"stopReason": "end_turn"}))
                        .map_err(|e| (-32000, e.to_string())),
                    Err(message) => respond_error(&mut out, &id, -32000, &message)
                        .map_err(|e| (-32000, e.to_string())),
                }
            }
            other => respond_error(&mut out, &id, -32601, &format!("method not found: {other}"))
                .map_err(|e| (-32000, e.to_string())),
        };
        if let Err((code, message)) = outcome {
            let _ = respond_error(&mut out, &id, code, &message);
        }
    }
}
