use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::fsutil::{now_unix_ms, random_hex};

pub const DEFAULT_OUTPUT_BYTE_LIMIT: usize = 1_048_576;

#[derive(Clone, Debug)]
pub struct TerminalSpec {
    pub command: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub env: Vec<(String, String)>,
    pub output_byte_limit: Option<usize>,
}

impl TerminalSpec {
    pub fn new(command: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            args: Vec::new(),
            cwd: None,
            env: Vec::new(),
            output_byte_limit: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalHandle {
    pub terminal_id: String,
    pub pid: u32,
    pub pgid: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TerminalExit {
    Code { exit_code: i32 },
    Signal { signal: i32 },
}

impl TerminalExit {
    pub fn ios_status(&self) -> String {
        match self {
            TerminalExit::Code { exit_code } => format!("exit_code={exit_code}"),
            TerminalExit::Signal { signal } => format!("signal={signal}"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopEvidence {
    pub root_pid: u32,
    pub pgid: i32,
    pub tracked_pids: Vec<u32>,
    pub killed_pids: Vec<u32>,
    pub alive_after: Vec<u32>,
    pub stop_confirmed: bool,
    pub method: String,
    pub captured_at_unix_ms: u64,
}

#[derive(Clone, Debug)]
pub struct TerminalOutput {
    pub output: String,
    pub truncated: bool,
    pub exit: Option<TerminalExit>,
}

/// Outcome of [`TerminalManager::release_with_exit`].
#[derive(Clone, Debug)]
pub struct ReleaseOutcome {
    pub evidence: Option<StopEvidence>,
    pub exit: Option<TerminalExit>,
}

#[derive(Clone, Debug)]
pub enum TerminalError {
    NotFound(String),
    Spawn(String),
    Timeout(String),
    Invalid(String),
}

impl TerminalError {
    pub fn code(&self) -> &'static str {
        match self {
            TerminalError::NotFound(_) => "terminal_not_found",
            TerminalError::Spawn(_) => "terminal_spawn_failed",
            TerminalError::Timeout(_) => "terminal_timeout",
            TerminalError::Invalid(_) => "terminal_invalid",
        }
    }
}

impl std::fmt::Display for TerminalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TerminalError::NotFound(id) => write!(f, "terminal_not_found: {id}"),
            TerminalError::Spawn(msg) => write!(f, "terminal_spawn_failed: {msg}"),
            TerminalError::Timeout(msg) => write!(f, "terminal_timeout: {msg}"),
            TerminalError::Invalid(msg) => write!(f, "terminal_invalid: {msg}"),
        }
    }
}

impl std::error::Error for TerminalError {}

struct OutputBuffer {
    bytes: Vec<u8>,
    truncated: bool,
    limit: usize,
}

impl OutputBuffer {
    fn append(&mut self, chunk: &[u8]) {
        if self.bytes.len() >= self.limit {
            if !chunk.is_empty() {
                self.truncated = true;
            }
            return;
        }
        let remaining = self.limit - self.bytes.len();
        if chunk.len() > remaining {
            self.bytes.extend_from_slice(&chunk[..remaining]);
            self.truncated = true;
        } else {
            self.bytes.extend_from_slice(chunk);
        }
    }
}

struct TerminalStatus {
    known: bool,
    exit: Option<TerminalExit>,
}

struct TerminalRuntime {
    root_pid: u32,
    pgid: i32,
    output: Arc<Mutex<OutputBuffer>>,
    status: Arc<Mutex<TerminalStatus>>,
    status_cv: Arc<Condvar>,
    tracked: Arc<Mutex<BTreeSet<u32>>>,
    tracker_stop: AtomicBool,
    tracker: Mutex<Option<JoinHandle<()>>>,
    stop_evidence: Mutex<Option<StopEvidence>>,
}

impl TerminalRuntime {
    fn wait_status(&self, timeout: Option<Duration>) -> Result<TerminalExit, TerminalError> {
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut guard = self.status.lock().expect("terminal status mutex");
        loop {
            if guard.known {
                return guard.exit.clone().ok_or_else(|| {
                    TerminalError::Spawn(format!(
                        "terminal {} exited without a recorded status",
                        self.root_pid
                    ))
                });
            }
            if let Some(deadline) = deadline {
                let now = Instant::now();
                if now >= deadline {
                    return Err(TerminalError::Timeout(format!(
                        "terminal pid {} did not exit before timeout",
                        self.root_pid
                    )));
                }
                let (next, _) = self
                    .status_cv
                    .wait_timeout(guard, deadline - now)
                    .expect("terminal status mutex");
                guard = next;
            } else {
                guard = self.status_cv.wait(guard).expect("terminal status mutex");
            }
        }
    }
}

struct TerminalEntry {
    handle: TerminalHandle,
    runtime: Arc<TerminalRuntime>,
    released: AtomicBool,
}

struct TerminalInner {
    next_sequence: u64,
    entries: BTreeMap<String, Arc<TerminalEntry>>,
}

pub struct TerminalManager {
    inner: Mutex<TerminalInner>,
}

impl Default for TerminalManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalManager {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(TerminalInner {
                next_sequence: 0,
                entries: BTreeMap::new(),
            }),
        }
    }

    pub fn spawn(&self, spec: TerminalSpec) -> Result<TerminalHandle, TerminalError> {
        let mut command = Command::new(&spec.command);
        command
            .args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(cwd) = spec.cwd.as_ref() {
            command.current_dir(cwd);
        }
        for (key, value) in &spec.env {
            command.env(key, value);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                command.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let mut child: Child = command
            .spawn()
            .map_err(|e| TerminalError::Spawn(format!("{}: {e}", spec.command)))?;
        let root_pid = child.id();
        #[cfg(unix)]
        let pgid = {
            let observed = unsafe { libc::getpgid(root_pid as i32) };
            if observed > 0 {
                observed
            } else {
                root_pid as i32
            }
        };
        #[cfg(not(unix))]
        let pgid = root_pid as i32;
        let limit = spec.output_byte_limit.unwrap_or(DEFAULT_OUTPUT_BYTE_LIMIT).max(1);
        let output = Arc::new(Mutex::new(OutputBuffer {
            bytes: Vec::new(),
            truncated: false,
            limit,
        }));
        let mut reader_handles: Vec<JoinHandle<()>> = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            let buffer = Arc::clone(&output);
            reader_handles.push(thread::spawn(move || drain_reader(stdout, buffer)));
        }
        if let Some(stderr) = child.stderr.take() {
            let buffer = Arc::clone(&output);
            reader_handles.push(thread::spawn(move || drain_reader(stderr, buffer)));
        }
        let status = Arc::new(Mutex::new(TerminalStatus {
            known: false,
            exit: None,
        }));
        let status_cv = Arc::new(Condvar::new());
        let runtime = Arc::new(TerminalRuntime {
            root_pid,
            pgid,
            output,
            status: Arc::clone(&status),
            status_cv: Arc::clone(&status_cv),
            tracked: Arc::new(Mutex::new(BTreeSet::new())),
            tracker_stop: AtomicBool::new(false),
            tracker: Mutex::new(None),
            stop_evidence: Mutex::new(None),
        });
        // Reaper: wait for the root process, drain outputs, then publish exit.
        {
            let runtime_clone = Arc::clone(&runtime);
            thread::spawn(move || {
                let wait_result = child.wait();
                for handle in reader_handles {
                    let _ = handle.join();
                }
                let exit = match wait_result {
                    Ok(st) => exit_from_status(&st),
                    Err(err) => {
                        let mut guard = runtime_clone.status.lock().expect("terminal status mutex");
                        guard.known = true;
                        guard.exit = Some(TerminalExit::Signal { signal: 0 });
                        let _ = err;
                        runtime_clone.status_cv.notify_all();
                        return;
                    }
                };
                let mut guard = runtime_clone.status.lock().expect("terminal status mutex");
                guard.known = true;
                guard.exit = Some(exit);
                drop(guard);
                runtime_clone.status_cv.notify_all();
            });
        }
        // Tracker: remember descendants even if they reparent or escape the pgrp.
        {
            let runtime_clone = Arc::clone(&runtime);
            let handle = thread::spawn(move || {
                loop {
                    {
                        let mut tracked = runtime_clone.tracked.lock().expect("tracked mutex");
                        let discovered =
                            discover_descendants(runtime_clone.root_pid, runtime_clone.pgid, &tracked);
                        for pid in discovered {
                            tracked.insert(pid);
                        }
                    }
                    let status = runtime_clone.status.lock().expect("terminal status mutex");
                    if status.known {
                        break;
                    }
                    let (status, _) = runtime_clone
                        .status_cv
                        .wait_timeout(status, Duration::from_millis(20))
                        .expect("terminal status mutex");
                    if status.known {
                        break;
                    }
                    if runtime_clone.tracker_stop.load(Ordering::SeqCst) {
                        break;
                    }
                }
            });
            *runtime.tracker.lock().expect("tracker mutex") = Some(handle);
        }
        let (terminal_id, handle) = {
            let mut inner = self.inner.lock().expect("terminal manager mutex");
            inner.next_sequence += 1;
            let terminal_id = format!("term-{}-{}", random_hex(4), inner.next_sequence);
            let handle = TerminalHandle {
                terminal_id: terminal_id.clone(),
                pid: root_pid,
                pgid,
            };
            let entry = Arc::new(TerminalEntry {
                handle: handle.clone(),
                runtime: Arc::clone(&runtime),
                released: AtomicBool::new(false),
            });
            inner.entries.insert(terminal_id.clone(), entry);
            (terminal_id, handle)
        };
        let _ = status_cv;
        Ok(TerminalHandle {
            terminal_id,
            ..handle
        })
    }

    fn entry(&self, terminal_id: &str) -> Result<Arc<TerminalEntry>, TerminalError> {
        let inner = self.inner.lock().expect("terminal manager mutex");
        inner
            .entries
            .get(terminal_id)
            .cloned()
            .ok_or_else(|| TerminalError::NotFound(terminal_id.to_string()))
    }

    pub fn output(&self, terminal_id: &str) -> Result<TerminalOutput, TerminalError> {
        let entry = self.entry(terminal_id)?;
        let buffer = entry.runtime.output.lock().expect("output mutex");
        let output = String::from_utf8_lossy(&buffer.bytes).into_owned();
        let truncated = buffer.truncated;
        drop(buffer);
        let status = entry.runtime.status.lock().expect("terminal status mutex");
        let exit = if status.known {
            status.exit.clone()
        } else {
            None
        };
        Ok(TerminalOutput {
            output,
            truncated,
            exit,
        })
    }

    pub fn wait_for_exit(
        &self,
        terminal_id: &str,
        timeout: Option<Duration>,
    ) -> Result<TerminalExit, TerminalError> {
        let entry = self.entry(terminal_id)?;
        entry.runtime.wait_status(timeout)
    }

    pub fn kill(&self, terminal_id: &str) -> Result<StopEvidence, TerminalError> {
        let entry = self.entry(terminal_id)?;
        let evidence = terminate_entry(&entry);
        Ok(evidence)
    }

    pub fn release(&self, terminal_id: &str) -> Result<Option<StopEvidence>, TerminalError> {
        self.release_with_exit(terminal_id)
            .map(|outcome| outcome.evidence)
    }

    /// Same as [`Self::release`], additionally reporting the exit status of the
    /// root process when it had already exited on its own. In that case the
    /// command ran to completion: `evidence` is only `Some` when lingering
    /// descendants had to be reaped, so callers can book the effect as
    /// completed instead of `unknown`.
    pub fn release_with_exit(
        &self,
        terminal_id: &str,
    ) -> Result<ReleaseOutcome, TerminalError> {
        let entry = self.entry(terminal_id)?;
        let exit = {
            let status = entry.runtime.status.lock().expect("terminal status mutex");
            if status.known {
                status.exit.clone()
            } else {
                None
            }
        };
        let evidence = if exit.is_none() {
            Some(terminate_entry(&entry))
        } else {
            // Reap any tracked descendant that outlived the root process.
            let ev = terminate_runtime_tree(&entry.runtime, false);
            if ev.killed_pids.is_empty() && ev.alive_after.is_empty() {
                None
            } else {
                Some(ev)
            }
        };
        entry.released.store(true, Ordering::SeqCst);
        let mut inner = self.inner.lock().expect("terminal manager mutex");
        inner.entries.remove(terminal_id);
        Ok(ReleaseOutcome { evidence, exit })
    }

    pub fn kill_all(&self) -> Vec<StopEvidence> {
        let entries: Vec<Arc<TerminalEntry>> = {
            let inner = self.inner.lock().expect("terminal manager mutex");
            inner.entries.values().cloned().collect()
        };
        let mut out = Vec::new();
        for entry in entries {
            let evidence = terminate_entry(&entry);
            out.push(evidence);
        }
        out
    }

    pub fn active_terminals(&self) -> Vec<TerminalHandle> {
        let inner = self.inner.lock().expect("terminal manager mutex");
        inner
            .entries
            .values()
            .filter(|entry| {
                !entry
                    .runtime
                    .status
                    .lock()
                    .expect("terminal status mutex")
                    .known
            })
            .map(|entry| entry.handle.clone())
            .collect()
    }
}

fn drain_reader<R: Read>(mut reader: R, buffer: Arc<Mutex<OutputBuffer>>) {
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let mut guard = buffer.lock().expect("output mutex");
                guard.append(&chunk[..n]);
            }
            Err(_) => break,
        }
    }
}

#[cfg(unix)]
fn exit_from_status(status: &std::process::ExitStatus) -> TerminalExit {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        TerminalExit::Code { exit_code: code }
    } else if let Some(signal) = status.signal() {
        TerminalExit::Signal { signal }
    } else {
        TerminalExit::Signal { signal: 0 }
    }
}

#[cfg(not(unix))]
fn exit_from_status(status: &std::process::ExitStatus) -> TerminalExit {
    TerminalExit::Code {
        exit_code: status.code().unwrap_or(-1),
    }
}

fn terminate_entry(entry: &Arc<TerminalEntry>) -> StopEvidence {
    let evidence = terminate_runtime_tree(&entry.runtime, true);
    let mut stored = entry.runtime.stop_evidence.lock().expect("stop evidence mutex");
    if stored.is_none() {
        *stored = Some(evidence.clone());
    }
    stored.clone().unwrap_or(evidence)
}

fn terminate_runtime_tree(runtime: &Arc<TerminalRuntime>, from_kill: bool) -> StopEvidence {
    runtime.tracker_stop.store(true, Ordering::SeqCst);
    let evidence = terminate_process_tree(
        runtime.root_pid,
        runtime.pgid,
        &runtime.tracked,
        from_kill,
    );
    runtime.status_cv.notify_all();
    evidence
}

/// Terminates an orphaned process tree after a Runner restart using only the
/// persisted root pid / pgid. Discovery works from the live process table.
pub fn terminate_orphaned_tree(root_pid: u32, pgid: i32) -> StopEvidence {
    let tracked = Mutex::new(BTreeSet::new());
    terminate_process_tree(root_pid, pgid, &tracked, true)
}

fn terminate_process_tree(
    root_pid: u32,
    pgid: i32,
    tracked: &Mutex<BTreeSet<u32>>,
    _from_kill: bool,
) -> StopEvidence {
    #[cfg(unix)]
    {
        let mut tracked_snapshot = tracked.lock().expect("tracked mutex").clone();
        let discovered = discover_descendants(root_pid, pgid, &tracked_snapshot);
        tracked_snapshot.extend(discovered);
        tracked_snapshot.insert(root_pid);
        tracked_snapshot.retain(|pid| *pid > 1 && *pid != std::process::id());
        let mut killed_pids: BTreeSet<u32> = BTreeSet::new();
        let safe_pgid = if pgid > 1 && pgid != unsafe { libc::getpgrp() } {
            pgid
        } else {
            0
        };
        // First wave: kill the process group established by setpgid(0, 0).
        if safe_pgid > 0 {
            let group_members = process_table()
                .into_iter()
                .filter(|proc| proc.pgid == safe_pgid)
                .map(|proc| proc.pid)
                .collect::<Vec<_>>();
            for pid in &group_members {
                if *pid > 1 && *pid != std::process::id() {
                    tracked_snapshot.insert(*pid);
                }
            }
            let rc = unsafe { libc::killpg(safe_pgid, libc::SIGKILL) };
            if rc == 0 {
                for pid in group_members {
                    if pid > 1 && pid != std::process::id() {
                        killed_pids.insert(pid);
                    }
                }
            }
        }
        // Second wave: kill every tracked descendant (covers setsid escapes)
        // and re-scan for children discovered while killing.
        for round in 0..12 {
            let current = {
                let mut set = tracked_snapshot.clone();
                let extra = discover_descendants(root_pid, pgid, &set);
                set.extend(extra);
                set
            };
            for pid in &current {
                tracked_snapshot.insert(*pid);
            }
            for pid in &current {
                if *pid <= 1 || *pid == std::process::id() {
                    continue;
                }
                let rc = unsafe { libc::kill(*pid as libc::pid_t, libc::SIGKILL) };
                if rc == 0 {
                    killed_pids.insert(*pid);
                }
            }
            if round % 2 == 1 {
                thread::sleep(Duration::from_millis(5));
            } else {
                thread::yield_now();
            }
        }
        // Wait briefly for kernel reaping / signals to take effect.
        let deadline = Instant::now() + Duration::from_millis(600);
        loop {
            let alive: Vec<u32> = tracked_snapshot
                .iter()
                .copied()
                .filter(|pid| *pid > 1 && *pid != std::process::id() && process_alive(*pid))
                .collect();
            if alive.is_empty() {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            // One more delivery attempt for anything still alive.
            for pid in &alive {
                unsafe {
                    libc::kill(*pid as libc::pid_t, libc::SIGKILL);
                }
                killed_pids.insert(*pid);
            }
            thread::sleep(Duration::from_millis(10));
        }
        let alive_after: Vec<u32> = tracked_snapshot
            .iter()
            .copied()
            .filter(|pid| *pid > 1 && *pid != std::process::id() && process_alive(*pid))
            .collect();
        tracked_snapshot.extend(alive_after.iter().copied());
        let tracked_pids_final: Vec<u32> = tracked_snapshot.iter().copied().collect();
        let stop_confirmed = alive_after.is_empty();
        StopEvidence {
            root_pid,
            pgid,
            tracked_pids: tracked_pids_final,
            killed_pids: killed_pids.into_iter().collect(),
            alive_after,
            stop_confirmed,
            method: "setpgid+killpg+proc_tree".to_string(),
            captured_at_unix_ms: now_unix_ms(),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (tracked, _from_kill);
        StopEvidence {
            root_pid,
            pgid,
            tracked_pids: vec![root_pid],
            killed_pids: Vec::new(),
            alive_after: vec![root_pid],
            stop_confirmed: false,
            method: "unsupported_platform".to_string(),
            captured_at_unix_ms: now_unix_ms(),
        }
    }
}

#[cfg(unix)]
pub fn process_alive(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        // On Linux, a zombie still answers kill(pid, 0); treat Z as dead.
        #[cfg(target_os = "linux")]
        {
            if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                if let Some(idx) = stat.rfind(')') {
                    let rest = &stat[idx + 1..];
                    if rest.trim_start().starts_with('Z') {
                        return false;
                    }
                }
            }
        }
        true
    } else {
        false
    }
}

#[cfg(not(unix))]
pub fn process_alive(_pid: u32) -> bool {
    false
}

#[derive(Clone, Debug)]
struct ProcInfo {
    pid: u32,
    ppid: u32,
    pgid: i32,
}

#[cfg(unix)]
fn process_table() -> Vec<ProcInfo> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = std::fs::read_dir("/proc") {
            let mut out = Vec::new();
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else { continue };
                let Ok(pid) = name_str.parse::<u32>() else {
                    continue;
                };
                let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                    continue;
                };
                let Some(close_idx) = stat.rfind(')') else {
                    continue;
                };
                let rest: Vec<&str> = stat[close_idx + 1..].split_whitespace().collect();
                if rest.len() < 3 {
                    continue;
                }
                let Ok(ppid) = rest[1].parse::<u32>() else { continue };
                let Ok(pgid) = rest[2].parse::<i32>() else { continue };
                out.push(ProcInfo { pid, ppid, pgid });
            }
            return out;
        }
    }
    if let Ok(output) = Command::new("ps")
        .args(["-eo", "pid=,ppid=,pgid="])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        let mut out = Vec::new();
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 3 {
                continue;
            }
            let Ok(pid) = parts[0].parse::<u32>() else { continue };
            let Ok(ppid) = parts[1].parse::<u32>() else { continue };
            let Ok(pgid) = parts[2].parse::<i32>() else { continue };
            out.push(ProcInfo { pid, ppid, pgid });
        }
        return out;
    }
    Vec::new()
}

#[cfg(not(unix))]
fn process_table() -> Vec<ProcInfo> {
    Vec::new()
}

fn discover_descendants(root_pid: u32, pgid: i32, known: &BTreeSet<u32>) -> BTreeSet<u32> {
    let table = process_table();
    let self_pid = std::process::id();
    let mut seeds: BTreeSet<u32> = BTreeSet::new();
    if root_pid > 1 && root_pid != self_pid {
        seeds.insert(root_pid);
    }
    for pid in known {
        if *pid > 1 && *pid != self_pid {
            seeds.insert(*pid);
        }
    }
    // Same process group members are part of the terminal tree.
    if pgid > 1 {
        for proc in &table {
            if proc.pgid == pgid && proc.pid > 1 && proc.pid != self_pid {
                seeds.insert(proc.pid);
            }
        }
    }
    let mut result: BTreeSet<u32> = BTreeSet::new();
    let mut frontier: Vec<u32> = seeds.into_iter().collect();
    while let Some(pid) = frontier.pop() {
        if !result.insert(pid) {
            continue;
        }
        for proc in &table {
            if proc.ppid == pid && proc.pid > 1 && proc.pid != self_pid && result.insert(proc.pid) {
                frontier.push(proc.pid);
            }
        }
    }
    result
}
