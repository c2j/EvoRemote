mod common;

use std::time::{Duration, Instant};

use evoremote_runner::{
    TerminalError, TerminalExit, TerminalManager, TerminalSpec, process_alive,
    terminate_orphaned_tree,
};

const FIXTURE_BIN: &str = env!("CARGO_BIN_EXE_evoremote-process-tree-fixture");

fn wait_for_file(path: &std::path::Path) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            let trimmed = text.trim().to_string();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
        assert!(Instant::now() < deadline, "file never appeared: {}", path.display());
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_until_dead(pids: &[u32]) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if pids.iter().all(|pid| !process_alive(*pid)) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "processes still alive: {:?}",
            pids.iter()
                .filter(|pid| process_alive(**pid))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn terminal_kill_stops_group_and_escaped_descendants_with_evidence() {
    let env = common::TestEnv::new("terminal-tree");
    let workspace = env.dir.join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let group_file = env.dir.join("group.pid");
    let escaped_file = env.dir.join("escaped.pid");
    let ready_file = env.dir.join("ready");

    let manager = TerminalManager::new();
    let mut spec = TerminalSpec::new(FIXTURE_BIN);
    spec.args = vec![
        group_file.to_string_lossy().into_owned(),
        escaped_file.to_string_lossy().into_owned(),
        ready_file.to_string_lossy().into_owned(),
    ];
    spec.cwd = Some(workspace.to_string_lossy().into_owned());
    let handle = manager.spawn(spec).expect("spawn fixture");

    let output = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let output = manager.output(&handle.terminal_id).unwrap();
            if output.output.contains("READY") {
                break output;
            }
            assert!(Instant::now() < deadline, "fixture not ready: {:?}", output);
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    assert!(output.output.contains("READY"));
    assert!(output.exit.is_none());
    assert_eq!(handle.pgid, handle.pid as i32, "setpgid(0,0) establishes own group");

    let group_pid: u32 = wait_for_file(&group_file).parse().unwrap();
    let escaped_pid: u32 = wait_for_file(&escaped_file).parse().unwrap();
    assert_ne!(group_pid, handle.pid);
    assert_ne!(escaped_pid, handle.pid);
    assert!(process_alive(group_pid));
    assert!(process_alive(escaped_pid));
    assert_eq!(manager.active_terminals().len(), 1);

    let evidence = manager.kill(&handle.terminal_id).expect("kill tree");
    assert_eq!(evidence.root_pid, handle.pid);
    assert_eq!(evidence.pgid, handle.pgid);
    assert_eq!(evidence.method, "setpgid+killpg+proc_tree");
    assert!(evidence.stop_confirmed, "evidence={evidence:?}");
    assert!(evidence.alive_after.is_empty(), "evidence={evidence:?}");
    assert!(evidence.captured_at_unix_ms > 0);
    for pid in [handle.pid, group_pid, escaped_pid] {
        assert!(
            evidence.tracked_pids.contains(&pid),
            "tracked_pids missing {pid}: {evidence:?}"
        );
    }
    assert!(!evidence.killed_pids.is_empty(), "evidence={evidence:?}");
    wait_until_dead(&[handle.pid, group_pid, escaped_pid]);

    let exit = manager
        .wait_for_exit(&handle.terminal_id, Some(Duration::from_secs(2)))
        .expect("exit after kill");
    assert!(
        matches!(exit, TerminalExit::Signal { signal: 9 }),
        "unexpected exit: {exit:?}"
    );
    let _ = manager.release(&handle.terminal_id).expect("release");
    assert!(manager.active_terminals().is_empty());
}

#[test]
fn terminal_wait_exit_output_limit_timeout_and_kill_are_enforced() {
    let manager = TerminalManager::new();

    let mut spec = TerminalSpec::new("sh");
    spec.args = vec!["-c".to_string(), "printf hello; exit 7".to_string()];
    let handle = manager.spawn(spec).expect("spawn exit 7");
    let exit = manager
        .wait_for_exit(&handle.terminal_id, Some(Duration::from_secs(5)))
        .expect("waitable exit");
    assert_eq!(exit, TerminalExit::Code { exit_code: 7 });
    let output = manager.output(&handle.terminal_id).unwrap();
    assert_eq!(output.output, "hello");
    assert!(!output.truncated);
    assert_eq!(output.exit, Some(exit));
    assert!(manager.release(&handle.terminal_id).unwrap().is_none());
    assert!(manager.active_terminals().is_empty());

    let mut spec = TerminalSpec::new("sh");
    spec.args = vec!["-c".to_string(), "printf 1234567890".to_string()];
    spec.output_byte_limit = Some(4);
    let handle = manager.spawn(spec).expect("spawn limited output");
    let exit = manager
        .wait_for_exit(&handle.terminal_id, Some(Duration::from_secs(5)))
        .expect("limited exit");
    assert_eq!(exit, TerminalExit::Code { exit_code: 0 });
    let output = manager.output(&handle.terminal_id).unwrap();
    assert_eq!(output.output, "1234");
    assert!(output.truncated);
    let _ = manager.release(&handle.terminal_id).unwrap();

    let mut spec = TerminalSpec::new("sh");
    spec.args = vec!["-c".to_string(), "sleep 30".to_string()];
    let handle = manager.spawn(spec).expect("spawn long command");
    let timed_out = manager
        .wait_for_exit(&handle.terminal_id, Some(Duration::from_millis(120)))
        .expect_err("wait should time out");
    assert!(matches!(timed_out, TerminalError::Timeout(_)), "{timed_out:?}");
    assert_eq!(manager.active_terminals().len(), 1);

    let evidence = manager.kill(&handle.terminal_id).expect("kill long command");
    assert!(evidence.stop_confirmed, "evidence={evidence:?}");
    assert!(evidence.alive_after.is_empty());
    assert!(evidence.killed_pids.contains(&handle.pid));
    wait_until_dead(&[handle.pid]);
    let exit = manager
        .wait_for_exit(&handle.terminal_id, Some(Duration::from_secs(2)))
        .expect("killed exit");
    assert!(
        matches!(exit, TerminalExit::Signal { signal: 9 }),
        "unexpected exit: {exit:?}"
    );
    let _ = manager.release(&handle.terminal_id).unwrap();
    assert!(manager.active_terminals().is_empty());
}

#[test]
fn orphaned_process_tree_is_discovered_from_process_table_and_killed() {
    let env = common::TestEnv::new("terminal-orphan");
    std::fs::create_dir_all(&env.dir).unwrap();
    let group_file = env.dir.join("group.pid");
    let escaped_file = env.dir.join("escaped.pid");
    let ready_file = env.dir.join("ready");

    let mut command = std::process::Command::new(FIXTURE_BIN);
    command
        .arg(&group_file)
        .arg(&escaped_file)
        .arg(&ready_file)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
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
    let mut child = command.spawn().expect("spawn orphan fixture");
    let root_pid = child.id();
    let waiter = std::thread::spawn(move || {
        let _ = child.wait();
    });

    let group_pid: u32 = wait_for_file(&group_file).parse().unwrap();
    let escaped_pid: u32 = wait_for_file(&escaped_file).parse().unwrap();
    let _ = wait_for_file(&ready_file);
    assert!(process_alive(group_pid));
    assert!(process_alive(escaped_pid));

    let evidence = terminate_orphaned_tree(root_pid, root_pid as i32);
    assert_eq!(evidence.root_pid, root_pid);
    assert_eq!(evidence.method, "setpgid+killpg+proc_tree");
    assert!(evidence.stop_confirmed, "evidence={evidence:?}");
    assert!(evidence.alive_after.is_empty(), "evidence={evidence:?}");
    for pid in [root_pid, group_pid, escaped_pid] {
        assert!(
            evidence.tracked_pids.contains(&pid),
            "tracked_pids missing {pid}: {evidence:?}"
        );
    }
    wait_until_dead(&[root_pid, group_pid, escaped_pid]);
    waiter.join().unwrap();
}
