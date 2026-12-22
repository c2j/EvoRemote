use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: process_tree_fixture <group_pid_file> <escaped_pid_file> <ready_file>");
        std::process::exit(2);
    }
    let group_file = &args[1];
    let escaped_file = &args[2];
    let ready_file = &args[3];

    let mut group_child = Command::new("sleep")
        .arg("300")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn group child");

    let mut escaped_command = Command::new("sleep");
    escaped_command
        .arg("300")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            escaped_command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut escaped_child = escaped_command.spawn().expect("spawn escaped child");

    std::fs::write(group_file, format!("{}\n", group_child.id())).expect("write group pid");
    std::fs::write(escaped_file, format!("{}\n", escaped_child.id())).expect("write escaped pid");
    std::fs::write(ready_file, b"ready\n").expect("write ready marker");
    println!("READY");
    thread::sleep(Duration::from_secs(300));
    let _ = group_child.wait();
    let _ = escaped_child.wait();
}
