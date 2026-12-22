use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use evoremote_protocol::RunnerId;
use evoremote_runner::state::RunnerStore;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(dir) = args.next() else {
        eprintln!("usage: evoremote-runner-lock-probe <state_dir> <runner_id>");
        return ExitCode::from(64);
    };
    let Some(runner_id) = args.next() else {
        eprintln!("usage: evoremote-runner-lock-probe <state_dir> <runner_id>");
        return ExitCode::from(64);
    };
    let Ok(runner_id) = RunnerId::new(runner_id) else {
        eprintln!("invalid runner id");
        return ExitCode::from(64);
    };
    match RunnerStore::open(std::path::Path::new(&dir), runner_id) {
        Ok(store) => {
            println!("LOCKED {}", store.incarnation());
            use std::io::Write;
            let _ = std::io::stdout().flush();
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        }
        Err(err) => {
            println!("ERROR {}", err.code());
            ExitCode::from(2)
        }
    }
}
