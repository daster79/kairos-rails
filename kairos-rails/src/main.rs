use anyhow::{ensure, Result};

fn run() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    ensure!(
        args.next().as_deref() == Some(std::ffi::OsStr::new("peer-work-task"))
            && args.next().is_none(),
        "Expected peer-work-task with no additional arguments"
    );
    kairos_rails::peer_work::task_stdio()
}

fn main() {
    if let Err(error) = run() {
        eprintln!("Kairos Rails: {error}");
        std::process::exit(1);
    }
}
