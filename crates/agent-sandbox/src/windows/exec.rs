//! `exec` on Windows: runs the command through srt-win (`exec
//! --write-restricted-token`) as its sandbox user, with Job Object limits,
//! in the chat folder, and prints the same JSON result as on Linux.
//!
//! The chat folder must already grant the srt-win sandbox user write access
//! (the caller sets that ACL, as it chowns the folder to `--run-as` on Linux).

use crate::json::Value;
use crate::options::Options;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_millis(20);

pub fn run(o: &Options) -> Result<Value, String> {
    if o.backend.as_deref() != Some("srt-win") {
        return Err(super::check::NOT_READY.into());
    }
    if o.run_as.is_some() || o.bwrap.is_some() || !o.reads.is_empty() {
        return Err("--run-as, --bwrap and --read are Linux options".into());
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(me);
    cmd.args([srt_win::SRT_WIN_DISPATCH_ARG1, "exec", "--quiet", "--write-restricted-token"]);
    cmd.args(["--memory-mb", &o.memory_mb.to_string()]);
    cmd.args(["--processes", &o.processes.to_string()]);
    cmd.args(["--cpu-seconds", &o.cpu_seconds.to_string()]);
    cmd.args(["--cpu-percent", &o.cpu_percent.min(100).to_string()]);
    for (k, v) in &o.env {
        cmd.args(["--env", &format!("{k}={v}")]);
    }
    cmd.arg("--").args(&o.command);
    cmd.current_dir(&o.dir).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());

    let started = Instant::now();
    let mut child = cmd.spawn().map_err(|e| format!("could not start srt-win: {e}"))?;
    let out_reader = crate::output::spawn_capture(child.stdout.take());
    let err_reader = crate::output::spawn_capture(child.stderr.take());
    let deadline = started + Duration::from_secs(o.timeout_seconds);
    let mut timed_out = false;
    // Killing the broker closes its Job handles (KILL_ON_JOB_CLOSE), which
    // ends the runner and every process the command started.
    let status = loop {
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            break s;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            break child.wait().map_err(|e| e.to_string())?;
        }
        thread::sleep(POLL);
    };
    let (stdout, stdout_cut) = out_reader.join().unwrap_or_default();
    let (stderr, stderr_cut) = err_reader.join().unwrap_or_default();
    Ok(Value::Object(vec![
        ("exit_code", status.code().map(|c| Value::Int(c as i64)).unwrap_or(Value::Null)),
        ("signal", Value::Null),
        ("stopped", if timed_out { Value::text("timeout") } else { Value::Null }),
        ("duration_ms", Value::Int(started.elapsed().as_millis() as i64)),
        ("stdout", Value::Text(stdout)),
        ("stdout_truncated", Value::Bool(stdout_cut)),
        ("stderr", Value::Text(stderr)),
        ("stderr_truncated", Value::Bool(stderr_cut)),
        ("backend", Value::text("srt-win")),
    ]))
}
