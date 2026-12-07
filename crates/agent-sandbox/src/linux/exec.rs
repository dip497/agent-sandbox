//! `exec`: starts the command in its own systemd scope (RAM, process and CPU
//! limits enforced by cgroup v2), waits with a wall-clock limit, kills the
//! whole scope at the end so nothing it started keeps running, and prints the
//! result as JSON.

use super::check::{Backend, Report};
use super::options::Options;
use crate::json::Value;
use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const OUTPUT_HEAD_BYTES: usize = 20_000;
const OUTPUT_TAIL_BYTES: usize = 10_000;
const OUTPUT_READ_LIMIT: usize = 8 * 1024 * 1024;
const POLL: Duration = Duration::from_millis(20);

pub fn run(o: &Options) -> Result<Value, String> {
    let report = Report::gather(o.bwrap.as_deref());
    let backend = choose_backend(o, &report)?;
    let mut inner = o.clone();
    inner.backend = Some(backend.to_string());
    inner.bwrap = report.bwrap.path.clone();
    let user_manager = unsafe { libc::geteuid() } != 0;
    let unit = format!(
        "agent-sandbox-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
    );
    let me = std::env::current_exe().map_err(|e| e.to_string())?;

    let mut cmd = Command::new("systemd-run");
    if user_manager {
        cmd.arg("--user");
    }
    cmd.args(["--scope", "--quiet", "--collect", &format!("--unit={unit}")]);
    cmd.args(["-p", &format!("MemoryMax={}M", o.memory_mb), "-p", "MemorySwapMax=0"]);
    cmd.args(["-p", &format!("TasksMax={}", o.processes)]);
    if report.cgroup.controllers.iter().any(|c| c == "cpu") {
        cmd.args(["-p", &format!("CPUQuota={}%", o.cpu_percent)]);
    }
    cmd.arg("--").arg(&me).arg("_inner").args(inner.to_args());
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());

    let started = Instant::now();
    let mut child = cmd.spawn().map_err(|e| format!("could not start systemd-run: {e}"))?;
    let out_reader = spawn_capture(child.stdout.take());
    let err_reader = spawn_capture(child.stderr.take());

    let deadline = started + Duration::from_secs(o.timeout_seconds);
    let mut timed_out = false;
    let mut scope_cgroup: Option<std::path::PathBuf> = None;
    let mut oom_kills = 0u64;
    let status = loop {
        if scope_cgroup.is_none() {
            scope_cgroup = cgroup_of(child.id(), &unit);
        }
        if let Some(cg) = &scope_cgroup {
            oom_kills = oom_kills.max(oom_kill_count(cg));
        }
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            break s;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            kill_scope(&unit, user_manager);
            break child.wait().map_err(|e| e.to_string())?;
        }
        thread::sleep(POLL);
    };
    let duration = started.elapsed();
    kill_scope(&unit, user_manager);
    let (stdout, stdout_cut) = out_reader.join().unwrap_or_default();
    let (stderr, stderr_cut) = err_reader.join().unwrap_or_default();

    use std::os::unix::process::ExitStatusExt;
    // bwrap is the command's parent inside the sandbox and reports a signal
    // death as exit code 128 + signal.
    let signal = status.signal().or_else(|| {
        status.code().filter(|c| backend == "bubblewrap" && *c > 128 && *c < 160).map(|c| c - 128)
    });
    let stopped = if timed_out {
        Value::text("timeout")
    } else if oom_kills > 0 || signal == Some(libc::SIGKILL) {
        Value::text("memory_limit")
    } else if signal == Some(libc::SIGXCPU) {
        Value::text("cpu_time_limit")
    } else {
        Value::Null
    };
    Ok(Value::Object(vec![
        ("exit_code", status.code().map(|c| Value::Int(c as i64)).unwrap_or(Value::Null)),
        ("signal", signal.map(|s| Value::Int(s as i64)).unwrap_or(Value::Null)),
        ("stopped", stopped),
        ("duration_ms", Value::Int(duration.as_millis() as i64)),
        ("stdout", Value::Text(stdout)),
        ("stdout_truncated", Value::Bool(stdout_cut)),
        ("stderr", Value::Text(stderr)),
        ("stderr_truncated", Value::Bool(stderr_cut)),
        ("backend", Value::text(backend)),
    ]))
}

/// The scope's cgroup folder, once systemd-run has moved the process into it.
fn cgroup_of(pid: u32, unit: &str) -> Option<std::path::PathBuf> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let rel = text.lines().find_map(|l| l.strip_prefix("0::"))?;
    rel.contains(unit).then(|| std::path::Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/')))
}

/// OOM kills recorded for the scope. Read while it runs: when the kernel kills
/// a process at MemoryMax, systemd may stop the rest of the scope with SIGTERM
/// (Ubuntu's default OOMPolicy for scopes), so the exit status alone does not
/// say why the command ended.
fn oom_kill_count(cgroup: &std::path::Path) -> u64 {
    std::fs::read_to_string(cgroup.join("memory.events"))
        .ok()
        .and_then(|t| t.lines().find_map(|l| l.strip_prefix("oom_kill ").and_then(|n| n.trim().parse().ok())))
        .unwrap_or(0)
}

fn choose_backend(o: &Options, report: &Report) -> Result<&'static str, String> {
    let bwrap_ready = report.bwrap.works.is_ok() && super::check::bwrap_new_enough(report.bwrap.version);
    let landlock_ready = report.landlock_abi >= super::check::MIN_LANDLOCK_ABI_SEPARATE_USER;
    if let Backend::Refuse(reasons) = report.backend() {
        if o.backend.is_none() {
            return Err(format!("this machine cannot confine commands: {}", reasons.join("; ")));
        }
    }
    let chosen = match o.backend.as_deref() {
        Some("bubblewrap") if !bwrap_ready => {
            return Err(format!(
                "bubblewrap is not usable here: {}",
                report.bwrap.works.as_ref().err().cloned().unwrap_or_else(|| "older than 0.12.0".into())
            ))
        }
        Some("bubblewrap") => "bubblewrap",
        Some(_) if !landlock_ready => return Err("Landlock is not available on this kernel".into()),
        Some(_) => "landlock",
        None => match report.backend() {
            Backend::Bubblewrap => "bubblewrap",
            _ => "landlock",
        },
    };
    if chosen == "landlock" && o.run_as.is_none() && report.requires_run_as() {
        return Err(format!(
            "Landlock ABI {} here cannot isolate signals on its own; run as root with --run-as <sandbox user> \
             so commands run under a different user",
            report.landlock_abi
        ));
    }
    Ok(chosen)
}

fn kill_scope(unit: &str, user_manager: bool) {
    let mut cmd = Command::new("systemctl");
    if user_manager {
        cmd.arg("--user");
    }
    let _ = cmd
        .args(["kill", "--signal=KILL", &format!("{unit}.scope")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn spawn_capture<R: Read + Send + 'static>(source: Option<R>) -> thread::JoinHandle<(String, bool)> {
    thread::spawn(move || {
        let mut all = Vec::new();
        if let Some(mut r) = source {
            let mut buf = [0u8; 8192];
            loop {
                match r.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) if all.len() < OUTPUT_READ_LIMIT => all.extend_from_slice(&buf[..n]),
                    Ok(_) => {}
                }
            }
        }
        keep_head_and_tail(&all)
    })
}

pub fn keep_head_and_tail(bytes: &[u8]) -> (String, bool) {
    if bytes.len() <= OUTPUT_HEAD_BYTES + OUTPUT_TAIL_BYTES {
        return (String::from_utf8_lossy(bytes).into_owned(), false);
    }
    let cut = bytes.len() - OUTPUT_HEAD_BYTES - OUTPUT_TAIL_BYTES;
    let text = format!(
        "{}\n\n[… {cut} bytes of output cut …]\n\n{}",
        String::from_utf8_lossy(&bytes[..OUTPUT_HEAD_BYTES]),
        String::from_utf8_lossy(&bytes[bytes.len() - OUTPUT_TAIL_BYTES..])
    );
    (text, true)
}

#[cfg(test)]
mod tests {
    use super::keep_head_and_tail;

    #[test]
    fn long_output_keeps_start_and_end() {
        let bytes: Vec<u8> = (0..40_000).map(|i| b'a' + (i % 26) as u8).collect();
        let (text, cut) = keep_head_and_tail(&bytes);
        assert!(cut);
        assert!(text.contains("[… 10000 bytes of output cut …]"));
        assert!(text.ends_with(&String::from_utf8_lossy(&bytes[30_000..]).into_owned()));
    }
}
