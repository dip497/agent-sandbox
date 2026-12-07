//! Runs inside the resource scope.
//!
//! Landlock backend: drops to the sandbox user, applies Landlock and seccomp,
//! then replaces itself with the command.
//!
//! Bubblewrap backend, two stages: outside, drop to the sandbox user and
//! replace itself with bwrap (new user, PID, network, IPC, UTS and cgroup
//! namespaces; only system folders and the chat folder mounted); inside, this
//! binary runs again (`--inside-bwrap`), adds Landlock and seccomp, and starts
//! the command.

use super::landlock::{self, Ruleset};
use super::options::Options;
use super::seccomp;
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Programs and libraries a command may read and run. Missing paths are skipped.
const SYSTEM_READ_EXECUTE: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib64"];
/// Files a program needs at start-up and public, non-secret system tables:
/// Python's mimetypes reads /etc/mime.types whenever it exists (and fails if it
/// cannot), fontconfig reads /etc/fonts.
const SYSTEM_READ_FILES: &[&str] =
    &["/etc/ld.so.cache", "/etc/localtime", "/etc/alternatives", "/etc/mime.types", "/etc/fonts"];
const DEVICES_READ_WRITE: &[&str] = &["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"];
const SCRATCH_DIR: &str = ".tmp";
/// Where this binary is mounted inside the bubblewrap sandbox.
const SELF_INSIDE: &str = "/run/agent-sandbox/agent-sandbox";

pub fn run(o: &Options) -> io::Error {
    if o.backend.as_deref() == Some("bubblewrap") && !o.inside_bwrap {
        return start_bubblewrap(o);
    }
    match prepare(o) {
        Ok(()) => {}
        Err(e) => return e,
    }
    let program = match CString::new(o.command[0].as_bytes()) {
        Ok(p) => p,
        Err(_) => return io::Error::new(io::ErrorKind::InvalidInput, "command contains NUL"),
    };
    let argv: Vec<CString> = o.command.iter().filter_map(|a| CString::new(a.as_bytes()).ok()).collect();
    let mut argv_ptrs: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let env = environment(o);
    let mut env_ptrs: Vec<*const libc::c_char> = env.iter().map(|e| e.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());
    unsafe { libc::execvpe(program.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr()) };
    io::Error::last_os_error()
}

fn limits_and_user(o: &Options) -> io::Result<()> {
    unsafe { libc::setsid() };
    step("core-dump limit", set_limit(libc::RLIMIT_CORE as i32, 0))?;
    step("CPU-time limit", set_limit(libc::RLIMIT_CPU as i32, o.cpu_seconds))?;
    step("file-size limit", set_limit(libc::RLIMIT_FSIZE as i32, o.max_file_mb * 1024 * 1024))?;
    if let Some(user) = &o.run_as {
        step("switching user", drop_to(user))?;
    }
    if unsafe { libc::geteuid() } == 0 && !o.inside_bwrap {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "refusing to run a command as root; pass --run-as"));
    }
    let _ = std::fs::create_dir(o.dir.join(SCRATCH_DIR));
    Ok(())
}

fn start_bubblewrap(o: &Options) -> io::Error {
    if let Err(e) = limits_and_user(o) {
        return e;
    }
    let Some(bwrap) = &o.bwrap else {
        return io::Error::new(io::ErrorKind::NotFound, "no bwrap path");
    };
    let me = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mut args: Vec<String> = vec![
        "--unshare-all".into(),
        "--die-with-parent".into(),
        "--new-session".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--clearenv".into(),
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
        "--tmpfs".into(),
        "/tmp".into(),
    ];
    for p in SYSTEM_READ_EXECUTE.iter().chain(SYSTEM_READ_FILES) {
        args.extend(["--ro-bind-try".into(), p.to_string(), p.to_string()]);
    }
    for p in &o.reads {
        let p = p.display().to_string();
        args.extend(["--ro-bind".into(), p.clone(), p]);
    }
    let dir = o.dir.display().to_string();
    args.extend(["--bind".into(), dir.clone(), dir.clone(), "--chdir".into(), dir]);
    args.extend(["--ro-bind".into(), me.display().to_string(), SELF_INSIDE.into()]);
    let mut second = o.clone();
    second.run_as = None;
    second.inside_bwrap = true;
    args.push("--".into());
    args.push(SELF_INSIDE.into());
    args.push("_inner".into());
    args.extend(second.to_args());

    let program = match CString::new(bwrap.as_os_str().as_bytes()) {
        Ok(p) => p,
        Err(_) => return io::Error::new(io::ErrorKind::InvalidInput, "bwrap path contains NUL"),
    };
    let argv: Vec<CString> = std::iter::once(program.clone())
        .chain(args.iter().filter_map(|a| CString::new(a.as_bytes()).ok()))
        .collect();
    let mut argv_ptrs: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let env_ptrs: [*const libc::c_char; 1] = [std::ptr::null()];
    unsafe { libc::execve(program.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr()) };
    step::<()>("starting bwrap", Err(io::Error::last_os_error())).unwrap_err()
}

fn prepare(o: &Options) -> io::Result<()> {
    limits_and_user(o)?;

    let abi = super::check::landlock_abi();
    let rules = step("landlock ruleset", Ruleset::new(abi))?;
    for p in SYSTEM_READ_EXECUTE {
        step(p, rules.allow(Path::new(p), landlock::READ_EXECUTE))?;
    }
    for p in SYSTEM_READ_FILES {
        step(p, rules.allow(Path::new(p), landlock::READ_ONLY))?;
    }
    for p in DEVICES_READ_WRITE {
        step(p, rules.allow(Path::new(p), landlock::READ_WRITE_FILE))?;
    }
    for p in &o.reads {
        step("--read path", rules.allow(p, landlock::READ_EXECUTE))?;
    }
    step("chat folder rule", rules.allow(&o.dir, landlock::folder_rights_without_execute(rules.abi())))?;

    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    step("landlock restrict", rules.restrict_self())?;
    step("entering chat folder", std::env::set_current_dir(&o.dir))?;
    step("seccomp filter", seccomp::install())
}

fn step<T>(what: &str, r: io::Result<T>) -> io::Result<T> {
    r.map_err(|e| io::Error::new(e.kind(), format!("{what}: {e}")))
}

fn set_limit(resource: i32, value: u64) -> io::Result<()> {
    let limit = libc::rlimit { rlim_cur: value, rlim_max: value };
    if unsafe { libc::setrlimit(resource as _, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn drop_to(user: &str) -> io::Result<()> {
    let name = CString::new(user).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad user name"))?;
    let pw = unsafe { libc::getpwnam(name.as_ptr()) };
    if pw.is_null() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("no such user {user}")));
    }
    let (uid, gid) = unsafe { ((*pw).pw_uid, (*pw).pw_gid) };
    if uid == 0 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "--run-as must not be root"));
    }
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setuid(0) == 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "could not give up root"));
        }
    }
    Ok(())
}

fn environment(o: &Options) -> Vec<CString> {
    let dir = o.dir.as_os_str().as_bytes();
    let mut vars: Vec<(String, Vec<u8>)> = vec![
        ("PATH".into(), b"/usr/local/bin:/usr/bin:/bin".to_vec()),
        ("HOME".into(), dir.to_vec()),
        ("TMPDIR".into(), [dir, b"/", SCRATCH_DIR.as_bytes()].concat()),
        ("LANG".into(), b"C.UTF-8".to_vec()),
        ("PYTHONUTF8".into(), b"1".to_vec()),
        ("PYTHONDONTWRITEBYTECODE".into(), b"1".to_vec()),
    ];
    for (k, v) in &o.env {
        vars.retain(|(name, _)| name != k);
        vars.push((k.clone(), v.as_bytes().to_vec()));
    }
    vars.into_iter()
        .filter_map(|(k, v)| CString::new([k.as_bytes(), b"=", &v].concat()).ok())
        .collect()
}
