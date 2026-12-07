use crate::json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const MIN_BWRAP: (u32, u32, u32) = (0, 12, 0);
/// Landlock alone is enough (same user as the caller) from ABI 6 with signal
/// scoping. From ABI 1 it is used only with --run-as: a separate user stops
/// signals, and the seccomp filter bans creating any socket, which covers what
/// ABI 4 (TCP) and ABI 6 (abstract Unix sockets) would add.
pub const MIN_LANDLOCK_ABI: i64 = 6;
pub const MIN_LANDLOCK_ABI_SEPARATE_USER: i64 = 1;

pub struct Report {
    pub kernel: String,
    pub bwrap: BwrapStatus,
    pub user_namespaces: Result<(), String>,
    pub landlock_abi: i64,
    pub seccomp: bool,
    pub cgroup: CgroupStatus,
}

pub struct BwrapStatus {
    pub path: Option<PathBuf>,
    pub version: Option<(u32, u32, u32)>,
    pub works: Result<(), String>,
}

pub struct CgroupStatus {
    pub own_path: Option<PathBuf>,
    /// Controllers a new systemd scope gets: the user manager's when not root,
    /// system.slice's when root.
    pub controllers: Vec<String>,
    pub systemd_run: Option<PathBuf>,
}

pub enum Backend {
    Bubblewrap,
    Landlock,
    Refuse(Vec<String>),
}

impl Report {
    pub fn gather(bwrap_override: Option<&Path>) -> Report {
        let bwrap_path = bwrap_override.map(Path::to_path_buf).or_else(bundled_bwrap).or_else(|| find_on_path("bwrap"));
        let bwrap = BwrapStatus {
            version: bwrap_path.as_deref().and_then(bwrap_version),
            works: match bwrap_path.as_deref() {
                Some(p) => try_bwrap(p),
                None => Err("bwrap not found".into()),
            },
            path: bwrap_path,
        };
        Report {
            kernel: fs::read_to_string("/proc/sys/kernel/osrelease")
                .map(|s| s.trim().to_string())
                .unwrap_or_default(),
            bwrap,
            user_namespaces: try_user_namespace(),
            landlock_abi: landlock_abi(),
            seccomp: seccomp_available(),
            cgroup: cgroup_status(),
        }
    }

    pub fn backend(&self) -> Backend {
        let mut reasons = Vec::new();
        if self.cgroup.systemd_run.is_none() {
            reasons.push("systemd-run not found (limits are applied through a systemd scope)".to_string());
        }
        for needed in ["memory", "pids"] {
            if !self.cgroup.controllers.iter().any(|c| c == needed) {
                reasons.push(format!("cgroup controller '{needed}' not delegated"));
            }
        }
        if !self.seccomp {
            reasons.push("seccomp not available".to_string());
        }
        if !reasons.is_empty() {
            return Backend::Refuse(reasons);
        }
        let bwrap_new_enough = self.bwrap.version.map(|v| v >= MIN_BWRAP).unwrap_or(false);
        if self.bwrap.works.is_ok() && bwrap_new_enough {
            return Backend::Bubblewrap;
        }
        if self.landlock_abi >= MIN_LANDLOCK_ABI_SEPARATE_USER {
            return Backend::Landlock;
        }
        let mut reasons = vec![format!(
            "landlock ABI {} is below {MIN_LANDLOCK_ABI_SEPARATE_USER}",
            self.landlock_abi
        )];
        match (&self.bwrap.works, bwrap_new_enough) {
            (Err(e), _) => reasons.push(format!("bwrap unusable: {e}")),
            (Ok(()), false) => reasons.push("bwrap older than 0.12.0 (CVE-2026-87766)".to_string()),
            _ => {}
        }
        Backend::Refuse(reasons)
    }

    /// True when the Landlock backend must run commands as a separate user.
    pub fn requires_run_as(&self) -> bool {
        !(self.landlock_abi >= MIN_LANDLOCK_ABI && super::landlock::signals_scoped())
    }

    pub fn to_json(&self) -> Value {
        let backend = match self.backend() {
            Backend::Bubblewrap => Value::Object(vec![("name", Value::text("bubblewrap"))]),
            Backend::Landlock => Value::Object(vec![("name", Value::text("landlock"))]),
            Backend::Refuse(reasons) => Value::Object(vec![
                ("name", Value::text("refuse")),
                ("reasons", Value::List(reasons.into_iter().map(Value::Text).collect())),
            ]),
        };
        Value::Object(vec![
            ("os", Value::text("linux")),
            ("kernel", Value::text(self.kernel.clone())),
            ("backend", backend),
            (
                "bubblewrap",
                Value::Object(vec![
                    ("path", text_or_null(self.bwrap.path.as_ref().map(|p| p.display().to_string()))),
                    (
                        "version",
                        text_or_null(self.bwrap.version.map(|(a, b, c)| format!("{a}.{b}.{c}"))),
                    ),
                    ("works", result_json(&self.bwrap.works)),
                ]),
            ),
            ("user_namespaces", result_json(&self.user_namespaces)),
            ("landlock_abi", Value::Int(self.landlock_abi)),
            ("landlock_signal_scoping", Value::Bool(self.landlock_abi >= MIN_LANDLOCK_ABI && super::landlock::signals_scoped())),
            ("landlock_requires_run_as", Value::Bool(self.requires_run_as())),
            ("seccomp", Value::Bool(self.seccomp)),
            (
                "cgroup",
                Value::Object(vec![
                    ("own_path", text_or_null(self.cgroup.own_path.as_ref().map(|p| p.display().to_string()))),
                    (
                        "controllers",
                        Value::List(self.cgroup.controllers.iter().cloned().map(Value::Text).collect()),
                    ),
                    (
                        "systemd_run",
                        text_or_null(self.cgroup.systemd_run.as_ref().map(|p| p.display().to_string())),
                    ),
                ]),
            ),
            ("cpu_share_limit", Value::Bool(self.cgroup.controllers.iter().any(|c| c == "cpu"))),
        ])
    }
}

fn text_or_null(s: Option<String>) -> Value {
    s.map(Value::Text).unwrap_or(Value::Null)
}

fn result_json(r: &Result<(), String>) -> Value {
    match r {
        Ok(()) => Value::Object(vec![("ok", Value::Bool(true))]),
        Err(e) => Value::Object(vec![("ok", Value::Bool(false)), ("error", Value::text(e.clone()))]),
    }
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH")?
        .to_str()?
        .split(':')
        .map(|dir| Path::new(dir).join(name))
        .find(|p| p.is_file())
}

/// A `bwrap` shipped next to this binary wins over the distribution's.
fn bundled_bwrap() -> Option<PathBuf> {
    let me = std::env::current_exe().ok()?;
    let candidate = me.parent()?.join("bwrap");
    candidate.is_file().then_some(candidate)
}

pub fn bwrap_new_enough(version: Option<(u32, u32, u32)>) -> bool {
    version.map(|v| v >= MIN_BWRAP).unwrap_or(false)
}

fn bwrap_version(path: &Path) -> Option<(u32, u32, u32)> {
    let out = Command::new(path).arg("--version").output().ok()?;
    parse_version(&String::from_utf8_lossy(&out.stdout))
}

pub fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let word = text.split_whitespace().find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()))?;
    let mut parts = word.split('.').map(|p| p.parse::<u32>().ok());
    Some((parts.next()??, parts.next().flatten().unwrap_or(0), parts.next().flatten().unwrap_or(0)))
}

fn try_bwrap(path: &Path) -> Result<(), String> {
    let out = Command::new(path)
        .args(["--ro-bind", "/", "/", "--unshare-user", "--unshare-net", "--unshare-pid", "--", "/bin/true"])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn try_user_namespace() -> Result<(), String> {
    // A child that creates a user namespace and maps its uid; AppArmor's
    // unprivileged-userns restriction fails the uid_map write, not unshare().
    unsafe {
        let pid = libc::fork();
        if pid < 0 {
            return Err("fork failed".into());
        }
        if pid == 0 {
            let uid = libc::getuid();
            if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                libc::_exit(2);
            }
            let ok = fs::write("/proc/self/setgroups", "deny").is_ok()
                && fs::write("/proc/self/uid_map", format!("0 {uid} 1")).is_ok();
            libc::_exit(if ok { 0 } else { 3 });
        }
        let mut status = 0;
        libc::waitpid(pid, &mut status, 0);
        match libc::WEXITSTATUS(status) {
            0 => Ok(()),
            2 => Err("unshare(CLONE_NEWUSER) refused".into()),
            _ => Err("uid_map write refused (AppArmor or SELinux restriction)".into()),
        }
    }
}

pub fn landlock_abi() -> i64 {
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_long = 1;
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        0
    } else {
        abi as i64
    }
}

fn seccomp_available() -> bool {
    unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) >= 0 }
}

fn cgroup_status() -> CgroupStatus {
    let own_path = fs::read_to_string("/proc/self/cgroup").ok().and_then(|s| {
        s.lines()
            .find_map(|l| l.strip_prefix("0::"))
            .map(|rel| Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/')))
    });
    let uid = unsafe { libc::geteuid() };
    let scope_parent = if uid == 0 {
        PathBuf::from("/sys/fs/cgroup/system.slice")
    } else {
        PathBuf::from(format!("/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service"))
    };
    let controllers = fs::read_to_string(scope_parent.join("cgroup.controllers"))
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();
    CgroupStatus { own_path, controllers, systemd_run: find_on_path("systemd-run") }
}

#[cfg(test)]
mod tests {
    use super::parse_version;

    #[test]
    fn reads_bwrap_version_line() {
        assert_eq!(parse_version("bubblewrap 0.9.0\n"), Some((0, 9, 0)));
        assert_eq!(parse_version("bubblewrap 0.12\n"), Some((0, 12, 0)));
        assert_eq!(parse_version("nonsense"), None);
    }
}
