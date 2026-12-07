use std::path::PathBuf;

#[derive(Clone)]
pub struct Options {
    pub dir: PathBuf,
    pub reads: Vec<PathBuf>,
    pub env: Vec<(String, String)>,
    pub run_as: Option<String>,
    pub memory_mb: u64,
    pub processes: u64,
    pub cpu_seconds: u64,
    pub cpu_percent: u64,
    pub timeout_seconds: u64,
    pub max_file_mb: u64,
    pub command: Vec<String>,
    /// `landlock` or `bubblewrap`; chosen by `check` when not given.
    pub backend: Option<String>,
    pub bwrap: Option<PathBuf>,
    /// Internal: set on the second stage, already inside bubblewrap.
    pub inside_bwrap: bool,
}

pub const USAGE: &str = "  agent-sandbox exec --dir <folder> [--read <path>]... [--env KEY=VALUE]...
                    [--run-as <user>] [--memory-mb 1024] [--processes 64]
                    [--cpu-seconds 120] [--cpu-percent 100] [--timeout-seconds 120]
                    [--max-file-mb 100] [--backend landlock|bubblewrap|srt-win] [--bwrap <path>]
                    -- <command> [args...]";

impl Options {
    pub fn parse(args: &[String]) -> Result<Options, String> {
        let mut o = Options {
            dir: PathBuf::new(),
            reads: Vec::new(),
            env: Vec::new(),
            run_as: None,
            memory_mb: 1024,
            processes: 64,
            cpu_seconds: 120,
            cpu_percent: 100,
            timeout_seconds: 120,
            max_file_mb: 100,
            command: Vec::new(),
            backend: None,
            bwrap: None,
            inside_bwrap: false,
        };
        let mut i = 0;
        while i < args.len() {
            let flag = args[i].as_str();
            if flag == "--" {
                o.command = args[i + 1..].to_vec();
                break;
            }
            if flag == "--inside-bwrap" {
                o.inside_bwrap = true;
                i += 1;
                continue;
            }
            let value = args.get(i + 1).ok_or_else(|| format!("{flag} needs a value"))?;
            match flag {
                "--dir" => o.dir = PathBuf::from(value),
                "--read" => o.reads.push(PathBuf::from(value)),
                "--env" => {
                    let (k, v) = value.split_once('=').ok_or("--env takes KEY=VALUE")?;
                    o.env.push((k.to_string(), v.to_string()));
                }
                "--run-as" => o.run_as = Some(value.clone()),
                "--memory-mb" => o.memory_mb = number(flag, value)?,
                "--processes" => o.processes = number(flag, value)?,
                "--cpu-seconds" => o.cpu_seconds = number(flag, value)?,
                "--cpu-percent" => o.cpu_percent = number(flag, value)?,
                "--timeout-seconds" => o.timeout_seconds = number(flag, value)?,
                "--max-file-mb" => o.max_file_mb = number(flag, value)?,
                "--backend" => match value.as_str() {
                    "landlock" | "bubblewrap" | "srt-win" => o.backend = Some(value.clone()),
                    _ => return Err("--backend takes landlock, bubblewrap or srt-win".into()),
                },
                "--bwrap" => o.bwrap = Some(PathBuf::from(value)),
                _ => return Err(format!("unknown option {flag}")),
            }
            i += 2;
        }
        if o.dir.as_os_str().is_empty() {
            return Err("--dir is required".into());
        }
        if !o.dir.is_absolute() || !o.dir.is_dir() {
            return Err("--dir must be an existing absolute folder".into());
        }
        if o.command.is_empty() {
            return Err("missing -- <command>".into());
        }
        Ok(o)
    }

    /// The same options as arguments, for the inner process started inside the
    /// resource scope.
    #[cfg(target_os = "linux")]
    pub fn to_args(&self) -> Vec<String> {
        let mut a = vec!["--dir".to_string(), self.dir.display().to_string()];
        for r in &self.reads {
            a.extend(["--read".to_string(), r.display().to_string()]);
        }
        for (k, v) in &self.env {
            a.extend(["--env".to_string(), format!("{k}={v}")]);
        }
        if let Some(u) = &self.run_as {
            a.extend(["--run-as".to_string(), u.clone()]);
        }
        for (flag, n) in [
            ("--memory-mb", self.memory_mb),
            ("--processes", self.processes),
            ("--cpu-seconds", self.cpu_seconds),
            ("--cpu-percent", self.cpu_percent),
            ("--timeout-seconds", self.timeout_seconds),
            ("--max-file-mb", self.max_file_mb),
        ] {
            a.extend([flag.to_string(), n.to_string()]);
        }
        if let Some(b) = &self.backend {
            a.extend(["--backend".to_string(), b.clone()]);
        }
        if let Some(p) = &self.bwrap {
            a.extend(["--bwrap".to_string(), p.display().to_string()]);
        }
        if self.inside_bwrap {
            a.push("--inside-bwrap".to_string());
        }
        a.push("--".to_string());
        a.extend(self.command.iter().cloned());
        a
    }
}

fn number(flag: &str, value: &str) -> Result<u64, String> {
    value.parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(|| format!("{flag} takes a positive number"))
}
