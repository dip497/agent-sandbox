mod json;
mod options;
mod output;
#[cfg(windows)]
mod windows;
#[cfg(target_os = "linux")]
mod linux;

use std::process::ExitCode;

fn usage() -> String {
    format!(
        "usage:\n  agent-sandbox check [--bwrap <path>]   report what this machine can confine (JSON)\n{}\n",
        options::USAGE
    )
}

fn main() -> ExitCode {
    #[cfg(windows)]
    if std::env::args().nth(1).as_deref() == Some(srt_win::SRT_WIN_DISPATCH_ARG1) {
        let code = srt_win::run_from_args(std::env::args_os());
        return ExitCode::from(code.clamp(0, 255) as u8);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check") => check(&args[1..]),
        Some("exec") => exec(&args[1..]),
        #[cfg(target_os = "linux")]
        Some("_inner") => inner(&args[1..]),
        _ => {
            eprintln!("{}", usage());
            ExitCode::from(2)
        }
    }
}

#[cfg(target_os = "linux")]
fn check(args: &[String]) -> ExitCode {
    let bwrap = match args {
        [] => None,
        [flag, path] if flag == "--bwrap" => Some(std::path::Path::new(path)),
        _ => {
            eprintln!("{}", usage());
            return ExitCode::from(2);
        }
    };
    let report = linux::check::Report::gather(bwrap);
    println!("{}", report.to_json().render());
    match report.backend() {
        linux::check::Backend::Refuse(_) => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    }
}

fn exec(args: &[String]) -> ExitCode {
    let options = match options::Options::parse(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("agent-sandbox: {e}\n{}", usage());
            return ExitCode::from(2);
        }
    };
    #[cfg(target_os = "linux")]
    let result = linux::exec::run(&options);
    #[cfg(windows)]
    let result = windows::exec::run(&options);
    #[cfg(not(any(target_os = "linux", windows)))]
    let result: Result<json::Value, String> = Err("not built for this operating system".into());
    match result {
        Ok(result) => {
            println!("{}", result.render());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("agent-sandbox: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(target_os = "linux")]
fn inner(args: &[String]) -> ExitCode {
    let options = match options::Options::parse(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("agent-sandbox: {e}");
            return ExitCode::from(125);
        }
    };
    let err = linux::inner::run(&options);
    eprintln!("agent-sandbox: could not start the command: {err}");
    ExitCode::from(125)
}

#[cfg(windows)]
fn check(_args: &[String]) -> ExitCode {
    println!("{}", windows::check::report().render());
    ExitCode::from(1)
}

#[cfg(not(any(target_os = "linux", windows)))]
fn check(_args: &[String]) -> ExitCode {
    eprintln!("check is not built for this operating system");
    ExitCode::from(1)
}
