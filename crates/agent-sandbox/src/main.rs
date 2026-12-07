mod json;
#[cfg(target_os = "linux")]
mod linux;

use std::process::ExitCode;

fn usage() -> String {
    let mut u = String::from("usage:\n  agent-sandbox check [--bwrap <path>]   report what this machine can confine (JSON)\n");
    #[cfg(target_os = "linux")]
    {
        u.push_str(linux::options::USAGE);
        u.push('\n');
    }
    u
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check") => check(&args[1..]),
        #[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn exec(args: &[String]) -> ExitCode {
    let options = match linux::options::Options::parse(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("agent-sandbox: {e}\n{}", usage());
            return ExitCode::from(2);
        }
    };
    match linux::exec::run(&options) {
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
    let options = match linux::options::Options::parse(args) {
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

#[cfg(not(target_os = "linux"))]
fn check(_args: &[String]) -> ExitCode {
    eprintln!("check is not built for this operating system yet");
    ExitCode::from(1)
}
