use crate::json::Value;
use std::process::Command;

pub const NOT_READY: &str = "Windows sandbox not enabled yet: srt-win's network fence can be bypassed by \
     anonymous or derived-token impersonation; the AppContainer layer is still to be added and tested";

/// Runs `srt-win status` through this binary and reports it; the backend is
/// always `refuse` until the AppContainer layer exists.
pub fn report() -> Value {
    let me = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
    let status = Command::new(&me).args([srt_win::SRT_WIN_DISPATCH_ARG1, "status"]).output();
    let (code, text) = match status {
        Ok(out) => (
            out.status.code().map(|c| Value::Int(c as i64)).unwrap_or(Value::Null),
            Value::Text(String::from_utf8_lossy(&out.stdout).trim().to_string()),
        ),
        Err(e) => (Value::Null, Value::Text(e.to_string())),
    };
    Value::Object(vec![
        ("os", Value::text("windows")),
        (
            "backend",
            Value::Object(vec![("name", Value::text("refuse")), ("reasons", Value::List(vec![Value::text(NOT_READY)]))]),
        ),
        ("srt_win_status_exit_code", code),
        ("srt_win_status", text),
    ])
}
