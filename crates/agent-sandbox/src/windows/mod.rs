//! Windows: the engine is Anthropic's srt-win (vendor/srt-win-src, Apache-2.0)
//! built into this binary and reached through its multicall entry
//! (`agent-sandbox --srt-win <srt-win arguments>`), patched to set Job Object
//! memory, process, CPU-time and CPU-rate limits.
//!
//! Not enabled for automatic use: srt-win's network fence has documented
//! bypasses (a thread impersonating the anonymous token or a derived
//! deny-only token reaches loopback and the network), so `check` refuses until
//! the AppContainer layer is added and tested on Windows Server.
//! `exec --backend srt-win` runs it for testing only.

pub mod check;
pub mod exec;
