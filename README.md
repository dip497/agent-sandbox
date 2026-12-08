# agent-sandbox

Runs one command for an AI agent inside an OS-level sandbox:

- **one folder:** the command can read and write only its chat folder, plus paths you pass with `--read` (read-only);
- **no network:** no internet and no loopback;
- **limits:** RAM, process count, CPU time, CPU share, wall-clock timeout and file size;
- **no secrets:** the host environment is cleared; only `--env` values get in.

No containers and no virtual machines. One static binary (about 520 KB on Linux), written in Rust.

> **Status: early.** Linux is tested and in use for testing. Windows builds and passes its tests in CI, but `check` still refuses on Windows (see [Windows](#windows)).

## Usage

```text
agent-sandbox check [--bwrap <path>]      report what this machine can confine (JSON); exit 1 = refuse
agent-sandbox exec --dir <folder> [--read <path>]... [--env KEY=VALUE]...
                   [--run-as <user>] [--memory-mb 1024] [--processes 64]
                   [--cpu-seconds 120] [--cpu-percent 100] [--timeout-seconds 120]
                   [--max-file-mb 100] [--backend landlock|bubblewrap|srt-win] [--bwrap <path>]
                   -- <command> [args...]
```

`exec` prints one JSON object:

```json
{"exit_code": 0, "signal": null, "stopped": null, "duration_ms": 41,
 "stdout": "...", "stdout_truncated": false, "stderr": "", "stderr_truncated": false,
 "backend": "bubblewrap"}
```

- `stopped` is `null`, `"timeout"`, `"memory_limit"` or `"cpu_time_limit"`.
- Output keeps the first 20,000 and last 10,000 bytes of each stream.
- Exit code 1 with a message on stderr means the sandbox itself could not start; the command did not run.

Example:

```bash
sudo agent-sandbox exec --dir /srv/chats/42 --run-as ft-sandbox \
  --read /usr/local/lib/agent-sandbox/python --env MPLBACKEND=Agg \
  -- /usr/local/lib/agent-sandbox/python/bin/python3 -c 'print(open("uploads/a.csv").read())'
```

## Linux

Two backends; `check` picks one, or pass `--backend`.

| | bubblewrap (preferred) | Landlock |
|---|---|---|
| File walls | own mount namespace: only system dirs (read-only) and the chat folder exist | Landlock rules on the real file system |
| Needs | unprivileged user namespaces; a bundled static `bwrap` 0.13.1 | kernel Landlock ABI ≥ 6 with signal scoping, or ABI ≥ 1 with `--run-as` |

Both backends add:

- **seccomp:** blocks every `socket()` except AF_UNIX `socketpair`, new user namespaces, TIOCSTI/TIOCLINUX, and 30+ other syscalls; the x32 and non-x86_64 ABIs are killed;
- **cgroup v2:** via `systemd-run --scope` (`MemoryMax`, `MemorySwapMax=0`, `TasksMax`, `CPUQuota` when the cpu controller is present);
- **rlimits:** CPU seconds, file size and core 0, plus `no_new_privs` and `--clearenv`.

Running as root requires `--run-as <user>`.

**Ubuntu 24.04:** unprivileged user namespaces are restricted by AppArmor. Load the profile in `packaging/apparmor/agent-sandbox-bwrap` (replace `@BWRAP_PATH@`). Install the binaries where the sandbox user can read them, for example `/usr/local/lib/agent-sandbox`.

Tested on Ubuntu 24.04 (desktop, server, GitHub runner) and RHEL 9.7, in both backends, as root with `--run-as` and as a normal user.

## Windows

Windows uses `srt-win` from Anthropic's sandbox-runtime, copied into `vendor/srt-win-src`, with Job Object limits added. It is built into the same binary (`agent-sandbox --srt-win ...`):

- a dedicated `srt-sandbox` user;
- a write-restricted token;
- a WFP network filter keyed on that user;
- a Job Object for RAM, process count, CPU time and CPU share.

Setup (administrator): `agent-sandbox --srt-win install --proxy-port-range 1-1`, then grant `srt-sandbox` modify rights on each chat folder. Chat folders must be outside user profiles. `--proxy-port-range 1-1` matters: by default srt-win lets the sandbox user reach loopback ports 60080–60089 (meant for its own proxy, which agent-sandbox does not run).

`exec --backend srt-win` works. `check` refuses on purpose until the following are tested:

- impersonation bypasses of the network filter (anonymous token, deny-only token): `scripts/windows_tests.py` probes these as known gaps;
- an AppContainer layer, if those probes get through;
- `stopped: "memory_limit"`, which is not reported on Windows yet.

## Bundled Python

`scripts/build-python.sh dist` builds a relocatable CPython 3.12 (python-build-standalone) with pandas, openpyxl, matplotlib, python-docx, python-pptx, pypdf, pdfplumber, reportlab, lxml and defusedxml. It is about 126 MB compressed. Mount it with `--read`.

## Build and test

```bash
# Linux
rustup target add x86_64-unknown-linux-musl
cargo build --release -p agent-sandbox --target x86_64-unknown-linux-musl
scripts/build-bwrap.sh dist && scripts/build-python.sh dist
sudo python3 -I scripts/escape_tests.py <binary> --backend bubblewrap --run-as <user>
sudo python3 -I scripts/python_tests.py <binary> dist/python --backend bubblewrap --run-as <user>

# Windows (administrator)
cargo build --release -p agent-sandbox
target\release\agent-sandbox.exe --srt-win install --proxy-port-range 1-1
python -I scripts\windows_tests.py target\release\agent-sandbox.exe
```

CI (`.github/workflows/agent-sandbox.yml`) runs these on Ubuntu 24.04 (both backends) and Windows Server 2022 and 2025.

## Source and license

Apache-2.0. Copied from [anthropics/sandbox-runtime](https://github.com/anthropics/sandbox-runtime); see `NOTICE`. The original TypeScript tree (`src/`, `test/`, `package.json`) and its README (`docs/upstream-srt-README.md`) are kept as a reference copy. `agent-sandbox` does not use them.
