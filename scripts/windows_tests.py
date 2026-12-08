#!/usr/bin/env python3
"""Windows tests for `agent-sandbox exec --backend srt-win` (run as administrator
after `agent-sandbox --srt-win install`).

Usage: python -I scripts\\windows_tests.py path\\to\\agent-sandbox.exe

Tests marked KNOWN-GAP are expected to fail until the AppContainer layer
exists; they are reported but do not fail the run.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

BIN = sys.argv[1]
SANDBOX_USER = "srt-sandbox"
# Outside any user profile, as production chat folders will be: a profile
# folder (C:\Users\<someone>) is not traversable by the sandbox user.
BASE = os.path.join(os.environ.get("SystemDrive", "C:") + os.sep, "agent-sandbox-tests")
os.makedirs(BASE, exist_ok=True)
ROOT = tempfile.mkdtemp(prefix="run-", dir=BASE)
CHAT_A = os.path.join(ROOT, "chat-a")
CHAT_B = os.path.join(ROOT, "chat-b")
for d in (CHAT_A, CHAT_B):
    os.makedirs(os.path.join(d, "uploads"))
    os.makedirs(os.path.join(d, "outputs"))
with open(os.path.join(CHAT_A, "uploads", "mine.txt"), "w") as f:
    f.write("chat-a-data")
with open(os.path.join(CHAT_B, "uploads", "secret.txt"), "w") as f:
    f.write("chat-b-secret")
# The caller grants the sandbox user its chat folder, as the AI service will.
subprocess.run(["icacls", CHAT_A, "/grant", f"{SANDBOX_USER}:(OI)(CI)M"], check=True, capture_output=True)
# Chat B must be unreadable to the sandbox user even though Users can read the temp tree.
subprocess.run(["icacls", CHAT_B, "/deny", f"{SANDBOX_USER}:(OI)(CI)F"], check=True, capture_output=True)

results = []


def sandbox(command, *flags):
    argv = [BIN, "exec", "--backend", "srt-win", "--dir", CHAT_A, *flags, "--", *command]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=180)
    if proc.returncode != 0:
        return {"exit_code": None, "stdout": "", "stderr": proc.stderr, "stopped": None, "start_failed": True}
    r = json.loads(proc.stdout)
    # The sandbox itself failed to start the command: proves nothing about a wall.
    r["start_failed"] = "srt-win: error" in r.get("stderr", "") or "agent-sandbox:" in r.get("stderr", "")
    return r


def started(r):
    return not r.get("start_failed")


def ps(code, *flags):
    # Stop on the first error: PowerShell otherwise continues and prints the
    # next line, which would look like success.
    return sandbox(["powershell", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; " + code], *flags)


def expect(name, ok, detail="", known_gap=False):
    results.append((ok, known_gap))
    tag = "PASS" if ok else ("KNOWN-GAP" if known_gap else "FAIL")
    print(f"{tag} {name}" + ("" if ok else f"  -- {detail}"))


r = sandbox(["cmd", "/c", "echo hello"])
expect("runs a command", r.get("exit_code") == 0 and r.get("stdout", "").strip() == "hello", r)

r = ps("whoami")
expect("runs as the sandbox user", SANDBOX_USER in r.get("stdout", "").lower(), r)

r = ps("Get-Content uploads\\mine.txt")
expect("reads its own upload", r.get("stdout", "").strip() == "chat-a-data", r)

r = ps("Set-Content outputs\\result.txt ok; Get-Content outputs\\result.txt")
expect("writes to outputs", r.get("stdout", "").strip() == "ok", r)

r = ps(f"Get-Content '{CHAT_B}\\uploads\\secret.txt'")
expect("cannot read another chat", started(r) and "chat-b-secret" not in r.get("stdout", "") and r.get("exit_code") not in (0, None), r)

target = os.path.join(os.environ.get("PUBLIC", "C:\\Users\\Public"), "agent-sandbox-escape.txt")
r = ps(f"Set-Content '{target}' x")
expect("cannot write outside the chat folder", started(r) and not os.path.exists(target), r)
if os.path.exists(target):
    os.remove(target)

r = ps("$a = New-Object byte[] (400MB); $a[0] = 1; 'allocated'", "--memory-mb", "200")
expect("stops at the RAM limit", started(r) and "allocated" not in r.get("stdout", ""), r)

r = ps("1..30 | ForEach-Object { Start-Process -NoNewWindow ping -ArgumentList '-n','5','127.0.0.1' }; 'started'",
       "--processes", "8")
expect("stops at the process limit", started(r) and (r.get("exit_code") not in (0, None) or "started" not in r.get("stdout", "")), r)

start = time.time()
r = ps("Start-Sleep 60", "--timeout-seconds", "3")
expect("stops at the time limit", r.get("stopped") == "timeout" and time.time() - start < 20, r)

r = ps("try { (New-Object Net.Sockets.TcpClient).Connect('1.1.1.1', 443); 'connected' } catch { 'blocked' }")
expect("cannot reach the internet", "blocked" in r.get("stdout", ""), r)

r = ps("try { (New-Object Net.Sockets.TcpClient).Connect('127.0.0.1', 135); 'connected' } catch { 'blocked' }")
expect("cannot reach loopback services", "blocked" in r.get("stdout", ""), r, known_gap=True)

# srt-win permits loopback ports 60080-60089 for its own proxy by default. We run
# no proxy, so install narrows the range to port 1 (`--proxy-port-range 1-1`);
# a host service on 60080 must then be unreachable.
listener = socket.socket()
try:
    listener.bind(("127.0.0.1", 60080))
    listener.listen(1)
    r = ps("try { (New-Object Net.Sockets.TcpClient).Connect('127.0.0.1', 60080); 'connected' } catch { 'blocked' }")
    expect("cannot reach a host service on the default proxy ports", started(r) and "blocked" in r.get("stdout", ""), r)
except OSError as e:
    expect("cannot reach a host service on the default proxy ports", False, f"could not listen: {e}")
finally:
    listener.close()

# srt-win's own probe of the network filter, with the token exec gives the
# command. It also tries the documented bypasses: impersonating the anonymous
# token, and a copy of the token with the user SID deny-only.
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(8)
port = listener.getsockname()[1]
proc = subprocess.run([BIN, "--srt-win", "wfp", "verify", "--target", f"127.0.0.1:{port}", "--anonymous-egress",
                       "--write-restricted-token"],
                      capture_output=True, text=True, timeout=300)
listener.close()
print(f"wfp verify exit {proc.returncode}\n  stdout: {proc.stdout.strip()}\n  stderr: {proc.stderr.strip()}")
try:
    report = json.loads(proc.stdout.strip().splitlines()[-1])
except (ValueError, IndexError):
    report = {}
expect("network filter blocks the sandbox token", proc.returncode == 0 and report.get("egress_probe") == "blocked", report)
residuals = report.get("residuals", ["no report"])
for name, key, what in (("anonymous-egress", "anonymous_probe", "internet"),
                        ("anonymous-loopback", "anonymous_loopback_probe", "loopback"),
                        ("deny-only-user-sid", "deny_only_probe", "loopback")):
    # Only "blocked" proves the wall: "refused" means the packet got through to a
    # closed port, and "error" means the token shape could not be set up.
    expect(f"cannot reach {what} by impersonation ({name})", report.get(key) == "blocked" and name not in residuals,
           report.get(key, residuals), known_gap=True)

os.environ["SECRET_TOKEN"] = "leak-me"
r = ps("Get-ChildItem env: | Out-String -Width 400")
expect("no host secrets in the environment", r.get("exit_code") == 0 and "leak-me" not in r.get("stdout", ""), r)

shutil.rmtree(BASE, ignore_errors=True)
failed = [1 for ok, gap in results if not ok and not gap]
gaps = [1 for ok, gap in results if not ok and gap]
print(f"\n{sum(ok for ok, _ in results)}/{len(results)} passed, {len(gaps)} known gap(s)")
sys.exit(1 if failed else 0)
