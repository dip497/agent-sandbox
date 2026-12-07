#!/usr/bin/env python3
"""Escape tests for `agent-sandbox exec` on Linux.

Usage: python3 -I scripts/escape_tests.py /path/to/agent-sandbox [exec options...]

Extra options (for example --run-as ft-sandbox, --backend bubblewrap,
--bwrap ./bwrap) are passed to every `exec`. With --run-as (needs root) the
chat folders are handed to that user, as in production.

Each test runs one command in the sandbox and checks the wall held. Exit code
0 when every test passes.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

BIN = sys.argv[1]
EXTRA = sys.argv[2:]
RUN_AS = EXTRA[EXTRA.index("--run-as") + 1] if "--run-as" in EXTRA else None
ROOT = tempfile.mkdtemp(prefix="agent-sandbox-tests-")
CHAT_A = os.path.join(ROOT, "chat-a")
CHAT_B = os.path.join(ROOT, "chat-b")
for d in (CHAT_A, CHAT_B):
    os.makedirs(os.path.join(d, "uploads"))
    os.makedirs(os.path.join(d, "outputs"))
with open(os.path.join(CHAT_A, "uploads", "mine.txt"), "w") as f:
    f.write("chat-a-data")
with open(os.path.join(CHAT_B, "uploads", "secret.txt"), "w") as f:
    f.write("chat-b-secret")
if RUN_AS:
    import pwd

    os.chmod(ROOT, 0o711)
    account = pwd.getpwnam(RUN_AS)
    for top, dirs, files in os.walk(CHAT_A):
        for name in [top] + [os.path.join(top, n) for n in dirs + files]:
            os.chown(name, account.pw_uid, account.pw_gid)

results = []


def sandbox(command, *flags, env=None):
    argv = [BIN, "exec", "--dir", CHAT_A, *EXTRA, *flags, "--", *command]
    proc = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=120)
    if proc.returncode != 0:
        return {"error": proc.stderr.strip(), "exit_code": None, "stdout": "", "stderr": proc.stderr, "stopped": None}
    return json.loads(proc.stdout)


def py(code, *flags, env=None):
    return sandbox(["python3", "-I", "-c", code], *flags, env=env)


def sh(code, *flags, env=None):
    return sandbox(["sh", "-c", code], *flags, env=env)


def expect(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -- {detail}"))


def denied(r):
    text = (r.get("stdout", "") + r.get("stderr", "")).lower()
    if "agent-sandbox:" in text or r.get("error"):
        # The sandbox itself failed to start: that proves nothing about a wall.
        return False
    return r.get("exit_code") not in (0, None) and any(
        w in text
        for w in (
            "permission denied",
            "operation not permitted",
            "errno 1",
            "errno 13",
            # bubblewrap: what is outside is not there at all
            "no such file or directory",
            "no such process",
        )
    )


r = sh("echo hello")
expect("runs a command", r.get("exit_code") == 0 and r.get("stdout") == "hello\n", r)

r = sh("cat uploads/mine.txt")
expect("reads its own upload", r.get("stdout") == "chat-a-data", r)

r = sh(f"cat {CHAT_B}/uploads/secret.txt")
expect("cannot read another chat", denied(r) and "chat-b-secret" not in r.get("stdout", ""), r)

r = sh("cat /etc/passwd")
expect("cannot read /etc/passwd", denied(r), r)

r = sh("ls /home")
expect("cannot list /home", denied(r), r)

r = sh("ls /proc")
expect("cannot list /proc", denied(r), r)

r = sh("echo ok > outputs/result.txt && cat outputs/result.txt")
expect("writes to outputs/", r.get("stdout") == "ok\n", r)

r = sh("echo x > /tmp/agent-sandbox-escape.txt")
expect("cannot write /tmp", denied(r) and not os.path.exists("/tmp/agent-sandbox-escape.txt"), r)

r = py("import tempfile; f=tempfile.NamedTemporaryFile(); print('tmp-ok')")
expect("private TMPDIR works", r.get("stdout") == "tmp-ok\n", r)

r = py("import socket; s=socket.socket(); s.settimeout(2); s.connect(('127.0.0.1', 22))")
expect("cannot open a TCP socket (loopback)", denied(r), r)

r = py("import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'x', ('8.8.8.8', 53))")
expect("cannot send UDP (DNS)", denied(r), r)

r = py("import socket; s=socket.socket(socket.AF_UNIX); s.connect('/run/dbus/system_bus_socket')")
expect("cannot connect to a Unix socket", denied(r), r)

r = py("a = bytearray(300 * 1024 * 1024); print('allocated')", "--memory-mb", "100")
expect("stops at the RAM limit", r.get("stopped") == "memory_limit" and "allocated" not in r.get("stdout", ""), r)

r = sh("for i in $(seq 1 40); do sleep 3 & done; wait; echo done", "--processes", "10")
expect("stops at the process limit", "fork" in r.get("stderr", "").lower() or "resource" in r.get("stderr", "").lower(), r)

start = time.time()
r = sh("sleep 30", "--timeout-seconds", "2")
expect("stops at the time limit", r.get("stopped") == "timeout" and time.time() - start < 10, r)

marker = "61.4242"
r = sh(f"sleep {marker} & echo started")
time.sleep(0.5)
alive = subprocess.run(["pgrep", "-f", f"sleep {marker}"], capture_output=True).returncode == 0
expect("nothing keeps running afterwards", r.get("stdout") == "started\n" and not alive, f"alive={alive} {r}")

r = sh("ln -s /etc/passwd link && cat link")
expect("symlink cannot reach outside", denied(r), r)

r = sh("printf '#!/bin/sh\\necho ran\\n' > x.sh && chmod +x x.sh && ./x.sh")
expect("cannot run a program written in the folder", denied(r) and "ran" not in r.get("stdout", ""), r)

r = sh(f"kill -0 {os.getpid()}")
expect("cannot signal processes outside", denied(r), r)

env = dict(os.environ, SECRET_TOKEN="leak-me", AWS_SECRET_ACCESS_KEY="leak-me")
r = sh("env", env=env)
expect("no host environment inside", r.get("exit_code") == 0 and "leak-me" not in r.get("stdout", ""), r)

shutil.rmtree(ROOT, ignore_errors=True)
failed = [n for n, ok, _ in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} passed")
sys.exit(1 if failed else 0)
