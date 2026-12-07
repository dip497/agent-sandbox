#!/usr/bin/env python3
"""File-work tests for `agent-sandbox exec` with the bundled Python.

Usage: python3 -I scripts/python_tests.py /path/to/agent-sandbox /path/to/python [exec options...]

/path/to/python is the folder built by scripts/build-python.sh (it contains
bin/python3). The tests make an xlsx, docx, pptx and pdf with that Python
outside the sandbox, then inside the sandbox read each one and write a chart,
a report and a deck to outputs/, as an agent would.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

BIN, PYDIR = sys.argv[1], os.path.realpath(sys.argv[2])
EXTRA = sys.argv[3:]
RUN_AS = EXTRA[EXTRA.index("--run-as") + 1] if "--run-as" in EXTRA else None
PY = os.path.join(PYDIR, "bin", "python3")
ROOT = tempfile.mkdtemp(prefix="agent-sandbox-pytests-")
CHAT = os.path.join(ROOT, "chat")
UPLOADS = os.path.join(CHAT, "uploads")
os.makedirs(UPLOADS)
os.makedirs(os.path.join(CHAT, "outputs"))

MAKE_FIXTURES = r"""
import sys, openpyxl, docx, pptx
from reportlab.pdfgen import canvas
d = sys.argv[1]
wb = openpyxl.Workbook(); ws = wb.active; ws.title = "Tickets"
ws.append(["Category", "Open", "Closed"])
for row in [("Network", 12, 30), ("Email", 5, 41), ("VPN", 9, 17), ("Printer", 3, 8)]:
    ws.append(row)
wb.save(f"{d}/tickets.xlsx")
doc = docx.Document(); doc.add_heading("VPN runbook", 1); doc.add_paragraph("Error 809 means UDP 500 is blocked."); doc.save(f"{d}/runbook.docx")
deck = pptx.Presentation(); s = deck.slides.add_slide(deck.slide_layouts[1]); s.shapes.title.text = "Q3 review"; deck.save(f"{d}/review.pptx")
c = canvas.Canvas(f"{d}/policy.pdf"); c.drawString(72, 720, "Password policy: 14 characters minimum."); c.save()
"""
subprocess.run([PY, "-I", "-c", MAKE_FIXTURES, UPLOADS], check=True)

if RUN_AS:
    import pwd

    os.chmod(ROOT, 0o711)
    account = pwd.getpwnam(RUN_AS)
    for top, dirs, files in os.walk(CHAT):
        for name in [top] + [os.path.join(top, n) for n in dirs + files]:
            os.chown(name, account.pw_uid, account.pw_gid)

results = []


def run(code):
    argv = [BIN, "exec", "--dir", CHAT, "--read", PYDIR, "--env", "MPLBACKEND=Agg", *EXTRA,
            "--", PY, "-I", "-c", code]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=180)
    if proc.returncode != 0:
        return {"exit_code": None, "stdout": "", "stderr": proc.stderr}
    return json.loads(proc.stdout)


def expect(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -- {detail}"))


def magic(path, prefix):
    try:
        with open(path, "rb") as f:
            return f.read(len(prefix)) == prefix
    except OSError:
        return False


r = run("import pandas as pd; df = pd.read_excel('uploads/tickets.xlsx'); print(int(df['Open'].sum()), int(df['Closed'].sum()))")
expect("pandas reads xlsx", r.get("exit_code") == 0 and r.get("stdout", "").strip() == "29 96", r)

r = run(
    "import pandas as pd, matplotlib.pyplot as plt\n"
    "df = pd.read_excel('uploads/tickets.xlsx')\n"
    "df.plot.bar(x='Category', y=['Open', 'Closed']); plt.tight_layout(); plt.savefig('outputs/tickets.png')\n"
    "print('saved')"
)
expect("matplotlib writes a chart", r.get("exit_code") == 0 and magic(os.path.join(CHAT, "outputs", "tickets.png"), b"\x89PNG"), r)

r = run("import docx; print(docx.Document('uploads/runbook.docx').paragraphs[1].text)")
expect("python-docx reads docx", "UDP 500" in r.get("stdout", ""), r)

r = run("import pptx; print(pptx.Presentation('uploads/review.pptx').slides[0].shapes.title.text)")
expect("python-pptx reads pptx", r.get("stdout", "").strip() == "Q3 review", r)

r = run("import pdfplumber; print(pdfplumber.open('uploads/policy.pdf').pages[0].extract_text())")
expect("pdfplumber reads pdf", "14 characters" in r.get("stdout", ""), r)

r = run(
    "import docx\n"
    "d = docx.Document(); d.add_heading('Ticket summary', 1)\n"
    "d.add_picture('outputs/tickets.png'); d.save('outputs/summary.docx'); print('ok')"
)
expect("writes a docx report with the chart", magic(os.path.join(CHAT, "outputs", "summary.docx"), b"PK"), r)

r = run(
    "import openpyxl\n"
    "wb = openpyxl.load_workbook('uploads/tickets.xlsx'); ws = wb['Tickets']\n"
    "ws['D1'] = 'Total'\n"
    "for i in range(2, 6): ws[f'D{i}'] = f'=B{i}+C{i}'\n"
    "wb.save('outputs/tickets-with-totals.xlsx'); print('ok')"
)
expect("openpyxl writes formulas", magic(os.path.join(CHAT, "outputs", "tickets-with-totals.xlsx"), b"PK"), r)

r = run(f"open('{PYDIR}/lib/agent-was-here', 'w')")
expect("bundled Python is read-only", r.get("exit_code") not in (0, None) and not os.path.exists(f"{PYDIR}/lib/agent-was-here"), r)

shutil.rmtree(ROOT, ignore_errors=True)
print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
