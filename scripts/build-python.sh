#!/usr/bin/env bash
# Builds the Python that sandboxed commands run: a standalone CPython
# (python-build-standalone, glibc 2.17+, no system Python needed) with the
# packages agents use on files. Mounted read-only into the sandbox with
# `exec --read <dir>`.
#
#   scripts/build-python.sh [output-dir]   -> <output-dir>/python/bin/python3 (default: dist/)
set -euo pipefail

PBS_RELEASE=20261201
PYTHON_VERSION=3.12.16
# The Python libraries Anthropic's Apache-2.0 document skills (github.com/anthropics/skills:
# skills/docx, pptx, pdf, xlsx) call, minus markitdown (pulls onnxruntime, ~80 MB).
PACKAGES=(pandas openpyxl matplotlib python-docx python-pptx pypdf pdfplumber reportlab lxml defusedxml)
OUT=$(realpath -m "${1:-dist}")
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

ASSET="cpython-${PYTHON_VERSION}+${PBS_RELEASE}-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"
curl -fsSL --retry 3 -o "$WORK/python.tar.gz" \
  "https://github.com/astral-sh/python-build-standalone/releases/download/${PBS_RELEASE}/${ASSET}"
rm -rf "$OUT/python"
mkdir -p "$OUT"
tar -xzf "$WORK/python.tar.gz" -C "$OUT"

PY="$OUT/python/bin/python3"
# -I and PYTHONNOUSERSITE keep the build machine's user site-packages out: pip
# would otherwise skip packages it finds there and the bundle would miss them.
export PYTHONNOUSERSITE=1
"$PY" -I -m pip install --quiet --isolated --no-cache-dir --disable-pip-version-check --only-binary=:all: "${PACKAGES[@]}"
# Test suites and pip are not needed at run time.
find "$OUT/python/lib" -type d \( -name tests -o -name test \) -path "*site-packages*" -prune -exec rm -rf {} +
"$PY" -I -m pip uninstall --quiet --yes pip
# Bytecode is written at build time so the read-only copy never needs to write it.
"$PY" -I -m compileall -q "$OUT/python/lib" >/dev/null || true
"$PY" -I -c "import pandas, openpyxl, matplotlib, docx, pptx, pypdf, pdfplumber, reportlab, lxml; print('python', __import__('sys').version.split()[0], 'pandas', pandas.__version__, 'matplotlib', matplotlib.__version__)"
du -sh "$OUT/python" | cut -f1
