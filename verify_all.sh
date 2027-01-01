#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="${PYTHON_BIN:-python3}"

echo "=== Track 8.1 Workspace2Bench Pro Verification ==="
echo "Root: $ROOT_DIR"
"$PYTHON_BIN" --version

echo "--- [1/4] Hygiene gate (no local home paths, no AppleDouble ._*) ---"
"$PYTHON_BIN" - <<'PY'
from pathlib import Path
import re
import sys

root = Path(".")
home_re = re.compile(r"/" + r"Users/[A-Za-z0-9._-]+/")
bad_paths = []
apple_junk = []
for p in root.rglob("*"):
    rel = p.relative_to(root)
    if any(part in {".git", "__pycache__", ".pytest_cache", "dist", "build", "release"} for part in rel.parts):
        continue
    if p.name.startswith("._"):
        apple_junk.append(str(rel))
    if p.is_file() and p.suffix in {".py", ".md", ".sh", ".toml", ".json", ".txt", ".svg"}:
        txt = p.read_text(encoding="utf-8", errors="ignore")
        if home_re.search(txt):
            bad_paths.append(str(rel))

if apple_junk:
    print("FAIL: AppleDouble junk found:", apple_junk, file=sys.stderr)
    sys.exit(1)
if bad_paths:
    print("FAIL: Local home path found:", bad_paths, file=sys.stderr)
    sys.exit(1)
print("Hygiene OK: 0 AppleDouble, 0 local home paths.")
PY

echo "--- [2/4] Pytest suite ---"
PYTHONPATH=. "$PYTHON_BIN" -m pytest -q

echo "--- [3/4] 24-task Certification + Non-Oracle Baseline CLI (clean tmp export) ---"
TMP_OUT="$(mktemp -d)"
trap 'rm -rf "$TMP_OUT"' EXIT
PYTHONPATH=. "$PYTHON_BIN" benchmarks/run_w2b_pro_benchmark.py --export-dir "$TMP_OUT" --svg-out "$TMP_OUT/w2b_pro_benchmark_chart.svg"

echo "--- [4/4] Optional gitleaks check ---"
if command -v gitleaks >/dev/null 2>&1; then
    gitleaks detect --no-git --redact --source "$ROOT_DIR"
else
    echo "gitleaks not installed in this environment; skipping optional check."
fi

echo "=== ALL TRACK 8.1 WORKSPACE2BENCH CHECKS PASSED ==="
