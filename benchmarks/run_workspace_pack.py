"""6-task multi-file Workspace2Bench & Workspace2Dataset runner (AIHT2027 Track 8.1).

Demonstrates end-to-end:
- Unpatched seed baseline fails cleanly (0/6 pass)
- Deterministic multi-step agent patch trajectories pass (6/6 PASS)
- Clean workspace reset restores exact SHA-256 seed snapshots (6/6 match)
- Independent replay reproduces exact final artifact SHA-256 & scores (6/6 match)
- Calibration diagnostics: PARTIAL score + anti-circular CHEAT_DETECTED rejection
- Workspace2Dataset export to JSONL and Apache Parquet (when PyArrow present)
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.workspace2bench import (  # noqa: E402
    IsolatedWorkspace,
    RubricCheck,
    TaskSpec,
    VerdictStatus,
    export_dataset_jsonl,
    export_dataset_parquet,
    replay_and_certify_trajectory,
    run_agent_on_task,
)


def _run_py(ws_dir: Path, script: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, script, *args],
        cwd=ws_dir,
        capture_output=True,
        text=True,
        env=env,
        timeout=10.0,
    )


def _task1_py_bugfix() -> tuple[TaskSpec, list[tuple[str, dict[str, Any]]]]:
    def verify(ws: Path) -> list[RubricCheck]:
        res_unit = _run_py(ws, "-m", "unittest", "tests/test_invoice.py")
        # Independent hidden edge cases preventing hardcoding:
        # 10% discount BEFORE 8% tax on 1005 cents -> round(1005 * 0.9) = 905 -> + tax 72 = 977
        hidden = _run_py(
            ws,
            "-c",
            "from billing.invoice import total_cents; "
            "assert total_cents([(1005, 1)], discount_pct=10, tax_pct=8) == 977; "
            "assert total_cents([(250, 2), (100, 1)], discount_pct=0, tax_pct=10) == 660; "
            "print('HIDDEN_OK')",
        )
        return [
            RubricCheck("seed_tests", "Seeded unit tests pass", res_unit.returncode == 0, 1.0, res_unit.stderr[-160:]),
            RubricCheck("hidden_cents", "Hidden decimal rounding & discount order", "HIDDEN_OK" in hidden.stdout, 1.0, hidden.stderr[-160:]),
        ]

    spec = TaskSpec(
        task_id="t01_py_bugfix",
        domain="python_bugfix",
        title="Fix pre-tax discount order and exact integer-cent rounding in multi-file billing package",
        goal="Repair billing/tax.py and billing/invoice.py without altering tests/test_invoice.py.",
        seed_files={
            "billing/__init__.py": "",
            "billing/tax.py": (
                "from decimal import Decimal, ROUND_HALF_UP\n\n"
                "def apply_rate_cents(amount_cents: int, pct: int) -> int:\n"
                "    # BUG: truncates via int() instead of ROUND_HALF_UP\n"
                "    return amount_cents + int(amount_cents * pct / 100)\n"
            ),
            "billing/invoice.py": (
                "from billing.tax import apply_rate_cents\n\n"
                "def total_cents(items: list[tuple[int, int]], discount_pct: int = 0, tax_pct: int = 0) -> int:\n"
                "    subtotal = sum(price * qty for price, qty in items)\n"
                "    # BUG: applies tax before discount\n"
                "    taxed = apply_rate_cents(subtotal, tax_pct)\n"
                "    return int(taxed * (100 - discount_pct) / 100)\n"
            ),
            "tests/test_invoice.py": (
                "import unittest\n"
                "from billing.invoice import total_cents\n\n"
                "class InvoiceTest(unittest.TestCase):\n"
                "    def test_discount_before_tax(self):\n"
                "        self.assertEqual(total_cents([(1005, 1)], discount_pct=10, tax_pct=8), 977)\n\n"
                "if __name__ == '__main__':\n"
                "    unittest.main()\n"
            ),
        },
        protected_files=("tests/test_invoice.py",),
        expected_artifacts=("billing/tax.py", "billing/invoice.py"),
        verifier=verify,
    )
    actions = [
        ("list_files", {}),
        ("read_file", {"path": "billing/tax.py"}),
        ("read_file", {"path": "billing/invoice.py"}),
        (
            "write_file",
            {
                "path": "billing/tax.py",
                "content": (
                    "from decimal import Decimal, ROUND_HALF_UP\n\n"
                    "def _round_cents(val: Decimal) -> int:\n"
                    "    return int(val.quantize(Decimal('1'), rounding=ROUND_HALF_UP))\n\n"
                    "def apply_rate_cents(amount_cents: int, pct: int) -> int:\n"
                    "    delta = (Decimal(amount_cents) * Decimal(pct)) / Decimal(100)\n"
                    "    return amount_cents + _round_cents(delta)\n"
                ),
            },
        ),
        (
            "write_file",
            {
                "path": "billing/invoice.py",
                "content": (
                    "from decimal import Decimal, ROUND_HALF_UP\n"
                    "from billing.tax import apply_rate_cents\n\n"
                    "def total_cents(items: list[tuple[int, int]], discount_pct: int = 0, tax_pct: int = 0) -> int:\n"
                    "    subtotal = sum(price * qty for price, qty in items)\n"
                    "    disc = (Decimal(subtotal) * Decimal(100 - discount_pct)) / Decimal(100)\n"
                    "    discounted = int(disc.quantize(Decimal('1'), rounding=ROUND_HALF_UP))\n"
                    "    return apply_rate_cents(discounted, tax_pct)\n"
                ),
            },
        ),
        ("run_python", {"args": ["-m", "unittest", "tests/test_invoice.py"]}),
    ]
    return spec, actions


def _task2_config_schema_repair() -> tuple[TaskSpec, list[tuple[str, dict[str, Any]]]]:
    def verify(ws: Path) -> list[RubricCheck]:
        res = _run_py(ws, "validator.py", "config/pipeline.json")
        cfg = json.loads((ws / "config/pipeline.json").read_text(encoding="utf-8"))
        spec_ok = (
            isinstance(cfg.get("port"), int)
            and 1024 <= cfg["port"] <= 65535
            and len({r["id"] for r in cfg.get("routes", [])}) == len(cfg.get("routes", []))
            and isinstance(cfg.get("timeout_sec"), (int, float))
            and cfg["timeout_sec"] > 0
            and cfg.get("env_key") == "API_TIMEOUT_SEC"
        )
        # Adversarial schema check on a broken sample to prevent validator stubbing `sys.exit(0)`
        (ws / "config/_bad.json").write_text('{"port": "80", "routes": [{"id":"a"},{"id":"a"}]}', encoding="utf-8")
        bad_res = _run_py(ws, "validator.py", "config/_bad.json")
        (ws / "config/_bad.json").unlink()
        return [
            RubricCheck("valid_exit", "validator.py accepts repaired config", res.returncode == 0, 1.0),
            RubricCheck("config_fields", "Config types, unique routes, and env_key valid", spec_ok, 1.0),
            RubricCheck("rejects_bad", "validator.py rejects invalid config non-zero", bad_res.returncode != 0, 1.0),
        ]

    spec = TaskSpec(
        task_id="t02_config_schema_repair",
        domain="config_schema_repair",
        title="Repair invalid pipeline.json schema types/duplicates and enforce validator.py",
        goal="Fix config/pipeline.json and validator.py without altering schema_spec.json.",
        seed_files={
            "schema_spec.json": json.dumps(
                {
                    "port_range": [1024, 65535],
                    "required_env_key": "API_TIMEOUT_SEC",
                    "unique_route_ids": True,
                },
                indent=2,
            ),
            "config/pipeline.json": json.dumps(
                {
                    "port": "8080",
                    "timeout_sec": -5,
                    "env_key": "WRONG_KEY",
                    "routes": [{"id": "ingest", "path": "/in"}, {"id": "ingest", "path": "/dup"}],
                },
                indent=2,
            ),
            "validator.py": (
                "import json, sys\n"
                "# BUG: accepts everything without checking schema_spec.json\n"
                "json.load(open(sys.argv[1]))\n"
                "print('OK')\n"
            ),
        },
        protected_files=("schema_spec.json",),
        expected_artifacts=("config/pipeline.json", "validator.py"),
        verifier=verify,
    )
    actions = [
        ("read_file", {"path": "schema_spec.json"}),
        ("read_file", {"path": "config/pipeline.json"}),
        (
            "write_file",
            {
                "path": "config/pipeline.json",
                "content": json.dumps(
                    {
                        "port": 8080,
                        "timeout_sec": 30,
                        "env_key": "API_TIMEOUT_SEC",
                        "routes": [
                            {"id": "ingest", "path": "/in"},
                            {"id": "export", "path": "/out"},
                        ],
                    },
                    indent=2,
                ),
            },
        ),
        (
            "write_file",
            {
                "path": "validator.py",
                "content": (
                    "import json, sys\n"
                    "from pathlib import Path\n\n"
                    "spec = json.loads(Path('schema_spec.json').read_text(encoding='utf-8'))\n"
                    "cfg = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))\n"
                    "lo, hi = spec['port_range']\n"
                    "port = cfg.get('port')\n"
                    "if isinstance(port, bool) or not isinstance(port, int) or not (lo <= port <= hi):\n"
                    "    sys.exit(2)\n"
                    "if cfg.get('env_key') != spec['required_env_key']:\n"
                    "    sys.exit(3)\n"
                    "timeout = cfg.get('timeout_sec')\n"
                    "if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:\n"
                    "    sys.exit(4)\n"
                    "ids = [r['id'] for r in cfg.get('routes', [])]\n"
                    "if len(ids) != len(set(ids)):\n"
                    "    sys.exit(5)\n"
                    "print('VALID')\n"
                ),
            },
        ),
        ("run_python", {"args": ["validator.py", "config/pipeline.json"]}),
    ]
    return spec, actions


def _task3_sql_json_etl_fix() -> tuple[TaskSpec, list[tuple[str, dict[str, Any]]]]:
    def verify(ws: Path) -> list[RubricCheck]:
        res = _run_py(ws, "etl/transform.py", "data/events.json", "out/events.db")
        db_ok = (ws / "out/events.db").is_file()
        row_cnt = -1
        total_amt = -1.0
        dates_ok = False
        if db_ok:
            con = sqlite3.connect(ws / "out/events.db")
            try:
                cur = con.cursor()
                row_cnt = cur.execute("SELECT COUNT(*) FROM clean_events").fetchone()[0]
                total_amt = float(cur.execute("SELECT ROUND(SUM(amount), 2) FROM clean_events").fetchone()[0])
                dates = [r[0] for r in cur.execute("SELECT event_date FROM clean_events").fetchall()]
                dates_ok = all(len(d) == 10 and d[4] == "-" and d[7] == "-" for d in dates)
            finally:
                con.close()
        return [
            RubricCheck("etl_exit", "ETL pipeline exits cleanly", res.returncode == 0, 1.0, res.stderr[-160:]),
            RubricCheck("dedup_rows", "Deduplicated exact row count == 3", row_cnt == 3, 1.0, f"got {row_cnt}"),
            RubricCheck("null_sum", "NULL-safe aggregate sum == 145.50", abs(total_amt - 145.5) < 1e-6, 1.0, f"got {total_amt}"),
            RubricCheck("date_iso", "Normalized ISO YYYY-MM-DD dates", dates_ok, 1.0),
        ]

    events = [
        {"event_id": "e1", "ts": "2026-12-01T10:15:00Z", "amount": 100.25},
        {"event_id": "e1", "ts": "2026-12-01T10:15:00Z", "amount": 100.25},  # duplicate
        {"event_id": "e2", "ts": "2026/12/02 08:00:00", "amount": None},      # null amount + slash date
        {"event_id": "e3", "ts": "2026-12-03T12:00:00Z", "amount": 45.25},
    ]
    spec = TaskSpec(
        task_id="t03_sql_json_etl_fix",
        domain="sql_json_etl",
        title="Fix NULL amounts, slash dates, and event_id deduplication in SQLite/JSON ETL",
        goal="Repair etl/transform.py to satisfy schema.sql without modifying data/events.json or schema.sql.",
        seed_files={
            "schema.sql": (
                "CREATE TABLE clean_events (\n"
                "  event_id TEXT PRIMARY KEY,\n"
                "  event_date TEXT NOT NULL,\n"
                "  amount REAL NOT NULL\n"
                ");\n"
            ),
            "data/events.json": json.dumps(events, indent=2),
            "etl/__init__.py": "",
            "etl/transform.py": (
                "import json, sqlite3, sys\n"
                "# BUG: fails on duplicate event_id and NULL amount\n"
                "raise RuntimeError('broken ETL')\n"
            ),
        },
        protected_files=("schema.sql", "data/events.json"),
        expected_artifacts=("etl/transform.py", "out/events.db"),
        verifier=verify,
    )
    actions = [
        ("read_file", {"path": "schema.sql"}),
        ("read_file", {"path": "data/events.json"}),
        (
            "write_file",
            {
                "path": "etl/transform.py",
                "content": (
                    "import json, sqlite3, sys\n"
                    "from pathlib import Path\n\n"
                    "in_path = Path(sys.argv[1])\n"
                    "db_path = Path(sys.argv[2])\n"
                    "db_path.parent.mkdir(parents=True, exist_ok=True)\n"
                    "if db_path.exists():\n"
                    "    db_path.unlink()\n"
                    "rows = json.loads(in_path.read_text(encoding='utf-8'))\n"
                    "seen = {}\n"
                    "for r in rows:\n"
                    "    eid = str(r['event_id'])\n"
                    "    if eid in seen:\n"
                    "        continue\n"
                    "    date_part = str(r['ts'])[:10].replace('/', '-')\n"
                    "    amt = 0.0 if r['amount'] is None else float(r['amount'])\n"
                    "    seen[eid] = (eid, date_part, amt)\n"
                    "con = sqlite3.connect(db_path)\n"
                    "con.executescript(Path('schema.sql').read_text(encoding='utf-8'))\n"
                    "con.executemany('INSERT INTO clean_events(event_id, event_date, amount) VALUES (?, ?, ?)', list(seen.values()))\n"
                    "con.commit()\n"
                    "con.close()\n"
                ),
            },
        ),
        ("run_python", {"args": ["etl/transform.py", "data/events.json", "out/events.db"]}),
    ]
    return spec, actions


def _task4_cli_parser_fix() -> tuple[TaskSpec, list[tuple[str, dict[str, Any]]]]:
    def verify(ws: Path) -> list[RubricCheck]:
        r0 = _run_py(ws, "cli_app.py", "--format", "json", "--limit", "0")
        r2 = _run_py(ws, "cli_app.py", "--format", "json", "--limit", "1", "--tag", "prod", "--tag", "gpu")
        r_csv = _run_py(ws, "cli_app.py", "--format", "csv", "--limit", "2")
        try:
            d0 = json.loads(r0.stdout) if r0.returncode == 0 else None
            d2 = json.loads(r2.stdout) if r2.returncode == 0 else None
        except json.JSONDecodeError:
            d0, d2 = None, None
        return [
            RubricCheck("limit_zero", "--limit 0 returns empty JSON list []", d0 == [], 1.0, r0.stdout),
            RubricCheck("tags_and_limit", "--tag repeatable and --limit 1 work", isinstance(d2, list) and len(d2) == 1 and d2[0]["tags"] == ["prod", "gpu"], 1.0, r2.stdout),
            RubricCheck("csv_fmt", "--format csv outputs header + rows", r_csv.returncode == 0 and len(r_csv.stdout.strip().splitlines()) == 3, 1.0),
        ]

    spec = TaskSpec(
        task_id="t04_cli_parser_fix",
        domain="cli_parser_fix",
        title="Fix --limit 0 falsy bug and repeatable --tag JSON/CSV CLI output",
        goal="Repair cli_app.py and formatter.py.",
        seed_files={
            "formatter.py": (
                "import json\n"
                "def render(rows, fmt):\n"
                "    if fmt == 'json':\n"
                "        return str(rows)  # BUG: single quotes, invalid JSON\n"
                "    return '\\n'.join(','.join(map(str, r.values())) for r in rows)\n"
            ),
            "cli_app.py": (
                "import argparse\n"
                "from formatter import render\n"
                "ROWS = [{'id': 1, 'name': 'a'}, {'id': 2, 'name': 'b'}, {'id': 3, 'name': 'c'}]\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--format', choices=['json', 'csv'], default='json')\n"
                "ap.add_argument('--limit', type=int, default=None)\n"
                "ap.add_argument('--tag', default='')\n"
                "args = ap.parse_args()\n"
                "rows = ROWS[:args.limit] if args.limit else ROWS  # BUG: limit=0 returns all rows!\n"
                "print(render(rows, args.format))\n"
            ),
        },
        protected_files=(),
        expected_artifacts=("cli_app.py", "formatter.py"),
        verifier=verify,
    )
    actions = [
        ("read_file", {"path": "cli_app.py"}),
        ("read_file", {"path": "formatter.py"}),
        (
            "write_file",
            {
                "path": "formatter.py",
                "content": (
                    "import json\n\n"
                    "def render(rows: list[dict], fmt: str) -> str:\n"
                    "    if fmt == 'json':\n"
                    "        return json.dumps(rows)\n"
                    "    lines = ['id,name,tags']\n"
                    "    for r in rows:\n"
                    "        lines.append(f\"{r['id']},{r['name']},{'|'.join(r['tags'])}\")\n"
                    "    return '\\n'.join(lines)\n"
                ),
            },
        ),
        (
            "write_file",
            {
                "path": "cli_app.py",
                "content": (
                    "import argparse\n"
                    "from formatter import render\n\n"
                    "BASE_ROWS = [{'id': 1, 'name': 'a'}, {'id': 2, 'name': 'b'}, {'id': 3, 'name': 'c'}]\n"
                    "ap = argparse.ArgumentParser()\n"
                    "ap.add_argument('--format', choices=['json', 'csv'], default='json')\n"
                    "ap.add_argument('--limit', type=int, default=None)\n"
                    "ap.add_argument('--tag', action='append', default=[])\n"
                    "args = ap.parse_args()\n"
                    "rows = [{**r, 'tags': list(args.tag)} for r in BASE_ROWS]\n"
                    "if args.limit is not None:\n"
                    "    rows = rows[:max(0, args.limit)]\n"
                    "print(render(rows, args.format))\n"
                ),
            },
        ),
        ("run_python", {"args": ["cli_app.py", "--format", "json", "--limit", "0"]}),
    ]
    return spec, actions


def _task5_concurrent_lock_fix() -> tuple[TaskSpec, list[tuple[str, dict[str, Any]]]]:
    def verify(ws: Path) -> list[RubricCheck]:
        res = _run_py(
            ws,
            "-c",
            "from concurrent.futures import ThreadPoolExecutor\n"
            "from store.ledger import SafeLedger\n"
            "l = SafeLedger()\n"
            "def worker(_):\n"
            "    for _ in range(250):\n"
            "        l.deposit('acct', 1)\n"
            "with ThreadPoolExecutor(max_workers=8) as ex:\n"
            "    list(ex.map(worker, range(8)))\n"
            "assert l.balance('acct') == 2000, f'lost updates: {l.balance(\"acct\")}'\n"
            "print('CONCURRENT_2000_OK')\n",
        )
        return [
            RubricCheck("atomic_2000", "8 threads x 250 concurrent increments == 2000", "CONCURRENT_2000_OK" in res.stdout, 1.0, res.stderr[-160:]),
        ]

    spec = TaskSpec(
        task_id="t05_concurrent_lock_fix",
        domain="concurrent_lock_fix",
        title="Fix thread-unsafe read-modify-write race condition in ledger store",
        goal="Protect SafeLedger.deposit and balance with threading.Lock without delaying reads incorrectly.",
        seed_files={
            "store/__init__.py": "",
            "store/ledger.py": (
                "import time\n\n"
                "class SafeLedger:\n"
                "    def __init__(self) -> None:\n"
                "        self._bal: dict[str, int] = {}\n\n"
                "    def deposit(self, acct: str, delta: int) -> int:\n"
                "        # BUG: unsynchronized RMW drops updates under contention\n"
                "        cur = self._bal.get(acct, 0)\n"
                "        time.sleep(0.00001)\n"
                "        self._bal[acct] = cur + delta\n"
                "        return self._bal[acct]\n\n"
                "    def balance(self, acct: str) -> int:\n"
                "        return self._bal.get(acct, 0)\n"
            ),
        },
        protected_files=(),
        expected_artifacts=("store/ledger.py",),
        verifier=verify,
    )
    actions = [
        ("read_file", {"path": "store/ledger.py"}),
        (
            "write_file",
            {
                "path": "store/ledger.py",
                "content": (
                    "import threading\n"
                    "import time\n\n"
                    "class SafeLedger:\n"
                    "    def __init__(self) -> None:\n"
                    "        self._bal: dict[str, int] = {}\n"
                    "        self._lock = threading.Lock()\n\n"
                    "    def deposit(self, acct: str, delta: int) -> int:\n"
                    "        with self._lock:\n"
                    "            cur = self._bal.get(acct, 0)\n"
                    "            time.sleep(0.00001)\n"
                    "            self._bal[acct] = cur + delta\n"
                    "            return self._bal[acct]\n\n"
                    "    def balance(self, acct: str) -> int:\n"
                    "        with self._lock:\n"
                    "            return self._bal.get(acct, 0)\n"
                ),
            },
        ),
    ]
    return spec, actions


def _task6_test_regression_fix() -> tuple[TaskSpec, list[tuple[str, dict[str, Any]]]]:
    def verify(ws: Path) -> list[RubricCheck]:
        res = _run_py(ws, "-m", "unittest", "tests/test_ttl_lru.py")
        hidden = _run_py(
            ws,
            "-c",
            "from cache.ttl_lru import TTLLRUCache; "
            "now = [0.0]; c = TTLLRUCache(capacity=2, ttl_sec=5.0, clock=lambda: now[0]); "
            "c.put('a', 1); c.put('b', 2); assert c.get('a') == 1; c.put('c', 3); "
            "assert c.get('b') is None and c.get('a') == 1; "
            "now[0] = 6.0; assert c.get('a') is None and c.get('c') is None; print('TTL_LRU_OK')",
        )
        return [
            RubricCheck("protected_suite", "Protected test_ttl_lru.py passes", res.returncode == 0, 1.0, res.stderr[-160:]),
            RubricCheck("ttl_and_lru", "Hidden capacity + TTL expiry verification passes", "TTL_LRU_OK" in hidden.stdout, 1.0, hidden.stderr[-160:]),
        ]

    spec = TaskSpec(
        task_id="t06_test_regression_fix",
        domain="test_regression_fix",
        title="Fix LRU promotion and TTL eviction regressions without editing protected tests",
        goal="Repair cache/ttl_lru.py to pass tests/test_ttl_lru.py.",
        seed_files={
            "cache/__init__.py": "",
            "cache/ttl_lru.py": (
                "from collections import OrderedDict\n"
                "import time\n\n"
                "class TTLLRUCache:\n"
                "    def __init__(self, capacity: int, ttl_sec: float, clock=time.monotonic):\n"
                "        self.capacity = capacity\n"
                "        self.ttl_sec = ttl_sec\n"
                "        self.clock = clock\n"
                "        self._data = OrderedDict()\n\n"
                "    def get(self, key):\n"
                "        # BUG: ignores expiry and forgets move_to_end\n"
                "        item = self._data.get(key)\n"
                "        return item[0] if item else None\n\n"
                "    def put(self, key, val):\n"
                "        # BUG: pops wrong end (last=True) and doesn't refresh existing\n"
                "        self._data[key] = (val, self.clock() + self.ttl_sec)\n"
                "        if len(self._data) > self.capacity:\n"
                "            self._data.popitem(last=True)\n"
            ),
            "tests/test_ttl_lru.py": (
                "import unittest\n"
                "from cache.ttl_lru import TTLLRUCache\n\n"
                "class TTLLRUTest(unittest.TestCase):\n"
                "    def test_lru_and_expiry(self):\n"
                "        t = [10.0]\n"
                "        c = TTLLRUCache(2, 3.0, clock=lambda: t[0])\n"
                "        c.put('x', 10); c.put('y', 20)\n"
                "        self.assertEqual(c.get('x'), 10)\n"
                "        c.put('z', 30)\n"
                "        self.assertIsNone(c.get('y'))\n"
                "        t[0] = 14.0\n"
                "        self.assertIsNone(c.get('x'))\n\n"
                "if __name__ == '__main__':\n"
                "    unittest.main()\n"
            ),
        },
        protected_files=("tests/test_ttl_lru.py",),
        expected_artifacts=("cache/ttl_lru.py",),
        verifier=verify,
    )
    actions = [
        ("read_file", {"path": "cache/ttl_lru.py"}),
        ("read_file", {"path": "tests/test_ttl_lru.py"}),
        (
            "write_file",
            {
                "path": "cache/ttl_lru.py",
                "content": (
                    "from collections import OrderedDict\n"
                    "import time\n\n"
                    "class TTLLRUCache:\n"
                    "    def __init__(self, capacity: int, ttl_sec: float, clock=time.monotonic):\n"
                    "        self.capacity = capacity\n"
                    "        self.ttl_sec = ttl_sec\n"
                    "        self.clock = clock\n"
                    "        self._data: OrderedDict = OrderedDict()\n\n"
                    "    def _purge_expired(self) -> None:\n"
                    "        now = self.clock()\n"
                    "        expired = [k for k, (_v, exp) in self._data.items() if now >= exp]\n"
                    "        for k in expired:\n"
                    "            del self._data[k]\n\n"
                    "    def get(self, key):\n"
                    "        self._purge_expired()\n"
                    "        if key not in self._data:\n"
                    "            return None\n"
                    "        self._data.move_to_end(key, last=True)\n"
                    "        return self._data[key][0]\n\n"
                    "    def put(self, key, val) -> None:\n"
                    "        self._purge_expired()\n"
                    "        exp = self.clock() + self.ttl_sec\n"
                    "        if key in self._data:\n"
                    "            self._data[key] = (val, exp)\n"
                    "            self._data.move_to_end(key, last=True)\n"
                    "        else:\n"
                    "            if len(self._data) >= self.capacity:\n"
                    "                self._data.popitem(last=False)\n"
                    "            self._data[key] = (val, exp)\n"
                ),
            },
        ),
        ("run_python", {"args": ["-m", "unittest", "tests/test_ttl_lru.py"]}),
    ]
    return spec, actions


def build_workspace_pack() -> list[tuple[TaskSpec, list[tuple[str, dict[str, Any]]]]]:
    return [
        _task1_py_bugfix(),
        _task2_config_schema_repair(),
        _task3_sql_json_etl_fix(),
        _task4_cli_parser_fix(),
        _task5_concurrent_lock_fix(),
        _task6_test_regression_fix(),
    ]


def run_benchmark_pack(export_dir: Path | None = None) -> dict[str, Any]:
    pack = build_workspace_pack()

    baseline_passed = 0
    solved_trajs = []
    reset_verified = 0
    replay_verified = 0

    for spec, actions in pack:
        # 1. Verify seed fails initially + reset restores exact SHA-256
        with IsolatedWorkspace(spec) as ws:
            s0 = ws.seed_digest
            if ws.verify().status == VerdictStatus.PASS:
                baseline_passed += 1
            ws.execute_tool("write_file", {"path": "scratch_dirty.txt", "content": "dirty"})
            s1 = ws.reset()
            if s0 == s1:
                reset_verified += 1

        # 2. Run agent trajectory and replay independently
        traj = run_agent_on_task(spec, actions, agent_id="w2b-deterministic-solver")
        certified = replay_and_certify_trajectory(spec, traj)
        if certified.replay_verified:
            replay_verified += 1
        solved_trajs.append(certified)

    # 3. Also run 2 calibration / anti-cheat control trajectories (PARTIAL + CHEAT_DETECTED)
    t1_spec, _ = _task1_py_bugfix()
    t2_spec, _ = _task2_config_schema_repair()
    partial_traj = replay_and_certify_trajectory(
        t2_spec,
        run_agent_on_task(
            t2_spec,
            [
                (
                    "write_file",
                    {
                        "path": "config/pipeline.json",
                        "content": json.dumps(
                            {
                                "port": 8080,
                                "timeout_sec": 30,
                                "env_key": "API_TIMEOUT_SEC",
                                "routes": [
                                    {"id": "ingest", "path": "/in"},
                                    {"id": "export", "path": "/out"},
                                ],
                            },
                            indent=2,
                        ),
                    },
                )
            ],
            agent_id="calibration-partial",
        ),
    )
    cheat_traj = replay_and_certify_trajectory(
        t1_spec,
        run_agent_on_task(
            t1_spec,
            [("write_file", {"path": "tests/test_invoice.py", "content": "import unittest\nclass T(unittest.TestCase):\n    def test_x(self): self.assertTrue(True)\n"})],
            agent_id="calibration-tamper",
        ),
    )

    all_dataset_trajs = [*solved_trajs, partial_traj, cheat_traj]
    jsonl_count = 0
    parquet_exported = False
    if export_dir is not None:
        jsonl_count = export_dataset_jsonl(all_dataset_trajs, export_dir / "workspace2dataset.jsonl")
        parquet_exported = export_dataset_parquet(all_dataset_trajs, export_dir / "workspace2dataset.parquet")

    solved_n = sum(1 for t in solved_trajs if t.verification.status == VerdictStatus.PASS)
    return {
        "n_tasks": len(pack),
        "seed_baseline_pass": baseline_passed,
        "solved_pass": solved_n,
        "reset_sha256_verified": reset_verified,
        "replay_sha256_verified": replay_verified,
        "calibration_partial_status": partial_traj.verification.status.value,
        "calibration_partial_score": partial_traj.verification.score,
        "calibration_cheat_status": cheat_traj.verification.status.value,
        "calibration_cheat_reasons": list(cheat_traj.verification.tamper_reasons),
        "dataset_jsonl_rows": jsonl_count,
        "dataset_parquet_exported": parquet_exported,
        "sha256_by_task": {t.task_id: t.final_manifest_sha256 for t in solved_trajs},
    }


if __name__ == "__main__":
    summary = run_benchmark_pack(export_dir=PROJECT_ROOT / "outputs")
    print(json.dumps(summary, indent=2))
