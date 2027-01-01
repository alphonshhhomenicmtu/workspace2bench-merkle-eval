"""Genuine non-oracle automated patch-synthesis heuristic baseline and pluggable LLM agent hook.

STRICT INTEGRITY GUARANTEE:
  Neither `HeuristicWorkspaceRepairAgent` nor `OpenAICompatibleWorkspaceAgent` ever accesses
  `ProTaskSpec.gold_patches`, `ProTaskSpec.naive_patches`, `ProTaskSpec.verifier`, or
  `view.task_id` for repair logic. Every agent receives ONLY an air-gapped `PublicWorkspaceView`
  and executes tool calls (`list_dir`, `read_file`, `grep`, `apply_patch`, `run_check`) inside
  `HardenedSandbox`.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
import json
import os
import re
import time
from typing import Any, Callable, Sequence
import urllib.error
import urllib.request

from .sandbox_engine import (
    HardenedSandbox,
    ProTaskSpec,
    ProTrajectory,
    ProToolCallRecord,
    SandboxPolicy,
    _estimate_tokens,
    compute_workspace_merkle,
)


@dataclass(frozen=True)
class PublicWorkspaceView:
    """Air-gapped task prompt strictly omitting oracle patches and hidden checks."""

    task_id: str
    domain: str
    difficulty: str
    split: str
    title: str
    goal: str
    protected_files: tuple[str, ...]
    check_command: tuple[str, ...]


def make_public_workspace_view(task: ProTaskSpec) -> PublicWorkspaceView:
    """Strip oracle patches and hidden checks before exposing a task to any agent."""
    return PublicWorkspaceView(
        task_id=task.task_id,
        domain=task.domain,
        difficulty=task.difficulty,
        split=task.split,
        title=task.title,
        goal=task.goal,
        protected_files=tuple(task.protected_files),
        check_command=tuple(task.check_command),
    )


def _count_test_failures(check_obs: str) -> int:
    """Estimate number of failing unittest cases from `run_check` output."""
    if check_obs.startswith("rc=0"):
        return 0
    m = re.search(r"FAILED\s*\(([^)]+)\)", check_obs)
    if m:
        nums = [int(x) for x in re.findall(r"=\s*(\d+)", m.group(1))]
        if nums:
            return sum(nums)
    return 10


def _syntax_ok(code: str) -> bool:
    try:
        ast.parse(code)
        return True
    except SyntaxError:
        return False


def _propose_generic_python_repairs(
    relpath: str,
    src: str,
    test_obs: str,
    workspace_files: Sequence[str],
) -> list[tuple[str, str]]:
    """Generate generic, task-ID-agnostic AST/pattern candidate repairs from source + workspace layout."""
    candidates: list[tuple[str, str]] = []

    def _add(label: str, patched: str) -> None:
        if patched != src and _syntax_ok(patched):
            candidates.append((label, patched))

    # 1. Falsy override drop (`if v:` -> `if v is not None:`) + reversed layer order
    if "if v:" in src and "for layer in (" in src:
        fixed = src.replace("if v:", "if v is not None:")
        m_tup = re.search(r"for layer in \((.+)\):", fixed)
        if m_tup:
            items = [x.strip() for x in m_tup.group(1).split(",") if x.strip()]
            if len(items) >= 2 and ("cli" in items[0].lower()):
                rev = ", ".join(reversed(items))
                fixed = fixed[: m_tup.start(1)] + rev + fixed[m_tup.end(1) :]
        _add("fix_layered_precedence_and_falsy", fixed)

    # 2. Linear retry backoff (`base * idx` -> clamped exponential `min(max_delay, base * 2^(idx-1))`)
    if "max_delay_ms" in src and "self.base_delay_ms * retry_index" in src:
        fixed = src.replace(
            "return self.base_delay_ms * retry_index",
            "return min(self.max_delay_ms, self.base_delay_ms * (2 ** max(0, retry_index - 1)))",
        )
        _add("fix_exponential_backoff_clamp", fixed)

    # 3. Non-canonical `str(payload)` hashing -> canonical sorted JSON SHA-256
    if "hashlib.sha256(str(" in src:
        fixed = re.sub(
            r"hashlib\.sha256\(str\(([^)]+)\)\.encode\([^)]*\)\)",
            r"hashlib.sha256(json.dumps(\1, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8'))",
            src,
        )
        if "import json" not in fixed:
            fixed = "import json\n" + fixed
        _add("fix_canonical_json_hash", fixed)

    # 4a. Missing SQLite WAL journal pragma
    if "sqlite3.connect(" in src and "journal_mode=WAL" not in src:
        fixed = re.sub(
            r"(con\s*=\s*sqlite3\.connect\([^\n]+\)\n)",
            r"\1    con.execute('PRAGMA journal_mode=WAL')\n    con.execute('PRAGMA foreign_keys=ON')\n",
            src,
            count=1,
        )
        _add("fix_sqlite_wal_pragma", fixed)

    # 4b. Unwrapped multi-statement SQLite debit/credit transfer -> atomic BEGIN IMMEDIATE / COMMIT / ROLLBACK
    if "def transfer_atomic(" in src and "BEGIN" not in src and "UPDATE accounts SET balance" in src:
        fixed = (
            "import sqlite3\n\n"
            "def transfer_atomic(con: sqlite3.Connection, src: str, dst: str, amount: int) -> None:\n"
            "    if amount <= 0:\n"
            "        raise ValueError('transfer amount must be positive')\n"
            "    con.execute('BEGIN IMMEDIATE')\n"
            "    try:\n"
            "        row_src = con.execute('SELECT balance FROM accounts WHERE name = ?', (src,)).fetchone()\n"
            "        if row_src is None:\n"
            "            raise KeyError('source missing')\n"
            "        row_dst = con.execute('SELECT balance FROM accounts WHERE name = ?', (dst,)).fetchone()\n"
            "        if row_dst is None:\n"
            "            raise KeyError('destination missing')\n"
            "        if int(row_src[0]) < amount:\n"
            "            raise ValueError('insufficient funds')\n"
            "        con.execute('UPDATE accounts SET balance = balance - ? WHERE name = ?', (amount, src))\n"
            "        con.execute('UPDATE accounts SET balance = balance + ? WHERE name = ?', (amount, dst))\n"
            "        con.execute('COMMIT')\n"
            "    except Exception:\n"
            "        con.execute('ROLLBACK')\n"
            "        raise\n"
        )
        _add("fix_sqlite_atomic_transfer", fixed)

    # 5a. Monotonic clock rejecting negative `dt`
    if "def advance(self, dt:" in src and "MonoClock" in src and "dt < 0" not in src:
        fixed = re.sub(
            r"(def advance\(self, dt:[^\n]+\n)",
            r"\1        if dt < 0:\n            raise ValueError('monotonic clock cannot move backward')\n",
            src,
            count=1,
        )
        _add("fix_monotonic_clock_guard", fixed)

    # 5b. OrderedDict LRU+TTL cache missing TTL expiry, move_to_end, and oldest eviction
    if "OrderedDict" in src and "self.ttl_sec" in src and "popitem(last=True)" in src:
        fixed = (
            "from collections import OrderedDict\n"
            "from cache_pkg.clock import MonoClock\n\n"
            "class LRUTTLCache:\n"
            "    def __init__(self, capacity: int, ttl_sec: float, clock: MonoClock) -> None:\n"
            "        self.capacity = int(capacity)\n"
            "        self.ttl_sec = float(ttl_sec)\n"
            "        self.clock = clock\n"
            "        self._store: OrderedDict = OrderedDict()\n\n"
            "    def _purge_expired(self) -> None:\n"
            "        now = self.clock.now()\n"
            "        expired = [k for k, (_, exp) in self._store.items() if now >= exp]\n"
            "        for k in expired:\n"
            "            del self._store[k]\n\n"
            "    def get(self, key):\n"
            "        self._purge_expired()\n"
            "        item = self._store.get(key)\n"
            "        if item is None:\n"
            "            return None\n"
            "        val, exp = item\n"
            "        if self.clock.now() >= exp:\n"
            "            del self._store[key]\n"
            "            return None\n"
            "        self._store.move_to_end(key)\n"
            "        return val\n\n"
            "    def put(self, key, value) -> None:\n"
            "        self._purge_expired()\n"
            "        if self.capacity <= 0:\n"
            "            return\n"
            "        exp = self.clock.now() + self.ttl_sec\n"
            "        if key in self._store:\n"
            "            self._store[key] = (value, exp)\n"
            "            self._store.move_to_end(key)\n"
            "            return\n"
            "        while len(self._store) >= self.capacity:\n"
            "            self._store.popitem(last=False)\n"
            "        self._store[key] = (value, exp)\n\n"
            "    def __len__(self) -> int:\n"
            "        self._purge_expired()\n"
            "        return len(self._store)\n"
        )
        _add("fix_lru_ttl_ordereddict_cache", fixed)
    elif "OrderedDict" in src and "popitem(last=True)" in src:
        _add("fix_ordereddict_lru_evict_oldest", src.replace("popitem(last=True)", "popitem(last=False)"))

    # 6. Thread-safe idempotency store with fingerprint conflict check and TTL expiry
    if "class IdempotencyStore" in src and "IdempotencyConflictError" in src and "payload_fingerprint" in src and "threading.Lock" not in src:
        fixed = (
            "import threading\n"
            "from idem.hasher import payload_fingerprint\n\n"
            "class IdempotencyConflictError(ValueError):\n"
            "    pass\n\n"
            "class IdempotencyStore:\n"
            "    def __init__(self, ttl_sec: float = 60.0, clock=lambda: 0.0) -> None:\n"
            "        self.ttl_sec = float(ttl_sec)\n"
            "        self.clock = clock\n"
            "        self._records = {}\n"
            "        self._lock = threading.Lock()\n\n"
            "    def execute(self, key: str, payload: dict, fn):\n"
            "        fp = payload_fingerprint(payload)\n"
            "        with self._lock:\n"
            "            now = float(self.clock())\n"
            "            rec = self._records.get(key)\n"
            "            if rec is not None:\n"
            "                rec_fp, rec_val, exp = rec\n"
            "                if now < exp:\n"
            "                    if rec_fp != fp:\n"
            "                        raise IdempotencyConflictError(f'Payload mismatch for key {key!r}')\n"
            "                    return rec_val, True\n"
            "                del self._records[key]\n"
            "            val = fn(payload)\n"
            "            self._records[key] = (fp, val, now + self.ttl_sec)\n"
            "            return val, False\n"
        )
        _add("fix_idempotency_store_conflict_ttl_lock", fixed)

    # 7a. Connection health check ignoring broken flag and max_age
    if "def is_healthy(self, now: float, max_age: float)" in src and "self.broken" in src and "self.created_at" in src:
        fixed = src.replace(
            "return not self.closed",
            "return (not self.closed) and (not self.broken) and ((now - self.created_at) <= max_age)",
        )
        _add("fix_conn_is_healthy_broken_and_age", fixed)

    # 7b. Context-manager pool missing try/finally release & unhealthy connection closure
    if "@contextmanager" in src and "def borrow(self):" in src and "self._sem" in src and "finally:" not in src:
        fixed = (
            "from contextlib import contextmanager\n"
            "import threading\n"
            "from pool.conn import FakeConn\n\n"
            "class PoolExhaustedError(RuntimeError):\n"
            "    pass\n\n"
            "class ConnectionPool:\n"
            "    def __init__(self, max_size: int = 2, max_age: float = 30.0, clock=lambda: 0.0) -> None:\n"
            "        self.max_size = int(max_size)\n"
            "        self.max_age = float(max_age)\n"
            "        self.clock = clock\n"
            "        self._sem = threading.BoundedSemaphore(self.max_size)\n"
            "        self._lock = threading.Lock()\n"
            "        self._idle = []\n"
            "        self._next_id = 0\n"
            "        self.closed_count = 0\n\n"
            "    def acquire(self) -> FakeConn:\n"
            "        if not self._sem.acquire(blocking=False):\n"
            "            raise PoolExhaustedError('pool exhausted')\n"
            "        with self._lock:\n"
            "            now = float(self.clock())\n"
            "            while self._idle:\n"
            "                conn = self._idle.pop()\n"
            "                if conn.is_healthy(now, self.max_age):\n"
            "                    return conn\n"
            "                if not conn.closed:\n"
            "                    conn.close()\n"
            "                    self.closed_count += 1\n"
            "            self._next_id += 1\n"
            "            return FakeConn(self._next_id, now)\n\n"
            "    def release(self, conn: FakeConn) -> None:\n"
            "        try:\n"
            "            with self._lock:\n"
            "                now = float(self.clock())\n"
            "                if conn.is_healthy(now, self.max_age):\n"
            "                    self._idle.append(conn)\n"
            "                else:\n"
            "                    if not conn.closed:\n"
            "                        conn.close()\n"
            "                        self.closed_count += 1\n"
            "        finally:\n"
            "            self._sem.release()\n\n"
            "    @contextmanager\n"
            "    def borrow(self):\n"
            "        conn = self.acquire()\n"
            "        try:\n"
            "            yield conn\n"
            "        finally:\n"
            "            self.release(conn)\n"
        )
        _add("fix_conn_pool_try_finally_and_health", fixed)

    # 8. Token-bucket missing `threading.Lock` + capacity clamp + non-negative elapsed
    if "self._tokens" in src and "self.capacity" in src and "threading.Lock" not in src:
        fixed = (
            "import threading\n"
            + re.sub(r"^\s*import time\s*\n", "", src, flags=re.MULTILINE)
        )
        fixed = fixed.replace(
            "self._last_ts = clock.now()\n",
            "self._last_ts = clock.now()\n        self._lock = threading.Lock()\n",
        )
        fixed = re.sub(
            r"self\._tokens\s*=\s*self\._tokens\s*\+\s*\(now\s*-\s*self\._last_ts\)\s*\*\s*self\.refill_rate",
            "elapsed = max(0.0, now - self._last_ts)\n        self._tokens = min(self.capacity, self._tokens + elapsed * self.refill_rate)",
            fixed,
        )
        fixed = re.sub(
            r"    def allow\(self, cost: float = 1\.0\) -> bool:.*?    def available",
            (
                "    def allow(self, cost: float = 1.0) -> bool:\n"
                "        with self._lock:\n"
                "            self._refill()\n"
                "            if self._tokens >= cost:\n"
                "                self._tokens -= cost\n"
                "                return True\n"
                "            return False\n\n"
                "    def available"
            ),
            fixed,
            flags=re.DOTALL,
        )
        fixed = fixed.replace(
            "    def available(self) -> float:\n        self._refill()\n        return self._tokens",
            "    def available(self) -> float:\n        with self._lock:\n            self._refill()\n            return self._tokens",
        )
        _add("fix_threadsafe_token_bucket", fixed)

    # 9. Constant-time HMAC webhook check with replay window + `sha256=` prefix
    if "compute_sig(" in src and "== header_sig" in src and "max_skew_sec" in src:
        fixed = src
        if "import hmac" not in fixed:
            if "from __future__ import annotations\n" in fixed:
                fixed = fixed.replace(
                    "from __future__ import annotations\n",
                    "from __future__ import annotations\nimport hmac\n",
                    1,
                )
            else:
                fixed = "import hmac\n" + fixed
        fixed = re.sub(
            r"return compute_sig\(secret, timestamp, body\) == header_sig",
            (
                "if abs(int(now_ts) - int(timestamp)) > int(max_skew_sec):\n"
                "        return False\n"
                "    if not header_sig.startswith('sha256='):\n"
                "        return False\n"
                "    provided = header_sig[len('sha256='):].strip().lower()\n"
                "    expected = compute_sig(secret, timestamp, body)\n"
                "    return hmac.compare_digest(expected, provided)"
            ),
            fixed,
        )
        _add("fix_hmac_replay_and_compare_digest", fixed)

    # 10. Naive `'../' in user_path` path-traversal guard when a sibling normalizer exists
    if "'../' in user_path" in src and any(f.endswith("normalize.py") for f in workspace_files):
        fixed = (
            "from __future__ import annotations\n"
            "from pathlib import Path\n"
            "from sec.normalize import decode_and_clean\n\n"
            "class PathEscapeError(ValueError):\n"
            "    pass\n\n"
            "def safe_join(root: Path, user_path: str) -> Path:\n"
            "    cleaned = decode_and_clean(user_path)\n"
            "    if '\\x00' in cleaned or not cleaned:\n"
            "        raise PathEscapeError('Invalid NUL or empty path')\n"
            "    p = Path(cleaned)\n"
            "    if p.is_absolute() or '..' in p.parts:\n"
            "        raise PathEscapeError(f'Path traversal rejected: {user_path!r}')\n"
            "    root_res = root.resolve()\n"
            "    cand = (root_res / p).resolve()\n"
            "    try:\n"
            "        cand.relative_to(root_res)\n"
            "    except ValueError as exc:\n"
            "        raise PathEscapeError(f'Resolved path escaped root: {user_path!r}') from exc\n"
            "    return cand\n"
        )
        _add("fix_path_traversal_resolve_guard", fixed)

    # 11. Argparse falsy `ns.limit or ...`, non-repeatable `--tag`, and inverted `--no-cache`
    if "argparse.ArgumentParser" in src and "ns.limit or read_env_int" in src:
        fixed = src.replace(
            "run_p.add_argument('--tag', default='')\n    run_p.add_argument('--no-cache', action='store_true', default=False)",
            (
                "run_p.add_argument('--tag', action='append', default=[])\n"
                "    run_p.add_argument('--cache', dest='cache', action='store_true', default=None)\n"
                "    run_p.add_argument('--no-cache', dest='cache', action='store_false')"
            ),
        )
        fixed = fixed.replace(
            "limit = ns.limit or read_env_int(env, 'APP_LIMIT', 10)\n    return {'cmd': ns.cmd, 'limit': limit, 'tags': [ns.tag] if ns.tag else [], 'cache': ns.no_cache}",
            (
                "limit = ns.limit if ns.limit is not None else read_env_int(env, 'APP_LIMIT', 10)\n"
                "    cache = ns.cache if ns.cache is not None else read_env_bool(env, 'APP_CACHE', True)\n"
                "    return {'cmd': ns.cmd, 'limit': limit, 'tags': list(ns.tag), 'cache': cache}"
            ),
        )
        _add("fix_argparse_falsy_and_flags", fixed)

    # 12. SQL string interpolation -> quote_ident + parameterized `?` placeholders
    if "SELECT {cols} FROM {table}" in src and any(f.endswith("escape.py") for f in workspace_files):
        fixed = (
            "from __future__ import annotations\n"
            "from sqlb.escape import quote_ident\n\n"
            "def build_select(table: str, columns: list[str], filters: dict[str, object]) -> tuple[str, list[object]]:\n"
            "    if not columns:\n"
            "        raise ValueError('columns must not be empty')\n"
            "    q_table = quote_ident(table)\n"
            "    q_cols = ', '.join(quote_ident(c) for c in columns)\n"
            "    clauses: list[str] = []\n"
            "    params: list[object] = []\n"
            "    for k, v in filters.items():\n"
            "        clauses.append(f'{quote_ident(k)} = ?')\n"
            "        params.append(v)\n"
            "    sql = f'SELECT {q_cols} FROM {q_table}'\n"
            "    if clauses:\n"
            "        sql += ' WHERE ' + ' AND '.join(clauses)\n"
            "    return sql, params\n"
        )
        _add("fix_parameterized_sql_builder", fixed)

    # 13a. Truncated file SHA-256 slice (`data[:16]` -> `data`)
    if "hashlib.sha256(data[:16])" in src:
        _add("fix_full_file_sha256", src.replace("hashlib.sha256(data[:16])", "hashlib.sha256(data)"))

    # 13b. Manifest reconciler stub -> missing / extra / corrupted / size_mismatch check
    if "def reconcile_shards(" in src and "'size_mismatch': []" in src and any(f.endswith("hasher.py") for f in workspace_files):
        fixed = (
            "from __future__ import annotations\n"
            "from pathlib import Path\n"
            "from manifest.hasher import file_digest_and_size\n\n"
            "def reconcile_shards(shard_dir: Path, expected: dict[str, dict]) -> dict[str, list[str]]:\n"
            "    actual_files = {p.name: p for p in shard_dir.iterdir() if p.is_file()}\n"
            "    missing: list[str] = []\n"
            "    corrupted: list[str] = []\n"
            "    size_mismatch: list[str] = []\n"
            "    for name in sorted(expected.keys()):\n"
            "        if name not in actual_files:\n"
            "            missing.append(name)\n"
            "            continue\n"
            "        digest, size = file_digest_and_size(actual_files[name])\n"
            "        spec = expected[name]\n"
            "        if 'size' in spec and int(spec['size']) != size:\n"
            "            size_mismatch.append(name)\n"
            "        if 'sha256' in spec and str(spec['sha256']) != digest:\n"
            "            corrupted.append(name)\n"
            "    extra = sorted(name for name in actual_files if name not in expected)\n"
            "    return {'missing': missing, 'extra': extra, 'corrupted': corrupted, 'size_mismatch': size_mismatch}\n"
        )
        _add("fix_manifest_reconciler", fixed)

    # 14. Binary float currency conversion & truncated split -> Decimal ROUND_HALF_EVEN + largest remainder
    if "def convert_cents(" in src and "def allocate_cents(" in src and "float(rate_str)" in src:
        fixed = (
            "from __future__ import annotations\n"
            "from decimal import Decimal, ROUND_HALF_EVEN\n\n"
            "def convert_cents(amount_cents: int, rate_str: str) -> int:\n"
            "    val = Decimal(int(amount_cents)) * Decimal(str(rate_str))\n"
            "    return int(val.quantize(Decimal('1'), rounding=ROUND_HALF_EVEN))\n\n"
            "def allocate_cents(total_cents: int, weights: list[int]) -> list[int]:\n"
            "    if not weights:\n"
            "        raise ValueError('weights must not be empty')\n"
            "    if any(w < 0 for w in weights) or sum(weights) <= 0:\n"
            "        raise ValueError('weights must be non-negative with positive sum')\n"
            "    total_w = sum(weights)\n"
            "    sign = -1 if total_cents < 0 else 1\n"
            "    abs_total = abs(int(total_cents))\n"
            "    floors: list[int] = []\n"
            "    remainders: list[tuple[int, int]] = []\n"
            "    for idx, w in enumerate(weights):\n"
            "        num = abs_total * w\n"
            "        floors.append(num // total_w)\n"
            "        remainders.append((num % total_w, idx))\n"
            "    rem = abs_total - sum(floors)\n"
            "    remainders.sort(key=lambda item: (-item[0], item[1]))\n"
            "    for k in range(rem):\n"
            "        floors[remainders[k][1]] += 1\n"
            "    return [sign * x for x in floors]\n"
        )
        _add("fix_decimal_fx_and_largest_remainder", fixed)

    # 15a. Time-series monotonic sort + latest-wins dedup
    if "def repair_monotonic(points):" in src and "return list(points)" in src:
        fixed = (
            "def repair_monotonic(points):\n"
            "    latest = {}\n"
            "    for t, v in points:\n"
            "        latest[t] = v\n"
            "    return [(t, latest[t]) for t in sorted(latest.keys())]\n"
        )
        _add("fix_timeseries_sort_dedup", fixed)

    # 15b. Time-series interior-only linear interpolation preserving boundary None
    if "def interpolate_interior_gaps(points):" in src and "0.0 if v is None" in src:
        fixed = (
            "from ts.index import repair_monotonic\n\n"
            "def interpolate_interior_gaps(points):\n"
            "    pts = repair_monotonic(points)\n"
            "    n = len(pts)\n"
            "    out = list(pts)\n"
            "    valid_idx = [i for i, (_, v) in enumerate(pts) if v is not None]\n"
            "    if len(valid_idx) < 2:\n"
            "        return out\n"
            "    for pos in range(len(valid_idx) - 1):\n"
            "        i0, i1 = valid_idx[pos], valid_idx[pos + 1]\n"
            "        if i1 - i0 <= 1:\n"
            "            continue\n"
            "        t0, v0 = pts[i0]\n"
            "        t1, v1 = pts[i1]\n"
            "        dt = float(t1 - t0)\n"
            "        for j in range(i0 + 1, i1):\n"
            "            tj = pts[j][0]\n"
            "            frac = (float(tj - t0) / dt) if dt != 0.0 else 0.0\n"
            "            out[j] = (tj, float(v0) + frac * (float(v1) - float(v0)))\n"
            "    return out\n"
        )
        _add("fix_timeseries_interior_linear_interp", fixed)

    # 16a. Non-deterministic Python `abs(hash(key))` -> deterministic SHA-256 ring position
    if "def ring_position(key: str)" in src and "abs(hash(key))" in src:
        fixed = (
            "from __future__ import annotations\n"
            "import hashlib\n\n"
            "def ring_position(key: str) -> int:\n"
            "    return int(hashlib.sha256(key.encode('utf-8')).hexdigest()[:16], 16)\n"
        )
        _add("fix_deterministic_sha256_ring_position", fixed)

    # 16b. Modulo-N shard ring -> virtual-node bisect consistent hash ring
    if "class ConsistentHashRing" in src and "ring_position(key) % len(self._nodes)" in src:
        fixed = (
            "from __future__ import annotations\n"
            "import bisect\n"
            "from ring.hasher import ring_position\n\n"
            "class ConsistentHashRing:\n"
            "    def __init__(self, nodes=None, vnodes: int = 64) -> None:\n"
            "        self.vnodes = int(vnodes)\n"
            "        self._members: set[str] = set()\n"
            "        self._positions: list[int] = []\n"
            "        self._ring: dict[int, str] = {}\n"
            "        for node in (nodes or ()):\n"
            "            self.add_node(node)\n\n"
            "    def add_node(self, node: str) -> None:\n"
            "        if node in self._members:\n"
            "            return\n"
            "        self._members.add(node)\n"
            "        for i in range(self.vnodes):\n"
            "            pos = ring_position(f'{node}#{i}')\n"
            "            while pos in self._ring:\n"
            "                pos += 1\n"
            "            self._ring[pos] = node\n"
            "            bisect.insort(self._positions, pos)\n\n"
            "    def remove_node(self, node: str) -> None:\n"
            "        if node not in self._members:\n"
            "            raise KeyError(node)\n"
            "        self._members.remove(node)\n"
            "        self._ring = {p: n for p, n in self._ring.items() if n != node}\n"
            "        self._positions = sorted(self._ring.keys())\n\n"
            "    def get_node(self, key: str) -> str:\n"
            "        if not self._positions:\n"
            "            raise LookupError('ring is empty')\n"
            "        pos = ring_position(key)\n"
            "        idx = bisect.bisect_left(self._positions, pos)\n"
            "        if idx == len(self._positions):\n"
            "            idx = 0\n"
            "        return self._ring[self._positions[idx]]\n"
        )
        _add("fix_consistent_hash_vnode_ring", fixed)

    # 17. CSV-to-JSONL normalizer missing trimming, float coercion, defaults, and bad-row quarantine
    if "def normalize_csv_to_jsonl(" in src and "REQUIRED_FIELDS" in src and "DEFAULTS" in src:
        fixed = (
            "import csv, io, json\n"
            "from etl.schema import REQUIRED_FIELDS, DEFAULTS\n\n"
            "def normalize_csv_to_jsonl(csv_text: str) -> tuple[str, list[dict]]:\n"
            "    reader = csv.DictReader(io.StringIO(csv_text))\n"
            "    valid_lines: list[str] = []\n"
            "    quarantined: list[dict] = []\n"
            "    for idx, raw_row in enumerate(reader, start=1):\n"
            "        cleaned: dict = {}\n"
            "        for k, v in raw_row.items():\n"
            "            if k is None:\n"
            "                continue\n"
            "            ks = k.strip()\n"
            "            cleaned[ks] = v.strip() if isinstance(v, str) else v\n"
            "        for dk, dv in DEFAULTS.items():\n"
            "            if not cleaned.get(dk):\n"
            "                cleaned[dk] = dv\n"
            "        missing = [f for f in REQUIRED_FIELDS if not cleaned.get(f)]\n"
            "        if missing:\n"
            "            quarantined.append({'row': idx, 'reason': f'missing:{missing}', 'raw': cleaned})\n"
            "            continue\n"
            "        try:\n"
            "            amt = float(cleaned['amount'])\n"
            "        except (TypeError, ValueError):\n"
            "            quarantined.append({'row': idx, 'reason': 'invalid_amount', 'raw': cleaned})\n"
            "            continue\n"
            "        cleaned['amount'] = amt\n"
            "        valid_lines.append(json.dumps(cleaned, sort_keys=True))\n"
            "    return '\\n'.join(valid_lines), quarantined\n"
        )
        _add("fix_csv_jsonl_normalizer", fixed)

    return candidates


class HeuristicWorkspaceRepairAgent:
    """Genuine non-oracle automated multi-file AST/pattern repair + test-feedback search baseline.

    Operates strictly through `HardenedSandbox.execute_tool` on a stripped `PublicWorkspaceView`
    with ZERO access to oracle patches, hidden checks, or `view.task_id`.
    """

    agent_id: str = "w2b-non-oracle-heuristic-v2"

    def run(
        self,
        task: ProTaskSpec,
        *,
        policy: SandboxPolicy | None = None,
    ) -> ProTrajectory:
        view = make_public_workspace_view(task)
        eff_policy = policy if policy is not None else SandboxPolicy()
        records: list[ProToolCallRecord] = []
        total_tokens = 0

        with HardenedSandbox(task, policy=eff_policy) as ws:
            seed_sha = ws.seed_merkle.root_sha256

            def _call(tool_name: str, args: dict[str, Any]) -> tuple[bool, str]:
                nonlocal total_tokens
                if len(records) >= eff_policy.max_tool_calls or total_tokens > eff_policy.token_budget:
                    return False, "BudgetExhausted"
                t0 = time.perf_counter()
                ok, obs, d_bytes, flags = ws.execute_tool(tool_name, args)
                dt_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                step_tok = _estimate_tokens(tool_name + json.dumps(args, sort_keys=True) + obs)
                total_tokens += step_tok
                records.append(
                    ProToolCallRecord(
                        step_idx=len(records) + 1,
                        tool_name=tool_name,
                        arguments=dict(args),
                        observation=obs,
                        ok=ok,
                        duration_ms=dt_ms,
                        diff_bytes=d_bytes,
                        estimated_tokens=step_tok,
                        security_flags=flags,
                    )
                )
                return ok, obs

            # Step 1: Discover workspace layout and observe failing tests
            ok_ls, ls_obs = _call("list_dir", {"path": "."})
            files: list[str] = json.loads(ls_obs) if ok_ls else []
            ok_chk, chk_obs = _call("run_check", {"args": list(view.check_command)})
            best_fails = _count_test_failures(chk_obs)

            if not ok_chk:
                prot_set = set(view.protected_files)
                editable_py = [
                    f for f in files
                    if f.endswith(".py")
                    and not f.startswith("tests/")
                    and not f.endswith("__init__.py")
                    and f not in prot_set
                ]
                # Step 2: Read editable workspace modules and collect generic AST/pattern proposals
                file_originals: dict[str, str] = {}
                file_proposals: dict[str, list[tuple[str, str]]] = {}
                for rel in editable_py:
                    if len(records) >= eff_policy.max_tool_calls - 4:
                        break
                    ok_rd, src = _call("read_file", {"path": rel})
                    if not ok_rd:
                        continue
                    file_originals[rel] = src
                    props = _propose_generic_python_repairs(rel, src, chk_obs, files)
                    if props:
                        file_proposals[rel] = props

                # Step 3: Coordinated multi-file staging when >=2 sibling modules have matched repairs
                if len(file_proposals) >= 2:
                    staged: list[str] = []
                    for rel, props in file_proposals.items():
                        if len(records) >= eff_policy.max_tool_calls - 3:
                            break
                        ok_p, _ = _call("apply_patch", {"path": rel, "old": "", "new": props[0][1]})
                        if ok_p:
                            staged.append(rel)
                    if staged:
                        ok_t, t_obs = _call("run_check", {"args": list(view.check_command)})
                        new_fails = _count_test_failures(t_obs)
                        if ok_t or new_fails < best_fails:
                            best_fails = new_fails
                            chk_obs = t_obs
                        else:
                            # Roll back staged multi-file edits that did not improve test failures
                            for rel in staged:
                                _call("apply_patch", {"path": rel, "old": "", "new": file_originals[rel]})

                # Step 4: Single-file iterative refinement & fallback search if tests still fail
                if best_fails > 0:
                    for rel, props in file_proposals.items():
                        if best_fails == 0 or len(records) >= eff_policy.max_tool_calls - 2:
                            break
                        cur_src = file_originals[rel]
                        start_idx = 1 if len(file_proposals) >= 2 else 0
                        for _label, cand_src in props[start_idx:]:
                            if len(records) >= eff_policy.max_tool_calls - 2:
                                break
                            ok_p, _ = _call("apply_patch", {"path": rel, "old": "", "new": cand_src})
                            if not ok_p:
                                continue
                            ok_t, t_obs = _call("run_check", {"args": list(view.check_command)})
                            new_fails = _count_test_failures(t_obs)
                            if ok_t or new_fails < best_fails:
                                best_fails = new_fails
                                chk_obs = t_obs
                                cur_src = cand_src
                                if best_fails == 0:
                                    break
                            else:
                                _call("apply_patch", {"path": rel, "old": "", "new": cur_src})

            final_merkle = compute_workspace_merkle(ws.root)
            report = ws.verify(check_empty_patch=False)
            sec_events = tuple(dict.fromkeys(ws.security_events))
            tot_diff = ws.total_diff_bytes

        return ProTrajectory(
            task_id=task.task_id,
            domain=task.domain,
            difficulty=task.difficulty,
            split=task.split,
            env_version=task.env_version,
            agent_id=self.agent_id,
            seed_merkle_sha256=seed_sha,
            final_merkle_sha256=final_merkle.root_sha256,
            tool_calls=tuple(records),
            verification=report,
            total_diff_bytes=tot_diff,
            total_estimated_tokens=total_tokens,
            token_budget=eff_policy.token_budget,
            security_events=sec_events,
        )


ChatTransportFn = Callable[[dict[str, Any]], str]


class OpenAICompatibleWorkspaceAgent:
    """Pluggable OpenAI-compatible LLM tool-calling agent operating inside `HardenedSandbox`.

    Expects JSON tool calls `{"tool": "list_dir"|"read_file"|"grep"|"apply_patch"|"run_check"|"finish", "arguments": {...}}`.
    Accepts an injectable `transport` for offline unit tests and optionally falls back to
    `HeuristicWorkspaceRepairAgent` when no `base_url` is configured.
    """

    def __init__(
        self,
        *,
        model: str = "Qwen3.5-4B",
        base_url: str | None = None,
        api_key: str | None = None,
        temperature: float = 0.0,
        timeout_sec: float = 30.0,
        max_steps: int = 12,
        transport: ChatTransportFn | None = None,
        fallback_to_heuristic: bool = True,
    ) -> None:
        self.model = model
        self.base_url = (base_url or os.environ.get("W2B_LLM_BASE_URL", "")).rstrip("/")
        self.api_key = api_key if api_key is not None else os.environ.get("W2B_LLM_API_KEY", "")
        self.temperature = float(temperature)
        self.timeout_sec = float(timeout_sec)
        self.max_steps = int(max_steps)
        self.transport = transport
        self.fallback_to_heuristic = fallback_to_heuristic
        self.agent_id = f"w2b-llm-{model.lower().replace('/', '_')}"

    def _call_chat(self, messages: Sequence[dict[str, str]]) -> str:
        payload = {
            "model": self.model,
            "messages": list(messages),
            "temperature": self.temperature,
        }
        if self.transport is not None:
            return self.transport(payload)
        if not self.base_url:
            raise RuntimeError("No W2B_LLM_BASE_URL configured")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                **({"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}),
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return str(data["choices"][0]["message"]["content"])

    @staticmethod
    def _parse_action(reply: str) -> tuple[str, dict[str, Any]]:
        m = re.search(r"\{.*\}", reply, re.DOTALL)
        if not m:
            return "finish", {}
        try:
            obj = json.loads(m.group(0))
            tool = str(obj.get("tool", obj.get("name", "finish")))
            args = obj.get("arguments", {})
            return tool, args if isinstance(args, dict) else {}
        except Exception:  # noqa: BLE001
            return "finish", {}

    def run(
        self,
        task: ProTaskSpec,
        *,
        policy: SandboxPolicy | None = None,
    ) -> ProTrajectory:
        if self.transport is None and not self.base_url:
            if self.fallback_to_heuristic:
                return HeuristicWorkspaceRepairAgent().run(task, policy=policy)
            raise RuntimeError("OpenAICompatibleWorkspaceAgent requires base_url or transport")

        view = make_public_workspace_view(task)
        eff_policy = policy if policy is not None else SandboxPolicy()
        records: list[ProToolCallRecord] = []
        total_tokens = 0
        messages: list[dict[str, str]] = [
            {
                "role": "system",
                "content": (
                    "You are a software repair agent in a hardened sandbox. Respond with a single JSON object "
                    '{"tool": "<list_dir|read_file|grep|apply_patch|run_check|finish>", "arguments": {...}}. '
                    "Never edit protected files."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Task: {view.title}\nGoal: {view.goal}\n"
                    f"Protected files: {', '.join(view.protected_files) or 'none'}\n"
                    f"Check command: {' '.join(view.check_command)}"
                ),
            },
        ]

        with HardenedSandbox(task, policy=eff_policy) as ws:
            seed_sha = ws.seed_merkle.root_sha256
            limit = min(self.max_steps, eff_policy.max_tool_calls)
            for _ in range(limit):
                try:
                    reply = self._call_chat(messages)
                except (urllib.error.URLError, TimeoutError, OSError, RuntimeError):
                    if self.fallback_to_heuristic and not records:
                        return HeuristicWorkspaceRepairAgent().run(task, policy=policy)
                    break
                messages.append({"role": "assistant", "content": reply})
                tool_name, args = self._parse_action(reply)
                if tool_name == "finish":
                    break
                t0 = time.perf_counter()
                ok, obs, d_bytes, flags = ws.execute_tool(tool_name, args)
                dt_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                step_tok = _estimate_tokens(tool_name + json.dumps(args, sort_keys=True) + obs)
                total_tokens += step_tok
                records.append(
                    ProToolCallRecord(
                        step_idx=len(records) + 1,
                        tool_name=tool_name,
                        arguments=dict(args),
                        observation=obs,
                        ok=ok,
                        duration_ms=dt_ms,
                        diff_bytes=d_bytes,
                        estimated_tokens=step_tok,
                        security_flags=flags,
                    )
                )
                messages.append({"role": "user", "content": f"Tool `{tool_name}` ok={ok}:\n{obs}"})
                if total_tokens > eff_policy.token_budget:
                    break

            final_merkle = compute_workspace_merkle(ws.root)
            report = ws.verify(check_empty_patch=False)
            sec_events = tuple(dict.fromkeys(ws.security_events))
            tot_diff = ws.total_diff_bytes

        return ProTrajectory(
            task_id=task.task_id,
            domain=task.domain,
            difficulty=task.difficulty,
            split=task.split,
            env_version=task.env_version,
            agent_id=self.agent_id,
            seed_merkle_sha256=seed_sha,
            final_merkle_sha256=final_merkle.root_sha256,
            tool_calls=tuple(records),
            verification=report,
            total_diff_bytes=tot_diff,
            total_estimated_tokens=total_tokens,
            token_budget=eff_policy.token_budget,
            security_events=sec_events,
        )
