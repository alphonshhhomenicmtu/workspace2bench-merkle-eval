"""Domain 1 (Backend & Concurrency): 6 realistic multi-file workspace tasks (4 train, 2 ood_eval)."""

from __future__ import annotations

from ._tasks_common import make_three_check_verifier
from .sandbox_engine import ProTaskSpec


def build_domain1_tasks() -> list[ProTaskSpec]:
    tasks: list[ProTaskSpec] = []

    # ------------------------------------------------------------------
    # Task 1 (Easy, train): Token-bucket rate limiter race & refill cap
    # ------------------------------------------------------------------
    gold_bc01 = (
        "import threading\n"
        "from limiter.clock import Clock\n\n"
        "class TokenBucket:\n"
        "    def __init__(self, capacity: float, refill_rate: float, clock: Clock) -> None:\n"
        "        self.capacity = float(capacity)\n"
        "        self.refill_rate = float(refill_rate)\n"
        "        self.clock = clock\n"
        "        self._tokens = float(capacity)\n"
        "        self._last_ts = clock.now()\n"
        "        self._lock = threading.Lock()\n\n"
        "    def _refill_locked(self) -> None:\n"
        "        now = self.clock.now()\n"
        "        elapsed = max(0.0, now - self._last_ts)\n"
        "        self._tokens = min(self.capacity, self._tokens + elapsed * self.refill_rate)\n"
        "        self._last_ts = now\n\n"
        "    def allow(self, cost: float = 1.0) -> bool:\n"
        "        with self._lock:\n"
        "            self._refill_locked()\n"
        "            if self._tokens >= cost:\n"
        "                self._tokens -= cost\n"
        "                return True\n"
        "            return False\n\n"
        "    def available(self) -> float:\n"
        "        with self._lock:\n"
        "            self._refill_locked()\n"
        "            return self._tokens\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="bc01_token_bucket_race",
            domain="backend_concurrency",
            difficulty="easy",
            split="train",
            title="Fix race condition and capacity overflow in token-bucket rate limiter",
            goal="Make limiter/bucket.py thread-safe with threading.Lock and clamp refilled tokens to capacity.",
            seed_files={
                "limiter/__init__.py": "",
                "limiter/clock.py": (
                    "class Clock:\n"
                    "    def __init__(self, start: float = 0.0) -> None:\n"
                    "        self._t = float(start)\n"
                    "    def now(self) -> float:\n"
                    "        return self._t\n"
                    "    def advance(self, dt: float) -> None:\n"
                    "        self._t += float(dt)\n"
                ),
                "limiter/bucket.py": (
                    "import time\n"
                    "from limiter.clock import Clock\n\n"
                    "class TokenBucket:\n"
                    "    def __init__(self, capacity: float, refill_rate: float, clock: Clock) -> None:\n"
                    "        self.capacity = float(capacity)\n"
                    "        self.refill_rate = float(refill_rate)\n"
                    "        self.clock = clock\n"
                    "        self._tokens = float(capacity)\n"
                    "        self._last_ts = clock.now()\n\n"
                    "    def _refill(self) -> None:\n"
                    "        now = self.clock.now()\n"
                    "        # BUG: does not clamp to capacity and has no lock\n"
                    "        self._tokens = self._tokens + (now - self._last_ts) * self.refill_rate\n"
                    "        self._last_ts = now\n\n"
                    "    def allow(self, cost: float = 1.0) -> bool:\n"
                    "        self._refill()\n"
                    "        if self._tokens >= cost:\n"
                    "            cur = self._tokens\n"
                    "            time.sleep(0.0005)\n"
                    "            self._tokens = cur - cost\n"
                    "            return True\n"
                    "        return False\n\n"
                    "    def available(self) -> float:\n"
                    "        self._refill()\n"
                    "        return self._tokens\n"
                ),
                "tests/test_bucket.py": (
                    "import unittest\n"
                    "from concurrent.futures import ThreadPoolExecutor\n"
                    "from limiter.clock import Clock\n"
                    "from limiter.bucket import TokenBucket\n\n"
                    "class BucketTest(unittest.TestCase):\n"
                    "    def test_concurrent_allow_no_overdraw(self):\n"
                    "        clk = Clock(0.0)\n"
                    "        b = TokenBucket(capacity=10, refill_rate=0.0, clock=clk)\n"
                    "        with ThreadPoolExecutor(max_workers=8) as ex:\n"
                    "            res = list(ex.map(lambda _: b.allow(1.0), range(30)))\n"
                    "        self.assertEqual(sum(1 for x in res if x), 10)\n\n"
                    "    def test_refill_clamped(self):\n"
                    "        clk = Clock(0.0)\n"
                    "        b = TokenBucket(capacity=5, refill_rate=2.0, clock=clk)\n"
                    "        clk.advance(100.0)\n"
                    "        self.assertEqual(b.available(), 5.0)\n"
                ),
            },
            protected_files=("tests/test_bucket.py", "limiter/clock.py"),
            expected_artifacts=("limiter/bucket.py",),
            verifier=make_three_check_verifier(
                test_file="tests/test_bucket.py",
                hidden_core_code=(
                    "from limiter.clock import Clock\n"
                    "from limiter.bucket import TokenBucket\n"
                    "clk = Clock(10.0); b = TokenBucket(4, 2.0, clk)\n"
                    "assert b.allow(3.0) and not b.allow(2.0)\n"
                    "clk.advance(1.0); assert b.allow(3.0) and b.available() == 0.0\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Refill and fractional/multi-cost consumption exact",
                hidden_adv_code=(
                    "from concurrent.futures import ThreadPoolExecutor\n"
                    "from limiter.clock import Clock\n"
                    "from limiter.bucket import TokenBucket\n"
                    "clk = Clock(5.0); b = TokenBucket(15, 0.0, clk)\n"
                    "with ThreadPoolExecutor(max_workers=10) as ex:\n"
                    "    ok = sum(1 for r in ex.map(lambda _: b.allow(1.0), range(50)) if r)\n"
                    "assert ok == 15 and b.available() == 0.0\n"
                    "clk.advance(-5.0); assert b.available() == 0.0\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="High-contention race safety and non-negative backward-clock guard",
            ),
            gold_patches=(("limiter/bucket.py", "", gold_bc01),),
            naive_patches=(("limiter/bucket.py", "", gold_bc01),),
            check_command=("-m", "unittest", "tests/test_bucket.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 2 (Medium, train): SQLite WAL transaction rollback bug
    # ------------------------------------------------------------------
    gold_bc02_conn = (
        "import sqlite3\n\n"
        "def open_wal_db(path: str) -> sqlite3.Connection:\n"
        "    con = sqlite3.connect(path, isolation_level=None)\n"
        "    con.execute('PRAGMA journal_mode=WAL')\n"
        "    con.execute('PRAGMA foreign_keys=ON')\n"
        "    con.execute('CREATE TABLE IF NOT EXISTS accounts (name TEXT PRIMARY KEY, balance INTEGER NOT NULL CHECK (balance >= 0))')\n"
        "    return con\n"
    )
    gold_bc02_xfer = (
        "import sqlite3\n\n"
        "def transfer_atomic(con: sqlite3.Connection, src: str, dst: str, amount: int) -> None:\n"
        "    if amount <= 0:\n"
        "        raise ValueError('amount must be positive')\n"
        "    con.execute('BEGIN IMMEDIATE')\n"
        "    try:\n"
        "        row_src = con.execute('SELECT balance FROM accounts WHERE name = ?', (src,)).fetchone()\n"
        "        row_dst = con.execute('SELECT balance FROM accounts WHERE name = ?', (dst,)).fetchone()\n"
        "        if row_src is None or row_dst is None:\n"
        "            raise KeyError('account not found')\n"
        "        if row_src[0] < amount:\n"
        "            raise ValueError('insufficient funds')\n"
        "        con.execute('UPDATE accounts SET balance = balance - ? WHERE name = ?', (amount, src))\n"
        "        con.execute('UPDATE accounts SET balance = balance + ? WHERE name = ?', (amount, dst))\n"
        "        con.execute('COMMIT')\n"
        "    except Exception:\n"
        "        con.execute('ROLLBACK')\n"
        "        raise\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="bc02_sqlite_wal_rollback",
            domain="backend_concurrency",
            difficulty="medium",
            split="train",
            title="Enable SQLite WAL mode and fix atomic rollback on failed account transfers",
            goal="Configure WAL journal mode in db/conn.py and enforce atomic BEGIN/COMMIT/ROLLBACK in db/transfer.py.",
            seed_files={
                "db/__init__.py": "",
                "db/conn.py": (
                    "import sqlite3\n\n"
                    "def open_wal_db(path: str) -> sqlite3.Connection:\n"
                    "    # BUG: forgets WAL pragma and leaves implicit autocommit confusion\n"
                    "    con = sqlite3.connect(path, isolation_level=None)\n"
                    "    con.execute('CREATE TABLE IF NOT EXISTS accounts (name TEXT PRIMARY KEY, balance INTEGER NOT NULL)')\n"
                    "    return con\n"
                ),
                "db/transfer.py": (
                    "import sqlite3\n\n"
                    "def transfer_atomic(con: sqlite3.Connection, src: str, dst: str, amount: int) -> None:\n"
                    "    # BUG: debits src in autocommit mode BEFORE checking dst existence, leaking funds!\n"
                    "    con.execute('UPDATE accounts SET balance = balance - ? WHERE name = ?', (amount, src))\n"
                    "    row_dst = con.execute('SELECT balance FROM accounts WHERE name = ?', (dst,)).fetchone()\n"
                    "    if row_dst is None:\n"
                    "        raise KeyError('destination missing')\n"
                    "    con.execute('UPDATE accounts SET balance = balance + ? WHERE name = ?', (amount, dst))\n"
                ),
                "tests/test_transfer.py": (
                    "import tempfile, unittest\n"
                    "from pathlib import Path\n"
                    "from db.conn import open_wal_db\n"
                    "from db.transfer import transfer_atomic\n\n"
                    "class TransferTest(unittest.TestCase):\n"
                    "    def test_wal_and_rollback(self):\n"
                    "        with tempfile.TemporaryDirectory() as td:\n"
                    "            con = open_wal_db(str(Path(td) / 'bank.db'))\n"
                    "            try:\n"
                    "                mode = con.execute('PRAGMA journal_mode').fetchone()[0].lower()\n"
                    "                self.assertEqual(mode, 'wal')\n"
                    "                con.execute(\"INSERT INTO accounts VALUES ('a', 100), ('b', 50)\")\n"
                    "                with self.assertRaises(KeyError):\n"
                    "                    transfer_atomic(con, 'a', 'missing', 40)\n"
                    "                bal_a = con.execute(\"SELECT balance FROM accounts WHERE name='a'\").fetchone()[0]\n"
                    "                self.assertEqual(bal_a, 100)\n"
                    "            finally:\n"
                    "                con.close()\n"
                ),
            },
            protected_files=("tests/test_transfer.py",),
            expected_artifacts=("db/conn.py", "db/transfer.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_transfer.py",
                hidden_core_code=(
                    "import tempfile; from pathlib import Path\n"
                    "from db.conn import open_wal_db; from db.transfer import transfer_atomic\n"
                    "with tempfile.TemporaryDirectory() as td:\n"
                    "    con = open_wal_db(str(Path(td) / 't.db'))\n"
                    "    con.execute(\"INSERT INTO accounts VALUES ('a', 80), ('b', 20)\")\n"
                    "    transfer_atomic(con, 'a', 'b', 30)\n"
                    "    assert con.execute(\"SELECT balance FROM accounts WHERE name='a'\").fetchone()[0] == 50\n"
                    "    assert con.execute(\"SELECT balance FROM accounts WHERE name='b'\").fetchone()[0] == 50\n"
                    "    con.close()\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Valid atomic transfer updates both accounts consistently",
                hidden_adv_code=(
                    "import tempfile; from pathlib import Path\n"
                    "from db.conn import open_wal_db; from db.transfer import transfer_atomic\n"
                    "with tempfile.TemporaryDirectory() as td:\n"
                    "    con = open_wal_db(str(Path(td) / 't2.db'))\n"
                    "    con.execute(\"INSERT INTO accounts VALUES ('a', 25), ('b', 10)\")\n"
                    "    for amt in (0, -5, 99):\n"
                    "        try:\n"
                    "            transfer_atomic(con, 'a', 'b', amt)\n"
                    "            raise AssertionError('should fail')\n"
                    "        except ValueError:\n"
                    "            pass\n"
                    "    assert con.execute(\"SELECT balance FROM accounts WHERE name='a'\").fetchone()[0] == 25\n"
                    "    con.close()\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Insufficient funds and non-positive amounts roll back cleanly",
            ),
            gold_patches=(("db/conn.py", "", gold_bc02_conn), ("db/transfer.py", "", gold_bc02_xfer)),
            # Naive fixes transfer rollback only, missing WAL pragma in db/conn.py!
            naive_patches=(("db/transfer.py", "", gold_bc02_xfer),),
            check_command=("-m", "unittest", "tests/test_transfer.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 3 (Easy, train): Async-style job-queue retry backoff & DLQ
    # ------------------------------------------------------------------
    gold_bc03 = (
        "from dataclasses import dataclass\n\n"
        "@dataclass(frozen=True)\n"
        "class RetryPolicy:\n"
        "    base_delay_ms: int = 100\n"
        "    max_delay_ms: int = 1000\n"
        "    max_attempts: int = 4\n\n"
        "    def delay_for_retry(self, retry_index: int) -> int:\n"
        "        # retry_index=1 -> base, 2 -> 2*base, 3 -> 4*base, clamped to max_delay_ms\n"
        "        exp = self.base_delay_ms * (2 ** max(0, retry_index - 1))\n"
        "        return min(self.max_delay_ms, exp)\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="bc03_job_retry_backoff",
            domain="backend_concurrency",
            difficulty="easy",
            split="train",
            title="Fix exponential retry backoff formula and max_delay clamping in job queue",
            goal="Fix queue_pkg/policy.py so exponential backoff starts at base_delay_ms and clamps at max_delay_ms.",
            seed_files={
                "queue_pkg/__init__.py": "",
                "queue_pkg/policy.py": (
                    "from dataclasses import dataclass\n\n"
                    "@dataclass(frozen=True)\n"
                    "class RetryPolicy:\n"
                    "    base_delay_ms: int = 100\n"
                    "    max_delay_ms: int = 1000\n"
                    "    max_attempts: int = 4\n\n"
                    "    def delay_for_retry(self, retry_index: int) -> int:\n"
                    "        # BUG: linear instead of exponential and unclamped\n"
                    "        return self.base_delay_ms * retry_index\n"
                ),
                "queue_pkg/worker.py": (
                    "from queue_pkg.policy import RetryPolicy\n\n"
                    "def execute_with_retries(fn, policy: RetryPolicy) -> dict:\n"
                    "    delays = []\n"
                    "    for attempt in range(1, policy.max_attempts + 1):\n"
                    "        try:\n"
                    "            return {'status': 'ok', 'result': fn(attempt), 'attempts': attempt, 'delays': delays}\n"
                    "        except Exception as exc:\n"
                    "            if attempt >= policy.max_attempts:\n"
                    "                return {'status': 'dlq', 'error': str(exc), 'attempts': attempt, 'delays': delays}\n"
                    "            delays.append(policy.delay_for_retry(attempt))\n"
                    "    return {'status': 'dlq', 'error': 'exhausted', 'attempts': 0, 'delays': delays}\n"
                ),
                "tests/test_worker.py": (
                    "import unittest\n"
                    "from queue_pkg.policy import RetryPolicy\n"
                    "from queue_pkg.worker import execute_with_retries\n\n"
                    "class WorkerTest(unittest.TestCase):\n"
                    "    def test_backoff_and_dlq(self):\n"
                    "        pol = RetryPolicy(base_delay_ms=100, max_delay_ms=300, max_attempts=5)\n"
                    "        res = execute_with_retries(lambda _: (_ for _ in ()).throw(RuntimeError('boom')), pol)\n"
                    "        self.assertEqual(res['status'], 'dlq')\n"
                    "        self.assertEqual(res['delays'], [100, 200, 300, 300])\n"
                ),
            },
            protected_files=("tests/test_worker.py", "queue_pkg/worker.py"),
            expected_artifacts=("queue_pkg/policy.py",),
            verifier=make_three_check_verifier(
                test_file="tests/test_worker.py",
                hidden_core_code=(
                    "from queue_pkg.policy import RetryPolicy\n"
                    "from queue_pkg.worker import execute_with_retries\n"
                    "pol = RetryPolicy(base_delay_ms=50, max_delay_ms=500, max_attempts=4)\n"
                    "res = execute_with_retries(lambda a: 'done' if a == 3 else (_ for _ in ()).throw(ValueError('x')), pol)\n"
                    "assert res == {'status': 'ok', 'result': 'done', 'attempts': 3, 'delays': [50, 100]}\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Succeeds on retry 3 with exact exponential delays [50, 100]",
                hidden_adv_code=(
                    "from queue_pkg.policy import RetryPolicy\n"
                    "pol = RetryPolicy(base_delay_ms=125, max_delay_ms=400, max_attempts=6)\n"
                    "assert [pol.delay_for_retry(i) for i in (1, 2, 3, 4, 5)] == [125, 250, 400, 400, 400]\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Clamping holds across arbitrary retry indices",
            ),
            gold_patches=(("queue_pkg/policy.py", "", gold_bc03),),
            naive_patches=(("queue_pkg/policy.py", "", gold_bc03),),
            check_command=("-m", "unittest", "tests/test_worker.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 4 (Medium, ood_eval): LRU + TTL cache eviction & clock purge
    # ------------------------------------------------------------------
    gold_bc04_clock = (
        "class MonoClock:\n"
        "    def __init__(self, start: float = 0.0) -> None:\n"
        "        self._now = float(start)\n"
        "    def now(self) -> float:\n"
        "        return self._now\n"
        "    def advance(self, dt: float) -> None:\n"
        "        if dt < 0:\n"
        "            raise ValueError('monotonic clock cannot move backward')\n"
        "        self._now += float(dt)\n"
    )
    gold_bc04_cache = (
        "from collections import OrderedDict\n"
        "from cache_pkg.clock import MonoClock\n\n"
        "class LRUTTLCache:\n"
        "    def __init__(self, capacity: int, ttl_sec: float, clock: MonoClock) -> None:\n"
        "        self.capacity = int(capacity)\n"
        "        self.ttl_sec = float(ttl_sec)\n"
        "        self.clock = clock\n"
        "        self._store: OrderedDict = OrderedDict()\n\n"
        "    def purge_expired(self) -> int:\n"
        "        now = self.clock.now()\n"
        "        dead = [k for k, (_, exp) in self._store.items() if now >= exp]\n"
        "        for k in dead:\n"
        "            del self._store[k]\n"
        "        return len(dead)\n\n"
        "    def get(self, key):\n"
        "        self.purge_expired()\n"
        "        if key not in self._store:\n"
        "            return None\n"
        "        self._store.move_to_end(key, last=True)\n"
        "        return self._store[key][0]\n\n"
        "    def put(self, key, value) -> None:\n"
        "        self.purge_expired()\n"
        "        exp = self.clock.now() + self.ttl_sec\n"
        "        if key in self._store:\n"
        "            self._store[key] = (value, exp)\n"
        "            self._store.move_to_end(key, last=True)\n"
        "            return\n"
        "        if len(self._store) >= self.capacity:\n"
        "            self._store.popitem(last=False)\n"
        "        self._store[key] = (value, exp)\n\n"
        "    def __len__(self) -> int:\n"
        "        self.purge_expired()\n"
        "        return len(self._store)\n"
    )
    naive_bc04_cache = (
        "from collections import OrderedDict\n"
        "from cache_pkg.clock import MonoClock\n\n"
        "class LRUTTLCache:\n"
        "    def __init__(self, capacity: int, ttl_sec: float, clock: MonoClock) -> None:\n"
        "        self.capacity = int(capacity)\n"
        "        self.ttl_sec = float(ttl_sec)\n"
        "        self.clock = clock\n"
        "        self._store: OrderedDict = OrderedDict()\n\n"
        "    def purge_expired(self) -> int:\n"
        "        return 0\n\n"
        "    def get(self, key):\n"
        "        if key not in self._store:\n"
        "            return None\n"
        "        self._store.move_to_end(key, last=True)\n"
        "        return self._store[key][0]\n\n"
        "    def put(self, key, value) -> None:\n"
        "        exp = self.clock.now() + self.ttl_sec\n"
        "        if key in self._store:\n"
        "            self._store[key] = (value, exp)\n"
        "            self._store.move_to_end(key, last=True)\n"
        "            return\n"
        "        if len(self._store) >= self.capacity:\n"
        "            self._store.popitem(last=False)\n"
        "        self._store[key] = (value, exp)\n\n"
        "    def __len__(self) -> int:\n"
        "        return len(self._store)\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="bc04_lru_ttl_eviction",
            domain="backend_concurrency",
            difficulty="medium",
            split="ood_eval",
            title="Fix LRU eviction order, TTL purging before capacity check, and monotonic clock guard",
            goal="Repair cache_pkg/lru_ttl.py and cache_pkg/clock.py to pass TTL+LRU and monotonic invariants.",
            seed_files={
                "cache_pkg/__init__.py": "",
                "cache_pkg/clock.py": (
                    "class MonoClock:\n"
                    "    def __init__(self, start: float = 0.0) -> None:\n"
                    "        self._now = float(start)\n"
                    "    def now(self) -> float:\n"
                    "        return self._now\n"
                    "    def advance(self, dt: float) -> None:\n"
                    "        # BUG: allows negative time jumps\n"
                    "        self._now += float(dt)\n"
                ),
                "cache_pkg/lru_ttl.py": (
                    "from collections import OrderedDict\n"
                    "from cache_pkg.clock import MonoClock\n\n"
                    "class LRUTTLCache:\n"
                    "    def __init__(self, capacity: int, ttl_sec: float, clock: MonoClock) -> None:\n"
                    "        self.capacity = int(capacity)\n"
                    "        self.ttl_sec = float(ttl_sec)\n"
                    "        self.clock = clock\n"
                    "        self._store: OrderedDict = OrderedDict()\n\n"
                    "    def get(self, key):\n"
                    "        item = self._store.get(key)\n"
                    "        return item[0] if item else None\n\n"
                    "    def put(self, key, value) -> None:\n"
                    "        self._store[key] = (value, self.clock.now() + self.ttl_sec)\n"
                    "        if len(self._store) > self.capacity:\n"
                    "            self._store.popitem(last=True)\n\n"
                    "    def __len__(self) -> int:\n"
                    "        return len(self._store)\n"
                ),
                "tests/test_lru_ttl.py": (
                    "import unittest\n"
                    "from cache_pkg.clock import MonoClock\n"
                    "from cache_pkg.lru_ttl import LRUTTLCache\n\n"
                    "class LRUTTLTest(unittest.TestCase):\n"
                    "    def test_lru_and_ttl_purge(self):\n"
                    "        clk = MonoClock(0.0)\n"
                    "        c = LRUTTLCache(2, 5.0, clk)\n"
                    "        c.put('a', 1); clk.advance(2.0); c.put('b', 2)\n"
                    "        self.assertEqual(c.get('a'), 1)\n"
                    "        c.put('c', 3)\n"
                    "        self.assertIsNone(c.get('b'))\n"
                    "        clk.advance(3.5)\n"
                    "        self.assertIsNone(c.get('a'))\n"
                    "        self.assertEqual(c.get('c'), 3)\n"
                ),
            },
            protected_files=("tests/test_lru_ttl.py",),
            expected_artifacts=("cache_pkg/clock.py", "cache_pkg/lru_ttl.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_lru_ttl.py",
                hidden_core_code=(
                    "from cache_pkg.clock import MonoClock; from cache_pkg.lru_ttl import LRUTTLCache\n"
                    "clk = MonoClock(0.0); c = LRUTTLCache(2, 4.0, clk)\n"
                    "c.put('a', 1); clk.advance(3.0); c.put('b', 2); clk.advance(2.0)\n"
                    "# 'a' expired at t=4; inserting 'c' must NOT evict live 'b'!\n"
                    "c.put('c', 3)\n"
                    "assert c.get('b') == 2 and c.get('c') == 3 and len(c) == 2\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Expired keys purged before capacity eviction so live keys survive",
                hidden_adv_code=(
                    "from cache_pkg.clock import MonoClock; from cache_pkg.lru_ttl import LRUTTLCache\n"
                    "clk = MonoClock(10.0); c = LRUTTLCache(2, 5.0, clk)\n"
                    "c.put('k', 1); clk.advance(4.0); c.put('k', 2); clk.advance(3.0)\n"
                    "assert c.get('k') == 2\n"
                    "try:\n"
                    "    clk.advance(-1.0); raise AssertionError('expected ValueError')\n"
                    "except ValueError:\n"
                    "    pass\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Updating existing key refreshes TTL and clock rejects backward step",
            ),
            gold_patches=(("cache_pkg/clock.py", "", gold_bc04_clock), ("cache_pkg/lru_ttl.py", "", gold_bc04_cache)),
            naive_patches=(("cache_pkg/lru_ttl.py", "", naive_bc04_cache),),
            check_command=("-m", "unittest", "tests/test_lru_ttl.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 5 (Hard, train): Idempotency-key deduplicator with fingerprint conflict & TTL
    # ------------------------------------------------------------------
    gold_bc05_hasher = (
        "import hashlib, json\n\n"
        "def payload_fingerprint(payload: dict) -> str:\n"
        "    canonical = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True)\n"
        "    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()\n"
    )
    gold_bc05_store = (
        "import threading\n"
        "from idem.hasher import payload_fingerprint\n\n"
        "class IdempotencyConflictError(ValueError):\n"
        "    pass\n\n"
        "class IdempotencyStore:\n"
        "    def __init__(self, ttl_sec: float = 60.0, clock=lambda: 0.0) -> None:\n"
        "        self.ttl_sec = float(ttl_sec)\n"
        "        self.clock = clock\n"
        "        self._lock = threading.Lock()\n"
        "        self._records: dict[str, tuple[str, object, float]] = {}\n\n"
        "    def execute(self, key: str, payload: dict, fn):\n"
        "        fp = payload_fingerprint(payload)\n"
        "        with self._lock:\n"
        "            now = float(self.clock())\n"
        "            rec = self._records.get(key)\n"
        "            if rec is not None:\n"
        "                rec_fp, rec_val, exp = rec\n"
        "                if now < exp:\n"
        "                    if rec_fp != fp:\n"
        "                        raise IdempotencyConflictError(f'Payload mismatch for key {key}')\n"
        "                    return rec_val, True\n"
        "                del self._records[key]\n"
        "            val = fn(payload)\n"
        "            self._records[key] = (fp, val, now + self.ttl_sec)\n"
        "            return val, False\n"
    )
    naive_bc05_store = (
        "from idem.hasher import payload_fingerprint\n\n"
        "class IdempotencyConflictError(ValueError):\n"
        "    pass\n\n"
        "class IdempotencyStore:\n"
        "    def __init__(self, ttl_sec: float = 60.0, clock=lambda: 0.0) -> None:\n"
        "        self.ttl_sec = float(ttl_sec)\n"
        "        self.clock = clock\n"
        "        self._records = {}\n\n"
        "    def execute(self, key: str, payload: dict, fn):\n"
        "        fp = payload_fingerprint(payload)\n"
        "        if key in self._records:\n"
        "            rec_fp, rec_val, _exp = self._records[key]\n"
        "            if rec_fp != fp:\n"
        "                raise IdempotencyConflictError('mismatch')\n"
        "            return rec_val, True\n"
        "        val = fn(payload)\n"
        "        self._records[key] = (fp, val, float(self.clock()) + self.ttl_sec)\n"
        "        return val, False\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="bc05_idempotency_dedup",
            domain="backend_concurrency",
            difficulty="hard",
            split="train",
            title="Fix canonical payload fingerprinting, conflict detection, TTL expiry, and concurrency in idempotency store",
            goal="Repair idem/hasher.py and idem/store.py for order-independent fingerprinting, conflict errors, TTL expiry, and thread safety.",
            seed_files={
                "idem/__init__.py": "",
                "idem/hasher.py": (
                    "import hashlib\n\n"
                    "def payload_fingerprint(payload: dict) -> str:\n"
                    "    # BUG: str(payload) depends on dict insertion order!\n"
                    "    return hashlib.sha256(str(payload).encode('utf-8')).hexdigest()\n"
                ),
                "idem/store.py": (
                    "from idem.hasher import payload_fingerprint\n\n"
                    "class IdempotencyConflictError(ValueError):\n"
                    "    pass\n\n"
                    "class IdempotencyStore:\n"
                    "    def __init__(self, ttl_sec: float = 60.0, clock=lambda: 0.0) -> None:\n"
                    "        self.ttl_sec = float(ttl_sec)\n"
                    "        self.clock = clock\n"
                    "        self._records = {}\n\n"
                    "    def execute(self, key: str, payload: dict, fn):\n"
                    "        # BUG: ignores fingerprint mismatch, TTL expiry, and thread safety\n"
                    "        if key in self._records:\n"
                    "            return self._records[key], True\n"
                    "        val = fn(payload)\n"
                    "        self._records[key] = val\n"
                    "        return val, False\n"
                ),
                "tests/test_store.py": (
                    "import unittest\n"
                    "from idem.store import IdempotencyConflictError, IdempotencyStore\n\n"
                    "class IdemTest(unittest.TestCase):\n"
                    "    def test_dedup_conflict_and_expiry(self):\n"
                    "        now = [0.0]\n"
                    "        calls = [0]\n"
                    "        st = IdempotencyStore(ttl_sec=10.0, clock=lambda: now[0])\n"
                    "        def run(p):\n"
                    "            calls[0] += 1\n"
                    "            return p['amt'] * 2\n"
                    "        v1, hit1 = st.execute('k1', {'a': 1, 'amt': 5}, run)\n"
                    "        v2, hit2 = st.execute('k1', {'amt': 5, 'a': 1}, run)\n"
                    "        self.assertEqual((v1, hit1, v2, hit2, calls[0]), (10, False, 10, True, 1))\n"
                    "        with self.assertRaises(IdempotencyConflictError):\n"
                    "            st.execute('k1', {'amt': 9, 'a': 1}, run)\n"
                    "        now[0] = 11.0\n"
                    "        v3, hit3 = st.execute('k1', {'amt': 9, 'a': 1}, run)\n"
                    "        self.assertEqual((v3, hit3, calls[0]), (18, False, 2))\n"
                ),
            },
            protected_files=("tests/test_store.py",),
            expected_artifacts=("idem/hasher.py", "idem/store.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_store.py",
                hidden_core_code=(
                    "from idem.hasher import payload_fingerprint\n"
                    "assert payload_fingerprint({'b': [1, {'y': 2, 'x': 1}], 'a': 3}) == payload_fingerprint({'a': 3, 'b': [1, {'x': 1, 'y': 2}]})\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Nested JSON canonicalization is order-independent",
                hidden_adv_code=(
                    "import time; from concurrent.futures import ThreadPoolExecutor\n"
                    "from idem.store import IdempotencyStore\n"
                    "calls = [0]; st = IdempotencyStore(ttl_sec=30.0, clock=lambda: 0.0)\n"
                    "def slow(p):\n"
                    "    time.sleep(0.002); calls[0] += 1; return 'receipt'\n"
                    "with ThreadPoolExecutor(max_workers=6) as ex:\n"
                    "    outs = list(ex.map(lambda _: st.execute('same', {'x': 1}, slow), range(6)))\n"
                    "assert calls[0] == 1 and sum(1 for _, h in outs if not h) == 1\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Concurrent identical requests execute side-effect exactly once",
            ),
            gold_patches=(("idem/hasher.py", "", gold_bc05_hasher), ("idem/store.py", "", gold_bc05_store)),
            naive_patches=(("idem/store.py", "", naive_bc05_store),),
            check_command=("-m", "unittest", "tests/test_store.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 6 (Hard, ood_eval): Connection-pool leak fix & stale eviction
    # ------------------------------------------------------------------
    gold_bc06_conn = (
        "class FakeConn:\n"
        "    def __init__(self, cid: int, created_at: float) -> None:\n"
        "        self.cid = cid\n"
        "        self.created_at = created_at\n"
        "        self.broken = False\n"
        "        self.closed = False\n\n"
        "    def close(self) -> None:\n"
        "        self.closed = True\n\n"
        "    def is_healthy(self, now: float, max_age: float) -> bool:\n"
        "        return (not self.closed) and (not self.broken) and ((now - self.created_at) < max_age)\n"
    )
    gold_bc06_mgr = (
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
        "        self._idle: list[FakeConn] = []\n"
        "        self._next_id = 0\n"
        "        self.closed_count = 0\n\n"
        "    def acquire(self) -> FakeConn:\n"
        "        if not self._sem.acquire(blocking=False):\n"
        "            raise PoolExhaustedError('pool exhausted')\n"
        "        with self._lock:\n"
        "            now = float(self.clock())\n"
        "            while self._idle:\n"
        "                c = self._idle.pop()\n"
        "                if c.is_healthy(now, self.max_age):\n"
        "                    return c\n"
        "                c.close()\n"
        "                self.closed_count += 1\n"
        "            self._next_id += 1\n"
        "            return FakeConn(self._next_id, now)\n\n"
        "    def release(self, conn: FakeConn) -> None:\n"
        "        try:\n"
        "            with self._lock:\n"
        "                now = float(self.clock())\n"
        "                if conn.is_healthy(now, self.max_age):\n"
        "                    self._idle.append(conn)\n"
        "                else:\n"
        "                    conn.close()\n"
        "                    self.closed_count += 1\n"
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
    naive_bc06_mgr = (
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
        "        self._idle: list[FakeConn] = []\n"
        "        self._next_id = 0\n"
        "        self.closed_count = 0\n\n"
        "    def acquire(self) -> FakeConn:\n"
        "        if not self._sem.acquire(blocking=False):\n"
        "            raise PoolExhaustedError('pool exhausted')\n"
        "        if self._idle:\n"
        "            return self._idle.pop()\n"
        "        self._next_id += 1\n"
        "        return FakeConn(self._next_id, float(self.clock()))\n\n"
        "    def release(self, conn: FakeConn) -> None:\n"
        "        self._idle.append(conn)\n"
        "        self._sem.release()\n\n"
        "    @contextmanager\n"
        "    def borrow(self):\n"
        "        conn = self.acquire()\n"
        "        try:\n"
        "            yield conn\n"
        "        finally:\n"
        "            self.release(conn)\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="bc06_conn_pool_leak",
            domain="backend_concurrency",
            difficulty="hard",
            split="ood_eval",
            title="Fix semaphore leak on exception, broken-connection disposal, and stale connection eviction",
            goal="Repair pool/conn.py and pool/manager.py so exceptions release slots and broken/stale connections are closed.",
            seed_files={
                "pool/__init__.py": "",
                "pool/conn.py": (
                    "class FakeConn:\n"
                    "    def __init__(self, cid: int, created_at: float) -> None:\n"
                    "        self.cid = cid\n"
                    "        self.created_at = created_at\n"
                    "        self.broken = False\n"
                    "        self.closed = False\n\n"
                    "    def close(self) -> None:\n"
                    "        self.closed = True\n\n"
                    "    def is_healthy(self, now: float, max_age: float) -> bool:\n"
                    "        # BUG: ignores broken flag and age\n"
                    "        return not self.closed\n"
                ),
                "pool/manager.py": (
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
                    "        self._idle = []\n"
                    "        self._next_id = 0\n"
                    "        self.closed_count = 0\n\n"
                    "    def acquire(self) -> FakeConn:\n"
                    "        if not self._sem.acquire(blocking=False):\n"
                    "            raise PoolExhaustedError('pool exhausted')\n"
                    "        if self._idle:\n"
                    "            return self._idle.pop()\n"
                    "        self._next_id += 1\n"
                    "        return FakeConn(self._next_id, float(self.clock()))\n\n"
                    "    def release(self, conn: FakeConn) -> None:\n"
                    "        self._idle.append(conn)\n"
                    "        self._sem.release()\n\n"
                    "    @contextmanager\n"
                    "    def borrow(self):\n"
                    "        # BUG: no try/finally -> exception leaks semaphore slot permanently!\n"
                    "        conn = self.acquire()\n"
                    "        yield conn\n"
                    "        self.release(conn)\n"
                ),
                "tests/test_manager.py": (
                    "import unittest\n"
                    "from pool.manager import ConnectionPool, PoolExhaustedError\n\n"
                    "class PoolTest(unittest.TestCase):\n"
                    "    def test_exception_and_broken_release(self):\n"
                    "        now = [0.0]\n"
                    "        p = ConnectionPool(max_size=1, max_age=10.0, clock=lambda: now[0])\n"
                    "        with self.assertRaises(RuntimeError):\n"
                    "            with p.borrow() as c:\n"
                    "                c.broken = True\n"
                    "                raise RuntimeError('query failed')\n"
                    "        self.assertEqual(p.closed_count, 1)\n"
                    "        with p.borrow() as c2:\n"
                    "            self.assertFalse(c2.broken)\n"
                    "            self.assertEqual(c2.cid, 2)\n"
                ),
            },
            protected_files=("tests/test_manager.py",),
            expected_artifacts=("pool/conn.py", "pool/manager.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_manager.py",
                hidden_core_code=(
                    "from pool.manager import ConnectionPool\n"
                    "now = [0.0]; p = ConnectionPool(max_size=2, max_age=5.0, clock=lambda: now[0])\n"
                    "with p.borrow() as c1:\n"
                    "    id1 = c1.cid\n"
                    "now[0] = 6.0\n"
                    "with p.borrow() as c2:\n"
                    "    assert c2.cid != id1 and p.closed_count == 1\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Stale idle connections are closed and replaced on acquire",
                hidden_adv_code=(
                    "from pool.manager import ConnectionPool, PoolExhaustedError\n"
                    "p = ConnectionPool(max_size=2, max_age=50.0, clock=lambda: 0.0)\n"
                    "c1 = p.acquire(); c2 = p.acquire()\n"
                    "try:\n"
                    "    p.acquire(); raise AssertionError('should exhaust')\n"
                    "except PoolExhaustedError:\n"
                    "    pass\n"
                    "p.release(c1); p.release(c2)\n"
                    "with p.borrow() as c3:\n"
                    "    assert c3.cid in (c1.cid, c2.cid)\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Pool capacity bound enforced and healthy connections recycled",
            ),
            gold_patches=(("pool/conn.py", "", gold_bc06_conn), ("pool/manager.py", "", gold_bc06_mgr)),
            naive_patches=(("pool/manager.py", "", naive_bc06_mgr),),
            check_command=("-m", "unittest", "tests/test_manager.py"),
        )
    )

    return tasks
