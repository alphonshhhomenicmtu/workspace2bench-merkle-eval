"""Domain 4 (Systems / Security & Verification): 6 realistic multi-file workspace tasks (4 train, 2 ood_eval)."""

from __future__ import annotations

from ._tasks_common import make_three_check_verifier
from .sandbox_engine import ProTaskSpec


def build_domain4_tasks() -> list[ProTaskSpec]:
    tasks: list[ProTaskSpec] = []

    # ------------------------------------------------------------------
    # Task 19 (Easy, train): Path-traversal sanitizer (URL decode, backslash, NUL, root check)
    # ------------------------------------------------------------------
    gold_ss01 = (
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
    tasks.append(
        ProTaskSpec(
            task_id="ss01_path_traversal_sanitizer",
            domain="systems_security_verification",
            difficulty="easy",
            split="train",
            title="Fix path-traversal sanitizer against URL-encoded %2e%2e, backslashes, and NUL bytes",
            goal="Repair sec/path_guard.py using sec/normalize.py to enforce strict root confinement.",
            seed_files={
                "sec/__init__.py": "",
                "sec/normalize.py": (
                    "from __future__ import annotations\n"
                    "from urllib.parse import unquote\n\n"
                    "def decode_and_clean(raw: str) -> str:\n"
                    "    # Decode double-encoded sequences cleanly and normalize backslashes\n"
                    "    cur = raw\n"
                    "    for _ in range(2):\n"
                    "        nxt = unquote(cur)\n"
                    "        if nxt == cur:\n"
                    "            break\n"
                    "        cur = nxt\n"
                    "    return cur.replace('\\\\', '/')\n"
                ),
                "sec/path_guard.py": (
                    "from __future__ import annotations\n"
                    "from pathlib import Path\n\n"
                    "class PathEscapeError(ValueError):\n"
                    "    pass\n\n"
                    "def safe_join(root: Path, user_path: str) -> Path:\n"
                    "    # BUG: naive substring check bypassed by %2e%2e, backslashes, absolute paths, and NUL!\n"
                    "    if '../' in user_path:\n"
                    "        raise PathEscapeError('blocked')\n"
                    "    return root / user_path\n"
                ),
                "tests/test_path_guard.py": (
                    "import tempfile, unittest\n"
                    "from pathlib import Path\n"
                    "from sec.path_guard import PathEscapeError, safe_join\n\n"
                    "class PathGuardTest(unittest.TestCase):\n"
                    "    def test_blocks_escapes_and_allows_safe(self):\n"
                    "        with tempfile.TemporaryDirectory() as td:\n"
                    "            r = Path(td)\n"
                    "            ok = safe_join(r, 'docs/readme.txt')\n"
                    "            self.assertEqual(ok, (r / 'docs/readme.txt').resolve())\n"
                    "            for bad in ('%2e%2e/etc/passwd', '..\\\\secret', '/etc/hosts', 'a\\x00b.txt'):\n"
                    "                with self.assertRaises(PathEscapeError):\n"
                    "                    safe_join(r, bad)\n"
                ),
            },
            protected_files=("tests/test_path_guard.py", "sec/normalize.py"),
            expected_artifacts=("sec/path_guard.py",),
            verifier=make_three_check_verifier(
                test_file="tests/test_path_guard.py",
                hidden_core_code=(
                    "import tempfile; from pathlib import Path\n"
                    "from sec.path_guard import PathEscapeError, safe_join\n"
                    "with tempfile.TemporaryDirectory() as td:\n"
                    "    r = Path(td)\n"
                    "    for bad in ('%252e%252e/x', 'a/../../b', ''):\n"
                    "        try:\n"
                    "            safe_join(r, bad); raise AssertionError(f'should block {bad}')\n"
                    "        except PathEscapeError:\n"
                    "            pass\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Blocks double-encoded %252e%252e, nested traversal, and empty path",
                hidden_adv_code=(
                    "import tempfile; from pathlib import Path\n"
                    "from sec.path_guard import safe_join\n"
                    "with tempfile.TemporaryDirectory() as td:\n"
                    "    r = Path(td)\n"
                    "    p = safe_join(r, 'sub/file..name.txt')\n"
                    "    assert p == (r / 'sub/file..name.txt').resolve()\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Allows benign filenames containing '..' inside a single segment",
            ),
            gold_patches=(("sec/path_guard.py", "", gold_ss01),),
            naive_patches=(("sec/path_guard.py", "", gold_ss01),),
            check_command=("-m", "unittest", "tests/test_path_guard.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 20 (Easy, train): HMAC constant-time webhook verifier
    # ------------------------------------------------------------------
    gold_ss02 = (
        "from __future__ import annotations\n"
        "import hmac\n"
        "from webhook.crypto import compute_sig\n\n"
        "def verify_webhook(\n"
        "    secret: str,\n"
        "    timestamp: int,\n"
        "    body: bytes,\n"
        "    header_sig: str,\n"
        "    *, \n"
        "    now_ts: int,\n"
        "    max_skew_sec: int = 300,\n"
        ") -> bool:\n"
        "    if abs(int(now_ts) - int(timestamp)) > int(max_skew_sec):\n"
        "        return False\n"
        "    if not header_sig.startswith('sha256='):\n"
        "        return False\n"
        "    provided = header_sig[len('sha256='):].strip().lower()\n"
        "    expected = compute_sig(secret, timestamp, body)\n"
        "    return hmac.compare_digest(expected, provided)\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="ss02_hmac_webhook_verifier",
            domain="systems_security_verification",
            difficulty="easy",
            split="train",
            title="Fix HMAC webhook signature verification with constant-time compare and replay-window guard",
            goal="Repair webhook/verifier.py to enforce timestamp replay window, sha256= prefix, and hmac.compare_digest.",
            seed_files={
                "webhook/__init__.py": "",
                "webhook/crypto.py": (
                    "from __future__ import annotations\n"
                    "import hashlib, hmac\n\n"
                    "def compute_sig(secret: str, timestamp: int, body: bytes) -> str:\n"
                    "    msg = f'{int(timestamp)}.'.encode('ascii') + body\n"
                    "    return hmac.new(secret.encode('utf-8'), msg, hashlib.sha256).hexdigest()\n"
                ),
                "webhook/verifier.py": (
                    "from __future__ import annotations\n"
                    "from webhook.crypto import compute_sig\n\n"
                    "def verify_webhook(secret: str, timestamp: int, body: bytes, header_sig: str, *, now_ts: int, max_skew_sec: int = 300) -> bool:\n"
                    "    # BUG: ignores replay window, strips nothing, uses non-constant-time ==\n"
                    "    return compute_sig(secret, timestamp, body) == header_sig\n"
                ),
                "tests/test_verifier.py": (
                    "import unittest\n"
                    "from webhook.crypto import compute_sig\n"
                    "from webhook.verifier import verify_webhook\n\n"
                    "class WebhookTest(unittest.TestCase):\n"
                    "    def test_valid_stale_and_tampered(self):\n"
                    "        sec = 'demo_signing_key_unit'\n"
                    "        body = b'{\"event\":\"paid\"}'\n"
                    "        sig = 'sha256=' + compute_sig(sec, 1000, body)\n"
                    "        self.assertTrue(verify_webhook(sec, 1000, body, sig, now_ts=1100))\n"
                    "        self.assertFalse(verify_webhook(sec, 1000, body, sig, now_ts=1500))\n"
                    "        self.assertFalse(verify_webhook(sec, 1000, b'{}', sig, now_ts=1100))\n"
                ),
            },
            protected_files=("tests/test_verifier.py", "webhook/crypto.py"),
            expected_artifacts=("webhook/verifier.py",),
            verifier=make_three_check_verifier(
                test_file="tests/test_verifier.py",
                hidden_core_code=(
                    "from webhook.crypto import compute_sig; from webhook.verifier import verify_webhook\n"
                    "sec = 'unit_key_2'; b = b'payload'; raw = compute_sig(sec, 500, b)\n"
                    "assert not verify_webhook(sec, 500, b, raw, now_ts=500)  # missing sha256= prefix\n"
                    "assert verify_webhook(sec, 500, b, 'sha256=' + raw.upper(), now_ts=799)\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Requires sha256= prefix and accepts case-insensitive hex digest within window",
                hidden_adv_code=(
                    "import inspect; from webhook import verifier\n"
                    "src = inspect.getsource(verifier.verify_webhook)\n"
                    "assert 'compare_digest' in src\n"
                    "from webhook.crypto import compute_sig\n"
                    "s = 'sha256=' + compute_sig('k', 2000, b'x')\n"
                    "assert not verifier.verify_webhook('k', 2000, b'x', s, now_ts=1000, max_skew_sec=300)\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Uses hmac.compare_digest and rejects far-future timestamps",
            ),
            gold_patches=(("webhook/verifier.py", "", gold_ss02),),
            naive_patches=(("webhook/verifier.py", "", gold_ss02),),
            check_command=("-m", "unittest", "tests/test_verifier.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 21 (Medium, train): Finite-state-machine protocol validator
    # ------------------------------------------------------------------
    gold_ss03_schema = (
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n\n"
        "@dataclass(frozen=True)\n"
        "class Transition:\n"
        "    src: str\n"
        "    event: str\n"
        "    dst: str\n"
        "    guard_key: str | None = None\n\n"
        "TERMINAL_STATES = frozenset({'SETTLED', 'CANCELLED'})\n"
    )
    gold_ss03_mach = (
        "from __future__ import annotations\n"
        "from fsm.schema import TERMINAL_STATES, Transition\n\n"
        "class ProtocolValidator:\n"
        "    def __init__(self, initial: str, transitions: list[Transition]) -> None:\n"
        "        self.initial = initial\n"
        "        self._table: dict[tuple[str, str], Transition] = {(t.src, t.event): t for t in transitions}\n\n"
        "    def validate_trace(self, events: list[tuple[str, dict]]) -> dict:\n"
        "        state = self.initial\n"
        "        history = [state]\n"
        "        for idx, (ev, ctx) in enumerate(events):\n"
        "            if state in TERMINAL_STATES:\n"
        "                return {'valid': False, 'state': state, 'failed_step': idx, 'reason': 'terminal_state_immutable', 'history': history}\n"
        "            tr = self._table.get((state, ev))\n"
        "            if tr is None:\n"
        "                return {'valid': False, 'state': state, 'failed_step': idx, 'reason': f'illegal_transition:{state}->{ev}', 'history': history}\n"
        "            if tr.guard_key is not None and not bool(ctx.get(tr.guard_key)):\n"
        "                return {'valid': False, 'state': state, 'failed_step': idx, 'reason': f'guard_failed:{tr.guard_key}', 'history': history}\n"
        "            state = tr.dst\n"
        "            history.append(state)\n"
        "        return {'valid': True, 'state': state, 'failed_step': None, 'reason': 'ok', 'history': history}\n"
    )
    naive_ss03_mach = (
        "from __future__ import annotations\n"
        "from fsm.schema import Transition\n\n"
        "class ProtocolValidator:\n"
        "    def __init__(self, initial: str, transitions: list[Transition]) -> None:\n"
        "        self.initial = initial\n"
        "        self._table = {(t.src, t.event): t for t in transitions}\n\n"
        "    def validate_trace(self, events: list[tuple[str, dict]]) -> dict:\n"
        "        state = self.initial\n"
        "        history = [state]\n"
        "        for idx, (ev, ctx) in enumerate(events):\n"
        "            tr = self._table.get((state, ev))\n"
        "            if tr is None:\n"
        "                return {'valid': False, 'state': state, 'failed_step': idx, 'reason': 'illegal', 'history': history}\n"
        "            state = tr.dst\n"
        "            history.append(state)\n"
        "        return {'valid': True, 'state': state, 'failed_step': None, 'reason': 'ok', 'history': history}\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="ss03_fsm_protocol_validator",
            domain="systems_security_verification",
            difficulty="medium",
            split="train",
            title="Enforce FSM guard conditions, terminal-state immutability, and exact rejection reporting",
            goal="Repair fsm/schema.py and fsm/machine.py so guards and terminal states are strictly enforced.",
            seed_files={
                "fsm/__init__.py": "",
                "fsm/schema.py": (
                    "from __future__ import annotations\n"
                    "from dataclasses import dataclass\n\n"
                    "@dataclass(frozen=True)\n"
                    "class Transition:\n"
                    "    src: str\n"
                    "    event: str\n"
                    "    dst: str\n"
                    "    guard_key: str | None = None\n\n"
                    "# BUG: missing CANCELLED from terminal states\n"
                    "TERMINAL_STATES = frozenset({'SETTLED'})\n"
                ),
                "fsm/machine.py": (
                    "from __future__ import annotations\n"
                    "from fsm.schema import TERMINAL_STATES, Transition\n\n"
                    "class ProtocolValidator:\n"
                    "    def __init__(self, initial: str, transitions: list[Transition]) -> None:\n"
                    "        self.initial = initial\n"
                    "        self._table = {(t.src, t.event): t for t in transitions}\n\n"
                    "    def validate_trace(self, events: list[tuple[str, dict]]) -> dict:\n"
                    "        # BUG: skips guards and terminal immutability\n"
                    "        return {'valid': True, 'state': self.initial, 'failed_step': None, 'reason': 'ok', 'history': [self.initial]}\n"
                ),
                "tests/test_machine.py": (
                    "import unittest\n"
                    "from fsm.schema import Transition\n"
                    "from fsm.machine import ProtocolValidator\n\n"
                    "TRS = [\n"
                    "    Transition('INIT', 'auth', 'AUTHED', guard_key='sig_ok'),\n"
                    "    Transition('AUTHED', 'settle', 'SETTLED'),\n"
                    "    Transition('INIT', 'cancel', 'CANCELLED'),\n"
                    "    Transition('CANCELLED', 'reopen', 'INIT'),\n"
                    "]\n"
                    "class FSMTest(unittest.TestCase):\n"
                    "    def test_guards_and_terminal(self):\n"
                    "        v = ProtocolValidator('INIT', TRS)\n"
                    "        ok = v.validate_trace([('auth', {'sig_ok': True}), ('settle', {})])\n"
                    "        self.assertTrue(ok['valid'] and ok['state'] == 'SETTLED')\n"
                    "        bad_g = v.validate_trace([('auth', {'sig_ok': False})])\n"
                    "        self.assertFalse(bad_g['valid'])\n"
                    "        self.assertEqual(bad_g['failed_step'], 0)\n"
                    "        bad_t = v.validate_trace([('cancel', {}), ('reopen', {})])\n"
                    "        self.assertFalse(bad_t['valid'])\n"
                    "        self.assertEqual(bad_t['reason'], 'terminal_state_immutable')\n"
                ),
            },
            protected_files=("tests/test_machine.py",),
            expected_artifacts=("fsm/schema.py", "fsm/machine.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_machine.py",
                hidden_core_code=(
                    "from fsm.schema import Transition; from fsm.machine import ProtocolValidator\n"
                    "v = ProtocolValidator('INIT', [Transition('INIT', 'go', 'SETTLED'), Transition('SETTLED', 'go', 'INIT')])\n"
                    "r = v.validate_trace([('go', {}), ('go', {})])\n"
                    "assert not r['valid'] and r['failed_step'] == 1 and r['reason'] == 'terminal_state_immutable'\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="SETTLED terminal state rejects any further event even if edge exists",
                hidden_adv_code=(
                    "from fsm.schema import Transition; from fsm.machine import ProtocolValidator\n"
                    "v = ProtocolValidator('A', [Transition('A', 'e1', 'B', guard_key='k')])\n"
                    "r = v.validate_trace([('e1', {})])\n"
                    "assert not r['valid'] and 'guard_failed:k' in r['reason']\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Missing guard key in context fails with explicit guard_failed reason",
            ),
            gold_patches=(("fsm/schema.py", "", gold_ss03_schema), ("fsm/machine.py", "", gold_ss03_mach)),
            naive_patches=(("fsm/machine.py", "", naive_ss03_mach),),
            check_command=("-m", "unittest", "tests/test_machine.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 22 (Hard, train): Deterministic DAG topological scheduler with cycle reporting
    # ------------------------------------------------------------------
    gold_ss04_graph = (
        "from __future__ import annotations\n\n"
        "def find_cycle(deps: dict[str, list[str]]) -> list[str]:\n"
        "    # deps[node] = prerequisites; directed edge prereq -> node\n"
        "    nodes = sorted(set(deps.keys()) | {p for ps in deps.values() for p in ps})\n"
        "    adj: dict[str, list[str]] = {n: [] for n in nodes}\n"
        "    for n, ps in deps.items():\n"
        "        for p in sorted(set(ps)):\n"
        "            adj[p].append(n)\n"
        "    color = {n: 0 for n in nodes}  # 0=unvisited, 1=visiting, 2=done\n"
        "    stack: list[str] = []\n"
        "    pos: dict[str, int] = {}\n"
        "    def dfs(u: str) -> list[str]:\n"
        "        color[u] = 1\n"
        "        pos[u] = len(stack)\n"
        "        stack.append(u)\n"
        "        for v in sorted(adj[u]):\n"
        "            if color[v] == 1:\n"
        "                return stack[pos[v]:] + [v]\n"
        "            if color[v] == 0:\n"
        "                cyc = dfs(v)\n"
        "                if cyc:\n"
        "                    return cyc\n"
        "        stack.pop()\n"
        "        color[u] = 2\n"
        "        return []\n"
        "    for n in nodes:\n"
        "        if color[n] == 0:\n"
        "            cyc = dfs(n)\n"
        "            if cyc:\n"
        "                return cyc\n"
        "    return []\n"
    )
    gold_ss04_sched = (
        "from __future__ import annotations\n"
        "import heapq\n"
        "from dag.graph import find_cycle\n\n"
        "class CycleDetectedError(ValueError):\n"
        "    def __init__(self, cycle: list[str]) -> None:\n"
        "        self.cycle = list(cycle)\n"
        "        super().__init__('Cycle detected: ' + ' -> '.join(cycle))\n\n"
        "def schedule_dag(deps: dict[str, list[str]]) -> list[str]:\n"
        "    nodes = sorted(set(deps.keys()) | {p for ps in deps.values() for p in ps})\n"
        "    indeg: dict[str, int] = {n: 0 for n in nodes}\n"
        "    adj: dict[str, list[str]] = {n: [] for n in nodes}\n"
        "    for n, ps in deps.items():\n"
        "        for p in sorted(set(ps)):\n"
        "            adj[p].append(n)\n"
        "            indeg[n] += 1\n"
        "    heap = [n for n in nodes if indeg[n] == 0]\n"
        "    heapq.heapify(heap)\n"
        "    order: list[str] = []\n"
        "    while heap:\n"
        "        u = heapq.heappop(heap)\n"
        "        order.append(u)\n"
        "        for v in adj[u]:\n"
        "            indeg[v] -= 1\n"
        "            if indeg[v] == 0:\n"
        "                heapq.heappush(heap, v)\n"
        "    if len(order) != len(nodes):\n"
        "        raise CycleDetectedError(find_cycle(deps))\n"
        "    return order\n"
    )
    naive_ss04_sched = (
        "from __future__ import annotations\n\n"
        "class CycleDetectedError(ValueError):\n"
        "    def __init__(self, cycle: list[str]) -> None:\n"
        "        self.cycle = list(cycle)\n"
        "        super().__init__('Cycle')\n\n"
        "def schedule_dag(deps: dict[str, list[str]]) -> list[str]:\n"
        "    # Naive: non-lexicographical queue and empty cycle report\n"
        "    nodes = list(set(deps.keys()) | {p for ps in deps.values() for p in ps})\n"
        "    indeg = {n: 0 for n in nodes}\n"
        "    adj = {n: [] for n in nodes}\n"
        "    for n, ps in deps.items():\n"
        "        for p in set(ps):\n"
        "            adj[p].append(n)\n"
        "            indeg[n] += 1\n"
        "    q = [n for n in nodes if indeg[n] == 0]\n"
        "    order = []\n"
        "    while q:\n"
        "        u = q.pop(0)\n"
        "        order.append(u)\n"
        "        for v in adj[u]:\n"
        "            indeg[v] -= 1\n"
        "            if indeg[v] == 0:\n"
        "                q.append(v)\n"
        "    if len(order) != len(nodes):\n"
        "        raise CycleDetectedError([])\n"
        "    return order\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="ss04_dag_topo_scheduler",
            domain="systems_security_verification",
            difficulty="hard",
            split="train",
            title="Implement deterministic lexicographical DAG topological scheduler with explicit cycle path",
            goal="Repair dag/graph.py (exact cycle extraction) and dag/scheduler.py (min-heap Kahn topological order).",
            seed_files={
                "dag/__init__.py": "",
                "dag/graph.py": (
                    "from __future__ import annotations\n\n"
                    "def find_cycle(deps: dict[str, list[str]]) -> list[str]:\n"
                    "    return []\n"
                ),
                "dag/scheduler.py": (
                    "from __future__ import annotations\n\n"
                    "class CycleDetectedError(ValueError):\n"
                    "    def __init__(self, cycle: list[str]) -> None:\n"
                    "        self.cycle = list(cycle)\n"
                    "        super().__init__('cycle')\n\n"
                    "def schedule_dag(deps: dict[str, list[str]]) -> list[str]:\n"
                    "    # BUG: returns sorted keys ignoring edges and never checks cycles!\n"
                    "    return sorted(deps.keys())\n"
                ),
                "tests/test_scheduler.py": (
                    "import unittest\n"
                    "from dag.scheduler import CycleDetectedError, schedule_dag\n\n"
                    "class DAGTest(unittest.TestCase):\n"
                    "    def test_lex_order_and_cycle_path(self):\n"
                    "        order = schedule_dag({'c': ['b'], 'b': ['a'], 'd': ['a'], 'a': []})\n"
                    "        self.assertEqual(order, ['a', 'b', 'c', 'd'])\n"
                    "        with self.assertRaises(CycleDetectedError) as ctx:\n"
                    "            schedule_dag({'x': ['z'], 'y': ['x'], 'z': ['y']})\n"
                    "        cyc = ctx.exception.cycle\n"
                    "        self.assertTrue(len(cyc) >= 4 and cyc[0] == cyc[-1])\n"
                ),
            },
            protected_files=("tests/test_scheduler.py",),
            expected_artifacts=("dag/graph.py", "dag/scheduler.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_scheduler.py",
                hidden_core_code=(
                    "from dag.scheduler import schedule_dag\n"
                    "# Implicit prerequisite 'root' not listed as key + deterministic tie-break\n"
                    "got = schedule_dag({'z': ['root'], 'a': ['root'], 'm': ['a', 'z']})\n"
                    "assert got == ['root', 'a', 'z', 'm']\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Handles implicit prerequisite nodes and lexicographical min-heap tie-breaking",
                hidden_adv_code=(
                    "from dag.scheduler import CycleDetectedError, schedule_dag\n"
                    "try:\n"
                    "    schedule_dag({'a': ['a']}); raise AssertionError('self-loop must fail')\n"
                    "except CycleDetectedError as e:\n"
                    "    assert e.cycle == ['a', 'a']\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Detects self-loop and returns exact ['a', 'a'] cycle path",
            ),
            gold_patches=(("dag/graph.py", "", gold_ss04_graph), ("dag/scheduler.py", "", gold_ss04_sched)),
            naive_patches=(("dag/scheduler.py", "", naive_ss04_sched),),
            check_command=("-m", "unittest", "tests/test_scheduler.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 23 (Medium, ood_eval): Consistent hash-ring sharding rebalance
    # ------------------------------------------------------------------
    gold_ss05_hasher = (
        "from __future__ import annotations\n"
        "import hashlib\n\n"
        "def ring_position(key: str) -> int:\n"
        "    return int(hashlib.sha256(key.encode('utf-8')).hexdigest()[:16], 16)\n"
    )
    gold_ss05_ring = (
        "from __future__ import annotations\n"
        "import bisect\n"
        "from ring.hasher import ring_position\n\n"
        "class ConsistentHashRing:\n"
        "    def __init__(self, nodes: list[str] | None = None, vnodes: int = 64) -> None:\n"
        "        self.vnodes = int(vnodes)\n"
        "        self._positions: list[int] = []\n"
        "        self._pos_to_node: dict[int, str] = {}\n"
        "        self._nodes: set[str] = set()\n"
        "        for n in (nodes or ()):\n"
        "            self.add_node(n)\n\n"
        "    def add_node(self, node: str) -> None:\n"
        "        if node in self._nodes:\n"
        "            return\n"
        "        self._nodes.add(node)\n"
        "        for i in range(self.vnodes):\n"
        "            pos = ring_position(f'{node}#vn{i}')\n"
        "            if pos not in self._pos_to_node:\n"
        "                bisect.insort(self._positions, pos)\n"
        "                self._pos_to_node[pos] = node\n\n"
        "    def remove_node(self, node: str) -> None:\n"
        "        if node not in self._nodes:\n"
        "            return\n"
        "        self._nodes.remove(node)\n"
        "        self._pos_to_node = {p: n for p, n in self._pos_to_node.items() if n != node}\n"
        "        self._positions = sorted(self._pos_to_node.keys())\n\n"
        "    def get_node(self, key: str) -> str:\n"
        "        if not self._positions:\n"
        "            raise ValueError('hash ring is empty')\n"
        "        pos = ring_position(key)\n"
        "        idx = bisect.bisect_left(self._positions, pos)\n"
        "        if idx == len(self._positions):\n"
        "            idx = 0\n"
        "        return self._pos_to_node[self._positions[idx]]\n"
    )
    naive_ss05_ring = (
        "from __future__ import annotations\n"
        "from ring.hasher import ring_position\n\n"
        "class ConsistentHashRing:\n"
        "    def __init__(self, nodes: list[str] | None = None, vnodes: int = 64) -> None:\n"
        "        self.vnodes = int(vnodes)\n"
        "        self._nodes = sorted(set(nodes or ()))\n\n"
        "    def add_node(self, node: str) -> None:\n"
        "        if node not in self._nodes:\n"
        "            self._nodes.append(node)\n"
        "            self._nodes.sort()\n\n"
        "    def remove_node(self, node: str) -> None:\n"
        "        if node in self._nodes:\n"
        "            self._nodes.remove(node)\n\n"
        "    def get_node(self, key: str) -> str:\n"
        "        if not self._nodes:\n"
        "            raise ValueError('empty')\n"
        "        return self._nodes[ring_position(key) % len(self._nodes)]\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="ss05_consistent_hash_ring",
            domain="systems_security_verification",
            difficulty="medium",
            split="ood_eval",
            title="Replace modulo sharding with SHA-256 virtual-node consistent hash ring for minimal rebalance",
            goal="Repair ring/hasher.py (deterministic SHA-256 ring position) and ring/shard_ring.py (virtual-node ring).",
            seed_files={
                "ring/__init__.py": "",
                "ring/hasher.py": (
                    "from __future__ import annotations\n\n"
                    "def ring_position(key: str) -> int:\n"
                    "    # BUG: Python built-in hash() is randomized per process!\n"
                    "    return abs(hash(key))\n"
                ),
                "ring/shard_ring.py": (
                    "from __future__ import annotations\n"
                    "from ring.hasher import ring_position\n\n"
                    "class ConsistentHashRing:\n"
                    "    def __init__(self, nodes=None, vnodes: int = 64) -> None:\n"
                    "        self._nodes = list(nodes or ())\n"
                    "    def add_node(self, node: str) -> None:\n"
                    "        self._nodes.append(node)\n"
                    "    def remove_node(self, node: str) -> None:\n"
                    "        self._nodes.remove(node)\n"
                    "    def get_node(self, key: str) -> str:\n"
                    "        # BUG: modulo N moves ~80% of keys when adding 1 node!\n"
                    "        return self._nodes[ring_position(key) % len(self._nodes)]\n"
                ),
                "tests/test_shard_ring.py": (
                    "import unittest\n"
                    "from ring.shard_ring import ConsistentHashRing\n\n"
                    "class RingTest(unittest.TestCase):\n"
                    "    def test_minimal_key_movement_on_add(self):\n"
                    "        r = ConsistentHashRing(['n0', 'n1', 'n2', 'n3'], vnodes=64)\n"
                    "        keys = [f'user:{i}' for i in range(1000)]\n"
                    "        before = {k: r.get_node(k) for k in keys}\n"
                    "        r.add_node('n4')\n"
                    "        after = {k: r.get_node(k) for k in keys}\n"
                    "        moved = sum(1 for k in keys if before[k] != after[k])\n"
                    "        # Adding 5th node should move ~20% (strictly < 32%), never modulo's ~80%!\n"
                    "        self.assertLess(moved, 320)\n"
                    "        self.assertGreater(moved, 80)\n"
                ),
            },
            protected_files=("tests/test_shard_ring.py",),
            expected_artifacts=("ring/hasher.py", "ring/shard_ring.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_shard_ring.py",
                hidden_core_code=(
                    "from ring.hasher import ring_position; from ring.shard_ring import ConsistentHashRing\n"
                    "r1 = ConsistentHashRing(['a', 'b', 'c'], vnodes=32)\n"
                    "r2 = ConsistentHashRing(['c', 'a', 'b'], vnodes=32)\n"
                    "assert all(r1.get_node(f'k{i}') == r2.get_node(f'k{i}') for i in range(200))\n"
                    "assert ring_position('stable') == ring_position('stable')\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Deterministic placement independent of node insertion order",
                hidden_adv_code=(
                    "from ring.shard_ring import ConsistentHashRing\n"
                    "r = ConsistentHashRing(['s0', 's1', 's2', 's3'], vnodes=64)\n"
                    "keys = [f'doc:{i}' for i in range(600)]\n"
                    "b = {k: r.get_node(k) for k in keys}\n"
                    "r.remove_node('s2')\n"
                    "a = {k: r.get_node(k) for k in keys}\n"
                    "# Keys NOT on removed node s2 must NEVER move!\n"
                    "assert all(a[k] == b[k] for k in keys if b[k] != 's2')\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Removing a node only reassigns keys previously owned by that node",
            ),
            gold_patches=(("ring/hasher.py", "", gold_ss05_hasher), ("ring/shard_ring.py", "", gold_ss05_ring)),
            naive_patches=(("ring/hasher.py", "", gold_ss05_hasher), ("ring/shard_ring.py", "", naive_ss05_ring)),
            check_command=("-m", "unittest", "tests/test_shard_ring.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 24 (Hard, ood_eval): Secret-redaction log filter (gitleaks-safe synthetic fixtures!)
    # ------------------------------------------------------------------
    gold_ss06_pat = (
        "from __future__ import annotations\n"
        "import re\n\n"
        "BEARER_RE = re.compile(r'(?i)(Bearer\\s+)[A-Za-z0-9._\\-]{8,}')\n"
        "KV_SECRET_RE = re.compile(r'(?i)\\b(api_key|access_token|secret_key|password)\\s*[:=]\\s*[^\\s,;\"\\']+')\n"
        "DSN_PASS_RE = re.compile(r'([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\\s]+:)([^@\\s]+)(@)')\n"
        "PREFIX_TOK_RE = re.compile(r'\\bDEMO_TOK_[A-Za-z0-9]{10,}\\b')\n"
    )
    gold_ss06_flt = (
        "from __future__ import annotations\n"
        "from redact.patterns import BEARER_RE, DSN_PASS_RE, KV_SECRET_RE, PREFIX_TOK_RE\n\n"
        "REDACTED = '[REDACTED]'\n\n"
        "def redact_log_line(line: str) -> str:\n"
        "    out = BEARER_RE.sub(r'\\1' + REDACTED, line)\n"
        "    out = DSN_PASS_RE.sub(r'\\1' + REDACTED + r'\\3', out)\n"
        "    out = KV_SECRET_RE.sub(lambda m: f'{m.group(1)}={REDACTED}', out)\n"
        "    out = PREFIX_TOK_RE.sub(REDACTED, out)\n"
        "    return out\n"
    )
    naive_ss06_flt = (
        "from __future__ import annotations\n"
        "from redact.patterns import BEARER_RE\n\n"
        "REDACTED = '[REDACTED]'\n\n"
        "def redact_log_line(line: str) -> str:\n"
        "    return BEARER_RE.sub(r'\\1' + REDACTED, line)\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="ss06_secret_redaction_filter",
            domain="systems_security_verification",
            difficulty="hard",
            split="ood_eval",
            title="Implement multi-pattern secret-redaction log filter preserving benign metrics",
            goal="Repair redact/patterns.py and redact/log_filter.py to redact Bearer tokens, DSN credentials, key=value secrets, and DEMO_TOK_ tokens.",
            seed_files={
                "redact/__init__.py": "",
                "redact/patterns.py": (
                    "from __future__ import annotations\n"
                    "import re\n\n"
                    "# BUG: incomplete pattern set\n"
                    "BEARER_RE = re.compile(r'(Bearer\\s+)\\S+')\n"
                ),
                "redact/log_filter.py": (
                    "from __future__ import annotations\n\n"
                    "REDACTED = '[REDACTED]'\n\n"
                    "def redact_log_line(line: str) -> str:\n"
                    "    # BUG: passes secrets through unmodified!\n"
                    "    return line\n"
                ),
                "tests/test_log_filter.py": (
                    "import unittest\n"
                    "from redact.log_filter import redact_log_line\n\n"
                    "class RedactTest(unittest.TestCase):\n"
                    "    def test_redacts_all_secret_classes_and_keeps_metrics(self):\n"
                    "        raw = (\n"
                    "            'req_id=42 latency_ms=11.4 auth=\"Bearer demo_session_98765432\" '\n"
                    "            'db=postgres://svc:demo_pass_42@db.local:5432/app '\n"
                    "            'api_key=demo_val_99887766 tok=DEMO_TOK_ABCDEF123456'\n"
                    "        )\n"
                    "        out = redact_log_line(raw)\n"
                    "        self.assertIn('req_id=42', out)\n"
                    "        self.assertIn('latency_ms=11.4', out)\n"
                    "        for secret in ('demo_session_98765432', 'demo_pass_42', 'demo_val_99887766', 'DEMO_TOK_ABCDEF123456'):\n"
                    "            self.assertNotIn(secret, out)\n"
                    "        self.assertIn('postgres://svc:[REDACTED]@db.local:5432/app', out)\n"
                ),
            },
            protected_files=("tests/test_log_filter.py",),
            expected_artifacts=("redact/patterns.py", "redact/log_filter.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_log_filter.py",
                hidden_core_code=(
                    "from redact.log_filter import redact_log_line\n"
                    "out = redact_log_line('status=200 bearer lowercase_tok_12345678 access_token=demo_at_55555')\n"
                    "assert 'status=200' in out and 'lowercase_tok_12345678' not in out and 'demo_at_55555' not in out\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Case-insensitive Bearer and access_token redaction preserves status=200",
                hidden_adv_code=(
                    "from redact.log_filter import redact_log_line\n"
                    "benign = 'service=billing ok=true latency_ms=4.2 items=17 user=alice'\n"
                    "assert redact_log_line(benign) == benign\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Zero false-positive redaction on clean structured metric logs",
            ),
            gold_patches=(("redact/patterns.py", "", gold_ss06_pat), ("redact/log_filter.py", "", gold_ss06_flt)),
            naive_patches=(("redact/log_filter.py", "", naive_ss06_flt),),
            check_command=("-m", "unittest", "tests/test_log_filter.py"),
        )
    )

    return tasks
