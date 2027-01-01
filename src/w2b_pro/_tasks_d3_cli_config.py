"""Domain 3 (CLI / Config & Parsing): 6 realistic multi-file workspace tasks (4 train, 2 ood_eval)."""

from __future__ import annotations

from ._tasks_common import make_three_check_verifier
from .sandbox_engine import ProTaskSpec


def build_domain3_tasks() -> list[ProTaskSpec]:
    tasks: list[ProTaskSpec] = []

    # ------------------------------------------------------------------
    # Task 13 (Easy, train): INI/TOML-subset layered config precedence bug
    # ------------------------------------------------------------------
    gold_cc01 = (
        "from __future__ import annotations\n"
        "from cfg.parser import parse_kv_config\n\n"
        "def load_layered_config(defaults: dict, file_text: str, env: dict, cli: dict) -> dict:\n"
        "    # Precedence: defaults < file < env < cli (preserving explicit 0 and False!)\n"
        "    out = dict(defaults)\n"
        "    for layer in (parse_kv_config(file_text), env, cli):\n"
        "        for k, v in layer.items():\n"
        "            if v is not None:\n"
        "                out[k] = v\n"
        "    return out\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="cc01_layered_config",
            domain="cli_config_parsing",
            difficulty="easy",
            split="train",
            title="Fix layered config precedence (defaults < file < env < cli) preserving falsy 0/False",
            goal="Repair cfg/loader.py so higher-precedence layers override lower ones and keep explicit False/0.",
            seed_files={
                "cfg/__init__.py": "",
                "cfg/parser.py": (
                    "from __future__ import annotations\n\n"
                    "def _coerce(raw: str):\n"
                    "    s = raw.strip()\n"
                    "    if s.lower() == 'true':\n"
                    "        return True\n"
                    "    if s.lower() == 'false':\n"
                    "        return False\n"
                    "    if s.isdigit() or (s.startswith('-') and s[1:].isdigit()):\n"
                    "        return int(s)\n"
                    "    if s.startswith('[') and s.endswith(']'):\n"
                    "        inner = s[1:-1].strip()\n"
                    "        return [x.strip().strip('\"\\'') for x in inner.split(',') if x.strip()]\n"
                    "    return s.strip('\"\\'')\n\n"
                    "def parse_kv_config(text: str) -> dict:\n"
                    "    out = {}\n"
                    "    for line in text.splitlines():\n"
                    "        s = line.split('#', 1)[0].strip()\n"
                    "        if not s or s.startswith('[') or '=' not in s:\n"
                    "            continue\n"
                    "        k, v = s.split('=', 1)\n"
                    "        out[k.strip()] = _coerce(v)\n"
                    "    return out\n"
                ),
                "cfg/loader.py": (
                    "from __future__ import annotations\n"
                    "from cfg.parser import parse_kv_config\n\n"
                    "def load_layered_config(defaults: dict, file_text: str, env: dict, cli: dict) -> dict:\n"
                    "    # BUG: wrong precedence order (file overrides cli) and drops falsy 0 / False!\n"
                    "    out = dict(defaults)\n"
                    "    for layer in (cli, env, parse_kv_config(file_text)):\n"
                    "        for k, v in layer.items():\n"
                    "            if v:\n"
                    "                out[k] = v\n"
                    "    return out\n"
                ),
                "tests/test_loader.py": (
                    "import unittest\n"
                    "from cfg.loader import load_layered_config\n\n"
                    "class LoaderTest(unittest.TestCase):\n"
                    "    def test_precedence_and_falsy(self):\n"
                    "        res = load_layered_config(\n"
                    "            {'retries': 3, 'cache': True, 'host': 'local'},\n"
                    "            'retries = 5\\ncache = true\\nhost = \"file\"\\n',\n"
                    "            {'retries': 2, 'host': 'env'},\n"
                    "            {'retries': 0, 'cache': False, 'host': None},\n"
                    "        )\n"
                    "        self.assertEqual(res, {'retries': 0, 'cache': False, 'host': 'env'})\n"
                ),
            },
            protected_files=("tests/test_loader.py", "cfg/parser.py"),
            expected_artifacts=("cfg/loader.py",),
            verifier=make_three_check_verifier(
                test_file="tests/test_loader.py",
                hidden_core_code=(
                    "from cfg.loader import load_layered_config\n"
                    "r = load_layered_config({'tags': ['a'], 'x': 1}, 'tags = [\"b\", \"c\"]\\nx = 0\\n', {}, {'x': None})\n"
                    "assert r == {'tags': ['b', 'c'], 'x': 0}\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Typed TOML list values and zero integers preserved across layers",
                hidden_adv_code=(
                    "from cfg.loader import load_layered_config\n"
                    "r = load_layered_config({'debug': True}, 'debug = false\\n', {'debug': True}, {'debug': False})\n"
                    "assert r['debug'] is False\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="CLI explicit False always beats env True and file False",
            ),
            gold_patches=(("cfg/loader.py", "", gold_cc01),),
            naive_patches=(("cfg/loader.py", "", gold_cc01),),
            check_command=("-m", "unittest", "tests/test_loader.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 14 (Easy, train): CLI subcommand flag/env override parser
    # ------------------------------------------------------------------
    gold_cc02 = (
        "from __future__ import annotations\n"
        "import argparse\n"
        "from cli.env import read_env_int, read_env_bool\n\n"
        "def parse_cli_args(argv: list[str], env: dict[str, str]) -> dict:\n"
        "    ap = argparse.ArgumentParser(prog='runner', add_help=False)\n"
        "    sub = ap.add_subparsers(dest='cmd', required=True)\n"
        "    run_p = sub.add_parser('run', add_help=False)\n"
        "    run_p.add_argument('--limit', type=int, default=None)\n"
        "    run_p.add_argument('--tag', action='append', default=[])\n"
        "    run_p.add_argument('--cache', dest='cache', action='store_true', default=None)\n"
        "    run_p.add_argument('--no-cache', dest='cache', action='store_false')\n"
        "    ns = ap.parse_args(argv)\n"
        "    limit = ns.limit if ns.limit is not None else read_env_int(env, 'APP_LIMIT', 10)\n"
        "    cache = ns.cache if ns.cache is not None else read_env_bool(env, 'APP_CACHE', True)\n"
        "    return {'cmd': ns.cmd, 'limit': limit, 'tags': list(ns.tag), 'cache': cache}\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="cc02_cli_flag_override",
            domain="cli_config_parsing",
            difficulty="easy",
            split="train",
            title="Fix CLI subcommand repeatable --tag, --no-cache negation, --limit 0, and env fallback",
            goal="Repair cli/parser.py so --limit 0, repeatable --tag, --no-cache, and env fallbacks work accurately.",
            seed_files={
                "cli/__init__.py": "",
                "cli/env.py": (
                    "from __future__ import annotations\n\n"
                    "def read_env_int(env: dict[str, str], key: str, default: int) -> int:\n"
                    "    return int(env[key]) if key in env else default\n\n"
                    "def read_env_bool(env: dict[str, str], key: str, default: bool) -> bool:\n"
                    "    if key not in env:\n"
                    "        return default\n"
                    "    return env[key].strip().lower() in ('1', 'true', 'yes')\n"
                ),
                "cli/parser.py": (
                    "from __future__ import annotations\n"
                    "import argparse\n"
                    "from cli.env import read_env_int, read_env_bool\n\n"
                    "def parse_cli_args(argv: list[str], env: dict[str, str]) -> dict:\n"
                    "    ap = argparse.ArgumentParser(prog='runner', add_help=False)\n"
                    "    sub = ap.add_subparsers(dest='cmd', required=True)\n"
                    "    run_p = sub.add_parser('run', add_help=False)\n"
                    "    run_p.add_argument('--limit', type=int, default=None)\n"
                    "    run_p.add_argument('--tag', default='')\n"
                    "    run_p.add_argument('--no-cache', action='store_true', default=False)\n"
                    "    ns = ap.parse_args(argv)\n"
                    "    # BUG: falsy limit=0 falls back to env, --tag overwrites instead of append, cache inverted!\n"
                    "    limit = ns.limit or read_env_int(env, 'APP_LIMIT', 10)\n"
                    "    return {'cmd': ns.cmd, 'limit': limit, 'tags': [ns.tag] if ns.tag else [], 'cache': ns.no_cache}\n"
                ),
                "tests/test_parser.py": (
                    "import unittest\n"
                    "from cli.parser import parse_cli_args\n\n"
                    "class CLITest(unittest.TestCase):\n"
                    "    def test_flags_and_env(self):\n"
                    "        r1 = parse_cli_args(['run', '--limit', '0', '--tag', 'a', '--tag', 'b', '--no-cache'], {'APP_LIMIT': '50', 'APP_CACHE': 'true'})\n"
                    "        self.assertEqual(r1, {'cmd': 'run', 'limit': 0, 'tags': ['a', 'b'], 'cache': False})\n"
                    "        r2 = parse_cli_args(['run'], {'APP_LIMIT': '25', 'APP_CACHE': 'false'})\n"
                    "        self.assertEqual(r2, {'cmd': 'run', 'limit': 25, 'tags': [], 'cache': False})\n"
                ),
            },
            protected_files=("tests/test_parser.py", "cli/env.py"),
            expected_artifacts=("cli/parser.py",),
            verifier=make_three_check_verifier(
                test_file="tests/test_parser.py",
                hidden_core_code=(
                    "from cli.parser import parse_cli_args\n"
                    "r = parse_cli_args(['run', '--cache'], {'APP_CACHE': '0'})\n"
                    "assert r == {'cmd': 'run', 'limit': 10, 'tags': [], 'cache': True}\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Explicit --cache flag overrides APP_CACHE=0 env var",
                hidden_adv_code=(
                    "from cli.parser import parse_cli_args\n"
                    "r = parse_cli_args(['run', '--limit', '0'], {'APP_LIMIT': '99'})\n"
                    "assert r['limit'] == 0 and r['cache'] is True\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Zero limit never falls back to env and defaults cache to True",
            ),
            gold_patches=(("cli/parser.py", "", gold_cc02),),
            naive_patches=(("cli/parser.py", "", gold_cc02),),
            check_command=("-m", "unittest", "tests/test_parser.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 15 (Medium, train): Glob / gitignore matcher edge cases
    # ------------------------------------------------------------------
    gold_cc03_pat = (
        "from __future__ import annotations\n"
        "import re\n\n"
        "def compile_gitignore_pattern(raw: str) -> tuple[bool, bool, re.Pattern]:\n"
        "    s = raw.strip()\n"
        "    negated = s.startswith('!')\n"
        "    if negated:\n"
        "        s = s[1:]\n"
        "    dir_only = s.endswith('/')\n"
        "    if dir_only:\n"
        "        s = s[:-1]\n"
        "    anchored = s.startswith('/') or ('/' in s)\n"
        "    if s.startswith('/'):\n"
        "        s = s[1:]\n"
        "    # Translate glob (** / * / ?) into exact regex\n"
        "    parts = []\n"
        "    i = 0\n"
        "    n = len(s)\n"
        "    while i < n:\n"
        "        if s[i : i + 3] == '**/':\n"
        "            parts.append('(?:.*/)?')\n"
        "            i += 3\n"
        "        elif s[i : i + 2] == '**':\n"
        "            parts.append('.*')\n"
        "            i += 2\n"
        "        elif s[i] == '*':\n"
        "            parts.append('[^/]*')\n"
        "            i += 1\n"
        "        elif s[i] == '?':\n"
        "            parts.append('[^/]')\n"
        "            i += 1\n"
        "        else:\n"
        "            parts.append(re.escape(s[i]))\n"
        "            i += 1\n"
        "    body = ''.join(parts)\n"
        "    if anchored:\n"
        "        rx = '^' + body + ('(?:/.*)?$' if dir_only else '$')\n"
        "    else:\n"
        "        rx = '(?:^|/)' + body + ('(?:/.*)?$' if dir_only else '$')\n"
        "    return negated, dir_only, re.compile(rx)\n"
    )
    gold_cc03_match = (
        "from __future__ import annotations\n"
        "from glob_pkg.pattern import compile_gitignore_pattern\n\n"
        "class GitIgnoreMatcher:\n"
        "    def __init__(self, rules: list[str]) -> None:\n"
        "        self._rules = [\n"
        "            compile_gitignore_pattern(r)\n"
        "            for r in rules\n"
        "            if r.strip() and not r.strip().startswith('#')\n"
        "        ]\n\n"
        "    def is_ignored(self, relpath: str, is_dir: bool = False) -> bool:\n"
        "        norm = relpath.strip('/').replace('\\\\', '/')\n"
        "        ignored = False\n"
        "        for negated, dir_only, rx in self._rules:\n"
        "            matched = bool(rx.search(norm))\n"
        "            if dir_only and not is_dir:\n"
        "                # Match files strictly inside an ignored directory (contains '/')\n"
        "                matched = bool(rx.search(norm)) and ('/' in norm and not norm.endswith(rx.pattern))\n"
        "                # Simpler exact check: path must have a slash after dir prefix\n"
        "                if matched:\n"
        "                    pass\n"
        "                # Exact check: if dir_only and not is_dir, only match if some parent directory matches\n"
        "                parts = norm.split('/')\n"
        "                matched = any(bool(rx.search('/'.join(parts[:k]))) for k in range(1, len(parts)))\n"
        "            if matched:\n"
        "                ignored = not negated\n"
        "        return ignored\n"
    )
    naive_cc03_match = (
        "from __future__ import annotations\n"
        "import fnmatch\n\n"
        "class GitIgnoreMatcher:\n"
        "    def __init__(self, rules: list[str]) -> None:\n"
        "        self._rules = [r.strip() for r in rules if r.strip() and not r.strip().startswith('#')]\n\n"
        "    def is_ignored(self, relpath: str, is_dir: bool = False) -> bool:\n"
        "        ignored = False\n"
        "        for r in self._rules:\n"
        "            if r.startswith('!'):\n"
        "                if fnmatch.fnmatch(relpath, r[1:]):\n"
        "                    ignored = False\n"
        "            elif fnmatch.fnmatch(relpath, r):\n"
        "                ignored = True\n"
        "        return ignored\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="cc03_gitignore_matcher",
            domain="cli_config_parsing",
            difficulty="medium",
            split="train",
            title="Fix ** recursive wildcards, ! negation, anchored /rules, and trailing / dir-only gitignore matching",
            goal="Implement gitignore glob compilation in glob_pkg/pattern.py and ordered rule evaluation in glob_pkg/matcher.py.",
            seed_files={
                "glob_pkg/__init__.py": "",
                "glob_pkg/pattern.py": (
                    "from __future__ import annotations\n"
                    "import re\n\n"
                    "def compile_gitignore_pattern(raw: str):\n"
                    "    # BUG: treats pattern as plain literal substring!\n"
                    "    return False, False, re.compile(re.escape(raw.strip()))\n"
                ),
                "glob_pkg/matcher.py": (
                    "from __future__ import annotations\n"
                    "from glob_pkg.pattern import compile_gitignore_pattern\n\n"
                    "class GitIgnoreMatcher:\n"
                    "    def __init__(self, rules: list[str]) -> None:\n"
                    "        self._rules = [compile_gitignore_pattern(r) for r in rules]\n\n"
                    "    def is_ignored(self, relpath: str, is_dir: bool = False) -> bool:\n"
                    "        return any(rx.search(relpath) for _, _, rx in self._rules)\n"
                ),
                "tests/test_matcher.py": (
                    "import unittest\n"
                    "from glob_pkg.matcher import GitIgnoreMatcher\n\n"
                    "class IgnoreTest(unittest.TestCase):\n"
                    "    def test_gitignore_semantics(self):\n"
                    "        m = GitIgnoreMatcher(['*.log', '!important.log', '/root_only.txt', 'build/', '**/cache/*.tmp'])\n"
                    "        self.assertTrue(m.is_ignored('a/b/debug.log'))\n"
                    "        self.assertFalse(m.is_ignored('important.log'))\n"
                    "        self.assertTrue(m.is_ignored('root_only.txt'))\n"
                    "        self.assertFalse(m.is_ignored('sub/root_only.txt'))\n"
                    "        self.assertFalse(m.is_ignored('build', is_dir=False))\n"
                    "        self.assertTrue(m.is_ignored('build', is_dir=True))\n"
                    "        self.assertTrue(m.is_ignored('build/out.bin', is_dir=False))\n"
                    "        self.assertTrue(m.is_ignored('x/y/cache/f.tmp'))\n"
                ),
            },
            protected_files=("tests/test_matcher.py",),
            expected_artifacts=("glob_pkg/pattern.py", "glob_pkg/matcher.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_matcher.py",
                hidden_core_code=(
                    "from glob_pkg.matcher import GitIgnoreMatcher\n"
                    "m = GitIgnoreMatcher(['*.pyc', '**/dist/*.whl', '!keep.pyc'])\n"
                    "assert m.is_ignored('pkg/a.pyc') and not m.is_ignored('pkg/keep.pyc')\n"
                    "assert m.is_ignored('dist/a.whl') and m.is_ignored('a/b/dist/a.whl')\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Zero-depth **/ matches both top-level and nested paths + negation works",
                hidden_adv_code=(
                    "from glob_pkg.matcher import GitIgnoreMatcher\n"
                    "m = GitIgnoreMatcher(['# comment', 'logs/', '!logs/keep.txt'])\n"
                    "assert m.is_ignored('logs/a.txt') and not m.is_ignored('logs/keep.txt') and not m.is_ignored('logs', is_dir=False)\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Comments ignored, dir-only rule ignores children, later ! re-includes file",
            ),
            gold_patches=(("glob_pkg/pattern.py", "", gold_cc03_pat), ("glob_pkg/matcher.py", "", gold_cc03_match)),
            naive_patches=(("glob_pkg/matcher.py", "", naive_cc03_match),),
            check_command=("-m", "unittest", "tests/test_matcher.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 16 (Hard, train): Semantic-version constraint solver
    # ------------------------------------------------------------------
    gold_cc04_ver = (
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "import re\n\n"
        "_VER_RE = re.compile(r'^(\\d+)\\.(\\d+)\\.(\\d+)(?:-([0-9A-Za-z.-]+))?$')\n\n"
        "@dataclass(frozen=True)\n"
        "class SemVer:\n"
        "    major: int\n"
        "    minor: int\n"
        "    patch: int\n"
        "    prerelease: tuple[str, ...] = ()\n\n"
        "    @classmethod\n"
        "    def parse(cls, text: str) -> 'SemVer':\n"
        "        m = _VER_RE.match(text.strip())\n"
        "        if not m:\n"
        "            raise ValueError(f'Invalid semver: {text!r}')\n"
        "        pre = tuple(m.group(4).split('.')) if m.group(4) else ()\n"
        "        return cls(int(m.group(1)), int(m.group(2)), int(m.group(3)), pre)\n\n"
        "    def _sort_key(self):\n"
        "        # Release (empty prerelease) > any prerelease of same major.minor.patch!\n"
        "        pre_key = tuple((0, int(p)) if p.isdigit() else (1, p) for p in self.prerelease)\n"
        "        return (self.major, self.minor, self.patch, 1 if not self.prerelease else 0, pre_key)\n\n"
        "    def __lt__(self, other: 'SemVer') -> bool:\n"
        "        return self._sort_key() < other._sort_key()\n\n"
        "    def __le__(self, other: 'SemVer') -> bool:\n"
        "        return self._sort_key() <= other._sort_key()\n\n"
        "    def __str__(self) -> str:\n"
        "        base = f'{self.major}.{self.minor}.{self.patch}'\n"
        "        return f\"{base}-{'.'.join(self.prerelease)}\" if self.prerelease else base\n"
    )
    gold_cc04_sol = (
        "from __future__ import annotations\n"
        "from semver.version import SemVer\n\n"
        "def satisfies_single(v: SemVer, clause: str) -> bool:\n"
        "    c = clause.strip()\n"
        "    if c.startswith('^'):\n"
        "        base = SemVer.parse(c[1:])\n"
        "        if base.major > 0:\n"
        "            upper = SemVer(base.major + 1, 0, 0)\n"
        "        elif base.minor > 0:\n"
        "            upper = SemVer(0, base.minor + 1, 0)\n"
        "        else:\n"
        "            upper = SemVer(0, 0, base.patch + 1)\n"
        "        return base <= v < upper\n"
        "    if c.startswith('~'):\n"
        "        base = SemVer.parse(c[1:])\n"
        "        upper = SemVer(base.major, base.minor + 1, 0)\n"
        "        return base <= v < upper\n"
        "    if c.startswith('>='):\n"
        "        return v >= SemVer.parse(c[2:])\n"
        "    if c.startswith('<='):\n"
        "        return v <= SemVer.parse(c[2:])\n"
        "    if c.startswith('>'):\n"
        "        return v > SemVer.parse(c[1:])\n"
        "    if c.startswith('<'):\n"
        "        return v < SemVer.parse(c[1:])\n"
        "    if c.startswith('=='):\n"
        "        return v == SemVer.parse(c[2:])\n"
        "    return v == SemVer.parse(c)\n\n"
        "def resolve_highest(available: list[str], constraints: list[str], *, allow_prerelease: bool = False) -> str | None:\n"
        "    parsed = [SemVer.parse(s) for s in available]\n"
        "    valid = []\n"
        "    for v in parsed:\n"
        "        if v.prerelease and not allow_prerelease:\n"
        "            continue\n"
        "        if all(satisfies_single(v, cl) for cl in constraints):\n"
        "            valid.append(v)\n"
        "    if not valid:\n"
        "        return None\n"
        "    return str(max(valid))\n"
    )
    naive_cc04_sol = (
        "from __future__ import annotations\n"
        "from semver.version import SemVer\n\n"
        "def resolve_highest(available: list[str], constraints: list[str], *, allow_prerelease: bool = False) -> str | None:\n"
        "    # Naive: only handles >= and <, ignores ^ / ~ and prerelease sorting\n"
        "    valid = []\n"
        "    for s in available:\n"
        "        v = SemVer.parse(s)\n"
        "        ok = True\n"
        "        for cl in constraints:\n"
        "            if cl.startswith('>='):\n"
        "                ok = ok and v >= SemVer.parse(cl[2:])\n"
        "            elif cl.startswith('<'):\n"
        "                ok = ok and v < SemVer.parse(cl[1:])\n"
        "        if ok:\n"
        "            valid.append(v)\n"
        "    return str(max(valid)) if valid else None\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="cc04_semver_solver",
            domain="cli_config_parsing",
            difficulty="hard",
            split="train",
            title="Fix SemVer prerelease ordering and ^ / ~ / comparison constraint solver",
            goal="Repair semver/version.py (numeric prerelease ordering < release) and semver/solver.py (^, ~, >=, <).",
            seed_files={
                "semver/__init__.py": "",
                "semver/version.py": (
                    "from __future__ import annotations\n"
                    "from dataclasses import dataclass\n\n"
                    "@dataclass(frozen=True, order=True)\n"
                    "class SemVer:\n"
                    "    major: int\n"
                    "    minor: int\n"
                    "    patch: int\n"
                    "    prerelease: str = ''\n\n"
                    "    @classmethod\n"
                    "    def parse(cls, text: str) -> 'SemVer':\n"
                    "        # BUG: tuple ordering makes '1.0.0-alpha' > '1.0.0'!\n"
                    "        main, _, pre = text.strip().partition('-')\n"
                    "        a, b, c = (int(x) for x in main.split('.'))\n"
                    "        return cls(a, b, c, pre)\n\n"
                    "    def __str__(self) -> str:\n"
                    "        return f'{self.major}.{self.minor}.{self.patch}' + (f'-{self.prerelease}' if self.prerelease else '')\n"
                ),
                "semver/solver.py": (
                    "from __future__ import annotations\n"
                    "from semver.version import SemVer\n\n"
                    "def resolve_highest(available: list[str], constraints: list[str], *, allow_prerelease: bool = False) -> str | None:\n"
                    "    return available[-1] if available else None\n"
                ),
                "tests/test_solver.py": (
                    "import unittest\n"
                    "from semver.version import SemVer\n"
                    "from semver.solver import resolve_highest\n\n"
                    "class SemVerTest(unittest.TestCase):\n"
                    "    def test_prerelease_order_and_caret_tilde(self):\n"
                    "        self.assertTrue(SemVer.parse('1.0.0-alpha.2') < SemVer.parse('1.0.0-alpha.10'))\n"
                    "        self.assertTrue(SemVer.parse('1.0.0-rc.1') < SemVer.parse('1.0.0'))\n"
                    "        avail = ['1.1.0', '1.2.3', '1.9.0', '2.0.0-alpha.1', '2.0.0']\n"
                    "        self.assertEqual(resolve_highest(avail, ['^1.2.0']), '1.9.0')\n"
                    "        self.assertEqual(resolve_highest(avail, ['~1.2.0']), '1.2.3')\n"
                ),
            },
            protected_files=("tests/test_solver.py",),
            expected_artifacts=("semver/version.py", "semver/solver.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_solver.py",
                hidden_core_code=(
                    "from semver.solver import resolve_highest\n"
                    "avail = ['0.2.1', '0.2.9', '0.3.0', '0.0.3', '0.0.4']\n"
                    "assert resolve_highest(avail, ['^0.2.0']) == '0.2.9'\n"
                    "assert resolve_highest(avail, ['^0.0.3']) == '0.0.3'\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Zero-major caret constraints (^0.2.0 and ^0.0.3) follow SemVer spec",
                hidden_adv_code=(
                    "from semver.solver import resolve_highest\n"
                    "avail = ['1.0.0', '1.2.0-beta.1', '1.1.5']\n"
                    "assert resolve_highest(avail, ['>=1.0.0', '<2.0.0'], allow_prerelease=False) == '1.1.5'\n"
                    "assert resolve_highest(avail, ['>=1.0.0', '<2.0.0'], allow_prerelease=True) == '1.2.0-beta.1'\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Prerelease filtering respects allow_prerelease toggle cleanly",
            ),
            gold_patches=(("semver/version.py", "", gold_cc04_ver), ("semver/solver.py", "", gold_cc04_sol)),
            naive_patches=(("semver/solver.py", "", naive_cc04_sol),),
            check_command=("-m", "unittest", "tests/test_solver.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 17 (Medium, ood_eval): Structured log parser & p95 latency aggregator
    # ------------------------------------------------------------------
    gold_cc05_parser = (
        "from __future__ import annotations\n"
        "import re\n\n"
        "_KV_RE = re.compile(r'([A-Za-z0-9_]+)=(?:\"((?:\\\\.|[^\"\\\\])*)\"|([^\\s]+))')\n\n"
        "def parse_logfmt_line(line: str) -> dict[str, str]:\n"
        "    out: dict[str, str] = {}\n"
        "    for m in _KV_RE.finditer(line):\n"
        "        key = m.group(1)\n"
        "        val = m.group(2).replace('\\\\\"', '\"').replace('\\\\\\\\', '\\\\') if m.group(2) is not None else m.group(3)\n"
        "        out[key] = val\n"
        "    return out\n"
    )
    gold_cc05_agg = (
        "from __future__ import annotations\n"
        "import math\n"
        "from logs.parser import parse_logfmt_line\n\n"
        "def _p95(values: list[float]) -> float:\n"
        "    if not values:\n"
        "        return 0.0\n"
        "    s = sorted(values)\n"
        "    idx = max(0, math.ceil(0.95 * len(s)) - 1)\n"
        "    return round(float(s[idx]), 2)\n\n"
        "def aggregate_logs(lines: list[str]) -> dict:\n"
        "    levels: dict[str, int] = {}\n"
        "    by_svc: dict[str, list[float]] = {}\n"
        "    for ln in lines:\n"
        "        rec = parse_logfmt_line(ln)\n"
        "        if not rec:\n"
        "            continue\n"
        "        lvl = rec.get('level', 'UNKNOWN').upper()\n"
        "        levels[lvl] = levels.get(lvl, 0) + 1\n"
        "        if 'service' in rec and 'latency_ms' in rec:\n"
        "            by_svc.setdefault(rec['service'], []).append(float(rec['latency_ms']))\n"
        "    p95_by_svc = {svc: _p95(vals) for svc, vals in sorted(by_svc.items())}\n"
        "    return {'levels': levels, 'p95_ms': p95_by_svc}\n"
    )
    naive_cc05_agg = (
        "from __future__ import annotations\n"
        "from logs.parser import parse_logfmt_line\n\n"
        "def aggregate_logs(lines: list[str]) -> dict:\n"
        "    levels = {}\n"
        "    for ln in lines:\n"
        "        rec = parse_logfmt_line(ln)\n"
        "        if 'level' in rec:\n"
        "            lvl = rec['level'].upper()\n"
        "            levels[lvl] = levels.get(lvl, 0) + 1\n"
        "    return {'levels': levels, 'p95_ms': {}}\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="cc05_log_aggregator",
            domain="cli_config_parsing",
            difficulty="medium",
            split="ood_eval",
            title="Fix logfmt quoted-value parsing with escaped quotes and per-service p95 latency aggregation",
            goal="Repair logs/parser.py (quoted strings + escapes) and logs/aggregator.py (level counts + p95 per service).",
            seed_files={
                "logs/__init__.py": "",
                "logs/parser.py": (
                    "from __future__ import annotations\n\n"
                    "def parse_logfmt_line(line: str) -> dict[str, str]:\n"
                    "    # BUG: breaks on spaces inside quoted values!\n"
                    "    out = {}\n"
                    "    for tok in line.split():\n"
                    "        if '=' in tok:\n"
                    "            k, v = tok.split('=', 1)\n"
                    "            out[k] = v\n"
                    "    return out\n"
                ),
                "logs/aggregator.py": (
                    "from __future__ import annotations\n"
                    "from logs.parser import parse_logfmt_line\n\n"
                    "def aggregate_logs(lines: list[str]) -> dict:\n"
                    "    return {'levels': {}, 'p95_ms': {}}\n"
                ),
                "tests/test_aggregator.py": (
                    "import unittest\n"
                    "from logs.parser import parse_logfmt_line\n"
                    "from logs.aggregator import aggregate_logs\n\n"
                    "class LogAggTest(unittest.TestCase):\n"
                    "    def test_quoted_and_p95(self):\n"
                    "        raw = r'level=error service=auth msg=\"bad \\\"token\\\" here\" latency_ms=120.5'\n"
                    "        p = parse_logfmt_line(raw)\n"
                    "        self.assertEqual(p['msg'], 'bad \"token\" here')\n"
                    "        lines = [f'level=info service=api msg=\"ok req\" latency_ms={v}' for v in range(1, 21)]\n"
                    "        agg = aggregate_logs(lines)\n"
                    "        self.assertEqual(agg['levels'], {'INFO': 20})\n"
                    "        self.assertEqual(agg['p95_ms']['api'], 19.0)\n"
                ),
            },
            protected_files=("tests/test_aggregator.py",),
            expected_artifacts=("logs/parser.py", "logs/aggregator.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_aggregator.py",
                hidden_core_code=(
                    "from logs.aggregator import aggregate_logs\n"
                    "lines = ['level=warn service=db latency_ms=40', 'level=error service=db latency_ms=95', 'level=info service=web latency_ms=12']\n"
                    "agg = aggregate_logs(lines)\n"
                    "assert agg['levels'] == {'WARN': 1, 'ERROR': 1, 'INFO': 1} and agg['p95_ms'] == {'db': 95.0, 'web': 12.0}\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Multi-service p95 and mixed log levels aggregated cleanly",
                hidden_adv_code=(
                    "from logs.parser import parse_logfmt_line\n"
                    "r = parse_logfmt_line('k1=\"a=b c=d\" k2=plain')\n"
                    "assert r == {'k1': 'a=b c=d', 'k2': 'plain'}\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Embedded '=' signs inside quoted logfmt values parsed without splitting",
            ),
            gold_patches=(("logs/parser.py", "", gold_cc05_parser), ("logs/aggregator.py", "", gold_cc05_agg)),
            naive_patches=(("logs/aggregator.py", "", naive_cc05_agg),),
            check_command=("-m", "unittest", "tests/test_aggregator.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 18 (Hard, ood_eval): Unified-diff multi-hunk applier
    # ------------------------------------------------------------------
    gold_cc06_parser = (
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "import re\n\n"
        "_HUNK_RE = re.compile(r'^@@ -(\\d+)(?:,(\\d+))? \\+(\\d+)(?:,(\\d+))? @@')\n\n"
        "@dataclass(frozen=True)\n"
        "class DiffHunk:\n"
        "    old_start: int\n"
        "    old_count: int\n"
        "    new_start: int\n"
        "    new_count: int\n"
        "    lines: tuple[str, ...]\n\n"
        "def parse_unified_diff(diff_text: str) -> list[DiffHunk]:\n"
        "    hunks: list[DiffHunk] = []\n"
        "    cur_hdr = None\n"
        "    cur_lines: list[str] = []\n"
        "    for raw in diff_text.splitlines():\n"
        "        m = _HUNK_RE.match(raw)\n"
        "        if m:\n"
        "            if cur_hdr is not None:\n"
        "                hunks.append(DiffHunk(*cur_hdr, tuple(cur_lines)))\n"
        "            os_, oc = int(m.group(1)), int(m.group(2) or '1')\n"
        "            ns_, nc = int(m.group(3)), int(m.group(4) or '1')\n"
        "            cur_hdr = (os_, oc, ns_, nc)\n"
        "            cur_lines = []\n"
        "        elif cur_hdr is not None and raw and raw[0] in (' ', '+', '-'):\n"
        "            cur_lines.append(raw)\n"
        "    if cur_hdr is not None:\n"
        "        hunks.append(DiffHunk(*cur_hdr, tuple(cur_lines)))\n"
        "    return hunks\n"
    )
    gold_cc06_apply = (
        "from __future__ import annotations\n"
        "from diff_pkg.parser import parse_unified_diff\n\n"
        "class HunkApplyError(ValueError):\n"
        "    pass\n\n"
        "def apply_unified_diff(original_text: str, diff_text: str) -> str:\n"
        "    hunks = parse_unified_diff(diff_text)\n"
        "    had_trailing_nl = original_text.endswith('\\n')\n"
        "    lines = original_text.splitlines()\n"
        "    out = list(lines)\n"
        "    delta = 0\n"
        "    for h in hunks:\n"
        "        pos = max(0, h.old_start - 1 + delta)\n"
        "        expected_old = [ln[1:] for ln in h.lines if ln[0] in (' ', '-')]\n"
        "        replacement = [ln[1:] for ln in h.lines if ln[0] in (' ', '+')]\n"
        "        actual_slice = out[pos : pos + len(expected_old)]\n"
        "        if actual_slice != expected_old:\n"
        "            raise HunkApplyError(f'Context mismatch at hunk -{h.old_start}')\n"
        "        out[pos : pos + len(expected_old)] = replacement\n"
        "        delta += len(replacement) - len(expected_old)\n"
        "    res = '\\n'.join(out)\n"
        "    return res + ('\\n' if had_trailing_nl and res else '')\n"
    )
    naive_cc06_apply = (
        "from __future__ import annotations\n"
        "from diff_pkg.parser import parse_unified_diff\n\n"
        "class HunkApplyError(ValueError):\n"
        "    pass\n\n"
        "def apply_unified_diff(original_text: str, diff_text: str) -> str:\n"
        "    # Naive: forgets line offset delta between multiple hunks and skips context check\n"
        "    hunks = parse_unified_diff(diff_text)\n"
        "    out = original_text.splitlines()\n"
        "    for h in hunks:\n"
        "        pos = max(0, h.old_start - 1)\n"
        "        expected_old = [ln[1:] for ln in h.lines if ln[0] in (' ', '-')]\n"
        "        replacement = [ln[1:] for ln in h.lines if ln[0] in (' ', '+')]\n"
        "        out[pos : pos + len(expected_old)] = replacement\n"
        "    return '\\n'.join(out) + '\\n'\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="cc06_unified_diff_applier",
            domain="cli_config_parsing",
            difficulty="hard",
            split="ood_eval",
            title="Implement unified-diff multi-hunk parser and atomic context-verified applier",
            goal="Repair diff_pkg/parser.py and diff_pkg/applier.py with cumulative line-offset tracking and strict context mismatch rejection.",
            seed_files={
                "diff_pkg/__init__.py": "",
                "diff_pkg/parser.py": (
                    "from __future__ import annotations\n"
                    "def parse_unified_diff(diff_text: str):\n"
                    "    return []\n"
                ),
                "diff_pkg/applier.py": (
                    "from __future__ import annotations\n"
                    "class HunkApplyError(ValueError):\n"
                    "    pass\n\n"
                    "def apply_unified_diff(original_text: str, diff_text: str) -> str:\n"
                    "    return original_text\n"
                ),
                "tests/test_applier.py": (
                    "import unittest\n"
                    "from diff_pkg.applier import HunkApplyError, apply_unified_diff\n\n"
                    "class DiffApplyTest(unittest.TestCase):\n"
                    "    def test_multi_hunk_offset_and_context_guard(self):\n"
                    "        orig = 'a\\nb\\nc\\nd\\ne\\nf\\n'\n"
                    "        patch = (\n"
                    "            '@@ -1,2 +1,3 @@\\n'\n"
                    "            ' a\\n'\n"
                    "            '+a2\\n'\n"
                    "            ' b\\n'\n"
                    "            '@@ -5,2 +6,2 @@\\n'\n"
                    "            '-e\\n'\n"
                    "            '+E\\n'\n"
                    "            ' f\\n'\n"
                    "        )\n"
                    "        self.assertEqual(apply_unified_diff(orig, patch), 'a\\na2\\nb\\nc\\nd\\nE\\nf\\n')\n"
                    "        bad_patch = '@@ -1,2 +1,2 @@\\n-WRONG\\n b\\n'\n"
                    "        with self.assertRaises(HunkApplyError):\n"
                    "            apply_unified_diff(orig, bad_patch)\n"
                ),
            },
            protected_files=("tests/test_applier.py",),
            expected_artifacts=("diff_pkg/parser.py", "diff_pkg/applier.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_applier.py",
                hidden_core_code=(
                    "from diff_pkg.applier import apply_unified_diff\n"
                    "orig = '1\\n2\\n3\\n4\\n5\\n'\n"
                    "p = '@@ -1,2 +1,1 @@\\n-1\\n 2\\n@@ -4,2 +3,3 @@\\n 4\\n+4b\\n 5\\n'\n"
                    "assert apply_unified_diff(orig, p) == '2\\n3\\n4\\n4b\\n5\\n'\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Negative and positive line deltas tracked cleanly across sequential hunks",
                hidden_adv_code=(
                    "from diff_pkg.applier import HunkApplyError, apply_unified_diff\n"
                    "orig = 'x\\ny\\nz\\n'\n"
                    "p = '@@ -1,1 +1,1 @@\\n-x\\n+X\\n@@ -3,1 +3,1 @@\\n-MISMATCH\\n+Z\\n'\n"
                    "try:\n"
                    "    apply_unified_diff(orig, p); raise AssertionError('should raise')\n"
                    "except HunkApplyError:\n"
                    "    pass\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Second-hunk context mismatch raises HunkApplyError cleanly",
            ),
            gold_patches=(("diff_pkg/parser.py", "", gold_cc06_parser), ("diff_pkg/applier.py", "", gold_cc06_apply)),
            naive_patches=(("diff_pkg/parser.py", "", gold_cc06_parser), ("diff_pkg/applier.py", "", naive_cc06_apply)),
            check_command=("-m", "unittest", "tests/test_applier.py"),
        )
    )

    return tasks
