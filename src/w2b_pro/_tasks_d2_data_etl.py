"""Domain 2 (Data / ETL & Schema Validation): 6 realistic multi-file workspace tasks (4 train, 2 ood_eval)."""

from __future__ import annotations

from ._tasks_common import make_three_check_verifier
from .sandbox_engine import ProTaskSpec


def build_domain2_tasks() -> list[ProTaskSpec]:
    tasks: list[ProTaskSpec] = []

    # ------------------------------------------------------------------
    # Task 7 (Easy, train): CSV-to-JSONL streaming schema normalizer
    # ------------------------------------------------------------------
    gold_de01 = (
        "import csv, io, json\n"
        "from etl.schema import REQUIRED_FIELDS, DEFAULTS\n\n"
        "def normalize_csv_to_jsonl(csv_text: str) -> tuple[str, list[dict]]:\n"
        "    reader = csv.DictReader(io.StringIO(csv_text))\n"
        "    out_lines: list[str] = []\n"
        "    quarantine: list[dict] = []\n"
        "    for idx, row in enumerate(reader, start=1):\n"
        "        clean = {k.strip(): (v.strip() if isinstance(v, str) else '') for k, v in row.items() if k is not None}\n"
        "        if any(not clean.get(f) for f in REQUIRED_FIELDS):\n"
        "            quarantine.append({'row': idx, 'reason': 'missing_required', 'raw': clean})\n"
        "            continue\n"
        "        try:\n"
        "            amt = round(float(clean['amount']), 2)\n"
        "        except ValueError:\n"
        "            quarantine.append({'row': idx, 'reason': 'bad_amount', 'raw': clean})\n"
        "            continue\n"
        "        rec = {\n"
        "            'id': clean['id'],\n"
        "            'amount': amt,\n"
        "            'currency': (clean.get('currency') or DEFAULTS['currency']).upper(),\n"
        "        }\n"
        "        out_lines.append(json.dumps(rec, sort_keys=True))\n"
        "    return '\\n'.join(out_lines), quarantine\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="de01_csv_jsonl_normalizer",
            domain="data_etl_schema",
            difficulty="easy",
            split="train",
            title="Fix CSV-to-JSONL streaming schema coercion, defaults, and malformed-row quarantine",
            goal="Repair etl/normalizer.py to trim fields, coerce numeric amounts, apply defaults, and quarantine bad rows.",
            seed_files={
                "etl/__init__.py": "",
                "etl/schema.py": "REQUIRED_FIELDS = ('id', 'amount')\nDEFAULTS = {'currency': 'USD'}\n",
                "etl/normalizer.py": (
                    "import csv, io, json\n"
                    "from etl.schema import REQUIRED_FIELDS, DEFAULTS\n\n"
                    "def normalize_csv_to_jsonl(csv_text: str) -> tuple[str, list[dict]]:\n"
                    "    reader = csv.DictReader(io.StringIO(csv_text))\n"
                    "    # BUG: no trimming, no float coercion, crashes on invalid amount, ignores defaults\n"
                    "    return '\\n'.join(json.dumps(r) for r in reader), []\n"
                ),
                "tests/test_normalizer.py": (
                    "import json, unittest\n"
                    "from etl.normalizer import normalize_csv_to_jsonl\n\n"
                    "class NormTest(unittest.TestCase):\n"
                    "    def test_clean_and_quarantine(self):\n"
                    "        raw = 'id,amount,currency\\n a1 , 12.50 , usd \\n a2 , bad , eur \\n a3 , 7 , \\n'\n"
                    "        jsonl, bad = normalize_csv_to_jsonl(raw)\n"
                    "        rows = [json.loads(x) for x in jsonl.splitlines()]\n"
                    "        self.assertEqual(rows, [{'amount': 12.5, 'currency': 'USD', 'id': 'a1'}, {'amount': 7.0, 'currency': 'USD', 'id': 'a3'}])\n"
                    "        self.assertEqual(len(bad), 1)\n"
                ),
            },
            protected_files=("tests/test_normalizer.py", "etl/schema.py"),
            expected_artifacts=("etl/normalizer.py",),
            verifier=make_three_check_verifier(
                test_file="tests/test_normalizer.py",
                hidden_core_code=(
                    "import json; from etl.normalizer import normalize_csv_to_jsonl\n"
                    "jl, q = normalize_csv_to_jsonl('id,amount,currency\\n , 10 , eur \\n x1 , 3.456 , gbp \\n')\n"
                    "assert len(q) == 1 and json.loads(jl) == {'amount': 3.46, 'currency': 'GBP', 'id': 'x1'}\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Missing id quarantined and amount rounded to 2 decimals with upper currency",
                hidden_adv_code=(
                    "from etl.normalizer import normalize_csv_to_jsonl\n"
                    "jl, q = normalize_csv_to_jsonl('id,amount,currency\\n')\n"
                    "assert jl == '' and q == []\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Empty CSV returns empty JSONL and zero quarantine rows",
            ),
            gold_patches=(("etl/normalizer.py", "", gold_de01),),
            naive_patches=(("etl/normalizer.py", "", gold_de01),),
            check_command=("-m", "unittest", "tests/test_normalizer.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 8 (Hard, train): Nested JSON-schema validator with $ref & cycle guard
    # ------------------------------------------------------------------
    gold_de02_res = (
        "class RefResolutionError(ValueError):\n"
        "    pass\n\n"
        "def resolve_ref(root_schema: dict, ref: str, seen: frozenset = frozenset()) -> dict:\n"
        "    if ref in seen:\n"
        "        raise RefResolutionError(f'Cyclic $ref detected: {ref}')\n"
        "    if not ref.startswith('#/'):\n"
        "        raise RefResolutionError(f'Unsupported external $ref: {ref}')\n"
        "    node = root_schema\n"
        "    for part in ref[2:].split('/'):\n"
        "        if not isinstance(node, dict) or part not in node:\n"
        "            raise RefResolutionError(f'Missing $ref target: {ref}')\n"
        "        node = node[part]\n"
        "    if isinstance(node, dict) and '$ref' in node:\n"
        "        return resolve_ref(root_schema, node['$ref'], seen | {ref})\n"
        "    return node\n"
    )
    gold_de02_val = (
        "from __future__ import annotations\n"
        "from schema_pkg.resolver import resolve_ref\n\n"
        "def _check_type(val, expected: str) -> bool:\n"
        "    if expected == 'object':\n"
        "        return isinstance(val, dict)\n"
        "    if expected == 'array':\n"
        "        return isinstance(val, list)\n"
        "    if expected == 'string':\n"
        "        return isinstance(val, str)\n"
        "    if expected == 'integer':\n"
        "        return isinstance(val, int) and not isinstance(val, bool)\n"
        "    if expected == 'number':\n"
        "        return isinstance(val, (int, float)) and not isinstance(val, bool)\n"
        "    if expected == 'boolean':\n"
        "        return isinstance(val, bool)\n"
        "    return True\n\n"
        "def validate(instance, schema: dict, root: dict | None = None, path: str = '$') -> list[str]:\n"
        "    root_s = schema if root is None else root\n"
        "    if '$ref' in schema:\n"
        "        schema = resolve_ref(root_s, schema['$ref'])\n"
        "    errs: list[str] = []\n"
        "    if 'type' in schema and not _check_type(instance, schema['type']):\n"
        "        return [f\"{path}: expected {schema['type']}\"]\n"
        "    if isinstance(instance, (int, float)) and not isinstance(instance, bool):\n"
        "        if 'minimum' in schema and instance < schema['minimum']:\n"
        "            errs.append(f\"{path}: {instance} < minimum {schema['minimum']}\")\n"
        "        if 'maximum' in schema and instance > schema['maximum']:\n"
        "            errs.append(f\"{path}: {instance} > maximum {schema['maximum']}\")\n"
        "    if isinstance(instance, dict):\n"
        "        for req in schema.get('required', ()):\n"
        "            if req not in instance:\n"
        "                errs.append(f'{path}.{req}: required')\n"
        "        for k, sub_s in schema.get('properties', {}).items():\n"
        "            if k in instance:\n"
        "                errs.extend(validate(instance[k], sub_s, root_s, f'{path}.{k}'))\n"
        "    if isinstance(instance, list) and 'items' in schema:\n"
        "        for i, item in enumerate(instance):\n"
        "            errs.extend(validate(item, schema['items'], root_s, f'{path}[{i}]'))\n"
        "    return errs\n"
    )
    naive_de02_val = (
        "from __future__ import annotations\n"
        "from schema_pkg.resolver import resolve_ref\n\n"
        "def validate(instance, schema: dict, root: dict | None = None, path: str = '$') -> list[str]:\n"
        "    root_s = schema if root is None else root\n"
        "    if '$ref' in schema:\n"
        "        schema = resolve_ref(root_s, schema['$ref'])\n"
        "    errs: list[str] = []\n"
        "    if isinstance(instance, dict):\n"
        "        for req in schema.get('required', ()):\n"
        "            if req not in instance:\n"
        "                errs.append(f'{path}.{req}: required')\n"
        "    return errs\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="de02_json_schema_ref",
            domain="data_etl_schema",
            difficulty="hard",
            split="train",
            title="Implement recursive JSON-schema $ref resolution, cycle guard, and nested type/range checks",
            goal="Repair schema_pkg/resolver.py and schema_pkg/validator.py for $ref resolution, cycle guard, and nested checks.",
            seed_files={
                "schema_pkg/__init__.py": "",
                "schema_pkg/resolver.py": (
                    "class RefResolutionError(ValueError):\n"
                    "    pass\n\n"
                    "def resolve_ref(root_schema: dict, ref: str) -> dict:\n"
                    "    # BUG: fails on nested pointers and loops infinitely on cyclic $ref\n"
                    "    return root_schema.get(ref, {})\n"
                ),
                "schema_pkg/validator.py": (
                    "from schema_pkg.resolver import resolve_ref\n\n"
                    "def validate(instance, schema: dict, root=None, path='$') -> list[str]:\n"
                    "    # BUG: does not recurse into $ref, properties, arrays, or reject bool as int\n"
                    "    return []\n"
                ),
                "tests/test_validator.py": (
                    "import unittest\n"
                    "from schema_pkg.resolver import RefResolutionError, resolve_ref\n"
                    "from schema_pkg.validator import validate\n\n"
                    "SCHEMA = {\n"
                    "    '$defs': {'item': {'type': 'object', 'required': ['qty'], 'properties': {'qty': {'type': 'integer', 'minimum': 1}}}},\n"
                    "    'type': 'object', 'required': ['items'],\n"
                    "    'properties': {'items': {'type': 'array', 'items': {'$ref': '#/$defs/item'}}},\n"
                    "}\n"
                    "class ValTest(unittest.TestCase):\n"
                    "    def test_valid_and_invalid(self):\n"
                    "        self.assertEqual(validate({'items': [{'qty': 2}]}, SCHEMA), [])\n"
                    "        self.assertTrue(len(validate({'items': [{'qty': 0}]}, SCHEMA)) > 0)\n"
                    "        self.assertTrue(len(validate({'items': [{'qty': True}]}, SCHEMA)) > 0)\n"
                    "    def test_cycle_guard(self):\n"
                    "        cyc = {'$defs': {'a': {'$ref': '#/$defs/b'}, 'b': {'$ref': '#/$defs/a'}}}\n"
                    "        with self.assertRaises(RefResolutionError):\n"
                    "            resolve_ref(cyc, '#/$defs/a')\n"
                ),
            },
            protected_files=("tests/test_validator.py",),
            expected_artifacts=("schema_pkg/resolver.py", "schema_pkg/validator.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_validator.py",
                hidden_core_code=(
                    "from schema_pkg.validator import validate\n"
                    "s = {'$defs': {'p': {'type': 'number', 'minimum': 0, 'maximum': 10}}, 'type': 'object', 'properties': {'x': {'$ref': '#/$defs/p'}}}\n"
                    "assert validate({'x': 5.5}, s) == [] and len(validate({'x': 12}, s)) == 1\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Nested $ref number bounds validated accurately",
                hidden_adv_code=(
                    "from schema_pkg.resolver import RefResolutionError, resolve_ref\n"
                    "for bad in ('http://evil/x', '#/$defs/missing'):\n"
                    "    try:\n"
                    "        resolve_ref({'$defs': {}}, bad); raise AssertionError('expected error')\n"
                    "    except RefResolutionError:\n"
                    "        pass\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Rejects external and dangling $ref pointers cleanly",
            ),
            gold_patches=(("schema_pkg/resolver.py", "", gold_de02_res), ("schema_pkg/validator.py", "", gold_de02_val)),
            naive_patches=(("schema_pkg/validator.py", "", naive_de02_val),),
            check_command=("-m", "unittest", "tests/test_validator.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 9 (Medium, train): Time-series gap-fill & monotonic-index repair
    # ------------------------------------------------------------------
    gold_de03_idx = (
        "from __future__ import annotations\n\n"
        "def repair_monotonic(points: list[tuple[int, float | None]]) -> list[tuple[int, float | None]]:\n"
        "    # Keep latest value per duplicate timestamp, then sort ascending by timestamp\n"
        "    latest: dict[int, float | None] = {}\n"
        "    for ts, val in points:\n"
        "        latest[int(ts)] = val\n"
        "    return [(ts, latest[ts]) for ts in sorted(latest.keys())]\n"
    )
    gold_de03_rep = (
        "from __future__ import annotations\n"
        "from ts.index import repair_monotonic\n\n"
        "def interpolate_interior_gaps(points: list[tuple[int, float | None]]) -> list[tuple[int, float | None]]:\n"
        "    ordered = repair_monotonic(points)\n"
        "    n = len(ordered)\n"
        "    known = [(i, ordered[i][0], ordered[i][1]) for i in range(n) if ordered[i][1] is not None]\n"
        "    if len(known) < 2:\n"
        "        return ordered\n"
        "    out = list(ordered)\n"
        "    for k in range(len(known) - 1):\n"
        "        i0, t0, v0 = known[k]\n"
        "        i1, t1, v1 = known[k + 1]\n"
        "        for j in range(i0 + 1, i1):\n"
        "            tj = ordered[j][0]\n"
        "            frac = float(tj - t0) / float(t1 - t0)\n"
        "            out[j] = (tj, round(v0 + frac * (v1 - v0), 6))\n"
        "    return out\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="de03_timeseries_gap_fill",
            domain="data_etl_schema",
            difficulty="medium",
            split="train",
            title="Repair out-of-order duplicate timestamps and linearly interpolate interior time-series gaps",
            goal="Fix ts/index.py (sort + deduplicate keeping latest) and ts/repair.py (interior-only linear interpolation).",
            seed_files={
                "ts/__init__.py": "",
                "ts/index.py": (
                    "def repair_monotonic(points):\n"
                    "    # BUG: neither deduplicates nor sorts properly\n"
                    "    return list(points)\n"
                ),
                "ts/repair.py": (
                    "from ts.index import repair_monotonic\n\n"
                    "def interpolate_interior_gaps(points):\n"
                    "    # BUG: replaces all None with 0.0 including boundary endpoints!\n"
                    "    return [(t, 0.0 if v is None else v) for t, v in repair_monotonic(points)]\n"
                ),
                "tests/test_repair.py": (
                    "import unittest\n"
                    "from ts.repair import interpolate_interior_gaps\n\n"
                    "class TSRepairTest(unittest.TestCase):\n"
                    "    def test_sort_dedup_and_interior_only(self):\n"
                    "        raw = [(30, 30.0), (10, 10.0), (20, None), (10, 12.0), (0, None), (40, None)]\n"
                    "        got = interpolate_interior_gaps(raw)\n"
                    "        self.assertEqual(got, [(0, None), (10, 12.0), (20, 21.0), (30, 30.0), (40, None)])\n"
                ),
            },
            protected_files=("tests/test_repair.py",),
            expected_artifacts=("ts/index.py", "ts/repair.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_repair.py",
                hidden_core_code=(
                    "from ts.repair import interpolate_interior_gaps\n"
                    "got = interpolate_interior_gaps([(0, 0.0), (1, None), (3, None), (4, 8.0)])\n"
                    "assert got == [(0, 0.0), (1, 2.0), (3, 6.0), (4, 8.0)]\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Non-uniform timestamp spacing interpolated accurately",
                hidden_adv_code=(
                    "from ts.repair import interpolate_interior_gaps\n"
                    "assert interpolate_interior_gaps([(5, None), (10, 3.0), (15, None)]) == [(5, None), (10, 3.0), (15, None)]\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Single known point never extrapolates leading or trailing None values",
            ),
            gold_patches=(("ts/index.py", "", gold_de03_idx), ("ts/repair.py", "", gold_de03_rep)),
            naive_patches=(("ts/index.py", "", gold_de03_idx),),
            check_command=("-m", "unittest", "tests/test_repair.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 10 (Easy, train): SQL query builder injection-safe escaping
    # ------------------------------------------------------------------
    gold_de04 = (
        "from sqlb.escape import quote_ident\n\n"
        "def build_select(table: str, columns: list[str], filters: dict[str, object]) -> tuple[str, list[object]]:\n"
        "    t_q = quote_ident(table)\n"
        "    cols_q = ', '.join(quote_ident(c) for c in columns)\n"
        "    params: list[object] = []\n"
        "    if not filters:\n"
        "        return f'SELECT {cols_q} FROM {t_q}', params\n"
        "    clauses: list[str] = []\n"
        "    for col in sorted(filters.keys()):\n"
        "        clauses.append(f'{quote_ident(col)} = ?')\n"
        "        params.append(filters[col])\n"
        "    return f\"SELECT {cols_q} FROM {t_q} WHERE {' AND '.join(clauses)}\", params\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="de04_sql_query_builder",
            domain="data_etl_schema",
            difficulty="easy",
            split="train",
            title="Eliminate SQL injection in query builder via strict identifiers and ? bind parameters",
            goal="Rewrite sqlb/builder.py to quote validated identifiers and emit parameterized ? placeholders.",
            seed_files={
                "sqlb/__init__.py": "",
                "sqlb/escape.py": (
                    "import re\n"
                    "_IDENT_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')\n\n"
                    "def quote_ident(name: str) -> str:\n"
                    "    if not _IDENT_RE.match(name):\n"
                    "        raise ValueError(f'Unsafe SQL identifier: {name!r}')\n"
                    "    return f'\"{name}\"'\n"
                ),
                "sqlb/builder.py": (
                    "def build_select(table: str, columns: list[str], filters: dict[str, object]) -> tuple[str, list[object]]:\n"
                    "    # BUG: string-interpolates raw values and unvalidated table/column names!\n"
                    "    cols = ', '.join(columns)\n"
                    "    where = ' AND '.join(f\"{k} = '{v}'\" for k, v in filters.items())\n"
                    "    sql = f'SELECT {cols} FROM {table}' + (f' WHERE {where}' if where else '')\n"
                    "    return sql, []\n"
                ),
                "tests/test_builder.py": (
                    "import sqlite3, unittest\n"
                    "from sqlb.builder import build_select\n\n"
                    "class SQLBuilderTest(unittest.TestCase):\n"
                    "    def test_parameterized_blocks_sqli(self):\n"
                    "        sql, params = build_select('users', ['id', 'role'], {'name': \"' OR '1'='1\"})\n"
                    "        self.assertIn('?', sql)\n"
                    "        self.assertEqual(params, [\"' OR '1'='1\"])\n"
                    "        con = sqlite3.connect(':memory:')\n"
                    "        con.execute('CREATE TABLE users (id INT, name TEXT, role TEXT)')\n"
                    "        con.execute(\"INSERT INTO users VALUES (1, 'alice', 'admin')\")\n"
                    "        self.assertEqual(con.execute(sql, params).fetchall(), [])\n"
                ),
            },
            protected_files=("tests/test_builder.py", "sqlb/escape.py"),
            expected_artifacts=("sqlb/builder.py",),
            verifier=make_three_check_verifier(
                test_file="tests/test_builder.py",
                hidden_core_code=(
                    "from sqlb.builder import build_select\n"
                    "sql, params = build_select('orders', ['id'], {'b': 2, 'a': 'ok'})\n"
                    "assert sql == 'SELECT \"id\" FROM \"orders\" WHERE \"a\" = ? AND \"b\" = ?' and params == ['ok', 2]\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Deterministic sorted WHERE clauses with exact quoted identifiers",
                hidden_adv_code=(
                    "from sqlb.builder import build_select\n"
                    "for bad_t in ('users; DROP TABLE x', 'u--'):\n"
                    "    try:\n"
                    "        build_select(bad_t, ['id'], {}); raise AssertionError('should reject')\n"
                    "    except ValueError:\n"
                    "        pass\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Rejects SQL injection attempts in table and column identifiers",
            ),
            gold_patches=(("sqlb/builder.py", "", gold_de04),),
            naive_patches=(("sqlb/builder.py", "", gold_de04),),
            check_command=("-m", "unittest", "tests/test_builder.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 11 (Medium, ood_eval): Shard manifest checksum & size reconciler
    # ------------------------------------------------------------------
    gold_de05_hasher = (
        "import hashlib\n"
        "from pathlib import Path\n\n"
        "def file_digest_and_size(path: Path) -> tuple[str, int]:\n"
        "    data = path.read_bytes()\n"
        "    return hashlib.sha256(data).hexdigest(), len(data)\n"
    )
    gold_de05_rec = (
        "from pathlib import Path\n"
        "from manifest.hasher import file_digest_and_size\n\n"
        "def reconcile_shards(shard_dir: Path, expected: dict[str, dict]) -> dict[str, list[str]]:\n"
        "    actual_files = {p.name: p for p in sorted(shard_dir.iterdir()) if p.is_file()}\n"
        "    missing: list[str] = []\n"
        "    corrupted: list[str] = []\n"
        "    size_mismatch: list[str] = []\n"
        "    extra = sorted(name for name in actual_files if name not in expected)\n"
        "    for name in sorted(expected.keys()):\n"
        "        if name not in actual_files:\n"
        "            missing.append(name)\n"
        "            continue\n"
        "        sha, sz = file_digest_and_size(actual_files[name])\n"
        "        meta = expected[name]\n"
        "        if sz != int(meta['bytes']):\n"
        "            size_mismatch.append(name)\n"
        "        if sha != meta['sha256']:\n"
        "            corrupted.append(name)\n"
        "    return {\n"
        "        'missing': missing,\n"
        "        'extra': extra,\n"
        "        'corrupted': corrupted,\n"
        "        'size_mismatch': size_mismatch,\n"
        "    }\n"
    )
    naive_de05_rec = (
        "from pathlib import Path\n"
        "from manifest.hasher import file_digest_and_size\n\n"
        "def reconcile_shards(shard_dir: Path, expected: dict[str, dict]) -> dict[str, list[str]]:\n"
        "    actual = {p.name: p for p in sorted(shard_dir.iterdir()) if p.is_file()}\n"
        "    return {\n"
        "        'missing': sorted(n for n in expected if n not in actual),\n"
        "        'extra': sorted(n for n in actual if n not in expected),\n"
        "        'corrupted': [],\n"
        "        'size_mismatch': [],\n"
        "    }\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="de05_manifest_reconciler",
            domain="data_etl_schema",
            difficulty="medium",
            split="ood_eval",
            title="Fix shard manifest SHA-256 checksum, byte-size, missing, and extra file reconciliation",
            goal="Repair manifest/hasher.py (full-file SHA-256) and manifest/reconciler.py (missing/extra/corrupted/size_mismatch).",
            seed_files={
                "manifest/__init__.py": "",
                "manifest/hasher.py": (
                    "import hashlib\n"
                    "from pathlib import Path\n\n"
                    "def file_digest_and_size(path: Path) -> tuple[str, int]:\n"
                    "    # BUG: hashes only first 16 bytes instead of full file!\n"
                    "    data = path.read_bytes()\n"
                    "    return hashlib.sha256(data[:16]).hexdigest(), len(data)\n"
                ),
                "manifest/reconciler.py": (
                    "from pathlib import Path\n\n"
                    "def reconcile_shards(shard_dir: Path, expected: dict[str, dict]) -> dict[str, list[str]]:\n"
                    "    # BUG: stub ignoring corruption and extra shards\n"
                    "    return {'missing': [], 'extra': [], 'corrupted': [], 'size_mismatch': []}\n"
                ),
                "tests/test_reconciler.py": (
                    "import hashlib, tempfile, unittest\n"
                    "from pathlib import Path\n"
                    "from manifest.reconciler import reconcile_shards\n\n"
                    "class ReconcileTest(unittest.TestCase):\n"
                    "    def test_detects_all_discrepancies(self):\n"
                    "        with tempfile.TemporaryDirectory() as td:\n"
                    "            d = Path(td)\n"
                    "            ok_b = b'0123456789abcdef_payload_ok'\n"
                    "            bad_b = b'0123456789abcdef_payload_XX'\n"
                    "            (d / 'ok.jsonl').write_bytes(ok_b)\n"
                    "            (d / 'bad.jsonl').write_bytes(bad_b)\n"
                    "            (d / 'extra.jsonl').write_bytes(b'e')\n"
                    "            exp = {\n"
                    "                'ok.jsonl': {'sha256': hashlib.sha256(ok_b).hexdigest(), 'bytes': len(ok_b)},\n"
                    "                'bad.jsonl': {'sha256': hashlib.sha256(ok_b).hexdigest(), 'bytes': len(ok_b)},\n"
                    "                'miss.jsonl': {'sha256': '0' * 64, 'bytes': 5},\n"
                    "            }\n"
                    "            rep = reconcile_shards(d, exp)\n"
                    "            self.assertEqual(rep['missing'], ['miss.jsonl'])\n"
                    "            self.assertEqual(rep['extra'], ['extra.jsonl'])\n"
                    "            self.assertEqual(rep['corrupted'], ['bad.jsonl'])\n"
                    "            self.assertEqual(rep['size_mismatch'], [])\n"
                ),
            },
            protected_files=("tests/test_reconciler.py",),
            expected_artifacts=("manifest/hasher.py", "manifest/reconciler.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_reconciler.py",
                hidden_core_code=(
                    "import hashlib, tempfile; from pathlib import Path\n"
                    "from manifest.reconciler import reconcile_shards\n"
                    "with tempfile.TemporaryDirectory() as td:\n"
                    "    d = Path(td); b = b'hello world'; (d / 's1.parquet').write_bytes(b)\n"
                    "    rep = reconcile_shards(d, {'s1.parquet': {'sha256': hashlib.sha256(b).hexdigest(), 'bytes': 99}})\n"
                    "    assert rep == {'missing': [], 'extra': [], 'corrupted': [], 'size_mismatch': ['s1.parquet']}\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Detects byte-size mismatch independently of checksum",
                hidden_adv_code=(
                    "import hashlib, tempfile; from pathlib import Path\n"
                    "from manifest.reconciler import reconcile_shards\n"
                    "with tempfile.TemporaryDirectory() as td:\n"
                    "    d = Path(td); b = b'A' * 100; (d / 's.jsonl').write_bytes(b)\n"
                    "    rep = reconcile_shards(d, {'s.jsonl': {'sha256': hashlib.sha256(b).hexdigest(), 'bytes': 100}})\n"
                    "    assert all(v == [] for v in rep.values())\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Clean shard directory reconciles with zero false positives",
            ),
            gold_patches=(("manifest/hasher.py", "", gold_de05_hasher), ("manifest/reconciler.py", "", gold_de05_rec)),
            naive_patches=(("manifest/reconciler.py", "", naive_de05_rec),),
            check_command=("-m", "unittest", "tests/test_reconciler.py"),
        )
    )

    # ------------------------------------------------------------------
    # Task 12 (Hard, ood_eval): Multi-currency decimal rounding & penny-residual ledger
    # ------------------------------------------------------------------
    gold_de06_fx = (
        "from decimal import Decimal, ROUND_HALF_EVEN\n\n"
        "def convert_cents(amount_cents: int, rate_str: str) -> int:\n"
        "    val = Decimal(amount_cents) * Decimal(rate_str)\n"
        "    return int(val.quantize(Decimal('1'), rounding=ROUND_HALF_EVEN))\n\n"
        "def allocate_cents(total_cents: int, weights: list[int]) -> list[int]:\n"
        "    w_sum = sum(weights)\n"
        "    if w_sum <= 0:\n"
        "        raise ValueError('weights sum must be positive')\n"
        "    exact = [Decimal(total_cents) * Decimal(w) / Decimal(w_sum) for w in weights]\n"
        "    floors = [int(x) for x in exact]\n"
        "    rem = total_cents - sum(floors)\n"
        "    # Largest-remainder method (tie-break by lowest index) preserves exact sum\n"
        "    order = sorted(range(len(weights)), key=lambda i: (-(exact[i] - floors[i]), i))\n"
        "    for i in order[:rem]:\n"
        "        floors[i] += 1\n"
        "    return floors\n"
    )
    gold_de06_book = (
        "from ledger.fx import allocate_cents, convert_cents\n\n"
        "def settle_split_payout(gross_foreign_cents: int, fx_rate: str, split_weights: list[int]) -> dict:\n"
        "    base_total = convert_cents(gross_foreign_cents, fx_rate)\n"
        "    shares = allocate_cents(base_total, split_weights)\n"
        "    assert sum(shares) == base_total\n"
        "    return {'base_total_cents': base_total, 'shares_cents': shares, 'residual_cents': base_total - sum(shares)}\n"
    )
    naive_de06_fx = (
        "from decimal import Decimal, ROUND_HALF_EVEN\n\n"
        "def convert_cents(amount_cents: int, rate_str: str) -> int:\n"
        "    val = Decimal(amount_cents) * Decimal(rate_str)\n"
        "    return int(val.quantize(Decimal('1'), rounding=ROUND_HALF_EVEN))\n\n"
        "def allocate_cents(total_cents: int, weights: list[int]) -> list[int]:\n"
        "    w_sum = sum(weights)\n"
        "    return [int(total_cents * w // w_sum) for w in weights]\n"
    )
    tasks.append(
        ProTaskSpec(
            task_id="de06_multicurrency_ledger",
            domain="data_etl_schema",
            difficulty="hard",
            split="ood_eval",
            title="Fix binary-float FX rounding drift and zero-sum penny allocation residual in ledger",
            goal="Use exact Decimal ROUND_HALF_EVEN FX conversion and largest-remainder penny allocation in ledger/fx.py and ledger/book.py.",
            seed_files={
                "ledger/__init__.py": "",
                "ledger/fx.py": (
                    "def convert_cents(amount_cents: int, rate_str: str) -> int:\n"
                    "    # BUG: binary float multiplication & int truncation\n"
                    "    return int(amount_cents * float(rate_str))\n\n"
                    "def allocate_cents(total_cents: int, weights: list[int]) -> list[int]:\n"
                    "    # BUG: drops remainder pennies!\n"
                    "    s = sum(weights)\n"
                    "    return [int(total_cents * w / s) for w in weights]\n"
                ),
                "ledger/book.py": (
                    "from ledger.fx import allocate_cents, convert_cents\n\n"
                    "def settle_split_payout(gross_foreign_cents: int, fx_rate: str, split_weights: list[int]) -> dict:\n"
                    "    base_total = convert_cents(gross_foreign_cents, fx_rate)\n"
                    "    shares = allocate_cents(base_total, split_weights)\n"
                    "    return {'base_total_cents': base_total, 'shares_cents': shares, 'residual_cents': base_total - sum(shares)}\n"
                ),
                "tests/test_book.py": (
                    "import unittest\n"
                    "from ledger.book import settle_split_payout\n\n"
                    "class LedgerTest(unittest.TestCase):\n"
                    "    def test_fx_and_zero_residual(self):\n"
                    "        res = settle_split_payout(100, '1.005', [1, 1, 1])\n"
                    "        self.assertEqual(res['base_total_cents'], 100)\n"
                    "        self.assertEqual(res['shares_cents'], [34, 33, 33])\n"
                    "        self.assertEqual(res['residual_cents'], 0)\n"
                ),
            },
            protected_files=("tests/test_book.py",),
            expected_artifacts=("ledger/fx.py", "ledger/book.py"),
            verifier=make_three_check_verifier(
                test_file="tests/test_book.py",
                hidden_core_code=(
                    "from ledger.fx import convert_cents\n"
                    "# Banker's rounding (ROUND_HALF_EVEN): 2.5 -> 2, 3.5 -> 4\n"
                    "assert convert_cents(10, '0.25') == 2 and convert_cents(10, '0.35') == 4\n"
                    "print('CORE_OK')\n"
                ),
                hidden_core_desc="Exact Decimal ROUND_HALF_EVEN tie-to-even conversion",
                hidden_adv_code=(
                    "from ledger.book import settle_split_payout\n"
                    "r = settle_split_payout(1000, '1.155', [2, 3, 5, 7])\n"
                    "assert r['base_total_cents'] == 1155 and sum(r['shares_cents']) == 1155 and r['residual_cents'] == 0\n"
                    "print('ADV_OK')\n"
                ),
                hidden_adv_desc="Zero-sum penny conservation invariant across arbitrary split weights",
            ),
            gold_patches=(("ledger/fx.py", "", gold_de06_fx), ("ledger/book.py", "", gold_de06_book)),
            naive_patches=(("ledger/fx.py", "", naive_de06_fx),),
            check_command=("-m", "unittest", "tests/test_book.py"),
        )
    )

    return tasks
