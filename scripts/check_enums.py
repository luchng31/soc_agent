#!/usr/bin/env python3
"""Cross-check enum domains across API, JSON Schema, SQL, Python and Rego.

Implements the contract-consistency requirement in
``docs/设计评审清单.md`` section 4: every enum must agree across the API
contract, JSON schemas, SQL constraints and policy/Python constants.

The script is deliberately stdlib-only (no PyYAML, no pip installs):

* ``openapi.yaml`` is a text YAML document.  It is parsed line-by-line with the
  regular expressions documented in ``_parse_openapi``; only ``enum:`` lines at
  schema (6-space) or direct-property (10-space) indentation are considered, so
  conditional ``allOf/if`` sub-enums (16-space) do not pollute the domain.
* ``schemas/*.schema.json`` is parsed with ``json`` and a property-path walker.
* ``db/sqlite/*.sql`` is executed into a throw-away in-memory SQLite database,
  then the original ``CREATE TABLE`` text is read from ``sqlite_master.sql``
  and its ``CHECK (col IN (...))`` clauses are extracted.  Using
  ``sqlite_master`` is more reliable than parsing the files by hand because it
  reflects what SQLite actually stored, and still keeps the SQLite grammar.
* Python constants are imported by module and read by attribute name; no
  ``exec``/``eval`` and no source-string evaluation is used.
* ``policies/action_authz.rego`` is scanned for ``risk_tier`` comparisons so
  the L0-L3 set is represented in the policy family too.

Output is a human-readable table by default (``--json`` produces a
machine-readable equivalent).  Exit code is 0 iff every logical enum is
consistent, except for explicitly documented entries in ``EXCEPTIONS``.

Verify::

    python3 scripts/check_enums.py
    python3 scripts/check_enums.py --json
    python3 -m unittest tests.test_contract_consistency -q
"""

from __future__ import annotations

import argparse
import importlib
import json
import re
import sqlite3
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parents[1]
OPENAPI_PATH = BASE_DIR / "openapi.yaml"
SCHEMA_DIR = BASE_DIR / "schemas"
SQLITE_DIR = BASE_DIR / "db" / "sqlite"
REGO_PATH = BASE_DIR / "policies" / "action_authz.rego"

# ``taint`` (alert/evidence input trust) and ``evidence_trust`` (stored
# evidence trust) are intentionally separate logical enums: the alert contract
# accepts trusted/untrusted/mixed, while stored Evidence additionally allows
# the derived value produced by CEV/derivation.  They must not be conflated
# just because both fields contain trust-like words.
ENUM_NAMES = (
    "severity",
    "case_status",
    "claim_type",
    "claim_status",
    "risk_tier",
    "action_status",
    "source_type",
    "entity_type",
    "entity_role",
    "resolution",
    "priority",
    "taint",
    "evidence_trust",
)

# Deliberate, verified deviations from strict set equality.
#
# Shape: {logical_enum: {source_label_substring: "one-line justification"}}
#
# Keep this empty unless a deviation is provably intentional.  A source listed
# here is excluded from the equality check but is still printed in the table
# with status ``exempt``.  Do not use this to paper over a typo.
EXCEPTIONS: dict[str, dict[str, str]] = {}


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _flow_values(rest: str) -> list[str]:
    """Parse the inside of a YAML/JSON flow sequence: ``a, b, c``."""
    inner = rest.strip()
    if inner.startswith("["):
        inner = inner[1:]
    if inner.endswith("]"):
        inner = inner[:-1]
    return [_strip_quotes(part) for part in inner.split(",") if part.strip()]


def _block_values(lines: list[str], start: int, parent_indent: int) -> tuple[list[str], int]:
    """Parse a YAML block list (``- value`` lines) and return (values, next_i)."""
    values: list[str] = []
    index = start + 1
    while index < len(lines):
        match = re.match(r"^(\s*)-\s*(.+?)\s*$", lines[index])
        if not match or len(match.group(1)) <= parent_indent:
            break
        values.append(_strip_quotes(match.group(2)))
        index += 1
    return values, index


def _add(
    target: dict[str, dict[str, set[str]]],
    enum: str | None,
    source: str,
    values: list[str],
) -> None:
    if enum and values:
        target.setdefault(enum, {})[source] = {str(value) for value in values}


# ---------------------------------------------------------------------------
# API family: openapi.yaml (text parsing, no YAML library)
# ---------------------------------------------------------------------------

# Components schemas whose own top-level ``enum`` defines a logical enum.
# Regex used for the schema header: ^    ([A-Za-z_][\w]*):\s*$  (4 spaces)
OPENAPI_DIRECT = {
    "Severity": "severity",
    "CaseStatus": "case_status",
    "ClaimType": "claim_type",
    "ClaimStatus": "claim_status",
    "RiskTier": "risk_tier",
    "ActionStatus": "action_status",
}

# Inline property enums.  Keys are (schema name, direct property name) obtained
# with the property regex ^        ([A-Za-z_][\w]*):\s*$  (8 spaces).
OPENAPI_PROPS = {
    ("Entity", "type"): "entity_type",
    ("Entity", "role"): "entity_role",
    ("AlertIngest", "source_type"): "source_type",
    ("AlertIngest", "taint"): "taint",
    ("Evidence", "source_type"): "source_type",
    ("Evidence", "trust"): "evidence_trust",
    ("Case", "resolution"): "resolution",
    ("CloseCaseRequest", "resolution"): "resolution",
    ("ActionTargetInput", "type"): "entity_type",
    ("ActionTarget", "type"): "entity_type",
}

# Enum line, any indentation: ^(\s*)enum:\s*(.*)$
_OPENAPI_ENUM_RE = re.compile(r"^(\s*)enum:\s*(.*)$")

# Components section start: ^  schemas:\s*$  (2 spaces)
_OPENAPI_SCHEMAS_RE = re.compile(r"^  schemas:\s*$")

# Schema header: ^    ([A-Za-z_][\w]*):\s*$  (4 spaces)
_OPENAPI_SCHEMA_RE = re.compile(r"^    ([A-Za-z_][\w]*):\s*$")

# Direct property header: ^        ([A-Za-z_][\w]*):\s*$  (8 spaces)
_OPENAPI_PROPERTY_RE = re.compile(r"^        ([A-Za-z_][\w]*):\s*$")

# Triage request body has an inline schema, so its priority enum is not inside
# components and sits deeper (18 spaces).  Property header: ^\s+priority:\s*$
_OPENAPI_PRIORITY_RE = re.compile(r"^(\s+)priority:\s*$")


def _parse_openapi_priority(lines: list[str]) -> list[str]:
    """Find the inline ``priority`` enum in POST /v1/cases/{case_id}/triage."""
    for index, line in enumerate(lines):
        match = _OPENAPI_PRIORITY_RE.match(line)
        if not match:
            continue
        parent_indent = len(match.group(1))
        for lookahead in range(index + 1, min(index + 8, len(lines))):
            candidate = lines[lookahead]
            enum_match = _OPENAPI_ENUM_RE.match(candidate)
            if enum_match and len(enum_match.group(1)) > parent_indent:
                rest = enum_match.group(2).strip()
                if rest:
                    return _flow_values(rest)
                return _block_values(lines, lookahead, len(enum_match.group(1)))[0]
            if candidate.strip() and (
                len(candidate) - len(candidate.lstrip()) <= parent_indent
            ):
                break
    return []


def _parse_openapi() -> dict[str, dict[str, set[str]]]:
    found: dict[str, dict[str, set[str]]] = {}
    lines = OPENAPI_PATH.read_text(encoding="utf-8").splitlines()

    in_schemas = False
    current_schema: str | None = None
    current_property: str | None = None
    index = 0
    while index < len(lines):
        line = lines[index]

        if _OPENAPI_SCHEMAS_RE.match(line):
            in_schemas = True
            index += 1
            continue
        if in_schemas and re.match(r"^\S", line):
            # Top-level key after components.schemas: section ended.
            in_schemas = False
        if not in_schemas:
            index += 1
            continue

        schema_match = _OPENAPI_SCHEMA_RE.match(line)
        if schema_match:
            current_schema = schema_match.group(1)
            current_property = None
            index += 1
            continue

        property_match = _OPENAPI_PROPERTY_RE.match(line)
        if property_match:
            current_property = property_match.group(1)
            index += 1
            continue

        enum_match = _OPENAPI_ENUM_RE.match(line)
        if not enum_match:
            index += 1
            continue

        indent = len(enum_match.group(1))
        rest = enum_match.group(2).strip()
        if rest:
            values = _flow_values(rest)
            next_index = index + 1
        else:
            values, next_index = _block_values(lines, index, indent)

        # 6 spaces = enum directly under a named schema; 10 spaces = enum on a
        # direct property of that schema.  Deeper enums are conditional
        # allOf/if sub-domains and must not widen the logical enum.
        if indent == 6:
            _add(found, OPENAPI_DIRECT.get(current_schema or ""), (
                f"api:openapi.yaml#{current_schema}"
            ), values)
        elif indent == 10:
            _add(found, OPENAPI_PROPS.get((current_schema or "", current_property or "")), (
                f"api:openapi.yaml#{current_schema}.{current_property}"
            ), values)

        index = next_index

    priority = _parse_openapi_priority(lines)
    _add(found, "priority", "api:openapi.yaml#triage.priority", priority)
    return found


# ---------------------------------------------------------------------------
# JSON Schema family: schemas/*.schema.json
# ---------------------------------------------------------------------------

# Exact JSON pointer-ish paths (tuple of keys) to logical enum names.  Paths
# point at the owning property, not at the ``enum`` key itself.
JSON_PATHS = {
    ("alert.schema.json", ("properties", "source_type")): "source_type",
    ("alert.schema.json", ("properties", "severity")): "severity",
    ("alert.schema.json", ("properties", "taint")): "taint",
    ("alert.schema.json", ("$defs", "entity", "properties", "type")): "entity_type",
    ("alert.schema.json", ("$defs", "entity", "properties", "role")): "entity_role",
    ("claim.schema.json", ("properties", "claim_type")): "claim_type",
    ("claim.schema.json", ("properties", "status")): "claim_status",
    ("evidence.schema.json", ("properties", "source_type")): "source_type",
    ("evidence.schema.json", ("properties", "trust")): "evidence_trust",
    ("action.schema.json", ("properties", "risk_tier")): "risk_tier",
    ("action.schema.json", ("properties", "status")): "action_status",
    ("action.schema.json", ("$defs", "target", "properties", "type")): "entity_type",
}


def _walk_json_enums(
    node: Any,
    path: tuple[str, ...],
    filename: str,
    out: list[tuple[str, tuple[str, ...], list[str]]],
) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "enum" and isinstance(value, list):
                out.append((filename, path, [str(item) for item in value]))
            else:
                _walk_json_enums(value, path + (str(key),), filename, out)
    elif isinstance(node, list):
        for position, value in enumerate(node):
            _walk_json_enums(value, path + (str(position),), filename, out)


def _parse_schemas() -> dict[str, dict[str, set[str]]]:
    found: dict[str, dict[str, set[str]]] = {}
    for path in sorted(SCHEMA_DIR.glob("*.schema.json")):
        document = json.loads(path.read_text(encoding="utf-8"))
        discovered: list[tuple[str, tuple[str, ...], list[str]]] = []
        _walk_json_enums(document, (), path.name, discovered)
        for filename, json_path, values in discovered:
            enum = JSON_PATHS.get((filename, json_path))
            if enum:
                readable = ".".join(json_path)
                _add(found, enum, f"schema:{filename}#{readable}", values)
    return found


# ---------------------------------------------------------------------------
# SQL family: db/sqlite/*.sql via in-memory SQLite introspection
# ---------------------------------------------------------------------------

# CHECK (... IN (...)), tolerating the "col IS NULL OR col IN (...)" form and
# multi-line value lists.  Group 1 is the constrained column, group 2 the list.
# Regex: CHECK\s*\(\s*(\w+)\s+(?:IS\s+NULL\s+OR\s+)?(?:\w+\s+)?IN\s*\(([^()]*)\)
_SQL_CHECK_IN_RE = re.compile(
    r"CHECK\s*\(\s*(\w+)\s+"
    r"(?:IS\s+NULL\s+OR\s+)?"
    r"(?:\w+\s+)?"
    r"IN\s*\(([^()]*)\)",
    re.IGNORECASE | re.DOTALL,
)
_SQL_STRING_RE = re.compile(r"'([^']*)'")

# (table name, column name) -> logical enum.  Only enum-like CHECK clauses are
# mapped; range/hash/relation constraints are intentionally ignored.
SQL_ENUMS = {
    ("cases", "status"): "case_status",
    ("cases", "severity"): "severity",
    ("cases", "resolution"): "resolution",
    ("entities", "entity_type"): "entity_type",
    ("evidence", "source_type"): "source_type",
    ("evidence", "trust"): "evidence_trust",
    ("claims", "claim_type"): "claim_type",
    ("claims", "status"): "claim_status",
    ("actions", "risk_tier"): "risk_tier",
    ("actions", "status"): "action_status",
}


def _parse_sqlite() -> dict[str, dict[str, set[str]]]:
    found: dict[str, dict[str, set[str]]] = {}
    connection = sqlite3.connect(":memory:")
    try:
        for path in sorted(SQLITE_DIR.glob("*.sql")):
            connection.executescript(path.read_text(encoding="utf-8"))
        rows = connection.execute(
            "SELECT name, sql FROM sqlite_master "
            "WHERE type = 'table' AND sql IS NOT NULL ORDER BY name"
        ).fetchall()
    finally:
        connection.close()

    for table, create_sql in rows:
        for match in _SQL_CHECK_IN_RE.finditer(create_sql):
            column = match.group(1).lower()
            enum = SQL_ENUMS.get((str(table).lower(), column))
            if not enum:
                continue
            values = _SQL_STRING_RE.findall(match.group(2))
            _add(found, enum, f"sql:sqlite#{table}.{column}", values)
    return found


# ---------------------------------------------------------------------------
# Python family: imported module-level constants (read by NAME, never exec)
# ---------------------------------------------------------------------------

PY_CONSTANTS = {
    "severity": [("app_bare.server", "SEVERITIES")],
    "case_status": [("app_bare.server", "CASE_STATUSES")],
    "source_type": [("app_bare.server", "SOURCE_TYPES")],
    "entity_type": [("app_bare.server", "ENTITY_TYPES")],
    "entity_role": [("app_bare.server", "ENTITY_ROLES")],
    "taint": [("app_bare.server", "TAINTS")],
    "resolution": [("app_bare.app", "RESOLUTIONS")],
    "priority": [("app_bare.app", "PRIORITIES")],
    "risk_tier": [("app_bare.app", "RISK_TIERS")],
}


def _parse_python() -> dict[str, dict[str, set[str]]]:
    if str(BASE_DIR) not in sys.path:
        sys.path.insert(0, str(BASE_DIR))

    found: dict[str, dict[str, set[str]]] = {}
    modules: dict[str, Any] = {}
    for enum, constants in PY_CONSTANTS.items():
        for module_name, attribute in constants:
            module = modules.get(module_name)
            if module is None:
                module = importlib.import_module(module_name)
                modules[module_name] = module
            value = getattr(module, attribute)
            if not isinstance(value, (set, frozenset, tuple)):
                raise TypeError(
                    f"{module_name}.{attribute} must be a set/frozenset/tuple, "
                    f"got {type(value).__name__}"
                )
            _add(found, enum, f"py:{module_name}.{attribute}", [str(item) for item in value])
    return found


# ---------------------------------------------------------------------------
# Rego family: only tier parity (L0-L3)
# ---------------------------------------------------------------------------

# Matches risk_tier == "L0" / risk_tier != "L3" in rego source.
_REGO_TIER_RE = re.compile(r"risk_tier\s*(?:==|!=)\s*[\"'](L[0-3])[\"']")


def _parse_rego() -> dict[str, dict[str, set[str]]]:
    found: dict[str, dict[str, set[str]]] = {}
    if REGO_PATH.exists():
        values = _REGO_TIER_RE.findall(REGO_PATH.read_text(encoding="utf-8"))
        _add(found, "risk_tier", "rego:policies/action_authz.rego", values)
    return found


# ---------------------------------------------------------------------------
# comparison / report
# ---------------------------------------------------------------------------

@dataclass
class EnumResult:
    name: str
    sources: dict[str, set[str]]
    rows: list[dict[str, Any]] = field(default_factory=list)
    consistent: bool = True
    mismatches: list[str] = field(default_factory=list)


@dataclass
class Report:
    enums: list[EnumResult] = field(default_factory=list)
    consistent: bool = True

    @property
    def source_count(self) -> int:
        return sum(len(enum.sources) for enum in self.enums)

    @property
    def mismatch_count(self) -> int:
        return sum(len(enum.mismatches) for enum in self.enums)


def _exempt_reason(enum: str, source: str) -> str | None:
    for key, reason in EXCEPTIONS.get(enum, {}).items():
        if key == source or key in source:
            return reason
    return None


def _collect() -> dict[str, dict[str, set[str]]]:
    sources: dict[str, dict[str, set[str]]] = {name: {} for name in ENUM_NAMES}
    for family in (
        _parse_openapi(),
        _parse_schemas(),
        _parse_sqlite(),
        _parse_python(),
        _parse_rego(),
    ):
        for enum, by_source in family.items():
            if enum not in sources:
                continue
            for source, values in by_source.items():
                sources[enum][source] = set(values)
    return sources


def run_check() -> Report:
    """Collect every representation, compare sets, and return a Report."""
    sources = _collect()
    report = Report()

    for name in ENUM_NAMES:
        by_source = sources[name]
        result = EnumResult(name=name, sources=by_source)
        report.enums.append(result)

        active = {
            source: values
            for source, values in by_source.items()
            if _exempt_reason(name, source) is None
        }
        baseline_source: str | None = None
        baseline: set[str] = set()
        if not active:
            result.consistent = False
            result.mismatches.append(f"MISMATCH: {name}: no representations found")
            report.consistent = False
        else:
            baseline_source = next(iter(active))
            baseline = active[baseline_source]
            result.consistent = all(values == baseline for values in active.values())
            if not result.consistent:
                report.consistent = False

        for source, values in by_source.items():
            exempt = _exempt_reason(name, source) is not None
            if exempt:
                status = "exempt"
            elif result.consistent:
                status = "same"
            elif values == baseline:
                status = "same"
            else:
                status = "diff"
            result.rows.append(
                {
                    "source": source,
                    "values": sorted(values),
                    "status": status,
                }
            )

        if not result.consistent and result.mismatches == []:
            for source, values in active.items():
                if values != baseline:
                    result.mismatches.append(
                        f"MISMATCH: {name}: {baseline_source} {sorted(baseline)} "
                        f"!= {source} {sorted(values)}"
                    )

    return report


def report_to_dict(report: Report) -> dict[str, Any]:
    return {
        "consistent": report.consistent,
        "exceptions": {
            enum: dict(entries) for enum, entries in EXCEPTIONS.items()
        },
        "summary": {
            "enum_count": len(report.enums),
            "source_count": report.source_count,
            "mismatch_count": report.mismatch_count,
        },
        "enums": {
            enum.name: {
                "consistent": enum.consistent,
                "sources": enum.rows,
                "mismatches": enum.mismatches,
            }
            for enum in report.enums
        },
    }


def format_table(report: Report) -> str:
    rows: list[tuple[str, str, str, str]] = []
    for enum in report.enums:
        for source_row in enum.rows:
            rows.append(
                (
                    enum.name,
                    source_row["source"],
                    ", ".join(source_row["values"]),
                    source_row["status"],
                )
            )

    header = ("enum", "source", "values", "status")
    widths = [len(column) for column in header]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    def render(row: tuple[str, ...]) -> str:
        return "  ".join(cell.ljust(widths[index]) for index, cell in enumerate(row))

    lines = [render(header), render(tuple("-" * width for width in widths))]
    lines.extend(render(row) for row in rows)

    mismatches = [message for enum in report.enums for message in enum.mismatches]
    if mismatches:
        lines.append("")
        lines.extend(mismatches)

    lines.append("")
    lines.append(
        "SUMMARY: "
        f"{len(report.enums)} enums, {report.source_count} source representations, "
        f"{report.mismatch_count} mismatch(es), "
        f"consistent={'YES' if report.consistent else 'NO'}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Check that enum domains agree across openapi.yaml, schemas/*.json, "
            "db/sqlite/*.sql, Python constants and Rego tier references."
        )
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit a machine-readable JSON report instead of the table",
    )
    args = parser.parse_args(argv)

    report = run_check()
    if args.json:
        print(json.dumps(report_to_dict(report), ensure_ascii=False, indent=2))
    else:
        print(format_table(report))
    return 0 if report.consistent else 1


if __name__ == "__main__":
    raise SystemExit(main())
