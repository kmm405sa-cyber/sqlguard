#!/usr/bin/env python3
"""sqlguard - offline SQL migration danger linter (zero deps, no DB required)."""
from __future__ import annotations

import argparse
import glob
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Tuple

TOKEN_RE = re.compile(
    r"--[^\n]*|/\*[\s\S]*?\*/|'(?:''|[^'])*'",
    re.MULTILINE,
)

# Actions that can follow a comma in ALTER TABLE, so the comma doesn't start another added column.
NEXT_ACTION_RE = re.compile(r"\s*(?:ADD|ALTER|CHANGE|DROP|MODIFY|RENAME)\b", re.I)

RULES: List[Tuple[str, str, re.Pattern[str], str]] = [
    ("CRITICAL", "DROP_OBJECT", re.compile(r"\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b", re.I), "Destructive DROP detected"),
    ("CRITICAL", "TRUNCATE", re.compile(r"\bTRUNCATE\s+(?:TABLE\s+)?[A-Za-z0-9_.\"`\[\]]+", re.I), "TRUNCATE wipes all rows"),
    (
        "CRITICAL",
        "DELETE_NO_WHERE",
        re.compile(
            r"\bDELETE\s+FROM\s+[A-Za-z0-9_.\"`\[\]]+(?=\s*(?:;|$|\b(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|TRUNCATE|BEGIN|COMMIT)\b))",
            re.I,
        ),
        "DELETE without WHERE clause",
    ),
    (
        "CRITICAL",
        "UPDATE_NO_WHERE",
        re.compile(r"\bUPDATE\s+[A-Za-z0-9_.\"`\[\]]+\s+SET\b[^;]*(?:;|$)", re.I),
        "UPDATE statement without WHERE clause",
    ),
    (
        "WARN",
        "NOT_NULL_NO_DEFAULT",
        re.compile(r"\bADD\s+(?:COLUMN\b\s*)?(?=[A-Za-z0-9_\"`\[(])", re.I),
        "ADD COLUMN NOT NULL without DEFAULT may fail on existing rows",
    ),
    (
        "WARN",
        "ALTER_TYPE",
        re.compile(r"\bALTER\s+(?:COLUMN\s+)?[A-Za-z0-9_\"`\[\]]+\s+(?:SET\s+DATA\s+)?TYPE\b", re.I),
        "Column type change may lock table or truncate data",
    ),
    (
        "WARN",
        "DROP_COLUMN",
        re.compile(
            r"\bALTER\s+TABLE\s+[A-Za-z0-9_.\"`\[\]]+\s+DROP\s+(?:COLUMN\s+)?(?!CONSTRAINT\b|INDEX\b|PRIMARY\b|FOREIGN\b)[A-Za-z0-9_\"`\[\]]+",
            re.I,
        ),
        "Dropping column causes irreversible data loss and breaks old code during rollout",
    ),
]


def _mask_preserving_newlines(match: re.Match[str]) -> str:
    """Replace comments or string literals with spaces while preserving line breaks."""
    text = match.group(0)
    if text.startswith("'") and text.endswith("'") and len(text) >= 2:
        inner = re.sub(r"[^\n]", " ", text[1:-1])
        return f"'{inner}'"
    return re.sub(r"[^\n]", " ", text)


def sanitize_sql(sql: str) -> str:
    """Mask SQL comments and string literal bodies while keeping line numbers intact."""
    return TOKEN_RE.sub(_mask_preserving_newlines, sql)


def _added_columns(sql: str, start: int) -> List[str]:
    """Split what follows ADD into column definitions, without their parenthesised parts.

    Covers ``ADD a ...``, lists such as ``ADD a ..., b ...`` and ``ADD COLUMN (a ..., b ...)``.
    """
    base = 1 if sql[start] == "(" else 0
    depth = 0
    columns: List[List[str]] = [[]]
    for pos in range(start, len(sql)):
        ch = sql[pos]
        if ch == ";":
            break
        if ch == "(":
            depth += 1
            columns[-1].append(" ")
        elif ch == ")":
            depth -= 1
            if depth < base:
                break
        elif ch == "," and depth == base:
            if NEXT_ACTION_RE.match(sql, pos + 1):
                break
            columns.append([])
        elif depth == base:
            columns[-1].append(ch)
    return ["".join(column) for column in columns]


def _not_null_without_default(definition: str) -> bool:
    return bool(re.search(r"\bNOT\s+NULL\b", definition, re.I)) and not re.search(r"\bDEFAULT\b", definition, re.I)


def scan_sql(sql: str) -> List[Tuple[str, str, int, str]]:
    """Scan SQL text and return sorted (severity, code, line_no, message) findings."""
    findings: List[Tuple[str, str, int, str]] = []
    cleaned = sanitize_sql(sql)
    for sev, code, pat, msg in RULES:
        for m in pat.finditer(cleaned):
            if code == "UPDATE_NO_WHERE" and re.search(r"\bWHERE\b", m.group(0), re.I):
                continue
            if code == "NOT_NULL_NO_DEFAULT" and not any(
                _not_null_without_default(column) for column in _added_columns(cleaned, m.end())
            ):
                continue
            line_no = cleaned.count("\n", 0, m.start()) + 1
            findings.append((sev, code, line_no, msg))
    findings.sort(key=lambda x: (x[2], x[1]))
    return findings


def resolve_targets(raw_targets: List[str]) -> Tuple[List[Path], List[str]]:
    """Expand files, directories (*.sql), and glob patterns cross-platform."""
    files: List[Path] = []
    seen = set()
    missing: List[str] = []

    for item in raw_targets:
        expanded = glob.glob(item, recursive=True) if glob.has_magic(item) else [item]
        if not expanded:
            missing.append(item)
            continue
        for entry in expanded:
            p = Path(entry)
            if p.is_dir():
                for sql_file in sorted(p.rglob("*.sql")):
                    rp = sql_file.resolve()
                    if rp not in seen:
                        seen.add(rp)
                        files.append(sql_file)
            elif p.is_file():
                rp = p.resolve()
                if rp not in seen:
                    seen.add(rp)
                    files.append(p)
            else:
                missing.append(entry)
    return files, missing


def main(argv: List[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Scan SQL migration files for risky operations.")
    p.add_argument("files", nargs="*", help="SQL file(s), directory, or glob pattern")
    p.add_argument("--stdin", action="store_true", help="Read SQL from stdin")
    p.add_argument("--strict", action="store_true", help="Exit 1 on warnings as well as critical findings")
    p.add_argument("--json", action="store_true", help="Output findings as JSON")
    args = p.parse_args(argv)

    if not args.stdin and not args.files:
        p.print_help()
        return 2

    records: List[Dict[str, object]] = []
    crit = 0
    warn = 0

    if args.stdin:
        sql_text = sys.stdin.read()
        for sev, code, ln, msg in scan_sql(sql_text):
            records.append({"file": "<stdin>", "severity": sev, "code": code, "line": ln, "message": msg})
            if sev == "CRITICAL":
                crit += 1
            else:
                warn += 1
    else:
        targets, missing = resolve_targets(args.files)
        if missing:
            for m in missing:
                print(f"sqlguard: not found: {m}", file=sys.stderr)
            return 2
        for path in targets:
            sql_text = path.read_text(encoding="utf-8", errors="replace")
            for sev, code, ln, msg in scan_sql(sql_text):
                records.append({"file": str(path), "severity": sev, "code": code, "line": ln, "message": msg})
                if sev == "CRITICAL":
                    crit += 1
                else:
                    warn += 1

    if args.json:
        print(json.dumps({"critical": crit, "warnings": warn, "findings": records}, indent=2))
    else:
        for rec in records:
            print(f"[{rec['severity']}] {rec['file']}:{rec['line']} ({rec['code']}): {rec['message']}")
        print(f"sqlguard: {crit} critical, {warn} warning(s)")

    if crit > 0 or (args.strict and warn > 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
