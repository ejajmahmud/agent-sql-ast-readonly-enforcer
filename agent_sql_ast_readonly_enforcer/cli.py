"""CLI entrypoint for agent-sql-ast-readonly-enforcer."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import SqlPolicy, SqlPolicyError, enforce_readonly_sql


def _demo_queries() -> List[str]:
    return [
        "SELECT id, name FROM orders WHERE status = 'paid' ORDER BY id",
        "WITH d AS (DELETE FROM orders RETURNING id) SELECT * FROM d;",
        "SELECT pg_read_file('/etc/passwd') FROM pg_class;",
    ]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-sql-ast-readonly-enforcer",
        description="Enforce single-statement SELECT/WITH read-only SQL execution and LIMIT caps.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in safe and malicious SQL inspection demos")
    parser.add_argument("--input", type=str, help="Path to .sql file or JSON {'sql': '...'} payload")
    parser.add_argument("--max-limit", type=int, default=500, help="Maximum permitted LIMIT")
    parser.add_argument("--default-limit", type=int, default=100, help="Default injected LIMIT")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    policy = SqlPolicy(max_limit=args.max_limit, default_limit=args.default_limit)

    if args.demo:
        reports = [enforce_readonly_sql(q, policy).to_dict() for q in _demo_queries()]
        if args.json:
            print(json.dumps({"demo": True, "reports": reports}, indent=2))
        else:
            for idx, r in enumerate(reports, start=1):
                print(f"demo[{idx}] allowed={r['allowed']} type={r['statement_type']} violations={len(r['violations'])}")
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        raw = Path(args.input).read_text(encoding="utf-8")
        sql = raw
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and "sql" in parsed:
                sql = str(parsed["sql"])
        except json.JSONDecodeError:
            pass
        report = enforce_readonly_sql(sql, policy)
    except (OSError, SqlPolicyError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"allowed={report.allowed} type={report.statement_type} limit={report.limit_applied}")
        for v in report.violations:
            print(f"VIOLATION: {v}")
    return 0 if report.allowed else 1


if __name__ == "__main__":
    raise SystemExit(main())
