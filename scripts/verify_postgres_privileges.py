#!/usr/bin/env python3
"""Verify the least-privilege PostgreSQL runtime role contract."""

from __future__ import annotations

import argparse
import json
import os

import psycopg

TABLES = {
    "audit_events": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    "runtime_audit_events": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    "runtime_audit_checkpoints": ("SELECT", "INSERT", "UPDATE", "DELETE"),
}
EXPECTED = {
    # INSERT ... ON CONFLICT requires SELECT on the conflict target, while
    # append-only audit data remains protected from UPDATE and DELETE.
    "audit_events": {"SELECT": True, "INSERT": True, "UPDATE": False, "DELETE": False},
    "runtime_audit_events": {"SELECT": True, "INSERT": True, "UPDATE": False, "DELETE": False},
    "runtime_audit_checkpoints": {
        "SELECT": True,
        "INSERT": True,
        "UPDATE": False,
        "DELETE": False,
    },
}


def verify(database_url: str, role: str | None = None) -> dict[str, object]:
    with psycopg.connect(database_url) as connection:
        current_role = role or connection.execute("SELECT current_user").fetchone()[0]
        checks = []
        for table, privileges in TABLES.items():
            for privilege in privileges:
                actual = bool(
                    connection.execute(
                        "SELECT has_table_privilege(%s, %s, %s)",
                        (current_role, table, privilege),
                    ).fetchone()[0]
                )
                expected = EXPECTED[table][privilege]
                checks.append(
                    {
                        "table": table,
                        "privilege": privilege,
                        "expected": expected,
                        "actual": actual,
                        "status": "PASS" if actual == expected else "FAIL",
                    }
                )
    return {
        "format": "ksecproof-postgres-privileges-v1",
        "role": current_role,
        "status": "PASS" if all(item["status"] == "PASS" for item in checks) else "FAIL",
        "checks": checks,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database-url", default=os.getenv("DATABASE_URL"), required=False)
    parser.add_argument("--role")
    args = parser.parse_args()
    if not args.database_url:
        parser.error("--database-url or DATABASE_URL is required")
    result = verify(args.database_url, args.role)
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
