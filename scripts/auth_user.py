#!/usr/bin/env python3
"""Create one Argon2id record for KSECPROOF_AUTH_USERS_JSON."""

from __future__ import annotations

import argparse
import getpass
import json

from ksecproof.auth import password_hash


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("user_id")
    parser.add_argument("--role", action="append", required=True)
    parser.add_argument("--password")
    args = parser.parse_args(argv)
    password = args.password or getpass.getpass("Password: ")
    if not password:
        parser.error("password cannot be empty")
    if any(role not in {"operator", "reviewer", "admin", "auditor"} for role in args.role):
        parser.error("unsupported role")
    print(
        json.dumps(
            {
                args.user_id: {
                    "password_hash": password_hash(password),
                    "roles": sorted(set(args.role)),
                }
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
