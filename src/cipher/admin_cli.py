"""Provision CIPHER users from a trusted local shell without passing passwords as arguments."""

from __future__ import annotations

import argparse
import getpass
import sys

from .config import Settings
from .database import Database
from .errors import Conflict
from .identity import IdentityStore


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="cipher-admin", description="CIPHER local user administration"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    create_user = subparsers.add_parser("create-user", help="Create an investigator account")
    create_user.add_argument("--email", required=True)
    create_user.add_argument("--display-name", required=True)
    create_user.add_argument(
        "--role",
        choices=("ADMIN", "INVESTIGATOR", "REVIEWER", "AUDITOR"),
        default="INVESTIGATOR",
    )
    args = parser.parse_args()

    settings = Settings.from_env()
    if len(settings.audit_hmac_key.encode("utf-8")) < 32:
        print("error: CIPHER_AUDIT_HMAC_KEY must contain at least 32 bytes", file=sys.stderr)
        return 2

    password = getpass.getpass("New account password (12-128 characters): ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        print("error: passwords do not match", file=sys.stderr)
        return 2

    try:
        database = Database(settings.database_path, settings.audit_hmac_key)
        database.initialize()
        user = IdentityStore(database, settings.audit_hmac_key).create_user(
            email=args.email,
            display_name=args.display_name,
            password=password,
            role=args.role,
            actor_label="local-admin-cli",
        )
    except (ValueError, Conflict, OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"Created {user['role']} account {user['email']} (id: {user['id']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
