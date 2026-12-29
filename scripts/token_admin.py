#!/usr/bin/env python3
"""List and revoke RustDesk API user tokens stored in SQLite.

Examples:
  python3 token_admin.py --db /path/to/rustdeskapi.db list
  python3 token_admin.py --db /path/to/rustdeskapi.db revoke 75 76 77 --yes
  python3 token_admin.py --db /path/to/rustdeskapi.db revoke-all --user 2 --yes
"""
import argparse
import os
import sqlite3
import sys
from datetime import datetime, timezone

DEFAULT_DB = os.environ.get(
    "RUSTDESK_API_DB",
    "/www/dk_project/dk_app/rustdesk/rustdesk_PCFt/api/rustdeskapi.db",
)


def fmt_ts(value):
    if not value:
        return "-"
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError, OSError):
        return str(value)


def cmd_list(conn):
    rows = conn.execute(
        "SELECT id, user_id, device_uuid, device_id, expired_at, created_at, updated_at "
        "FROM user_tokens ORDER BY id"
    ).fetchall()
    if not rows:
        print("(no tokens)")
        return
    print("id\tuser_id\tdevice_uuid\tdevice_id\texpires\tcreated")
    for row in rows:
        tid, uid, uuid, did, exp, created, _updated = row
        uuid = (uuid or "")[:12]
        did = did or "-"
        print(f"{tid}\t{uid}\t{uuid or '-'}\t{did}\t{fmt_ts(exp)}\t{created}")


def execute_delete(conn, where_clause, params, yes):
    suffix = f" WHERE {where_clause}" if where_clause else ""
    rows = conn.execute(
        "SELECT id, user_id, device_id FROM user_tokens" + suffix, params
    ).fetchall()
    if not rows:
        print("no matching tokens")
        return 0
    for row in rows:
        print(f"delete token id={row[0]} user_id={row[1]} device_id={row[2] or '-'}")
    if not yes:
        print("dry-run only; add --yes to actually revoke")
        return 0
    cur = conn.execute("DELETE FROM user_tokens" + suffix, params)
    conn.commit()
    print(f"revoked {cur.rowcount} token(s)")
    return cur.rowcount


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", default=DEFAULT_DB, help="path to rustdeskapi.db")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="list tokens without printing token secrets")

    p_revoke = sub.add_parser("revoke", help="revoke specific token id(s)")
    p_revoke.add_argument("ids", nargs="+", type=int)
    p_revoke.add_argument("--yes", action="store_true", help="confirm deletion")

    p_all = sub.add_parser("revoke-all", help="revoke all tokens for a user (or all users)")
    p_all.add_argument("--user", type=int, help="user id; omit to revoke every token")
    p_all.add_argument("--yes", action="store_true", help="confirm deletion")

    args = parser.parse_args()
    if not os.path.exists(args.db):
        print(f"database not found: {args.db}", file=sys.stderr)
        return 2

    conn = sqlite3.connect(args.db)
    try:
        if args.command == "list":
            cmd_list(conn)
        elif args.command == "revoke":
            placeholders = ",".join("?" for _ in args.ids)
            execute_delete(conn, f"id IN ({placeholders})", tuple(args.ids), args.yes)
        elif args.command == "revoke-all":
            if args.user is not None:
                execute_delete(conn, "user_id = ?", (args.user,), args.yes)
            else:
                execute_delete(conn, "", (), args.yes)
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())