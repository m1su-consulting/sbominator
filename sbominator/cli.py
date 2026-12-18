"""Admin commands: python -m sbominator.cli <command>."""

import argparse
import getpass
import sys

from sqlalchemy import select

from sbominator.db import get_session
from sbominator.models import KeyScope, Role, User
from sbominator.security import MIN_PASSWORD_LENGTH, create_api_key, hash_password


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sbominator")
    sub = ap.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("create-user", help="Create a user")
    u.add_argument("username")
    u.add_argument("--role", choices=[r.value for r in Role], default="reporter")
    u.add_argument("--name", default="")
    u.add_argument("--password", help="Prompted for if omitted")
    k = sub.add_parser("create-api-key", help="Create an API key for CI pipelines")
    k.add_argument("name")
    k.add_argument("--scope", choices=[s.value for s in KeyScope], default="submit",
                   help="submit: send/check SBOMs and read the list; admin: also import decisions")
    v = sub.add_parser("scan-vulns", help="Look up vulnerabilities on OSV.dev (run e.g. nightly from cron)")
    v.add_argument("--all", action="store_true", help="Re-check every version, not only those not checked recently")
    args = ap.parse_args(argv)

    gen = get_session()
    session = next(gen)
    try:
        return _run(args, session)
    finally:
        gen.close()  # closes the session so no transaction is left open


def _run(args, session) -> int:
    if args.cmd == "create-user":
        if session.scalars(select(User).where(User.username == args.username)).first():
            print(f"User {args.username} already exists", file=sys.stderr)
            return 1
        pw = args.password or getpass.getpass("Password: ")
        if len(pw) < MIN_PASSWORD_LENGTH:
            print(f"Password must be at least {MIN_PASSWORD_LENGTH} characters", file=sys.stderr)
            return 1
        session.add(User(username=args.username, display_name=args.name or args.username,
                         password_hash=hash_password(pw), role=Role(args.role)))
        session.commit()
        print(f"Created {args.role} {args.username}")
    elif args.cmd == "scan-vulns":
        from sbominator.services.osv import scan

        stats = scan(session, force=args.all)
        print(f"Checked {stats['checked']} version(s), {stats['vulnerable']} vulnerable, "
              f"{stats['new_vulnerabilities']} new vulnerabilities")
        if stats["error"]:
            print(f"Error: {stats['error']}", file=sys.stderr)
            return 1
    elif args.cmd == "create-api-key":
        _, plain = create_api_key(session, args.name, None, KeyScope(args.scope))
        print(plain)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
