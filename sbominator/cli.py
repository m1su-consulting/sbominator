"""Admin commands: python -m sbominator.cli <command>."""

import argparse
import getpass
import sys

from sqlalchemy import select

from sbominator.db import get_session
from sbominator.models import AuditEvent, KeyScope, Role, User
from sbominator.security import MIN_PASSWORD_LENGTH, create_api_key, hash_password


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sbominator")
    sub = ap.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("create-user", help="Create a user")
    u.add_argument("username")
    u.add_argument("--role", choices=[r.value for r in Role], default="reporter")
    u.add_argument("--name", default="")
    u.add_argument("--password", help="Prompted for if omitted")
    u.add_argument("--admin", action="store_true",
                   help="Administrator: manages users, group links, keys (the first user always is one)")
    sub.add_parser("init", help="Create the root account if there are no users yet (run after migrations)")
    pw = sub.add_parser("set-password", help="Set a local user's password, e.g. to get root back in")
    pw.add_argument("username")
    pw.add_argument("--password", help="Prompted for if omitted")
    sub.add_parser("group-sync", help="Sync SSO users' roles from Keycloak or AD now (the worker does it hourly)")
    k = sub.add_parser("create-api-key", help="Create an API key for CI pipelines")
    k.add_argument("name")
    k.add_argument("--scope", choices=[s.value for s in KeyScope], default="submit",
                   help="submit: send/check SBOMs and read the list; admin: also import decisions")
    v = sub.add_parser("scan-vulns", help="Look up vulnerabilities on OSV.dev (run e.g. nightly from cron)")
    v.add_argument("--all", action="store_true", help="Re-check every version, not only those not checked recently")
    i = sub.add_parser("osv-import", help="Import OSV database zips (offline mode, SBOMINATOR_OSV_SOURCE=local)")
    i.add_argument("files", nargs="+", help="Ecosystem zips from https://osv-vulnerabilities.storage.googleapis.com/"
                                            "<ecosystem>/all.zip")
    i.add_argument("--no-rescan", action="store_true", help="Do not re-check stored versions afterwards")
    y = sub.add_parser("osv-sync", help="Download the OSV database for the ecosystems in use and import it")
    y.add_argument("ecosystems", nargs="*", help="e.g. Maven PyPI npm (default: every ecosystem seen in SBOMs)")
    y.add_argument("--download-only", metavar="DIR",
                   help="Only save the zips in DIR, e.g. to carry them into an airgapped network")
    y.add_argument("--url", help="Download from this mirror instead, e.g. a Nexus raw repository "
                                 "(default: SBOMINATOR_OSV_DOWNLOAD_URL)")
    m = sub.add_parser("osv-mirror", help="Copy the OSV database into an internal mirror such as a Nexus raw "
                                          "(hosted) repository, for `osv-sync` to read. Needs no database.")
    m.add_argument("ecosystems", nargs="*", help="e.g. Maven PyPI npm (default: every ecosystem SBOMinator uses)")
    m.add_argument("--to", required=True, metavar="URL",
                   help="e.g. https://nexus.example.com/repository/osv/ (credentials: SBOMINATOR_OSV_UPLOAD_*)")
    m.add_argument("--from", dest="source", metavar="URL", help="Download from here instead of the OSV bucket")
    args = ap.parse_args(argv)
    if args.cmd == "osv-mirror":
        return _osv_mirror(args)

    gen = get_session()
    session = next(gen)
    try:
        return _run(session, args)
    finally:
        gen.close()  # closes the session so no transaction is left open


def _run(session, args) -> int:
    if args.cmd == "create-user":
        if session.scalars(select(User).where(User.username == args.username)).first():
            print(f"User {args.username} already exists", file=sys.stderr)
            return 1
        pw = args.password or getpass.getpass("Password: ")
        if len(pw) < MIN_PASSWORD_LENGTH:
            print(f"Password must be at least {MIN_PASSWORD_LENGTH} characters", file=sys.stderr)
            return 1
        # without an administrator nobody could add users or group links, so the first one always is
        admin = args.admin or not session.scalars(select(User).where(User.is_admin.is_(True))).first()
        session.add(User(username=args.username, display_name=args.name or args.username,
                         password_hash=hash_password(pw), role=Role(args.role), is_admin=admin))
        session.commit()
        print(f"Created {args.role}{' (administrator)' if admin else ''} {args.username}")
    elif args.cmd == "init":
        from sbominator.services.bootstrap import ensure_root

        generated = ensure_root(session)
        if generated:
            print("=" * 72)
            print("Created the root account. Sign in with:")
            print(f"  username: root\n  password: {generated}")
            print("Change the password under Account after signing in. It is not shown again.")
            print("=" * 72)
    elif args.cmd == "set-password":
        user = session.scalars(select(User).where(User.username == args.username)).first()
        if user is None or user.is_sso:
            print(f"No local user {args.username}", file=sys.stderr)
            return 1
        pw = args.password or getpass.getpass("New password: ")
        if len(pw) < MIN_PASSWORD_LENGTH:
            print(f"Password must be at least {MIN_PASSWORD_LENGTH} characters", file=sys.stderr)
            return 1
        user.password_hash = hash_password(pw)
        session.add(AuditEvent(actor_user_id=None, action="password_changed", target_type="user",
                               target_id=user.id, details={"username": user.username, "via": "cli"}))
        session.commit()
        print(f"Password set for {user.username}")
    elif args.cmd == "group-sync":
        from sbominator.services.groupsync import sync_all

        r = sync_all(session)
        if r["error"]:
            print(f"Group sync failed, nothing changed: {r['error']}", file=sys.stderr)
            return 1
        print(f"Checked {r['checked']} user(s), {r['updated']} updated, {r['blocked']} blocked")
    elif args.cmd == "scan-vulns":
        from sbominator.services.osv import scan

        stats = scan(session, force=args.all)
        print(f"Checked {stats['checked']} version(s), {stats['vulnerable']} vulnerable, "
              f"{stats['new_vulnerabilities']} new vulnerabilities")
        if stats["error"]:
            print(f"Error: {stats['error']}", file=sys.stderr)
            return 1
    elif args.cmd in ("osv-import", "osv-sync"):
        return _osv_local(session, args)
    elif args.cmd == "create-api-key":
        _, plain = create_api_key(session, args.name, None, KeyScope(args.scope))
        print(plain)
    return 0


def _osv_local(session, args) -> int:
    import tempfile
    from pathlib import Path

    from sbominator.config import get_settings
    from sbominator.services import osv_local
    from sbominator.services.osv import scan

    if args.cmd == "osv-import":
        files = [Path(f) for f in args.files]
        tmp = None
    else:
        names = [osv_local.known_ecosystem(e) or e for e in args.ecosystems] or osv_local.ecosystems_in_use(session)
        if not names:
            print("No ecosystems to download: name them or send an SBOM first", file=sys.stderr)
            return 1
        tmp = None if args.download_only else tempfile.TemporaryDirectory()
        target = Path(args.download_only or tmp.name)
        files = []
        for eco in names:
            print(f"Downloading {eco} ...", flush=True)
            try:
                files.append(osv_local.download(eco, target, base_url=args.url))
            except Exception as e:  # noqa: BLE001 - report and continue with the others
                print(f"Error downloading {eco}: {e}", file=sys.stderr)
        if args.download_only:
            print(f"Saved {len(files)} file(s) in {target}")
            return 0 if len(files) == len(names) else 1
    failed = args.cmd == "osv-sync" and len(files) < len(names)
    try:
        for f in files:
            try:
                stats = osv_local.import_zip(session, f)
            except Exception as e:  # noqa: BLE001
                session.rollback()
                print(f"Error importing {f}: {e}", file=sys.stderr)
                failed = True
                continue
            ecos = ", ".join(sorted(stats["ecosystems"])) or "no packages"
            print(f"Imported {stats['records']} record(s) from {f.name} ({ecos})")
    finally:
        if tmp is not None:
            tmp.cleanup()
    if get_settings().osv_source != "local":
        print("Note: set SBOMINATOR_OSV_SOURCE=local to use the imported data", file=sys.stderr)
    elif not getattr(args, "no_rescan", False):
        stats = scan(session, force=True)
        print(f"Re-checked {stats['checked']} version(s), {stats['vulnerable']} vulnerable")
    return 1 if failed else 0


def _osv_mirror(args) -> int:
    import tempfile
    from pathlib import Path

    from sbominator.services import osv_local

    names = [osv_local.known_ecosystem(e) or e for e in args.ecosystems] or sorted(set(osv_local.ECOSYSTEMS.values()))
    with tempfile.TemporaryDirectory() as tmp:
        failed = osv_local.mirror(names, args.to, Path(tmp), args.source or osv_local.OSV_BUCKET,
                                  log_fn=lambda msg: print(msg, flush=True))
    print(f"Mirrored {len(names) - len(failed)} of {len(names)} ecosystem(s)")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
