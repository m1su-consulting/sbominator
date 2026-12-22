"""Admin commands: python -m sbominator.cli <command>."""

import argparse
import getpass
import sys

from sqlalchemy import select

from sbominator.db import get_session
from sbominator.models import AuditEvent, KeyScope, Role, User, parse_role, role_list
from sbominator.security import MIN_LENGTH, create_api_key, hash_password

# a plain literal: code scanning treats anything derived from the password settings as secret
TOO_SHORT = "Use at least 12 characters"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sbominator")
    sub = ap.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("create-user", help="Create a user")
    u.add_argument("username")
    u.add_argument("--role", action="append", default=[], metavar="ROLE",
                   help="admin, security, license or read; repeat for several (default read). "
                        "owner and reporter still work until 2.0")
    u.add_argument("--name", default="")
    u.add_argument("--password", help="Prompted for if omitted")
    u.add_argument("--admin", action="store_true",
                   help="Same as --role admin (the first user always gets it)")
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
    y.add_argument("--force", action="store_true",
                   help="Download and import even when the file has not changed since the last sync")
    to_help = ("Nexus raw (hosted) or Artifactory generic repository, e.g. https://nexus.example.com/repository/osv/ "
               "(default: SBOMINATOR_OSV_UPLOAD_URL; credentials: SBOMINATOR_OSV_UPLOAD_USERNAME/_PASSWORD or _TOKEN)")
    m = sub.add_parser("osv-mirror", help="Download the OSV database and upload it to an internal repository "
                                          "(osv-download + osv-upload in one go). Needs no database.")
    m.add_argument("ecosystems", nargs="*", help="e.g. Maven PyPI npm (default: every ecosystem SBOMinator supports)")
    m.add_argument("--to", metavar="URL", help=to_help)
    m.add_argument("--from", dest="source", metavar="URL", help="Download from here instead of the OSV bucket")
    d = sub.add_parser("osv-download", help="Download the OSV database from OSV into a folder. Needs no database.")
    d.add_argument("ecosystems", nargs="*", help="e.g. Maven PyPI npm (default: every ecosystem SBOMinator supports)")
    d.add_argument("--dir", required=True, metavar="DIR", help="Folder to save <Ecosystem>.zip files in")
    d.add_argument("--from", dest="source", metavar="URL", help="Download from here instead of the OSV bucket")
    up = sub.add_parser("osv-upload", help="Upload downloaded OSV zips to an internal repository. Needs no database.")
    up.add_argument("files", nargs="+", help="Zips from osv-download, e.g. osv/Maven.zip osv/npm.zip")
    up.add_argument("--to", metavar="URL", help=to_help)
    args = ap.parse_args(argv)
    if args.cmd in ("osv-mirror", "osv-download", "osv-upload"):
        return _osv_transfer(args)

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
        if len(pw) < MIN_LENGTH:
            print(TOO_SHORT, file=sys.stderr)
            return 1
        try:
            roles = {parse_role(r) for r in args.role} or {Role.read}
        except ValueError as e:
            print(f"Unknown role: {e}", file=sys.stderr)
            return 1
        # without an administrator nobody could add users or group links, so the first one always is
        if args.admin or not session.scalars(select(User).where(User.roles.contains([Role.admin.value]))).first():
            roles.add(Role.admin)
        user = User(username=args.username, display_name=args.name or args.username,
                    password_hash=hash_password(pw), roles=role_list(roles))
        session.add(user)
        session.commit()
        print(f"Created {args.username} ({user.role_names})")
    elif args.cmd == "init":
        from sbominator.services.bootstrap import ensure_root

        if ensure_root(session) == "locked":
            print("Created the root account without a password. Give it one with:\n"
                  "  docker compose exec api python -m sbominator.cli set-password root\n"
                  "or set SBOMINATOR_INITIAL_ROOT_PASSWORD before the first start.")
    elif args.cmd == "set-password":
        user = session.scalars(select(User).where(User.username == args.username)).first()
        if user is None or user.is_sso:
            print(f"No local user {args.username}", file=sys.stderr)
            return 1
        pw = args.password or getpass.getpass("New password: ")
        if len(pw) < MIN_LENGTH:
            print(TOO_SHORT, file=sys.stderr)
            return 1
        user.password_hash = hash_password(pw)
        session.add(AuditEvent(actor_user_id=None, action="password_changed", target_type="user",
                               target_id=user.id, details={"username": user.username, "via": "cli"}))
        session.commit()
        print(f"Done: {args.username} can sign in with the new password")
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
    from pathlib import Path

    from sbominator.config import get_settings
    from sbominator.services import osv_local
    from sbominator.services.osv import scan

    if args.cmd == "osv-sync":
        names = [osv_local.known_ecosystem(e) or e for e in args.ecosystems] or osv_local.ecosystems_in_use(session)
        if not names:
            print("No ecosystems to download: name them or send an SBOM first", file=sys.stderr)
            return 1
        if not args.download_only:
            return _osv_sync(session, names, args)
        target = Path(args.download_only)
        saved = 0
        for eco in names:
            print(f"Downloading {eco} ...", flush=True)
            try:
                osv_local.download(eco, target, base_url=args.url)
                saved += 1
            except Exception as e:  # noqa: BLE001 - report and continue with the others
                print(f"Error downloading {eco}: {e}", file=sys.stderr)
        print(f"Saved {saved} file(s) in {target}")
        return 0 if saved == len(names) else 1
    files = [Path(f) for f in args.files]
    failed = False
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
    if get_settings().osv_source != "local":
        print("Note: set SBOMINATOR_OSV_SOURCE=local to use the imported data", file=sys.stderr)
    elif not getattr(args, "no_rescan", False):
        stats = scan(session, force=True)
        print(f"Re-checked {stats['checked']} version(s), {stats['vulnerable']} vulnerable")
    return 1 if failed else 0


def _osv_sync(session, names: list[str], args) -> int:
    from sbominator.config import get_settings
    from sbominator.services import osv_local
    from sbominator.services.osv import scan

    print(f"Checking {', '.join(names)} for new data ...", flush=True)
    results = osv_local.sync(session, names, force=args.force, base_url=args.url)
    for r in results:
        if r["status"] == "imported":
            print(f"{r['ecosystem']}: imported {r['records']} record(s)")
        elif r["status"] == "unchanged":
            print(f"{r['ecosystem']}: no new data")
        else:
            print(f"Error syncing {r['ecosystem']}: {r['error']}", file=sys.stderr)
    if get_settings().osv_source != "local":
        print("Note: set SBOMINATOR_OSV_SOURCE=local to use the imported data", file=sys.stderr)
    elif any(r["status"] == "imported" for r in results):
        stats = scan(session, force=True)
        print(f"Re-checked {stats['checked']} version(s), {stats['vulnerable']} vulnerable")
    return 1 if any(r["status"] == "error" for r in results) else 0


def _osv_transfer(args) -> int:
    """osv-download, osv-upload and osv-mirror: move OSV zips between OSV, a folder and an internal repository."""
    import tempfile
    from pathlib import Path

    from sbominator.config import get_settings
    from sbominator.services import osv_local

    def say(msg):
        print(msg, flush=True)

    target = getattr(args, "to", None) or get_settings().osv_upload_url
    if args.cmd != "osv-download" and not target:
        print("Where to upload? Pass --to URL or set SBOMINATOR_OSV_UPLOAD_URL "
              "(e.g. https://nexus.example.com/repository/osv/)", file=sys.stderr)
        return 2
    if args.cmd == "osv-upload":
        failed = []
        for f in map(Path, args.files):
            eco = osv_local.ecosystem_of_file(f)
            try:
                url = osv_local.upload(f, eco, target)
                say(f"Uploaded {eco} ({f.stat().st_size // 1024} KiB) to {url}")
            except Exception as e:  # noqa: BLE001 - report and continue with the others
                say(f"Error uploading {f}: {e}")
                failed.append(f)
        print(f"Uploaded {len(args.files) - len(failed)} of {len(args.files)} file(s)")
        return 1 if failed else 0
    names = [osv_local.known_ecosystem(e) or e for e in args.ecosystems] or sorted(set(osv_local.ECOSYSTEMS.values()))
    source = args.source or osv_local.OSV_BUCKET
    if args.cmd == "osv-download":
        files, failed = osv_local.download_all(names, Path(args.dir), source, log_fn=say)
        print(f"Downloaded {len(files)} of {len(names)} ecosystem(s) to {args.dir}")
        return 1 if failed else 0
    with tempfile.TemporaryDirectory() as tmp:
        failed = osv_local.mirror(names, target, Path(tmp), source, log_fn=say)
    print(f"Mirrored {len(names) - len(failed)} of {len(names)} ecosystem(s)")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
