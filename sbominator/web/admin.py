"""Administration: users, group links, notifications, API keys and policy import."""

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sbominator.config import get_settings
from sbominator.deps import DB
from sbominator.models import (
    ApiKey,
    GroupLink,
    NotificationRule,
    OsvDownload,
    OsvImport,
    KeyScope,
    Role,
    parse_role,
    role_list,
    User,
)
from sbominator.services import runtime_settings
from sbominator.services.policy import PolicyDocument, import_policy
from sbominator.security import (
    MIN_PASSWORD_LENGTH,
    create_api_key,
    hash_password,
)
from sbominator.web.common import NO_REASON, Admin, CSRF, Security, _audit, back, reason_of, render

router = APIRouter(include_in_schema=False)


# ------------------------------------------------------------------ admin
@router.get("/admin")
def admin(request: Request, session: DB, user: Admin):
    users = session.scalars(select(User).order_by(User.username)).all()
    keys = session.scalars(select(ApiKey).order_by(ApiKey.created_at.desc())).all()
    new_key = request.session.pop("new_key", None)
    osv_imports = session.scalars(select(OsvImport).order_by(OsvImport.ecosystem)).all()
    osv_downloads = {d.ecosystem: d for d in session.scalars(select(OsvDownload))}
    from sbominator.services.groupsync import last_sync
    from sbominator.services.ingest import stats as ingest_stats

    from sbominator.services import notify

    links = session.scalars(select(GroupLink).order_by(func.lower(GroupLink.group_name))).all()
    rules = session.scalars(select(NotificationRule).where(NotificationRule.user_id.is_(None))
                            .order_by(NotificationRule.name)).all()
    personal = session.scalar(select(func.count()).select_from(NotificationRule)
                              .where(NotificationRule.user_id.is_not(None), NotificationRule.enabled.is_(True)))
    verdict = {name: runtime_settings.value(name) for name in runtime_settings.SPECS}
    fixed = {name: runtime_settings.fixed(name) for name in runtime_settings.SPECS}
    return render(request, "admin.html", user, users=users, keys=keys, new_key=new_key, settings=get_settings(),
                  verdict=verdict, fixed=fixed,
                  osv_imports=osv_imports, osv_downloads=osv_downloads, queue=ingest_stats(session), links=links,
                  last_sync=last_sync(session), rules=rules, personal_rules=personal, kinds=notify.KINDS,
                  channels=notify.CHANNELS, digests=notify.DIGESTS, new_secret=request.session.pop("new_secret", None))


def _roles_from_form(names: list[str]) -> list[str] | None:
    """The roles ticked in a form, as stored; None if one is unknown. Nobody ends up with no role at all."""
    try:
        roles = {parse_role(n) for n in names if n}
    except ValueError:
        return None
    return role_list(roles or {Role.read})


@router.post("/admin/verdict", dependencies=[CSRF])
def admin_verdict(
    request: Request, session: DB, user: Admin,
    licence_policy: Annotated[str, Form()] = "", block_on_severity: Annotated[str, Form()] = "",
    block_on_cvss: Annotated[str, Form()] = "",
):
    """The Verdict tab: licence policy and blocking on vulnerabilities, changed without a restart (FR-67)."""
    form = {"licence_policy": licence_policy, "block_on_severity": block_on_severity, "block_on_cvss": block_on_cvss}
    try:
        wanted = {name: runtime_settings.clean(name, raw) for name, raw in form.items()
                  if not runtime_settings.fixed(name)}
    except ValueError as e:
        return back(request, "/admin#verdict", str(e))
    changed = []
    for name, new in wanted.items():
        if new == runtime_settings.value(name):
            continue
        old = runtime_settings.save(session, name, new, user.id)
        _audit(session, user, "setting_changed", "setting", 0, name=name, old=old, new=new)
        changed.append(runtime_settings.SPECS[name].label.lower())
    session.commit()
    runtime_settings.clear_cache()
    msg = f"Saved: {', '.join(changed)}. Applies on every instance within a few seconds." if changed else "Nothing changed"
    return back(request, "/admin#verdict", msg)


@router.post("/admin/users", dependencies=[CSRF])
def admin_create_user(
    request: Request, session: DB, user: Admin,
    username: Annotated[str, Form()], password: Annotated[str, Form()],
    roles: Annotated[list[str] | None, Form()] = None, display_name: Annotated[str, Form()] = "",
):
    username = username.strip()
    wanted = _roles_from_form(roles or [])
    if wanted is None or not username or len(password) < MIN_PASSWORD_LENGTH:
        return back(request, "/admin",
                    f"Username, roles and a password of at least {MIN_PASSWORD_LENGTH} characters are required")
    if session.scalars(select(User).where(User.username == username)).first():
        return back(request, "/admin", f"User {username} already exists")
    u = User(username=username, display_name=display_name or username, password_hash=hash_password(password),
             roles=wanted)
    session.add(u)
    session.flush()
    _audit(session, user, "user_created", "user", u.id, username=username, roles=wanted)
    session.commit()
    return back(request, "/admin", f"Created {username} ({u.role_names})")


@router.post("/admin/users/{user_id}/toggle", dependencies=[CSRF])
def admin_toggle_user(request: Request, session: DB, user: Admin, user_id: int):
    u = session.get(User, user_id)
    if u is None:
        raise HTTPException(404)
    if u.id == user.id:
        return back(request, "/admin", "You cannot deactivate yourself")
    from sbominator.services.bootstrap import is_root

    if is_root(u):
        return back(request, "/admin", "The root account cannot be deactivated (set SBOMINATOR_ROOT_LOGIN=false "
                                       "to lock it out)")
    u.is_active = not u.is_active
    _audit(session, user, "user_" + ("activated" if u.is_active else "deactivated"), "user", u.id, username=u.username)
    session.commit()
    return back(request, "/admin", f"{u.username} {'activated' if u.is_active else 'deactivated'}")


@router.post("/admin/users/{user_id}/reset-sso", dependencies=[CSRF])
def admin_reset_sso(request: Request, session: DB, user: Admin, user_id: int):
    """Forget the account's identity at the SSO provider, so the next sign-in with the same name links to it again
    (the user was recreated in Keycloak or AD and has a new id). History and audit stay with the account."""
    u = session.get(User, user_id)
    if u is None or not u.is_sso:
        raise HTTPException(404)
    if u.id == user.id:
        return back(request, "/admin#users", "You cannot reset your own SSO link")
    u.oidc_subject = None
    _audit(session, user, "sso_link_reset", "user", u.id, username=u.username)
    session.commit()
    return back(request, "/admin#users", f"{u.username} will be linked again at their next single sign-on")


@router.post("/admin/users/{user_id}/roles", dependencies=[CSRF])
def admin_set_roles(request: Request, session: DB, user: Admin, user_id: int,
                    roles: Annotated[list[str] | None, Form()] = None):
    u = session.get(User, user_id)
    if u is None:
        raise HTTPException(404)
    if u.is_sso:
        return back(request, "/admin", f"{u.username} signs in with SSO: their roles follow their groups")
    from sbominator.services.bootstrap import is_root

    if is_root(u):
        return back(request, "/admin", "The root account always has every role")
    wanted = _roles_from_form(roles or [])
    if wanted is None:
        return back(request, "/admin", "Unknown role")
    if u.id == user.id and Role.admin.value not in wanted:
        return back(request, "/admin", "You cannot remove your own admin role")
    if wanted != u.roles:
        _audit(session, user, "role_changed", "user", u.id, username=u.username, before=u.roles, after=wanted)
        u.roles = wanted
        session.commit()
    return back(request, "/admin", f"{u.username}: {u.role_names}")


@router.post("/admin/group-links", dependencies=[CSRF])
def admin_add_group_link(request: Request, session: DB, user: Admin, group_name: Annotated[str, Form()],
                         role: Annotated[str, Form()]):
    from sbominator.services.groupsync import normalise

    group_name = group_name.strip()
    try:
        role = parse_role(role).value
    except ValueError:
        return back(request, "/admin", "Give a group and a role")
    if not group_name or len(group_name) > 500:
        return back(request, "/admin", "Give a group and a role")
    if any(normalise(link.group_name) == normalise(group_name) for link in session.scalars(select(GroupLink))):
        return back(request, "/admin", f"{group_name} is already linked. Remove it first to change its role.")
    link = GroupLink(group_name=group_name, role=role, created_by_id=user.id)
    session.add(link)
    session.flush()
    _audit(session, user, "group_link_added", "group_link", link.id, group=group_name, role=role)
    session.commit()
    return back(request, "/admin", f"Members of {group_name} now get {role}")


@router.post("/admin/group-links/{link_id}/delete", dependencies=[CSRF])
def admin_delete_group_link(request: Request, session: DB, user: Admin, link_id: int):
    link = session.get(GroupLink, link_id)
    if link is None:
        raise HTTPException(404)
    _audit(session, user, "group_link_removed", "group_link", link.id, group=link.group_name, role=link.role)
    session.delete(link)
    session.commit()
    return back(request, "/admin", f"Removed the link for {link.group_name}. Members lose it at the next sync "
                                   "or sign-in.")


@router.post("/admin/ingest/{job_id}/{action}", dependencies=[CSRF])
def admin_failed_job(request: Request, session: DB, user: Admin, job_id: int, action: str):
    """A job that failed every attempt: run it again (after fixing the cause) or drop it."""
    from sbominator.models import IngestJob
    from sbominator.services.ingest import MAX_ATTEMPTS, retry

    job = session.get(IngestJob, job_id)
    if job is None or job.attempts < MAX_ATTEMPTS or action not in ("retry", "delete"):
        raise HTTPException(404)
    _audit(session, user, f"ingest_job_{action}", "ingest_job", job.id, project=job.project_path,
           error=job.last_error[:500])
    if action == "retry":
        retry(job)
        message = f"The SBOM for {job.project_path} will be registered again"
    else:
        session.delete(job)
        message = f"Dropped the SBOM for {job.project_path}"
    session.commit()
    return back(request, "/admin", message)


@router.post("/admin/osv-sync", dependencies=[CSRF])
def admin_osv_sync(request: Request, session: DB, user: Admin):
    from sqlalchemy import text

    from sbominator.services import ingest, osv_local

    s = get_settings()
    if not (s.osv_enabled and s.osv_source == "local"):
        return back(request, "/admin#vulnerabilities", "Only a local OSV database is synced")
    if not osv_local.ecosystems_in_use(session):
        return back(request, "/admin#vulnerabilities", "Nothing to sync yet: no SBOM has been received")
    osv_local.request_sync(session)
    session.execute(text(f"NOTIFY {ingest.CHANNEL}"))  # wake a worker
    session.commit()
    if s.osv_sync_interval_hours <= 0:
        return back(request, "/admin#vulnerabilities", "Marked for sync, but the worker does not sync "
                    "(SBOMINATOR_OSV_SYNC_INTERVAL_HOURS=0): run sbominator osv-sync")
    return back(request, "/admin#vulnerabilities", "A worker checks for new vulnerability data within a minute")


@router.post("/admin/group-sync", dependencies=[CSRF])
def admin_group_sync(request: Request, session: DB, user: Admin):
    from sbominator.services.groupsync import sync_all

    r = sync_all(session)
    if r["error"]:
        return back(request, "/admin", f"Group sync failed, nothing changed: {r['error']}")
    return back(request, "/admin", f"Group sync: {r['checked']} user(s) checked, {r['updated']} updated, "
                                   f"{r['blocked']} blocked")


def _rule_form(kinds: list[str], project_prefix: str, min_severity: str, digest_minutes: str,
               allowed: list[str]) -> tuple[dict | None, str]:
    from sbominator.services import notify
    from sbominator.services.osv import SEVERITIES

    kinds = [k for k in dict.fromkeys(kinds) if k in allowed]
    if not kinds:
        return None, "Pick at least one kind of event"
    sev = min_severity.strip().upper()
    if sev and sev not in SEVERITIES[1:]:
        return None, "Unknown severity"
    try:
        digest = int(digest_minutes or 0)
    except ValueError:
        digest = -1
    if digest not in notify.DIGESTS:
        return None, "Unknown digest interval"
    return {"kinds": kinds, "project_prefix": project_prefix.strip().strip("/")[:500], "min_severity": sev,
            "digest_minutes": digest}, ""


@router.post("/admin/notifications", dependencies=[CSRF])
def admin_add_rule(
    request: Request, session: DB, user: Admin,
    name: Annotated[str, Form()], channel: Annotated[str, Form()], target: Annotated[str, Form()],
    kinds: Annotated[list[str], Form()] = [],  # noqa: B006 - FastAPI copies form defaults
    project_prefix: Annotated[str, Form()] = "", min_severity: Annotated[str, Form()] = "",
    digest_minutes: Annotated[str, Form()] = "0",
):
    import secrets as _secrets

    from sbominator.services import notify

    name, target = name.strip()[:200], target.strip()
    if channel not in notify.CHANNELS or not name or not target:
        return back(request, "/admin", "Give the rule a name, a channel and where to send")
    if channel == "email":
        if not notify._recipients(NotificationRule(target=target)):
            return back(request, "/admin", "Give one or more email addresses, separated by commas")
    elif not target.startswith("https://") and not (get_settings().dev_mode and target.startswith("http://")):
        return back(request, "/admin", "The address must start with https://")
    form, err = _rule_form(kinds, project_prefix, min_severity, digest_minutes, list(notify.KINDS))
    if form is None:
        return back(request, "/admin", err)
    rule = NotificationRule(name=name, channel=channel, target=target, created_by_id=user.id,
                            secret=_secrets.token_urlsafe(32) if channel == "webhook" else "",
                            cursor=notify.latest_event_id(session), **form)
    session.add(rule)
    session.flush()
    _audit(session, user, "notification_rule_added", "notification_rule", rule.id, name=name, channel=channel)
    session.commit()
    if rule.secret:
        request.session["new_secret"] = {"name": name, "secret": rule.secret}
    return back(request, "/admin", f"Notifications \"{name}\" created")


def _admin_rule(session: Session, rule_id: int) -> NotificationRule:
    rule = session.get(NotificationRule, rule_id)
    if rule is None or rule.user_id is not None:
        raise HTTPException(404)
    return rule


@router.post("/admin/notifications/{rule_id}/toggle", dependencies=[CSRF])
def admin_toggle_rule(request: Request, session: DB, user: Admin, rule_id: int):
    from sbominator.services import notify

    rule = _admin_rule(session, rule_id)
    rule.enabled = not rule.enabled
    if rule.enabled:  # start from now, not from everything that happened while it was off
        rule.cursor, rule.failures, rule.next_attempt_at, rule.last_error = notify.latest_event_id(session), 0, None, ""
    _audit(session, user, "notification_rule_" + ("enabled" if rule.enabled else "disabled"), "notification_rule",
           rule.id, name=rule.name)
    session.commit()
    return back(request, "/admin", f"\"{rule.name}\" {'enabled' if rule.enabled else 'paused'}")


@router.post("/admin/notifications/{rule_id}/delete", dependencies=[CSRF])
def admin_delete_rule(request: Request, session: DB, user: Admin, rule_id: int):
    rule = _admin_rule(session, rule_id)
    _audit(session, user, "notification_rule_removed", "notification_rule", rule.id, name=rule.name)
    session.delete(rule)
    session.commit()
    return back(request, "/admin", f"Removed \"{rule.name}\"")


@router.post("/admin/notifications/{rule_id}/test", dependencies=[CSRF])
def admin_test_rule(request: Request, session: DB, user: Admin, rule_id: int):
    from sbominator.services import notify

    rule = _admin_rule(session, rule_id)
    try:
        notify.send_test(rule)
    except notify.DeliveryError as e:
        return back(request, "/admin", f"Test for \"{rule.name}\" failed: {e}")
    return back(request, "/admin", f"Test message sent to \"{rule.name}\"")


@router.post("/admin/keys", dependencies=[CSRF])
def admin_create_key(request: Request, session: DB, user: Admin, name: Annotated[str, Form()],
                     scope: Annotated[str, Form()] = "submit"):
    if not name.strip():
        return back(request, "/admin", "Give the key a name")
    if scope not in ("submit", "admin"):
        raise HTTPException(400, "Unknown scope")
    _, plain = create_api_key(session, name.strip(), user, KeyScope(scope))
    request.session["new_key"] = plain
    return back(request, "/admin")


@router.post("/admin/keys/{key_id}/revoke", dependencies=[CSRF])
def admin_revoke_key(request: Request, session: DB, user: Admin, key_id: int):
    k = session.get(ApiKey, key_id)
    if k is None:
        raise HTTPException(404)
    k.revoked_at = datetime.now(timezone.utc)
    _audit(session, user, "api_key_revoked", "api_key", k.id, name=k.name)
    session.commit()
    return back(request, "/admin", f"Revoked {k.name}")


@router.post("/admin/policy", dependencies=[CSRF])
async def admin_import_policy(
    request: Request, session: DB, user: Security,
    file: Annotated[UploadFile, File()], dry_run: Annotated[str, Form()] = "", note: Annotated[str, Form()] = "",
):
    if (reason := reason_of(note)) is None:
        return back(request, "/admin#decisions", NO_REASON)
    raw = await file.read(20 * 1024 * 1024 + 1)
    if len(raw) > 20 * 1024 * 1024:
        return back(request, "/admin", "File too large (max 20 MB)")
    try:
        doc = PolicyDocument.model_validate_json(raw)
    except ValidationError as e:
        first = e.errors()[0]
        where = ".".join(str(x) for x in first.get("loc", ()))
        return back(request, "/admin", f"Import failed: {where}: {first.get('msg')}")
    r = import_policy(session, doc, actor=user, reason=reason, dry_run=dry_run == "1", source="admin upload")
    prefix = "Dry run, nothing saved: would have" if r["dry_run"] else "Imported:"
    return back(request, "/admin", f"{prefix} created {r['created']}, updated {r['updated']}, "
                                   f"unchanged {r['unchanged']}, {r['version_rules']} version rule(s)")
