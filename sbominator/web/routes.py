from dataclasses import dataclass, field
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated
from urllib.parse import unquote, urlencode

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session, selectinload

from sbominator import __version__
from sbominator.config import get_settings
from sbominator.deps import DB, admin_user, current_user, current_user_optional, owner_user
from sbominator.models import (
    UNVERIFIED,
    ApiKey,
    AuditEvent,
    GroupLink,
    NotificationRule,
    NamespaceRule,
    OsvImport,
    RangeRule,
    KeyScope,
    Origin,
    Package,
    PackageVersion,
    Project,
    ProjectDependency,
    Role,
    SbomSubmission,
    Status,
    User,
)
from sbominator.services import namespaces as ns
from sbominator.services.namespaces import new_clause
from sbominator.services.policy import PolicyDocument, import_policy
from sbominator.services.ranges import RangeError
from sbominator.services.ranges import validate as validate_range
from sbominator.security import (
    MIN_PASSWORD_LENGTH,
    authenticate_user,
    create_api_key,
    hash_password,
    start_session,
    verify_password,
)
from sbominator.throttle import LoginThrottle

router = APIRouter(include_in_schema=False)
templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
PAGE_SIZE = 50
_settings = get_settings()
login_throttle = LoginThrottle(_settings.login_max_failures, _settings.login_window_seconds)

CurrentUser = Annotated[User, Depends(current_user)]
Owner = Annotated[User, Depends(owner_user)]
Admin = Annotated[User, Depends(admin_user)]


def _ago(dt: datetime | None) -> str:
    if dt is None:
        return "never"
    s = int((datetime.now(timezone.utc) - dt).total_seconds())
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= n:
            return f"{s // n}{unit} ago"
    return "just now"


templates.env.filters["ago"] = _ago
templates.env.globals["version"] = __version__
templates.env.filters["purl"] = lambda k: unquote(k or "")
templates.env.filters["purl_type"] = lambda p: (p or "").removeprefix("pkg:").split("/", 1)[0]
templates.env.filters["purl_name"] = lambda p: unquote((p or "").removeprefix("pkg:").split("/", 1)[-1])
templates.env.filters["dt"] = lambda d: d.strftime("%Y-%m-%d %H:%M") if d else ""


def _csrf(request: Request) -> str:
    tok = request.session.get("csrf")
    if not tok:
        tok = request.session["csrf"] = secrets.token_urlsafe(24)
    return tok


def check_csrf(request: Request, csrf: Annotated[str, Form()] = "") -> None:
    if not csrf or not secrets.compare_digest(csrf, request.session.get("csrf", "")):
        raise HTTPException(400, "Invalid form token, reload the page and try again")


CSRF = Depends(check_csrf)


def render(request: Request, name: str, user: User | None, **ctx) -> HTMLResponse:
    flash = request.session.pop("flash", None)
    return templates.TemplateResponse(
        request, name, {"user": user, "csrf": _csrf(request), "flash": flash, "Role": Role, **ctx}
    )


def back(request: Request, url: str, msg: str | None = None, default: str = "/") -> RedirectResponse:
    """Redirect to a path on this site (anything else goes to `default`) and show `msg` there."""
    if msg:
        request.session["flash"] = msg
    return RedirectResponse(_safe_next(url, default), status_code=303)


def _audit(session: Session, user: User, action: str, ttype: str, tid: int, **details) -> None:
    session.add(AuditEvent(actor_user_id=user.id, action=action, target_type=ttype, target_id=tid, details=details))


def _qs(params: dict, **override) -> str:
    merged = {k: v for k, v in {**params, **override}.items() if v not in (None, "", False)}
    return "?" + urlencode(merged) if merged else ""


# ------------------------------------------------------------------ auth
def _safe_next(next: str | None, default: str = "/") -> str:
    """Only paths on this site: not //host, and not /\\host, which browsers also read as another host."""
    if not next or not next.startswith("/") or next.startswith("//") or "\\" in next or not next.isprintable():
        return default
    # rebuilt behind a fixed "/" so the result can only ever be a path here (and code scanning can see that)
    return "/" + next[1:]


def _login_page(request: Request, next: str, error: str | None, status: int = 200) -> HTMLResponse:
    s = get_settings()
    resp = render(request, "login.html", None, next=next, error=error, oidc=s.oidc_enabled,
                  oidc_label=s.oidc_button_label, local_login=s.local_login,
                  root_only=not s.local_login and s.root_login,
                  show_root=request.query_params.get("root") == "1" or (error is not None and not s.local_login))
    resp.status_code = status
    return resp


@router.get("/login")
def login_form(request: Request, user: Annotated[User | None, Depends(current_user_optional)], next: str = "/"):
    if user:
        return RedirectResponse("/", status_code=303)
    return _login_page(request, next, None)


@router.get("/login/oidc")
def oidc_start(request: Request, next: str = "/"):
    from sbominator.services import oidc

    s = get_settings()
    if not s.oidc_enabled:
        raise HTTPException(404)
    redirect_uri = s.oidc_redirect_uri or str(request.url_for("oidc_callback"))
    try:
        url, pending = oidc.start(redirect_uri)
    except oidc.OidcError as e:
        return _login_page(request, next, str(e), 502)
    request.session["oidc"] = {**pending, "next": _safe_next(next)}
    return RedirectResponse(url, status_code=303)


@router.get("/login/oidc/callback", name="oidc_callback")
def oidc_callback(request: Request, session: DB, code: str = "", state: str = "", error: str = "",
                  error_description: str = ""):
    from sbominator.services import oidc

    if not get_settings().oidc_enabled:
        raise HTTPException(404)
    pending = request.session.pop("oidc", None)
    next = (pending or {}).get("next", "/")
    if error:
        return _login_page(request, next, f"Sign-in was cancelled or refused: {error_description or error}"[:300], 400)
    try:
        claims = oidc.finish(pending, state, code)
        user = oidc.login(session, oidc.identity(claims))
    except oidc.OidcError as e:
        session.rollback()
        return _login_page(request, next, str(e), 403)
    start_session(request.session, user)
    return RedirectResponse(_safe_next(next), status_code=303)


@router.post("/login")
def login(
    request: Request, session: DB,
    username: Annotated[str, Form()], password: Annotated[str, Form()], next: Annotated[str, Form()] = "/",
):
    from sbominator.services.bootstrap import ROOT

    s = get_settings()
    username = username.strip()
    if not s.local_login and not (s.root_login and username == ROOT):
        return _login_page(request, next, "Sign in with SSO.", 403)
    keys = (f"user:{username.lower()}", f"ip:{request.client.host if request.client else '?'}")
    if login_throttle.blocked(*keys):
        return _login_page(request, next, "Too many failed attempts. Wait a while and try again.", 429)
    user = authenticate_user(session, username, password)
    if user is None:
        login_throttle.fail(*keys)
        return _login_page(request, next, "Wrong username or password")
    login_throttle.reset(keys[0])
    user.last_login_at = datetime.now(timezone.utc)
    session.commit()
    start_session(request.session, user)
    return RedirectResponse(_safe_next(next), status_code=303)


@router.get("/account")
def account(request: Request, session: DB, user: CurrentUser):
    from sbominator.services import notify
    from sbominator.services.osv import SEVERITIES

    mine = session.scalars(select(NotificationRule).where(NotificationRule.user_id == user.id)).first()
    return render(request, "account.html", user, mine=mine, kinds={k: notify.KINDS[k] for k in notify.OWNER_KINDS},
                  digests=notify.DIGESTS, severities=SEVERITIES[1:], settings=get_settings())


@router.post("/account/notifications", dependencies=[CSRF])
def account_notifications(
    request: Request, session: DB, user: CurrentUser,
    kinds: Annotated[list[str], Form()] = [],  # noqa: B006 - FastAPI copies form defaults
    project_prefix: Annotated[str, Form()] = "", min_severity: Annotated[str, Form()] = "",
    digest_minutes: Annotated[str, Form()] = "0", email: Annotated[str, Form()] = "", enabled: Annotated[str, Form()] = "",
):
    from sbominator.services import notify

    if user.role != Role.owner:
        return back(request, "/account", "Notifications are for owners")
    mine = session.scalars(select(NotificationRule).where(NotificationRule.user_id == user.id)).first()
    if enabled != "1":
        if mine:
            mine.enabled = False
            session.commit()
        return back(request, "/account", "Email notifications turned off")
    if not user.is_sso:  # SSO users get their address from the identity provider
        email = email.strip()
        if "@" not in email or len(email) > 320 or any(c in email for c in " ,;<>\r\n"):
            return back(request, "/account", "Give a valid email address")
        user.email = email
    if not user.email:
        return back(request, "/account", "Your account has no email address at the identity provider")
    form, err = _rule_form(kinds, project_prefix, min_severity, digest_minutes, notify.OWNER_KINDS)
    if form is None:
        return back(request, "/account", err)
    if mine is None:
        mine = NotificationRule(name=f"{user.username} (email)", channel="email", user_id=user.id,
                                created_by_id=user.id, cursor=notify.latest_event_id(session))
        session.add(mine)
    elif not mine.enabled:
        mine.cursor = notify.latest_event_id(session)
    for k, v in form.items():
        setattr(mine, k, v)
    mine.enabled, mine.failures, mine.next_attempt_at, mine.last_error = True, 0, None, ""
    session.commit()
    if not get_settings().smtp_host:
        return back(request, "/account", "Saved, but email is not set up on this server yet (ask an administrator)")
    return back(request, "/account", "Email notifications saved")


@router.post("/account/password", dependencies=[CSRF])
def account_password(
    request: Request, session: DB, user: CurrentUser,
    current: Annotated[str, Form()], new: Annotated[str, Form()], repeat: Annotated[str, Form()],
):
    if user.is_sso:
        return back(request, "/account", "You sign in with SSO: change your password there")
    if not verify_password(current, user.password_hash):
        return back(request, "/account", "The current password is wrong")
    if new != repeat:
        return back(request, "/account", "The new passwords do not match")
    if len(new) < MIN_PASSWORD_LENGTH:
        return back(request, "/account", f"Use at least {MIN_PASSWORD_LENGTH} characters")
    user.password_hash = hash_password(new)
    _audit(session, user, "password_changed", "user", user.id, username=user.username)
    session.commit()
    start_session(request.session, user)  # other sessions of this user end; this one goes on
    return back(request, "/account", "Password changed")


@router.post("/logout", dependencies=[CSRF])
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# ------------------------------------------------------------------ dashboard
@router.get("/")
def dashboard(request: Request, session: DB, user: CurrentUser):
    new_count = session.scalar(select(func.count()).select_from(Package).where(new_clause(session)))
    # blocked by their own decision, or undecided and under a blocking namespace rule (the most specific one wins)
    rules = {t: ns.rules_for(session, t) for t in session.scalars(select(Package.purl_type).distinct())}
    blocked_pkgs = sum(ns.effective(p, rules.get(p.purl_type, []))[0] == Status.blocked
                       for p in session.scalars(select(Package)))
    total_pkgs = session.scalar(select(func.count()).select_from(Package))
    project_count = session.scalar(select(func.count()).select_from(Project))
    stats = _live_project_stats(session)
    failing_ids = sorted((pid for pid, st in stats.items() if st["blocked"]), key=lambda pid: -stats[pid]["blocked"])[:10]
    projects_by_id = {p.id: p for p in session.scalars(select(Project).where(Project.id.in_(failing_ids or [-1])))}
    failing = [(projects_by_id[pid], stats[pid]["blocked"]) for pid in failing_ids]
    recent = session.scalars(
        select(SbomSubmission).options(selectinload(SbomSubmission.project))
        .order_by(SbomSubmission.received_at.desc()).limit(10)
    ).all()
    newest = session.scalars(
        select(Package).where(new_clause(session)).order_by(Package.first_seen_at.desc()).limit(8)
    ).all()
    usage = _current_usage()
    vulnerable = session.execute(
        select(PackageVersion, func.count(func.distinct(usage.c.project_id)))
        .join(usage, usage.c.version_id == PackageVersion.id)
        .where(PackageVersion.vulnerabilities.any())
        .options(selectinload(PackageVersion.package), selectinload(PackageVersion.vulnerabilities))
        .group_by(PackageVersion.id)
    ).all()
    vulnerable.sort(key=lambda r: (-r[0].worst_vulnerability.severity_rank, -r[1]))
    return render(request, "dashboard.html", user, vulnerable=vulnerable[:10], vulnerable_count=len(vulnerable),
                  new_count=new_count, blocked_pkgs=blocked_pkgs,
                  total_pkgs=total_pkgs, project_count=project_count, failing=failing, recent=recent,
                  newest=newest)


# ------------------------------------------------------------------ packages
def _current_usage(project: Project | None = None):
    """Rows of (version_id, project_id) that are in each project's latest SBOM."""
    q = (
        select(ProjectDependency.version_id, ProjectDependency.project_id)
        .join(Project, and_(Project.id == ProjectDependency.project_id,
                            Project.last_submission_id == ProjectDependency.last_submission_id))
    )
    if project is not None:
        q = q.where(ProjectDependency.project_id == project.id)
    return q.subquery()


def _live_project_stats(session: Session, project_ids: list[int] | None = None) -> dict[int, dict]:
    """Counts per project based on the current list, not on the snapshot taken when the SBOM arrived.

    Evaluated in Python because range rules need ecosystem-aware version comparison.
    """
    usage = _current_usage()
    stmt = (
        select(usage.c.project_id, PackageVersion)
        .join(PackageVersion, PackageVersion.id == usage.c.version_id)
        .options(selectinload(PackageVersion.package).selectinload(Package.range_rules))
    )
    if project_ids is not None:
        stmt = stmt.where(usage.c.project_id.in_(project_ids or [-1]))
    stats: dict[int, dict] = {}
    for pid, ver in session.execute(stmt):
        st = stats.setdefault(pid, {"total": 0, "blocked": 0, "new": 0})
        st["total"] += 1
        st["blocked"] += ver.effective_status == Status.blocked
        st["new"] += ver.package.is_new
    return stats


PACKAGE_LIMIT = 2000  # rows shown on the Dependencies page; narrow the filter to see the rest


@dataclass
class PackageGroup:
    """The packages of one namespace (a maven groupId, an npm scope, ...), shown as one foldable row."""
    type: str
    namespace: str
    rows: list = field(default_factory=list)
    rule: NamespaceRule | None = None

    @property
    def key(self) -> str:
        return f"{self.type}:{self.namespace}"

    @property
    def new(self) -> int:
        return sum(1 for r in self.rows if r.new)

    @property
    def blocked(self) -> int:
        return sum(1 for r in self.rows if r.status == Status.blocked)


@dataclass
class PackageRow:
    pkg: Package
    projects: int
    status: str  # allowed, blocked or unverified
    rule: NamespaceRule | None  # the namespace rule that decides the status, if any
    new: bool


@router.get("/packages")
def packages(
    request: Request, session: DB, user: CurrentUser,
    q: str = "", type: str = "", status: str = "", origin: str = "", new: str = "", project: str = "",
):
    params = dict(q=q, type=type, status=status, origin=origin, new=new, project=project)
    usage = _current_usage()
    usage_count = (
        select(PackageVersion.package_id, func.count(func.distinct(usage.c.project_id)).label("n"))
        .join(usage, usage.c.version_id == PackageVersion.id).group_by(PackageVersion.package_id).subquery()
    )
    stmt = select(Package, func.coalesce(usage_count.c.n, 0)).outerjoin(usage_count, usage_count.c.package_id == Package.id)
    if q:
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(Package.key).like(like), func.lower(Package.note).like(like),
                              func.lower(func.replace(Package.key, "%40", "@")).like(like)))
    if type:
        stmt = stmt.where(Package.purl_type == type)
    if origin in ("internal", "third_party"):
        stmt = stmt.where(Package.origin == Origin(origin))
    if new == "1":
        stmt = stmt.where(new_clause(session))
    if project:
        like = f"{project.strip().strip('/')}%"
        in_project = (
            select(PackageVersion.package_id)
            .join(ProjectDependency, ProjectDependency.version_id == PackageVersion.id)
            .join(Project, and_(Project.id == ProjectDependency.project_id,
                                Project.last_submission_id == ProjectDependency.last_submission_id))
            .where(Project.path.like(like))
        )
        stmt = stmt.where(Package.id.in_(in_project))
    rules = {t: ns.rules_for(session, t) for t in session.scalars(select(Package.purl_type).distinct())}
    rows: list[PackageRow] = []
    for pkg, n in session.execute(stmt.order_by(Package.purl_type, Package.namespace, Package.name)):
        st, rule = ns.effective(pkg, rules.get(pkg.purl_type, []))
        new = pkg.reviewed_at is None and rule is None
        shown = UNVERIFIED if new else st.value
        if status in ("allowed", "blocked", UNVERIFIED) and shown != status:  # the status that applies, rules included
            continue
        rows.append(PackageRow(pkg, n, shown, rule, new))
    total = len(rows)
    rows = rows[:PACKAGE_LIMIT]
    groups: list[PackageGroup] = []
    for r in rows:
        nsp = unquote(r.pkg.namespace or "")
        if not groups or (groups[-1].type, groups[-1].namespace) != (r.pkg.purl_type, nsp):
            prefix_rule = next((x for x in rules.get(r.pkg.purl_type, []) if nsp and x.prefix == nsp), None)
            groups.append(PackageGroup(r.pkg.purl_type, nsp, rule=prefix_rule))
        groups[-1].rows.append(r)
    filtering = any(params.values())
    types = list(session.scalars(select(Package.purl_type).distinct().order_by(Package.purl_type)))
    template = "_packages_results.html" if request.headers.get("x-partial") else "packages.html"
    return render(request, template, user, groups=groups, total=total, shown=len(rows), limit=PACKAGE_LIMIT,
                  params=params, qs=_qs, types=types, expanded=filtering)


def _set_package_status(session: Session, user: User, pkg: Package, status: Status, note: str | None) -> None:
    before = {"status": pkg.status.value, "reviewed": pkg.reviewed_at is not None}
    pkg.status = status
    pkg.reviewed_at = datetime.now(timezone.utc)
    pkg.reviewed_by_id = user.id
    if note is not None:
        pkg.note = note
    _audit(session, user, "package_" + status.value, "package", pkg.id, key=pkg.key, before=before,
           note=pkg.note)


@router.post("/packages/review", dependencies=[CSRF])
def bulk_review(
    request: Request, session: DB, user: Owner,
    action: Annotated[str, Form()], ids: Annotated[list[int] | None, Form()] = None, note: Annotated[str, Form()] = "",
    return_to: Annotated[str, Form()] = "/packages",
):
    if action not in ("allowed", "blocked"):
        raise HTTPException(400, "Unknown action")
    if not ids:
        return back(request, return_to, "Nothing selected", default="/packages")
    pkgs = session.scalars(select(Package).where(Package.id.in_(ids))).all()
    for p in pkgs:
        _set_package_status(session, user, p, Status(action), note or None)
    session.commit()
    verb = "Approved" if action == "allowed" else "Blocked"
    return back(request, return_to, f"{verb} {len(pkgs)} package(s)", default="/packages")


@router.get("/packages/{package_id}")
def package_detail(request: Request, session: DB, user: CurrentUser, package_id: int):
    pkg = session.get(Package, package_id, options=[selectinload(Package.versions).selectinload(PackageVersion.vulnerabilities),
                                                    selectinload(Package.reviewed_by),
                                                    selectinload(Package.range_rules)])
    if pkg is None:
        raise HTTPException(404)
    usage = _current_usage()
    projects = session.execute(
        select(Project, PackageVersion.version)
        .join(usage, usage.c.project_id == Project.id)
        .join(PackageVersion, PackageVersion.id == usage.c.version_id)
        .where(PackageVersion.package_id == pkg.id)
        .order_by(Project.path)
    ).all()
    version_ids = [v.id for v in pkg.versions]
    history = session.scalars(
        select(AuditEvent).options(selectinload(AuditEvent.actor))
        .where(or_(and_(AuditEvent.target_type.in_(["package", "range"]), AuditEvent.target_id == pkg.id),
                   and_(AuditEvent.target_type == "version", AuditEvent.target_id.in_(version_ids or [-1]))))
        .order_by(AuditEvent.at.desc()).limit(50)
    ).all()
    versions = sorted(pkg.versions, key=lambda v: v.first_seen_at, reverse=True)
    ns_rule = ns.most_specific(ns.rules_for(session, pkg.purl_type), pkg)
    return render(request, "package.html", user, pkg=pkg, versions=versions, projects=projects, history=history,
                  ns_rule=ns_rule, tree_path=ns.split(pkg.purl_type, pkg.namespace.replace("%40", "@")))


@router.post("/packages/{package_id}", dependencies=[CSRF])
def package_update(
    request: Request, session: DB, user: Owner, package_id: int,
    action: Annotated[str, Form()], note: Annotated[str, Form()] = "", origin: Annotated[str, Form()] = "",
):
    pkg = session.get(Package, package_id)
    if pkg is None:
        raise HTTPException(404)
    if action in ("allowed", "blocked"):
        _set_package_status(session, user, pkg, Status(action), note)
        msg = "Approved" if action == "allowed" else "Blocked"
    elif action == "origin" and origin in ("internal", "third_party"):
        _audit(session, user, "package_origin", "package", pkg.id, key=pkg.key, before=pkg.origin.value, after=origin)
        pkg.origin = Origin(origin)
        msg = "Origin updated"
    else:
        raise HTTPException(400, "Unknown action")
    session.commit()
    return back(request, f"/packages/{pkg.id}", msg)


@router.post("/packages/{package_id}/ranges", dependencies=[CSRF])
def range_add(
    request: Request, session: DB, user: Owner, package_id: int,
    spec: Annotated[str, Form()], status: Annotated[str, Form()], note: Annotated[str, Form()] = "",
):
    pkg = session.get(Package, package_id, options=[selectinload(Package.range_rules)])
    if pkg is None:
        raise HTTPException(404)
    if status not in ("allowed", "blocked"):
        raise HTTPException(400, "Unknown status")
    try:
        norm = validate_range(pkg.purl_type, spec)
    except RangeError as e:
        return back(request, f"/packages/{pkg.id}", str(e))
    if any(r.spec == norm and r.status.value == status for r in pkg.range_rules):
        return back(request, f"/packages/{pkg.id}", "That rule already exists")
    pkg.range_rules.append(RangeRule(spec=norm, status=Status(status), note=note, created_by_id=user.id))
    _audit(session, user, f"range_{status}", "range", pkg.id, key=pkg.key, range=norm, note=note)
    session.commit()
    return back(request, f"/packages/{pkg.id}", f"Range {norm}: {status}")


@router.post("/ranges/{rule_id}/delete", dependencies=[CSRF])
def range_delete(request: Request, session: DB, user: Owner, rule_id: int, return_to: str = ""):
    rule = session.get(RangeRule, rule_id)
    if rule is None:
        raise HTTPException(404)
    pid = rule.package_id
    _audit(session, user, "range_removed", "range", pid, range=rule.spec, status=rule.status.value)
    session.delete(rule)
    session.commit()
    return back(request, "/rules" if return_to == "/rules" else f"/packages/{pid}", f"Removed range {rule.spec}")


@router.post("/versions/{version_id}", dependencies=[CSRF])
def version_update(
    request: Request, session: DB, user: Owner, version_id: int,
    override: Annotated[str, Form()], note: Annotated[str, Form()] = "",
):
    ver = session.get(PackageVersion, version_id)
    if ver is None:
        raise HTTPException(404)
    if override not in ("inherit", "allowed", "blocked"):
        raise HTTPException(400, "Unknown override")
    before = ver.status_override.value if ver.status_override else "inherit"
    ver.status_override = None if override == "inherit" else Status(override)
    ver.note = note
    ver.reviewed_at = datetime.now(timezone.utc)
    ver.reviewed_by_id = user.id
    _audit(session, user, "version_" + override, "version", ver.id, purl=ver.purl, before=before, note=note)
    session.commit()
    return back(request, f"/packages/{ver.package_id}", f"Version {ver.version or '(none)'}: {override}")


# ------------------------------------------------------------------ projects
@router.get("/projects")
def projects(request: Request, session: DB, user: CurrentUser, q: str = "", only: str = ""):
    stmt = select(Project).options(selectinload(Project.last_submission)).order_by(Project.path)
    if q:
        stmt = stmt.where(func.lower(Project.path).like(f"%{q.lower()}%"))
    rows = session.scalars(stmt).all()
    stats = _live_project_stats(session, [p.id for p in rows])
    empty = {"total": 0, "blocked": 0, "new": 0}
    rows = [(p, stats.get(p.id, empty)) for p in rows]
    if only in ("blocked", "new"):
        rows = [(p, st) for p, st in rows if st[only]]
    return render(request, "projects.html", user, projects=rows, q=q, only=only)


@router.get("/projects/{project_id}")
def project_detail(
    request: Request, session: DB, user: CurrentUser, project_id: int, status: str = "", new: str = "", q: str = "",
    vulnerable: str = "",
):
    project = session.get(Project, project_id, options=[selectinload(Project.last_submission)])
    if project is None:
        raise HTTPException(404)
    usage = _current_usage(project)
    stmt = (
        select(PackageVersion).join(usage, usage.c.version_id == PackageVersion.id)
        .join(Package, Package.id == PackageVersion.package_id)
        .options(selectinload(PackageVersion.package).selectinload(Package.range_rules),
                 selectinload(PackageVersion.vulnerabilities))
        .order_by(new_clause(session).desc(), Package.key, PackageVersion.version)
    )
    if new == "1":
        stmt = stmt.where(new_clause(session))
    if q:
        stmt = stmt.where(func.lower(Package.key).like(f"%{q.lower()}%"))
    deps = session.scalars(stmt).all()
    if status in ("allowed", "blocked", UNVERIFIED):
        deps = [d for d in deps if d.shown_status == status]
    if vulnerable == "1":
        deps = [d for d in deps if d.vulnerabilities]
    submissions = session.scalars(
        select(SbomSubmission).where(SbomSubmission.project_id == project.id)
        .order_by(SbomSubmission.received_at.desc()).limit(20)
    ).all()
    stats = _live_project_stats(session, [project.id]).get(project.id, {"total": 0, "blocked": 0, "new": 0})
    return render(request, "project.html", user, project=project, deps=deps, submissions=submissions, stats=stats,
                  status=status, new=new, q=q, vulnerable=vulnerable)


@router.get("/projects/{project_id}/submissions/{submission_id}")
def submission_detail(request: Request, session: DB, user: CurrentUser, project_id: int, submission_id: int,
                      status: str = ""):
    from sbominator.services import history

    sub = session.get(SbomSubmission, submission_id, options=[selectinload(SbomSubmission.project)])
    if sub is None or sub.project_id != project_id:
        raise HTTPException(404)
    deps = history.snapshot(session, sub)
    changes = history.changes(session, sub, deps)
    shown = [d for d in deps if d.status == status] if status in ("allowed", "blocked", UNVERIFIED) else deps
    return render(request, "submission.html", user, sub=sub, project=sub.project, deps=shown, total=len(deps),
                  changes=changes, status=status)


# ------------------------------------------------------------------ audit
@router.get("/audit")
def audit(request: Request, session: DB, user: CurrentUser, page: int = 1):
    page = max(page, 1)
    events = session.scalars(
        select(AuditEvent).options(selectinload(AuditEvent.actor)).order_by(AuditEvent.at.desc())
        .offset((page - 1) * PAGE_SIZE).limit(PAGE_SIZE + 1)
    ).all()
    return render(request, "audit.html", user, events=events[:PAGE_SIZE], page=page,
                  has_more=len(events) > PAGE_SIZE)


# ------------------------------------------------------------------ admin
@router.get("/admin")
def admin(request: Request, session: DB, user: Admin):
    users = session.scalars(select(User).order_by(User.username)).all()
    keys = session.scalars(select(ApiKey).order_by(ApiKey.created_at.desc())).all()
    new_key = request.session.pop("new_key", None)
    osv_imports = session.scalars(select(OsvImport).order_by(OsvImport.ecosystem)).all()
    from sbominator.services.groupsync import last_sync
    from sbominator.services.ingest import stats as ingest_stats

    from sbominator.services import notify

    links = session.scalars(select(GroupLink).order_by(func.lower(GroupLink.group_name))).all()
    rules = session.scalars(select(NotificationRule).where(NotificationRule.user_id.is_(None))
                            .order_by(NotificationRule.name)).all()
    personal = session.scalar(select(func.count()).select_from(NotificationRule)
                              .where(NotificationRule.user_id.is_not(None), NotificationRule.enabled.is_(True)))
    return render(request, "admin.html", user, users=users, keys=keys, new_key=new_key, settings=get_settings(),
                  osv_imports=osv_imports, queue=ingest_stats(session), links=links,
                  last_sync=last_sync(session), rules=rules, personal_rules=personal, kinds=notify.KINDS,
                  channels=notify.CHANNELS, digests=notify.DIGESTS, new_secret=request.session.pop("new_secret", None))


@router.post("/admin/users", dependencies=[CSRF])
def admin_create_user(
    request: Request, session: DB, user: Admin,
    username: Annotated[str, Form()], password: Annotated[str, Form()], role: Annotated[str, Form()],
    display_name: Annotated[str, Form()] = "", is_admin: Annotated[str, Form()] = "",
):
    username = username.strip()
    if role not in ("owner", "reporter") or not username or len(password) < MIN_PASSWORD_LENGTH:
        return back(request, "/admin",
                    f"Username, role and a password of at least {MIN_PASSWORD_LENGTH} characters are required")
    if session.scalars(select(User).where(User.username == username)).first():
        return back(request, "/admin", f"User {username} already exists")
    u = User(username=username, display_name=display_name or username, password_hash=hash_password(password),
             role=Role(role), is_admin=is_admin == "1")
    session.add(u)
    session.flush()
    _audit(session, user, "user_created", "user", u.id, username=username, role=role, admin=u.is_admin)
    session.commit()
    return back(request, "/admin", f"Created {role} {username}")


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


@router.post("/admin/users/{user_id}/admin", dependencies=[CSRF])
def admin_toggle_admin(request: Request, session: DB, user: Admin, user_id: int):
    u = session.get(User, user_id)
    if u is None:
        raise HTTPException(404)
    if u.is_sso:
        return back(request, "/admin", f"{u.username} signs in with SSO: their rights follow their groups")
    if u.id == user.id:
        return back(request, "/admin", "You cannot remove your own administrator rights")
    from sbominator.services.bootstrap import is_root

    if is_root(u):
        return back(request, "/admin", "The root account is always an administrator")
    u.is_admin = not u.is_admin
    _audit(session, user, "admin_" + ("granted" if u.is_admin else "revoked"), "user", u.id, username=u.username)
    session.commit()
    return back(request, "/admin", f"{u.username} is {'now' if u.is_admin else 'no longer'} an administrator")


@router.post("/admin/group-links", dependencies=[CSRF])
def admin_add_group_link(request: Request, session: DB, user: Admin, group_name: Annotated[str, Form()],
                         role: Annotated[str, Form()]):
    from sbominator.services.groupsync import LINK_ROLES, normalise

    group_name = group_name.strip()
    if not group_name or len(group_name) > 500 or role not in LINK_ROLES:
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
    request: Request, session: DB, user: Owner,
    file: Annotated[UploadFile, File()], dry_run: Annotated[str, Form()] = "",
):
    raw = await file.read(20 * 1024 * 1024 + 1)
    if len(raw) > 20 * 1024 * 1024:
        return back(request, "/admin", "File too large (max 20 MB)")
    try:
        doc = PolicyDocument.model_validate_json(raw)
    except ValidationError as e:
        first = e.errors()[0]
        where = ".".join(str(x) for x in first.get("loc", ()))
        return back(request, "/admin", f"Import failed: {where}: {first.get('msg')}")
    r = import_policy(session, doc, actor=user, dry_run=dry_run == "1", source="admin upload")
    prefix = "Dry run, nothing saved: would have" if r["dry_run"] else "Imported:"
    return back(request, "/admin", f"{prefix} created {r['created']}, updated {r['updated']}, "
                                   f"unchanged {r['unchanged']}, {r['version_rules']} version rule(s)")


# ------------------------------------------------------------------ namespace tree
def _package_status(pkg: Package, rules: list[NamespaceRule]) -> str:
    """allowed, blocked, or unverified while nobody has decided on the package or a namespace above it."""
    if pkg.reviewed_at is not None:
        return pkg.status.value
    rule = ns.most_specific(rules, pkg)
    return rule.status.value if rule else UNVERIFIED


@router.get("/tree")
def tree(request: Request, session: DB, user: CurrentUser, type: str = "", path: str = ""):
    if not type:
        rows = session.execute(select(Package.purl_type, func.count()).group_by(Package.purl_type)
                               .order_by(Package.purl_type)).all()
        ecosystems = []
        for t, n in rows:
            rules = ns.rules_for(session, t)
            pkgs = session.scalars(select(Package).where(Package.purl_type == t)).all()
            ecosystems.append({"type": t, "packages": n, "rules": len(rules),
                               "new": sum(ns.is_new(p) for p in pkgs),
                               "blocked": sum(_package_status(p, rules) == Status.blocked for p in pkgs)})
        return render(request, "tree.html", user, type="", ecosystems=ecosystems)

    try:
        segs = ns.split(type, ns.normalise_prefix(type, path)) if path else []
    except ValueError:
        segs = []
    depth = len(segs)
    rules = ns.rules_for(session, type)
    rule_by_prefix = {r.prefix: r for r in rules}
    pkgs = session.scalars(select(Package).where(Package.purl_type == type).order_by(Package.name)).all()
    children: dict[str, ns.Node] = {}
    here: list[Package] = []
    total = {"packages": 0, "new": 0, "blocked": 0}
    for p in pkgs:
        psegs = ns.split(type, p.namespace.replace("%40", "@"))
        if psegs[:depth] != segs:
            continue
        status = _package_status(p, rules)
        new = ns.is_new(p)
        total["packages"] += 1
        total["new"] += new
        total["blocked"] += status == Status.blocked
        if len(psegs) == depth:
            here.append(p)
            continue
        seg = psegs[depth]
        child_path = ns.join(type, segs + [seg])
        node = children.setdefault(seg, ns.Node(seg, child_path, rule=rule_by_prefix.get(child_path)))
        node.packages += 1
        node.new += new
        node.blocked += status == Status.blocked
    current = ns.join(type, segs)
    internal = {n.prefix for n in ns.internal_for(session, type)}
    for node in children.values():
        node.internal = node.path in internal
    internal_here = ns.is_internal_namespace(session, type, current) if segs else None
    own_rule = rule_by_prefix.get(current) if segs else None
    inherited = None
    for i in range(depth - 1, 0, -1):
        inherited = rule_by_prefix.get(ns.join(type, segs[:i]))
        if inherited:
            break
    crumbs = [(ns.join(type, segs[: i + 1]), seg) for i, seg in enumerate(segs)]
    return render(request, "tree.html", user, type=type, path=current, crumbs=crumbs, total=total,
                  children=sorted(children.values(), key=lambda n: n.segment.lower()),
                  here=here, own_rule=own_rule, inherited=inherited, rules=rules, internal_here=internal_here,
                  package_status=lambda p: _package_status(p, rules),
                  decided_by=lambda p: "package decision" if p.reviewed_at else
                  (f"namespace {r.prefix}" if (r := ns.most_specific(rules, p)) else "default (allowed)"))


@router.post("/tree/rule", dependencies=[CSRF])
def tree_rule(
    request: Request, session: DB, user: Owner,
    type: Annotated[str, Form()], path: Annotated[str, Form()], action: Annotated[str, Form()],
    note: Annotated[str, Form()] = "",
):
    try:
        prefix = ns.normalise_prefix(type, path)
    except ValueError as e:
        return back(request, f"/tree?type={type}", str(e))
    url = f"/tree{_qs({'type': type, 'path': prefix})}"
    rule = session.scalars(select(NamespaceRule).where(NamespaceRule.purl_type == type,
                                                       NamespaceRule.prefix == prefix)).first()
    if action == "remove":
        if rule is not None:
            _audit(session, user, "namespace_removed", "namespace", rule.id, type=type, prefix=prefix,
                   status=rule.status.value)
            session.delete(rule)
            session.commit()
        return back(request, url, f"Removed rule on {prefix}")
    if action not in ("allowed", "blocked"):
        raise HTTPException(400, "Unknown action")
    if rule is None:
        rule = NamespaceRule(purl_type=type, prefix=prefix, status=Status(action), note=note, created_by_id=user.id)
        session.add(rule)
    else:
        rule.status, rule.note = Status(action), note
    session.flush()
    _audit(session, user, f"namespace_{action}", "namespace", rule.id, type=type, prefix=prefix, note=note)
    session.commit()
    verb = "Approved" if action == "allowed" else "Blocked"
    return back(request, url, f"{verb} everything under {prefix} that has no decision of its own")


@router.post("/tree/internal", dependencies=[CSRF])
def tree_internal(
    request: Request, session: DB, user: Owner,
    type: Annotated[str, Form()], path: Annotated[str, Form()], internal: Annotated[str, Form()],
):
    try:
        prefix = ns.normalise_prefix(type, path)
    except ValueError as e:
        return back(request, f"/tree?type={type}", str(e))
    on = internal == "1"
    changed = ns.set_internal(session, type, prefix, on, user.id)
    _audit(session, user, "namespace_internal" if on else "namespace_third_party", "namespace", 0,
           type=type, prefix=prefix, packages_changed=changed)
    session.commit()
    what = "in-house" if on else "no longer in-house"
    return back(request, f"/tree{_qs({'type': type, 'path': prefix})}",
                f"{prefix} is {what}; {changed} package(s) updated")


# ------------------------------------------------------------------ rules: one place to block and allow
RULE_TYPES = ["maven", "npm", "pypi", "golang", "nuget", "cargo", "gem", "composer", "deb", "rpm", "generic"]


def _package_purl(purl_type: str, value: str) -> str:
    v = value.strip()
    if v.lower().startswith("pkg:"):
        return v
    v = v.strip("/")
    if v.startswith("@"):  # npm scope
        v = "%40" + v[1:]
    return f"pkg:{purl_type}/{v}"


@router.get("/rules")
def rules_page(request: Request, session: DB, user: CurrentUser):
    namespace_rules = session.scalars(select(NamespaceRule).order_by(NamespaceRule.purl_type, NamespaceRule.prefix)).all()
    decided = session.scalars(select(Package).where(Package.reviewed_at.is_not(None))
                              .order_by(Package.status.desc(), Package.purl_type, Package.namespace, Package.name)).all()
    versions = session.scalars(select(PackageVersion).options(selectinload(PackageVersion.package))
                               .where(PackageVersion.status_override.is_not(None))).all()
    ranges = session.scalars(select(RangeRule).options(selectinload(RangeRule.package))).all()
    covered = {r.id: sum(1 for _ in ns.packages_under(session, r.purl_type, r.prefix)) for r in namespace_rules}
    types = sorted(set(RULE_TYPES) | set(session.scalars(select(Package.purl_type).distinct())))
    return render(request, "rules.html", user, namespace_rules=namespace_rules, decided=decided, versions=versions,
                  ranges=ranges, covered=covered, types=types)


@router.get("/rules/suggest")
def rules_suggest(session: DB, user: Owner, type: str = "", scope: str = "package", q: str = ""):
    """Suggestions for the Rules form: namespaces or packages already seen, as JSON."""
    from fastapi.responses import JSONResponse

    if scope not in ("namespace", "package") or len(q) > 200:
        raise HTTPException(400, "Unknown scope")
    return JSONResponse(ns.suggest(session, type.strip().lower(), scope, q))


@router.post("/rules", dependencies=[CSRF])
def rules_add(
    request: Request, session: DB, user: Owner,
    type: Annotated[str, Form()], scope: Annotated[str, Form()], value: Annotated[str, Form()],
    action: Annotated[str, Form()], note: Annotated[str, Form()] = "", versions: Annotated[str, Form()] = "",
):
    if action not in ("allowed", "blocked") or scope not in ("namespace", "package"):
        raise HTTPException(400, "Unknown action")
    purl_type = type.strip().lower()
    verb = "Blocked" if action == "blocked" else "Allowed"
    if scope == "namespace":
        try:
            prefix = ns.normalise_prefix(purl_type, value)
        except ValueError as e:
            return back(request, "/rules", str(e))
        rule = session.scalars(select(NamespaceRule).where(NamespaceRule.purl_type == purl_type,
                                                           NamespaceRule.prefix == prefix)).first()
        if rule is None:
            rule = NamespaceRule(purl_type=purl_type, prefix=prefix, status=Status(action), note=note,
                                 created_by_id=user.id)
            session.add(rule)
        else:
            rule.status, rule.note = Status(action), note
        session.flush()
        _audit(session, user, f"namespace_{action}", "namespace", rule.id, type=purl_type, prefix=prefix, note=note)
        session.commit()
        n = len(ns.packages_under(session, purl_type, prefix))
        return back(request, "/rules", f"{verb} everything under {purl_type} {prefix} ({n} package{'' if n == 1 else 's'} "
                                       "today, and any that show up later) unless a package has a decision of its own")
    from sbominator.services.evaluate import origin_for
    from sbominator.services.sbom import SbomError, dependency_from_purl

    try:
        dep = dependency_from_purl(_package_purl(purl_type, value))
    except SbomError as e:
        return back(request, "/rules", str(e))
    spec = versions.strip()
    if dep.version and not spec:  # e.g. lodash@4.17.20: that one version
        spec = dep.version
    if spec:
        if not any(spec.startswith(c) for c in "<>=!*"):
            spec = "=" + spec  # a bare version means exactly that version
        try:
            spec = validate_range(dep.purl_type, spec)
        except RangeError as e:
            return back(request, "/rules", str(e))
    pkg = session.scalars(select(Package).options(selectinload(Package.range_rules))
                          .where(Package.key == dep.package_key)).first()
    if pkg is None:
        # a version rule alone leaves the package itself undecided (allowed and new)
        pkg = Package(key=dep.package_key, purl_type=dep.purl_type, namespace=dep.namespace, name=dep.name,
                      origin=origin_for(dep, session), status=Status(action) if not spec else Status.allowed,
                      note=note if not spec else "", first_seen_at=datetime.now(timezone.utc), range_rules=[])
        session.add(pkg)
        session.flush()
    if not spec:
        _set_package_status(session, user, pkg, Status(action), note)
        session.commit()
        return back(request, "/rules", f"{verb} {pkg.purl_type} {pkg.display_name}")
    if any(r.spec == spec and r.status == Status(action) for r in pkg.range_rules):
        return back(request, "/rules", "That rule already exists")
    pkg.range_rules.append(RangeRule(spec=spec, status=Status(action), note=note, created_by_id=user.id))
    _audit(session, user, f"range_{action}", "range", pkg.id, key=pkg.key, range=spec, note=note)
    session.commit()
    return back(request, "/rules", f"{verb} {pkg.purl_type} {pkg.display_name} versions {spec.replace('|', ' and ')}")


@router.post("/rules/namespace/{rule_id}/delete", dependencies=[CSRF])
def rules_delete_namespace(request: Request, session: DB, user: Owner, rule_id: int):
    rule = session.get(NamespaceRule, rule_id)
    if rule is None:
        raise HTTPException(404)
    _audit(session, user, "namespace_removed", "namespace", rule.id, type=rule.purl_type, prefix=rule.prefix,
           status=rule.status.value)
    session.delete(rule)
    session.commit()
    return back(request, "/rules", f"Removed the rule on {rule.purl_type} {rule.prefix}")


@router.post("/rules/package/{package_id}/reset", dependencies=[CSRF])
def rules_reset_package(request: Request, session: DB, user: Owner, package_id: int):
    pkg = session.get(Package, package_id)
    if pkg is None:
        raise HTTPException(404)
    before = {"status": pkg.status.value}
    pkg.status, pkg.reviewed_at, pkg.reviewed_by_id = Status.allowed, None, None
    _audit(session, user, "package_decision_removed", "package", pkg.id, key=pkg.key, before=before)
    session.commit()
    return back(request, "/rules", f"Removed the decision on {pkg.display_name}: a namespace rule or the default applies again")
