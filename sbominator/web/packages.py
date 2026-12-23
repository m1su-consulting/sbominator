"""Dependencies: the list, one package, its versions and version ranges."""

import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Annotated
from urllib.parse import unquote

from fastapi import APIRouter, Form, HTTPException, Request
from sqlalchemy import String, and_, case, func, or_, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Session, selectinload

from sbominator.deps import DB
from sbominator.models import (
    UNVERIFIED,
    AuditEvent,
    NamespaceRule,
    RangeRule,
    Origin,
    Package,
    PackageVersion,
    Project,
    ProjectDependency,
    Status,
    User,
    Vulnerability,
    VulnerabilityException,
)
from sbominator.services import licenses, osv, runtime_settings
from sbominator.services import namespaces as ns
from sbominator.services.namespaces import new_clause
from sbominator.services.ranges import RangeError, version_key
from sbominator.services.ranges import validate as validate_range
from sbominator.web.common import NO_REASON, CSRF, CurrentUser, Security, _audit, _qs, back, reason_of, render

router = APIRouter(include_in_schema=False)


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
        .options(selectinload(PackageVersion.package).selectinload(Package.range_rules),
                 selectinload(PackageVersion.package).selectinload(Package.vuln_exceptions))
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

    @property
    def blocked_versions(self) -> int:
        """Versions in use that are blocked while their package is not (a version or range rule, a vulnerability)."""
        return sum(len(r.blocked_versions) for r in self.rows)


@dataclass
class PackageRow:
    pkg: Package
    projects: int
    status: str  # allowed, blocked or unverified
    rule: NamespaceRule | None  # the namespace rule that decides the status, if any
    new: bool
    licences: list[str] = field(default_factory=list)  # every licence any of its versions has
    in_use: list["VersionUse"] = field(default_factory=list)  # versions in the projects' latest SBOMs

    @property
    def blocked_versions(self) -> list["VersionUse"]:
        """Versions in use that are blocked although the package itself is not."""
        if self.status == Status.blocked:
            return []
        return [u for u in self.in_use if u.status == Status.blocked]


@dataclass
class VersionUse:
    """One version of a package and the projects whose latest SBOM has it."""
    version: PackageVersion
    projects: list[Project] = field(default_factory=list)

    @property
    def status(self) -> str:
        return self.version.shown_status


def _versions_in_use(session: Session, package_ids: list[int]) -> dict[int, list[VersionUse]]:
    """Per package: the versions that some project uses now, newest version first, with those projects."""
    if not package_ids:
        return {}
    usage = _current_usage()
    found: dict[int, dict[int, VersionUse]] = {}
    for ver, proj in session.execute(
        select(PackageVersion, Project)
        .join(usage, usage.c.version_id == PackageVersion.id)
        .join(Project, Project.id == usage.c.project_id)
        .where(PackageVersion.package_id.in_(package_ids))
        .options(selectinload(PackageVersion.vulnerabilities),
                 selectinload(PackageVersion.package).selectinload(Package.range_rules),
                 selectinload(PackageVersion.package).selectinload(Package.vuln_exceptions))
        .order_by(Project.path)
    ):
        found.setdefault(ver.package_id, {}).setdefault(ver.id, VersionUse(ver)).projects.append(proj)
    out = {}
    for pid, by_version in found.items():
        uses = list(by_version.values())
        uses.sort(key=lambda u: version_key(u.version.package.purl_type, u.version.version), reverse=True)
        out[pid] = uses
    return out


def _like_escape(text: str) -> str:
    """Text for a LIKE pattern with escape '\\': % and _ are plain characters."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _full_path():
    """namespace/name as the list shows it (npm scopes with @), lower case."""
    name = func.replace(Package.name, "%40", "@")
    return func.lower(case((Package.namespace == "", name),
                           else_=func.replace(Package.namespace, "%40", "@") + "/" + name))


def _licence_in_use(session: Session, licence_id: str) -> bool:
    """True if some version has exactly this licence id (an indexed lookup)."""
    if licence_id == licenses.UNKNOWN:
        return True
    return session.scalar(select(PackageVersion.id).where(
        PackageVersion.license_ids.contains([licence_id])).limit(1)) is not None


@router.get("/packages/suggest")
def packages_suggest(session: DB, user: CurrentUser, field: str = "path", q: str = "", type: str = ""):
    """Suggestions for the Dependencies filters while someone types, as JSON: namespaces and packages for the
    path, licences in use for the licence field. Both match from the start, any case."""
    from collections import Counter

    from fastapi.responses import JSONResponse

    q = q.strip().lower()
    if field not in ("path", "license") or len(q) > 200:
        raise HTTPException(400, "Unknown field")
    if not q:
        return JSONResponse([])
    if field == "license":
        lid = select(PackageVersion.package_id, func.unnest(licenses.version_ids_column()).label("lid")).subquery()
        rows = session.execute(
            select(lid.c.lid, func.count(lid.c.package_id.distinct()))
            .where(func.lower(lid.c.lid).like(_like_escape(q) + "%", escape="\\"))
            .group_by(lid.c.lid).order_by(func.length(lid.c.lid), lid.c.lid).limit(15)).all()
        return JSONResponse([{"value": i, "label": f"{n} package{'' if n == 1 else 's'}"} for i, n in rows])
    like = _like_escape(q) + "%"
    base = select(Package).where(_full_path().like(like, escape="\\"))
    if type:
        base = base.where(Package.purl_type == type)
    counts: Counter[str] = Counter()
    packages: list[str] = []
    for pkg in session.scalars(base.order_by(Package.namespace, Package.name).limit(2000)):
        path = pkg.display_name
        ns_ = path[: -len(unquote(pkg.name)) - 1] if pkg.namespace else ""
        segs = ns.split(pkg.purl_type, ns_)
        for i in range(1, len(segs) + 1):
            level = ns.join(pkg.purl_type, segs[:i])
            # every namespace level that starts with what was typed: org.apache, org.apache.logging, ...
            if level.lower().startswith(q):
                counts[level] += 1
        if path.lower().startswith(q):
            packages.append(path)
    found = [{"value": p, "label": f"{n} package{'' if n == 1 else 's'}"}
             for p, n in sorted(counts.items(), key=lambda kv: (len(kv[0]), kv[0]))]
    found += [{"value": p, "label": "package"} for p in packages if p not in counts]
    return JSONResponse(found[:15])


@router.get("/packages")
def packages(
    request: Request, session: DB, user: CurrentUser,
    q: str = "", path: str = "", type: str = "", status: str = "", origin: str = "", new: str = "",
    project: str = "", license: str = "",
):
    params = dict(q=q, path=path, type=type, status=status, origin=origin, new=new, project=project, license=license)
    usage = _current_usage()
    usage_count = (
        select(PackageVersion.package_id, func.count(func.distinct(usage.c.project_id)).label("n"))
        .join(usage, usage.c.version_id == PackageVersion.id).group_by(PackageVersion.package_id).subquery()
    )
    lid = select(PackageVersion.package_id, func.unnest(licenses.version_ids_column()).label("lid")).subquery()
    licence_list = (select(lid.c.package_id, func.array_agg(lid.c.lid.distinct(), type_=ARRAY(String)).label("ids"))
                    .group_by(lid.c.package_id).subquery())
    stmt = (select(Package, func.coalesce(usage_count.c.n, 0), licence_list.c.ids)
            .outerjoin(usage_count, usage_count.c.package_id == Package.id)
            .outerjoin(licence_list, licence_list.c.package_id == Package.id))
    if license.strip():
        # from the start of the licence id, any case: "apache" finds Apache-2.0 and Apache-1.1, "gpl" every GPL;
        # a whole id in use, written as it is (also the link from the Licences page), matches only itself, so
        # "MIT" isn't MIT-0
        wanted = license.strip().lower()
        ids = func.lower(func.array_to_string(licence_list.c.ids, "\n"))
        if _licence_in_use(session, license.strip()):
            stmt = stmt.where(ids.regexp_match("(^|\n)" + re.escape(wanted) + "($|\n)"))
        else:
            stmt = stmt.where(ids.regexp_match("(^|\n)" + re.escape(wanted)))
    if q.strip():
        # from the start of a word: "org" finds org.springframework and "spring" finds spring-core and
        # org.springframework, but "org" does not find georgia-lib
        starts_word = "(^|[^a-z0-9])" + re.escape(q.strip().lower())
        stmt = stmt.where(or_(func.lower(func.replace(Package.key, "%40", "@")).regexp_match(starts_word),
                              func.lower(Package.note).regexp_match(starts_word)))
    if path.strip():
        # the package's own path from the start, as the list shows it: "org" finds org.springframework/...,
        # "org.spring" narrows it down, "@acme/" finds the @acme npm scope
        stmt = stmt.where(_full_path().like(_like_escape(path.strip().lower()) + "%", escape="\\"))
    if type:
        stmt = stmt.where(Package.purl_type == type)
    if origin in ("internal", "third_party"):
        stmt = stmt.where(Package.origin == Origin(origin))
    if new == "1":
        stmt = stmt.where(new_clause(session))
    if project.strip("/ "):
        # from a project's page ("Open in Dependencies"): that project and the projects under it
        top = project.strip("/ ")
        in_project = (
            select(PackageVersion.package_id)
            .join(ProjectDependency, ProjectDependency.version_id == PackageVersion.id)
            .join(Project, and_(Project.id == ProjectDependency.project_id,
                                Project.last_submission_id == ProjectDependency.last_submission_id))
            .where(or_(Project.path == top, Project.path.like(_like_escape(top) + "/%", escape="\\")))
        )
        stmt = stmt.where(Package.id.in_(in_project))
    rules = {t: ns.rules_for(session, t) for t in session.scalars(select(Package.purl_type).distinct())}
    rows: list[PackageRow] = []
    for pkg, n, ids in session.execute(stmt.order_by(Package.purl_type, Package.namespace, Package.name)):
        st, rule = ns.effective(pkg, rules.get(pkg.purl_type, []))
        new = pkg.reviewed_at is None and rule is None
        shown = UNVERIFIED if new else st.value
        if status in ("allowed", "blocked", UNVERIFIED) and shown != status:  # the status that applies, rules included
            continue
        rows.append(PackageRow(pkg, n, shown, rule, new, sorted(ids or [], key=lambda i: (i == licenses.UNKNOWN, i))))
    total = len(rows)
    rows = rows[:PACKAGE_LIMIT]
    in_use = _versions_in_use(session, [r.pkg.id for r in rows])
    for r in rows:
        r.in_use = in_use.get(r.pkg.id, [])
    groups: list[PackageGroup] = []
    for r in rows:
        nsp = unquote(r.pkg.namespace or "")
        if not groups or (groups[-1].type, groups[-1].namespace) != (r.pkg.purl_type, nsp):
            # the rule that covers the namespace, also from higher up (org.apache covers org.apache.logging.log4j)
            prefix_rule = ns.most_specific(rules.get(r.pkg.purl_type, []), r.pkg) if nsp else None
            groups.append(PackageGroup(r.pkg.purl_type, nsp, rule=prefix_rule))
        groups[-1].rows.append(r)
    filtering = any(params.values())
    types = list(session.scalars(select(Package.purl_type).distinct().order_by(Package.purl_type)))
    template = "_packages_results.html" if request.headers.get("x-partial") else "packages.html"
    return render(request, template, user, groups=groups, total=total, shown=len(rows), limit=PACKAGE_LIMIT,
                  params=params, qs=_qs, types=types, expanded=filtering)


def _set_package_status(session: Session, user: User, pkg: Package, status: Status, note: str) -> None:
    before = {"status": pkg.status.value, "reviewed": pkg.reviewed_at is not None}
    pkg.status = status
    pkg.reviewed_at = datetime.now(timezone.utc)
    pkg.reviewed_by_id = user.id
    pkg.note = note
    _audit(session, user, "package_" + status.value, "package", pkg.id, key=pkg.key, before=before,
           note=pkg.note)


@router.post("/packages/review", dependencies=[CSRF])
def bulk_review(
    request: Request, session: DB, user: Security,
    action: Annotated[str, Form()], ids: Annotated[list[int] | None, Form()] = None, note: Annotated[str, Form()] = "",
    return_to: Annotated[str, Form()] = "/packages",
):
    if action not in ("allowed", "blocked"):
        raise HTTPException(400, "Unknown action")
    if not ids:
        return back(request, return_to, "Nothing selected", default="/packages")
    if (reason := reason_of(note)) is None:
        return back(request, return_to, NO_REASON, default="/packages")
    pkgs = session.scalars(select(Package).where(Package.id.in_(ids))).all()
    for p in pkgs:
        _set_package_status(session, user, p, Status(action), reason)
    session.commit()
    verb = "Approved" if action == "allowed" else "Blocked"
    return back(request, return_to, f"{verb} {len(pkgs)} package(s)", default="/packages")


@router.get("/packages/{package_id}")
def package_detail(request: Request, session: DB, user: CurrentUser, package_id: int):
    pkg = session.get(Package, package_id, options=[selectinload(Package.versions).selectinload(PackageVersion.vulnerabilities),
                                                    selectinload(Package.reviewed_by),
                                                    selectinload(Package.range_rules),
                                                    selectinload(Package.vuln_exceptions)
                                                    .selectinload(VulnerabilityException.created_by)])
    if pkg is None:
        raise HTTPException(404)
    usage = _current_usage()
    used = session.execute(
        select(Project, PackageVersion.id, PackageVersion.version)
        .join(usage, usage.c.project_id == Project.id)
        .join(PackageVersion, PackageVersion.id == usage.c.version_id)
        .where(PackageVersion.package_id == pkg.id)
        .order_by(Project.path)
    ).all()
    projects = [(pr, v) for pr, _, v in used]
    used_in: dict[int, list[Project]] = {}
    for pr, vid, _ in used:
        used_in.setdefault(vid, []).append(pr)
    version_ids = [v.id for v in pkg.versions]
    history = session.scalars(
        select(AuditEvent).options(selectinload(AuditEvent.actor))
        .where(or_(and_(AuditEvent.target_type.in_(["package", "range"]), AuditEvent.target_id == pkg.id),
                   and_(AuditEvent.target_type == "version", AuditEvent.target_id.in_(version_ids or [-1]))))
        .order_by(AuditEvent.at.desc()).limit(50)
    ).all()
    # versions in use first, newest version first; the ones no project uses any more after them
    versions = sorted(pkg.versions, key=lambda v: (v.id in used_in, version_key(pkg.purl_type, v.version)),
                      reverse=True)
    ns_rule = ns.most_specific(ns.rules_for(session, pkg.purl_type), pkg)
    return render(request, "package.html", user, pkg=pkg, versions=versions, projects=projects, history=history,
                  used_in=used_in, today=datetime.now(timezone.utc).date().isoformat(),
                  vuln_blocking=osv.block_threshold() is not None or runtime_settings.block_on_cvss() is not None,
                  ns_rule=ns_rule, tree_path=ns.split(pkg.purl_type, pkg.namespace.replace("%40", "@")))


@router.post("/packages/{package_id}", dependencies=[CSRF])
def package_update(
    request: Request, session: DB, user: Security, package_id: int,
    action: Annotated[str, Form()], note: Annotated[str, Form()] = "", origin: Annotated[str, Form()] = "",
):
    pkg = session.get(Package, package_id)
    if pkg is None:
        raise HTTPException(404)
    if action in ("allowed", "blocked"):
        if (reason := reason_of(note)) is None:
            return back(request, f"/packages/{pkg.id}", NO_REASON)
        _set_package_status(session, user, pkg, Status(action), reason)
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
    request: Request, session: DB, user: Security, package_id: int,
    spec: Annotated[str, Form()], status: Annotated[str, Form()], note: Annotated[str, Form()] = "",
):
    pkg = session.get(Package, package_id, options=[selectinload(Package.range_rules)])
    if pkg is None:
        raise HTTPException(404)
    if status not in ("allowed", "blocked"):
        raise HTTPException(400, "Unknown status")
    if (note := reason_of(note)) is None:
        return back(request, f"/packages/{pkg.id}", NO_REASON)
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
def range_delete(request: Request, session: DB, user: Security, rule_id: int, return_to: str = "",
                 note: Annotated[str, Form()] = ""):
    rule = session.get(RangeRule, rule_id)
    if rule is None:
        raise HTTPException(404)
    pid = rule.package_id
    url = "/rules" if return_to == "/rules" else f"/packages/{pid}"
    if (reason := reason_of(note)) is None:
        return back(request, url, NO_REASON)
    _audit(session, user, "range_removed", "range", pid, range=rule.spec, status=rule.status.value, note=reason)
    session.delete(rule)
    session.commit()
    return back(request, url, f"Removed range {rule.spec}")


@router.post("/versions/{version_id}", dependencies=[CSRF])
def version_update(
    request: Request, session: DB, user: Security, version_id: int,
    override: Annotated[str, Form()], note: Annotated[str, Form()] = "",
    return_to: Annotated[str, Form()] = "",
):
    ver = session.get(PackageVersion, version_id)
    if ver is None:
        raise HTTPException(404)
    if override not in ("inherit", "allowed", "blocked"):
        raise HTTPException(400, "Unknown override")
    if (note := reason_of(note)) is None:
        return back(request, return_to or f"/packages/{ver.package_id}", NO_REASON,
                    default=f"/packages/{ver.package_id}")
    before = ver.status_override.value if ver.status_override else "inherit"
    ver.status_override = None if override == "inherit" else Status(override)
    ver.note = note
    ver.reviewed_at = datetime.now(timezone.utc)
    ver.reviewed_by_id = user.id
    _audit(session, user, "version_" + override, "version", ver.id, purl=ver.purl, before=before, note=note)
    session.commit()
    if return_to:
        what = {"blocked": "blocked", "allowed": "allowed", "inherit": "follows the package's status again"}[override]
        return back(request, return_to, f"{ver.package.display_name} {ver.version or '(none)'} {what}",
                    default=f"/packages/{ver.package_id}")
    return back(request, f"/packages/{ver.package_id}", f"Version {ver.version or '(none)'}: {override}")


def _known_vulnerability(pkg: Package, wanted: str) -> Vulnerability | None:
    """The vulnerability, found in some version of the package, that has this id or alias."""
    wanted = wanted.strip().upper()
    for v in pkg.versions:
        for vuln in v.vulnerabilities:
            if vuln.id.upper() == wanted or wanted in (a.upper() for a in vuln.aliases or []):
                return vuln
    return None


@router.post("/packages/{package_id}/exceptions", dependencies=[CSRF])
def exception_add(
    request: Request, session: DB, user: Security, package_id: int,
    vulnerability: Annotated[str, Form()], version: Annotated[str, Form()] = "",
    note: Annotated[str, Form()] = "", expires_on: Annotated[str, Form()] = "",
):
    """Accept one vulnerability for the package (one version, or all) so that it doesn't block."""
    pkg = session.get(Package, package_id, options=[
        selectinload(Package.versions).selectinload(PackageVersion.vulnerabilities),
        selectinload(Package.vuln_exceptions)])
    if pkg is None:
        raise HTTPException(404)
    url = f"/packages/{pkg.id}#exceptions"
    if (reason := reason_of(note)) is None:
        return back(request, url, NO_REASON)
    vuln = _known_vulnerability(pkg, vulnerability)
    if vuln is None:
        return back(request, url, f"{vulnerability.strip()[:100]} isn't a known vulnerability of {pkg.display_name}")
    ver: str | None = version if version else None
    if ver is not None and not any(v.version == ver for v in pkg.versions):
        return back(request, url, "Unknown version")
    until = None
    if expires_on:
        try:
            until = date.fromisoformat(expires_on)
        except ValueError:
            return back(request, url, "The end date must look like 2027-06-30")
        if until < datetime.now(timezone.utc).date():
            return back(request, url, "The end date has already passed")
    e = next((x for x in pkg.vuln_exceptions
              if x.vulnerability.upper() == vuln.id.upper() and x.version == ver), None)
    before = None
    if e is None:
        e = VulnerabilityException(vulnerability=vuln.id, version=ver, reason=reason, expires_on=until,
                                   created_by_id=user.id)
        pkg.vuln_exceptions.append(e)
    else:
        before = {"reason": e.reason, "expires_on": e.expires_on.isoformat() if e.expires_on else None}
        e.reason, e.expires_on, e.created_by_id = reason, until, user.id
        e.created_at = datetime.now(timezone.utc)
    _audit(session, user, "vulnerability_accepted", "package", pkg.id, key=pkg.key, vulnerability=vuln.id,
           version=ver or "all versions", expires_on=until.isoformat() if until else None, note=reason,
           before=before)
    session.commit()
    where = f"{pkg.display_name} {ver}" if ver else f"every version of {pkg.display_name}"
    return back(request, url, f"Accepted {vuln.id} for {where}" + (f" until {until.isoformat()}" if until else ""))


@router.post("/exceptions/{exception_id}/delete", dependencies=[CSRF])
def exception_delete(request: Request, session: DB, user: Security, exception_id: int,
                     note: Annotated[str, Form()] = ""):
    e = session.get(VulnerabilityException, exception_id)
    if e is None:
        raise HTTPException(404)
    pid = e.package_id
    url = f"/packages/{pid}#exceptions"
    if (reason := reason_of(note)) is None:
        return back(request, url, NO_REASON)
    _audit(session, user, "vulnerability_exception_removed", "package", pid, vulnerability=e.vulnerability,
           version=e.version or "all versions", note=reason)
    session.delete(e)
    session.commit()
    return back(request, url, f"{e.vulnerability} blocks again (if blocking on vulnerabilities is on)")
