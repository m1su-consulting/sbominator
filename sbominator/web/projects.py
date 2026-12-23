"""The dashboard, projects, their SBOM history and the audit log."""

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from sbominator.deps import DB
from sbominator.models import (
    UNVERIFIED,
    AuditEvent,
    Package,
    PackageVersion,
    Project,
    SbomSubmission,
    Status,
)
from sbominator.services import namespaces as ns
from sbominator.services.namespaces import new_clause
from sbominator.web.common import CurrentUser, PAGE_SIZE, render
from sbominator.web.packages import _current_usage, _live_project_stats

router = APIRouter(include_in_schema=False)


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
        .options(selectinload(PackageVersion.package).selectinload(Package.vuln_exceptions), selectinload(PackageVersion.vulnerabilities))
        .group_by(PackageVersion.id)
    ).all()
    vulnerable.sort(key=lambda r: (-r[0].worst_vulnerability.severity_rank, -r[1]))
    return render(request, "dashboard.html", user, vulnerable=vulnerable[:10], vulnerable_count=len(vulnerable),
                  new_count=new_count, blocked_pkgs=blocked_pkgs,
                  total_pkgs=total_pkgs, project_count=project_count, failing=failing, recent=recent,
                  newest=newest)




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
                 selectinload(PackageVersion.package).selectinload(Package.vuln_exceptions),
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
