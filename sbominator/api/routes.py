from typing import Annotated, Literal

import json
from dataclasses import asdict, is_dataclass
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from sbominator import metrics
from sbominator.config import get_settings
from sbominator.db import session_scope
from sbominator.deps import DB, admin_api_key, api_client, api_key, check_client
from sbominator.models import (
    UNVERIFIED,
    ApiKey,
    LicenseRule,
    Origin,
    Package,
    PackageVersion,
    Project,
    ProjectDependency,
    SbomSubmission,
    Status,
    User,
)
from sbominator.services.osv import scan, scan_versions_by_id
from sbominator.services import history, ingest, licenses
from sbominator.services.evaluate import check, clean_meta, normalise_project_path, record_snapshot, submit
from sbominator.services.namespaces import effective_status_clause, new_clause
from sbominator.services.policy import PolicyDocument, export_policy, import_policy, package_rule
from sbominator.services.sbom import ParsedSbom, SbomError, dependency_from_purl, parse_sbom

router = APIRouter(prefix="/api/v1", tags=["api"])
Client = Annotated[ApiKey | User, Depends(api_client)]


async def _read_sbom(request: Request) -> bytes:
    limit = get_settings().max_sbom_bytes
    try:
        declared = int(request.headers.get("content-length") or 0)
    except ValueError:
        raise HTTPException(400, "Invalid Content-Length") from None
    if declared > limit + 64 * 1024:  # room for multipart headers; refused before anything is read or spooled
        raise HTTPException(413, f"SBOM larger than {limit} bytes")
    ctype = request.headers.get("content-type", "")
    if ctype.startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file") or form.get("sbom")
        if upload is None or isinstance(upload, str):
            raise HTTPException(400, "Multipart upload needs a 'file' field")
        raw = await upload.read(limit + 1)
    else:
        buf = bytearray()  # += on bytes would copy the whole body for every chunk
        async for chunk in request.stream():
            buf += chunk
            if len(buf) > limit:
                break
        raw = bytes(buf)
    if len(raw) > limit:
        raise HTTPException(413, f"SBOM larger than {limit} bytes")
    return raw


def _parse(raw: bytes):
    try:
        return parse_sbom(raw)
    except (SbomError, UnicodeDecodeError) as e:
        raise HTTPException(422, str(e)) from e


def _json(data) -> Response:
    if is_dataclass(data):
        data = asdict(data)
    return Response(json.dumps(data, default=str, separators=(",", ":")), media_type="application/json")


def _check(raw: bytes, project: str | None) -> Response:
    parsed = _parse(raw)
    with session_scope() as session:
        report = check(session, parsed, project)
    report.project = project
    metrics.verdict("check", report.verdict)
    return _json(report)


@router.post("/check", summary="Evaluate an SBOM without storing anything")
async def check_sbom(
    request: Request,
    client: Annotated[ApiKey | User | None, Depends(check_client)],
    project: Annotated[str | None, Query(
        description="Optional project path. Only used for the licence policy: licences approved for this "
                    "project count too. Without it only licences approved for all projects count.",
        max_length=500)] = None,
):
    try:
        path = normalise_project_path(project) if project else None
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    raw = await _read_sbom(request)
    # parsing and database work run in a thread, so the event loop keeps serving other requests
    return await run_in_threadpool(_check, raw, path)


def _verdict_then_queue(raw: bytes, path: str, key_id: int | None, meta: dict) -> Response:
    """The fast path: the same read-only evaluation as /check, then one INSERT into the ingest queue."""
    parsed = _parse(raw)
    with session_scope() as session:
        report = check(session, parsed, path)
        report.job_id = ingest.enqueue(session, parsed, path, key_id, meta)
    report.project = path
    metrics.verdict("sbom", report.verdict)
    return _json(report)


def _submit_inline(raw: bytes, path: str, key_id: int | None, wait_for_vulnerabilities: bool,
                   background: BackgroundTasks, meta: dict) -> Response:
    parsed = _parse(raw)
    with session_scope() as session:
        report = submit(session, parsed, path, api_key_id=key_id, meta=meta)
        version_ids = list(session.scalars(select(ProjectDependency.version_id).where(
            ProjectDependency.last_submission_id == report.submission_id)))
        if not get_settings().osv_enabled or not version_ids or not wait_for_vulnerabilities:
            metrics.verdict("sbom", report.verdict)
        if not get_settings().osv_enabled or not version_ids:
            return _json(report)
        if not wait_for_vulnerabilities:
            background.add_task(scan_versions_by_id, version_ids)
            return _json(report)
        versions = session.scalars(select(PackageVersion).options(selectinload(PackageVersion.package))
                                   .where(PackageVersion.id.in_(version_ids))).all()
        scan(session, versions)
        session.expire_all()
        again = check(session, parsed, path)
        for new, old in zip(again.dependencies, report.dependencies, strict=True):
            new.first_seen = old.first_seen
        again.project, again.submission_id = report.project, report.submission_id
        sub = session.get(SbomSubmission, report.submission_id)
        sub.verdict, sub.blocked_count, sub.new_count = Status(again.verdict), again.blocked, again.new
        record_snapshot(session, sub.id, again.dependencies)
        session.commit()
        metrics.verdict("sbom", again.verdict)
        return _json(again)


@router.post("/sbom", summary="Evaluate an SBOM for a project and register its dependencies")
async def submit_sbom(
    request: Request,
    client: Annotated[ApiKey, Depends(api_key)],
    background: BackgroundTasks,
    project: Annotated[str, Query(description="Project path, e.g. acme/payments/api", max_length=500)],
    wait_for_vulnerabilities: Annotated[bool, Query(
        description="Register the SBOM and look up vulnerabilities before answering, so the verdict includes "
                    "them. Slower. Otherwise the verdict comes straight away and a worker registers the SBOM "
                    "and looks up vulnerabilities right after.")] = False,
    ref: Annotated[str, Query(description="Branch or tag the SBOM was built from, e.g. main", max_length=255)] = "",
    commit: Annotated[str, Query(description="Commit the SBOM was built from", max_length=64)] = "",
    pipeline_url: Annotated[str, Query(description="Link to the CI job (http or https)", max_length=1000)] = "",
):
    try:
        path = normalise_project_path(project)
        meta = clean_meta(ref, commit, pipeline_url)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    raw = await _read_sbom(request)
    key_id = client.id
    if get_settings().ingest == "queue" and not wait_for_vulnerabilities:
        return await run_in_threadpool(_verdict_then_queue, raw, path, key_id, meta)
    return await run_in_threadpool(_submit_inline, raw, path, key_id, wait_for_vulnerabilities, background, meta)


# ---------------------------------------------------------------------- the list itself
@router.get("/lookup", summary="Verdict for a single purl, without storing anything")
def lookup(session: DB, client: Client, purl: Annotated[str, Query(examples=["pkg:npm/lodash@4.17.21"])]):
    try:
        dep = dependency_from_purl(purl)
    except SbomError as e:
        raise HTTPException(422, str(e)) from e
    report = check(session, ParsedSbom("purl", "", [dep]))
    return report.dependencies[0]


@router.get("/packages", summary="List packages and their decisions")
def list_packages(
    session: DB, client: Client,
    status: Annotated[Literal["allowed", "blocked", "unverified"] | None, Query(
        description="unverified: nobody has decided on the package or a namespace above it (it still passes)")] = None,
    origin: Origin | None = None,
    new: Annotated[bool | None, Query(description="true: only unreviewed; false: only reviewed")] = None,
    q: Annotated[str, Query(description="Substring of the package purl")] = "",
    limit: Annotated[int, Query(ge=1, le=1000)] = 100, offset: Annotated[int, Query(ge=0)] = 0,
):
    stmt = select(Package)
    if status == UNVERIFIED:
        stmt = stmt.where(new_clause(session))
    elif status:  # the status that applies: the package's own decision, else the namespace rule above it
        stmt = stmt.where(effective_status_clause(session) == Status(status), ~new_clause(session))
    if origin:
        stmt = stmt.where(Package.origin == origin)
    if new is not None:
        stmt = stmt.where(new_clause(session) if new else ~new_clause(session))
    if q:
        stmt = stmt.where(func.lower(Package.key).like(f"%{q.lower()}%"))
    total = session.scalar(select(func.count()).select_from(stmt.subquery()))
    pkgs = session.scalars(stmt.options(selectinload(Package.versions)).order_by(Package.key)
                           .offset(offset).limit(limit)).all()
    return {
        "total": total, "limit": limit, "offset": offset,
        "packages": [
            {**package_rule(p).model_dump(mode="json"), "status": p.shown_status, "new": p.is_new,
             "first_seen_at": p.first_seen_at, "reviewed_at": p.reviewed_at}
            for p in pkgs
        ],
    }


@router.get("/submissions", summary="SBOM history of a project, newest first")
def list_submissions(
    session: DB, client: Client,
    project: Annotated[str, Query(description="Project path, e.g. acme/payments/api", max_length=500)],
    ref: Annotated[str, Query(description="Only SBOMs from this branch or tag", max_length=255)] = "",
    limit: Annotated[int, Query(ge=1, le=1000)] = 100, offset: Annotated[int, Query(ge=0)] = 0,
):
    try:
        path = normalise_project_path(project)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    proj = session.scalar(select(Project).where(Project.path == path))
    if proj is None:
        raise HTTPException(404, "No such project")
    stmt = select(SbomSubmission).where(SbomSubmission.project_id == proj.id)
    if ref:
        stmt = stmt.where(SbomSubmission.ref == ref)
    total = session.scalar(select(func.count()).select_from(stmt.subquery()))
    subs = session.scalars(stmt.order_by(SbomSubmission.received_at.desc(), SbomSubmission.id.desc())
                           .offset(offset).limit(limit)).all()
    return _json({"total": total, "limit": limit, "offset": offset,
                  "submissions": [history.as_json(s, path) for s in subs]})


@router.get("/submissions/{submission_id}", summary="One SBOM as it was: the result per dependency, and what changed")
def get_submission(session: DB, client: Client, submission_id: int):
    sub = session.get(SbomSubmission, submission_id, options=[selectinload(SbomSubmission.project)])
    if sub is None:
        raise HTTPException(404, "No such submission")
    deps = history.snapshot(session, sub)
    ch = history.changes(session, sub, deps)
    return _json({**history.as_json(sub, sub.project.path),
                  "dependencies": [history.dep_json(d) for d in deps],
                  "changes": {"previous_id": ch.previous.id if ch.previous else None,
                              "added": [history.dep_json(d) for d in ch.added],
                              "removed": [history.dep_json(d) for d in ch.removed],
                              "status_changed": [{"purl": b.purl, "before": a.status, "now": b.status,
                                                  "reason": b.reason} for a, b in ch.changed if a.status != b.status],
                              "license_changed": [{"purl": b.purl, "before": a.license, "now": b.license}
                                                  for a, b in ch.changed if a.license != b.license],
                              "new_licenses": ch.new_licences}})


@router.get("/licenses", summary="Licences in use, whether each is approved, and what the licence policy blocks")
def list_licences(session: DB, client: Client):
    return {
        "policy": licenses.enabled(),
        "licenses": [asdict(u) for u in licenses.usage(session)],
        "rules": [{"license": r.license, "project": r.project_prefix, "approved": r.approved, "note": r.note}
                  for r in session.scalars(select(LicenseRule).order_by(LicenseRule.license, LicenseRule.project_prefix))],
        "blocked_projects": licenses.blocked_projects(session),
    }


@router.get("/licenses/{licence}/projects", summary="Projects whose latest SBOM uses a licence, with the packages")
def licence_projects(session: DB, client: Client, licence: str):
    from sqlalchemy.dialects.postgresql import array

    rows = session.execute(licenses.current_rows().add_columns(Package.key, PackageVersion.version)
                           .join(Package, Package.id == PackageVersion.package_id)
                           .where(licenses.version_ids_column().contains(array([licence])))
                           .order_by(Project.path, Package.key)).all()
    out: dict[str, list] = {}
    for path, expr, _pkg, _ver, key, version in rows:
        out.setdefault(path, []).append({"purl": f"{key}@{version}" if version else key, "license": expr or licenses.UNKNOWN})
    return [{"project": p, "dependencies": deps} for p, deps in out.items()]


@router.get("/policy", summary="Export all decisions as JSON")
def export(session: DB, client: Client, include_unreviewed: bool = False):
    doc = export_policy(session, include_unreviewed)
    return JSONResponse(doc.model_dump(mode="json"),
                        headers={"Content-Disposition": 'attachment; filename="sbominator-policy.json"'})


@router.post("/policy", summary="Import decisions (admin-scoped API key)")
def import_(session: DB, doc: PolicyDocument, key: Annotated[ApiKey, Depends(admin_api_key)],
            reason: Annotated[str, Query(min_length=1, max_length=2000, pattern=r"\S",
                                         description="Why the import is made, e.g. 'Copy from test to production'. "
                                                     "Kept in the audit log with every change the import makes.")],
            dry_run: bool = False):
    return import_policy(session, doc, actor=None, reason=reason, dry_run=dry_run, source=f"api key {key.name}")
