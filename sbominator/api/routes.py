from typing import Annotated, Literal

import json
from dataclasses import asdict, is_dataclass
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import selectinload

from sbominator.config import get_settings
from sbominator.db import session_scope
from sbominator.deps import DB, admin_api_key, api_client, api_key
from sbominator.models import (
    UNVERIFIED,
    ApiKey,
    Origin,
    Package,
    PackageVersion,
    ProjectDependency,
    SbomSubmission,
    Status,
    User,
)
from sbominator.services.osv import scan, scan_versions_by_id
from sbominator.services import ingest
from sbominator.services.evaluate import check, normalise_project_path, submit
from sbominator.services.namespaces import new_clause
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
        raw = b""
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > limit:
                break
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


def _check(raw: bytes) -> Response:
    parsed = _parse(raw)
    with session_scope() as session:
        report = check(session, parsed)
    return _json(report)


@router.post("/check", summary="Evaluate an SBOM without storing anything")
async def check_sbom(request: Request, client: Client):
    raw = await _read_sbom(request)
    # parsing and database work run in a thread, so the event loop keeps serving other requests
    return await run_in_threadpool(_check, raw)


def _verdict_then_queue(raw: bytes, path: str, key_id: int | None) -> Response:
    """The fast path: the same read-only evaluation as /check, then one INSERT into the ingest queue."""
    parsed = _parse(raw)
    with session_scope() as session:
        report = check(session, parsed)
        report.job_id = ingest.enqueue(session, parsed, path, key_id)
    report.project = path
    return _json(report)


def _submit_inline(raw: bytes, path: str, key_id: int | None, wait_for_vulnerabilities: bool,
                   background: BackgroundTasks) -> Response:
    parsed = _parse(raw)
    with session_scope() as session:
        report = submit(session, parsed, path, api_key_id=key_id)
        version_ids = list(session.scalars(select(ProjectDependency.version_id).where(
            ProjectDependency.last_submission_id == report.submission_id)))
        if not get_settings().osv_enabled or not version_ids:
            return _json(report)
        if not wait_for_vulnerabilities:
            background.add_task(scan_versions_by_id, version_ids)
            return _json(report)
        versions = session.scalars(select(PackageVersion).options(selectinload(PackageVersion.package))
                                   .where(PackageVersion.id.in_(version_ids))).all()
        scan(session, versions)
        session.expire_all()
        again = check(session, parsed)
        for new, old in zip(again.dependencies, report.dependencies):
            new.first_seen = old.first_seen
        again.project, again.submission_id = report.project, report.submission_id
        sub = session.get(SbomSubmission, report.submission_id)
        sub.verdict, sub.blocked_count, sub.new_count = Status(again.verdict), again.blocked, again.new
        session.commit()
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
):
    try:
        path = normalise_project_path(project)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    raw = await _read_sbom(request)
    key_id = client.id
    if get_settings().ingest == "queue" and not wait_for_vulnerabilities:
        return await run_in_threadpool(_verdict_then_queue, raw, path, key_id)
    return await run_in_threadpool(_submit_inline, raw, path, key_id, wait_for_vulnerabilities, background)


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
        wanted = Status(status)
        by_rule = [p.id for p in session.scalars(select(Package).where(Package.reviewed_at.is_(None),
                                                                        ~new_clause(session)))
                   if p.effective_status == wanted]
        stmt = stmt.where(or_(and_(Package.reviewed_at.is_not(None), Package.status == wanted),
                              Package.id.in_(by_rule)))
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


@router.get("/policy", summary="Export all decisions as JSON")
def export(session: DB, client: Client, include_unreviewed: bool = False):
    doc = export_policy(session, include_unreviewed)
    return JSONResponse(doc.model_dump(mode="json"),
                        headers={"Content-Disposition": 'attachment; filename="sbominator-policy.json"'})


@router.post("/policy", summary="Import decisions (admin-scoped API key)")
def import_(session: DB, doc: PolicyDocument, key: Annotated[ApiKey, Depends(admin_api_key)],
            dry_run: bool = False):
    return import_policy(session, doc, actor=None, dry_run=dry_run, source=f"api key {key.name}")
