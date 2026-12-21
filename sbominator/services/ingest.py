"""Queue between the fast verdict and the slower registration of an SBOM.

POST /api/v1/sbom judges the SBOM read-only (like /check) and stores it here in one INSERT. A worker
(`python -m sbominator.worker`, or a thread in the web process) then registers new packages and versions,
records the submission for the project and looks up vulnerabilities. Unknown dependencies are allowed
until someone blocks them, so registering them later never changes the verdict that was given.

The queue is a Postgres table read with SELECT ... FOR UPDATE SKIP LOCKED, so any number of workers can
run side by side; NOTIFY wakes them up as soon as a job arrives.
"""

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session, selectinload

from sbominator.config import get_settings
from sbominator.models import IngestJob, PackageVersion, ProjectDependency
from sbominator.services.sbom import Dependency, ParsedSbom

log = logging.getLogger(__name__)
CHANNEL = "sbominator_ingest"
MAX_ATTEMPTS = 5


def to_payload(parsed: ParsedSbom) -> dict:
    return {"format": parsed.format, "spec_version": parsed.spec_version,
            "dependencies": [[d.package_key, d.purl_type, d.namespace, d.name, d.version, d.license]
                             for d in parsed.dependencies]}


def from_payload(payload: dict) -> ParsedSbom:
    # jobs queued by a version before licences have five fields; Dependency's default fills in the licence
    return ParsedSbom(payload["format"], payload["spec_version"],
                      [Dependency(*d) for d in payload["dependencies"]])


def enqueue(session: Session, parsed: ParsedSbom, project_path: str, api_key_id: int | None,
            meta: dict | None = None) -> int:
    job = IngestJob(project_path=project_path, payload={**to_payload(parsed), "meta": meta or {}}, api_key_id=api_key_id,
                    received_at=datetime.now(timezone.utc), attempts=0, last_error="")
    session.add(job)
    session.flush()
    session.execute(text(f"NOTIFY {CHANNEL}"))
    session.commit()
    return job.id


def process_one(session: Session) -> bool:
    """Handle the oldest due job. Returns False when there was nothing to do."""
    from sbominator.services.evaluate import submit
    from sbominator.services.osv import scan

    now = datetime.now(timezone.utc)
    job = session.scalars(select(IngestJob).where(IngestJob.run_after <= now, IngestJob.attempts < MAX_ATTEMPTS)
                          .order_by(IngestJob.id).limit(1).with_for_update(skip_locked=True)).first()
    if job is None:
        session.rollback()
        return False
    job_id = job.id
    parsed, path, key_id, received = from_payload(job.payload), job.project_path, job.api_key_id, job.received_at
    meta = job.payload.get("meta") or {}
    try:
        # delete the job in the same transaction that submit() commits: done exactly once, or not at all
        session.delete(job)
        session.flush()
        report = submit(session, parsed, path, key_id, received_at=received, meta=meta)
    except Exception as e:  # noqa: BLE001 - keep the job, retry later with back-off
        session.rollback()
        log.exception("Ingest job %s failed", job_id)
        job = session.get(IngestJob, job_id)
        if job is not None:
            job.attempts += 1
            job.last_error = str(e)[:2000]
            job.run_after = now + timedelta(seconds=30 * 2 ** job.attempts)
            session.commit()
        return True
    if get_settings().osv_enabled:
        versions = session.scalars(
            select(PackageVersion).options(selectinload(PackageVersion.package))
            .join(ProjectDependency, ProjectDependency.version_id == PackageVersion.id)
            .where(ProjectDependency.last_submission_id == report.submission_id)).all()
        try:
            scan(session, versions)
        except Exception:  # noqa: BLE001 - vulnerability data is best effort
            session.rollback()
            log.exception("Vulnerability scan after job %s failed", job_id)
    return True


def drain(session: Session, limit: int = 1000) -> int:
    """Process due jobs until none are left (or `limit` is reached). Returns how many were handled."""
    n = 0
    while n < limit and process_one(session):
        n += 1
    return n


def stats(session: Session) -> dict:
    pending = session.scalar(select(func.count()).select_from(IngestJob).where(IngestJob.attempts < MAX_ATTEMPTS))
    failed = session.scalar(select(func.count()).select_from(IngestJob).where(IngestJob.attempts >= MAX_ATTEMPTS))
    oldest = session.scalar(select(func.min(IngestJob.received_at)).where(IngestJob.attempts < MAX_ATTEMPTS))
    failed_jobs = session.scalars(select(IngestJob).where(IngestJob.attempts >= MAX_ATTEMPTS)
                                  .order_by(IngestJob.received_at.desc()).limit(20)).all() if failed else []
    return {"pending": pending or 0, "failed": failed or 0, "oldest": oldest, "failed_jobs": failed_jobs}


def retry(job: IngestJob) -> None:
    """Give a job that failed MAX_ATTEMPTS times a fresh start, e.g. after the cause has been fixed."""
    job.attempts = 0
    job.run_after = datetime.now(timezone.utc)
    job.last_error = ""
