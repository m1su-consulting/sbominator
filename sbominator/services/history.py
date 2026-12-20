"""SBOM history: what a project used at each SBOM, where the SBOM came from, and what changed since the one before."""

from dataclasses import dataclass, field

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from sbominator.models import SbomSubmission, SubmissionDependency


@dataclass
class Changes:
    previous: SbomSubmission | None
    added: list[SubmissionDependency] = field(default_factory=list)
    removed: list[SubmissionDependency] = field(default_factory=list)
    changed: list[tuple[SubmissionDependency, SubmissionDependency]] = field(default_factory=list)  # (before, now)

    @property
    def any(self) -> bool:
        return bool(self.added or self.removed or self.changed)


def snapshot(session: Session, sub: SbomSubmission) -> list[SubmissionDependency]:
    return list(session.scalars(select(SubmissionDependency).where(SubmissionDependency.submission_id == sub.id)
                                .order_by(SubmissionDependency.purl)))


def previous(session: Session, sub: SbomSubmission) -> SbomSubmission | None:
    """The project's SBOM just before this one, of the same branch when the branch is known."""
    stmt = select(SbomSubmission).where(
        SbomSubmission.project_id == sub.project_id,
        or_(SbomSubmission.received_at < sub.received_at,
            and_(SbomSubmission.received_at == sub.received_at, SbomSubmission.id < sub.id)))
    if sub.ref:
        stmt = stmt.where(SbomSubmission.ref == sub.ref)
    return session.scalars(stmt.order_by(SbomSubmission.received_at.desc(), SbomSubmission.id.desc()).limit(1)).first()


def changes(session: Session, sub: SbomSubmission, now: list[SubmissionDependency] | None = None) -> Changes:
    prev = previous(session, sub)
    out = Changes(prev)
    if prev is None:
        return out
    before = {d.purl: d for d in snapshot(session, prev)}
    after = {d.purl: d for d in (now if now is not None else snapshot(session, sub))}
    if not before or not after:  # pruned, or from before history was kept: nothing to compare
        return out
    out.added = [after[p] for p in sorted(after.keys() - before.keys())]
    out.removed = [before[p] for p in sorted(before.keys() - after.keys())]
    out.changed = [(before[p], after[p]) for p in sorted(after.keys() & before.keys())
                   if before[p].status != after[p].status]
    return out


def as_json(sub: SbomSubmission, path: str) -> dict:
    return {"id": sub.id, "project": path, "received_at": sub.received_at, "verdict": sub.verdict.value,
            "ref": sub.ref, "commit": sub.commit_sha, "pipeline_url": sub.pipeline_url,
            "format": sub.format, "spec_version": sub.spec_version, "total": sub.component_count,
            "new": sub.new_count, "blocked": sub.blocked_count}


def dep_json(d: SubmissionDependency) -> dict:
    return {"purl": d.purl, "status": d.status, "reason": d.reason, "new": d.new,
            "vulnerabilities": d.vulnerabilities}
