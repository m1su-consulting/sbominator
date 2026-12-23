"""Known vulnerabilities from OSV.dev (https://osv.dev), stored per package version.

With SBOMINATOR_OSV_SOURCE=api (default) lookups go through the OSV batch API by purl. With
SBOMINATOR_OSV_SOURCE=local they are matched against an imported copy of the OSV database
(see services.osv_local), with no network access. Results are cached per version and refreshed
when older than SBOMINATOR_OSV_MAX_AGE_HOURS. Errors are logged and never fail a request.
"""

import logging
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import delete, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, selectinload

from sbominator import tls
from sbominator.config import get_settings
from sbominator.services import runtime_settings
from sbominator.models import PackageVersion, Vulnerability, VersionVulnerability

log = logging.getLogger(__name__)

SEVERITIES = ["UNKNOWN", "LOW", "MODERATE", "HIGH", "CRITICAL"]
_ALIASES = {"MEDIUM": "MODERATE", "MODERATE": "MODERATE", "LOW": "LOW", "HIGH": "HIGH", "CRITICAL": "CRITICAL"}
BATCH = 500
# purl types OSV knows about; others are skipped
SUPPORTED_TYPES = {"npm", "pypi", "maven", "golang", "cargo", "gem", "nuget", "composer", "hex", "pub",
                   "swift", "cocoapods", "conan", "deb", "apk", "rpm", "cran", "bitnami", "github"}


def severity_rank(sev: str | None) -> int:
    return SEVERITIES.index(sev) if sev in SEVERITIES else 0


def block_threshold() -> int | None:
    raw = runtime_settings.block_on_severity().strip().upper()
    if not raw:
        return None
    sev = _ALIASES.get(raw)
    if sev is None:
        raise ValueError(f"SBOMINATOR_BLOCK_ON_SEVERITY must be LOW, MODERATE, HIGH or CRITICAL, not {raw!r}")
    return severity_rank(sev)


def blocking_vulnerability(ver: PackageVersion | None) -> Vulnerability | None:
    """The worst vulnerability that blocks the version: severity at or above SBOMINATOR_BLOCK_ON_SEVERITY, or a
    CVSS base score at or above SBOMINATOR_BLOCK_ON_CVSS. None when both are off (the default: only report).
    A vulnerability someone has accepted for the package (and version) doesn't block while the exception lasts."""
    threshold, cvss = block_threshold(), runtime_settings.block_on_cvss()
    if (threshold is None and cvss is None) or ver is None:
        return None
    hits = [v for v in ver.vulnerabilities
            if ((threshold is not None and severity_rank(v.severity) >= threshold)
                or (cvss is not None and v.cvss_score is not None and v.cvss_score >= cvss))
            and ver.package.accepted(v, ver.version) is None]
    return max(hits, key=lambda v: (severity_rank(v.severity), v.cvss_score or 0), default=None)


def cvss_of(doc: dict) -> tuple[float | None, str | None]:
    """Base score and vector of the newest CVSS version in an OSV record (4.0 before 3.x before 2.0)."""
    best: tuple[tuple, float, str] | None = None
    for s in doc.get("severity") or []:
        vector = (s.get("score") or "").strip()
        try:
            if vector.startswith("CVSS:4"):
                from cvss import CVSS4

                rank, score = (4, 0), float(CVSS4(vector).base_score)
            elif vector.startswith("CVSS:3"):
                from cvss import CVSS3

                rank, score = (3, int(vector[7:8] or 0)), float(CVSS3(vector).scores()[0])
            elif s.get("type") == "CVSS_V2" and vector:
                from cvss import CVSS2

                rank, score = (2, 0), float(CVSS2(vector).scores()[0])
            else:
                continue
        except Exception:  # malformed vector
            continue
        if len(vector) <= 200 and (best is None or rank > best[0]):
            best = (rank, score, vector)
    return (best[1], best[2]) if best else (None, None)


def severity_of(doc: dict) -> str:
    """Severity from an OSV record: the database's own label (GHSA) or the highest CVSS score."""
    label = (doc.get("database_specific") or {}).get("severity")
    if isinstance(label, str) and label.upper() in _ALIASES:
        return _ALIASES[label.upper()]
    best = "UNKNOWN"
    for s in doc.get("severity") or []:
        vector = s.get("score", "")
        try:
            if vector.startswith("CVSS:4"):
                from cvss import CVSS4

                sev = CVSS4(vector).severity
            elif vector.startswith("CVSS:3"):
                from cvss import CVSS3

                sev = CVSS3(vector).severities()[0]
            else:
                continue
        except Exception:  # malformed vector
            continue
        sev = _ALIASES.get(str(sev).upper(), "UNKNOWN")
        if severity_rank(sev) > severity_rank(best):
            best = sev
    return best


def _ts(v: str | None) -> datetime | None:
    if not v:
        return None
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None


class OsvClient:
    def __init__(self, base_url: str | None = None, transport: httpx.BaseTransport | None = None):
        self.http = httpx.Client(base_url=base_url or get_settings().osv_url, timeout=get_settings().osv_timeout_seconds,
                                 transport=transport, headers={"User-Agent": "sbominator"}, verify=tls.context())

    def query(self, purls: list[str]) -> dict[str, list[str]]:
        """purl@version -> vulnerability ids."""
        out: dict[str, list[str]] = {}
        for i in range(0, len(purls), BATCH):
            chunk = purls[i: i + BATCH]
            pending = [(p, None) for p in chunk]
            while pending:
                body = {"queries": [{"package": {"purl": p}, **({"page_token": t} if t else {})} for p, t in pending]}
                r = self.http.post("/v1/querybatch", json=body)
                r.raise_for_status()
                nxt = []
                # strict: a short answer must fail the lookup, not mark the missing packages as free of vulnerabilities
                for (purl, _), res in zip(pending, r.json().get("results", []), strict=True):
                    out.setdefault(purl, []).extend(v["id"] for v in res.get("vulns", []) or [])
                    if res.get("next_page_token"):
                        nxt.append((purl, res["next_page_token"]))
                pending = nxt
        return out

    def get(self, vuln_id: str) -> dict:
        r = self.http.get(f"/v1/vulns/{vuln_id}")
        r.raise_for_status()
        return r.json()


def _osv_purl(ver: PackageVersion) -> str | None:
    if not ver.version or ver.package.purl_type not in SUPPORTED_TYPES:
        return None
    return f"{ver.package.key}@{ver.version}"


SCAN_BATCH = 1000  # versions looked up at a time by a full scan (K-10)


def scan(session: Session, versions: Iterable[PackageVersion] | None = None, force: bool = False,
         client: OsvClient | None = None) -> dict:
    """Look up vulnerabilities for versions not checked recently (or all given, with force)."""
    settings = get_settings()
    stats = {"checked": 0, "vulnerable": 0, "new_vulnerabilities": 0, "error": None}
    if not settings.osv_enabled:
        stats["error"] = "disabled"
        return stats
    cutoff = datetime.now(timezone.utc) - timedelta(hours=settings.osv_max_age_hours)
    if versions is not None:
        todo = [v for v in versions if force or v.vulns_checked_at is None or v.vulns_checked_at < cutoff]
        return _scan_batch(session, todo, cutoff, client, stats)
    # Everything due, a batch at a time, so the first scan of a large database doesn't hold every version at once
    last_id = 0
    while True:
        q = (select(PackageVersion).options(selectinload(PackageVersion.package))
             .where(PackageVersion.id > last_id).order_by(PackageVersion.id).limit(SCAN_BATCH))
        if not force:
            q = q.where(or_(PackageVersion.vulns_checked_at.is_(None), PackageVersion.vulns_checked_at < cutoff))
        batch = session.scalars(q).all()
        if not batch:
            return stats
        last_id = batch[-1].id
        _scan_batch(session, batch, cutoff, client, stats)
        if stats["error"]:
            return stats
        for v in batch:  # let go of the batch (the caller's own objects stay in the session)
            if v in session:
                session.expunge(v)


def _scan_batch(session: Session, todo: list[PackageVersion], cutoff: datetime, client: "OsvClient | None",
                stats: dict) -> dict:
    settings = get_settings()
    if settings.osv_source == "local":
        return _record(session, _scan_local(session, todo, stats), stats)
    by_purl = {p: v for v in todo if (p := _osv_purl(v))}
    if not by_purl:
        return stats
    client = client or OsvClient()
    try:
        found = client.query(list(by_purl))
        known = {v.id: v for v in session.scalars(select(Vulnerability).where(
            Vulnerability.id.in_({i for ids in found.values() for i in ids} or {""})))}
        stale = {v.id for v in known.values() if v.fetched_at is None or v.fetched_at < cutoff}
        for vid in ({i for ids in found.values() for i in ids} - set(known)) | stale:
            doc = client.get(vid)
            score, vector = cvss_of(doc)
            if vid not in known:
                stats["new_vulnerabilities"] += 1
            known[vid] = session.merge(Vulnerability(
                id=vid, summary=(doc.get("summary") or doc.get("details") or "")[:500],
                severity=severity_of(doc), cvss_score=score, cvss_vector=vector, aliases=doc.get("aliases") or [],
                published=_ts(doc.get("published")), modified=_ts(doc.get("modified")),
                fetched_at=datetime.now(timezone.utc)))
        session.flush()
    except (httpx.HTTPError, ValueError) as e:
        log.warning("OSV lookup failed: %s", e)
        session.rollback()
        stats["error"] = str(e)
        return stats
    return _record(session, {ver: found.get(purl, []) for purl, ver in by_purl.items()}, stats)


def _scan_local(session: Session, todo: list[PackageVersion], stats: dict) -> dict[PackageVersion, list[str]]:
    from sbominator.services.osv_local import lookup, osv_package

    todo = [v for v in todo if v.version and osv_package(v.package)]
    found = lookup(session, todo)
    return {v: found.get(v.id, []) for v in todo}


def _record(session: Session, found: dict[PackageVersion, list[str]], stats: dict) -> dict:
    now = datetime.now(timezone.utc)
    before: dict[int, set[str]] = {}
    if found:
        for vid, vuln in session.execute(select(VersionVulnerability.version_id, VersionVulnerability.vulnerability_id)
                                         .where(VersionVulnerability.version_id.in_([v.id for v in found]))):
            before.setdefault(vid, set()).add(vuln)
    added: dict[PackageVersion, set[str]] = {}
    for ver, vids in found.items():
        ids = sorted(set(vids))
        if new := set(ids) - before.get(ver.id, set()):
            added[ver] = new
        session.execute(delete(VersionVulnerability).where(VersionVulnerability.version_id == ver.id))
        if ids:
            session.execute(insert(VersionVulnerability).values(
                [{"version_id": ver.id, "vulnerability_id": i} for i in ids]).on_conflict_do_nothing())
            stats["vulnerable"] += 1
        ver.vulns_checked_at = now
        session.expire(ver, ["vulnerabilities"])
        stats["checked"] += 1
    if added:
        _notify_new(session, added)
    session.commit()
    return stats


def _notify_new(session: Session, added: dict[PackageVersion, set[str]]) -> None:
    """One notification per project that uses a version which just got a vulnerability."""
    from sbominator.models import Project, ProjectDependency
    from sbominator.services import notify

    vulns = {v.id: v for v in session.scalars(select(Vulnerability).where(
        Vulnerability.id.in_({i for ids in added.values() for i in ids})))}
    by_version = {v.id: v for v in added}
    rows = session.execute(select(ProjectDependency.version_id, Project.path).join(
        Project, Project.id == ProjectDependency.project_id).where(
        ProjectDependency.version_id.in_(list(by_version)),
        ProjectDependency.last_submission_id == Project.last_submission_id)).all()
    for version_id, path in rows:
        ver = by_version[version_id]
        items = sorted(({"id": i, "severity": vulns[i].severity if i in vulns else "UNKNOWN",
                         "cvss_score": vulns[i].cvss_score if i in vulns else None,
                         "summary": vulns[i].summary[:200] if i in vulns else ""} for i in added[ver]),
                       key=lambda x: -severity_rank(x["severity"]))
        notify.record(session, "vulnerability", {"project": path, "purl": f"{ver.package.key}@{ver.version}",
                                                 "vulnerabilities": items},
                      project_path=path, severity=items[0]["severity"])


def scan_versions_by_id(version_ids: list[int]) -> None:
    """Background task after an SBOM is received: runs in its own session."""
    from sbominator.db import get_session

    gen = get_session()
    session = next(gen)
    try:
        versions = session.scalars(select(PackageVersion).options(selectinload(PackageVersion.package))
                                   .where(PackageVersion.id.in_(version_ids))).all()
        scan(session, versions)
    except Exception:  # never let a background scan crash the worker
        log.exception("Vulnerability scan failed")
    finally:
        gen.close()
