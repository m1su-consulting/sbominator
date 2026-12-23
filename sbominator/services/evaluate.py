"""Judge an SBOM against the allow/block list, optionally recording it for a project."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import Integer, String, any_, bindparam, delete, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from sbominator.config import get_settings
from sbominator.models import (
    Origin,
    Package,
    PackageVersion,
    Project,
    ProjectDependency,
    RangeRule,
    SbomSubmission,
    SubmissionDependency,
    UNVERIFIED,
    Status,
    Vulnerability,
    VersionVulnerability,
    VulnerabilityException,
)
from sbominator.services import licenses
from sbominator.services.namespaces import is_internal_namespace, most_specific, rules_for
from sbominator.services.osv import severity_rank
from sbominator.services.ranges import decide, is_unverified
from sbominator.services.sbom import Dependency, ParsedSbom


@dataclass
class DependencyResult:
    purl: str
    package: str
    version: str
    status: str  # allowed | blocked | unverified (passes, but nobody has decided on it yet)
    new: bool  # nobody has decided on this package or a namespace above it yet
    first_seen: bool  # never seen before this SBOM
    origin: str
    reason: str
    note: str = ""
    vulnerabilities: list[dict] = field(default_factory=list)  # known from OSV.dev, worst first
    license: str = ""  # SPDX expression, or "unknown" (ADR 0011)


@dataclass
class Report:
    verdict: str
    format: str
    spec_version: str
    total: int
    blocked: int
    new: int
    dependencies: list[DependencyResult]
    project: str | None = None
    submission_id: int | None = None  # set when the SBOM was registered before answering
    job_id: int | None = None  # set when a worker registers it right after answering

    def to_dict(self) -> dict:
        return asdict(self)


def origin_for(dep: Dependency, session: Session | None = None) -> Origin:
    """In-house if a namespace is marked in-house in the UI, or the purl matches SBOMINATOR_INTERNAL_PURL_PREFIXES."""
    key = dep.package_key.lower()
    if any(key.startswith(p) for p in get_settings().internal_prefixes):
        return Origin.internal
    if is_internal_namespace(session, dep.purl_type, dep.namespace.replace("%40", "@")):
        return Origin.internal
    return Origin.third_party


def _judge(dep: Dependency, pkg: Package | None, ver: PackageVersion | None, first_seen: bool,
           session: Session | None = None) -> DependencyResult:
    if pkg is None:
        probe = Package(key=dep.package_key, purl_type=dep.purl_type, namespace=dep.namespace, name=dep.name)
        ns = most_specific(rules_for(session, dep.purl_type), probe)
        if ns is not None:
            return DependencyResult(
                dep.purl, dep.package_key, dep.version, ns.status.value, True, True,
                origin_for(dep, session).value, f"unknown package, namespace {ns.prefix} {ns.status.value}", ns.note,
            )
        return DependencyResult(
            dep.purl, dep.package_key, dep.version, UNVERIFIED, True, True,
            origin_for(dep, session).value, "unknown package, allowed until blocked",
        )
    status, reason, rule = decide(pkg, ver, dep.version)
    if ver is not None and ver.status_override is not None:
        note = ver.note
    elif isinstance(rule, Vulnerability):
        note = rule.summary
    elif rule is not None:
        note = rule.note
    else:
        note = pkg.note
    shown = status.value
    if is_unverified(pkg, ver, status, rule):
        shown, reason = UNVERIFIED, "not yet reviewed, allowed until blocked"
    new = pkg.is_new
    vulns = sorted(ver.vulnerabilities, key=lambda v: -severity_rank(v.severity)) if ver is not None else []
    accepted = ver.accepted_vulnerabilities if ver is not None else {}
    return DependencyResult(
        dep.purl, dep.package_key, dep.version, shown, new, first_seen,
        pkg.origin.value, reason, note,
        [{"id": v.id, "severity": v.severity, "cvss_score": v.cvss_score, "cvss_vector": v.cvss_vector,
          "summary": v.summary, "aliases": v.aliases, "url": v.url,
          "accepted": _accepted(accepted.get(v.id))}
         for v in vulns],
    )


def _accepted(e: "VulnerabilityException | None") -> dict | None:
    """Why a vulnerability doesn't block: the exception someone made for it, or None."""
    if e is None:
        return None
    return {"reason": e.reason, "expires_on": e.expires_on.isoformat() if e.expires_on else None,
            "version": e.version}


def _licence(result: DependencyResult, dep: Dependency, ver: PackageVersion | None, project: str | None,
             rules: dict | None) -> DependencyResult:
    """Add the licence, and with the licence policy on block what isn't approved for the project (ADR 0011).

    Nothing about the dependency itself overrides this: an allowed package with a licence nobody approved is
    blocked too (FR-62). The SBOM's licence counts; without one, the one recorded from an earlier SBOM."""
    result.license = dep.license or (ver.license if ver is not None else "") or licenses.UNKNOWN
    if rules is None:
        return result
    missing = licenses.not_approved(result.license, project, rules)
    if missing and result.status != Status.blocked.value:
        result.status, result.reason, result.note = Status.blocked.value, licenses.reason(missing), ""
    return result


def _report(parsed: ParsedSbom, results: list[DependencyResult]) -> Report:
    blocked = sum(r.status == Status.blocked.value for r in results)
    return Report(
        verdict=Status.blocked.value if blocked else Status.allowed.value,
        format=parsed.format,
        spec_version=parsed.spec_version,
        total=len(results),
        blocked=blocked,
        new=sum(r.new for r in results),
        dependencies=results,
    )


def _any(column, values: list, type_):
    """column = ANY(:array): one bound parameter however many values (an IN list costs one per value)."""
    return column == any_(bindparam(None, values, type_=ARRAY(type_)))


def load_for_verdict(session: Session, deps: list[Dependency]
                     ) -> tuple[dict[str, Package], dict[tuple[int, str], PackageVersion]]:
    """Packages and versions of an SBOM with their rules, vulnerabilities and exceptions, in five queries."""
    keys = list({d.package_key for d in deps})
    if not keys:
        return {}, {}
    pkgs = {p.key: p for p in session.scalars(select(Package).where(_any(Package.key, keys, String)))}
    if not pkgs:
        return pkgs, {}
    by_id = {p.id: p for p in pkgs.values()}
    rules: dict[int, list[RangeRule]] = {}
    for r in session.scalars(select(RangeRule).where(_any(RangeRule.package_id, list(by_id), Integer))
                             .order_by(RangeRule.id)):
        rules.setdefault(r.package_id, []).append(r)
    exceptions: dict[int, list[VulnerabilityException]] = {}
    for e in session.scalars(select(VulnerabilityException)
                             .where(_any(VulnerabilityException.package_id, list(by_id), Integer))
                             .order_by(VulnerabilityException.id)):
        exceptions.setdefault(e.package_id, []).append(e)
    for pid, p in by_id.items():
        set_committed_value(p, "range_rules", rules.get(pid, []))
        set_committed_value(p, "vuln_exceptions", exceptions.get(pid, []))

    wanted = {(pkgs[d.package_key].id, d.version) for d in deps if d.package_key in pkgs}
    vers: dict[tuple[int, str], PackageVersion] = {}
    for v in session.scalars(select(PackageVersion).where(
            _any(PackageVersion.package_id, list({p for p, _ in wanted}), Integer),
            _any(PackageVersion.version, list({v for _, v in wanted}), String))):
        if (v.package_id, v.version) in wanted:
            vers[(v.package_id, v.version)] = v
    vulns: dict[int, list[Vulnerability]] = {}
    if vers:
        ids = [v.id for v in vers.values()]
        for vid, vuln in session.execute(
                select(VersionVulnerability.version_id, Vulnerability)
                .join(Vulnerability, Vulnerability.id == VersionVulnerability.vulnerability_id)
                .where(_any(VersionVulnerability.version_id, ids, Integer)).order_by(Vulnerability.id)):
            vulns.setdefault(vid, []).append(vuln)
    for v in vers.values():
        set_committed_value(v, "vulnerabilities", vulns.get(v.id, []))
    return pkgs, vers


def check(session: Session, parsed: ParsedSbom, project: str | None = None) -> Report:
    """Evaluate without writing anything. Licence rules for a project path apply when it is given (ADR 0011)."""
    pkgs, vers = load_for_verdict(session, parsed.dependencies)
    rules = licenses.rules(session) if licenses.enabled() else None
    results = []
    for d in parsed.dependencies:
        pkg = pkgs.get(d.package_key)
        ver = vers.get((pkg.id, d.version)) if pkg else None
        results.append(_licence(_judge(d, pkg, ver, first_seen=pkg is None or ver is None, session=session),
                                d, ver, project, rules))
    return _report(parsed, results)


def _record_licence(ver: PackageVersion, given: str) -> None:
    """Keep the licence the SBOM names on the version (FR-66); "unknown" only until an SBOM names a real one."""
    if given and given != ver.license and (given != licenses.UNKNOWN or not ver.license):
        ver.license, ver.license_ids = given, licenses.ids(given)
    elif not ver.license:
        ver.license, ver.license_ids = licenses.UNKNOWN, [licenses.UNKNOWN]


def normalise_project_path(path: str) -> str:
    parts = [p for p in path.strip().strip("/").split("/") if p]
    if not parts:
        raise ValueError("Project path must not be empty")
    return "/".join(parts)


def _notify(session: Session, path: str, report: Report, results: list[DependencyResult], created: set[str],
            last: "SbomSubmission | None", latest: bool, rules: dict | None) -> None:
    """Tell the security role about packages nobody had seen before and about a project that just became blocked,
    and the license role about licences the project didn't use before that aren't approved for it."""
    from sbominator.services import notify

    if latest and rules is not None:
        before: set[str] = set()
        if last is not None:
            for expr in session.scalars(select(SubmissionDependency.license.distinct())
                                        .where(SubmissionDependency.submission_id == last.id)):
                before.update(licenses.not_approved(expr or licenses.UNKNOWN, path, rules))
        now = {m for r in results for m in licenses.not_approved(r.license, path, rules)}
        if now - before:
            notify.record(session, "license_not_approved", {"project": path, "licenses": sorted(now - before)},
                          project_path=path)

    fresh = sorted({r.purl for r in results if r.new and r.package in created})
    if fresh:
        notify.record(session, "new_dependencies", {"project": path, "count": len(fresh), "packages": fresh[:200]},
                      project_path=path)
    was_blocked = last is not None and last.verdict == Status.blocked
    if latest and report.verdict == Status.blocked.value and not was_blocked:
        blocked = [{"purl": r.purl, "reason": r.reason} for r in results if r.status == Status.blocked.value]
        notify.record(session, "sbom_blocked", {"project": path, "count": len(blocked), "blocked": blocked[:50]},
                      project_path=path)


META_LIMITS = {"ref": 255, "commit_sha": 64, "pipeline_url": 1000}


def clean_meta(ref: str = "", commit: str = "", pipeline_url: str = "") -> dict:
    """Where an SBOM came from, as a pipeline tells it. A pipeline URL must be http(s), so it is safe as a link."""
    url = pipeline_url.strip()
    if url and not url.lower().startswith(("https://", "http://")):
        raise ValueError("pipeline_url must start with https:// or http://")
    meta = {"ref": ref.strip(), "commit_sha": commit.strip(), "pipeline_url": url}
    for k, limit in META_LIMITS.items():
        if len(meta[k]) > limit:
            raise ValueError(f"{'commit' if k == 'commit_sha' else k} is longer than {limit} characters")
    return meta


def record_snapshot(session: Session, submission_id: int, results: list[DependencyResult]) -> None:
    """Keep the result per dependency for the history, replacing an earlier snapshot of the same SBOM."""
    session.execute(delete(SubmissionDependency).where(SubmissionDependency.submission_id == submission_id))
    rows = {r.purl: dict(submission_id=submission_id, purl=r.purl[:2000], status=r.status, reason=r.reason,
                         new=r.new, license=(r.license or "")[:1000], vulnerabilities=[{"id": v["id"], "severity": v["severity"],
                                                      "cvss_score": v.get("cvss_score")} for v in r.vulnerabilities])
            for r in results}
    if rows:
        session.execute(insert(SubmissionDependency).values(list(rows.values())).on_conflict_do_nothing())


def prune_history(session: Session) -> int:
    """Forget per-dependency snapshots older than SBOMINATOR_HISTORY_RETENTION_DAYS. The summaries stay."""
    days = get_settings().history_retention_days
    if not days:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    old = select(SbomSubmission.id).where(SbomSubmission.received_at < cutoff)
    n = session.execute(delete(SubmissionDependency).where(SubmissionDependency.submission_id.in_(old))).rowcount
    session.commit()
    return n or 0


def submit(session: Session, parsed: ParsedSbom, project_path: str, api_key_id: int | None = None,
           received_at: datetime | None = None, meta: dict | None = None) -> Report:
    """Evaluate, register unseen packages/versions as allowed-but-new, and record usage for the project."""
    now = received_at or datetime.now(timezone.utc)
    path = normalise_project_path(project_path)

    session.execute(insert(Project).values(path=path).on_conflict_do_nothing(index_elements=["path"]))
    # lock the project row: two workers handling SBOMs for the same project take turns
    project = session.scalars(select(Project).where(Project.path == path).with_for_update()).one()
    last = session.get(SbomSubmission, project.last_submission_id) if project.last_submission_id else None
    latest = last is None or last.received_at <= now

    deps = parsed.dependencies
    keys = list({d.package_key: d for d in deps}.values())
    key_list = [d.package_key for d in keys]
    existing_pkgs = set(session.scalars(select(Package.key).where(_any(Package.key, key_list, String)))) \
        if keys else set()
    missing = [d for d in keys if d.package_key not in existing_pkgs]
    if missing:
        session.execute(
            insert(Package)
            .values([
                dict(key=d.package_key, purl_type=d.purl_type, namespace=d.namespace, name=d.name,
                     origin=origin_for(d, session), status=Status.allowed, note="")
                for d in missing
            ])
            .on_conflict_do_nothing(index_elements=["key"])
        )
    ids = {k: i for k, i in session.execute(select(Package.key, Package.id).where(_any(Package.key, key_list, String)))} \
        if keys else {}
    pairs = list(dict.fromkeys((ids[d.package_key], d.version) for d in deps))
    existing_vers: set[tuple[int, str]] = set()
    if pairs:
        existing_vers = {tuple(r) for r in session.execute(
            select(PackageVersion.package_id, PackageVersion.version).where(
                _any(PackageVersion.package_id, list({p for p, _ in pairs}), Integer),
                _any(PackageVersion.version, list({v for _, v in pairs}), String)))}
        new_pairs = [p for p in pairs if p not in existing_vers]
        if new_pairs:
            session.execute(
                insert(PackageVersion)
                .values([dict(package_id=p, version=v, note="") for p, v in new_pairs])
                .on_conflict_do_nothing(index_elements=["package_id", "version"])
            )
    pkgs, vers = load_for_verdict(session, deps)

    rules = licenses.rules(session) if licenses.enabled() else None
    results = []
    for d in deps:
        pkg = pkgs[d.package_key]
        ver = vers[(pkg.id, d.version)]
        first = d.package_key not in existing_pkgs or (pkg.id, d.version) not in existing_vers
        results.append(_licence(_judge(d, pkg, ver, first_seen=first), d, ver, path, rules))
        _record_licence(ver, d.license)
    report = _report(parsed, results)

    sub = SbomSubmission(
        project_id=project.id, format=parsed.format, spec_version=parsed.spec_version,
        component_count=report.total, new_count=report.new, blocked_count=report.blocked,
        verdict=Status(report.verdict), api_key_id=api_key_id, received_at=now, **(meta or {}),
    )
    session.add(sub)
    session.flush()
    record_snapshot(session, sub.id, results)

    version_ids = list({v.id for v in vers.values() if (v.package_id, v.version) in set(pairs)})
    if version_ids:
        stmt = insert(ProjectDependency).values([
            dict(project_id=project.id, version_id=vid, first_seen_at=now, last_seen_at=now, last_submission_id=sub.id)
            for vid in version_ids
        ])
        if latest:
            stmt = stmt.on_conflict_do_update(index_elements=["project_id", "version_id"],
                                              set_=dict(last_seen_at=now, last_submission_id=sub.id))
        else:  # an older SBOM processed late: record it, but keep the newer one as the project's current state
            stmt = stmt.on_conflict_do_nothing(index_elements=["project_id", "version_id"])
        session.execute(stmt)
    _notify(session, path, report, results, {d.package_key for d in missing}, last, latest, rules)
    if latest:
        project.last_submission_id = sub.id
    session.commit()

    report.project = path
    report.submission_id = sub.id
    return report
