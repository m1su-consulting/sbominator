"""Judge an SBOM against the allow/block list, optionally recording it for a project."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, selectinload

from sbominator.config import get_settings
from sbominator.models import (
    Origin,
    Package,
    PackageVersion,
    Project,
    ProjectDependency,
    SbomSubmission,
    Status,
    Vulnerability,
)
from sbominator.services.namespaces import is_internal_namespace, most_specific, rules_for
from sbominator.services.osv import severity_rank
from sbominator.services.ranges import decide
from sbominator.services.sbom import Dependency, ParsedSbom


@dataclass
class DependencyResult:
    purl: str
    package: str
    version: str
    status: str  # allowed | blocked
    new: bool  # nobody has decided on this package or a namespace above it yet
    first_seen: bool  # never seen before this SBOM
    origin: str
    reason: str
    note: str = ""
    vulnerabilities: list[dict] = field(default_factory=list)  # known from OSV.dev, worst first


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
    submission_id: int | None = None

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
            dep.purl, dep.package_key, dep.version, Status.allowed.value, True, True,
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
    if pkg.reviewed_at is None and rule is None:
        reason = "not yet reviewed, allowed until blocked" if status == Status.allowed else reason
    new = pkg.is_new
    vulns = sorted(ver.vulnerabilities, key=lambda v: -severity_rank(v.severity)) if ver is not None else []
    return DependencyResult(
        dep.purl, dep.package_key, dep.version, status.value, new, first_seen,
        pkg.origin.value, reason, note,
        [{"id": v.id, "severity": v.severity, "summary": v.summary, "aliases": v.aliases, "url": v.url}
         for v in vulns],
    )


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


def check(session: Session, parsed: ParsedSbom) -> Report:
    """Evaluate without writing anything."""
    keys = {d.package_key for d in parsed.dependencies}
    pkgs = {p.key: p for p in session.scalars(select(Package).options(selectinload(Package.range_rules)).where(Package.key.in_(keys)))} if keys else {}
    vers: dict[tuple[int, str], PackageVersion] = {}
    if pkgs:
        for v in session.scalars(select(PackageVersion).options(selectinload(PackageVersion.vulnerabilities))
                                 .where(PackageVersion.package_id.in_([p.id for p in pkgs.values()]))):
            vers[(v.package_id, v.version)] = v
    results = []
    for d in parsed.dependencies:
        pkg = pkgs.get(d.package_key)
        ver = vers.get((pkg.id, d.version)) if pkg else None
        results.append(_judge(d, pkg, ver, first_seen=pkg is None or ver is None, session=session))
    return _report(parsed, results)


def normalise_project_path(path: str) -> str:
    parts = [p for p in path.strip().strip("/").split("/") if p]
    if not parts:
        raise ValueError("Project path must not be empty")
    return "/".join(parts)


def submit(session: Session, parsed: ParsedSbom, project_path: str, api_key_id: int | None = None) -> Report:
    """Evaluate, register unseen packages/versions as allowed-but-new, and record usage for the project."""
    now = datetime.now(timezone.utc)
    path = normalise_project_path(project_path)

    session.execute(insert(Project).values(path=path).on_conflict_do_nothing(index_elements=["path"]))
    project = session.scalars(select(Project).where(Project.path == path)).one()

    deps = parsed.dependencies
    keys = list({d.package_key: d for d in deps}.values())
    existing_pkgs = set(session.scalars(select(Package.key).where(Package.key.in_([d.package_key for d in keys])))) if keys else set()
    if keys:
        session.execute(
            insert(Package)
            .values([
                dict(key=d.package_key, purl_type=d.purl_type, namespace=d.namespace, name=d.name,
                     origin=origin_for(d, session), status=Status.allowed, note="")
                for d in keys
            ])
            .on_conflict_do_nothing(index_elements=["key"])
        )
    pkgs = {p.key: p for p in session.scalars(select(Package).options(selectinload(Package.range_rules)).where(Package.key.in_([d.package_key for d in keys])))} if keys else {}

    pairs = list(dict.fromkeys((pkgs[d.package_key].id, d.version) for d in deps))
    existing_vers: set[tuple[int, str]] = set()
    if pairs:
        pkg_ids = list({p for p, _ in pairs})
        existing_vers = {
            (v.package_id, v.version)
            for v in session.scalars(select(PackageVersion).where(PackageVersion.package_id.in_(pkg_ids)))
        }
        session.execute(
            insert(PackageVersion)
            .values([dict(package_id=p, version=v, note="") for p, v in pairs])
            .on_conflict_do_nothing(index_elements=["package_id", "version"])
        )
    vers = {}
    if pairs:
        for v in session.scalars(select(PackageVersion).options(selectinload(PackageVersion.vulnerabilities))
                                 .where(PackageVersion.package_id.in_([p for p, _ in pairs]))):
            vers[(v.package_id, v.version)] = v

    results = []
    for d in deps:
        pkg = pkgs[d.package_key]
        ver = vers[(pkg.id, d.version)]
        first = d.package_key not in existing_pkgs or (pkg.id, d.version) not in existing_vers
        results.append(_judge(d, pkg, ver, first_seen=first))
    report = _report(parsed, results)

    sub = SbomSubmission(
        project_id=project.id, format=parsed.format, spec_version=parsed.spec_version,
        component_count=report.total, new_count=report.new, blocked_count=report.blocked,
        verdict=Status(report.verdict), api_key_id=api_key_id, received_at=now,
    )
    session.add(sub)
    session.flush()

    version_ids = list({v.id for v in vers.values() if (v.package_id, v.version) in set(pairs)})
    if version_ids:
        stmt = insert(ProjectDependency).values([
            dict(project_id=project.id, version_id=vid, first_seen_at=now, last_seen_at=now, last_submission_id=sub.id)
            for vid in version_ids
        ])
        session.execute(stmt.on_conflict_do_update(
            index_elements=["project_id", "version_id"],
            set_=dict(last_seen_at=now, last_submission_id=sub.id),
        ))
    project.last_submission_id = sub.id
    session.commit()

    report.project = path
    report.submission_id = sub.id
    return report
