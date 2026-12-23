"""Export and import of decisions (the allow/block list) as JSON."""

from datetime import date, datetime, timezone

from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from sbominator.models import (
    AuditEvent,
    InternalNamespace,
    LicenseRule,
    NamespaceRule,
    Origin,
    Package,
    PackageVersion,
    RangeRule,
    Status,
    User,
    VulnerabilityException,
)
from sbominator.services import licenses
from sbominator.services.namespaces import clear_cache, normalise_prefix, set_internal
from sbominator.services.evaluate import origin_for
from sbominator.services.ranges import RangeError
from sbominator.services.ranges import validate as validate_range
from sbominator.services.sbom import SbomError, dependency_from_purl

EXPORT_FORMAT = "sbominator-policy"
EXPORT_VERSION = 1


class VersionRule(BaseModel):
    version: str
    status: Status
    note: str = ""


class RangeRuleModel(BaseModel):
    range: str = Field(description="vers constraints, e.g. '<2.17.1' or '>=2.0.0|<2.17.1'")
    status: Status
    note: str = ""


class ExceptionModel(BaseModel):
    vulnerability: str = Field(description="OSV id or alias, e.g. GHSA-jfh8-c2jp-5v3q or CVE-2021-44228")
    version: str | None = Field(None, description="the one version it is accepted for; null: every version")
    reason: str = Field(min_length=1, max_length=2000)
    expires_on: date | None = Field(None, description="last day the exception applies; null: until removed")

    @model_validator(mode="after")
    def _norm(self):
        self.vulnerability = self.vulnerability.strip()
        self.reason = self.reason.strip()
        if not self.vulnerability or len(self.vulnerability) > 100:
            raise ValueError("vulnerability must be an id of at most 100 characters")
        if not self.reason:
            raise ValueError("reason must not be empty")
        return self


class PackageRule(BaseModel):
    package: str = Field(description="purl without version, e.g. pkg:npm/lodash")
    status: Status
    origin: Origin | None = None
    note: str = ""
    reviewed: bool = True
    versions: list[VersionRule] = []
    ranges: list[RangeRuleModel] = []
    exceptions: list[ExceptionModel] = Field([], description="vulnerabilities accepted for this package")

    @field_validator("package")
    @classmethod
    def _normalise(cls, v: str) -> str:
        try:
            dep = dependency_from_purl(v)
        except SbomError as e:
            raise ValueError(str(e)) from e
        if dep.version:
            raise ValueError("package must not include a version; use 'versions' for version rules")
        return dep.package_key

    @model_validator(mode="after")
    def _ranges(self):
        purl_type = self.package.split(":", 1)[1].split("/", 1)[0]
        for r in self.ranges:
            try:
                r.range = validate_range(purl_type, r.range)
            except RangeError as e:
                raise ValueError(str(e)) from e
        return self


class NamespaceRuleModel(BaseModel):
    type: str = Field(description="purl type, e.g. maven")
    prefix: str = Field(description="namespace in the ecosystem's form, e.g. org.springframework")
    status: Status
    note: str = ""

    @model_validator(mode="after")
    def _norm(self):
        self.type = self.type.strip().lower()
        self.prefix = normalise_prefix(self.type, self.prefix)
        return self


class InternalNamespaceModel(BaseModel):
    type: str
    prefix: str

    @model_validator(mode="after")
    def _norm(self):
        self.type = self.type.strip().lower()
        self.prefix = normalise_prefix(self.type, self.prefix)
        return self


class LicenseRuleModel(BaseModel):
    license: str = Field(description="one licence: an SPDX id such as MIT, a LicenseRef, or unknown")
    project: str = Field("", description="project path the rule covers, with everything under it; empty: every project")
    approved: bool = True
    note: str = ""

    @model_validator(mode="after")
    def _norm(self):
        self.license = licenses.one_licence(self.license)
        self.project = licenses.normalise_prefix(self.project)
        return self


class PolicyDocument(BaseModel):
    format: str = EXPORT_FORMAT
    version: int = EXPORT_VERSION
    exported_at: datetime | None = None
    namespaces: list[NamespaceRuleModel] = []
    internal_namespaces: list[InternalNamespaceModel] = []
    packages: list[PackageRule] = []
    licenses: list[LicenseRuleModel] = []

    @field_validator("format")
    @classmethod
    def _fmt(cls, v: str) -> str:
        if v != EXPORT_FORMAT:
            raise ValueError(f"format must be {EXPORT_FORMAT!r}")
        return v


def package_rule(pkg: Package) -> PackageRule:
    return PackageRule(
        package=pkg.key, status=pkg.status, origin=pkg.origin, note=pkg.note, reviewed=pkg.reviewed_at is not None,
        versions=[VersionRule(version=v.version, status=v.status_override, note=v.note)
                  for v in sorted(pkg.versions, key=lambda v: v.version) if v.status_override is not None],
        ranges=[RangeRuleModel(range=r.spec, status=r.status, note=r.note) for r in pkg.range_rules],
        exceptions=[ExceptionModel(vulnerability=e.vulnerability, version=e.version, reason=e.reason,
                                   expires_on=e.expires_on) for e in pkg.vuln_exceptions],
    )


def export_policy(session: Session, include_unreviewed: bool = False) -> PolicyDocument:
    stmt = (select(Package).options(selectinload(Package.versions), selectinload(Package.range_rules),
                                    selectinload(Package.vuln_exceptions))
            .order_by(Package.key))
    pkgs = session.scalars(stmt).all()
    rules = [package_rule(p) for p in pkgs
             if include_unreviewed or p.reviewed_at is not None or p.range_rules or p.vuln_exceptions
             or any(v.status_override for v in p.versions)]
    namespaces = [NamespaceRuleModel(type=r.purl_type, prefix=r.prefix, status=r.status, note=r.note)
                  for r in session.scalars(select(NamespaceRule).order_by(NamespaceRule.purl_type, NamespaceRule.prefix))]
    internal = [InternalNamespaceModel(type=n.purl_type, prefix=n.prefix) for n in session.scalars(
        select(InternalNamespace).order_by(InternalNamespace.purl_type, InternalNamespace.prefix))]
    licence_rules = [LicenseRuleModel(license=r.license, project=r.project_prefix, approved=r.approved, note=r.note)
                     for r in session.scalars(select(LicenseRule).order_by(LicenseRule.license, LicenseRule.project_prefix))]
    return PolicyDocument(exported_at=datetime.now(timezone.utc), namespaces=namespaces,
                          internal_namespaces=internal, packages=rules, licenses=licence_rules)


def _import_namespaces(session: Session, doc: PolicyDocument, actor: User | None, source: str, stats: dict,
                       reason: str) -> None:
    for inn in doc.internal_namespaces:
        exists = session.scalars(select(InternalNamespace).where(InternalNamespace.purl_type == inn.type,
                                                                 InternalNamespace.prefix == inn.prefix)).first()
        if exists is None:
            set_internal(session, inn.type, inn.prefix, True, actor.id if actor else None)
            stats["internal_namespaces"] += 1
    for nr in doc.namespaces:
        rule = session.scalars(select(NamespaceRule).where(NamespaceRule.purl_type == nr.type,
                                                           NamespaceRule.prefix == nr.prefix)).first()
        if rule is not None and rule.status == nr.status and rule.note == nr.note:
            continue
        if rule is None:
            rule = NamespaceRule(purl_type=nr.type, prefix=nr.prefix, created_by_id=actor.id if actor else None)
            session.add(rule)
        rule.status, rule.note = nr.status, nr.note
        session.flush()
        session.add(AuditEvent(actor_user_id=actor.id if actor else None, action="namespace_imported",
                               target_type="namespace", target_id=rule.id,
                               details={"type": nr.type, "prefix": nr.prefix, "status": nr.status.value,
                                        "source": source, "reason": reason}))
        stats["namespace_rules"] += 1
    clear_cache(session)


def _import_licences(session: Session, doc: PolicyDocument, actor: User | None, source: str, stats: dict,
                     reason: str) -> None:
    for lr in doc.licenses:
        rule = session.scalars(select(LicenseRule).where(func.lower(LicenseRule.license) == lr.license.lower(),
                                                         LicenseRule.project_prefix == lr.project)).first()
        if rule is not None and rule.approved == lr.approved and rule.note == lr.note:
            continue
        if rule is None:
            rule = LicenseRule(license=lr.license, project_prefix=lr.project, created_by_id=actor.id if actor else None)
            session.add(rule)
        rule.approved, rule.note = lr.approved, lr.note
        session.flush()
        session.add(AuditEvent(actor_user_id=actor.id if actor else None, action="license_rule_imported",
                               target_type="license_rule", target_id=rule.id,
                               details={"license": lr.license, "project": lr.project or "all projects",
                                        "approved": lr.approved, "source": source, "reason": reason}))
        stats["license_rules"] += 1
    licenses.clear_cache(session)


def import_policy(session: Session, doc: PolicyDocument, actor: User | None, reason: str, dry_run: bool = False,
                  source: str = "import") -> dict:
    """Create or update packages and version rules. Packages not in the document are left unchanged.

    `reason` says why the whole import was made; it goes into every audit event the import writes."""
    reason = reason.strip()
    if not reason:
        raise ValueError("an import needs a reason")
    now = datetime.now(timezone.utc)
    stats = {"created": 0, "updated": 0, "unchanged": 0, "version_rules": 0, "range_rules": 0, "namespace_rules": 0,
             "internal_namespaces": 0, "license_rules": 0, "vulnerability_exceptions": 0}
    _import_namespaces(session, doc, actor, source, stats, reason)
    _import_licences(session, doc, actor, source, stats, reason)
    existing = {p.key: p for p in session.scalars(
        select(Package).options(selectinload(Package.versions), selectinload(Package.range_rules),
                                selectinload(Package.vuln_exceptions))
        .where(Package.key.in_([r.package for r in doc.packages] or [""])))}
    for rule in doc.packages:
        pkg = existing.get(rule.package)
        dep = dependency_from_purl(rule.package)
        if pkg is None:
            pkg = Package(key=dep.package_key, purl_type=dep.purl_type, namespace=dep.namespace, name=dep.name,
                          origin=rule.origin or origin_for(dep, session), status=rule.status, note=rule.note,
                          first_seen_at=now, versions=[], range_rules=[], vuln_exceptions=[])
            session.add(pkg)
            existing[pkg.key] = pkg
            stats["created"] += 1
            changed = True
        else:
            changed = (pkg.status != rule.status or pkg.note != rule.note
                       or (rule.origin is not None and pkg.origin != rule.origin)
                       or (rule.reviewed and pkg.reviewed_at is None))
            pkg.status = rule.status
            pkg.note = rule.note
            if rule.origin is not None:
                pkg.origin = rule.origin
            stats["updated" if changed else "unchanged"] += 1
        if rule.reviewed and changed:
            pkg.reviewed_at = now
            pkg.reviewed_by_id = actor.id if actor else None
        versions = {v.version: v for v in pkg.versions}
        for vr in rule.versions:
            ver = versions.get(vr.version)
            if ver is None:
                ver = PackageVersion(version=vr.version, first_seen_at=now)
                pkg.versions.append(ver)
            ver.status_override = vr.status
            ver.note = vr.note
            ver.reviewed_at = now
            ver.reviewed_by_id = actor.id if actor else None
            stats["version_rules"] += 1
        have = {(r.spec, r.status): r for r in pkg.range_rules}
        for rr in rule.ranges:
            cur = have.get((rr.range, rr.status))
            if cur is None:
                pkg.range_rules.append(RangeRule(spec=rr.range, status=rr.status, note=rr.note,
                                                 created_by_id=actor.id if actor else None))
                stats["range_rules"] += 1
            elif cur.note != rr.note:
                cur.note = rr.note
                stats["range_rules"] += 1
        accepted = {(e.vulnerability.upper(), e.version): e for e in pkg.vuln_exceptions}
        for er in rule.exceptions:
            cur = accepted.get((er.vulnerability.upper(), er.version))
            if cur is None:
                pkg.vuln_exceptions.append(VulnerabilityException(
                    vulnerability=er.vulnerability, version=er.version, reason=er.reason, expires_on=er.expires_on,
                    created_by_id=actor.id if actor else None))
            elif (cur.reason, cur.expires_on) != (er.reason, er.expires_on):
                cur.reason, cur.expires_on = er.reason, er.expires_on
            else:
                continue
            stats["vulnerability_exceptions"] += 1
        if changed or rule.versions or rule.ranges or rule.exceptions:
            session.flush()
            session.add(AuditEvent(actor_user_id=actor.id if actor else None, action="package_imported",
                                   target_type="package", target_id=pkg.id,
                                   details={"key": pkg.key, "status": rule.status.value, "note": rule.note,
                                            "source": source, "reason": reason}))
    if dry_run:
        session.rollback()
    else:
        session.commit()
    return {**stats, "dry_run": dry_run}
