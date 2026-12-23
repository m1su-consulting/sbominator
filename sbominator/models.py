"""Database model.

Vocabulary
----------
package   A dependency independent of version, identified by its purl without
          version/qualifiers, e.g. ``pkg:npm/lodash``. Owners allow or block packages.
version   One concrete version of a package, e.g. ``pkg:npm/lodash@4.17.21``.
          A version may override its package's status (e.g. block one bad release).
project   A consumer of dependencies, identified by a path such as ``acme/payments/api``.

Unknown dependencies are allowed until someone blocks them. Anything nobody has
reviewed yet has ``reviewed_at IS NULL`` and is shown as *new* in the UI.
"""

import enum
import logging
from collections.abc import Iterable
from datetime import date, datetime, timezone

from sqlalchemy import (
    JSON,
    BigInteger,
    Date,
    Float,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sbominator.db import Base


class Role(str, enum.Enum):
    """What a user may do (ADR 0013). A user can have several; every signed-in user can read."""

    admin = "admin"  # users, group links, API keys, settings; no decisions
    security = "security"  # allow and block dependencies, namespace and range rules
    license = "license"  # approve and forbid licences
    read = "read"  # look at everything, change nothing


#: Role names from before 1.0, still accepted in group links, the command line and the API until 2.0 (FR-35).
OLD_ROLE_NAMES = {"owner": Role.security, "reporter": Role.read}

_DEPRECATED = {old: f"Role name '{old}' is deprecated and will stop working in 2.0; use '{new.value}'"
               for old, new in OLD_ROLE_NAMES.items()}
_log = logging.getLogger(__name__)


def parse_role(name: str) -> Role:
    """A role by name, also by its pre-1.0 name (logged as deprecated). Raises ValueError for anything else."""
    key = (name or "").strip().lower()
    if key in OLD_ROLE_NAMES:
        _log.warning(_DEPRECATED[key])  # a fixed text: nothing from the caller goes into the log
        return OLD_ROLE_NAMES[key]
    return Role(key)


def role_list(roles: Iterable[Role | str]) -> list[str]:
    """Roles as stored: each once, in a fixed order."""
    wanted = {Role(r) for r in roles}
    return [r.value for r in Role if r in wanted]


class Status(str, enum.Enum):
    allowed = "allowed"
    blocked = "blocked"


#: Shown instead of "allowed" when nobody has decided: no decision on the package or version, and no rule
#: covers it. Such a dependency still passes (the verdict is allowed); it just isn't verified. Never stored.
UNVERIFIED = "unverified"


class KeyScope(str, enum.Enum):
    submit = "submit"  # send/check SBOMs and read the list (CI pipelines)
    admin = "admin"  # also import decisions


class Origin(str, enum.Enum):
    internal = "internal"
    third_party = "third_party"


def _enum(e: type[enum.Enum], name: str) -> Enum:
    return Enum(e, name=name, values_callable=lambda x: [m.value for m in x])


TS = DateTime(timezone=True)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("oidc_issuer", "oidc_subject"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(100), unique=True)
    display_name: Mapped[str] = mapped_column(String(200), default="")
    password_hash: Mapped[str] = mapped_column(String(200))
    # Every role the user has (ADR 0013), stored as role_list() gives it. SSO users get theirs from group links.
    roles: Mapped[list[str]] = mapped_column(ARRAY(String(20)), default=list)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    # Single sign-on: set for users created by an OpenID Connect login. They have no usable password and
    # their role follows their groups at the identity provider on every login.
    oidc_issuer: Mapped[str | None] = mapped_column(String(500))
    oidc_subject: Mapped[str | None] = mapped_column(String(255))
    email: Mapped[str] = mapped_column(String(320), default="")
    last_login_at: Mapped[datetime | None] = mapped_column(TS)
    # Set by group sync when the user left every linked group or was disabled/removed at the directory.
    # Cleared again when they come back. Separate from is_active, which only an administrator changes.
    sync_blocked: Mapped[bool] = mapped_column(Boolean, default=False)
    synced_at: Mapped[datetime | None] = mapped_column(TS)

    @property
    def is_sso(self) -> bool:
        return self.oidc_subject is not None

    def has(self, role: Role | str) -> bool:
        return Role(role).value in (self.roles or [])

    @property
    def is_admin(self) -> bool:
        return self.has(Role.admin)

    @property
    def role_names(self) -> str:
        """For display, e.g. "security, admin"; "read" for someone with no role beyond reading."""
        return ", ".join(r for r in (self.roles or []) if r != Role.read.value) or Role.read.value


class GroupLink(Base):
    """A group at the identity provider or directory that gives its members a role (like GitLab group links).

    A user gets every role of the links that match their groups (ADR 0013). Users who match no link cannot
    sign in with SSO.
    """

    __tablename__ = "group_links"

    id: Mapped[int] = mapped_column(primary_key=True)
    # As the provider names it: Keycloak group path or name, AD group CN, Entra ID group object id.
    group_name: Mapped[str] = mapped_column(String(500), unique=True)
    role: Mapped[str] = mapped_column(String(20))  # a Role value
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())

    created_by: Mapped["User | None"] = relationship()


class RateLimitCounter(Base):
    """Shared rate-limit counters (sbominator.throttle); UNLOGGED in the database, rows expire."""

    __tablename__ = "rate_limits"

    key: Mapped[str] = mapped_column(String(300), primary_key=True)
    bucket: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    hits: Mapped[int] = mapped_column(Integer)
    expires_at: Mapped[datetime] = mapped_column(TS, index=True)


class RuntimeSetting(Base):
    """A setting an administrator changed on the Admin page (sbominator.services.runtime_settings). The value is
    JSON. Settings given in the environment, a secret file or config.toml win over these."""

    __tablename__ = "runtime_settings"

    name: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(TS, server_default=func.now(), onupdate=func.now())
    updated_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class LicenseRule(Base):
    """Approves a licence, or takes the approval back, for every project or a project path (ADR 0011, FR-64)."""

    __tablename__ = "license_rules"
    __table_args__ = (UniqueConstraint("license", "project_prefix"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    license: Mapped[str] = mapped_column(String(200))  # one licence id, e.g. MIT, or "unknown"
    project_prefix: Mapped[str] = mapped_column(String(500), default="")  # "" = every project
    approved: Mapped[bool] = mapped_column(Boolean)  # False: not approved here, even if approved higher up
    note: Mapped[str] = mapped_column(Text, default="")
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())

    created_by: Mapped["User | None"] = relationship()


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    prefix: Mapped[str] = mapped_column(String(16), index=True)
    key_hash: Mapped[str] = mapped_column(String(128), unique=True)
    scope: Mapped[KeyScope] = mapped_column(_enum(KeyScope, "key_scope"), default=KeyScope.submit,
                                            server_default=KeyScope.submit.value)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    last_used_at: Mapped[datetime | None] = mapped_column(TS)
    revoked_at: Mapped[datetime | None] = mapped_column(TS)


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(primary_key=True)
    path: Mapped[str] = mapped_column(String(500), unique=True)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    last_submission_id: Mapped[int | None] = mapped_column(
        ForeignKey("sbom_submissions.id", use_alter=True, name="fk_projects_last_submission")
    )

    last_submission: Mapped["SbomSubmission | None"] = relationship(foreign_keys=[last_submission_id])


class Package(Base):
    __tablename__ = "packages"

    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(1000), unique=True)  # pkg:type/namespace/name
    purl_type: Mapped[str] = mapped_column(String(50), index=True)
    namespace: Mapped[str] = mapped_column(String(500), default="")
    name: Mapped[str] = mapped_column(String(500), index=True)
    origin: Mapped[Origin] = mapped_column(_enum(Origin, "origin"))
    status: Mapped[Status] = mapped_column(_enum(Status, "status"), default=Status.allowed)
    note: Mapped[str] = mapped_column(Text, default="")
    first_seen_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    reviewed_at: Mapped[datetime | None] = mapped_column(TS)
    reviewed_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))

    versions: Mapped[list["PackageVersion"]] = relationship(back_populates="package")
    range_rules: Mapped[list["RangeRule"]] = relationship(back_populates="package", cascade="all, delete-orphan",
                                                          order_by="RangeRule.id")
    vuln_exceptions: Mapped[list["VulnerabilityException"]] = relationship(
        back_populates="package", cascade="all, delete-orphan", order_by="VulnerabilityException.id")
    reviewed_by: Mapped[User | None] = relationship()

    @property
    def is_new(self) -> bool:
        """Nobody has decided on this package or on a namespace above it."""
        from sbominator.services.namespaces import is_new

        return is_new(self)

    @property
    def effective_status(self) -> "Status":
        """Own decision, else the most specific namespace rule above it, else the default."""
        from sbominator.services.namespaces import effective

        return effective(self)[0]

    @property
    def shown_status(self) -> str:
        """allowed, blocked, or unverified while nobody has decided on it or on a namespace above it."""
        return UNVERIFIED if self.is_new else self.effective_status.value

    @property
    def status_rule(self):
        """The namespace rule that decides the status, if no decision was made on the package itself."""
        from sbominator.services.namespaces import effective

        return effective(self)[1]

    def accepted(self, vuln: "Vulnerability", version: str) -> "VulnerabilityException | None":
        """The exception that accepts a vulnerability for a version of this package, while it hasn't expired."""
        names = {vuln.id.upper(), *(a.upper() for a in vuln.aliases or [])}
        for e in self.vuln_exceptions:
            if e.active and e.vulnerability.upper() in names and (e.version is None or e.version == version):
                return e
        return None

    @property
    def display_name(self) -> str:
        """namespace/name without pkg:type/, e.g. org.jetbrains.kotlin/kotlin-stdlib or @acme/ui-kit."""
        from urllib.parse import unquote

        ns_ = unquote(self.namespace or "")
        name = unquote(self.name or "")
        return f"{ns_}/{name}" if ns_ else name


class Vulnerability(Base):
    """A known vulnerability from OSV.dev (GHSA, CVE, PYSEC, ...)."""

    __tablename__ = "vulnerabilities"

    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), default="UNKNOWN")  # LOW|MODERATE|HIGH|CRITICAL|UNKNOWN
    aliases: Mapped[list] = mapped_column(JSON, default=list)
    cvss_score: Mapped[float | None] = mapped_column(Float)  # base score of the newest CVSS version in the record
    cvss_vector: Mapped[str | None] = mapped_column(String(200))  # e.g. CVSS:3.1/AV:N/AC:L/...
    published: Mapped[datetime | None] = mapped_column(TS)
    modified: Mapped[datetime | None] = mapped_column(TS)
    fetched_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())

    @property
    def url(self) -> str:
        return f"https://osv.dev/vulnerability/{self.id}"

    @property
    def cvss_version(self) -> str:
        """3.1, 4.0, 2.0 or empty."""
        v = self.cvss_vector or ""
        return v[5:8] if v.startswith("CVSS:") else ("2.0" if v else "")

    @property
    def severity_rank(self) -> int:
        from sbominator.services.osv import severity_rank

        return severity_rank(self.severity)


class OsvAffected(Base):
    """One affected package of an OSV record, from an imported OSV database (offline mode)."""

    __tablename__ = "osv_affected"
    __table_args__ = (Index("ix_osv_affected_package", "ecosystem", "name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    vulnerability_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True)
    ecosystem: Mapped[str] = mapped_column(String(100))  # OSV name, e.g. "PyPI", "Maven"
    name: Mapped[str] = mapped_column(String(500))  # normalised, see services.osv_local.normalise_name
    versions: Mapped[list] = mapped_column(JSON, default=list)
    ranges: Mapped[list] = mapped_column(JSON, default=list)


class OsvImport(Base):
    """When each ecosystem of the offline OSV database was last imported."""

    __tablename__ = "osv_imports"

    ecosystem: Mapped[str] = mapped_column(String(100), primary_key=True)
    imported_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    records: Mapped[int] = mapped_column(Integer, default=0)
    source: Mapped[str] = mapped_column(String(1000), default="")


class OsvDownload(Base):
    """What `osv-sync` last saw at an ecosystem's download address. An unchanged file is not imported again."""

    __tablename__ = "osv_downloads"

    ecosystem: Mapped[str] = mapped_column(String(100), primary_key=True)
    url: Mapped[str] = mapped_column(String(1000), default="")
    etag: Mapped[str] = mapped_column(String(500), default="")
    last_modified: Mapped[str] = mapped_column(String(100), default="")
    sha256: Mapped[str] = mapped_column(String(64), default="")
    checked_at: Mapped[datetime | None] = mapped_column(TS, nullable=True)  # None: check at the next chance
    changed_at: Mapped[datetime | None] = mapped_column(TS, nullable=True)  # the file last held new data
    error: Mapped[str] = mapped_column(Text, default="")


class VersionVulnerability(Base):
    __tablename__ = "version_vulnerabilities"

    version_id: Mapped[int] = mapped_column(ForeignKey("package_versions.id", ondelete="CASCADE"), primary_key=True)
    vulnerability_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
                                                  primary_key=True, index=True)


class PackageVersion(Base):
    __tablename__ = "package_versions"
    __table_args__ = (UniqueConstraint("package_id", "version"),
                      Index("ix_package_versions_license_ids", "license_ids", postgresql_using="gin"))

    id: Mapped[int] = mapped_column(primary_key=True)
    package_id: Mapped[int] = mapped_column(ForeignKey("packages.id", ondelete="CASCADE"), index=True)
    version: Mapped[str] = mapped_column(String(200))  # "" when the SBOM gave no version
    status_override: Mapped[Status | None] = mapped_column(_enum(Status, "status"))
    note: Mapped[str] = mapped_column(Text, default="")
    first_seen_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    reviewed_at: Mapped[datetime | None] = mapped_column(TS)
    reviewed_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    vulns_checked_at: Mapped[datetime | None] = mapped_column(TS)
    # From the latest SBOM that named one (ADR 0011): an SPDX expression, "unknown", or "" if never seen.
    # license_ids holds every licence in it, so "who uses GPL-3.0-only" is one indexed query (FR-66).
    license: Mapped[str] = mapped_column(String(1000), default="")
    license_ids: Mapped[list[str]] = mapped_column(ARRAY(String(200)), default=list)

    package: Mapped[Package] = relationship(back_populates="versions")
    vulnerabilities: Mapped[list[Vulnerability]] = relationship(
        secondary="version_vulnerabilities", order_by="Vulnerability.id", viewonly=True)

    @property
    def accepted_vulnerabilities(self) -> dict[str, "VulnerabilityException"]:
        """Vulnerability id -> the exception that accepts it for this version."""
        out = {}
        for v in self.vulnerabilities:
            e = self.package.accepted(v, self.version)
            if e is not None:
                out[v.id] = e
        return out

    @property
    def worst_vulnerability(self) -> Vulnerability | None:
        from sbominator.services.osv import severity_rank

        return max(self.vulnerabilities, key=lambda v: severity_rank(v.severity), default=None)

    @property
    def effective_status(self) -> Status:
        from sbominator.services.ranges import decide

        return decide(self.package, self)[0]

    @property
    def shown_status(self) -> str:
        """allowed, blocked, or unverified while no decision or rule covers this version."""
        from sbominator.services.ranges import shown

        return shown(self.package, self)

    @property
    def rule_label(self) -> str:
        """Which rule decides this version, for display."""
        from sbominator.services.ranges import decide

        if self.status_override is not None:
            return f"version rule: {self.status_override.value}"
        _, _, rule = decide(self.package, self)
        if isinstance(rule, RangeRule):
            return "range " + rule.spec.replace("|", " and ")
        if isinstance(rule, NamespaceRule):
            return f"namespace {rule.prefix}"
        if isinstance(rule, Vulnerability):
            return f"vulnerable: {rule.id} ({rule.severity})"
        return ""

    @property
    def purl(self) -> str:
        return f"{self.package.key}@{self.version}" if self.version else self.package.key


class RangeRule(Base):
    """Allow or block every version of a package that falls in a range, e.g. ``<2.17.1``."""

    __tablename__ = "range_rules"
    __table_args__ = (UniqueConstraint("package_id", "spec", "status"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    package_id: Mapped[int] = mapped_column(ForeignKey("packages.id", ondelete="CASCADE"), index=True)
    spec: Mapped[str] = mapped_column(String(500))  # vers constraints, e.g. ">=2.0.0|<2.17.1"
    status: Mapped[Status] = mapped_column(_enum(Status, "status"))
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))

    package: Mapped[Package] = relationship(back_populates="range_rules")


class VulnerabilityException(Base):
    """A vulnerability someone has accepted for a package, in one version or all of them, so that it doesn't block.

    Only that vulnerability: others found in the same version still block. With an end date it blocks again
    from the day after. Who accepted it and why is kept here and in the audit log."""

    __tablename__ = "vulnerability_exceptions"
    __table_args__ = (UniqueConstraint("package_id", "vulnerability", "version", postgresql_nulls_not_distinct=True),)

    id: Mapped[int] = mapped_column(primary_key=True)
    package_id: Mapped[int] = mapped_column(ForeignKey("packages.id", ondelete="CASCADE"), index=True)
    vulnerability: Mapped[str] = mapped_column(String(100))  # an OSV id or one of its aliases; compared ignoring case
    version: Mapped[str | None] = mapped_column(String(200))  # None: every version
    reason: Mapped[str] = mapped_column(Text)
    expires_on: Mapped[date | None] = mapped_column(Date)  # last day it applies (UTC); None: until removed
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))

    package: Mapped[Package] = relationship(back_populates="vuln_exceptions")
    created_by: Mapped[User | None] = relationship()

    @property
    def active(self) -> bool:
        return self.expires_on is None or self.expires_on >= datetime.now(timezone.utc).date()


class NamespaceRule(Base):
    """Allow or block every package under part of a purl path, e.g. maven ``org.springframework``.

    Applies to packages nobody has decided on individually; a package's own decision, its version
    rules and its range rules take precedence. The most specific namespace rule wins.
    """

    __tablename__ = "namespace_rules"
    __table_args__ = (UniqueConstraint("purl_type", "prefix"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    purl_type: Mapped[str] = mapped_column(String(50))
    prefix: Mapped[str] = mapped_column(String(500))  # in the ecosystem's own form, e.g. "org.springframework"
    status: Mapped[Status] = mapped_column(_enum(Status, "status"))
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))


class InternalNamespace(Base):
    """Everything under this purl path is in-house code (e.g. maven ``se.acme``)."""

    __tablename__ = "internal_namespaces"
    __table_args__ = (UniqueConstraint("purl_type", "prefix"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    purl_type: Mapped[str] = mapped_column(String(50))
    prefix: Mapped[str] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))


class SbomSubmission(Base):
    __tablename__ = "sbom_submissions"

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    received_at: Mapped[datetime] = mapped_column(TS, server_default=func.now(), index=True)
    format: Mapped[str] = mapped_column(String(20))  # cyclonedx | spdx
    spec_version: Mapped[str] = mapped_column(String(20), default="")
    component_count: Mapped[int] = mapped_column(Integer, default=0)
    new_count: Mapped[int] = mapped_column(Integer, default=0)
    blocked_count: Mapped[int] = mapped_column(Integer, default=0)
    verdict: Mapped[Status] = mapped_column(_enum(Status, "status"))
    api_key_id: Mapped[int | None] = mapped_column(ForeignKey("api_keys.id", ondelete="SET NULL"))
    # where it came from, as the pipeline said (all optional)
    ref: Mapped[str] = mapped_column(String(255), default="")  # branch or tag, e.g. main
    commit_sha: Mapped[str] = mapped_column(String(64), default="")
    pipeline_url: Mapped[str] = mapped_column(String(1000), default="")

    project: Mapped[Project] = relationship(foreign_keys=[project_id])


class SubmissionDependency(Base):
    """The result for one dependency of an SBOM, as it was when the SBOM arrived (the history snapshot)."""

    __tablename__ = "submission_dependencies"

    submission_id: Mapped[int] = mapped_column(ForeignKey("sbom_submissions.id", ondelete="CASCADE"),
                                               primary_key=True)
    purl: Mapped[str] = mapped_column(String(2000), primary_key=True, index=True)
    status: Mapped[str] = mapped_column(String(20))  # allowed | blocked | unverified
    reason: Mapped[str] = mapped_column(Text, default="")
    new: Mapped[bool] = mapped_column(Boolean, default=False)
    vulnerabilities: Mapped[list] = mapped_column(JSON, default=list)  # [{"id", "severity", "cvss_score"}]
    license: Mapped[str] = mapped_column(String(1000), default="")  # the SPDX expression at the time


class ProjectDependency(Base):
    """Which versions a project has used; rows from the latest submission are current."""

    __tablename__ = "project_dependencies"

    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    version_id: Mapped[int] = mapped_column(
        ForeignKey("package_versions.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    first_seen_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    last_submission_id: Mapped[int] = mapped_column(ForeignKey("sbom_submissions.id", ondelete="CASCADE"),
                                                    index=True)

    project: Mapped[Project] = relationship()
    version: Mapped[PackageVersion] = relationship()


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(TS, server_default=func.now(), index=True)
    actor_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(String(50))
    target_type: Mapped[str] = mapped_column(String(50))
    target_id: Mapped[int] = mapped_column(Integer)
    details: Mapped[dict] = mapped_column(JSON, default=dict)

    actor: Mapped[User | None] = relationship()


class IngestJob(Base):
    """An SBOM whose verdict has been given and that a worker still has to register for its project."""

    __tablename__ = "ingest_jobs"

    id: Mapped[int] = mapped_column(primary_key=True)
    project_path: Mapped[str] = mapped_column(String(500))
    payload: Mapped[dict] = mapped_column(JSON)  # format, spec_version, dependencies
    api_key_id: Mapped[int | None] = mapped_column(ForeignKey("api_keys.id", ondelete="SET NULL"))
    received_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    run_after: Mapped[datetime] = mapped_column(TS, server_default=func.now(), index=True)
    last_error: Mapped[str] = mapped_column(Text, default="")


class NotificationEvent(Base):
    """Something worth telling owners about. Rules pick events up from here; old ones are deleted."""

    __tablename__ = "notification_events"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    kind: Mapped[str] = mapped_column(String(40))  # new_dependencies | sbom_blocked | vulnerability | decision | admin
    project_path: Mapped[str] = mapped_column(String(500), default="")  # "" when not about one project
    severity: Mapped[str] = mapped_column(String(20), default="")  # worst severity, for vulnerability events
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now(), index=True)


class NotificationRule(Base):
    """Where to send which events: a shared channel set up by an administrator, or an owner's own email
    (user_id set). Each rule keeps a cursor into notification_events, so nothing is sent twice or lost."""

    __tablename__ = "notification_rules"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    channel: Mapped[str] = mapped_column(String(20))  # webhook | slack | teams | email
    target: Mapped[str] = mapped_column(Text, default="")  # URL, or comma separated email addresses
    secret: Mapped[str] = mapped_column(String(200), default="")  # webhook: HMAC-SHA256 signing key
    kinds: Mapped[list] = mapped_column(JSON, default=list)
    project_prefix: Mapped[str] = mapped_column(String(500), default="")
    min_severity: Mapped[str] = mapped_column(String(20), default="")
    digest_minutes: Mapped[int] = mapped_column(Integer, default=0)  # 0 = as soon as possible
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), unique=True)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    cursor: Mapped[int] = mapped_column(BigInteger, default=0)
    last_sent_at: Mapped[datetime | None] = mapped_column(TS)
    next_attempt_at: Mapped[datetime | None] = mapped_column(TS)
    failures: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str] = mapped_column(Text, default="")

    user: Mapped["User | None"] = relationship(foreign_keys=[user_id])


# Turns audited decisions and admin changes into notifications (registers a session listener).
from sbominator.services import notify as _notify  # noqa: E402,F401
