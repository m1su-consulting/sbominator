"""Version ranges, using the purl `vers` notation and ecosystem-aware comparison from `univers`.

Users write constraints such as ``<2.17.1`` or ``>=2.0.0, <2.17.1``; we store them in vers form
(``>=2.0.0|<2.17.1``) and evaluate them with the comparison rules of the package's ecosystem.
"""

import re
from functools import lru_cache

from univers.version_range import RANGE_CLASS_BY_SCHEMES, VersionRange

from sbominator.models import UNVERIFIED, NamespaceRule, Package, PackageVersion, RangeRule, Status


class RangeError(ValueError):
    pass


# purl types whose name differs from the univers scheme
_SCHEME_ALIASES = {"pub": "intdot", "swift": "generic", "cocoapods": "generic", "conda": "pypi"}


def scheme_for(purl_type: str) -> str:
    t = _SCHEME_ALIASES.get(purl_type, purl_type)
    return t if t in RANGE_CLASS_BY_SCHEMES else "generic"


def normalise_spec(spec: str) -> str:
    """'>= 2.0.0, <2.17.1' or 'vers:npm/>=2.0.0|<2.17.1' -> '>=2.0.0|<2.17.1'."""
    s = spec.strip()
    if s.startswith("vers:"):
        s = s.split("/", 1)[1] if "/" in s else ""
    parts = [p.replace(" ", "") for chunk in s.split("|") for p in chunk.split(",")]
    parts = [p for p in parts if p]
    if not parts:
        raise RangeError("Range is empty")
    for p in parts:
        if p != "*" and not re.match(r"^(<=|>=|!=|<|>|=)[0-9A-Za-z]", p):
            raise RangeError(f"Invalid range {spec!r}: each part needs a comparator, e.g. <2.17.1 or >=2.0.0")
    return "|".join(parts)


@lru_cache(maxsize=4096)
def _parse(purl_type: str, spec: str) -> VersionRange:
    try:
        return VersionRange.from_string(f"vers:{scheme_for(purl_type)}/{spec}")
    except Exception as e:  # univers raises several types
        raise RangeError(f"Invalid range {spec!r}: {e}") from e


def validate(purl_type: str, spec: str) -> str:
    norm = normalise_spec(spec)
    _parse(purl_type, norm)
    return norm


def version_key(purl_type: str, version: str) -> tuple:
    """Sort key that orders versions the way the ecosystem does (2.9 < 2.10); unparsable ones sort first, by text."""
    try:
        return (1, RANGE_CLASS_BY_SCHEMES[scheme_for(purl_type)].version_class(version or ""), "")
    except Exception:  # noqa: BLE001 - univers raises several types
        return (0, None, version or "")


def matches(purl_type: str, spec: str, version: str) -> bool:
    if not version:
        return False
    try:
        rng = _parse(purl_type, spec)
        return rng.version_class(version) in rng
    except Exception:
        return False  # a version this ecosystem can't parse never matches a range


def is_unverified(pkg: Package, ver: PackageVersion | None, status: Status, rule) -> bool:
    """Allowed only because nobody has decided: no decision on the package or version, and no rule covers it."""
    return (status == Status.allowed and rule is None and pkg.reviewed_at is None
            and not (ver is not None and ver.status_override is not None))


def shown(pkg: Package, ver: PackageVersion | None, version: str | None = None) -> str:
    """The status to show: allowed, blocked, or unverified (passes, but nobody has decided)."""
    status, _, rule = decide(pkg, ver, version)
    return UNVERIFIED if is_unverified(pkg, ver, status, rule) else status.value


def decide(pkg: Package, ver: PackageVersion | None, version: str | None = None
           ) -> tuple[Status, str, "RangeRule | NamespaceRule | None"]:
    """Effective status with reason and the rule that decided it.

    Precedence: exact version rule > known vulnerability at or above SBOMINATOR_BLOCK_ON_SEVERITY/_CVSS
    > range rules (block wins) > the package's own decision
    > the most specific namespace rule > default (allowed).
    """
    if ver is not None and ver.status_override is not None:
        return ver.status_override, f"version {ver.status_override.value}", None
    from sbominator.services.osv import blocking_vulnerability

    vuln = blocking_vulnerability(ver)
    if vuln is not None:
        cvss = f", CVSS {vuln.cvss_score:.1f}" if vuln.cvss_score is not None else ""
        return Status.blocked, f"vulnerable: {vuln.id} ({vuln.severity}{cvss})", vuln
    v = version if version is not None else (ver.version if ver else "")
    hits = [r for r in pkg.range_rules if matches(pkg.purl_type, r.spec, v)]
    for wanted in (Status.blocked, Status.allowed):
        for r in hits:
            if r.status == wanted:
                return r.status, f"range {r.spec} {r.status.value}", r
    if pkg.reviewed_at is None:
        from sbominator.services.namespaces import most_specific, rules_for_package

        ns = most_specific(rules_for_package(pkg), pkg)
        if ns is not None:
            return ns.status, f"namespace {ns.prefix} {ns.status.value}", ns
    return pkg.status, f"package {pkg.status.value}", None
