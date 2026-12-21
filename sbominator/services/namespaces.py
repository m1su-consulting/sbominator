"""purl paths split into segments, and namespace rules that apply to whole subtrees.

maven groupIds are split on dots (``org.springframework.boot`` -> org / springframework / boot);
other ecosystems on slashes (golang ``github.com/foo``, npm scope ``@angular``).
"""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session, object_session

from sbominator.models import InternalNamespace, NamespaceRule, Origin, Package, Status

_DOT_TYPES = {"maven", "nuget", "gradle"}


def separator(purl_type: str) -> str:
    return "." if purl_type in _DOT_TYPES else "/"


def split(purl_type: str, namespace: str) -> list[str]:
    return [s for s in namespace.split(separator(purl_type)) if s] if namespace else []


def join(purl_type: str, segments: list[str]) -> str:
    return separator(purl_type).join(segments)


def normalise_prefix(purl_type: str, prefix: str) -> str:
    p = prefix.strip()
    if p.lower().startswith("pkg:"):
        p = p.split("/", 1)[1] if "/" in p else ""
    p = p.replace("%40", "@").strip("/").strip(".")
    if purl_type in ("npm", "pypi", "github", "golang", "composer"):
        p = p.lower()
    segs = split(purl_type, p)
    if not segs:
        raise ValueError("Namespace must not be empty")
    return join(purl_type, segs)


def covers(rule_prefix: str, purl_type: str, namespace: str) -> bool:
    want = split(purl_type, rule_prefix)
    have = split(purl_type, namespace.replace("%40", "@"))
    return len(want) <= len(have) and have[: len(want)] == want


def most_specific(rules: list[NamespaceRule], pkg: Package) -> NamespaceRule | None:
    hits = [r for r in rules if r.purl_type == pkg.purl_type and covers(r.prefix, pkg.purl_type, pkg.namespace)]
    return max(hits, key=lambda r: len(split(r.purl_type, r.prefix)), default=None)


_CACHE_KEY = "namespace_rules"


def rules_for(session: Session | None, purl_type: str) -> list[NamespaceRule]:
    """Namespace rules for an ecosystem, cached per session (one request)."""
    if session is None:
        return []
    cache = session.info.setdefault(_CACHE_KEY, {})
    if purl_type not in cache:
        cache[purl_type] = list(session.scalars(select(NamespaceRule).where(NamespaceRule.purl_type == purl_type)))
    return cache[purl_type]


def rules_for_package(pkg: Package) -> list[NamespaceRule]:
    return rules_for(object_session(pkg), pkg.purl_type)


def clear_cache(session: Session) -> None:
    for suffix in ("", "_all", "_internal"):
        session.info.pop(_CACHE_KEY + suffix, None)


@dataclass
class Node:
    segment: str
    path: str
    packages: int = 0
    new: int = 0
    blocked: int = 0
    rule: NamespaceRule | None = None
    internal: bool = False


def all_rules(session: Session) -> list[NamespaceRule]:
    cache = session.info.setdefault(_CACHE_KEY + "_all", [])
    if not cache:
        cache.extend(session.scalars(select(NamespaceRule)))
    return cache


def covered_clause(rules: list[NamespaceRule]):
    """SQL: the package falls under at least one of these namespace rules."""
    from sqlalchemy import and_, false, or_

    conds = [
        and_(Package.purl_type == r.purl_type,
             or_(Package.namespace == r.prefix,
                 Package.namespace.startswith(r.prefix + separator(r.purl_type), autoescape=True)))
        for r in rules
    ]
    return or_(*conds) if conds else false()


def new_clause(session: Session):
    """SQL: the package is new, i.e. neither it nor any namespace above it has been decided on."""
    from sqlalchemy import and_, not_

    return and_(Package.reviewed_at.is_(None), not_(covered_clause(all_rules(session))))


def effective_status_clause(session: Session):
    """SQL: the status that applies to the package, as effective() works it out: its own decision, else the most
    specific namespace rule above it, else its default."""
    from sqlalchemy import case, literal

    rules = sorted(all_rules(session), key=lambda r: len(split(r.purl_type, r.prefix)), reverse=True)
    whens = [(Package.reviewed_at.is_not(None), Package.status)]
    whens += [(covered_clause([r]), literal(r.status, Package.status.type)) for r in rules]
    return case(*whens, else_=Package.status)


def is_new(pkg: Package) -> bool:
    return pkg.reviewed_at is None and most_specific(rules_for_package(pkg), pkg) is None


def effective(pkg: Package, rules: list[NamespaceRule] | None = None) -> tuple[Status, NamespaceRule | None]:
    """The status that applies to the package: its own decision, else the most specific namespace rule above it,
    else its default. Also returns the namespace rule when that is what decides."""
    if pkg.reviewed_at is not None:
        return pkg.status, None
    rule = most_specific(rules if rules is not None else rules_for_package(pkg), pkg)
    return (rule.status, rule) if rule else (pkg.status, None)


# ------------------------------------------------------------------ in-house namespaces
def internal_for(session: Session | None, purl_type: str) -> list[InternalNamespace]:
    if session is None:
        return []
    cache = session.info.setdefault(_CACHE_KEY + "_internal", {})
    if purl_type not in cache:
        cache[purl_type] = list(session.scalars(
            select(InternalNamespace).where(InternalNamespace.purl_type == purl_type)))
    return cache[purl_type]


def is_internal_namespace(session: Session | None, purl_type: str, namespace: str) -> InternalNamespace | None:
    hits = [n for n in internal_for(session, purl_type) if covers(n.prefix, purl_type, namespace)]
    return max(hits, key=lambda n: len(split(purl_type, n.prefix)), default=None)


def packages_under(session: Session, purl_type: str, prefix: str) -> list[Package]:
    from sqlalchemy import or_

    return list(session.scalars(select(Package).where(
        Package.purl_type == purl_type,
        or_(Package.namespace == prefix,
            Package.namespace.startswith(prefix + separator(purl_type), autoescape=True)))))


def set_internal(session: Session, purl_type: str, prefix: str, internal: bool, actor_id: int | None) -> int:
    """Mark or unmark a namespace as in-house and update the origin of the packages under it.

    Returns how many packages changed origin. Does not commit.
    """
    from sbominator.services.evaluate import origin_for
    from sbominator.services.sbom import Dependency

    row = session.scalars(select(InternalNamespace).where(InternalNamespace.purl_type == purl_type,
                                                          InternalNamespace.prefix == prefix)).first()
    if internal and row is None:
        session.add(InternalNamespace(purl_type=purl_type, prefix=prefix, created_by_id=actor_id))
    elif not internal and row is not None:
        session.delete(row)
    session.flush()
    clear_cache(session)
    changed = 0
    for p in packages_under(session, purl_type, prefix):
        dep = Dependency(p.key, p.purl_type, p.namespace, p.name, "")
        want = Origin.internal if internal else origin_for(dep, session)
        if p.origin != want:
            p.origin = want
            changed += 1
    return changed


def _like(text: str) -> str:
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def suggest(session: Session, purl_type: str, scope: str, q: str, limit: int = 15) -> list[dict]:
    """What the Rules form suggests while someone types: namespaces (every level, e.g. ``ch.qos`` and
    ``ch.qos.logback``) or packages already in the database that contain the text, best matches first."""
    from collections import Counter
    from urllib.parse import unquote

    from sqlalchemy import func

    q = q.strip().lower()
    if not q:
        return []
    stored = q.replace("@", "%40")  # npm scopes are kept percent-encoded
    pattern = [_like(q)] + ([_like(stored)] if stored != q else [])
    if scope == "namespace":
        rows = session.execute(
            select(Package.namespace, func.count()).where(
                Package.purl_type == purl_type, Package.namespace != "", _any_ilike(Package.namespace, pattern))
            .group_by(Package.namespace).limit(500)).all()
        counts: Counter[str] = Counter()
        for namespace, n in rows:
            segs = split(purl_type, unquote(namespace))
            for i in range(1, len(segs) + 1):
                prefix = join(purl_type, segs[:i])
                if q in prefix.lower():
                    counts[prefix] += n
        found = [{"value": p, "label": f"{n} package{'' if n == 1 else 's'}"} for p, n in counts.items()]
        found.sort(key=lambda s: (not s["value"].lower().startswith(q), len(s["value"]), s["value"]))
        return found[:limit]
    full = func.concat(Package.namespace, "/", Package.name)
    pkgs = session.scalars(
        select(Package).where(Package.purl_type == purl_type, _any_ilike(full, pattern))
        .order_by(func.length(Package.name), Package.name).limit(200)).all()
    found = [{"value": p.display_name, "label": p.status.value if p.reviewed_at else ""} for p in pkgs]
    found.sort(key=lambda s: (not s["value"].lower().split("/")[-1].startswith(q),
                              not s["value"].lower().startswith(q), len(s["value"]), s["value"]))
    return found[:limit]


def _any_ilike(column, patterns: list[str]):
    from sqlalchemy import or_

    return or_(*[column.ilike(p, escape="\\") for p in patterns])
