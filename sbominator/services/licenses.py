"""Licences: read from SBOMs as SPDX expressions, and the licence policy (ADR 0011).

The policy is the opposite of dependencies: with it on, a licence passes only once someone with the license role
has approved it, for every project or for a project path and everything under it. Every licence named in an
expression must be approved, with OR as well as AND (``MIT OR GPL-3.0-only`` needs both). A missing or unreadable
licence is the licence ``unknown``, approved like any other. The most specific rule for a project wins.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from sbominator.services import runtime_settings

UNKNOWN = "unknown"

# Common SPDX ids in their official spelling, so "mit" and "apache-2.0" match the rules for MIT and Apache-2.0.
_SPDX = [
    "0BSD", "AFL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "Apache-1.1", "Apache-2.0", "Artistic-2.0",
    "BlueOak-1.0.0", "BSD-1-Clause", "BSD-2-Clause", "BSD-3-Clause", "BSD-3-Clause-Clear", "BSD-4-Clause",
    "BSL-1.0", "CC-BY-3.0", "CC-BY-4.0", "CC-BY-SA-4.0", "CC0-1.0", "CDDL-1.0", "CDDL-1.1", "CPL-1.0", "EPL-1.0",
    "EPL-2.0", "EUPL-1.1", "EUPL-1.2", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
    "ISC", "LGPL-2.0-only", "LGPL-2.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only",
    "LGPL-3.0-or-later", "MIT", "MIT-0", "MPL-1.1", "MPL-2.0", "MS-PL", "NCSA", "ODbL-1.0", "OFL-1.1", "OpenSSL",
    "PHP-3.01", "PostgreSQL", "PSF-2.0", "Python-2.0", "Ruby", "Unicode-3.0", "Unicode-DFS-2016", "Unlicense",
    "UPL-1.0", "W3C", "WTFPL", "X11", "Zlib", "ZPL-2.1",
    # deprecated ids that are still common
    "GPL-2.0", "GPL-2.0+", "GPL-3.0", "GPL-3.0+", "LGPL-2.1", "LGPL-2.1+", "LGPL-3.0", "LGPL-3.0+", "AGPL-3.0",
]
_CANONICAL = {i.lower(): i for i in _SPDX}
# Licence names as projects often write them (Maven POMs, npm, PyPI classifiers), mapped to SPDX ids.
_NAMES = {
    "apache 2": "Apache-2.0", "apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0", "apache license version 2.0": "Apache-2.0",
    "the apache license, version 2.0": "Apache-2.0", "the apache software license, version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0", "asl 2.0": "Apache-2.0",
    "mit license": "MIT", "the mit license": "MIT", "mit/x11": "MIT", "expat": "MIT",
    "bsd": "BSD-3-Clause", "bsd license": "BSD-3-Clause", "new bsd license": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause", "the bsd license": "BSD-3-Clause", "bsd-3": "BSD-3-Clause",
    "simplified bsd license": "BSD-2-Clause", "bsd 2-clause": "BSD-2-Clause", "isc license": "ISC",
    "mozilla public license 2.0": "MPL-2.0", "mozilla public license, version 2.0": "MPL-2.0",
    "eclipse public license 2.0": "EPL-2.0", "eclipse public license - v 2.0": "EPL-2.0",
    "eclipse public license 1.0": "EPL-1.0", "eclipse public license - v 1.0": "EPL-1.0",
    "gnu general public license v3": "GPL-3.0-only", "gnu general public license v2": "GPL-2.0-only",
    "gnu lesser general public license v3": "LGPL-3.0-only", "gnu lesser general public license v2.1": "LGPL-2.1-only",
    "lgpl": "LGPL-2.1-or-later", "gpl": "GPL-2.0-or-later", "public domain": "Unlicense", "the unlicense": "Unlicense",
    "cc0": "CC0-1.0", "zlib license": "Zlib", "python software foundation license": "PSF-2.0",
}
_ID = re.compile(r"^(?:DocumentRef-[A-Za-z0-9.\-]+:)?[A-Za-z0-9.\-+]+$")
_TOKEN = re.compile(r"\(|\)|[^\s()]+")
_NO_LICENCE = {"", "noassertion", "none", "unknown", "unlicensed", "see license", "see license in license"}


def canonical(licence_id: str) -> str:
    return _CANONICAL.get(licence_id.lower(), licence_id)


def _normalise_one(text: str) -> str | None:
    """One SPDX expression or licence name as a normalised expression, or None if it can't be read."""
    raw = " ".join((text or "").split())
    if raw.lower() in _NO_LICENCE:
        return None
    if raw.lower().strip("() ") in _NAMES:
        return _NAMES[raw.lower().strip("() ")]
    out: list[str] = []
    expect_id = True
    for tok in _TOKEN.findall(raw):
        up = tok.upper()
        if tok in "()":
            out.append(tok)
        elif up in ("AND", "OR", "WITH") and not expect_id:
            out.append(up)
            expect_id = True
            continue
        elif _ID.match(tok) and expect_id:
            out.append(canonical(tok))
        else:
            return None  # free text that isn't an expression
        expect_id = tok == "("
    if not out or expect_id:
        return None
    return " ".join(out).replace("( ", "(").replace(" )", ")")


def normalise(texts: Iterable[str]) -> str:
    """The licences a component declares (ids, expressions or names) as one SPDX expression, or ``unknown``.

    Several declared licences all apply, so they are joined with AND."""
    parts = []
    for t in texts:
        if t is None:
            continue
        one = _normalise_one(str(t))
        if one is None:
            if str(t).strip().lower() not in _NO_LICENCE:
                return UNKNOWN  # something is declared, but we can't read it: don't guess
            continue
        if one not in parts:
            parts.append(one)
    if not parts:
        return UNKNOWN
    if len(parts) == 1:
        return parts[0]
    return " AND ".join(f"({p})" if " " in p else p for p in parts)


def ids(expression: str) -> list[str]:
    """Every licence an expression names, each once, in order. ``GPL-2.0-only WITH Classpath-exception-2.0`` is one
    licence: the exception is part of what has to be approved."""
    if not expression or expression == UNKNOWN:
        return [UNKNOWN]
    tokens = [t for t in _TOKEN.findall(expression) if t not in "()"]
    out: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("AND", "OR"):
            i += 1
            continue
        if i + 2 < len(tokens) and tokens[i + 1] == "WITH":
            tok = f"{tok} WITH {tokens[i + 2]}"
            i += 2
        if tok not in out:
            out.append(tok)
        i += 1
    return out or [UNKNOWN]


def one_licence(text: str) -> str:
    """The licence a rule is for, as stored: one SPDX id (with its exception, if any), a LicenseRef, or ``unknown``."""
    raw = " ".join((text or "").split())
    if raw.lower() == UNKNOWN:
        return UNKNOWN
    expr = _normalise_one(raw) if raw else None
    found = ids(expr) if expr else []
    if len(found) != 1 or found == [UNKNOWN] or len(found[0]) > 200:
        raise ValueError("Give one licence, as an SPDX id such as MIT or Apache-2.0, or unknown")
    return found[0]


def parts(expression: str) -> list[tuple[str, bool]]:
    """An expression as (text, is_licence) pieces, so a page can link each licence: "MIT OR (X WITH Y)"."""
    out: list[tuple[str, bool]] = []
    tokens = _TOKEN.findall(expression or "")
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("(", ")", "AND", "OR"):
            out.append((tok, False))
        elif i + 2 < len(tokens) and tokens[i + 1] == "WITH":
            out.append((f"{tok} WITH {tokens[i + 2]}", True))
            i += 2
        else:
            out.append((tok, True))
        i += 1
    return out


# ------------------------------------------------------------------ policy
def enabled() -> bool:
    return runtime_settings.licence_policy()


def normalise_prefix(prefix: str) -> str:
    """A project path prefix as stored: "" for every project, else "acme/tools" (no slashes at the ends)."""
    return "/".join(p for p in (prefix or "").strip().split("/") if p)


def covers(prefix: str, project: str | None) -> bool:
    if not prefix:
        return True
    return project is not None and (project == prefix or project.startswith(prefix + "/"))


@dataclass(frozen=True)
class Rule:
    license: str
    prefix: str
    approved: bool


_CACHE_KEY = "license_rules"


def rules(session: Session | None) -> dict[str, list[Rule]]:
    """Every licence rule by lower-case licence id, cached for one request."""
    if session is None:
        return {}
    cache = session.info.get(_CACHE_KEY)
    if cache is None:
        from sbominator.models import LicenseRule

        cache = {}
        for r in session.scalars(select(LicenseRule)):
            cache.setdefault(r.license.lower(), []).append(Rule(r.license, r.project_prefix, r.approved))
        session.info[_CACHE_KEY] = cache
    return cache


def clear_cache(session: Session) -> None:
    session.info.pop(_CACHE_KEY, None)


def rule_for(licence_id: str, project: str | None, all_rules: dict[str, list[Rule]]) -> Rule | None:
    """The most specific rule for this licence and project, or None."""
    hits = [r for r in all_rules.get(licence_id.lower(), []) if covers(r.prefix, project)]
    return max(hits, key=lambda r: len(r.prefix), default=None)


def is_approved(licence_id: str, project: str | None, all_rules: dict[str, list[Rule]]) -> bool:
    r = rule_for(licence_id, project, all_rules)
    return r is not None and r.approved


def not_approved(expression: str, project: str | None, all_rules: dict[str, list[Rule]]) -> list[str]:
    """The licences in this expression that are not approved for the project (empty: it passes)."""
    return [i for i in ids(expression) if not is_approved(i, project, all_rules)]


def reason(missing: list[str]) -> str:
    return f"licence not approved: {', '.join(missing)}"


# ------------------------------------------------------------------ where licences are used (FR-65, FR-66)
@dataclass
class Usage:
    license: str
    packages: int  # packages with a version under this licence
    projects: int  # projects whose latest SBOM has such a version
    approved: bool  # approved for every project
    rules: int  # rules for this licence, all project paths


def version_ids_column():
    """A version's licence ids; a version no SBOM has named a licence for yet counts as unknown, as in the verdict."""
    from sqlalchemy import String, cast, func, literal
    from sqlalchemy.dialects.postgresql import ARRAY

    from sbominator.models import PackageVersion

    return func.coalesce(func.nullif(PackageVersion.license_ids, cast(literal("{}"), ARRAY(String))),
                         cast(literal("{%s}" % UNKNOWN), ARRAY(String)))


def current_rows():
    """(project path, licence expression, package id, version id) for every dependency in each project's latest SBOM."""
    from sbominator.models import PackageVersion, Project, ProjectDependency

    return (select(Project.path, PackageVersion.license, PackageVersion.package_id, PackageVersion.id)
            .join(ProjectDependency, ProjectDependency.project_id == Project.id)
            .join(PackageVersion, PackageVersion.id == ProjectDependency.version_id)
            .where(ProjectDependency.last_submission_id == Project.last_submission_id))


def usage(session: Session) -> list[Usage]:
    """Every licence in use: how many packages have a version under it and how many projects use one today."""
    from sqlalchemy import func

    from sbominator.models import PackageVersion, Project, ProjectDependency

    lid = func.unnest(version_ids_column()).label("lid")
    versions = select(lid, PackageVersion.package_id).subquery()
    packages = dict(session.execute(select(versions.c.lid, func.count(versions.c.package_id.distinct()))
                                    .group_by(versions.c.lid)).all())
    used = (select(Project.id.label("project_id"), lid)
            .join(ProjectDependency, ProjectDependency.project_id == Project.id)
            .join(PackageVersion, PackageVersion.id == ProjectDependency.version_id)
            .where(ProjectDependency.last_submission_id == Project.last_submission_id)).subquery()
    projects = dict(session.execute(select(used.c.lid, func.count(used.c.project_id.distinct()))
                                    .group_by(used.c.lid)).all())
    all_rules = rules(session)
    return [Usage(name, packages.get(name, 0), projects.get(name, 0), is_approved(name, None, all_rules),
                  len(all_rules.get(name.lower(), [])))
            for name in sorted(set(packages) | set(projects), key=lambda s: (s == UNKNOWN, s.lower()))]


def blocked_projects(session: Session) -> dict[str, list[str]]:
    """FR-65: what the policy blocks (or would block, while it is off): {project: licences not approved there}."""
    all_rules = rules(session)
    out: dict[str, set[str]] = {}
    seen: set[tuple[str, str]] = set()
    for path, expr, _pkg, _ver in session.execute(current_rows()):
        expr = expr or UNKNOWN
        if (path, expr) not in seen:
            seen.add((path, expr))
            out.setdefault(path, set()).update(not_approved(expr, path, all_rules))
    return {p: sorted(m) for p, m in sorted(out.items()) if m}
