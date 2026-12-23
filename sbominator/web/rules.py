"""Rules: the namespace tree and the Rules page, where security blocks and allows."""

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from sbominator.deps import DB
from sbominator.models import (
    UNVERIFIED,
    NamespaceRule,
    RangeRule,
    Package,
    PackageVersion,
    Status,
)
from sbominator.services import namespaces as ns
from sbominator.services.ranges import RangeError
from sbominator.services.ranges import validate as validate_range
from sbominator.web.common import NO_REASON, CSRF, CurrentUser, Security, _audit, _qs, back, reason_of, render
from sbominator.web.packages import _set_package_status

router = APIRouter(include_in_schema=False)


# ------------------------------------------------------------------ namespace tree
def _package_status(pkg: Package, rules: list[NamespaceRule]) -> str:
    """allowed, blocked, or unverified while nobody has decided on the package or a namespace above it."""
    if pkg.reviewed_at is not None:
        return pkg.status.value
    rule = ns.most_specific(rules, pkg)
    return rule.status.value if rule else UNVERIFIED


@router.get("/tree")
def tree(request: Request, session: DB, user: CurrentUser, type: str = "", path: str = ""):
    if not type:
        rows = session.execute(select(Package.purl_type, func.count()).group_by(Package.purl_type)
                               .order_by(Package.purl_type)).all()
        ecosystems = []
        for t, n in rows:
            rules = ns.rules_for(session, t)
            pkgs = session.scalars(select(Package).where(Package.purl_type == t)).all()
            ecosystems.append({"type": t, "packages": n, "rules": len(rules),
                               "new": sum(ns.is_new(p) for p in pkgs),
                               "blocked": sum(_package_status(p, rules) == Status.blocked for p in pkgs)})
        return render(request, "tree.html", user, type="", ecosystems=ecosystems)

    try:
        segs = ns.split(type, ns.normalise_prefix(type, path)) if path else []
    except ValueError:
        segs = []
    depth = len(segs)
    rules = ns.rules_for(session, type)
    rule_by_prefix = {r.prefix: r for r in rules}
    pkgs = session.scalars(select(Package).where(Package.purl_type == type).order_by(Package.name)).all()
    children: dict[str, ns.Node] = {}
    here: list[Package] = []
    total = {"packages": 0, "new": 0, "blocked": 0}
    for p in pkgs:
        psegs = ns.split(type, p.namespace.replace("%40", "@"))
        if psegs[:depth] != segs:
            continue
        status = _package_status(p, rules)
        new = ns.is_new(p)
        total["packages"] += 1
        total["new"] += new
        total["blocked"] += status == Status.blocked
        if len(psegs) == depth:
            here.append(p)
            continue
        seg = psegs[depth]
        child_path = ns.join(type, segs + [seg])
        node = children.setdefault(seg, ns.Node(seg, child_path, rule=rule_by_prefix.get(child_path)))
        node.packages += 1
        node.new += new
        node.blocked += status == Status.blocked
    current = ns.join(type, segs)
    internal = {n.prefix for n in ns.internal_for(session, type)}
    for node in children.values():
        node.internal = node.path in internal
    internal_here = ns.is_internal_namespace(session, type, current) if segs else None
    own_rule = rule_by_prefix.get(current) if segs else None
    inherited = None
    for i in range(depth - 1, 0, -1):
        inherited = rule_by_prefix.get(ns.join(type, segs[:i]))
        if inherited:
            break
    crumbs = [(ns.join(type, segs[: i + 1]), seg) for i, seg in enumerate(segs)]
    return render(request, "tree.html", user, type=type, path=current, crumbs=crumbs, total=total,
                  children=sorted(children.values(), key=lambda n: n.segment.lower()),
                  here=here, own_rule=own_rule, inherited=inherited, rules=rules, internal_here=internal_here,
                  package_status=lambda p: _package_status(p, rules),
                  decided_by=lambda p: "package decision" if p.reviewed_at else
                  (f"namespace {r.prefix}" if (r := ns.most_specific(rules, p)) else "default (allowed)"))


@router.post("/tree/rule", dependencies=[CSRF])
def tree_rule(
    request: Request, session: DB, user: Security,
    type: Annotated[str, Form()], path: Annotated[str, Form()], action: Annotated[str, Form()],
    note: Annotated[str, Form()] = "",
):
    try:
        prefix = ns.normalise_prefix(type, path)
    except ValueError as e:
        return back(request, f"/tree?type={type}", str(e))
    url = f"/tree{_qs({'type': type, 'path': prefix})}"
    if (note := reason_of(note)) is None:
        return back(request, url, NO_REASON)
    rule = session.scalars(select(NamespaceRule).where(NamespaceRule.purl_type == type,
                                                       NamespaceRule.prefix == prefix)).first()
    if action == "remove":
        if rule is not None:
            _audit(session, user, "namespace_removed", "namespace", rule.id, type=type, prefix=prefix,
                   status=rule.status.value, note=note)
            session.delete(rule)
            session.commit()
        return back(request, url, f"Removed rule on {prefix}")
    if action not in ("allowed", "blocked"):
        raise HTTPException(400, "Unknown action")
    if rule is None:
        rule = NamespaceRule(purl_type=type, prefix=prefix, status=Status(action), note=note, created_by_id=user.id)
        session.add(rule)
    else:
        rule.status, rule.note = Status(action), note
    session.flush()
    _audit(session, user, f"namespace_{action}", "namespace", rule.id, type=type, prefix=prefix, note=note)
    session.commit()
    verb = "Approved" if action == "allowed" else "Blocked"
    return back(request, url, f"{verb} everything under {prefix} that has no decision of its own")


@router.post("/tree/internal", dependencies=[CSRF])
def tree_internal(
    request: Request, session: DB, user: Security,
    type: Annotated[str, Form()], path: Annotated[str, Form()], internal: Annotated[str, Form()],
):
    try:
        prefix = ns.normalise_prefix(type, path)
    except ValueError as e:
        return back(request, f"/tree?type={type}", str(e))
    on = internal == "1"
    changed = ns.set_internal(session, type, prefix, on, user.id)
    _audit(session, user, "namespace_internal" if on else "namespace_third_party", "namespace", 0,
           type=type, prefix=prefix, packages_changed=changed)
    session.commit()
    what = "in-house" if on else "no longer in-house"
    return back(request, f"/tree{_qs({'type': type, 'path': prefix})}",
                f"{prefix} is {what}; {changed} package(s) updated")


# ------------------------------------------------------------------ rules: one place to block and allow
RULE_TYPES = ["maven", "npm", "pypi", "golang", "nuget", "cargo", "gem", "composer", "deb", "rpm", "generic"]


def _package_purl(purl_type: str, value: str) -> str:
    v = value.strip()
    if v.lower().startswith("pkg:"):
        return v
    v = v.strip("/")
    if v.startswith("@"):  # npm scope
        v = "%40" + v[1:]
    return f"pkg:{purl_type}/{v}"


@router.get("/rules")
def rules_page(request: Request, session: DB, user: CurrentUser, type: str = "", scope: str = "", value: str = "",
               versions: str = "", back_to: str = ""):
    # filled in from a link elsewhere, e.g. "Block or allow…" on the Dependencies list
    prefill = {"type": type.strip().lower()[:50], "scope": scope if scope in ("namespace", "package") else "",
               "value": value.strip()[:500], "versions": versions.strip()[:200],
               "back_to": back_to if back_to.startswith("/") and not back_to.startswith("//") else ""}
    namespace_rules = session.scalars(select(NamespaceRule).order_by(NamespaceRule.purl_type, NamespaceRule.prefix)).all()
    decided = session.scalars(select(Package).where(Package.reviewed_at.is_not(None))
                              .order_by(Package.status.desc(), Package.purl_type, Package.namespace, Package.name)).all()
    versions = session.scalars(select(PackageVersion).options(selectinload(PackageVersion.package))
                               .where(PackageVersion.status_override.is_not(None))).all()
    ranges = session.scalars(select(RangeRule).options(selectinload(RangeRule.package))).all()
    covered = {r.id: sum(1 for _ in ns.packages_under(session, r.purl_type, r.prefix)) for r in namespace_rules}
    types = sorted(set(RULE_TYPES) | set(session.scalars(select(Package.purl_type).distinct())))
    return render(request, "rules.html", user, namespace_rules=namespace_rules, decided=decided, versions=versions,
                  ranges=ranges, covered=covered, types=types, prefill=prefill)


@router.get("/rules/suggest")
def rules_suggest(session: DB, user: Security, type: str = "", scope: str = "package", q: str = ""):
    """Suggestions for the Rules form: namespaces or packages already seen, as JSON."""
    from fastapi.responses import JSONResponse

    if scope not in ("namespace", "package") or len(q) > 200:
        raise HTTPException(400, "Unknown scope")
    return JSONResponse(ns.suggest(session, type.strip().lower(), scope, q))


@router.post("/rules", dependencies=[CSRF])
def rules_add(
    request: Request, session: DB, user: Security,
    type: Annotated[str, Form()], scope: Annotated[str, Form()], value: Annotated[str, Form()],
    action: Annotated[str, Form()], note: Annotated[str, Form()] = "", versions: Annotated[str, Form()] = "",
    back_to: Annotated[str, Form()] = "",
):
    if action not in ("allowed", "blocked") or scope not in ("namespace", "package"):
        raise HTTPException(400, "Unknown action")
    request.session.pop("flash", None)  # what _rules_add says decides where to go next
    if (reason := reason_of(note)) is None:
        response = back(request, "/rules", NO_REASON)
    else:
        response = _rules_add(request, session, user, type, scope, value, action, reason, versions)
    if back_to:
        if request.session.get("flash", "").startswith(("Blocked", "Allowed")):
            return back(request, back_to, None, default="/rules")  # done: back to e.g. the Dependencies list
        # not done (a typo in the versions, ...): the form again, as it was filled in
        return back(request, "/rules" + _qs({"type": type, "scope": scope, "value": value, "versions": versions,
                                             "back_to": back_to}) + "#rule-form", None)
    return response


def _rules_add(request: Request, session, user, type: str, scope: str, value: str, action: str, note: str,
               versions: str):
    purl_type = type.strip().lower()
    verb = "Blocked" if action == "blocked" else "Allowed"
    if scope == "namespace":
        try:
            prefix = ns.normalise_prefix(purl_type, value)
        except ValueError as e:
            return back(request, "/rules", str(e))
        rule = session.scalars(select(NamespaceRule).where(NamespaceRule.purl_type == purl_type,
                                                           NamespaceRule.prefix == prefix)).first()
        if rule is None:
            rule = NamespaceRule(purl_type=purl_type, prefix=prefix, status=Status(action), note=note,
                                 created_by_id=user.id)
            session.add(rule)
        else:
            rule.status, rule.note = Status(action), note
        session.flush()
        _audit(session, user, f"namespace_{action}", "namespace", rule.id, type=purl_type, prefix=prefix, note=note)
        session.commit()
        n = len(ns.packages_under(session, purl_type, prefix))
        return back(request, "/rules", f"{verb} everything under {purl_type} {prefix} ({n} package{'' if n == 1 else 's'} "
                                       "today, and any that show up later) unless a package has a decision of its own")
    from sbominator.services.evaluate import origin_for
    from sbominator.services.sbom import SbomError, dependency_from_purl

    try:
        dep = dependency_from_purl(_package_purl(purl_type, value))
    except SbomError as e:
        return back(request, "/rules", str(e))
    spec = versions.strip()
    if dep.version and not spec:  # e.g. lodash@4.17.20: that one version
        spec = dep.version
    if spec:
        if not any(spec.startswith(c) for c in "<>=!*"):
            spec = "=" + spec  # a bare version means exactly that version
        try:
            spec = validate_range(dep.purl_type, spec)
        except RangeError as e:
            return back(request, "/rules", str(e))
    pkg = session.scalars(select(Package).options(selectinload(Package.range_rules))
                          .where(Package.key == dep.package_key)).first()
    if pkg is None:
        # a version rule alone leaves the package itself undecided (allowed and new)
        pkg = Package(key=dep.package_key, purl_type=dep.purl_type, namespace=dep.namespace, name=dep.name,
                      origin=origin_for(dep, session), status=Status(action) if not spec else Status.allowed,
                      note=note if not spec else "", first_seen_at=datetime.now(timezone.utc), range_rules=[])
        session.add(pkg)
        session.flush()
    if not spec:
        _set_package_status(session, user, pkg, Status(action), note)
        session.commit()
        return back(request, "/rules", f"{verb} {pkg.purl_type} {pkg.display_name}")
    if any(r.spec == spec and r.status == Status(action) for r in pkg.range_rules):
        return back(request, "/rules", "That rule already exists")
    pkg.range_rules.append(RangeRule(spec=spec, status=Status(action), note=note, created_by_id=user.id))
    _audit(session, user, f"range_{action}", "range", pkg.id, key=pkg.key, range=spec, note=note)
    session.commit()
    return back(request, "/rules", f"{verb} {pkg.purl_type} {pkg.display_name} versions {spec.replace('|', ' and ')}")


@router.post("/rules/namespace/{rule_id}/delete", dependencies=[CSRF])
def rules_delete_namespace(request: Request, session: DB, user: Security, rule_id: int,
                           note: Annotated[str, Form()] = ""):
    rule = session.get(NamespaceRule, rule_id)
    if rule is None:
        raise HTTPException(404)
    if (reason := reason_of(note)) is None:
        return back(request, "/rules", NO_REASON)
    _audit(session, user, "namespace_removed", "namespace", rule.id, type=rule.purl_type, prefix=rule.prefix,
           status=rule.status.value, note=reason)
    session.delete(rule)
    session.commit()
    return back(request, "/rules", f"Removed the rule on {rule.purl_type} {rule.prefix}")


@router.post("/rules/package/{package_id}/reset", dependencies=[CSRF])
def rules_reset_package(request: Request, session: DB, user: Security, package_id: int,
                        note: Annotated[str, Form()] = ""):
    pkg = session.get(Package, package_id)
    if pkg is None:
        raise HTTPException(404)
    if (reason := reason_of(note)) is None:
        return back(request, "/rules", NO_REASON)
    before = {"status": pkg.status.value}
    pkg.status, pkg.reviewed_at, pkg.reviewed_by_id = Status.allowed, None, None
    _audit(session, user, "package_decision_removed", "package", pkg.id, key=pkg.key, before=before, note=reason)
    session.commit()
    return back(request, "/rules", f"Removed the decision on {pkg.display_name}: a namespace rule or the default applies again")
