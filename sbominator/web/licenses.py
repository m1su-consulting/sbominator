"""Licences: which licences are in use and where, and the licence rules the license role sets (ADR 0011)."""

from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import array
from sqlalchemy.orm import selectinload

from sbominator.deps import DB
from sbominator.models import LicenseRule, Package, PackageVersion, Project, SbomSubmission
from sbominator.services import licenses
from sbominator.web.common import NO_REASON, CSRF, CurrentUser, License, _audit, back, reason_of, render

router = APIRouter(include_in_schema=False)


@router.get("/licenses")
def licences_page(request: Request, session: DB, user: CurrentUser, q: str = ""):
    in_use = licenses.usage(session)
    if q.strip():
        needle = q.strip().lower()
        in_use = [u for u in in_use if needle in u.license.lower()]
    rules = session.scalars(select(LicenseRule).options(selectinload(LicenseRule.created_by))
                            .order_by(func.lower(LicenseRule.license), LicenseRule.project_prefix)).all()
    return render(request, "licenses.html", user, in_use=in_use, rules=rules, q=q,
                  blocked=licenses.blocked_projects(session), policy_on=licenses.enabled())


@router.get("/licenses/{licence:path}")
def licence_detail(request: Request, session: DB, user: CurrentUser, licence: str):
    """FR-66: every project and package that uses one licence, with the latest SBOM it came in."""
    rows = session.execute(
        licenses.current_rows().add_columns(Project.id, Project.last_submission_id, SbomSubmission.received_at)
        .join(SbomSubmission, SbomSubmission.id == Project.last_submission_id)
        .where(licenses.version_ids_column().contains(array([licence])))
        .order_by(Project.path)).all()
    ver_ids = {r[3] for r in rows}
    versions = {v.id: v for v in session.scalars(select(PackageVersion).options(selectinload(PackageVersion.package))
                                                 .where(PackageVersion.id.in_(ver_ids or [-1])))}
    projects: dict[str, dict] = {}
    for path, _expr, _pkg, ver_id, pid, sub_id, received in rows:
        p = projects.setdefault(path, {"id": pid, "submission_id": sub_id, "received_at": received, "versions": []})
        p["versions"].append(versions[ver_id])
    packages = session.execute(
        select(Package, func.array_agg(PackageVersion.version))
        .join(PackageVersion, PackageVersion.package_id == Package.id)
        .where(licenses.version_ids_column().contains(array([licence])))
        .group_by(Package.id).order_by(Package.purl_type, Package.namespace, Package.name).limit(1000)).all()
    rules = session.scalars(select(LicenseRule).options(selectinload(LicenseRule.created_by))
                            .where(func.lower(LicenseRule.license) == licence.lower())
                            .order_by(LicenseRule.project_prefix)).all()
    if not rows and not packages and not rules:
        raise HTTPException(404)
    return render(request, "license.html", user, licence=licence, projects=projects, packages=packages, rules=rules,
                  policy_on=licenses.enabled())


@router.post("/licenses/rules", dependencies=[CSRF])
def licence_rule_set(
    request: Request, session: DB, user: License,
    licence: Annotated[str, Form()], action: Annotated[str, Form()],
    project: Annotated[str, Form()] = "", note: Annotated[str, Form()] = "",
    return_to: Annotated[str, Form()] = "/licenses",
):
    if action not in ("approve", "revoke"):
        raise HTTPException(400, "Unknown action")
    try:
        name = licenses.one_licence(licence)
    except ValueError as e:
        return back(request, return_to, str(e), default="/licenses")
    prefix = licenses.normalise_prefix(project)
    if len(prefix) > 500:
        return back(request, return_to, "Project path is too long", default="/licenses")
    if (note := reason_of(note)) is None:
        return back(request, return_to, NO_REASON, default="/licenses")
    approved = action == "approve"
    rule = session.scalars(select(LicenseRule).where(func.lower(LicenseRule.license) == name.lower(),
                                                     LicenseRule.project_prefix == prefix)).first()
    if rule is None:
        rule = LicenseRule(license=name, project_prefix=prefix, approved=approved, note=note.strip(),
                           created_by_id=user.id)
        session.add(rule)
    else:
        rule.approved, rule.note, rule.created_by_id = approved, note.strip(), user.id
    session.flush()
    where = prefix or "all projects"
    _audit(session, user, "license_rule_approved" if approved else "license_rule_revoked", "license_rule", rule.id,
           license=name, project=where, note=note.strip())
    session.commit()
    licenses.clear_cache(session)
    verb = "Approved" if approved else "Not approved"
    return back(request, return_to, f"{verb}: {name} for {where}", default="/licenses")


@router.post("/licenses/rules/{rule_id}/delete", dependencies=[CSRF])
def licence_rule_delete(request: Request, session: DB, user: License, rule_id: int,
                        return_to: Annotated[str, Form()] = "/licenses", note: Annotated[str, Form()] = ""):
    rule = session.get(LicenseRule, rule_id)
    if rule is not None:
        if (reason := reason_of(note)) is None:
            return back(request, return_to, NO_REASON, default="/licenses")
        _audit(session, user, "license_rule_removed", "license_rule", rule.id, license=rule.license,
               project=rule.project_prefix or "all projects", note=reason)
        session.delete(rule)
        session.commit()
        licenses.clear_cache(session)
    return back(request, return_to, "Rule removed", default="/licenses")
