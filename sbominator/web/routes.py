"""The web UI: one router made of the routers of each area."""

from fastapi import APIRouter

from sbominator.web import admin, auth, packages, projects, rules
from sbominator.web.common import login_throttle, templates  # noqa: F401 - used by main and the tests

router = APIRouter(include_in_schema=False)
for _area in (auth, projects, packages, rules, admin):
    router.include_router(_area.router)
