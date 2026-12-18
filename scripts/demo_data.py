"""Fill a dev database with demo users, an API key and a few SBOMs. Dev use only."""

import json
import random

from fastapi.testclient import TestClient

from sbominator.cli import main as cli
from sbominator.db import get_session
from sbominator.main import create_app
from sbominator.security import create_api_key

random.seed(4)
cli(["create-user", "owner", "--role", "owner", "--name", "Olivia Owner", "--password", "owner-demo-1234"])
cli(["create-user", "reporter", "--role", "reporter", "--name", "Rami Reporter", "--password", "reporter-demo-1234"])
_, key = create_api_key(next(get_session()), "demo-ci", None)

npm = ["lodash", "express", "react", "react-dom", "axios", "left-pad", "moment", "chalk", "debug", "uuid", "tslib",
       "%40acme/billing-lib", "%40acme/ui-kit", "event-stream", "colors", "minimist"]
pypi = ["requests", "django", "flask", "numpy", "pyyaml", "urllib3", "cryptography", "jinja2"]
c = TestClient(create_app())


def bom(names, ptype):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": n, "purl": f"pkg:{ptype}/{n}@{random.randint(1, 5)}.{random.randint(0, 20)}.0"}
        for n in names]}


projects = [("acme/payments/api", npm, "npm"), ("acme/payments/web", npm, "npm"), ("acme/shop/frontend", npm, "npm"),
            ("acme/data/etl", pypi, "pypi"), ("research/notebooks", pypi, "pypi")]
for path, pool, t in projects:
    body = bom(random.sample(pool, k=min(len(pool), random.randint(6, 10))), t)
    c.post(f"/api/v1/sbom?project={path}", content=json.dumps(body), headers={"X-API-Key": key})
print("API key:", key)
