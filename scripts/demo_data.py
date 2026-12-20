"""Fill a dev database with demo users, an API key and a few SBOMs. Dev use only."""

import json
import random

from fastapi.testclient import TestClient

from sbominator.cli import main as cli
from sbominator.db import get_session
from sbominator.main import create_app
from sbominator.security import create_api_key

random.seed(4)
cli(["create-user", "security", "--role", "security", "--name", "Siri Security", "--password", "security-demo-1234"])
cli(["create-user", "reader", "--role", "read", "--name", "Rami Reader", "--password", "reader-demo-1234"])
_, key = create_api_key(next(get_session()), "demo-ci", None)

npm = ["lodash", "express", "react", "react-dom", "axios", "left-pad", "moment", "chalk", "debug", "uuid", "tslib",
       "%40acme/billing-lib", "%40acme/ui-kit", "event-stream", "colors", "minimist"]
pypi = ["requests", "django", "flask", "numpy", "pyyaml", "urllib3", "cryptography", "jinja2"]
# Maven coordinates with real versions (Gradle builds use the same pkg:maven purls), some with well-known
# vulnerabilities: Log4Shell, Spring4Shell, Text4Shell
maven = ["org.apache.logging.log4j/log4j-core@2.14.1", "org.apache.logging.log4j/log4j-api@2.14.1",
         "org.springframework/spring-core@5.3.17", "org.springframework/spring-webmvc@5.3.17",
         "com.fasterxml.jackson.core/jackson-databind@2.13.2", "org.apache.commons/commons-text@1.9",
         "org.yaml/snakeyaml@1.33", "com.google.guava/guava@31.1-jre", "commons-io/commons-io@2.11.0",
         "io.netty/netty-handler@4.1.86.Final", "org.slf4j/slf4j-api@2.0.9", "com.h2database/h2@2.1.210",
         "com.acme.platform/acme-auth@3.4.0", "com.acme.platform/acme-logging@1.12.2"]
gradle = ["org.jetbrains.kotlin/kotlin-stdlib@1.9.22", "com.squareup.okhttp3/okhttp@4.9.3",
          "com.squareup.retrofit2/retrofit@2.9.0", "com.google.code.gson/gson@2.8.8",
          "io.ktor/ktor-server-core@2.3.0", "ch.qos.logback/logback-classic@1.2.11",
          "org.apache.logging.log4j/log4j-core@2.17.1", "com.acme.platform/acme-auth@3.5.1"]
# Licences as the packages declare them (SPDX ids); the in-house %40acme / com.acme ones are proprietary, and a few
# are left out on purpose so "unknown" shows up too
LICENCES = {
    "lodash": "MIT", "express": "MIT", "react": "MIT", "react-dom": "MIT", "axios": "MIT", "left-pad": "WTFPL",
    "moment": "MIT", "chalk": "MIT", "debug": "MIT", "uuid": "MIT", "tslib": "0BSD", "event-stream": "MIT",
    "colors": "MIT", "minimist": "MIT", "%40acme/billing-lib": "LicenseRef-Acme-Proprietary",
    "%40acme/ui-kit": "LicenseRef-Acme-Proprietary", "requests": "Apache-2.0", "django": "BSD-3-Clause",
    "flask": "BSD-3-Clause", "numpy": "BSD-3-Clause", "pyyaml": "MIT", "urllib3": "MIT",
    "cryptography": "Apache-2.0 OR BSD-3-Clause", "jinja2": "BSD-3-Clause", "log4j-core": "Apache-2.0",
    "log4j-api": "Apache-2.0", "spring-core": "Apache-2.0", "spring-webmvc": "Apache-2.0",
    "jackson-databind": "Apache-2.0", "commons-text": "Apache-2.0", "snakeyaml": "Apache-2.0",
    "guava": "Apache-2.0", "commons-io": "Apache-2.0", "netty-handler": "Apache-2.0", "slf4j-api": "MIT",
    "h2": "MPL-2.0 OR EPL-1.0", "acme-auth": "LicenseRef-Acme-Proprietary", "kotlin-stdlib": "Apache-2.0",
    "okhttp": "Apache-2.0", "retrofit": "Apache-2.0", "gson": "Apache-2.0", "logback-classic": "EPL-1.0 OR LGPL-2.1-only",
}


def licence(name):
    expr = LICENCES.get(name)
    return {"licenses": [{"expression": expr}]} if expr else {}


c = TestClient(create_app())


def maven_bom(coords):
    comps = []
    for coord in coords:
        ga, version = coord.split("@")
        group, artifact = ga.split("/")
        comps.append({"type": "library", "group": group, "name": artifact, "version": version,
                      "purl": f"pkg:maven/{group}/{artifact}@{version}", **licence(artifact)})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps}


def bom(names, ptype):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": n, "purl": f"pkg:{ptype}/{n}@{random.randint(1, 5)}.{random.randint(0, 20)}.0",
         **licence(n)}
        for n in names]}


projects = [("acme/payments/api", npm, "npm"), ("acme/payments/web", npm, "npm"), ("acme/shop/frontend", npm, "npm"),
            ("acme/data/etl", pypi, "pypi"), ("research/notebooks", pypi, "pypi")]
for path, pool, t in projects:
    body = bom(random.sample(pool, k=min(len(pool), random.randint(6, 10))), t)
    c.post(f"/api/v1/sbom?project={path}", content=json.dumps(body), headers={"X-API-Key": key})
for path, coords in (("acme/payments/ledger-service", maven), ("acme/payments/batch-jobs", maven[:9] + maven[12:]),
                     ("acme/mobile/android-app", gradle)):
    c.post(f"/api/v1/sbom?project={path}", content=json.dumps(maven_bom(coords)), headers={"X-API-Key": key})
print("API key:", key)
