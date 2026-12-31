"""NFR-6: the CI examples let a build through when SBOMinator gives no verdict; only "blocked" stops it.

Each example's shell is run as it is written, against a small server that answers in different ways.
"""

import http.server
import json
import re
import shutil
import socket
import subprocess
import textwrap
import threading
from pathlib import Path

import pytest

from tests.conftest import ROOT

pytestmark = pytest.mark.skipif(not (shutil.which("curl") and shutil.which("jq")), reason="needs curl and jq")

EXAMPLES = {
    "github": ROOT / "examples" / "github-actions-sbom-gate.yml",
    "gitlab": ROOT / "examples" / "gitlab-ci.yml",
    "jenkins": ROOT / "examples" / "Jenkinsfile",
}


def script(path: Path) -> str:
    """The shell of the check step: from choosing the endpoint to the last test."""
    text = path.read_text()
    m = re.search(r'^([ \t]*)if \[ .*?\n(?:.*\n)*?\1test "\$VERDICT" != blocked$', text, re.M)
    assert m, path
    body = textwrap.dedent(m.group(0))
    if path.name == "Jenkinsfile":  # inside a Groovy ''' string backslashes are doubled
        body = body.replace("\\\\", "\\")
    return body


def verdict(v):
    return 200, json.dumps({"verdict": v, "dependencies": [
        {"purl": "pkg:npm/x@1", "status": "blocked" if v == "blocked" else "allowed", "reason": "r", "note": ""}]})


ANSWERS = {
    "allowed": verdict("allowed"),
    "blocked": verdict("blocked"),
    "unavailable": (503, "Service Unavailable"),
    "server_error": (500, '{"detail": "Internal Server Error"}'),
    "bad_key": (401, '{"detail": "Invalid API key"}'),
    "not_json": (200, "<html>proxy login page</html>"),
    "slow": None,
}


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "allowed"
    paths: list[str] = []

    def do_POST(self):  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        Handler.paths.append(self.path)
        if Handler.mode == "slow":
            threading.Event().wait(3)
            return
        status, body = ANSWERS[Handler.mode]
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def closed_port() -> str:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return f"http://127.0.0.1:{port}"


# Where the pipeline runs: a merge/pull request, the default branch, or another branch, for each CI system.
CONTEXTS = {
    "default": {},
    "merge_request": {"github": {"EVENT": "pull_request"}, "gitlab": {"CI_PIPELINE_SOURCE": "merge_request_event",
                                                                   "CI_COMMIT_BRANCH": ""},
                      "jenkins": {"CHANGE_ID": "7", "BRANCH_NAME": "PR-7"}},
    "branch": {"github": {"GITHUB_REF_NAME": "feature"}, "gitlab": {"CI_COMMIT_BRANCH": "feature",
                                                                   "CI_COMMIT_REF_NAME": "feature"},
               "jenkins": {"BRANCH_NAME": "feature"}},
}


def run(example: str, url: str, tmp_path: Path, mode: str = "allowed", context: str = "default"
        ) -> subprocess.CompletedProcess:
    Handler.mode = mode
    (tmp_path / "target").mkdir(exist_ok=True)
    (tmp_path / "target" / "bom.json").write_text('{"bomFormat": "CycloneDX", "components": []}')
    env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "SBOMINATOR_URL": url, "SBOMINATOR_API_KEY": "sbom_test",
           "SBOMINATOR_TIMEOUT": "1", "PROJECT": "acme/app", "CI_PROJECT_PATH": "acme/app",
           "SBOMINATOR_PROJECT": "acme/app", "EVENT": "push", "GITHUB_REF_NAME": "main", "GITHUB_SHA": "abc",
           "GITHUB_SERVER_URL": "https://github.example", "GITHUB_REPOSITORY": "acme/app", "GITHUB_RUN_ID": "1",
           "CI_PIPELINE_SOURCE": "push", "CI_COMMIT_REF_NAME": "main", "CI_COMMIT_SHA": "abc",
           "CI_PIPELINE_URL": "https://gitlab.example/p/1", "BRANCH_NAME": "main", "GIT_COMMIT": "abc",
           "BUILD_URL": "https://jenkins.example/1", "DEFAULT_BRANCH": "main", "CI_DEFAULT_BRANCH": "main",
           "CI_COMMIT_BRANCH": "main"}
    env.update(CONTEXTS[context].get(example, {}))
    return subprocess.run(["sh", "-e", "-c", script(EXAMPLES[example])], cwd=tmp_path, env=env,
                          capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("example", EXAMPLES)
def test_only_blocked_stops_the_build(example, server, tmp_path):
    ok = run(example, server, tmp_path, "allowed")
    assert ok.returncode == 0, ok.stdout + ok.stderr
    Handler.paths.clear()
    blocked = run(example, server, tmp_path, "blocked")
    assert blocked.returncode != 0 and "BLOCKED     pkg:npm/x@1" in blocked.stdout
    assert Handler.paths and Handler.paths[0].startswith("/api/v1/sbom?project=acme/app")


@pytest.mark.parametrize("example", EXAMPLES)
def test_merge_requests_fail_and_other_branches_only_warn(example, server, tmp_path):
    """Default branch: registered and gated. Merge/pull request: checked and gated. Other branches: checked, warn."""
    Handler.paths.clear()
    mr = run(example, server, tmp_path, "blocked", "merge_request")
    assert mr.returncode != 0 and "BLOCKED     pkg:npm/x@1" in mr.stdout, mr.stdout + mr.stderr
    assert Handler.paths[-1] == "/api/v1/check?project=acme/app"
    branch = run(example, server, tmp_path, "blocked", "branch")
    assert branch.returncode == 0, branch.stdout + branch.stderr
    assert "BLOCKED     pkg:npm/x@1" in branch.stdout and "WARNING: blocked dependencies" in branch.stdout
    assert Handler.paths[-1] == "/api/v1/check?project=acme/app"
    assert run(example, server, tmp_path, "allowed", "branch").returncode == 0
    assert all(not p.startswith("/api/v1/sbom") for p in Handler.paths)  # only the default branch registers


@pytest.mark.parametrize("example", EXAMPLES)
@pytest.mark.parametrize("mode", ["unavailable", "server_error", "bad_key", "not_json"])
def test_no_verdict_lets_the_build_through(example, mode, server, tmp_path):
    r = run(example, server, tmp_path, mode)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "WARNING: no verdict from SBOMinator" in r.stdout


@pytest.mark.parametrize("example", EXAMPLES)
def test_refused_connection_lets_the_build_through(example, tmp_path):
    r = run(example, closed_port(), tmp_path)
    assert r.returncode == 0 and "HTTP 000" in r.stdout, r.stdout + r.stderr


def test_timeout_lets_the_build_through(server, tmp_path):
    r = run("github", server, tmp_path, "slow")
    assert r.returncode == 0 and "WARNING: no verdict from SBOMinator" in r.stdout, r.stdout + r.stderr


def test_readme_shows_the_same_check():
    """The README's snippets are the examples' snippets, so a fix reaches both."""
    for readme in (ROOT / "README.md", ROOT / "docs" / "en" / "README.md"):
        text = readme.read_text()
        for path in EXAMPLES.values():
            body = script(path)
            if path.name == "Jenkinsfile":
                body = body.replace("\\", "\\\\")
            core = body[body.index("# Builds go on"):]
            assert all(line.strip() in text for line in core.splitlines()), (readme, path)
