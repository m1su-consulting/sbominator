import io
import json
import zipfile

import httpx
import pytest
from sqlalchemy import select

from sbominator.config import get_settings
from sbominator.models import OsvAffected, OsvImport, Role, Vulnerability
from sbominator.services import osv, osv_local
from sbominator.services.osv_local import affects
from tests.conftest import fixture, login, make_user

LOG4SHELL = {
    "id": "GHSA-jfh8-c2jp-5v3q", "summary": "Remote code injection in Log4j", "aliases": ["CVE-2021-44228"],
    "modified": "2024-03-01T00:00:00Z", "database_specific": {"severity": "CRITICAL"},
    "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"},
                                                              {"introduced": "2.0-beta9"}, {"fixed": "2.3.1"}]}]}],
}
ANGULAR = {
    "id": "GHSA-test-angular", "summary": "XSS in Angular", "database_specific": {"severity": "moderate"},
    "affected": [{"package": {"ecosystem": "npm", "name": "@angular/core"},
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "17.0.1"}]}]}],
}
WITHDRAWN = {"id": "GHSA-withdrawn", "withdrawn": "2024-01-01T00:00:00Z", "summary": "gone",
             "affected": [{"package": {"ecosystem": "npm", "name": "tslib"}, "versions": ["2.6.2"]}]}


def make_zip(*docs: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for d in docs:
            zf.writestr(f"{d['id']}.json", json.dumps(d))
        zf.writestr("README.txt", "not a record")
        zf.writestr("broken.json", "{")
    return buf.getvalue()


@pytest.fixture
def local(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "osv_enabled", True)
    monkeypatch.setattr(s, "osv_source", "local")
    monkeypatch.setattr(s, "block_on_severity", "")

    def no_network(*a, **k):
        raise AssertionError("local mode must not use the network")
    monkeypatch.setattr(osv.OsvClient, "__init__", no_network)


@pytest.mark.parametrize("purl_type,rng,version,expected", [
    ("maven", {"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]}, "2.14.1", True),
    ("maven", {"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]}, "2.15.0", False),
    ("maven", {"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]}, "2.9", False),
    ("pypi", {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.10"}]}, "1.9.5", True),
    ("pypi", {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.10"}]}, "1.10.0", False),
    ("npm", {"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "4.17.20"}]}, "4.17.20", True),
    ("npm", {"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "4.17.20"}]}, "4.17.21", False),
    ("golang", {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}, "v1.1.9", True),
    ("golang", {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}, "v1.2.0", False),
    ("npm", {"type": "SEMVER", "events": [{"introduced": "1.0.0"}]}, "9.9.9", True),
    ("npm", {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}, "not a version", False),
    # an event that cannot be parsed is skipped, like OSV.dev does (real PyPI data for neutron)
    ("pypi", {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "7.2.0-12.1"}, {"introduced": "8.0.0"},
                                              {"fixed": "8.3.0-11.1"}]}, "24.0.2", True),
    ("pypi", {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "2.10.0-NA"}]}, "1.9.0", False),
    # Maven: 5.2.0 and 5.2.0.RELEASE are the same version
    ("maven", {"type": "ECOSYSTEM", "events": [{"introduced": "5.2.0.RELEASE"}, {"fixed": "5.2.3.RELEASE"}]},
     "5.2.0", True),
    ("maven", {"type": "ECOSYSTEM", "events": [{"introduced": "5.2.0.RELEASE"}, {"fixed": "5.2.3.RELEASE"}]},
     "5.2.3.RELEASE", False),
    ("pypi", {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "7.2.0-12.1"}, {"introduced": "8.0.0"},
                                              {"fixed": "8.3.0"}]}, "8.3.1", False),
])
def test_range_matching(purl_type, rng, version, expected):
    assert affects({"versions": [], "ranges": [rng]}, purl_type, version) is expected


def test_explicit_versions_and_git_ranges_ignored():
    row = {"versions": ["1.0.0"], "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}
    assert affects(row, "npm", "1.0.0") and not affects(row, "npm", "1.0.1")
    assert affects({"versions": ["3.3"], "ranges": []}, "pypi", "3.3.0")  # PEP 440: same version


def test_names():
    assert osv_local.normalise_name("PyPI", "Django_Rest.Framework") == "django-rest-framework"
    assert osv_local.known_ecosystem("pypi") == "PyPI"
    assert osv_local.known_ecosystem("golang") == "Go"
    assert osv_local.known_ecosystem("nonsense") is None


def test_import_and_offline_scan(client, session, api_key, local):
    stats = osv_local.import_records(session, osv_local.read_zip(make_zip(LOG4SHELL, ANGULAR, WITHDRAWN)), "t.zip")
    assert stats["records"] == 2 and stats["withdrawn"] == 1
    assert {i.ecosystem for i in session.scalars(select(OsvImport))} == {"Maven", "npm"}
    assert session.scalars(select(OsvAffected).where(OsvAffected.vulnerability_id == "GHSA-withdrawn")).all() == []

    h = {"X-API-Key": api_key}
    r = client.post("/api/v1/sbom?project=java/app&wait_for_vulnerabilities=true",
                    content=fixture("spdx.json"), headers=h).json()
    log4j = next(d for d in r["dependencies"] if "log4j" in d["purl"])
    assert [v["id"] for v in log4j["vulnerabilities"]] == ["GHSA-jfh8-c2jp-5v3q"]
    assert log4j["vulnerabilities"][0]["severity"] == "CRITICAL"

    r = client.post("/api/v1/sbom?project=web&wait_for_vulnerabilities=true",
                    content=fixture("cyclonedx.json"), headers=h).json()
    by = {d["purl"].split("@")[0]: d["vulnerabilities"] for d in r["dependencies"]}
    assert [v["id"] for v in by["pkg:npm/%40angular/core"]] == ["GHSA-test-angular"]
    assert by["pkg:npm/tslib"] == [] and by["pkg:npm/lodash"] == []

    # importing a newer copy replaces the old record's ranges
    fixed = {**ANGULAR, "affected": [{**ANGULAR["affected"][0], "ranges": [
        {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "17.0.0"}]}]}]}
    osv_local.import_records(session, [fixed])
    assert len(session.scalars(select(OsvAffected).where(OsvAffected.vulnerability_id == ANGULAR["id"])).all()) == 1
    osv.scan(session, force=True)
    r = client.post("/api/v1/check", content=fixture("cyclonedx.json"), headers=h).json()
    assert next(d for d in r["dependencies"] if "angular" in d["purl"])["vulnerabilities"] == []

    make_user(session, "olle", Role.security)
    login(client, "olle")
    page = client.get("/admin").text
    assert "local copy of the" in page and "Maven" in page


def test_admin_warns_when_nothing_imported(client, session, local):
    make_user(session, "olle", Role.security)
    login(client, "olle")
    assert "Nothing imported yet" in client.get("/admin").text


def test_cli_import_and_sync(client, session, api_key, local, monkeypatch, tmp_path, capsys):
    from sbominator.cli import main

    client.post("/api/v1/sbom?project=java/app", content=fixture("spdx.json"), headers={"X-API-Key": api_key})
    z = tmp_path / "Maven.zip"
    z.write_bytes(make_zip(LOG4SHELL))
    assert main(["osv-import", str(z)]) == 0
    out = capsys.readouterr().out
    assert "Imported 1 record(s) from Maven.zip (Maven)" in out and "1 vulnerable" in out
    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"not a zip")
    assert main(["osv-import", str(bad), "--no-rescan"]) == 1

    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/Maven/all.zip":
            return httpx.Response(200, content=make_zip(LOG4SHELL))
        return httpx.Response(404)
    orig = osv_local.download
    monkeypatch.setattr(osv_local, "download",
                        lambda eco, target, base_url=None: orig(eco, target, base_url,
                                                                transport=httpx.MockTransport(handler)))
    orig_client = osv_local._download_client
    monkeypatch.setattr(osv_local, "_download_client",
                        lambda transport=None: orig_client(httpx.MockTransport(handler)))
    assert main(["osv-sync"]) == 0  # ecosystems in use: Maven
    assert calls == ["/Maven/all.zip"]
    assert main(["osv-sync", "pypi", "--download-only", str(tmp_path / "dl")]) == 1  # 404
    assert main(["osv-sync", "maven", "--download-only", str(tmp_path / "dl")]) == 0
    assert (tmp_path / "dl" / "Maven.zip").exists()
    assert session.scalars(select(Vulnerability)).one().id == LOG4SHELL["id"]


def test_sync_needs_ecosystems(session, local, capsys):
    from sbominator.cli import main
    assert main(["osv-sync"]) == 1


def test_invalid_source_refuses_start():
    from sbominator.config import Settings
    with pytest.raises(RuntimeError):
        Settings(secret_key="x" * 40, osv_source="ftp").validate_for_startup()


def test_download_from_mirror_with_credentials(monkeypatch, tmp_path):
    s = get_settings()
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.headers.get("authorization")))
        if request.url.path.endswith("/login.zip"):
            return httpx.Response(200, text="<html>sign in</html>")
        return httpx.Response(200, content=make_zip(LOG4SHELL))
    t = httpx.MockTransport(handler)

    monkeypatch.setattr(s, "osv_download_username", "ci")
    monkeypatch.setattr(s, "osv_download_password", "secret")
    nexus = "https://nexus.example/repository/osv-raw/"
    out = osv_local.download("Maven", tmp_path, nexus, transport=t)
    assert out.name == "Maven.zip" and zipfile.is_zipfile(out)
    assert seen[-1][0] == "https://nexus.example/repository/osv-raw/Maven/all.zip"
    assert seen[-1][1].startswith("Basic ")

    monkeypatch.setattr(s, "osv_download_token", "tok")
    osv_local.download("GitHub Actions", tmp_path, "https://m.example/osv/{ecosystem}.zip", transport=t)
    assert seen[-1] == ("https://m.example/osv/GitHub%20Actions.zip", "Bearer tok")

    with pytest.raises(ValueError, match="did not return a zip"):
        osv_local.download("Maven", tmp_path, "https://m.example/{ecosystem}/login.zip", transport=t)


def test_mirror_to_nexus_and_sync_from_it(client, session, api_key, local, monkeypatch, tmp_path, capsys):
    """A connected box copies OSV into a Nexus raw repo; the airgapped server syncs from that repo."""
    from sbominator.cli import main

    s = get_settings()
    monkeypatch.setattr(s, "osv_upload_username", "uploader")
    monkeypatch.setattr(s, "osv_upload_password", "pw")
    nexus: dict[str, bytes] = {}
    log = []

    def handler(request: httpx.Request) -> httpx.Response:
        log.append((request.method, request.url.host, request.url.path, request.headers.get("authorization")))
        if request.url.host == "osv-vulnerabilities.storage.googleapis.com":
            if request.url.path == "/Maven/all.zip":
                return httpx.Response(200, content=make_zip(LOG4SHELL))
            return httpx.Response(404)
        if request.method == "PUT":
            nexus[request.url.path] = request.read()
            return httpx.Response(201)
        if request.url.path in nexus:
            return httpx.Response(200, content=nexus[request.url.path])
        return httpx.Response(404)
    t = httpx.MockTransport(handler)

    orig_mirror = osv_local.mirror
    monkeypatch.setattr(osv_local, "mirror", lambda *a, **k: orig_mirror(*a, transport=t, **k))
    assert main(["osv-mirror", "maven", "pypi", "--to", "https://nexus.example/repository/osv/"]) == 1  # PyPI: 404
    out = capsys.readouterr().out
    assert "Uploaded Maven" in out and "Error mirroring PyPI" in out and "Mirrored 1 of 2" in out
    put = next(x for x in log if x[0] == "PUT")
    assert put[1:3] == ("nexus.example", "/repository/osv/Maven/all.zip") and put[3].startswith("Basic ")
    assert all(x[3] is None for x in log if x[0] == "GET")  # no credentials sent to OSV
    assert zipfile.is_zipfile(io.BytesIO(nexus["/repository/osv/Maven/all.zip"]))

    # the internal server reads from the same repository
    client.post("/api/v1/sbom?project=java/app", content=fixture("spdx.json"), headers={"X-API-Key": api_key})
    monkeypatch.setattr(s, "osv_download_url", "https://nexus.example/repository/osv/")
    orig_client = osv_local._download_client
    monkeypatch.setattr(osv_local, "_download_client", lambda transport=None: orig_client(t))
    assert main(["osv-sync"]) == 0
    assert "1 vulnerable" in capsys.readouterr().out


def test_download_to_a_folder_then_upload(monkeypatch, tmp_path, capsys):
    """Two steps, e.g. when the machine with internet access can't reach the repository: download, carry, upload."""
    from sbominator.cli import main

    s = get_settings()
    repo: dict[str, bytes] = {}
    log = []

    def handler(request: httpx.Request) -> httpx.Response:
        log.append((request.method, request.url.host, request.url.path, request.headers.get("authorization")))
        if request.url.host == "osv-vulnerabilities.storage.googleapis.com":
            return httpx.Response(200, content=make_zip(LOG4SHELL)) if request.url.path == "/Maven/all.zip" \
                else httpx.Response(404)
        if request.method == "PUT":
            repo[request.url.path] = request.read()
            return httpx.Response(201)
        return httpx.Response(404)
    t = httpx.MockTransport(handler)
    orig_dl, orig_up = osv_local.download_all, osv_local.upload
    monkeypatch.setattr(osv_local, "download_all", lambda *a, **k: orig_dl(*a, transport=t, **k))
    monkeypatch.setattr(osv_local, "upload", lambda *a, **k: orig_up(*a, transport=t, **k))

    out_dir = tmp_path / "osv"
    assert main(["osv-download", "maven", "--dir", str(out_dir)]) == 0
    assert (out_dir / "Maven.zip").is_file() and "Downloaded 1 of 1" in capsys.readouterr().out
    assert main(["osv-download", "PyPI", "--dir", str(out_dir)]) == 1  # 404

    # the upload address comes from the setting when --to is left out; credentials from SBOMINATOR_OSV_UPLOAD_*
    assert main(["osv-upload", str(out_dir / "Maven.zip")]) == 2
    assert "SBOMINATOR_OSV_UPLOAD_URL" in capsys.readouterr().err
    monkeypatch.setattr(s, "osv_upload_url", "https://artifactory.example/artifactory/osv/")
    monkeypatch.setattr(s, "osv_upload_token", "tok")
    assert main(["osv-upload", str(out_dir / "Maven.zip")]) == 0
    assert "Uploaded Maven" in capsys.readouterr().out
    put = next(x for x in log if x[0] == "PUT")
    assert put[1:] == ("artifactory.example", "/artifactory/osv/Maven/all.zip", "Bearer tok")
    assert zipfile.is_zipfile(io.BytesIO(repo["/artifactory/osv/Maven/all.zip"]))


def test_ecosystem_from_file_name():
    from pathlib import Path

    assert osv_local.ecosystem_of_file(Path("osv/Maven.zip")) == "Maven"
    assert osv_local.ecosystem_of_file(Path("osv/pypi.zip")) == "PyPI"
    assert osv_local.ecosystem_of_file(Path("x/crates.io.zip")) == "crates.io"
    assert osv_local.ecosystem_of_file(Path("x/GitHub_Actions.zip")) == "GitHub Actions"
    assert osv_local.ecosystem_of_file(Path("mirror/npm/all.zip")) == "npm"


def test_sync_imports_only_what_changed(client, session, api_key, local, monkeypatch, capsys):
    """The worker and osv-sync ask the server first, and compare a hash when the server does not answer 304."""
    from sbominator import worker
    from sbominator.cli import main
    from sbominator.models import OsvDownload

    client.post("/api/v1/sbom?project=java/app", content=fixture("spdx.json"), headers={"X-API-Key": api_key})
    served = {"zip": make_zip(LOG4SHELL), "etag": '"v1"', "honour": True}
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("if-none-match"))
        if served["honour"] and request.headers.get("if-none-match") == served["etag"]:
            return httpx.Response(304)
        return httpx.Response(200, content=served["zip"], headers={"ETag": served["etag"]})
    orig_client = osv_local._download_client
    monkeypatch.setattr(osv_local, "_download_client",
                        lambda transport=None: orig_client(httpx.MockTransport(handler)))

    assert osv_local.sync_due(session, 6)
    assert [r["status"] for r in osv_local.sync(session)] == ["imported"]
    assert not osv_local.sync_due(session, 6)
    assert [r["status"] for r in osv_local.sync(session)] == ["unchanged"]  # 304
    assert seen[-1] == '"v1"'
    served["honour"] = False  # a server that ignores If-None-Match: same bytes, still not imported
    assert [r["status"] for r in osv_local.sync(session)] == ["unchanged"]
    served.update(zip=make_zip(LOG4SHELL, ANGULAR), etag='"v2"')
    assert [r["status"] for r in osv_local.sync(session)] == ["imported"]
    assert main(["osv-sync", "--force"]) == 0
    assert "Maven: imported" in capsys.readouterr().out

    # Sync now on the Admin page makes it due again, and the worker picks it up
    admin = make_user(session, "osvadmin", Role.admin)
    csrf = login(client, admin.username)
    page = client.get("/admin").text
    assert "Sync now" in page and "/admin/osv-sync" in page
    r = client.post("/admin/osv-sync", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    session.expire_all()
    assert session.get(OsvDownload, "Maven").checked_at is None
    worker._osv_sync(session, 6)
    session.expire_all()
    assert session.get(OsvDownload, "Maven").checked_at is not None

    # an error is kept and shown, and the next ecosystem still runs
    served["zip"] = b"<html>sign in</html>"
    served["honour"] = False
    served["etag"] = '"v3"'
    assert osv_local.sync(session)[0]["status"] == "error"
    assert "did not return a zip" in client.get("/admin").text
