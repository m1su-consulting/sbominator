"""Offline vulnerability data: a local copy of the OSV database.

OSV publishes its whole database as one zip per ecosystem, e.g.
https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip. Each file in the zip is one OSV
record (https://ossf.github.io/osv-schema/). We import the records into the database and match
package versions against their ``affected`` ranges locally, so lookups need no network at all.
This makes SBOMinator usable in airgapped networks and independent of api.osv.dev being up.
"""

import hashlib
import io
import json
import tempfile
import logging
import re
import zipfile
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import httpx
from sqlalchemy import delete, select, tuple_
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session
from univers.version_range import RANGE_CLASS_BY_SCHEMES

from sbominator import tls
from sbominator.config import get_settings
from sbominator.models import OsvAffected, OsvDownload, OsvImport, Package, PackageVersion, Vulnerability
from sbominator.services.ranges import scheme_for

log = logging.getLogger(__name__)

# purl type -> OSV ecosystem (https://ossf.github.io/osv-schema/#affectedpackage-field)
ECOSYSTEMS = {
    "npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go", "cargo": "crates.io", "gem": "RubyGems",
    "nuget": "NuGet", "composer": "Packagist", "hex": "Hex", "pub": "Pub", "cran": "CRAN",
    "swift": "SwiftURL", "bitnami": "Bitnami", "github": "GitHub Actions",
}
_BY_ECOSYSTEM = {v.lower(): k for k, v in ECOSYSTEMS.items()}
CHUNK = 1000


def normalise_name(ecosystem: str, name: str) -> str:
    name = name.strip().lower()
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name)
    return name


def osv_package(pkg: Package) -> tuple[str, str] | None:
    """(ecosystem, name) as OSV writes them, or None when OSV has no data for this purl type."""
    eco = ECOSYSTEMS.get(pkg.purl_type)
    if eco is None:
        return None
    if pkg.purl_type == "maven":
        name = f"{pkg.namespace}:{pkg.name}" if pkg.namespace else pkg.name
    else:
        name = f"{pkg.namespace}/{pkg.name}" if pkg.namespace else pkg.name
    return eco, normalise_name(eco, name)


# ---------------------------------------------------------------- matching

def _version_class(purl_type: str, range_type: str):
    scheme = "npm" if range_type == "SEMVER" else scheme_for(purl_type)
    return RANGE_CLASS_BY_SCHEMES[scheme].version_class


_MAVEN_RELEASE = re.compile(r"[.-](release|final|ga)$", re.I)


def _clean(purl_type: str, version: str) -> str:
    if purl_type == "golang" and version.startswith("v"):
        return version[1:]
    if purl_type == "maven":  # Maven treats 5.2.0.RELEASE, 5.2.0.Final and 5.2.0 as the same version
        return _MAVEN_RELEASE.sub("", version)
    return version


def _in_range(rng: dict, purl_type: str, version: str) -> bool:
    """OSV range evaluation: sort the events, then walk them and track whether we are inside."""
    cls = _version_class(purl_type, rng.get("type", ""))
    try:
        v = cls(_clean(purl_type, version))
    except Exception:  # a version this scheme cannot parse: no verdict from this range
        return False
    # Like OSV.dev, an event version the scheme cannot parse (e.g. "7.2.0-12.1" or "2.10.0-NA" on PyPI) sorts
    # below every real version, right after "0".
    events = []
    for ev in rng.get("events") or []:
        if len(ev) != 1:
            continue
        (kind, raw), = ev.items()
        if kind not in ("introduced", "fixed", "last_affected"):
            continue  # "limit" only narrows git ranges
        if raw == "0":
            events.append(((0,), None, kind))
            continue
        try:
            at = cls(_clean(purl_type, raw))
        except Exception:
            events.append(((1,), None, kind))
            continue
        events.append(((2, at), at, kind))
    events.sort(key=lambda e: e[0])
    affected = False
    for _, at, kind in events:
        if kind == "introduced" and (at is None or v >= at):
            affected = True
        elif kind == "fixed" and (at is None or v >= at):
            affected = False
        elif kind == "last_affected" and (at is None or v > at):
            affected = False
    return affected


def _listed(versions: list[str], purl_type: str, version: str) -> bool:
    """Is the version in the record's explicit list? Compared as versions, so PyPI 3.3.0 == 3.3."""
    if not versions:
        return False
    if version in versions:
        return True
    cls = _version_class(purl_type, "ECOSYSTEM")
    try:
        v = cls(_clean(purl_type, version))
    except Exception:
        return False
    for raw in versions:
        try:
            if cls(_clean(purl_type, raw)) == v:
                return True
        except Exception:
            continue
    return False


def affects(row: OsvAffected | dict, purl_type: str, version: str) -> bool:
    versions = row["versions"] if isinstance(row, dict) else row.versions
    ranges = row["ranges"] if isinstance(row, dict) else row.ranges
    if _listed(versions, purl_type, version):
        return True
    return any(_in_range(r, purl_type, version) for r in ranges or []
               if r.get("type") in ("ECOSYSTEM", "SEMVER"))


def lookup(session: Session, versions: Iterable[PackageVersion]) -> dict[int, list[str]]:
    """version id -> ids of the vulnerabilities in the local database that affect it."""
    wanted: dict[tuple[str, str], list[PackageVersion]] = {}
    for ver in versions:
        key = osv_package(ver.package) if ver.version else None
        if key:
            wanted.setdefault(key, []).append(ver)
    out: dict[int, list[str]] = {}
    keys = list(wanted)
    for i in range(0, len(keys), CHUNK):
        rows = session.scalars(select(OsvAffected).where(
            tuple_(OsvAffected.ecosystem, OsvAffected.name).in_(keys[i: i + CHUNK]))).all()
        for row in rows:
            for ver in wanted[(row.ecosystem, row.name)]:
                if affects(row, ver.package.purl_type, ver.version):
                    out.setdefault(ver.id, []).append(row.vulnerability_id)
    return out


# ---------------------------------------------------------------- import

def read_zip(data: bytes | Path | str) -> Iterator[dict]:
    """The OSV records in an ecosystem zip (all.zip)."""
    src = io.BytesIO(data) if isinstance(data, bytes) else data
    with zipfile.ZipFile(src) as zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.endswith(".json"):
                continue
            try:
                yield json.loads(zf.read(info))
            except ValueError:
                log.warning("Skipping unreadable OSV record %s", info.filename)


def _ecosystem(raw: str) -> str:
    return raw.split(":", 1)[0]  # "Debian:12" -> "Debian"


def _vuln_row(doc: dict, now: datetime) -> dict:
    from sbominator.services.osv import _ts, cvss_of, severity_of

    score, vector = cvss_of(doc)
    return {"id": doc["id"], "summary": (doc.get("summary") or doc.get("details") or "")[:500],
            "severity": severity_of(doc), "cvss_score": score, "cvss_vector": vector, "aliases": doc.get("aliases") or [],
            "published": _ts(doc.get("published")), "modified": _ts(doc.get("modified")), "fetched_at": now}


def _flush(session: Session, docs: list[dict], now: datetime) -> int:
    ids = [d["id"] for d in docs]
    session.execute(delete(OsvAffected).where(OsvAffected.vulnerability_id.in_(ids)))
    live = [d for d in docs if not d.get("withdrawn")]
    if not live:
        return 0
    stmt = insert(Vulnerability).values([_vuln_row(d, now) for d in live])
    session.execute(stmt.on_conflict_do_update(index_elements=["id"], set_={
        c: stmt.excluded[c] for c in ("summary", "severity", "cvss_score", "cvss_vector", "aliases", "published", "modified", "fetched_at")}))
    affected = []
    for d in live:
        for a in d.get("affected") or []:
            p = a.get("package") or {}
            if not p.get("name") or not p.get("ecosystem"):
                continue
            eco = _ecosystem(p["ecosystem"])
            ranges = [r for r in a.get("ranges") or [] if r.get("type") in ("ECOSYSTEM", "SEMVER")]
            if not ranges and not a.get("versions"):
                continue
            affected.append({"vulnerability_id": d["id"], "ecosystem": eco, "name": normalise_name(eco, p["name"]),
                             "versions": a.get("versions") or [], "ranges": ranges})
    if affected:
        session.execute(insert(OsvAffected).values(affected))
    return len(live)


def import_records(session: Session, records: Iterable[dict], source: str = "") -> dict:
    """Store OSV records, replacing earlier copies of the same records. Commits."""
    now = datetime.now(timezone.utc)
    stats = {"records": 0, "withdrawn": 0, "ecosystems": {}}
    batch: list[dict] = []
    seen: dict[str, int] = {}
    for doc in records:
        if not isinstance(doc, dict) or not doc.get("id"):
            continue
        if doc.get("withdrawn"):
            stats["withdrawn"] += 1
        for eco in {_ecosystem((a.get("package") or {}).get("ecosystem", "")) for a in doc.get("affected") or []}:
            if eco:
                seen[eco] = seen.get(eco, 0) + 1
        batch.append(doc)
        if len(batch) >= CHUNK:
            stats["records"] += _flush(session, batch, now)
            batch = []
    if batch:
        stats["records"] += _flush(session, batch, now)
    # An ecosystem's zip also holds records that affect a few packages elsewhere (e.g. a Maven advisory that
    # also names an npm package). Only count an ecosystem as imported when it is a real part of this import.
    total = max(sum(seen.values()), 1)
    main = {eco: n for eco, n in seen.items() if n * 10 >= total}
    for eco, n in main.items():
        session.merge(OsvImport(ecosystem=eco, imported_at=now, records=n, source=source[:1000]))
    session.commit()
    stats["ecosystems"] = main
    return stats


def import_zip(session: Session, path: Path | str) -> dict:
    return import_records(session, read_zip(path), source=Path(path).name)


# ---------------------------------------------------------------- download

def ecosystems_in_use(session: Session) -> list[str]:
    types = session.scalars(select(Package.purl_type).distinct()).all()
    return sorted({ECOSYSTEMS[t] for t in types if t in ECOSYSTEMS})


def download_url(ecosystem: str, base: str | None = None) -> str:
    base = base or get_settings().osv_download_url
    eco = quote(ecosystem)
    if "{ecosystem}" in base:
        return base.replace("{ecosystem}", eco)
    return f"{base.rstrip('/')}/{eco}/all.zip"


OSV_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"


def _http(transport: httpx.BaseTransport | None, username: str = "", password: str = "",
          token: str = "") -> httpx.Client:
    headers = {"User-Agent": "sbominator"}
    auth = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    elif username:
        auth = httpx.BasicAuth(username, password)
    return httpx.Client(timeout=httpx.Timeout(300, connect=10), transport=transport, follow_redirects=True,
                        headers=headers, auth=auth, verify=tls.context(get_settings().osv_download_ca_bundle))


def _download_client(transport: httpx.BaseTransport | None) -> httpx.Client:
    s = get_settings()
    return _http(transport, s.osv_download_username, s.osv_download_password, s.osv_download_token)


def download(ecosystem: str, target_dir: Path, base_url: str | None = None,
             transport: httpx.BaseTransport | None = None, client: httpx.Client | None = None) -> Path:
    """Fetch the ecosystem's all.zip from OSV or a mirror (e.g. Nexus) into target_dir."""
    url = download_url(ecosystem, base_url)
    target_dir.mkdir(parents=True, exist_ok=True)
    out = target_dir / f"{ecosystem.replace(' ', '_')}.zip"
    tmp = out.with_suffix(".part")
    http = client or _download_client(transport)
    try:
        with http.stream("GET", url) as r:
            r.raise_for_status()
            with tmp.open("wb") as f:
                for chunk in r.iter_bytes(1 << 20):
                    f.write(chunk)
    finally:
        if client is None:
            http.close()
    if not zipfile.is_zipfile(tmp):
        tmp.unlink()
        raise ValueError(f"{url} did not return a zip file (login page or wrong path?)")
    tmp.replace(out)
    return out


# ---------------------------------------------------------------- sync: download and import what changed

def sync(session: Session, ecosystems: list[str] | None = None, force: bool = False, base_url: str | None = None,
         transport: httpx.BaseTransport | None = None) -> list[dict]:
    """Download each ecosystem's zip and import it, but only when it changed since the last sync.

    Asks the server first (If-None-Match / If-Modified-Since: an unchanged file is not even downloaded), and
    compares a SHA-256 of what came, for servers that ignore those headers. Returns one result per ecosystem:
    {"ecosystem", "status": "imported" | "unchanged" | "error", "records", "error"}. Commits.
    """
    names = ecosystems or ecosystems_in_use(session)
    now = datetime.now(timezone.utc)
    results = []
    with _download_client(transport) as http, tempfile.TemporaryDirectory() as tmp:
        for eco in names:
            url = download_url(eco, base_url)
            state = session.get(OsvDownload, eco) or OsvDownload(ecosystem=eco)
            same_url = state.url == url
            headers = {}
            if not force and same_url:
                if state.etag:
                    headers["If-None-Match"] = state.etag
                if state.last_modified:
                    headers["If-Modified-Since"] = state.last_modified
            result = {"ecosystem": eco, "status": "unchanged", "records": 0, "error": ""}
            try:
                out = Path(tmp) / f"{eco.replace(' ', '_')}.zip"
                digest = hashlib.sha256()
                with http.stream("GET", url, headers=headers) as r:
                    if r.status_code == 304:
                        etag, modified = state.etag, state.last_modified
                    else:
                        r.raise_for_status()
                        etag, modified = r.headers.get("etag", ""), r.headers.get("last-modified", "")
                        with out.open("wb") as f:
                            for chunk in r.iter_bytes(1 << 20):
                                f.write(chunk)
                                digest.update(chunk)
                if out.exists():
                    if not zipfile.is_zipfile(out):
                        raise ValueError(f"{url} did not return a zip file (login page or wrong path?)")
                    sha = digest.hexdigest()
                    if force or not same_url or sha != state.sha256:
                        stats = import_zip(session, out)
                        result.update(status="imported", records=stats["records"])
                        state.sha256, state.changed_at = sha, now
                    out.unlink()
                state.url, state.etag, state.last_modified, state.error = url, etag[:500], modified[:100], ""
            except Exception as e:  # noqa: BLE001 - report it and go on with the next ecosystem
                session.rollback()
                state = session.get(OsvDownload, eco) or OsvDownload(ecosystem=eco)
                result.update(status="error", error=str(e)[:500])
                state.error = result["error"]
                log.warning("OSV sync of %s failed: %s", eco, result["error"])
            state.checked_at = now
            session.merge(state)
            session.commit()
            results.append(result)
    return results


def sync_due(session: Session, interval_hours: int) -> bool:
    """Whether some ecosystem in use was not checked within the interval, or an administrator asked for a sync."""
    names = ecosystems_in_use(session)
    if not names or interval_hours <= 0:
        return False
    checked = dict(session.execute(select(OsvDownload.ecosystem, OsvDownload.checked_at)
                                   .where(OsvDownload.ecosystem.in_(names))).all())
    limit = datetime.now(timezone.utc) - timedelta(hours=interval_hours)
    return any(checked.get(n) is None or checked[n] < limit for n in names)


def request_sync(session: Session) -> None:
    """Make the next worker round check every ecosystem in use (Admin → Vulnerability data → Sync now)."""
    for eco in ecosystems_in_use(session):
        state = session.get(OsvDownload, eco) or OsvDownload(ecosystem=eco)
        state.checked_at = None
        session.merge(state)
    session.commit()


def upload(path: Path, ecosystem: str, target_url: str, transport: httpx.BaseTransport | None = None) -> str:
    """PUT a zip into a mirror, e.g. a Nexus raw (hosted) repository, at the layout `osv-sync` reads."""
    s = get_settings()
    url = download_url(ecosystem, target_url)

    def chunks():
        with path.open("rb") as f:
            while chunk := f.read(1 << 20):
                yield chunk
    with _http(transport, s.osv_upload_username, s.osv_upload_password, s.osv_upload_token) as http:
        r = http.put(url, content=chunks(), headers={"Content-Type": "application/zip",
                                                     "Content-Length": str(path.stat().st_size)})
        r.raise_for_status()
    return url


def mirror(ecosystems: list[str], target_url: str, work_dir: Path, source_url: str = OSV_BUCKET,
           transport: httpx.BaseTransport | None = None, log_fn=print) -> list[str]:
    """Download each ecosystem from OSV (no credentials) and upload it to the mirror. Returns failures."""
    failed = []
    with _http(transport) as src:
        for eco in ecosystems:
            try:
                log_fn(f"Downloading {eco} ...")
                f = download(eco, work_dir, source_url, client=src)
                url = upload(f, eco, target_url, transport=transport)
                log_fn(f"Uploaded {eco} ({f.stat().st_size // 1024} KiB) to {url}")
                f.unlink()
            except Exception as e:  # noqa: BLE001 - report and continue with the others
                log_fn(f"Error mirroring {eco}: {e}")
                failed.append(eco)
    return failed


def download_all(ecosystems: list[str], target_dir: Path, source_url: str = OSV_BUCKET,
                 transport: httpx.BaseTransport | None = None, log_fn=print) -> tuple[list[Path], list[str]]:
    """Download ecosystems from OSV (no credentials) into target_dir. Returns the files and the failures."""
    files, failed = [], []
    with _http(transport) as src:
        for eco in ecosystems:
            try:
                log_fn(f"Downloading {eco} ...")
                f = download(eco, target_dir, source_url, client=src)
                files.append(f)
                log_fn(f"Saved {f} ({f.stat().st_size // 1024} KiB)")
            except Exception as e:  # noqa: BLE001 - report and continue with the others
                log_fn(f"Error downloading {eco}: {e}")
                failed.append(eco)
    return files, failed


def ecosystem_of_file(path: Path) -> str:
    """Maven.zip -> Maven, crates.io.zip -> crates.io, GitHub_Actions.zip -> GitHub Actions, Maven/all.zip -> Maven."""
    stem = path.parent.name if path.name == "all.zip" else path.name.removesuffix(".zip")
    name = stem.replace("_", " ")
    return known_ecosystem(name) or name


def known_ecosystem(name: str) -> str | None:
    """'pypi' or 'PyPI' -> 'PyPI'; also accepts purl types ('golang' -> 'Go')."""
    if name.lower() in _BY_ECOSYSTEM:
        return ECOSYSTEMS[_BY_ECOSYSTEM[name.lower()]]
    return ECOSYSTEMS.get(name.lower())
