"""Parse CycloneDX (JSON/XML) and SPDX (JSON) documents into a flat list of dependencies."""

import json
import re
from dataclasses import dataclass, replace
from functools import lru_cache

from defusedxml import ElementTree as ET
from packageurl import PackageURL


class SbomError(ValueError):
    pass


@dataclass(frozen=True)
class Dependency:
    package_key: str  # pkg:type/namespace/name (no version)
    purl_type: str
    namespace: str
    name: str
    version: str
    license: str = ""  # SPDX expression from the SBOM, "unknown" if unreadable, "" if the SBOM says nothing

    @property
    def purl(self) -> str:
        return f"{self.package_key}@{self.version}" if self.version else self.package_key


@dataclass
class ParsedSbom:
    format: str
    spec_version: str
    dependencies: list[Dependency]


# Types where names are case-insensitive per the purl spec.
_LOWERCASE_TYPES = {"npm", "pypi", "github", "bitbucket", "golang", "composer", "deb", "apk", "hex"}


def _normalise(purl_type: str, namespace: str | None, name: str, version: str | None) -> Dependency:
    t = purl_type.lower()
    ns = namespace or ""
    n = name
    if t in _LOWERCASE_TYPES:
        ns, n = ns.lower(), n.lower()
    if t == "pypi":
        n = re.sub(r"[-_.]+", "-", n)
    key = PackageURL(type=t, namespace=ns or None, name=n).to_string()
    return Dependency(key, t, ns, n, (version or "").strip())


@lru_cache(maxsize=200_000)  # CI pipelines send the same purls over and over; parsing one costs ~15 us
def dependency_from_purl(purl: str) -> Dependency:
    try:
        p = PackageURL.from_string(purl.strip())
    except ValueError as e:
        raise SbomError(f"Invalid purl {purl!r}: {e}") from e
    return _normalise(p.type, p.namespace, p.name, p.version)


def _fallback(name: str | None, version: str | None, group: str | None = None) -> Dependency | None:
    if not name:
        return None
    return _normalise("generic", group, name, version)


def _with_licence(dep: Dependency, declared: list[str] | None) -> Dependency:
    """The dependency with the licences its component declares; declared=None: the SBOM says nothing."""
    if declared is None:
        return dep
    from sbominator.services.licenses import normalise

    return replace(dep, license=normalise(declared))


# --------------------------------------------------------------------------- CycloneDX JSON
def _cdx_json_licences(c: dict) -> list[str] | None:
    entries = c.get("licenses")
    if not isinstance(entries, list) or not entries:
        return None
    out = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        if e.get("expression"):
            out.append(str(e["expression"]))
        elif isinstance(e.get("license"), dict):
            lic = e["license"]
            out.append(str(lic.get("id") or lic.get("name") or ""))
    return out
def _cdx_json_components(components: list) -> list[dict]:
    out = []
    for c in components or []:
        if not isinstance(c, dict):
            continue
        out.append(c)
        out.extend(_cdx_json_components(c.get("components", [])))
    return out


def _parse_cyclonedx_json(doc: dict) -> ParsedSbom:
    deps = []
    for c in _cdx_json_components(doc.get("components", [])):
        d = dependency_from_purl(c["purl"]) if c.get("purl") else _fallback(c.get("name"), c.get("version"),
                                                                              c.get("group"))
        if d:
            deps.append(_with_licence(d, _cdx_json_licences(c)))
    return ParsedSbom("cyclonedx", str(doc.get("specVersion", "")), deps)


# --------------------------------------------------------------------------- CycloneDX XML
def _cdx_xml_licences(c, q) -> list[str] | None:
    lic = c.find(q("licenses"))  # only the component's own, not those of components nested in it
    if lic is None or len(lic) == 0:
        return None
    out = []
    for e in lic:
        if e.tag == q("expression"):
            out.append(e.text or "")
        elif e.tag == q("license"):
            out.append(e.findtext(q("id")) or e.findtext(q("name")) or "")
    return out

def _parse_cyclonedx_xml(root) -> ParsedSbom:
    m = re.match(r"\{(.*)\}", root.tag)
    ns = m.group(1) if m else ""
    q = (lambda t: f"{{{ns}}}{t}") if ns else (lambda t: t)
    spec = ns.rsplit("/", 1)[-1] if ns else ""
    deps = []
    top = root.find(q("components"))
    if top is not None:
        for c in top.iter(q("component")):
            purl = c.findtext(q("purl"))
            d = dependency_from_purl(purl) if purl else _fallback(c.findtext(q("name")), c.findtext(q("version")),
                                                                  c.findtext(q("group")))
            if d:
                deps.append(_with_licence(d, _cdx_xml_licences(c, q)))
    return ParsedSbom("cyclonedx", spec, deps)


# --------------------------------------------------------------------------- SPDX JSON
def _spdx_licences(p: dict) -> list[str] | None:
    """The concluded licence if there is one, else the declared one. NOASSERTION/NONE count as not given."""
    for field in ("licenseConcluded", "licenseDeclared"):
        value = str(p.get(field) or "").strip()
        if value and value.upper() not in ("NOASSERTION", "NONE"):
            return [value]
    return [] if any(field in p for field in ("licenseConcluded", "licenseDeclared")) else None

def _parse_spdx_json(doc: dict) -> ParsedSbom:
    described = set(doc.get("documentDescribes", []) or [])
    for rel in doc.get("relationships", []) or []:
        if rel.get("relationshipType") == "DESCRIBES" and rel.get("spdxElementId") == "SPDXRef-DOCUMENT":
            described.add(rel.get("relatedSpdxElement"))
    deps = []
    for p in doc.get("packages", []) or []:
        if p.get("SPDXID") in described:
            continue
        purl = next(
            (
                r.get("referenceLocator")
                for r in p.get("externalRefs", []) or []
                if r.get("referenceType") == "purl" and r.get("referenceLocator")
            ),
            None,
        )
        d = dependency_from_purl(purl) if purl else _fallback(p.get("name"), p.get("versionInfo"))
        if d:
            deps.append(_with_licence(d, _spdx_licences(p)))
    version = str(doc.get("spdxVersion", "")).removeprefix("SPDX-")
    return ParsedSbom("spdx", version, deps)


# --------------------------------------------------------------------------- entry point
def parse_sbom(raw: bytes) -> ParsedSbom:
    text = raw.decode("utf-8-sig", errors="strict").strip() if raw else ""
    if not text:
        raise SbomError("Empty SBOM")
    if text.startswith("<"):
        try:
            root = ET.fromstring(text)
        except Exception as e:  # defusedxml raises several types
            raise SbomError(f"Invalid XML: {e}") from e
        if not root.tag.endswith("bom"):
            raise SbomError("XML document is not a CycloneDX BOM")
        parsed = _parse_cyclonedx_xml(root)
    else:
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as e:
            raise SbomError(f"Invalid JSON: {e}") from e
        if not isinstance(doc, dict):
            raise SbomError("SBOM must be a JSON object")
        if doc.get("bomFormat") == "CycloneDX":
            parsed = _parse_cyclonedx_json(doc)
        elif "spdxVersion" in doc:
            parsed = _parse_spdx_json(doc)
        else:
            raise SbomError("Unrecognised SBOM format (expected CycloneDX or SPDX JSON)")
    # de-duplicate by purl while keeping order (the first licence given wins)
    first: dict[str, Dependency] = {}
    for d in parsed.dependencies:
        first.setdefault(d.purl, d)
    parsed.dependencies = list(first.values())
    return parsed


__all__ = ["Dependency", "ParsedSbom", "SbomError", "parse_sbom", "dependency_from_purl"]
