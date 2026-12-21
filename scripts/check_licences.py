"""NFR-18: every runtime dependency of SBOMinator has a licence that can be combined with Apache-2.0.

Walks the installed dependency tree of the sbominator package (no extras, so test tools are left out), reads each
licence from the package metadata (License-Expression, else License, else the trove classifiers) and checks it
against the allowed list. Exits 1 if a dependency has a licence that isn't allowed, or none that can be read.

    python scripts/check_licences.py
"""

import re
import sys
from importlib import metadata

from packaging.requirements import Requirement

# Permissive licences, and weak copyleft that only covers the library itself (SBOMinator uses these unmodified,
# as separate packages): both can be combined with Apache-2.0.
ALLOWED = {
    "Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "PSF-2.0", "0BSD", "Unlicense", "Zlib",
    "MPL-2.0", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
}
# Names in the free-text License field and in classifiers, as SPDX ids
NAMES = {
    "apache-2.0": "Apache-2.0", "apache software license": "Apache-2.0", "apache 2.0": "Apache-2.0",
    "mit": "MIT", "mit license": "MIT",
    "bsd": "BSD-3-Clause", "bsd license": "BSD-3-Clause", "bsd-2-clause": "BSD-2-Clause", "bsd-3-clause": "BSD-3-Clause",
    "isc": "ISC", "isc license (iscl)": "ISC",
    "psfl": "PSF-2.0", "psf-2.0": "PSF-2.0", "python software foundation license": "PSF-2.0",
    "mpl-2.0": "MPL-2.0", "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "lgplv3+": "LGPL-3.0-or-later", "lgpl v3": "LGPL-3.0-only", "lgpl-3.0-only": "LGPL-3.0-only",
    "gnu lesser general public license v3 or later (lgplv3+)": "LGPL-3.0-or-later",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0-only",
    "gnu lesser general public license v2 or later (lgplv2+)": "LGPL-2.1-or-later",
}


def runtime_dependencies(name: str = "sbominator") -> dict[str, metadata.Distribution]:
    found: dict[str, metadata.Distribution] = {}

    def walk(dist_name: str) -> None:
        key = re.sub(r"[-_.]+", "-", dist_name).lower()
        if key in found:
            return
        try:
            dist = metadata.distribution(dist_name)
        except metadata.PackageNotFoundError:
            return  # e.g. a dependency for another platform or Python version
        found[key] = dist
        for raw in dist.requires or []:
            req = Requirement(raw)
            if req.marker and not req.marker.evaluate({"extra": ""}):
                continue
            walk(req.name)

    walk(name)
    found.pop(re.sub(r"[-_.]+", "-", name).lower(), None)
    return found


def licences(dist: metadata.Distribution) -> set[str]:
    """The SPDX ids of a package's licence; empty when it can't be read."""
    meta = dist.metadata
    if expr := meta.get("License-Expression"):
        return set(re.findall(r"[A-Za-z0-9.+-]+", expr.replace("(", " ").replace(")", " "))) - {"AND", "OR", "WITH"}
    text = (meta.get("License") or "").strip()
    if text and "\n" not in text and len(text) < 60:
        parts = [p.strip() for p in re.split(r"\s+(?:AND|OR)\s+", text)]
        ids = {NAMES.get(p.lower(), p if p in ALLOWED else "") for p in parts}
        if "" not in ids:
            return ids
    classifiers = [c.rsplit(" :: ", 1)[1] for c in meta.get_all("Classifier") or [] if c.startswith("License ::")]
    return {NAMES[c.lower()] for c in classifiers if c.lower() in NAMES}


def main() -> int:
    bad = []
    for key, dist in sorted(runtime_dependencies().items()):
        ids = licences(dist)
        ok = bool(ids) and ids <= ALLOWED
        print(f"{'ok ' if ok else 'BAD'}  {key} {dist.version}: {' + '.join(sorted(ids)) or 'no licence found'}")
        if not ok:
            bad.append(key)
    if bad:
        print(f"\nNot allowed or not readable: {', '.join(bad)}. Check the licence, then add it to ALLOWED or NAMES "
              "in this script, or replace the dependency.", file=sys.stderr)
        return 1
    print("\nEvery runtime dependency has a licence that can be combined with Apache-2.0.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
