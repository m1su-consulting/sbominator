"""Drop the code-scanning results listed in .github/codeql/accepted-alerts.toml from CodeQL's SARIF output.

Used by .github/workflows/codeql.yml between `analyze` (with upload off) and `upload-sarif`:

    python scripts/codeql_accepted.py .github/codeql/accepted-alerts.toml sarif-results/
"""
import json
import sys
import tomllib
from pathlib import Path


def load(path: Path) -> list[dict]:
    entries = tomllib.loads(path.read_text()).get("accept", [])
    for e in entries:
        missing = [k for k in ("rule", "file", "reason") if not str(e.get(k, "")).strip()]
        if missing:
            raise SystemExit(f"{path}: entry {e} has no {', '.join(missing)}")
    return entries


def accepted(result: dict, entries: list[dict]) -> dict | None:
    files = {loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri")
             for loc in result.get("locations", [])}
    for e in entries:
        if result.get("ruleId") == e["rule"] and e["file"] in files:
            return e
    return None


def main(config: str, sarif_dir: str) -> int:
    entries = load(Path(config))
    for sarif in sorted(Path(sarif_dir).glob("*.sarif")):
        doc = json.loads(sarif.read_text())
        for run in doc.get("runs", []):
            kept = []
            for result in run.get("results", []):
                e = accepted(result, entries)
                if e:
                    print(f"accepted: {e['rule']} in {e['file']}")
                else:
                    kept.append(result)
            run["results"] = kept
        sarif.write_text(json.dumps(doc))
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
