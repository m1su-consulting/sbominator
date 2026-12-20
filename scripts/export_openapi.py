"""Write the REST API's OpenAPI document to docs/project/openapi.json (the API specification, step 4).

    python scripts/export_openapi.py

tests/test_openapi_doc.py fails when the file no longer matches the code, so run this after changing the API.
"""
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SBOMINATOR_SECRET_KEY", "only-used-to-build-the-openapi-document-0123456789")


def document() -> dict:
    from sbominator.main import create_api_app

    doc = create_api_app().openapi()
    doc["info"].pop("version", None)  # the release number lives in sbominator/__init__.py
    return doc


if __name__ == "__main__":
    out = ROOT / "docs" / "project" / "openapi.json"
    out.write_text(json.dumps(document(), indent=2, sort_keys=True) + "\n")
    print(f"wrote {out.relative_to(ROOT)}")
