"""docs/project/openapi.json is the published API specification: it must match the code."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_api_specification_is_up_to_date():
    sys.path.insert(0, str(ROOT / "scripts"))
    from export_openapi import document

    published = json.loads((ROOT / "docs" / "project" / "openapi.json").read_text())
    assert published == json.loads(json.dumps(document())), (
        "docs/project/openapi.json is out of date: run python scripts/export_openapi.py")
