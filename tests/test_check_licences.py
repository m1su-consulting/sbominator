"""NFR-18: scripts/check_licences.py reads each dependency's licence and refuses ones that don't fit Apache-2.0."""

import sys
from email.message import Message
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import check_licences  # noqa: E402


class FakeDist:
    def __init__(self, **fields):
        self.metadata = Message()
        for k, v in fields.items():
            for item in v if isinstance(v, list) else [v]:
                self.metadata[k.replace("_", "-")] = item


def test_licence_read_from_expression_text_or_classifiers():
    assert check_licences.licences(FakeDist(License_Expression="Apache-2.0 OR BSD-2-Clause")) == {
        "Apache-2.0", "BSD-2-Clause"}
    assert check_licences.licences(FakeDist(License="LGPLv3+")) == {"LGPL-3.0-or-later"}
    assert check_licences.licences(FakeDist(License="see LICENSE file, it is long\nand has lines", Classifier=[
        "License :: OSI Approved :: MIT License", "Programming Language :: Python"])) == {"MIT"}
    assert check_licences.licences(FakeDist()) == set()


def test_gpl_and_unknown_are_not_allowed():
    assert not check_licences.licences(FakeDist(License_Expression="GPL-3.0-only")) <= check_licences.ALLOWED
    assert check_licences.licences(FakeDist(License="Proprietary")) == set()


def test_sbominator_dependencies_pass(capsys):
    assert check_licences.main() == 0
    out = capsys.readouterr().out
    assert "psycopg" in out and "BAD" not in out and "pytest" not in out  # test tools are not shipped
