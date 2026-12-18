import pytest

from sbominator.services.sbom import SbomError, parse_sbom
from tests.conftest import fixture


def test_cyclonedx_json_flattens_nested_and_skips_root():
    p = parse_sbom(fixture("cyclonedx.json"))
    assert p.format == "cyclonedx" and p.spec_version == "1.6"
    assert [d.purl for d in p.dependencies] == [
        "pkg:npm/lodash@4.17.21",
        "pkg:npm/%40angular/core@17.0.1",
        "pkg:npm/tslib@2.6.2",
        "pkg:npm/%40acme/billing-lib@3.2.0",
        "pkg:generic/no-purl-thing@0.1",
    ]


def test_cyclonedx_xml_and_pypi_normalisation():
    p = parse_sbom(fixture("cyclonedx.xml"))
    assert p.spec_version == "1.5"
    assert [d.package_key for d in p.dependencies] == ["pkg:pypi/requests", "pkg:pypi/flask-login"]


def test_spdx_json():
    p = parse_sbom(fixture("spdx.json"))
    assert p.format == "spdx" and p.spec_version == "2.3"
    assert [d.purl for d in p.dependencies] == [
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        "pkg:generic/zlib@1.3",
    ]


@pytest.mark.parametrize("raw", [b"", b"[]", b"{}", b"not json", b"<html/>"])
def test_rejects_garbage(raw):
    with pytest.raises(SbomError):
        parse_sbom(raw)


def test_rejects_xml_entity_expansion():
    bomb = b'<?xml version="1.0"?><!DOCTYPE bom [<!ENTITY a "aaaa">]><bom>&a;</bom>'
    with pytest.raises(SbomError):
        parse_sbom(bomb)
