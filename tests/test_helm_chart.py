"""The Helm chart is versioned with the application (deploy/helm/sbominator/Chart.yaml)."""
import re
from pathlib import Path

from sbominator import __version__

CHART = Path(__file__).resolve().parent.parent / "deploy" / "helm" / "sbominator"


def _field(name: str) -> str:
    match = re.search(rf"^{name}:\s*\"?([^\"\s]+)\"?\s*$", (CHART / "Chart.yaml").read_text(), re.M)
    assert match, name
    return match.group(1)


def test_chart_version_follows_the_application():
    assert _field("version") == __version__
    assert _field("appVersion") == __version__


def test_example_values_only_use_documented_top_level_keys():
    def keys(path):
        return set(re.findall(r"^([A-Za-z]\w*):", (CHART / path).read_text(), re.M))
    assert keys("values.example.yaml") <= keys("values.yaml")
