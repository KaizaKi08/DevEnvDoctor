import tomllib
from pathlib import Path

from dev_env_doctor import __version__
from dev_env_doctor.core.models import ScanReport


def test_package_version_is_defined() -> None:
    assert __version__ == "0.1.1"


def test_project_and_report_versions_agree_without_schema_upgrade():
    project = tomllib.loads((Path(__file__).parents[2] / "pyproject.toml").read_text())
    assert project["project"]["version"] == __version__
    assert ScanReport().metadata.app_version == __version__
    assert ScanReport().schema_version == "1.0"
