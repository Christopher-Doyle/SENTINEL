"""Configuration parsing that affects security or file access."""

from pathlib import Path

import pytest

from sentinel_api.config import Settings


def make(**kwargs: object) -> Settings:
    return Settings(_env_file=None, database_url="postgresql+psycopg://u:p@127.0.0.1/db", **kwargs)  # type: ignore[call-arg, arg-type]


def test_imports_dir_defaults_under_data_dir(tmp_path: Path) -> None:
    assert make(data_dir=tmp_path).imports_dir == tmp_path / "imports"


def test_imports_dir_can_point_at_bundled_fixtures(tmp_path: Path) -> None:
    fixtures = tmp_path / "fixtures"
    assert make(data_dir=tmp_path, local_imports_dir=fixtures).imports_dir == fixtures


def test_csv_lists_for_hosts_and_origins() -> None:
    s = make(allowed_hosts="127.0.0.1, localhost", allowed_origins="http://127.0.0.1:8740")
    assert s.allowed_hosts == ["127.0.0.1", "localhost"]
    assert s.allowed_origins == ["http://127.0.0.1:8740"]


@pytest.mark.parametrize("host,loopback", [("127.0.0.1", True), ("::1", True), ("localhost", True), ("0.0.0.0", False)])  # noqa: S104 - asserting it is NOT loopback
def test_loopback_detection(host: str, loopback: bool) -> None:
    assert make(app_host=host).is_loopback is loopback
