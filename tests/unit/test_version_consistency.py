"""Every place that states the release version agrees with sentinel_api.config.VERSION."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from sentinel_api.config import VERSION

ROOT = Path(__file__).resolve().parents[2]


def test_version_is_semantic() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", VERSION)


def test_pyproject_matches() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["version"] == VERSION


def test_dashboard_package_and_lockfile_match() -> None:
    package = json.loads((ROOT / "apps" / "dashboard" / "package.json").read_text(encoding="utf-8"))
    lock = json.loads((ROOT / "apps" / "dashboard" / "package-lock.json").read_text(encoding="utf-8"))
    assert package["version"] == VERSION
    assert lock["version"] == VERSION
    assert lock["packages"][""]["version"] == VERSION


def test_compose_image_tags_match() -> None:
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    tags = re.findall(r"^\s*image:\s*sentinel:(\S+)\s*$", compose, flags=re.MULTILINE)
    assert tags, "docker-compose.yml should tag the locally built image"
    assert set(tags) == {VERSION}


def test_openapi_document_matches() -> None:
    document = json.loads((ROOT / "docs" / "openapi.json").read_text(encoding="utf-8"))
    assert document["info"]["version"] == VERSION


def test_changelog_has_an_entry_for_this_version() -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert re.search(rf"^## \[{re.escape(VERSION)}\] - \d{{4}}-\d{{2}}-\d{{2}}$", changelog, flags=re.MULTILINE)
