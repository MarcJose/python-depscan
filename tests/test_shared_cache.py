# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for a cache that is used for several projects."""

import json
import time
from pathlib import Path
from typing import Any

import pytest
import requests

from depscan.config import Config
from depscan.dependency_scanner import DependencyScanner
from depscan.models.dependency import Dependency
from depscan.utils.logger import Logger

DAY = 24 * 60 * 60
NPM = "https://registry.npmjs.org"
PACKAGES = {
    "a": {"license": "MIT", "repository": {"url": "https://example.com/a"}},
    "b": {"license": "ISC", "dependencies": {"a": "1.0.0"}},
}


@pytest.fixture
def requested(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Answer requests for packages, and record the URLs."""
    urls: list[str] = []

    def get(url: str, **_: Any) -> requests.Response:
        urls.append(url)
        manifest = PACKAGES.get(url.removeprefix(f"{NPM}/").partition("/")[0])
        response = requests.Response()
        response.status_code = 200 if manifest else 404
        response._content = json.dumps(manifest).encode()
        return response

    monkeypatch.setattr(requests, "get", get)
    return urls


def scan(
    tmp_path: Path, project: str, dependencies: dict[str, str], **files: str
) -> list[Dependency]:
    """Scan a project with the shared cache."""
    directory = tmp_path / project
    directory.mkdir(exist_ok=True)
    (directory / "package.json").write_text(json.dumps({"dependencies": dependencies}))
    for name, content in files.items():
        (directory / f".{name}").write_text(content)
    config = Config(tmp_path / "out", db_path=tmp_path / "cache.db")
    return DependencyScanner(config, Logger("CRITICAL")).scan_project(directory)


def summary(dependencies: list[Dependency]) -> list[tuple[Any, ...]]:
    """Get all data of a tree."""
    return [
        (
            item.name,
            item.version,
            item.repository_url,
            item.scope,
            [(lic.name, lic.source.value) for lic in item.licenses],
            summary(item.dependencies),
        )
        for item in dependencies
    ]


def test_direct_dependencies_are_shared(tmp_path: Path, requested: list[str]) -> None:
    dependencies = {"a": "1.0.0", "b": "1.0.0"}
    first = summary(scan(tmp_path, "first", dependencies))
    assert requested
    requested.clear()

    assert summary(scan(tmp_path, "second", dependencies)) == first
    assert not requested


def test_origin_is_checked_for_each_project(tmp_path: Path, requested: list[str]) -> None:
    npmrc = "registry=https://npm.example.com"
    (first,) = scan(tmp_path, "first", {"a": "1.0.0"}, npmrc=npmrc)
    (second,) = scan(tmp_path, "second", {"a": "1.0.0"})
    (third,) = scan(tmp_path, "third", {"a": "1.0.0"}, npmrc=npmrc)

    sources = [item.licenses[0].source.value for item in (first, second, third)]
    assert sources == ["inferred", "declared", "inferred"]


def test_reuse_does_not_extend_the_age(
    tmp_path: Path, requested: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    now = time.time()
    scan(tmp_path, "first", {"a": "1.0.0"})
    # "b" is new and also requires "a", which is stored again with it
    monkeypatch.setattr(time, "time", lambda: now + 20 * DAY)
    scan(tmp_path, "second", {"a": "1.0.0", "b": "1.0.0"})
    requested.clear()

    monkeypatch.setattr(time, "time", lambda: now + 31 * DAY)
    scan(tmp_path, "third", {"a": "1.0.0", "b": "1.0.0"})

    assert f"{NPM}/a/1.0.0" in requested
    assert f"{NPM}/b/1.0.0" not in requested
