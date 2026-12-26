# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for downloading manifests."""

import io
import json
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest
import requests

from depscan.services.clone_service import CloneService
from depscan.utils.logger import Logger

INDEX = "https://index.crates.io/de/mo/demo"
CRATE = "https://static.crates.io/crates/demo/demo-1.1.0.crate"


def crate(files: dict[str, bytes]) -> bytes:
    """Build a crate archive."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


@pytest.fixture
def requested(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Serve a fake crates.io, forbid subprocesses and record requested URLs."""
    versions = [("1.0.0", False), ("1.1.0", False), ("1.2.0", True)]
    index = "\n".join(json.dumps({"vers": v, "yanked": yanked}) for v, yanked in versions)
    archive = crate({"demo-1.1.0/Cargo.toml": b"[package]\n", "../evil": b"x"})
    pages = {INDEX: index.encode(), CRATE: archive}
    urls: list[str] = []

    def get(url: str, **_: Any) -> requests.Response:
        urls.append(url)
        response = requests.Response()
        response.status_code = 200 if url in pages else 404
        response._content = pages.get(url, b"")
        return response

    def forbidden(*_: Any, **__: Any) -> None:
        raise AssertionError("subprocess must not be used")

    monkeypatch.setattr(requests, "get", get)
    monkeypatch.setattr(subprocess, "run", forbidden)
    return urls


def test_crate_manifest_is_downloaded_once(tmp_path: Path, requested: list[str]) -> None:
    service = CloneService(tmp_path / "clones", Logger("CRITICAL"))

    path = service.clone_cargo_crate("demo", "1")

    assert path is not None
    assert (path / "Cargo.toml").read_bytes() == b"[package]\n"
    assert [p.name for p in tmp_path.rglob("*") if p.is_file()] == ["Cargo.toml"]
    assert service.clone_cargo_crate("demo", "^1.0") == path
    assert requested == [INDEX, CRATE]


@pytest.mark.parametrize(
    "name, version, requests_expected",
    [("demo", "path:../demo", 0), ("demo", "git:https://x", 0), ("../x", "1", 0), ("demo", "9", 1)],
)
def test_unavailable_crates_return_none(
    tmp_path: Path, requested: list[str], name: str, version: str, requests_expected: int
) -> None:
    service = CloneService(tmp_path / "clones", Logger("CRITICAL"))

    assert service.clone_cargo_crate(name, version) is None
    assert len(requested) == requests_expected


@pytest.mark.parametrize(
    "group, artifact, version",
    [("g", "a", "1/../../../../x"), ("../g", "a", "1"), ("g", "/etc", "1"), ("g", "a", "..")],
)
def test_invalid_maven_coordinates_are_rejected(
    tmp_path: Path, requested: list[str], group: str, artifact: str, version: str
) -> None:
    service = CloneService(tmp_path / "clones", Logger("CRITICAL"))

    assert service.clone_maven_artifact(group, artifact, version) is None
    assert [path.name for path in tmp_path.rglob("*")] == ["clones"]


@pytest.mark.parametrize(
    "name, version",
    [
        ("../../x", "1.0.0"),
        ("--foo", "1.0.0"),
        ("a", "../../x"),
        ("a", "git+https://example.com/a.git"),
        ("a", "someone/a"),
        ("a", "file:../a"),
        ("a", "npm:../../x@1"),
        ("a", "npm:b@file:../b"),
    ],
)
def test_npm_only_downloads_from_the_registry(
    tmp_path: Path, requested: list[str], name: str, version: str
) -> None:
    service = CloneService(tmp_path / "clones", Logger("CRITICAL"))

    assert service.clone_npm_package(name, version) is None
    assert [path.name for path in tmp_path.rglob("*")] == ["clones"]


@pytest.mark.parametrize("name, version", [("@s/a", "^1.0.0"), ("alias", "npm:@s/a@1.x")])
def test_npm_manifest_is_downloaded_once(
    tmp_path: Path, requested: list[str], monkeypatch: pytest.MonkeyPatch, name: str, version: str
) -> None:
    registry = "https://registry.npmjs.org/@s%2Fa"
    manifest = "https://registry.npmjs.org/@s/a/1.1.0"
    pages = {
        registry: json.dumps({"versions": {"1.0.0": {}, "1.1.0": {}, "../../x": {}}}),
        manifest: '{"name": "@s/a"}',
    }

    def get(url: str, **_: Any) -> requests.Response:
        requested.append(url)
        response = requests.Response()
        response.status_code = 200 if url in pages else 404
        response._content = pages.get(url, "").encode()
        return response

    monkeypatch.setattr(requests, "get", get)
    service = CloneService(tmp_path / "clones", Logger("CRITICAL"))

    path = service.clone_npm_package(name, version)

    assert path is not None
    assert (path / "package.json").read_text() == '{"name": "@s/a"}'
    assert service.clone_npm_package(name, version) == path
    assert requested == [registry, manifest]
