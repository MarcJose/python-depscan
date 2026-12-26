# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Shared fixtures: a DependencyScanner that works offline on a fake package registry."""

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import requests

from depscan.config import Config
from depscan.main import DependencyScanner
from depscan.models.dependency import License
from depscan.utils.logger import Logger

Graph = dict[str, list[str]]
ScannerFactory = Callable[..., DependencyScanner]
Requests = list[tuple[str, str | None]]


def npm_manifest(names: list[str]) -> str:
    """Render a package.json that depends on the given packages."""
    return json.dumps({"dependencies": {name: "1.0.0" for name in names}})


def cargo_manifest(names: list[str]) -> str:
    """Render a Cargo.toml that depends on the given crates."""
    return "[dependencies]\n" + "".join(f'{name} = "1.0.0"\n' for name in names)


def maven_manifest(names: list[str]) -> str:
    """Render a pom.xml that depends on the given artifacts."""
    deps = "".join(
        f"<dependency><groupId>g</groupId><artifactId>{name}</artifactId>"
        "<version>1.0.0</version></dependency>"
        for name in names
    )
    return f"<project><dependencies>{deps}</dependencies></project>"


def gradle_manifest(names: list[str]) -> str:
    """Render a build.gradle that depends on the given artifacts."""
    lines = "".join(f"    implementation 'g:{name}:1.0.0'\n" for name in names)
    return f"dependencies {{\n{lines}}}\n"


MANIFESTS: dict[str, Callable[[list[str]], str]] = {
    "package.json": npm_manifest,
    "Cargo.toml": cargo_manifest,
    "pom.xml": maven_manifest,
    "build.gradle": gradle_manifest,
}


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Skip waiting times and record them."""
    delays: list[float] = []
    monkeypatch.setattr(time, "sleep", delays.append)
    return delays


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let all requests fail that a test does not answer itself."""

    def fail(url: str, **_: object) -> requests.Response:
        raise requests.ConnectionError(f"tests must not use the network: {url}")

    monkeypatch.setattr(requests, "get", fail)
    monkeypatch.setattr(requests, "post", fail)


@pytest.fixture
def make_scanner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ScannerFactory:
    """
    Return a factory for scanners whose downloads are served from a dependency graph.

    Every download is recorded in the `downloads` list passed to the factory.
    """

    def factory(
        graph: Graph,
        max_depth: int | None = 3,
        downloads: list[str] | None = None,
        db_path: Path | None = None,
    ) -> DependencyScanner:
        config = Config(output_dir=tmp_path / "out", max_depth=max_depth, db_path=db_path)
        scanner = DependencyScanner(config, Logger("CRITICAL"))

        def download(file_name: str, name: str) -> Path:
            if downloads is not None:
                downloads.append(name)
            target = tmp_path / "registry" / name
            target.mkdir(parents=True, exist_ok=True)
            (target / file_name).write_text(MANIFESTS[file_name](graph.get(name, [])))
            return target

        def licenses(*_: str) -> list[License]:
            return [License("MIT")]

        for method in (
            "get_licenses_npm",
            "get_licenses_cargo",
            "get_licenses_maven",
            "get_licenses_python",
        ):
            monkeypatch.setattr(scanner.license_service, method, licenses)
        monkeypatch.setattr(scanner.npm_scanner, "get_repository_url", lambda *_: None)
        monkeypatch.setattr(scanner.license_service, "get_repository_maven", lambda *_: None)

        # Version ranges stay unresolved
        monkeypatch.setattr(scanner.license_service.npm_index, "_get_versions", lambda _: None)

        clone = scanner.clone_service
        monkeypatch.setattr(clone, "clone_npm_package", lambda n, v: download("package.json", n))
        monkeypatch.setattr(clone, "clone_cargo_crate", lambda n, v: download("Cargo.toml", n))
        monkeypatch.setattr(clone, "clone_maven_artifact", lambda g, a, v: download("pom.xml", a))
        monkeypatch.setattr(clone, "clone_gradle_artifact", lambda g, a, v: download("pom.xml", a))
        return scanner

    return factory


@pytest.fixture
def make_project(tmp_path: Path) -> Callable[[str, list[str]], Path]:
    """Return a factory that creates a project with one manifest."""

    def factory(file_name: str, names: list[str]) -> Path:
        project = tmp_path / "project"
        project.mkdir(exist_ok=True)
        (project / file_name).write_text(MANIFESTS[file_name](names))
        return project

    return factory


@pytest.fixture
def pages(monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], Requests]:
    """Answer requests with the given pages, and record the URLs and access data."""
    content: dict[str, Any] = {}
    sent: Requests = []

    def get(url: str, auth: Any = None, **_: Any) -> requests.Response:
        request = requests.Request("GET", url, auth=auth).prepare()
        sent.append((url, request.headers.get("Authorization")))
        page = content.get(url, 404)
        response = requests.Response()
        response.status_code = page if isinstance(page, int) else 200
        response.url = url
        if isinstance(page, int):
            data = b""
        elif isinstance(page, bytes):
            data = page
        else:
            data = (page if isinstance(page, str) else json.dumps(page)).encode()
        response._content, response._content_consumed = data, True
        return response

    monkeypatch.setattr(requests, "get", get)
    return content, sent
