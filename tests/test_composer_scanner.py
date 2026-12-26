# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for PHP projects and packages from Packagist."""

import io
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

from depscan.main import DependencyScanner
from depscan.models.dependency import Dependency, ProjectType
from depscan.utils.composer_version import select_version

URL = "https://repo.packagist.org/p2/"
ARCHIVE = f"https://api.github.com/repos/v/a/zipball/{'0' * 40}"
PUBLIC = "https://packagist.org/downloads/"
Data = dict[str, Any]


class Response:
    """Response of the fake registry."""

    def __init__(self, content: bytes | None) -> None:
        self.status_code = 404 if content is None else 200
        self.content = content or b""
        self.text = self.content.decode("utf-8", errors="replace")

    def raise_for_status(self) -> None:
        """Do nothing, because only 404 is used."""


class FakePackagist:
    """Registry with packages of the test."""

    def __init__(self) -> None:
        self.packages: dict[str, list[Data]] = {}
        self.files: dict[str, bytes] = {}
        self.requests: list[str] = []

    def add(self, name: str, *entries: Data) -> None:
        """Publish versions of a package, the newest first."""
        self.packages[name] = list(entries)

    def get(self, url: str, **_: Any) -> Response:
        """Answer a request."""
        self.requests.append(url)
        if url in self.files:
            return Response(self.files[url])
        assert url.startswith(URL)
        path = url.removeprefix(URL).removesuffix(".json")
        entries = self.packages.get(path)
        if entries is None:
            return Response(None)
        name = path.removesuffix("~dev")
        return Response(
            json.dumps({"minified": "composer/2.0", "packages": {name: entries}}).encode()
        )


def release(version: str, **values: Any) -> Data:
    """Describe a version."""
    return {"version": version, "license": ["MIT"], **values}


@pytest.fixture
def packagist() -> FakePackagist:
    """Provide an empty registry."""
    return FakePackagist()


@pytest.fixture
def scan(packagist: FakePackagist, make_scanner: Any, tmp_path: Path) -> Any:
    """Return a function that scans a project with the given files."""

    def run(
        manifest: Data, lock: Data | None = None, files: dict[str, str] | None = None
    ) -> tuple[DependencyScanner, list[Dependency]]:
        project = tmp_path / "project"
        contents = {"composer.json": json.dumps(manifest), **(files or {})}
        if lock is not None:
            contents["composer.lock"] = json.dumps(lock)
        for name, content in contents.items():
            path = project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        scanner = make_scanner({})
        scanner.composer_registry.http = packagist
        scanner.license_service.archive_service.http = packagist
        return scanner, scanner.scan_project(project)

    return run


def summarize(dependencies: list[Dependency]) -> list[tuple[str, str, str]]:
    """Get name, version and scope."""
    return [(dep.name, dep.version, dep.scope.value) for dep in dependencies]


VERSIONS = [
    "v1.0.0",
    "1.0.5",
    "1.1.0",
    "1.2.0",
    "1.2.3",
    "1.9.0",
    "v2.0.0-beta1",
    "2.0.0-RC1",
    "2.0.0",
    "2.1.0",
    "0.3.1",
    "0.3.9",
    "0.4.0",
    "dev-main",
    "3.0.0-beta2",
]


@pytest.mark.parametrize(
    "constraint, expected",
    [
        ("^1.0", "1.9.0"),
        ("~1.2", "1.9.0"),
        ("~1.2.0", "1.2.3"),
        ("1.2.*", "1.2.3"),
        (">=1.0 <1.2", "1.1.0"),
        (">= 1.0, < 1.2", "1.1.0"),
        ("^1.0 || ^2.0", "2.1.0"),
        ("^0.3|^1", "1.9.0"),
        ("^0.3", "0.3.9"),
        ("1.0 - 1.2", "1.2.3"),
        ("1.0.0 - 1.2.0", "1.2.0"),
        ("!=2.1.0", "2.0.0"),
        ("*", "2.1.0"),
        ("1.0.0", "v1.0.0"),
        ("2.0.0-RC1", "2.0.0-RC1"),
        ("^3.0", None),
        ("^3.0@beta", "3.0.0-beta2"),
        ("dev-main", None),
        ("^", None),
    ],
)
def test_versions(constraint: str, expected: str | None) -> None:
    assert select_version(constraint, VERSIONS) == expected


def test_project(packagist: FakePackagist, scan: Any) -> None:
    packagist.add(
        "v/a",
        release("v2.0.0"),
        release("v1.5.0", license=["MIT", "GPL-2.0-only"], require={"PHP": "8", "v/b": "^1"}),
        # Only contains the differences to the previous version
        {"version": "v1.4.0", "require": "__unset"},
    )
    packagist.add("v/b", release("1.2.0"), release("1.0.0"))
    packagist.add("v/test", release("3.0.0"))
    manifest = {
        "require": {"php": ">=8.1", "ext-json": "*", "V/A": "^1.0", "v/b": "1.0.0"},
        "require-dev": {"v/test": "^3"},
    }

    scanner, found = scan(manifest)

    assert summarize(found) == [
        ("v/a", "v1.5.0", "runtime"),
        ("v/b", "1.0.0", "runtime"),
        ("v/test", "3.0.0", "dev"),
    ]
    # Only one version of a package can be installed
    assert summarize(found[0].dependencies) == [("v/b", "1.0.0", "runtime")]
    assert found[0].licenses[0].name == "MIT OR GPL-2.0-only"
    assert found[0].licenses[0].source.value == "declared"
    assert scanner.composer_registry.get_requirements("v/a", "1.4.0") == []
    assert not scanner.incomplete


def test_branch(packagist: FakePackagist, scan: Any) -> None:
    packagist.add("v/a~dev", release("dev-main"))

    scanner, found = scan({"require": {"v/a": "dev-main#abc as 1.0"}})

    assert summarize(found) == [("v/a", "dev-main", "runtime")]
    # The branch can have changed
    assert found[0].licenses[0].source.value == "other_version"
    assert found[0] in scanner.incomplete


def test_minimum_stability(packagist: FakePackagist, scan: Any) -> None:
    packagist.add("v/a", release("2.0.0-beta1"))

    _, found = scan({"require": {"v/a": "^2.0"}, "minimum-stability": "dev"})

    assert summarize(found) == [("v/a", "2.0.0-beta1", "runtime")]


def test_lock_file(packagist: FakePackagist, scan: Any) -> None:
    for name in ("v/framework", "v/log", "own/lib", "v/test"):
        packagist.add(name, release("9.0.0"), release("1.0.0"))
    lock = {
        "packages": [
            {
                "name": "v/framework",
                "version": "1.0.0",
                "require": {"php": "8", "psr/log-implementation": "*", "x/missing": "*"},
                "replace": {"v/part": "self.version"},
                "notification-url": PUBLIC,
            },
            {
                "name": "v/log",
                "version": "1.0.0",
                "require": {"v/part": "*", "own/lib": "*"},
                "provide": {"psr/log-implementation": "1"},
                "notification-url": PUBLIC,
            },
            {"name": "own/lib", "version": "1.0.0"},
        ],
        "packages-dev": [{"name": "v/test", "version": "1.0.0", "notification-url": PUBLIC}],
    }
    manifest = {"require": {"v/part": "*", "own/lib": "*"}, "require-dev": {"v/test": "*"}}

    _, found = scan(manifest, lock)

    assert summarize(found) == [
        ("v/framework", "1.0.0", "runtime"),
        ("own/lib", "1.0.0", "runtime"),
        ("v/test", "1.0.0", "dev"),
    ]
    log, missing = found[0].dependencies
    assert summarize([log, missing]) == [
        ("v/log", "1.0.0", "runtime"),
        ("x/missing", "unknown", "runtime"),
    ]
    # The locked versions apply, even if newer ones match the requirements of the project
    assert summarize(log.dependencies) == [
        ("v/framework", "1.0.0", "runtime"),
        ("own/lib", "1.0.0", "runtime"),
    ]
    # A different package on Packagist can have the same name
    assert [dep.licenses[0].source.value for dep in found] == ["declared", "inferred", "declared"]


@pytest.mark.parametrize("content", ["{", "[]", '{"packages": [{"name": "v/a"}]}'])
def test_broken_lock_file_is_reported(packagist: FakePackagist, scan: Any, content: str) -> None:
    packagist.add("v/a", release("1.0.0"))

    scanner, found = scan({"require": {"v/a": "*"}}, files={"composer.lock": content})

    assert [path.name for path in scanner.failed_files] == ["composer.json"]
    assert summarize(found) in ([], [("v/a", "1.0.0", "runtime")])


@pytest.mark.parametrize(
    "repositories, expected",
    [
        ([], "declared"),
        ([{"type": "composer", "url": "https://repo.packagist.org"}], "declared"),
        ([{"packagist.org": False}], "declared"),
        ([{"type": "vcs", "url": "https://github.com/v/a"}], "inferred"),
        ([{"type": "composer", "url": "https://packagist.org.example.com"}], "inferred"),
        ({"own": {"type": "path", "url": "../a"}}, "inferred"),
        ({"packagist.org": False, "own": {"type": "composer", "url": "https://x"}}, "inferred"),
    ],
)
def test_other_repositories(
    packagist: FakePackagist, scan: Any, repositories: Any, expected: str
) -> None:
    packagist.add("v/a", release("1.0.0"))

    _, (a,) = scan({"require": {"v/a": "*"}, "repositories": repositories})

    assert a.licenses[0].source.value == expected


@pytest.mark.parametrize(
    "url, expected", [(ARCHIVE, "detected"), ("https://example.com/a.zip", "unknown")]
)
def test_license_from_archive(packagist: FakePackagist, scan: Any, url: str, expected: str) -> None:
    content = io.BytesIO()
    with zipfile.ZipFile(content, "w") as archive:
        archive.writestr(
            "v-a-000/LICENSE",
            "Permission is hereby granted, free of charge, to any person obtaining a copy of this "
            'software and associated documentation files (the "Software"), to deal in the '
            "Software without restriction, including without limitation the rights to use, copy, "
            "modify, merge, publish, distribute, sublicense, and/or sell copies of the Software. "
            "The above copyright notice and this permission notice shall be included in all copies "
            'or substantial portions of the Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT '
            "WARRANTY OF ANY KIND",
        )
    packagist.files[ARCHIVE] = content.getvalue()
    packagist.add("v/a", release("1.0.0", license=[], dist={"url": url}))

    _, (a,) = scan({"require": {"v/a": "*"}})

    assert a.licenses[0].source.value == expected
    assert "https://example.com/a.zip" not in packagist.requests


def test_installed_packages_are_skipped(packagist: FakePackagist, scan: Any) -> None:
    other = json.dumps({"require": {"v/other": "*"}})
    markers = ("autoload.php", "composer/installed.json", "composer/autoload_real.php")

    def count(directory: str, manifest: Data) -> int:
        files = {f"{directory}/{name}": "{}" for name in markers}
        return len(scan(manifest, files={**files, f"{directory}/v/a/composer.json": other})[1])

    assert count("vendor", {}) == 0
    # Other directories cannot be hidden with the same files
    assert count("src", {}) == 1
    assert (
        count("src", {"config": {"vendor-dir": "src/"}}) == 1
    )  # The one in "vendor" is not skipped anymore


def test_project_directory_is_not_skipped(packagist: FakePackagist, scan: Any) -> None:
    markers = ("autoload.php", "composer/installed.json", "composer/autoload_real.php")
    files = {name: "{}" for name in markers}
    manifest = {"require": {"v/a": "*"}, "config": {"vendor-dir": "project"}}

    _, found = scan(manifest, files={**files, "../composer.json": json.dumps(manifest)})

    assert summarize(found) == [("v/a", "unknown", "runtime")]


@pytest.mark.parametrize(
    "version, expected",
    [("1.0.0", True), ("v2.1.0-RC1", True), ("dev-main", False), ("2.x-dev", False)],
)
def test_branches_are_not_checked_for_vulnerabilities(
    packagist: FakePackagist, scan: Any, version: str, expected: bool
) -> None:
    scanner, _ = scan({})
    dependency = Dependency("v/a", version, ProjectType.COMPOSER)

    published = scanner.license_service.find_published(dependency)

    assert (published is not None) == expected


@pytest.mark.parametrize("name", ["../../x", "a", "a/b/c", "a/b?c", "a/b~dev"])
def test_invalid_names_are_not_requested(packagist: FakePackagist, scan: Any, name: str) -> None:
    _, found = scan({"require": {name: "*"}})

    assert summarize(found) == [(name, "unknown", "runtime")]
    assert not packagist.requests
