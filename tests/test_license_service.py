# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for license lookup and the reliability of its results."""

import json
from typing import Any

import pytest
import requests

from depscan.models.dependency import License
from depscan.services.license_service import LicenseService
from depscan.utils.logger import Logger

NPM = "https://registry.npmjs.org"
CRATES = "https://crates.io/api/v1/crates"
CENTRAL = "https://repo1.maven.org/maven2"


@pytest.fixture
def pages(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Fake registries: maps URLs to response bodies."""
    contents: dict[str, str] = {}

    def get(url: str, **_: Any) -> requests.Response:
        response = requests.Response()
        response.status_code = 200 if url in contents else 404
        response._content = contents.get(url, "").encode()
        response._content_consumed = True
        return response

    monkeypatch.setattr(requests, "get", get)
    return contents


def summary(licenses: list[License]) -> list[tuple[str, str]]:
    return [(lic.name, lic.source.value) for lic in licenses]


def crate(name: str, version: str, expression: str, pages: dict[str, str]) -> None:
    pages[f"https://index.crates.io/{name[:2]}/{name[2:4]}/{name}"] = json.dumps(
        {"vers": version, "yanked": False}
    )
    pages[f"{CRATES}/{name}/{version}"] = json.dumps({"version": {"license": expression}})
    pages[f"{CRATES}/{name}"] = json.dumps(
        {"crate": {"id": name}, "versions": [{"license": expression}]}
    )


@pytest.mark.parametrize(
    "published, expected",
    [
        ("MIT OR GPL-3.0", "MIT OR GPL-3.0"),
        ("MIT AND GPL-3.0", "MIT AND GPL-3.0"),
        ("(MIT OR Apache-2.0) AND Unicode-3.0", "(MIT OR Apache-2.0) AND Unicode-3.0"),
        ("MIT/Apache-2.0", "MIT OR Apache-2.0"),
    ],
)
def test_cargo_expressions_are_preserved(
    pages: dict[str, str], published: str, expected: str
) -> None:
    crate("demo", "1.4.0", published, pages)

    licenses = LicenseService(Logger("CRITICAL")).get_licenses_cargo("demo", "1")

    assert summary(licenses) == [(expected, "declared")]
    assert licenses[0].spdx_id == expected


@pytest.mark.parametrize(
    "version, name, source", [("9", "MIT", "other_version"), ("path:../demo", "Unknown", "unknown")]
)
def test_cargo_fallbacks_are_marked(
    pages: dict[str, str], version: str, name: str, source: str
) -> None:
    crate("demo", "1.4.0", "MIT", pages)

    licenses = LicenseService(Logger("CRITICAL")).get_licenses_cargo("demo", version)

    assert summary(licenses) == [(name, source)]


@pytest.mark.parametrize(
    "name, version, expected",
    [
        ("demo", "1.0.0", ("ISC", "declared")),
        ("demo", "*", ("MIT", "declared")),
        ("demo", "3.0.0", ("MIT", "other_version")),
        ("demo", "github:someone/demo", ("Unknown", "unknown")),
        ("demo", "file:../demo", ("Unknown", "unknown")),
        ("alias", "npm:demo@^1.0.0", ("ISC", "declared")),
        ("@org/part", "1.0.0", ("BSD-3-Clause", "inferred")),
        ("missing", "1.0.0", ("Unknown", "unknown")),
    ],
)
def test_npm_sources(
    pages: dict[str, str], name: str, version: str, expected: tuple[str, str]
) -> None:
    pages[f"{NPM}/demo"] = json.dumps(
        {"versions": {"1.0.0": {}, "2.0.0": {}}, "dist-tags": {"latest": "2.0.0"}}
    )
    pages[f"{NPM}/demo/1.0.0"] = json.dumps({"license": "ISC"})
    pages[f"{NPM}/demo/2.0.0"] = json.dumps({"license": "MIT"})
    pages[f"{NPM}/demo/latest"] = json.dumps({"license": "MIT"})
    pages[f"{NPM}/@org/org"] = json.dumps({"license": "BSD-3-Clause"})

    licenses = LicenseService(Logger("CRITICAL")).get_licenses_npm(name, version)

    assert summary(licenses) == [expected]


@pytest.mark.parametrize(
    "group, version, expected",
    [
        ("g", "2.0.0.Final", ("MIT", "declared")),
        ("g", "[2.0.0.Final,3)", ("MIT", "other_version")),
        ("g", "$version", ("Unknown", "unknown")),
        ("org.slf4j", "1", ("MIT", "inferred")),
        ("junitparams", "1", ("Unknown", "unknown")),
    ],
)
def test_maven_sources(
    pages: dict[str, str], group: str, version: str, expected: tuple[str, str]
) -> None:
    pages[f"{CENTRAL}/g/a/2.0.0.Final/a-2.0.0.Final.pom"] = (
        "<project><licenses><license><name>MIT</name></license></licenses></project>"
    )

    licenses = LicenseService(Logger("CRITICAL")).get_licenses_maven(group, "a", version)

    assert summary(licenses) == [expected]


@pytest.mark.parametrize(
    "metadata, expected",
    [
        ({"license": "MIT"}, ["MIT"]),
        ({"license": {"type": "MIT", "url": "https://example.com"}}, ["MIT"]),
        ({"licenses": [{"type": "MIT"}, "ISC"]}, ["MIT", "ISC"]),
        ({"license": {"url": "https://example.com"}}, ["Unknown"]),
        ({"repository": {"url": "git+https://github.com/a/b.git"}}, ["See repository"]),
        ({"repository": "github:a/b"}, ["Unknown"]),
        ({"license": 1}, ["Error"]),
    ],
)
def test_npm_license_formats(
    pages: dict[str, str], metadata: dict[str, Any], expected: list[str]
) -> None:
    pages[f"{NPM}/a/1.0.0"] = json.dumps(metadata)

    licenses = LicenseService(Logger("CRITICAL")).get_licenses_npm("a", "1.0.0")

    assert [lic.name for lic in licenses] == expected


def test_failed_requests_do_not_lead_to_other_licenses(monkeypatch: pytest.MonkeyPatch) -> None:
    def get(url: str, **_: Any) -> requests.Response:
        if url.endswith("/1.0.0"):
            raise requests.ConnectionError()
        response = requests.Response()
        response.status_code = 200
        response._content = b'{"license": "MIT", "crate": {"license": "MIT"}}'
        return response

    monkeypatch.setattr(requests, "get", get)

    # The license of another version would be used, and also be cached
    licenses = LicenseService(Logger("CRITICAL")).get_licenses_npm("demo", "1.0.0")

    assert summary(licenses) == [("Error", "unknown")]
