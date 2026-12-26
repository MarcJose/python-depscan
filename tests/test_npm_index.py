# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for resolving npm versions."""

import json
from typing import Any

import pytest
import requests

from depscan.services.npm_index import NpmIndex
from depscan.utils.logger import Logger
from depscan.utils.npm_version import select_version

VERSIONS = [
    *("0.0.3", "0.0.4", "0.2.3", "0.2.9", "0.3.0", "1.0.0", "1.2.3", "1.2.9", "1.10.0"),
    *("2.0.0-alpha", "2.0.0-beta.2", "2.0.0-beta.11", "2.0.0", "2.1.0", "3.0.0-rc.1"),
]


@pytest.mark.parametrize(
    "text, expected",
    [
        ("^1.2.3", "1.10.0"),
        ("^0.2.3", "0.2.9"),
        ("^0.0.3", "0.0.3"),
        ("^0.0", "0.0.4"),
        ("^0.x", "0.3.0"),
        ("^1.x", "1.10.0"),
        ("~1.2.3", "1.2.9"),
        ("~> 1.2.3", "1.2.9"),
        ("~1", "1.10.0"),
        ("1.x", "1.10.0"),
        ("1.2.x", "1.2.9"),
        ("1.2.*", "1.2.9"),
        ("1", "1.10.0"),
        ("=1.2.3", "1.2.3"),
        ("v1.2.3", "1.2.3"),
        (">=1.0.0 <2.0.0", "1.10.0"),
        (">= 1.0.0 < 1.10", "1.2.9"),
        (">1.2", "2.1.0"),
        (">2.1.0", None),
        ("<1.2.9", "1.2.3"),
        ("<=1.2", "1.2.9"),
        ("<=1.2.3", "1.2.3"),
        ("1.0.0 - 1.2.3", "1.2.3"),
        ("1.0.0 - 1.2", "1.2.9"),
        ("1.0.0 || 0.2.x", "1.0.0"),
        ("^9 || ^1.0.0", "1.10.0"),
        ("^2.0.0-beta.1", "2.1.0"),
        (">=2.0.0-alpha <2.0.0", "2.0.0-beta.11"),
        ("<2.0.0", "1.10.0"),
        ("^3.0.0", None),
        ("*", "2.1.0"),
        ("", "2.1.0"),
        ("<*", None),
        ("invalid!", None),
        ("^1.2.3 " * 1000, None),
    ],
)
def test_ranges(text: str, expected: str | None) -> None:
    assert select_version(text, VERSIONS, None) == expected


def test_latest_version_is_preferred() -> None:
    assert select_version("^1.0.0", VERSIONS, "1.2.3") == "1.2.3"
    assert select_version("^2.0.0", VERSIONS, "1.2.3") == "2.1.0"
    assert select_version("*", VERSIONS, "3.0.0-rc.1") == "3.0.0-rc.1"


@pytest.fixture
def requested(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Serve a fake registry and record requested URLs."""
    urls: list[str] = []
    content = {
        "dist-tags": {"latest": "1.1.0", "next": "2.0.0", "evil": "../../x"},
        "versions": {
            "1.0.0": {},
            "1.1.0": {},
            "1.2.0": {"deprecated": "broken"},
            "2.0.0": {"deprecated": "broken"},
            "../../x": {},
        },
    }

    def get(url: str, **_: Any) -> requests.Response:
        urls.append(url)
        response = requests.Response()
        response.status_code = 200 if url == "https://registry.npmjs.org/a" else 404
        response._content = json.dumps(content).encode()
        return response

    monkeypatch.setattr(requests, "get", get)
    return urls


@pytest.mark.parametrize(
    "name, version, expected",
    [
        ("a", "^1.0.0", ("a", "1.1.0")),
        ("a", ">1.1.0 <2", ("a", "1.2.0")),
        ("a", "latest", ("a", "1.1.0")),
        ("a", "next", ("a", "2.0.0")),
        ("a", "evil", ("a", None)),
        ("a", "unknown", ("a", None)),
        ("alias", "npm:a@1", ("a", "1.1.0")),
        ("alias", "npm:a", ("a", "1.1.0")),
        ("missing", "^1.0.0", ("missing", None)),
    ],
)
def test_versions_are_requested_once(
    requested: list[str], name: str, version: str, expected: Any
) -> None:
    index = NpmIndex(logger=Logger("CRITICAL"))

    assert index.resolve(name, version) == expected
    assert index.resolve(name, version) == expected
    assert requested == [f"https://registry.npmjs.org/{expected[0]}"]


@pytest.mark.parametrize(
    "name, version, expected",
    [
        ("a", "1.2.3", "1.2.3"),
        ("a", "=1.2.3-beta.1", "1.2.3-beta.1"),
        ("../x", "^1.0.0", None),
        ("a", "github:user/a", None),
        ("a", "user/a", None),
        ("a", "workspace:*", None),
        ("a", "npm:../x@1.0.0", None),
    ],
)
def test_no_request_without_range(
    requested: list[str], name: str, version: str, expected: str | None
) -> None:
    assert NpmIndex(logger=Logger("CRITICAL")).resolve(name, version)[1] == expected
    assert requested == []
