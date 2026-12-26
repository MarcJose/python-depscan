# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for reading npm metadata."""

import json
from typing import Any

import pytest
import requests

from depscan.scanners.npm_scanner import NPMScanner
from depscan.services.clone_service import CloneService
from depscan.services.license_service import LicenseService
from depscan.utils.logger import Logger


@pytest.mark.parametrize(
    "version, metadata, expected, requested",
    [
        (
            "=1.0.0",
            {"repository": {"url": "git+https://github.com/a/b.git"}},
            "git+https://github.com/a/b.git",
            ["https://registry.npmjs.org/a/1.0.0"],
        ),
        ("npm:@s/b@2.0.0", {"homepage": "h"}, "h", ["https://registry.npmjs.org/@s/b/2.0.0"]),
        ("https://example.com/a.tgz", {}, "https://example.com/a.tgz", []),
        ("file:../a", {}, None, []),
    ],
)
def test_repository_url(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    version: str,
    metadata: dict[str, Any],
    expected: str | None,
    requested: list[str],
) -> None:
    urls: list[str] = []

    def get(url: str, **_: Any) -> requests.Response:
        urls.append(url)
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps(metadata).encode()
        return response

    monkeypatch.setattr(requests, "get", get)
    logger = Logger("CRITICAL")
    scanner = NPMScanner(LicenseService(logger), CloneService(tmp_path, logger), logger=logger)

    assert scanner.get_repository_url("a", version) == expected
    assert urls == requested
