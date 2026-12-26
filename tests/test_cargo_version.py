# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for Cargo version requirements."""

import pytest

from depscan.utils.cargo_version import select_version

VERSIONS = ["0.0.3", "0.0.4", "0.2.3", "0.2.9", "0.3.0", "1.0.0", "1.2.3", "1.2.10", "1.9.0"]
VERSIONS += ["2.0.0", "2.1.0+build", "3.0.0-rc.1"]


@pytest.mark.parametrize(
    "requirement, expected",
    [
        ("1", "1.9.0"),
        ("1.2.3", "1.9.0"),
        ("^1.2", "1.9.0"),
        ("0.2.3", "0.2.9"),
        ("0.0.3", "0.0.3"),
        ("^0.0", "0.0.4"),
        ("0", "0.3.0"),
        ("~1.2.3", "1.2.10"),
        ("~1", "1.9.0"),
        ("=1.2.3", "1.2.3"),
        ("= 1.2", "1.2.10"),
        ("1.2.*", "1.2.10"),
        ("1.*", "1.9.0"),
        ("*", "2.1.0+build"),
        (">=1.0, <1.9", "1.2.10"),
        ("> 1.2, <= 1.9", "1.9.0"),
        (">2", None),
        ("<=2", "2.1.0+build"),
        ("3.0.0-rc.1", "3.0.0-rc.1"),
        ("4", None),
        ("not a version", None),
    ],
)
def test_select_version(requirement: str, expected: str | None) -> None:
    assert select_version(requirement, VERSIONS) == expected
