# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for the order of versions in Gradle."""

import pytest

from depscan.utils.gradle_version import is_higher


@pytest.mark.parametrize(
    "lower, higher",
    [
        ("1.9", "1.10"),
        ("1.0", "1.0.1"),
        ("1.0-alpha", "1.0-beta"),
        ("1.0-dev", "1.0-alpha"),
        ("1.0-zeta", "1.0-rc-1"),
        ("1.0-rc-1", "1.0-rc-2"),
        ("1.0-rc", "1.0-SNAPSHOT"),
        ("1.0-SNAPSHOT", "1.0"),
        ("1.0-rc", "1.0"),
        ("1.0.a", "1.0.1"),
        ("1a1", "1.1"),
        ("unknown", "1.0"),
    ],
)
def test_order(lower: str, higher: str) -> None:
    assert is_higher(higher, lower)
    assert not is_higher(lower, higher)


def test_same_versions() -> None:
    assert not is_higher("1.0", "1.0")
    assert not is_higher("1.0-RC", "1-0-rc")
