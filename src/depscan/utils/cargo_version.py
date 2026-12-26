# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Version requirement matching for Cargo.

Cargo.toml contains version requirements such as "1", "^1.2" or ">=1.0, <2.0" rather than
concrete versions. This module selects the newest published version that satisfies one.
"""

import re
from collections.abc import Iterable

Version = tuple[int, int, int]

_COMPARATOR = re.compile(r"(\^|~|=|>=|<=|>|<)?\s*v?(\d+(?:\.\d+){0,2})((?:\.[*xX])*)$")
_RELEASE = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:\+.*)?$")
_MIN: Version = (0, 0, 0)


def _pad(parts: list[int]) -> Version:
    """Fill missing minor and patch numbers with zero"""
    major, minor, patch = ([*parts, 0, 0])[:3]
    return (major, minor, patch)


def _bump(parts: list[int], index: int) -> Version:
    """Return the first version after all versions that share parts[: index + 1]"""
    return _pad([*parts[:index], parts[index] + 1])


def _bounds(comparator: str) -> tuple[Version, Version | None] | None:
    """
    Convert a single comparator to a version interval

    Args:
        comparator: Comparator such as "^1.2" or "<2"

    Returns:
        Inclusive lower and exclusive upper bound (None if unbounded), or None if invalid
    """
    if comparator in ("*", "x", "X"):
        return _MIN, None

    match = _COMPARATOR.match(comparator)
    if match is None:
        return None

    operator: str = match.group(1) or ("=" if match.group(3) else "^")
    numbers: str = match.group(2)
    parts = [int(part) for part in numbers.split(".")]
    last = len(parts) - 1

    if operator == ">=":
        return _pad(parts), None
    if operator == ">":
        return _bump(parts, last), None
    if operator == "<":
        return _MIN, _pad(parts)
    if operator == "<=":
        return _MIN, _bump(parts, last)
    if operator == "~":
        return _pad(parts), _bump(parts, min(1, last))
    if operator == "^":
        significant = next((i for i, part in enumerate(parts) if part > 0), last)
        return _pad(parts), _bump(parts, significant)
    return _pad(parts), _bump(parts, last)


def select_version(requirement: str, versions: Iterable[str]) -> str | None:
    """
    Select the newest version that satisfies a Cargo version requirement

    Pre-releases are only selected if the requirement names one exactly.

    Args:
        requirement: Version requirement from Cargo.toml
        versions: Published versions

    Returns:
        The selected version or None if no version matches or the requirement is invalid
    """
    available = list(versions)
    exact = requirement.strip().lstrip("^~=").strip()
    if "-" in exact:
        return exact if exact in available else None

    lower = _MIN
    upper: Version | None = None
    for comparator in requirement.split(","):
        bounds = _bounds(comparator.strip())
        if bounds is None:
            return None
        lower = max(lower, bounds[0])
        if bounds[1] is not None:
            upper = bounds[1] if upper is None else min(upper, bounds[1])

    best: tuple[Version, str] | None = None
    for version in available:
        match = _RELEASE.match(version)
        if match is None:
            continue
        number: Version = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
        if number < lower or (upper is not None and number >= upper):
            continue
        if best is None or number > best[0]:
            best = (number, version)

    return best[1] if best else None
