# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Order of versions in Gradle, which uses the highest version of a module.

See https://docs.gradle.org/current/userguide/dependency_versions.html#sec:version-ordering
"""

import re
from itertools import zip_longest

_PART = re.compile(r"\d+|[A-Za-z]+")
# Other texts are between these, in alphabetical order
_SPECIAL = {"dev": -1, "rc": 1, "snapshot": 2, "final": 3, "ga": 4, "release": 5, "sp": 6}


def _compare_parts(left: str, right: str) -> int:
    """Compare two parts of versions"""
    if left.isdigit() and right.isdigit():
        return (int(left) > int(right)) - (int(left) < int(right))
    if left.isdigit() or right.isdigit():
        return 1 if left.isdigit() else -1
    ranks = _SPECIAL.get(left.lower(), 0), _SPECIAL.get(right.lower(), 0)
    if ranks[0] != ranks[1]:
        return 1 if ranks[0] > ranks[1] else -1
    return 0 if ranks[0] else (left > right) - (left < right)


def is_higher(version: str, other: str) -> bool:
    """
    Check whether a version is higher than another one

    Args:
        version: Version to check
        other: Version to compare with

    Returns:
        False if it is lower or the same
    """
    left: list[str] = _PART.findall(version[:200])
    right: list[str] = _PART.findall(other[:200])
    for first, second in zip_longest(left, right, fillvalue=""):
        if not first or not second:
            # "1.0.1" is higher than "1.0", but "1.0-rc" is lower
            return first.isdigit() if first else not second.isdigit()
        result = _compare_parts(first, second)
        if result:
            return result > 0
    return False
