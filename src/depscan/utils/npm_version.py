# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Version range matching for npm.

It follows the "semver" package used by npm: https://github.com/npm/node-semver
"""

import re
from collections.abc import Iterable
from typing import NamedTuple

MAX_RANGE_LENGTH = 1000

# Numbers sort before texts, and pre-releases before the release
Identifier = tuple[int, int, str]
Version = tuple[int, int, int, int, tuple[Identifier, ...]]

_NUMBERS = r"[v=\s]*(\d+|[xX*])(?:\.(\d+|[xX*])(?:\.(\d+|[xX*])"
_PARTIAL = re.compile(_NUMBERS + r"(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?)?)?")
_EXACT = re.compile(r"[v=]*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)")
_OPERATOR = re.compile(r"(>=|<=|~>|[<>=^~])?(.*)")
_LOWEST: tuple[Identifier, ...] = ((0, 0, ""),)


class Comparator(NamedTuple):
    """Condition such as ">= 1.2.3"""

    operator: str
    version: Version

    def matches(self, version: Version) -> bool:
        """Check whether a version satisfies the condition"""
        if self.operator == ">=":
            return version >= self.version
        if self.operator == ">":
            return version > self.version
        if self.operator == "<":
            return version < self.version
        return version <= self.version

    def allows_prerelease(self, version: Version) -> bool:
        """Check whether the condition names a pre-release of the same version"""
        major, minor, patch, is_release, identifiers = self.version
        other_major, other_minor, other_patch, _, _ = version
        is_same = (major, minor, patch) == (other_major, other_minor, other_patch)
        return is_same and is_release == 0 and identifiers != _LOWEST


def exact_version(text: str) -> str | None:
    """
    Get the version from a specifier that names exactly one

    Args:
        text: Specifier from package.json

    Returns:
        Version, or None if it is a range or a tag
    """
    match = _EXACT.fullmatch(text.strip())
    if match is None:
        return None
    version: str = match.group(1)
    return version


def _key(numbers: list[int], prerelease: str | None = None) -> Version:
    """Create a sortable version, filling missing numbers with zero"""
    major, minor, patch = ([*numbers, 0, 0, 0])[:3]
    if not prerelease:
        return major, minor, patch, 1, ()
    identifiers = tuple(
        (0, int(part), "") if part.isdigit() else (1, 0, part) for part in prerelease.split(".")
    )
    return major, minor, patch, 0, identifiers


def _before(numbers: list[int], index: int) -> Comparator:
    """Create the condition for versions before the next one at an index, without pre-releases"""
    major, minor, patch, _, _ = _key([*numbers[:index], numbers[index] + 1])
    return Comparator("<", (major, minor, patch, 0, _LOWEST))


def _parse_partial(text: str) -> tuple[list[int], str | None] | None:
    """Parse a version whose last numbers can be missing or wildcards"""
    match = _PARTIAL.fullmatch(text)
    if match is None:
        return None
    numbers: list[int] = []
    for index in (1, 2, 3):
        part: str | None = match.group(index)
        if part is None or not part.isdigit():
            break
        numbers.append(int(part))
    prerelease: str | None = match.group(4)
    return numbers, prerelease if len(numbers) == 3 else None


def _parse_comparator(text: str) -> list[Comparator] | None:
    """Convert a comparator such as "^1.2" to simple conditions"""
    match = _OPERATOR.fullmatch(text)
    if match is None:
        return None
    operator: str = match.group(1) or "="
    rest: str = match.group(2)
    partial = _parse_partial(rest)
    if partial is None:
        return None
    numbers, prerelease = partial
    lower = _key(numbers, prerelease)
    if not numbers:
        # Nothing is below or above all versions
        return [Comparator("<", _key([0], "0"))] if operator in "<>" else []

    last = len(numbers) - 1
    is_complete = last == 2
    if operator == "^":
        significant = next((i for i, number in enumerate(numbers) if number > 0), last)
        return [Comparator(">=", lower), _before(numbers, significant)]
    if operator in ("~", "~>"):
        return [Comparator(">=", lower), _before(numbers, min(1, last))]
    if operator == ">" and not is_complete:
        return [Comparator(">=", _key([*numbers[:last], numbers[last] + 1]))]
    if operator == "<" and not is_complete:
        return [Comparator("<", _key(numbers, "0"))]
    if operator == "<=" and not is_complete:
        return [_before(numbers, last)]
    if operator == "=":
        upper = Comparator("<=", lower) if is_complete else _before(numbers, last)
        return [Comparator(">=", lower), upper]
    return [Comparator(operator, lower)]


def _parse_range(text: str) -> list[list[Comparator]] | None:
    """Parse a range into alternatives, each a list of conditions that all have to be met"""
    if len(text) > MAX_RANGE_LENGTH:
        return None
    alternatives: list[list[Comparator]] = []
    for part in text.split("||"):
        words = part.split()
        if len(words) == 3 and words[1] == "-":
            words = [f">={words[0]}", f"<={words[2]}"]
        # The operator can be separated from the version: ">= 1.2.3"
        joined = re.sub(r"(>=|<=|~>|[<>=^~]) ", r"\1", " ".join(words))
        conditions: list[Comparator] = []
        for word in joined.split() or ["*"]:
            comparators = _parse_comparator(word)
            if comparators is None:
                return None
            conditions.extend(comparators)
        alternatives.append(conditions)
    return alternatives


def is_range(text: str) -> bool:
    """
    Check for a version range, as opposed to a tag such as "next"

    Args:
        text: Specifier from package.json

    Returns:
        True if it is a valid range
    """
    return _parse_range(text) is not None


def _matches(version: Version, conditions: list[Comparator]) -> bool:
    """Check a version, allowing pre-releases only if a condition names one of the same version"""
    if not all(condition.matches(version) for condition in conditions):
        return False
    return version[3] == 1 or any(condition.allows_prerelease(version) for condition in conditions)


def select_version(text: str, versions: Iterable[str], latest: str | None) -> str | None:
    """
    Select the version npm would install for a range

    Args:
        text: Version range from package.json
        versions: Published versions
        latest: Version with the tag "latest", which npm prefers if it matches

    Returns:
        The selected version or None if no version matches or the range is invalid
    """
    alternatives = _parse_range(text)
    if alternatives is None:
        return None
    if latest is not None and not text.strip(" *"):
        return latest

    best: tuple[Version, str] | None = None
    for candidate in versions:
        exact = exact_version(candidate)
        parsed = _parse_partial(exact) if exact else None
        if parsed is None:
            continue
        version = _key(*parsed)
        if any(_matches(version, conditions) for conditions in alternatives):
            if candidate == latest:
                return candidate
            if best is None or version > best[0]:
                best = (version, candidate)
    return best[1] if best else None
