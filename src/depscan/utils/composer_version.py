# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Version constraints of Composer.

See https://getcomposer.org/doc/articles/versions.md
"""

import re
from collections.abc import Iterable
from typing import NamedTuple

MAX_CONSTRAINT_LENGTH = 1000

# Four numbers, stability and its number
Numbers = tuple[int, int, int, int]
Version = tuple[Numbers, int, int]

_STABILITIES = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "": 4, "stable": 4}
_STABILITIES.update({"patch": 5, "pl": 5, "p": 5})
_STABLE = _STABILITIES[""]
_NUMBERS = r"v?(\d{1,9})(?:\.(\d{1,9}|[xX*]))?(?:\.(\d{1,9}|[xX*]))?(?:\.(\d{1,9}|[xX*]))?"
_SUFFIX = r"(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p|dev)[.-]?(\d{1,9})?)?(?:\+[\w.-]{1,100})?"
_VERSION = re.compile(_NUMBERS + _SUFFIX, re.IGNORECASE)
_OPERATOR = re.compile(r"(>=|<=|<>|!=|==|[<>=^~])?\s*(.*)")


class Comparator(NamedTuple):
    """Condition such as ">= 1.2.3"."""

    operator: str
    version: Version

    def matches(self, version: Version) -> bool:
        """Check whether a version satisfies the condition"""
        results = {
            ">=": version >= self.version,
            ">": version > self.version,
            "<=": version <= self.version,
            "<": version < self.version,
            "!=": version != self.version,
            "=": version == self.version,
        }
        return results[self.operator]


def _parse(text: str) -> tuple[Version, int] | None:
    """Parse a version and return it with the number of parts that are given"""
    match = _VERSION.fullmatch(text)
    if match is None:
        return None
    numbers: list[int] = []
    for index in (1, 2, 3, 4):
        part: str | None = match.group(index)
        if part is None or not part.isdigit():
            break
        numbers.append(int(part))
    count = len(numbers)
    numbers.extend([0] * (4 - count))
    stability: str = match.group(5) or ""
    number: str = match.group(6) or "0"
    parts = (numbers[0], numbers[1], numbers[2], numbers[3])
    return (parts, _STABILITIES[stability.lower()], int(number)), count


def is_exact(text: str) -> bool:
    """
    Check whether a text is a version instead of a constraint or branch

    Args:
        text: Version from composer.json or a lock file

    Returns:
        True if it is a version
    """
    return _VERSION.fullmatch(text.strip()) is not None and not re.search(r"[xX*]", text)


def _bump(numbers: Numbers, index: int) -> Comparator:
    """Create the condition for versions before the next one at an index"""
    parts = [*numbers[:index], numbers[index] + 1, 0, 0, 0][:4]
    major, minor, patch, build = parts
    return Comparator("<", ((major, minor, patch, build), _STABILITIES["dev"], 0))


def _parse_comparator(text: str) -> list[Comparator] | None:
    """Convert a constraint such as "^1.2" to simple conditions"""
    if text in ("*", "x", "X"):
        return []
    match = _OPERATOR.fullmatch(text)
    if match is None:
        return None
    operator: str = match.group(1) or ""
    rest: str = match.group(2)
    parsed = _parse(rest)
    if parsed is None:
        return None
    version, count = parsed
    numbers, stability, number = version
    # Without stability, a lower bound includes pre-releases
    lower = version if stability != _STABLE else (numbers, _STABILITIES["dev"], number)
    if operator == "^":
        given = numbers[:count]
        significant = next((i for i, part in enumerate(given) if part > 0), count - 1)
        return [Comparator(">=", lower), _bump(numbers, significant)]
    if operator == "~":
        return [Comparator(">=", lower), _bump(numbers, max(count - 2, 0))]
    if re.search(r"\.[xX*]", rest):
        return [Comparator(">=", lower), _bump(numbers, count - 1)]
    if operator in ("", "=", "=="):
        return [Comparator("=", version)]
    if operator in ("!=", "<>"):
        return [Comparator("!=", version)]
    if operator in (">=", "<"):
        return [Comparator(operator, lower)]
    return [Comparator(operator, version)]


def _parse_alternative(text: str) -> list[Comparator] | None:
    """Parse constraints that all have to be met"""
    words = text.split()
    if len(words) == 3 and words[1] == "-":
        end = _parse(words[2])
        start = _parse_comparator(f">={words[0]}")
        if end is None or start is None:
            return None
        version, count = end
        is_complete = count >= 3 or version[1] != _STABLE
        return [*start, Comparator("<=", version) if is_complete else _bump(version[0], count - 1)]
    joined = re.sub(r"(>=|<=|<>|!=|==|[<>=^~]) ", r"\1", " ".join(words))
    result: list[Comparator] = []
    for word in re.split(r"[ ,]+", joined.strip(" ,")):
        comparators = _parse_comparator(word)
        if comparators is None:
            return None
        result.extend(comparators)
    return result


def select_version(constraint: str, versions: Iterable[str]) -> str | None:
    """
    Select the newest version that satisfies a constraint

    Args:
        constraint: Constraint from composer.json
        versions: Published versions

    Returns:
        The selected version, a stable one if possible, or None if none matches or the constraint
        is invalid or a branch
    """
    if len(constraint) > MAX_CONSTRAINT_LENGTH:
        return None
    # Stability flags and aliases: "^1.0@beta", "dev-main as 1.0"
    alternatives: list[list[Comparator]] = []
    has_prereleases = False
    parts: list[str] = re.split(r"\|\|?", constraint)
    for part in parts:
        text, _, flag = part.strip().partition("@")
        has_prereleases = has_prereleases or flag.strip().lower() not in ("", "stable")
        comparators = _parse_alternative(text.strip() or "*")
        if comparators is not None:
            alternatives.append(comparators)
            has_prereleases = has_prereleases or any(
                item.version[1] not in (_STABLE, _STABILITIES["dev"]) for item in comparators
            )

    matching: list[tuple[bool, Version, str]] = []
    for candidate in versions:
        parsed = _parse(candidate)
        if parsed is None:
            continue
        version = parsed[0]
        if any(all(item.matches(version) for item in group) for group in alternatives):
            is_stable = version[1] >= _STABLE
            if is_stable or has_prereleases:
                matching.append((is_stable, version, candidate))
    return max(matching)[2] if matching else None
