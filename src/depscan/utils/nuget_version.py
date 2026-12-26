# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Versions, version ranges and target frameworks of NuGet.

See https://learn.microsoft.com/nuget/concepts/package-versioning
"""

import re
from collections.abc import Iterable
from typing import NamedTuple

Identifier = tuple[int, int, str]
Version = tuple[tuple[int, int, int, int], int, tuple[Identifier, ...]]

_VERSION = re.compile(
    r"(\d{1,9})(?:\.(\d{1,9}))?(?:\.(\d{1,9}))?(?:\.(\d{1,9}))?"
    r"(?:-([0-9A-Za-z.-]{1,100}))?(?:\+[0-9A-Za-z.-]{1,200})?"
)
_FLOATING = re.compile(
    r"((?:\d{1,9}\.){0,3})\*(-\*)?|((?:\d{1,9}\.){0,3}\d{1,9})-([\w.-]{0,100})\*"
)
_INTERVAL = re.compile(r"([\[(])([^,\[\]()]{0,200})(,?)([^,\[\]()]{0,200})([\])])")
_FRAMEWORK = re.compile(
    r"\.?(netframework|netstandard|netcoreapp|net)v?(\d{1,9}(?:\.\d{1,9}){0,3})(?:-([a-z]+)[\d.]*)?"
)

# Highest .NET Standard version that is supported from a version on
_STANDARD_OF_FRAMEWORK = [
    ((4, 6, 1), (2, 0)),
    ((4, 6), (1, 3)),
    ((4, 5, 1), (1, 2)),
    ((4, 5), (1, 1)),
]
_STANDARD_OF_CORE = [((3, 0), (2, 1)), ((2, 0), (2, 0)), ((1, 0), (1, 6))]


def parse_version(text: str) -> Version | None:
    """
    Parse a version so that it can be compared

    Args:
        text: Version

    Returns:
        Sortable version or None if it is invalid
    """
    match = _VERSION.fullmatch(text.strip())
    if match is None:
        return None
    parts: list[str | None] = [match.group(index) for index in (1, 2, 3, 4)]
    major, minor, patch, revision = (int(part or 0) for part in parts)
    prerelease: str | None = match.group(5)
    identifiers = tuple(
        (0, int(part), "") if part.isdigit() else (1, 0, part.lower())
        for part in (prerelease or "").split(".")
        if part
    )
    return (major, minor, patch, revision), int(not identifiers), identifiers


def normalize_version(text: str) -> str | None:
    """
    Convert a version to the notation used in URLs

    Args:
        text: Version such as "1.0" or "1.0.0.0+build"

    Returns:
        Version such as "1.0.0", or None if it is invalid
    """
    match = _VERSION.fullmatch(text.strip())
    if match is None:
        return None
    parts: list[str | None] = [match.group(index) for index in (1, 2, 3, 4)]
    numbers = [int(part or 0) for part in parts]
    if numbers[3] == 0:
        numbers.pop()
    result = ".".join(str(number) for number in numbers)
    prerelease: str | None = match.group(5)
    return f"{result}-{prerelease}" if prerelease else result


def select_version(requirement: str, versions: Iterable[str]) -> str | None:
    """
    Select the version NuGet would install: the lowest one that matches, except for wildcards

    Args:
        requirement: Version, which is a minimum, range such as "[1.0,2.0)" or wildcard "1.*"
        versions: Published versions

    Returns:
        The selected version or None if none matches or the requirement is invalid
    """
    text = "".join(requirement.split())
    parsed = [(version, text) for text in versions if (version := parse_version(text))]
    floating = _FLOATING.fullmatch(text)
    if floating:
        prefix: str = floating.group(1) or ""
        base: str = floating.group(3) or ""
        label: str = (floating.group(4) or "").lower()
        numbers = [int(part) for part in (base or prefix).split(".") if part]
        has_prereleases = bool(base or floating.group(2))
        matching = [
            (version, name)
            for version, name in parsed
            if list(version[0][: len(numbers)]) == numbers
            and (version[1] or has_prereleases)
            and (version[1] or name.partition("-")[2].lower().startswith(label))
        ]
        return max(matching)[1] if matching else None

    lower, upper = _parse_interval(text)
    if lower is None and upper is None:
        return None
    # Pre-releases are only used if the range names one
    has_prereleases = any(bound and not bound[0][1] for bound in (lower, upper))
    matching = [
        (version, name)
        for version, name in parsed
        if (version[1] or has_prereleases)
        and (lower is None or version > lower[0] or (lower[1] and version == lower[0]))
        and (upper is None or version < upper[0] or (upper[1] and version == upper[0]))
    ]
    return min(matching)[1] if matching else None


Bound = tuple[Version, bool]  # Version and whether it is included


def _parse_interval(text: str) -> tuple[Bound | None, Bound | None]:
    """Get the bounds of a range, both None if it is invalid"""
    minimum = parse_version(text)
    if minimum:
        return (minimum, True), None
    match = _INTERVAL.fullmatch(text)
    if match is None:
        return None, None
    opening: str = match.group(1)
    closing: str = match.group(5)
    start: str = match.group(2)
    end: str = match.group(4) if match.group(3) else start
    lower, upper = parse_version(start), parse_version(end)
    if (start and not lower) or (end and not upper):
        return None, None
    return (
        (lower, opening == "[") if lower else None,
        (upper, closing == "]") if upper else None,
    )


class Framework(NamedTuple):
    """Target framework"""

    family: str  # "netframework", "netstandard", "netcoreapp" (including .NET 5 and later)
    version: tuple[int, ...]
    platform: str = ""


def parse_framework(text: str) -> Framework | None:
    """
    Parse a target framework

    Args:
        text: Short or long name, such as "net8.0", "net472" or ".NETStandard2.0"

    Returns:
        Framework or None if it is not supported
    """
    match = _FRAMEWORK.fullmatch(text.strip().lower().replace(",version=", ""))
    if match is None:
        return None
    family: str = match.group(1)
    number: str = match.group(2)
    platform: str = match.group(3) or ""
    # "net472" means 4.7.2
    version = tuple(int(part) for part in (number.split(".") if "." in number else number))
    if family == "net":
        family = "netcoreapp" if version[0] >= 5 else "netframework"
    while len(version) > 1 and version[-1] == 0:
        version = version[:-1]
    return Framework(family, version, platform)


def select_framework(target: Framework, available: Iterable[str]) -> str | None:
    """
    Select the dependencies of a package that apply to a project

    Args:
        target: Framework of the project
        available: Frameworks for which the package lists dependencies, empty for all

    Returns:
        The nearest framework or None if none is compatible
    """
    best: tuple[tuple[int, tuple[int, ...], bool], str] | None = None
    for name in available:
        if not name:
            rank: tuple[int, tuple[int, ...], bool] = (0, (), False)
        else:
            framework = parse_framework(name)
            if framework is None or not _is_compatible(target, framework):
                continue
            is_same = framework.family == target.family
            rank = (2 if is_same else 1, framework.version, bool(framework.platform))
        if best is None or rank > best[0]:
            best = (rank, name)
    return best[1] if best else None


def _is_compatible(target: Framework, framework: Framework) -> bool:
    """Check whether a project can use the assemblies for a framework"""
    if framework.platform and framework.platform != target.platform:
        return False
    if framework.family == target.family:
        return framework.version <= target.version
    if framework.family != "netstandard":
        return False
    supported = _STANDARD_OF_CORE if target.family == "netcoreapp" else _STANDARD_OF_FRAMEWORK
    for minimum, standard in supported:
        if target.version >= _strip(minimum):
            return framework.version <= _strip(standard)
    return False


def _strip(version: tuple[int, ...]) -> tuple[int, ...]:
    """Remove zeros at the end, like in parsed frameworks"""
    return version[:-1] if version[-1] == 0 else version
