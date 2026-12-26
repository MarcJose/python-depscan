# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Checks of paths that project files refer to."""

from collections.abc import Iterable
from fnmatch import fnmatchcase
from pathlib import Path, PurePath, PureWindowsPath


def is_relative(reference: str) -> bool:
    """
    Check whether a path in a project file is relative, before the file system is accessed

    On Windows, only looking for a file on a network share already sends the password hash of the
    user to its server.

    Args:
        reference: Path from a project file

    Returns:
        True unless the path is absolute, on another drive or on a network share
    """
    path = PureWindowsPath(reference)  # Knows the separators of all systems
    return not path.drive and not path.root


def is_accessible(path: Path, referrer: Path, root: Path | None) -> bool:
    """
    Check whether a file may be read because of another one

    Foreign projects could otherwise refer to any file, whose content would end up in reports and
    requests. Files directly in a directory above the project are permitted, because they can
    belong to the same build if only a part of it is scanned.

    Args:
        path: Path to the file, which can be a symlink
        referrer: Project file
        root: Directory of the scanned project, None to permit all files

    Returns:
        True if the file is in the project or in a directory above the project file
    """
    if root is None:
        return True
    target = path.resolve()
    if target.is_relative_to(root.resolve()):
        return True
    return not path.is_symlink() and target.parent in referrer.resolve().parents


def matches_pattern(path: PurePath, patterns: Iterable[str]) -> bool:
    """
    Check whether a file or directory is excluded

    Args:
        path: Path relative to the project
        patterns: Patterns such as "examples" for a name in any directory, or "tests/data/*"

    Returns:
        True if a pattern matches the name or path
    """
    text = path.as_posix()
    return any(
        fnmatchcase(text if "/" in pattern.strip("/") else path.name, pattern.strip("/"))
        for pattern in patterns
    )
