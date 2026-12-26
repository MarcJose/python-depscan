# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""packages.lock.json of NuGet, which contains the dependency graph of each target framework"""

from pathlib import Path
from typing import NamedTuple

from depscan.exceptions import ParseError
from depscan.models.dependency import Scope
from depscan.services.lock_files import MAX_LOCK_FILE_SIZE, LockedDependency, LockFile
from depscan.utils.data import Table, as_table, as_text, parse_json, read_text


class _Entry(NamedTuple):
    """Locked package"""

    name: str
    version: str
    is_direct: bool
    dependencies: list[str]


class NuGetLock(LockFile):
    """packages.lock.json"""

    def __init__(self, data: Table) -> None:
        """
        Initialize the lock file

        Args:
            data: Content of the lock file
        """
        # Packages of each target framework, NuGet ignores the case of names
        self._targets: list[dict[str, _Entry]] = []
        for target in as_table(data["dependencies"]).values():
            entries: dict[str, _Entry] = {}
            for name, value in as_table(target).items():
                entry = as_table(value)
                kind = as_text(entry.get("type")).lower()
                if kind != "project":  # Other projects have their own files
                    entries[name.lower()] = _Entry(
                        name,
                        as_text(entry["resolved"]),
                        kind == "direct",
                        list(as_table(entry.get("dependencies"))),
                    )
            self._targets.append(entries)

    def get_direct(self) -> dict[str, list[str]]:
        """Get all direct packages with a version for each target framework"""
        result: dict[str, list[str]] = {}
        for entries in self._targets:
            for entry in entries.values():
                versions = result.setdefault(entry.name, []) if entry.is_direct else []
                if entry.version not in versions:
                    versions.append(entry.version)
        return result

    def direct(self, name: str, requirement: str) -> str | None:
        for entries in self._targets:
            if name.lower() in entries:
                return entries[name.lower()].version
        return None

    def children(self, name: str, version: str) -> list[LockedDependency] | None:
        result: list[LockedDependency] | None = None
        for entries in self._targets:
            entry = entries.get(name.lower())
            if entry is None or entry.version != version:
                continue
            result = result or []
            for child in entry.dependencies:
                locked = entries.get(child.lower())
                dependency = (
                    (locked.name, locked.version, Scope.RUNTIME)
                    if locked
                    else (child, "unknown", Scope.RUNTIME)
                )
                if dependency not in result:
                    result.append(dependency)
        return result


def find_nuget_lock(project: Path) -> NuGetLock | None:
    """
    Find the lock file of a project file

    Args:
        project: Path to the project file

    Returns:
        Lock file or None if there is none

    Raises:
        ParseError: If the lock file is invalid
    """
    for name in (f"packages.{project.stem.replace(' ', '_')}.lock.json", "packages.lock.json"):
        path = project.with_name(name)
        if path.is_file():
            try:
                return NuGetLock(parse_json(read_text(path, MAX_LOCK_FILE_SIZE)))
            except (ValueError, KeyError, OSError, RecursionError) as e:
                raise ParseError(f"Could not read {path}: {e}") from e
    return None
