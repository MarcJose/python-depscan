# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""composer.lock, which contains all installed packages with their requirements"""

from pathlib import Path

from depscan.exceptions import ParseError
from depscan.models.dependency import Scope
from depscan.services.composer_registry import is_platform_package
from depscan.services.lock_files import MAX_LOCK_FILE_SIZE, LockedDependency, LockFile
from depscan.utils.data import Table, as_list, as_table, as_text, parse_json, read_text

# Composer writes this address only for packages from Packagist
PACKAGIST_NOTIFICATION = "https://packagist.org/downloads/"


class ComposerLock(LockFile):
    """composer.lock"""

    def __init__(self, data: Table) -> None:
        """
        Initialize the lock file

        Args:
            data: Content of the lock file
        """
        self._packages: dict[str, Table] = {}
        # Packages that contain others or implement an interface such as psr/log-implementation
        self._providers: dict[str, list[str]] = {}
        for value in [*as_list(data["packages"]), *as_list(data.get("packages-dev"))]:
            entry = as_table(value)
            name = as_text(entry["name"]).lower()
            if not as_text(entry["version"]):
                raise ValueError(f"{name} has no version")
            self._packages[name] = entry
            for key in ("replace", "provide"):
                for provided in as_table(entry.get(key)):
                    self._providers.setdefault(provided.lower(), []).append(name)

    def find(self, name: str) -> list[tuple[str, str]]:
        """
        Find the installed packages that meet a requirement

        Args:
            name: Name of the required package

        Returns:
            Names and versions of the package itself or of those that replace it
        """
        key = name.lower()
        names = [key] if key in self._packages else self._providers.get(key, [])
        return [(found, as_text(self._packages[found]["version"])) for found in names]

    def direct(self, name: str, requirement: str) -> str | None:
        entry = self._packages.get(name.lower())
        return as_text(entry["version"]) if entry else None

    def _get_entry(self, name: str, version: str) -> Table | None:
        entry = self._packages.get(name.lower())
        return entry if entry and entry["version"] == version else None

    def children(self, name: str, version: str) -> list[LockedDependency] | None:
        entry = self._get_entry(name, version)
        if entry is None:
            return None
        result: list[LockedDependency] = []
        for required in as_table(entry.get("require")):
            if is_platform_package(required):
                continue
            for found, locked in self.find(required) or [(required.lower(), "unknown")]:
                dependency = (found, locked, Scope.RUNTIME)
                if dependency not in result and found != name.lower():
                    result.append(dependency)
        return result

    def find_origins(self, name: str, version: str) -> list[str]:
        entry = self._get_entry(name, version) or {}
        if entry.get("notification-url") == PACKAGIST_NOTIFICATION:
            return [PACKAGIST_NOTIFICATION]
        url = as_text(as_table(entry.get("dist")).get("url"))
        return [url] if url else []

    def is_public(self, name: str, version: str) -> bool | None:
        entry = self._get_entry(name, version)
        return entry.get("notification-url") == PACKAGIST_NOTIFICATION if entry else None


def find_composer_lock(manifest: Path) -> ComposerLock | None:
    """
    Find the lock file of a composer.json

    Args:
        manifest: Path to composer.json

    Returns:
        Lock file or None if there is none

    Raises:
        ParseError: If the lock file is invalid
    """
    path = manifest.with_name("composer.lock")
    if not path.is_file():
        return None
    try:
        return ComposerLock(parse_json(read_text(path, MAX_LOCK_FILE_SIZE)))
    except (ValueError, KeyError, OSError, RecursionError) as e:
        raise ParseError(f"Could not read {path}: {e}") from e
