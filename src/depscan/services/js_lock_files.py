# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Lock files of pnpm and Bun, and the search for the lock file of a package.json.

Supported are pnpm-lock.yaml (version 5.4 and later) and bun.lock. The older binary format
bun.lockb is not supported.
"""

import posixpath
import re
from pathlib import Path, PurePosixPath

from depscan.exceptions import ParseError
from depscan.models.dependency import Scope
from depscan.services.lock_files import (
    MAX_LOCK_FILE_SIZE,
    LockedDependency,
    LockFile,
    NpmLock,
    YarnLock,
)
from depscan.utils.data import (
    Table,
    as_list,
    as_table,
    as_text,
    parse_json,
    parse_yaml,
    read_text,
)
from depscan.utils.urls import strip_credentials

# Strings, or commas after the last value, which JSON does not permit
_JSON_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*+"?|,(?=\s*+[}\]])')
_DEPENDENCY_SECTIONS = ("dependencies", "optionalDependencies", "peerDependencies")


def _split(descriptor: str) -> tuple[str, str]:
    """Split "name@version", where the name can start with @"""
    index = descriptor.find("@", 1)
    return (descriptor, "") if index < 0 else (descriptor[:index], descriptor[index + 1 :])


class PnpmLock(LockFile):
    """pnpm-lock.yaml"""

    def __init__(self, data: Table, project: str) -> None:
        """
        Initialize the lock file

        Args:
            data: Content of the lock file
            project: Path of the project relative to the lock file, empty if it is in the same place
        """
        self._is_old = as_text(data["lockfileVersion"]).startswith("5")
        # Without a workspace, older versions contain the dependencies directly
        importers = as_table(data.get("importers")) or {".": data}
        self.importers = {path: as_table(entry) for path, entry in importers.items()}
        self.project = project or "."

        packages = as_table(data.get("packages"))
        self._packages = {self._to_key(key): as_table(entry) for key, entry in packages.items()}
        # Since version 9, dependencies are separate, because they depend on the peers
        snapshots = data.get("snapshots")
        self._snapshots = (
            {key: as_table(entry) for key, entry in as_table(snapshots).items()}
            if snapshots is not None
            else self._packages
        )
        self._keys: dict[tuple[str, str], list[str]] = {}
        for key in self._snapshots:
            self._keys.setdefault(self._identify(key), []).append(key)

    def _to_key(self, key: str) -> str:
        """Convert the key of a package or a reference to "name@version(peers)"."""
        if not key.startswith("/"):
            return key
        if not self._is_old:
            return key[1:]
        name, _, version = key[1:].rpartition("/")
        return f"{name}@{version}"

    def _identify(self, key: str) -> tuple[str, str]:
        """Get name and version of a package without the versions of its peers"""
        entry = self._packages.get(key, {})
        name, version = _split(key.partition("(")[0])
        if self._is_old:
            version = version.partition("_")[0]
        if not version or "/" in name.partition("/")[2]:
            # Versions before 9 use the address of the repository for packages from Git
            return as_text(entry.get("name"), key), strip_credentials(f"https://{key}")
        return name, strip_credentials(version)

    def _find(self, name: str, reference: str, importer: str) -> tuple[str, str]:
        """Get the version of a dependency in the notation of package.json, and its key"""
        if reference.startswith("link:"):
            path = posixpath.normpath(posixpath.join(importer, reference[5:]))
            return f"link:{path}", ""
        key = self._to_key(reference)
        if f"{name}@{reference}" in self._snapshots:
            key = f"{name}@{reference}"
        if key not in self._snapshots:
            return "unknown", ""
        real_name, version = self._identify(key)
        if real_name != name and "/" not in version:
            version = f"npm:{real_name}@{version}"
        return version, key

    def direct(self, name: str, requirement: str) -> str | None:
        importer = self.importers.get(self.project, {})
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            value = as_table(importer.get(section)).get(name)
            if value is not None:
                return self._find(name, self._get_reference(value), self.project)[0]
        return None

    @staticmethod
    def _get_reference(value: object) -> str:
        """Get the version, which is listed with the requirement since version 6"""
        return as_text(as_table(value)["version"]) if isinstance(value, dict) else as_text(value)

    def _find_keys(self, name: str, version: str) -> list[str] | None:
        """Find the installations of a package, whose version can contain an alias"""
        if version.startswith("npm:"):
            name, version = _split(version[4:])
        return self._keys.get((name, version))

    def find_origins(self, name: str, version: str) -> list[str]:
        result: list[str] = []
        for key in self._find_keys(name, version) or []:
            entry = self._packages.get(key.partition("(")[0]) or self._packages.get(key, {})
            url = as_text(as_table(entry.get("resolution")).get("tarball"))
            if url:
                result.append(url)
        return result

    def children(self, name: str, version: str) -> list[LockedDependency] | None:
        importer = self.project
        entries: list[tuple[Table, Table]]
        if version.startswith("link:"):
            importer = version[5:]
            if importer not in self.importers:
                return None
            entries = [(self.importers[importer], {})]
        else:
            keys = self._find_keys(name, version)
            if keys is None:
                return None
            entries = [
                (self._snapshots[key], self._packages.get(key.partition("(")[0], {}))
                for key in keys
            ]

        # The same version can be installed several times with different peers
        result: dict[tuple[str, str], Scope] = {}
        for entry, metadata in entries:
            peers = as_table(metadata.get("peerDependencies") or entry.get("peerDependencies"))
            for section, scope in (
                ("dependencies", Scope.RUNTIME),
                ("optionalDependencies", Scope.OPTIONAL),
            ):
                for child, value in as_table(entry.get(section)).items():
                    locked = self._find(child, self._get_reference(value), importer)[0]
                    result.setdefault((child, locked), Scope.PROVIDED if child in peers else scope)
        return [(child, locked, scope) for (child, locked), scope in result.items()]


def _split_path(path: str) -> list[str]:
    """Split a path such as "a/@scope/b" into names of packages"""
    names: list[str] = []
    for part in path.split("/"):
        if names and names[-1].startswith("@") and "/" not in names[-1]:
            names[-1] += f"/{part}"
        else:
            names.append(part)
    return names


def parse_bun_lock(content: str) -> Table:
    """
    Convert bun.lock to the format of package-lock.json

    Args:
        content: Content of the lock file

    Returns:
        Content of the equivalent package-lock.json

    Raises:
        ValueError: If the lock file is invalid
    """

    def replacement(match: "re.Match[str]") -> str:
        token: str = match.group(0)
        return "" if token == "," else token

    data = parse_json(_JSON_TOKEN.sub(replacement, content))
    packages: Table = {}
    # Dependencies of workspaces are listed below their names
    directories: dict[str, str] = {}
    for path, value in as_table(data["workspaces"]).items():
        workspace = as_table(value)
        packages[path] = workspace
        if path:
            directories[as_text(workspace.get("name"))] = path

    for path, value in as_table(data.get("packages")).items():
        values = as_list(value)
        if not values:
            raise ValueError(f"no information about {path}")
        name, version = _split(as_text(values[0]))
        names = _split_path(path)
        prefix = ""
        if len(names) > 1 and names[0] in directories:
            prefix = directories[names.pop(0)] + "/"
        target = prefix + "/".join(f"node_modules/{item}" for item in names)
        if version.startswith("workspace:"):
            packages[target] = {"resolved": version.removeprefix("workspace:"), "link": True}
            continue
        metadata: Table = next((as_table(item) for item in values if isinstance(item, dict)), {})
        packages[target] = {
            "name": name,
            "version": strip_credentials(version),
            **{key: metadata[key] for key in _DEPENDENCY_SECTIONS if key in metadata},
        }
    return {"packages": packages}


def _read(path: Path) -> str:
    """Read a lock file"""
    return read_text(path, MAX_LOCK_FILE_SIZE)


def _load(path: Path, relative: str) -> LockFile | None:
    """Read a lock file, returning None if the project does not belong to it"""
    if path.name == "yarn.lock":
        root = path.with_name("package.json")
        is_member = not relative or "workspaces" in parse_json(_read(root))
        return YarnLock(_read(path)) if is_member else None
    if path.name == "pnpm-lock.yaml":
        lock = PnpmLock(parse_yaml(_read(path)), relative)
        return lock if not relative or relative in lock.importers else None
    data = parse_bun_lock(_read(path)) if path.name == "bun.lock" else parse_json(_read(path))
    if relative and relative not in as_table(data.get("packages")):
        return None
    return NpmLock(data, relative)


def find_npm_lock(manifest: Path) -> LockFile | None:
    """
    Find the lock file of a package.json, which can belong to a workspace above it

    Args:
        manifest: Path to the package.json file

    Returns:
        Lock file or None if there is none

    Raises:
        ParseError: If the lock file is invalid
    """
    project = manifest.resolve().parent
    names = ("npm-shrinkwrap.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock")
    for directory in (project, *project.parents):
        relative = (
            "" if directory == project else str(PurePosixPath(project.relative_to(directory)))
        )
        for name in names:
            path = directory / name
            if not path.is_file():
                continue
            try:
                lock = _load(path, relative)
            except (ValueError, KeyError, OSError, RecursionError) as e:
                raise ParseError(f"Could not read {path}: {e}") from e
            if lock:
                return lock
    return None
