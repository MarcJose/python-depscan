# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Exact versions from lock files of Python projects."""

from collections.abc import Callable
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion

from depscan.exceptions import ParseError
from depscan.models.dependency import Scope
from depscan.services.lock_files import MAX_LOCK_FILE_SIZE, LockedDependency, LockFile
from depscan.utils.data import Table, as_list, as_table, as_text, parse_json, parse_toml, read_text
from depscan.utils.python_requirements import is_pypi
from depscan.utils.urls import strip_credentials

TOML_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock")


def _format_git(entry: Table, url: object) -> str:
    """Format a repository like pip does, with the locked commit and the directory"""
    text = as_text(url)
    # uv stores both in the URL
    parameters = parse_qs(urlsplit(text).query)
    directory = as_text(entry.get("subdirectory")) or parameters.get("subdirectory", [""])[0]
    text = strip_credentials(text).removeprefix("git+")
    text, _, commit = f"git+{text}".partition("#")
    keys = ("resolved_reference", "revision", "ref")
    revision = next((as_text(entry[key]) for key in keys if entry.get(key)), "")
    if commit or revision:
        text += f"@{commit or revision}"
    if directory:
        text += f"#subdirectory={directory}"
    return text


class PythonLock(LockFile):
    """uv.lock, poetry.lock or pdm.lock"""

    def __init__(self, data: Table) -> None:
        """
        Initialize the lock file

        Args:
            data: Content of the lock file
        """
        self._is_poetry = "content-hash" in as_table(data.get("metadata"))
        self._packages: dict[str, list[Table]] = {}
        for value in as_list(data.get("package")):
            entry = as_table(value)
            name = canonicalize_name(as_text(entry["name"]))
            self._packages.setdefault(name, []).append(entry)

    def contains(self, name: str) -> bool:
        """Check whether the lock file contains a package"""
        return canonicalize_name(name) in self._packages

    @staticmethod
    def _version(entry: Table) -> str:
        """Get the version of a package, or its source if it is not from a package index"""
        source = as_table(entry.get("source"))
        if source.get("type") in ("git", "url"):  # Poetry
            if source["type"] == "git":
                return _format_git(source, source.get("url"))
            return strip_credentials(as_text(source.get("url")))
        if source.get("type") in ("directory", "file"):
            return f"path:{as_text(source.get('url'))}"
        for key in ("git", "url"):  # uv, PDM
            url = source.get(key) or entry.get(key)
            if url:
                if key == "url":
                    return strip_credentials(as_text(url))
                return _format_git({**entry, **source}, url)
        for key in ("editable", "virtual", "directory", "path"):
            path = source.get(key) or entry.get(key)
            if path:
                return f"path:{as_text(path)}"
        return as_text(entry.get("version"), "unknown")

    def direct(self, name: str, requirement: str) -> str | None:
        entries = self._packages.get(canonicalize_name(name), [])
        if len(entries) > 1:
            # Different versions for different systems
            try:
                specifier = SpecifierSet(requirement)
                entries = [
                    entry
                    for entry in entries
                    if specifier.contains(as_text(entry.get("version")), prereleases=True)
                ] or entries
            except (InvalidSpecifier, InvalidVersion):
                pass
        return self._version(entries[-1]) if entries else None

    def children(self, name: str, version: str) -> list[LockedDependency] | None:
        for entry in self._packages.get(name, []):
            if self._version(entry) == version:
                return self._read_children(entry)
        return None

    def is_public(self, name: str, version: str) -> bool | None:
        origins = [
            self._find_origins(entry)
            for entry in self._packages.get(name, [])
            if self._version(entry) == version
        ]
        if not all(is_pypi(url) for urls in origins for url in urls):
            return False
        # Poetry only names other indexes
        is_known = bool(origins) and (self._is_poetry or all(origins))
        return True if is_known else None

    def find_origins(self, name: str, version: str) -> list[str]:
        return [
            url
            for entry in self._packages.get(name, [])
            if self._version(entry) == version
            for url in self._find_origins(entry)
        ]

    @staticmethod
    def _find_origins(entry: Table) -> list[str]:
        """Get the index and the files of a package, which can be from different places"""
        source = as_table(entry.get("source"))
        origins = [as_text(source[key]) for key in ("registry", "url") if source.get(key)]
        files = [*as_list(entry.get("wheels")), *as_list(entry.get("files")), entry.get("sdist")]
        for file in map(as_table, files):
            origins.extend(as_text(file[key]) for key in ("url", "path") if file.get(key))
        return origins

    def _read_children(self, entry: Table) -> list[LockedDependency]:
        """Read the dependencies of a package, whose format depends on the tool"""
        result: dict[str, LockedDependency] = {}

        def add(name: str, requirement: str, scope: Scope, exact: str = "") -> None:
            # Dependencies for extras that are not used are not locked
            version = exact or self.direct(name, requirement)
            if version:
                key = canonicalize_name(name)
                result.setdefault(f"{key}@{version}", (key, version, scope))

        dependencies = entry.get("dependencies")
        if isinstance(dependencies, dict):  # Poetry: table of names to versions
            for name, value in as_table(dependencies).items():
                spec = as_table(value) if isinstance(value, dict) else {}
                optional = spec.get("optional") is True
                add(name, "", Scope.OPTIONAL if optional else Scope.RUNTIME)
            return list(result.values())

        # The optional dependencies in uv.lock are those of extras that are used
        groups = [dependencies, *as_table(entry.get("optional-dependencies")).values()]
        for group in groups:
            for item in as_list(group):
                if isinstance(item, str):  # PDM: list of requirements
                    try:
                        requirement = Requirement(item)
                    except InvalidRequirement as e:
                        raise ValueError(str(e)) from e
                    add(requirement.name, str(requirement.specifier), Scope.RUNTIME)
                else:
                    spec = as_table(item)
                    source = as_table(spec.get("source"))
                    is_indexed = not source or "registry" in source
                    exact = as_text(spec.get("version")) if is_indexed else ""
                    add(as_text(spec["name"]), "", Scope.RUNTIME, exact)
        return list(result.values())


class StandardLock(PythonLock):
    """pylock.toml: https://packaging.python.org/en/latest/specifications/pylock-toml/"""

    def __init__(self, data: Table) -> None:
        """
        Initialize the lock file

        Args:
            data: Content of the lock file
        """
        entries = [as_table(value) for value in as_list(data.get("packages"))]
        super().__init__({"package": [self._convert(entry) for entry in entries]})
        # Dependencies are optional, and it is not marked whether they are missing
        self._has_graph = any("dependencies" in entry for entry in entries)

    @staticmethod
    def _convert(entry: Table) -> Table:
        """Convert a package to the format of uv.lock"""
        source: Table = {}
        vcs = as_table(entry.get("vcs"))
        archive = as_table(entry.get("archive"))
        if vcs:
            source = {
                "git": vcs.get("url") or f"file:{as_text(vcs.get('path'))}",
                "revision": vcs.get("commit-id"),
                "subdirectory": vcs.get("subdirectory"),
            }
        elif "directory" in entry:
            source = {"directory": as_table(entry["directory"]).get("path")}
        elif archive:
            key = "url" if "url" in archive else "path"
            source = {key: archive.get(key)}
        elif "index" in entry:
            source = {"registry": entry["index"]}
        return {**entry, "source": source}

    def children(self, name: str, version: str) -> list[LockedDependency] | None:
        return super().children(name, version) if self._has_graph else None

    def versions(self) -> dict[str, str]:
        if self._has_graph:
            return {}
        return {name: self._version(entries[-1]) for name, entries in self._packages.items()}


class PipfileLock(LockFile):
    """Pipfile.lock, which contains no dependency graph"""

    def __init__(self, data: Table) -> None:
        """
        Initialize the lock file

        Args:
            data: Content of the lock file
        """
        meta = as_table(data.get("_meta"))
        sources = [as_table(source) for source in as_list(meta.get("sources"))]
        self._indexes = {as_text(item.get("name")): as_text(item.get("url")) for item in sources}
        self._registries: dict[str, str] = {}
        self._versions: dict[str, str] = {}
        for section in ("develop", "default"):
            for name, value in as_table(data.get(section)).items():
                version = as_text(as_table(value).get("version"))
                if as_table(value).get("git"):
                    git = as_table(value)
                    self._versions[canonicalize_name(name)] = _format_git(git, git["git"])
                elif version:
                    self._versions[canonicalize_name(name)] = version.lstrip("=")
                    index = as_text(as_table(value).get("index"))
                    if index in self._indexes:
                        self._registries[canonicalize_name(name)] = self._indexes[index]

    def find_origins(self, name: str, version: str) -> list[str]:
        return [self._registries[name]] if self._registries.get(name) else []

    def is_public(self, name: str, version: str) -> bool | None:
        url = self._registries.get(name)
        return is_pypi(url) if url else None

    def direct(self, name: str, requirement: str) -> str | None:
        return self._versions.get(name)

    def versions(self) -> dict[str, str]:
        return self._versions


def find_python_lock(manifest: Path) -> LockFile | None:
    """
    Find the lock file of a pyproject.toml or Pipfile

    Args:
        manifest: Path to the project file

    Returns:
        Lock file or None if there is none

    Raises:
        ParseError: If the lock file is invalid
    """

    def load(path: Path, parse: Callable[[str], Table]) -> Table:
        return parse(read_text(path, MAX_LOCK_FILE_SIZE))

    path = manifest
    try:
        if manifest.name == "Pipfile":
            path = manifest.with_name("Pipfile.lock")
            return PipfileLock(load(path, parse_json)) if path.is_file() else None
        if manifest.name != "pyproject.toml":
            return None

        for name in TOML_LOCKS:
            path = manifest.with_name(name)
            if path.is_file():
                return PythonLock(load(path, parse_toml))
        path = manifest.with_name("pylock.toml")
        if path.is_file():
            return StandardLock(load(path, parse_toml))

        # Members of a uv workspace share the lock file above them
        project = as_text(as_table(load(manifest, parse_toml).get("project")).get("name"))
        for directory in manifest.resolve().parent.parents if project else ():
            path = directory / "uv.lock"
            if path.is_file():
                lock = PythonLock(load(path, parse_toml))
                return lock if lock.contains(project) else None
    except (ValueError, KeyError, OSError, RecursionError) as e:
        raise ParseError(f"Could not read {path}: {e}") from e
    return None
