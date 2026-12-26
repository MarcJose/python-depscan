# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Lock files with the exact versions of installed dependencies.

Supported are package-lock.json and npm-shrinkwrap.json (all versions), yarn.lock (classic and
berry) and Cargo.lock, which contain the complete dependency graph, and gradle.lockfile, which only
contains versions. Those of pnpm and Bun are in js_lock_files.py.
"""

import re
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator
from pathlib import Path
from urllib.parse import unquote

from depscan.exceptions import ParseError
from depscan.models.dependency import Scope
from depscan.services.cargo_config import normalize_index
from depscan.utils.cargo_version import select_version
from depscan.utils.data import Table, as_list, as_table, as_text, parse_toml, read_text
from depscan.utils.urls import strip_credentials

CRATES_IO = (
    "registry+https://github.com/rust-lang/crates.io-index",
    "registry+https://index.crates.io/",
    "sparse+https://index.crates.io/",
)
MAX_LOCK_FILE_SIZE = 100 * 1024 * 1024

# Name, version and scope of a locked dependency
LockedDependency = tuple[str, str, Scope]


class LockFile(ABC):
    """Exact versions of the dependencies of a project"""

    @abstractmethod
    def direct(self, name: str, requirement: str) -> str | None:
        """
        Get the version of a direct dependency

        Args:
            name: Name of the dependency
            requirement: Version requirement from the project file

        Returns:
            Locked version or None if the dependency is not locked
        """

    def children(self, name: str, version: str) -> list[LockedDependency] | None:
        """
        Get the direct dependencies of a locked package

        Args:
            name: Name of the package
            version: Locked version of the package

        Returns:
            Dependencies or None if the lock file does not contain them
        """
        return None

    def is_public(self, name: str, version: str) -> bool | None:
        """
        Check whether a locked package comes from the public registry of its ecosystem

        Args:
            name: Name of the package
            version: Locked version of the package

        Returns:
            Result or None if the lock file does not contain the origin
        """
        return None

    def find_origins(self, name: str, version: str) -> list[str]:
        """
        Find the URLs from which a locked package was downloaded

        Args:
            name: Name of the package
            version: Locked version of the package

        Returns:
            URLs, empty if the lock file does not contain them
        """
        return []

    def versions(self) -> dict[str, str]:
        """Get versions that apply to transitive dependencies if there is no dependency graph"""
        return {}


_NPM_SECTIONS = ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies")


class NpmLock(LockFile):
    """package-lock.json or npm-shrinkwrap.json"""

    def __init__(self, data: Table, project: str) -> None:
        """
        Initialize the lock file

        Args:
            data: Content of the lock file
            project: Path of the project relative to the lock file, empty if it is in the same place
        """
        self.project = project
        self.packages = {
            path: as_table(entry) for path, entry in as_table(data.get("packages")).items()
        }
        if not self.packages:
            self._convert_v1("", as_table(data.get("dependencies")))

        # Packages that are required by the URL of an archive, which the entry itself does not show
        self._archives = {
            target
            for path, entry in self.packages.items()
            for section in _NPM_SECTIONS
            for name, spec in as_table(entry.get(section)).items()
            if isinstance(spec, str) and re.match(r"https?://", spec)
            for target in [self._resolve(path, name)]
            if target
        }
        self._paths: dict[tuple[str, str], list[str]] = {}
        for path in self.packages:
            if "node_modules/" in path:
                name = path.rpartition("node_modules/")[2]
                self._paths.setdefault((name, self._version(path)), []).append(path)

    def _convert_v1(self, parent: str, dependencies: Table) -> None:
        """Convert the nested format of lock file version 1 to paths"""
        for name, value in dependencies.items():
            entry = as_table(value)
            path = f"{parent}/node_modules/{name}".lstrip("/")
            self.packages[path] = {**entry, "dependencies": entry.get("requires")}
            self._convert_v1(path, as_table(entry.get("dependencies")))

    def _version(self, path: str) -> str:
        """Get the version of a package in the notation used in package.json"""
        entry = self.packages[path]
        resolved = entry.get("resolved")
        if entry.get("link"):
            return f"file:{resolved}"
        if isinstance(resolved, str) and resolved.startswith(("git+", "git:", "github:")):
            return strip_credentials(resolved)
        if isinstance(resolved, str) and (path in self._archives or resolved.startswith("file:")):
            return strip_credentials(resolved)
        version = as_text(entry.get("version"), "unknown")
        name = path.rpartition("node_modules/")[2]
        real_name = as_text(entry.get("name"), name)
        return version if real_name == name else f"npm:{real_name}@{version}"

    def _resolve(self, path: str, name: str) -> str | None:
        """Find the installed package a dependency refers to, like Node.js does"""
        parts = path.split("/") if path else []
        for length in range(len(parts), -1, -1):
            candidate = "/".join([*parts[:length], "node_modules", name])
            if candidate in self.packages:
                return candidate
        return None

    def find_origins(self, name: str, version: str) -> list[str]:
        urls = [
            self.packages[path].get("resolved") for path in self._paths.get((name, version), [])
        ]
        # Files and directories are not from a registry either
        return [str(url) for url in urls if url]

    def direct(self, name: str, requirement: str) -> str | None:
        path = self._resolve(self.project, name)
        return self._version(path) if path else None

    def children(self, name: str, version: str) -> list[LockedDependency] | None:
        paths = self._paths.get((name, version))
        if paths is None:
            return None

        # The same version can be installed several times with different dependencies
        result: dict[tuple[str, str], Scope] = {}
        for path in paths:
            entry = self.packages[path]
            if entry.get("link"):
                path = as_text(entry.get("resolved"))
                entry = self.packages.get(path, {})
            for section, scope in (
                ("dependencies", Scope.RUNTIME),
                ("optionalDependencies", Scope.OPTIONAL),
                ("peerDependencies", Scope.PROVIDED),
            ):
                for child in as_table(entry.get(section)):
                    child_path = self._resolve(path, child)
                    if child_path:
                        result.setdefault((child, self._version(child_path)), scope)
        return [(child, locked, scope) for (child, locked), scope in result.items()]


class YarnLock(LockFile):
    """yarn.lock of Yarn 1 or later"""

    _FIELD = re.compile(r'("[^"]+"|[^\s:"]+):?\s+"?([^\s"][^"]*)"?$')

    def __init__(self, content: str) -> None:
        """
        Initialize the lock file

        Args:
            content: Content of the lock file
        """
        self._versions: dict[str, str] = {}
        self._children: dict[tuple[str, str], list[tuple[str, str, Scope]]] = {}
        self._origins: dict[tuple[str, str], list[str]] = {}

        for header, fields, dependencies in self._parse(content):
            if not header or "version" not in fields:
                continue
            for descriptor in header:
                name, requirement = self._split(descriptor)
                version = self._version(requirement, fields)
                self._versions[descriptor] = version
                self._children[(name, version)] = dependencies
                url = fields.get("resolved", "")
                if url:
                    self._origins.setdefault((name, version), []).append(url)

    @classmethod
    def _parse(
        cls, content: str
    ) -> Iterator[tuple[list[str], dict[str, str], list[tuple[str, str, Scope]]]]:
        """Split the lock file into entries with descriptors, fields and dependencies"""
        header: list[str] = []
        fields: dict[str, str] = {}
        dependencies: list[tuple[str, str, Scope]] = []
        section = ""

        for line in content.splitlines():
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            if indent == 0:
                yield header, fields, dependencies
                header = [part.strip(' "') for part in text.rstrip(":").split(",")]
                fields, dependencies, section = {}, [], ""
            elif indent == 2 and text.endswith(":"):
                section = text[:-1]
            else:
                match = cls._FIELD.match(text)
                if match is None:
                    continue
                name: str = match.group(1)
                value: str = match.group(2)
                key = name.strip('"')
                if indent == 2:
                    section = ""
                    fields[key] = value
                elif section == "dependencies":
                    dependencies.append((key, value, Scope.RUNTIME))
                elif section == "optionalDependencies":
                    dependencies.append((key, value, Scope.OPTIONAL))
        yield header, fields, dependencies

    @staticmethod
    def _split(descriptor: str) -> tuple[str, str]:
        """Split "name@requirement", where the name can start with @"""
        index = descriptor.find("@", 1)
        return (descriptor, "") if index < 0 else (descriptor[:index], descriptor[index + 1 :])

    def _version(self, requirement: str, fields: dict[str, str]) -> str:
        """Get the version of an entry in the notation used in package.json"""
        version = fields["version"]
        # Berry lists local packages also with the version that is required
        reference = self._split(fields.get("resolution", ""))[1]
        if reference.startswith(("workspace:", "link:", "portal:", "file:")):
            return strip_credentials(reference)
        target = requirement.removeprefix("npm:")
        if requirement.startswith("npm:") and target.find("@", 1) > 0:
            return f"npm:{self._split(target)[0]}@{version}"
        if ":" in target or "/" in target:
            # Berry: "name@reference", classic: URL
            if "resolution" in fields:
                return strip_credentials(self._split(fields["resolution"])[1])
            return strip_credentials(fields.get("resolved", target))
        return version

    def find_origins(self, name: str, version: str) -> list[str]:
        return self._origins.get((name, version), [])

    def direct(self, name: str, requirement: str) -> str | None:
        return self._versions.get(f"{name}@{requirement}") or self._versions.get(
            f"{name}@npm:{requirement}"
        )

    def children(self, name: str, version: str) -> list[LockedDependency] | None:
        dependencies = self._children.get((name, version))
        if dependencies is None:
            return None
        return [
            (child, self.direct(child, requirement) or strip_credentials(requirement), scope)
            for child, requirement, scope in dependencies
        ]


class CargoLock(LockFile):
    """Cargo.lock"""

    def __init__(self, data: Table, package: str, path: Path = Path()) -> None:
        """
        Initialize the lock file

        Args:
            data: Content of the lock file
            package: Name of the project
            path: Path to the lock file
        """
        self.path = path
        # Finds the registry that replaces another one
        self.resolve_index: Callable[[str], str] = normalize_index
        self._packages: dict[str, list[Table]] = {}
        for value in as_list(data.get("package")):
            entry = as_table(value)
            self._packages.setdefault(as_text(entry["name"]), []).append(entry)

        self.project: Table | None = next(
            (entry for entry in self._packages.get(package, []) if "source" not in entry), None
        )

    @staticmethod
    def _version(entry: Table) -> str:
        """Get the version of a package in the notation used by the Cargo scanner"""
        source = as_text(entry.get("source"))
        if not source:
            return f"path:{entry['name']}"
        if source.startswith("git+"):
            return "git:" + strip_credentials(source[4:])
        return as_text(entry["version"])

    def entries(self) -> list[Table]:
        """Get the entries of all crates"""
        return [entry for entries in self._packages.values() for entry in entries]

    def get_key(self, entry: Table) -> tuple[str, str]:
        """Get the name and version of a crate as in the dependencies of others"""
        return as_text(entry["name"]), self._version(entry)

    def find_dependencies(self, entry: Table) -> list[Table]:
        """Resolve references such as "name", "name version" or "name version (source)"."""
        result: list[Table] = []
        for reference in as_list(entry.get("dependencies")):
            name, *rest = as_text(reference).split(" ")
            for candidate in self._packages.get(name, []):
                source = as_text(candidate.get("source"))
                if rest and candidate["version"] != rest[0]:
                    continue
                if len(rest) < 2 or source.startswith(rest[1].strip("()")):
                    result.append(candidate)
                    break
        return result

    def direct(self, name: str, requirement: str) -> str | None:
        if self.project is None or requirement.startswith("path:"):
            return None
        if requirement.startswith("git:"):
            return self._find_repository(name, requirement)
        # Crates can be replaced by others with [patch]
        versions = {
            as_text(entry["version"]): self._version(entry)
            for entry in self.find_dependencies(self.project)
            if entry["name"] == name
        }
        if len(versions) == 1:
            return next(iter(versions.values()))
        selected = select_version(requirement, list(versions))
        return versions[selected] if selected else None

    def _find_repository(self, name: str, requirement: str) -> str | None:
        """Get the version with the commit of a direct dependency from a Git repository"""

        def normalize(url: str, revision: str) -> tuple[str, str]:
            url = strip_credentials(url).rstrip("/").removesuffix(".git")
            return url, unquote(revision)

        # The lock file contains "git+url?branch=main#commit", the requirement "git:url#branch=main"
        url, _, revision = requirement.removeprefix("git:").partition("#")
        wanted = normalize(url, revision)
        versions: list[str] = []
        for entry in self.find_dependencies(self.project) if self.project else []:
            source = as_text(entry.get("source"))
            url, _, revision = source.partition("#")[0].removeprefix("git+").partition("?")
            # A lock file must not replace the repository, so another one is not accepted
            is_same = source.startswith("git+") and normalize(url, revision) == wanted
            if entry["name"] == name and is_same:
                versions.append(self._version(entry))
        return versions[0] if len(versions) == 1 else None

    def children(self, name: str, version: str) -> list[LockedDependency] | None:
        if version.startswith("path:"):
            version = f"path:{name}"  # The lock file does not contain the path
        for entry in self._packages.get(name, []):
            if self._version(entry) == version:
                # The lock file does not tell build dependencies from others
                return [
                    (as_text(child["name"]), self._version(child), Scope.RUNTIME)
                    for child in self.find_dependencies(entry)
                ]
        return None

    def find_origins(self, name: str, version: str) -> list[str]:
        return [
            self.resolve_index(as_text(entry.get("source")))
            for entry in self._packages.get(name, [])
            if self._version(entry) == version
        ]

    def is_public(self, name: str, version: str) -> bool | None:
        sources = [
            as_text(entry.get("source"))
            for entry in self._packages.get(name, [])
            if self._version(entry) == version
        ]
        return all(source in CRATES_IO for source in sources) if sources else None


class GradleLock(LockFile):
    """gradle.lockfile"""

    def __init__(self, content: str) -> None:
        """
        Initialize the lock file

        Args:
            content: Content of the lock file
        """
        self._versions: dict[str, str] = {}
        for line in content.splitlines():
            parts = line.partition("=")[0].strip().split(":")
            if len(parts) == 3 and not line.startswith("#"):
                self._versions[f"{parts[0]}:{parts[1]}"] = parts[2]

    def direct(self, name: str, requirement: str) -> str | None:
        return self._versions.get(name)

    def versions(self) -> dict[str, str]:
        return self._versions


def _read(path: Path) -> str:
    """Read a lock file"""
    try:
        return read_text(path, MAX_LOCK_FILE_SIZE)
    except (OSError, ValueError) as e:
        raise ParseError(f"Could not read {path}: {e}") from e


def find_cargo_lock(manifest: Path) -> LockFile | None:
    """
    Find the lock file of a Cargo.toml, which can belong to a workspace above it

    Args:
        manifest: Path to the Cargo.toml file

    Returns:
        Lock file or None if there is none

    Raises:
        ParseError: If the lock file is invalid
    """
    project = manifest.resolve().parent
    for directory in (project, *project.parents):
        path = directory / "Cargo.lock"
        if not path.is_file():
            continue
        try:
            package = as_text(as_table(parse_toml(_read(manifest)).get("package")).get("name"))
            lock = CargoLock(parse_toml(_read(path)), package, path)
        except (ValueError, KeyError, RecursionError) as e:
            raise ParseError(f"Could not read {path}: {e}") from e
        if lock.project is not None:
            return lock
    return None


def find_gradle_lock(manifest: Path) -> LockFile | None:
    """
    Find the lock file next to a Gradle build file

    Args:
        manifest: Path to the build file

    Returns:
        Lock file or None if there is none

    Raises:
        ParseError: If the lock file is invalid
    """
    path = manifest.parent / "gradle.lockfile"
    return GradleLock(_read(path)) if path.is_file() else None
