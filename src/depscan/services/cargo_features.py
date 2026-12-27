# SPDX-FileCopyrightText: 2026 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Finds the crates in Cargo.lock that are really used.

Cargo.lock also contains crates that no enabled feature needs, so that they are never built. The
features are resolved like Cargo does, but whatever is not certain counts as used: all features of
the project, all target platforms, and everything required by crates whose features are not known.

See https://doc.rust-lang.org/cargo/reference/features.html
"""

import os
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import NamedTuple

from depscan.services.lock_files import CargoLock, LockedDependency
from depscan.utils.cargo_version import select_version
from depscan.utils.data import Table, as_list, as_table, as_text

# Stands for all features of a crate, and cannot be the name of one
ALL_FEATURES = "*"

# Name and version of a crate, in the notation of the lock file
CrateKey = tuple[str, str]


class CrateDependency(NamedTuple):
    """Dependency in the manifest of a crate"""

    # Name in the manifest, which differs from the real one if the dependency is renamed
    key: str
    name: str
    requirement: str
    features: tuple[str, ...]
    is_optional: bool
    path: str = ""


class Crate(NamedTuple):
    """Features and dependencies of a crate"""

    features: dict[str, list[str]]
    dependencies: list[CrateDependency]
    file_path: Path | None = None


def _to_names(value: object) -> list[str]:
    """Convert a list of features"""
    return [as_text(item) for item in as_list(value)]


def _to_features(*tables: object) -> dict[str, list[str]]:
    """Convert tables of features"""
    return {name: _to_names(value) for table in tables for name, value in as_table(table).items()}


def read_index_entry(entry: Table) -> Crate:
    """
    Read a version of a crate from the index of a registry

    Args:
        entry: Entry of the version

    Returns:
        Features and dependencies, without those for development
    """
    dependencies: list[CrateDependency] = []
    for value in as_list(entry.get("deps")):
        item = as_table(value)
        if item.get("kind") == "dev":
            continue
        name = as_text(item["name"])
        default = [] if item.get("default_features") is False else ["default"]
        dependencies.append(
            CrateDependency(
                key=name,
                name=as_text(item.get("package")) or name,
                requirement=as_text(item.get("req")),
                features=(*default, *_to_names(item.get("features"))),
                is_optional=item.get("optional") is True,
            )
        )
    return Crate(_to_features(entry.get("features"), entry.get("features2")), dependencies)


def read_manifest(
    manifest: Table, workspace_dependencies: Table, file_path: Path | None = None
) -> Crate:
    """
    Read a crate from its Cargo.toml

    Args:
        manifest: Content of the file
        workspace_dependencies: Dependencies that can be inherited
        file_path: Path of the file if it belongs to the project, whose dependencies for
            development are included

    Returns:
        Features and dependencies for all target platforms
    """
    sections = ["dependencies", "build-dependencies", "build_dependencies"]
    if file_path:
        sections += ["dev-dependencies", "dev_dependencies"]
    dependencies: list[CrateDependency] = []
    for table in (manifest, *map(as_table, as_table(manifest.get("target")).values())):
        for section in sections:
            for key, value in as_table(table.get(section)).items():
                spec: Table = {"version": value} if isinstance(value, str) else as_table(value)
                inherited: Table = {}
                if spec.get("workspace") is True:
                    base = workspace_dependencies.get(key)
                    inherited = {"version": base} if isinstance(base, str) else as_table(base)
                source = {**inherited, **spec}
                is_elsewhere = any(key in source for key in ("git", "path", "registry"))
                default = _has_default(inherited if spec.get("workspace") is True else spec)
                default = default or _get_default(spec) is True
                dependencies.append(
                    CrateDependency(
                        key=key,
                        name=as_text(source.get("package"), key),
                        # The version does not tell which crate is from another source
                        requirement="" if is_elsewhere else as_text(source.get("version")),
                        features=(
                            *(["default"] if default else []),
                            *_to_names(inherited.get("features")),
                            *_to_names(spec.get("features")),
                        ),
                        is_optional=spec.get("optional") is True,
                        # Inherited paths are relative to the workspace, so they stay unknown
                        path=as_text(spec.get("path")),
                    )
                )
    return Crate(_to_features(manifest.get("features")), dependencies, file_path)


def _get_default(spec: Table) -> object:
    """Get the setting for the default features, which can be missing"""
    return spec.get("default-features", spec.get("default_features"))


def _has_default(spec: Table) -> bool:
    """Check whether a dependency uses the default features"""
    return _get_default(spec) is not False


def select_dependencies(
    crate: Crate, enabled: Iterable[str]
) -> list[tuple[CrateDependency, set[str]]]:
    """
    Find the dependencies that a crate needs with certain features

    Args:
        crate: Features and dependencies of the crate
        enabled: Enabled features, or ALL_FEATURES

    Returns:
        Dependencies with the features that the crate enables in them
    """
    pending = list(enabled)
    use_all = ALL_FEATURES in pending
    if use_all:
        pending += crate.features
    seen: set[str] = set()
    active: set[str] = set()
    # Features of dependencies, also of those that are not used
    requested: dict[str, set[str]] = {}
    while pending:
        feature = pending.pop()
        if feature in seen:
            continue
        seen.add(feature)
        name, separator, nested = feature.partition("/")
        if separator:  # "crate/feature", or "crate?/feature" if this does not enable the crate
            key = name.removesuffix("?")
            requested.setdefault(key, set()).add(nested)
            if key == name:
                active.add(key)
                pending.append(key)
        elif feature.startswith("dep:"):
            active.add(feature.removeprefix("dep:"))
        else:
            # An optional dependency is also a feature with its name
            active.add(feature)
            pending += crate.features.get(feature, [])
    return [
        (item, {*item.features, *requested.get(item.key, set())})
        for item in crate.dependencies
        if use_all or not item.is_optional or item.key in active
    ]


class CargoGraph:
    """Used dependencies of all crates in the lock files of the scanned project"""

    def __init__(
        self,
        read_crate: Callable[[CargoLock, Table], Crate | None],
        prepare: Callable[[list[CargoLock]], None] = lambda _: None,
    ) -> None:
        """
        Initialize the graph

        Args:
            read_crate: Reads the features of a crate in a lock file that is not from a directory,
                None if they are not known
            prepare: Called with all lock files before the first crate is read
        """
        self._read_crate = read_crate
        self._prepare = prepare
        # Several crates of a workspace have the same lock file
        self._projects: dict[Path, list[tuple[CargoLock, Crate]]] = {}
        self._used: list[tuple[CargoLock, dict[CrateKey, set[CrateKey]]]] | None = None
        self._copies: dict[CrateKey, Crate] = {}
        # Features that the project enables in the copies
        self._enabled: dict[CrateKey, set[str]] = {}

    def add(self, lock: CargoLock, project: Crate, *, is_copy: bool = False) -> None:
        """
        Add a crate of the project

        Args:
            lock: Lock file of the crate
            project: Features and dependencies of the crate
            is_copy: Whether it is a third-party crate that is only built for other crates, so that
                not all of its features are used
        """
        projects = self._projects.setdefault(lock.path, [])
        if is_copy and lock.project is not None:
            self._copies[lock.get_key(lock.project)] = project
        else:
            projects.append((lock, project))
        self._used = None

    def find_unused(self, name: str) -> set[str]:
        """
        Find the optional dependencies of a copy that are certainly not used

        Args:
            name: Name of the copy

        Returns:
            Names of crates, empty if the project does not use the copy
        """
        self._resolve_all()
        key = (name, f"path:{name}")
        crate, enabled = self._copies.get(key), self._enabled.get(key)
        if crate is None or enabled is None:
            return set()
        used = {item.name for item, _ in select_dependencies(crate, enabled)}
        return {item.name for item in crate.dependencies} - used

    def _resolve_all(self) -> list[tuple[CargoLock, dict[CrateKey, set[CrateKey]]]]:
        """Resolve the features in all lock files, unless this has been done"""
        if self._used is None:
            self._enabled = {}
            self._prepare([projects[0][0] for projects in self._projects.values() if projects])
            self._used = [
                (projects[0][0], self._resolve(projects))
                for projects in self._projects.values()
                if projects
            ]
        return self._used

    def find_lock(self, name: str, version: str, preferred: CargoLock) -> CargoLock:
        """
        Find a lock file that contains a crate

        Args:
            name: Name of the crate
            version: Version in the notation of the lock file
            preferred: Lock file of the project that requires the crate

        Returns:
            Lock file with the crate, the preferred one if none contains it
        """
        others = [projects[0][0] for projects in self._projects.values() if projects]
        for lock in (preferred, *others):
            if lock.children(name, version) is not None:
                return lock
        return preferred

    def has_children(self, name: str, version: str) -> bool:
        """
        Check for dependencies without resolving features, which needs requests

        Args:
            name: Name of the crate
            version: Version in the notation of the lock file

        Returns:
            True if a lock file contains dependencies, which can be unused
        """
        locks = [projects[0][0] for projects in self._projects.values() if projects]
        return any(lock.children(name, version) for lock in locks)

    def children(self, name: str, version: str) -> list[LockedDependency] | None:
        """
        Get the used dependencies of a crate in all lock files

        Args:
            name: Name of the crate
            version: Version in the notation of the lock file

        Returns:
            Dependencies or None if no lock file contains the crate
        """
        resolved = self._resolve_all()
        if version.startswith("path:"):
            version = f"path:{name}"  # The lock file does not contain the path
        result: dict[CrateKey, LockedDependency] = {}
        is_locked = False
        for lock, used in resolved:
            children = lock.children(name, version)
            if children is None:
                continue
            is_locked = True
            selected = used.get((name, version))
            for child in children:
                key = (child[0], child[1])
                # A crate that was not reached can still be reported, for example if it is excluded
                if selected is None or key in selected:
                    result.setdefault(key, child)
        return list(result.values()) if is_locked else None

    def _resolve(self, projects: list[tuple[CargoLock, Crate]]) -> dict[CrateKey, set[CrateKey]]:
        """Resolve the features of all crates in a lock file, starting with those of the project"""
        lock = projects[0][0]
        crates: dict[CrateKey, Crate | None] = {**self._copies}
        files = {
            crate.file_path: crate
            for projects_of_file in self._projects.values()
            for _, crate in projects_of_file
            if crate.file_path
        }
        enabled: dict[CrateKey, set[str]] = {}
        entries: dict[CrateKey, list[Table]] = {}
        for entry in lock.entries():
            entries.setdefault(lock.get_key(entry), []).append(entry)

        pending: list[CrateKey] = []
        for project_lock, crate in projects:
            if project_lock.project is not None:
                key = lock.get_key(project_lock.project)
                # Two crates of a project cannot have the same name in a lock file
                crates[key] = None if key in crates else crate
                enabled[key] = {ALL_FEATURES}
                pending.append(key)

        used: dict[CrateKey, set[CrateKey]] = {}
        while pending:
            key = pending.pop()
            if key not in crates:
                # The same version can be from several registries
                found = entries[key]
                is_known = len(found) == 1 and "source" in found[0]
                crates[key] = self._read_crate(lock, found[0]) if is_known else None
            for child, features, path in self._select(
                lock, entries[key], crates[key], enabled[key]
            ):
                if child not in crates and path in files:
                    crates[child] = files[path]
                used.setdefault(key, set()).add(child)
                known = enabled.get(child)
                if known is None or not features <= known:
                    enabled[child] = (known or set()) | features
                    pending.append(child)
            used.setdefault(key, set())
        for key in self._copies.keys() & enabled.keys():
            self._enabled.setdefault(key, set()).update(enabled[key])
        return used

    @staticmethod
    def _select(
        lock: CargoLock, entries: list[Table], crate: Crate | None, enabled: set[str]
    ) -> list[tuple[CrateKey, set[str], Path | None]]:
        """Find the used dependencies of a crate, with their features and Cargo.toml"""
        locked = [child for entry in entries for child in lock.find_dependencies(entry)]
        if crate is None:
            return [(lock.get_key(child), {ALL_FEATURES}, None) for child in locked]

        result: list[tuple[CrateKey, set[str], Path | None]] = []
        used: set[CrateKey] = set()
        for item, features in select_dependencies(crate, enabled):
            path = None
            if item.path and crate.file_path:
                # Not resolved, because a foreign path must not be accessed
                path = Path(os.path.normpath(crate.file_path.parent / item.path / "Cargo.toml"))
            for child in CargoGraph._find_locked(locked, item):
                is_local = "source" not in child
                used.add(lock.get_key(child))
                result.append((lock.get_key(child), features, path if is_local else None))

        # Leave out only crates that certainly belong to an unused dependency. Others can be used,
        # for example if the lock file does not match the manifest
        unused = {
            lock.get_key(child)
            for item in crate.dependencies
            for child in CargoGraph._find_locked(locked, item, is_certain=True)
        }
        for child in locked:
            key = lock.get_key(child)
            if key not in used and key not in unused:
                result.append((key, {ALL_FEATURES}, None))
        return result

    @staticmethod
    def _find_locked(
        locked: list[Table], item: CrateDependency, *, is_certain: bool = False
    ) -> list[Table]:
        """Find the crates in the lock file that a dependency can, or certainly does, refer to"""
        candidates = [child for child in locked if child["name"] == item.name]
        if item.requirement and (is_certain or len(candidates) > 1):
            versions = [as_text(child["version"]) for child in candidates]
            selected = select_version(item.requirement, versions)
            if selected:
                candidates = [child for child in candidates if child["version"] == selected]
            elif is_certain:
                return []
        return candidates if len(candidates) == 1 or not is_certain else []
