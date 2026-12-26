# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Finds the modules of the scanned project itself.

They are not third-party packages, and their own project files are part of the report. Looking them
up would send their names to public registries, where a different package can have the same name.
"""

import os
from collections.abc import Iterator, Sequence
from fnmatch import fnmatchcase
from pathlib import Path
from typing import NamedTuple
from xml.etree import ElementTree as ET

from packaging.utils import canonicalize_name

from depscan.utils.data import (
    Table,
    as_list,
    as_table,
    as_text,
    parse_json,
    parse_toml,
    parse_yaml,
    read_text,
)
from depscan.utils.npm_version import select_version
from depscan.utils.paths import is_relative
from depscan.utils.xml import find_text, parse_xml

MAX_PATTERNS = 1000
_OTHER_NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "bun.lock")
# Versions of local packages in lock files
_NPM_LOCAL = ("file:", "link:", "portal:", "workspace:")


class _NpmWorkspace(NamedTuple):
    """Packages that npm, Yarn or pnpm link instead of installing them"""

    members: dict[str, str]
    directories: set[Path]


def _matches(parts: Sequence[str], pattern: Sequence[str]) -> bool:
    """Check whether a path matches a pattern, in which "**" stands for any directories"""
    positions = {0}
    for segment in pattern:
        if segment == "**":
            positions = set(range(min(positions), len(parts) + 1))
        else:
            positions = {
                index + 1
                for index in positions
                if index < len(parts) and fnmatchcase(parts[index], segment)
            }
        if not positions:
            return False
    return len(parts) in positions


def _get_depth(path: Path) -> tuple[int, str]:
    """Get a key that sorts outer directories first"""
    return len(path.parts), str(path)


def _join(directory: Path, reference: str) -> Path | None:
    """Get the path a project file refers to, without accessing it"""
    if not reference or not is_relative(reference):
        return None
    return Path(os.path.normpath(directory / reference))


class Workspace:
    """Modules of a project"""

    def __init__(self, files: Sequence[Path] = ()) -> None:
        """
        Initialize the workspace

        Args:
            files: Project files that are scanned. Others are never seen as modules, because their
                dependencies would be missing in the report
        """
        self._files = {Path(os.path.normpath(path.absolute())) for path in files}
        self._npm: list[_NpmWorkspace] | None = None
        self._maven: dict[Path, dict[tuple[str, str], Path]] | None = None
        self._crate_paths: dict[str, set[Path]] | None = None

    def is_npm_member(
        self, file_path: Path, name: str, version: str, locked: str | None = None
    ) -> bool:
        """
        Check whether a dependency is a package of the same workspace or a local directory

        Args:
            file_path: Path to the package.json with the dependency
            name: Name of the dependency
            version: Version as written in the file
            locked: Version in the lock file, None if it does not contain the dependency

        Returns:
            True if the package manager uses the local package
        """
        if locked is not None and not locked.startswith(_NPM_LOCAL):
            return False
        directory = self._get_directory(file_path)
        for prefix in ("file:", "link:", "portal:"):
            if version.startswith(prefix):
                target = _join(directory, version.removeprefix(prefix))
                return (
                    target is not None
                    and target / "package.json" in self._files
                    and not self._is_foreign(file_path, target / "package.json")
                )

        if self._npm is None:
            self._npm = self._read_npm_workspaces()
        for workspace in self._npm:
            if directory in workspace.directories and name in workspace.members:
                if version.startswith("workspace:"):
                    return True
                # Other versions are installed from the registry
                own = workspace.members[name]
                return version.strip() in ("", "*") or select_version(version, [own], None) == own
        return False

    def find_maven_module(self, file_path: Path, group_id: str, artifact_id: str) -> Path | None:
        """
        Find the module of the same build that has the coordinates of a dependency

        Args:
            file_path: Path to the pom.xml with the dependency
            group_id: Group ID of the dependency
            artifact_id: Artifact ID of the dependency

        Returns:
            Path to its pom.xml or None. The version can be a different one
        """
        if self._maven is None:
            self._maven = self._read_maven_builds()
        modules = self._maven.get(self._get_directory(file_path) / file_path.name, {})
        return modules.get((group_id, artifact_id))

    def is_local_crate(self, file_path: Path, name: str, version: str) -> bool:
        """
        Check whether a crate is from a directory of the project

        Args:
            file_path: Path to the Cargo.toml with the dependency
            name: Name of the crate
            version: Version, which starts with "path:" for directories

        Returns:
            True if the Cargo.toml of the crate is scanned
        """
        return self._is_in_directory(file_path, name, version, "Cargo.toml")

    def is_crate_copy(self, file_path: Path, lock_path: Path) -> bool:
        """
        Check whether a crate in the project is a copy that is only built for other crates

        Cargo enables only those features of it that they request. In doubt, it is not a copy.

        Args:
            file_path: Path to the Cargo.toml of the crate
            lock_path: Path to the lock file that contains the crate

        Returns:
            True if it has another license than the project, is not a member of its workspace, and
            is the only crate to which the paths in the project refer with this name
        """
        path = self._get_directory(file_path) / file_path.name
        root = next(
            (item for item in path.parent.parents if item.resolve() == lock_path.parent.resolve()),
            None,
        )
        if root is None or path not in self._files or root / "Cargo.toml" not in self._files:
            return False
        try:
            data, project = self._read(path), self._read(root / "Cargo.toml")
            if "workspace" in data or "workspace" in as_table(data.get("package")):
                return False
            if "workspace" in project and not self._is_excluded_crate(path.parent, root, project):
                return False
            inherited = as_table(as_table(project.get("workspace")).get("package")).get("license")
            own = self._get_license(root / "Cargo.toml") or inherited
            license_name = self._get_license(path)
            if not own or not license_name or license_name == own:
                return False
            if self._crate_paths is None:
                self._crate_paths = self._read_crate_paths()
        except ValueError:
            return False
        return self._crate_paths.get(self._get_name(path)) == {path}

    @staticmethod
    def _is_excluded_crate(directory: Path, root: Path, project: Table) -> bool:
        """Check whether a crate in the directory of a workspace is certainly not a member"""
        workspace = as_table(project.get("workspace"))
        excluded = [_join(root, as_text(item)) for item in as_list(workspace.get("exclude"))]
        if not any(item is not None and directory.is_relative_to(item) for item in excluded):
            return False
        members = [as_text(item) for item in as_list(workspace.get("members"))]
        # Members have priority. Patterns can also match directories above the crate
        directories = [directory, *directory.parents]
        return not any(Workspace._is_included(item, root, members) for item in directories)

    def _read_crate_paths(self) -> dict[str, set[Path]]:
        """
        Get the paths of all crates in directories to which the project refers, by their names

        Returns:
            Paths of the Cargo.toml files. Empty if Cargo could use other ones
        """
        result: dict[str, set[Path]] = {}
        for file_path in self._files:
            if file_path.name != "Cargo.toml":
                continue
            directory = file_path.parent
            for name in ("config.toml", "config"):
                config = directory / ".cargo" / name
                if config.is_symlink() or config.exists():
                    settings = parse_toml(read_text(config)) if not config.is_symlink() else None
                    if settings is None or "patch" in settings or "paths" in settings:
                        return {}
            for key, spec in self._find_crates(self._read(file_path)):
                if "path" not in spec:
                    continue
                target = _join(directory, as_text(spec["path"]))
                if target is None:
                    return {}
                name = as_text(spec.get("package")) or key
                result.setdefault(name, set()).add(target / "Cargo.toml")
        return result

    @staticmethod
    def _find_crates(manifest: Table) -> Iterator[tuple[str, Table]]:
        """Find all specifications of crates in a Cargo.toml"""
        tables = [as_table(item) for item in as_table(manifest.get("patch")).values()]
        tables += [as_table(manifest.get("replace"))]
        targets = [as_table(item) for item in as_table(manifest.get("target")).values()]
        for parent in (manifest, as_table(manifest.get("workspace")), *targets):
            tables += [as_table(value) for key, value in parent.items() if "dependencies" in key]
        for table in tables:
            for key, spec in table.items():
                if isinstance(spec, dict):
                    yield key.partition(":")[0], as_table(spec)

    def _is_foreign(self, file_path: Path, target: Path) -> bool:
        """
        Check whether a directory contains a copy of a third-party package

        Its license has to be reported, so everything with another license than the project that
        requires it is not seen as a module.
        """
        license_name = self._get_license(target)
        return bool(license_name) and license_name != self._get_license(file_path)

    def _get_license(self, path: Path) -> str:
        """Get the license in a package.json or Cargo.toml, empty if there is none"""
        data = self._read(path)
        if path.name == "package.json":
            value = data.get("license")
            return str(as_table(value).get("type") if isinstance(value, dict) else value or "")
        value = as_table(data.get("package")).get("license")
        if isinstance(value, dict):  # license.workspace = true
            value = None
            directory = self._get_directory(path)
            for parent in (directory, *directory.parents):
                manifest = parent / "Cargo.toml"
                workspace = self._read(manifest).get("workspace") if manifest in self._files else 0
                if isinstance(workspace, dict):
                    value = as_table(as_table(workspace).get("package")).get("license")
                    break
        return value if isinstance(value, str) else ""

    def is_local_python(
        self, file_path: Path, name: str, source: str, locked: str | None, has_lock: bool
    ) -> bool:
        """
        Check whether a Python package is from a directory of the project

        Args:
            file_path: Path to the project file with the dependency
            name: Name of the package
            source: Source, which starts with "path:" for directories
            locked: Version in the lock file, None if it does not contain the package
            has_lock: Whether there is a lock file

        Returns:
            True if the pyproject.toml of the package is scanned and installed from there
        """
        if has_lock:
            if locked is None or not locked.startswith("path:"):
                return False
        elif self._is_uv_source(file_path, name):
            return False  # pip ignores the source and installs the package from the index
        if source == "path:workspace":
            return any(
                path.name == "pyproject.toml" and self._get_name(path) == canonicalize_name(name)
                for path in self._files
            )
        return self._is_in_directory(file_path, canonicalize_name(name), source, "pyproject.toml")

    def _is_uv_source(self, file_path: Path, name: str) -> bool:
        """Check whether the source of a package is only defined for uv"""
        if file_path.name != "pyproject.toml":
            return False
        try:
            uv = as_table(as_table(self._read(file_path).get("tool")).get("uv"))
            return canonicalize_name(name) in map(canonicalize_name, as_table(uv.get("sources")))
        except ValueError:
            return True

    def _is_in_directory(self, file_path: Path, name: str, version: str, manifest: str) -> bool:
        """Check whether a version refers to a directory whose manifest has the given name"""
        if not version.startswith("path:"):
            return False
        directory = self._get_directory(file_path)
        for parent in (directory, *directory.parents):
            # Inherited paths are relative to the root of the workspace
            target = _join(parent, version.removeprefix("path:"))
            if target is None or (parent != directory and parent / manifest not in self._files):
                continue
            if target / manifest in self._files and self._get_name(target / manifest) == name:
                return manifest != "Cargo.toml" or not self._is_foreign(
                    file_path, target / manifest
                )
        return False

    @staticmethod
    def _get_directory(file_path: Path) -> Path:
        """Get the absolute directory of a file"""
        return Path(os.path.normpath(file_path.absolute())).parent

    @staticmethod
    def _read(path: Path) -> Table:
        """Read a file, returning an empty table if it is invalid, which the scan reports"""
        try:
            content = read_text(path)
            if path.suffix == ".json":
                return parse_json(content)
            return parse_toml(content) if path.suffix == ".toml" else parse_yaml(content)
        except (OSError, ValueError):
            return {}

    def _get_name(self, path: Path) -> str:
        """Get the name in a Cargo.toml or pyproject.toml, empty if there is none"""
        try:
            data = self._read(path)
            if path.name == "Cargo.toml":
                return as_text(as_table(data.get("package")).get("name"))
            poetry = as_table(as_table(data.get("tool")).get("poetry"))
            name = as_text(as_table(data.get("project")).get("name")) or as_text(poetry.get("name"))
            return canonicalize_name(name)
        except ValueError:
            return ""

    def _read_npm_workspaces(self) -> list[_NpmWorkspace]:
        """Read the workspaces of npm, Yarn and pnpm"""
        packages = {path.parent for path in self._files if path.name == "package.json"}
        result: list[_NpmWorkspace] = []
        for root in sorted(packages, key=_get_depth):
            if any(root in workspace.directories for workspace in result):
                continue  # Package managers ignore the settings of members
            try:
                texts = [as_text(item) for item in self._read_patterns(root)[:MAX_PATTERNS]]
            except (OSError, ValueError):
                continue
            if texts:
                members = [path for path in packages if self._is_included(path, root, texts)]
                result.append(_NpmWorkspace(self._read_versions(members), {root, *members}))
        return result

    def _read_patterns(self, root: Path) -> list[object]:
        """Read the patterns of the directories that belong to a workspace"""
        pnpm = root / "pnpm-workspace.yaml"
        # Others ignore this file
        is_pnpm = not any((root / name).exists() for name in _OTHER_NPM_LOCKS)
        if is_pnpm and pnpm.is_file() and not pnpm.is_symlink():
            return as_list(self._read(pnpm).get("packages"))
        value = self._read(root / "package.json").get("workspaces")
        return as_list(as_table(value).get("packages") if isinstance(value, dict) else value)

    @staticmethod
    def _is_included(directory: Path, root: Path, patterns: Sequence[str]) -> bool:
        """Check whether a directory belongs to a workspace"""
        if directory == root or not directory.is_relative_to(root):
            return False
        parts = directory.relative_to(root).parts
        result = False
        for pattern in patterns:
            segments = [part for part in pattern.lstrip("!").split("/") if part not in ("", ".")]
            if _matches(parts, segments):
                result = not pattern.startswith("!")
        return result

    def _read_versions(self, directories: Sequence[Path]) -> dict[str, str]:
        """Read names and versions of packages"""
        result: dict[str, str] = {}
        for directory in directories:
            data = self._read(directory / "package.json")
            name, version = data.get("name"), data.get("version")
            if isinstance(name, str) and name:
                result[name] = version if isinstance(version, str) else ""
        return result

    def _read_maven_builds(self) -> dict[Path, dict[tuple[str, str], Path]]:
        """Get the modules of the build to which each pom.xml belongs, by their coordinates"""
        builds = {path: [path] for path in sorted(self._files) if path.name == "pom.xml"}
        for path in list(builds):
            for module in self._read_modules(path):
                target = _join(path.parent, module)
                if target is None:
                    continue
                target = target if target.name.endswith(".xml") else target / "pom.xml"
                if target in builds and builds[target] is not builds[path]:
                    merged = builds[path]
                    merged.extend(builds[target])
                    for member in builds[target]:
                        builds[member] = merged

        modules: dict[int, dict[tuple[str, str], Path]] = {}
        for members in builds.values():
            if id(members) not in modules:
                modules[id(members)] = {self._get_coordinates(path): path for path in members}
        return {path: modules[id(members)] for path, members in builds.items()}

    @staticmethod
    def _read_modules(path: Path) -> list[str]:
        """Read the directories of the modules of a pom.xml"""
        try:
            root = parse_xml(path.read_bytes())
        except (OSError, ValueError, ET.ParseError):
            return []
        nodes = root.findall("modules/module")
        for profile in root.findall("profiles/profile"):
            # It is not known whether others are used
            if find_text(profile, "activation/activeByDefault") == "true":
                nodes.extend(profile.findall("modules/module"))
        return [(node.text or "").strip() for node in nodes]

    def _get_coordinates(self, path: Path) -> tuple[str, str]:
        """Get group ID and artifact ID of a pom.xml"""
        try:
            root = parse_xml(path.read_bytes())
        except (OSError, ValueError, ET.ParseError):
            return "", ""
        group_id = find_text(root, "groupId") or find_text(root, "parent/groupId")
        return group_id or "", find_text(root, "artifactId") or ""
