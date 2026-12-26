# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Reads npm packages and crates from directories and archives of the scanned project.

Only packages that are not scanned themselves are read, such as archives or excluded directories.
"""

import os
from collections.abc import Iterator, Sequence
from dataclasses import replace
from pathlib import Path

from depscan.models.dependency import Dependency, ProjectType
from depscan.services.archive_service import (
    MAX_DOWNLOAD_SIZE,
    MAX_FILES,
    MAX_TEXT_SIZE,
    LicenseFile,
    is_license_file,
)
from depscan.services.git_service import GitPackage, GitService
from depscan.utils.data import Table, as_table, as_text, parse_json, parse_toml, read_text
from depscan.utils.logger import Logger
from depscan.utils.paths import is_relative

_NPM_PREFIXES = ("file:", "link:", "portal:")
_NPM_SECTIONS = ("optionalDependencies", "dependencies", "peerDependencies", "devDependencies")
_ARCHIVES = (".tgz", ".tar.gz")


def is_local(dependency: Dependency) -> bool:
    """
    Check whether a dependency is an npm package or crate from a directory or local archive

    Args:
        dependency: Dependency to check

    Returns:
        True if it refers to the file system
    """
    if dependency.project_type is ProjectType.CARGO:
        return dependency.version.startswith("path:")
    if dependency.project_type is not ProjectType.NPM:
        return False
    return dependency.version.startswith((*_NPM_PREFIXES, "./", "../"))


class LocalPackages:
    """Packages in the file system"""

    def __init__(self, root: Path, git_service: GitService, logger: Logger) -> None:
        """
        Initialize the service

        Args:
            root: Directory of the scanned project, outside of which nothing is read
            git_service: Service used to read archives
            logger: Logger instance
        """
        self.root = root.resolve()
        self.git_service = git_service
        self.logger = logger

    def read(self, files: Sequence[tuple[Path, list[Dependency]]]) -> dict[Dependency, GitPackage]:
        """
        Read all local packages the project files refer to

        Args:
            files: Project files and their dependencies

        Returns:
            Packages. Those with the same name and path in different project files are left out if
            they are not the same, because reports contain them only once
        """
        found: dict[Dependency, list[GitPackage | None]] = {}
        for file_path, dependencies in files:
            if file_path.name == "Cargo.toml":
                for name, package in self._read_patches(file_path):
                    # Lock files do not contain the path
                    replaced = Dependency(name, f"path:{name}", ProjectType.CARGO)
                    found.setdefault(replaced, []).append(package)
            for dependency in filter(is_local, dependencies):
                try:
                    if dependency.project_type is ProjectType.NPM:
                        packages = [self._read_npm(file_path, dependency.name)]
                    else:
                        packages = self._read_crates(file_path, dependency)
                        # Notation of the lock file, in which other crates can require it
                        locked = replace(dependency, version=f"path:{dependency.name}")
                        if locked != dependency:
                            found.setdefault(locked, []).extend(packages or [None])
                        if not packages and dependency not in found:
                            packages = [None]
                except (ValueError, OSError, RuntimeError) as e:
                    self.logger.warning(f"Could not read {dependency.name} in {file_path}: {e}")
                    packages = [None]
                found.setdefault(dependency, []).extend(packages)
        result: dict[Dependency, GitPackage] = {}
        for dependency, packages in found.items():
            package = packages[0] if packages else None
            if package is not None and all(other == package for other in packages):
                result[dependency] = package
        return result

    def _find(self, directory: Path, reference: str) -> Path | None:
        """Get the path a project file refers to, None if it is outside of the project"""
        if not reference or not is_relative(reference):
            return None
        path = Path(os.path.normpath(directory / reference))
        try:
            is_inside = path.is_relative_to(self.root) and path.resolve().is_relative_to(self.root)
        except (OSError, RuntimeError):  # Symlinks can form cycles
            return None
        return path if is_inside else None

    def _read_npm(self, file_path: Path, name: str) -> GitPackage | None:
        """Read an npm package. Lock files contain other paths, so that of the project is used"""
        directory = file_path.resolve().parent
        manifest = parse_json(read_text(file_path))
        specs = [as_table(manifest.get(section)).get(name) for section in _NPM_SECTIONS]
        reference = next((as_text(spec) for spec in specs if spec), "")
        for prefix in _NPM_PREFIXES:
            reference = reference.removeprefix(prefix)
        path = self._find(directory, reference)
        if path is None:
            return None
        if path.name.endswith(_ARCHIVES) and path.is_file():
            if path.stat().st_size > MAX_DOWNLOAD_SIZE:
                raise ValueError("the archive is too large")
            return self.git_service.read_archive(path.read_bytes())
        file = self._find(path, "package.json")
        if file is None or not file.is_file():
            return None
        return GitPackage(parse_json(read_text(file)), self._read_license_files(path), False, {})

    def _read_crates(self, file_path: Path, dependency: Dependency) -> list[GitPackage | None]:
        """Read the crates that can be meant, since inherited paths are relative to the workspace"""
        reference = dependency.version.removeprefix("path:")
        directory = file_path.resolve().parent
        result: list[GitPackage | None] = []
        for parent in (directory, *directory.parents):
            if not parent.is_relative_to(self.root):
                break
            package = self._read_crate(parent, reference, dependency.name)
            if package is not None:
                result.append(package)
        return result

    def _read_crate(self, directory: Path, reference: str, name: str) -> GitPackage | None:
        """Read the crate in a directory, None if it has another name"""
        path = self._find(directory, reference)
        file = self._find(path, "Cargo.toml") if path else None
        if path is None or file is None or not file.is_file():
            return None
        manifest = parse_toml(read_text(file))
        package = as_table(manifest.get("package"))
        if package.get("name") != name:
            return None
        if isinstance(package.get("license"), dict):  # license.workspace = true
            package = {**package, "license": self._find_workspace_license(path)}
        files = self._read_license_files(path)
        return GitPackage({**manifest, "package": package}, files, False, {})

    def _read_patches(self, file_path: Path) -> Iterator[tuple[str, GitPackage | None]]:
        """Read the local copies that replace crates from a registry"""
        try:
            tables = as_table(parse_toml(read_text(file_path)).get("patch"))
            specs = [item for table in tables.values() for item in as_table(table).items()]
        except (ValueError, OSError):
            return  # Reported by the scan
        for key, value in specs:
            if not isinstance(value, dict) or "path" not in value:
                continue
            spec = as_table(value)
            name = as_text(spec.get("package"), key)
            package = None
            try:
                package = self._read_crate(file_path.resolve().parent, as_text(spec["path"]), name)
            except (ValueError, OSError, RuntimeError) as e:
                self.logger.warning(f"Could not read the copy of {name}: {e}")
            yield name, package

    def _find_workspace_license(self, directory: Path) -> str:
        """Get the license that the members of a workspace inherit"""
        for parent in (directory, *directory.parents):
            file = self._find(parent, "Cargo.toml")
            if file is None:
                break
            data: Table = parse_toml(read_text(file)) if file.is_file() else {}
            if "workspace" in data:
                package = as_table(as_table(data["workspace"]).get("package"))
                return as_text(package.get("license"))
        return ""

    def _read_license_files(self, directory: Path) -> list[LicenseFile]:
        """Read the license files directly in a directory"""
        result: list[LicenseFile] = []
        for path in sorted(directory.iterdir()):
            file = self._find(directory, path.name)
            if file is None or not file.is_file():
                continue
            if is_license_file(path.name, file.stat().st_size) and len(result) < MAX_FILES:
                text = read_text(file, MAX_TEXT_SIZE).strip()
                if text:
                    result.append(LicenseFile(path.name, text))
        return result
