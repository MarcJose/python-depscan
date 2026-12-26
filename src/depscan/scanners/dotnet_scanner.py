# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Scanner for .NET dependencies.

This module implements the scanner for C#, F# and Visual Basic projects and packages.config, whose
packages are from NuGet.
"""

from pathlib import Path

from depscan.config import Config
from depscan.exceptions import ParseError
from depscan.models.dependency import Dependency, ProjectType, Scope
from depscan.scanners.registry_scanner import DirectRequirement, RegistryScanner
from depscan.services.license_service import LicenseService
from depscan.services.lock_files import LockFile
from depscan.services.nuget_lock import NuGetLock, find_nuget_lock
from depscan.services.nuget_registry import NuGetRegistry
from depscan.utils.logger import Logger
from depscan.utils.msbuild import (
    PROJECT_SUFFIXES,
    DotnetProject,
    read_packages_config,
    read_project,
    uses_other_source,
)


class DotnetScanner(RegistryScanner):
    """Scanner for .NET project dependencies"""

    def __init__(
        self,
        registry: NuGetRegistry,
        license_service: LicenseService,
        config: Config | None = None,
        logger: Logger | None = None,
    ) -> None:
        super().__init__(ProjectType.NUGET, registry, license_service, config, logger)
        self.nuget_registry = registry

    def can_handle(self, file_path: Path) -> bool:
        """Determine if this scanner can handle the given file"""
        return (
            file_path.suffix.lower() in PROJECT_SUFFIXES
            or file_path.name.lower() == "packages.config"
        )

    def find_lock_file(self, file_path: Path) -> LockFile | None:
        """Find the lock file that belongs to a project file"""
        return find_nuget_lock(file_path) if file_path.suffix.lower() in PROJECT_SUFFIXES else None

    def _get_root(self) -> Path | None:
        """Get the directory to which references are limited"""
        return None if self.config and self.config.follow_symlinks else self.root

    def _read(self, file_path: Path) -> DotnetProject:
        """Read a project file"""
        try:
            if file_path.name.lower() == "packages.config":
                return read_packages_config(file_path)
            return read_project(file_path, self._get_root())
        except (ValueError, OSError) as e:
            raise ParseError(f"Could not read {file_path}: {e}") from e

    def managed_versions(self, file_path: Path) -> dict[str, str]:
        """Get the versions of direct packages, which NuGet prefers to those of nested ones"""
        versions: dict[str, list[str]] = {}
        for item in self._read(file_path).packages:
            version = self._resolve(DirectRequirement(item.name, item.version))
            if version:
                name = self.license_service.get_registry_name(self.project_type, item.name, version)
                versions.setdefault(name, []).append(version)
        return {name: found[0] for name, found in versions.items() if len(set(found)) == 1}

    def uses_other_registry(self, file_path: Path) -> bool:
        """Check whether packages can come from a source that is not searched"""

        def is_known(url: str) -> bool:
            return self._is_known_registry(ProjectType.NUGET, url)

        return not all(map(is_known, self._read(file_path).sources)) or uses_other_source(
            file_path, self._get_root(), is_known
        )

    def scan(
        self,
        file_path: Path,
        scanned_deps: dict[Dependency, Dependency] | None = None,
        lock: LockFile | None = None,
        published: bool = False,
    ) -> list[Dependency]:
        """
        Scan a .NET project file for dependencies

        Args:
            file_path: Path to the project file
            scanned_deps: Dependencies already scanned, used to reuse their metadata
            lock: Lock file with the exact versions of the project
            published: Not used, because packages do not contain project files

        Returns:
            List of dependencies found in the project file
        """
        self.logger.debug(f"Scanning .NET project file at {file_path}")
        project = self._read(file_path)
        for warning in project.warnings:
            self.logger.warning(warning)
        self.nuget_registry.add_frameworks(project.frameworks)

        locked = lock.get_direct() if isinstance(lock, NuGetLock) else {}
        versions = {name.lower(): found for name, found in locked.items()}
        requirements: list[DirectRequirement] = []
        for package in project.packages:
            requirement = DirectRequirement(package.name, package.version, package.scope)
            found = versions.get(package.name.lower())
            if found:
                requirements.extend(requirement._replace(version=version) for version in found)
            else:
                requirements.append(requirement)
        # Packages from files that could not be read
        known = {package.name.lower() for package in project.packages}
        for name, found in locked.items():
            if name.lower() not in known:
                requirements.extend(DirectRequirement(name, None, version=item) for item in found)

        if self.config and self.config.skip_dev_dependencies:
            requirements = [item for item in requirements if item.scope is not Scope.DEV]
        result = self._create(requirements, scanned_deps)
        self.logger.info(f"Found {len(result)} NuGet dependencies in {file_path}")
        return result
