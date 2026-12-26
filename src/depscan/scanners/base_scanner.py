# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Base scanner class for dependency analysis.

This module defines the abstract interface for dependency scanners, which are responsible
for identifying dependencies in specific types of project files and extracting relevant information.
"""

from abc import ABC, abstractmethod
from collections.abc import Callable
from pathlib import Path

from depscan.config import Config
from depscan.models.dependency import Dependency, License, LicenseSource, ProjectType, Scope
from depscan.services.lock_files import LockFile
from depscan.services.registry_settings import RegistrySettings
from depscan.services.workspace import Workspace


def _find_nothing(_: Dependency) -> Dependency | None:
    """Stand in for a cache"""
    return None


class BaseScanner(ABC):
    """Base class for all dependency scanners"""

    # Directory of the scanned project. Files outside of it are only read if they are lock files
    # or parent POMs
    root: Path | None = None
    # Modules of the scanned project, which are not third-party packages
    workspace: Workspace = Workspace()
    config: Config | None = None
    # Reads a package from the cache, replaced if there is one
    find_cached: Callable[[Dependency], Dependency | None] = staticmethod(_find_nothing)

    @abstractmethod
    def can_handle(self, file_path: Path) -> bool:
        """Determine if this scanner can handle the given file"""

    @abstractmethod
    def scan(
        self,
        file_path: Path,
        scanned_deps: dict[Dependency, Dependency] | None = None,
        lock: LockFile | None = None,
        published: bool = False,
    ) -> list[Dependency]:
        """
        Scan the project file and return its direct dependencies

        Implementations must not recurse: DependencyScanner expands transitive
        dependencies and enforces the maximum depth.

        Args:
            file_path: Path to the project file
            scanned_deps: Dependencies already scanned, used to reuse their metadata
            lock: Lock file with the exact versions of the project
            published: Whether the file belongs to a published package. Its development
                dependencies are left out, since package managers do not install them

        Returns:
            List of dependencies found in the project file

        Raises:
            ParseError: If the file cannot be read
        """

    def find_lock_file(self, file_path: Path) -> LockFile | None:
        """
        Find the lock file that belongs to a project file

        Args:
            file_path: Path to the project file

        Returns:
            Lock file or None if there is none

        Raises:
            ParseError: If the lock file is invalid
        """
        return None

    def managed_versions(self, file_path: Path) -> dict[str, str]:
        """
        Get versions the project file enforces for transitive dependencies

        Args:
            file_path: Path to the project file

        Returns:
            Dictionary of dependency names to versions
        """
        return {}

    def minimum_versions(self, file_path: Path) -> dict[str, str]:
        """
        Get versions that replace lower ones of transitive dependencies

        Args:
            file_path: Path to the project file

        Returns:
            Dictionary of dependency names to versions
        """
        return {}

    def uses_other_registry(self, file_path: Path) -> bool:
        """
        Check whether packages can come from a registry that is not queried

        Args:
            file_path: Path to the project file

        Returns:
            True if packages found in the public registry can be different ones
        """
        return False

    def _is_known_registry(self, project_type: ProjectType, url: str) -> bool:
        """Check whether packages from a registry are also looked up there"""
        return self._get_settings().is_known(project_type, url)

    def _get_settings(self) -> RegistrySettings:
        """Get the settings for registries"""
        return self.config.registries if self.config else RegistrySettings()

    def find_uncertain(self, file_path: Path) -> Callable[[str], bool]:
        """
        Find the packages that can come from a registry that is not queried

        Args:
            file_path: Path to the project file

        Returns:
            Function that checks the name of a package
        """
        result = self.uses_other_registry(file_path)
        return lambda _: result

    @staticmethod
    def _unreadable(name: str, project_type: ProjectType, scope: Scope) -> Dependency:
        """
        Create an entry for a dependency that could not be processed

        The report must contain it, because a missing entry would look like a missing dependency.

        Args:
            name: Name of the dependency
            project_type: Type of the project
            scope: Scope of the dependency

        Returns:
            Dependency with unknown version and license
        """
        unknown = License(name="Unknown", source=LicenseSource.UNKNOWN)
        return Dependency(name, "unknown", project_type, licenses=[unknown], scope=scope)

    def _reuse_scanned(
        self,
        dependency: Dependency,
        scanned_deps: dict[Dependency, Dependency],
        result: list[Dependency],
    ) -> bool:
        """
        Add an already scanned dependency to the result without fetching it again

        It can also be from the cache. A dependency that is not known yet is registered in
        scanned_deps instead.

        Args:
            dependency: Dependency found in the project file
            scanned_deps: Dependencies already scanned
            result: Dependencies found in the current project file so far

        Returns:
            True if the dependency was already known and needs no further processing
        """
        known = scanned_deps.get(dependency)
        if known is None:
            known = self.find_cached(dependency)
            if known is not None:
                scanned_deps[known] = known
        if known is None:
            scanned_deps[dependency] = dependency
            return False

        if dependency not in result:
            result.append(known.as_reference(dependency.scope))
            return True

        existing = result[result.index(dependency)]
        if dependency.scope.is_more_relevant_than(existing.scope):
            existing.scope = dependency.scope
        return True
