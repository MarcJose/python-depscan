# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Scanner for PHP dependencies.

This module implements the scanner for composer.json, whose packages are from Packagist.
"""

from pathlib import Path

from depscan.config import Config
from depscan.exceptions import ParseError
from depscan.models.dependency import Dependency, ProjectType, Scope
from depscan.scanners.registry_scanner import DirectRequirement, RegistryScanner
from depscan.services.composer_lock import ComposerLock, find_composer_lock
from depscan.services.composer_registry import ComposerRegistry, get_branch, is_platform_package
from depscan.services.license_service import LicenseService
from depscan.services.lock_files import LockFile
from depscan.utils.data import Table, as_list, as_table, as_text, parse_json, read_text
from depscan.utils.logger import Logger


class ComposerScanner(RegistryScanner):
    """Scanner for PHP project dependencies"""

    def __init__(
        self,
        registry: ComposerRegistry,
        license_service: LicenseService,
        config: Config | None = None,
        logger: Logger | None = None,
    ) -> None:
        super().__init__(ProjectType.COMPOSER, registry, license_service, config, logger)

    def can_handle(self, file_path: Path) -> bool:
        """Determine if this scanner can handle the given file"""
        return file_path.name == "composer.json"

    def find_lock_file(self, file_path: Path) -> LockFile | None:
        """Find the lock file that belongs to a project file"""
        return find_composer_lock(file_path)

    @staticmethod
    def _read(file_path: Path) -> Table:
        """Read a composer.json"""
        try:
            return parse_json(read_text(file_path))
        except (ValueError, OSError, RecursionError) as e:
            raise ParseError(f"Could not read {file_path}: {e}") from e

    @staticmethod
    def _read_requirements(data: Table) -> list[DirectRequirement]:
        """Get the requirements of a project without PHP and its extensions"""
        stability = as_text(data.get("minimum-stability"), "stable").lower()
        result: list[DirectRequirement] = []
        for section, scope in (("require", Scope.RUNTIME), ("require-dev", Scope.DEV)):
            for name, value in as_table(data.get(section)).items():
                constraint = as_text(value).strip()
                if is_platform_package(name):
                    continue
                if stability != "stable" and "@" not in constraint and not get_branch(constraint):
                    constraint = f"{constraint}@{stability}"
                result.append(DirectRequirement(name.lower(), constraint, scope))
        return result

    def managed_versions(self, file_path: Path) -> dict[str, str]:
        """Get the versions of direct packages, since only one of each can be installed"""
        versions: dict[str, str] = {}
        for item in self._read_requirements(self._read(file_path)):
            version = self._resolve(item)
            if version:
                versions[item.name] = version
        return versions

    def uses_other_registry(self, file_path: Path) -> bool:
        """Check whether packages can come from a repository that is not searched"""
        repositories = self._read(file_path).get("repositories")
        named = as_table(repositories) if isinstance(repositories, dict) else {}
        values = [*named.values(), *(as_list(repositories) if not named else [])]
        for value in values:
            if value is False:
                continue  # Packagist is disabled, so there are others
            repository = as_table(value)
            if list(repository.values()) == [False]:
                continue
            is_known = self._is_known_registry(self.project_type, as_text(repository.get("url")))
            if repository.get("type") != "composer" or not is_known:
                return True
        return False

    def scan(
        self,
        file_path: Path,
        scanned_deps: dict[Dependency, Dependency] | None = None,
        lock: LockFile | None = None,
        published: bool = False,
    ) -> list[Dependency]:
        """
        Scan a composer.json for dependencies

        Args:
            file_path: Path to the project file
            scanned_deps: Dependencies already scanned, used to reuse their metadata
            lock: Lock file with the exact versions of the project
            published: Not used, because packages are read from Packagist

        Returns:
            List of dependencies found in the project file
        """
        self.logger.debug(f"Scanning composer.json at {file_path}")
        requirements: list[DirectRequirement] = []
        for item in self._read_requirements(self._read(file_path)):
            if item.scope is Scope.DEV and self.config and self.config.skip_dev_dependencies:
                continue
            found = lock.find(item.name) if isinstance(lock, ComposerLock) else []
            requirements.extend(
                item._replace(name=name, version=version) for name, version in found
            )
            if not found:
                requirements.append(item)
        result = self._create(requirements, scanned_deps)
        self.logger.info(f"Found {len(result)} Composer dependencies in {file_path}")
        return result
