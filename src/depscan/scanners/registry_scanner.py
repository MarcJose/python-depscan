# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Base class for scanners of ecosystems whose registry contains the dependencies of packages."""

from collections.abc import Sequence
from typing import NamedTuple

import requests

from depscan.config import Config
from depscan.models.dependency import Dependency, ProjectType, Scope
from depscan.scanners.base_scanner import BaseScanner
from depscan.services.license_service import LicenseService
from depscan.services.registry import Registry
from depscan.utils.logger import Logger


class DirectRequirement(NamedTuple):
    """Requirement of a project"""

    name: str
    requirement: str | None  # None if it is unknown
    scope: Scope = Scope.RUNTIME
    version: str | None = None  # Exact version, for example from a lock file


class RegistryScanner(BaseScanner):
    """Base class for scanners that do not have to download packages"""

    def __init__(
        self,
        project_type: ProjectType,
        registry: Registry,
        license_service: LicenseService,
        config: Config | None = None,
        logger: Logger | None = None,
    ) -> None:
        self.project_type = project_type
        self.registry = registry
        self.license_service = license_service
        self.config = config
        self.logger = logger or Logger()

    def scan_package(
        self, dependency: Dependency, scanned_deps: dict[Dependency, Dependency]
    ) -> list[Dependency] | None:
        """
        Get the direct dependencies of a published package

        Args:
            dependency: Package from the registry
            scanned_deps: Dependencies already scanned, used to reuse their metadata

        Returns:
            Dependencies or None if the package is not available
        """
        if self.license_service.resolve_package(dependency) is None:
            return None
        requirements = self.registry.get_requirements(dependency.name, dependency.version)
        if requirements is None:
            return None
        return self._create([DirectRequirement(*item) for item in requirements], scanned_deps)

    def _create(
        self,
        requirements: Sequence[DirectRequirement],
        scanned_deps: dict[Dependency, Dependency] | None,
    ) -> list[Dependency]:
        """Create dependencies with exact versions and licenses"""
        scanned_deps = {} if scanned_deps is None else scanned_deps
        result: list[Dependency] = []
        for item in requirements:
            version = item.version or self._resolve(item)
            if version is None:
                unknown = self._unreadable(item.name or "unknown", self.project_type, item.scope)
                if unknown not in result:
                    result.append(unknown)
                continue
            name = self.license_service.get_registry_name(self.project_type, item.name, version)
            dependency = Dependency(name, version, self.project_type, scope=item.scope)
            if self._reuse_scanned(dependency, scanned_deps, result):
                continue
            self.license_service.add_registry_metadata(dependency)
            result.append(dependency)
        return result

    def _resolve(self, item: DirectRequirement) -> str | None:
        """Find the version for a requirement"""
        if item.requirement is None:
            self.logger.warning(f"The version of {item.name} is not known")
            return None
        try:
            version = self.registry.resolve(item.name, item.requirement)
        except (ValueError, requests.RequestException) as e:
            self.logger.error(f"Could not find versions of {item.name}: {e}")
            return None
        if version is None:
            self.logger.warning(f"No version of {item.name} matches {item.requirement}")
        return version
