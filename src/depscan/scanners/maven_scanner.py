# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Scanner for Java/Maven dependencies.

This module implements the scanner for pom.xml files in Maven projects,
extracting dependencies and their versions for further analysis.
"""

import xml.etree.ElementTree as ET
from pathlib import Path

from depscan.config import Config
from depscan.exceptions import ParseError
from depscan.models.dependency import Dependency, ProjectType, Scope
from depscan.scanners.base_scanner import BaseScanner
from depscan.services.clone_service import CloneService
from depscan.services.license_service import LicenseService
from depscan.services.lock_files import LockFile
from depscan.services.pom_service import PomDependency, PomService
from depscan.utils.logger import Logger


def _dependency_scope(dependency: PomDependency) -> Scope:
    """Map the Maven scope of a dependency to a scope"""
    if dependency.scope == "test":
        return Scope.DEV
    if dependency.scope in ("provided", "system"):
        return Scope.PROVIDED
    return Scope.OPTIONAL if dependency.optional else Scope.RUNTIME


class MavenScanner(BaseScanner):
    """Scanner for Maven project dependencies"""

    def __init__(
        self,
        license_service: LicenseService,
        clone_service: CloneService,
        config: Config | None = None,
        logger: Logger | None = None,
        project_type: ProjectType = ProjectType.MAVEN,
        pom_service: PomService | None = None,
    ) -> None:
        self.license_service = license_service
        self.clone_service = clone_service
        self.config = config
        self.logger = logger or Logger()
        self.project_type = project_type
        self.pom_service = pom_service or PomService(self.logger)

    def can_handle(self, file_path: Path) -> bool:
        """
        Determine if this scanner can handle the given file

        Args:
            file_path: Path to the project file

        Returns:
            True if this scanner can handle the file, False otherwise
        """
        return file_path.name == "pom.xml"

    def managed_versions(self, file_path: Path) -> dict[str, str]:
        """
        Get versions from dependencyManagement, which also apply to transitive dependencies

        Args:
            file_path: Path to the pom.xml file

        Returns:
            Dictionary of dependency names to versions
        """
        try:
            pom = self.pom_service.load(file_path)
        except (ET.ParseError, OSError, ValueError, RecursionError) as e:
            raise ParseError(f"Could not read {file_path}: {e}") from e

        return {
            f"{group_id}:{artifact_id}": managed.version
            for (group_id, artifact_id, packaging, classifier), managed in pom.managed.items()
            if packaging == "jar" and not classifier
            if managed.version and "${" not in managed.version
        }

    def uses_other_registry(self, file_path: Path) -> bool:
        """Check whether the project uses repositories that are not queried"""
        try:
            repositories = self.pom_service.load(file_path, all_profiles=True).repositories
        except (ET.ParseError, OSError, ValueError, RecursionError) as e:
            raise ParseError(f"Could not read {file_path}: {e}") from e
        settings = self.pom_service.settings
        return not all(settings.is_maven_queried(url) for url in repositories)

    def _is_module(self, file_path: Path, group_id: str, artifact_id: str, version: str) -> bool:
        """Check whether a dependency is a module of the same build"""
        module = self.workspace.find_maven_module(file_path, group_id, artifact_id)
        return module is not None and self.pom_service.load(module).version == version

    def scan(
        self,
        file_path: Path,
        scanned_deps: dict[Dependency, Dependency] | None = None,
        lock: LockFile | None = None,
        published: bool = False,
    ) -> list[Dependency]:
        """
        Scan a Maven POM file for dependencies

        Args:
            file_path: Path to the pom.xml file
            scanned_deps: Dependencies already scanned, used to reuse their metadata
            lock: Lock file with the exact versions of the project
            published: Whether the file belongs to a published package

        Returns:
            List of dependencies found in the project file
        """
        if scanned_deps is None:
            scanned_deps = {}

        skip_dev = published or bool(self.config and self.config.skip_dev_dependencies)

        result: list[Dependency] = []

        try:
            self.logger.debug(f"Scanning Maven POM at {file_path}")
            declared = self.pom_service.load(
                file_path, all_profiles=not published, published=published
            ).dependencies
            self.logger.info(f"Found {len(declared)} Maven dependencies in {file_path}")

            for pom_dependency in declared:
                if not pom_dependency.group_id or not pom_dependency.artifact_id:
                    self.logger.warning(
                        f"Dependency with missing groupId or artifactId in {file_path}"
                    )
                group_id = pom_dependency.group_id or "unknown"
                artifact_id = pom_dependency.artifact_id or "unknown"

                dep_name = f"{group_id}:{artifact_id}"
                scope = _dependency_scope(pom_dependency)
                if skip_dev and scope is Scope.DEV:
                    self.logger.debug(f"Skipping dev dependency: {dep_name}")
                    continue

                version = pom_dependency.version
                if not version or "${" in version:
                    self.logger.warning(f"No version found for {dep_name} in {file_path}")
                    version = "unknown"

                if not published and self._is_module(file_path, group_id, artifact_id, version):
                    self.logger.info(f"Skipping module of the project: {dep_name}")
                    continue

                dependency = Dependency(
                    name=dep_name, version=version, project_type=self.project_type, scope=scope
                )

                # Reuse metadata if already scanned
                if self._reuse_scanned(dependency, scanned_deps, result):
                    self.logger.debug(f"Reusing already scanned dependency: {dep_name}@{version}")
                    continue

                dependency.repository_url = self.license_service.get_repository_maven(
                    group_id, artifact_id, version
                )
                dependency.licenses = self.license_service.get_licenses_maven(
                    group_id, artifact_id, version
                )
                result.append(dependency)
                self.logger.debug(f"Added dependency: {dep_name}@{version}")

        except Exception as e:
            raise ParseError(f"Could not read {file_path}: {e}") from e

        return result
