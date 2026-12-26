# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Scanner for NPM/JavaScript dependencies.

This module implements the scanner for package.json files in NPM/JavaScript projects,
extracting dependencies and their versions for further analysis.
"""

from collections.abc import Callable
from pathlib import Path

import requests

from depscan.config import Config
from depscan.exceptions import ParseError
from depscan.models.dependency import Dependency, License, LicenseSource, ProjectType, Scope
from depscan.scanners.base_scanner import BaseScanner
from depscan.services.clone_service import CloneService
from depscan.services.js_lock_files import find_npm_lock
from depscan.services.license_service import LicenseService
from depscan.services.lock_files import LockFile
from depscan.utils.data import Table, as_table, as_text, parse_json, read_text
from depscan.utils.http_client import HttpClient
from depscan.utils.logger import Logger
from depscan.utils.npm_config import find_npm_registries
from depscan.utils.urls import strip_credentials

SECTION_SCOPES = {
    "dependencies": Scope.RUNTIME,
    "optionalDependencies": Scope.OPTIONAL,
    "peerDependencies": Scope.PROVIDED,
    "devDependencies": Scope.DEV,
}


class NPMScanner(BaseScanner):
    """Scanner for NPM/React project dependencies"""

    def __init__(
        self,
        license_service: LicenseService,
        clone_service: CloneService,
        config: Config | None = None,
        logger: Logger | None = None,
        http: HttpClient | None = None,
    ) -> None:
        self.license_service = license_service
        self.clone_service = clone_service
        self.config = config
        self.logger = logger or Logger()
        self.http = http or HttpClient(logger=self.logger)

    def can_handle(self, file_path: Path) -> bool:
        return file_path.name == "package.json"

    def find_lock_file(self, file_path: Path) -> LockFile | None:
        """Find the lock file that belongs to a project file"""
        return find_npm_lock(file_path)

    def find_uncertain(self, file_path: Path) -> Callable[[str], bool]:
        """Check the registries configured for npm and Yarn, which can be limited to scopes"""
        root = None if self.config and self.config.follow_symlinks else self.root
        settings = self.license_service.npm_index.settings
        scopes: set[str] = set()
        for scope, url in find_npm_registries(file_path, root):
            if not settings.is_npm_queried(f"{scope}/x" if scope else "x", url):
                scopes.add(scope)

        def is_uncertain(name: str) -> bool:
            scope = name.partition("/")[0] if name.startswith("@") else ""
            return scope in scopes or "" in scopes

        return is_uncertain

    def scan(
        self,
        file_path: Path,
        scanned_deps: dict[Dependency, Dependency] | None = None,
        lock: LockFile | None = None,
        published: bool = False,
    ) -> list[Dependency]:
        """
        Scan a package.json file for dependencies

        Args:
            file_path: Path to the package.json file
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
            package_data = parse_json(read_text(file_path))
            sections = {name: as_table(package_data.get(name)) for name in SECTION_SCOPES}

            # Optional dependencies take precedence over regular ones with the same name
            for name in sections["optionalDependencies"]:
                sections["dependencies"].pop(name, None)
            peer_meta = as_table(package_data.get("peerDependenciesMeta"))

            for section_name, deps in sections.items():
                # Skip dev dependencies if configured to do so
                if section_name == "devDependencies" and skip_dev:
                    continue

                for dep_name, value in deps.items():
                    version = "unknown"
                    try:
                        version = as_text(value)
                        locked = lock.direct(dep_name, version) if lock else None
                        if not published and self.workspace.is_npm_member(
                            file_path, dep_name, version, locked
                        ):
                            self.logger.info(f"Skipping package of the project: {dep_name}")
                            continue
                        clean_version = locked or self._resolve_version(dep_name, version)

                        scope = SECTION_SCOPES[section_name]
                        if scope is Scope.PROVIDED and as_table(peer_meta.get(dep_name)).get(
                            "optional"
                        ):
                            scope = Scope.OPTIONAL

                        # Create dependency object
                        dependency = Dependency(
                            name=dep_name,
                            version=clean_version,
                            project_type=ProjectType.NPM,
                            scope=scope,
                        )

                        # Reuse metadata if already scanned
                        if self._reuse_scanned(dependency, scanned_deps, result):
                            continue

                        # Fetch package metadata from NPM registry
                        try:
                            repo_url = self.get_repository_url(dep_name, clean_version)
                            if repo_url:
                                dependency.repository_url = repo_url
                        except Exception as e:
                            self.logger.error(
                                f"Error fetching repository URL for {dep_name}@{clean_version}: {e}"
                            )

                        # Fetch license information
                        try:
                            licenses = self.license_service.get_licenses_npm(
                                dep_name, clean_version
                            )
                            dependency.licenses = licenses
                        except Exception as e:
                            self.logger.error(
                                f"Error fetching license for {dep_name}@{clean_version}: {e}"
                            )
                            dependency.licenses = [
                                License(name="Error fetching", source=LicenseSource.UNKNOWN)
                            ]

                        # Add to results
                        result.append(dependency)
                    except Exception as e:
                        self.logger.error(f"Error processing dependency {dep_name}@{version}: {e}")
                        result.append(
                            self._unreadable(
                                dep_name, ProjectType.NPM, SECTION_SCOPES[section_name]
                            )
                        )

        except Exception as e:
            raise ParseError(f"Could not read {file_path}: {e}") from e

        return result

    def _resolve_version(self, name: str, version: str) -> str:
        """Get the version npm would install, or the unchanged specifier if it is not known"""
        target, resolved = self.license_service.resolve_npm(name, version)
        if resolved is None:
            return strip_credentials(version)
        return f"npm:{target}@{resolved}" if version.startswith("npm:") else resolved

    def get_repository_url(self, package_name: str, version: str) -> str | None:
        """
        Get repository URL for an NPM package

        Args:
            package_name: Name of the NPM package
            version: Version of the package

        Returns:
            Repository URL or None if not found
        """
        package_name, resolved = self.license_service.resolve_npm(package_name, version)
        if resolved is None:
            # Not from the registry, where an unrelated package can have the same name
            return version if "://" in version else None

        npm_index = self.license_service.npm_index
        try:
            # Try with latest version if specific version fails
            for candidate in (resolved, "latest"):
                manifest = npm_index.get_manifest(package_name, candidate)
                url = self._extract_repository_url(manifest) if manifest is not None else None
                if url:
                    return url

        except (requests.RequestException, ValueError) as e:
            self.logger.warning(f"Error fetching repository URL of {package_name}: {e}")

        return None

    @staticmethod
    def _extract_repository_url(data: Table) -> str | None:
        """Get the repository URL from package metadata, or the homepage if there is none"""
        repository = data.get("repository")
        if isinstance(repository, dict):
            repository = as_table(repository).get("url")
        for url in (repository, data.get("homepage")):
            if isinstance(url, str) and url:
                return url
        return None
