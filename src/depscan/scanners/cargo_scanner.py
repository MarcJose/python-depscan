# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Scanner for Rust/Cargo dependencies.

This module implements the scanner for Cargo.toml files in Rust projects,
extracting dependencies and their versions for further analysis.
"""

import re
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

from depscan.config import Config
from depscan.exceptions import ParseError
from depscan.models.dependency import Dependency, ProjectType, Scope
from depscan.scanners.base_scanner import BaseScanner
from depscan.services.cargo_config import CRATES_IO_URL, CargoConfig, normalize_index
from depscan.services.cargo_features import Crate, read_manifest
from depscan.services.clone_service import CloneService
from depscan.services.license_service import LicenseService
from depscan.services.lock_files import CargoLock, LockFile, find_cargo_lock
from depscan.utils.data import Table, as_table, as_text, parse_toml, read_text
from depscan.utils.logger import Logger
from depscan.utils.paths import is_accessible, is_relative
from depscan.utils.urls import strip_credentials


class DependencySource(NamedTuple):
    """Version of a dependency and its repository, if it is not published on crates.io"""

    version: str
    repository: str | None = None


def _to_table(spec: object) -> Table:
    """Convert the short form of a dependency (foo = "1.0") to a table"""
    return {"version": spec} if isinstance(spec, str) else as_table(spec)


def _find_replaced(manifest: Table) -> set[str]:
    """Get the names of the crates that a manifest replaces with others"""
    result: set[str] = set()
    for table in as_table(manifest.get("patch")).values():
        for name, spec in as_table(table).items():
            result.add(as_text(_to_table(spec).get("package"), name))
    # Package IDs such as "name:1.0.0", "name@1.0.0" or "https://example.com/index#name@1.0.0"
    for reference in as_table(manifest.get("replace")):
        result.add(re.split(r"[:@]", reference.rpartition("#")[2])[0])
    return result


def _replace_path(spec: Table, repository: str) -> Table:
    """
    Convert the path of a crate in a repository, where Cargo searches it by its name

    Args:
        spec: Specification with a path
        repository: Version of a crate from the same repository

    Returns:
        Specification with the same repository and revision
    """
    url, _, fragment = repository.removeprefix("git:").partition("#")
    key, separator, revision = fragment.partition("=")
    if fragment and not separator:  # Hash from a lock file
        url, key, revision = url.partition("?")[0], "rev", fragment
    others = ("path", "git", "branch", "tag", "rev")
    result: Table = {name: value for name, value in spec.items() if name not in others}
    result["git"] = url
    if revision:
        result[key] = revision
    return result


def _get_index(spec: Table, config: CargoConfig | None = None) -> str:
    """Get the URL of the registry of a dependency, empty if it is not known"""
    url = CRATES_IO_URL
    if "registry-index" in spec:
        url = as_text(spec["registry-index"])
    elif "registry" in spec:
        url = config.get_index(as_text(spec["registry"])) if config else ""
    return config.resolve(url) if config else normalize_index(url)


class CargoScanner(BaseScanner):
    """Scanner for Rust/Cargo project dependencies"""

    def __init__(
        self,
        license_service: LicenseService,
        clone_service: CloneService,
        config: Config | None = None,
        logger: Logger | None = None,
    ) -> None:
        self.license_service = license_service
        self.clone_service = clone_service
        self.config = config
        self.logger = logger or Logger()

    def can_handle(self, file_path: Path) -> bool:
        """
        Determine if this scanner can handle the given file

        Args:
            file_path: Path to the project file

        Returns:
            True if this scanner can handle the file, False otherwise
        """
        return file_path.name == "Cargo.toml"

    def find_lock_file(self, file_path: Path) -> LockFile | None:
        """Find the lock file that belongs to a project file"""
        lock = find_cargo_lock(file_path)
        if isinstance(lock, CargoLock):
            try:
                # The lock file contains the original registry if another one replaces it
                lock.resolve_index = self._read_config(file_path).resolve
            except (ValueError, OSError) as e:
                raise ParseError(f"Could not read the configuration of {file_path}: {e}") from e
        return lock

    def read_crate(self, file_path: Path) -> Crate:
        """
        Read the features and dependencies of a crate of the project

        Args:
            file_path: Path to the Cargo.toml file

        Returns:
            Features and dependencies
        """
        data = parse_toml(read_text(file_path))
        workspace_deps = self._find_workspace_dependencies(file_path, data)
        return read_manifest(data, workspace_deps, file_path.resolve())

    def find_uncertain(self, file_path: Path) -> Callable[[str], bool]:
        """Check the registries, which Cargo selects separately for each dependency"""
        try:
            data = parse_toml(read_text(file_path))
            tables = [data, *map(as_table, as_table(data.get("target")).values())]
            sections = [self._find_workspace_dependencies(file_path, data)]
            for table in tables:
                for key in ("dependencies", "build-dependencies", "dev-dependencies"):
                    sections.append(as_table(table.get(key)))
            # Cargo only uses these sections of the workspace, not those of its members
            manifests = (data, self._find_workspace(file_path, data))
            replaced = {name for manifest in manifests for name in _find_replaced(manifest)}
            config = self._read_config(file_path)
        except (ValueError, OSError) as e:
            raise ParseError(f"Could not read {file_path}: {e}") from e

        # The URL is empty if it is not known
        urls: dict[str, set[str]] = {}
        for section in sections:
            for name, value in section.items():
                if not isinstance(value, (str, dict)):
                    continue  # Reported as unreadable
                spec = _to_table(value)
                if spec.get("workspace") is not True:
                    url = _get_index(spec, config)
                    urls.setdefault(as_text(spec.get("package"), name), set()).add(url)
        settings = self._get_settings()
        has_other = not all(
            url and settings.is_known(ProjectType.CARGO, url)
            for found in urls.values()
            for url in found
        )

        crates_io = config.resolve(CRATES_IO_URL)

        def is_uncertain(name: str) -> bool:
            if name in replaced:
                return True
            # The registry to which a crate is assigned can also be replaced
            is_assigned = all(
                server
                and settings.is_searched(
                    ProjectType.CARGO, name, [config.resolve(f"sparse+{server.url}")]
                )
                for server in settings.find_servers(ProjectType.CARGO, name)
            )
            if name not in urls:  # Required by other crates, normally from the same registry
                is_searched = settings.is_searched(ProjectType.CARGO, name, [crates_io])
                return config.is_open or (not is_assigned and (has_other or not is_searched))
            return not all(
                settings.is_searched(ProjectType.CARGO, name, [url]) if url else is_assigned
                for url in urls[name]
            )

        return is_uncertain

    def _read_config(self, file_path: Path) -> CargoConfig:
        """Read the configuration of Cargo in the project"""
        follow_symlinks = bool(self.config and self.config.follow_symlinks)
        return CargoConfig(file_path, self.root, follow_symlinks)

    def scan(
        self,
        file_path: Path,
        scanned_deps: dict[Dependency, Dependency] | None = None,
        lock: LockFile | None = None,
        published: bool = False,
    ) -> list[Dependency]:
        """
        Scan a Cargo.toml file for dependencies

        Args:
            file_path: Path to the Cargo.toml file
            scanned_deps: Dependencies already scanned, used to reuse their metadata
            lock: Lock file with the exact versions of the project
            published: Whether the file belongs to a published package

        Returns:
            List of dependencies found in the project file
        """
        try:
            cargo_data = parse_toml(read_text(file_path))
            self.logger.debug(f"Scanning Cargo.toml at {file_path}")
            # Published manifests are complete
            workspace_deps = (
                {} if published else self._find_workspace_dependencies(file_path, cargo_data)
            )
            result = self._create(
                cargo_data,
                workspace_deps,
                {} if scanned_deps is None else scanned_deps,
                lock,
                None if published else file_path,
            )
        except Exception as e:
            raise ParseError(f"Could not read {file_path}: {e}") from e

        self.logger.info(f"Found {len(result)} Cargo dependencies in {file_path}")
        return result

    def scan_package(
        self, dependency: Dependency, scanned_deps: dict[Dependency, Dependency]
    ) -> list[Dependency] | None:
        """
        Get the direct dependencies of a crate from a repository

        Args:
            dependency: Crate from a repository
            scanned_deps: Dependencies already scanned, used to reuse their metadata

        Returns:
            Dependencies or None if the crate is not available
        """
        package = self.license_service.git_service.get_package(
            dependency.name, dependency.version, ProjectType.CARGO
        )
        if package is None:
            return None
        workspace_deps = as_table(as_table(package.manifest.get("workspace")).get("dependencies"))
        return self._create(
            package.manifest, workspace_deps, scanned_deps, repository=dependency.version
        )

    def _create(
        self,
        cargo_data: Table,
        workspace_deps: Table,
        scanned_deps: dict[Dependency, Dependency],
        lock: LockFile | None = None,
        file_path: Path | None = None,
        repository: str = "",
    ) -> list[Dependency]:
        """
        Create the dependencies of a manifest

        Args:
            cargo_data: Content of Cargo.toml
            workspace_deps: Dependencies that can be inherited
            scanned_deps: Dependencies already scanned
            lock: Lock file of the project
            file_path: Path of the file if it belongs to the project
            repository: Version of the crate if it is from a repository

        Returns:
            List of dependencies
        """
        published = file_path is None
        skip_dev = published or bool(self.config and self.config.skip_dev_dependencies)
        result: list[Dependency] = []

        # Collect all dependency sections, including target-specific ones
        section_scopes = {
            "dependencies": Scope.RUNTIME,
            "build-dependencies": Scope.BUILD,
            "dev-dependencies": Scope.DEV,
        }
        tables = {"": cargo_data}
        for target_spec, target_data in as_table(cargo_data.get("target")).items():
            tables[f"target.{target_spec}."] = as_table(target_data)

        dep_sections: list[tuple[str, Scope, Table]] = []
        for prefix, table in tables.items():
            for section, scope in section_scopes.items():
                if section in table and not (skip_dev and scope is Scope.DEV):
                    dep_sections.append((prefix + section, scope, as_table(table[section])))

        # Process all collected dependency sections
        for section_name, scope, deps in dep_sections:
            self.logger.debug(f"Processing {section_name} section with {len(deps)} entries")

            # Process each dependency in this section
            for dep_name, dep_spec in deps.items():
                try:
                    spec = _to_table(dep_spec)
                    if spec.get("workspace") is True:
                        spec = {**_to_table(workspace_deps.get(dep_name)), **spec}
                    if repository and "path" in spec:
                        spec = _replace_path(spec, repository)

                    dep_info = self._parse_dependency_spec(dep_name, spec)
                    version = dep_info.version

                    # Renamed dependencies: foo = { package = "real-name", ... }
                    dep_name = as_text(spec.get("package"), dep_name)
                    if published and not self._is_searched(dep_name, spec):
                        # Another crate on crates.io can have the same name
                        self.logger.warning(f"{dep_name} is from a registry that is not known")
                        result.append(self._unreadable(dep_name, ProjectType.CARGO, scope))
                        continue
                    if file_path is not None and self.workspace.is_local_crate(
                        file_path, dep_name, version
                    ):
                        self.logger.info(f"Skipping crate of the project: {dep_name}")
                        continue
                    if lock:
                        version = lock.direct(dep_name, version) or version

                    # Create dependency object
                    dependency = Dependency(
                        name=dep_name,
                        version=version,
                        project_type=ProjectType.CARGO,
                        scope=(
                            Scope.OPTIONAL
                            if scope is Scope.RUNTIME and spec.get("optional") is True
                            else scope
                        ),
                    )

                    # Reuse metadata if already scanned
                    if self._reuse_scanned(dependency, scanned_deps, result):
                        self.logger.debug(
                            f"Reusing already scanned dependency: {dep_name}@{version}"
                        )
                        continue

                    # Set repository URL if available in dep_info
                    dependency.repository_url = dep_info.repository

                    # Fetch license information
                    licenses = self.license_service.get_licenses_cargo(dep_name, version)
                    dependency.licenses = licenses

                    # Add to results
                    result.append(dependency)
                    self.logger.debug(f"Added dependency: {dep_name}@{version}")

                except Exception as e:
                    self.logger.error(f"Error processing Cargo dependency {dep_name}: {e!s}")
                    result.append(self._unreadable(dep_name, ProjectType.CARGO, scope))

        return result

    def _is_searched(self, name: str, spec: Table) -> bool:
        """Check whether a dependency of a published crate is looked up in its registry"""
        if "registry" in spec and spec["registry"] != "crates-io":  # Only in repositories
            return None not in self._get_settings().find_servers(ProjectType.CARGO, name)
        if "registry-index" not in spec:
            return True
        url = _get_index(spec)
        return self._get_settings().is_searched(ProjectType.CARGO, name, [url]) is True

    def _find_workspace_dependencies(self, file_path: Path, cargo_data: Table) -> Table:
        """Get the dependencies that members of a workspace can inherit"""
        workspace = self._find_workspace(file_path, cargo_data).get("workspace")
        return as_table(as_table(workspace).get("dependencies"))

    def _find_workspace(self, file_path: Path, cargo_data: Table) -> Table:
        """
        Find the manifest of the workspace a crate belongs to

        Args:
            file_path: Path to the Cargo.toml file
            cargo_data: Content of the Cargo.toml file

        Returns:
            Content of the manifest, empty if there is no workspace
        """
        if "workspace" in cargo_data:
            return cargo_data

        root = None if self.config and self.config.follow_symlinks else self.root
        directory = file_path.resolve().parent
        explicit = as_text(as_table(cargo_data.get("package")).get("workspace"))
        if not is_relative(explicit):
            self.logger.warning(f"Ignoring absolute path to the workspace of {file_path}")
            return {}
        candidates = [directory / explicit] if explicit else list(directory.parents)
        for candidate in candidates:
            manifest = candidate / "Cargo.toml"
            if manifest.is_file() and is_accessible(manifest, file_path, root):
                try:
                    data = parse_toml(read_text(manifest))
                except (OSError, ValueError) as e:
                    self.logger.warning(f"Could not read {manifest}: {e}")
                    continue
                if "workspace" in data:
                    return data
        return {}

    def _parse_dependency_spec(self, dep_name: str, spec: Table) -> DependencySource:
        """
        Determine the version of a dependency from Cargo.toml

        Args:
            dep_name: Name of the dependency
            spec: Specification of the dependency

        Returns:
            Version requirement, "path:<path>", "git:<url>" or "unknown", with the repository
        """
        # Cargo uses the version only if the crate is published. Published manifests have no paths
        if "path" in spec:
            return DependencySource("path:" + as_text(spec["path"]))
        if "git" in spec:
            git_url = strip_credentials(as_text(spec["git"]))
            for key in ("branch", "tag", "rev"):
                if key in spec:
                    return DependencySource(f"git:{git_url}#{key}={as_text(spec[key])}", git_url)
            return DependencySource(f"git:{git_url}", git_url)

        if "version" in spec:
            return DependencySource(as_text(spec["version"]))

        self.logger.warning(f"No version found for {dep_name}")
        return DependencySource("unknown")
