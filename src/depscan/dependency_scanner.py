# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Scanning of projects.

This module finds project files, expands their dependencies with the scanners and services, and
exports the result.
"""

import os
import sqlite3
from collections import deque
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import NamedTuple

import requests

from depscan.config import DEFAULT_DEPTH, MAX_LOCKED_DEPTH, Config
from depscan.exceptions import ParseError
from depscan.models.dependency import Dependency, LicenseSource, ProjectType, Scope
from depscan.scanners.base_scanner import BaseScanner
from depscan.scanners.cargo_scanner import CargoScanner
from depscan.scanners.composer_scanner import ComposerScanner
from depscan.scanners.dotnet_scanner import DotnetScanner
from depscan.scanners.gradle_scanner import GradleScanner
from depscan.scanners.maven_scanner import MavenScanner
from depscan.scanners.npm_scanner import NPMScanner
from depscan.scanners.python_scanner import PythonScanner
from depscan.scanners.registry_scanner import RegistryScanner
from depscan.services.cargo_features import CargoGraph, Crate, read_index_entry, read_manifest
from depscan.services.clone_service import CloneService
from depscan.services.compliance_service import expand
from depscan.services.composer_registry import ComposerRegistry
from depscan.services.crates_index import CratesIndex
from depscan.services.database_service import DatabaseService
from depscan.services.export_service import WRITERS, write_license_texts
from depscan.services.git_service import GitService
from depscan.services.license_service import LicenseService
from depscan.services.local_packages import LocalPackages, is_local
from depscan.services.lock_files import CargoLock, LockFile
from depscan.services.npm_index import NpmIndex, split_alias
from depscan.services.nuget_registry import NuGetRegistry
from depscan.services.pom_service import PomService
from depscan.services.pypi_service import PyPIService
from depscan.services.report_graph import Report
from depscan.services.vulnerability_service import VulnerabilityService
from depscan.services.workspace import Workspace
from depscan.utils.data import MAX_FILE_SIZE, Table, as_table, as_text, parse_json, read_text
from depscan.utils.gradle_version import is_higher
from depscan.utils.http_client import HttpClient
from depscan.utils.logger import Logger
from depscan.utils.paths import is_accessible, matches_pattern

LOCK_FILES = (
    "npm-shrinkwrap.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "Cargo.lock",
    "gradle.lockfile",
    "uv.lock",
    "poetry.lock",
    "pdm.lock",
    "pylock.toml",
    "Pipfile.lock",
    "packages.lock.json",
    "composer.lock",
)
EXCLUDED_DIRS = frozenset({"node_modules", "build", "out", "site-packages", "__pycache__"})


class ProjectContext(NamedTuple):
    """Versions that apply to all dependencies of a project file"""

    lock: LockFile | None
    managed: dict[str, str]
    # Versions that only replace lower ones
    minimum: dict[str, str]


class DependencyScanner:
    """Main class for scanning dependencies in different project types"""

    def __init__(self, config: Config, logger: Logger) -> None:
        """
        Initialize the dependency scanner

        Args:
            config: Configuration for the scanner
            logger: Logger shared by all parts
        """
        self.config = config

        # Ensure output directory exists
        config.output_dir.mkdir(parents=True, exist_ok=True)

        self.logger = logger

        # Initialize services
        registries = config.registries
        http = HttpClient(
            config.timeout,
            rate_limit=config.rate_limit,
            logger=self.logger,
            authorize=registries.get_authorization,
            is_offline=config.cache_only,
        )
        crates_index = CratesIndex(http, registries)
        self.crates_index = crates_index
        self.cargo_graph = CargoGraph(self._read_locked_crate, self._prefetch_crates)
        npm_index = NpmIndex(http, self.logger, registries)
        pom_service = PomService(self.logger, http, registries)
        self.pom_service = pom_service
        pypi_service = PyPIService(http, registries)
        self.nuget_registry = NuGetRegistry(http, registries)
        self.composer_registry = ComposerRegistry(http, registries)
        self.git_service = GitService(http, self.logger, registries)
        self.license_service = LicenseService(
            logger=self.logger,
            crates_index=crates_index,
            pom_service=pom_service,
            http=http,
            detect=config.detect_licenses,
            pypi_service=pypi_service,
            npm_index=npm_index,
            registries={
                ProjectType.NUGET: self.nuget_registry,
                ProjectType.COMPOSER: self.composer_registry,
            },
            git_service=self.git_service,
        )
        self.vulnerability_service = VulnerabilityService(self.license_service, http, self.logger)
        self.clone_service = CloneService(
            config.output_dir / "cloned_deps",
            logger=self.logger,
            crates_index=crates_index,
            http=http,
            npm_index=npm_index,
            pom_service=pom_service,
            git_service=self.git_service,
        )

        # Initialize database service if db_path is provided
        self.db_service = None
        if config.db_path:
            self.logger.info(f"Using database at {config.db_path}")
            db_dir = config.db_path.parent
            db_dir.mkdir(parents=True, exist_ok=True)
            self.db_service = DatabaseService(
                config.db_path,
                logger=self.logger,
                get_variant=registries.get_variant,
                max_age_days=config.cache_days,
            )
            crates_index.cache = self.db_service

        # Initialize scanners
        self.npm_scanner = NPMScanner(
            self.license_service,
            self.clone_service,
            self.config,
            logger=self.logger,
            http=http,
        )
        self.cargo_scanner = CargoScanner(
            self.license_service,
            self.clone_service,
            self.config,
            logger=self.logger,
        )
        self.python_scanner = PythonScanner(
            self.license_service, pypi_service, self.config, logger=self.logger
        )
        self.registry_scanners: dict[ProjectType, RegistryScanner] = {
            ProjectType.NUGET: DotnetScanner(
                self.nuget_registry, self.license_service, self.config, logger=self.logger
            ),
            ProjectType.COMPOSER: ComposerScanner(
                self.composer_registry, self.license_service, self.config, logger=self.logger
            ),
        }
        self.scanners: list[BaseScanner] = [
            self.npm_scanner,
            self.cargo_scanner,
            MavenScanner(
                self.license_service,
                self.clone_service,
                self.config,
                logger=self.logger,
                pom_service=pom_service,
            ),
            GradleScanner(
                self.license_service,
                self.clone_service,
                self.config,
                logger=self.logger,
            ),
            self.python_scanner,
            *self.registry_scanners.values(),
        ]

        # Gradle artifacts are published with a POM instead of a Gradle build file
        self.gradle_pom_scanner = MavenScanner(
            self.license_service,
            self.clone_service,
            self.config,
            logger=self.logger,
            project_type=ProjectType.GRADLE,
            pom_service=pom_service,
        )

        # Keep track of scanned dependencies to avoid fetching their metadata again
        self.scanned_deps: dict[Dependency, Dependency] = {}
        if config.cache_only and self.db_service:
            # Caches of older versions can contain packages that must not be cached
            self.scanned_deps = {
                package: package
                for package in self.db_service.load_packages()
                if not self._is_changeable(package)
            }

        # State of the last scan
        self.failed_files: list[Path] = []
        # Packages whose dependencies are unknown, and those at the maximum depth
        self.incomplete: set[Dependency] = set()
        self.cut_off: set[Dependency] = set()
        # Dependencies left out because of their scope
        self.excluded: set[Dependency] = set()
        # Files and directories left out because of the settings
        self.excluded_paths: list[Path] = []
        # Direct dependencies of each project file, and a function that checks whether a package can
        # come from a registry that is not queried
        self._other_registries: list[
            tuple[list[Dependency], LockFile | None, Callable[[str], bool]]
        ] = []
        self.interrupted = False
        self.project_name = "project"
        self.project_root = Path()

    def scan_project(self, project_path: Path) -> list[Dependency]:
        """
        Scan a project directory for dependencies with proper depth handling

        Args:
            project_path: Path to the project directory

        Returns:
            List of dependencies found in the project
        """
        # Check if project path exists
        if not project_path.exists():
            error_msg = f"Project path does not exist: {project_path}"
            self.logger.error(error_msg)
            raise FileNotFoundError(error_msg)

        if not project_path.is_dir():
            error_msg = f"Project path is not a directory: {project_path}"
            self.logger.error(error_msg)
            raise NotADirectoryError(error_msg)

        self.logger.info(f"Scanning project: {project_path}")

        for scanner in self.scanners:
            scanner.root = project_path.resolve()
        self.project_root = project_path.resolve()
        self.pom_service.root = None if self.config.follow_symlinks else self.project_root
        self.project_name = project_path.resolve().name or "project"
        self.excluded_paths = []
        all_files = self._find_project_files(project_path)
        self.logger.info(f"Found {len(all_files)} project files to scan")
        workspace = Workspace([path for path in all_files if self._is_readable(path)])
        for scanner in self.scanners:
            scanner.workspace = workspace
            scanner.find_cached = self._find_cached

        all_dependencies: list[Dependency] = []
        self.failed_files = []
        self.interrupted = False
        self.incomplete = set()
        self.cut_off = set()

        self.excluded = set()
        self._other_registries = []
        self.cargo_graph = CargoGraph(self._read_locked_crate, self._prefetch_crates)
        self.nuget_registry.frameworks.clear()

        try:
            self._scan_files(all_files, all_dependencies)
        except KeyboardInterrupt:
            self.interrupted = True
            self.logger.warning("Scan interrupted, results are incomplete")

        self._mark_uncertain_licenses(all_dependencies)
        return all_dependencies

    def _find_project_files(self, project_path: Path) -> list[Path]:
        """
        Find all files a scanner can handle, sorted by scanner and path

        Args:
            project_path: Path to the project directory

        Returns:
            List of project files
        """
        output_dir = self.config.output_dir.resolve()
        found: list[tuple[int, Path]] = []
        visited: set[Path] = set()

        for root, dirs, files in os.walk(project_path, followlinks=self.config.follow_symlinks):
            directory = Path(root)
            if self.config.follow_symlinks:
                # Symlinks can form cycles
                if directory.resolve() in visited:
                    dirs.clear()
                    continue
                visited.add(directory.resolve())

            if directory != project_path and self._is_virtual_environment(directory):
                self.logger.info(f"Skipping virtual environment: {directory}")
                dirs.clear()
                continue

            if directory != project_path and self._is_composer_directory(directory):
                self.logger.info(f"Skipping packages installed by Composer: {directory}")
                dirs.clear()
                continue

            included = []
            for name in dirs:
                path = directory / name
                if name in EXCLUDED_DIRS or name.startswith(".") or path.resolve() == output_dir:
                    continue
                if path.is_symlink() and not self.config.follow_symlinks:
                    self.logger.debug(f"Skipping symlinked directory: {path}")
                    continue
                if self._is_excluded(path, project_path):
                    continue
                included.append(name)
            dirs[:] = included

            for name in files:
                for index, scanner in enumerate(self.scanners):
                    if not name.startswith(".") and scanner.can_handle(directory / name):
                        if not self._is_excluded(directory / name, project_path):
                            found.append((index, directory / name))
                        break

        return [path for _, path in sorted(found)]

    def _is_excluded(self, path: Path, project_path: Path) -> bool:
        """Check for a path that the user does not want to search, and remember it"""
        relative = path.relative_to(project_path)
        if not matches_pattern(relative, self.config.exclude):
            return False
        self.excluded_paths.append(relative)
        return True

    @staticmethod
    def _is_composer_directory(directory: Path) -> bool:
        """Check for the packages installed by Composer, which are listed for the project itself"""
        manifest = directory.parent / "composer.json"
        installed = ("autoload.php", "composer/installed.json", "composer/autoload_real.php")
        if not all((directory / name).is_file() for name in installed) or not manifest.is_file():
            return False
        # The files alone could be used to hide any directory from the scan
        try:
            settings = as_table(parse_json(read_text(manifest)).get("config"))
            name = as_text(settings.get("vendor-dir"), "vendor")
        except (ValueError, OSError):
            return False
        return directory.name == name.strip("/")

    @staticmethod
    def _is_virtual_environment(directory: Path) -> bool:
        """Check for a virtual environment, which contains the files of installed packages"""
        if not (directory / "pyvenv.cfg").is_file():
            return False
        # The marker alone could be used to hide a directory from the scan
        interpreters = (directory / "bin" / "python", directory / "Scripts" / "python.exe")
        return any(path.is_file() or path.is_symlink() for path in interpreters)

    def _scan_files(self, files: list[Path], result: list[Dependency]) -> None:
        """
        Scan project files and expand their dependencies up to the maximum depth

        Args:
            files: Project files
            result: List to which the direct dependencies are added
        """
        # Contains dependencies with their depth and the project they belong to
        queue: deque[tuple[Dependency, int, ProjectContext]] = deque()

        # Each dependency is expanded only once, at the shallowest depth it occurs
        queued_deps: set[Dependency] = set()
        dropped: set[Dependency] = set()
        scanned_files: list[tuple[Path, list[Dependency]]] = []
        scans: list[tuple[Path, list[Dependency], ProjectContext, Callable[[str], bool]]] = []

        def enqueue(dependencies: list[Dependency], depth: int, project: ProjectContext) -> None:
            for dep in dependencies:
                if dep in queued_deps:
                    continue
                context = project
                if isinstance(project.lock, CargoLock):
                    # A crate has the dependencies of all lock files, so they can be in another one
                    lock = self.cargo_graph.find_lock(dep.name, dep.version, project.lock)
                    context = project._replace(lock=lock)
                locked = context.lock.children(dep.name, dep.version) if context.lock else None
                max_depth = self.config.max_depth
                if max_depth is None:
                    max_depth = DEFAULT_DEPTH if locked is None else MAX_LOCKED_DEPTH
                if depth >= max_depth:
                    if locked != [] or self.cargo_graph.has_children(dep.name, dep.version):
                        self.cut_off.add(dep)
                    continue
                if len(queue) >= self.config.max_queue_size:
                    self.incomplete.add(dep)
                    dropped.add(dep)
                    continue
                queued_deps.add(dep)
                queue.append((dep, depth, context))

        for file_path in files:
            self.logger.info(f"Scanning file: {file_path}")
            scanner = next(s for s in self.scanners if s.can_handle(file_path))
            try:
                if self._is_foreign_link(file_path):
                    raise ParseError(f"Symlink to a file outside of the project: {file_path}")
                if file_path.stat().st_size > MAX_FILE_SIZE:
                    raise ParseError(f"File is too large: {file_path}")
                context = self._load_context(scanner, file_path)
                if isinstance(context.lock, CargoLock):
                    is_copy = self.cargo_scanner.workspace.is_crate_copy(
                        file_path, context.lock.path
                    )
                    self.cargo_graph.add(
                        context.lock, self.cargo_scanner.read_crate(file_path), is_copy=is_copy
                    )
                dependencies = scanner.scan(file_path, self.scanned_deps, context.lock)
                dependencies = self._filter_scopes(dependencies)
                is_uncertain = scanner.find_uncertain(file_path)
            except Exception as e:  # One broken file must not stop the scan of the others
                self.logger.error(f"Error scanning {file_path}: {e}")
                self.failed_files.append(file_path)
                continue

            self.logger.info(f"Found {len(dependencies)} dependencies in {file_path}")
            scans.append((file_path, dependencies, context, is_uncertain))

        # Other files of the project decide which features of a crate are used
        for file_path, found, context, is_uncertain in scans:
            dependencies = self._remove_unused(file_path, found, context)
            result.extend(dependencies)
            scanned_files.append((file_path, dependencies))
            self._other_registries.append((dependencies, context.lock, is_uncertain))
            if self.db_service:
                for dependency in dependencies:
                    if not self._is_changeable(dependency):
                        self.db_service.store_package(dependency)
            tools = [
                dependency
                for dependency in dependencies
                if dependency.project_type is ProjectType.GRADLE and dependency.scope is Scope.BUILD
            ]
            # Platforms do not apply to the configurations of the build tools
            locked = context.lock.versions() if context.lock else {}
            enqueue(tools, 1, ProjectContext(context.lock, locked, {}))
            enqueue([item for item in dependencies if item not in tools], 1, context)

        self._read_local_packages(scanned_files)

        processed = 0
        while queue:
            dependency, depth, context = queue.popleft()
            self.logger.debug(f"Processing depth {depth}: {dependency.name}@{dependency.version}")

            try:
                self._expand_dependency(dependency, context.lock)
                lock = context.lock
                # Versions from a lock file with a dependency graph are already exact
                if not lock or lock.children(dependency.name, dependency.version) is None:
                    self._apply_managed_versions(dependency, context)
                dependency.dependencies = self._filter_scopes(dependency.dependencies)
            except Exception as e:
                self.incomplete.add(dependency)
                self.logger.error(
                    f"Error processing dependencies for {dependency.name}@{dependency.version}: {e}"
                )
            enqueue(dependency.dependencies, depth + 1, context)

            processed += 1
            if processed % 50 == 0:
                self.logger.info(f"Expanded {processed} dependencies, {len(queue)} remaining")

        # A package can also occur at a lower depth, where it was expanded
        self.cut_off -= queued_deps
        if dropped:
            self.logger.warning(
                f"Queue limit of {self.config.max_queue_size} reached: "
                f"{len(dropped)} dependencies were not expanded"
            )

    def _read_local_packages(self, files: list[tuple[Path, list[Dependency]]]) -> None:
        """Read the licenses of packages in the project that are not scanned themselves"""
        packages = LocalPackages(self.project_root, self.git_service, self.logger).read(files)
        self.license_service.set_local_packages(packages)
        for _, dependencies in files:
            for dependency in filter(is_local, dependencies):
                dependency.licenses = self.license_service.get_local_licenses(dependency)
                # Other packages can also require it
                self.scanned_deps.get(dependency, dependency).licenses = dependency.licenses

    def _remove_unused(
        self, file_path: Path, dependencies: list[Dependency], context: ProjectContext
    ) -> list[Dependency]:
        """Leave out optional dependencies of a copied crate whose features nothing enables"""
        if not isinstance(context.lock, CargoLock) or context.lock.project is None:
            return dependencies
        unused = self.cargo_graph.find_unused(context.lock.get_key(context.lock.project)[0])
        removed = [
            item for item in dependencies if item.scope is Scope.OPTIONAL and item.name in unused
        ]
        if removed:
            names = ", ".join(sorted(item.name for item in removed))
            self.logger.info(f"Not used with the enabled features of {file_path}: {names}")
        return [item for item in dependencies if item not in removed]

    def _filter_scopes(self, dependencies: list[Dependency]) -> list[Dependency]:
        """Leave out dependencies whose scope is not requested"""
        scopes = self.config.include_scopes
        if scopes is None:
            return dependencies
        self.excluded.update(dep for dep in dependencies if dep.scope not in scopes)
        return [dep for dep in dependencies if dep.scope in scopes]

    def _is_changeable(self, dependency: Dependency) -> bool:
        """
        Check for a snapshot, branch, tag or local package, whose content must not be cached

        Local packages of different projects can have the same name and path.
        """
        if is_local(dependency):
            return True
        if dependency.project_type in (ProjectType.MAVEN, ProjectType.GRADLE):
            return dependency.version.endswith("-SNAPSHOT")
        return self.git_service.is_changeable(dependency)

    def _is_queried(self, dependency: Dependency, lock: LockFile) -> bool | None:
        """Check whether a locked package is from the registry in which it is looked up"""
        origins = lock.find_origins(dependency.name, dependency.version)
        if not origins:
            return lock.is_public(dependency.name, dependency.version)
        registries = self.config.registries
        if dependency.project_type in (
            ProjectType.COMPOSER,
            ProjectType.PYTHON,
            ProjectType.CARGO,
        ):
            return registries.is_searched(dependency.project_type, dependency.name, origins)
        name = split_alias(dependency.name, dependency.version)[0]
        return all(registries.is_npm_queried(name, url) for url in origins)

    def _mark_uncertain_licenses(self, dependencies: list[Dependency]) -> None:
        """
        Mark licenses of packages that can come from other registries than the queried ones

        Only the public ones are queried, where a different package can have the same name.

        Args:
            dependencies: Direct dependencies of all project files
        """
        children = expand(dependencies)
        uncertain: set[Dependency] = set()
        for direct, lock, is_uncertain in self._other_registries:
            visited: set[Dependency] = set()
            stack = list(direct)
            while stack:
                dependency = stack.pop()
                if dependency in visited:
                    continue
                visited.add(dependency)
                stack.extend(children.get(dependency, []))
                if dependency in self.license_service.local_packages or (
                    self.git_service.is_read(dependency)
                ):
                    continue  # Read from the package itself, or already marked
                is_public = self._is_queried(dependency, lock) if lock else None
                if is_public is None:
                    name = split_alias(dependency.name, dependency.version)[0]
                    is_public = not is_uncertain(name)
                if not is_public:
                    uncertain.add(dependency)

        if uncertain:
            self.logger.warning(
                f"{len(uncertain)} packages can come from another registry, "
                "so that their licenses are not certain"
            )
        stack = list(dependencies)
        while stack:
            dependency = stack.pop()
            stack.extend(dependency.dependencies)
            if dependency in uncertain:
                dependency.licenses = [
                    (
                        lic
                        if lic.source is LicenseSource.UNKNOWN
                        else replace(lic, source=LicenseSource.INFERRED)
                    )
                    for lic in dependency.licenses
                ]

    def _is_readable(self, path: Path) -> bool:
        """Check whether a project file can be read, otherwise the scan reports it"""
        try:
            is_small = path.is_file() and path.stat().st_size <= MAX_FILE_SIZE
            return is_small and not self._is_foreign_link(path)
        except OSError:
            return False

    def _is_foreign_link(self, path: Path) -> bool:
        """Check for a symlink to a file outside of the project, whose content could be secret"""
        if self.config.follow_symlinks or not path.is_symlink():
            return False
        return not path.resolve().is_relative_to(self.project_root)

    def _check_lock_files(self, file_path: Path) -> None:
        """Raise ParseError if a lock file that could be used is a symlink out of the project"""
        if self.config.follow_symlinks:
            return
        # Some lock files are searched next to a symlink, others next to its target
        resolved = file_path.resolve().parent
        for directory in {file_path.parent, resolved, *resolved.parents}:
            named = file_path.parent.glob("packages.*.lock.json")  # NuGet, one for each project
            for path in (*(directory / name for name in LOCK_FILES), *named):
                if path.is_symlink() and not is_accessible(path, file_path, self.project_root):
                    raise ParseError(f"Symlink to a file outside of the project: {path}")

    def _load_context(self, scanner: BaseScanner, file_path: Path) -> ProjectContext:
        """
        Load versions that apply to all dependencies of a project file

        Args:
            scanner: Scanner for the project file
            file_path: Path to the project file

        Returns:
            Lock file and managed versions
        """
        lock = None
        if self.config.use_lock_files:
            try:
                self._check_lock_files(file_path)
                lock = scanner.find_lock_file(file_path)
            except ParseError as e:
                # Continue with the versions from the project file, but report the failure
                self.logger.error(str(e))
                self.failed_files.append(file_path)

        managed = scanner.managed_versions(file_path)
        if lock:
            self.logger.info(f"Using lock file for {file_path}")
            managed = {**managed, **lock.versions()}
        return ProjectContext(lock, managed, scanner.minimum_versions(file_path))

    def _apply_managed_versions(self, dependency: Dependency, context: ProjectContext) -> None:
        """
        Replace versions of direct dependencies with those enforced by the scanned project

        Args:
            dependency: Dependency that has been expanded
            context: Versions of the project
        """
        for index, nested in enumerate(dependency.dependencies):
            version = context.managed.get(nested.name)
            minimum = context.minimum.get(nested.name)
            if version is None and minimum and is_higher(minimum, nested.version):
                version = minimum
            if version is not None and version != nested.version:
                dependency.dependencies[index] = self._create_dependency(
                    nested.name, version, nested.project_type, nested.scope
                )

    def _create_dependency(
        self, name: str, version: str, project_type: ProjectType, scope: Scope
    ) -> Dependency:
        """
        Create a dependency with an exact version and look up its metadata

        Args:
            name: Name of the dependency
            version: Exact version
            project_type: Type of the project
            scope: Scope of the dependency

        Returns:
            Dependency with licenses and repository URL
        """
        if project_type in self.registry_scanners:
            name = self.license_service.get_registry_name(project_type, name, version)
        dependency = Dependency(name, version, project_type, scope=scope)
        known = self.scanned_deps.get(dependency)
        if known is None:
            known = self._find_cached(dependency)
        if known is not None:
            self.scanned_deps.setdefault(known, known)
            return known.as_reference(scope)

        if project_type == ProjectType.NPM:
            dependency.repository_url = self.npm_scanner.get_repository_url(name, version)
            dependency.licenses = self.license_service.get_licenses_npm(name, version)
        elif project_type == ProjectType.CARGO:
            dependency.licenses = (
                self.license_service.get_local_licenses(dependency)
                if is_local(dependency)
                else self.license_service.get_licenses_cargo(name, version)
            )
        elif project_type == ProjectType.PYTHON:
            dependency.repository_url = self.license_service.get_repository_python(name, version)
            dependency.licenses = self.license_service.get_licenses_python(name, version)
        elif project_type in self.registry_scanners:
            self.license_service.add_registry_metadata(dependency)
        else:
            group_id, artifact_id = name.split(":")
            dependency.repository_url = self.license_service.get_repository_maven(
                group_id, artifact_id, version
            )
            dependency.licenses = self.license_service.get_licenses_maven(
                group_id, artifact_id, version
            )

        self.scanned_deps[dependency] = dependency
        if self.db_service and not self._is_changeable(dependency):
            self.db_service.store_package(dependency)
        return dependency

    def _find_cached(self, dependency: Dependency) -> Dependency | None:
        """Get a package without its dependencies from the cache"""
        if self.db_service is None or self._is_changeable(dependency):
            return None
        try:
            return self.db_service.get_package(
                dependency.name, dependency.version, dependency.project_type
            )
        except sqlite3.Error as e:
            self.logger.warning(f"Could not read {dependency.name} from the cache: {e}")
            return None

    def _expand_dependency(self, dependency: Dependency, lock: LockFile | None) -> None:
        """
        Add the direct dependencies of a dependency from the lock file, the cache or a download

        Args:
            dependency: Dependency to expand
            lock: Lock file of the project
        """
        locked = lock.children(dependency.name, dependency.version) if lock else None
        if locked is not None and isinstance(lock, CargoLock):
            locked = self.cargo_graph.children(dependency.name, dependency.version)
        if locked is not None:
            is_public = lock is not None and lock.is_public(dependency.name, dependency.version)
            build = self._find_build_dependencies(dependency) if is_public else set()
            dependency.dependencies = [
                self._create_dependency(
                    name, version, dependency.project_type, Scope.BUILD if name in build else scope
                )
                for name, version, scope in locked
            ]
            return

        # The dependencies of NuGet packages are different for each target framework
        use_cache = dependency.project_type is not ProjectType.NUGET and not self._is_changeable(
            dependency
        )
        if self.db_service and use_cache:
            cached = self.db_service.get_dependency(
                dependency.name, dependency.version, dependency.project_type, include_dev=False
            )
            if cached and not any(map(self._is_changeable, cached.dependencies)):
                self.logger.debug(f"Using cache for {dependency.name}@{dependency.version}")
                dependency.dependencies = cached.dependencies
                for nested in cached.dependencies:
                    self.scanned_deps.setdefault(nested, nested)
                return

        package_scanner: RegistryScanner | PythonScanner | CargoScanner | None
        package_scanner = self.registry_scanners.get(dependency.project_type)
        if dependency.project_type == ProjectType.PYTHON:
            package_scanner = self.python_scanner
        elif dependency.project_type == ProjectType.CARGO:
            is_git = self.git_service.find_source(dependency) is not None
            package_scanner = self.cargo_scanner if is_git else None
        if package_scanner:
            nested_deps = package_scanner.scan_package(dependency, self.scanned_deps)
            if nested_deps is None:
                self.incomplete.add(dependency)
                return
            dependency.dependencies = nested_deps
            if self.db_service and use_cache and not any(map(self._is_changeable, nested_deps)):
                self.db_service.store_dependency(dependency, includes_dev=False)
            return

        project_file = self._download_project_file(dependency)
        if project_file is None or not project_file.exists():
            self.incomplete.add(dependency)
            return

        candidates = self.scanners
        if dependency.project_type == ProjectType.GRADLE:
            candidates = [self.gradle_pom_scanner]

        for scanner in candidates:
            if scanner.can_handle(project_file):
                dependency.dependencies = scanner.scan(
                    project_file, self.scanned_deps, published=True
                )
                self.logger.debug(
                    f"Found {len(dependency.dependencies)} dependencies in {project_file}"
                )
                is_fixed = not any(map(self._is_changeable, dependency.dependencies))
                if self.db_service and use_cache and is_fixed:
                    self.db_service.store_dependency(dependency, includes_dev=False)
                break

    def _prefetch_crates(self, locks: list[CargoLock]) -> None:
        """Read the features of all public crates in lock files at the same time"""

        def report(count: int, total: int) -> None:
            if count % 100 == 0 or count == total:
                self.logger.info(f"Read the features of {count} of {total} crates")

        keys = {
            lock.get_key(entry) for lock in locks for entry in lock.entries() if "source" in entry
        }
        public = {
            (name, version)
            for name, version in keys
            if not version.startswith("git:")
            and all(lock.is_public(name, version) is not False for lock in locks)
        }
        self.crates_index.prefetch(public, report)

    def _read_locked_crate(self, lock: CargoLock, entry: Table) -> Crate | None:
        """Read the features of a crate from its registry or repository, None if not known"""
        name, version = lock.get_key(entry)
        try:
            if version.startswith("git:"):
                package = self.git_service.get_package(name, version, ProjectType.CARGO)
                if package is None:
                    return None
                workspace = as_table(package.manifest.get("workspace"))
                return read_manifest(package.manifest, as_table(workspace.get("dependencies")))
            if not lock.is_public(name, version):
                return None
            published = self.crates_index.get_entry(name, version)
            # A private registry can contain another crate with this name
            if published is None or published.get("cksum") != entry.get("checksum"):
                return None
            return read_index_entry(published)
        except (ValueError, KeyError, requests.RequestException) as e:
            self.logger.warning(f"Could not read the features of {name}: {e}")
            return None

    def _find_build_dependencies(self, dependency: Dependency) -> set[str]:
        """Find the crates only needed to build another one, which Cargo.lock does not contain"""
        if dependency.project_type is not ProjectType.CARGO:
            return set()
        try:
            return self.crates_index.get_build_dependencies(dependency.name, dependency.version)
        except (ValueError, KeyError, requests.RequestException) as e:
            self.logger.warning(f"Could not read the scopes of {dependency.name}: {e}")
            return set()

    def _download_project_file(self, dependency: Dependency) -> Path | None:
        """
        Download a dependency and locate its project file

        Args:
            dependency: Dependency to download

        Returns:
            Path to the project file or None if the download failed
        """
        name, version = dependency.name, dependency.version

        if dependency.project_type == ProjectType.NPM:
            repo_path = self.clone_service.clone_npm_package(name, version)
            file_name = "package.json"
        elif dependency.project_type == ProjectType.CARGO:
            repo_path = self.clone_service.clone_cargo_crate(name, version)
            file_name = "Cargo.toml"
        else:
            group_id, artifact_id = name.split(":")
            if dependency.project_type == ProjectType.GRADLE:
                repo_path = self.clone_service.clone_gradle_artifact(group_id, artifact_id, version)
            else:
                repo_path = self.clone_service.clone_maven_artifact(group_id, artifact_id, version)
            file_name = "pom.xml"

        return repo_path / file_name if repo_path else None

    def export_results(
        self,
        dependencies: list[Dependency],
        output_format: str = "json",
        output_file: Path | None = None,
    ) -> Path:
        """
        Export scan results to a file

        Args:
            dependencies: List of dependencies to export
            output_format: Format of the output file, one of WRITERS
            output_file: Path of the file, by default in the output directory

        Returns:
            Path to the output file
        """
        if not dependencies:
            self.logger.warning("No dependencies to export.")
        if output_format not in WRITERS:
            raise ValueError(f"Unsupported output format: {output_format}")

        writer = WRITERS[output_format]
        output_file = output_file or self.config.output_dir / writer.file_name
        output_file.parent.mkdir(parents=True, exist_ok=True)
        report = Report(
            dependencies,
            self.project_name,
            incomplete=self.incomplete | self.cut_off,
            is_complete=not (self.failed_files or self.interrupted or self.excluded_paths),
            find_published=self.license_service.find_published,
        )
        writer.write(report, output_file)

        self.logger.info(f"Exported scan results to {output_file}")
        return output_file

    def export_license_texts(self, dependencies: list[Dependency]) -> tuple[Path, list[Dependency]]:
        """
        Collect the license files of all packages that are not only needed for development

        Args:
            dependencies: Direct dependencies of the project

        Returns:
            Path to the output file and the packages without license files
        """
        output_file = self.config.output_dir / "THIRD_PARTY_LICENSES.txt"
        missing = write_license_texts(
            dependencies, output_file, self.license_service.get_license_files
        )
        self.logger.info(f"Exported license texts to {output_file}")
        return output_file, missing

    def cleanup(self) -> None:
        """Clean up temporary directories and resources"""
        self.clone_service.cleanup()
        self.logger.info("Cleanup completed")
