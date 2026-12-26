# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Scanner for Python dependencies.

This module implements the scanner for pyproject.toml, requirements files, Pipfile, setup.cfg and
setup.py, and for the requirements of packages published on PyPI.
"""

import tempfile
from collections.abc import Sequence
from pathlib import Path

import requests

from depscan.config import Config
from depscan.exceptions import ParseError
from depscan.models.dependency import Dependency, ProjectType, Scope
from depscan.scanners.base_scanner import BaseScanner
from depscan.services.license_service import LicenseService
from depscan.services.lock_files import LockFile
from depscan.services.pypi_service import PyPIService
from depscan.services.python_lock_files import find_python_lock
from depscan.utils.logger import Logger
from depscan.utils.python_requirements import (
    REQUIREMENTS_FILE,
    PythonRequirement,
    name_scope,
    parse_requirement,
    read_constraints,
    read_package,
    read_pipfile,
    read_pyproject,
    read_requirements_file,
    read_setup_cfg,
    read_setup_py,
    select_requirements,
    uses_other_index,
)

READERS = {
    "pyproject.toml": read_pyproject,
    "Pipfile": read_pipfile,
    "setup.cfg": read_setup_cfg,
    "setup.py": read_setup_py,
}


class PythonScanner(BaseScanner):
    """Scanner for Python project dependencies"""

    def __init__(
        self,
        license_service: LicenseService,
        pypi_service: PyPIService,
        config: Config | None = None,
        logger: Logger | None = None,
    ) -> None:
        self.license_service = license_service
        self.pypi_service = pypi_service
        self.config = config
        self.logger = logger or Logger()

    def can_handle(self, file_path: Path) -> bool:
        """Determine if this scanner can handle the given file"""
        return file_path.name in READERS or self._is_requirements_file(file_path)

    @staticmethod
    def _is_requirements_file(file_path: Path) -> bool:
        """Check for names such as requirements-dev.txt and requirements/dev.txt"""
        return bool(REQUIREMENTS_FILE.fullmatch(file_path.name)) or (
            file_path.parent.name == "requirements" and file_path.suffix in (".txt", ".in")
        )

    def find_lock_file(self, file_path: Path) -> LockFile | None:
        """Find the lock file that belongs to a project file"""
        return find_python_lock(file_path)

    def managed_versions(self, file_path: Path) -> dict[str, str]:
        """Get exact versions from requirements files, which also apply to nested dependencies"""
        if not self._is_requirements_file(file_path):
            return {}
        try:
            return read_constraints(file_path, self.root or file_path.parent)
        except (ValueError, OSError) as e:
            raise ParseError(f"Could not read {file_path}: {e}") from e

    def uses_other_registry(self, file_path: Path) -> bool:
        """Check whether packages can come from an index that is not searched"""

        def is_known(url: str) -> bool:
            return self._is_known_registry(ProjectType.PYTHON, url)

        try:
            return uses_other_index(file_path, self.root or file_path.parent, is_known)
        except (ValueError, OSError) as e:
            raise ParseError(f"Could not read {file_path}: {e}") from e

    def _is_module(
        self, file_path: Path, requirement: PythonRequirement, lock: LockFile | None
    ) -> bool:
        """Check whether a requirement is another project in the scanned directory"""
        locked = lock.direct(requirement.name, requirement.specifier) if lock else None
        is_module = self.workspace.is_local_python(
            file_path, requirement.name, requirement.source, locked, lock is not None
        )
        if is_module:
            self.logger.info(f"Skipping package of the project: {requirement.name}")
        return is_module

    def scan(
        self,
        file_path: Path,
        scanned_deps: dict[Dependency, Dependency] | None = None,
        lock: LockFile | None = None,
        published: bool = False,
    ) -> list[Dependency]:
        """
        Scan a Python project file for dependencies

        Args:
            file_path: Path to the project file
            scanned_deps: Dependencies already scanned, used to reuse their metadata
            lock: Lock file with the exact versions of the project
            published: Whether the file belongs to a published package

        Returns:
            List of dependencies found in the project file
        """
        self.logger.debug(f"Scanning Python project file at {file_path}")
        try:
            if file_path.name in READERS:
                requirements = READERS[file_path.name](file_path)
            else:
                requirements = read_requirements_file(
                    file_path, name_scope(file_path.stem), self.root or file_path.parent
                )
        except (ValueError, OSError) as e:
            raise ParseError(f"Could not read {file_path}: {e}") from e

        if published or (self.config and self.config.skip_dev_dependencies):
            requirements = [item for item in requirements if item.scope is not Scope.DEV]
        if not published:
            requirements = [
                item for item in requirements if not self._is_module(file_path, item, lock)
            ]
        versions = self.managed_versions(file_path)
        return self._create(
            requirements, {} if scanned_deps is None else scanned_deps, lock, versions
        )

    def scan_package(
        self, dependency: Dependency, scanned_deps: dict[Dependency, Dependency]
    ) -> list[Dependency] | None:
        """
        Get the direct dependencies of a published package

        Args:
            dependency: Package from PyPI or a repository
            scanned_deps: Dependencies already scanned, used to reuse their metadata

        Returns:
            Dependencies or None if the package is not available
        """
        requirements = self._find_requirements(dependency.name, dependency.version, frozenset())
        if requirements is None:
            return None
        return self._create(requirements, scanned_deps, None, {})

    def _find_requirements(
        self, name: str, version: str, extras: frozenset[str]
    ) -> list[PythonRequirement] | None:
        """Get the requirements of a package or its extras, None if they are not known"""
        if ":" in version or "/" in version:
            return self._read_repository(name, version, extras)
        if version == "unknown":
            return None
        metadata = self.pypi_service.get_metadata(name, version)
        if metadata is None or metadata.requirements is None:
            return None
        texts = select_requirements(metadata.requirements, extras)
        return [parse_requirement(text, Scope.RUNTIME) for text in texts]

    def _read_repository(
        self, name: str, version: str, extras: frozenset[str]
    ) -> list[PythonRequirement] | None:
        """Read the requirements of a package from a repository"""
        package = self.license_service.git_service.get_package(name, version, ProjectType.PYTHON)
        if package is None:
            return None
        with tempfile.TemporaryDirectory(prefix="depscan_") as directory:
            for file_name, text in package.texts.items():
                (Path(directory) / file_name).write_text(text, encoding="utf-8")
            try:
                return read_package(Path(directory), extras)
            except ValueError as e:
                self.logger.warning(f"Could not read the requirements of {name}@{version}: {e}")
                return None

    def _create(
        self,
        requirements: Sequence[PythonRequirement],
        scanned_deps: dict[Dependency, Dependency],
        lock: LockFile | None,
        versions: dict[str, str],
    ) -> list[Dependency]:
        """
        Create dependencies with exact versions and licenses

        An extra such as "requests[socks]" stands for additional requirements. They are listed next
        to the package that is requested, because its other users do not need them.
        """
        result: list[Dependency] = []
        queue = list(requirements)
        seen_extras: set[tuple[str, frozenset[str], Scope]] = set()
        while queue:
            requirement = queue.pop(0)
            scope = requirement.scope
            if not requirement.readable:
                self.logger.warning(f"Could not read requirement: {requirement.name}")
                result.append(self._unreadable(requirement.name, ProjectType.PYTHON, scope))
                continue

            version = self._find_version(requirement, lock, versions)
            dependency = Dependency(requirement.name, version, ProjectType.PYTHON, scope=scope)

            key = (requirement.name, requirement.extras, scope)
            if requirement.extras and key not in seen_extras:
                seen_extras.add(key)
                queue.extend(self._find_extras(requirement, version))

            if self._reuse_scanned(dependency, scanned_deps, result):
                continue
            dependency.repository_url = self.license_service.get_repository_python(
                requirement.name, version
            )
            dependency.licenses = self.license_service.get_licenses_python(
                requirement.name, version
            )
            result.append(dependency)
        return result

    def _find_version(
        self, requirement: PythonRequirement, lock: LockFile | None, versions: dict[str, str]
    ) -> str:
        """Find the version from the lock file, other exact versions or PyPI"""
        locked = lock.direct(requirement.name, requirement.specifier) if lock else None
        known = locked or requirement.source or versions.get(requirement.name)
        if known:
            return known
        try:
            resolved = self.pypi_service.resolve(requirement.name, requirement.specifier)
        except (ValueError, requests.RequestException) as e:
            self.logger.error(f"Could not find versions of {requirement.name}: {e}")
            return "unknown"
        if resolved is None:
            self.logger.warning(f"No version of {requirement.name} matches {requirement.specifier}")
        return resolved or "unknown"

    def _find_extras(self, requirement: PythonRequirement, version: str) -> list[PythonRequirement]:
        """Get the additional requirements of the requested extras"""
        try:
            found = self._find_requirements(requirement.name, version, requirement.extras)
        except (ValueError, requests.RequestException) as e:
            self.logger.error(f"Could not read extras of {requirement.name}: {e}")
            found = None
        if found is None:
            extras = ",".join(sorted(requirement.extras))
            return [
                PythonRequirement(
                    f"{requirement.name}[{extras}]", scope=requirement.scope, readable=False
                )
            ]
        return [item._replace(scope=requirement.scope) for item in found]
