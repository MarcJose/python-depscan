# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Service for fetching license information for dependencies.

This module interacts with various package registries and APIs to retrieve license information
for dependencies across different package ecosystems, including NPM, Cargo (Rust), and Maven.
"""

import re
from collections.abc import Mapping
from dataclasses import replace
from urllib.parse import quote

import requests

from depscan.models.dependency import Dependency, License, LicenseSource, ProjectType
from depscan.services.archive_service import ArchiveService, LicenseFile
from depscan.services.crates_index import OTHER_SOURCES, CratesIndex
from depscan.services.git_service import GitPackage, GitService
from depscan.services.npm_index import NpmIndex, split_alias
from depscan.services.pom_service import PomService
from depscan.services.pypi_service import PyPIService, parse_project_license
from depscan.services.registry import Registry
from depscan.utils.data import Table, as_list, as_table, as_text, parse_json
from depscan.utils.http_client import HttpClient
from depscan.utils.license_text import detect_licenses
from depscan.utils.logger import Logger
from depscan.utils.urls import strip_credentials

# Packages in directories or archives of the project
LOCAL_PREFIXES = ("path:", "file:", "link:", "portal:", "./", "../")
EXACT_VERSION = re.compile(r"v?\d(?:[\w.!+-]*\w)?", re.ASCII)


class LicenseService:
    """Service for fetching license information for dependencies"""

    def __init__(
        self,
        logger: Logger | None = None,
        crates_index: CratesIndex | None = None,
        pom_service: PomService | None = None,
        http: HttpClient | None = None,
        detect: bool = True,
        pypi_service: PyPIService | None = None,
        npm_index: NpmIndex | None = None,
        registries: Mapping[ProjectType, Registry] | None = None,
        git_service: GitService | None = None,
    ) -> None:
        """
        Initialize the license service

        Args:
            logger: Logger instance
            crates_index: Index used to resolve crate versions
            pom_service: Service used to load Maven POMs
            http: HTTP client
            detect: Whether to detect licenses that are not published from license files
            pypi_service: Service used to read metadata from PyPI
            npm_index: Index used to resolve npm versions
            registries: Registries of ecosystems whose metadata contains licenses
            git_service: Service used to read packages from repositories
        """
        self.logger = logger or Logger()
        self.http = http or HttpClient(logger=self.logger)
        self.crates_index = crates_index or CratesIndex(self.http)
        self.pom_service = pom_service or PomService(self.logger, self.http)
        self.pypi_service = pypi_service or PyPIService(self.http)
        self.npm_index = npm_index or NpmIndex(self.http, self.logger)
        self.registries: Mapping[ProjectType, Registry] = registries or {}
        self.archive_service = ArchiveService(
            self.logger,
            self.http,
            self.pypi_service,
            self.registries,
            self.npm_index,
            self.pom_service,
            self.crates_index,
        )
        self.git_service = git_service or GitService(self.http, self.logger)
        self.local_packages: dict[Dependency, GitPackage] = {}
        self.detect = detect

    @staticmethod
    def _with_source(licenses: list[License], source: LicenseSource) -> list[License]:
        """Mark where licenses come from, unless they are placeholders for unknown ones"""
        return [
            lic if lic.source is LicenseSource.UNKNOWN else replace(lic, source=source)
            for lic in licenses
        ]

    def get_license_files(self, dependency: Dependency) -> list[LicenseFile]:
        """
        Get the license files contained in the published package of a dependency

        Args:
            dependency: Dependency to look up

        Returns:
            License files, empty if there are none or the package is not available
        """
        git_package = self.local_packages.get(dependency) or self.git_service.get_package(
            dependency.name, dependency.version, dependency.project_type
        )
        if git_package is not None:
            return git_package.files
        package = self.resolve_package(dependency)
        if package is None:
            return []
        return self.archive_service.get_license_files(*package, dependency.project_type)

    def resolve_package(self, dependency: Dependency) -> tuple[str, str] | None:
        """
        Find the published package a dependency refers to

        Args:
            dependency: Dependency to look up

        Returns:
            Name and version in the registry, or None if it is not from there or not known
        """
        name, version = dependency.name, dependency.version
        resolved: str | None
        if dependency.project_type == ProjectType.NPM:
            name, resolved = self.resolve_npm(name, version)
        elif dependency.project_type == ProjectType.CARGO:
            resolved = self._resolve_cargo(name, version)
        elif dependency.project_type == ProjectType.PYTHON:
            is_published = not re.search(r"[:/]", version) and version != "unknown"
            resolved = version if is_published else None
        elif dependency.project_type in self.registries:
            is_release = self.registries[dependency.project_type].is_release(version)
            resolved = version if is_release else None
        else:
            resolved = self._normalize_maven_version(version)
        return None if resolved is None else (name, resolved)

    def find_published(self, dependency: Dependency) -> tuple[str, str] | None:
        """
        Find the published package of a dependency if its exact version is known

        Args:
            dependency: Dependency to look up

        Returns:
            Name and version in the registry, or None if it is not known, for example because the
            registry is not available or the version is a tag or contains variables
        """
        try:
            resolved = self.resolve_package(dependency)
        except (ValueError, requests.RequestException) as e:
            self.logger.warning(f"Could not resolve {dependency.name}@{dependency.version}: {e}")
            return None
        return resolved if resolved and EXACT_VERSION.fullmatch(resolved[1]) else None

    def _get_git_licenses(
        self, name: str, version: str, project_type: ProjectType
    ) -> list[License]:
        """Get the licenses of a package from its repository, empty if there are none"""
        package = self.git_service.get_package(name, version, project_type)
        if package is None:
            return []
        return self._read_licenses(package, f"{name}@{version}", project_type)

    def set_local_packages(self, packages: Mapping[Dependency, GitPackage]) -> None:
        """
        Set the packages that have been read from the scanned project

        Args:
            packages: Packages that are not from a registry or repository
        """
        self.local_packages = dict(packages)

    def get_local_licenses(self, dependency: Dependency) -> list[License]:
        """
        Get the licenses of a package from a directory or archive of the project

        Args:
            dependency: Dependency to look up

        Returns:
            Licenses, only a placeholder if there are none
        """
        package = self.local_packages.get(dependency)
        name = f"{dependency.name}@{dependency.version}"
        found = self._read_licenses(package, name, dependency.project_type) if package else []
        if not found:
            self.logger.warning(f"No license found for {name}")
        return found or [License(name="Unknown", source=LicenseSource.UNKNOWN)]

    def _read_licenses(
        self, package: GitPackage, name: str, project_type: ProjectType
    ) -> list[License]:
        """Read the licenses of a package from its project file or license files"""
        try:
            if project_type is ProjectType.NPM:
                licenses = self._parse_npm_license_data(package.manifest)
            elif project_type is ProjectType.CARGO:
                text = as_text(as_table(package.manifest.get("package")).get("license"))
                licenses = self._parse_cargo_license(text)
            else:
                licenses = parse_project_license(package.manifest)
        except ValueError as e:
            self.logger.warning(f"Could not read the license of {name}: {e}")
            licenses = []
        licenses = [lic for lic in licenses if lic.source is not LicenseSource.UNKNOWN]
        if licenses:
            return self._with_source(licenses, LicenseSource.DECLARED)
        if not self.detect:
            return []
        # The license of a repository need not apply to all packages in it
        source = LicenseSource.INFERRED if package.has_shared_files else LicenseSource.DETECTED
        return self._detect_in_files(package.files, source)

    @staticmethod
    def _detect_in_files(files: list[LicenseFile], source: LicenseSource) -> list[License]:
        """Detect licenses from the license files that apply to the package itself"""
        found: list[str] = []
        for file in files:
            if file.is_top_level:
                found.extend(lic for lic in detect_licenses(file.text) if lic not in found)
        return [License(lic, spdx_id=lic, source=source) for lic in found]

    @staticmethod
    def _parse_cargo_license(text: str) -> list[License]:
        """Read the license of a crate. Old crates separate alternatives with a slash"""
        expression = re.sub(r"\s*/\s*", " OR ", text)
        return [License(name=expression, spdx_id=expression)] if expression else []

    def _detect_licenses(self, name: str, version: str, project_type: ProjectType) -> list[License]:
        """Detect licenses from the license files of a package itself"""
        if not self.detect:
            return []
        files = self.archive_service.get_license_files(name, version, project_type)
        return self._detect_in_files(files, LicenseSource.DETECTED)

    def resolve_npm(self, name: str, version: str) -> tuple[str, str | None]:
        """
        Resolve aliases and version ranges of npm packages

        Args:
            name: Name used in package.json
            version: Version used in package.json

        Returns:
            Name and version in the registry; the version is None for files, repositories, URLs
            and workspaces, which need not match the package in the registry
        """
        return self.npm_index.resolve(name, version)

    def _resolve_cargo(self, name: str, version: str) -> str | None:
        """Resolve a version requirement, returning None if the crate is not from crates.io"""
        if version.startswith(OTHER_SOURCES):
            return None
        return self.crates_index.resolve(name, version)

    def get_licenses_npm(self, package_name: str, version: str) -> list[License]:
        """
        Get license information for an NPM package with enhanced parsing and fallback logic.

        Args:
            package_name: Name of the NPM package
            version: Version of the package (might be a complex specifier)

        Returns:
            List of License objects for the package
        """
        try:
            original_package = f"{package_name}@{version}"
            licenses = self._get_git_licenses(package_name, version, ProjectType.NPM)
            if licenses:
                return licenses

            # A package from another source need not match the one with the same name on npmjs.org,
            # which must also not get to know the names of private packages
            if re.search(r"[:/]", split_alias(package_name, version)[1]):
                if not version.startswith(LOCAL_PREFIXES):  # Read after all project files
                    self.logger.warning(f"No license found for {original_package}")
                return [License(name="Unknown", source=LicenseSource.UNKNOWN)]

            package_name, resolved = self.resolve_npm(package_name, version)
            source = LicenseSource.INFERRED
            placeholder = [License(name="Unknown", source=LicenseSource.UNKNOWN)]
            if resolved is not None:
                source = LicenseSource.OTHER_VERSION
                licenses = self._fetch_npm_license(package_name, resolved)
                if any(lic.source is not LicenseSource.UNKNOWN for lic in licenses):
                    return self._with_source(licenses, LicenseSource.DECLARED)
                placeholder = licenses or placeholder
                licenses = self._detect_licenses(package_name, resolved, ProjectType.NPM)
                if licenses:
                    return licenses

            self.logger.debug(f"No license found for {original_package}, trying latest version")
            licenses = self._fetch_npm_license(package_name, "latest")
            if not licenses:
                licenses = self._fetch_npm_package_license(package_name)

            # For scoped packages, try to infer from the organization's main package
            if not licenses and package_name.startswith("@"):
                scope = package_name.split("/")[0]
                licenses = self._fetch_npm_package_license(f"{scope}/{scope.strip('@')}")
                source = LicenseSource.INFERRED

            if any(lic.source is not LicenseSource.UNKNOWN for lic in licenses):
                return self._with_source(licenses, source)

            self.logger.warning(f"No license found for {original_package}")
            return placeholder

        except Exception as e:
            self.logger.error(
                f"Error fetching NPM license info for {package_name}@{version}: {e!s}"
            )
            return [License(name="Error", source=LicenseSource.UNKNOWN)]

    def _fetch_npm_license(self, package_name: str, version: str) -> list[License]:
        """
        Fetch license information for a specific NPM package version.

        Args:
            package_name: Name of the NPM package
            version: Specific version of the package

        Returns:
            List of License objects or empty list if not found
        """
        manifest = self.npm_index.get_manifest(package_name, version)
        if manifest is not None:
            return self._parse_npm_license_data(manifest)

        return []

    def _fetch_npm_package_license(self, package_name: str) -> list[License]:
        """
        Fetch license information from the general package info.

        Args:
            package_name: Name of the NPM package

        Returns:
            List of License objects or empty list if not found
        """
        data = self.npm_index.get_document(package_name)
        if data is not None:
            # Try to get latest version
            latest = as_text(as_table(data.get("dist-tags")).get("latest"))
            version_data = as_table(as_table(data.get("versions")).get(latest))

            # If no latest version, try to infer from the general package data
            return self._parse_npm_license_data(version_data or data)

        return []

    def _parse_npm_license_data(self, data: Table) -> list[License]:
        """
        Parse NPM package data to extract license information.

        Args:
            data: JSON data from NPM registry

        Returns:
            List of License objects
        """
        # Old packages use a list, whose entries can be objects like the license itself
        entries = [data["license"]] if data.get("license") else data.get("licenses")
        licenses: list[License] = []
        for entry in as_list(entries) if isinstance(entries, list) else []:
            if isinstance(entry, dict):
                details = as_table(entry)
                name = as_text(details.get("type")) or as_text(details.get("name"))
                url = as_text(details.get("url")) or None
            else:
                name, url = as_text(entry), None
            if name:
                licenses.append(License(name=name, url=url))
        if licenses:
            return licenses

        # The repository might contain a license
        repository = data.get("repository")
        url = as_text(as_table(repository).get("url")) if isinstance(repository, dict) else ""
        if "github.com" in url:
            return [
                License(
                    name="See repository",
                    url=strip_credentials(url).replace("git+", "").replace(".git", ""),
                    source=LicenseSource.UNKNOWN,
                )
            ]
        return []

    def get_licenses_cargo(self, crate_name: str, version: str) -> list[License]:
        """
        Get license information for a Cargo crate.

        Args:
            crate_name: Name of the Cargo crate
            version: Version of the crate

        Returns:
            List of License objects for the crate
        """
        try:
            original_crate = f"{crate_name}@{version}"
            licenses = self._get_git_licenses(crate_name, version, ProjectType.CARGO)
            if licenses:
                return licenses

            # A crate from a path or repository need not match the one published on crates.io,
            # which must also not get to know the names of private crates
            if version.startswith(OTHER_SOURCES):
                if not version.startswith(LOCAL_PREFIXES):  # Read after all project files
                    self.logger.warning(f"No license found for {original_crate}")
                return [License(name="Unknown", source=LicenseSource.UNKNOWN)]

            resolved = self._resolve_cargo(crate_name, version)
            if resolved:
                licenses = self._fetch_cargo_license(crate_name, resolved)
                if licenses:
                    return self._with_source(licenses, LicenseSource.DECLARED)
                licenses = self._detect_licenses(crate_name, resolved, ProjectType.CARGO)
                if licenses:
                    return licenses

            self.logger.debug(f"No license found for {original_crate}, trying latest version")
            licenses = self._fetch_cargo_license(crate_name, None)
            if licenses:
                return self._with_source(licenses, LicenseSource.OTHER_VERSION)

            self.logger.warning(f"No license found for {original_crate}")
            return [License(name="Unknown", source=LicenseSource.UNKNOWN)]

        except Exception as e:
            self.logger.error(
                f"Error fetching Cargo license info for {crate_name}@{version}: {e!s}"
            )
            return [License(name="Error", source=LicenseSource.UNKNOWN)]

    def _fetch_cargo_license(self, crate_name: str, version: str | None) -> list[License]:
        """
        Fetch license information for a Cargo crate using the crates.io API.

        Args:
            crate_name: Name of the Cargo crate
            version: Specific version or None for latest

        Returns:
            List of License objects or empty list if not found
        """
        if self.crates_index.is_private(crate_name):
            expression = self.crates_index.get_license(crate_name, version)
            return self._parse_cargo_license(expression) if expression else []

        # Construct the API URL
        name = quote(crate_name, safe="")
        if version:
            url = f"https://crates.io/api/v1/crates/{name}/{version}"
        else:
            url = f"https://crates.io/api/v1/crates/{name}"

        self.logger.debug(f"Fetching license info from crates.io: {url}")
        response = self.http.get(url)

        if response.status_code == 200:
            data = parse_json(response.text)
            license_str = as_text(
                as_table(data.get("version" if version else "crate")).get("license")
            )
            if not license_str:
                # Try versions array for latest version's license
                versions = as_list(data.get("versions"))
                license_str = as_text(as_table(versions[0]).get("license")) if versions else ""

            return self._parse_cargo_license(license_str)

        return []

    def get_repository_python(self, name: str, version: str) -> str | None:
        """
        Get the repository URL of a Python package.

        Args:
            name: Name of the package
            version: Exact version, or URL or path if the package is not from PyPI

        Returns:
            Repository URL or None if not found
        """
        if re.search(r"[:/]", version):
            return version if "://" in version else None
        try:
            metadata = (
                None if version == "unknown" else self.pypi_service.get_metadata(name, version)
            )
        except (ValueError, requests.RequestException) as e:
            self.logger.warning(f"Could not read metadata of {name}@{version}: {e}")
            return None
        return metadata.repository_url if metadata else None

    def get_licenses_python(self, name: str, version: str) -> list[License]:
        """
        Get license information for a Python package.

        Args:
            name: Name of the package
            version: Exact version, or URL or path if the package is not from PyPI

        Returns:
            List of License objects for the package
        """
        unknown = [License(name="Unknown", source=LicenseSource.UNKNOWN)]
        # A package from another source need not match the one with the same name on PyPI
        if re.search(r"[:/]", version) or version == "unknown":
            return self._get_git_licenses(name, version, ProjectType.PYTHON) or unknown
        try:
            metadata = self.pypi_service.get_metadata(name, version)
        except (ValueError, requests.RequestException) as e:
            self.logger.error(f"Error fetching Python license info for {name}@{version}: {e}")
            return [License(name="Error", source=LicenseSource.UNKNOWN)]
        if metadata is None:
            self.logger.warning(f"Not published on PyPI: {name}@{version}")
            return unknown

        licenses = metadata.licenses or self._detect_licenses(name, version, ProjectType.PYTHON)
        if not licenses:
            self.logger.warning(f"No license found for {name}@{version}")
        return licenses or unknown

    def get_registry_name(self, project_type: ProjectType, name: str, version: str) -> str:
        """
        Get the official spelling of a package name, since some ecosystems ignore the case

        Args:
            project_type: Ecosystem with a registry
            name: Name of the package
            version: Exact version

        Returns:
            Name in the registry, or the given one if the package is not available
        """
        try:
            package = self.registries[project_type].get_package(name, version)
        except (ValueError, requests.RequestException):
            return name  # Reported when the licenses are read
        return package.name if package else name

    def add_registry_metadata(self, dependency: Dependency) -> None:
        """
        Add licenses and repository to a package of an ecosystem with a registry

        Args:
            dependency: Dependency with an exact version, which is changed
        """
        name, version = dependency.name, dependency.version
        project_type = dependency.project_type
        dependency.licenses = [License(name="Unknown", source=LicenseSource.UNKNOWN)]
        if version == "unknown":
            return
        try:
            package = self.registries[project_type].get_package(name, version)
        except (ValueError, requests.RequestException) as e:
            self.logger.error(f"Error fetching license info for {name}@{version}: {e}")
            dependency.licenses = [License(name="Error", source=LicenseSource.UNKNOWN)]
            return
        if package is None:
            self.logger.warning(f"Not published: {name}@{version}")
            return

        dependency.repository_url = package.repository_url
        licenses = package.licenses or self._detect_licenses(name, version, project_type)
        if licenses:
            dependency.licenses = licenses
        else:
            self.logger.warning(f"No license found for {name}@{version}")
            dependency.licenses = [
                License("Unknown", url=package.license_url, source=LicenseSource.UNKNOWN)
            ]

    def get_repository_maven(self, group_id: str, artifact_id: str, version: str) -> str | None:
        """
        Get the repository URL of a Maven/Gradle artifact.

        Args:
            group_id: Group ID of the Maven artifact
            artifact_id: Artifact ID of the Maven artifact
            version: Version of the artifact

        Returns:
            Repository or project URL, or None if not found
        """
        normalized_version = self._normalize_maven_version(version)
        if normalized_version is None:
            return None
        pom = self.pom_service.fetch(group_id, artifact_id, normalized_version)
        return pom.url if pom else None

    def get_licenses_maven(self, group_id: str, artifact_id: str, version: str) -> list[License]:
        """
        Get license information for a Maven/Gradle artifact.

        Args:
            group_id: Group ID of the Maven artifact
            artifact_id: Artifact ID of the Maven artifact
            version: Version of the artifact

        Returns:
            List of License objects for the artifact
        """
        try:
            original_artifact = f"{group_id}:{artifact_id}@{version}"

            normalized_version = self._normalize_maven_version(version)
            if normalized_version:
                pom = self.pom_service.fetch(group_id, artifact_id, normalized_version)
                if pom is not None and pom.licenses:
                    # A snapshot can have changed since it was used
                    exact = normalized_version == version and not version.endswith("-SNAPSHOT")
                    return self._with_source(
                        pom.licenses,
                        LicenseSource.DECLARED if exact else LicenseSource.OTHER_VERSION,
                    )
                if pom is not None:
                    detected = self._detect_licenses(
                        f"{group_id}:{artifact_id}", normalized_version, ProjectType.MAVEN
                    )
                    if detected:
                        return detected

            inferred = self._infer_license_from_group(group_id)
            if inferred:
                self.logger.debug(f"Inferred license of {original_artifact} from its group ID")
                return inferred

            self.logger.warning(f"No license found for {original_artifact}")
            return [License(name="Unknown", source=LicenseSource.UNKNOWN)]

        except Exception as e:
            self.logger.error(
                f"Error fetching Maven license info for {group_id}:{artifact_id}@{version}: {e!s}"
            )
            return [License(name="Error", source=LicenseSource.UNKNOWN)]

    def _normalize_maven_version(self, version: str) -> str | None:
        """
        Normalize Maven/Gradle version specifiers to get a usable version for API calls.

        Args:
            version: The version string from pom.xml or build.gradle

        Returns:
            A normalized version string that can be used with Maven repositories API
        """
        # Variables ($version), dynamic versions (1.+, latest.release) and missing versions
        if (
            "$" in version
            or version.endswith("+")
            or version.startswith("latest.")
            or version == "unknown"
        ):
            return None

        # Use the lower bound of ranges: [1.0.0,2.0.0)
        if version.startswith(("[", "(")):
            range_match = re.match(r"[\[(]\s*([^,\])\s]+)", version)
            return range_match.group(1) if range_match else None

        return version

    def _infer_license_from_group(self, group_id: str) -> list[License]:
        """
        Guess the license of an artifact from its group ID for common projects.

        Args:
            group_id: Group ID of the Maven artifact

        Returns:
            List of License objects or empty list if the group is not known
        """
        # Map of common group IDs to GitHub repositories and their licenses
        known_groups = {
            "org.springframework": ("spring-projects", "Apache-2.0"),
            "com.fasterxml.jackson": ("FasterXML/jackson", "Apache-2.0"),
            "io.netty": ("netty/netty", "Apache-2.0"),
            "com.google.guava": ("google/guava", "Apache-2.0"),
            "org.apache.commons": ("apache/commons", "Apache-2.0"),
            "junit": ("junit-team/junit4", "EPL-1.0"),
            "org.junit": ("junit-team/junit5", "EPL-2.0"),
            "org.mockito": ("mockito/mockito", "MIT"),
            "org.slf4j": ("qos-ch/slf4j", "MIT"),
            "ch.qos.logback": ("qos-ch/logback", "EPL-1.0 OR LGPL-2.1"),
            "org.projectlombok": ("projectlombok/lombok", "MIT"),
            "org.hibernate": ("hibernate/hibernate-orm", "LGPL-2.1"),
            "com.h2database": ("h2database/h2database", "MPL-2.0 OR EPL-1.0"),
        }

        for known_group, (repo, expression) in known_groups.items():
            if group_id == known_group or group_id.startswith(f"{known_group}."):
                return [
                    License(
                        name=expression,
                        url=f"https://github.com/{repo}",
                        spdx_id=expression,
                        source=LicenseSource.INFERRED,
                    )
                ]

        return []
