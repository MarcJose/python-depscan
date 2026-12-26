# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Service for reading package metadata from PyPI and private indexes.

The JSON API contains licenses and requirements, so that no package needs to be downloaded or built.
"""

import re
from typing import NamedTuple
from urllib.parse import quote

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from depscan.models.dependency import License, LicenseSource, ProjectType
from depscan.services.python_index import IndexRelease, PythonIndex
from depscan.services.registry_settings import RegistrySettings
from depscan.utils.data import Table, as_list, as_table, as_text, parse_json
from depscan.utils.http_client import HttpClient
from depscan.utils.license_text import detect_licenses
from depscan.utils.spdx import is_known, normalize_name

PYPI_URL = "https://pypi.org/pypi"
FILES_URL = "https://files.pythonhosted.org/"
PYTHON_NAME = re.compile(r"[A-Z0-9]([A-Z0-9._-]*[A-Z0-9])?", re.ASCII | re.IGNORECASE)

# Longer values of the license field contain the text of the license
MAX_NAME_LENGTH = 100
REPOSITORY_LABELS = ("repository", "source", "source code", "code", "github", "homepage")


class PackageFile(NamedTuple):
    """Published file of a package"""

    url: str
    size: int


class PackageMetadata(NamedTuple):
    """Metadata of a package version"""

    licenses: list[License]
    requirements: list[str] | None  # None if they are not known
    repository_url: str | None
    files: list[PackageFile]


def parse_project_license(manifest: Table) -> list[License]:
    """
    Read the license from a project file

    Args:
        manifest: Content of pyproject.toml

    Returns:
        License, or an empty list if it is missing, only a file or longer than a name
    """
    project = as_table(manifest.get("project"))
    poetry = as_table(as_table(manifest.get("tool")).get("poetry"))
    value = project.get("license") or poetry.get("license")
    if isinstance(value, dict):  # Old projects use a table with free text
        value = as_table(value).get("text")
    name = as_text(value).strip()
    if not name or "\n" in name or len(name) > 200:
        return []
    return [License(normalize_name(name))]


class PyPIService:
    """Service for reading package metadata from Python package indexes"""

    def __init__(
        self, http: HttpClient | None = None, settings: RegistrySettings | None = None
    ) -> None:
        """
        Initialize the service

        Args:
            http: HTTP client
            settings: Private indexes
        """
        self.http = http or HttpClient()
        self.settings = settings or RegistrySettings()
        self.index = PythonIndex(self.http, self.settings)
        self._versions: dict[str, list[Version]] = {}
        self._metadata: dict[str, PackageMetadata | None] = {}

    @staticmethod
    def _encode(name: str) -> str:
        """Validate a package name, which comes from scanned files, for the use in URLs"""
        if not PYTHON_NAME.fullmatch(name):
            raise ValueError(f"invalid package name: {name}")
        return canonicalize_name(name)

    def resolve(self, name: str, specifier: str) -> str | None:
        """
        Resolve a version specifier to the newest matching version

        Args:
            name: Name of the package
            specifier: Version specifier such as ">=1.0,<2", empty for any version

        Returns:
            Concrete version or None if no published version matches

        Raises:
            ValueError: If name or specifier are invalid
            requests.RequestException: If PyPI cannot be read
        """
        try:
            specifiers = SpecifierSet(specifier)
        except InvalidSpecifier as e:
            raise ValueError(str(e)) from e

        # Exact versions need no lookup
        exact = [item.version for item in specifiers if item.operator == "=="]
        if len(specifiers) == 1 and exact and not exact[0].endswith(".*"):
            return exact[0]

        matching = list(specifiers.filter(self._get_versions(name)))
        return str(max(matching)) if matching else None

    def _get_versions(self, name: str) -> list[Version]:
        """Get all published versions of a package that have not been yanked, from all indexes"""
        key = self._encode(name)
        if key not in self._versions:
            versions: list[Version] = []
            for server in self.settings.find_servers(ProjectType.PYTHON, key):
                if server:
                    files = self.index.get_files(server, key)
                    versions.extend({file.version for file in files if not file.is_yanked})
                    continue
                response = self.http.get(f"{PYPI_URL}/{key}/json")
                if response.status_code == 404 and versions:
                    continue
                response.raise_for_status()
                versions.extend(self._parse_versions(parse_json(response.text)))
            self._versions[key] = versions
        return self._versions[key]

    @staticmethod
    def _parse_versions(data: Table) -> list[Version]:
        """Read the versions from the response of the JSON API"""
        versions: list[Version] = []
        for text, files in as_table(data.get("releases")).items():
            if all(as_table(file).get("yanked") for file in as_list(files)):
                continue
            try:
                versions.append(Version(text))
            except InvalidVersion:
                continue
        return versions

    def get_metadata(self, name: str, version: str) -> PackageMetadata | None:
        """
        Get the metadata of a package version

        Args:
            name: Name of the package
            version: Exact version

        Returns:
            Metadata or None if the version is not published

        Raises:
            ValueError: If name, version or metadata are invalid
            requests.RequestException: If an index cannot be read
        """
        key = self._encode(name)
        try:
            parsed = Version(version)
        except InvalidVersion as e:
            raise ValueError(str(e)) from e

        path = f"{key}/{quote(str(parsed), safe='')}"
        if path not in self._metadata:
            metadata: PackageMetadata | None = None
            for server in self.settings.find_servers(ProjectType.PYTHON, key):
                if server:
                    release = self.index.get_release(server, key, parsed)
                    metadata = self._convert(release) if release else None
                else:
                    response = self.http.get(f"{PYPI_URL}/{path}/json")
                    if response.status_code != 404:
                        response.raise_for_status()
                        metadata = self._parse(parse_json(response.text))
                if metadata:
                    break
            self._metadata[path] = metadata
        return self._metadata[path]

    def _convert(self, release: IndexRelease) -> PackageMetadata:
        """Convert the metadata from a private index"""
        requirements = [as_text(item) for item in as_list(release.info["requires_dist"])]
        return PackageMetadata(
            licenses=self._parse_licenses(release.info),
            requirements=requirements if release.has_requirements else None,
            repository_url=self._find_repository(release.info),
            files=[PackageFile(file.url, file.size) for file in release.files],
        )

    def _parse(self, data: Table) -> PackageMetadata:
        """Parse the response of the JSON API"""
        info = as_table(data.get("info"))
        files = [as_table(file) for file in as_list(data.get("urls"))]
        sizes = [(as_text(file.get("url")), file.get("size")) for file in files]
        return PackageMetadata(
            licenses=self._parse_licenses(info),
            requirements=[as_text(item) for item in as_list(info.get("requires_dist"))],
            repository_url=self._find_repository(info),
            files=[
                PackageFile(url, size if isinstance(size, int) else 0)
                for url, size in sizes
                if url.startswith(FILES_URL)
            ],
        )

    @staticmethod
    def _parse_licenses(info: Table) -> list[License]:
        """Get the licenses from the expression, the license field or the classifiers"""
        expression = as_text(info.get("license_expression"))
        if expression:
            return [License(expression, spdx_id=expression)]

        text = as_text(info.get("license")).strip()
        name = "" if text.upper() == "UNKNOWN" or len(text) > MAX_NAME_LENGTH else text
        if "\n" in name:
            name = ""
        classifiers = [
            as_text(item).rpartition(" :: ")[2]
            for item in as_list(info.get("classifiers"))
            if as_text(item).startswith("License :: ")
        ]
        names = [item for item in classifiers if item != "OSI Approved"]

        # Both are free text for old packages, so prefer the one that can be interpreted
        if name and (is_known(name) or not names or not all(is_known(item) for item in names)):
            names = [name]
        if names:
            return [License(normalize_name(item)) for item in names]
        return [
            License(item, spdx_id=item, source=LicenseSource.DETECTED)
            for item in detect_licenses(text)
        ]

    @staticmethod
    def _find_repository(info: Table) -> str | None:
        """Find the URL of the repository, or the homepage if there is none"""
        urls = {
            label.lower(): as_text(url) for label, url in as_table(info.get("project_urls")).items()
        }
        for label in REPOSITORY_LABELS:
            if urls.get(label):
                return urls[label]
        return as_text(info.get("home_page")) or None
