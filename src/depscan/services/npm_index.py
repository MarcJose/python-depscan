# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Access to the npm registry.

It lists all versions of a package and is used to resolve the version ranges from package.json to
the versions npm would install.
"""

import re
from typing import NamedTuple
from urllib.parse import quote

import requests

from depscan.services.registry_settings import NPM_URL, RegistrySettings
from depscan.utils.data import Table, as_table, as_text, parse_json
from depscan.utils.http_client import HttpClient
from depscan.utils.logger import Logger
from depscan.utils.npm_version import exact_version, is_range, select_version

NPM_NAME = re.compile(r"(@[A-Za-z0-9_~][\w.~-]*/)?[A-Za-z0-9_~][\w.~-]*", re.ASCII)
# Without descriptions and other data, which can take up many megabytes
ACCEPT = "application/vnd.npm.install-v1+json"


class PublishedVersions(NamedTuple):
    """Versions of a package"""

    versions: list[str]
    deprecated: list[str]
    tags: dict[str, str]


def split_alias(name: str, version: str) -> tuple[str, str]:
    """
    Get the package that is meant by an alias such as "npm:name@^1.0"

    Args:
        name: Name used in package.json
        version: Version used in package.json

    Returns:
        Name and version of the package, unchanged if it is not an alias
    """
    if not version.startswith("npm:"):
        return name, version
    target, separator, requirement = version[4:].rpartition("@")
    # An "@" at the start belongs to the scope
    return (target, requirement) if target and separator else (version[4:], "latest")


class NpmIndex:
    """Resolves versions of npm packages, remembering the versions of each package"""

    def __init__(
        self,
        http: HttpClient | None = None,
        logger: Logger | None = None,
        settings: RegistrySettings | None = None,
    ) -> None:
        """
        Initialize the index

        Args:
            http: HTTP client
            logger: Logger instance
            settings: Private registries
        """
        self.logger = logger or Logger()
        self.http = http or HttpClient(logger=self.logger)
        self.settings = settings or RegistrySettings()
        self._documents: dict[str, Table | None] = {}
        self._packages: dict[str, PublishedVersions | None] = {}

    def resolve(self, name: str, version: str) -> tuple[str, str | None]:
        """
        Resolve aliases, version ranges and tags to a published version

        Args:
            name: Name used in package.json
            version: Version used in package.json

        Returns:
            Name and version in the registry; the version is None if no version is known, and for
            files, repositories, URLs and workspaces, which need not match the registry
        """
        name, version = split_alias(name, version)
        if not NPM_NAME.fullmatch(name) or re.search(r"[:/\\]", version):
            return name, None
        exact = exact_version(version)
        if exact is not None:
            return name, exact

        package = self._get_versions(name)
        if package is None:
            return name, None
        if not is_range(version):
            return name, package.tags.get(version.strip())
        latest = package.tags.get("latest")
        if latest in package.deprecated:
            latest = None
        # npm uses deprecated versions only if there are no others
        return name, select_version(version, package.versions, latest) or select_version(
            version, package.deprecated, None
        )

    def _get_url(self, name: str, safe: str = "@/") -> str:
        """Get the URL of a package, whose name comes from scanned files"""
        return f"{self.settings.find_npm(name)}/{quote(name, safe=safe)}"

    def get_document(self, name: str) -> Table | None:
        """
        Get the metadata of all versions of a package

        Args:
            name: Name of the package

        Returns:
            Metadata or None if the package is not available

        Raises:
            ValueError: If the metadata is invalid
            requests.RequestException: If the registry cannot be read
        """
        if name not in self._documents:
            # Private registries only support the notation of npm for scopes
            is_public = self.settings.find_npm(name) == NPM_URL
            response = self.http.get(self._get_url(name, "@/" if is_public else "@"))
            is_available = response.status_code == 200
            self._documents[name] = parse_json(response.text) if is_available else None
        return self._documents[name]

    def get_manifest(self, name: str, version: str) -> Table | None:
        """
        Get the metadata of a package version

        Args:
            name: Name of the package
            version: Exact version or tag

        Returns:
            Metadata, which contains that of package.json, or None if it is not available

        Raises:
            ValueError: If the metadata is invalid
            requests.RequestException: If the registry cannot be read
        """
        if self.settings.find_npm(name) == NPM_URL:
            response = self.http.get(f"{self._get_url(name)}/{quote(version, safe='')}")
            return parse_json(response.text) if response.status_code == 200 else None

        # Many private registries do not support requests for a single version
        document = self.get_document(name)
        if document is None:
            return None
        tag = as_text(as_table(document.get("dist-tags")).get(version))
        manifest = as_table(document.get("versions")).get(tag or version)
        return None if manifest is None else as_table(manifest)

    def _get_versions(self, name: str) -> PublishedVersions | None:
        """Get the versions of a package, or None if they are not available"""
        if name not in self._packages:
            self._packages[name] = None
            try:
                response = self.http.get(self._get_url(name, "@"), accept=ACCEPT)
                response.raise_for_status()
                data = parse_json(response.text)
                published = as_table(data.get("versions"))
                # The versions are used in paths and URLs
                versions = [version for version in published if exact_version(version) == version]
                deprecated = [v for v in versions if as_table(published[v]).get("deprecated")]
                tags = {tag: as_text(v) for tag, v in as_table(data.get("dist-tags")).items()}
                self._packages[name] = PublishedVersions(
                    [version for version in versions if version not in set(deprecated)],
                    deprecated,
                    {tag: version for tag, version in tags.items() if version in versions},
                )
            except (requests.RequestException, ValueError) as e:
                self.logger.warning(f"Could not get the versions of {name}: {e}")
        return self._packages[name]
