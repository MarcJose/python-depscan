# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Service for reading package metadata from nuget.org and private feeds.

See https://learn.microsoft.com/nuget/api/package-base-address-resource
"""

import re
from urllib.parse import quote
from xml.etree import ElementTree as ET

import requests

from depscan.models.dependency import License, ProjectType
from depscan.services.registry import PublishedPackage, Registry, Requirement
from depscan.services.registry_settings import RegistryServer, RegistrySettings
from depscan.utils.archive import read_zip_file
from depscan.utils.data import as_list, as_table, as_text, parse_json
from depscan.utils.http_client import HttpClient
from depscan.utils.nuget_version import (
    Framework,
    normalize_version,
    parse_framework,
    select_framework,
    select_version,
)
from depscan.utils.urls import strip_credentials
from depscan.utils.xml import find_text, parse_xml

NUGET_URL = "https://api.nuget.org/v3-flatcontainer"
NUGET_NAME = re.compile(r"\w[\w.-]{0,99}", re.ASCII)

MAX_PACKAGE_SIZE = 100 * 1024 * 1024
_MANIFEST = re.compile(r"[^/]+\.nuspec", re.IGNORECASE)

# Pages that contain nothing but the text of a license. Others can change at any time
_LICENSE_URL = re.compile(
    r"https?://(?:www\.)?(?:licenses\.nuget\.org/|opensource\.org/licenses?/|spdx\.org/licenses/)"
    r"([\w.%() +-]{1,200}?)(?:\.html|\.php)?/?",
    re.ASCII | re.IGNORECASE,
)
_APACHE_URL = re.compile(
    r"https?://(?:www\.)?apache\.org/licenses/LICENSE-2\.0(?:\.html|\.txt)?/?", re.IGNORECASE
)
# Newer projects can use packages that only support the .NET Framework
_FALLBACK = Framework("netframework", (4, 8, 1))


class NuGetRegistry(Registry):
    """Service for reading package metadata from NuGet feeds"""

    def __init__(
        self, http: HttpClient | None = None, settings: RegistrySettings | None = None
    ) -> None:
        """
        Initialize the service

        Args:
            http: HTTP client
            settings: Private feeds
        """
        self.http = http or HttpClient()
        self.settings = settings or RegistrySettings()
        self._addresses: dict[str, str] = {}
        # Feeds that only list the packages, and the archives found there by list and version
        self._registrations: dict[str, RegistryServer] = {}
        self._contents: dict[tuple[str, str], str] = {}
        # Dependencies are different for each target framework of the project. Contains None if
        # one is not known, so that all of them have to be considered
        self.frameworks: set[Framework | None] = set()
        self._versions: dict[str, list[str]] = {}
        self._manifests: dict[str, ET.Element | None] = {}
        self._archives: dict[tuple[str, str], str] = {}

    @staticmethod
    def _get_path(name: str, version: str) -> str:
        """Validate name and version, which come from scanned files, for the use in URLs"""
        normalized = normalize_version(version)
        if not NUGET_NAME.fullmatch(name) or normalized is None:
            raise ValueError(f"invalid package: {name}@{version}")
        return f"{name.lower()}/{quote(normalized.lower(), safe='')}"

    @staticmethod
    def is_release(version: str) -> bool:
        """Check whether a version is exact"""
        return normalize_version(version) is not None

    def _get_addresses(self, name: str) -> list[tuple[str, bool]]:
        """Get the addresses of the feeds to search, and whether they are private"""
        servers = self.settings.find_servers(ProjectType.NUGET, name)
        return [(self._find_address(server), server is not None) for server in servers]

    def _find_address(self, server: RegistryServer | None) -> str:
        """Get the address of the packages in a feed, which its service index contains"""
        if server is None:
            return NUGET_URL
        if server.url not in self._addresses:
            response = self.http.get(server.url)
            response.raise_for_status()
            found: dict[str, str] = {}
            for resource in map(as_table, as_list(parse_json(response.text).get("resources"))):
                kind, _, version = as_text(resource.get("@type")).partition("/")
                # Only the newer addresses contain all versions
                if kind not in found or version in ("3.6.0", "Versioned"):
                    found[kind] = as_text(resource.get("@id")).rstrip("/")
            # Some feeds, for example those of Artifactory, only offer the second one
            address = found.get("PackageBaseAddress") or found.get("RegistrationsBaseUrl", "")
            if not address or not self.settings.trust(server, address):
                raise ValueError(f"no valid package address in {server.url}")
            if "PackageBaseAddress" not in found:
                self._registrations[address] = server
            self._addresses[server.url] = address
        return self._addresses[server.url]

    def _read_registration(self, server: RegistryServer, url: str, name: str) -> dict[str, str]:
        """Read the versions of a package and the addresses of their archives"""
        result: dict[str, str] = {}
        response = self.http.get(url)
        if response.status_code == 404:
            return result
        response.raise_for_status()
        for page in map(as_table, as_list(parse_json(response.text).get("items"))):
            if "items" not in page:  # Feeds split long lists
                page_url = as_text(page.get("@id"))
                if not self.settings.trust(server, page_url):
                    raise ValueError(f"invalid page for {name} in {url}")
                response = self.http.get(page_url)
                response.raise_for_status()
                page = parse_json(response.text)
            for item in map(as_table, as_list(page.get("items"))):
                entry = as_table(item.get("catalogEntry"))
                version = as_text(entry.get("version"))
                content = as_text(item.get("packageContent") or entry.get("packageContent"))
                if as_text(entry.get("id")).lower() == name.lower() and version:
                    result[version] = content
        return result

    def _get_versions(self, address: str, name: str) -> list[str]:
        """Get the versions of a package in a feed"""
        url = f"{address}/{name.lower()}/index.json"
        server = self._registrations.get(address)
        if url not in self._versions and server:
            contents = self._read_registration(server, url, name)
            for version, content in contents.items():
                self._contents[url, normalize_version(version) or version] = content
            self._versions[url] = list(contents)
        if url not in self._versions:
            response = self.http.get(url)
            if response.status_code == 404:
                self._versions[url] = []
            else:
                response.raise_for_status()
                versions = as_list(parse_json(response.text).get("versions"))
                self._versions[url] = [as_text(version) for version in versions]
        return self._versions[url]

    def resolve(self, name: str, requirement: str) -> str | None:
        """Find the version a new installation would use, which is the lowest one of all feeds"""
        if not NUGET_NAME.fullmatch(name):
            raise ValueError(f"invalid package name: {name}")
        versions: list[str] = []
        for address, _ in self._get_addresses(name):
            versions.extend(self._get_versions(address, name))
        return select_version(requirement or "0", versions)

    def _get_manifest(self, name: str, version: str) -> ET.Element | None:
        """Get the metadata of the .nuspec file of a package"""
        path = self._get_path(name, version)
        if path not in self._manifests:
            self._manifests[path] = None
            try:
                for address, is_private in self._get_addresses(name):
                    content = self._read_manifest(address, name, version, is_private)
                    if content is not None:
                        archive = self._get_archive_url(address, name, version)
                        self._archives[name.lower(), version] = archive
                        self._manifests[path] = parse_xml(content).find("metadata")
                        break
            except ET.ParseError as e:
                del self._manifests[path]
                raise ValueError(f"invalid metadata: {e}") from e
            except (ValueError, requests.RequestException):
                del self._manifests[path]
                raise
        return self._manifests[path]

    def _get_archive_url(self, address: str, name: str, version: str) -> str:
        """Get the address of a package"""
        server = self._registrations.get(address)
        if server is None:
            path = self._get_path(name, version)
            return f"{address}/{path}/{path.replace('/', '.')}.nupkg"
        key = f"{address}/{name.lower()}/index.json", normalize_version(version) or version
        url = self._contents.get(key, "")
        if not self.settings.trust(server, url):
            raise ValueError(f"no valid address for {name}@{version}")
        return url

    def _read_manifest(
        self, address: str, name: str, version: str, is_private: bool
    ) -> bytes | None:
        """Read the .nuspec file from a feed, or from the package if the feed does not provide it"""
        if address not in self._registrations:
            path = self._get_path(name, version)
            response = self.http.get(f"{address}/{path}/{name.lower()}.nuspec")
            if response.status_code != 404:
                response.raise_for_status()
                return response.content
        if not is_private or normalize_version(version) not in map(
            normalize_version, self._get_versions(address, name)
        ):
            return None
        url = self._get_archive_url(address, name, version)
        return read_zip_file(self.http.download(url, MAX_PACKAGE_SIZE), _MANIFEST)

    def get_package(self, name: str, version: str) -> PublishedPackage | None:
        """Get the metadata of a package version"""
        manifest = self._get_manifest(name, version)
        if manifest is None:
            return None
        repository = manifest.find("repository")
        url = repository.get("url") if repository is not None else None
        url = url or find_text(manifest, "projectUrl")
        return PublishedPackage(
            name=find_text(manifest, "id") or name,
            version=version,
            licenses=self._read_licenses(manifest),
            repository_url=strip_credentials(url) if url else None,
            archive_url=self._archives.get((name.lower(), version)),
            license_url=find_text(manifest, "licenseUrl"),
        )

    @staticmethod
    def _read_licenses(manifest: ET.Element) -> list[License]:
        """Get the license, if it is not only contained in a file"""
        node = manifest.find("license")
        if node is not None:
            text = (node.text or "").strip()
            is_expression = node.get("type", "").lower() == "expression" and text
            return [License(text, spdx_id=text)] if is_expression else []

        url = find_text(manifest, "licenseUrl") or ""
        match = _LICENSE_URL.fullmatch(url)
        name: str | None = match.group(1) if match else None
        if _APACHE_URL.fullmatch(url):
            name = "Apache-2.0"
        if not name:
            return []
        name = name.replace("%20", " ")
        return [License(name, url=url, spdx_id=name)]

    def get_requirements(self, name: str, version: str) -> list[Requirement] | None:
        """Get the packages required for the target frameworks of the project"""
        manifest = self._get_manifest(name, version)
        if manifest is None:
            return None
        groups = manifest.findall("dependencies/group")
        nodes = manifest.findall("dependencies/dependency")
        for group in self._select_groups(groups):
            nodes.extend(group.findall("dependency"))
        result: list[Requirement] = []
        for node in nodes:
            requirement = Requirement(node.get("id", ""), node.get("version", ""))
            if requirement not in result:
                result.append(requirement)
        return result

    def _select_groups(self, groups: list[ET.Element]) -> list[ET.Element]:
        """Select the dependencies for all target frameworks"""
        available = [group.get("targetFramework", "") for group in groups]
        selected: set[str] = set()
        for framework in self.frameworks or {None}:
            if framework is None:
                return groups
            name = select_framework(framework, available)
            if name is None and framework.family == "netcoreapp":
                name = select_framework(_FALLBACK, available)
            if name is None:
                return groups  # Better too many than missing ones
            selected.add(name)
        return [group for group in groups if group.get("targetFramework", "") in selected]

    def add_frameworks(self, names: list[str] | None) -> None:
        """
        Add target frameworks of the project

        Args:
            names: Names such as "net8.0", None if they are not known
        """
        self.frameworks.update([parse_framework(name) for name in names] if names else [None])
