# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Service for reading package metadata from Packagist and private repositories of Composer.

See https://packagist.org/apidoc#get-package-data
"""

import re
from typing import NamedTuple
from urllib.parse import urljoin

from depscan.models.dependency import License, LicenseSource, ProjectType
from depscan.services.registry import PublishedPackage, Registry, Requirement
from depscan.services.registry_settings import (
    RegistryServer,
    RegistrySettings,
    is_same_server,
)
from depscan.utils.composer_version import is_exact, select_version
from depscan.utils.data import Table, as_list, as_table, as_text, parse_json
from depscan.utils.http_client import HttpClient
from depscan.utils.spdx import normalize_name
from depscan.utils.urls import strip_credentials

PACKAGIST_URL = "https://repo.packagist.org/p2"
COMPOSER_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,99}/[a-z0-9][a-z0-9_.-]{0,99}")
# Archives are only downloaded from GitHub, which hosts nearly all packages
ARCHIVE_URL = re.compile(r"https://api\.github\.com/repos/[\w.-]+/[\w.-]+/zipball/[0-9a-f]{40}")

MAX_INCLUDES = 100
_PLACEHOLDER = "%package%"

# PHP itself, its extensions and Composer
_PLATFORM = re.compile(
    r"php(-64bit|-ipv6|-zts|-debug)?|hhvm|(ext|lib)-.+|composer(-(plugin|runtime)-api)?"
)


def is_platform_package(name: str) -> bool:
    """Check whether a requirement is met by the installation of PHP instead of a package"""
    return _PLATFORM.fullmatch(name.lower()) is not None


def is_branch(version: str) -> bool:
    """Check whether a version is a branch such as "dev-main" or "1.x-dev"."""
    return version.startswith("dev-") or version.endswith("-dev")


def get_branch(constraint: str) -> str | None:
    """Get the branch from a constraint such as "dev-main#abc as 1.0", or None if it has none"""
    branch = constraint.partition(" as ")[0].partition("#")[0].partition("@")[0].strip()
    return branch if is_branch(branch) and not re.search(r"[\s,|]", branch) else None


def _normalize(version: str) -> str:
    """Remove the optional prefix of a version"""
    return version.lower().removeprefix("v")


def _read_entries(data: Table, name: str) -> list[Table]:
    """Read the versions of a package, which are a list or a table"""
    value = as_table(data.get("packages")).get(name)
    entries = as_list(value) if isinstance(value, list) else [*as_table(value).values()]
    if data.get("minified") != "composer/2.0":
        return [as_table(entry) for entry in entries]
    result: list[Table] = []
    current: Table = {}
    for entry in entries:
        # Each entry only contains the differences to the previous one
        current = {**current, **as_table(entry)}
        current = {k: v for k, v in current.items() if v != "__unset"}
        result.append(current)
    return result


class _Repository(NamedTuple):
    """Content of packages.json"""

    metadata_url: str  # With a placeholder for the name, empty if all packages are included
    included: list[Table]


class _Package(NamedTuple):
    """Versions of a package and the repository that contains them"""

    entries: list[Table]
    server: RegistryServer | None = None


class ComposerRegistry(Registry):
    """Service for reading package metadata from repositories of Composer"""

    def __init__(
        self, http: HttpClient | None = None, settings: RegistrySettings | None = None
    ) -> None:
        """
        Initialize the service

        Args:
            http: HTTP client
            settings: Private repositories
        """
        self.http = http or HttpClient()
        self.settings = settings or RegistrySettings()
        self._packages: dict[str, _Package] = {}
        self._repositories: dict[str, _Repository] = {}

    def _get_package(self, name: str, branches: bool = False) -> _Package:
        """Get the metadata of all versions or branches of a package"""
        key = name.lower()
        if not COMPOSER_NAME.fullmatch(key):
            raise ValueError(f"invalid package name: {name}")
        path = f"{key}~dev" if branches else key
        if path not in self._packages:
            package = _Package([])
            # Like Composer, only use the first repository that contains the package
            for server in self.settings.find_servers(ProjectType.COMPOSER, key):
                entries = self._read_package(server, key, branches)
                if entries:
                    package = _Package(entries, server)
                    break
            self._packages[path] = package
        return self._packages[path]

    def _read_package(
        self, server: RegistryServer | None, name: str, branches: bool
    ) -> list[Table]:
        """Read the versions or branches of a package from a repository"""
        if server is None:
            return self._request_entries(f"{PACKAGIST_URL}/{_PLACEHOLDER}.json", name, branches)
        repository = self._read_repository(server)
        entries = [entry for data in repository.included for entry in _read_entries(data, name)]
        if repository.metadata_url and not entries:
            entries = self._request_entries(repository.metadata_url, name, branches)
            if branches:  # Some servers do not separate them
                entries += self._request_entries(repository.metadata_url, name, False)
        return [entry for entry in entries if is_branch(as_text(entry.get("version"))) == branches]

    def _request_entries(self, url: str, name: str, branches: bool) -> list[Table]:
        """Request the metadata of a package"""
        response = self.http.get(url.replace(_PLACEHOLDER, f"{name}~dev" if branches else name))
        if response.status_code == 404:
            return []
        response.raise_for_status()
        return _read_entries(parse_json(response.text), name)

    def _read_repository(self, server: RegistryServer) -> _Repository:
        """Read the address of the packages, or the packages themselves"""
        if server.url not in self._repositories:
            url = server.url if server.url.endswith(".json") else f"{server.url}/packages.json"
            data = self._request(url)
            included = [data]
            metadata_url = as_text(data.get("metadata-url"))
            if metadata_url:
                metadata_url = urljoin(url, metadata_url)
                start, placeholder, _ = metadata_url.partition(_PLACEHOLDER)
                if not placeholder or not self.settings.trust(server, start):
                    raise ValueError(f"invalid metadata-url in {url}")
            else:
                includes = list(as_table(data.get("includes")))
                if len(includes) > MAX_INCLUDES:
                    raise ValueError(f"too many included files in {url}")
                for include in includes:
                    include_url = urljoin(url, include)
                    if not self.settings.trust(server, include_url):
                        raise ValueError(f"invalid included file in {url}")
                    included.append(self._request(include_url))
                if not any(as_table(item.get("packages")) for item in included if item) and (
                    "providers-url" in data or "provider-includes" in data
                ):
                    raise ValueError(f"{url} only supports Composer 1")
            self._repositories[server.url] = _Repository(metadata_url, included)
        return self._repositories[server.url]

    def _request(self, url: str) -> Table:
        """Request a file that must exist"""
        response = self.http.get(url)
        response.raise_for_status()
        data = parse_json(response.text)
        # An empty table is written as list by PHP
        return {**data, "packages": data.get("packages") or {}}

    def _find_entry(self, name: str, version: str) -> Table | None:
        """Get the metadata of a version"""
        for entry in self._get_package(name, is_branch(version)).entries:
            if _normalize(as_text(entry.get("version"))) == _normalize(version):
                return entry
        return None

    @staticmethod
    def is_release(version: str) -> bool:
        """Check for an exact version instead of a branch such as "2.x-dev"."""
        return is_exact(version) and not is_branch(version.lower())

    def resolve(self, name: str, requirement: str) -> str | None:
        """Find the version a new installation would use, which is the newest one"""
        branch = get_branch(requirement)
        if branch:
            return branch if self._find_entry(name, branch) else None
        versions = [as_text(entry.get("version")) for entry in self._get_package(name).entries]
        return select_version(requirement, versions)

    def get_package(self, name: str, version: str) -> PublishedPackage | None:
        """Get the metadata of a package version"""
        entry = self._find_entry(name, version)
        if entry is None:
            return None
        url = as_text(as_table(entry.get("source")).get("url")) or as_text(entry.get("homepage"))
        archive_url = as_text(as_table(entry.get("dist")).get("url"))
        return PublishedPackage(
            name=name.lower(),
            version=version,
            licenses=self._read_licenses(entry),
            repository_url=strip_credentials(url) if url else None,
            archive_url=archive_url if self._is_archive(name, version, archive_url) else None,
        )

    def _is_archive(self, name: str, version: str, url: str) -> bool:
        """Check whether an archive may be downloaded"""
        if ARCHIVE_URL.fullmatch(url):
            return True
        server = self._get_package(name, is_branch(version)).server
        return (
            server is not None
            and is_same_server(url, server.url)
            and self.settings.trust(server, url)
        )

    @staticmethod
    def _read_licenses(entry: Table) -> list[License]:
        """Get the licenses. If there are several, Composer defines that one can be chosen"""
        value = entry.get("license")
        texts = [as_text(value)] if isinstance(value, str) else map(as_text, as_list(value))
        names = [normalize_name(text.strip()) for text in texts if text.strip()]
        if not names:
            return []
        if len(names) > 1:
            names = [f"({name})" if " " in name else name for name in names]
        # A branch can have changed since it was installed
        is_fixed = ComposerRegistry.is_release(as_text(entry.get("version")))
        source = LicenseSource.DECLARED if is_fixed else LicenseSource.OTHER_VERSION
        return [License(" OR ".join(names), source=source)]

    def get_requirements(self, name: str, version: str) -> list[Requirement] | None:
        """Get the packages a package version requires"""
        entry = self._find_entry(name, version)
        if entry is None:
            return None
        return [
            Requirement(required.lower(), as_text(constraint))
            for required, constraint in as_table(entry.get("require")).items()
            if not is_platform_package(required)
        ]
