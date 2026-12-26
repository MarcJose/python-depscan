# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Access to the indexes of crates.io and private registries.

An index lists all published versions of a crate and is used to resolve the version
requirements from Cargo.toml to concrete versions.

See https://doc.rust-lang.org/cargo/reference/registry-index.html
"""

import json
import re
from collections.abc import Callable, Collection
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import NamedTuple, Protocol
from urllib.parse import quote

import requests

from depscan.models.dependency import ProjectType
from depscan.services.registry_settings import RegistryServer, RegistrySettings
from depscan.utils.archive import read_tar_file
from depscan.utils.cargo_version import select_version
from depscan.utils.data import Table, as_list, as_table, as_text, parse_json, parse_toml
from depscan.utils.http_client import HttpClient

INDEX_URL = "https://index.crates.io"
CRATES_DOWNLOAD_URL = "https://static.crates.io/crates"
CRATE_NAME = re.compile(r"[A-Za-z0-9_-]+")
# Crates from directories, repositories or registries that are not known. Their names must not be
# sent to a registry
OTHER_SOURCES = ("path:", "git:", "unknown")
# Versions are used in URLs and paths
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
_MANIFEST = re.compile(r"[^/]+/Cargo\.toml")
_NOT_FOUND = (404, 410, 451)
# The index consists of static files, which Cargo also requests at the same time
_MAX_THREADS = 8


class CrateCache(Protocol):
    """Keeps published versions of crates, which never change"""

    def load_crates(self, keys: Collection[tuple[str, str]]) -> dict[tuple[str, str], str]:
        """Get the stored entries by name and version"""

    def store_crates(self, entries: dict[tuple[str, str], str]) -> None:
        """Store entries by name and version"""


class _Crate(NamedTuple):
    """Published versions of a crate and the private registry that contains them"""

    entries: list[Table]
    server: RegistryServer | None = None


def _get_prefix(name: str) -> str:
    """Get the directory of a crate in an index"""
    if len(name) <= 2:
        return str(len(name))
    return f"3/{name[0]}" if len(name) == 3 else f"{name[:2]}/{name[2:4]}"


class CratesIndex:
    """Resolves crate versions, remembering the versions of each crate"""

    def __init__(
        self, http: HttpClient | None = None, settings: RegistrySettings | None = None
    ) -> None:
        """
        Initialize the index

        Args:
            http: HTTP client
            settings: Private registries
        """
        self.http = http or HttpClient()
        self.settings = settings or RegistrySettings()
        self.cache: CrateCache | None = None
        # Entries of single versions on crates.io
        self._published: dict[tuple[str, str], Table] = {}
        self._crates: dict[str, _Crate] = {}
        self._download_urls: dict[str, str] = {}
        self._manifests: dict[tuple[str, str], bytes] = {}

    def get_versions(self, crate_name: str) -> list[str]:
        """
        Get all published versions of a crate that have not been yanked

        Args:
            crate_name: Name of the Cargo crate

        Returns:
            List of versions

        Raises:
            ValueError: If the crate name is invalid
            requests.RequestException: If the index cannot be read
        """
        return [
            as_text(entry["vers"])
            for entry in self._get_entries(crate_name)
            if not entry.get("yanked")
        ]

    def get_build_dependencies(self, crate_name: str, version: str) -> set[str]:
        """
        Get the crates a published version only needs to be built

        Args:
            crate_name: Name of the Cargo crate
            version: Exact version

        Returns:
            Names of the crates

        Raises:
            ValueError: If the crate name is invalid
            requests.RequestException: If the index cannot be read
        """
        kinds: dict[str, set[str]] = {}
        entry = self.get_entry(crate_name, version) or {}
        for value in as_list(entry.get("deps")):
            dependency = as_table(value)
            # Renamed dependencies contain their real name in "package"
            name = as_text(dependency.get("package")) or as_text(dependency.get("name"))
            kinds.setdefault(name, set()).add(as_text(dependency.get("kind"), "normal"))
        return {name for name, found in kinds.items() if found - {"dev"} == {"build"}}

    def get_entry(self, crate_name: str, version: str) -> Table | None:
        """
        Get the entry of a published version

        Args:
            crate_name: Name of the Cargo crate
            version: Exact version

        Returns:
            Entry or None if the version is not published

        Raises:
            ValueError: If the crate name is invalid
            requests.RequestException: If the index cannot be read
        """
        if (crate_name, version) in self._published:
            return self._published[crate_name, version]
        entries = self._get_entries(crate_name)
        return next((entry for entry in entries if entry["vers"] == version), None)

    def prefetch(
        self, crates: Collection[tuple[str, str]], report: Callable[[int, int], None]
    ) -> None:
        """
        Read many versions from the cache or crates.io at the same time

        Those that cannot be read are left out, so that get_entry() requests them again.

        Args:
            crates: Names and exact versions of crates on crates.io
            report: Called with the number of crates that were requested, and of all to request
        """
        # Other registries can contain a different crate, so that nothing of them is kept
        wanted = {
            (name, version)
            for name, version in crates
            if CRATE_NAME.fullmatch(name)
            and self.settings.find_servers(ProjectType.CARGO, name) == [None]
        } - self._published.keys()
        if self.cache:
            for key, text in self.cache.load_crates(wanted).items():
                self._published[key] = parse_json(text)
        missing = wanted - self._published.keys()
        names = sorted({name for name, _ in missing} - self._crates.keys())
        if names and not self.http.is_offline:
            report(0, len(names))
            with ThreadPoolExecutor(_MAX_THREADS) as executor:
                futures = [executor.submit(self._try_request, name) for name in names]
                try:
                    for count, _ in enumerate(as_completed(futures), start=1):
                        report(count, len(names))
                except BaseException:  # For example, if the user interrupts the scan
                    executor.shutdown(wait=False, cancel_futures=True)
                    raise

        found = {
            (name, version): entry
            for name, version in missing
            if name in self._crates
            for entry in self._crates[name].entries
            if entry["vers"] == version
        }
        self._published.update(found)
        if self.cache and found:
            self.cache.store_crates({key: json.dumps(entry) for key, entry in found.items()})

    def _try_request(self, crate_name: str) -> None:
        """Read the versions of a crate, unless this fails"""
        try:
            self._get_crate(crate_name)
        except (ValueError, requests.RequestException):
            return

    def _get_entries(self, crate_name: str) -> list[Table]:
        """Get the index entries of all versions of a crate"""
        return self._get_crate(crate_name).entries

    def _get_crate(self, crate_name: str) -> _Crate:
        """Find a crate in the first registry that contains it"""
        # The name comes from scanned files and is used in URLs and paths
        if not CRATE_NAME.fullmatch(crate_name):
            raise ValueError("invalid crate name")

        if crate_name not in self._crates:
            name = crate_name.lower()
            crate = _Crate([])
            for server in self.settings.find_servers(ProjectType.CARGO, name):
                base = server.url if server else INDEX_URL
                response = self.http.get(f"{base}/{_get_prefix(name)}/{name}")
                if server and response.status_code in _NOT_FOUND:
                    continue
                response.raise_for_status()
                entries = [parse_json(line) for line in response.text.splitlines() if line]
                crate = _Crate(
                    [item for item in entries if _VERSION.fullmatch(as_text(item.get("vers")))],
                    server,
                )
                break
            self._crates[crate_name] = crate
        return self._crates[crate_name]

    def is_private(self, crate_name: str) -> bool:
        """
        Check whether a crate must not be looked up on crates.io

        Args:
            crate_name: Name of the Cargo crate

        Returns:
            True if it is assigned to a private registry or was found in one

        Raises:
            ValueError: If the crate name is invalid
            requests.RequestException: If an index cannot be read
        """
        servers = self.settings.find_servers(ProjectType.CARGO, crate_name)
        if servers == [None]:
            return False
        return None not in servers or self._get_crate(crate_name).server is not None

    def get_download_url(self, crate_name: str, version: str) -> str:
        """
        Get the address of the archive of a crate

        Args:
            crate_name: Name of the Cargo crate
            version: Exact version

        Returns:
            URL

        Raises:
            ValueError: If the crate name or the settings of the registry are invalid
            requests.RequestException: If an index cannot be read
        """
        if not self.is_private(crate_name):
            path = f"{crate_name}/{crate_name}-{quote(version, safe='+')}.crate"
            return f"{CRATES_DOWNLOAD_URL}/{path}"

        crate = self._get_crate(crate_name)
        entry = next((item for item in crate.entries if item["vers"] == version), None)
        if crate.server is None or entry is None:
            raise ValueError(f"{crate_name}@{version} is not published")
        name = as_text(entry.get("name"))
        if name.lower() != crate_name.lower():
            raise ValueError(f"the index contains another crate for {crate_name}")
        url = self._get_template(crate.server)
        for marker, value in (
            ("{crate}", name),
            ("{version}", quote(version, safe="+")),
            ("{prefix}", _get_prefix(name)),
            ("{lowerprefix}", _get_prefix(name.lower())),
            ("{sha256-checksum}", quote(as_text(entry.get("cksum")), safe="")),
        ):
            url = url.replace(marker, value)
        if not self.settings.trust(crate.server, url):
            raise ValueError(f"invalid address of {crate_name}@{version}")
        return url

    def _get_template(self, server: RegistryServer) -> str:
        """Get the address of the archives in a registry, which contains placeholders"""
        if server.url not in self._download_urls:
            response = self.http.get(f"{server.url}/config.json")
            response.raise_for_status()
            url = as_text(parse_json(response.text).get("dl")).rstrip("/")
            if not url:
                raise ValueError(f"no address for downloads in {server.url}")
            if "{" not in url:
                url += "/{crate}/{version}/download"
            self._download_urls[server.url] = url
        return self._download_urls[server.url]

    def read_manifest(self, crate_name: str, version: str) -> bytes:
        """
        Read Cargo.toml from the archive of a crate, which is not extracted

        Args:
            crate_name: Name of the Cargo crate
            version: Exact version

        Returns:
            Content of the file

        Raises:
            ValueError: If the crate is invalid
            requests.RequestException: If the crate cannot be downloaded
        """
        key = (crate_name, version)
        if key not in self._manifests:
            response = self.http.get(self.get_download_url(crate_name, version))
            response.raise_for_status()
            content = read_tar_file(response.content, _MANIFEST)
            if content is None:
                raise ValueError("the crate contains no Cargo.toml")
            self._manifests[key] = content
        return self._manifests[key]

    def get_license(self, crate_name: str, version: str | None) -> str | None:
        """
        Get the license of a crate from a private registry, which its archive contains

        Args:
            crate_name: Name of the Cargo crate
            version: Exact version, None for the newest one

        Returns:
            License expression or None if it is not known

        Raises:
            ValueError: If the crate is invalid
            requests.RequestException: If the registry cannot be read
        """
        version = version or self.resolve(crate_name, "*")
        if version is None:
            return None
        content = self.read_manifest(crate_name, version).decode("utf-8", errors="replace")
        package = as_table(parse_toml(content).get("package"))
        if (as_text(package.get("name")).lower(), package.get("version")) != (
            crate_name.lower(),
            version,
        ):
            raise ValueError(f"the archive of {crate_name}@{version} contains another crate")
        return as_text(package.get("license")) or None

    def resolve(self, crate_name: str, requirement: str) -> str | None:
        """
        Resolve a version requirement to the newest matching version

        Args:
            crate_name: Name of the Cargo crate
            requirement: Version requirement from Cargo.toml

        Returns:
            Concrete version or None if no published version matches
        """
        return select_version(requirement, self.get_versions(crate_name))
