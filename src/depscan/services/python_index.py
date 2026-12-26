# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Client for private Python package indexes.

They only offer the simple API, which lists the files of a package. The metadata is read from
separate files or from the packages themselves, which are neither built nor run.

See https://packaging.python.org/specifications/simple-repository-api/
"""

import re
from email import message_from_string
from html.parser import HTMLParser
from typing import NamedTuple
from urllib.parse import unquote, urljoin, urlsplit

from packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)
from packaging.version import InvalidVersion, Version

from depscan.services.registry_settings import RegistryServer, RegistrySettings
from depscan.utils.archive import MAX_METADATA_SIZE, read_tar_file, read_zip_file
from depscan.utils.data import Table, as_list, as_table, as_text, parse_json
from depscan.utils.http_client import HttpClient

MAX_PACKAGE_SIZE = 100 * 1024 * 1024
_ACCEPT = (
    "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, "
    "text/html;q=0.1"
)
_WHEEL_METADATA = re.compile(r"[^/]+\.dist-info/METADATA")
_SDIST_METADATA = re.compile(r"[^/]+/PKG-INFO")


class IndexFile(NamedTuple):
    """File in a package index"""

    url: str
    version: Version
    is_wheel: bool
    is_yanked: bool
    has_metadata: bool  # Whether the metadata is available as a separate file
    size: int


class IndexRelease(NamedTuple):
    """Package version in an index"""

    info: Table  # In the format of the JSON API of PyPI
    has_requirements: bool  # False if they are only known after building the package
    files: list[IndexFile]


class _LinkParser(HTMLParser):
    """Collects the links of an HTML page"""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Store the attributes of a link"""
        if tag == "a":
            self.links.append({key: value or "" for key, value in attrs})


def _parse_filename(filename: str) -> tuple[str, Version, bool] | None:
    """Get name, version and whether it is a wheel, None for other files"""
    try:
        if filename.endswith(".whl"):
            name, version, _, _ = parse_wheel_filename(filename)
            return name, version, True
        name, version = parse_sdist_filename(filename)
        return name, version, False
    except (InvalidWheelFilename, InvalidSdistFilename, InvalidVersion):
        return None


def _parse_links(text: str) -> list[Table]:
    """Read the files from an HTML page in the format of the JSON API"""
    parser = _LinkParser()
    parser.feed(text)
    return [
        {
            "url": link["href"],
            "yanked": "data-yanked" in link,
            "core-metadata": "data-core-metadata" in link or "data-dist-info-metadata" in link,
        }
        for link in parser.links
        if link.get("href")
    ]


def parse_metadata(content: bytes) -> tuple[Table, bool]:
    """
    Read the metadata of a package

    Args:
        content: File METADATA or PKG-INFO

    Returns:
        Values in the format of the JSON API of PyPI, and whether a source package with this
        metadata has the same requirements after it is built
    """
    message = message_from_string(content.decode("utf-8", errors="replace"))

    def read(key: str) -> list[str]:
        return [str(value).strip() for value in message.get_all(key) or []]

    def read_one(key: str) -> str:
        return next(iter(read(key)), "")

    urls: Table = {}
    for item in read("Project-URL"):
        label, _, url = item.partition(",")
        urls[label.strip()] = url.strip()
    info: Table = {
        "name": read_one("Name"),
        "version": read_one("Version"),
        "license_expression": read_one("License-Expression"),
        "license": read_one("License"),
        "classifiers": list(read("Classifier")),
        "requires_dist": list(read("Requires-Dist")),
        "project_urls": urls,
        "home_page": read_one("Home-page"),
    }
    try:
        is_static = Version(read_one("Metadata-Version")) >= Version("2.2")
    except InvalidVersion:
        is_static = False
    return info, is_static and "requires-dist" not in map(str.lower, read("Dynamic"))


class PythonIndex:
    """Client for private package indexes"""

    def __init__(self, http: HttpClient, settings: RegistrySettings) -> None:
        """
        Initialize the client

        Args:
            http: HTTP client
            settings: Package indexes
        """
        self.http = http
        self.settings = settings
        self._files: dict[tuple[str, str], list[IndexFile]] = {}

    def get_files(self, server: RegistryServer, name: str) -> list[IndexFile]:
        """
        Get the files of a package

        Args:
            server: Package index
            name: Normalized name of the package

        Returns:
            Files, empty if the index does not contain the package

        Raises:
            ValueError: If the response is invalid
            requests.RequestException: If the index cannot be read
        """
        key = (server.url, name)
        if key not in self._files:
            url = f"{server.url}/{name}/"
            response = self.http.get(url, _ACCEPT)
            if response.status_code == 404:
                self._files[key] = []
            else:
                response.raise_for_status()
                text = response.text
                files = (
                    list(map(as_table, as_list(parse_json(text).get("files"))))
                    if text.lstrip().startswith("{")
                    else _parse_links(text)
                )
                # Relative links refer to the page to which the server redirected
                found = [self._read_file(server, name, response.url or url, item) for item in files]
                self._files[key] = [file for file in found if file]
        return self._files[key]

    def _read_file(
        self, server: RegistryServer, name: str, base: str, item: Table
    ) -> IndexFile | None:
        """Read an entry, returning None if it is not a file of the package"""
        url = urljoin(base, as_text(item.get("url"))).partition("#")[0]
        parsed = _parse_filename(unquote(urlsplit(url).path.rpartition("/")[2]))
        if parsed is None or parsed[0] != name or not self.settings.trust(server, url):
            return None
        metadata = item.get("core-metadata") or item.get("dist-info-metadata")
        size = item.get("size")
        return IndexFile(
            url,
            version=parsed[1],
            is_wheel=parsed[2],
            is_yanked=item.get("yanked", False) is not False,
            has_metadata=bool(metadata),
            size=size if isinstance(size, int) else 0,
        )

    def get_release(
        self, server: RegistryServer, name: str, version: Version
    ) -> IndexRelease | None:
        """
        Get the metadata of a package version

        Args:
            server: Package index
            name: Normalized name of the package
            version: Exact version

        Returns:
            Metadata or None if the index does not contain the version

        Raises:
            ValueError: If the metadata is invalid or missing
            requests.RequestException: If the index cannot be read
        """
        available = self.get_files(server, name)
        files = [file for file in available if file.version == version]
        if not files and not version.local:
            # "1.0" also stands for builds such as "1.0+cpu"
            files = [file for file in available if Version(file.version.public) == version]
        if not files:
            return None
        file = min(files, key=_get_priority)
        info, is_static = parse_metadata(self._read_metadata(server, file))
        try:
            is_same = Version(as_text(info["version"])) == file.version
        except InvalidVersion:
            is_same = False
        if not is_same or canonicalize_name(as_text(info["name"])) != name:
            raise ValueError(f"the metadata in {file.url} is that of another package")
        return IndexRelease(info, file.is_wheel or is_static, files)

    def _read_metadata(self, server: RegistryServer, file: IndexFile) -> bytes:
        """Read the metadata of a file"""
        content: bytes | None
        path, separator, query = file.url.partition("?")
        if file.has_metadata and self.settings.trust(server, f"{path}.metadata"):
            return self.http.download(f"{path}.metadata{separator}{query}", MAX_METADATA_SIZE)
        if path.endswith(".zip"):
            content = read_zip_file(self.http.download(file.url, MAX_PACKAGE_SIZE), _SDIST_METADATA)
        elif file.is_wheel:
            content = read_zip_file(self.http.download(file.url, MAX_PACKAGE_SIZE), _WHEEL_METADATA)
        else:
            content = read_tar_file(self.http.download(file.url, MAX_PACKAGE_SIZE), _SDIST_METADATA)
        if content is None:
            raise ValueError(f"no metadata in {path}")
        return content


def _get_priority(file: IndexFile) -> tuple[bool, bool, bool, int, str]:
    """Get a key that sorts the files first whose metadata is reliable and small"""
    is_generic = file.url.partition("?")[0].endswith("-none-any.whl")
    return not file.is_wheel, not file.has_metadata, not is_generic, file.size, file.url
