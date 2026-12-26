# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Service for reading license files from published packages.

The archives are only read in memory. Nothing is extracted, built or run.
"""

import io
import re
import tarfile
import zipfile
import zlib
from collections.abc import Iterator, Mapping
from typing import NamedTuple

import requests

from depscan.models.dependency import ProjectType
from depscan.services.crates_index import CRATE_NAME, CratesIndex
from depscan.services.npm_index import NpmIndex
from depscan.services.pom_service import PomService
from depscan.services.pypi_service import PyPIService
from depscan.services.registry import Registry
from depscan.services.registry_settings import is_below
from depscan.utils.archive import MAX_UNPACKED_SIZE, LimitedReader
from depscan.utils.data import as_table, as_text
from depscan.utils.http_client import HttpClient
from depscan.utils.logger import Logger

LICENSE_FILE = re.compile(
    r"(licen[cs]es?|copying|copyright|notice|unlicense)([-_. ].*)?", re.IGNORECASE
)
SOURCE_FILE = re.compile(
    r"\.(js|cjs|mjs|jsx|ts|tsx|map|json|rs|java|class|kt|py|c|h|cpp|go|rb|php|css|xml|toml|ya?ml)$",
    re.IGNORECASE,
)
_WHEEL_METADATA = re.compile(r"[^/]+\.dist-info(/licenses)?")
MAX_DOWNLOAD_SIZE = 100 * 1024 * 1024
MAX_TEXT_SIZE = 1024 * 1024
MAX_FILES = 100


class LicenseFile(NamedTuple):
    """License file of a package"""

    path: str
    text: str

    @property
    def is_top_level(self) -> bool:
        """Whether the file applies to the package itself instead of code bundled with it"""
        directory = self.path.rpartition("/")[0]
        return directory in ("", "META-INF") or bool(_WHEEL_METADATA.fullmatch(directory))

    def sort_key(self) -> tuple[bool, str]:
        """Get a key that sorts the files of the package itself first"""
        return not self.is_top_level, self.path


def is_license_file(path: str, size: int) -> bool:
    """
    Check whether a file is a license file of reasonable size

    Args:
        path: Path of the file in the package
        size: Size in bytes

    Returns:
        Result, only determined from the name
    """
    name = path.rpartition("/")[2]
    return (
        bool(LICENSE_FILE.fullmatch(name))
        and not SOURCE_FILE.search(name)
        and size <= MAX_TEXT_SIZE
    )


class ArchiveService:
    """Service for reading license files from published packages"""

    def __init__(
        self,
        logger: Logger | None = None,
        http: HttpClient | None = None,
        pypi_service: PyPIService | None = None,
        registries: Mapping[ProjectType, Registry] | None = None,
        npm_index: NpmIndex | None = None,
        pom_service: PomService | None = None,
        crates_index: CratesIndex | None = None,
    ) -> None:
        """
        Initialize the archive service

        Args:
            logger: Logger instance
            http: HTTP client
            pypi_service: Service used to find files on PyPI
            registries: Registries used to find packages of other ecosystems
            npm_index: Index used to find npm packages
            pom_service: Service used to download Maven artifacts
            crates_index: Index used to find crates
        """
        self.logger = logger or Logger()
        self.http = http or HttpClient(logger=self.logger)
        self.pypi_service = pypi_service or PyPIService(self.http)
        self.registries = registries or {}
        self.npm_index = npm_index or NpmIndex(self.http, self.logger)
        self.pom_service = pom_service or PomService(self.logger, self.http)
        self.crates_index = crates_index or CratesIndex(self.http)
        self._files: dict[tuple[str, str, ProjectType], list[LicenseFile]] = {}

    def get_license_files(
        self, name: str, version: str, project_type: ProjectType
    ) -> list[LicenseFile]:
        """
        Get the license files of a published package

        Args:
            name: Name of the package
            version: Exact version
            project_type: Type of the project

        Returns:
            License files, empty if there are none or the package is not available
        """
        key = (name, version, project_type)
        if key not in self._files:
            self._files[key] = []
            try:
                response, url = self._download(name, version, project_type)
                if response is not None:
                    is_repository = project_type is ProjectType.COMPOSER
                    is_zip = (
                        url.partition("?")[0].endswith((".jar", ".whl", ".zip", ".nupkg"))
                        or is_repository
                        or project_type is ProjectType.NUGET
                    )
                    self._files[key] = self._read(response.content, is_zip, is_repository)
            except (
                requests.RequestException,
                tarfile.TarError,
                zipfile.BadZipFile,
                zlib.error,
                EOFError,
                OSError,
                RuntimeError,
                ValueError,
            ) as e:
                self.logger.warning(f"Could not read license files of {name}@{version}: {e}")
        return self._files[key]

    def _download(
        self, name: str, version: str, project_type: ProjectType
    ) -> tuple[requests.Response | None, str]:
        """Download a package, returning None and an empty URL if it is not available"""
        if project_type in (ProjectType.MAVEN, ProjectType.GRADLE):
            group_id, _, artifact_id = name.partition(":")
            return self.pom_service.download(group_id, artifact_id, version, "jar"), ".jar"
        url = self._find_url(name, version, project_type)
        if not url:
            return None, ""
        response = self.http.get(url)
        response.raise_for_status()
        return response, url

    def _find_url(self, name: str, version: str, project_type: ProjectType) -> str | None:
        """Determine the download URL of a package"""
        if project_type == ProjectType.NPM:
            manifest = self.npm_index.get_manifest(name, version) or {}
            tarball = as_text(as_table(manifest.get("dist")).get("tarball"))
            return tarball if is_below(tarball, self.npm_index.settings.find_npm(name)) else None

        if project_type == ProjectType.CARGO:
            if not CRATE_NAME.fullmatch(name):
                return None
            return self.crates_index.get_download_url(name, version)

        if project_type == ProjectType.PYTHON:
            return self._find_python_url(name, version)

        if project_type in self.registries:
            package = self.registries[project_type].get_package(name, version)
            return package.archive_url if package else None

        return None

    def _find_python_url(self, name: str, version: str) -> str | None:
        """Select the smallest wheel, or the source archive if there is none"""
        metadata = self.pypi_service.get_metadata(name, version)
        for suffixes in ((".whl",), (".tar.gz", ".tgz", ".zip")):
            files = [
                (file.size, file.url)
                for file in (metadata.files if metadata else [])
                if file.url.partition("?")[0].endswith(suffixes)
            ]
            if files:
                size, url = min(files)
                if size > MAX_DOWNLOAD_SIZE:
                    raise ValueError("package is too large")
                return url
        return None

    def _read(self, content: bytes, is_zip: bool, has_directory: bool = False) -> list[LicenseFile]:
        """Read the license files from an archive, whose files can be all in one directory"""
        files: list[LicenseFile] = []
        for path, data in self._read_zip(content) if is_zip else self._read_tar(content):
            if has_directory:
                path = path.partition("/")[2]
            text = data.decode("utf-8", errors="replace").strip()
            if text:
                files.append(LicenseFile(path, text))
            if len(files) >= MAX_FILES:
                self.logger.warning(f"More than {MAX_FILES} license files, ignoring the rest")
                break
        return sorted(files, key=LicenseFile.sort_key)

    def _read_tar(self, content: bytes) -> Iterator[tuple[str, bytes]]:
        """Read license files from a tarball, whose files are all in one directory"""
        reader = LimitedReader(content, MAX_UNPACKED_SIZE)
        with tarfile.open(fileobj=reader, mode="r|") as archive:
            for member in archive:
                path = member.name.partition("/")[2]
                if member.isfile() and is_license_file(path, member.size):
                    file = archive.extractfile(member)
                    if file is not None:
                        yield path, file.read()

    def _read_zip(self, content: bytes) -> Iterator[tuple[str, bytes]]:
        """Read license files from a JAR file or wheel"""
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            for info in archive.infolist():
                if info.is_dir() or not is_license_file(info.filename, info.file_size):
                    continue
                # Other methods ignore the limit when reading
                if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise ValueError("unsupported compression")
                with archive.open(info) as file:
                    data = file.read(MAX_TEXT_SIZE + 1)
                if len(data) > MAX_TEXT_SIZE:
                    raise ValueError("license file is too large")
                yield info.filename, data
