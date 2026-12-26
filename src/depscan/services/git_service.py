# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Service for reading packages from Git repositories, and from archives that a project refers to

The repositories can be on GitHub, GitLab and Azure DevOps. An archive of the revision is read in
memory. Git is not used, and nothing is extracted, built or run.
"""

import io
import posixpath
import re
import tarfile
import zipfile
import zlib
from collections.abc import Callable, Iterator, Sequence
from functools import partial
from typing import IO, NamedTuple
from urllib.parse import quote, urlsplit

import requests
from packaging.utils import canonicalize_name

from depscan.models.dependency import Dependency, ProjectType
from depscan.services.archive_service import (
    MAX_DOWNLOAD_SIZE,
    MAX_FILES,
    MAX_TEXT_SIZE,
    LicenseFile,
    is_license_file,
)
from depscan.services.registry_settings import GITHUB_URL, RegistrySettings, get_github_host
from depscan.utils.archive import MAX_UNPACKED_SIZE, LimitedReader
from depscan.utils.data import (
    Table,
    as_list,
    as_table,
    as_text,
    parse_json,
    parse_json_list,
    parse_toml,
)
from depscan.utils.git_url import GITHUB, GitSource, is_commit, parse_git_url
from depscan.utils.http_client import HttpClient
from depscan.utils.logger import Logger
from depscan.utils.npm_version import exact_version, select_version

MANIFESTS = {
    ProjectType.NPM: ("package.json",),
    ProjectType.CARGO: ("Cargo.toml", ".gitmodules"),
    ProjectType.PYTHON: ("pyproject.toml", "setup.cfg", "setup.py"),
}
MAX_MANIFESTS = 2000
MAX_MANIFESTS_SIZE = 32 * 1024 * 1024
MAX_TAG_PAGES = 50
# Submodules searched for one repository, including nested ones, and how deep they can be nested
MAX_SUBMODULES = 20
MAX_SUBMODULE_DEPTH = 3
TAGS_PER_PAGE = 100
_SUBMODULE_PATH = re.compile(r"[\w.@-]+(?:/[\w.@-]+)*", re.ASCII)
_ARCHIVE_URL = re.compile(r"https?://[^?#]+\.(?:tgz|tar\.gz)(?:\?[^#]*)?", re.IGNORECASE)
_TAG = re.compile(r"^[0-9a-f]{4}([0-9a-f]{40,64}) refs/tags/([^\s^]+)(?:\^\{\})?$", re.MULTILINE)
# Like npm, which also accepts tags such as "package-v1.0.0"
_TAG_VERSION = re.compile(r"v?(\d+\.\d+\.\d+(?:[-+].+)?)$", re.ASCII)


class GitPackage(NamedTuple):
    """Package in a repository, archive or directory"""

    manifest: Table
    files: list[LicenseFile]
    # The license files are those of the repository, since the package itself has none
    has_shared_files: bool
    # Content of the project files by name
    texts: dict[str, str]


class _File(NamedTuple):
    """File in an archive"""

    path: str
    size: int  # As stated by the archive
    open: Callable[[], IO[bytes] | None]


class _Repository(NamedTuple):
    """Files of a repository that are needed to find packages and licenses"""

    manifests: dict[str, str]
    files: dict[str, str]


def _parent(path: str) -> str:
    """Get the directory of a file, empty for the root"""
    return path.rpartition("/")[0]


class GitService:
    """Service for reading packages from repositories"""

    def __init__(
        self,
        http: HttpClient | None = None,
        logger: Logger | None = None,
        settings: RegistrySettings | None = None,
    ) -> None:
        """
        Initialize the service

        Args:
            http: HTTP client
            logger: Logger instance
            settings: Git servers
        """
        self.logger = logger or Logger()
        self.http = http or HttpClient(logger=self.logger)
        self.settings = settings or RegistrySettings()
        self._organizations = [server.url for server in self.settings.azure]
        self._servers: dict[str, int] = {}
        for server in (*self.settings.gitlab, *self.settings.github):
            parts = urlsplit(server.url)
            is_github = server in self.settings.github
            host = get_github_host(server) if is_github else parts.hostname or ""
            self._servers[host] = parts.port or (443 if parts.scheme == "https" else 80)
        self._repositories: dict[tuple[str, ProjectType], _Repository | None] = {}
        self._tags: dict[tuple[str, str], dict[str, str]] = {}
        self._archives: dict[str, GitPackage | None] = {}
        self._submodules: dict[tuple[GitSource, str], GitSource | None] = {}

    def find_source(self, dependency: Dependency) -> GitSource | None:
        """
        Find the repository a dependency refers to

        Args:
            dependency: Dependency to check

        Returns:
            Source or None if the dependency is not from a supported repository
        """
        return self._find_source(dependency.name, dependency.version, dependency.project_type)

    def _find_source(self, name: str, version: str, project_type: ProjectType) -> GitSource | None:
        if project_type not in MANIFESTS or not name:
            return None
        return parse_git_url(version, project_type, self._servers, self._organizations)

    def is_changeable(self, dependency: Dependency) -> bool:
        """
        Check whether a dependency refers to a branch, tag or URL, whose content must not be cached

        Args:
            dependency: Dependency to check

        Returns:
            True if the content can change
        """
        source = self.find_source(dependency)
        if source is not None:
            return not source.is_exact
        return self._find_archive(dependency.version, dependency.project_type) is not None

    def is_read(self, dependency: Dependency) -> bool:
        """
        Check whether a dependency is read from its repository or archive instead of a registry

        Args:
            dependency: Dependency to check

        Returns:
            True if its metadata cannot be that of another package with the same name
        """
        return (
            self.find_source(dependency) is not None
            or self._find_archive(dependency.version, dependency.project_type) is not None
        )

    def _find_archive(self, version: str, project_type: ProjectType) -> str | None:
        """Get the URL of an archive that may be downloaded"""
        if project_type is not ProjectType.NPM or not _ARCHIVE_URL.match(version):
            return None
        url = version.partition("#")[0]
        return url if self.settings.is_trusted_archive(url) else None

    def get_package(self, name: str, version: str, project_type: ProjectType) -> GitPackage | None:
        """
        Get a package from a repository or archive

        Args:
            name: Name of the package
            version: Version that refers to a repository or archive
            project_type: Ecosystem

        Returns:
            Package, or None if it is not from a supported repository or not available
        """
        source = self._find_source(name, version, project_type)
        if source is None:
            url = self._find_archive(version, project_type)
            return self._get_archive(url) if url else None
        try:
            if source.semver:
                source = self._select_tag(source)
            repository = self._read(source, project_type)
            if repository is None:
                return None
            found = self._find(repository, source, name, project_type)
            if found is None and project_type is ProjectType.CARGO:
                # Archives do not contain submodules, which Cargo also searches
                nested = self._find_in_submodules(repository, source, name)
                if nested:
                    repository, found = nested
        except (ValueError, requests.RequestException) as e:
            self.logger.warning(f"Could not read {name}@{version}: {e}")
            return None
        if found is None:
            self.logger.warning(f"Package not found in its repository: {name}@{version}")
            return None

        directory, manifest = found
        prefix = f"{directory}/" if directory else ""
        files = self._select_files(repository, prefix)
        has_shared_files = not files and bool(prefix)
        if has_shared_files:
            files = [file for file in self._select_files(repository, "") if file.is_top_level]
        texts = {
            manifest_name: repository.manifests[prefix + manifest_name]
            for manifest_name in MANIFESTS[project_type]
            if prefix + manifest_name in repository.manifests
        }
        return GitPackage(manifest, files, has_shared_files, texts)

    def _get_archive(self, url: str) -> GitPackage | None:
        """Download an npm package"""
        if url not in self._archives:
            self._archives[url] = None
            try:
                self._archives[url] = self.read_archive(self.http.download(url, MAX_DOWNLOAD_SIZE))
            except (requests.RequestException, ValueError) as e:
                self.logger.warning(f"Could not read archive: {e}")
        return self._archives[url]

    def read_archive(self, content: bytes) -> GitPackage:
        """
        Read an npm package from an archive

        Args:
            content: Archive, whose files are all in one directory

        Returns:
            Package

        Raises:
            ValueError: If the archive is invalid or contains no package.json
        """
        try:
            repository = self._select(self._read_tar(content), MANIFESTS[ProjectType.NPM])
        except (tarfile.TarError, zlib.error, EOFError, OSError, RuntimeError) as e:
            raise ValueError(f"invalid archive: {e}") from e
        text = repository.manifests.get("package.json")
        if text is None:
            raise ValueError("the archive contains no package.json")
        return GitPackage(parse_json(text), self._select_files(repository, ""), False, {})

    def _select_tag(self, source: GitSource) -> GitSource:
        """Find the commit of the newest tag that matches a range of versions"""
        key = (source.host, source.path)
        if key not in self._tags:
            self._tags[key] = {}
            for tag, commit in self._read_tags(source):
                match = _TAG_VERSION.search(tag)
                version = exact_version(str(match[1])) if match else None
                if version and is_commit(commit):
                    # An annotated tag is followed by the commit it refers to
                    self._tags[key][version] = commit
        tags = self._tags[key]
        selected = select_version(source.semver, tags, None)
        if selected is None:
            raise ValueError("no tag matches")
        return source._replace(revision=tags[selected], semver="")

    def _read_tags(self, source: GitSource) -> Iterator[tuple[str, str]]:
        """Read the tags of a repository and their commits"""
        if source.host in self._organizations:
            project, _, repository = source.path.partition("/")
            url = (
                f"{source.host}/{quote(project)}/_apis/git/repositories/{quote(repository)}/refs"
                "?filter=tags/&peelTags=true&api-version=6.0"
            )
            response = self.http.get(url)
            response.raise_for_status()
            if response.headers.get("x-ms-continuationtoken"):
                raise ValueError("too many tags")
            for value in as_list(parse_json(response.text).get("value")):
                entry = as_table(value)
                commit = as_text(entry.get("peeledObjectId")) or as_text(entry.get("objectId"))
                yield as_text(entry.get("name")).removeprefix("refs/tags/"), commit
            return

        gitlab = self.settings.find_gitlab(source.host)
        github = self.settings.find_github(source.host)
        api = f"{github.url if github else GITHUB_URL}/repos/{source.path}/tags"
        if gitlab:
            project = quote(source.path, safe="")
            api = f"{gitlab.url}/api/v4/projects/{project}/repository/tags"
        elif not github and not (
            source.host == GITHUB and self.http.authorize and self.http.authorize(api)
        ):
            # The API of GitHub permits few requests without a token
            url = f"https://{source.host}/{source.path}.git/info/refs?service=git-upload-pack"
            text = self.http.download(url, MAX_DOWNLOAD_SIZE).decode("utf-8", errors="replace")
            if not text.endswith("0000"):
                raise ValueError("the list of tags is incomplete")
            for match in _TAG.finditer(text):
                yield str(match[2]), str(match[1])
            return

        for page in range(1, MAX_TAG_PAGES + 1):
            response = self.http.get(f"{api}?per_page={TAGS_PER_PAGE}&page={page}")
            response.raise_for_status()
            entries = parse_json_list(response.text)
            for value in entries:
                entry = as_table(value)
                target = as_table(entry.get("commit"))
                sha = as_text(target.get("sha")) or as_text(target.get("id"))
                yield as_text(entry.get("name")), sha
            if len(entries) < TAGS_PER_PAGE:
                return
        raise ValueError("too many tags")

    @staticmethod
    def _select_files(repository: _Repository, prefix: str) -> list[LicenseFile]:
        """Get the license files below a directory"""
        files = [
            LicenseFile(path.removeprefix(prefix), text)
            for path, text in repository.files.items()
            if path.startswith(prefix)
        ]
        return sorted(files, key=LicenseFile.sort_key)

    def _find(
        self, repository: _Repository, source: GitSource, name: str, project_type: ProjectType
    ) -> tuple[str, Table] | None:
        """Find the directory and the manifest of a package"""
        if project_type is ProjectType.CARGO:
            return self._find_crate(repository, name)

        prefix = f"{source.directory}/" if source.directory else ""
        text = repository.manifests.get(prefix + MANIFESTS[project_type][0])
        if project_type is ProjectType.NPM:
            return None if text is None else (source.directory, parse_json(text))

        # Packages without pyproject.toml are described by a script, which is not run
        manifest = parse_toml(text) if text is not None else {}
        poetry = as_table(as_table(manifest.get("tool")).get("poetry"))
        found = as_text(as_table(manifest.get("project")).get("name")) or as_text(
            poetry.get("name")
        )
        if found and canonicalize_name(found) != canonicalize_name(name):
            return None
        return source.directory, manifest

    @staticmethod
    def _find_crate(repository: _Repository, name: str) -> tuple[str, Table] | None:
        """Find a crate, which Cargo searches in the whole repository"""
        # The first directories are preferred, since the others can contain examples
        paths = [path for path in repository.manifests if path.endswith("Cargo.toml")]
        for _, path in sorted((path.count("/"), path) for path in paths):
            try:
                manifest = parse_toml(repository.manifests[path])
                package = as_table(manifest.get("package"))
            except ValueError:
                continue  # Repositories can contain invalid files for tests
            if package.get("name") != name:
                continue

            directory = _parent(path)
            workspace = GitService._find_cargo_workspace(repository, directory)
            if isinstance(package.get("license"), dict):  # license.workspace = true
                inherited = as_table(workspace.get("package")).get("license")
                package = {**package, "license": inherited}
            return directory, {**manifest, "package": package, "workspace": workspace}
        return None

    def _find_in_submodules(
        self, repository: _Repository, source: GitSource, name: str
    ) -> tuple[_Repository, tuple[str, Table]] | None:
        """Find a crate in the submodules of a repository, which are other repositories"""
        level = [(repository, source)]
        remaining = MAX_SUBMODULES
        for _ in range(MAX_SUBMODULE_DEPTH):
            nested: list[tuple[_Repository, GitSource]] = []
            for parent, parent_source in level:
                text = parent.manifests.get(".gitmodules", "")
                for path, url in self._read_submodules(text):
                    # Foreign repositories decide how many there are, so the limit is for all
                    if remaining == 0:
                        self.logger.warning(
                            f"Too many submodules in {source.path}, not all are searched for {name}"
                        )
                        return None
                    remaining -= 1
                    target = self._find_submodule(parent_source, path, url)
                    module = self._read(target, ProjectType.CARGO) if target else None
                    if target is None or module is None:
                        continue
                    found = self._find_crate(module, name)
                    if found:
                        return module, found
                    nested.append((module, target))
            level = nested
        return None

    @staticmethod
    def _read_submodules(text: str) -> list[tuple[str, str]]:
        """Read paths and URLs from .gitmodules"""
        sections: list[dict[str, str]] = []
        for line in text.splitlines():
            if line.strip().startswith("["):
                sections.append({})
            elif sections:
                key, _, value = line.partition("=")
                sections[-1][key.strip().lower()] = value.strip().strip('"')
        modules = [(values.get("path", ""), values.get("url", "")) for values in sections]
        return [
            (path, url)
            for path, url in modules
            if url and _SUBMODULE_PATH.fullmatch(path) and ".." not in path
        ]

    def _find_submodule(self, source: GitSource, path: str, url: str) -> GitSource | None:
        """Find the repository and commit of a submodule, None if it is not supported"""
        key = (source, path)
        if key not in self._submodules:
            self._submodules[key] = None
            if url.startswith(("./", "../")) and source.host not in self._organizations:
                url = f"https://{source.host}/{posixpath.normpath(f'{source.path}/{url}')}"
            # Only repositories on known servers are read, since foreign ones contain the URLs
            target = self._find_source(path, url, ProjectType.CARGO)
            try:
                commit = self._read_submodule_commit(source, path) if target else ""
                if target and is_commit(commit):
                    self._submodules[key] = target._replace(revision=commit)
                else:
                    self.logger.warning(f"Submodule {path} of {source.path} is not supported")
            except (requests.RequestException, ValueError) as e:
                self.logger.warning(f"Could not read submodule {path} of {source.path}: {e}")
        return self._submodules[key]

    def _read_submodule_commit(self, source: GitSource, path: str) -> str:
        """Get the commit of a submodule, which only the APIs show. Empty if it is not known"""
        if source.host in self._organizations:
            return ""
        revision = quote(source.revision, safe="")
        gitlab = self.settings.find_gitlab(source.host)
        github = self.settings.find_github(source.host)
        if not gitlab and (github or source.host == GITHUB):
            base = f"{github.url if github else GITHUB_URL}/repos/{source.path}"
            response = self.http.get(f"{base}/contents/{quote(path)}?ref={revision}")
            response.raise_for_status()
            entry = parse_json(response.text)
            return as_text(entry.get("sha")) if entry.get("type") == "submodule" else ""

        server = gitlab.url if gitlab else f"https://{source.host}"
        url = (
            f"{server}/api/v4/projects/{quote(source.path, safe='')}/repository/tree"
            f"?path={quote(_parent(path), safe='')}&ref={revision}&per_page={TAGS_PER_PAGE}"
        )
        for page in range(1, MAX_TAG_PAGES + 1):
            response = self.http.get(f"{url}&page={page}")
            response.raise_for_status()
            entries = [as_table(value) for value in parse_json_list(response.text)]
            for entry in entries:
                if entry.get("path") == path:
                    return as_text(entry.get("id")) if entry.get("type") == "commit" else ""
            if len(entries) < TAGS_PER_PAGE:
                break
        return ""

    @staticmethod
    def _find_cargo_workspace(repository: _Repository, directory: str) -> Table:
        """Find the workspace to which a crate belongs, empty if there is none"""
        parent: str | None = directory
        while parent is not None:
            text = repository.manifests.get(f"{parent}/Cargo.toml".lstrip("/"), "")
            try:
                data = parse_toml(text)
            except ValueError:
                data = {}
            if "workspace" in data:
                return as_table(data["workspace"])
            parent = _parent(parent) if parent else None
        return {}

    def _get_urls(self, source: GitSource) -> list[str]:
        """Get the possible URLs of an archive"""
        revision = quote(source.revision, safe="/")
        gitlab = self.settings.find_gitlab(source.host)
        if gitlab:  # Only the API supports tokens
            project, revision = quote(source.path, safe=""), quote(source.revision, safe="")
            url = f"{gitlab.url}/api/v4/projects/{project}/repository/archive.tar.gz"
            return [f"{url}?sha={revision}"]
        github = self.settings.find_github(source.host)
        if github:
            return [f"{github.url}/repos/{source.path}/tarball/{revision}"]
        if source.host in self._organizations:
            return self._get_azure_urls(source)
        if source.host != GITHUB:
            return [f"https://{source.host}/{source.path}/-/archive/{revision}/archive.tar.gz"]
        url = f"{GITHUB_URL}/repos/{source.path}/tarball/{revision}"
        # Only the API supports tokens, but it permits few requests without one
        if self.http.authorize and self.http.authorize(url):
            return [url]
        return [f"https://codeload.github.com/{source.path}/tar.gz/{revision}"]

    @staticmethod
    def _get_azure_urls(source: GitSource) -> list[str]:
        """Get the URLs of an archive in Azure DevOps, which needs the type of the revision"""
        project, _, repository = source.path.partition("/")
        url = (
            f"{source.host}/{quote(project)}/_apis/git/repositories/{quote(repository)}/items"
            "?path=/&$format=zip&download=true&api-version=6.0"
        )
        if source.revision == "HEAD":
            return [url]
        revision = quote(source.revision, safe="")
        return [
            f"{url}&versionDescriptor.versionType={kind}&versionDescriptor.version={revision}"
            for kind in (("commit",) if source.is_exact else ("branch", "tag"))
        ]

    def _download(self, source: GitSource) -> bytes:
        """Download the archive of a repository"""
        urls = self._get_urls(source)
        for url in urls[:-1]:
            try:
                return self.http.download(url, MAX_DOWNLOAD_SIZE)
            except requests.HTTPError as e:
                response: requests.Response | None = e.response
                if response is None or response.status_code != 404:
                    raise
        return self.http.download(urls[-1], MAX_DOWNLOAD_SIZE)

    def _read(self, source: GitSource, project_type: ProjectType) -> _Repository | None:
        """Download a repository, returning None if it is not available"""
        key = (self._get_urls(source)[0], project_type)
        if key not in self._repositories:
            self._repositories[key] = None
            try:
                content = self._download(source)
                is_zip = source.host in self._organizations
                files = self._read_zip(content) if is_zip else self._read_tar(content)
                self._repositories[key] = self._select(files, MANIFESTS[project_type])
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
                self.logger.warning(f"Could not read repository {source.path}: {e}")
        return self._repositories[key]

    @staticmethod
    def _read_tar(content: bytes) -> Iterator[_File]:
        """List the files of an archive, which are all in one directory"""
        reader = LimitedReader(content, MAX_UNPACKED_SIZE)
        with tarfile.open(fileobj=reader, mode="r|") as archive:
            for member in archive:
                if member.isfile():
                    path = member.name.partition("/")[2]
                    yield _File(path, member.size, partial(archive.extractfile, member))

    @staticmethod
    def _read_zip(content: bytes) -> Iterator[_File]:
        """List the files of an archive of Azure DevOps"""
        if not content.startswith(b"PK"):  # Azure DevOps answers with a page to sign in
            raise ValueError("no archive received, access data can be missing or invalid")
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            for info in archive.infolist():
                # Other methods ignore the limit when reading
                if not info.is_dir() and info.compress_type in (
                    zipfile.ZIP_STORED,
                    zipfile.ZIP_DEFLATED,
                ):
                    yield _File(info.filename, info.file_size, partial(archive.open, info))

    @staticmethod
    def _select(files: Iterator[_File], names: Sequence[str]) -> _Repository:
        """Read license files and manifests"""
        repository = _Repository({}, {})
        total = 0
        for path, size, open_file in files:
            if "node_modules/" in path:
                continue
            if path.rpartition("/")[2] in names:
                target, limit = repository.manifests, MAX_MANIFESTS
            elif is_license_file(path, size):
                target, limit = repository.files, MAX_FILES
            else:
                continue
            if len(target) >= limit or size > MAX_TEXT_SIZE:
                # The files of the repository itself are needed to read it correctly
                if "/" not in path:
                    raise ValueError(f"too many or too large files: {path}")
                continue
            file = open_file()
            data = file.read(MAX_TEXT_SIZE + 1) if file else b""
            if len(data) > MAX_TEXT_SIZE:
                raise ValueError(f"{path} is larger than stated")
            text = data.decode("utf-8", errors="replace").strip()
            total += len(text)
            if total > MAX_MANIFESTS_SIZE:
                raise ValueError("the files are too large")
            if text:
                target[path] = text
        return repository
