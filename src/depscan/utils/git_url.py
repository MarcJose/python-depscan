# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Finds the repository and revision in versions that refer to GitHub, GitLab or Azure DevOps"""

import re
from collections.abc import Mapping, Sequence
from typing import NamedTuple
from urllib.parse import unquote

from depscan.models.dependency import ProjectType

GITHUB = "github.com"
GITLAB = "gitlab.com"
MAX_LENGTH = 1000

_FLAGS = re.ASCII | re.IGNORECASE
_PATH = r"(?P<path>[a-z0-9_][\w.-]*(?:/[a-z0-9_.][\w.-]*)+?)"
_HOST = r"(?P<host>[a-z0-9][a-z0-9.-]{0,252})"
_END = r"(?:\.git)?/?(?:@(?P<revision>[^#]+))?(?:#(?P<fragment>.*))?"
# Cargo versions start with "git:", see CargoScanner. npm also uses the notation of SSH
_URL = re.compile(
    rf"(?:git:)?(?:git\+)?(?P<scheme>https?|ssh|git)://(?:git@)?{_HOST}"
    rf"(?::(?P<port>\d{{1,5}}))?[/:]{_PATH}{_END}",
    _FLAGS,
)
_SSH = re.compile(rf"(?:git\+)?git@{_HOST}:{_PATH}{_END}", _FLAGS)
# Names in Azure DevOps can contain spaces
_NAME = r"(?:[\w.-]|%20){1,200}"
_AZURE = re.compile(
    rf"(?:git:)?(?:git\+)?https://{_HOST}(?::(?P<port>\d{{1,5}}))?/"
    rf"(?P<before>(?:{_NAME}/){{0,5}})_git/(?P<repository>{_NAME}){_END}",
    _FLAGS,
)
_AZURE_SSH = re.compile(
    r"(?:git:)?(?:git\+)?(?:ssh://)?git@ssh\.dev\.azure\.com(?::22)?[/:]v3/"
    rf"(?P<before>{_NAME}/{_NAME})/(?P<repository>{_NAME}){_END}",
    _FLAGS,
)
_SHORT = re.compile(
    rf"(?:(?P<alias>github|gitlab):)?{_PATH}(?:\.git)?(?:#(?P<fragment>.*))?", _FLAGS
)
_ARCHIVE = re.compile(
    rf"https://(?:codeload\.(?P<host>github\.com)/{_PATH}/(?:legacy\.)?(?:tar\.gz|zip)/"
    r"(?:refs/(?:heads|tags)/)?(?P<revision>[^#]+)"
    r"|github\.com/(?P<path2>[a-z0-9_][\w.-]*/[\w.-]+)/archive/"
    r"(?:refs/(?:heads|tags)/)?(?P<revision2>[^#]+?)\.(?:tar\.gz|zip))(?:#(?P<fragment>.*))?",
    _FLAGS,
)
_REVISION = re.compile(r"[a-z0-9_@][\w./@+-]{0,200}", _FLAGS)
# Cargo.lock contains the revision from Cargo.toml and the commit
_LOCKED_BY_CARGO = re.compile(r"\?(?:branch|tag|rev)=[^?#]*(?=#[0-9a-f]{40})")
_IGNORED_BY_PIP = re.compile(r"(?:^|&)(?!subdirectory=)[^&]*")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}", re.IGNORECASE)
_DIRECTORY = re.compile(r"[\w.@-]+(?:/[\w.@-]+)*", re.ASCII)


class GitSource(NamedTuple):
    """Directory in a revision of a repository"""

    host: str
    path: str
    revision: str
    directory: str = ""
    # Range of versions, for which a tag has to be found
    semver: str = ""

    @property
    def is_exact(self) -> bool:
        """Whether the revision is a commit, which cannot change"""
        return not self.semver and is_commit(self.revision)


def is_commit(revision: str) -> bool:
    """
    Check whether a revision is the complete hash of a commit

    Args:
        revision: Revision

    Returns:
        True if its content cannot change
    """
    return bool(_COMMIT.fullmatch(revision))


def _parse_fragment(fragment: str) -> GitSource | None:
    """Read revision and directory from the part after "#", None if they are not supported"""
    revision = directory = semver = ""
    # Ranges such as ">=1 <2" contain other separators, but no "&"
    for part in fragment.split("&"):
        key, separator, value = part.partition("=")
        if part.startswith("path:"):  # pnpm
            directory = part[5:]
        elif part.startswith("semver:"):
            semver = unquote(part[7:]).strip() or "*"
        elif key == "workspace":
            return None  # Has to be searched in the repository
        elif not separator:
            revision = part or revision
        elif key in ("commit", "rev", "tag", "branch", "head"):
            revision = value
        elif key == "subdirectory":
            directory = value
    return GitSource("", "", revision, directory.strip("/"), semver)


def _is_supported(host: str, scheme: str, port: str, servers: Mapping[str, int]) -> bool:
    """Check whether a repository is on GitHub, GitLab.com or one of the configured servers"""
    if host in (GITHUB, GITLAB):
        return True
    if host not in servers:
        return False
    if scheme not in ("http", "https"):
        return True  # Other ports are used for SSH
    return int(port or (443 if scheme == "https" else 80)) == servers[host]


class _Match(NamedTuple):
    """Parts of a version that refers to a repository"""

    host: str
    path: str
    revision: str
    fragment: str
    is_archive: bool = False


def _match_azure(version: str, organizations: Sequence[str]) -> _Match | None:
    """Read the URL of a repository of Azure DevOps"""
    match = _AZURE.fullmatch(version)
    if match:
        groups = match.groupdict(default="")
        host, before = str(groups["host"]).lower(), str(groups["before"])
        if host.endswith(".visualstudio.com"):  # Former addresses
            before = re.sub(r"^DefaultCollection/", "", before, flags=re.IGNORECASE)
            before = f"{host.removesuffix('.visualstudio.com')}/{before}"
            host = "dev.azure.com"
        port = str(groups["port"])
        address = f"https://{host}{f':{port}' if port not in ('', '443') else ''}/{before}"
    else:
        match = _AZURE_SSH.fullmatch(version)
        if match is None:
            return None
        groups = match.groupdict(default="")
        address = f"https://dev.azure.com/{groups['before']}/"
    for organization in organizations:
        if not address.lower().startswith(f"{organization.lower()}/"):
            continue
        repository = str(groups["repository"]).removesuffix(".git")
        # The project is left out if it has the same name
        project = address[len(organization) + 1 :].rstrip("/") or repository
        if "/" not in project:
            path = unquote(f"{project}/{repository}")
            return _Match(organization, path, str(groups["revision"]), str(groups["fragment"]))
    return None


def _match(
    version: str, project_type: ProjectType, servers: Mapping[str, int], azure: Sequence[str]
) -> _Match | None:
    """Find the parts of a version that refers to a repository on a known server"""
    found = _match_azure(version, azure) if azure else None
    if found:
        return found
    archive = _ARCHIVE.fullmatch(version)
    match = archive or _URL.fullmatch(version) or _SSH.fullmatch(version)
    if match is None and project_type is ProjectType.NPM:
        match = _SHORT.fullmatch(version)
    if match is None:
        return None

    groups = match.groupdict(default="")
    host = str(groups.get("host") or "").lower()
    if not host:
        # Only the short notation has aliases, "gitlab" in a URL is another server
        host = GITLAB if str(groups.get("alias") or "").lower() == "gitlab" else GITHUB
    elif host in (f"www.{GITHUB}", f"www.{GITLAB}"):
        host = host.removeprefix("www.")
    scheme, port = str(groups.get("scheme") or ""), str(groups.get("port") or "")
    if not _is_supported(host, scheme.lower(), port, servers):
        return None
    path = str(groups["path"] or groups.get("path2", "")).removesuffix(".git")
    if host == GITHUB and path.count("/") != 1:
        return None
    revision = str(groups.get("revision") or groups.get("revision2") or "")
    return _Match(host, path, revision, str(groups["fragment"]), archive is not None)


def parse_git_url(
    version: str,
    project_type: ProjectType,
    servers: Mapping[str, int] | None = None,
    azure: Sequence[str] = (),
) -> GitSource | None:
    """
    Find the repository a version refers to

    Args:
        version: Version, which comes from a project or lock file
        project_type: Ecosystem, which determines the notation
        servers: Hosts of other GitLab and GitHub servers and the ports of their websites
        azure: URLs of organizations of Azure DevOps, which are used as host of the source

    Returns:
        Source with validated parts, or None if the version is not a repository on a known server
    """
    if project_type is ProjectType.CARGO and len(version) <= MAX_LENGTH:
        version = _LOCKED_BY_CARGO.sub("", version, count=1)
    found = (
        _match(version, project_type, servers or {}, azure) if len(version) <= MAX_LENGTH else None
    )
    if found is None:
        return None
    parsed = _parse_fragment(found.fragment)
    revision = found.revision
    if found.is_archive:
        pass  # The fragment can contain a checksum
    elif project_type is ProjectType.PYTHON:
        # pip ignores other parts of the fragment than the directory
        parsed = _parse_fragment(_IGNORED_BY_PIP.sub("", found.fragment))
    elif revision:
        return None  # Part of the path for npm and Cargo
    else:
        revision = parsed.revision if parsed else ""
    if parsed is None or ".." in found.path:
        return None
    if parsed.semver and (project_type is not ProjectType.NPM or revision):
        return None
    revision = revision or "HEAD"
    if ".." in revision or not _REVISION.fullmatch(revision):
        return None
    directory = parsed.directory
    if directory and (".." in directory or not _DIRECTORY.fullmatch(directory)):
        return None
    return GitSource(found.host, found.path, revision, directory, parsed.semver)
