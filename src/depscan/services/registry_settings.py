# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Private registries, Git servers and the access data for them.

Tokens are only read from environment variables, because options are visible in the process list and
configuration files are often part of a repository.
"""

import base64
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from urllib.parse import urlsplit

from packaging.utils import canonicalize_name

from depscan.exceptions import ConfigurationError
from depscan.models.dependency import ProjectType
from depscan.utils.data import Table, as_list, as_table, as_text
from depscan.utils.msbuild import is_nuget_org
from depscan.utils.python_requirements import is_pypi
from depscan.utils.urls import strip_credentials

NPM_URL = "https://registry.npmjs.org"
MAVEN_CENTRAL_URL = "https://repo1.maven.org/maven2"
GITHUB_URL = "https://api.github.com"

# Addresses with the same packages as the public registries
_NPM_URLS = (NPM_URL, "https://registry.yarnpkg.com")
_MAVEN_URLS = (MAVEN_CENTRAL_URL, "https://repo.maven.apache.org/maven2")
# Contain other artifacts than Maven Central, which are not published there
_OTHER_MAVEN_URLS = (
    "https://maven.google.com",
    "https://dl.google.com/dl/android/maven2",
    "https://plugins.gradle.org/m2",
)
_SCOPE = re.compile(r"@[a-z0-9~][\w.~-]{0,100}", re.ASCII)
_GROUP = re.compile(r"[A-Za-z0-9_][\w.-]{0,200}", re.ASCII)
# Names of packages, or the start of names followed by "*"
_PACKAGE = re.compile(r"[A-Za-z0-9_][\w./-]{0,200}\*?", re.ASCII)
_RELEASE = re.compile(r"/[^/]+/[^/]+/releases/download/")
_CRATES_URLS = ("https://index.crates.io", "https://github.com/rust-lang/crates.io-index")
_PACKAGIST_HOSTS = ("packagist.org", "repo.packagist.org")
_LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


@dataclass(frozen=True)
class RegistryServer:
    """Registry in which packages are searched"""

    url: str
    # Scopes of npm, group IDs of Maven or patterns for names, empty for all packages
    names: tuple[str, ...] = ()
    authorization: str | None = field(default=None, repr=False)


def is_below(url: str, base: str) -> bool:
    """
    Check whether a URL is below another one

    Args:
        url: URL to check
        base: URL without slash at the end

    Returns:
        True if scheme, host, port and the start of the path are the same
    """
    if re.search(r"[\s\\]|\.\.|%2e", url, re.IGNORECASE):
        return False
    try:
        parts, expected = urlsplit(url), urlsplit(base)
        if parts.username is not None or (parts.scheme, parts.hostname, parts.port) != (
            expected.scheme,
            expected.hostname,
            expected.port,
        ):
            return False
    except ValueError:
        return False
    return parts.path == expected.path or parts.path.startswith(expected.path.rstrip("/") + "/")


def is_same_server(url: str, base: str) -> bool:
    """
    Check whether two URLs belong to the same server

    Args:
        url: URL to check
        base: URL of a registry

    Returns:
        True if scheme, host and port are the same
    """
    return is_below(url, base[: len(base) - len(urlsplit(base).path)])


def is_public_url(project_type: ProjectType, url: str) -> bool:
    """
    Check whether a URL belongs to the public registry

    Args:
        project_type: NUGET, COMPOSER, PYTHON or CARGO
        url: URL of a registry or package

    Returns:
        True for the public registry
    """
    if project_type is ProjectType.NUGET:
        return is_nuget_org(url)
    if project_type is ProjectType.PYTHON:
        return is_pypi(url)
    if project_type is ProjectType.CARGO:
        return url.rstrip("/") in _CRATES_URLS
    return any(is_same_server(url, f"https://{host}") for host in _PACKAGIST_HOSTS)


def get_github_host(server: RegistryServer) -> str:
    """
    Get the host of the website of a GitHub Enterprise server

    Args:
        server: Server with the address of its API

    Returns:
        Name of the host
    """
    host = urlsplit(server.url).hostname or ""
    return host.removeprefix("api.") if host.endswith(".ghe.com") else host


def _get_github_api(server: RegistryServer) -> RegistryServer:
    """Replace the address of a GitHub Enterprise server by that of its API"""
    parts = urlsplit(server.url)
    if (parts.hostname or "").endswith(".ghe.com"):  # Hosted by GitHub
        return replace(server, url=f"{parts.scheme}://api.{parts.hostname}")
    return replace(server, url=f"{server.url}/api/v3")


def _get_azure_organization(server: RegistryServer) -> RegistryServer:
    """Convert the access data for Azure DevOps, which expects tokens as password"""
    if not urlsplit(server.url).path.strip("/"):
        raise ValueError("the URL must contain the organization")
    authorization = server.authorization
    if authorization and authorization.startswith("Bearer "):
        token = authorization.removeprefix("Bearer ")
        authorization = "Basic " + base64.b64encode(f":{token}".encode()).decode()
    return replace(server, authorization=authorization)


def _get_cargo_registry(server: RegistryServer) -> RegistryServer:
    """Convert the access data for Cargo, which sends tokens without a type"""
    authorization = server.authorization
    if authorization and authorization.startswith("Bearer "):
        authorization = authorization.removeprefix("Bearer ")
    return replace(server, authorization=authorization)


def _matches(project_type: ProjectType, name: str, pattern: str) -> bool:
    """Check whether the name of a package matches a pattern such as "Acme.*"."""
    start = pattern.removesuffix("*")
    if project_type is ProjectType.PYTHON:
        name, start = canonicalize_name(name), canonicalize_name(start)
    name, start = name.lower(), start.lower()
    return name.startswith(start) if pattern.endswith("*") else name == start


class RegistrySettings:
    """Registries to use instead of or in addition to the public ones"""

    def __init__(
        self,
        npm: tuple[RegistryServer, ...] = (),
        maven: tuple[RegistryServer, ...] = (),
        github_authorization: str | None = None,
        others: Mapping[ProjectType, tuple[RegistryServer, ...]] | None = None,
        gitlab: tuple[RegistryServer, ...] = (),
        github: tuple[RegistryServer, ...] = (),
        azure: tuple[RegistryServer, ...] = (),
        archives: tuple[RegistryServer, ...] = (),
    ) -> None:
        """
        Initialize the settings

        Args:
            npm: Registries for certain scopes, or for all other packages if they have no names
            maven: Repositories in the order in which they are searched
            github_authorization: Header for GitHub, from which PHP packages are downloaded
            others: Registries of the other ecosystems in the order in which they are searched
            gitlab: GitLab servers
            github: Addresses of the API of GitHub Enterprise servers
            azure: Organizations or collections of Azure DevOps
            archives: Other addresses from which npm packages may be downloaded
        """
        self.npm = npm
        self.maven = maven
        self.others = others or {}
        self.gitlab = gitlab
        self.github = github
        self.azure = azure
        self.archives = archives
        self._github_authorization = github_authorization
        # Addresses named by the registries, for example for the files of packages
        self._addresses: dict[str, RegistryServer] = {}

    def find_npm(self, name: str) -> str:
        """
        Find the registry of an npm package, like npm does

        Args:
            name: Name of the package

        Returns:
            URL of the registry
        """
        scope = name.partition("/")[0]
        default = NPM_URL
        for server in self.npm:
            if scope in server.names:
                return server.url
            if not server.names:
                default = server.url
        return default

    def find_maven(self, group_id: str) -> list[str]:
        """
        Find the repositories that can contain an artifact

        Args:
            group_id: Group ID of the artifact

        Returns:
            URLs of the repositories. A group ID that is assigned to repositories is only searched
            there, so that nobody else can publish an artifact with the same name
        """
        assigned = [
            server.url
            for server in self.maven
            if any(group_id == name or group_id.startswith(f"{name}.") for name in server.names)
        ]
        if assigned:
            return assigned
        return [*(server.url for server in self.maven if not server.names), MAVEN_CENTRAL_URL]

    def find_servers(self, project_type: ProjectType, name: str) -> list[RegistryServer | None]:
        """
        Find the registries that can contain a package of NuGet, Composer, Python or Cargo

        Args:
            project_type: Ecosystem
            name: Name of the package

        Returns:
            Registries in the order in which they are searched, None for the public one. Packages
            that are assigned to registries are only searched there
        """
        servers = self.others.get(project_type, ())
        assigned: list[RegistryServer | None] = [
            server
            for server in servers
            if any(_matches(project_type, name, pattern) for pattern in server.names)
        ]
        return assigned or [*(server for server in servers if not server.names), None]

    def is_trusted_archive(self, url: str) -> bool:
        """
        Check whether an archive that a project refers to may be downloaded

        Foreign projects could otherwise send requests to any address, also in the local network.

        Args:
            url: URL of an npm package

        Returns:
            True for npm registries, releases on GitHub and addresses from the configuration
        """
        servers = [NPM_URL, *(server.url for server in (*self.npm, *self.archives))]
        if any(is_below(url, server) for server in servers):
            return True
        return is_below(url, "https://github.com") and bool(_RELEASE.match(urlsplit(url).path))

    def find_gitlab(self, host: str) -> RegistryServer | None:
        """
        Find the settings for a GitLab server

        Args:
            host: Name of the host

        Returns:
            Server or None if it is not configured
        """
        for server in self.gitlab:
            if urlsplit(server.url).hostname == host:
                return server
        return None

    def find_github(self, host: str) -> RegistryServer | None:
        """
        Find the settings for a GitHub Enterprise server

        Args:
            host: Name of the host of the website

        Returns:
            Server with the address of its API or None if it is not configured
        """
        for server in self.github:
            if get_github_host(server) == host:
                return server
        return None

    def trust(self, server: RegistryServer, url: str) -> bool:
        """
        Check an address that a registry names, for example for its files

        Access data is sent to it and everything below if it belongs to the same server.

        Args:
            server: Registry that names the address
            url: Absolute URL

        Returns:
            False if the address must not be used
        """
        if not is_below(url, url):
            return False
        if is_same_server(url, server.url):
            self._addresses[url.partition("?")[0].rstrip("/")] = server
            return True
        return urlsplit(url).scheme == "https"

    def get_authorization(self, url: str) -> str | None:
        """
        Get the header with the access data for a request

        Args:
            url: URL of the request

        Returns:
            Value of the header or None if the URL does not belong to a registry with access data
        """
        git_servers = [*self.gitlab, *self.github, *self.azure, RegistryServer(GITHUB_URL)]
        servers = [*self.npm, *self.maven, *git_servers, *self.archives]
        for others in self.others.values():
            servers.extend(others)
        address = url.partition("?")[0]
        while address and address not in self._addresses:
            address = address.rpartition("/")[0]
        found: RegistryServer | None = None
        for server in servers:
            # The most specific registry applies
            if is_below(url, server.url) and (found is None or len(server.url) > len(found.url)):
                found = server
        if address and is_below(url, address) and (found is None or len(address) > len(found.url)):
            return self._addresses[address].authorization
        if found is None:
            return None
        return self._github_authorization if found.url == GITHUB_URL else found.authorization

    def is_npm_queried(self, name: str, url: str) -> bool:
        """
        Check whether a package from an npm registry is also looked up there

        Args:
            name: Name of the package
            url: URL of the registry or of a file of the package

        Returns:
            False if the metadata can be that of a different package with the same name
        """
        server = self.find_npm(name)
        is_assigned = any(name.partition("/")[0] in item.names for item in self.npm)
        # npm uses the configured registry instead of the public one, even for locked packages
        known = (server,) if is_assigned else (server, *_NPM_URLS)
        return any(is_below(url.rstrip("/"), base) for base in known)

    def is_maven_queried(self, url: str) -> bool:
        """
        Check whether artifacts from a Maven repository are also looked up there

        Args:
            url: URL of the repository

        Returns:
            False if the metadata can be that of a different artifact with the same name
        """
        known = [server.url for server in self.maven] + [*_MAVEN_URLS, *_OTHER_MAVEN_URLS]
        return any(is_below(url.rstrip("/"), base) for base in known)

    def is_known(self, project_type: ProjectType, url: str) -> bool:
        """
        Check whether a registry is the public or a configured one, not for npm and Maven

        Args:
            project_type: Ecosystem
            url: URL in the settings of a project

        Returns:
            False if packages can be from a registry in which they are not searched
        """
        url = strip_credentials(url).rstrip("/")
        return is_public_url(project_type, url) or any(
            is_below(url, server.url) for server in self.others.get(project_type, ())
        )

    def is_searched(self, project_type: ProjectType, name: str, urls: Sequence[str]) -> bool | None:
        """
        Check whether a package of Composer, Python or Cargo is from a registry that is searched

        Args:
            project_type: Ecosystem
            name: Name of the package
            urls: URLs of the registry and the files in the lock file

        Returns:
            False if the metadata can be that of a different package with the same name, None if it
            depends on the settings of the project
        """
        servers = self.find_servers(project_type, name)
        urls = [strip_credentials(url).rstrip("/") for url in urls]
        if all(is_public_url(project_type, url) for url in urls):
            return None in servers
        for server in servers:
            # Files can have other paths than the index, but different indexes can be on one server
            if (
                server
                and all(is_same_server(url, server.url) for url in urls)
                and any(is_below(url, server.url) for url in urls)
            ):
                return True
        # Composer only locks the address of the archive, which can be on any server
        if project_type is ProjectType.COMPOSER and None not in servers:
            return False if any(is_public_url(project_type, url) for url in urls) else None
        return False

    def get_variant(self, project_type: ProjectType) -> str:
        """
        Get a suffix that separates cached data of different registries

        Args:
            project_type: Ecosystem

        Returns:
            Suffix, empty if only the public registry is used
        """
        servers: tuple[RegistryServer, ...] = ()
        if project_type is ProjectType.NPM:
            servers = self.npm
        elif project_type in (ProjectType.MAVEN, ProjectType.GRADLE):
            servers = self.maven
        else:
            servers = self.others.get(project_type, ())
        if not servers:
            return ""
        text = "\n".join(f"{server.url} {' '.join(server.names)}" for server in servers)
        return "@" + hashlib.sha256(text.encode()).hexdigest()[:16]


def _read_authorization(entry: Table, environment: Mapping[str, str]) -> str | None:
    """Create the header for access data from environment variables"""

    def read(key: str) -> str | None:
        if key not in entry:
            return None
        variable = as_text(entry[key])
        value = environment.get(variable, "").strip()
        if not value:
            raise ValueError(f"the environment variable {variable} is not set")
        if not value.isprintable():
            raise ValueError(f"the environment variable {variable} contains control characters")
        return value

    token, username, password = read("token_env"), read("username_env"), read("password_env")
    if token and not username and not password:
        return f"Bearer {token}"
    if username and password and not token:
        encoded = base64.b64encode(f"{username}:{password}".encode()).decode()
        return f"Basic {encoded}"
    if token or username or password:
        raise ValueError("expected either token_env, or username_env and password_env")
    return None


def _read_server(
    value: object, names_key: str, pattern: "re.Pattern[str]", environment: Mapping[str, str]
) -> RegistryServer:
    """Read a registry from the configuration"""
    entry = as_table(value)
    unknown = set(entry) - {"url", names_key, "token_env", "username_env", "password_env"}
    if unknown:
        raise ValueError(f"unknown setting {', '.join(sorted(unknown))}")
    # Cargo writes the protocol before the URL
    url = as_text(entry.get("url")).removeprefix("sparse+").rstrip("/")
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError(f"invalid URL: {url}")
    if parts.username is not None or parts.query or parts.fragment or not is_below(url, url):
        raise ValueError("the URL must not contain access data, parameters or relative parts")
    names = tuple(as_text(name) for name in as_list(entry.get(names_key)))
    for name in names:
        if not pattern.fullmatch(name):
            raise ValueError(f"invalid name in {names_key}: {name}")
    authorization = _read_authorization(entry, environment)
    if authorization and parts.scheme == "http" and parts.hostname not in _LOCAL_HOSTS:
        raise ValueError(f"access data is only sent with HTTPS: {url}")
    return RegistryServer(url, names, authorization)


def read_registries(data: Table, environment: Mapping[str, str]) -> RegistrySettings:
    """
    Read the registries from the configuration

    Args:
        data: Lists of registries and Git servers, and the access data for "github"
        environment: Environment variables with tokens and passwords

    Returns:
        Settings

    Raises:
        ConfigurationError: If a setting is invalid or an environment variable is missing
    """
    keys: dict[str, tuple[str, re.Pattern[str]]] = {
        "npm": ("scopes", _SCOPE),
        "maven": ("groups", _GROUP),
        "nuget": ("packages", _PACKAGE),
        "composer": ("packages", _PACKAGE),
        "python": ("packages", _PACKAGE),
        "cargo": ("packages", _PACKAGE),
        "gitlab": ("", _PACKAGE),
        "github": ("", _PACKAGE),
        "azure": ("", _PACKAGE),
        "archives": ("", _PACKAGE),
    }
    servers: dict[str, tuple[RegistryServer, ...]] = {}
    github: str | None = None
    for key, value in data.items():
        try:
            if key == "github" and isinstance(value, dict):
                entry = as_table(value)
                if set(entry) != {"token_env"}:
                    raise ValueError("expected token_env")
                github = _read_authorization(entry, environment)
            elif key in keys:
                servers[key] = tuple(
                    _read_server(item, *keys[key], environment) for item in as_list(value)
                )
            else:
                raise ValueError("unknown registry")
        except ValueError as e:
            raise ConfigurationError(f"registries: {key}: {e}") from e
    for key in ("gitlab", "github"):
        for server in servers.get(key, ()):
            if urlsplit(server.url).path or (server.authorization or "").startswith("Basic"):
                raise ConfigurationError(
                    f"registries: {key}: expected the address of the server and token_env"
                )
    enterprise: list[RegistryServer] = []
    for server in servers.get("github", ()):
        if urlsplit(server.url).hostname in ("github.com", "www.github.com"):
            github = server.authorization
        else:
            enterprise.append(_get_github_api(server))
    try:
        azure = tuple(map(_get_azure_organization, servers.get("azure", ())))
    except ValueError as e:
        raise ConfigurationError(f"registries: azure: {e}") from e
    if sum(not server.names for server in servers.get("npm", ())) > 1:
        raise ConfigurationError("registries: npm: only one registry can have no scopes")
    others = {
        ProjectType.NUGET: servers.get("nuget", ()),
        ProjectType.COMPOSER: servers.get("composer", ()),
        ProjectType.PYTHON: servers.get("python", ()),
        ProjectType.CARGO: tuple(map(_get_cargo_registry, servers.get("cargo", ()))),
    }
    return RegistrySettings(
        servers.get("npm", ()),
        servers.get("maven", ()),
        github,
        others,
        servers.get("gitlab", ()),
        tuple(enterprise),
        azure,
        servers.get("archives", ()),
    )
