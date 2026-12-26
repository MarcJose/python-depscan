# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for private registries of NuGet, Composer and Python, and for GitLab servers."""

import io
import json
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest
import requests
from conftest import Requests

from depscan.config import Config
from depscan.dependency_scanner import DependencyScanner
from depscan.models.dependency import Dependency, ProjectType
from depscan.services.cargo_config import CargoConfig
from depscan.services.crates_index import CratesIndex
from depscan.services.python_index import parse_metadata
from depscan.services.registry_settings import RegistrySettings, read_registries
from depscan.utils.git_url import parse_git_url
from depscan.utils.logger import Logger

Pages = tuple[dict[str, Any], Requests]
Files = dict[str, str]
ENVIRONMENT = {"TOKEN": "s3cret"}
AUTH = "Bearer s3cret"
FEED = "https://nuget.example.com/feed/index.json"
FLAT = "https://nuget.example.com/other/flat2"
NUGET = "https://api.nuget.org/v3-flatcontainer"
COMPOSER = "https://php.example.com/repo"
PACKAGIST = "https://repo.packagist.org/p2"
INDEX = "https://py.example.com/feed/simple"
FILES = "https://py.example.com/files"
PYPI = "https://pypi.org/pypi"
GITLAB = "https://git.example.com"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def settings(kind: str, url: str, *names: str) -> RegistrySettings:
    """Create settings with one registry."""
    entry: dict[str, Any] = {"url": url, "token_env": "TOKEN"}
    if names:
        entry["packages"] = list(names)
    return read_registries({kind: [entry]}, ENVIRONMENT)


def scan(
    tmp_path: Path, files: Files, registries: RegistrySettings | None = None, **options: Any
) -> tuple[DependencyScanner, list[Dependency]]:
    """Scan a project."""
    for name, text in files.items():
        path = tmp_path / "project" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    config = Config(tmp_path / "out", registries=registries, **options)
    scanner = DependencyScanner(config, Logger("CRITICAL"))
    return scanner, scanner.scan_project(tmp_path / "project")


def licenses(dependencies: list[Dependency]) -> dict[str, tuple[str, str, str]]:
    """Get version, license and its source of all packages."""
    result: dict[str, tuple[str, str, str]] = {}
    for item in dependencies:
        found = item.licenses[0]
        result[item.name] = (item.version, found.name, found.source.value)
        result.update(licenses(item.dependencies))
    return result


def archive(files: Files) -> bytes:
    """Create a ZIP archive."""
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as file:
        for name, text in files.items():
            file.writestr(name, text)
    return data.getvalue()


def tarball(files: Files) -> bytes:
    """Create a tar archive."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as file:
        for name, text in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(text.encode())
            file.addfile(info, io.BytesIO(text.encode()))
    return data.getvalue()


def requested(sent: Requests, text: str) -> list[str]:
    """Get the requested URLs that contain a text."""
    return [url for url, _ in sent if text in url]


# NuGet


def nuspec(name: str, license_name: str, dependency: str = "") -> str:
    """Create the metadata of a NuGet package."""
    nodes = f'<dependency id="{dependency}" version="1.0.0" />' if dependency else ""
    return (
        f"<package><metadata><id>{name}</id><version>1.0.0</version>"
        f'<license type="expression">{license_name}</license>'
        f"<dependencies>{nodes}</dependencies></metadata></package>"
    )


PROJECT = (
    "<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>"
    '<ItemGroup><PackageReference Include="Acme.A" Version="1.0.0" /></ItemGroup></Project>'
)
NUGET_CONFIG = f'<configuration><packageSources><add key="a" value="{FEED}" /></packageSources></configuration>'
SERVICES = {"resources": [{"@type": "PackageBaseAddress/3.0.0", "@id": f"{FLAT}/"}]}


@pytest.mark.parametrize("has_manifest", [True, False])
def test_nuget_feed(pages: Pages, tmp_path: Path, has_manifest: bool) -> None:
    content, sent = pages
    text = nuspec("Acme.A", "MIT", "B")
    content[FEED] = SERVICES
    content[f"{FLAT}/acme.a/index.json"] = {"versions": ["1.0.0"]}
    if has_manifest:
        content[f"{FLAT}/acme.a/1.0.0/acme.a.nuspec"] = text
    else:
        content[f"{FLAT}/acme.a/1.0.0/acme.a.1.0.0.nupkg"] = archive({"Acme.A.nuspec": text})
    content[f"{NUGET}/b/index.json"] = {"versions": ["1.0.0"]}
    content[f"{NUGET}/b/1.0.0/b.nuspec"] = nuspec("B", "Apache-2.0")

    files = {"a.csproj": PROJECT, "nuget.config": NUGET_CONFIG}
    _, dependencies = scan(tmp_path, files, settings("nuget", FEED, "Acme.*"))

    assert licenses(dependencies) == {
        "Acme.A": ("1.0.0", "MIT", "declared"),
        "B": ("1.0.0", "Apache-2.0", "declared"),
    }
    assert not requested(sent, f"{NUGET}/acme") and not requested(sent, f"{FLAT}/b/")
    # The token is only sent to the feed
    assert all((auth == AUTH) == url.startswith("https://nuget.example.com/") for url, auth in sent)


@pytest.mark.parametrize("address", ["http://nuget.example.com/x", "file:///etc", "", "/x"])
def test_invalid_nuget_address(pages: Pages, tmp_path: Path, address: str) -> None:
    content, sent = pages
    content[FEED] = {"resources": [{"@type": "PackageBaseAddress/3.0.0", "@id": address}]}

    _, dependencies = scan(tmp_path, {"a.csproj": PROJECT}, settings("nuget", FEED))

    assert licenses(dependencies)["Acme.A"][2] == "unknown"
    assert {url for url, _ in sent} == {FEED}


def test_no_access_data_for_other_servers(pages: Pages, tmp_path: Path) -> None:
    content, sent = pages
    content[FEED] = {
        "resources": [{"@type": "PackageBaseAddress/3.0.0", "@id": "https://cdn.example.org/x"}]
    }
    content["https://cdn.example.org/x/acme.a/index.json"] = {"versions": ["1.0.0"]}
    content["https://cdn.example.org/x/acme.a/1.0.0/acme.a.nuspec"] = nuspec("Acme.A", "MIT")

    _, dependencies = scan(tmp_path, {"a.csproj": PROJECT}, settings("nuget", FEED))

    assert licenses(dependencies)["Acme.A"][1] == "MIT"
    assert {auth for url, auth in sent if "cdn" in url} == {None}


def test_unlisted_nuget_source(pages: Pages, tmp_path: Path) -> None:
    content, _ = pages
    content[f"{NUGET}/acme.a/index.json"] = {"versions": ["1.0.0"]}
    content[f"{NUGET}/acme.a/1.0.0/acme.a.nuspec"] = nuspec("Acme.A", "MIT")
    project = PROJECT.replace(
        "</TargetFramework>",
        f"</TargetFramework><RestoreSources>https://api.nuget.org/v3/index.json;{FEED}"
        "</RestoreSources>",
    )

    _, dependencies = scan(tmp_path, {"a.csproj": project})

    assert licenses(dependencies)["Acme.A"][2] == "inferred"


# Composer


def composer(url: str = COMPOSER) -> str:
    """Create a composer.json."""
    repositories = [{"type": "composer", "url": url}]
    return json.dumps({"require": {"acme/a": "^1.0"}, "repositories": repositories})


def entry(version: str = "1.0.0", license_name: str = "MIT", **values: Any) -> dict[str, Any]:
    """Describe a version of a Composer package."""
    return {"version": version, "license": [license_name], **values}


def test_composer_repository(pages: Pages, tmp_path: Path) -> None:
    content, sent = pages
    dist = f"{COMPOSER}/dists/a.zip"
    versions = [
        entry("1.1.0", require={"b/b": "*"}, dist={"type": "zip", "url": dist}),
        # Without the flag "minified", nothing is inherited from the previous entry
        {"version": "1.0.0"},
    ]
    content[f"{COMPOSER}/packages.json"] = {"packages": [], "metadata-url": "/p2/%package%.json"}
    content["https://php.example.com/p2/acme/a.json"] = {"packages": {"acme/a": versions}}
    content[f"{PACKAGIST}/b/b.json"] = {"packages": {"b/b": [entry("2.0.0", "BSD-3-Clause")]}}
    content[dist] = archive({"a-1/LICENSE": "Copyright Acme"})

    scanner, dependencies = scan(
        tmp_path, {"composer.json": composer()}, settings("composer", COMPOSER, "acme/*")
    )

    assert licenses(dependencies) == {
        "acme/a": ("1.1.0", "MIT", "declared"),
        "b/b": ("2.0.0", "BSD-3-Clause", "declared"),
    }
    assert scanner.composer_registry._read_licenses(versions[1]) == []
    files = scanner.license_service.get_license_files(dependencies[0])
    assert [file.text for file in files] == ["Copyright Acme"]
    assert not requested(sent, f"{PACKAGIST}/acme")
    assert all((auth == AUTH) == url.startswith("https://php.example.com/") for url, auth in sent)


def test_included_composer_packages(pages: Pages, tmp_path: Path) -> None:
    content, _ = pages
    content[f"{COMPOSER}/packages.json"] = {"packages": [], "includes": {"include/all.json": {}}}
    versions = {"1.0.0": entry(), "dev-main": entry("dev-main", "GPL-2.0-only")}
    content[f"{COMPOSER}/include/all.json"] = {"packages": {"acme/a": versions}}

    scanner, dependencies = scan(
        tmp_path, {"composer.json": composer()}, settings("composer", COMPOSER)
    )

    assert licenses(dependencies) == {"acme/a": ("1.0.0", "MIT", "declared")}
    assert scanner.composer_registry.resolve("acme/a", "dev-main") == "dev-main"


@pytest.mark.parametrize("page", [500, 401, {"packages": {}, "metadata-url": "http://x/%package%"}])
def test_no_fallback_to_packagist(pages: Pages, tmp_path: Path, page: Any) -> None:
    content, sent = pages
    content[f"{COMPOSER}/packages.json"] = page
    content[f"{PACKAGIST}/acme/a.json"] = {"packages": {"acme/a": [entry()]}}

    _, dependencies = scan(tmp_path, {"composer.json": composer()}, settings("composer", COMPOSER))

    assert licenses(dependencies)["acme/a"][2] == "unknown"
    assert not requested(sent, "packagist")


@pytest.mark.parametrize(
    "locked, names, source",
    [
        ({"dist": {"url": f"{COMPOSER}/dists/a.zip"}}, [], "declared"),
        ({"dist": {"url": "https://api.github.com/x"}}, ["acme/*"], "declared"),
        ({"dist": {"url": "https://api.github.com/x"}}, [], "inferred"),
        ({}, [], "inferred"),
        ({"notification-url": "https://packagist.org/downloads/"}, [], "declared"),
        ({"notification-url": "https://packagist.org/downloads/"}, ["acme/*"], "inferred"),
    ],
)
def test_origin_in_composer_lock(
    pages: Pages, tmp_path: Path, locked: dict[str, Any], names: list[str], source: str
) -> None:
    content, _ = pages
    content[f"{COMPOSER}/packages.json"] = {"packages": {"acme/a": [entry()]}}
    lock = json.dumps({"packages": [{"name": "acme/a", "version": "1.0.0", **locked}]})

    _, dependencies = scan(
        tmp_path,
        {"composer.json": composer(), "composer.lock": lock},
        settings("composer", COMPOSER, *names),
    )

    assert licenses(dependencies)["acme/a"][2] == source


# Python


def metadata(name: str, license_name: str = "MIT", requires: str = "", version: str = "1.0") -> str:
    """Create the metadata of a Python package."""
    return (
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\nLicense: {license_name}\n"
        + (f"Requires-Dist: {requires}\n" if requires else "")
        + "\nLicense: GPL in the description\n"
    )


def pypi(name: str, license_name: str) -> dict[str, Any]:
    """Create the pages of a package on PyPI."""
    return {
        f"{PYPI}/{name}/json": {"releases": {"2.0": [{}]}},
        f"{PYPI}/{name}/2.0/json": {"info": {"license": license_name}, "urls": []},
    }


def requirements(name: str = "acme-a", index: str = INDEX) -> Files:
    """Create a project that uses the index."""
    return {"requirements.txt": f"--extra-index-url {index}\n{name}\n"}


@pytest.mark.parametrize("is_json", [True, False])
def test_python_index(pages: Pages, tmp_path: Path, is_json: bool) -> None:
    content, sent = pages
    wheel = f"{FILES}/acme_a-1.0-py3-none-any.whl"
    yanked = f"{FILES}/acme_a-3.0-py3-none-any.whl"
    if is_json:
        content[f"{INDEX}/acme-a/"] = {
            "files": [
                {"url": wheel, "core-metadata": {"sha256": "0"}, "yanked": False},
                {"url": yanked, "yanked": "broken"},
            ]
        }
        content[f"{wheel}.metadata"] = metadata("acme_a", requires="b>=1")
    else:
        content[f"{INDEX}/acme-a/"] = (
            '<a href="../../../files/acme_a-1.0-py3-none-any.whl#sha256=0">x</a>'
            f'<a href="{yanked}" data-yanked>x</a><a href="other-9.0.tar.gz">x</a><a>x</a>'
        )
        content[wheel] = archive(
            {"acme_a-1.0.dist-info/METADATA": metadata("Acme.A", requires="b>=1")}
        )
    content.update(pypi("b", "BSD-3-Clause"))

    _, dependencies = scan(tmp_path, requirements(), settings("python", INDEX, "acme_*"))

    assert licenses(dependencies) == {
        "acme-a": ("1.0", "MIT", "declared"),
        "b": ("2.0", "BSD-3-Clause", "declared"),
    }
    assert not requested(sent, f"{PYPI}/acme")
    assert all((auth == AUTH) == url.startswith("https://py.example.com/") for url, auth in sent)


@pytest.mark.parametrize(
    "text, is_incomplete",
    [
        (metadata("acme-a"), True),  # The requirements can be computed by setup.py
        (metadata("acme-a").replace("2.1", "2.2"), False),
        (metadata("acme-a").replace("2.1", "2.2\nDynamic: Requires-Dist"), True),
    ],
)
def test_python_source_package(
    pages: Pages, tmp_path: Path, text: str, is_incomplete: bool
) -> None:
    content, _ = pages
    content[f"{INDEX}/acme-a/"] = {"files": [{"url": f"{FILES}/acme_a-1.0.tar.gz"}]}
    content[f"{FILES}/acme_a-1.0.tar.gz"] = tarball({"acme_a-1.0/PKG-INFO": text})

    scanner, dependencies = scan(tmp_path, requirements(), settings("python", INDEX))

    assert licenses(dependencies) == {"acme-a": ("1.0", "MIT", "declared")}
    assert bool(scanner.incomplete) == is_incomplete


def test_local_version(pages: Pages, tmp_path: Path) -> None:
    content, _ = pages
    wheel = f"{FILES}/acme_a-1.0%2Bcpu-py3-none-any.whl"
    content[f"{INDEX}/acme-a/"] = {"files": [{"url": wheel, "core-metadata": True}]}
    content[f"{wheel}.metadata"] = metadata("acme-a", version="1.0+cpu")

    _, dependencies = scan(tmp_path, requirements("acme-a==1.0"), settings("python", INDEX))

    assert licenses(dependencies) == {"acme-a": ("1.0", "MIT", "declared")}


@pytest.mark.parametrize("text", [metadata("other"), metadata("acme-a", version="2.0"), "x"])
def test_metadata_of_another_package(pages: Pages, tmp_path: Path, text: str) -> None:
    content, _ = pages
    wheel = f"{FILES}/acme_a-1.0-py3-none-any.whl"
    content[f"{INDEX}/acme-a/"] = {"files": [{"url": wheel, "core-metadata": True}]}
    content[f"{wheel}.metadata"] = text

    _, dependencies = scan(tmp_path, requirements(), settings("python", INDEX))

    assert licenses(dependencies)["acme-a"][2] == "unknown"


def test_no_fallback_to_pypi(pages: Pages, tmp_path: Path) -> None:
    content, sent = pages
    content[f"{INDEX}/acme-a/"] = 503
    content.update(pypi("acme-a", "MIT"))

    _, dependencies = scan(tmp_path, requirements(), settings("python", INDEX))

    assert licenses(dependencies)["acme-a"][2] == "unknown"
    assert not requested(sent, "pypi.org")


@pytest.mark.parametrize(
    "registry, wheel, source",
    [
        (INDEX, f"{FILES}/acme_a-1.0-py3-none-any.whl", "declared"),
        ("https://py.example.com/other/simple", f"{FILES}/acme_a-1.0-py3-none-any.whl", "inferred"),
        (INDEX, "https://example.org/acme_a-1.0-py3-none-any.whl", "inferred"),
        ("https://pypi.org/simple", "https://files.pythonhosted.org/a.whl", "inferred"),
    ],
)
def test_origin_in_uv_lock(
    pages: Pages, tmp_path: Path, registry: str, wheel: str, source: str
) -> None:
    content, _ = pages
    url = f"{FILES}/acme_a-1.0-py3-none-any.whl"
    content[f"{INDEX}/acme-a/"] = {"files": [{"url": url, "core-metadata": True}]}
    content[f"{url}.metadata"] = metadata("acme-a")
    files = {
        "pyproject.toml": '[project]\nname = "x"\ndependencies = ["acme-a"]\n',
        "uv.lock": f'version = 1\n[[package]]\nname = "acme-a"\nversion = "1.0"\n'
        f'source = {{ registry = "{registry}" }}\nwheels = [{{ url = "{wheel}" }}]\n',
    }

    _, dependencies = scan(tmp_path, files, settings("python", INDEX, "acme-*"))

    assert licenses(dependencies)["acme-a"][2] == source


def test_unlisted_python_index(pages: Pages, tmp_path: Path) -> None:
    content, _ = pages
    content.update(pypi("b", "MIT"))
    registries = settings("python", INDEX, "acme-*")

    _, dependencies = scan(tmp_path, requirements("b", "https://x:y@other.example.com"), registries)
    assert licenses(dependencies)["b"][2] == "inferred"
    _, dependencies = scan(tmp_path, requirements("b", INDEX.replace("//", "//me:pw@")), registries)
    assert licenses(dependencies)["b"][2] == "declared"


def test_parse_metadata() -> None:
    info, is_static = parse_metadata(
        b"Metadata-Version: 2.4\nName: a\nVersion: 1\nLicense-Expression: MIT\n"
        b"Project-URL: Source, https://example.com/a\nClassifier: x\nClassifier: y\n"
        b"Summary: \xc3\xa4\n"
    )

    assert info["license_expression"] == "MIT"
    assert info["project_urls"] == {"Source": "https://example.com/a"}
    assert info["classifiers"] == ["x", "y"]
    assert is_static


# Settings


def test_names_and_order() -> None:
    registries = read_registries(
        {
            "nuget": [{"url": "https://a", "packages": ["Acme.*", "Tool"]}, {"url": "https://b"}],
            "python": [{"url": "https://c", "packages": ["my_tools-*"]}],
        },
        {},
    )

    def find(kind: ProjectType, name: str) -> list[str | None]:
        return [item.url if item else None for item in registries.find_servers(kind, name)]

    assert find(ProjectType.NUGET, "acme.X") == ["https://a"]
    assert find(ProjectType.NUGET, "tool") == ["https://a"]
    assert find(ProjectType.NUGET, "Acme") == ["https://b", None]
    assert find(ProjectType.NUGET, "Tools") == ["https://b", None]
    assert find(ProjectType.PYTHON, "My.Tools_x") == ["https://c"]
    assert find(ProjectType.COMPOSER, "a/b") == [None]
    assert registries.get_variant(ProjectType.PYTHON).startswith("@")
    assert registries.get_variant(ProjectType.COMPOSER) == ""


def test_trusted_addresses() -> None:
    registries = settings("python", INDEX)
    server = registries.find_servers(ProjectType.PYTHON, "a")[0]
    assert server

    assert registries.trust(server, "https://py.example.com/x/a.whl?b=c")
    assert registries.trust(server, "https://cdn.example.com/a.whl")
    for url in ("http://py.example.com/a", "https://a@py.example.com/", "/a", "https://b/../c"):
        assert not registries.trust(server, url)

    assert registries.get_authorization("https://py.example.com/x/a.whl?b=c") == AUTH
    for url in (
        "https://py.example.com/x",
        "https://cdn.example.com/a.whl",
        "https://py.example.com",
    ):
        assert registries.get_authorization(url) is None


def test_nuget_feed_without_package_address(pages: Pages, tmp_path: Path) -> None:
    content, sent = pages
    base = "https://nuget.example.com/registration"
    package = "https://nuget.example.com/Download/Acme.A/1.0.0"
    leaf = {"catalogEntry": {"id": "Acme.A", "version": "1.0.0"}, "packageContent": package}
    content[FEED] = {
        "resources": [
            {"@type": "RegistrationsBaseUrl", "@id": "https://nuget.example.com/old"},
            {"@type": "RegistrationsBaseUrl/3.6.0", "@id": f"{base}/"},
        ]
    }
    content[f"{base}/acme.a/index.json"] = {"items": [{"@id": f"{base}/page/1"}]}
    content[f"{base}/page/1"] = {"items": [leaf]}
    content[package] = archive({"Acme.A.nuspec": nuspec("Acme.A", "MIT"), "LICENSE": "Text"})

    scanner, dependencies = scan(tmp_path, {"a.csproj": PROJECT}, settings("nuget", FEED, "Acme.*"))

    assert licenses(dependencies) == {"Acme.A": ("1.0.0", "MIT", "declared")}
    files = scanner.license_service.get_license_files(dependencies[0])
    assert [file.text for file in files] == ["Text"]
    assert {auth for _, auth in sent} == {AUTH}


# Maven snapshots

MAVEN = "https://maven.example.com/libs"
SNAPSHOT = f"{MAVEN}/acme/a/1.0-SNAPSHOT"
BUILD = "1.0-20260102.030405-6"


def maven_metadata(value: str) -> str:
    """List the builds of a snapshot."""
    return (
        "<metadata><versioning><snapshot><timestamp>20260102.030405</timestamp>"
        "<buildNumber>6</buildNumber></snapshot><snapshotVersions><snapshotVersion>"
        "<classifier>sources</classifier><extension>pom</extension><value>x</value>"
        f"</snapshotVersion>{value}</snapshotVersions></versioning></metadata>"
    )


@pytest.mark.parametrize(
    "version, metadata_file, build, source",
    [
        (
            "1.0-SNAPSHOT",
            maven_metadata(
                f"<snapshotVersion><extension>pom</extension><value>{BUILD}</value></snapshotVersion>"
            ),
            BUILD,
            "other_version",
        ),
        ("1.0-SNAPSHOT", maven_metadata(""), BUILD, "other_version"),
        ("1.0-SNAPSHOT", None, "1.0-SNAPSHOT", "other_version"),
        (
            "1.0-SNAPSHOT",
            maven_metadata(
                "<snapshotVersion><extension>pom</extension><value>1.0-/../x</value></snapshotVersion>"
            ),
            "1.0-SNAPSHOT",
            "other_version",
        ),
        (BUILD, None, BUILD, "declared"),
    ],
)
def test_maven_snapshot(
    pages: Pages,
    tmp_path: Path,
    version: str,
    metadata_file: str | None,
    build: str,
    source: str,
) -> None:
    content, sent = pages
    if metadata_file:
        content[f"{SNAPSHOT}/maven-metadata.xml"] = metadata_file
    content[f"{SNAPSHOT}/a-{build}.pom"] = (
        "<project><licenses><license><name>MIT</name></license></licenses></project>"
    )
    entry_data = {"url": MAVEN, "groups": ["acme"], "token_env": "TOKEN"}
    pom = (
        "<project><dependencies><dependency><groupId>acme</groupId><artifactId>a</artifactId>"
        f"<version>{version}</version></dependency></dependencies></project>"
    )

    scanner, dependencies = scan(
        tmp_path,
        {"pom.xml": pom},
        read_registries({"maven": [entry_data]}, ENVIRONMENT),
        db_path=tmp_path / "cache.db",
    )

    assert licenses(dependencies) == {"acme:a": (version, "MIT", source)}
    assert {auth for _, auth in sent} == {AUTH}
    assert scanner.db_service
    cached = scanner.db_service.get_package("acme:a", version, ProjectType.MAVEN)
    assert (cached is None) == version.endswith("-SNAPSHOT")


# GitHub Enterprise and Azure DevOps

BASIC = "Basic OnMzY3JldA=="  # ":s3cret"
AZURE = "https://dev.azure.com/acme"


@pytest.mark.parametrize(
    "server, api",
    [
        ("https://github.example.com", "https://github.example.com/api/v3"),
        ("https://acme.ghe.com", "https://api.acme.ghe.com"),
    ],
)
def test_github_enterprise(pages: Pages, tmp_path: Path, server: str, api: str) -> None:
    content, sent = pages
    url = f"{api}/repos/team/a/tarball/{COMMIT}"
    manifest = json.dumps({"name": "a", "version": "1.0.0", "license": "MIT"})
    content[url] = tarball({"a-1/package.json": manifest})
    host = server.removeprefix("https://")
    version = f"git+ssh://git@{host}/team/a.git#{COMMIT}"
    files = {"package.json": json.dumps({"dependencies": {"a": version}})}

    _, dependencies = scan(tmp_path, files, settings("github", server))

    assert dependencies[0].licenses[0].name == "MIT"
    assert set(sent) == {(url, AUTH)}


def test_token_for_github_and_enterprise() -> None:
    registries = read_registries(
        {
            "github": [
                {"url": "https://github.com", "token_env": "PUBLIC"},
                {"url": "https://github.example.com", "token_env": "OWN"},
            ]
        },
        {"PUBLIC": "x", "OWN": "y"},
    )

    assert registries.get_authorization("https://api.github.com/repos/a") == "Bearer x"
    assert registries.get_authorization("https://github.example.com/api/v3/x") == "Bearer y"
    assert registries.get_authorization("https://github.example.com/other") is None


@pytest.mark.parametrize(
    "version, path",
    [
        ("git+https://dev.azure.com/acme/Shop/_git/ui#v1", "Shop/ui"),
        ("git+https://dev.azure.com/ACME/My%20Shop/_git/ui#v1", "My Shop/ui"),
        ("https://dev.azure.com/acme/_git/ui#v1", "ui/ui"),
        ("https://acme.visualstudio.com/DefaultCollection/Shop/_git/ui#v1", "Shop/ui"),
        ("git+ssh://git@ssh.dev.azure.com/v3/acme/Shop/ui#v1", "Shop/ui"),
        ("git@ssh.dev.azure.com:v3/acme/Shop/ui#v1", "Shop/ui"),
        ("https://dev.azure.com/other/Shop/_git/ui#v1", None),
        ("https://dev.azure.com/acme-other/Shop/_git/ui#v1", None),
        ("https://dev.azure.com:8443/acme/Shop/_git/ui#v1", None),
        ("https://dev.azure.com/acme/a/b/_git/ui#v1", None),
        ("https://dev.azure.com/acme/../_git/ui#v1", None),
        ("https://acme.visualstudio.com.example.org/Shop/_git/ui#v1", None),
        ("https://dev.azure.com@example.org/acme/Shop/_git/ui#v1", None),
    ],
)
def test_azure_urls(version: str, path: str | None) -> None:
    source = parse_git_url(version, ProjectType.NPM, azure=[AZURE])

    assert (source and source.path) == path
    assert source is None or (source.host, source.revision) == (AZURE, "v1")
    assert parse_git_url(version, ProjectType.NPM) is None


@pytest.mark.parametrize(
    "revision, kinds",
    [(f"#{COMMIT}", ["commit"]), ("#main", ["branch"]), ("#v1", ["branch", "tag"]), ("", [""])],
)
def test_azure_repository(pages: Pages, tmp_path: Path, revision: str, kinds: list[str]) -> None:
    content, sent = pages
    base = f"{AZURE}/My%20Shop/_apis/git/repositories/ui/items"
    base += "?path=/&$format=zip&download=true&api-version=6.0"
    urls = [
        base
        + (
            f"&versionDescriptor.versionType={kind}&versionDescriptor.version={revision[1:]}"
            if kind
            else ""
        )
        for kind in kinds
    ]
    manifest = json.dumps({"name": "ui", "version": "1.0.0", "license": "MIT"})
    content[urls[-1]] = archive({"package.json": manifest, "src/x.js": "x"})
    version = f"git+https://acme@dev.azure.com/acme/My%20Shop/_git/ui{revision}"
    files = {"package.json": json.dumps({"dependencies": {"ui": version}})}

    _, dependencies = scan(tmp_path, files, settings("azure", AZURE))

    assert dependencies[0].licenses[0].name == "MIT"
    assert list(dict.fromkeys(sent)) == [(url, BASIC) for url in urls]


def test_azure_page_to_sign_in(pages: Pages, tmp_path: Path) -> None:
    content, _ = pages
    url = f"{AZURE}/p/_apis/git/repositories/ui/items?path=/&$format=zip&download=true"
    content[f"{url}&api-version=6.0"] = "<html>Sign in</html>"
    files = {
        "package.json": json.dumps({"dependencies": {"ui": f"git+{AZURE}/p/_git/ui"}}),
    }

    _, dependencies = scan(tmp_path, files, settings("azure", AZURE))

    assert dependencies[0].licenses[0].source.value == "unknown"


# GitLab


@pytest.mark.parametrize(
    "version, expected",
    [
        ("git+https://git.example.com/a/b/c.git#v1", ("git.example.com", "a/b/c", "v1")),
        ("git+ssh://git@git.example.com:2222/a/b.git#v1", ("git.example.com", "a/b", "v1")),
        ("git@git.example.com:a/b.git#v1", ("git.example.com", "a/b", "v1")),
        ("https://git.example.com:443/a/b.git#v1", ("git.example.com", "a/b", "v1")),
        ("https://git.example.com:8443/a/b.git#v1", None),
        ("http://git.example.com/a/b.git#v1", None),
        ("https://git.example.com.example.org/a/b.git#v1", None),
        ("https://git.example.com@example.org/a/b.git#v1", None),
        ("https://other.example.com/a/b.git#v1", None),
        ("https://www.git.example.com/a/b.git#v1", None),
        # Names in the local network or in the settings of SSH
        ("git@gitlab:a/b.git#v1", None),
        ("git+ssh://git@gitlab/a/b.git#v1", None),
        ("https://github/a/b#v1", None),
    ],
)
def test_gitlab_urls(version: str, expected: tuple[str, str, str] | None) -> None:
    source = parse_git_url(version, ProjectType.NPM, {"git.example.com": 443})

    assert (source and (source.host, source.path, source.revision)) == expected
    assert parse_git_url(version, ProjectType.NPM) is None


def test_gitlab_server(pages: Pages, tmp_path: Path) -> None:
    content, sent = pages
    url = f"{GITLAB}/api/v4/projects/group%2Fsub%2Fa/repository/archive.tar.gz?sha={COMMIT}"
    manifest = json.dumps({"name": "a", "version": "1.0.0", "license": "MIT"})
    content[url] = tarball({"a-1/package.json": manifest})
    version = f"git+ssh://git@git.example.com/group/sub/a.git#{COMMIT}"
    files = {"package.json": json.dumps({"dependencies": {"a": version}})}

    _, dependencies = scan(tmp_path, files, settings("gitlab", GITLAB))

    assert dependencies[0].licenses[0].name == "MIT"
    assert set(sent) == {(url, AUTH)}


def test_gitlab_server_is_not_contacted_without_settings(pages: Pages, tmp_path: Path) -> None:
    version = f"git+https://git.example.com/a/a.git#{COMMIT}"

    scan(tmp_path, {"package.json": json.dumps({"dependencies": {"a": version}})})

    assert not requested(pages[1], "git.example.com")


def test_errors_contain_no_access_data(pages: Pages, tmp_path: Path) -> None:
    pages[0][f"{INDEX}/acme-a/"] = 401
    scan(tmp_path, requirements(), settings("python", INDEX))

    assert requests.get(INDEX, timeout=1).status_code == 404
    for path in (tmp_path / "out").rglob("*"):
        assert path.is_dir() or b"s3cret" not in path.read_bytes()


@pytest.mark.parametrize("version", ["git+https://git.example.com/a/b.git", "file:../b", "a/b#v1"])
def test_names_of_other_npm_packages_are_not_sent(
    pages: Pages, tmp_path: Path, version: str
) -> None:
    content, sent = pages
    content["https://registry.npmjs.org/b/latest"] = {"license": "MIT"}
    files = {"package.json": json.dumps({"dependencies": {"b": version}})}

    _, dependencies = scan(tmp_path, files)

    assert dependencies[0].licenses[0].source.value == "unknown"
    assert not requested(sent, "npmjs")


@pytest.mark.parametrize("source", ['path = "../b"', 'git = "https://git.example.com/a/b"'])
def test_names_of_other_crates_are_not_sent(pages: Pages, tmp_path: Path, source: str) -> None:
    files = {"Cargo.toml": f"[package]\nname = 'x'\n[dependencies]\nb = {{ {source} }}\n"}

    _, dependencies = scan(tmp_path, files)

    assert dependencies[0].licenses[0].source.value == "unknown"
    assert not pages[1]


# Cargo

CRATES = "https://cargo.example.com/api/cargo/libs/index"
CRATES_IO = "https://index.crates.io"


def add_crate(
    content: dict[str, Any], name: str, license_name: str, dependencies: str = ""
) -> None:
    """Publish version 1.2.0 of a crate in the private registry."""
    content[f"{CRATES}/config.json"] = {"dl": "https://cargo.example.com/dl", "auth-required": True}
    index = f"{CRATES}/{name[:2]}/{name[2:4]}/{name}"
    content[index] = json.dumps({"name": name, "vers": "1.2.0", "deps": [], "cksum": "0"})
    manifest = f'[package]\nname = "{name}"\nversion = "1.2.0"\nlicense = "{license_name}"\n'
    content[f"https://cargo.example.com/dl/{name}/1.2.0/download"] = tarball(
        {f"{name}-1.2.0/Cargo.toml": manifest + dependencies, f"{name}-1.2.0/LICENSE": "Text"}
    )


def cargo(dependencies: str) -> Files:
    """Create a Rust project that knows the registry."""
    return {
        "Cargo.toml": f'[package]\nname = "x"\n[dependencies]\n{dependencies}\n',
        ".cargo/config.toml": f'[registries.own]\nindex = "sparse+{CRATES}/"\n',
    }


def test_cargo_registry(pages: Pages, tmp_path: Path) -> None:
    content, sent = pages
    add_crate(
        content,
        "acme-a",
        "MIT",
        f'[dependencies.acme-b]\nversion = "1"\nregistry-index = "sparse+{CRATES}/"\n'
        '[dependencies.other]\nversion = "1"\nregistry-index = "sparse+https://x.example.com/"\n',
    )
    add_crate(content, "acme-b", "Apache-2.0 OR MIT")
    registries = settings("cargo", f"sparse+{CRATES}/", "acme-*")

    scanner, dependencies = scan(
        tmp_path, cargo('acme-a = { version = "1", registry = "own" }'), registries
    )

    assert licenses(dependencies) == {
        "acme-a": ("1", "MIT", "declared"),
        "acme-b": ("1", "Apache-2.0 OR MIT", "declared"),
        "other": ("unknown", "Unknown", "unknown"),
    }
    files = scanner.license_service.get_license_files(dependencies[0])
    assert [file.text for file in files] == ["Text"]
    # Cargo sends the token without a type
    assert {auth for _, auth in sent} == {"s3cret"}
    assert all(url.startswith("https://cargo.example.com/") for url, _ in sent)


def test_missing_crate_is_not_searched_on_crates_io(pages: Pages, tmp_path: Path) -> None:
    content, sent = pages
    content[f"{CRATES}/config.json"] = {"dl": "https://cargo.example.com/dl"}

    _, dependencies = scan(tmp_path, cargo('acme-a = "1"'), settings("cargo", CRATES, "acme-*"))

    assert licenses(dependencies)["acme-a"][2] == "unknown"
    assert not requested(sent, "crates.io")


@pytest.mark.parametrize(
    "download, expected",
    [
        ("https://cdn.example.com/{prefix}/{crate}/{version}/{sha256-checksum}", "MIT"),
        ("https://cdn.example.com/{lowerprefix}/{crate}-{version}", "MIT"),
        ("http://cdn.example.com/{crate}", "Error"),
        ("https://cdn.example.com/../{crate}", "Error"),
        ("", "Error"),
    ],
)
def test_download_address_of_crates(
    pages: Pages, tmp_path: Path, download: str, expected: str
) -> None:
    content, sent = pages
    add_crate(content, "acme-a", "MIT")
    package = content["https://cargo.example.com/dl/acme-a/1.2.0/download"]
    content["https://cdn.example.com/ac/me/acme-a/1.2.0/0"] = package
    content["https://cdn.example.com/ac/me/acme-a-1.2.0"] = package
    content[f"{CRATES}/config.json"] = {"dl": download}

    _, dependencies = scan(tmp_path, cargo('acme-a = "1"'), settings("cargo", CRATES, "acme-*"))

    assert dependencies[0].licenses[0].name == expected
    assert {auth for url, auth in sent if "cdn" in url} <= {None}


@pytest.mark.parametrize(
    "spec, names, source",
    [
        ('{ version = "1", registry = "own" }', ["acme-*"], "declared"),
        ('{ version = "1", registry = "own" }', [], "declared"),
        (f'{{ version = "1", registry-index = "sparse+{CRATES}/" }}', ["acme-*"], "declared"),
        ('{ version = "1", registry = "missing" }', ["acme-*"], "declared"),
        ('{ version = "1", registry = "missing" }', [], "inferred"),
        ('{ version = "1", registry-index = "sparse+https://x.example.com/" }', [], "inferred"),
        ('"1"', [], "declared"),
        ('"1"', ["acme-*"], "inferred"),  # From crates.io according to the project
    ],
)
def test_registry_in_cargo_toml(
    pages: Pages, tmp_path: Path, spec: str, names: list[str], source: str
) -> None:
    add_crate(pages[0], "acme-a", "MIT")

    _, dependencies = scan(tmp_path, cargo(f"acme-a = {spec}"), settings("cargo", CRATES, *names))

    assert licenses(dependencies)["acme-a"][1:] == ("MIT", source)


@pytest.mark.parametrize(
    "locked, source",
    [
        (f"sparse+{CRATES}/", "declared"),
        ("registry+https://github.com/rust-lang/crates.io-index", "inferred"),
        ("sparse+https://x.example.com/", "inferred"),
    ],
)
def test_origin_in_cargo_lock(pages: Pages, tmp_path: Path, locked: str, source: str) -> None:
    add_crate(pages[0], "acme-a", "MIT")
    files = cargo('acme-a = { version = "1", registry = "own" }')
    files["Cargo.lock"] = (
        '[[package]]\nname = "x"\nversion = "1.0.0"\ndependencies = ["acme-a"]\n'
        f'[[package]]\nname = "acme-a"\nversion = "1.2.0"\nsource = "{locked}"\n'
    )

    _, dependencies = scan(tmp_path, files, settings("cargo", CRATES, "acme-*"))

    assert licenses(dependencies)["acme-a"] == ("1.2.0", "MIT", source)


def test_archive_with_another_crate(pages: Pages, tmp_path: Path) -> None:
    content, _ = pages
    add_crate(content, "acme-b", "MIT")
    package = content["https://cargo.example.com/dl/acme-b/1.2.0/download"]
    add_crate(content, "acme-a", "MIT")
    content["https://cargo.example.com/dl/acme-a/1.2.0/download"] = package

    _, dependencies = scan(tmp_path, cargo('acme-a = "1"'), settings("cargo", CRATES, "acme-*"))

    assert licenses(dependencies)["acme-a"][2] == "unknown"


REPLACED = '[source.crates-io]\nreplace-with = "m"\n[source.m]\n'
OTHER = "sparse+https://x.example.com/"


@pytest.mark.parametrize("is_locked", [True, False])
@pytest.mark.parametrize(
    "config, names, source",
    [
        ("", [], "declared"),
        (f'{REPLACED}registry = "sparse+{CRATES}/"', [], "declared"),
        (f'{REPLACED}registry = "sparse+{CRATES}/"', ["other-*"], "inferred"),
        (f'{REPLACED}registry = "{OTHER}"', [], "inferred"),
        (f'{REPLACED}directory = "vendor"', [], "inferred"),
        (f'{REPLACED}replace-with = "crates-io"\nregistry = "{OTHER}"', [], "inferred"),
        ('[source.crates-io]\nreplace-with = "missing"', [], "inferred"),
        (
            f'[source.crates-io]\nreplace-with = "o"\n[registries.o]\nindex = "{OTHER}"',
            [],
            "inferred",
        ),
        (f'[source.crates-io]\nregistry = "{OTHER}"', [], "inferred"),
        ('paths = ["local"]', [], "inferred"),
        ('include = "other.toml"', [], "inferred"),
    ],
)
def test_replaced_crates_io(
    pages: Pages, tmp_path: Path, is_locked: bool, config: str, names: list[str], source: str
) -> None:
    content, _ = pages
    add_crate(content, "acme-a", "MIT")
    content[f"{CRATES_IO}/ac/me/acme-a"] = content[f"{CRATES}/ac/me/acme-a"]
    content["https://crates.io/api/v1/crates/acme-a/1.2.0"] = {"version": {"license": "MIT"}}
    files = {**cargo('acme-a = "1"'), ".cargo/config.toml": config}
    if is_locked:
        files["Cargo.lock"] = (
            '[[package]]\nname = "x"\nversion = "1.0.0"\ndependencies = ["acme-a"]\n'
            '[[package]]\nname = "acme-a"\nversion = "1.2.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        )

    _, dependencies = scan(tmp_path, files, settings("cargo", CRATES, *names))

    assert licenses(dependencies)["acme-a"][1:] == ("MIT", source)


@pytest.mark.parametrize("name", [".cargo/config", "member/.cargo/config.toml"])
def test_conflicting_cargo_registries(pages: Pages, tmp_path: Path, name: str) -> None:
    add_crate(pages[0], "acme-a", "MIT")
    files = cargo("")
    files["member/Cargo.toml"] = files.pop("Cargo.toml") + (
        'acme-a = { version = "1", registry = "own" }\n'
    )
    files[name] = f'[registries.own]\nindex = "{OTHER}"\n'

    _, dependencies = scan(tmp_path, files, settings("cargo", CRATES, "acme-*"))

    assert licenses(dependencies)["acme-a"][2] == "inferred"


def test_cargo_config_outside_of_the_project(pages: Pages, tmp_path: Path) -> None:
    add_crate(pages[0], "acme-a", "MIT")
    (tmp_path / "outside.toml").write_text("")
    project = tmp_path / "project"
    (project / ".cargo").mkdir(parents=True)
    (project / ".cargo" / "config.toml").symlink_to(tmp_path / "outside.toml")

    _, dependencies = scan(
        tmp_path, {"Cargo.toml": '[dependencies]\nacme-a = "1"\n'}, settings("cargo", CRATES)
    )

    assert licenses(dependencies)["acme-a"][2] == "inferred"


@pytest.mark.parametrize(
    "version",
    ["1.2.0/../../../../evil", "1.2.0+/../../../../evil", "1.2.0-a/../../../evil", "1.2.0\n"],
)
def test_invalid_versions_in_the_index(pages: Pages, tmp_path: Path, version: str) -> None:
    content, sent = pages
    add_crate(content, "acme-a", "MIT")
    entry = {"name": "acme-a", "vers": version, "deps": [], "cksum": "0"}
    content[f"{CRATES}/ac/me/acme-a"] = json.dumps(entry)

    for requirement in ("*", f"={version.strip()}"):
        files = cargo(f"acme-a = {json.dumps(requirement)}")
        _, dependencies = scan(tmp_path, files, settings("cargo", CRATES, "acme-*"))
        assert dependencies[0].licenses[0].source.value == "unknown"

    assert not requested(sent, "/dl")
    assert not list(tmp_path.rglob("*evil*"))


def test_index_ignores_versions_with_paths(pages: Pages) -> None:
    versions = ["1.0.0", "1.1.0-rc.1+build.5", "2.0.0+/../../x", "2.0.0-a/../x", "3.0.0\n", ""]
    pages[0][f"{CRATES_IO}/ac/me/acme-a"] = "\n".join(
        json.dumps({"name": "acme-a", "vers": version}) for version in versions
    )

    assert CratesIndex().get_versions("acme-a") == versions[:2]


@pytest.mark.parametrize(
    "replaced, url, expected",
    [
        ("sparse+https://a.example.com/index/", "sparse+https://a.example.com/index", "own"),
        ("https://a.example.com/index", "registry+https://a.example.com/index", "own"),
        ("https://a.example.com/index", "sparse+https://a.example.com/index/", "?"),
        ("https://A.example.com/index.git", "registry+https://a.example.com/index", "?"),
        ("https://a.example.com:443/index", "registry+https://a.example.com/index", "?"),
        ("https://[a.example.com/index", "registry+https://b.example.com/index", "?"),
        ("https://b.example.com/index", "sparse+https://a.example.com/index/", "same"),
        ("https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/", "own"),
        (
            "https://GitHub.com/rust-lang/crates.io-index.git",
            "sparse+https://index.crates.io/",
            "?",
        ),
    ],
)
def test_addresses_of_replaced_registries(
    tmp_path: Path, replaced: str, url: str, expected: str
) -> None:
    (tmp_path / ".cargo").mkdir()
    (tmp_path / ".cargo" / "config.toml").write_text(
        f'[source.a]\nregistry = "{replaced}"\nreplace-with = "own"\n'
        '[source.own]\nregistry = "sparse+https://own.example.com/"\n'
    )

    result = CargoConfig(tmp_path / "Cargo.toml", tmp_path).resolve(url)

    urls = {"own": "https://own.example.com", "same": "https://a.example.com/index"}
    assert result == urls.get(expected, "?")


@pytest.mark.parametrize(
    "text, home, expected",
    [
        (f'{REPLACED}registry = "{OTHER}"', "elsewhere", "https://x.example.com"),
        (f'{REPLACED}registry = "{OTHER}"', ".", CRATES_IO),
        ("invalid", "elsewhere", "?"),
        ("[net]", "elsewhere", CRATES_IO),
        (None, "elsewhere", "?"),
    ],
)
def test_cargo_config_above_the_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str | None, home: str, expected: str
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / home))
    project = tmp_path / "project"
    project.mkdir()
    config = tmp_path / ".cargo" / "config.toml"
    config.parent.mkdir()
    if text is None:
        config.symlink_to(tmp_path / "other.toml")
    else:
        config.write_text(text)

    assert CargoConfig(project / "Cargo.toml", project).resolve(CRATES_IO) == expected


@pytest.mark.parametrize(
    "replaced, expected",
    [
        ("", "declared"),
        (f'[source.a]\nregistry = "sparse+{CRATES}/"\nreplace-with = "b"\n', "inferred"),
        # The user has assigned the crate, and it is not from crates.io
        ('[source.crates-io]\nreplace-with = "b"\n', "declared"),
    ],
)
def test_replaced_registry_of_nested_crates(
    pages: Pages, tmp_path: Path, replaced: str, expected: str
) -> None:
    nested = f'[dependencies.acme-b]\nversion = "1"\nregistry-index = "sparse+{CRATES}/"\n'
    add_crate(pages[0], "acme-a", "MIT", nested)
    add_crate(pages[0], "acme-b", "MIT")
    files = cargo('acme-a = { version = "1", registry = "own" }')
    files[".cargo/config.toml"] += f'{replaced}[source.b]\nregistry = "{OTHER}"\n'

    _, dependencies = scan(tmp_path, files, settings("cargo", CRATES, "acme-*"))

    found = licenses(dependencies)
    assert (found["acme-a"][2], found["acme-b"][2]) == (expected, expected)
