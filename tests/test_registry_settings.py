# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for private registries."""

import json
import time
from pathlib import Path
from typing import Any

import pytest
from conftest import Requests

import depscan.main as cli
from depscan.config import Config
from depscan.config_loader import load_registries
from depscan.dependency_scanner import DependencyScanner
from depscan.exceptions import ConfigurationError
from depscan.models.dependency import Dependency, ProjectType
from depscan.scanners.gradle_scanner import _remove_publishing
from depscan.services.registry_settings import RegistrySettings, is_below, read_registries
from depscan.utils.logger import Logger

NPM = "https://registry.npmjs.org"
CENTRAL = "https://repo1.maven.org/maven2"
OWN_NPM = "https://npm.example.com/repo"
OWN_MAVEN = "https://maven.example.com/repo"
ENVIRONMENT = {"TOKEN": "s3cret", "USER": "me", "PASSWORD": "pass"}


@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://a.com/x", True),
        ("https://a.com/x/y", True),
        ("https://A.com/x/y", True),
        ("https://a.com/xy", False),
        ("https://a.com.example.com/x/y", False),
        ("https://a.com@example.com/x/y", False),
        ("https://user@a.com/x/y", False),
        ("http://a.com/x/y", False),
        ("https://a.com:444/x/y", False),
        ("https://a.com/x/../z", False),
        ("https://a.com/x/%2E%2e/z", False),
        ("https://a.com\\@b.com/x/y", False),
        ("https://[a.com/x", False),
        ("", False),
    ],
)
def test_is_below(url: str, expected: bool) -> None:
    assert is_below(url, "https://a.com/x") == expected


def test_read_registries() -> None:
    settings = read_registries(
        {
            "npm": [{"url": f"{OWN_NPM}/", "scopes": ["@own"], "token_env": "TOKEN"}],
            "maven": [
                {
                    "url": OWN_MAVEN,
                    "groups": ["com.own"],
                    "username_env": "USER",
                    "password_env": "PASSWORD",
                },
                {"url": "https://mirror.example.com"},
            ],
            "github": {"token_env": "TOKEN"},
        },
        ENVIRONMENT,
    )

    assert settings.find_npm("@own/a") == OWN_NPM
    assert settings.find_npm("@owner/a") == NPM
    assert settings.find_npm("a") == NPM
    assert settings.find_maven("com.own.x") == [OWN_MAVEN]
    assert settings.find_maven("com.owner") == ["https://mirror.example.com", CENTRAL]
    assert settings.get_authorization(f"{OWN_NPM}/@own%2Fa") == "Bearer s3cret"
    assert settings.get_authorization(f"{OWN_MAVEN}/a.pom") == "Basic bWU6cGFzcw=="
    assert settings.get_authorization("https://api.github.com/repos/a") == "Bearer s3cret"
    for url in (f"{NPM}/a", "https://npm.example.com/other", "http://npm.example.com/repo/a"):
        assert settings.get_authorization(url) is None
    assert "s3cret" not in repr(settings.npm)


@pytest.mark.parametrize(
    "data, message",
    [
        ({"npm": [{"url": "ftp://x"}]}, "invalid URL"),
        ({"npm": [{}]}, "invalid URL"),
        ({"npm": [{"url": "https://user:pass@x"}]}, "access data"),
        ({"npm": [{"url": "https://x/../y"}]}, "relative"),
        ({"npm": [{"url": "http://x", "token_env": "TOKEN"}]}, "HTTPS"),
        ({"npm": [{"url": "https://x", "token_env": "MISSING"}]}, "MISSING is not set"),
        ({"npm": [{"url": "https://x", "token": "s3cret"}]}, "unknown setting token"),
        ({"npm": [{"url": "https://x", "username_env": "USER"}]}, "expected either"),
        ({"npm": [{"url": "https://x", "scopes": ["own"]}]}, "invalid name"),
        ({"npm": [{"url": "https://x"}, {"url": "https://y"}]}, "only one"),
        ({"npm": {"url": "https://x"}}, "expected a list"),
        ({"pypi": []}, "unknown registry"),
        ({"nuget": [{"url": "https://x", "packages": ["*"]}]}, "invalid name"),
        ({"gitlab": [{"url": "https://x/y"}]}, "address of the server"),
        ({"github": [{"url": "https://x/y"}]}, "address of the server"),
        ({"azure": [{"url": "https://dev.azure.com"}]}, "organization"),
        ({"gitlab": [{"url": "https://x", "packages": ["a"]}]}, "unknown setting"),
        (
            {"gitlab": [{"url": "https://x", "username_env": "USER", "password_env": "USER"}]},
            "token_env",
        ),
        ({"github": {}}, "expected token_env"),
    ],
)
def test_invalid_registries(data: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigurationError, match=message) as error:
        read_registries(data, ENVIRONMENT)

    assert "s3cret" not in str(error.value)


def scan(tmp_path: Path, files: dict[str, str], settings: RegistrySettings) -> list[Dependency]:
    """Scan a project."""
    for name, text in files.items():
        path = tmp_path / "project" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    config = Config(tmp_path / "out", registries=settings, db_path=tmp_path / "cache.db")
    return DependencyScanner(config, Logger("CRITICAL")).scan_project(tmp_path / "project")


def package(license_name: str, **dependencies: str) -> dict[str, Any]:
    """Describe a package with one version."""
    manifest = {"license": license_name, "dependencies": dependencies}
    return {"versions": {"1.0.0": manifest}, "dist-tags": {"latest": "1.0.0"}}


def test_private_npm_registry(tmp_path: Path, pages: tuple[dict[str, Any], Requests]) -> None:
    content, sent = pages
    content[f"{OWN_NPM}/@own%2Fa"] = package("MIT", b="1.0.0")
    content[f"{NPM}/b"] = package("ISC")
    content[f"{NPM}/b/1.0.0"] = {"license": "ISC"}
    settings = read_registries(
        {"npm": [{"url": OWN_NPM, "scopes": ["@own"], "token_env": "TOKEN"}]}, ENVIRONMENT
    )
    files = {
        "package.json": '{"dependencies": {"@own/a": "^1.0.0"}}',
        ".npmrc": f"@own:registry={OWN_NPM}/\n//npm.example.com/:_authToken=x\n",
    }

    (a,) = scan(tmp_path, files, settings)

    assert (a.version, a.licenses[0].name, a.licenses[0].source.value) == (
        "1.0.0",
        "MIT",
        "declared",
    )
    assert [(dep.name, dep.licenses[0].name) for dep in a.dependencies] == [("b", "ISC")]
    # Neither the token nor the names of private packages are sent to others
    for url, authorization in sent:
        assert (authorization == "Bearer s3cret") == url.startswith(OWN_NPM)
        assert "own" not in url or url.startswith(OWN_NPM)


@pytest.mark.parametrize(
    "npmrc, expected",
    [
        ("", ["declared", "declared"]),
        (f"registry={NPM}/", ["declared", "declared"]),
        ("registry = 'https://example.com'", ["inferred", "inferred"]),
        ("registry=${REGISTRY}", ["inferred", "inferred"]),
        ("@own:registry=https://example.com", ["declared", "inferred"]),
        ("; registry=https://example.com", ["declared", "declared"]),
        (f"registry={NPM}/ ; comment", ["declared", "declared"]),
        ("registry=https://example.com ; comment", ["inferred", "inferred"]),
        ("registry=https://example.com # a b", ["inferred", "inferred"]),
        ("registry[]=https://example.com", ["inferred", "inferred"]),
        ("registry=" + " " * 1000 + "https://example.com", ["inferred", "inferred"]),
        ('"regi\\u0073try"=https://example.com', ["inferred", "inferred"]),
        ("${X}=https://example.com", ["inferred", "inferred"]),
        ('"@\\u006fwn:registry"=https://example.com', ["inferred", "inferred"]),
        ("@${X}:registry=https://example.com", ["inferred", "inferred"]),
        ("@ö:registry=https://example.com", ["inferred", "inferred"]),
        ("//example.com/:_authToken=${X}", ["declared", "declared"]),
        ("replace-registry-host=never", ["declared", "declared"]),
        ("@own:registry=https://example.com;x", ["declared", "inferred"]),
    ],
)
def test_other_npm_registries(
    make_scanner: Any, tmp_path: Path, npmrc: str, expected: list[str]
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "package.json").write_text('{"dependencies": {"a": "1.0.0", "@own/b": "1.0.0"}}')
    (project / ".npmrc").write_text(npmrc)

    found = make_scanner({}).scan_project(project)

    assert [dep.licenses[0].source.value for dep in found] == expected


@pytest.mark.parametrize(
    "name, content",
    [
        (".yarnrc.yml", "npmRegistryServer: https://example.com"),
        (".yarnrc.yml", "npmScopes: {own: {npmRegistryServer: 'https://example.com'}}"),
        (".yarnrc.yml", "a: ["),
        (".yarnrc", 'registry "https://example.com"'),
    ],
)
def test_other_yarn_registries(make_scanner: Any, tmp_path: Path, name: str, content: str) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "package.json").write_text('{"dependencies": {"@own/b": "1.0.0"}}')
    (project / name).write_text(content)

    (package_b,) = make_scanner({}).scan_project(project)

    assert package_b.licenses[0].source.value == "inferred"


LOCKS = {
    "package-lock.json": '{"packages": {"node_modules/a": {"version": "1.0.0", "resolved": "URL"}}}',
    "yarn.lock": 'a@^1:\n  version "1.0.0"\n  resolved "URL"\n',
    "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters: {.: {dependencies: {a: {specifier: ^1, "
    "version: 1.0.0}}}}\npackages: {a@1.0.0: {resolution: {tarball: 'URL'}}}\n"
    "snapshots: {a@1.0.0: {}}\n",
}


@pytest.mark.parametrize("name", list(LOCKS))
@pytest.mark.parametrize(
    "url, expected",
    [
        (f"{NPM}/a/-/a-1.0.0.tgz", "declared"),
        ("https://example.com/a-1.0.0.tgz", "inferred"),
        ("https://registry.npmjs.org.example.com/a.tgz", "inferred"),
        ("HTTPS://example.com/a-1.0.0.tgz", "inferred"),
        ("file:a-1.0.0.tgz", "inferred"),
    ],
)
def test_origin_in_npm_lock_files(
    make_scanner: Any, tmp_path: Path, name: str, url: str, expected: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "package.json").write_text('{"dependencies": {"a": "^1"}}')
    (project / name).write_text(LOCKS[name].replace("URL", url))

    (a,) = make_scanner({}).scan_project(project)

    if name == "package-lock.json" and url.startswith("file:"):
        # The archive is in the project, so that the package is not searched in the registry
        assert (a.version, a.licenses[0].source.value) == (url, "unknown")
    else:
        assert (a.version, a.licenses[0].source.value) == ("1.0.0", expected)


def pom(license_name: str) -> str:
    """Render a published POM."""
    return f"<project><licenses><license><name>{license_name}</name></license></licenses></project>"


def test_private_maven_repository(tmp_path: Path, pages: tuple[dict[str, Any], Requests]) -> None:
    content, sent = pages
    content[f"{OWN_MAVEN}/com/own/a/1/a-1.pom"] = pom("MIT")
    content[f"{CENTRAL}/org/b/1/b-1.pom"] = pom("ISC")
    settings = read_registries(
        {"maven": [{"url": OWN_MAVEN, "groups": ["com.own"], "token_env": "TOKEN"}]}, ENVIRONMENT
    )
    dependencies = "".join(
        f"<dependency><groupId>{group}</groupId><artifactId>{name}</artifactId>"
        "<version>1</version></dependency>"
        for group, name in (("com.own", "a"), ("org", "b"))
    )
    repository = f"<repositories><repository><url>{OWN_MAVEN}</url></repository></repositories>"
    project = f"<project>{repository}<dependencies>{dependencies}</dependencies></project>"

    found = scan(tmp_path, {"pom.xml": project}, settings)

    assert [(dep.licenses[0].name, dep.licenses[0].source.value) for dep in found] == [
        ("MIT", "declared"),
        ("ISC", "declared"),
    ]
    for url, authorization in sent:
        assert (authorization == "Bearer s3cret") == url.startswith(OWN_MAVEN)
        assert "own" not in url or url.startswith(OWN_MAVEN)


def test_other_repositories_are_not_used_after_errors(
    tmp_path: Path, pages: tuple[dict[str, Any], Requests]
) -> None:
    content, sent = pages
    content[f"{OWN_MAVEN}/g/a/1/a-1.pom"] = 401
    content[f"{CENTRAL}/g/a/1/a-1.pom"] = pom("MIT")
    settings = read_registries({"maven": [{"url": OWN_MAVEN}]}, {})
    project = (
        "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>"
        "<version>1</version></dependency></dependencies></project>"
    )

    (a,) = scan(tmp_path, {"pom.xml": project}, settings)

    # Maven Central can contain a different artifact with the same name
    assert a.licenses[0].source.value == "unknown"
    assert not [url for url, _ in sent if url.startswith(CENTRAL)]


@pytest.mark.parametrize(
    "repository, expected",
    [
        (f"<url>{CENTRAL}</url>", "declared"),
        ("<url>https://example.com/maven</url>", "inferred"),
        ("<url>${unknown}</url>", "inferred"),
        (
            "<url>https://example.com</url><releases><enabled>false</enabled></releases>",
            "declared",
        ),
    ],
)
def test_other_maven_repositories(
    make_scanner: Any, tmp_path: Path, repository: str, expected: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "pom.xml").write_text(
        f"<project><repositories><repository>{repository}</repository></repositories>"
        "<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>"
        "<version>1</version></dependency></dependencies></project>"
    )

    (a,) = make_scanner({}).scan_project(project)

    assert a.licenses[0].source.value == expected


@pytest.mark.parametrize(
    "content, expected",
    [
        ("repositories { mavenCentral(); google(); gradlePluginPortal() }", "declared"),
        ("repositories { maven { url 'https://example.com' } }", "inferred"),
        ('repositories { maven { url = uri("https://example.com") } }', "inferred"),
        ('repositories { maven("https://example.com") }', "inferred"),
        ('repositories { maven("https://maven.google.com") }', "declared"),
        ("repositories { maven { url = customUrl } }", "inferred"),
        ("repositories { mavenLocal() }", "inferred"),
        ("// maven { url 'https://example.com' }", "declared"),
        (
            "publishing { repositories { maven { url 'https://example.com' } } }\n"
            "repositories { mavenCentral() }",
            "declared",
        ),
        (
            "publishing { description = '{' }\nrepositories { maven { url 'https://example.com' } }",
            "inferred",
        ),
        (
            "println('publishing {')\nrepositories { maven { url 'https://example.com' } }",
            "inferred",
        ),
        (
            "publishing { x = /{/ }\nrepositories { maven { url 'https://example.com' } }",
            "inferred",
        ),
        (
            "publishing { x = \"${ y('{') }\" }\nrepositories { maven { url 'https://example.com' } }",
            "inferred",
        ),
        (
            "publishing { x = \"${ y{}; z('{') }\" }\n"
            "repositories { maven { url 'https://example.com' } }",
            "inferred",
        ),
        (
            'publishing { x = """${\n z(\'{\') }""" }\n'
            "repositories { maven { url 'https://example.com' } }",
            "inferred",
        ),
        (
            "x = /'/\npublishing { y = '{' }\nrepositories { maven { url 'https://example.com' } }",
            "inferred",
        ),
        ("publishing {\nrepositories { maven { url 'https://example.com' } }", "inferred"),
    ],
)
@pytest.mark.parametrize("name", ["app/build.gradle", "settings.gradle"])
def test_other_gradle_repositories(
    make_scanner: Any, tmp_path: Path, name: str, content: str, expected: str
) -> None:
    project = tmp_path / "project"
    (project / "app").mkdir(parents=True)
    (project / name).write_text(content + "\n")
    with (project / "app" / "build.gradle").open("a") as file:
        file.write("dependencies { implementation 'g:a:1' }\n")

    (a,) = make_scanner({}).scan_project(project)

    assert a.licenses[0].source.value == expected


@pytest.mark.parametrize(
    "text", ['"' + '\\"' * 200_000, '"' * 3 + "'''" * 200_000, "publishing {" * 50_000]
)
def test_crafted_gradle_files_are_read_quickly(text: str) -> None:
    start = time.monotonic()

    _remove_publishing(text)

    assert time.monotonic() - start < 2


def test_cache_separates_registries(tmp_path: Path, pages: tuple[dict[str, Any], Requests]) -> None:
    content, _ = pages
    content[f"{OWN_NPM}/a"] = package("MIT")
    content[f"{NPM}/a/1.0.0"] = {"license": "ISC"}
    own = read_registries({"npm": [{"url": OWN_NPM}]}, {})
    files = {"package.json": '{"dependencies": {"a": "1.0.0"}}'}

    names = [
        scan(tmp_path, files, settings)[0].licenses[0].name
        for settings in (own, RegistrySettings(), own)
    ]

    assert names == ["MIT", "ISC", "MIT"]
    assert own.get_variant(ProjectType.NPM) and not own.get_variant(ProjectType.MAVEN)


def test_registries_need_an_explicit_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    (tmp_path / "project").mkdir()
    path = tmp_path / ".depscan.yml"
    path.write_text(f"registries: {{npm: [{{url: '{OWN_NPM}', token_env: TOKEN}}]}}")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("TOKEN", "s3cret")
    argv = ["depscan", str(tmp_path / "project"), "--output-dir", str(tmp_path / "out")]

    monkeypatch.setattr("sys.argv", argv)
    with pytest.raises(SystemExit):
        cli.main()
    assert "only permitted with --config" in capsys.readouterr().err

    monkeypatch.setattr("sys.argv", [*argv, "--config", str(path)])
    assert cli.main() == 0
    assert load_registries(path, {"TOKEN": "x"}).find_npm("a") == OWN_NPM


def test_cache_only(pages: tuple[dict[str, Any], Requests], tmp_path: Path) -> None:
    content, sent = pages
    content[f"{NPM}/a"] = package("MIT", b="1.0.0")
    content[f"{NPM}/a/1.0.0"] = {"license": "MIT", "dependencies": {"b": "1.0.0"}}
    content[f"{NPM}/b"] = package("ISC")
    content[f"{NPM}/b/1.0.0"] = {"license": "ISC"}
    files = {"package.json": json.dumps({"dependencies": {"a": "1.0.0"}})}
    scan(tmp_path, files, RegistrySettings())
    sent.clear()

    files["package.json"] = json.dumps({"dependencies": {"a": "1.0.0", "c": "1.0.0"}})
    (tmp_path / "project" / "package.json").write_text(files["package.json"])
    config = Config(tmp_path / "out", db_path=tmp_path / "cache.db", cache_only=True)
    scanner = DependencyScanner(config, Logger("CRITICAL"))
    found = scanner.scan_project(tmp_path / "project")

    assert not sent
    assert [(item.name, item.licenses[0].source.value) for item in found] == [
        ("a", "declared"),
        ("c", "unknown"),
    ]
    assert found[0].licenses[0].name == "MIT"
    assert found[0].dependencies[0].licenses[0].name == "ISC"
    assert found[1] in scanner.incomplete
    with pytest.raises(ConfigurationError, match="needs db_path"):
        Config(tmp_path, cache_only=True)
