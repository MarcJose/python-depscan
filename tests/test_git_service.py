# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for packages from repositories."""

import io
import json
import tarfile
from pathlib import Path
from typing import Any

import pytest
import requests

from depscan.config import Config
from depscan.dependency_scanner import DependencyScanner
from depscan.models.dependency import Dependency, ProjectType
from depscan.services.git_service import GitService
from depscan.services.license_service import LicenseService
from depscan.services.registry_settings import RegistrySettings, read_registries
from depscan.utils.git_url import GitSource, parse_git_url
from depscan.utils.http_client import HttpClient
from depscan.utils.logger import Logger

COMMIT = "0123456789abcdef0123456789abcdef01234567"
URL = f"https://codeload.github.com/o/r/tar.gz/{COMMIT}"
VERSION = f"git+https://github.com/o/r.git#{COMMIT}"
MIT = (
    "Permission is hereby granted, free of charge, to any person obtaining a copy of this software. "
    "The above copyright notice and this permission notice shall be included in all copies or "
    "substantial portions of the Software."
)


@pytest.mark.parametrize(
    "version, expected",
    [
        ("github:o/r", ("github.com", "o/r", "HEAD", "")),
        ("o/r#v1", ("github.com", "o/r", "v1", "")),
        ("gitlab:o/r#v1", ("gitlab.com", "o/r", "v1", "")),
        (VERSION, ("github.com", "o/r", COMMIT, "")),
        (f"git+ssh://git@github.com/o/r.git#{COMMIT}", ("github.com", "o/r", COMMIT, "")),
        ("git+ssh://git@github.com:o/r.git#v1", ("github.com", "o/r", "v1", "")),
        ("git@github.com:o/r.git", ("github.com", "o/r", "HEAD", "")),
        ("git://github.com/o/r", ("github.com", "o/r", "HEAD", "")),
        ("https://GitHub.com/o/r.git#commit=abc", ("github.com", "o/r", "abc", "")),
        ("https://gitlab.com/a/b/c.git#v1", ("gitlab.com", "a/b/c", "v1", "")),
        (URL, ("github.com", "o/r", COMMIT, "")),
        ("https://github.com/o/r/archive/refs/tags/v1.0.zip", ("github.com", "o/r", "v1.0", "")),
        ("git:https://github.com/o/r#branch=a/b", ("github.com", "o/r", "a/b", "")),
        (f"git:https://github.com/o/r#{COMMIT}", ("github.com", "o/r", COMMIT, "")),
        ("git+https://github.com/o/r@v1", None),
        (f"{URL}#{COMMIT[::-1]}", ("github.com", "o/r", COMMIT, "")),
        ("https://github.com/o/r#v1&path:/packages/x", ("github.com", "o/r", "v1", "packages/x")),
        ("https://github.com/o/r#@s/x@1.0", ("github.com", "o/r", "@s/x@1.0", "")),
        ("github:o/r#semver:^1.0", ("github.com", "o/r", "HEAD", "", "^1.0")),
        ("github:o/r#semver:%3E%3D1%20%3C2", ("github.com", "o/r", "HEAD", "", ">=1 <2")),
        ("https://github.com/o/r.git#workspace=x&commit=1", None),
        ("https://github.com/o/r/releases/download/v1/x.tgz", None),
        ("https://github.com.example.com/o/r", None),
        ("https://example.com/github.com/o/r", None),
        ("https://github.com@example.com/o/r", None),
        ("https://github.com/o/r#../../x", None),
        ("https://github.com/o/r#a%2e%2e", None),
        ("https://github.com/o/r#v1&subdirectory=../x", None),
        ("https://github.com/o/..", None),
        ("../a/b", None),
        ("file:a/b", None),
        ("@scope/name", None),
        ("1.0.0", None),
        ("o/r#" + "x" * 2000, None),
    ],
)
def test_parse_git_url(version: str, expected: tuple[str, str, str, str] | None) -> None:
    source = parse_git_url(version, ProjectType.NPM)

    assert source == (GitSource(*expected) if expected else None)


@pytest.mark.parametrize(
    "version, expected",
    [
        ("git+https://github.com/o/r@v1", ("v1", "")),
        ("git+https://github.com/o/r@v1#egg=x&subdirectory=a/b", ("v1", "a/b")),
        # pip ignores the revision here
        (f"git+https://github.com/o/r#{COMMIT}", ("HEAD", "")),
        (f"git+https://github.com/o/r@v1#commit={COMMIT}", ("v1", "")),
        ("o/r", None),
    ],
)
def test_notation_of_python(version: str, expected: tuple[str, str] | None) -> None:
    source = parse_git_url(version, ProjectType.PYTHON)

    assert source == (GitSource("github.com", "o/r", *expected) if expected else None)


def test_parameters_of_urls_are_not_logged(capsys: Any) -> None:
    logger = Logger("INFO")

    logger.info("404 for url: https://codeload.github.com/o/r?token=s3cret&b=s3cret")
    logger.info("exceeded with url: /o/r?token=s3cret (Caused by x). Why? a=b")

    output = capsys.readouterr().out
    assert "s3cret" not in output
    assert "(Caused by x). Why? a=b" in output


def archive(files: dict[str, str]) -> bytes:
    """Create an archive like that of GitHub."""
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w:gz") as tar:
        for name, text in files.items():
            info = tarfile.TarInfo(f"r-{COMMIT}/{name}")
            info.size = len(text.encode())
            tar.addfile(info, io.BytesIO(text.encode()))
    return result.getvalue()


@pytest.fixture
def pages(monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, bytes], list[str]]:
    """Answer requests with the given pages, and record the URLs."""
    content: dict[str, bytes] = {}
    requested: list[str] = []

    def get(url: str, **_: Any) -> requests.Response:
        requested.append(url)
        response = requests.Response()
        response.status_code = 200 if url in content else 404
        response._content = content.get(url, b"")
        response._content_consumed = True
        return response

    monkeypatch.setattr(requests, "get", get)
    return content, requested


CRATE = '[package]\nname = "{}"\nlicense = "{}"\n'
INHERITED = '[package]\nname = "a"\nlicense.workspace = true\n'


@pytest.mark.parametrize(
    "project_type, version, files, expected",
    [
        (ProjectType.NPM, VERSION, {"package.json": '{"license": "ISC"}'}, ("ISC", "declared")),
        (ProjectType.NPM, VERSION, {"package.json": "{}", "LICENSE": MIT}, ("MIT", "detected")),
        (ProjectType.NPM, VERSION, {"LICENSE": MIT}, None),
        (
            ProjectType.NPM,
            f"{VERSION}&path:/x",
            {"package.json": '{"license": "ISC"}', "x/package.json": "{}", "LICENSE": MIT},
            ("MIT", "inferred"),
        ),
        (
            ProjectType.CARGO,
            f"git:https://github.com/o/r#{COMMIT}",
            {
                "Cargo.toml": CRATE.format("b", "ISC"),
                "a/Cargo.toml": CRATE.format("a", "MIT/Apache-2.0"),
                "broken/Cargo.toml": "= x",
            },
            ("MIT OR Apache-2.0", "declared"),
        ),
        (
            ProjectType.CARGO,
            f"git:https://github.com/o/r#{COMMIT}",
            {
                "Cargo.toml": '[workspace.package]\nlicense = "Zlib"\n',
                "crates/a/Cargo.toml": INHERITED,
            },
            ("Zlib", "declared"),
        ),
        (
            ProjectType.PYTHON,
            f"git+https://github.com/o/r@{COMMIT}",
            {"pyproject.toml": '[project]\nname = "A"\nlicense = "ISC"\n'},
            ("ISC", "declared"),
        ),
        (
            ProjectType.PYTHON,
            f"git+https://github.com/o/r@{COMMIT}",
            {"pyproject.toml": '[project]\nname = "A"\nlicense = {file = "x"}\n', "LICENSE": MIT},
            ("MIT", "detected"),
        ),
        (
            ProjectType.PYTHON,
            f"git+https://github.com/o/r@{COMMIT}",
            {"pyproject.toml": '[project]\nname = "other"\nlicense = "ISC"\n'},
            None,
        ),
    ],
)
def test_licenses(
    pages: tuple[dict[str, bytes], list[str]],
    project_type: ProjectType,
    version: str,
    files: dict[str, str],
    expected: tuple[str, str] | None,
) -> None:
    pages[0][URL] = archive(files)
    service = LicenseService(Logger("CRITICAL"))
    methods = {
        ProjectType.NPM: service.get_licenses_npm,
        ProjectType.CARGO: service.get_licenses_cargo,
        ProjectType.PYTHON: service.get_licenses_python,
    }

    (found,) = methods[project_type]("a", version)

    assert (found.name, found.source.value) == (expected or ("Unknown", "unknown"))
    texts = service.get_license_files(Dependency("a", version, project_type))
    assert bool(texts) == ("LICENSE" in files and expected is not None)


def scan(tmp_path: Path, files: dict[str, str]) -> list[Dependency]:
    """Scan a project with a cache."""
    project = tmp_path / "project"
    project.mkdir(exist_ok=True)
    for name, text in files.items():
        (project / name).write_text(text)
    config = Config(tmp_path / "out", db_path=tmp_path / "cache.db")
    return DependencyScanner(config, Logger("CRITICAL")).scan_project(project)


@pytest.mark.parametrize("version, is_cached", [(COMMIT, True), ("main", False)])
def test_nested_dependencies_and_cache(
    tmp_path: Path, pages: tuple[dict[str, bytes], list[str]], version: str, is_cached: bool
) -> None:
    content, _ = pages
    url = f"https://codeload.github.com/o/r/tar.gz/{version}"
    manifest = {
        "license": "ISC",
        "dependencies": {"b": "1.0.0"},
        "devDependencies": {"c": "1.0.0"},
    }
    content[url] = archive({"package.json": json.dumps(manifest)})
    content["https://registry.npmjs.org/b/1.0.0"] = b'{"license": "MIT"}'
    files = {"package.json": json.dumps({"dependencies": {"a": f"o/r#{version}"}})}

    (a,) = scan(tmp_path, files)

    assert (a.licenses[0].name, a.licenses[0].source.value) == ("ISC", "declared")
    assert [(dep.name, dep.licenses[0].name) for dep in a.dependencies] == [("b", "MIT")]

    # The content of a branch can change, that of a commit cannot
    content[url] = archive({"package.json": '{"license": "ISC"}'})
    (a,) = scan(tmp_path, files)
    assert bool(a.dependencies) == is_cached


def test_other_registry_does_not_affect_repositories(
    tmp_path: Path, pages: tuple[dict[str, bytes], list[str]]
) -> None:
    pages[0][URL] = archive({"package.json": '{"license": "ISC"}'})
    files = {
        "package.json": json.dumps({"dependencies": {"a": VERSION}}),
        ".npmrc": "registry=https://example.com",
    }

    (a,) = scan(tmp_path, files)

    assert a.licenses[0].source.value == "declared"


UV_LOCK = f"""
version = 1
[[package]]
name = "x"
version = "1"
source = {{ virtual = "." }}
dependencies = [{{ name = "a" }}]
[[package]]
name = "a"
version = "1.0"
source = {{ git = "https://github.com/o/r?subdirectory=lib&rev=v1#{COMMIT}" }}
"""
POETRY_LOCK = f"""
[[package]]
name = "a"
version = "1.0"
[package.source]
type = "git"
url = "https://github.com/o/r.git"
reference = "v1"
resolved_reference = "{COMMIT}"
subdirectory = "lib"
"""


@pytest.mark.parametrize("name, lock", [("uv.lock", UV_LOCK), ("poetry.lock", POETRY_LOCK)])
def test_commit_and_directory_from_python_lock_files(
    tmp_path: Path, pages: tuple[dict[str, bytes], list[str]], name: str, lock: str
) -> None:
    pages[0][URL] = archive({"lib/pyproject.toml": '[project]\nname = "a"\nlicense = "ISC"\n'})
    project = '[project]\nname = "x"\ndependencies = ["a"]\n'

    (a,) = scan(tmp_path, {"pyproject.toml": project, name: lock})

    assert COMMIT in a.version
    assert (a.licenses[0].name, a.licenses[0].source.value) == ("ISC", "declared")


@pytest.mark.parametrize("content", [b"", b"x", b"\x1f\x8b", archive({"package.json": "["})])
def test_broken_archives(pages: tuple[dict[str, bytes], list[str]], content: bytes) -> None:
    pages[0][URL] = content

    assert GitService(logger=Logger("CRITICAL")).get_package("a", VERSION, ProjectType.NPM) is None


def test_downloads_are_limited(pages: tuple[dict[str, bytes], list[str]]) -> None:
    pages[0][URL] = b"x" * 2000

    with pytest.raises(ValueError, match="larger than"):
        HttpClient(logger=Logger("CRITICAL")).download(URL, 1000)


def test_token_is_only_used_for_the_api(pages: tuple[dict[str, bytes], list[str]]) -> None:
    settings = RegistrySettings(github_authorization="Bearer x")
    http = HttpClient(logger=Logger("CRITICAL"), authorize=settings.get_authorization)

    GitService(http, Logger("CRITICAL")).get_package("a", VERSION, ProjectType.NPM)

    assert pages[1] == [f"https://api.github.com/repos/o/r/tarball/{COMMIT}"]


# Dependencies without lock file


def scan_files(tmp_path: Path, files: dict[str, str], **options: Any) -> list[Dependency]:
    """Scan a project with the given files."""
    for name, text in files.items():
        path = tmp_path / "project" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    scanner = DependencyScanner(Config(tmp_path / "out", **options), Logger("CRITICAL"))
    return scanner.scan_project(tmp_path / "project")


def nested(dependencies: list[Dependency]) -> list[tuple[str, str]]:
    """Get names and scopes of the dependencies of the first package."""
    return [(item.name, item.scope.value) for item in dependencies[0].dependencies]


@pytest.mark.parametrize(
    "files, extras, expected",
    [
        (
            {
                "pyproject.toml": '[project]\nname = "a"\ndependencies = ["b>=1", '
                "\"old; python_version < '3'\"]\n[project.optional-dependencies]\n"
                'x = ["c"]\nall = ["a[x]", "d"]\n[build-system]\nrequires = ["hatchling"]\n'
            },
            "",
            ["b"],
        ),
        (
            {
                "pyproject.toml": '[project]\nname = "a"\ndependencies = ["b"]\n'
                '[project.optional-dependencies]\nx = ["c"]\nall = ["a[x]", "d"]\n'
            },
            "[all]",
            ["b", "d", "c"],
        ),
        (
            {
                "pyproject.toml": '[tool.poetry]\nname = "a"\n[tool.poetry.dependencies]\n'
                'python = "^3.9"\nb = "^1"\nc = { version = "1", optional = true }\n'
                '[tool.poetry.extras]\nx = ["c"]\n[tool.poetry.group.dev.dependencies]\nd = "1"\n'
            },
            "[x]",
            ["b", "c"],
        ),
        (
            {
                "setup.cfg": "[options]\ninstall_requires =\n  b\n  # comment\n"
                "[options.extras_require]\nx = c\n",
                "setup.py": "from setuptools import setup\nsetup()",
            },
            "",
            ["b"],
        ),
        (
            {
                "setup.py": "import setuptools\nR = ['b']\n"
                "setuptools.setup(install_requires=R, extras_require="
                "{'x': ['c'], 'y': ['d'], ':python_version > \"3\"': ['e']})"
            },
            "[y]",
            ["b", "e", "d"],
        ),
        ({"setup.py": "from setuptools import setup\nsetup(name='a')"}, "", []),
        # The requirements are not known without running code
        ({"setup.py": "from setuptools import setup\nsetup(**options)"}, "", None),
        ({"setup.py": "from setuptools import setup\nsetup(pbr=True)"}, "", None),
        ({"setup.cfg": "[flake8]\nmax-line-length = 100"}, "", None),
        ({"setup.cfg": "[options]\ninstall_requires = file: requirements.txt"}, "", None),
        ({"pyproject.toml": "[build-system]"}, "", None),
        (
            {
                "pyproject.toml": '[project]\nname = "a"\ndynamic = ["dependencies"]\n'
                '[tool.setuptools.dynamic]\ndependencies = { file = "requirements.txt" }'
            },
            "",
            None,
        ),
        ({"pyproject.toml": "invalid"}, "", None),
    ],
)
def test_requirements_of_python_repositories(
    pages: tuple[dict[str, bytes], list[str]],
    tmp_path: Path,
    files: dict[str, str],
    extras: str,
    expected: list[str] | None,
) -> None:
    pages[0][URL] = archive(files)
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / "requirements.txt").write_text(
        f"a{extras} @ git+https://github.com/o/r@{COMMIT}\n"
    )
    scanner = DependencyScanner(Config(tmp_path / "out"), Logger("CRITICAL"))

    first, *others = scanner.scan_project(tmp_path / "project")

    # The requirements of extras are listed next to the package
    names = [item.name for item in [*first.dependencies, *others]]
    assert names == (expected or [])
    assert (first in scanner.incomplete) == (expected is None)


def test_dependencies_of_crates_in_repositories(
    pages: tuple[dict[str, bytes], list[str]], tmp_path: Path
) -> None:
    content, requested = pages
    content[URL] = archive(
        {
            "Cargo.toml": '[workspace]\n[workspace.package]\nlicense = "MIT"\n'
            '[workspace.dependencies]\nshared = { path = "shared" }\nserde = "1"\n',
            "a/Cargo.toml": '[package]\nname = "a"\nlicense.workspace = true\n[dependencies]\n'
            "shared.workspace = true\nserde = { workspace = true, optional = true }\n"
            'other = { version = "1", registry = "own" }\n[dev-dependencies]\ndev = "1"\n'
            '[build-dependencies]\nbuild = { path = "../build", version = "1" }\n',
            "shared/Cargo.toml": '[package]\nname = "shared"\nlicense = "ISC"\n',
            "build/Cargo.toml": '[package]\nname = "build"\nlicense = "0BSD"\n',
        }
    )
    spec = f'{{ git = "https://github.com/o/r", rev = "{COMMIT}" }}'

    dependencies = scan_files(tmp_path, {"Cargo.toml": f"[dependencies]\na = {spec}\n"})

    assert nested(dependencies) == [
        ("shared", "runtime"),
        ("serde", "optional"),
        ("other", "runtime"),
        ("build", "build"),
    ]
    found = {item.name: item for item in dependencies[0].dependencies}
    version = f"git:https://github.com/o/r#rev={COMMIT}"
    assert (found["shared"].version, found["build"].version) == (version, version)
    assert [found[name].licenses[0].name for name in ("shared", "build")] == ["ISC", "0BSD"]
    assert found["other"].licenses[0].source.value == "unknown"
    assert not [url for url in requested if url.endswith("/other")]


REFS = (
    "001e# service=git-upload-pack\n0000"
    f"0015{'a' * 40} HEAD\0symref=HEAD:refs/heads/main\n"
    f"0040{'b' * 40} refs/heads/v1.9.0\n"
    f"0040{'c' * 40} refs/tags/v1.0.0\n"
    f"0040{'d' * 40} refs/tags/package-v1.2.0\n"
    f"0040{'e' * 40} refs/tags/package-v1.2.0^{{}}\n"
    f"0040{'f' * 40} refs/tags/v2.0.0\n"
    f"0040{'a' * 40} refs/tags/latest\n0000"
)


@pytest.mark.parametrize(
    "requirement, refs, commit",
    [
        ("^1.0", REFS, "e"),
        ("~1.0.0", REFS, "c"),
        ("*", REFS, "f"),
        ("^3", REFS, None),
        ("^1.0", REFS[:-4], None),
    ],
)
def test_tags_for_version_ranges(
    pages: tuple[dict[str, bytes], list[str]], requirement: str, refs: str, commit: str | None
) -> None:
    content, _ = pages
    content["https://github.com/o/r.git/info/refs?service=git-upload-pack"] = refs.encode()
    for letter in "cdef":
        content[f"https://codeload.github.com/o/r/tar.gz/{letter * 40}"] = archive(
            {"package.json": json.dumps({"name": "a", "license": letter})}
        )
    service = GitService(HttpClient(), Logger("CRITICAL"))
    version = f"github:o/r#semver:{requirement}"

    package = service.get_package("a", version, ProjectType.NPM)

    assert (package.manifest["license"] if package else None) == commit
    assert service.is_changeable(Dependency("a", version, ProjectType.NPM))


@pytest.mark.parametrize(
    "settings, version, base, answer",
    [
        (
            {"github": [{"url": "https://ghe.example.com", "token_env": "T"}]},
            "https://ghe.example.com/o/r.git",
            "https://ghe.example.com/api/v3/repos/o/r/tags?per_page=100&page=",
            lambda tags: [{"name": name, "commit": {"sha": sha}} for name, sha in tags],
        ),
        (
            {"github": {"token_env": "T"}},
            "github:o/r",
            "https://api.github.com/repos/o/r/tags?per_page=100&page=",
            lambda tags: [{"name": name, "commit": {"sha": sha}} for name, sha in tags],
        ),
        (
            {"gitlab": [{"url": "https://git.example.com", "token_env": "T"}]},
            "https://git.example.com/o/r.git",
            "https://git.example.com/api/v4/projects/o%2Fr/repository/tags?per_page=100&page=",
            lambda tags: [{"name": name, "commit": {"id": sha}} for name, sha in tags],
        ),
    ],
)
def test_tags_from_apis(
    pages: tuple[dict[str, bytes], list[str]],
    settings: Any,
    version: str,
    base: str,
    answer: Any,
) -> None:
    content, requested = pages
    tags = [(f"v1.0.{number}", f"{number:040x}") for number in range(101)]
    content[f"{base}1"] = json.dumps(answer(tags[:100])).encode()
    content[f"{base}2"] = json.dumps(answer(tags[100:])).encode()
    registries = read_registries(settings, {"T": "s3cret"})
    http = HttpClient(authorize=registries.get_authorization)
    service = GitService(http, Logger("CRITICAL"), registries)

    service.get_package("a", f"{version}#semver:^1.0", ProjectType.NPM)

    assert requested[:2] == [f"{base}1", f"{base}2"]
    assert f"{100:040x}" in requested[2]


def test_tags_of_azure(pages: tuple[dict[str, bytes], list[str]]) -> None:
    content, requested = pages
    base = "https://dev.azure.com/org/p/_apis/git/repositories/r"
    content[f"{base}/refs?filter=tags/&peelTags=true&api-version=6.0"] = json.dumps(
        {
            "value": [
                {"name": "refs/tags/v1.0.0", "objectId": "a" * 40},
                {"name": "refs/tags/v1.1.0", "objectId": "b" * 40, "peeledObjectId": "c" * 40},
            ]
        }
    ).encode()
    registries = read_registries({"azure": [{"url": "https://dev.azure.com/org"}]}, {})
    service = GitService(HttpClient(), Logger("CRITICAL"), registries)

    version = "git+https://dev.azure.com/org/p/_git/r#semver:^1.0"
    service.get_package("a", version, ProjectType.NPM)

    assert f"versionType=commit&versionDescriptor.version={'c' * 40}" in requested[1]


@pytest.mark.parametrize("is_locked", [True, False])
@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://github.com/o/r/releases/download/v1/a.tgz", "MIT"),
        ("https://registry.npmjs.org/a/-/a-1.0.0.tgz", "MIT"),
        ("https://files.example.com/npm/a.tgz", "MIT"),
        # Projects must not be able to send requests to any address
        ("https://files.example.com/other/a.tgz", "Unknown"),
        ("https://files.example.com/npm/../a.tgz", "Unknown"),
        ("http://files.example.com/npm/a.tgz", "Unknown"),
        ("http://169.254.169.254/a.tgz", "Unknown"),
        ("https://github.com/o/r/raw/main/a.tgz", "Unknown"),
    ],
)
def test_npm_archives(
    pages: tuple[dict[str, bytes], list[str]],
    tmp_path: Path,
    url: str,
    expected: str,
    is_locked: bool,
) -> None:
    content, requested = pages
    manifest = {"name": "a", "license": "MIT", "dependencies": {"b": "file:b"}}
    content[url] = archive({"package.json": json.dumps(manifest), "LICENSE": MIT})
    files = {"package.json": json.dumps({"dependencies": {"a": url}})}
    if is_locked:
        entries = {
            "": {"dependencies": {"a": url}},
            "node_modules/a": {"version": "1.0.0", "resolved": url},
        }
        files["package-lock.json"] = json.dumps({"packages": entries})
    registries = read_registries({"archives": [{"url": "https://files.example.com/npm"}]}, {})

    dependencies = scan_files(tmp_path, files, registries=registries)

    assert dependencies[0].licenses[0].name == expected
    assert dependencies[0].version == url
    if expected == "MIT":
        assert dependencies[0].licenses[0].source.value == "declared"
        assert nested(dependencies) == ([] if is_locked else [("b", "runtime")])
    else:
        assert not requested


@pytest.mark.parametrize("query", ["branch=main", "tag=v1", "rev=0123456", "rev=" + COMMIT])
def test_revisions_in_cargo_lock(query: str) -> None:
    source = parse_git_url(f"git:https://github.com/o/r.git?{query}#{COMMIT}", ProjectType.CARGO)

    assert source == GitSource("github.com", "o/r", COMMIT)


def test_crates_in_submodules(pages: tuple[dict[str, bytes], list[str]]) -> None:
    content, requested = pages
    commits = {name: letter * 40 for name, letter in (("one", "a"), ("two", "b"))}
    content[URL] = archive(
        {
            "Cargo.toml": '[package]\nname = "main"\n',
            "LICENSE": "Mozilla Public License Version 2.0",
            ".gitmodules": '[submodule "bad"]\n\tpath = ../bad\n\turl = https://github.com/x/bad\n'
            '[submodule "local"]\n\tpath = local\n\turl = https://intranet.example.com/x/y\n'
            '[submodule "one"]\n\tpath = lib/one\n\turl = ../../x/one.git\n\tbranch = main\n',
        }
    )
    content[f"https://codeload.github.com/x/one/tar.gz/{commits['one']}"] = archive(
        {
            "a/Cargo.toml": '[package]\nname = "a"\n',
            "LICENSE": MIT,
            ".gitmodules": '[submodule "two"]\npath = two\nurl = git@github.com:x/two.git\n',
        }
    )
    content[f"https://codeload.github.com/x/two/tar.gz/{commits['two']}"] = archive(
        {"Cargo.toml": '[package]\nname = "b"\nlicense = "ISC"\n'}
    )
    api = "https://api.github.com/repos"
    for url, name in (
        (f"{api}/o/r/contents/lib/one?ref={COMMIT}", "one"),
        (f"{api}/x/one/contents/two?ref={commits['one']}", "two"),
    ):
        content[url] = json.dumps({"type": "submodule", "sha": commits[name]}).encode()
    service = LicenseService(Logger("CRITICAL"))
    version = f"git:https://github.com/o/r#{COMMIT}"

    found = [service.get_licenses_cargo(name, version)[0] for name in ("a", "b", "missing")]

    # The license of the main repository does not apply to the submodule
    assert [(lic.name, lic.source.value) for lic in found] == [
        ("MIT", "inferred"),
        ("ISC", "declared"),
        ("Unknown", "unknown"),
    ]
    assert len(requested) == len(set(requested)) == 5


def test_submodules_on_gitlab(pages: tuple[dict[str, bytes], list[str]]) -> None:
    content, _ = pages
    commit = "a" * 40
    content[f"https://gitlab.com/g/r/-/archive/{COMMIT}/archive.tar.gz"] = archive(
        {".gitmodules": '[submodule "x"]\npath = lib/x\nurl = ../x.git\n'}
    )
    tree = "https://gitlab.com/api/v4/projects/g%2Fr/repository/tree"
    content[f"{tree}?path=lib&ref={COMMIT}&per_page=100&page=1"] = json.dumps(
        [{"path": "lib/x", "type": "commit", "id": commit}]
    ).encode()
    content[f"https://gitlab.com/g/x/-/archive/{commit}/archive.tar.gz"] = archive(
        {"Cargo.toml": '[package]\nname = "x"\nlicense = "MIT"\n'}
    )
    service = GitService(HttpClient(), Logger("CRITICAL"))

    assert service.get_package("x", f"git:https://gitlab.com/g/r#{COMMIT}", ProjectType.CARGO)


def test_number_of_submodules_is_limited(pages: tuple[dict[str, bytes], list[str]]) -> None:
    content, requested = pages

    def add(repository: str, commit: str, children: list[str]) -> None:
        """Add a repository with submodules, whose names are also their repositories."""
        modules = "".join(
            f'[submodule "{name}"]\npath = {name}\nurl = https://github.com/x/{name}\n'
            for name in children
        )
        content[f"https://codeload.github.com/{repository}/tar.gz/{commit}"] = archive(
            {".gitmodules": modules}
        )
        for name in children:
            url = f"https://api.github.com/repos/{repository}/contents/{name}?ref={commit}"
            content[url] = json.dumps({"type": "submodule", "sha": "a" * 40}).encode()

    add("o/r", COMMIT, [f"m{i}" for i in range(10)])
    for i in range(10):
        add(f"x/m{i}", "a" * 40, [f"m{i}-{j}" for j in range(10)])
        for j in range(10):
            add(f"x/m{i}-{j}", "a" * 40, [])
    service = GitService(HttpClient(), Logger("CRITICAL"))

    for name in ("missing", "other"):
        version = f"git:https://github.com/o/r#{COMMIT}"
        assert service.get_package(name, version, ProjectType.CARGO) is None

    # The repository itself, and the commit and archive of 20 submodules, only once
    assert len(requested) == 1 + 2 * 20
