# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for modules of the scanned project."""

from pathlib import Path
from typing import Any

import pytest

Files = dict[str, str]


@pytest.fixture
def scan(make_scanner: Any, tmp_path: Path) -> Any:
    """Return a function that scans files and returns the names of the dependencies."""

    def run(files: Files, exclude: str | None = None) -> list[str]:
        for name, text in files.items():
            path = tmp_path / "project" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        scanner = make_scanner({}, max_depth=1)
        if exclude:
            scanner.config.exclude = (exclude,)
        return [dep.name for dep in scanner.scan_project(tmp_path / "project")]

    return run


def npm(version: str, root: str = '{"workspaces": ["packages/*"]}', name: str = "a") -> Files:
    """Create a project with the packages a and b."""
    return {
        "package.json": root,
        "packages/a/package.json": f'{{"name": "{name}", "version": "1.2.0"}}',
        "packages/b/package.json": f'{{"name": "b", "dependencies": {{"a": "{version}"}}}}',
    }


@pytest.mark.parametrize(
    "files, expected",
    [
        (npm("^1.0.0"), []),
        (npm("*"), []),
        (npm("workspace:^"), []),
        (npm("file:../a"), []),
        (npm("^1.0.0", '{"workspaces": {"packages": ["./packages/**"]}}'), []),
        ({**npm("1.2.0", "{}"), "pnpm-workspace.yaml": "packages: ['packages/*']"}, []),
        # npm installs these from the registry
        (
            {
                **npm("1.2.0", "{}"),
                "pnpm-workspace.yaml": "packages: ['packages/*']",
                "yarn.lock": "",
            },
            ["a"],
        ),
        (
            {
                **npm("^1.0.0", '{"workspaces": ["packages/b"]}'),
                "packages/b/package.json": '{"name": "b", "workspaces": ["c"], '
                '"dependencies": {"a": "1"}}',
                "packages/b/c/package.json": '{"name": "a", "version": "1.0.0"}',
            },
            ["a"],
        ),
        (npm("^2.0.0"), ["a"]),
        (npm("^1.0.0", "{}"), ["a"]),
        (npm("^1.0.0", '{"workspaces": ["packages/*", "!packages/a"]}'), ["a"]),
        (npm("^1.0.0", '{"workspaces": ["packages/b"]}'), ["a"]),
        (npm("^1.0.0", '{"workspaces": ["packages"]}'), ["a"]),
        (npm("^1.0.0", name="c"), ["a"]),
        (npm("npm:other@1.2.0"), ["a"]),
        (npm("file:../missing"), ["a"]),
        (npm("file:/packages/a"), ["a"]),
    ],
)
def test_npm_workspaces(scan: Any, files: Files, expected: list[str]) -> None:
    assert scan(files) == expected


def test_lock_file_shows_whether_a_package_is_local(scan: Any) -> None:
    lock = """{"packages": {"": {}, "node_modules/a": {"version": "1.2.0"},
        "packages/b": {"name": "b", "dependencies": {"a": "^1.0.0"}}}}"""

    assert scan({**npm("^1.0.0"), "package-lock.json": lock}) == ["a"]


def test_yarn_berry_shows_that_a_package_is_local(scan: Any) -> None:
    lock = """"a@^1.0.0, a@workspace:packages/a":
  version: 0.0.0-use.local
  resolution: "a@workspace:packages/a"
"""

    assert scan({**npm("^1.0.0"), "yarn.lock": lock}) == []
    lock = lock.replace("0.0.0-use.local", "1.2.0").replace("workspace:packages/a", "npm:1.2.0")
    assert scan({**npm("^1.0.0"), "yarn.lock": lock}) == ["a"]


def test_symlinks_out_of_the_project_are_no_modules(scan: Any, tmp_path: Path) -> None:
    files = npm("^1.0.0")
    (tmp_path / "secret.json").write_text(files.pop("packages/a/package.json"))
    (tmp_path / "project" / "packages" / "a").mkdir(parents=True)
    (tmp_path / "project" / "packages" / "a" / "package.json").symlink_to(tmp_path / "secret.json")

    assert scan(files) == ["a"]


def test_excluded_modules_are_reported(scan: Any) -> None:
    # Their dependencies are missing in the report
    assert scan(npm("^1.0.0"), exclude="packages/a") == ["a"]


PROFILE = (
    "<profiles><profile><activation><activeByDefault>{}</activeByDefault></activation>"
    "<modules><module>a</module></modules></profile></profiles>"
)


def maven(version: str, modules: str = "<module>a</module><module>b</module>") -> Files:
    """Create a build with the modules a and b."""
    parent = (
        "<parent><groupId>g</groupId><artifactId>root</artifactId><version>1</version></parent>"
    )
    return {
        "pom.xml": "<project><groupId>g</groupId><artifactId>root</artifactId><version>1</version>"
        f"<modules>{modules}</modules></project>",
        "a/pom.xml": f"<project>{parent}<artifactId>a</artifactId></project>",
        "b/pom.xml": f"<project>{parent}<artifactId>b</artifactId><dependencies><dependency>"
        f"<groupId>g</groupId><artifactId>a</artifactId><version>{version}</version></dependency>"
        "</dependencies></project>",
    }


@pytest.mark.parametrize(
    "files, expected",
    [
        (maven("1"), []),
        (maven("${project.version}"), []),
        (maven("1", "<module>a/pom.xml</module><module>./b</module>"), []),
        (maven("2"), ["g:a"]),
        (maven("1", "<module>b</module>"), ["g:a"]),
        (maven("1", "<module>/a</module><module>b</module>"), ["g:a"]),
        (maven("1", f"<module>b</module></modules>{PROFILE.format('true')}<modules>"), []),
        (maven("1", f"<module>b</module></modules>{PROFILE.format('false')}<modules>"), ["g:a"]),
    ],
)
def test_maven_modules(scan: Any, files: Files, expected: list[str]) -> None:
    assert scan(files) == expected


def crates(dependency: str, workspace: str = "") -> Files:
    """Create a workspace with the crates a and b."""
    return {
        "Cargo.toml": f'[workspace]\nmembers = ["a", "b"]\n{workspace}',
        "a/Cargo.toml": '[package]\nname = "a"\nversion = "1.0.0"\n',
        "b/Cargo.toml": f'[package]\nname = "b"\nversion = "1.0.0"\n[dependencies]\n{dependency}',
    }


@pytest.mark.parametrize(
    "files, expected",
    [
        (crates('a = { path = "../a" }'), []),
        (crates('a = { path = "../a", version = "1" }'), []),
        (crates("a.workspace = true", '[workspace.dependencies]\na = { path = "a" }'), []),
        (crates('a = "1"'), ["a"]),
        (crates('a = { path = "../missing" }'), ["a"]),
        (crates('a = { path = "../../outside" }'), ["a"]),
    ],
)
def test_crates(scan: Any, files: Files, expected: list[str]) -> None:
    assert scan(files) == expected


def python(source: str, locked: str = "", name: str = "My.A") -> Files:
    """Create two Python projects."""
    files = {
        "a/pyproject.toml": f'[project]\nname = "{name}"\n',
        "b/pyproject.toml": '[project]\nname = "b"\ndependencies = ["my-a"]\n'
        f"[tool.uv.sources]\nmy-a = {source}\n",
    }
    if locked:
        files["b/uv.lock"] = (
            f'version = 1\n[[package]]\nname = "my-a"\nversion = "1"\nsource = {locked}\n'
        )
    return files


POETRY = '[tool.poetry]\nname = "b"\n[tool.poetry.dependencies]\nmy-a = { path = "../a" }\n'


@pytest.mark.parametrize(
    "files, expected",
    [
        (python("{ workspace = true }", '{ editable = "../a" }'), []),
        (python('{ path = "../a" }', '{ directory = "../a" }'), []),
        ({**python("{}"), "b/pyproject.toml": POETRY}, []),
        # pip installs these from the index
        (python("{ workspace = true }"), ["my-a"]),
        (python('{ path = "../a" }'), ["my-a"]),
        (python('{ path = "../a" }', '{ registry = "https://pypi.org/simple" }'), ["my-a"]),
        (python('{ path = "../missing" }', '{ directory = "../missing" }'), ["my-a"]),
        (python('{ path = "../a" }', '{ directory = "../a" }', "other"), ["my-a"]),
    ],
)
def test_python_projects(scan: Any, files: Files, expected: list[str]) -> None:
    assert scan(files) == expected


def test_locked_workspace(scan: Any) -> None:
    lock = """{"packages": {"": {}, "packages/a": {"name": "a", "version": "1.2.0"},
        "node_modules/a": {"resolved": "packages/a", "link": true},
        "packages/b": {"name": "b", "dependencies": {"a": "^1.0.0"}}}}"""

    assert scan({**npm("^1.0.0"), "package-lock.json": lock}) == []
