# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for packages in directories and archives of the project."""

import json
from pathlib import Path
from typing import Any

import pytest
import requests
from test_git_service import MIT, archive

from depscan.config import Config
from depscan.dependency_scanner import DependencyScanner
from depscan.models.dependency import Dependency, License, ProjectType
from depscan.services.database_service import DatabaseService
from depscan.utils.logger import Logger

Files = dict[str, str | bytes]


def scan(
    tmp_path: Path, files: Files, **options: Any
) -> tuple[DependencyScanner, list[Dependency]]:
    """Scan a project, in which directories named "local" are not scanned themselves."""
    for name, content in files.items():
        path = tmp_path / "project" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
    config = Config(tmp_path / "out", exclude=["local"], **options)
    scanner = DependencyScanner(config, Logger("CRITICAL"))
    return scanner, scanner.scan_project(tmp_path / "project")


def package(reference: str) -> str:
    """Create a package.json with one dependency."""
    return json.dumps({"dependencies": {"a": reference}})


def licenses(dependencies: list[Dependency]) -> list[tuple[str, str]]:
    """Get names and sources of the licenses of all packages."""
    return [(lic.name, lic.source.value) for item in dependencies for lic in item.licenses]


ARCHIVE = archive({"package.json": '{"name": "a", "license": "ISC"}', "LICENSE": "Text"})


@pytest.mark.parametrize(
    "reference, files, expected",
    [
        ("file:local/a", {"local/a/package.json": '{"license": "MIT"}'}, ("MIT", "declared")),
        ("./local/a", {"local/a/package.json": '{"license": "MIT"}'}, ("MIT", "declared")),
        (
            "link:local/a",
            {"local/a/package.json": "{}", "local/a/LICENSE": MIT},
            ("MIT", "detected"),
        ),
        ("file:a.tgz", {"a.tgz": ARCHIVE}, ("ISC", "declared")),
        ("file:a.tgz", {"a.tgz": b"broken"}, ("Unknown", "unknown")),
        ("file:a.tgz", {}, ("Unknown", "unknown")),
        ("file:local/a", {"local/a/package.json": "invalid"}, ("Unknown", "unknown")),
        ("file:../outside", {}, ("Unknown", "unknown")),
        ("file:/etc", {}, ("Unknown", "unknown")),
    ],
)
def test_npm_packages(
    tmp_path: Path, reference: str, files: Files, expected: tuple[str, str]
) -> None:
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "package.json").write_text('{"license": "MIT"}')

    _, dependencies = scan(tmp_path, {"package.json": package(reference), **files})

    assert licenses(dependencies) == [expected]


def test_locked_archive_and_license_texts(tmp_path: Path) -> None:
    entry = {"version": "1.0.0", "resolved": "file:libs/a.tgz"}
    lock = {
        "packages": {
            "": {"workspaces": ["app"]},
            "app": {"dependencies": {"a": "file:../libs/a.tgz"}},
            "node_modules/a": entry,
        }
    }
    files: Files = {
        "package-lock.json": json.dumps(lock),
        "app/package.json": package("file:../libs/a.tgz"),
        "libs/a.tgz": ARCHIVE,
    }

    scanner, dependencies = scan(tmp_path, files)

    assert licenses(dependencies) == [("ISC", "declared")]
    found = scanner.license_service.get_license_files(dependencies[0])
    assert [file.text for file in found] == ["Text"]


@pytest.mark.parametrize("other, expected", [("MIT", "MIT"), ("GPL-3.0-only", "Unknown")])
def test_same_path_in_different_projects(tmp_path: Path, other: str, expected: str) -> None:
    files: Files = {}
    for name, license_name in (("x", "MIT"), ("y", other)):
        files[f"{name}/package.json"] = package("file:local/a")
        files[f"{name}/local/a/package.json"] = json.dumps({"license": license_name})

    _, dependencies = scan(tmp_path, files)

    assert [name for name, _ in licenses(dependencies)] == [expected, expected]


def test_symlinks_out_of_the_project(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "package.json").write_text('{"license": "MIT"}')
    (outside / "LICENSE").write_text(MIT)
    local = tmp_path / "project" / "local"
    (local / "b").mkdir(parents=True)
    (local / "a").symlink_to(outside)
    (local / "b" / "LICENSE").symlink_to(outside / "LICENSE")
    manifest = json.dumps({"dependencies": {"a": "file:local/a", "b": "file:local/b"}})

    _, dependencies = scan(tmp_path, {"package.json": manifest, "local/b/package.json": "{}"})

    assert licenses(dependencies) == [("Unknown", "unknown")] * 2


@pytest.mark.parametrize(
    "manifest, expected",
    [
        ('name = "a"\nlicense = "MIT/Apache-2.0"', ("MIT OR Apache-2.0", "declared")),
        ('name = "a"\nlicense.workspace = true', ("0BSD", "declared")),
        ('name = "other"\nlicense = "MIT"', ("Unknown", "unknown")),
    ],
)
def test_crates(tmp_path: Path, manifest: str, expected: tuple[str, str]) -> None:
    files: Files = {
        "Cargo.toml": '[workspace]\n[workspace.package]\nlicense = "0BSD"\n'
        '[dependencies]\na = { path = "local/a" }\n',
        "local/a/Cargo.toml": f"[package]\n{manifest}\n",
    }

    _, dependencies = scan(tmp_path, files)

    assert licenses(dependencies) == [expected]


@pytest.mark.parametrize("own, expected", [("MIT", "MIT"), ("ISC", "Unknown")])
def test_inherited_path_of_a_crate(tmp_path: Path, own: str, expected: str) -> None:
    files: Files = {
        "Cargo.toml": '[workspace]\nmembers = ["m"]\n'
        '[workspace.dependencies]\na = { path = "local/a" }\n',
        "m/Cargo.toml": '[package]\nname = "m"\n[dependencies]\na.workspace = true\n',
        "local/a/Cargo.toml": '[package]\nname = "a"\nlicense = "MIT"\n',
        # Cargo does not use this one
        "m/local/a/Cargo.toml": f'[package]\nname = "a"\nlicense = "{own}"\n',
    }

    _, dependencies = scan(tmp_path, files)

    assert [name for name, _ in licenses(dependencies)] == [expected]


def cargo_package(name: str, license_name: str, rest: str = "") -> str:
    """Create a Cargo.toml."""
    return f'[package]\nname = "{name}"\nversion = "1.0.0"\nlicense = "{license_name}"\n{rest}'


def locked(name: str, *dependencies: str) -> str:
    """Create an entry in Cargo.lock for a crate in the project."""
    return f'[[package]]\nname = "{name}"\nversion = "1.0.0"\ndependencies = {list(dependencies)}\n'


@pytest.mark.parametrize("is_locked", [True, False])
def test_copies_of_foreign_crates_are_reported(tmp_path: Path, is_locked: bool) -> None:
    files: Files = {
        "Cargo.toml": cargo_package(
            "x",
            "MIT",
            '[dependencies]\nown = { path = "own" }\ncopy = { path = "third_party/copy" }\n',
        ),
        "own/Cargo.toml": cargo_package("own", "MIT"),
        "third_party/copy/Cargo.toml": cargo_package("copy", "Apache-2.0"),
    }
    if is_locked:
        files["Cargo.lock"] = locked("x", "own", "copy") + locked("own") + locked("copy")

    scanner, dependencies = scan(tmp_path, files)

    assert [item.name for item in dependencies] == ["copy"]
    assert licenses(dependencies) == [("Apache-2.0", "declared")]
    assert bool(scanner.incomplete) != is_locked


def test_copies_of_foreign_npm_packages_are_reported(tmp_path: Path) -> None:
    files: Files = {
        "package.json": json.dumps(
            {"license": "MIT", "dependencies": {"own": "file:own", "copy": "file:copy"}}
        ),
        "own/package.json": '{"name": "own", "license": "MIT"}',
        "copy/package.json": '{"name": "copy", "license": "GPL-3.0-only"}',
    }

    _, dependencies = scan(tmp_path, files)

    assert [item.name for item in dependencies] == ["copy"]
    assert licenses(dependencies) == [("GPL-3.0-only", "declared")]


def test_replaced_crates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    requested: list[str] = []

    def get(url: str, **_: Any) -> requests.Response:
        requested.append(url)
        response = requests.Response()
        response.status_code = 404
        return response

    monkeypatch.setattr(requests, "get", get)
    files: Files = {
        "Cargo.toml": cargo_package(
            "x",
            "MIT",
            '[dependencies]\na = "1"\n[patch.crates-io]\na = { path = "third_party/copy-a" }\n'
            'renamed = { package = "b", path = "third_party/copy-b" }\n',
        ),
        "third_party/copy-a/Cargo.toml": cargo_package("a", "ISC"),
        "third_party/copy-b/Cargo.toml": cargo_package("b", "0BSD"),
        # "b" is only required by "a"
        "Cargo.lock": locked("x", "a") + locked("a", "b") + locked("b"),
    }

    _, dependencies = scan(tmp_path, files)

    assert licenses(dependencies) == [("ISC", "declared")]
    assert licenses(dependencies[0].dependencies) == [("0BSD", "declared")]
    assert not requested


def test_only_replaced_crates_are_uncertain(tmp_path: Path) -> None:
    manifest = tmp_path / "Cargo.toml"
    manifest.write_text(
        '[dependencies]\na = "1"\nb = "1"\nc = "1"\nd = "1"\n[patch.crates-io]\n'
        'x = { package = "a", git = "https://example.com/a" }\n[replace]\n'
        '"b:1.0.0" = { path = "b" }\n'
        '"https://github.com/rust-lang/crates.io-index#c@1.0.0" = { path = "c" }\n'
    )
    scanner = DependencyScanner(Config(tmp_path / "out"), Logger("CRITICAL"))

    is_uncertain = scanner.cargo_scanner.find_uncertain(manifest)

    assert [is_uncertain(name) for name in "abcd"] == [True, True, True, False]


def test_cyclic_symlinks(tmp_path: Path) -> None:
    local = tmp_path / "project" / "local"
    (local / "b").mkdir(parents=True)
    (local / "a").symlink_to(local / "a")
    (local / "b" / "LICENSE").symlink_to(local / "b" / "LICENSE")
    files: Files = {
        "package.json": json.dumps({"dependencies": {"a": "file:local/a", "b": "file:local/b"}}),
        "local/b/package.json": '{"license": "MIT"}',
    }

    _, dependencies = scan(tmp_path, files)

    assert licenses(dependencies) == [("Unknown", "unknown"), ("MIT", "declared")]


@pytest.mark.parametrize("error", [RecursionError, RuntimeError, OSError])
def test_errors_in_archives_do_not_stop_the_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Any
) -> None:
    def fail(*_: Any, **__: Any) -> None:
        raise error("broken")

    monkeypatch.setattr("depscan.services.git_service.tarfile.open", fail)

    _, dependencies = scan(tmp_path, {"package.json": package("file:a.tgz"), "a.tgz": ARCHIVE})

    assert licenses(dependencies) == [("Unknown", "unknown")]


def test_warning_only_without_license(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    manifest = tmp_path / "package.json"
    manifest.write_text(json.dumps({"dependencies": {"a": "file:a.tgz", "b": "file:b.tgz"}}))
    (tmp_path / "a.tgz").write_bytes(ARCHIVE)
    scanner = DependencyScanner(Config(tmp_path / "out", max_depth=1), Logger("WARNING"))

    scanner.scan_project(tmp_path)

    output = capsys.readouterr().out
    assert "No license found for b@file:b.tgz" in output
    assert "a@file:a.tgz" not in output


@pytest.mark.parametrize("cache_only", [True, False])
def test_local_packages_are_not_cached(tmp_path: Path, cache_only: bool) -> None:
    database = tmp_path / "cache.db"

    def scan_copies(name: str, license_name: str, **options: Any) -> list[tuple[str, str]]:
        """Scan a project in which copies replace a direct and a nested crate."""
        files: Files = {
            "Cargo.toml": cargo_package(
                "x",
                "MIT",
                '[dependencies]\na = "1"\n[patch.crates-io]\n'
                'a = { path = "local/a" }\nb = { path = "local/b" }\n',
            ),
            "local/a/Cargo.toml": cargo_package("a", license_name),
            "local/b/Cargo.toml": cargo_package("b", license_name),
            "Cargo.lock": locked("x", "a") + locked("a", "b") + locked("b"),
        }
        _, (a,) = scan(tmp_path / name, files, db_path=database, **options)
        return licenses([a, *a.dependencies])

    assert scan_copies("first", "ISC") == [("ISC", "declared")] * 2
    # Older versions could store them
    old = Dependency("b", "path:b", ProjectType.CARGO, licenses=[License("ISC")])
    DatabaseService(database, logger=Logger("CRITICAL")).store_package(old)

    result = scan_copies("second", "GPL-3.0-only", cache_only=cache_only)

    assert result == [("GPL-3.0-only", "declared")] * 2


def test_copies_required_by_copies(tmp_path: Path) -> None:
    files: Files = {
        "Cargo.toml": cargo_package("x", "MIT", '[dependencies]\na = { path = "copies/a" }\n'),
        "copies/a/Cargo.toml": cargo_package("a", "ISC", '[dependencies]\nb = { path = "../b" }\n'),
        "copies/b/Cargo.toml": cargo_package("b", "0BSD"),
        "Cargo.lock": locked("x", "a") + locked("a", "b") + locked("b"),
    }

    _, dependencies = scan(tmp_path, files)

    # The lock file only contains the name of "b"
    (a,) = [item for item in dependencies if item.name == "a"]
    assert licenses(a.dependencies) == [("0BSD", "declared")]
