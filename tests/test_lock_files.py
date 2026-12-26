# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for lock files."""

import json
from pathlib import Path
from typing import Any

import pytest
import requests

from depscan.exceptions import ParseError
from depscan.services.js_lock_files import find_npm_lock
from depscan.services.lock_files import (
    CargoLock,
    LockFile,
    find_cargo_lock,
    find_gradle_lock,
)

NPM_V3 = {
    "lockfileVersion": 3,
    "packages": {
        "": {"dependencies": {"a": "^1.0.0", "alias": "npm:real@^2"}},
        "node_modules/a": {
            "version": "1.4.0",
            "dependencies": {"b": "^1.0.0"},
            "optionalDependencies": {"o": "1", "not-installed": "1"},
            "peerDependencies": {"alias": "*"},
        },
        "node_modules/a/node_modules/b": {"version": "1.9.0"},
        "node_modules/alias": {"name": "real", "version": "2.1.0", "dependencies": {"b": "2"}},
        "node_modules/b": {"version": "2.0.0"},
        "node_modules/o": {"version": "1.0.0", "optional": True},
        "node_modules/g": {"version": "1.0.0", "resolved": "git+ssh://git@example.com/g.git#abc"},
        "node_modules/@w/member": {"resolved": "packages/member", "link": True},
        "packages/member": {"version": "0.0.0", "dependencies": {"b": "^3"}},
        "packages/member/node_modules/b": {"version": "3.3.0"},
    },
}
NPM_V1 = {
    "lockfileVersion": 1,
    "dependencies": {
        "a": {
            "version": "1.4.0",
            "requires": {"b": "^1.0.0"},
            "dependencies": {"b": {"version": "1.9.0"}},
        },
        "b": {"version": "2.0.0"},
    },
}
YARN_CLASSIC = """# yarn lockfile v1


"@s/x@^1.0.0", "@s/x@^1.1.0":
  version "1.2.0"
  resolved "https://registry.yarnpkg.com/@s/x/-/x-1.2.0.tgz#abc"
  dependencies:
    b "^2.0.0"
    "@s/y" "1"
  optionalDependencies:
    o "^1.0.0"

"alias@npm:real@^2":
  version "2.1.0"

b@^2.0.0:
  version "2.5.0"

"@s/y@1":
  version "1.0.0"

o@^1.0.0:
  version "1.0.1"

"g@git+https://example.com/g.git":
  version "0.1.0"
  resolved "git+https://example.com/g.git#abc"
"""
YARN_BERRY = """__metadata:
  version: 8
  cacheKey: 10

"@s/x@npm:^1.0.0, @s/x@npm:^1.1.0":
  version: 1.2.0
  resolution: "@s/x@npm:1.2.0"
  dependencies:
    b: "npm:^2.0.0"
    "@s/y": "npm:1"
  checksum: abc
  languageName: node

"alias@npm:real@^2":
  version: 2.1.0
  resolution: "real@npm:2.1.0"

"b@npm:^2.0.0":
  version: 2.5.0
  resolution: "b@npm:2.5.0"

"@s/y@npm:1":
  version: 1.0.0
  resolution: "@s/y@npm:1.0.0"

"w@workspace:packages/w":
  version: 0.0.0-use.local
  resolution: "w@workspace:packages/w"
"""
CARGO = """
version = 4
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["a", "b 1.5.0", "b 2.0.0 (registry+https://github.com/rust-lang/crates.io-index)", "lib"]
[[package]]
name = "lib"
version = "0.1.0"
[[package]]
name = "a"
version = "1.4.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["b 1.5.0", "g"]
[[package]]
name = "b"
version = "1.5.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "b"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "g"
version = "0.3.0"
source = "git+https://example.com/g#abc"
"""


def write(path: Path, content: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))
    return path


def children(lock: LockFile, name: str, version: str) -> list[Any] | None:
    result = lock.children(name, version)
    return None if result is None else [(n, v, scope.value) for n, v, scope in result]


@pytest.mark.parametrize("file_name", ["package-lock.json", "npm-shrinkwrap.json"])
def test_npm(tmp_path: Path, file_name: str) -> None:
    write(tmp_path / file_name, NPM_V3)
    lock = find_npm_lock(write(tmp_path / "package.json", "{}"))

    assert lock is not None
    assert lock.direct("a", "^1.0.0") == "1.4.0"
    assert lock.direct("alias", "npm:real@^2") == "npm:real@2.1.0"
    assert lock.direct("g", "example/g") == "git+ssh://git@example.com/g.git#abc"
    assert lock.direct("@w/member", "*") == "file:packages/member"
    assert lock.direct("missing", "1") is None
    assert children(lock, "a", "1.4.0") == [
        ("b", "1.9.0", "runtime"),
        ("o", "1.0.0", "optional"),
        ("alias", "npm:real@2.1.0", "provided"),
    ]
    assert children(lock, "@w/member", "file:packages/member") == [("b", "3.3.0", "runtime")]
    assert children(lock, "b", "2.0.0") == []
    assert children(lock, "b", "9.9.9") is None


def test_npm_version_1(tmp_path: Path) -> None:
    write(tmp_path / "package-lock.json", NPM_V1)
    lock = find_npm_lock(write(tmp_path / "package.json", "{}"))

    assert lock is not None
    assert lock.direct("b", "2") == "2.0.0"
    assert children(lock, "a", "1.4.0") == [("b", "1.9.0", "runtime")]


def test_npm_workspace_member_uses_lock_file_of_the_root(tmp_path: Path) -> None:
    write(tmp_path / "package-lock.json", NPM_V3)
    member = find_npm_lock(write(tmp_path / "packages" / "member" / "package.json", "{}"))

    assert member is not None
    assert member.direct("b", "^3") == "3.3.0"
    assert member.direct("a", "^1") == "1.4.0"
    assert find_npm_lock(write(tmp_path / "unrelated" / "package.json", "{}")) is None


def test_yarn_classic(tmp_path: Path) -> None:
    write(tmp_path / "yarn.lock", YARN_CLASSIC)
    lock = find_npm_lock(write(tmp_path / "package.json", "{}"))

    assert lock is not None
    assert lock.direct("@s/x", "^1.1.0") == "1.2.0"
    assert lock.direct("alias", "npm:real@^2") == "npm:real@2.1.0"
    assert lock.direct("g", "git+https://example.com/g.git") == "git+https://example.com/g.git#abc"
    assert lock.direct("b", "^9") is None
    assert children(lock, "@s/x", "1.2.0") == [
        ("b", "2.5.0", "runtime"),
        ("@s/y", "1.0.0", "runtime"),
        ("o", "1.0.1", "optional"),
    ]


def test_yarn_berry(tmp_path: Path) -> None:
    write(tmp_path / "yarn.lock", YARN_BERRY)
    write(tmp_path / "package.json", {"workspaces": ["packages/*"]})
    lock = find_npm_lock(write(tmp_path / "packages" / "w" / "package.json", "{}"))

    assert lock is not None
    assert lock.direct("@s/x", "^1.0.0") == "1.2.0"
    assert lock.direct("alias", "npm:real@^2") == "npm:real@2.1.0"
    assert lock.direct("w", "workspace:packages/w") == "workspace:packages/w"
    assert children(lock, "@s/x", "1.2.0") == [
        ("b", "2.5.0", "runtime"),
        ("@s/y", "1.0.0", "runtime"),
    ]


def test_cargo(tmp_path: Path) -> None:
    write(tmp_path / "Cargo.lock", CARGO)
    lock = find_cargo_lock(write(tmp_path / "app" / "Cargo.toml", '[package]\nname = "app"'))

    assert lock is not None
    assert lock.direct("a", "1") == "1.4.0"
    assert lock.direct("b", "1.2") == "1.5.0"
    assert lock.direct("b", "2") == "2.0.0"
    assert lock.direct("lib", "path:../lib") is None
    assert children(lock, "a", "1.4.0") == [
        ("b", "1.5.0", "runtime"),
        ("g", "git:https://example.com/g#abc", "runtime"),
    ]
    assert children(lock, "lib", "path:../lib") == []
    other = write(tmp_path / "other" / "Cargo.toml", '[package]\nname = "other"')
    assert find_cargo_lock(other) is None


def test_gradle(tmp_path: Path) -> None:
    write(tmp_path / "gradle.lockfile", "# comment\ng:a:1.2=compileClasspath\nempty=\n")
    lock = find_gradle_lock(tmp_path / "build.gradle")

    assert lock is not None
    assert lock.direct("g:a", "1.+") == "1.2"
    assert lock.versions() == {"g:a": "1.2"}
    assert lock.children("g:a", "1.2") is None


def test_invalid_lock_file(tmp_path: Path) -> None:
    write(tmp_path / "package-lock.json", '{"packages": []')

    with pytest.raises(ParseError):
        find_npm_lock(write(tmp_path / "package.json", "{}"))


def test_scan_uses_lock_file_instead_of_downloads(make_scanner: Any, tmp_path: Path) -> None:
    project = tmp_path / "project"
    write(project / "package.json", {"dependencies": {"a": "^1.0.0"}})
    write(project / "package-lock.json", NPM_V3)
    downloads: list[str] = []
    scanner = make_scanner({}, max_depth=2, downloads=downloads, db_path=tmp_path / "cache.db")

    dependency = scanner.scan_project(project)[0]

    assert dependency.version == "1.4.0"
    assert [(d.name, d.version) for d in dependency.dependencies] == [
        ("b", "1.9.0"),
        ("o", "1.0.0"),
        ("alias", "npm:real@2.1.0"),
    ]
    assert all(d.licenses for d in dependency.dependencies)
    assert downloads == []

    scanner.config.use_lock_files = False
    assert scanner.scan_project(project)[0].version == "^1.0.0"


def test_broken_lock_file_is_reported_but_does_not_stop_the_scan(
    make_scanner: Any, tmp_path: Path
) -> None:
    project = tmp_path / "project"
    write(project / "package.json", {"dependencies": {"a": "^1.0.0"}})
    write(project / "package-lock.json", "{")
    scanner = make_scanner({}, max_depth=1)

    assert [d.version for d in scanner.scan_project(project)] == ["^1.0.0"]
    assert scanner.failed_files == [project / "package.json"]


@pytest.mark.parametrize("is_public", [True, False])
def test_cargo_lock_build_dependencies(
    make_scanner: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, is_public: bool
) -> None:
    crates_io = "registry+https://github.com/rust-lang/crates.io-index"
    source = crates_io if is_public else "registry+https://example.com/index"
    project = tmp_path / "project"
    project.mkdir()
    (project / "Cargo.toml").write_text('[package]\nname = "p"\n[dependencies]\na = "1"\n')
    names = ["both", "build", "normal", "renamed"]
    packages = [("p", '"a"', ""), ("a", ", ".join(f'"{name}"' for name in names), source)]
    packages += [(name, "", source) for name in names]
    (project / "Cargo.lock").write_text(
        "".join(
            f'[[package]]\nname = "{name}"\nversion = "1.0.0"\ndependencies = [{nested}]\n'
            + (f'source = "{origin}"\n' if origin else "")
            for name, nested, origin in packages
        )
    )
    deps = [
        {"name": "both", "kind": "build"},
        {"name": "both", "kind": "normal"},
        {"name": "build", "kind": "build"},
        {"name": "build", "kind": "dev"},
        {"name": "normal", "kind": "normal"},
        {"name": "x", "package": "renamed", "kind": "build"},
    ]
    index = json.dumps({"vers": "1.0.0", "yanked": True, "deps": deps})

    def get(url: str, **_: Any) -> requests.Response:
        response = requests.Response()
        response.status_code = 200 if url.endswith("/1/a") else 404
        response._content = index.encode()
        return response

    monkeypatch.setattr(requests, "get", get)

    (a,) = make_scanner({}).scan_project(project)

    assert {dep.name: dep.scope.value for dep in a.dependencies} == {
        "both": "runtime",
        # A different crate on crates.io can have the same name
        "build": "build" if is_public else "runtime",
        "normal": "runtime",
        "renamed": "build" if is_public else "runtime",
    }
    assert a.licenses[0].source.value == ("declared" if is_public else "inferred")


@pytest.mark.parametrize(
    "spec, expected",
    [
        ('"1"', "declared"),
        ('{ version = "1", registry = "own" }', "inferred"),
        ('"1"\n[patch.crates-io]\na = { git = "https://example.com/a" }', "inferred"),
    ],
)
def test_other_registries_in_cargo_toml(
    make_scanner: Any, tmp_path: Path, spec: str, expected: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "Cargo.toml").write_text(f"[dependencies]\na = {spec}\n")

    (a,) = make_scanner({}).scan_project(project)

    assert a.licenses[0].source.value == expected


def test_patch_in_cargo_workspace(make_scanner: Any, tmp_path: Path) -> None:
    project = tmp_path / "project"
    (project / "member").mkdir(parents=True)
    (project / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["member"]\n[patch.crates-io]\na = { path = "a" }\n'
    )
    (project / "member" / "Cargo.toml").write_text('[dependencies]\na = "1"\n')

    (a,) = make_scanner({}).scan_project(project)

    assert a.licenses[0].source.value == "inferred"


@pytest.mark.parametrize(
    "spec, expected",
    [
        ('{ version = "1", git = "https://example.com/a" }', "git:https://example.com/a"),
        ('{ version = "1", path = "../a" }', "path:../a"),
    ],
)
def test_cargo_prefers_other_sources_to_the_version(
    make_scanner: Any, tmp_path: Path, spec: str, expected: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "Cargo.toml").write_text(f"[dependencies]\na = {spec}\n")

    (a,) = make_scanner({}).scan_project(project)

    assert a.version == expected


def test_cargo_lock_with_replaced_crate() -> None:
    source = "git+https://example.com/a#abc"
    lock = CargoLock(
        {
            "package": [
                {"name": "app", "version": "0.1.0", "dependencies": [f"a 1.0.0 ({source})"]},
                {"name": "a", "version": "1.0.0", "source": "registry+https://example.org"},
                {"name": "a", "version": "1.0.0", "source": source},
            ]
        },
        "app",
    )

    version = lock.direct("a", "1")

    assert version == "git:https://example.com/a#abc"
    assert lock.is_public("a", version) is False
