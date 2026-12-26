# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for the lock files of pnpm and Bun."""

import json
from pathlib import Path
from typing import Any

import pytest

from depscan.exceptions import ParseError
from depscan.services.js_lock_files import find_npm_lock, parse_bun_lock
from depscan.services.lock_files import LockFile
from depscan.utils.data import parse_yaml

PNPM_9 = """
---
lockfileVersion: '9.0'
importers:
  .:
    packageManagerDependencies:
      pnpm: {specifier: 12.0.0, version: 12.0.0}
---
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a: {specifier: ^1.0.0, version: 1.4.0(p@3.0.0)}
      alias: {specifier: 'npm:@s/real@^2', version: '@s/real@2.1.0'}
      git: {specifier: 'github:o/git', version: 'https://codeload.github.com/o/git/tar.gz/abc'}
      member: {specifier: 'workspace:*', version: link:packages/member}
    devDependencies:
      d: {specifier: '1.10', version: '1.10.0'}
  packages/member:
    dependencies:
      a: {specifier: ^1.0.0, version: 1.4.0(p@4.0.0)}
      other: {specifier: 'workspace:*', version: link:../other}
  packages/other: {}
packages:
  a@1.4.0:
    resolution: {integrity: x}
    peerDependencies: {p: '*'}
  '@s/real@2.1.0': {resolution: {integrity: x}}
  git@https://codeload.github.com/o/git/tar.gz/abc: {version: 1.0.0}
  d@1.10.0: {}
  o@1.0.0: {}
  p@3.0.0: {}
  p@4.0.0: {}
snapshots:
  a@1.4.0(p@3.0.0):
    dependencies: {p: 3.0.0, alias: '@s/real@2.1.0'}
    optionalDependencies: {o: 1.0.0}
  a@1.4.0(p@4.0.0):
    dependencies: {p: 4.0.0, gone: 1.0.0}
  '@s/real@2.1.0': {}
  git@https://codeload.github.com/o/git/tar.gz/abc: {dependencies: {p: 3.0.0}}
  d@1.10.0: {}
  o@1.0.0: {}
  p@3.0.0: {}
  p@4.0.0: {}
"""

PNPM_6 = """
lockfileVersion: '6.0'
dependencies:
  a: {specifier: ^1.0.0, version: 1.4.0(@s/p@3.0.0)}
  alias: {specifier: 'npm:@s/real@^2', version: /@s/real@2.1.0}
  git: {specifier: 'github:o/git', version: github.com/o/git/abc}
packages:
  /a@1.4.0(@s/p@3.0.0):
    dependencies: {'@s/p': 3.0.0}
  /@s/p@3.0.0: {}
  /@s/real@2.1.0: {}
  github.com/o/git/abc: {name: git, version: 1.0.0}
"""

PNPM_5 = """
lockfileVersion: 5.4
specifiers: {a: ^1.0.0}
dependencies:
  a: 1.4.0_@s+p@3.0.0
  alias: /@s/real/2.1.0
  git: github.com/o/git/abc
packages:
  /a/1.4.0_@s+p@3.0.0:
    dependencies: {'@s/p': 3.0.0}
  /@s/p/3.0.0: {}
  /@s/real/2.1.0: {}
  github.com/o/git/abc: {name: git, version: 1.0.0}
"""

BUN = """{
  "lockfileVersion": 1,
  "workspaces": {
    "": {"name": "app", "dependencies": {"a": "^1", "alias": "npm:real@2", "git": "o/git",},},
    "packages/member": {"name": "@w/member", "dependencies": {"a": "^2",},},
  },
  "packages": {
    "@w/member": ["@w/member@workspace:packages/member"],
    "@w/member/a": ["a@2.0.0", "", {}, "sha512-x"],
    "a": ["a@1.4.0", "", {"dependencies": {"@s/b": "^1", "c": ",]"},
      "optionalDependencies": {"o": "1", "missing": "1"}, "peerDependencies": {"alias": "*"}}, "x"],
    "a/@s/b": ["@s/b@1.0.0", "", {}, "x"],
    "@s/b": ["@s/b@2.0.0", "", {}, "x"],
    "c": ["c@1.0.0", "", {}, "x"],
    "o": ["o@1.0.0", "", {}, "x"],
    "alias": ["real@2.1.0", "", {"dependencies": {"@s/b": "2"}}, "x"],
    "git": ["git@github:o/git#abc", {"dependencies": {"c": "1"}}, "o-git-abc"],
  }
}
"""


def find(directory: Path, project: str = "") -> LockFile:
    """Get the lock file of a project."""
    path = directory / project / "package.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{}")
    lock = find_npm_lock(path)
    assert lock
    return lock


def children(lock: LockFile, name: str, version: str) -> set[tuple[str, str, str]] | None:
    """Get the dependencies of a package."""
    found = lock.children(name, version)
    return None if found is None else {(n, v, scope.value) for n, v, scope in found}


def test_pnpm_9(tmp_path: Path) -> None:
    (tmp_path / "pnpm-lock.yaml").write_text(PNPM_9)
    lock = find(tmp_path)
    git = "https://codeload.github.com/o/git/tar.gz/abc"

    assert lock.direct("a", "^1.0.0") == "1.4.0"
    assert lock.direct("alias", "") == "npm:@s/real@2.1.0"
    assert lock.direct("git", "") == git
    assert lock.direct("d", "") == "1.10.0"
    assert lock.direct("member", "") == "link:packages/member"
    assert lock.direct("missing", "") is None
    # Combines the installations with different peers
    assert children(lock, "a", "1.4.0") == {
        ("p", "3.0.0", "provided"),
        ("p", "4.0.0", "provided"),
        ("alias", "npm:@s/real@2.1.0", "runtime"),
        ("o", "1.0.0", "optional"),
        ("gone", "unknown", "runtime"),
    }
    assert children(lock, "alias", "npm:@s/real@2.1.0") == set()
    assert children(lock, "git", git) == {("p", "3.0.0", "runtime")}
    assert children(lock, "member", "link:packages/member") == {
        ("a", "1.4.0", "runtime"),
        ("other", "link:packages/other", "runtime"),
    }
    assert children(lock, "a", "9.0.0") is None
    assert children(lock, "x", "link:../x") is None


def test_pnpm_workspace(tmp_path: Path) -> None:
    (tmp_path / "pnpm-lock.yaml").write_text(PNPM_9)

    lock = find(tmp_path, "packages/member")

    assert lock.direct("a", "") == "1.4.0"
    assert lock.direct("other", "") == "link:packages/other"
    (tmp_path / "unrelated").mkdir()
    (tmp_path / "unrelated" / "package.json").write_text("{}")
    assert find_npm_lock(tmp_path / "unrelated" / "package.json") is None


@pytest.mark.parametrize("content", [PNPM_6, PNPM_5])
def test_older_pnpm(tmp_path: Path, content: str) -> None:
    (tmp_path / "pnpm-lock.yaml").write_text(content)
    lock = find(tmp_path)

    assert lock.direct("a", "") == "1.4.0"
    assert lock.direct("alias", "") == "npm:@s/real@2.1.0"
    assert lock.direct("git", "") == "https://github.com/o/git/abc"
    assert children(lock, "a", "1.4.0") == {("@s/p", "3.0.0", "runtime")}
    assert children(lock, "alias", "npm:@s/real@2.1.0") == set()
    assert children(lock, "git", "https://github.com/o/git/abc") == set()


def test_bun(tmp_path: Path) -> None:
    (tmp_path / "bun.lock").write_text(BUN)
    lock = find(tmp_path)

    assert lock.direct("a", "") == "1.4.0"
    assert lock.direct("alias", "") == "npm:real@2.1.0"
    assert lock.direct("git", "") == "github:o/git#abc"
    assert children(lock, "a", "1.4.0") == {
        ("@s/b", "1.0.0", "runtime"),
        ("c", "1.0.0", "runtime"),
        ("o", "1.0.0", "optional"),
        ("alias", "npm:real@2.1.0", "provided"),
    }
    assert children(lock, "alias", "npm:real@2.1.0") == {("@s/b", "2.0.0", "runtime")}
    assert children(lock, "git", "github:o/git#abc") == {("c", "1.0.0", "runtime")}
    assert find(tmp_path, "packages/member").direct("a", "") == "2.0.0"


@pytest.mark.parametrize(
    "name, content",
    [
        ("pnpm-lock.yaml", "a: ["),
        ("pnpm-lock.yaml", "- a"),
        ("pnpm-lock.yaml", "importers: {}"),
        ("pnpm-lock.yaml", "[" * 100_000),
        ("bun.lock", "{"),
        ("bun.lock", '{"packages": {}}'),
        ("bun.lock", '{"workspaces": {}, "packages": {"a": []}}'),
        ("bun.lock", '{"workspaces": {}, "packages": {"a": "a@1"}}'),
    ],
)
def test_invalid_files(tmp_path: Path, name: str, content: str) -> None:
    (tmp_path / name).write_text(content)
    (tmp_path / "package.json").write_text("{}")

    with pytest.raises(ParseError, match=name):
        find_npm_lock(tmp_path / "package.json")


def test_yaml_does_not_create_objects() -> None:
    # Everything is text, so versions such as 1.10 are not changed
    assert parse_yaml("a: 1.10\nb: !!python/object/apply:os.getcwd []\nc: true") == {
        "a": "1.10",
        "b": [],
        "c": "true",
    }


def test_yaml_does_not_expand_merge_keys() -> None:
    lines = ["a0: &a0 {x: 1}"]
    for i in range(1, 40):
        lines.append(f"a{i}: &a{i} {{<<: [{', '.join([f'*a{i - 1}'] * 10)}]}}")

    assert len(parse_yaml("\n".join(lines))) == 40


def test_strings_in_bun_lock_are_not_changed() -> None:
    text = 'a,] ,} \\" ,]'
    content = f'{{"workspaces": {{"": {{"name": {json.dumps(text)},}},}},}}'

    packages: Any = parse_bun_lock(content)["packages"]

    assert packages[""]["name"] == text


def test_scan_with_pnpm_lock(make_scanner: Any, tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "pnpm-lock.yaml").write_text(PNPM_9)
    (project / "package.json").write_text('{"dependencies": {"a": "^1.0.0"}}')
    downloads: list[str] = []

    (a,) = make_scanner({}, downloads=downloads).scan_project(project)

    assert a.version == "1.4.0"
    nested: dict[str, str] = {dep.name: dep.version for dep in a.dependencies}
    assert nested["alias"] == "npm:@s/real@2.1.0"
    # The lock file contains the whole graph, except for the missing package
    assert downloads in ([], ["gone"])
