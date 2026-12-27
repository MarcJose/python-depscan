# SPDX-FileCopyrightText: 2026 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for the crates that are used with the enabled features."""

import json
from pathlib import Path
from typing import Any

import pytest
import requests

from depscan.config import MAX_LOCKED_DEPTH, Config
from depscan.dependency_scanner import DependencyScanner
from depscan.models.dependency import Dependency
from depscan.services.cargo_features import (
    ALL_FEATURES,
    read_index_entry,
    read_manifest,
    select_dependencies,
)
from depscan.services.crates_index import CratesIndex
from depscan.services.registry_settings import RegistrySettings
from depscan.utils.data import parse_toml
from depscan.utils.http_client import HttpClient
from depscan.utils.logger import Logger

CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
GIT = "git+https://git.example.com/g#" + "a" * 40


def dep(name: str, **options: Any) -> dict[str, Any]:
    """Create a dependency in the index."""
    return {"name": name, "req": "^1", "features": [], "optional": False, **options}


def entry(name: str, *deps: dict[str, Any], version: str = "1.0.0", **data: Any) -> dict[str, Any]:
    """Create a version in the index."""
    return {
        "name": name,
        "vers": version,
        "cksum": name,
        "deps": list(deps),
        "features": {},
        **data,
    }


def locked(name: str, *children: str, source: str = CRATES_IO, version: str = "1.0.0") -> str:
    """Create an entry in Cargo.lock."""
    text = f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
    if source:
        text += f'source = "{source}"\n'
    if source == CRATES_IO:
        text += f'checksum = "{name}"\n'
    return text + f"dependencies = {json.dumps(children)}\n"


@pytest.fixture
def index(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[dict[str, Any]]]:
    """Answer requests to the index of crates.io."""
    crates: dict[str, list[dict[str, Any]]] = {}

    def get(url: str, **_: Any) -> requests.Response:
        response = requests.Response()
        entries = (
            crates.get(url.rpartition("/")[2])
            if url.startswith("https://index.crates.io/")
            else None
        )
        response.status_code = 200 if entries else 404
        response._content = "\n".join(map(json.dumps, entries or [])).encode()
        return response

    monkeypatch.setattr(requests, "get", get)
    return crates


def scan(path: Path, files: dict[str, str], **options: Any) -> dict[str, set[str]]:
    """Scan a project and get the names of the dependencies of each crate."""
    for name, content in files.items():
        (path / name).parent.mkdir(parents=True, exist_ok=True)
        (path / name).write_text(content)
    config = Config(path / "out", **{"max_depth": 9, **options})
    result: dict[str, set[str]] = {}

    def collect(items: list[Dependency]) -> None:
        for item in items:
            result.setdefault(item.name, set()).update(child.name for child in item.dependencies)
            collect(item.dependencies)

    collect(DependencyScanner(config, Logger("CRITICAL")).scan_project(path))
    return result


@pytest.mark.parametrize(
    "features, enabled, expected",
    [
        ({}, [], {"always": set()}),
        ({}, ["a"], {"always": set(), "a": set()}),
        ({"default": ["x"], "x": ["dep:a"]}, ["default"], {"always": set(), "a": set()}),
        ({"default": ["x"], "x": ["dep:a"]}, [], {"always": set()}),
        ({"x": ["a/f"]}, ["x"], {"always": set(), "a": {"f"}}),
        ({"x": ["a?/f"]}, ["x"], {"always": set()}),
        ({"x": ["a?/f", "y"], "y": ["dep:a"]}, ["x"], {"always": set(), "a": {"f"}}),
        ({"x": ["always/f", "x"]}, ["x"], {"always": {"f"}}),
        # "a/f" also enables the feature "a"
        ({"x": ["a/f"], "a": ["dep:a", "dep:b"]}, ["x"], {"always": set(), "a": {"f"}, "b": set()}),
        ({"x": ["b?/f"]}, [ALL_FEATURES], {"always": set(), "a": set(), "b": {"f"}}),
    ],
)
def test_select_dependencies(
    features: dict[str, list[str]], enabled: list[str], expected: dict[str, set[str]]
) -> None:
    deps = [dep("always"), dep("a", optional=True), dep("b", optional=True), dep("c", kind="dev")]
    for item in deps:
        item["default_features"] = False
    crate = read_index_entry(entry("x", *deps, features2=features))

    selected = select_dependencies(crate, enabled)

    assert {item.name: found for item, found in selected} == expected


def test_manifest_with_inherited_and_platform_dependencies() -> None:
    manifest = parse_toml(
        "[dependencies]\na = { workspace = true, features = ['f'], optional = true }\n"
        "b = { package = 'real', version = '1', default-features = false }\nc.workspace = true\n"
        "[target.'cfg(windows)'.dependencies]\nd = '1'\n[dev-dependencies]\ne = '1'\n"
    )
    workspace = parse_toml(
        "a = { version = '2', features = ['g'], default-features = false }\nc = '3'"
    )

    published = read_manifest(manifest, workspace)
    own = read_manifest(manifest, workspace, Path("Cargo.toml"))

    assert [(d.name, d.requirement, set(d.features), d.is_optional) for d in published[1]] == [
        ("a", "2", {"f", "g"}, True),
        ("real", "1", set(), False),
        ("c", "3", {"default"}, False),
        ("d", "1", {"default"}, False),
    ]
    assert [d.name for d in own.dependencies] == ["a", "real", "c", "e", "d"]


def test_unused_crates_are_not_reported(tmp_path: Path, index: dict[str, Any]) -> None:
    index["aa"] = [
        entry("aa", dep("on", optional=True), dep("off", optional=True), features={"f": ["on"]})
    ]
    files = {
        "Cargo.toml": '[package]\nname = "x"\n[dependencies]\naa = { version = "1", features = ["f"] }\n',
        "Cargo.lock": locked("x", "aa", source="")
        + locked("aa", "on", "off")
        # Required by a crate that is not used
        + locked("on")
        + locked("off", "nested")
        + locked("nested"),
    }

    assert scan(tmp_path, files) == {"aa": {"on"}, "on": set()}


@pytest.mark.parametrize("problem", ["checksum", "missing", "git"])
def test_everything_is_reported_without_features(
    tmp_path: Path, index: dict[str, Any], problem: str
) -> None:
    if problem == "checksum":  # Another crate with the same name
        index["aa"] = [entry("aa", dep("off", optional=True), cksum="other")]
    index["off"] = [entry("off", dep("nested", optional=True))]
    source = GIT if problem == "git" else CRATES_IO
    spec = '{ git = "https://git.example.com/g" }' if problem == "git" else '"1"'
    files = {
        "Cargo.toml": f'[package]\nname = "x"\n[dependencies]\naa = {spec}\n',
        "Cargo.lock": locked("x", "aa", source="")
        + locked("aa", "off", source=source)
        + locked("off", "nested")
        + locked("nested"),
    }

    # All features of the dependencies of an unknown crate can be enabled
    assert scan(tmp_path, files) == {"aa": {"off"}, "off": {"nested"}, "nested": set()}


def test_undeclared_crates_are_reported(tmp_path: Path, index: dict[str, Any]) -> None:
    index["aa"] = [entry("aa")]
    files = {
        "Cargo.toml": '[package]\nname = "x"\n[dependencies]\naa = "1"\n',
        "Cargo.lock": locked("x", "aa", source="") + locked("aa", "bb") + locked("bb"),
    }

    assert scan(tmp_path, files)["aa"] == {"bb"}


def test_crates_of_all_lock_files_are_reported(tmp_path: Path, index: dict[str, Any]) -> None:
    index["aa"] = [entry("aa", dep("bb", optional=True), dep("cc", optional=True))]
    files: dict[str, str] = {}
    for project, feature in (("one", "bb"), ("two", "cc")):
        files[f"{project}/Cargo.toml"] = (
            f'[package]\nname = "{project}"\n[dependencies]\n'
            f'aa = {{ version = "1", features = ["{feature}"] }}\n'
        )
        files[f"{project}/Cargo.lock"] = (
            locked(project, "aa", source="") + locked("aa", feature) + locked(feature)
        )

    # Every crate is expanded only once, for all projects that use it
    assert scan(tmp_path, files)["aa"] == {"bb", "cc"}


def test_features_of_workspace_members_are_combined(tmp_path: Path, index: dict[str, Any]) -> None:
    index["aa"] = [entry("aa", *(dep(name, optional=True) for name in ("bb", "cc", "dd")))]
    files = {
        "Cargo.toml": '[workspace]\nmembers = ["m", "n"]\n[workspace.dependencies]\naa = "1"\n',
        "m/Cargo.toml": '[package]\nname = "m"\n[features]\nextra = ["aa/bb"]\n'
        "[dependencies]\naa.workspace = true\n",
        "n/Cargo.toml": '[package]\nname = "n"\n[dependencies]\n'
        'aa = { workspace = true, features = ["cc"] }\nm = { path = "../m" }\n',
        "Cargo.lock": locked("m", "aa", source="")
        + locked("n", "aa", "m", source="")
        + locked("aa", "bb", "cc", "dd")
        + locked("bb")
        + locked("cc")
        + locked("dd"),
    }

    assert scan(tmp_path, files)["aa"] == {"bb", "cc"}


@pytest.mark.parametrize("fragment", ["", 'branch = "main"', 'rev = "aaaaaaa"'])
def test_commit_of_direct_dependencies(
    tmp_path: Path, index: dict[str, Any], fragment: str
) -> None:
    query = f"?{fragment.replace(' ', '').replace(chr(34), '')}" if fragment else ""
    source = f"git+https://git.example.com/g{query}#{'a' * 40}"
    spec = f'{{ git = "https://git.example.com/g"{", " + fragment if fragment else ""} }}'
    (tmp_path / "Cargo.toml").write_text(f'[package]\nname = "x"\n[dependencies]\ngg = {spec}\n')
    (tmp_path / "Cargo.lock").write_text(
        locked("x", "gg", source="") + locked("gg", "hh", source=source) + locked("hh")
    )

    scanner = DependencyScanner(Config(tmp_path / "out"), Logger("CRITICAL"))
    (found,) = scanner.scan_project(tmp_path)

    assert found.version == f"git:https://git.example.com/g#{'a' * 40}"
    assert [item.name for item in found.dependencies] == ["hh"]


def test_commits_of_several_branches(tmp_path: Path, index: dict[str, Any]) -> None:
    sources = {
        branch: f"git+https://git.example.com/g?branch={branch}#{letter * 40}"
        for branch, letter in (("one", "a"), ("two", "b"))
    }
    git = 'package = "gg", git = "https://git.example.com/g"'
    (tmp_path / "Cargo.toml").write_text(
        f'[package]\nname = "x"\n[dependencies]\nfirst = {{ {git}, branch = "one" }}\n'
        f'second = {{ {git}, branch = "two" }}\n'
    )
    references = [f"gg 1.0.0 ({source.partition('#')[0]})" for source in sources.values()]
    (tmp_path / "Cargo.lock").write_text(
        locked("x", *references, source="")
        + "".join(locked("gg", source=source) for source in sources.values())
    )

    scanner = DependencyScanner(Config(tmp_path / "out"), Logger("CRITICAL"))
    found = scanner.scan_project(tmp_path)

    assert [item.version[-1] for item in found] == ["a", "b"]


def test_other_repository_in_lock_file_is_not_accepted(
    tmp_path: Path, index: dict[str, Any]
) -> None:
    source = f"git+https://git.example.com/other#{'a' * 40}"
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "x"\n[dependencies]\ngg = { git = "https://git.example.com/g" }\n'
    )
    (tmp_path / "Cargo.lock").write_text(locked("x", "gg", source="") + locked("gg", source=source))

    scanner = DependencyScanner(Config(tmp_path / "out"), Logger("CRITICAL"))
    (found,) = scanner.scan_project(tmp_path)

    assert found.version == "git:https://git.example.com/g"


@pytest.mark.parametrize("requirement, expected", [("^2", {"bb"}), ("^3", {"bb", "nested"})])
def test_versions_without_declaration_are_reported(
    tmp_path: Path, index: dict[str, Any], requirement: str, expected: set[str]
) -> None:
    """Only a version that belongs to an unused dependency is left out."""
    unused = dep("other", package="bb", req=requirement, optional=True)
    index["aa"] = [entry("aa", dep("bb"), unused)]
    index["bb"] = [entry("bb"), entry("bb", dep("nested"), version="2.0.0")]
    files = {
        "Cargo.toml": '[package]\nname = "x"\n[dependencies]\naa = "1"\n',
        "Cargo.lock": locked("x", "aa", source="")
        + locked("aa", "bb 1.0.0", "bb 2.0.0")
        + locked("bb")
        + locked("bb", "nested", version="2.0.0")
        + locked("nested"),
    }

    result = scan(tmp_path, files)

    assert result["aa"] == {"bb"}
    assert {name for names in result.values() for name in names} == expected


COPY = {
    "Cargo.toml": '[workspace]\nmembers = ["app"]\nexclude = ["copies"]\n'
    '[workspace.package]\nlicense = "MIT"\n'
    '[patch.crates-io]\ncopy = { path = "copies/copy" }\n',
    "app/Cargo.toml": '[package]\nname = "app"\nlicense.workspace = true\n'
    '[dependencies]\ncopy = { version = "1", features = ["used"] }\n',
    "copies/copy/Cargo.toml": '[package]\nname = "copy"\nlicense = "Apache-2.0"\n'
    '[features]\nused = ["dep:on"]\nother = ["dep:off"]\n[dependencies]\nbb = "1"\n'
    'on = { version = "1", optional = true }\noff = { version = "1", optional = true }\n',
    "Cargo.lock": locked("app", "copy", source="")
    + locked("copy", "bb", "on", source="")
    + locked("bb")
    + locked("on"),
}


def scan_copy(path: Path, **changes: tuple[str, str]) -> set[str]:
    """Scan a project with a copied crate and get the names of all dependencies."""
    names = {"root": "Cargo.toml", "app": "app/Cargo.toml", "copy": "copies/copy/Cargo.toml"}
    files = dict(COPY)
    for key, (old, new) in changes.items():
        assert old in files[names[key]]
        files[names[key]] = files[names[key]].replace(old, new, 1)
    return set(scan(path, files))


def test_only_used_features_of_copies_are_reported(tmp_path: Path, index: dict[str, Any]) -> None:
    assert scan_copy(tmp_path) == {"copy", "bb", "on"}


def test_copies_required_by_path(tmp_path: Path, index: dict[str, Any]) -> None:
    app = ('version = "1"', 'path = "../copies/copy"')

    assert scan_copy(tmp_path, app=app, root=("[patch.", "[ignored.")) == {"copy", "bb", "on"}


@pytest.mark.parametrize(
    "changes",
    [
        {"copy": ('"Apache-2.0"', '"MIT"')},
        {"copy": ('license = "Apache-2.0"\n', "")},
        {"root": ('license = "MIT"', "")},
        {"root": ('exclude = ["copies"]', "")},
        {"root": ('["app"]', '["app", "copies/*"]')},
        {"root": ('["app"]', '["app", "copies"]')},
        {"root": ("[patch.crates-io]", "[ignored]")},
        # Another crate with this name, which can be the one that is used
        {"app": ("[dependencies]", '[dependencies]\nz = { package = "copy", path = "../z" }')},
        {"app": ("[dependencies]", '[dependencies]\nz = { package = "copy", path = "/z" }')},
        {"copy": ("[features]", "[workspace]\n[features]")},
        {"app": ('features = ["used"]', 'features = ["used", "other"]')},
        {"app": ('copy = { version = "1", features = ["used"] }', "")},
    ],
)
def test_all_features_of_uncertain_copies_are_reported(
    tmp_path: Path, index: dict[str, Any], changes: dict[str, tuple[str, str]]
) -> None:
    if "app" in changes and not changes["app"][1]:  # The project does not use the copy
        (tmp_path / "Cargo.lock").write_text("")
        lock = COPY["Cargo.lock"].replace('dependencies = ["copy"]', "dependencies = []")
        files = {**COPY, "Cargo.lock": lock}
        files["app/Cargo.toml"] = files["app/Cargo.toml"].replace(*changes["app"])
        assert "off" in scan(tmp_path, files)
    else:
        assert "off" in scan_copy(tmp_path, **changes)


def test_configuration_can_replace_copies(tmp_path: Path, index: dict[str, Any]) -> None:
    (tmp_path / ".cargo").mkdir()
    (tmp_path / ".cargo" / "config.toml").write_text('paths = ["elsewhere"]\n')

    assert "off" in scan_copy(tmp_path)


def test_features_are_kept_in_the_database(
    tmp_path: Path, index: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    index["aa"] = [entry("aa", dep("on"), dep("off", optional=True)), entry("aa", version="2.0.0")]
    files = {
        "Cargo.toml": '[package]\nname = "x"\n[dependencies]\naa = "1"\n',
        "Cargo.lock": locked("x", "aa", source="")
        + locked("aa", "on", "off")
        + locked("on")
        + locked("off"),
    }
    first = scan(tmp_path, files, db_path=tmp_path / "cache.db")
    index.clear()  # Without the entry, all dependencies would be reported

    assert (
        first == scan(tmp_path, files, db_path=tmp_path / "cache.db") == {"aa": {"on"}, "on": set()}
    )
    assert "off" in scan(tmp_path, files)

    # Another crate with the same version is not accepted
    changed = files["Cargo.lock"].replace('checksum = "aa"', 'checksum = "other"')
    files["Cargo.lock"] = changed
    assert "off" in scan(tmp_path, files, db_path=tmp_path / "cache.db")


def test_private_crates_are_not_requested_or_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    requested: list[str] = []

    def get(url: str, **_: Any) -> requests.Response:
        requested.append(url)
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps(entry(url.rpartition("/")[2])).encode()
        return response

    class Cache:
        stored: dict[tuple[str, str], str] = {}  # noqa: RUF012

        def load_crates(self, keys: Any) -> dict[tuple[str, str], str]:
            assert set(keys) == {("public", "1.0.0")}
            return {}

        def store_crates(self, entries: dict[tuple[str, str], str]) -> None:
            self.stored.update(entries)

    monkeypatch.setattr(requests, "get", get)
    settings = RegistrySettings()
    server = object()
    monkeypatch.setattr(
        settings, "find_servers", lambda _, name: [None] if name == "public" else [server, None]
    )
    crates = CratesIndex(HttpClient(), settings)
    crates.cache = Cache()

    crates.prefetch({("public", "1.0.0"), ("private", "1.0.0"), ("../x", "1.0.0")}, lambda *_: None)

    assert [url.rpartition("/")[2] for url in requested] == ["public"]
    assert list(Cache.stored) == [("public", "1.0.0")]


def test_failed_requests_do_not_stop_the_scan(
    tmp_path: Path, index: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def get(url: str, **_: Any) -> requests.Response:
        raise requests.exceptions.SSLError(url)

    monkeypatch.setattr(requests, "get", get)
    monkeypatch.setattr("time.sleep", lambda _: None)
    files = {
        "Cargo.toml": '[package]\nname = "x"\n[dependencies]\naa = "1"\n',
        "Cargo.lock": locked("x", "aa", source="") + locked("aa", "bb") + locked("bb"),
    }

    assert scan(tmp_path, files) == {"aa": {"bb"}, "bb": set()}


def test_lock_files_are_followed_to_the_end_by_default(
    tmp_path: Path, index: dict[str, Any]
) -> None:
    names = [f"crate{number}" for number in range(6)]
    lock = locked("x", names[0], source="")
    for name, child in zip(names, [*names[1:], ""], strict=True):
        lock += locked(name, child) if child else locked(name)
    files = {
        "Cargo.toml": '[package]\nname = "x"\n[dependencies]\ncrate0 = "1"\n',
        "Cargo.lock": lock,
    }

    assert set(scan(tmp_path, files, max_depth=None)) == set(names)
    assert set(scan(tmp_path, files, max_depth=2)) == set(names[:2])


def test_chains_in_lock_files_are_limited(tmp_path: Path, index: dict[str, Any]) -> None:
    files = {
        "Cargo.toml": '[package]\nname = "x"\n[dependencies]\nc0 = "1"\n',
        "Cargo.lock": locked("x", "c0", source="")
        + "".join(locked(f"c{number}", f"c{number + 1}") for number in range(300))
        + locked("c300"),
    }

    assert len(scan(tmp_path, files, max_depth=None)) == MAX_LOCKED_DEPTH


def test_nested_crates_of_another_lock_file(tmp_path: Path, index: dict[str, Any]) -> None:
    """A crate that two projects use has nested dependencies that only one lock file contains."""
    index["aa"] = [entry("aa", dep("bb", optional=True))]
    index["bb"] = [entry("bb", dep("cc", req="^1"), dep("unused", optional=True))]
    files: dict[str, str] = {}
    for project, features in (("one", ""), ("two", ', features = ["bb"]')):
        files[f"{project}/Cargo.toml"] = (
            f'[package]\nname = "{project}"\n[dependencies]\naa = {{ version = "1"{features} }}\n'
        )
    files["one/Cargo.lock"] = locked("one", "aa", source="") + locked("aa")
    files["two/Cargo.lock"] = (
        locked("two", "aa", source="") + locked("aa", "bb") + locked("bb", "cc") + locked("cc")
    )

    # Nothing is downloaded, which the index of this test would not permit
    assert scan(tmp_path, files, max_depth=None) == {"aa": {"bb"}, "bb": {"cc"}, "cc": set()}
