# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for Python projects and packages from PyPI."""

import json
import time
from pathlib import Path
from typing import Any

import pytest
import requests

from depscan.config import Config
from depscan.main import DependencyScanner
from depscan.models.dependency import Dependency
from depscan.services.pypi_service import PyPIService
from depscan.services.python_lock_files import PythonLock
from depscan.utils.logger import Logger
from depscan.utils.python_requirements import convert_specifier, select_requirements

PYPI = "https://pypi.org/pypi"


class FakePyPI:
    """Packages served instead of PyPI."""

    def __init__(self) -> None:
        self.pages: dict[str, str] = {}
        self.requested: list[str] = []

    def add(self, name: str, *versions: str, requires: Any = (), **info: Any) -> None:
        files = [{"yanked": False}]
        self.pages[f"{PYPI}/{name}/json"] = json.dumps({"releases": {v: files for v in versions}})
        for version in versions:
            data = {"license_expression": "MIT", "requires_dist": list(requires), **info}
            self.pages[f"{PYPI}/{name}/{version}/json"] = json.dumps({"info": data, "urls": []})

    def get(self, url: str, **_: Any) -> requests.Response:
        self.requested.append(url)
        response = requests.Response()
        response.status_code = 200 if url in self.pages else 404
        response._content = self.pages.get(url, "").encode()
        return response


@pytest.fixture
def pypi(monkeypatch: pytest.MonkeyPatch) -> FakePyPI:
    fake = FakePyPI()
    monkeypatch.setattr(requests, "get", fake.get)
    return fake


def scan(
    tmp_path: Path, files: dict[str, str], db: Path | None = None, **options: Any
) -> tuple[DependencyScanner, list[Dependency]]:
    for name, content in files.items():
        path = tmp_path / "project" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    config = Config(tmp_path / "out", db_path=db, **options)
    scanner = DependencyScanner(config, Logger("CRITICAL"))
    return scanner, scanner.scan_project(tmp_path / "project")


def summary(dependencies: list[Dependency]) -> list[tuple[str, str, str]]:
    return [(dep.name, dep.version, dep.scope.value) for dep in dependencies]


def test_transitive_dependencies_and_extras(pypi: FakePyPI, tmp_path: Path) -> None:
    pypi.add("a", "1.0", "1.5", "2.0", requires=["b>=1", 'c; extra == "fast"', 'd; extra == "x"'])
    pypi.add("b", "1.0")
    pypi.add("c", "3.0")

    _, dependencies = scan(tmp_path, {"requirements.txt": "a[fast]>=1,<2\n"})

    # "c" is listed next to "a", because other users of "a" do not need it
    assert summary(dependencies) == [("a", "1.5", "runtime"), ("c", "3.0", "runtime")]
    assert summary(dependencies[0].dependencies) == [("b", "1.0", "runtime")]
    assert dependencies[0].licenses[0].name == "MIT"


@pytest.mark.parametrize(
    "line, expected",
    [
        ("a==1.0 --hash=sha256:abc", ("a", "1.0")),
        ("a==1.0 \\\n    --hash=sha256:abc", ("a", "1.0")),
        ("A.B_c == 1.0  # comment", ("a-b-c", "1.0")),
        ("a==1.0; sys_platform == 'win32'", ("a", "1.0")),
        ("a @ https://user:pw@example.com/a.whl", ("a", "https://example.com/a.whl")),
        ("git+https://example.com/a.git@v1#egg=a", ("a", "git+https://example.com/a.git@v1#egg=a")),
        ("-e ./lib", ("./lib", "path:./lib")),
        ("a==${VERSION}", ("a==${VERSION}", "unknown")),
        ("-r https://example.com/r.txt", ("-r https://example.com/r.txt", "unknown")),
        ("-r /etc/passwd", ("-r /etc/passwd", "unknown")),
        ("missing", ("missing", "unknown")),
    ],
)
def test_requirement_lines(
    pypi: FakePyPI, tmp_path: Path, line: str, expected: tuple[str, str]
) -> None:
    pypi.add("a", "1.0")
    pypi.add("a-b-c", "1.0")
    content = f"# comment\n--index-url https://example.com\n-e .\n{line}\n"

    _, dependencies = scan(tmp_path, {"requirements.txt": content}, max_depth=1)

    assert [(dep.name, dep.version) for dep in dependencies] == [expected]


def test_pinned_versions_apply_to_transitive_dependencies(pypi: FakePyPI, tmp_path: Path) -> None:
    pypi.add("a", "1.0", requires=["b", "c"])
    pypi.add("b", "1.0", "2.0")
    pypi.add("c", "1.0", "2.0")
    files = {
        "requirements.txt": "-c constraints.txt\n-r base.txt\na==1.0\n",
        "base.txt": "b==1.0\n",
        "constraints.txt": "c==1.0\n",
    }

    _, dependencies = scan(tmp_path, files)

    assert summary(dependencies) == [("a", "1.0", "runtime"), ("b", "1.0", "runtime")]
    assert [dep.version for dep in dependencies[0].dependencies] == ["1.0", "1.0"]


PYPROJECT = """
[build-system]
requires = ["build"]
[project]
name = "own"
dependencies = ["run"]
[project.optional-dependencies]
extra = ["opt"]
test = ["dev1"]
all = ["own[extra]"]
[dependency-groups]
lint = ["dev2", {include-group = "other"}]
[tool.uv.sources]
opt = { git = "https://example.com/opt", tag = "v1" }
"""
POETRY = """
[tool.poetry.dependencies]
python = "^3.11"
run = "^1.0"
opt = { version = "*", optional = true }
[tool.poetry.group.test.dependencies]
dev1 = "*"
"""
SETUP_CFG = """
[options]
install_requires =
    run
setup_requires = build
[options.extras_require]
extra = opt
dev = dev1
"""
SETUP_PY = """
from setuptools import setup
import os
os.system("exit 1")
RUN = ["run"]
setup(install_requires=RUN, extras_require={"extra": ["opt"]}, tests_require="dev1",
      setup_requires=[x for x in ()])
"""
PIPFILE = """
[packages]
run = "*"
[dev-packages]
dev1 = { version = "==1.0" }
"""


@pytest.mark.parametrize(
    "name, content, expected",
    [
        (
            "pyproject.toml",
            PYPROJECT,
            {"build": "build", "run": "runtime", "opt": "optional", "dev1": "dev", "dev2": "dev"},
        ),
        ("pyproject.toml", POETRY, {"run": "runtime", "opt": "optional", "dev1": "dev"}),
        (
            "setup.cfg",
            SETUP_CFG,
            {"run": "runtime", "build": "build", "opt": "optional", "dev1": "dev"},
        ),
        (
            "setup.py",
            SETUP_PY,
            {
                "run": "runtime",
                "opt": "optional",
                "dev1": "dev",
                "setup.py: setup_requires": "runtime",
            },
        ),
        ("Pipfile", PIPFILE, {"run": "runtime", "dev1": "dev"}),
        ("requirements-dev.txt", "run\n", {"run": "dev"}),
        ("requirements/test.txt", "run\n", {"run": "dev"}),
    ],
)
def test_project_files(
    pypi: FakePyPI, tmp_path: Path, name: str, content: str, expected: dict[str, str]
) -> None:
    for package in ("run", "opt", "dev1", "dev2", "build"):
        pypi.add(package, "1.0")

    scanner, dependencies = scan(tmp_path, {name: content}, max_depth=1)

    assert {dep.name: dep.scope.value for dep in dependencies} == expected
    assert scanner.failed_files == []


UV_LOCK = """
[[package]]
name = "own"
source = { editable = "." }
dependencies = [{ name = "a", extra = ["fast"] }]
[[package]]
name = "a"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "b" }]
[package.optional-dependencies]
fast = [{ name = "c" }]
[[package]]
name = "b"
version = "1.0"
[[package]]
name = "c"
source = { git = "https://token@example.com/c?rev=1#abc" }
version = "1.0"
"""
POETRY_LOCK = """
[[package]]
name = "a"
version = "1.0"
[package.dependencies]
b = ">=1"
c = { version = "*", optional = true }
unused = { version = "*", optional = true }
[[package]]
name = "b"
version = "1.0"
[[package]]
name = "c"
version = "1.0"
"""
PDM_LOCK = """
[[package]]
name = "a"
version = "1.0"
dependencies = ["b>=1", "c; sys_platform == 'win32'"]
[[package]]
name = "b"
version = "1.0"
[[package]]
name = "c"
version = "1.0"
"""


@pytest.mark.parametrize(
    "name, content, last",
    [
        ("uv.lock", UV_LOCK, ("c", "git+https://example.com/c@abc", "runtime")),
        ("poetry.lock", POETRY_LOCK, ("c", "1.0", "optional")),
        ("pdm.lock", PDM_LOCK, ("c", "1.0", "runtime")),
    ],
)
def test_lock_files(
    pypi: FakePyPI, tmp_path: Path, name: str, content: str, last: tuple[str, str, str]
) -> None:
    for package in ("a", "b", "c"):
        pypi.add(package, "1.0", "2.0")
    files = {"pyproject.toml": '[project]\nname = "own"\ndependencies = ["a"]\n', name: content}

    _, dependencies = scan(tmp_path, files)

    assert summary(dependencies) == [("a", "1.0", "runtime")]
    assert summary(dependencies[0].dependencies) == [("b", "1.0", "runtime"), last]


def test_pipfile_lock(pypi: FakePyPI, tmp_path: Path) -> None:
    pypi.add("a", "1.0", "2.0", requires=["b"])
    pypi.add("b", "1.0", "2.0")
    lock = {"default": {"a": {"version": "==1.0"}, "b": {"version": "==1.0"}}}

    _, dependencies = scan(
        tmp_path, {"Pipfile": '[packages]\na = "*"\n', "Pipfile.lock": json.dumps(lock)}
    )

    assert summary(dependencies) == [("a", "1.0", "runtime")]
    assert summary(dependencies[0].dependencies) == [("b", "1.0", "runtime")]


def test_uv_workspace_members_use_the_shared_lock_file(pypi: FakePyPI, tmp_path: Path) -> None:
    pypi.add("a", "1.0", "2.0")
    files = {
        "uv.lock": UV_LOCK,
        "packages/own/pyproject.toml": '[project]\nname = "own"\ndependencies = ["a"]\n',
        "packages/other/pyproject.toml": '[project]\nname = "other"\ndependencies = ["a"]\n',
    }

    _, dependencies = scan(tmp_path, files, max_depth=1)

    assert sorted(dep.version for dep in dependencies) == ["1.0", "2.0"]


def test_cached_packages_need_no_requests(pypi: FakePyPI, tmp_path: Path) -> None:
    pypi.add("a", "1.0", requires=["b==1.0"])
    pypi.add("b", "1.0")
    files = {"requirements.txt": "a==1.0\n"}
    _, first = scan(tmp_path, files, db=tmp_path / "db", max_depth=2)
    pypi.requested.clear()

    _, second = scan(tmp_path, files, db=tmp_path / "db", max_depth=2)

    assert summary(second[0].dependencies) == summary(first[0].dependencies)
    assert not any("/b/" in url for url in pypi.requested)


def test_virtual_environments_are_skipped(pypi: FakePyPI, tmp_path: Path) -> None:
    files = {"env/pyvenv.cfg": "", "env/bin/python": "", "env/lib/requirements.txt": "a\n"}

    assert scan(tmp_path, files)[1] == []


@pytest.mark.parametrize("directory", ["", "hidden/"])
def test_marker_file_does_not_hide_a_project(
    pypi: FakePyPI, tmp_path: Path, directory: str
) -> None:
    files = {f"{directory}pyvenv.cfg": "", f"{directory}requirements.txt": "a\n"}

    assert len(scan(tmp_path, files)[1]) == 1


def test_files_outside_of_the_project_are_not_read(pypi: FakePyPI, tmp_path: Path) -> None:
    pypi.add("a", "1.0")
    (tmp_path / "secret.txt").write_text("secret\n")
    files = {
        "requirements.txt": "a\n",
        "sub/requirements.txt": "-r ../requirements.txt\n-r ../../secret.txt\n",
    }

    _, dependencies = scan(tmp_path, files, max_depth=1)

    assert [dep.name for dep in dependencies] == ["a", "-r ../../secret.txt", "a"]


@pytest.mark.parametrize(
    "info, expected",
    [
        ({"license_expression": "MIT OR ISC"}, ["MIT OR ISC"]),
        ({"license": "Apache 2.0"}, ["Apache-2.0"]),
        (
            {"license": "UNKNOWN", "classifiers": ["License :: OSI Approved :: MIT License"]},
            ["MIT"],
        ),
        (
            {"license": "GPL", "classifiers": ["License :: OSI Approved :: MIT License"]},
            ["MIT"],
        ),
        ({"license": "Custom"}, ["Custom"]),
        (
            {
                "classifiers": [
                    "License :: OSI Approved",
                    "License :: OSI Approved :: MIT License",
                    "License :: OSI Approved :: GNU General Public License v3 (GPLv3)",
                ]
            },
            ["MIT", "GPL-3.0-only"],
        ),
        ({"license": "x" * 200}, ["Unknown"]),
        ({}, ["Unknown"]),
    ],
)
def test_licenses(
    pypi: FakePyPI, tmp_path: Path, info: dict[str, Any], expected: list[str]
) -> None:
    pypi.add("a", "1.0", **{"license_expression": None, **info})

    _, dependencies = scan(tmp_path, {"requirements.txt": "a==1.0"}, max_depth=1)

    assert [lic.name for lic in dependencies[0].licenses] == expected


@pytest.mark.parametrize(
    "constraint, expected",
    [
        ("^1.2.3", ">=1.2.3,<2"),
        ("^0.2.3", ">=0.2.3,<0.3"),
        ("^0.0.3", ">=0.0.3,<0.0.4"),
        ("~1.2.3", ">=1.2.3,<1.3"),
        ("~1", ">=1,<2"),
        ("~=1.2", "~=1.2"),
        ("1.2.3", "==1.2.3"),
        ("*", ""),
        (">=1,!=1.5", ">=1,!=1.5"),
        ("^1.0 || ^2.0", ">=2.0,<3"),
    ],
)
def test_convert_specifier(constraint: str, expected: str) -> None:
    assert convert_specifier(constraint) == expected


@pytest.mark.parametrize(
    "marker, without_extra, with_extra",
    [
        ("sys_platform == 'win32'", True, False),
        ("python_version < '3'", False, False),
        ("python_version >= '3.12'", True, False),
        ("extra == 'x'", False, True),
        ("extra == 'y'", False, False),
        ("extra == 'x' and python_version < '3'", False, False),
        ("(extra == 'y' or extra == 'x') and os_name != 'nt'", False, True),
        ("platform_python_implementation not in 'a and b'", True, False),
    ],
)
def test_markers(marker: str, without_extra: bool, with_extra: bool) -> None:
    requirement = [f"a; {marker}"]

    assert bool(select_requirements(requirement, frozenset())) == without_extra
    assert bool(select_requirements(requirement, frozenset({"x"}))) == with_extra


@pytest.mark.parametrize("name", ["../a", "a/b", "a?b", ""])
def test_invalid_names_are_not_requested(pypi: FakePyPI, name: str) -> None:
    with pytest.raises(ValueError):
        PyPIService().resolve(name, "")
    assert pypi.requested == []


def test_yanked_and_prerelease_versions_are_ignored(pypi: FakePyPI) -> None:
    releases = {"1.0": [{}], "2.0": [{"yanked": True}], "3.0rc1": [{}], "invalid": [{}]}
    pypi.pages[f"{PYPI}/a/json"] = json.dumps({"releases": releases})

    assert PyPIService().resolve("a", "") == "1.0"


@pytest.mark.parametrize(
    "name, content",
    [
        ("build.gradle", "a" * 200000),
        ("build.gradle", "a.b (" * 40000),
        ("build.gradle", "/*" * 100000),
        ("requirements.txt", "a " * 50000),
        ("requirements.txt", "https://a#" + "&" * 200000),
    ],
)
def test_crafted_files_are_read_quickly(
    pypi: FakePyPI, tmp_path: Path, name: str, content: str
) -> None:
    start = time.monotonic()
    scan(tmp_path, {name: content}, max_depth=1)

    assert time.monotonic() - start < 5


INDEX_LOCK = """
version = 1
[[package]]
name = "a"
version = "1.0"
source = {{ registry = "{a}" }}
dependencies = [{{ name = "b" }}]
[[package]]
name = "b"
version = "1.0"
source = {{ registry = "{b}" }}
"""
OTHER = "https://pypi.example.com/simple"
PUBLIC = "https://pypi.org/simple"


@pytest.mark.parametrize(
    "files, expected",
    [
        ({"requirements.txt": "a"}, ["declared", "declared"]),
        ({"requirements.txt": f"--index-url {PUBLIC}\na"}, ["declared", "declared"]),
        ({"requirements.txt": f"--extra-index-url {OTHER}\na"}, ["inferred", "inferred"]),
        ({"requirements.txt": f"-i {OTHER}\na"}, ["inferred", "inferred"]),
        ({"requirements.txt": "--find-links ./wheels\na"}, ["inferred", "inferred"]),
        ({"requirements.txt": f"--pre -i {OTHER}\na"}, ["inferred", "inferred"]),
        ({"requirements.txt": f"-i {PUBLIC} --extra-index-url {OTHER}\na"}, ["inferred"] * 2),
        ({"requirements.txt": f"--extra-index {OTHER}\na"}, ["inferred", "inferred"]),
        ({"requirements.txt": f"--index-url='{PUBLIC}' --pre\na"}, ["declared", "declared"]),
        ({"requirements.txt": f"-i '{PUBLIC}\na"}, ["inferred", "inferred"]),
        (
            {
                "requirements.txt": "-c c1.txt\na",
                "c1.txt": "-c c2.txt",
                "c2.txt": f"-i {OTHER}",
            },
            ["inferred", "inferred"],
        ),
        ({"requirements.txt": "-c missing.txt\na"}, ["inferred", "inferred"]),
        ({"requirements.txt": f"--pypi-url {OTHER}\na"}, ["inferred", "inferred"]),
        ({"requirements.txt": f"--pypi={OTHER}\na"}, ["inferred", "inferred"]),
        ({"requirements.txt": f"--new-option {OTHER}\na"}, ["inferred", "inferred"]),
        ({"requirements.txt": "--no-binary :all: --pre\na"}, ["declared", "declared"]),
        # The host must match completely
        ({"requirements.txt": "-i https://pypi.org.example.com/x\na"}, ["inferred", "inferred"]),
        (
            {"requirements.txt": "-r base.txt\na", "base.txt": f"-i {OTHER}"},
            ["inferred", "inferred"],
        ),
        (
            {
                "pyproject.toml": "[project]\ndependencies = ['a']\n"
                f"[[tool.uv.index]]\nurl = '{OTHER}'"
            },
            ["inferred", "inferred"],
        ),
        (
            {
                "pyproject.toml": "[tool.poetry.dependencies]\na = '*'\n"
                f"[[tool.poetry.source]]\nname = 'x'\nurl = '{OTHER}'"
            },
            ["inferred", "inferred"],
        ),
        (
            {"Pipfile": f"[[source]]\nurl = '{OTHER}'\n[packages]\na = '*'"},
            ["inferred", "inferred"],
        ),
        # A lock file contains the index of each package
        (
            {
                "pyproject.toml": "[project]\ndependencies = ['a']\n"
                f"[[tool.uv.index]]\nurl = '{OTHER}'",
                "uv.lock": INDEX_LOCK.format(a=PUBLIC, b=OTHER),
            },
            ["declared", "inferred"],
        ),
        (
            {
                "pyproject.toml": "[project]\ndependencies = ['a']",
                "uv.lock": INDEX_LOCK.format(a=OTHER, b=PUBLIC),
            },
            ["inferred", "declared"],
        ),
    ],
)
def test_licenses_of_other_indexes_are_not_certain(
    pypi: FakePyPI, tmp_path: Path, files: dict[str, str], expected: list[str]
) -> None:
    pypi.add("a", "1.0", requires=["b"])
    pypi.add("b", "1.0")

    _, (a, *_) = scan(tmp_path, files)

    assert [dep.licenses[0].source.value for dep in (a, a.dependencies[0])] == expected


def test_uncertain_packages_are_marked_in_all_projects(pypi: FakePyPI, tmp_path: Path) -> None:
    pypi.add("a", "1.0", requires=["b"])
    pypi.add("b", "1.0")
    pypi.add("c", "1.0")
    files = {
        "one/requirements.txt": "a\nc",
        "two/requirements.txt": f"-i {OTHER}\na",
    }

    # The cache must not contain the mark, since it depends on the project
    _, dependencies = scan(tmp_path, files, db=tmp_path / "cache.db")
    sources = {
        dep.name: dep.licenses[0].source.value
        for dep in [*dependencies, *dependencies[0].dependencies]
    }
    assert sources == {"a": "inferred", "b": "inferred", "c": "declared"}

    (tmp_path / "project" / "two" / "requirements.txt").unlink()
    _, dependencies = scan(tmp_path, {}, db=tmp_path / "cache.db")
    assert dependencies[0].licenses[0].source.value == "declared"


@pytest.mark.parametrize("has_graph", [True, False])
def test_standard_lock_file(pypi: FakePyPI, tmp_path: Path, has_graph: bool) -> None:
    pypi.add("a", "1.0", "2.0", requires=["b"])
    pypi.add("b", "1.0", "2.0")
    graph = "dependencies = [{ name = 'b' }]" if has_graph else ""
    files = {
        "pyproject.toml": "[project]\ndependencies = ['a', 'g', 'd', 'u']",
        "pylock.toml": f"""
            lock-version = "1.0"
            [[packages]]
            name = "a"
            version = "1.0"
            index = "{PUBLIC}"
            {graph}
            [[packages]]
            name = "b"
            version = "1.0"
            index = "{OTHER}"
            [[packages]]
            name = "g"
            vcs = {{ type = "git", url = "https://u:p@example.com/g", commit-id = "1" }}
            [[packages]]
            name = "d"
            directory = {{ path = "../d" }}
            [[packages]]
            name = "u"
            archive = {{ url = "https://example.com/u.zip" }}
        """,
    }

    _, dependencies = scan(tmp_path, files)

    assert [(dep.name, dep.version) for dep in dependencies] == [
        ("a", "1.0"),
        ("g", "git+https://example.com/g@1"),
        ("d", "path:../d"),
        ("u", "https://example.com/u.zip"),
    ]
    (b,) = dependencies[0].dependencies
    assert (b.version, b.licenses[0].source.value) == ("1.0", "inferred")


@pytest.mark.parametrize(
    "origin, expected",
    [
        (f'index = "{PUBLIC}"', "declared"),
        (f'index = "{OTHER}"', "inferred"),
        ('wheels = [{ url = "https://files.pythonhosted.org/a.whl" }]', "declared"),
        ('wheels = [{ url = "https://example.com/a.whl" }]', "inferred"),
        ('sdist = { path = "a.tar.gz" }', "inferred"),
        (f'index = "{PUBLIC}"\nwheels = [{{ url = "https://example.com/a" }}]', "inferred"),
    ],
)
def test_origin_in_standard_lock_file(
    pypi: FakePyPI, tmp_path: Path, origin: str, expected: str
) -> None:
    pypi.add("a", "1.0")
    files = {
        "pyproject.toml": "[project]\ndependencies = ['a']",
        "pylock.toml": f"[[packages]]\nname = 'a'\nversion = '1.0'\n{origin}",
    }

    _, (a,) = scan(tmp_path, files)

    assert a.licenses[0].source.value == expected


def test_origin_of_packages_missing_in_lock_file() -> None:
    entry = {"name": "a", "version": "1.0"}
    public = {**entry, "source": {"registry": PUBLIC}}

    assert PythonLock({"package": [public]}).is_public("a", "1.0") is True
    assert PythonLock({"package": [public]}).is_public("a", "2.0") is None
    assert PythonLock({"package": [public]}).is_public("b", "1.0") is None
    # An entry without origin is not hidden by another one
    assert PythonLock({"package": [public, entry]}).is_public("a", "1.0") is None
