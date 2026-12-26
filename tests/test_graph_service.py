# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for circular dependencies and packages with several versions."""

import json
from pathlib import Path
from typing import Any

import pytest

from depscan import main as cli
from depscan.models.dependency import Dependency, ProjectType, Scope
from depscan.services.graph_service import find_cycles, find_duplicates


def dep(name: str, *nested: Dependency, version: str = "1") -> Dependency:
    return Dependency(name, version, ProjectType.NPM, dependencies=list(nested))


def cycles(*dependencies: Dependency) -> list[str]:
    return ["".join(package.name for package in cycle) for cycle in find_cycles(dependencies)]


def test_cycles() -> None:
    # Packages that occur again have no nested dependencies
    assert cycles(dep("a", dep("b", dep("c", dep("a"))))) == ["abca"]
    assert cycles(dep("a", dep("a"))) == ["aa"]
    assert cycles(dep("a", dep("b"), dep("c", dep("b")))) == []
    assert cycles(dep("x", dep("a", dep("b", dep("a")))), dep("c", dep("d", dep("c")))) == [
        "cdc",
        "aba",
    ]
    # The shortest way is reported
    assert cycles(dep("a", dep("b", dep("c", dep("a")), dep("a")))) == ["aba"]


def test_long_chains_do_not_exceed_the_recursion_limit() -> None:
    chain = dep("0")
    for index in range(1, 3000):
        chain = dep(str(index), chain)

    assert find_cycles([chain]) == []


def test_duplicates() -> None:
    tree = [dep("a", dep("b", version="2")), dep("b"), dep("c", dep("c", version="unknown"))]

    assert [(item.name, item.versions) for item in find_duplicates(tree)] == [("b", ["1", "2"])]


def run(
    monkeypatch: pytest.MonkeyPatch, scanner: Any, project: Path, output: Path, *args: str
) -> int:
    monkeypatch.setattr(cli, "DependencyScanner", lambda *_: scanner)
    argv = ["depscan", str(project), "--output-dir", str(output), *args]
    monkeypatch.setattr("sys.argv", argv)
    return cli.main()


@pytest.mark.parametrize(
    "graph, args, expected",
    [
        ({"a": ["b"], "b": ["a"]}, ["--fail-on-circular"], 5),
        ({"a": ["b"], "b": ["a"]}, [], 0),
        ({"a": ["b"]}, ["--fail-on-circular"], 0),
    ],
)
def test_command_line(
    make_scanner: Any,
    make_project: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    graph: dict[str, list[str]],
    args: list[str],
    expected: int,
) -> None:
    project = make_project("package.json", ["a"])

    code = run(monkeypatch, make_scanner(graph), project, tmp_path / "out", *args)

    assert code == expected
    has_cycle = "a@1.0.0 -> b@1.0.0 -> a@1.0.0" in capsys.readouterr().out
    assert has_cycle == ("b" in graph)


def test_included_scopes(
    make_scanner: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    sections = {
        "dependencies": {"a": "1.0.0"},
        "optionalDependencies": {"o": "1.0.0"},
        # The shared package must be expanded below "a"
        "devDependencies": {"b": "1.0.0", "d": "1.0.0"},
    }
    (project / "package.json").write_text(json.dumps(sections))
    downloads: list[str] = []
    scanner = make_scanner({"a": ["b"], "b": ["c"], "d": ["e"]}, downloads=downloads)
    scanner.config.include_scopes = {Scope.RUNTIME}

    assert run(monkeypatch, scanner, project, tmp_path / "out") == 0

    (a,) = json.loads((tmp_path / "out" / "dependencies.json").read_text())
    assert (a["name"], a["dependencies"][0]["name"]) == ("a", "b")
    assert a["dependencies"][0]["dependencies"][0]["name"] == "c"
    assert "d" not in downloads
    assert "3 packages were left out because of their scope" in capsys.readouterr().out


def test_invalid_scope(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("sys.argv", ["depscan", str(tmp_path), "--include-scopes", "runtime,x"])

    with pytest.raises(SystemExit):
        cli.main()
