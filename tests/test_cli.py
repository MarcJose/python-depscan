# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for the command line interface."""

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from depscan import main as cli


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Run the CLI on a project directory and return the exit code."""

    def run_cli(*args: str) -> int:
        project = tmp_path / "project"
        project.mkdir(exist_ok=True)
        argv = ["depscan", str(project), "--output-dir", str(tmp_path / "out"), *args]
        monkeypatch.setattr(sys, "argv", argv)
        return cli.main()

    return run_cli


def test_success(run: Any) -> None:
    assert run() == 0


def test_unreadable_project_file(run: Any, tmp_path: Path, capsys: Any) -> None:
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / "package.json").write_text("{broken")

    assert run() == 1
    assert "package.json" in capsys.readouterr().err


def test_missing_project(run: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sys, "argv", ["depscan", str(tmp_path / "missing"), "--output-dir", str(tmp_path / "o")]
    )

    assert cli.main() == 1


@pytest.mark.parametrize(
    "args",
    [
        ["--max-depth", "0"],
        ["--timeout", "0"],
        ["--rate-limit", "-1"],
        ["--max-queue-size", "0"],
        ["--log-level", "LOUD"],
    ],
)
def test_invalid_arguments(run: Any, args: list[str]) -> None:
    with pytest.raises(SystemExit) as error:
        run(*args)

    assert error.value.code == 2


def test_log_level(run: Any, tmp_path: Path) -> None:
    run("--log-level", "error")

    assert (tmp_path / "out" / "scan.log").read_text() == ""


def test_interrupted_scan_saves_partial_results(
    run: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make_scanner: Any
) -> None:
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / "package.json").write_text('{"dependencies": {"a": "1"}}')
    scanner = make_scanner({})

    def interrupt(*_: str) -> None:
        cli._interrupt(15, None)

    monkeypatch.setattr(scanner.clone_service, "clone_npm_package", interrupt)
    monkeypatch.setattr(cli, "DependencyScanner", lambda *_: scanner)

    assert run() == 130
    results = json.loads((tmp_path / "out" / "dependencies.json").read_text())
    assert [entry["name"] for entry in results] == ["a"]
    assert not (tmp_path / "out" / "cloned_deps").exists()


@pytest.mark.parametrize(
    "args, expected",
    [
        (["--allowed-licenses", "MIT"], 0),
        (["--allowed-licenses", "MIT", "--fail-on-license-issue"], 0),
        (["--allowed-licenses", "ISC, BSD-*"], 0),
        (["--allowed-licenses", "ISC, BSD-*", "--fail-on-license-issue"], 3),
        (["--denied-licenses", "MIT", "--fail-on-license-issue"], 3),
    ],
)
def test_license_policy(
    run: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    make_scanner: Any,
    args: list[str],
    expected: int,
) -> None:
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / "package.json").write_text('{"dependencies": {"a": "1"}}')
    scanner = make_scanner({}, max_depth=2)
    monkeypatch.setattr(cli, "DependencyScanner", lambda *_: scanner)

    assert run(*args) == expected
    assert (tmp_path / "out" / "license_check.csv").exists()


@pytest.mark.parametrize(
    "section, max_depth, expected",
    [("dependencies", 1, 3), ("dependencies", 3, 0), ("devDependencies", 1, 0)],
)
def test_license_check_fails_if_packages_are_missing(
    make_scanner: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    section: str,
    max_depth: int,
    expected: int,
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "package.json").write_text(f'{{"{section}": {{"a": "1.0.0"}}}}')
    scanner = make_scanner({"a": ["b"]}, max_depth=max_depth)
    monkeypatch.setattr(cli, "DependencyScanner", lambda *_: scanner)
    argv = ["depscan", str(project), "--output-dir", str(tmp_path / "out")]
    monkeypatch.setattr("sys.argv", [*argv, "--fail-on-license-issue"])

    assert cli.main() == expected
