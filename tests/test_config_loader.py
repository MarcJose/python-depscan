# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for configuration files."""

import json
import sys
from pathlib import Path
from typing import Any

import pytest

import depscan.main as cli
from depscan.config_loader import FLAGS, LISTS, RESTRICTED, VALUES, find_config, load_arguments
from depscan.exceptions import ConfigurationError
from depscan.utils.logger import Logger


def write(path: Path, content: str) -> Path:
    """Write a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path


def test_yaml(tmp_path: Path) -> None:
    path = write(
        tmp_path / ".depscan.yml",
        "max_depth: 5\nskip-dev: true\nlicense_texts: false\nallowed_licenses: [MIT, BSD-*]\n",
    )

    assert load_arguments(path, False) == [
        "--max-depth=5",
        "--skip-dev",
        "--no-license-texts",
        "--allowed-licenses=MIT,BSD-*",
    ]


def test_toml(tmp_path: Path) -> None:
    path = write(tmp_path / "pyproject.toml", "[tool.depscan]\nmax_depth = 5\nskip_dev = true\n")

    assert load_arguments(path, False) == ["--max-depth=5", "--skip-dev"]


def test_all_settings_exist(tmp_path: Path) -> None:
    parser = cli._create_parser()
    actions = parser._option_string_actions

    for name in FLAGS | LISTS | VALUES:
        assert f"--{name.replace('_', '-')}" in actions
    for name in FLAGS - {"no_license_detection"}:
        assert f"--no-{name.replace('_', '-')}" in actions


@pytest.mark.parametrize(
    "content",
    [
        "allowed_license: [MIT]",
        "skip_dev: maybe",
        "skip_dev: [true]",
        "allowed_licenses: MIT",
        "allowed_licenses: ['MIT,GPL-3.0']",
        "allowed_licenses: ['']",
        "max_depth: [1]",
        "- a",
        "a: [",
    ],
)
def test_invalid_settings(tmp_path: Path, content: str) -> None:
    with pytest.raises(ConfigurationError, match=r"depscan\.yml"):
        load_arguments(write(tmp_path / ".depscan.yml", content), True)


@pytest.mark.parametrize("name", sorted(RESTRICTED - LISTS - {"registries"}))
def test_restricted_settings(tmp_path: Path, name: str) -> None:
    value = "true" if name in FLAGS else "low"
    path = write(tmp_path / ".depscan.yml", f"{name}: {value}")

    assert load_arguments(path, True)
    with pytest.raises(ConfigurationError, match="only permitted with --config"):
        load_arguments(path, False)


def test_find_config(tmp_path: Path) -> None:
    assert find_config(tmp_path) is None
    pyproject = write(tmp_path / "pyproject.toml", "[project]\n")
    assert find_config(tmp_path) is None
    write(pyproject, "[tool.depscan]\nskip_dev = true\n")
    assert find_config(tmp_path) == pyproject
    path = write(tmp_path / ".depscan.yml", "")
    assert find_config(tmp_path) == path


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make_scanner: Any) -> Any:
    """Return a function that runs the tool in another directory than the project."""
    write(tmp_path / "project" / "package.json", json.dumps({"dependencies": {"a": "1.0.0"}}))
    (tmp_path / "cwd").mkdir()
    monkeypatch.chdir(tmp_path / "cwd")
    scanner = make_scanner({})

    def create(config: Any, _: Any) -> Any:
        scanner.config = config
        return scanner

    monkeypatch.setattr(cli, "DependencyScanner", create)

    def run_cli(*args: str) -> int:
        argv = ["depscan", str(tmp_path / "project"), "--output-dir", str(tmp_path / "out"), *args]
        monkeypatch.setattr(sys, "argv", argv)
        return cli.main()

    return run_cli


POLICY = "denied_licenses: [MIT]\nfail_on_license_issue: true\n"


@pytest.mark.parametrize(
    "args, expected",
    [([], 3), (["--no-fail-on-license-issue"], 0), (["--denied-licenses", "ISC"], 0)],
)
def test_command_line_takes_precedence(
    run: Any, tmp_path: Path, args: list[str], expected: int
) -> None:
    write(tmp_path / "cwd" / ".depscan.yml", POLICY)

    assert run(*args) == expected


@pytest.mark.parametrize(
    "gate", ["--fail-on-license-issue", "--fail-on-circular", "--fail-on-vulnerability"]
)
def test_checks_cannot_be_disabled_by_a_found_file(
    run: Any, tmp_path: Path, capsys: Any, gate: str
) -> None:
    path = write(tmp_path / "cwd" / ".depscan.yml", "exclude: ['*']")

    run(gate)

    output = capsys.readouterr().out
    assert "Not using" in output
    assert "Found 1 dependencies" in output
    run(gate, "--config", str(path))
    assert "Found 0 dependencies" in capsys.readouterr().out


def test_messages_contain_no_control_characters(run: Any, tmp_path: Path, capsys: Any) -> None:
    write(tmp_path / "cwd" / ".depscan.yml", '"\\e[31mx": 1')

    with pytest.raises(SystemExit):
        run()

    assert "\x1b" not in capsys.readouterr().err


def test_excluded_files_make_the_report_incomplete(run: Any, tmp_path: Path) -> None:
    write(tmp_path / "project" / "lib" / "package.json", "{}")

    def get_completeness(*args: str) -> list[str]:
        run("--format", "cyclonedx", *args)
        data = json.loads((tmp_path / "out" / "dependencies.cdx.json").read_text())
        return [item["aggregate"] for item in data["compositions"]]

    assert get_completeness("--exclude", "lib") != get_completeness()


def test_configuration_of_the_project_is_not_used(run: Any, tmp_path: Path, capsys: Any) -> None:
    write(tmp_path / "project" / ".depscan.yml", "exclude: ['*']")

    assert run() == 0
    assert "Found 1 dependencies" in capsys.readouterr().out


def test_explicit_configuration(run: Any, tmp_path: Path, capsys: Any) -> None:
    write(tmp_path / "cwd" / ".depscan.yml", "unknown: 1")
    path = write(tmp_path / "other.toml", 'denied_licenses = ["MIT"]\nfail_on_license_issue = true')

    assert run("--config", str(path)) == 3
    assert f"Using the settings from {path}" in capsys.readouterr().out


@pytest.mark.parametrize("content", ["unknown: 1", "max_depth: x", "max_depth: 0", "format: x"])
def test_errors_end_the_program(run: Any, tmp_path: Path, content: str) -> None:
    write(tmp_path / "cwd" / ".depscan.yml", content)

    with pytest.raises(SystemExit) as error:
        run()

    assert error.value.code == 2


@pytest.mark.parametrize(
    "pattern, expected",
    [
        ("examples", ["a", "c"]),
        ("examples/", ["a", "c"]),
        ("lib/examples", ["a", "b", "c"]),
        ("lib/*", ["a", "b"]),
        ("package.json", []),
        ("Examples", ["a", "b", "c", "d"]),
    ],
)
def test_exclude(run: Any, tmp_path: Path, capsys: Any, pattern: str, expected: list[str]) -> None:
    for directory, name in (("examples", "b"), ("lib", "c"), ("lib/examples", "d")):
        content = json.dumps({"dependencies": {name: "1.0.0"}})
        write(tmp_path / "project" / directory / "package.json", content)

    run("--exclude", pattern)

    output = capsys.readouterr().out
    assert f"Found {len(expected)} dependencies" in output
    # The user has to know that the result is not complete
    assert ("Not searched because of --exclude" in output) == (len(expected) < 4)


def test_results_are_replaced_without_dependencies(run: Any, tmp_path: Path) -> None:
    result = write(tmp_path / "out" / "dependencies.json", "old")

    run("--exclude", "*")

    assert json.loads(result.read_text()) == []


def test_quiet(tmp_path: Path, capfd: Any) -> None:
    logger = Logger("INFO", log_file=tmp_path / "scan.log", is_quiet=True)

    logger.warning("message")

    output = capfd.readouterr()
    assert output.out + output.err == ""
    assert "message" in (tmp_path / "scan.log").read_text()
