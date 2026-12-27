# SPDX-FileCopyrightText: 2026 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for decisions about the licenses of single packages."""

import csv
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest

from depscan import main as cli
from depscan.config_loader import load_arguments
from depscan.exceptions import ConfigurationError
from depscan.models.dependency import Dependency, License, LicenseSource, ProjectType
from depscan.services.compliance_service import ComplianceService, Finding
from depscan.services.license_decisions import load_decisions

TODAY = date.today()
ENTRY = {
    "package": "p",
    "type": "npm",
    "license": "Custom",
    "decision": "accepted",
    "reason": "checked",
}


def write(path: Path, *entries: dict[str, str]) -> Path:
    """Write a file with decisions."""
    lines = ["decisions:"]
    for entry in entries:
        lines += [f"  {'-' if not i else ' '} {k}: '{v}'" for i, (k, v) in enumerate(entry.items())]
    path.write_text("\n".join(lines) + "\n")
    return path


def check(tmp_path: Path, *entries: dict[str, str], licenses: Any = ("Custom",)) -> Finding:
    """Check a package with an unknown license."""
    decisions = load_decisions(write(tmp_path / "d.yml", *entries))
    package = Dependency("p", "1.2", ProjectType.NPM, licenses=[License(x) for x in licenses])
    return ComplianceService(["MIT"], ["GPL-*"], decisions).check([package])[0]


@pytest.mark.parametrize(
    "changes, expected",
    [
        ({}, "allowed"),
        ({"decision": "action"}, "action"),
        ({"decision": "denied"}, "denied"),
        ({"version": "1.*"}, "allowed"),
        ({"version": "2.*"}, "review"),
        ({"type": "cargo"}, "review"),
        ({"package": "P"}, "review"),
        ({"license": "Other"}, "review"),
        ({"valid_until": str(TODAY + timedelta(days=2))}, "allowed"),
        ({"valid_until": str(TODAY - timedelta(days=2))}, "review"),
    ],
)
def test_decisions(tmp_path: Path, changes: dict[str, str], expected: str) -> None:
    assert check(tmp_path, {**ENTRY, **changes}).result.value == expected


@pytest.mark.parametrize(
    "name, decision, expected",
    [
        ("GPL-3.0", "accepted", "allowed"),
        ("MIT", "action", "action"),
        ("MIT", "denied", "denied"),
    ],
)
def test_decisions_take_precedence(tmp_path: Path, name: str, decision: str, expected: str) -> None:
    entry = {**ENTRY, "license": name, "decision": decision}

    assert check(tmp_path, entry, licenses=[name]).result.value == expected


def test_reasons(tmp_path: Path) -> None:
    entry = {**ENTRY, "by": "Jane", "date": "2026-12-27"}

    assert check(tmp_path, entry).reason == "accepted by Jane on 2026-12-27: checked"
    assert "action required: checked" in check(tmp_path, {**ENTRY, "decision": "action"}).reason
    assert "made for the license 'Old'" in check(tmp_path, {**ENTRY, "license": "Old"}).reason
    assert "expired on 2020-01-01" in check(tmp_path, {**ENTRY, "valid_until": "2020-01-01"}).reason


def test_strictest_decision_applies(tmp_path: Path) -> None:
    entries = [{**ENTRY, "decision": name} for name in ("accepted", "denied", "action")]

    assert check(tmp_path, *entries).result.value == "denied"


def test_packages_without_license(tmp_path: Path) -> None:
    entry = {**ENTRY, "license": "", "version": "1.2"}

    assert check(tmp_path, entry, licenses=()).result.value == "allowed"
    assert check(tmp_path, entry).result.value == "review"


@pytest.mark.parametrize("decision", ["accepted", "action"])
def test_unknown_dependencies_still_need_a_review(tmp_path: Path, decision: str) -> None:
    decisions = load_decisions(write(tmp_path / "d.yml", {**ENTRY, "decision": decision}))
    unreliable = License("Custom", source=LicenseSource.INFERRED)
    package = Dependency("p", "1", ProjectType.NPM, licenses=[unreliable])

    (finding,) = ComplianceService(decisions=decisions).check([package], {package})

    assert finding.result.value == "review"
    assert "checked; its dependencies could not be determined" in finding.reason


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"decision": "ok"}, "decision must be one of accepted, action, denied"),
        ({"type": "pip"}, "type must be one of"),
        ({"reason": ""}, "empty: reason"),
        ({"license": ""}, "needs a version"),
        ({"valid_until": "soon"}, "decision 1"),
        ({"licence": "MIT"}, "unknown setting: licence"),
    ],
)
def test_invalid_entries(tmp_path: Path, changes: dict[str, str], message: str) -> None:
    with pytest.raises(ConfigurationError, match=message):
        load_decisions(write(tmp_path / "d.yml", {**ENTRY, **changes}))


@pytest.mark.parametrize(
    "content", ["", "other: []", "decisions: x", "decisions: [x]", "decisions: [{package: p}]", "["]
)
def test_invalid_files(tmp_path: Path, content: str) -> None:
    (tmp_path / "d.yml").write_text(content)

    with pytest.raises(ConfigurationError):
        load_decisions(tmp_path / "d.yml")
    with pytest.raises(ConfigurationError):
        load_decisions(tmp_path / "missing.yml")


def test_toml_with_dates(tmp_path: Path) -> None:
    path = tmp_path / "d.toml"
    path.write_text(
        '[[decisions]]\npackage = "p"\ntype = "npm"\nlicense = "X"\ndecision = "action"\n'
        'reason = "r"\ndate = 2026-12-27\nvalid_until = 2027-12-27\n'
    )

    (decision,) = load_decisions(path)

    assert (decision.decided_on, decision.valid_until) == ("2026-12-27", date(2027, 12, 27))


@pytest.mark.parametrize("decision, expected", [("accepted", 0), ("action", 3), ("denied", 3)])
def test_command_line(
    make_scanner: Any,
    make_project: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    decision: str,
    expected: int,
) -> None:
    scanner = make_scanner({})
    monkeypatch.setattr(cli, "DependencyScanner", lambda *_: scanner)
    project = make_project("package.json", ["a"])
    entry = {**ENTRY, "package": "a", "license": "MIT", "decision": decision}
    path = write(tmp_path / "d.yml", entry)
    argv = ["depscan", str(project), "--output-dir", str(tmp_path / "out")]
    monkeypatch.setattr(
        "sys.argv", [*argv, "--license-decisions", str(path), "--fail-on-license-issue"]
    )

    assert cli.main() == expected
    with open(tmp_path / "out" / "license_check.csv", encoding="utf-8", newline="") as f:
        (row,) = csv.DictReader(f)
    assert row["Reason"].endswith(": checked")


def test_invalid_file_on_command_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    argv = ["depscan", str(tmp_path), "--output-dir", str(tmp_path / "out")]
    monkeypatch.setattr("sys.argv", [*argv, "--license-decisions", str(tmp_path / "missing")])

    with pytest.raises(SystemExit) as error:
        cli.main()

    assert error.value.code == 2


@pytest.mark.parametrize("separator", [",", ", "])
@pytest.mark.parametrize(
    "decisions, expected", [(["denied", "accepted"], 3), (["accepted"] * 2, 0)]
)
def test_several_files(
    make_scanner: Any,
    make_project: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    separator: str,
    decisions: list[str],
    expected: int,
) -> None:
    scanner = make_scanner({})
    monkeypatch.setattr(cli, "DependencyScanner", lambda *_: scanner)
    project = make_project("package.json", ["a"])
    paths = [
        write(tmp_path / f"{i}.yml", {**ENTRY, "package": "a", "license": "MIT", "decision": name})
        for i, name in enumerate(decisions)
    ]
    argv = ["depscan", str(project), "--output-dir", str(tmp_path / "out")]
    files = separator.join(map(str, paths))
    monkeypatch.setattr(
        "sys.argv", [*argv, "--license-decisions", files, "--fail-on-license-issue"]
    )

    assert cli.main() == expected


def test_files_in_configuration(tmp_path: Path) -> None:
    path = tmp_path / "c.yml"
    path.write_text("license_decisions: [a.yml, b.yml]\n")

    assert load_arguments(path, True) == ["--license-decisions=a.yml,b.yml"]
    with pytest.raises(ConfigurationError, match="only permitted with --config"):
        load_arguments(path, False)
