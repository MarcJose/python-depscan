# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for paths that project files refer to."""

from pathlib import Path
from typing import Any

import pytest

from depscan.utils.paths import is_accessible, is_relative

NETWORK_PATHS = ["//server/share", "\\\\server\\share", "/etc", "C:\\x", "C:x", "\\x"]


@pytest.mark.parametrize("reference", NETWORK_PATHS)
def test_absolute_references(reference: str) -> None:
    assert not is_relative(reference)


@pytest.mark.parametrize("reference", ["", "a.txt", "../pom.xml", "..\\Directory.Build.props"])
def test_relative_references(reference: str) -> None:
    assert is_relative(reference)


def test_files_above_the_project(tmp_path: Path) -> None:
    project = tmp_path / "a" / "project"
    project.mkdir(parents=True)
    (tmp_path / "b").mkdir()
    referrer = project / "pom.xml"

    assert is_accessible(project / "x" / "pom.xml", referrer, project)
    assert is_accessible(tmp_path / "pom.xml", referrer, project)
    assert not is_accessible(tmp_path / "b" / "pom.xml", referrer, project)
    assert is_accessible(tmp_path / "b" / "pom.xml", referrer, None)


@pytest.mark.parametrize("reference", NETWORK_PATHS)
def test_network_shares_are_not_accessed(
    make_scanner: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reference: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "pom.xml").write_text(
        "<project><parent><groupId>g</groupId><artifactId>p</artifactId><version>1</version>"
        f"<relativePath>{reference}</relativePath></parent></project>"
    )
    (project / "Cargo.toml").write_text(f"[package]\nworkspace = '{reference}'\n")
    (project / "requirements.txt").write_text(f"-r '{reference}/a.txt'\n-c '{reference}/b.txt'\n")
    scanner = make_scanner({})
    monkeypatch.setattr(scanner.pom_service, "_fetch_raw", lambda *_: None)
    accessed: list[str] = []
    for name in ("is_file", "is_dir", "resolve"):
        original = getattr(Path, name)

        def record(path: Path, *args: Any, _original: Any = original, **options: Any) -> Any:
            accessed.append(str(path))
            return _original(path, *args, **options)

        monkeypatch.setattr(Path, name, record)

    scanner.scan_project(project)

    assert accessed
    assert not [path for path in accessed if reference in path]
