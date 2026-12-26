# SPDX-FileCopyrightText: 2026 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for the metadata of the package."""

import tomllib
from pathlib import Path

from depscan import __version__


def test_versions_match() -> None:
    project = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text())

    assert project["project"]["version"] == __version__
