# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for the detection of licenses in texts."""

import pytest

from depscan.utils.license_text import detect_licenses


@pytest.mark.parametrize(
    "text, expected",
    [
        ("GNU General Public License\n====\n\n_Version 3, 29 June 2007_\n", "GPL-3.0"),
        ("### GNU LESSER GENERAL PUBLIC LICENSE\n\n**Version 2.1, February 1999**", "LGPL-2.1"),
        ("Apache License\n====\n\n_Version 2.0, January 2004_\n", "Apache-2.0"),
        ("Mozilla Public License\n====\n\n## Version 2.0\n", "MPL-2.0"),
    ],
)
def test_licenses_in_markdown(text: str, expected: str) -> None:
    assert detect_licenses(text) == [expected]
