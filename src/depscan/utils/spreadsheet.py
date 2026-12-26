# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Protection of CSV files that are opened in spreadsheet programs."""

import re
from collections.abc import Sequence

# Also after characters that a program may treat as delimiter
_FORMULA = re.compile(r"(^|[;,\t\r\n|])(\s*)(?=[=+\-@\t\r])")
_NPM_SCOPED_NAME = re.compile(r"@[\w.~-]+/[\w.~-]+", re.ASCII)


def escape_cells(cells: Sequence[str | None]) -> list[str]:
    """
    Mark values as text that a spreadsheet program would run as formula

    Args:
        cells: Values from foreign files

    Returns:
        Values, those that look like a formula start with a single quote
    """
    return [
        cell if _NPM_SCOPED_NAME.fullmatch(cell) else _FORMULA.sub(r"\1\2'", cell)
        for cell in (value or "" for value in cells)
    ]
