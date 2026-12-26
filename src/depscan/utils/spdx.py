# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""SPDX license expressions and categories."""

import re
from enum import Enum
from typing import NamedTuple


class Category(Enum):
    """Kind of obligations a license imposes, ordered by strength"""

    PERMISSIVE = "permissive"
    WEAK_COPYLEFT = "weak copyleft"
    STRONG_COPYLEFT = "strong copyleft"
    NETWORK_COPYLEFT = "network copyleft"
    PROPRIETARY = "proprietary"
    UNKNOWN = "unknown"

    def __str__(self) -> str:
        return self.value


_CATEGORIES: dict[Category, str] = {
    Category.PERMISSIVE: (
        "0BSD Apache-1.1 Apache-2.0 Artistic-2.0 BlueOak-1.0.0 BSD-2-Clause BSD-3-Clause "
        "BSD-4-Clause BSL-1.0 bzip2-1.0.6 CC-BY-3.0 CC-BY-4.0 CC0-1.0 curl HPND ICU ISC Libpng "
        "MIT MIT-0 MS-PL NCSA NTP OpenSSL PostgreSQL PSF-2.0 Python-2.0 TCL Unicode-3.0 "
        "Unicode-DFS-2016 Unlicense UPL-1.0 W3C WTFPL X11 Zlib ZPL-2.1 CDLA-Permissive-2.0"
    ),
    Category.WEAK_COPYLEFT: (
        "CDDL-1.0 CDDL-1.1 CPL-1.0 EPL-1.0 EPL-2.0 LGPL-2.0 LGPL-2.1 LGPL-3.0 MPL-1.1 MPL-2.0 "
        "MS-RL OFL-1.1"
    ),
    Category.STRONG_COPYLEFT: "CC-BY-SA-4.0 EUPL-1.1 GPL-1.0 GPL-2.0 GPL-3.0",
    Category.NETWORK_COPYLEFT: "AGPL-1.0 AGPL-3.0 EUPL-1.2 OSL-3.0 SSPL-1.0",
    Category.PROPRIETARY: (
        "BUSL-1.1 CC-BY-NC-4.0 CC-BY-NC-SA-4.0 CC-BY-ND-4.0 Elastic-2.0 UNLICENSED"
    ),
}
_BY_ID = {
    identifier.lower(): (identifier, category)
    for category, identifiers in _CATEGORIES.items()
    for identifier in identifiers.split()
}

# Names used in POM files, compared without case, punctuation and the words "the" and "license"
_ALIASES = {
    "apache 2": "Apache-2.0",
    "apache 2 0": "Apache-2.0",
    "apache version 2": "Apache-2.0",
    "apache version 2 0": "Apache-2.0",
    "apache software version 2 0": "Apache-2.0",
    "apache software 2 0": "Apache-2.0",
    "asl 2 0": "Apache-2.0",
    "mit": "MIT",
    "expat": "MIT",
    "isc": "ISC",
    "bsd 2 clause": "BSD-2-Clause",
    "simplified bsd": "BSD-2-Clause",
    "bsd 3 clause": "BSD-3-Clause",
    "bsd 3 clause new": "BSD-3-Clause",
    "bsd 3": "BSD-3-Clause",
    "new bsd": "BSD-3-Clause",
    "revised bsd": "BSD-3-Clause",
    "modified bsd": "BSD-3-Clause",
    "epl 1 0": "EPL-1.0",
    "epl 2 0": "EPL-2.0",
    "eclipse public 1 0": "EPL-1.0",
    "eclipse public v 1 0": "EPL-1.0",
    "eclipse public v1 0": "EPL-1.0",
    "eclipse public 2 0": "EPL-2.0",
    "eclipse public v 2 0": "EPL-2.0",
    "eclipse public v2 0": "EPL-2.0",
    "eclipse distribution v 1 0": "BSD-3-Clause",
    "edl 1 0": "BSD-3-Clause",
    "mozilla public version 2 0": "MPL-2.0",
    "mozilla public 2 0": "MPL-2.0",
    "mpl 2 0": "MPL-2.0",
    "gnu lesser general public version 2 1": "LGPL-2.1",
    "gnu lesser general public v2 1": "LGPL-2.1",
    "gnu lesser general public version 3": "LGPL-3.0",
    "gnu general public version 2": "GPL-2.0",
    "gnu general public v2 gplv2": "GPL-2.0-only",
    "gnu general public v2 or later gplv2": "GPL-2.0-or-later",
    "gnu general public v3 gplv3": "GPL-3.0-only",
    "gnu general public v3 or later gplv3": "GPL-3.0-or-later",
    "gnu lesser general public v2 lgplv2": "LGPL-2.0-only",
    "gnu lesser general public v2 or later lgplv2": "LGPL-2.0-or-later",
    "gnu lesser general public v3 lgplv3": "LGPL-3.0-only",
    "gnu lesser general public v3 or later lgplv3": "LGPL-3.0-or-later",
    "gnu affero general public v3": "AGPL-3.0-only",
    "gnu affero general public v3 or later agplv3": "AGPL-3.0-or-later",
    "mozilla public 2 0 mpl 2 0": "MPL-2.0",
    "isc iscl": "ISC",
    "python software foundation": "PSF-2.0",
    "psf": "PSF-2.0",
    "unlicense unlicense": "Unlicense",
    "3 clause bsd": "BSD-3-Clause",
    "2 clause bsd": "BSD-2-Clause",
    "gnu general public version 3": "GPL-3.0",
    "gpl2 w cpe": "GPL-2.0 WITH Classpath-exception-2.0",
    "gnu general public version 2 with gnu classpath exception": (
        "GPL-2.0 WITH Classpath-exception-2.0"
    ),
    "cc0": "CC0-1.0",
}

_EXCEPTIONS = (
    "Autoconf-exception-3.0",
    "Bison-exception-2.2",
    "Classpath-exception-2.0",
    "Font-exception-2.0",
    "GCC-exception-2.0",
    "GCC-exception-3.1",
    "LLVM-exception",
    "OpenJDK-assembly-exception-1.0",
    "Universal-FOSS-exception-1.0",
)

_SUFFIX = re.compile(r"(-only|-or-later|\+)$", re.IGNORECASE)
_TOKEN = re.compile(r"\s*([()]|[^\s()]+)")


class Expression(NamedTuple):
    """License or combination of expressions"""

    operator: str  # "AND", "OR" or empty for a single license
    operands: tuple["Expression", ...] = ()
    license_id: str = ""


def base_id(license_id: str) -> str:
    """Remove "-only", "-or-later" or "+" from a license identifier"""
    return _SUFFIX.sub("", license_id)


def find_category(license_id: str) -> Category:
    """
    Get the category of a single license

    Args:
        license_id: SPDX identifier, optionally with exception

    Returns:
        Category, UNKNOWN if the license is not known
    """
    identifier, _, exception = license_id.partition(" WITH ")
    entry = _BY_ID.get(base_id(identifier).lower())
    if entry is None:
        return Category.UNKNOWN
    if exception and entry[1] is Category.STRONG_COPYLEFT:
        # Exceptions such as the Classpath exception permit linking
        return Category.WEAK_COPYLEFT
    return entry[1]


def is_known(name: str) -> bool:
    """Check whether all licenses of a name or expression are known"""

    def check(expression: Expression) -> bool:
        if expression.operator:
            return all(check(operand) for operand in expression.operands)
        return find_category(expression.license_id) is not Category.UNKNOWN

    expression = parse_expression(normalize_name(name))
    return expression is not None and check(expression)


def guess_category(name: str) -> Category:
    """
    Guess the category of a license that is not known, for example because its version is missing

    Args:
        name: Name of the license

    Returns:
        Category, UNKNOWN if the name does not mention a GNU license
    """
    name = name.lower()
    if "agpl" in name or "affero" in name:
        return Category.NETWORK_COPYLEFT
    if "lgpl" in name or "lesser general public" in name or "library general public" in name:
        return Category.WEAK_COPYLEFT
    if "gpl" in name or "general public" in name:
        return Category.STRONG_COPYLEFT
    return Category.UNKNOWN


def normalize_name(name: str) -> str:
    """
    Convert common license names to SPDX identifiers

    Args:
        name: Name of the license or SPDX expression

    Returns:
        SPDX expression, or the unchanged name if it is not known
    """
    words = re.sub(r"[^a-z0-9]+", " ", name.lower())
    words = " ".join(word for word in words.split() if word not in ("the", "license", "licence"))
    return _ALIASES.get(words, name.strip())


def parse_expression(text: str) -> Expression | None:
    """
    Parse an SPDX license expression

    Args:
        text: Expression such as "(MIT OR Apache-2.0) AND ISC"

    Returns:
        Parsed expression or None if it is not valid
    """
    tokens: list[str] = _TOKEN.findall(text)
    try:
        expression = _parse_operands(tokens, "OR")
    except (IndexError, RecursionError):
        return None
    return expression if not tokens else None


def _parse_operands(tokens: list[str], operator: str) -> Expression:
    """Parse operands joined by OR, or by AND, which binds stronger"""

    def parse() -> Expression:
        return _parse_operands(tokens, "AND") if operator == "OR" else _parse_license(tokens)

    operands = [parse()]
    while tokens and tokens[0].upper() == operator:
        tokens.pop(0)
        operands.append(parse())
    return operands[0] if len(operands) == 1 else Expression(operator, tuple(operands))


def _parse_license(tokens: list[str]) -> Expression:
    """Parse a license or an expression in parentheses, raising IndexError if it is invalid"""
    token = tokens.pop(0)
    if token == "(":
        expression = _parse_operands(tokens, "OR")
        if tokens.pop(0) != ")":
            raise IndexError
        return expression
    if token == ")" or token.upper() in ("AND", "OR", "WITH"):
        raise IndexError
    known = _BY_ID.get(token.lower())
    license_id = known[0] if known else token
    if tokens and tokens[0].upper() == "WITH":
        tokens.pop(0)
        license_id = f"{license_id} WITH {tokens.pop(0)}"
    return Expression("", license_id=license_id)


def to_valid_expression(name: str) -> str | None:
    """
    Convert a license name to an expression that conforms to the SPDX specification

    Args:
        name: Name of the license or SPDX expression

    Returns:
        Expression with identifiers in their official spelling, or None if it contains licenses or
        exceptions that are not known
    """
    expression = parse_expression(normalize_name(name))
    return _format_expression(expression) if expression else None


def _format_expression(expression: Expression) -> str | None:
    """Convert an expression to text, or None if a part of it is not known"""
    if not expression.operator:
        return _format_license(expression.license_id)
    parts: list[str] = []
    for operand in expression.operands:
        part = _format_expression(operand)
        if part is None:
            return None
        parts.append(f"({part})" if operand.operator else part)
    return f" {expression.operator} ".join(parts)


def _format_license(license_id: str) -> str | None:
    """Convert a license with optional exception to its official spelling"""
    identifier, _, exception = license_id.partition(" WITH ")
    base = base_id(identifier)
    entry = _BY_ID.get(base.lower())
    if entry is None or entry[0] == "UNLICENSED":  # Used by npm, not part of SPDX
        return None
    suffix = identifier[len(base) :].lower()
    if suffix.startswith("-") and "GPL-" not in entry[0]:
        return None
    result = entry[0] + suffix
    if not exception:
        return result
    official = {known.lower(): known for known in _EXCEPTIONS}.get(exception.lower())
    return f"{result} WITH {official}" if official else None
