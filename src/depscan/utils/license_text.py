# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Detection of licenses from the content of license files."""

import re

# SPDX identifier, phrases that must occur, phrases that must not occur
_RULES: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [
    ("Apache-2.0", ("apache license version 2.0, january 2004",), ()),
    (
        "MIT",
        (
            "permission is hereby granted, free of charge, to any person obtaining a copy",
            "the above copyright notice and this permission notice shall be included",
        ),
        (),
    ),
    (
        "ISC",
        (
            "permission to use, copy, modify, and/or distribute this software for any purpose "
            "with or without fee is hereby granted, provided that the above copyright notice",
        ),
        (),
    ),
    (
        "ISC",
        (
            "permission to use, copy, modify, and distribute this software for any purpose "
            "with or without fee is hereby granted, provided that the above copyright notice",
        ),
        (),
    ),
    (
        "0BSD",
        (
            "permission to use, copy, modify, and/or distribute this software for any purpose "
            "with or without fee is hereby granted.",
        ),
        (),
    ),
    (
        "BSD-4-Clause",
        (
            "redistribution and use in source and binary forms",
            "all advertising materials mentioning features",
        ),
        (),
    ),
    (
        "BSD-3-Clause",
        (
            "redistribution and use in source and binary forms",
            "endorse or promote products derived from",
        ),
        ("all advertising materials mentioning features",),
    ),
    (
        "BSD-2-Clause",
        (
            "redistribution and use in source and binary forms",
            "redistributions in binary form must reproduce",
        ),
        ("endorse or promote products", "all advertising materials mentioning features"),
    ),
    ("Unlicense", ("this is free and unencumbered software released into the public domain",), ()),
    ("CC0-1.0", ("cc0 1.0 universal",), ()),
    ("BSL-1.0", ("boost software license - version 1.0",), ()),
    (
        "Zlib",
        (
            "this software is provided 'as-is', without any express or implied warranty",
            "altered source versions must be plainly marked as such",
        ),
        (),
    ),
    ("MPL-2.0", ("mozilla public license version 2.0",), ()),
    ("EPL-1.0", ("eclipse public license - v 1.0",), ()),
    ("EPL-2.0", ("eclipse public license - v 2.0",), ()),
]

# The GNU licenses mention each other, so only the title counts
_GNU_TITLE = re.compile(
    r"gnu (affero |lesser |library )?general public license,? version (\d(?:\.\d)?)"
)
_GNU_PREFIXES = {"": "GPL", "affero ": "AGPL", "lesser ": "LGPL", "library ": "LGPL"}
_TITLE_LENGTH = 400


def detect_licenses(text: str) -> list[str]:
    """
    Detect the licenses contained in a text

    Args:
        text: Content of a license file

    Returns:
        SPDX identifiers, empty if no license was recognized
    """
    # Also without the headings and emphasis of Markdown
    normalized = (
        re.sub(r"[\s*#>=_]+", " ", text).replace("\N{RIGHT SINGLE QUOTATION MARK}", "'").lower()
    )

    title = _GNU_TITLE.search(normalized[:_TITLE_LENGTH])
    if title:
        kind: str = title.group(1) or ""
        version: str = title.group(2)
        return [f"{_GNU_PREFIXES[kind]}-{version if '.' in version else version + '.0'}"]

    found: list[str] = []
    for identifier, required, excluded in _RULES:
        if (
            identifier not in found
            and all(phrase in normalized for phrase in required)
            and not any(phrase in normalized for phrase in excluded)
        ):
            found.append(identifier)
    return found
