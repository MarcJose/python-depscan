# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Output of text from foreign files."""


def printable(text: str) -> str:
    """
    Replace control characters, which could manipulate a terminal or forge log entries

    Args:
        text: Text to print

    Returns:
        Text in a single line
    """
    return "".join(char if char.isprintable() else " " for char in text)
