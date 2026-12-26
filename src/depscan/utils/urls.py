# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Handling of URLs from project files."""

import re

# Up to the last "@" before the path, since passwords can contain "@". Only "git@host" is kept
_USER_INFO = re.compile(r"(?<=://)(?!git@[^/?#@\s]*(?:[/?#]|$))[^/?#\s]*@")
_PARAMETERS = re.compile(r"""\?[^\s?=&"']{1,100}=[^\s"'<>)]*""")
_QUERY = re.compile(r"\?[^#\s]*")


def strip_queries(text: str) -> str:
    """
    Remove the parameters of URLs from a message

    Servers can redirect to URLs with temporary access data, which errors then contain.

    Args:
        text: Message, in which URLs can be relative

    Returns:
        Message in which parameters are replaced by dots
    """
    return _PARAMETERS.sub("?...", text)


def strip_credentials(version: str) -> str:
    """
    Remove user names, passwords, tokens and queries from a URL used as version

    Versions end up in reports, logs and requests, so they must not contain secrets.

    Args:
        version: Version or URL

    Returns:
        Unchanged version, or URL without credentials
    """
    if "://" not in version:
        return version
    return _QUERY.sub("", _USER_INFO.sub("", version))
