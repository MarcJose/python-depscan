# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Exceptions raised by the dependency scanner."""


class DepscanError(Exception):
    """Base class for all errors of the dependency scanner"""


class ConfigurationError(DepscanError, ValueError):
    """A setting has an invalid value"""


class ParseError(DepscanError):
    """A project file cannot be read or has invalid content"""
