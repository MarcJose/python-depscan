# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Typed access to parsed JSON, TOML and YAML data.

The parsers return untyped data. These functions check the type of a value when it is used, so
that malformed files lead to a ValueError instead of failures elsewhere.
"""

import json
import tomllib
from pathlib import Path
from typing import cast

import yaml

Table = dict[str, object]

MAX_FILE_SIZE = 20 * 1024 * 1024


def read_text(path: Path, max_size: int = MAX_FILE_SIZE) -> str:
    """
    Read a text file of limited size

    Args:
        path: Path to the file
        max_size: Maximum size in bytes

    Returns:
        Content of the file

    Raises:
        ValueError: If the file is too large or not encoded as UTF-8
        OSError: If the file cannot be read
    """
    if path.stat().st_size > max_size:
        raise ValueError(f"file is larger than {max_size // 1024 // 1024} MiB")
    return path.read_text(encoding="utf-8")


def parse_json(content: str) -> Table:
    """Parse a JSON document that consists of an object"""
    try:
        return as_table(cast(object, json.loads(content)))
    except RecursionError as e:
        raise ValueError("nested too deeply") from e


def parse_json_list(content: str) -> list[object]:
    """Parse a JSON document that consists of a list"""
    try:
        return as_list(cast(object, json.loads(content)))
    except RecursionError as e:
        raise ValueError("nested too deeply") from e


def parse_toml(content: str) -> Table:
    """Parse a TOML document"""
    try:
        return as_table(cast(object, tomllib.loads(content)))
    except RecursionError as e:
        raise ValueError("nested too deeply") from e


def parse_yaml(content: str) -> Table:
    """
    Parse the last document of a YAML file

    pnpm writes a separate document about itself before that of the project. The base loader returns
    all values as text and supports neither tags, which could create objects, nor merge keys, which
    could exhaust the memory.
    """
    loader = getattr(yaml, "CBaseLoader", yaml.BaseLoader)  # type: ignore[misc]
    result: object = None
    try:
        for document in yaml.load_all(content, Loader=loader):  # type: ignore[misc]
            result = cast(object, document)
    except (yaml.YAMLError, RecursionError) as e:
        raise ValueError(f"invalid YAML: {e}") from e
    return as_table(result)


def as_table(value: object) -> Table:
    """Return a value as table, treating a missing value as empty"""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"expected a table, found {type(value).__name__}")
    return cast(Table, value)


def as_list(value: object) -> list[object]:
    """Return a value as list, treating a missing value as empty"""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"expected a list, found {type(value).__name__}")
    return cast(list[object], value)


def as_text(value: object, default: str = "") -> str:
    """Return a value as string, treating a missing value as the default"""
    if value is None:
        return default
    if not isinstance(value, str):
        raise ValueError(f"expected a string, found {type(value).__name__}")
    return value
