# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Loads settings from a configuration file and converts them to command line arguments.

They are placed before the actual arguments, so that these take precedence and both are validated in
the same way.
"""

from collections.abc import Mapping
from pathlib import Path

from depscan.exceptions import ConfigurationError
from depscan.services.registry_settings import RegistrySettings, read_registries
from depscan.utils.data import Table, as_list, as_table, as_text, parse_toml, parse_yaml, read_text

FILE_NAMES = (".depscan.yml", ".depscan.yaml", "pyproject.toml")

FLAGS = frozenset(
    {
        "skip_dev",
        "optimize_db",
        "cache_only",
        "quiet",
        "follow_symlinks",
        "ignore_lock_files",
        "no_license_detection",
        "fail_on_license_issue",
        "license_texts",
        "fail_on_circular",
        "check_vulnerabilities",
        "allow_unchecked",
    }
)
LISTS = frozenset({"allowed_licenses", "denied_licenses", "include_scopes", "exclude"})
VALUES = frozenset(
    {
        "output_dir",
        "output_file",
        "max_depth",
        "format",
        "db_path",
        "cache_days",
        "log_level",
        "timeout",
        "rate_limit",
        "max_queue_size",
        "fail_on_vulnerability",
        "license_decisions",
    }
)
# These write files, read files outside of the project or send data. A file that was only found in
# the current directory can be part of a foreign project, so it must not change them
RESTRICTED = frozenset(
    {
        "output_dir",
        "output_file",
        "db_path",
        "optimize_db",
        "follow_symlinks",
        "check_vulnerabilities",
        "fail_on_vulnerability",
        "allow_unchecked",
        "license_decisions",
        "registries",
    }
)


def find_config(directory: Path) -> Path | None:
    """
    Find the configuration file in a directory

    Args:
        directory: Current directory. The scanned project must not be searched, because it could
            otherwise permit its own licenses

    Returns:
        Path to the file or None if there is none

    Raises:
        ConfigurationError: If a pyproject.toml is invalid
    """
    for name in FILE_NAMES:
        path = directory / name
        if path.is_file() and (name != "pyproject.toml" or _read(path)):
            return path
    return None


def _read(path: Path) -> Table:
    """Read the settings of a configuration file"""
    try:
        if path.suffix != ".toml":
            return parse_yaml(read_text(path))
        data = parse_toml(read_text(path))
        if path.name == "pyproject.toml":
            return as_table(as_table(data.get("tool")).get("depscan"))
        return data
    except (OSError, ValueError) as e:
        raise ConfigurationError(f"Could not read {path}: {e}") from e


def _to_flag(value: object) -> bool:
    """Convert a value to a boolean, which is text in YAML files"""
    values: dict[object, bool] = {True: True, False: False, "true": True, "false": False}
    result = values.get(value) if isinstance(value, (bool, str)) else None
    if result is None:
        raise ValueError("expected true or false")
    return result


def _to_value(value: object) -> str:
    """Convert a single value to text"""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError("expected a single value")
    return str(value)


def load_arguments(path: Path, is_explicit: bool) -> list[str]:
    """
    Convert a configuration file to command line arguments

    Args:
        path: Path to a YAML or TOML file
        is_explicit: Whether the user has named the file. Otherwise, some settings are not permitted

    Returns:
        Command line arguments

    Raises:
        ConfigurationError: If the file cannot be read or contains unknown or invalid settings
    """
    arguments: list[str] = []
    for key, value in _read(path).items():
        name = key.replace("-", "_")
        option = f"--{name.replace('_', '-')}"
        if name in RESTRICTED and not is_explicit:
            raise ConfigurationError(f"{path}: {key} is only permitted with --config")
        if name == "registries":
            continue  # See load_registries()
        try:
            if name in FLAGS:
                if _to_flag(value):
                    arguments.append(option)
                elif name != "no_license_detection":
                    arguments.append(f"--no-{option[2:]}")
            elif name in LISTS:
                entries = [as_text(item) for item in as_list(value)]
                if any("," in entry or not entry.strip() for entry in entries):
                    raise ValueError("entries must not be empty or contain commas")
                arguments.append(f"{option}={','.join(entries)}")
            elif name in VALUES:
                arguments.append(f"{option}={_to_value(value)}")
            else:
                raise ValueError("unknown setting")
        except ValueError as e:
            raise ConfigurationError(f"{path}: {key}: {e}") from e
    return arguments


def load_registries(path: Path, environment: Mapping[str, str]) -> RegistrySettings:
    """
    Load the private registries from a configuration file that the user has named

    Args:
        path: Path to a YAML or TOML file
        environment: Environment variables with tokens and passwords

    Returns:
        Settings

    Raises:
        ConfigurationError: If a setting is invalid
    """
    try:
        return read_registries(as_table(_read(path).get("registries")), environment)
    except ValueError as e:
        raise ConfigurationError(f"{path}: {e}") from e
