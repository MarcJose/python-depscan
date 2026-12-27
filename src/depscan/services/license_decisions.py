# SPDX-FileCopyrightText: 2026 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Decisions of people about the licenses of single packages.

A decision only applies to the license for which it was made. If a package changes its license, it
is reported again.
"""

from collections.abc import Sequence
from datetime import date
from enum import Enum
from fnmatch import fnmatchcase
from pathlib import Path
from typing import NamedTuple

from depscan.exceptions import ConfigurationError
from depscan.models.dependency import Dependency, ProjectType
from depscan.utils.data import Table, as_list, as_table, parse_toml, parse_yaml, read_text

_REQUIRED = frozenset({"package", "type", "license", "decision", "reason"})
_OPTIONAL = frozenset({"version", "by", "date", "valid_until"})


class Verdict(Enum):
    """Result of a review, ordered from best to worst"""

    ACCEPTED = "accepted"
    ACTION = "action"
    DENIED = "denied"

    def __str__(self) -> str:
        value: str = self.value
        return value


class Decision(NamedTuple):
    """Decision about the license of a package"""

    package: str
    project_type: ProjectType
    # As in the report, empty if no license was found
    license: str
    verdict: Verdict
    reason: str
    # Pattern
    version: str = "*"
    by: str = ""
    decided_on: str = ""
    # Last day on which the decision applies
    valid_until: date | None = None

    def is_for(self, package: Dependency) -> bool:
        """Check whether the decision is about a package, regardless of its license"""
        return (
            package.name == self.package
            and package.project_type is self.project_type
            and fnmatchcase(package.version, self.version)
        )

    def describe(self) -> str:
        """Get the reason and who decided"""
        author = f" by {self.by}" if self.by else ""
        day = f" on {self.decided_on}" if self.decided_on else ""
        prefix = "action required" if self.verdict is Verdict.ACTION else str(self.verdict)
        return f"{prefix}{author}{day}: {self.reason}"


def _get_strictness(decision: Decision) -> int:
    """Get a key that sorts the strictest decision last"""
    return list(Verdict).index(decision.verdict)


def find_decision(
    decisions: Sequence[Decision], package: Dependency, expression: str, today: date
) -> tuple[Decision | None, str]:
    """
    Find the decision that applies to a package

    Args:
        decisions: All decisions
        package: Package with a license
        expression: License as in the report
        today: Current date

    Returns:
        The strictest decision or None, and why others do not apply
    """
    applicable: list[Decision] = []
    note = ""
    for decision in decisions:
        if not decision.is_for(package):
            continue
        if decision.license != expression:
            note = f"the decision was made for the license '{decision.license}'"
        elif decision.valid_until and decision.valid_until < today:
            note = f"the decision expired on {decision.valid_until}"
        else:
            applicable.append(decision)
    if applicable:
        return max(applicable, key=_get_strictness), ""
    return None, note


def _to_text(value: object) -> str:
    """Convert a value, which can be a number or date in TOML files"""
    if isinstance(value, bool) or not isinstance(value, (str, int, float, date)):
        raise ValueError("expected text")
    return str(value).strip()


def _read_decision(entry: Table) -> Decision:
    """Convert an entry of the file"""
    unknown = entry.keys() - _REQUIRED - _OPTIONAL
    if unknown:
        raise ValueError(f"unknown setting: {', '.join(sorted(unknown))}")
    missing = _REQUIRED - entry.keys()
    if missing:
        raise ValueError(f"missing: {', '.join(sorted(missing))}")
    values = {key: _to_text(value) for key, value in entry.items()}
    empty = [key for key, value in values.items() if not value and key != "license"]
    if empty:
        raise ValueError(f"empty: {', '.join(sorted(empty))}")
    if not values["license"] and "version" not in values:
        # Nothing would show that a later version has another license
        raise ValueError("a package without license needs a version")

    types = {item.value: item for item in ProjectType}
    verdicts = {item.value: item for item in Verdict}
    for key, known in (("type", types.keys()), ("decision", verdicts.keys())):
        if values[key] not in known:
            raise ValueError(f"{key} must be one of {', '.join(known)}")
    until = values.get("valid_until")
    return Decision(
        package=values["package"],
        project_type=types[values["type"]],
        license=values["license"],
        verdict=verdicts[values["decision"]],
        reason=values["reason"],
        version=values.get("version", "*"),
        by=values.get("by", ""),
        decided_on=values.get("date", ""),
        valid_until=date.fromisoformat(until) if until else None,
    )


def load_decisions(path: Path) -> list[Decision]:
    """
    Load decisions from a file

    Args:
        path: Path to a YAML or TOML file

    Returns:
        Decisions

    Raises:
        ConfigurationError: If the file cannot be read or an entry is invalid
    """
    try:
        data = (parse_toml if path.suffix == ".toml" else parse_yaml)(read_text(path))
        if data.keys() != {"decisions"}:
            raise ValueError("expected only the list 'decisions'")
        entries = as_list(data["decisions"])
    except (OSError, ValueError) as e:
        raise ConfigurationError(f"Could not read {path}: {e}") from e

    result: list[Decision] = []
    for number, entry in enumerate(entries, start=1):
        try:
            result.append(_read_decision(as_table(entry)))
        except ValueError as e:
            raise ConfigurationError(f"{path}: decision {number}: {e}") from e
    return result
