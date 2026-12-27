# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Service for checking licenses against a policy.

The check is conservative: everything that cannot be decided needs a review and is never reported
as allowed.
"""

import csv
from collections.abc import Collection, Sequence
from datetime import UTC, datetime
from enum import Enum
from fnmatch import fnmatch
from pathlib import Path
from typing import NamedTuple

from depscan.models.dependency import Dependency, License, LicenseSource, Scope
from depscan.services.license_decisions import Decision, Verdict, find_decision
from depscan.utils.spdx import (
    Category,
    Expression,
    base_id,
    find_category,
    guess_category,
    normalize_name,
    parse_expression,
)
from depscan.utils.spreadsheet import escape_cells
from depscan.utils.text import printable

# Only the license published for the version itself is certain. Texts can contain additional terms
# that the detection does not notice
UNRELIABLE_SOURCES = (
    LicenseSource.DETECTED,
    LicenseSource.OTHER_VERSION,
    LicenseSource.INFERRED,
)


class Result(Enum):
    """Result of a license check, ordered from best to worst"""

    ALLOWED = "allowed"
    # Somebody has decided that something must be done
    ACTION = "action"
    REVIEW = "review"
    DENIED = "denied"

    def __str__(self) -> str:
        return self.value


_RESULTS = {
    Verdict.ACCEPTED: Result.ALLOWED,
    Verdict.ACTION: Result.ACTION,
    Verdict.DENIED: Result.DENIED,
}


class Finding(NamedTuple):
    """Result for a package"""

    dependency: Dependency
    expression: str
    category: Category
    result: Result
    reason: str


class Evaluation(NamedTuple):
    """Result for a license or expression"""

    result: Result
    category: Category
    reason: str = ""

    def severity(self) -> tuple[int, int]:
        """Get a sort key from best to worst"""
        return list(Result).index(self.result), list(Category).index(self.category)


def _sort_key(package: Dependency) -> tuple[str, str, str]:
    """Get a key to sort packages"""
    return package.name, package.version, package.project_type.value


def expand(dependencies: Sequence[Dependency]) -> dict[Dependency, list[Dependency]]:
    """
    Get the direct dependencies of every package in a dependency tree

    Args:
        dependencies: Direct dependencies of the project

    Returns:
        Dependencies of each package that has any. In the tree, they are listed at only one place,
        which can be below a development dependency
    """
    expanded: dict[Dependency, list[Dependency]] = {}
    stack = list(dependencies)
    while stack:
        dependency = stack.pop()
        if dependency.dependencies:
            expanded[dependency] = dependency.dependencies
            stack.extend(dependency.dependencies)
    return expanded


def collect_packages(dependencies: Sequence[Dependency], include_dev: bool) -> list[Dependency]:
    """
    Collect every package of a dependency tree once

    Args:
        dependencies: Direct dependencies of the project
        include_dev: Whether to include packages that are only needed for development

    Returns:
        Packages sorted by name and version
    """
    expanded = expand(dependencies)
    packages: dict[Dependency, Dependency] = {}
    stack = list(dependencies)
    while stack:
        dependency = stack.pop()
        if dependency in packages or (dependency.scope is Scope.DEV and not include_dev):
            continue
        packages[dependency] = dependency
        stack.extend(expanded.get(dependency, []))
    return sorted(packages, key=_sort_key)


class ComplianceService:
    """Service for checking licenses against a policy"""

    def __init__(
        self,
        allowed: Sequence[str] = (),
        denied: Sequence[str] = (),
        decisions: Sequence[Decision] = (),
    ) -> None:
        """
        Initialize the compliance service

        Args:
            allowed: Allowed licenses; if given, all others are denied. Entries can contain
                wildcards. Without "-only" or "-or-later" they apply to both
            denied: Denied licenses, which take precedence
            decisions: Decisions about single packages, which take precedence over both lists
        """
        self.decisions = decisions
        self.allowed = [entry.lower() for entry in allowed]
        self.denied = [entry.lower() for entry in denied]

    def check(
        self, dependencies: Sequence[Dependency], incomplete: Collection[Dependency] = ()
    ) -> list[Finding]:
        """
        Check all packages that are not only needed for development

        Args:
            dependencies: Direct dependencies of the project
            incomplete: Packages whose own dependencies could not be determined

        Returns:
            Finding for each package
        """
        findings: list[Finding] = []
        for package in collect_packages(dependencies, False):
            finding = self._apply_decision(self._check_package(package))
            # The decision is only about the package itself
            if package in incomplete and finding.result in (Result.ALLOWED, Result.ACTION):
                reasons = [finding.reason, "its dependencies could not be determined"]
                finding = finding._replace(
                    result=Result.REVIEW, reason="; ".join(filter(None, reasons))
                )
            findings.append(finding)
        return findings

    def _apply_decision(self, finding: Finding) -> Finding:
        """Replace the result if somebody has decided about the package"""
        today = datetime.now(UTC).date()
        decision, note = find_decision(
            self.decisions, finding.dependency, finding.expression, today
        )
        if decision:
            result = _RESULTS[decision.verdict]
            return finding._replace(result=result, reason=printable(decision.describe()))
        if note and finding.result is not Result.ALLOWED:
            return finding._replace(reason=printable(f"{finding.reason}; {note}"))
        return finding

    def _check_package(self, package: Dependency) -> Finding:
        """Check the licenses of a package"""
        licenses = [lic for lic in package.licenses if lic.source is not LicenseSource.UNKNOWN]
        if not licenses or len(licenses) != len(package.licenses):
            return Finding(package, "", Category.UNKNOWN, Result.REVIEW, "no license found")

        names = [self._to_expression(lic) for lic in licenses]
        expressions = [parse_expression(name) for name in names]
        valid = [expression for expression in expressions if expression is not None]
        text = printable("; ".join(names))
        if len(valid) != len(expressions):
            unknown = [name for name, item in zip(names, expressions, strict=True) if item is None]
            reason = printable(f"unknown license: {', '.join(unknown)}")
            category = guess_category(" ".join(unknown))
            return Finding(package, text, category, Result.REVIEW, reason)

        results = [self._evaluate(expression) for expression in valid]
        result, category, reason = max(results, key=Evaluation.severity)
        if result is Result.DENIED and any(item.result is not Result.DENIED for item in results):
            # The registry does not state whether all of the licenses apply
            result, reason = Result.REVIEW, "unclear whether all licenses apply; " + reason

        sources = {lic.source for lic in licenses}
        unreliable = [source.value for source in UNRELIABLE_SOURCES if source in sources]
        if result is Result.ALLOWED and unreliable:
            result, reason = Result.REVIEW, f"license is not certain ({unreliable[0]})"
        return Finding(package, text, category, result, printable(reason))

    @staticmethod
    def _to_expression(lic: License) -> str:
        """Get the SPDX expression of a license"""
        return lic.spdx_id or normalize_name(lic.name)

    def _evaluate(self, expression: Expression) -> Evaluation:
        """Evaluate an expression: the best alternative of OR, the worst part of AND"""
        if not expression.operator:
            return self._evaluate_license(expression.license_id)
        results = [self._evaluate(operand) for operand in expression.operands]
        best_or_worst = min if expression.operator == "OR" else max
        return best_or_worst(results, key=Evaluation.severity)

    def _evaluate_license(self, license_id: str) -> Evaluation:
        """Evaluate a single license"""
        category = find_category(license_id)
        if self._matches(license_id, self.denied):
            return Evaluation(Result.DENIED, category, f"{license_id} is denied")
        if self._matches(license_id, self.allowed):
            return Evaluation(Result.ALLOWED, category)
        if category is Category.UNKNOWN:
            return Evaluation(Result.REVIEW, category, f"{license_id} is not a known license")
        if self.allowed:
            return Evaluation(
                Result.DENIED, category, f"{license_id} is not in the list of allowed licenses"
            )
        return Evaluation(Result.ALLOWED, category)

    @staticmethod
    def _matches(license_id: str, patterns: list[str]) -> bool:
        """Check whether a license matches one of the patterns"""
        identifier, _, exception = license_id.lower().partition(" with ")
        candidates = [identifier, base_id(identifier)]
        if exception:
            # "GPL-2.0" in a list of denied licenses also denies it with an exception
            candidates.append(license_id.lower())
        return any(fnmatch(name, pattern) for name in candidates for pattern in patterns)


def write_report(findings: Sequence[Finding], path: Path) -> None:
    """
    Write the result of a license check as CSV

    Args:
        findings: Findings to write
        path: Path of the file
    """
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        header = ["Name", "Version", "Project Type", "Licenses", "Category", "Result", "Reason"]
        writer.writerow(header)
        for finding in findings:
            row: list[str] = [
                finding.dependency.name,
                finding.dependency.version,
                finding.dependency.project_type.value,
                finding.expression,
                str(finding.category),
                str(finding.result),
                finding.reason,
            ]
            writer.writerow(escape_cells(row))
