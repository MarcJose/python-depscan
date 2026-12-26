# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Analysis of the dependency graph: circular dependencies and packages with several versions."""

from collections import deque
from collections.abc import Sequence
from typing import NamedTuple

from depscan.models.dependency import Dependency, ProjectType
from depscan.services.compliance_service import collect_packages, expand

Graph = dict[Dependency, list[Dependency]]


class Duplicate(NamedTuple):
    """Package that occurs in several versions"""

    name: str
    project_type: ProjectType
    versions: list[str]


def find_duplicates(dependencies: Sequence[Dependency]) -> list[Duplicate]:
    """
    Find packages that are needed in several versions

    Args:
        dependencies: Direct dependencies of the project

    Returns:
        Packages with their versions, sorted by name
    """
    versions: dict[tuple[str, str], set[str]] = {}
    for package in collect_packages(dependencies, include_dev=True):
        if package.version != "unknown":
            key = (package.name, package.project_type.value)
            versions.setdefault(key, set()).add(package.version)
    return [
        Duplicate(name, ProjectType(project_type), sorted(found))
        for (name, project_type), found in sorted(versions.items())
        if len(found) > 1
    ]


def find_cycles(dependencies: Sequence[Dependency]) -> list[list[Dependency]]:
    """
    Find circular dependencies

    Args:
        dependencies: Direct dependencies of the project

    Returns:
        A shortest cycle for each group of packages that depend on each other. The first package
        is repeated at the end
    """
    children = expand(dependencies)
    packages = collect_packages(dependencies, include_dev=True)
    cycles: list[list[Dependency]] = []
    for group in _find_groups(packages, children):
        start = next(package for package in packages if package in group)
        cycle = _find_cycle(start, group, children)
        if cycle:
            cycles.append(cycle)
    return cycles


def _find_groups(packages: list[Dependency], children: Graph) -> list[set[Dependency]]:
    """Find groups of packages that can all reach each other (algorithm of Kosaraju)"""
    order: list[Dependency] = []
    visited: set[Dependency] = set()
    for package in packages:
        stack = [(package, False)]
        while stack:
            current, is_done = stack.pop()
            if is_done:
                order.append(current)
            elif current not in visited:
                visited.add(current)
                stack.append((current, True))
                stack.extend((child, False) for child in children.get(current, []))

    parents: Graph = {}
    for package, nested in children.items():
        for child in nested:
            parents.setdefault(child, []).append(package)

    groups: list[set[Dependency]] = []
    assigned: set[Dependency] = set()
    for package in reversed(order):
        group: set[Dependency] = set()
        pending = [package]
        while pending:
            current = pending.pop()
            if current not in assigned:
                assigned.add(current)
                group.add(current)
                pending.extend(parents.get(current, []))
        if group:
            groups.append(group)
    return groups


def _find_cycle(
    start: Dependency, group: set[Dependency], children: Graph
) -> list[Dependency] | None:
    """Find a shortest way from a package back to itself, or None if there is none"""
    previous: dict[Dependency, Dependency] = {}
    pending = deque([start])
    while pending:
        current = pending.popleft()
        for child in children.get(current, []):
            if child == start:
                cycle = [start]
                while current != start:
                    cycle.append(current)
                    current = previous[current]
                return [start, *reversed(cycle)]
            if child in group and child not in previous:
                previous[child] = current
                pending.append(child)
    return None
