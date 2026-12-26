# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Dependency graph for reports in which every package occurs once."""

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import NamedTuple
from urllib.parse import quote

from depscan.models.dependency import (
    Dependency,
    License,
    LicenseSource,
    ProjectType,
    Scope,
    Vulnerability,
)
from depscan.services.compliance_service import collect_packages
from depscan.utils.text import printable

TOOL_NAME = "depscan"
OSV_WEBSITE = "https://osv.dev/vulnerability/"

PURL_TYPES = {
    ProjectType.NPM: "npm",
    ProjectType.CARGO: "cargo",
    ProjectType.MAVEN: "maven",
    ProjectType.GRADLE: "maven",
    ProjectType.PYTHON: "pypi",
    ProjectType.NUGET: "nuget",
    ProjectType.COMPOSER: "composer",
}
WEB_URL = re.compile(r"(git\+)?https?://[^\x00-\x20\x7f<>\"{}|\\^`]+")


class Report(NamedTuple):
    """Scan result with the information needed to describe it"""

    dependencies: Sequence[Dependency]
    project_name: str
    # Packages whose dependencies are missing in the result
    incomplete: set[Dependency]
    is_complete: bool
    # Function that returns the name and exact version in the registry
    find_published: Callable[[Dependency], tuple[str, str] | None]


@dataclass
class Component:
    """Package in an SBOM"""

    ref: str
    package: Dependency
    name: str
    version: str
    purl: str | None
    is_needed: bool
    is_required: bool = False  # Not only for optional features
    is_incomplete: bool = False
    children: dict[str, Scope] = field(default_factory=dict)

    @property
    def licenses(self) -> list[License]:
        """Known licenses"""
        return [lic for lic in self.package.licenses if lic.source is not LicenseSource.UNKNOWN]

    @property
    def scope(self) -> str:
        """Scope as defined by CycloneDX"""
        if not self.is_needed:
            return "excluded"
        return "required" if self.is_required else "optional"

    @property
    def repository_url(self) -> str | None:
        """Repository, if it is a valid URL"""
        url = self.package.repository_url
        return url if url and WEB_URL.fullmatch(url) else None


class Graph(NamedTuple):
    """Packages with their relationships; direct dependencies are children of the project"""

    components: dict[str, Component]
    direct: dict[str, Scope]


def _create_purl(project_type: ProjectType, name: str, version: str) -> str:
    """Create a package URL: https://github.com/package-url/purl-spec"""
    path = "/".join(quote(part, safe="") for part in re.split("[/:]", name))
    return f"pkg:{PURL_TYPES[project_type]}/{path}@{quote(version, safe='')}"


def _add_edge(children: dict[str, Scope], ref: str, scope: Scope) -> None:
    """Add a relationship, keeping the most relevant scope"""
    if ref not in children or scope.is_more_relevant_than(children[ref]):
        children[ref] = scope


def build_graph(report: Report) -> Graph:
    """
    Convert the dependency tree to packages and relationships

    Args:
        report: Scan result

    Returns:
        Graph in which every package occurs once
    """
    needed = set(collect_packages(report.dependencies, include_dev=False))
    components: dict[str, Component] = {}
    refs: dict[Dependency, str] = {}
    for package in collect_packages(report.dependencies, include_dev=True):
        published = report.find_published(package)
        name, version = published or (package.name, package.version)
        purl = _create_purl(package.project_type, name, version) if published else None
        ref = purl or printable(f"{package.project_type.value}:{name}@{version}")
        refs[package] = ref
        # Different names can refer to the same package, for example aliases of npm
        component = components.setdefault(ref, Component(ref, package, name, version, purl, False))
        component.is_needed = component.is_needed or package in needed
        component.is_incomplete = component.is_incomplete or package in report.incomplete

    direct: dict[str, Scope] = {}
    stack: list[tuple[dict[str, Scope], Dependency]] = [
        (direct, dependency) for dependency in report.dependencies
    ]
    while stack:
        children, dependency = stack.pop()
        ref = refs[dependency]
        _add_edge(children, ref, dependency.scope)
        nested = components[ref].children
        stack.extend((nested, child) for child in dependency.dependencies)
    _mark_required(components, direct)
    return Graph(components, direct)


def _mark_required(components: dict[str, Component], direct: dict[str, Scope]) -> None:
    """Mark the packages that are needed without optional features and development tools"""
    stack = [direct]
    while stack:
        for ref, scope in stack.pop().items():
            component = components[ref]
            if scope not in (Scope.OPTIONAL, Scope.DEV) and not component.is_required:
                component.is_required = True
                stack.append(component.children)


def timestamp() -> str:
    """Get the current time in the format required by both standards"""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def find_vulnerabilities(graph: Graph) -> list[tuple[Vulnerability, list[str]]]:
    """Get all vulnerabilities with the affected packages"""
    found: dict[str, tuple[Vulnerability, list[str]]] = {}
    for ref, component in graph.components.items():
        for vulnerability in component.package.vulnerabilities or []:
            found.setdefault(vulnerability.id, (vulnerability, []))[1].append(ref)
    return list(found.values())
