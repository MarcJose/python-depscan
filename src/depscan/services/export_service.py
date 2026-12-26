# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Service for writing scan results."""

import csv
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import NamedTuple, Protocol

from depscan.models.dependency import Dependency
from depscan.services.archive_service import LicenseFile
from depscan.services.compliance_service import collect_packages
from depscan.services.cyclonedx_service import write_cyclonedx_json, write_cyclonedx_xml
from depscan.services.html_service import write_html
from depscan.services.report_graph import Report
from depscan.services.spdx_service import write_spdx_json, write_spdx_tag_value
from depscan.utils.spreadsheet import escape_cells

SEPARATOR = "=" * 80


class CsvWriter(Protocol):
    """Writer returned by csv.writer(), whose type has no public name"""

    def writerow(self, row: list[str], /) -> object:
        """Write a row"""


def write_json(report: Report, path: Path) -> None:
    """
    Write the dependency tree as JSON

    Args:
        report: Scan result
        path: Path of the file
    """
    content = [_to_dict(dependency) for dependency in report.dependencies]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(content, f, indent=2)


def _to_dict(dependency: Dependency) -> dict[str, object]:
    """Convert a dependency to a JSON-serializable dict, including nested dependencies"""
    result: dict[str, object] = {
        "name": dependency.name,
        "version": dependency.version,
        "project_type": dependency.project_type.value,
        "scope": dependency.scope.value,
        "repository_url": dependency.repository_url,
        "licenses": [
            {
                "name": lic.name,
                "url": lic.url,
                "spdx_id": lic.spdx_id,
                "source": lic.source.value,
            }
            for lic in dependency.licenses
        ],
        "dependencies": [_to_dict(nested) for nested in dependency.dependencies],
    }
    if dependency.vulnerabilities is not None:
        result["vulnerabilities"] = [
            {
                "id": item.id,
                "aliases": item.aliases,
                "severity": item.severity.value,
                "summary": item.summary,
                "fixed_versions": item.fixed_versions,
            }
            for item in dependency.vulnerabilities
        ]
    return result


def write_csv(report: Report, path: Path) -> None:
    """
    Write a flat list of all dependencies as CSV

    Args:
        report: Scan result
        path: Path of the file
    """
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        header = [
            "Name",
            "Version",
            "Project Type",
            "Repository URL",
            "Licenses",
            "Parent Dependency",
            "Scope",
            "License Source",
        ]
        writer.writerow(header)
        for dependency in report.dependencies:
            _write_row(writer, dependency)


def _write_row(writer: CsvWriter, dependency: Dependency, parent: str | None = None) -> None:
    """Write a dependency, followed by its nested dependencies"""
    row = [
        dependency.name,
        dependency.version,
        dependency.project_type.value,
        dependency.repository_url,
        "; ".join(lic.name for lic in dependency.licenses),
        parent,
        dependency.scope.value,
        "; ".join(lic.source.value for lic in dependency.licenses),
    ]
    writer.writerow(escape_cells(row))
    for nested in dependency.dependencies:
        _write_row(writer, nested, parent=f"{dependency.name}@{dependency.version}")


def write_license_texts(
    dependencies: Sequence[Dependency],
    path: Path,
    get_license_files: Callable[[Dependency], list[LicenseFile]],
) -> list[Dependency]:
    """
    Write the license files of all packages that are not only needed for development

    Args:
        dependencies: Direct dependencies of the project
        path: Path of the file
        get_license_files: Function that returns the license files of a package

    Returns:
        Packages without license files
    """
    missing: list[Dependency] = []
    with open(path, "w", encoding="utf-8") as f:
        f.write("Licenses of third-party packages\n")
        for package in collect_packages(dependencies, include_dev=False):
            names = "; ".join(lic.name for lic in package.licenses)
            f.write(f"\n{SEPARATOR}\n{package.name} {package.version}\nLicense: {names}\n")
            f.write(f"{SEPARATOR}\n")

            files = get_license_files(package)
            if not files:
                missing.append(package)
                f.write("\nNO LICENSE FILE FOUND IN THE PACKAGE\n")
            for file_path, text in files:
                f.write(f"\n--- {file_path} ---\n\n{text}\n")
    return missing


class Format(NamedTuple):
    """Output format"""

    write: Callable[[Report, Path], None]
    file_name: str


WRITERS: dict[str, Format] = {
    "json": Format(write_json, "dependencies.json"),
    "csv": Format(write_csv, "dependencies.csv"),
    "html": Format(write_html, "dependencies.html"),
    "cyclonedx": Format(write_cyclonedx_json, "dependencies.cdx.json"),
    "cyclonedx-xml": Format(write_cyclonedx_xml, "dependencies.cdx.xml"),
    "spdx": Format(write_spdx_json, "dependencies.spdx.json"),
    "spdx-tv": Format(write_spdx_tag_value, "dependencies.spdx"),
}
