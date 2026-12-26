# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Export as software bill of materials (SBOM) in the format SPDX 2.3."""

import re
import uuid
from hashlib import sha256
from pathlib import Path
from typing import NamedTuple
from urllib.parse import quote

from depscan import __version__
from depscan.models.dependency import LicenseSource, Scope
from depscan.services.cyclonedx_service import write_document
from depscan.services.report_graph import (
    OSV_WEBSITE,
    TOOL_NAME,
    Component,
    Report,
    build_graph,
    timestamp,
)
from depscan.utils.data import Table, as_list, as_table
from depscan.utils.spdx import to_valid_expression
from depscan.utils.text import printable

NO_ASSERTION = "NOASSERTION"
DOCUMENT_ID = "SPDXRef-DOCUMENT"
ROOT_ID = "SPDXRef-Project"

# Relationships from the dependency to the package that needs it
_RELATIONSHIPS = {
    Scope.OPTIONAL: "OPTIONAL_DEPENDENCY_OF",
    Scope.PROVIDED: "PROVIDED_DEPENDENCY_OF",
    Scope.BUILD: "BUILD_DEPENDENCY_OF",
    Scope.DEV: "DEV_DEPENDENCY_OF",
}


class Relationship(NamedTuple):
    """Relationship between two elements"""

    element: str
    kind: str
    related: str

    def to_table(self) -> Table:
        """Convert to JSON"""
        return {
            "spdxElementId": self.element,
            "relationshipType": self.kind,
            "relatedSpdxElement": self.related,
        }


def _create_id(ref: str) -> str:
    """Create an identifier, which can only contain letters, numbers, dots and hyphens"""
    name = re.sub(r"[^A-Za-z0-9.-]+", "-", ref.removeprefix("pkg:"))[:80]
    return f"SPDXRef-{name}-{sha256(ref.encode()).hexdigest()[:8]}"


def _declared_license(component: Component, unknown: dict[str, str]) -> str:
    """
    Get the license published for a package

    Args:
        component: Package
        unknown: Names of licenses that are not part of the SPDX license list, by identifier

    Returns:
        Expression, or NOASSERTION if the registry does not publish a definite license
    """
    licenses = component.licenses
    # If there are several, the registry does not state whether all or any of them apply
    if len(licenses) != 1 or licenses[0].source is not LicenseSource.DECLARED:
        return NO_ASSERTION
    name = printable(licenses[0].spdx_id or licenses[0].name)
    expression = to_valid_expression(name)
    if expression is None:
        digest = sha256(name.encode()).hexdigest()[:8]
        slug = re.sub(r"[^A-Za-z0-9.]+", "-", name)[:60].strip("-")
        expression = f"LicenseRef-{slug}-{digest}" if slug else f"LicenseRef-{digest}"
        unknown[expression] = name
    return expression


def _create_package(component: Component, unknown_licenses: dict[str, str]) -> Table:
    """Convert a package"""
    package = component.package
    result: Table = {
        "SPDXID": _create_id(component.ref),
        "name": printable(component.name),
        "versionInfo": printable(component.version),
        "downloadLocation": NO_ASSERTION,
        "filesAnalyzed": False,
        "licenseConcluded": NO_ASSERTION,
        "licenseDeclared": _declared_license(component, unknown_licenses),
        "copyrightText": NO_ASSERTION,
        "primaryPackagePurpose": "LIBRARY",
    }
    details = "; ".join(f"{lic.name} ({lic.source.value})" for lic in package.licenses)
    if details:
        result["licenseComments"] = printable(f"Found by {TOOL_NAME}: {details}")
    references: list[Table] = []
    if component.purl:
        references.append(
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": component.purl,
            }
        )
    for vulnerability in package.vulnerabilities or []:
        references.append(
            {
                "referenceCategory": "SECURITY",
                "referenceType": "advisory",
                "referenceLocator": OSV_WEBSITE + quote(vulnerability.id),
                "comment": printable(f"{vulnerability.severity.value}: {vulnerability.summary}"),
            }
        )
    if references:
        result["externalRefs"] = references
    return result


def _create_relationships(report: Report, components: dict[str, Component]) -> list[Relationship]:
    """Convert the relationships of all packages"""
    relationships: list[Relationship] = []
    for ref, component in components.items():
        parent = _create_id(ref)
        for child, scope in component.children.items():
            relationships.append(_create_relationship(parent, _create_id(child), scope))
        if component.is_incomplete:
            relationships.append(Relationship(parent, "DEPENDS_ON", NO_ASSERTION))
    if not report.is_complete:
        relationships.append(Relationship(ROOT_ID, "DEPENDS_ON", NO_ASSERTION))
    return relationships


def _create_relationship(parent: str, child: str, scope: Scope) -> Relationship:
    """Convert a relationship"""
    if scope in _RELATIONSHIPS:
        return Relationship(child, _RELATIONSHIPS[scope], parent)
    return Relationship(parent, "DEPENDS_ON", child)


def _create_document(report: Report) -> Table:
    """Create the content of an SPDX document"""
    graph = build_graph(report)
    unknown_licenses: dict[str, str] = {}
    packages = [_create_package(item, unknown_licenses) for item in graph.components.values()]
    relationships = [
        Relationship(DOCUMENT_ID, "DESCRIBES", ROOT_ID),
        *(
            _create_relationship(ROOT_ID, _create_id(ref), scope)
            for ref, scope in graph.direct.items()
        ),
        *_create_relationships(report, graph.components),
    ]
    project: Table = {
        "SPDXID": ROOT_ID,
        "name": printable(report.project_name),
        "downloadLocation": NO_ASSERTION,
        "filesAnalyzed": False,
        "licenseConcluded": NO_ASSERTION,
        "licenseDeclared": NO_ASSERTION,
        "copyrightText": NO_ASSERTION,
        "primaryPackagePurpose": "APPLICATION",
    }
    result: Table = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": DOCUMENT_ID,
        "name": printable(report.project_name),
        "documentNamespace": f"https://spdx.org/spdxdocs/{TOOL_NAME}-{uuid.uuid4()}",
        "creationInfo": {
            "created": timestamp(),
            "creators": [f"Tool: {TOOL_NAME}-{__version__}"],
        },
        "packages": [project, *packages],
        "relationships": [relationship.to_table() for relationship in relationships],
    }
    if unknown_licenses:
        result["hasExtractedLicensingInfos"] = [
            {
                "licenseId": license_id,
                "name": name,
                "extractedText": f"The text is not available. The registry names: {name}",
            }
            for license_id, name in unknown_licenses.items()
        ]
    return result


def write_spdx_json(report: Report, path: Path) -> None:
    """
    Write an SBOM as SPDX JSON

    Args:
        report: Scan result
        path: Path of the file
    """
    write_document(_create_document(report), path)


# Order and names of the package fields
_PACKAGE_TAGS = {
    "name": "PackageName",
    "SPDXID": "SPDXID",
    "versionInfo": "PackageVersion",
    "downloadLocation": "PackageDownloadLocation",
    "filesAnalyzed": "FilesAnalyzed",
    "licenseConcluded": "PackageLicenseConcluded",
    "licenseDeclared": "PackageLicenseDeclared",
    "licenseComments": "PackageLicenseComments",
    "copyrightText": "PackageCopyrightText",
    "primaryPackagePurpose": "PrimaryPackagePurpose",
}


def _tag(name: str, value: object, is_text: bool = False) -> str:
    """Create a field whose value cannot start or end a text with several lines on its own"""
    value = re.sub(r"<(?=/?text>)", "(", str(value), flags=re.IGNORECASE)
    return f"{name}: <text>{value}</text>" if is_text else f"{name}: {value}"


def write_spdx_tag_value(report: Report, path: Path) -> None:
    """
    Write an SBOM in the tag-value format of SPDX

    Args:
        report: Scan result
        path: Path of the file
    """
    document = _create_document(report)
    creation = as_table(document["creationInfo"])
    lines = [
        _tag("SPDXVersion", document["spdxVersion"]),
        _tag("DataLicense", document["dataLicense"]),
        _tag("SPDXID", document["SPDXID"]),
        _tag("DocumentName", document["name"]),
        _tag("DocumentNamespace", document["documentNamespace"]),
        *(_tag("Creator", creator) for creator in as_list(creation["creators"])),
        _tag("Created", creation["created"]),
    ]
    for item in as_list(document["packages"]):
        package = as_table(item)
        lines.append("")
        for key, tag in _PACKAGE_TAGS.items():
            if key == "filesAnalyzed":
                lines.append(_tag(tag, str(package[key]).lower()))
            elif key in package:
                lines.append(_tag(tag, package[key], is_text=key == "licenseComments"))
        for reference in as_list(package.get("externalRefs")):
            table = as_table(reference)
            fields = ("referenceCategory", "referenceType", "referenceLocator")
            lines.append(_tag("ExternalRef", " ".join(str(table[field]) for field in fields)))
            if "comment" in table:
                lines.append(_tag("ExternalRefComment", table["comment"], is_text=True))
    lines.append("")
    for item in as_list(document.get("hasExtractedLicensingInfos")):
        table = as_table(item)
        lines.append(_tag("LicenseID", table["licenseId"]))
        lines.append(_tag("ExtractedText", table["extractedText"], is_text=True))
        lines.append(_tag("LicenseName", table["name"]))
        lines.append("")
    for item in as_list(document["relationships"]):
        table = as_table(item)
        fields = ("spdxElementId", "relationshipType", "relatedSpdxElement")
        lines.append(_tag("Relationship", " ".join(str(table[field]) for field in fields)))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
