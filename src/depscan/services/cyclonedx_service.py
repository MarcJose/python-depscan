# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Export as software bill of materials (SBOM) in the format CycloneDX 1.6."""

import json
import re
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import quote

from depscan import __version__
from depscan.models.dependency import LicenseSource, Scope, Vulnerability
from depscan.services.report_graph import (
    OSV_WEBSITE,
    TOOL_NAME,
    WEB_URL,
    Component,
    Report,
    build_graph,
    find_vulnerabilities,
    timestamp,
)
from depscan.utils.data import Table, as_list, as_table
from depscan.utils.spdx import to_valid_expression
from depscan.utils.text import printable

NAMESPACE = "http://cyclonedx.org/schema/bom/1.6"
ROOT = "project"

# Names of the elements in lists
_XML_ITEMS = {
    "components": "component",
    "compositions": "composition",
    "vulnerabilities": "vulnerability",
    "externalReferences": "reference",
    "references": "reference",
    "ratings": "rating",
    "affects": "target",
}
_XML_ATTRIBUTES = ("type", "bom-ref", "acknowledgement")


def _create_licenses(component: Component) -> list[Table]:
    """Convert licenses; an expression is only permitted on its own"""
    licenses = component.licenses
    result: list[Table] = []
    for lic in licenses:
        expression = to_valid_expression(lic.spdx_id or lic.name)
        choice: Table
        if expression and " " in expression and len(licenses) == 1:
            choice = {"expression": expression}
            target = choice
        else:
            is_id = expression is not None and not re.search(r"[ +]", expression)
            target = {"id": expression} if is_id else {"name": printable(lic.name)}
            choice = {"license": target}
        if lic.source is LicenseSource.DECLARED:
            target["acknowledgement"] = "declared"
        if "expression" not in choice and lic.url and WEB_URL.fullmatch(lic.url):
            target["url"] = lic.url
        result.append(choice)
    return result


def _create_component(component: Component) -> Table:
    """Convert a package"""
    result: Table = {
        "type": "library",
        "bom-ref": component.ref,
    }
    group, separator, name = component.name.partition(":")
    if separator and component.purl:  # Maven coordinates
        result["group"] = group
    else:
        name = component.name
    result["name"] = printable(name)
    result["version"] = printable(component.version)
    result["scope"] = component.scope
    licenses = _create_licenses(component)
    if licenses:
        result["licenses"] = licenses
    if component.purl:
        result["purl"] = component.purl
    if component.repository_url:
        result["externalReferences"] = [{"type": "vcs", "url": component.repository_url}]
    sources = "; ".join(lic.source.value for lic in component.package.licenses)
    if sources:
        result["properties"] = [{"name": "depscan:license-source", "value": sources}]
    return result


def _create_vulnerability(vulnerability: Vulnerability, refs: list[str]) -> Table:
    """Convert a vulnerability"""

    def source(identifier: str) -> Table:
        return {"name": "OSV", "url": OSV_WEBSITE + quote(identifier)}

    result: Table = {
        "id": printable(vulnerability.id),
        "source": source(vulnerability.id),
        "references": [
            {"id": printable(alias), "source": source(alias)} for alias in vulnerability.aliases
        ],
        "ratings": [{"severity": vulnerability.severity.value}],
        "description": printable(vulnerability.summary),
    }
    if vulnerability.fixed_versions:
        versions = ", ".join(vulnerability.fixed_versions)
        result["recommendation"] = printable(f"Update to a fixed version: {versions}")
    result["affects"] = [{"ref": ref} for ref in refs]
    return result


def _create_document(report: Report) -> Table:
    """Create the content of a CycloneDX document"""
    graph = build_graph(report)
    tool: Table = {"type": "application", "name": TOOL_NAME, "version": __version__}
    nodes: dict[str, dict[str, Scope]] = {ROOT: graph.direct}
    nodes.update({ref: component.children for ref, component in graph.components.items()})

    unknown = [ref for ref, component in graph.components.items() if component.is_incomplete]
    if not report.is_complete:
        unknown.insert(0, ROOT)
    compositions: list[Table] = []
    if unknown:
        compositions.append({"aggregate": "incomplete", "dependencies": unknown})

    vulnerabilities = [
        _create_vulnerability(vulnerability, refs)
        for vulnerability, refs in find_vulnerabilities(graph)
    ]
    result: Table = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp(),
            "tools": {"components": [tool]},
            "component": {
                "type": "application",
                "bom-ref": ROOT,
                "name": printable(report.project_name),
            },
        },
        "components": [_create_component(item) for item in graph.components.values()],
        "dependencies": [
            {"ref": ref, "dependsOn": sorted(children)} for ref, children in nodes.items()
        ],
        "compositions": compositions,
    }
    if any(item.package.vulnerabilities is not None for item in graph.components.values()):
        result["vulnerabilities"] = vulnerabilities
    return result


def write_cyclonedx_json(report: Report, path: Path) -> None:
    """
    Write an SBOM as CycloneDX JSON

    Args:
        report: Scan result
        path: Path of the file
    """
    write_document(_create_document(report), path)


def write_document(content: Table, path: Path) -> None:
    """
    Write a JSON file

    Args:
        content: Content of the file
        path: Path of the file
    """
    with open(path, "w", encoding="utf-8") as f:
        json.dump(content, f, indent=2)


def write_cyclonedx_xml(report: Report, path: Path) -> None:
    """
    Write an SBOM as CycloneDX XML

    Args:
        report: Scan result
        path: Path of the file
    """
    document = _create_document(report)
    root = ET.Element("bom", xmlns=NAMESPACE, version="1")
    root.set("serialNumber", str(document["serialNumber"]))
    for name in ("metadata", "components", "dependencies", "compositions", "vulnerabilities"):
        if name in document:
            _add_xml(root, name, document[name])
    tree = ET.ElementTree(root)
    ET.indent(tree)
    tree.write(path, encoding="utf-8", xml_declaration=True)


def _add_xml(parent: ET.Element, name: str, value: object) -> None:
    """Add a value of the JSON document, whose structure is similar, to the XML document"""
    if name in _XML_ATTRIBUTES:
        parent.set(name, str(value))
        return
    element = ET.SubElement(parent, name)
    if isinstance(value, dict):
        for key, nested in as_table(value).items():
            _add_xml(element, key, nested)
    elif not isinstance(value, list):
        element.text = str(value)
    elif name == "dependencies":
        _add_xml_dependencies(element, as_list(value))
    elif name == "properties":
        for item in as_list(value):
            table = as_table(item)
            node = ET.SubElement(element, "property", name=str(table["name"]))
            node.text = str(table["value"])
    elif name == "licenses":
        for item in as_list(value):
            table = as_table(item)
            for key in ("license", "expression"):
                if key in table:
                    _add_xml(element, key, table[key])
            if "acknowledgement" in table:
                element[-1].set("acknowledgement", str(table["acknowledgement"]))
    else:
        for item in as_list(value):
            _add_xml(element, _XML_ITEMS[name], item)


def _add_xml_dependencies(parent: ET.Element, dependencies: list[object]) -> None:
    """Add references to components, with their dependencies if they are given"""
    for item in dependencies:
        if isinstance(item, str):
            ET.SubElement(parent, "dependency", ref=item)
            continue
        table = as_table(item)
        node = ET.SubElement(parent, "dependency", ref=str(table["ref"]))
        _add_xml_dependencies(node, as_list(table["dependsOn"]))
