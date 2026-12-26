# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Safe parsing of XML from foreign projects and packages."""

from xml.etree import ElementTree as ET

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import fromstring


def parse_xml(content: bytes) -> ET.Element:
    """
    Parse XML and remove the namespaces, which some files omit

    xml.etree would expand nested entities, so a single crafted file could exhaust the memory
    ("billion laughs"); defusedxml rejects them.

    Args:
        content: Content of the file

    Returns:
        Root element

    Raises:
        ET.ParseError: If the content is invalid or contains a DTD
    """
    try:
        root: ET.Element = fromstring(content, forbid_dtd=True)
    except DefusedXmlException as e:
        raise ET.ParseError(f"forbidden XML construct: {e}") from e
    for element in root.iter():
        if isinstance(element.tag, str):
            element.tag = element.tag.rsplit("}", 1)[-1]
    return root


def find_text(element: ET.Element, path: str) -> str | None:
    """Get the text of a nested element, or None if it is missing or empty"""
    return (element.findtext(path) or "").strip() or None
