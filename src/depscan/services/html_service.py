# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Export as HTML page that can be opened without network access."""

from html import escape
from pathlib import Path

from depscan.models.dependency import Dependency, LicenseSource
from depscan.services.graph_service import find_cycles, find_duplicates
from depscan.services.report_graph import (
    OSV_WEBSITE,
    Component,
    Report,
    build_graph,
    find_vulnerabilities,
    timestamp,
)

_STYLE = """
:root { color-scheme: light dark; }
body { font: 15px/1.5 system-ui, sans-serif; margin: 2rem auto; max-width: 75rem; padding: 0 1rem; }
h1 { font-size: 1.6rem; } h2 { font-size: 1.2rem; margin-top: 2rem; }
.wide { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; }
th, td { border-bottom: 1px solid #8885; padding: .35rem .6rem; text-align: left;
  vertical-align: top; overflow-wrap: anywhere; }
th { white-space: nowrap; }
.warning { border-left: 4px solid #c77700; padding: .4rem .8rem; background: #c7770018; }
.uncertain { font-style: italic; } .meta { opacity: .75; }
ul { list-style: none; margin: 0; padding-left: 1.4rem; } .tree { padding-left: 0; }
summary { cursor: pointer; }
"""


def _row(cells: list[str], tag: str = "td") -> str:
    """Create a table row from cells that are already escaped"""
    return "<tr>" + "".join(f"<{tag}>{cell}</{tag}>" for cell in cells) + "</tr>"


def _table(header: list[str], rows: list[str]) -> str:
    """Create a table"""
    head = _row(header, "th")
    body = "\n".join(rows)
    return f'<div class="wide"><table><thead>{head}</thead><tbody>\n{body}\n</tbody></table></div>'


def _format_licenses(dependency: Dependency) -> str:
    """List licenses and emphasize those that are not certain"""
    parts: list[str] = []
    for lic in dependency.licenses:
        name = escape(lic.name)
        if lic.source is not LicenseSource.DECLARED:
            source: str = lic.source.value
            name = f'<span class="uncertain">{name} ({escape(source)})</span>'
        parts.append(name)
    return "; ".join(parts) or '<span class="uncertain">unknown</span>'


def _format_name(component: Component) -> str:
    """Show the name, as link if the repository is a website"""
    name = escape(component.name)
    url = (component.repository_url or "").removeprefix("git+")
    return f'<a href="{escape(url)}" rel="noreferrer">{name}</a>' if url else name


def _format_tree(dependencies: list[Dependency]) -> str:
    """Show the dependency tree"""
    items: list[str] = []
    for dependency in dependencies:
        label = (
            f"{escape(dependency.name)} {escape(dependency.version)} "
            f'<span class="meta">{escape(dependency.scope.value)}</span>'
        )
        if dependency.dependencies:
            nested = _format_tree(dependency.dependencies)
            label = f"<details><summary>{label}</summary><ul>{nested}</ul></details>"
        items.append(f"<li>{label}</li>")
    return "\n".join(items)


def _format_vulnerabilities(components: dict[str, Component], rows: list[str]) -> str:
    """Show vulnerabilities, or that they were not searched"""
    if all(item.package.vulnerabilities is None for item in components.values()):
        return "<p>Not checked.</p>"
    unchecked = [item for item in components.values() if item.package.vulnerabilities is None]
    result = _table(["ID", "Severity", "Packages", "Fixed in", "Summary"], rows) if rows else ""
    if not rows:
        result = "<p>No known vulnerabilities in the checked packages.</p>"
    if unchecked:
        names = ", ".join(escape(f"{item.name} {item.version}") for item in unchecked)
        result += f'<p class="warning">Not checked: {names}</p>'
    return result


def _format_duplicates(report: Report) -> list[str]:
    """Show packages that are needed in several versions"""
    duplicates = find_duplicates(report.dependencies)
    if not duplicates:
        return []
    rows = [_row([escape(item.name), escape(", ".join(item.versions))]) for item in duplicates]
    return ["<h2>Several versions</h2>", _table(["Name", "Versions"], rows)]


def _format_cycles(report: Report) -> list[str]:
    """Show circular dependencies"""
    cycles = find_cycles(report.dependencies)
    if not cycles:
        return []
    items = [
        escape(" \u2192 ".join(f"{package.name} {package.version}" for package in cycle))
        for cycle in cycles
    ]
    return ["<h2>Circular dependencies</h2>", *(f"<p>{item}</p>" for item in items)]


def write_html(report: Report, path: Path) -> None:
    """
    Write the result as HTML page

    Args:
        report: Scan result
        path: Path of the file
    """
    graph = build_graph(report)
    title = escape(f"Dependencies of {report.project_name}")
    rows = [
        _row(
            [
                _format_name(item),
                escape(item.version),
                escape(item.package.project_type.value),
                "yes" if item.is_needed else "development only",
                _format_licenses(item.package),
            ]
        )
        for item in graph.components.values()
    ]
    vulnerabilities = [
        _row(
            [
                f'<a href="{escape(OSV_WEBSITE + item.id)}" rel="noreferrer">{escape(item.id)}</a>'
                + escape("".join(f" {alias}" for alias in item.aliases)),
                escape(item.severity.value),
                ", ".join(
                    escape(f"{graph.components[ref].name} {graph.components[ref].version}")
                    for ref in refs
                ),
                escape(", ".join(item.fixed_versions)) or "unknown",
                escape(item.summary),
            ]
        )
        for item, refs in find_vulnerabilities(graph)
    ]
    warnings: list[str] = []
    if not report.is_complete:
        warnings.append("Some project files could not be read.")
    incomplete = [item for item in graph.components.values() if item.is_incomplete]
    if incomplete:
        names = ", ".join(f"{item.name} {item.version}" for item in incomplete)
        warnings.append(f"The dependencies of these packages are missing: {names}")

    parts = [
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        # Even if a value was not escaped, nothing could be loaded or run
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>{title}</title>\n<style>{_STYLE}</style>\n</head>\n<body>",
        f'<h1>{title}</h1>\n<p class="meta">{len(graph.components)} packages, {timestamp()}</p>',
        *(f'<p class="warning">{escape(warning)}</p>' for warning in warnings),
        "<h2>Packages</h2>",
        _table(["Name", "Version", "Type", "Delivered", "Licenses"], rows),
        '<p class="meta">Licenses in italics are not published for this version.</p>',
        "<h2>Vulnerabilities</h2>",
        _format_vulnerabilities(graph.components, vulnerabilities),
        *_format_duplicates(report),
        *_format_cycles(report),
        "<h2>Dependency tree</h2>",
        '<p class="meta">Packages used several times are expanded only once.</p>',
        f'<ul class="tree">\n{_format_tree(list(report.dependencies))}\n</ul>',
        "</body>\n</html>\n",
    ]
    path.write_text("\n".join(parts), encoding="utf-8")
