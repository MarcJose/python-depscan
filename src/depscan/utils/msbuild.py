# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Reads NuGet packages from .NET project files.

MSBuild projects are programs, which are not run here. Conditions are not evaluated: everything that
could apply is reported, and values that depend on them stay unresolved if they are ambiguous.
"""

import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

from depscan.models.dependency import Scope
from depscan.utils.data import MAX_FILE_SIZE
from depscan.utils.paths import is_accessible, is_relative
from depscan.utils.xml import parse_xml

PROJECT_SUFFIXES = (".csproj", ".fsproj", ".vbproj")
CONFIG_NAMES = ("nuget.config", "NuGet.config", "NuGet.Config", "Nuget.Config")

_REFERENCE = re.compile(r"\$\(([\w.-]{1,100})\)")
_FILE_ABOVE = re.compile(
    r"\$\(\[MSBuild\]::GetPathOfFileAbove\(\s{0,9}'?([\w.-]{1,100})'?[^\r\n]{0,200}", re.IGNORECASE
)
_THIS_DIRECTORY = re.compile(r"\$\(MSBuildThisFileDirectory\)[\\/]?", re.IGNORECASE)
_PROJECT_DIRECTORY = re.compile(r"\$\(MSBuildProjectDirectory\)[\\/]?", re.IGNORECASE)
_MAX_FILES = 100
_MAX_LENGTH = 1000
_SOURCE_PROPERTIES = ("restoresources", "restoreadditionalprojectsources")


class PackageReference(NamedTuple):
    """Package that a project refers to"""

    name: str
    version: str | None  # None if it is unknown
    scope: Scope = Scope.RUNTIME


class DotnetProject(NamedTuple):
    """Packages and settings of a .NET project"""

    packages: list[PackageReference]
    # Target frameworks, None if at least one is not known
    frameworks: list[str] | None
    sources: tuple[str, ...] = ()  # Package sources in addition to those in nuget.config
    warnings: tuple[str, ...] = ()


class _Item(NamedTuple):
    """Element of an item group"""

    kind: str
    action: str
    name: str
    metadata: dict[str, str]
    is_conditional: bool


def read_xml(path: Path) -> ET.Element:
    """
    Read an XML file of limited size

    Args:
        path: Path to the file

    Returns:
        Root element without namespaces

    Raises:
        ValueError: If the file is invalid or too large
        OSError: If the file cannot be read
    """
    with path.open("rb") as file:
        content = file.read(MAX_FILE_SIZE + 1)
    if len(content) > MAX_FILE_SIZE:
        raise ValueError("file is too large")
    try:
        return parse_xml(content)
    except ET.ParseError as e:
        raise ValueError(str(e)) from e


class _Loader:
    """Collects the content of a project file and the files it imports"""

    def __init__(self, path: Path, root: Path | None) -> None:
        self.path = path
        self.root = root
        self.properties: dict[str, list[tuple[str, bool]]] = {}
        self.items: list[_Item] = []
        self.warnings: list[str] = []
        self._visited: set[Path] = set()

    def load(self) -> None:
        """Read the project and the files that MSBuild imports implicitly"""
        directory = self.path.parent
        for name in ("Directory.Build.props", "Directory.Packages.props"):
            self._load_above(directory, name)
        self._load_file(self.path, False)
        self._load_above(directory, "Directory.Build.targets")

    def _load_above(self, directory: Path, name: str, is_conditional: bool = False) -> None:
        """Read the nearest file with a name in a directory or above it"""
        resolved = directory.resolve()
        for candidate in (resolved, *resolved.parents):
            path = candidate / name
            if path.is_file():
                if is_accessible(path, self.path, self.root):
                    self._load_file(path, is_conditional)
                else:
                    self.warnings.append(f"Not reading {path}, which is outside of the project")
                return

    def _load_file(self, path: Path, is_conditional: bool) -> None:
        resolved = path.resolve()
        if resolved in self._visited:
            return
        self._visited.add(resolved)
        if len(self._visited) > _MAX_FILES:
            raise ValueError("too many imported files")
        try:
            root = read_xml(path)
        except ValueError as e:
            raise ValueError(f"{path.name}: {e}") from e
        self._read(root, path, is_conditional)

    def _read(self, parent: ET.Element, path: Path, is_conditional: bool) -> None:
        """Read the elements of a project, whose order matters"""
        for element in parent:
            conditional = is_conditional or "Condition" in element.attrib
            if element.tag == "PropertyGroup":
                for node in element:
                    self._read_property(node, conditional)
            elif element.tag == "ItemGroup":
                for node in element:
                    self._read_item(node, conditional or "Condition" in node.attrib)
            elif element.tag == "Import":
                self._import(element, path, conditional)
            elif element.tag == "ImportGroup":
                self._read(element, path, conditional)
            elif element.tag == "Choose":
                for node in element:
                    self._read(node, path, True)

    def _read_property(self, node: ET.Element, is_conditional: bool) -> None:
        name = str(node.tag).lower()
        values = self.properties.setdefault(name, [])
        condition = "".join(node.get("Condition", "").lower().split())
        if condition == f"'$({name})'==''":
            if values:
                return  # Only a default
            is_conditional = False
        values.append(((node.text or "").strip(), is_conditional))

    def _read_item(self, node: ET.Element, is_conditional: bool) -> None:
        metadata = {key.lower(): value.strip() for key, value in node.attrib.items()}
        for child in node:
            metadata[str(child.tag).lower()] = (child.text or "").strip()
        for action in ("include", "update"):
            for name in metadata.get(action, "").split(";"):
                if name.strip():
                    item = _Item(str(node.tag), action, name.strip(), metadata, is_conditional)
                    self.items.append(item)

    def _import(self, node: ET.Element, path: Path, is_conditional: bool) -> None:
        """Read an imported file, unless it belongs to the SDK"""
        text = node.get("Project", "").strip()
        if "Sdk" in node.attrib or not text:
            return
        above = _FILE_ABOVE.match(text)
        if above:
            name: str = above.group(1)
            # Files that import the next one with the same name start above their own directory
            directory = path.resolve().parent
            self._load_above(directory.parent if name == path.name else directory, name)
            return
        directory = path.parent
        if _PROJECT_DIRECTORY.match(text):
            directory = self.path.parent
        relative = _PROJECT_DIRECTORY.sub("", _THIS_DIRECTORY.sub("", text, count=1), count=1)
        relative = self.resolve(relative).replace("\\", "/")
        if re.match(r"\$\((MSBuild|VSTools|NuGet)", relative, re.IGNORECASE):
            return  # Part of the installation
        target = directory / relative
        if "$(" in relative or "*" in relative or not is_relative(relative):
            self.warnings.append(f"Could not resolve the import of {text} in {path}")
        elif target.is_file() and is_accessible(target, self.path, self.root):
            self._load_file(target, is_conditional)
        elif not is_conditional:
            self.warnings.append(f"Could not read {text}, which is imported in {path}")

    def _find_values(self, name: str) -> list[str]:
        """Get the values a property can have"""
        values = self.properties.get(name.lower(), [])
        start = max((i for i, (_, conditional) in enumerate(values) if not conditional), default=0)
        result: list[str] = []
        for value, _ in values[start:]:
            if value not in result:
                result.append(value)
        return result

    def resolve(self, text: str) -> str:
        """Replace the properties that have only one value"""

        def replacement(match: "re.Match[str]") -> str:
            reference: str = match.group(0)
            name: str = match.group(1)
            values = self._find_values(name)
            is_usable = len(values) == 1 and len(values[0]) <= _MAX_LENGTH
            return values[0] if is_usable else reference

        for _ in range(10):
            # Nested references can grow exponentially, so check the length before each step
            if len(text) > _MAX_LENGTH:
                return "$(...)"
            resolved = _REFERENCE.sub(replacement, text)
            if resolved == text:
                break
            text = resolved
        return text if len(text) <= _MAX_LENGTH else "$(...)"

    def find_frameworks(self) -> list[str] | None:
        """Get all target frameworks, or None if one is not known"""
        frameworks: list[str] = []
        for name in ("targetframework", "targetframeworks", "targetframeworkversion"):
            for value, _ in self.properties.get(name, []):
                for part in self.resolve(value).split(";"):
                    text = part.strip()
                    if "$(" in text:
                        return None
                    if text:
                        prefix = "netframework" if name == "targetframeworkversion" else ""
                        frameworks.append(prefix + text.removeprefix("v") if prefix else text)
        return frameworks or None

    def is_true(self, name: str) -> bool:
        """Check whether a property is always true"""
        return [value.lower() for value in self._find_values(name)] == ["true"]


def _collect_versions(items: list[_Item], loader: _Loader, key: str) -> dict[str, list[str]]:
    """Get the possible versions of each package from its items"""
    versions: dict[str, list[str]] = {}
    for item in items:
        text = item.metadata.get(key)
        known = versions.setdefault(loader.resolve(item.name).lower(), [])
        if text:
            # Duplicates of an include are reported as well
            if item.action == "update" and not item.is_conditional:
                known.clear()
            version = loader.resolve(text)
            if version not in known:
                known.append(version)
    return versions


def _find_scope(item: _Item, is_test: bool) -> Scope:
    """Determine the purpose of a package"""
    if is_test or item.kind == "DotNetCliToolReference":
        return Scope.DEV
    if item.kind in ("GlobalPackageReference", "PackageDownload"):
        return Scope.BUILD
    # Analyzers and build tools are not compiled into the project
    included = {
        part.strip().lower() for part in item.metadata.get("includeassets", "all").split(";")
    }
    excluded = {part.strip().lower() for part in item.metadata.get("excludeassets", "").split(";")}
    is_private = item.metadata.get("privateassets", "").lower() == "all"
    if is_private and (not included & {"all", "compile"} or excluded & {"all", "compile"}):
        return Scope.BUILD
    return Scope.RUNTIME


def read_project(path: Path, root: Path | None) -> DotnetProject:
    """
    Read a project file such as app.csproj

    Args:
        path: Path to the project file
        root: Directory of the scanned project, None to read imported files from everywhere

    Returns:
        Packages with every version that can apply, and settings

    Raises:
        ValueError: If a file is invalid
        OSError: If a file cannot be read
    """
    loader = _Loader(path, root)
    loader.load()
    kinds = ("PackageReference", "GlobalPackageReference", "PackageDownload")
    references = [item for item in loader.items if item.kind in (*kinds, "DotNetCliToolReference")]
    own = _collect_versions(references, loader, "version")
    overrides = _collect_versions(references, loader, "versionoverride")
    central = _collect_versions(
        [item for item in loader.items if item.kind == "PackageVersion"], loader, "version"
    )

    names = {loader.resolve(item.name).lower() for item in references}
    is_test = loader.is_true("IsTestProject") or "microsoft.net.test.sdk" in names
    packages: list[PackageReference] = []
    for item in references:
        if item.action != "include":
            continue
        name = loader.resolve(item.name)
        key = name.lower()
        versions = overrides[key] or own[key] or central.get(key, [])
        for version in versions or [""]:
            reference = PackageReference(name, version or None, _find_scope(item, is_test))
            if reference not in packages:
                packages.append(reference)

    # Libraries in the repository, whose license nobody has declared
    for item in loader.items:
        hint = item.metadata.get("hintpath", "").replace("\\", "/")
        if item.kind == "Reference" and hint and "packages" not in hint.lower().split("/"):
            name = item.name.partition(",")[0]
            packages.append(PackageReference(name, None, Scope.DEV if is_test else Scope.RUNTIME))

    sources: list[str] = []
    for name in _SOURCE_PROPERTIES:
        for value, _ in loader.properties.get(name, []):
            sources.extend(source.strip() for source in value.split(";") if source.strip())
    return DotnetProject(
        packages,
        loader.find_frameworks(),
        sources=tuple(sources),
        warnings=tuple(loader.warnings),
    )


def read_packages_config(path: Path) -> DotnetProject:
    """
    Read a packages.config, which lists all installed packages

    Args:
        path: Path to the file

    Returns:
        Packages and their target frameworks

    Raises:
        ValueError: If the file is invalid
        OSError: If the file cannot be read
    """
    packages: list[PackageReference] = []
    frameworks: list[str] = []
    for node in read_xml(path).iter("package"):
        is_dev = node.get("developmentDependency", "").lower() == "true"
        version = node.get("version")
        packages.append(
            PackageReference(
                node.get("id") or "unknown",
                f"[{version}]" if version else None,
                Scope.DEV if is_dev else Scope.RUNTIME,
            )
        )
        frameworks.append(node.get("targetFramework", ""))
    return DotnetProject(packages, frameworks if frameworks and all(frameworks) else None)


def is_nuget_org(url: str) -> bool:
    """Check whether the URL of a package source is that of nuget.org"""
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return False
    return parts.scheme == "https" and host in ("api.nuget.org", "www.nuget.org", "nuget.org")


def _find_configs(directory: Path) -> Iterator[Path]:
    """Find the configuration files that apply to a directory, the nearest first"""
    resolved = directory.resolve()
    for parent in (resolved, *resolved.parents):
        for name in CONFIG_NAMES:
            if (parent / name).is_file():
                yield parent / name
                break


def uses_other_source(
    path: Path, root: Path | None, is_known: Callable[[str], bool] = is_nuget_org
) -> bool:
    """
    Check whether nuget.config contains package sources that are not searched

    Args:
        path: Path to the project file
        root: Directory of the scanned project, None to read files from everywhere
        is_known: Function that checks whether a source is searched

    Returns:
        True if packages can come from another source, or if a file cannot be read
    """
    for config in _find_configs(path.parent):
        if not is_accessible(config, path, root):
            return True
        try:
            sources = read_xml(config).findall("packageSources/*")
        except (ValueError, OSError):
            return True
        if any(node.tag == "add" and not is_known(node.get("value", "")) for node in sources):
            return True
        if any(node.tag == "clear" for node in sources):
            return False
    return False
