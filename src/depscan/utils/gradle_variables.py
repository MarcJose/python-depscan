# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Variables and version catalogs of Gradle builds.

Build files are programs, so that only variables with a fixed text can be resolved. Variables with
several values are ambiguous and stay unresolved, since a wrong version would be worse than none.
"""

import re
from pathlib import Path
from typing import NamedTuple

from depscan.utils.data import Table, as_list, as_table, as_text, parse_toml, read_text
from depscan.utils.paths import is_relative

MAX_VALUE_LENGTH = 200
MAX_TEXT_LENGTH = 1000
SETTINGS = ("settings.gradle", "settings.gradle.kts")
BUILD_FILES = ("build.gradle", "build.gradle.kts")

# Text in quotes is matched first, so that "https://..." is not mistaken for a comment
_COMMENT = re.compile(r"""("[^"\n]*"|'[^'\n]*')|/\*.*?(?:\*/|\Z)|//[^\n]*""", re.DOTALL)

_NAME = r"([A-Za-z_][\w.]{0,100})"
_TEXT = r"""(?:"([^"\n]{0,200})"|'([^'\n]{0,200})')"""

# name = "1", def name = '1', val name: String = "1", val name by extra("1")
_ASSIGNMENT = re.compile(
    rf"(?<![\w.$]){_NAME}\s{{0,20}}"
    rf"(?::\s{{0,20}}String\s{{0,20}})?(?:=\s{{0,20}}|by\s{{1,20}}extra\(\s{{0,20}}){_TEXT}"
)
# extra["name"] = "1", ext['name'] = '1', set("name", "1")
_KEY_ASSIGNMENT = re.compile(
    rf"""(?:(?:extra|ext)\s{{0,20}}\[|\bset\()\s{{0,20}}['"]([\w.-]{{1,100}})['"]"""
    rf"\s{{0,20}}(?:\]\s{{0,20}}=|,)\s{{0,20}}{_TEXT}"
)
# versions = [name: "1", other: "2"]
_MAP = re.compile(rf"(?<![\w.$]){_NAME}\s{{0,20}}=\s{{0,20}}\[([^\[\]]{{1,20000}})\]")
_MAP_ENTRY = re.compile(rf"""['"]?([\w.-]{{1,100}})['"]?\s{{0,20}}:\s{{0,20}}{_TEXT}""")

# Such values must not end up in reports and requests
_SECRET = re.compile(r"passw|secret|token|credential|api_?key|private_?key", re.IGNORECASE)

_VERSION_NAME = re.compile(r"[\w.-]{0,100}version", re.IGNORECASE)
_VERSION_VALUE = re.compile(r"[\w.+-]{1,100}", re.ASCII)

_REFERENCE = re.compile(r"\$\{([^{}]{1,200})\}|\$([A-Za-z_]\w{0,100})")
_PREFIX = re.compile(r"^(?:rootProject|project|ext|extra|properties)\.(?=.)")
# property("name"), findProperty('name'), extra["name"], versions["name"]
_CALL = re.compile(
    r"""([\w.]{0,100}?)\.?(?:(?:p|findP)roperty\(|(?:extra|ext)?\[)\s{0,20}"""
    r"""['"]([\w.-]{1,100})['"]"""
    r"""\s{0,20}[)\]](?:\s{0,20}as\s{1,20}String)?"""
)

# apply from: "gradle/a.gradle", apply(from = "$rootDir/a.gradle.kts"), from: rootProject.file("a")
_APPLIED = re.compile(
    r"\bapply\s{0,20}\(?\s{0,20}from\s{0,20}[:=]\s{0,20}((?:rootProject\.)?(?:file|uri)\s{0,20}\()?"
    r"""\s{0,20}["'](?:\$\{?((?:rootDir|rootProject\.projectDir|projectDir))\}?/)?"""
    r"""([^"'$\n]{1,300})["']"""
)
MAX_SCRIPTS = 20


class Library(NamedTuple):
    """Entry of a version catalog"""

    group_id: str
    artifact_id: str
    version: str


class GradleVariables(NamedTuple):
    """Values that can be used in a build file"""

    values: dict[str, str]
    # Libraries by accessor, such as "libs.some.library"; bundles contain several
    libraries: dict[str, list[Library]]
    # Name and version of plugins by accessor, such as "libs.plugins.some.plugin"
    plugins: dict[str, tuple[str, str]]

    def resolve(self, text: str) -> str:
        """
        Replace references to variables

        Args:
            text: Text such as "group:name:${versions.name}"

        Returns:
            Text in which unknown references are kept
        """

        def replacement(match: "re.Match[str]") -> str:
            reference: str = match.group(0)
            name: str = match.group(1) or match.group(2)
            value = self._find(name)
            is_usable = value and len(value) <= MAX_VALUE_LENGTH and not _SECRET.search(name)
            return value if value and is_usable else reference

        # Values can contain references themselves. The number of references limits the length
        for _ in range(5):
            if text.count("$") * MAX_VALUE_LENGTH + len(text) > MAX_TEXT_LENGTH:
                break
            resolved = _REFERENCE.sub(replacement, text)
            if resolved == text:
                break
            text = resolved
        return text

    def get_versions(self) -> dict[str, str]:
        """
        Get the variables that can replace properties of a BOM

        Returns:
            Values of variables such as "jackson.version". Others can be secret, and a BOM could
            use them in coordinates, which end up in reports and requests
        """
        return {
            name: value
            for name, value in self.values.items()
            if _VERSION_NAME.fullmatch(name)
            and not _SECRET.search(name)
            and _VERSION_VALUE.fullmatch(value)
        }

    def _find(self, expression: str) -> str | None:
        """Find the value of an expression"""
        expression = expression.strip().removesuffix(".get()").removesuffix(".toString()")
        if expression in self.values:
            return self.values[expression]
        for _ in range(3):
            shorter = _PREFIX.sub("", expression)
            if shorter == expression:
                break
            expression = shorter
            if expression in self.values:
                return self.values[expression]
        return None


def remove_comments(content: str) -> str:
    """
    Remove comments from a build file

    Args:
        content: Content of the file

    Returns:
        Content without comments
    """
    return _COMMENT.sub(r"\1", content)


def simplify_references(content: str) -> str:
    """
    Replace references with quotes, such as ${property("name")}, by the notation ${name}

    Args:
        content: Content of a build file

    Returns:
        Content in which texts do not contain further texts
    """

    def replacement(match: "re.Match[str]") -> str:
        reference: str = match.group(0)
        call = _CALL.fullmatch(reference[2:-1].strip())
        if call is None:
            return reference
        owner: str = call.group(1)
        name: str = call.group(2)
        if owner in ("", "project", "rootProject", "ext", "extra"):
            return f"${{{name}}}"
        return f"${{{owner}.{name}}}"

    return _REFERENCE.sub(replacement, content)


def load_variables(file_path: Path, root: Path) -> GradleVariables:
    """
    Collect the variables that can be used in a build file

    Args:
        file_path: Path to the build file
        root: Directory of the scanned project; files outside of it are not read. Their values,
            which can be secret, would otherwise end up in reports and requests

    Returns:
        Variables of the module and its parents up to the root of the build

    Raises:
        OSError: If a file cannot be read
        ValueError: If a file is invalid or too large
    """
    values: dict[str, str] = {}
    directories = find_directories(file_path.parent, root)
    for directory in reversed(directories):  # Modules override the values of their parents
        properties = directory / "gradle.properties"
        if is_readable(properties, root):
            values.update(_read_properties(read_text(properties)))
        names = list(BUILD_FILES)
        if directory == directories[-1]:
            names.extend(SETTINGS)
        if directory == file_path.parent and file_path.name not in names:
            names.append(file_path.name)
        for name in names:
            path = directory / name
            if is_readable(path, root):
                _read_script(path, directory, directories[-1], root, values)

    libraries: dict[str, list[Library]] = {}
    plugins: dict[str, tuple[str, str]] = {}
    for path in sorted((directories[-1] / "gradle").glob("*.versions.toml")):
        if not is_readable(path, root):
            continue
        catalog = path.name.removesuffix(".versions.toml")
        content = parse_toml(read_text(path))
        _read_catalog(catalog, content, values, libraries)
        _read_plugins(catalog, content, plugins)
    return GradleVariables(values, libraries, plugins)


def _read_script(
    path: Path, project: Path, build_root: Path, root: Path, values: dict[str, str]
) -> None:
    """Read the variables of a build file and of the scripts it applies"""
    scripts = [path]
    index = 0
    while index < len(scripts):
        content = remove_comments(read_text(scripts[index]))
        index += 1
        found: list[tuple[str, str, str]] = _APPLIED.findall(content)
        for function, prefix, name in found:
            is_root = function.startswith("rootProject") or prefix.startswith("root")
            candidate = (build_root if is_root else project) / name.lstrip("/")
            is_known = candidate in scripts or len(scripts) >= MAX_SCRIPTS
            if is_relative(name.lstrip("/")) and not is_known and is_readable(candidate, root):
                scripts.append(candidate)
    # Variables of the file itself replace those of the scripts
    for script in reversed(scripts):
        _update(values, find_assignments(read_text(script)))


def is_readable(path: Path, root: Path) -> bool:
    """Check whether a file exists and belongs to the project, even if it is a symlink"""
    return path.is_file() and path.resolve().is_relative_to(root.resolve())


def find_directories(directory: Path, root: Path) -> list[Path]:
    """Get the directory of a module and its parents up to the root of the build"""
    parents = [path for path in directory.parents if path.resolve().is_relative_to(root.resolve())]
    directories = [directory, *parents]
    for index, candidate in enumerate(directories):
        if any((candidate / name).is_file() for name in SETTINGS):
            return directories[: index + 1]
    return [directory]


def _read_properties(content: str) -> dict[str, str]:
    """Read a properties file"""
    result: dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        separators = [index for index in (line.find("="), line.find(":")) if index > 0]
        if separators and line[0] not in "#!":
            index = min(separators)
            result[line[:index].strip()] = line[index + 1 :].strip()
    return result


def _update(values: dict[str, str], assignments: dict[str, set[str]]) -> None:
    """Add assigned values, and remove those that are not definite"""
    for name, candidates in assignments.items():
        if len(candidates) == 1:
            values[name] = next(iter(candidates))
        else:
            values.pop(name, None)


def find_assignments(content: str) -> dict[str, set[str]]:
    """
    Find variables with a fixed text

    Args:
        content: Content of a build file

    Returns:
        All values assigned to each variable
    """
    content = remove_comments(content)
    result: dict[str, set[str]] = {}

    def add(name: str, value: str) -> None:
        while _PREFIX.match(name):
            name = _PREFIX.sub("", name)
        result.setdefault(name, set()).add(value)

    for pattern in (_ASSIGNMENT, _KEY_ASSIGNMENT):
        found: list[tuple[str, str, str]] = pattern.findall(content)
        for name, double_quoted, single_quoted in found:
            add(name, double_quoted or single_quoted)
    maps: list[tuple[str, str]] = _MAP.findall(content)
    for name, entries in maps:
        pairs: list[tuple[str, str, str]] = _MAP_ENTRY.findall(entries)
        for key, double_quoted, single_quoted in pairs:
            add(f"{name}.{key}", double_quoted or single_quoted)
    return result


def _accessor(*parts: str) -> str:
    """Convert the names of a catalog to the notation used in build files"""
    return ".".join(re.sub(r"[-_]", ".", part) for part in parts)


def _read_catalog(
    catalog: str, content: Table, values: dict[str, str], libraries: dict[str, list[Library]]
) -> None:
    """Read a version catalog: https://docs.gradle.org/current/userguide/version_catalogs.html"""
    versions: dict[str, str] = {}
    for alias, version in as_table(content.get("versions")).items():
        versions[alias] = _read_version(version, {})
        values[_accessor(catalog, "versions", alias)] = versions[alias]

    names: dict[str, Library] = {}
    for alias, entry in as_table(content.get("libraries")).items():
        if isinstance(entry, str):
            group_id, _, rest = entry.partition(":")
            artifact_id, _, version = rest.partition(":")
        else:
            table = as_table(entry)
            group_id, _, artifact_id = as_text(table.get("module")).partition(":")
            group_id = group_id or as_text(table.get("group"))
            artifact_id = artifact_id or as_text(table.get("name"))
            version = _read_version(table.get("version"), versions)
        names[alias] = Library(group_id, artifact_id, version or "unknown")
        libraries[_accessor(catalog, alias)] = [names[alias]]

    for alias, members in as_table(content.get("bundles")).items():
        libraries[_accessor(catalog, "bundles", alias)] = [
            names[member] for member in map(as_text, as_list(members)) if member in names
        ]


def _read_plugins(catalog: str, content: Table, plugins: dict[str, tuple[str, str]]) -> None:
    """Read the plugins of a version catalog"""
    versions = {
        alias: _read_version(version, {})
        for alias, version in as_table(content.get("versions")).items()
    }
    for alias, entry in as_table(content.get("plugins")).items():
        if isinstance(entry, str):
            name, _, version = entry.partition(":")
        else:
            table = as_table(entry)
            name, version = as_text(table.get("id")), _read_version(table.get("version"), versions)
        plugins[_accessor(catalog, "plugins", alias)] = (name, version or "unknown")


def _read_version(version: object, versions: dict[str, str]) -> str:
    """Read a version, which can be a reference or have several constraints"""
    if version is None or isinstance(version, str):
        return version or "unknown"
    table = as_table(version)
    if "ref" in table:
        return versions.get(as_text(table["ref"]), "unknown")
    for constraint in ("strictly", "require", "prefer"):
        if constraint in table:
            return as_text(table[constraint])
    return "unknown"
