# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Reading of Python requirements.

Python code is only parsed, never run.
"""

import ast
import configparser
import re
import shlex
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import (
    NamedTuple,
    cast,
)
from urllib.parse import urlsplit

from packaging.markers import InvalidMarker, Marker
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from depscan.models.dependency import Scope
from depscan.utils.data import Table, as_list, as_table, as_text, parse_toml, read_text
from depscan.utils.paths import is_relative
from depscan.utils.urls import strip_credentials

REQUIREMENTS_FILE = re.compile(r"(.*[-_.])?requirements([-_.].*)?\.(txt|in)", re.IGNORECASE)
_DEV_NAME = re.compile(
    r"(^|[-_.])"
    r"(dev|devel|develop|development|tests?|testing|lint|linting|docs?|typing|ci)"
    r"($|[-_.])",
    re.IGNORECASE,
)

# Python versions for which dependencies are reported
_PYTHON_VERSIONS = [f"3.{minor}" for minor in range(8, 16)]
_MARKER_TOKEN = re.compile(
    r"""\s*(\(|\)|and\b|or\b|(?:"[^"]*"|'[^']*'|[^\s()"']+|\s+(?!and\b|or\b))+)"""
)

_SHORT_OPTIONS = {
    "-i": "--index-url",
    "-f": "--find-links",
    "-r": "--requirement",
    "-c": "--constraint",
    "-e": "--editable",
}
_VALUE_OPTIONS = (
    *_SHORT_OPTIONS.values(),
    "--extra-index-url",
    "--pypi-url",  # Undocumented alias of --index-url
    "--no-binary",
    "--only-binary",
    "--trusted-host",
    "--use-feature",
    "--config-settings",
    "--global-option",
    "--hash",
)
_FLAGS = ("--no-index", "--pre", "--prefer-binary", "--require-hashes")
_INDEX_OPTIONS = ("--index-url", "--extra-index-url", "--find-links")
_MAX_INCLUDES = 100
_MAX_LINE_LENGTH = 5000


class PythonRequirement(NamedTuple):
    """Requirement of a project or package"""

    name: str
    specifier: str = ""
    extras: frozenset[str] = frozenset()
    source: str = ""  # URL or path if the package is not from PyPI
    scope: Scope = Scope.RUNTIME
    readable: bool = True


def unreadable(text: str, scope: Scope) -> PythonRequirement:
    """Create an entry for a requirement that cannot be interpreted"""
    return PythonRequirement(strip_credentials(text)[:100], scope=scope, readable=False)


def name_scope(name: str) -> Scope:
    """Derive the scope from the name of an extra or a requirements file"""
    return Scope.DEV if _DEV_NAME.search(name) else Scope.RUNTIME


def parse_requirement(text: str, scope: Scope) -> PythonRequirement:
    """
    Parse a requirement such as "requests[socks]>=2; python_version >= '3.8'"

    Args:
        text: Requirement
        scope: Scope of the requirement

    Returns:
        Requirement, marked as unreadable if it is invalid
    """
    try:
        parsed = Requirement(text)
    except InvalidRequirement:
        return unreadable(text, scope)
    return PythonRequirement(
        canonicalize_name(parsed.name),
        str(parsed.specifier),
        frozenset(canonicalize_name(extra) for extra in parsed.extras),
        strip_credentials(parsed.url or ""),
        scope,
    )


def select_requirements(requirements: Sequence[str], extras: frozenset[str]) -> list[str]:
    """
    Select the requirements of a package that apply for the requested extras

    Requirements for other operating systems are included, since the project may be used there.

    Args:
        requirements: Requirements from the package metadata
        extras: Requested extras; if empty, requirements without extra are selected, otherwise only
            those of the extras

    Returns:
        Selected requirements
    """
    selected: list[str] = []
    for text in requirements:
        try:
            marker = Requirement(text).marker
        except InvalidRequirement:
            marker = None
        without_extra = marker is None or _is_possible(str(marker), frozenset())
        if extras:
            if not without_extra and _is_possible(str(marker), extras):
                selected.append(text)
        elif without_extra:
            selected.append(text)
    return selected


def _is_possible(marker: str, extras: frozenset[str]) -> bool:
    """Check whether a marker can be true on any system with a supported Python version"""
    found: list[str] = _MARKER_TOKEN.findall(marker)
    tokens = [token.strip() for token in found]

    def parse_or() -> bool:
        result = parse_and()
        while tokens and tokens[0] == "or":
            tokens.pop(0)
            result = parse_and() or result
        return result

    def parse_and() -> bool:
        result = parse_atom()
        while tokens and tokens[0] == "and":
            tokens.pop(0)
            result = parse_atom() and result
        return result

    def parse_atom() -> bool:
        token = tokens.pop(0)
        if token != "(":
            return _is_atom_possible(token, extras)
        result = parse_or()
        tokens.pop(0)
        return result

    try:
        return parse_or()
    except (IndexError, RecursionError):
        return True


def _is_atom_possible(atom: str, extras: frozenset[str]) -> bool:
    """Check a single comparison of a marker"""
    extra = re.fullmatch(r"""extra\s*==\s*['"]([^'"]*)['"]""", atom)
    if extra:
        name: str = extra.group(1)
        return canonicalize_name(name) in extras
    if not atom.startswith(("python_version", "python_full_version")):
        return True
    try:
        marker = Marker(atom)
    except InvalidMarker:
        return True
    return any(
        marker.evaluate({"python_version": version, "python_full_version": f"{version}.99"})
        for version in _PYTHON_VERSIONS
    )


def read_requirements_file(path: Path, scope: Scope, root: Path) -> list[PythonRequirement]:
    """
    Read a requirements file, including the files it refers to

    Args:
        path: Path to the file
        scope: Scope of the requirements
        root: Directory of the project; files outside of it are not read

    Returns:
        Requirements

    Raises:
        ValueError: If a file is invalid
        OSError: If a file cannot be read
    """
    result: list[PythonRequirement] = []
    for _, option, value in _walk(path, root):
        if not option:
            result.append(_parse_line(value, scope))
        elif option == "--editable":
            # "-e ." is the project itself
            if value.partition("[")[0] not in (".", "./"):
                result.append(_parse_line(value, scope))
        elif option == "--requirement":
            result.append(unreadable(f"-r {value}", scope))
    return result


def _walk(path: Path, root: Path) -> Iterator[tuple[Path, str, str]]:
    """
    Read the lines of a requirements file and the files it includes

    Args:
        path: Path to the file
        root: Directory of the project; files outside of it are not read

    Yields:
        File, option (empty for requirements) and its value. The option -r is only returned if the
        file cannot be read
    """
    pending = [path]
    visited = set()
    while pending:
        current = pending.pop(0)
        if current.resolve() in visited:
            continue
        visited.add(current.resolve())
        if len(visited) > _MAX_INCLUDES:
            raise ValueError("too many included files")

        for line in _logical_lines(read_text(current)):
            if not line.startswith("-"):
                yield current, "", line
                continue
            for option, value in _split_options(line):
                if option == "--requirement" and _is_readable(current, value, root):
                    pending.append(current.parent / value)
                else:
                    yield current, option, value


def _split_options(line: str) -> Iterator[tuple[str, str]]:
    """
    Split a line with one or more options like pip does

    Args:
        line: Line of a requirements file

    Yields:
        Complete name of the option and its value, without flags. Everything that cannot be read
        counts as unknown index
    """
    try:
        words = shlex.split(line) if len(line) <= _MAX_LINE_LENGTH else []
    except ValueError:
        words = []
    if not words:
        yield "--index-url", ""
    while words:
        word = words.pop(0)
        if word.startswith("--"):
            name, separator, value = word.partition("=")
            # pip accepts abbreviations
            matches = [item for item in (*_VALUE_OPTIONS, *_FLAGS) if item.startswith(name)]
            option = name if name in matches or len(matches) != 1 else matches[0]
        else:
            option, value = _SHORT_OPTIONS.get(word[:2], word), word[2:]
            separator = value
        if option in _FLAGS:
            continue
        if option not in _VALUE_OPTIONS:
            yield "--index-url", ""  # Unknown options could also set an index
            continue
        if not separator:
            value = words.pop(0) if words else ""
        yield "--index-url" if option == "--pypi-url" else option, value


def _is_readable(referrer: Path, reference: str, root: Path) -> bool:
    """Check whether a file that is referred to is a requirements file of the project"""
    path = referrer.parent / reference
    return (
        is_relative(reference)
        and path.suffix in (".txt", ".in")
        and path.is_file()
        and path.resolve().is_relative_to(root.resolve())
    )


def read_constraints(path: Path, root: Path) -> dict[str, str]:
    """
    Get exact versions from a requirements file and its constraints files

    They also apply to transitive dependencies.

    Args:
        path: Path to the file
        root: Directory of the project; files outside of it are not read

    Returns:
        Dictionary of package names to versions
    """
    requirements = read_requirements_file(path, Scope.RUNTIME, root)
    for file_path, option, value in _walk(path, root):
        constraints = file_path.parent / value
        if option == "--constraint" and _is_readable(file_path, value, root):
            requirements.extend(read_requirements_file(constraints, Scope.RUNTIME, root))
    return {
        item.name: item.specifier.lstrip("=")
        for item in requirements
        if re.fullmatch(r"={2,3}[^,*]+", item.specifier)
    }


def _logical_lines(content: str) -> Iterator[str]:
    """Join continued lines and remove comments and options of single requirements"""
    for line in re.sub(r"\\\r?\n", " ", content).splitlines():
        line = re.sub(r"(^|\s)#.*", "", line).strip()
        line = re.sub(r"\s--(?:hash|config-settings|global-option)\b.*", "", line).strip()
        if line:
            yield line


def _parse_line(line: str, scope: Scope) -> PythonRequirement:
    """Parse a line of a requirements file, which can also be a path or URL"""
    if len(line) > _MAX_LINE_LENGTH:
        return unreadable(line, scope)
    is_path = line.startswith((".", "/", "file:")) or re.search(r"\.(whl|zip|tar\.gz)$", line)
    if " @ " in line or not (is_path or re.match(r"[a-z+]+://", line)):
        return parse_requirement(line, scope)
    source = line.partition(" ;")[0]
    fragment = source.partition("#")[2].split("&")
    egg = next((part[4:] for part in fragment if part.startswith("egg=")), "").partition("[")[0]
    name: str = canonicalize_name(egg) if egg else strip_credentials(source)
    prefix = "path:" if is_path and "://" not in source else ""
    return PythonRequirement(name, source=prefix + strip_credentials(source), scope=scope)


def read_pyproject(path: Path) -> list[PythonRequirement]:
    """
    Read the requirements from pyproject.toml in the standard format or that of Poetry

    Args:
        path: Path to the file

    Returns:
        Requirements

    Raises:
        ValueError: If the file is invalid
        OSError: If the file cannot be read
    """
    data = parse_toml(read_text(path))
    project = as_table(data.get("project"))
    tool = as_table(data.get("tool"))

    groups: list[tuple[Scope, object]] = [(Scope.RUNTIME, project.get("dependencies"))]
    for extra, items in as_table(project.get("optional-dependencies")).items():
        scope = Scope.DEV if name_scope(extra) is Scope.DEV else Scope.OPTIONAL
        groups.append((scope, items))
    # Groups are not published, so they are only needed for development
    groups.extend((Scope.DEV, items) for items in as_table(data.get("dependency-groups")).values())
    groups.append((Scope.DEV, as_table(tool.get("uv")).get("dev-dependencies")))
    groups.append((Scope.BUILD, as_table(data.get("build-system")).get("requires")))

    own_name = canonicalize_name(as_text(project.get("name")))
    sources = _read_uv_sources(tool)
    result: list[PythonRequirement] = []
    for scope, items in groups:
        for item in as_list(items):
            if isinstance(item, dict):
                continue  # {include-group = "name"}, all groups are read anyway
            requirement = parse_requirement(as_text(item), scope)
            if requirement.name == own_name:
                continue  # Combination of the project's own extras
            source = sources.get(requirement.name, "")
            result.append(requirement._replace(source=source) if source else requirement)

    poetry = as_table(tool.get("poetry"))
    result.extend(_read_table(as_table(poetry.get("dependencies")), Scope.RUNTIME))
    result.extend(_read_table(as_table(poetry.get("dev-dependencies")), Scope.DEV))
    for name, group in as_table(poetry.get("group")).items():
        scope = Scope.RUNTIME if name == "main" else Scope.DEV
        result.extend(_read_table(as_table(as_table(group).get("dependencies")), scope))
    return result


def _read_uv_sources(tool: Table) -> dict[str, str]:
    """Read the sources of packages that uv does not search in an index"""
    return {
        canonicalize_name(name): _table_source(as_table(value))
        for name, value in as_table(as_table(tool.get("uv")).get("sources")).items()
        if isinstance(value, dict)
    }


def read_pipfile(path: Path) -> list[PythonRequirement]:
    """
    Read the requirements from a Pipfile

    Args:
        path: Path to the file

    Returns:
        Requirements

    Raises:
        ValueError: If the file is invalid
        OSError: If the file cannot be read
    """
    data = parse_toml(read_text(path))
    result: list[PythonRequirement] = []
    for section, content in data.items():
        if section not in ("source", "requires", "scripts", "pipenv"):
            scope = Scope.RUNTIME if section == "packages" else Scope.DEV
            result.extend(_read_table(as_table(content), scope))
    return result


def _table_source(table: Table) -> str:
    """Get the source of a package from a table, empty if it is from a package index"""
    for key in ("git", "url", "path", "file"):
        if table.get(key):
            source = strip_credentials(as_text(table[key]))
            if key in ("path", "file"):
                return f"path:{source}"
            revision = as_text(table.get("rev") or table.get("tag") or table.get("branch"))
            prefix = "git+" if key == "git" and not source.startswith("git+") else ""
            directory = as_text(table.get("subdirectory"))
            return (
                prefix
                + source
                + (f"@{revision}" if revision else "")
                + (f"#subdirectory={directory}" if directory else "")
            )
    return "path:workspace" if table.get("workspace") is True else ""


def _read_table(table: Table, scope: Scope) -> Iterator[PythonRequirement]:
    """Read requirements in the format of Poetry and Pipenv: a table of names to versions"""
    for name, value in table.items():
        if name.lower() == "python":
            continue
        # Poetry permits several versions for different systems
        for item in as_list(value) if isinstance(value, list) else [value]:
            try:
                spec: Table = {"version": item} if isinstance(item, str) else as_table(item)
                yield PythonRequirement(
                    canonicalize_name(name),
                    convert_specifier(as_text(spec.get("version"))),
                    frozenset(canonicalize_name(as_text(e)) for e in as_list(spec.get("extras"))),
                    _table_source(spec),
                    (
                        Scope.OPTIONAL
                        if spec.get("optional") is True and scope is Scope.RUNTIME
                        else scope
                    ),
                )
            except ValueError:
                yield unreadable(name, scope)


def convert_specifier(text: str) -> str:
    """
    Convert a version constraint of Poetry to a standard version specifier

    Args:
        text: Constraint such as "^1.2" or "~1.2,!=1.2.5"

    Returns:
        Specifier such as ">=1.2,<2"
    """
    if "||" in text:
        text = text.rpartition("||")[2]  # Usually the newest alternative
    result: list[str] = []
    for part in (item.strip() for item in text.split(",")):
        match = re.fullmatch(r"(\^|~)\s*v?(\d+(?:\.\d+)*)(.*)", part)
        if part in ("", "*"):
            continue
        if match is None:
            result.append(part if part[0] in "<>=!~" else f"=={part}")
            continue
        operator: str = match.group(1)
        release: str = match.group(2)
        suffix: str = match.group(3)
        numbers = [int(number) for number in release.split(".")]
        index = min(1, len(numbers) - 1)
        if operator == "^":
            index = next((i for i, n in enumerate(numbers) if n > 0), len(numbers) - 1)
        upper = [*numbers[:index], numbers[index] + 1]
        result.append(f">={release}{suffix}")
        result.append(f"<{'.'.join(str(number) for number in upper)}")
    return ",".join(result)


class _SetuptoolsOptions(NamedTuple):
    """Requirements in the options of setuptools"""

    values: dict[str, list[str]]
    extras: dict[str, list[str]]
    failed: list[PythonRequirement]
    is_complete: bool = True


def read_setup_cfg(path: Path) -> list[PythonRequirement]:
    """
    Read the requirements from setup.cfg

    Args:
        path: Path to the file

    Returns:
        Requirements

    Raises:
        ValueError: If the file is invalid
        OSError: If the file cannot be read
    """
    options = _load_setup_cfg(path)
    return _read_setuptools(options.values, options.extras)


def _load_setup_cfg(path: Path) -> _SetuptoolsOptions:
    """Read the options from setup.cfg"""
    parser = configparser.RawConfigParser(strict=False)
    try:
        parser.read_string(read_text(path))
    except configparser.Error as e:
        raise ValueError(str(e)) from e

    values: dict[str, list[str]] = {}
    is_complete = True
    for option in ("install_requires", "setup_requires", "tests_require"):
        text: str = parser.get("options", option, fallback="")
        is_complete = is_complete and not text.startswith("file:")
        values[option] = text.splitlines()
    extras: dict[str, list[str]] = {}
    if parser.has_section("options.extras_require"):
        for extra in parser.options("options.extras_require"):
            requirements: str = parser.get("options.extras_require", extra)
            extras[extra] = requirements.splitlines()
    return _SetuptoolsOptions(values, extras, [], is_complete)


def _read_setuptools(
    values: dict[str, list[str]], extras: dict[str, list[str]]
) -> list[PythonRequirement]:
    """Convert the options of setuptools"""
    scopes = {
        "install_requires": Scope.RUNTIME,
        "setup_requires": Scope.BUILD,
        "tests_require": Scope.DEV,
    }
    groups = [(scopes[option], items) for option, items in values.items()]
    for extra, items in extras.items():
        scope = Scope.DEV if name_scope(extra.partition(":")[0]) is Scope.DEV else Scope.OPTIONAL
        groups.append((Scope.RUNTIME if extra.startswith(":") else scope, items))
    return [
        parse_requirement(item.strip(), scope)
        for scope, items in groups
        for item in items
        if item.strip() and not item.strip().startswith("#")
    ]


def read_setup_py(path: Path) -> list[PythonRequirement]:
    """
    Read the requirements from literal arguments in setup.py

    The file is not run. Values computed by code are reported as unreadable.

    Args:
        path: Path to the file

    Returns:
        Requirements

    Raises:
        ValueError: If the file is invalid
        OSError: If the file cannot be read
    """
    options = _load_setup_py(path)
    return _read_setuptools(options.values, options.extras) + options.failed


def _load_setup_py(path: Path) -> _SetuptoolsOptions:
    """Read the options from literal arguments in setup.py"""
    try:
        tree = ast.parse(read_text(path))
    except (SyntaxError, RecursionError, MemoryError) as e:
        raise ValueError(str(e)) from e

    constants: dict[str, ast.expr] = {}
    call: ast.Call | None = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            constants[node.targets[0].id] = node.value
        elif isinstance(node, ast.Call):
            function = node.func
            name = function.attr if isinstance(function, ast.Attribute) else ""
            if name == "setup" or (isinstance(function, ast.Name) and function.id == "setup"):
                call = node

    values: dict[str, list[str]] = {}
    extras: dict[str, list[str]] = {}
    failed: list[PythonRequirement] = []
    # Arguments can also be passed as dictionary, or be added by "pbr"
    is_complete = call is not None and not any(
        keyword.arg in (None, "pbr") for keyword in call.keywords
    )
    for keyword in call.keywords if call else []:
        option = keyword.arg or ""
        if option not in ("install_requires", "setup_requires", "tests_require", "extras_require"):
            continue
        value = keyword.value
        if isinstance(value, ast.Name):
            value = constants.get(value.id, value)
        try:
            literal: object = ast.literal_eval(value)
            if option == "extras_require":
                extras = {key: _text_list(items) for key, items in as_table(literal).items()}
            else:
                values[option] = _text_list(literal)
        except (ValueError, TypeError, RecursionError):
            scope = Scope.OPTIONAL if option == "extras_require" else Scope.RUNTIME
            failed.append(unreadable(f"{path.name}: {option}", scope))
    return _SetuptoolsOptions(values, extras, failed, is_complete)


def read_package(directory: Path, extras: frozenset[str]) -> list[PythonRequirement] | None:
    """
    Read the requirements of a package that is installed from its source code

    Args:
        directory: Directory with pyproject.toml, setup.cfg and setup.py
        extras: Requested extras; if empty, the requirements without extra are read, otherwise
            only those of the extras

    Returns:
        Requirements or None if they are not known without running code

    Raises:
        ValueError: If a file is invalid
        OSError: If a file cannot be read
    """
    pyproject = directory / "pyproject.toml"
    data = parse_toml(read_text(pyproject)) if pyproject.is_file() else {}
    tool = as_table(data.get("tool"))
    project = as_table(data.get("project"))
    poetry = as_table(tool.get("poetry"))
    key = "optional-dependencies" if extras else "dependencies"
    dynamic = as_list(project.get("dynamic"))

    if project and key not in dynamic:
        if not extras:
            return _read_static(as_list(project.get(key)), tool)
        groups: dict[str, list[object]] = {
            canonicalize_name(name): as_list(items)
            for name, items in as_table(project.get(key)).items()
        }
        return _read_static(
            _collect_extras(groups, extras, canonicalize_name(as_text(project.get("name")))), tool
        )
    if poetry.get("name") or poetry.get("dependencies"):
        return _read_poetry(poetry, extras)
    if key in as_table(as_table(tool.get("setuptools")).get("dynamic")):
        return None  # In other files

    result: list[PythonRequirement] = []
    is_known = False
    for name, load in (("setup.cfg", _load_setup_cfg), ("setup.py", _load_setup_py)):
        if not (directory / name).is_file():
            continue
        options = load(directory / name)
        if not options.is_complete:
            return None
        texts = [] if extras else options.values.get("install_requires", [])
        for extra, items in options.extras.items():
            # ":python_version < '3.9'" is a condition without an extra
            own_name = canonicalize_name(extra.partition(":")[0].strip())
            if own_name in extras or (not extras and not own_name):
                texts = [*texts, *items]
        is_known = is_known or name == "setup.py" or bool(options.values["install_requires"])
        result.extend(_read_static(_strip(texts), {}))
        result.extend(options.failed)
    # A setup.cfg can also contain only the settings of other tools
    return result if is_known else None


def _strip(lines: Sequence[str]) -> list[str]:
    """Remove empty lines and comments"""
    texts = [line.strip() for line in lines]
    return [text for text in texts if text and not text.startswith("#")]


def _collect_extras(
    groups: dict[str, list[object]], extras: frozenset[str], own_name: str
) -> list[object]:
    """Get the requirements of extras, which can refer to other extras of the same package"""
    result: list[object] = []
    pending = sorted(extras)
    visited: set[str] = set()
    while pending:
        extra = pending.pop(0)
        if extra in visited:
            continue
        visited.add(extra)
        for item in groups.get(extra, []):
            requirement = parse_requirement(as_text(item), Scope.RUNTIME)
            if requirement.readable and requirement.name == own_name:
                pending.extend(sorted(requirement.extras))
            else:
                result.append(item)
    return result


def _read_static(items: Sequence[object], tool: Table) -> list[PythonRequirement]:
    """Read requirements that can be needed on any system"""
    sources = _read_uv_sources(tool)
    texts = [as_text(item) for item in items]
    result = [
        parse_requirement(text, Scope.RUNTIME) for text in select_requirements(texts, frozenset())
    ]
    return [
        item._replace(source=sources[item.name]) if sources.get(item.name) else item
        for item in result
    ]


def _read_poetry(poetry: Table, extras: frozenset[str]) -> list[PythonRequirement]:
    """Read the requirements of a package in the format of Poetry"""
    main = as_table(as_table(as_table(poetry.get("group")).get("main")).get("dependencies"))
    requirements = [
        *_read_table(as_table(poetry.get("dependencies")), Scope.RUNTIME),
        *_read_table(main, Scope.RUNTIME),
    ]
    if not extras:
        return [item for item in requirements if item.scope is Scope.RUNTIME]
    names = {
        canonicalize_name(as_text(item))
        for extra, items in as_table(poetry.get("extras")).items()
        if canonicalize_name(extra) in extras
        for item in as_list(items)
    }
    return [item._replace(scope=Scope.RUNTIME) for item in requirements if item.name in names]


def _text_list(value: object) -> list[str]:
    """Convert a string, list or tuple to a list of strings"""
    if isinstance(value, str):
        return value.splitlines()
    if isinstance(value, tuple):
        value = list(cast(tuple[object, ...], value))
    return [as_text(item) for item in as_list(value)]


def is_pypi(url: str) -> bool:
    """Check whether the URL of a package index is that of PyPI"""
    if re.search(r"[\s\\]", url):
        return False
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return False
    return host in ("pypi.org", "pypi.python.org", "files.pythonhosted.org")


def uses_other_index(path: Path, root: Path, is_known: Callable[[str], bool] = is_pypi) -> bool:
    """
    Check whether packages can come from an index that is not searched

    Args:
        path: Path to a project file
        root: Directory of the project; files outside of it are not read
        is_known: Function that checks whether an index is searched

    Returns:
        True if the file configures another index or a directory with packages

    Raises:
        ValueError: If the file is invalid
        OSError: If the file cannot be read
    """
    if path.suffix in (".txt", ".in"):
        urls = _requirements_file_indexes(path, root)
    elif path.name == "Pipfile":
        urls = _index_urls(parse_toml(read_text(path)).get("source"))
    elif path.name == "pyproject.toml":
        tool = as_table(parse_toml(read_text(path)).get("tool"))
        uv = as_table(tool.get("uv"))
        urls = [
            *_index_urls(uv.get("index")),
            *_index_urls(as_table(tool.get("poetry")).get("source")),
            *_index_urls(as_table(tool.get("pdm")).get("source")),
        ]
        for table in (uv, as_table(uv.get("pip"))):
            index = as_text(table.get("index-url"))
            urls += [index] if index else []
            urls += _text_list(table.get("extra-index-url"))
            urls += _text_list(table.get("find-links"))
    else:
        return False
    return not all(map(is_known, urls))


def _requirements_file_indexes(path: Path, root: Path) -> list[str]:
    """Get the indexes from a requirements file and all files it refers to"""
    urls: list[str] = []
    pending = [path]
    visited: set[Path] = set()
    while pending:
        current = pending.pop()
        if current.resolve() in visited:
            continue
        visited.add(current.resolve())
        if len(visited) > _MAX_INCLUDES:
            raise ValueError("too many included files")
        for file_path, option, value in _walk(current, root):
            constraints = file_path.parent / value
            if option in _INDEX_OPTIONS:
                urls.append(value)
            elif option == "--constraint" and _is_readable(file_path, value, root):
                pending.append(constraints)
            elif option in ("--constraint", "--requirement"):
                urls.append("")  # The file can contain other indexes
    return urls


def _index_urls(sources: object) -> list[str]:
    """Get the URLs of package indexes"""
    urls = [as_text(as_table(source).get("url")) for source in as_list(sources)]
    return [url for url in urls if url]  # Poetry permits PyPI without URL
