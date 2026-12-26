# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Reads the registries from the configuration files of npm and Yarn"""

import re
from collections.abc import Iterator
from pathlib import Path

from depscan.utils.data import as_table, as_text, parse_yaml, read_text
from depscan.utils.paths import is_accessible

# registry=https://example.com and @scope:registry=https://example.com. Yarn 1 uses a space
_REGISTRY = re.compile(
    r"""["']?(?:(@[A-Za-z0-9~_][\w.~-]{0,100}):)?registry["']?(?:\s*=|\s)(.*)""", re.ASCII
)
# Everything that npm could understand as such a key
_KEY = re.compile(r"""(?:^|[:\s"'])registry\b[^\w=-]*(?:=|\s|$)""", re.IGNORECASE)
_QUOTED = re.compile(r"""(["'])(.*)\1""")
MAX_LINE_LENGTH = 1000


def _read_yarn(content: str) -> Iterator[tuple[str, str]]:
    """Read .yarnrc.yml of Yarn 2 and later"""
    data = parse_yaml(content)
    server = as_text(data.get("npmRegistryServer"))
    if server:
        yield "", server
    for scope, value in as_table(data.get("npmScopes")).items():
        server = as_text(as_table(value).get("npmRegistryServer"))
        if server:
            yield f"@{scope}", server


def _read_npm(content: str) -> Iterator[tuple[str, str]]:
    """Read .npmrc or .yarnrc, which can also contain access data"""
    for line in content.removeprefix("\ufeff").splitlines():
        line = line.strip()
        if line.startswith((";", "#")):
            continue
        # npm decodes keys with escapes and variables, which could then name another registry
        key = line.partition("=")[0]
        is_encoded = "\\" in key or "${" in key
        is_readable = len(line) <= MAX_LINE_LENGTH and not is_encoded
        match = _REGISTRY.fullmatch(line) if is_readable else None
        if match is None:
            # Settings that cannot be read could name another registry
            if is_encoded or _KEY.search(f"{key}="):
                yield "", ""
            continue
        scope: str | None = match.group(1)
        value: str = match.group(2)
        value = value.strip()
        quoted = _QUOTED.fullmatch(value)
        value = quoted.group(2) if quoted else re.sub(r"[;#].*", "", value).strip()
        yield scope or "", value


def find_npm_registries(manifest: Path, root: Path | None) -> list[tuple[str, str]]:
    """
    Find the registries that are configured for a package.json

    Args:
        manifest: Path to the package.json file
        root: Directory of the scanned project, None to read files from everywhere

    Returns:
        Scopes, which are empty for all other packages, and URLs. The URL is empty if a file cannot
        be read
    """
    result: list[tuple[str, str]] = []
    directory = manifest.resolve().parent
    for parent in (directory, *directory.parents):
        for name in (".npmrc", ".yarnrc", ".yarnrc.yml"):
            path = parent / name
            if not path.is_file():
                continue
            if not is_accessible(path, manifest, root):
                result.append(("", ""))
                continue
            try:
                content = read_text(path)
                result.extend(_read_yarn(content) if name.endswith("yml") else _read_npm(content))
            except (OSError, ValueError):
                result.append(("", ""))
    return result
