# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Registries in the configuration of Cargo, which can also replace crates.io.

See https://doc.rust-lang.org/cargo/reference/source-replacement.html
"""

import os
from pathlib import Path
from urllib.parse import urlsplit

from depscan.models.dependency import ProjectType
from depscan.services.registry_settings import is_public_url
from depscan.utils.data import Table, as_table, as_text, parse_toml, read_text
from depscan.utils.paths import is_accessible

CRATES_IO_URL = "https://index.crates.io"
# Used if the registry depends on something that is not evaluated. It is never a known registry
UNCERTAIN_URL = "?"


def _identify(url: str) -> str:
    """Get the same address for all indexes of crates.io, and keep the protocol of others"""
    url = url.removeprefix("registry+").rstrip("/")
    address = url.removeprefix("sparse+")
    if is_public_url(ProjectType.CARGO, address):
        return CRATES_IO_URL
    # Cargo ignores some differences between addresses
    is_similar = "index.crates.io" in url.lower() or "rust-lang/crates.io-index" in url.lower()
    return UNCERTAIN_URL if is_similar else url


def _get_host(url: str) -> str | None:
    """Get the host of a registry, None if the address is invalid"""
    try:
        return urlsplit(url.removeprefix("sparse+")).hostname
    except ValueError:
        return None


def normalize_index(url: str) -> str:
    """
    Convert the address of a registry to a form that can be compared

    Args:
        url: Address in a file of Cargo

    Returns:
        URL without the protocol of Cargo, the same one for all addresses of crates.io
    """
    return _identify(url).removeprefix("sparse+")


class CargoConfig:
    """Files .cargo/config.toml of a project"""

    def __init__(self, manifest: Path, root: Path | None, follow_symlinks: bool = False) -> None:
        """
        Read the configuration that applies to a project file

        Args:
            manifest: Path to Cargo.toml
            root: Directory of the scanned project
            follow_symlinks: Whether symlinks out of the project are permitted

        Raises:
            ValueError: If a file is invalid
            OSError: If a file cannot be read
        """
        # Whether crates can come from anywhere
        self.is_open = False
        self._indexes: dict[str, str] = {}
        self._sources: dict[str, str] = {"crates-io": CRATES_IO_URL}
        self._targets: dict[str, str] = {}

        directory = manifest.resolve().parent
        for parent in (directory, *directory.parents):
            is_outside = root is not None and not parent.is_relative_to(root.resolve())
            if is_outside and parent == Path(os.path.expanduser("~")).resolve():
                continue  # Settings of the user are not read
            for name in ("config", "config.toml"):
                path = parent / ".cargo" / name
                if not path.is_file() and not path.is_symlink():
                    continue
                if is_outside:
                    self._add_outside(path, follow_symlinks)
                elif is_accessible(path, manifest, None if follow_symlinks else root):
                    self._add(parse_toml(read_text(path)))
                else:
                    self.is_open = True

    def _add_outside(self, path: Path, follow_symlinks: bool) -> None:
        """Add a file above the project, which must not prevent the scan"""
        try:
            if path.is_symlink() and not follow_symlinks:
                raise ValueError("symlink")
            self._add(parse_toml(read_text(path)))
        except (ValueError, OSError):
            self.is_open = True

    @staticmethod
    def _set(values: dict[str, str], key: str, value: str) -> None:
        """Add a value. The directory in which Cargo runs decides between different ones"""
        if values.setdefault(key, value) != value:
            values[key] = UNCERTAIN_URL

    def _add(self, data: Table) -> None:
        """Add the content of a file"""
        if any(key in data for key in ("include", "paths", "patch")):
            self.is_open = True
        for name, value in as_table(data.get("registries")).items():
            index = as_text(as_table(value).get("index"))
            if index:
                self._set(self._indexes, name, _identify(index))
        for name, value in as_table(data.get("source")).items():
            source = as_table(value)
            if "replace-with" in source:
                self._set(self._targets, name, as_text(source["replace-with"]))
            if "registry" in source:
                self._set(self._sources, name, _identify(as_text(source["registry"])))
            elif any(key in source for key in ("directory", "local-registry", "git")):
                self._set(self._sources, name, UNCERTAIN_URL)

    def get_index(self, name: str) -> str:
        """
        Get the address of a registry

        Args:
            name: Name of the registry in Cargo.toml

        Returns:
            URL, empty if it is not known
        """
        return CRATES_IO_URL if name == "crates-io" else self._indexes.get(name, "")

    def resolve(self, url: str) -> str:
        """
        Find the registry that is used instead of another one

        Args:
            url: Address of the registry in Cargo.toml or Cargo.lock

        Returns:
            URL of the registry from which Cargo downloads
        """
        if self.is_open or self._sources["crates-io"] != CRATES_IO_URL:
            return UNCERTAIN_URL
        url = _identify(url)
        known = {**self._indexes, **self._sources}
        for _ in range(len(self._targets) + 1):
            targets = set()
            for name, target in self._targets.items():
                source = known.get(name, UNCERTAIN_URL)
                if source == url:  # A source can have several names
                    targets.add(known.get(target, UNCERTAIN_URL))
                elif _get_host(source) in (None, _get_host(url)):
                    # Cargo could regard different notations of an address as the same one
                    return UNCERTAIN_URL
            if not targets:
                return url.removeprefix("sparse+")
            url = targets.pop()
            if targets or url == UNCERTAIN_URL:
                return UNCERTAIN_URL
        return UNCERTAIN_URL  # The sources replace each other
