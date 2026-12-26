# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Configuration module for the dependency scanner.

This module defines the configuration options for the dependency scanner, including
output directories, scanning depth, network settings, and database settings.
"""

from collections.abc import Collection
from pathlib import Path

from depscan.exceptions import ConfigurationError
from depscan.models.dependency import Scope
from depscan.services.registry_settings import RegistrySettings

# Maximum depth of dependencies that no lock file contains, whose versions are estimates
DEFAULT_DEPTH = 3
# Lock files of foreign projects could contain endless chains
MAX_LOCKED_DEPTH = 100


class Config:
    """Configuration for the dependency scanner"""

    def __init__(
        self,
        output_dir: Path,
        skip_dev_dependencies: bool = False,
        max_depth: int | None = None,
        timeout: float = 30,
        db_path: Path | None = None,
        rate_limit: float | None = None,
        max_queue_size: int = 10000,
        follow_symlinks: bool = False,
        use_lock_files: bool = True,
        detect_licenses: bool = True,
        include_scopes: Collection[Scope] | None = None,
        exclude: Collection[str] = (),
        registries: RegistrySettings | None = None,
        cache_days: float = 30,
        cache_only: bool = False,
    ) -> None:
        """
        Initialize the configuration

        Args:
            output_dir: Directory where scan results are saved
            skip_dev_dependencies: Whether to skip dev dependencies
            max_depth: Maximum depth for dependency scanning. By default, lock files are followed
                to the end, and other dependencies up to DEFAULT_DEPTH
            timeout: Timeout for API calls in seconds
            db_path: Path to SQLite database for caching dependencies
            rate_limit: Maximum requests per second and host, None for no general limit
            max_queue_size: Maximum number of dependencies waiting to be expanded
            follow_symlinks: Whether to search symlinked directories for project files
            use_lock_files: Whether to use the exact versions from lock files
            detect_licenses: Whether to download packages without published license and to
                detect it from their license files
            include_scopes: Scopes to report, None for all
            exclude: Patterns of files and directories that are not searched
            registries: Private registries
            cache_days: Maximum age of cached data in days
            cache_only: Whether to use only cached data instead of sending requests

        Raises:
            ConfigurationError: If a value is out of range
        """
        if max_depth is not None and max_depth < 1:
            raise ConfigurationError("max_depth must be at least 1")
        if timeout <= 0:
            raise ConfigurationError("timeout must be greater than 0")
        if rate_limit is not None and rate_limit <= 0:
            raise ConfigurationError("rate_limit must be greater than 0")
        if max_queue_size < 1:
            raise ConfigurationError("max_queue_size must be at least 1")

        self.output_dir = output_dir
        self.skip_dev_dependencies = skip_dev_dependencies
        self.max_depth = max_depth
        self.timeout = timeout
        self.db_path = db_path
        self.rate_limit = rate_limit
        self.max_queue_size = max_queue_size
        self.follow_symlinks = follow_symlinks
        self.use_lock_files = use_lock_files
        self.detect_licenses = detect_licenses
        self.exclude = tuple(exclude)
        self.registries = registries or RegistrySettings()
        if not 0 <= cache_days <= 36500:
            raise ConfigurationError("cache_days must be between 0 and 36500")
        self.cache_days = cache_days
        if cache_only and not db_path:
            raise ConfigurationError("cache_only needs db_path")
        self.cache_only = cache_only
        self.include_scopes = None if include_scopes is None else frozenset(include_scopes)
