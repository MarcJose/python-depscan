# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Database service for caching dependency information.

This module provides functionality to store and retrieve dependency information from an SQLite
database, allowing for faster subsequent scans by avoiding the need to re-download and re-analyze
dependencies that have already been processed.
"""

import random
import sqlite3
import time
from collections.abc import Callable, Collection
from pathlib import Path
from typing import TypeVar, cast

from depscan.models.dependency import Dependency, License, LicenseSource, ProjectType, Scope
from depscan.utils.logger import Logger

T = TypeVar("T")

DEFAULT_MAX_AGE_DAYS = 30.0


def _fetch_all(cursor: sqlite3.Cursor) -> list[tuple[object, ...]]:
    """Fetch all rows, whose values are not typed"""
    return cast(list[tuple[object, ...]], cursor.fetchall())


def _fetch_one(cursor: sqlite3.Cursor) -> tuple[object, ...] | None:
    """Fetch the first row"""
    return next(iter(_fetch_all(cursor)), None)


def _fetch_id(cursor: sqlite3.Cursor) -> int | None:
    """Fetch the ID in the first column of the first row"""
    row = _fetch_one(cursor)
    return row[0] if row and isinstance(row[0], int) else None


def _optional_text(value: object) -> str | None:
    """Convert a value that can be NULL"""
    return None if value is None else str(value)


class DatabaseService:
    """Service for storing and retrieving dependency information from SQLite database"""

    def __init__(
        self,
        db_path: Path,
        timeout: float = 60.0,
        max_retries: int = 5,
        logger: Logger | None = None,
        get_variant: Callable[[ProjectType], str] | None = None,
        max_age_days: float = DEFAULT_MAX_AGE_DAYS,
    ) -> None:
        """
        Initialize the database service

        Args:
            db_path: Path to the SQLite database file
            timeout: SQLite timeout in seconds
            max_retries: Maximum number of retries for locked database
            logger: Logger instance
            get_variant: Function that returns a suffix for data from private registries, which must
                not be used for projects with other registries
            max_age_days: Older data is ignored, since licenses can be corrected and other versions
                can match the ranges of dependencies
        """
        self.db_path = db_path
        self.timeout = timeout
        self.max_retries = max_retries
        self.logger = logger or Logger()
        self._get_variant = get_variant
        # Packages read from the database, which must keep their age when they are stored again
        self._loaded: set[Dependency] = set()
        # Data stored from now on is always used
        self._oldest = time.time() - max_age_days * 24 * 60 * 60
        self._create_tables_if_not_exist()

    def _get_key(self, project_type: ProjectType) -> str:
        """Get the name under which packages of an ecosystem are stored"""
        value: str = project_type.value
        return value + (self._get_variant(project_type) if self._get_variant else "")

    def _get_connection(self) -> sqlite3.Connection:
        """
        Get a database connection with appropriate timeout settings

        Returns:
            SQLite database connection
        """
        return sqlite3.connect(
            self.db_path,
            timeout=self.timeout,
            isolation_level="EXCLUSIVE",  # Use exclusive transactions
        )

    def _execute_with_retry(self, callback: Callable[[sqlite3.Connection], T]) -> T:
        """
        Execute a database operation with retry logic for handling locks

        Args:
            callback: Function to execute that takes a connection

        Returns:
            The result of the callback function
        """
        retries = 0
        last_error: sqlite3.OperationalError | None = None

        while retries < self.max_retries:
            try:
                conn = self._get_connection()
                try:
                    return callback(conn)
                finally:
                    conn.close()
            except sqlite3.OperationalError as e:
                if "database is locked" in str(e):
                    last_error = e
                    retries += 1
                    # Exponential backoff with jitter
                    sleep_time = 2.0**retries * 0.1 + (random.random() * 0.1)  # noqa: S311
                    self.logger.warning(
                        f"Database locked, retrying in {sleep_time:.2f} seconds "
                        f"(attempt {retries}/{self.max_retries})"
                    )
                    time.sleep(sleep_time)
                else:
                    raise

        # All retries failed
        raise last_error or sqlite3.OperationalError(
            "Failed to access database after maximum retries"
        )

    def _create_tables_if_not_exist(self) -> None:
        """Create database tables if they don't exist"""

        def create_tables(conn: sqlite3.Connection) -> None:
            cursor = conn.cursor()

            # The tables "dependencies" and "licenses" of older versions are ignored: they
            # contain incomplete trees and neither scopes nor license sources
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS packages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                version TEXT NOT NULL,
                project_type TEXT NOT NULL,
                repository_url TEXT,
                scanned INTEGER NOT NULL DEFAULT 0,
                includes_dev INTEGER NOT NULL DEFAULT 0,
                UNIQUE (name, version, project_type)
            )
            """)

            cursor.execute("""
            CREATE TABLE IF NOT EXISTS package_licenses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                package_id INTEGER NOT NULL REFERENCES packages (id),
                name TEXT NOT NULL,
                url TEXT,
                spdx_id TEXT,
                source TEXT NOT NULL
            )
            """)

            cursor.execute("""
            CREATE TABLE IF NOT EXISTS package_dependencies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                parent_id INTEGER NOT NULL REFERENCES packages (id),
                child_id INTEGER NOT NULL REFERENCES packages (id),
                scope TEXT NOT NULL,
                UNIQUE (parent_id, child_id)
            )
            """)

            # Versions in the index of crates.io, which are needed to find the enabled features
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS crates (
                name TEXT NOT NULL,
                version TEXT NOT NULL,
                entry TEXT NOT NULL,
                stored_at REAL NOT NULL,
                PRIMARY KEY (name, version)
            )
            """)

            # Added later. Data without time is seen as too old
            columns = [row[1] for row in _fetch_all(cursor.execute("PRAGMA table_info(packages)"))]
            for column in ("stored_at", "expanded_at"):
                if column not in columns:
                    cursor.execute(
                        f"ALTER TABLE packages ADD COLUMN {column} REAL NOT NULL DEFAULT 0"
                    )
            conn.commit()

        self._execute_with_retry(create_tables)

    def _store_package(self, conn: sqlite3.Connection, dependency: Dependency) -> int:
        """Insert or update a package with its licenses and return its ID"""
        name, version = dependency.name, dependency.version
        project_type = self._get_key(dependency.project_type)
        if dependency in self._loaded:
            existing = _fetch_id(
                conn.execute(
                    "SELECT id FROM packages WHERE name = ? AND version = ? AND project_type = ?",
                    (name, version, project_type),
                )
            )
            if existing is not None:
                return existing
        conn.execute(
            """
            INSERT INTO packages (name, version, project_type, repository_url, stored_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (name, version, project_type) DO UPDATE
            SET repository_url = excluded.repository_url, stored_at = excluded.stored_at
            """,
            (name, version, project_type, dependency.repository_url, time.time()),
        )
        package_id = _fetch_id(
            conn.execute(
                "SELECT id FROM packages WHERE name = ? AND version = ? AND project_type = ?",
                (name, version, project_type),
            )
        )
        if package_id is None:
            raise sqlite3.DatabaseError(f"{name}@{version} was not stored")

        conn.execute("DELETE FROM package_licenses WHERE package_id = ?", (package_id,))
        conn.executemany(
            """
            INSERT INTO package_licenses (package_id, name, url, spdx_id, source)
            VALUES (?, ?, ?, ?, ?)
            """,
            [
                (package_id, lic.name, lic.url, lic.spdx_id, lic.source.value)
                for lic in dependency.licenses
            ],
        )
        return package_id

    def store_dependency(self, dependency: Dependency, includes_dev: bool) -> None:
        """
        Store a dependency with its direct dependencies

        Must only be called if the direct dependencies are known. Nothing is stored if license
        information is missing, so that temporary failures are not kept.

        Args:
            dependency: The dependency to store
            includes_dev: Whether development dependencies are included
        """
        for package in [dependency, *dependency.dependencies]:
            if any(lic.source is LicenseSource.UNKNOWN for lic in package.licenses):
                self.logger.debug(
                    f"Not caching {dependency.name}@{dependency.version}: "
                    f"license of {package.name}@{package.version} is unknown"
                )
                return

        def store(conn: sqlite3.Connection) -> None:
            parent_id = self._store_package(conn, dependency)
            conn.execute(
                "UPDATE packages SET scanned = 1, includes_dev = ?, expanded_at = ? WHERE id = ?",
                (int(includes_dev), time.time(), parent_id),
            )
            conn.execute("DELETE FROM package_dependencies WHERE parent_id = ?", (parent_id,))
            for nested in dependency.dependencies:
                child_id = parent_id if nested == dependency else self._store_package(conn, nested)
                conn.execute(
                    "INSERT INTO package_dependencies (parent_id, child_id, scope) "
                    "VALUES (?, ?, ?)",
                    (parent_id, child_id, nested.scope.value),
                )
            conn.commit()

        self._execute_with_retry(store)

    def _load_package(
        self,
        conn: sqlite3.Connection,
        package_id: int,
        scope: Scope,
    ) -> Dependency:
        """Load a package with its licenses but without its dependencies"""
        package = _fetch_one(
            conn.execute(
                "SELECT name, version, project_type, repository_url FROM packages WHERE id = ?",
                (package_id,),
            )
        )
        if package is None:
            raise sqlite3.DatabaseError(f"package {package_id} is missing")
        rows = _fetch_all(
            conn.execute(
                """
                SELECT name, url, spdx_id, source FROM package_licenses
                WHERE package_id = ? ORDER BY id
                """,
                (package_id,),
            )
        )
        return Dependency(
            name=str(package[0]),
            version=str(package[1]),
            project_type=ProjectType(str(package[2]).partition("@")[0]),
            repository_url=_optional_text(package[3]),
            licenses=[
                License(
                    str(name), _optional_text(url), _optional_text(spdx_id), LicenseSource(source)
                )
                for name, url, spdx_id, source in rows
            ],
            scope=scope,
        )

    def store_package(self, dependency: Dependency) -> None:
        """
        Store a package without its dependencies, unless its license is unknown

        Args:
            dependency: The package to store
        """
        if dependency in self._loaded or any(
            lic.source is LicenseSource.UNKNOWN for lic in dependency.licenses
        ):
            return

        def store(conn: sqlite3.Connection) -> None:
            self._store_package(conn, dependency)
            conn.commit()

        self._execute_with_retry(store)

    def get_package(self, name: str, version: str, project_type: ProjectType) -> Dependency | None:
        """
        Retrieve a package without its dependencies

        Args:
            name: Name of the package
            version: Version of the package
            project_type: Type of the project

        Returns:
            The package or None if it has not been stored or is too old
        """

        def load(conn: sqlite3.Connection) -> Dependency | None:
            package_id = _fetch_id(
                conn.execute(
                    "SELECT id FROM packages WHERE name = ? AND version = ? AND project_type = ? "
                    "AND stored_at >= ?",
                    (name, version, self._get_key(project_type), self._oldest),
                )
            )
            if package_id is None:
                return None
            return self._load_package(conn, package_id, Scope.RUNTIME)

        package = self._execute_with_retry(load)
        if package is not None:
            self._loaded.add(package)
        return package

    def load_packages(self) -> list[Dependency]:
        """
        Retrieve all packages without their dependencies

        Returns:
            Packages from the current registries that are not too old
        """
        keys = {self._get_key(project_type) for project_type in ProjectType}

        def load(conn: sqlite3.Connection) -> list[Dependency]:
            rows = _fetch_all(
                conn.execute(
                    "SELECT id, project_type FROM packages WHERE stored_at >= ?", (self._oldest,)
                )
            )
            return [
                self._load_package(conn, package_id, Scope.RUNTIME)
                for package_id, key in rows
                if isinstance(package_id, int) and key in keys
            ]

        return self._execute_with_retry(load)

    def get_dependency(
        self, name: str, version: str, project_type: ProjectType, include_dev: bool
    ) -> Dependency | None:
        """
        Retrieve a dependency with its direct dependencies

        Args:
            name: Name of the dependency
            version: Version of the dependency
            project_type: Type of the project
            include_dev: Whether development dependencies are required

        Returns:
            The dependency, or None if its direct dependencies have not been stored
        """

        def load(conn: sqlite3.Connection) -> Dependency | None:
            package_id = _fetch_id(
                conn.execute(
                    """
                SELECT id FROM packages
                WHERE name = ? AND version = ? AND project_type = ?
                AND scanned = 1 AND includes_dev >= ? AND expanded_at >= ?
                """,
                    (
                        name,
                        version,
                        self._get_key(project_type),
                        int(include_dev),
                        self._oldest,
                    ),
                )
            )
            if package_id is None:
                return None

            dependency = self._load_package(conn, package_id, Scope.RUNTIME)
            children = _fetch_all(
                conn.execute(
                    "SELECT child_id, scope FROM package_dependencies "
                    "WHERE parent_id = ? ORDER BY id",
                    (package_id,),
                )
            )
            for child_id, scope in children:
                if isinstance(child_id, int) and (include_dev or Scope(scope) is not Scope.DEV):
                    nested = self._load_package(conn, child_id, Scope(scope))
                    dependency.dependencies.append(nested)
            return dependency

        try:
            found = self._execute_with_retry(load)
            self._loaded.update(found.dependencies if found else [])
            return found
        except Exception as e:
            self.logger.error(f"Error retrieving dependency {name}@{version} from database: {e!s}")
            return None

    def load_crates(self, keys: Collection[tuple[str, str]]) -> dict[tuple[str, str], str]:
        """
        Retrieve versions in the index of crates.io

        Args:
            keys: Names and versions of the crates

        Returns:
            Stored entries as JSON that are not too old
        """

        def load(conn: sqlite3.Connection) -> dict[tuple[str, str], str]:
            result: dict[tuple[str, str], str] = {}
            for name, version in keys:
                row = _fetch_one(
                    conn.execute(
                        "SELECT entry FROM crates WHERE name = ? AND version = ? "
                        "AND stored_at >= ?",
                        (name, version, self._oldest),
                    )
                )
                if row is not None:
                    result[name, version] = str(row[0])
            return result

        try:
            return self._execute_with_retry(load)
        except sqlite3.Error as e:
            self.logger.warning(f"Could not read crates from the database: {e}")
            return {}

    def store_crates(self, entries: dict[tuple[str, str], str]) -> None:
        """
        Store versions in the index of crates.io

        Args:
            entries: Entries as JSON by the names and versions of the crates
        """

        def store(conn: sqlite3.Connection) -> None:
            conn.executemany(
                "INSERT OR REPLACE INTO crates (name, version, entry, stored_at) "
                "VALUES (?, ?, ?, ?)",
                [(*key, entry, time.time()) for key, entry in entries.items()],
            )
            conn.commit()

        try:
            self._execute_with_retry(store)
        except sqlite3.Error as e:
            self.logger.warning(f"Could not store crates in the database: {e}")

    def optimize_database(self) -> None:
        """Remove data that is too old, and run VACUUM and other optimizations on the database"""

        def optimize_transaction(conn: sqlite3.Connection) -> None:
            cursor = conn.cursor()
            # Dependencies are stored together with their parent, so that they are never older
            cursor.execute("UPDATE packages SET scanned = 0 WHERE expanded_at < ?", (self._oldest,))
            cursor.execute("DELETE FROM packages WHERE stored_at < ?", (self._oldest,))
            cursor.execute("DELETE FROM crates WHERE stored_at < ?", (self._oldest,))
            cursor.execute(
                "DELETE FROM package_dependencies "
                "WHERE parent_id NOT IN (SELECT id FROM packages WHERE scanned = 1)"
            )
            cursor.execute(
                "DELETE FROM package_licenses WHERE package_id NOT IN (SELECT id FROM packages)"
            )
            conn.commit()
            cursor.execute("PRAGMA optimize")
            cursor.execute("VACUUM")
            conn.commit()

        try:
            self.logger.info("Starting database optimization...")
            self._execute_with_retry(optimize_transaction)
            self.logger.info("Database optimized successfully")
        except Exception as e:
            self.logger.error(f"Error optimizing database: {e!s}")
