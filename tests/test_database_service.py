# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for the SQLite cache."""

import sqlite3
import time
from pathlib import Path

import pytest

from depscan.models.dependency import Dependency, License, LicenseSource, ProjectType, Scope
from depscan.services.database_service import DatabaseService
from depscan.utils.logger import Logger


@pytest.fixture
def database(tmp_path: Path) -> DatabaseService:
    return DatabaseService(tmp_path / "db", timeout=0, logger=Logger("CRITICAL"))


def package(name: str, scope: Scope = Scope.RUNTIME) -> Dependency:
    licenses = [License("MIT", "https://example.com", "MIT", LicenseSource.DETECTED)]
    return Dependency(name, "1", ProjectType.NPM, "https://example.com/r", licenses, scope=scope)


def test_round_trip(database: DatabaseService) -> None:
    parent = package("a")
    parent.dependencies = [package("b", Scope.OPTIONAL), package("c", Scope.DEV)]
    database.store_dependency(parent, includes_dev=True)

    loaded = database.get_dependency("a", "1", ProjectType.NPM, include_dev=True)

    assert loaded is not None
    assert loaded.licenses == parent.licenses
    assert loaded.repository_url == parent.repository_url
    assert [(d.name, d.scope) for d in loaded.dependencies] == [
        ("b", Scope.OPTIONAL),
        ("c", Scope.DEV),
    ]
    without_dev = database.get_dependency("a", "1", ProjectType.NPM, include_dev=False)
    assert without_dev is not None and [d.name for d in without_dev.dependencies] == ["b"]
    # The dependencies of "b" are not known
    assert database.get_dependency("b", "1", ProjectType.NPM, include_dev=False) is None
    assert database.get_package("b", "1", ProjectType.NPM) is not None


def test_locked_database_is_retried(
    database: DatabaseService, tmp_path: Path, no_waiting: list[float]
) -> None:
    connection = sqlite3.connect(tmp_path / "db", isolation_level=None)
    connection.execute("BEGIN EXCLUSIVE")

    with pytest.raises(sqlite3.OperationalError, match="locked"):
        database.store_package(package("a"))
    connection.close()

    assert len(no_waiting) == 5
    database.store_package(package("a"))
    assert database.get_package("a", "1", ProjectType.NPM) is not None


def test_optimize_keeps_data(database: DatabaseService) -> None:
    database.store_package(package("a"))
    database.optimize_database()

    assert database.get_package("a", "1", ProjectType.NPM) is not None


def test_old_data_is_not_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def load(days: float) -> list[bool]:
        service = DatabaseService(tmp_path / "db", logger=Logger("CRITICAL"), max_age_days=days)
        found = service.get_dependency("a", "1", ProjectType.NPM, include_dev=False)
        return [service.get_package("a", "1", ProjectType.NPM) is not None, found is not None]

    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now - 10 * 24 * 60 * 60)
    DatabaseService(tmp_path / "db", logger=Logger("CRITICAL")).store_dependency(
        package("a"), includes_dev=False
    )
    monkeypatch.setattr(time, "time", lambda: now)

    assert load(11) == [True, True]
    assert load(9) == [False, False]
    assert load(0) == [False, False]
    # The dependencies remain old if only the package itself is stored again
    service = DatabaseService(tmp_path / "db", max_age_days=0)
    service.store_package(package("a"))
    assert load(9) == [True, False]
    assert service.get_package("a", "1", ProjectType.NPM) is not None


def test_databases_without_times_are_extended(tmp_path: Path) -> None:
    DatabaseService(tmp_path / "db", logger=Logger("CRITICAL")).store_package(package("a"))
    with sqlite3.connect(tmp_path / "db") as connection:
        connection.execute("ALTER TABLE packages DROP COLUMN stored_at")
        connection.execute("ALTER TABLE packages DROP COLUMN expanded_at")
    connection.close()

    service = DatabaseService(tmp_path / "db", logger=Logger("CRITICAL"))

    assert service.get_package("a", "1", ProjectType.NPM) is None
    service.store_package(package("a"))
    assert service.get_package("a", "1", ProjectType.NPM) is not None


def test_optimize_removes_old_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "deps.db"
    now = time.time()
    database = DatabaseService(path, logger=Logger("CRITICAL"))
    old, shared, new = package("old"), package("shared"), package("new")
    old.dependencies = [shared]
    shared.dependencies = [old]
    new.dependencies = [shared]
    monkeypatch.setattr(time, "time", lambda: now - 40 * 24 * 60 * 60)
    database.store_dependency(old, includes_dev=False)
    database.store_dependency(shared, includes_dev=False)
    monkeypatch.setattr(time, "time", lambda: now)
    database.store_dependency(new, includes_dev=False)

    database.optimize_database()

    assert {item.name for item in database.load_packages()} == {"shared", "new"}
    found = database.get_dependency("new", "1", ProjectType.NPM, False)
    assert found and [item.name for item in found.dependencies] == ["shared"]
    with sqlite3.connect(path) as connection:
        for table, count in (("packages", 2), ("package_licenses", 2), ("package_dependencies", 1)):
            assert connection.execute(f"SELECT count(*) FROM {table}").fetchone() == (count,)
