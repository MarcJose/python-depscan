# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for retries and rate limits."""

from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
import requests

from depscan.utils.http_client import HttpClient
from depscan.utils.logger import Logger


def respond(monkeypatch: pytest.MonkeyPatch, *results: int | Exception) -> list[Any]:
    """Return the given status codes or raise the given errors, one per request."""
    pending = list(results)
    calls: list[Any] = []

    def get(url: str, **kwargs: Any) -> requests.Response:
        calls.append(kwargs)
        result = pending.pop(0)
        if isinstance(result, Exception):
            raise result
        response = requests.Response()
        response.status_code = result
        if result == 429:
            response.headers["Retry-After"] = "7"
        return response

    monkeypatch.setattr(requests, "get", get)
    return calls


def test_temporary_failures_are_retried(
    monkeypatch: pytest.MonkeyPatch, no_waiting: list[float]
) -> None:
    calls = respond(monkeypatch, 429, requests.ConnectionError(), 200)

    response = HttpClient(timeout=12, logger=Logger("CRITICAL")).get("https://example.com")

    assert response.status_code == 200
    assert [call["timeout"] for call in calls] == [12, 12, 12]
    assert no_waiting == [7.0, 2.0]


def test_permanent_failures_are_not_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = respond(monkeypatch, 404)

    assert HttpClient(logger=Logger("CRITICAL")).get("https://example.com").status_code == 404
    assert len(calls) == 1


def test_last_failure_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    client = HttpClient(max_attempts=2, logger=Logger("CRITICAL"))

    respond(monkeypatch, 503, 503)
    assert client.get("https://example.com").status_code == 503
    respond(monkeypatch, requests.Timeout(), requests.Timeout())
    with pytest.raises(requests.Timeout):
        client.get("https://example.com")


@pytest.mark.parametrize(
    "rate_limit, url, expected",
    [
        (None, "https://example.com/a", []),
        (2, "https://example.com/a", [0.5]),
        (None, "https://crates.io/api", [1.0]),
        (10, "https://crates.io/api", [1.0]),
    ],
)
def test_rate_limit(
    monkeypatch: pytest.MonkeyPatch,
    no_waiting: list[float],
    rate_limit: Any,
    url: str,
    expected: list[float],
) -> None:
    respond(monkeypatch, 200, 200)
    client = HttpClient(rate_limit=rate_limit, logger=Logger("CRITICAL"))

    client.get(url)
    client.get(url)

    assert no_waiting == [pytest.approx(delay, abs=0.05) for delay in expected]


def test_rate_limit_applies_to_all_threads(monkeypatch: pytest.MonkeyPatch) -> None:
    waited: list[float] = []
    monkeypatch.setattr("time.sleep", waited.append)
    monkeypatch.setattr("time.monotonic", lambda: 100.0)
    respond(monkeypatch, 200, 200, 200, 200)
    client = HttpClient(rate_limit=2, logger=Logger("CRITICAL"))

    with ThreadPoolExecutor(4) as executor:
        list(executor.map(client.get, ["https://example.com"] * 4))

    assert sorted(waited) == [0.5, 1.0, 1.5]
