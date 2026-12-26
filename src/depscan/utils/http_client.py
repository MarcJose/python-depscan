# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
HTTP client shared by all services.

It applies the configured timeout, retries temporary failures and limits the request rate per host.
"""

import threading
import time
from collections.abc import Callable, Iterator
from urllib.parse import urlsplit

import requests
from requests.auth import AuthBase

from depscan.utils.data import Table
from depscan.utils.logger import Logger

# crates.io rejects requests without a descriptive user agent
HEADERS = {"User-Agent": "dependency-scanner"}

# Minimum seconds between requests; crates.io allows one API request per second
HOST_INTERVALS = {"crates.io": 1.0}

RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
MAX_RETRY_DELAY = 60.0
CHUNK_SIZE = 64 * 1024


class _HeaderAuth(AuthBase):
    """Sets the header here, because requests would replace it with data from ~/.netrc otherwise"""

    def __init__(self, value: str) -> None:
        self._value = value

    def __call__(self, r: requests.PreparedRequest) -> requests.PreparedRequest:
        r.headers["Authorization"] = self._value
        return r


class HttpClient:
    """Client for requests to package registries"""

    def __init__(
        self,
        timeout: float = 30,
        max_attempts: int = 3,
        rate_limit: float | None = None,
        logger: Logger | None = None,
        authorize: Callable[[str], str | None] | None = None,
        is_offline: bool = False,
    ) -> None:
        """
        Initialize the client

        Args:
            timeout: Timeout per request in seconds
            max_attempts: Number of attempts for temporary failures
            rate_limit: Maximum requests per second and host, None for no general limit
            logger: Logger instance
            authorize: Function that returns the access data for a URL
            is_offline: Whether all requests fail without being sent
        """
        self.timeout = timeout
        self.max_attempts = max_attempts
        self.interval = 1 / rate_limit if rate_limit else 0.0
        self.logger = logger or Logger()
        self.authorize = authorize
        self.is_offline = is_offline
        self._last_request: dict[str, float] = {}
        # Requests can be sent by several threads
        self._lock = threading.Lock()

    def get(self, url: str, accept: str | None = None) -> requests.Response:
        """
        Send a GET request

        Args:
            url: URL to request
            accept: Requested media type

        Returns:
            Response, which can have an error status

        Raises:
            requests.RequestException: If no response was received after all attempts
        """
        headers = {**HEADERS, "Accept": accept} if accept else HEADERS
        value = self.authorize(url) if self.authorize else None
        # The header is not sent to another host if the server redirects the request
        auth = _HeaderAuth(value) if value else None
        return self._send(
            url, lambda: requests.get(url, headers=headers, timeout=self.timeout, auth=auth)
        )

    def download(self, url: str, max_size: int) -> bytes:
        """
        Download a file, which is not read completely if it is too large

        Args:
            url: URL of the file
            max_size: Maximum size in bytes

        Returns:
            Content

        Raises:
            requests.RequestException: If the file is not available
            ValueError: If the file is too large
        """
        value = self.authorize(url) if self.authorize else None
        auth = _HeaderAuth(value) if value else None
        response = self._send(
            url,
            lambda: requests.get(
                url, headers=HEADERS, timeout=self.timeout, auth=auth, stream=True
            ),
        )
        with response:
            response.raise_for_status()
            content = bytearray()
            chunks: Iterator[bytes] = response.iter_content(CHUNK_SIZE)
            for chunk in chunks:
                content += chunk
                if len(content) > max_size:
                    raise ValueError(f"larger than {max_size // 1024 // 1024} MiB")
        return bytes(content)

    def post(self, url: str, data: Table) -> requests.Response:
        """
        Send a POST request that only reads data, so that it can be repeated

        Args:
            url: URL to request
            data: Content, sent as JSON

        Returns:
            Response, which can have an error status

        Raises:
            requests.RequestException: If no response was received after all attempts
        """
        return self._send(
            url, lambda: requests.post(url, json=data, headers=HEADERS, timeout=self.timeout)
        )

    def _send(self, url: str, send: Callable[[], requests.Response]) -> requests.Response:
        """Send a request, repeating it after temporary failures"""
        if self.is_offline:
            raise requests.ConnectionError(f"not sent because of --cache-only: {url}")
        attempt = 1
        while True:
            self._wait_for_host(urlsplit(url).hostname or "")
            retry_after: str | None = None
            try:
                response = send()
                if response.status_code not in RETRY_STATUS or attempt >= self.max_attempts:
                    return response
                reason = f"status {response.status_code}"
                retry_after = response.headers.get("Retry-After")
            except (requests.ConnectionError, requests.Timeout) as e:
                if attempt >= self.max_attempts:
                    raise
                reason = type(e).__name__

            delay = 2.0 ** (attempt - 1)
            if retry_after is not None and retry_after.isdigit():
                delay = min(float(retry_after), MAX_RETRY_DELAY)
            self.logger.warning(
                f"Request failed ({reason}), retrying in {delay:.0f}s "
                f"(attempt {attempt}/{self.max_attempts}): {url}"
            )
            time.sleep(delay)
            attempt += 1

    def _wait_for_host(self, host: str) -> None:
        """Wait until the next request to a host is allowed"""
        interval = max(self.interval, HOST_INTERVALS.get(host, 0.0))
        with self._lock:
            now = time.monotonic()
            last = self._last_request.get(host)
            start = max(now, last + interval) if interval and last is not None else now
            self._last_request[host] = start
        if start > now:
            time.sleep(start - now)
