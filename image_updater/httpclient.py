"""Shared HTTP transport (M2): retries, pacing, typed errors, redaction.

Every exception message is passed through :func:`redact.scrub` before it can
reach a log line. Request headers are never logged.
"""

from __future__ import annotations

import http.client
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from image_updater import redact

USER_AGENT = "image-updater/2.0"

# Retry only transient conditions; 401/403/404 are never retried.
NO_RETRY_STATUSES = frozenset({401, 403, 404})
DEFAULT_ATTEMPTS = 3
DEFAULT_TIMEOUT = 30


class HttpError(LookupError):
    """Base lookup error (maps to exit code 2)."""


class HttpStatusError(HttpError):
    def __init__(
        self,
        status: int,
        message: str = "",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status = int(status)
        detail = str(message) if message else ""
        self.reason = detail or f"HTTP {self.status}"
        self.headers = dict(headers or {})
        text = f"HTTP {self.status}" + (f": {detail}" if detail else "")
        super().__init__(redact.scrub(text))


class NotFound(HttpStatusError):
    def __init__(self, message: str = "not found", headers: dict[str, str] | None = None):
        super().__init__(404, message, headers)


class AuthError(HttpError):
    """Authentication required/failed (fail closed)."""


class AuthUnsupported(HttpError):
    """Unsupported WWW-Authenticate challenge scheme (fail closed)."""


class Clock:
    """Injectable clock so pacing tests never sleep in real time."""

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            time.sleep(seconds)

    def monotonic(self) -> float:
        return time.monotonic()


class HttpClient:
    """urllib wrapper with retries, per-host pacing, and redacted errors."""

    NVD_HOST = "services.nvd.nist.gov"
    NVD_PUBLIC_INTERVAL = 6.2
    NVD_KEYED_INTERVAL = 0.7

    def __init__(
        self,
        clock: Clock | None = None,
        nvd_key_env: str = "NVD_API_KEY",
        env: dict[str, str] | None = None,
        user_agent: str = USER_AGENT,
    ) -> None:
        self.clock = clock or Clock()
        self.nvd_key_env = nvd_key_env
        self.env = env
        self.user_agent = user_agent
        self._last_by_host: dict[str, float] = {}

    def _env_value(self, name: str) -> str:
        source = os.environ if self.env is None else self.env
        return (source.get(name) or "").strip()

    def pacing_interval(self, host: str) -> float:
        """Minimum interval between requests to ``host``."""
        normalized = (host or "").strip().lower()
        if normalized == self.NVD_HOST:
            if self._env_value(self.nvd_key_env):
                return self.NVD_KEYED_INTERVAL
            return self.NVD_PUBLIC_INTERVAL
        return 0.0

    def _pace(self, url: str) -> None:
        try:
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
        except ValueError:
            return
        interval = self.pacing_interval(host)
        if interval <= 0 or not host:
            return
        now = self.clock.monotonic()
        if host in self._last_by_host:
            wait = interval - (now - self._last_by_host[host])
            if wait > 0:
                self.clock.sleep(wait)
                now = self.clock.monotonic()
        self._last_by_host[host] = now

    @staticmethod
    def _headers_dict(error: urllib.error.HTTPError) -> dict[str, str]:
        headers = getattr(error, "headers", None)
        if headers is None:
            return {}
        try:
            return {str(key): str(value) for key, value in headers.items()}
        except (AttributeError, TypeError):
            return {}

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
        timeout: int = DEFAULT_TIMEOUT,
        attempts: int = DEFAULT_ATTEMPTS,
    ) -> tuple[bytes, dict[str, str]]:
        """Perform a request, retrying transient failures (429/5xx/network).

        401, 403 and 404 are raised immediately as :class:`HttpStatusError`
        (with response headers preserved so auth challenges can be parsed).
        """
        attempts = max(1, int(attempts))
        last_error: HttpError | None = None
        for attempt in range(attempts):
            req_headers = {"User-Agent": self.user_agent}
            req_headers.update(headers or {})
            try:
                req = urllib.request.Request(
                    url, data=data, headers=req_headers, method=method
                )
            except ValueError as exc:
                raise HttpError(redact.scrub(str(exc))) from None
            self._pace(url)
            try:
                with urllib.request.urlopen(req, timeout=timeout) as response:
                    body = response.read()
                    response_headers = {
                        str(key): str(value)
                        for key, value in (response.headers.items() if response.headers else [])
                    }
                    return body, response_headers
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                reason = exc.reason if isinstance(exc.reason, str) else str(exc.reason or "")
                response_headers = self._headers_dict(exc)
                try:
                    exc.close()
                except Exception:
                    pass
                if status in NO_RETRY_STATUSES:
                    raise HttpStatusError(status, reason, response_headers) from None
                if status != 429 and not (500 <= status <= 599):
                    raise HttpStatusError(status, reason, response_headers) from None
                last_error = HttpStatusError(status, reason, response_headers)
            except ValueError as exc:
                raise HttpError(redact.scrub(str(exc))) from None
            except (
                urllib.error.URLError,
                TimeoutError,
                ConnectionError,
                OSError,
                http.client.HTTPException,
            ) as exc:
                reason = getattr(exc, "reason", exc)
                last_error = HttpError(redact.scrub(str(reason)))
            if attempt + 1 < attempts:
                self.clock.sleep(2.0 * (attempt + 1))
        if last_error is not None:
            raise last_error from None
        raise HttpError("request failed")

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: int = DEFAULT_TIMEOUT,
        attempts: int = DEFAULT_ATTEMPTS,
    ) -> tuple[bytes, dict[str, str]]:
        return self.request(
            url,
            method="GET",
            headers=headers,
            timeout=timeout,
            attempts=attempts,
        )

    def post_json(
        self,
        url: str,
        payload: Any,
        headers: dict[str, str] | None = None,
        timeout: int = DEFAULT_TIMEOUT,
        attempts: int = DEFAULT_ATTEMPTS,
    ) -> tuple[Any, dict[str, str]]:
        req_headers = {"Content-Type": "application/json"}
        req_headers.update(headers or {})
        try:
            encoded = json.dumps(payload).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise HttpError(redact.scrub(f"cannot encode JSON request: {exc}")) from None
        body, resp_headers = self.request(
            url,
            method="POST",
            headers=req_headers,
            data=encoded,
            timeout=timeout,
            attempts=attempts,
        )
        try:
            return json.loads(body.decode("utf-8")), resp_headers
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HttpError(redact.scrub(f"invalid JSON response: {exc}")) from None
