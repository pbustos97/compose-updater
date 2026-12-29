"""Scrubbing of credential-shaped and PII-shaped text (M11a).

Pure regex transformations; every error string and report field passes through
:func:`scrub` before output. Image digests (``sha256:<64 hex>``) and
CVE/GHSA identifiers are explicitly preserved. ``.env`` files are never opened
anywhere in the package.
"""

from __future__ import annotations

import re
from typing import Any

_URL_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^\s/]+)@")
_AUTH_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(authorization\s*[:=]\s*)"
    r"(?:(?:bearer|basic|token)\s+)?[^\s,;}\]]+"
)
_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+")
# Basic credentials are Base64 and practically always >= 8 chars; the length
# floor avoids mangling prose like "Basic auth".
_BASIC_RE = re.compile(r"(?i)\b(basic\s+)[A-Za-z0-9+/=]{8,}")

_SECRET_KEY = (
    r"(?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token"
    r"|auth[_-]?token|session[_-]?token|client[_-]?secret|token|password"
    r"|passwd|secret)"
)
_KEY_BOUNDARY = r"(?<![A-Za-z0-9])"
_KEYWORD_VALUE_RE = re.compile(
    r"(?i)" + _KEY_BOUNDARY + r"(" + _SECRET_KEY + r")"
    r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
)
_JSON_SECRET_RE = re.compile(
    r"(?i)(\"(?:authorization|" + _SECRET_KEY + r")\"\s*:\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^,}\]\s]+)"
)
_PREFIX_TOKEN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}"
    r"|akia[0-9a-z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})"
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# Absolute home paths only: the preceding character must not be part of a
# hostname/repository segment (so "example.test/home/app" is left alone).
_HOME_RE = re.compile(r"(?<![A-Za-z0-9._-])/(?:home|Users)/[^/\s:]+")
_SHA256_RE = re.compile(r"sha256:[0-9a-fA-F]{64}", re.IGNORECASE)
_EXEMPT_ID_RE = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,}|GHSA-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4,})\b"
)


def scrub(text: str) -> str:
    """Return ``text`` with credentials, emails and home paths masked."""
    if not isinstance(text, str) or not text:
        return text
    # Protect digests and vulnerability identifiers so image digests and
    # CVE/GHSA ids stay printable, then restore them after scrubbing.
    protected: list[str] = []

    def _park(match: re.Match[str]) -> str:
        protected.append(match.group(0))
        return f"\x00PROTECTED{len(protected) - 1}\x00"

    out = _SHA256_RE.sub(_park, text)
    out = _EXEMPT_ID_RE.sub(_park, out)
    out = _URL_USERINFO_RE.sub(r"\1***@", out)
    out = _JSON_SECRET_RE.sub(r'\1"***"', out)
    out = _AUTH_HEADER_RE.sub(r"\1***", out)
    out = _BEARER_RE.sub(r"\1***", out)
    out = _BASIC_RE.sub(r"\1***", out)
    out = _KEYWORD_VALUE_RE.sub(r"\1\2***", out)
    out = _PREFIX_TOKEN_RE.sub("***", out)
    out = _EMAIL_RE.sub("***@***", out)
    out = _HOME_RE.sub("~", out)
    for index, original in enumerate(protected):
        out = out.replace(f"\x00PROTECTED{index}\x00", original)
    return out


def scrub_obj(value: Any) -> Any:
    """Recursively scrub strings inside JSON-like structures."""
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, list):
        return [scrub_obj(item) for item in value]
    if isinstance(value, tuple):
        return tuple(scrub_obj(item) for item in value)
    if isinstance(value, dict):
        return {key: scrub_obj(item) for key, item in value.items()}
    return value
