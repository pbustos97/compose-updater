"""NIST NVD API 2.0 client and local CPE version-range evaluation (M7)."""

from __future__ import annotations

import json
import os
import urllib.parse
from dataclasses import dataclass

from image_updater import httpclient

NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"


@dataclass(frozen=True)
class Finding:
    source: str
    id: str
    package: str = ""


class NvdError(LookupError):
    pass


def _version_tuple(value: str) -> tuple[int, ...]:
    cleaned = value.strip().lower()
    if cleaned.startswith("v"):
        cleaned = cleaned[1:]
    parts: list[int] = []
    for token in cleaned.split("."):
        digits = ""
        for ch in token:
            if ch.isdigit():
                digits += ch
            else:
                break
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def compare_versions(left: str, right: str) -> int | None:
    a = _version_tuple(left)
    b = _version_tuple(right)
    if not a or not b:
        return None
    width = max(len(a), len(b))
    a = a + (0,) * (width - len(a))
    b = b + (0,) * (width - len(b))
    return (a > b) - (a < b)


def cpe_match_applies(match: dict, version: str) -> bool:
    bounds_ok = True
    has_bounds = False
    tests = (
        ("versionStartIncluding", lambda c: c >= 0),
        ("versionStartExcluding", lambda c: c > 0),
        ("versionEndIncluding", lambda c: c <= 0),
        ("versionEndExcluding", lambda c: c < 0),
    )
    for key, accepts in tests:
        bound = match.get(key)
        if bound is None:
            continue
        has_bounds = True
        rel = compare_versions(version, str(bound))
        if rel is None or not accepts(rel):
            bounds_ok = False
    if not bounds_ok:
        return False
    parts = str(match.get("criteria", "")).split(":")
    exact = parts[5] if len(parts) > 5 else "*"
    if exact not in ("*", "-"):
        return compare_versions(version, exact) == 0
    # An unversioned wildcard/NA CPE with no bounds is not treated as
    # affecting every release (avoids false positives on stale records).
    return has_bounds


def cve_affects(cve: dict, targets: set[str], version: str) -> bool:
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable"):
                    continue
                parts = str(match.get("criteria", "")).split(":")
                if len(parts) < 5:
                    continue
                target = f"{parts[3].lower()}:{parts[4].lower()}"
                if target not in targets:
                    continue
                if cpe_match_applies(match, version):
                    return True
    return False


class NvdClient:
    """Query NVD CVE/CPE APIs with pacing and per-run caching."""

    def __init__(
        self,
        http: httpclient.HttpClient | None = None,
        cve_url: str = NVD_CVE_URL,
        cpe_url: str = NVD_CPE_URL,
        key_env: str = "NVD_API_KEY",
        env: dict[str, str] | None = None,
    ) -> None:
        self.http = http or httpclient.HttpClient(nvd_key_env=key_env, env=env)
        self.cve_url = cve_url
        self.cpe_url = cpe_url
        self.key_env = key_env
        self.env = env
        self._cve_cache: dict[str, list[dict]] = {}
        self._nvd_last = 0.0

    def api_key(self) -> str:
        source = os.environ if self.env is None else self.env
        return (source.get(self.key_env) or "").strip()

    def _headers(self) -> dict[str, str] | None:
        key = self.api_key()
        return {"apiKey": key} if key else None

    def _get_json(self, url: str, params: dict, timeout: int = 90) -> dict:
        query = urllib.parse.urlencode(params)
        try:
            raw, _ = self.http.get(
                f"{url}?{query}", headers=self._headers(), timeout=timeout
            )
        except httpclient.HttpStatusError:
            raise
        except Exception as exc:
            raise NvdError(str(exc)) from None
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise NvdError(f"invalid JSON from NVD: {exc}") from None
        if not isinstance(payload, dict):
            raise NvdError("invalid JSON from NVD: expected object")
        return payload

    def cpe_page(self, params: dict) -> dict:
        return self._get_json(self.cpe_url, params)

    def query_cves(self, cpe_prefix: str) -> list[dict]:
        if cpe_prefix in self._cve_cache:
            return self._cve_cache[cpe_prefix]
        start = 0
        page_size = 2000
        entries: list[dict] = []
        while True:
            params = {
                "virtualMatchString": cpe_prefix,
                "resultsPerPage": page_size,
                "startIndex": start,
            }
            data = self._get_json(self.cve_url, params)
            page = data.get("vulnerabilities") or []
            if not isinstance(page, list):
                raise NvdError("invalid vulnerabilities list from NVD")
            entries.extend(item for item in page if isinstance(item, dict))
            total = int(data.get("totalResults") or 0)
            start += len(page)
            if not page or start >= total:
                break
        self._cve_cache[cpe_prefix] = entries
        return entries

    def check(self, cpes: tuple[str, ...], version: str) -> list[Finding]:
        targets = {
            ":".join(cpe.split(":")[3:5]).lower()
            for cpe in cpes
            if len(cpe.split(":")) >= 5
        }
        found: dict[str, Finding] = {}
        for cpe in cpes:
            for item in self.query_cves(cpe):
                cve = item.get("cve") or {}
                cve_id = cve.get("id")
                if not cve_id or cve.get("vulnStatus") == "Rejected":
                    continue
                if cve_affects(cve, targets, version):
                    found[cve_id] = Finding("NVD", cve_id)
        return list(found.values())
