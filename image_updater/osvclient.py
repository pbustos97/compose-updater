"""OSV.dev API client (M8): /v1/query (GIT) and /v1/querybatch."""

from __future__ import annotations

from dataclasses import dataclass

from image_updater import httpclient
from image_updater.nvd import Finding

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
MAX_PAGES = 10
MAX_BATCH = 100


class OsvError(LookupError):
    pass


@dataclass(frozen=True)
class PackageRecord:
    ecosystem: str
    name: str
    version: str
    origin: str = ""


def alpine_ecosystem(version_id: str) -> str:
    """Alpine OSV ecosystem requires the `:v<major.minor>` suffix."""
    parts = version_id.strip().lstrip("vV").split(".")
    major_minor = ".".join(parts[:2])
    return f"Alpine:v{major_minor}"


def debian_ecosystem(version_id: str) -> str:
    major = version_id.strip().lstrip("vV").split(".")[0]
    return f"Debian:{major}"


def normalize_ecosystem(distro_id: str, version_id: str) -> str | None:
    distro = (distro_id or "").strip().lower()
    if distro == "alpine":
        return alpine_ecosystem(version_id)
    if distro == "debian":
        return debian_ecosystem(version_id)
    return None


class OsvClient:
    def __init__(
        self,
        http: httpclient.HttpClient | None = None,
        query_url: str = OSV_QUERY_URL,
        batch_url: str = OSV_BATCH_URL,
    ) -> None:
        self.http = http or httpclient.HttpClient()
        self.query_url = query_url
        self.batch_url = batch_url

    def query_git(self, repo_url: str, version: str) -> list[Finding]:
        body = {
            "package": {"name": repo_url, "ecosystem": "GIT"},
            "version": version,
        }
        found: dict[str, Finding] = {}
        for _ in range(MAX_PAGES):
            try:
                payload, _ = self.http.post_json(self.query_url, body)
            except Exception as exc:
                raise OsvError(str(exc)) from None
            if not isinstance(payload, dict):
                raise OsvError("OSV query returned a non-object response")
            vulns = payload.get("vulns") or []
            if not isinstance(vulns, list):
                raise OsvError("OSV query returned a non-list vulns field")
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = vuln.get("id")
                if vuln_id:
                    found[str(vuln_id)] = Finding("OSV", str(vuln_id))
            token = payload.get("next_page_token")
            if not token:
                return list(found.values())
            body["page_token"] = token
        raise OsvError("OSV query pagination exceeded page cap")

    def _batch(
        self, queries: list[dict], page_token: str | None = None
    ) -> tuple[list[dict], str | None]:
        payload: dict = {"queries": queries}
        if page_token:
            payload["page_token"] = page_token
        try:
            data, _ = self.http.post_json(self.batch_url, payload)
        except Exception as exc:
            raise OsvError(str(exc)) from None
        if not isinstance(data, dict):
            raise OsvError("OSV querybatch returned a non-object response")
        results = data.get("results")
        if not isinstance(results, list) or len(results) != len(queries):
            raise OsvError("OSV querybatch returned misaligned results")
        token = data.get("next_page_token")
        return results, token if isinstance(token, str) and token else None

    def query_packages(self, packages: list[PackageRecord]) -> list[Finding]:
        found: dict[tuple[str, str, str, str], Finding] = {}
        for start in range(0, len(packages), MAX_BATCH):
            chunk = packages[start : start + MAX_BATCH]
            queries = [
                {
                    "package": {"name": pkg.name, "ecosystem": pkg.ecosystem},
                    "version": pkg.version,
                }
                for pkg in chunk
            ]
            try:
                results, _ = self._batch(queries)
            except Exception as exc:
                if isinstance(exc, OsvError):
                    raise
                raise OsvError(str(exc)) from None
            for index, result in enumerate(results):
                if not isinstance(result, dict):
                    raise OsvError("OSV querybatch result is not an object")
                pkg = chunk[index]
                self._collect(result, pkg, found)
                token = result.get("next_page_token")
                reissues = 0
                while token:
                    reissues += 1
                    if reissues > MAX_PAGES:
                        raise OsvError("OSV querybatch pagination exceeded page cap")
                    single = [queries[index]]
                    next_results, next_top_token = self._batch(
                        single, page_token=token
                    )
                    next_result = next_results[0]
                    if not isinstance(next_result, dict):
                        raise OsvError("OSV querybatch result is not an object")
                    self._collect(next_result, pkg, found)
                    token = next_result.get("next_page_token") or next_top_token
        return list(found.values())

    @staticmethod
    def _collect(
        result: dict,
        pkg: PackageRecord,
        found: dict[tuple[str, str, str, str], Finding],
    ) -> None:
        vulns = result.get("vulns") or []
        if not isinstance(vulns, list):
            raise OsvError("OSV querybatch result vulns field is not a list")
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            vuln_id = vuln.get("id")
            if vuln_id:
                found[(str(vuln_id), pkg.ecosystem, pkg.name, pkg.version)] = Finding(
                    "OSV", str(vuln_id), package=f"{pkg.name}@{pkg.version}"
                )
