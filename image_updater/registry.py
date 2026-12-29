"""Generic OCI distribution client (M4): challenge-driven auth, tags,
manifests, config-blob labels, and streaming layer blobs.

No registry hostnames, credentials, or image names are hardcoded here.  The
only endpoint mapping is the single sanctioned transport-normalization alias
configured in the built-in config defaults.  Auth is completely
challenge-driven: on a
401 the client parses ``WWW-Authenticate`` and dispatches on its scheme
(Bearer realm exchange with optional Basic credential from ``token_env``, or
direct Basic retry); anything else raises ``AuthUnsupported`` and fails
closed.  Credentials are read from the environment at use time, placed only
in request headers, and never included in error messages.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Iterator

from image_updater import config as config_mod
from image_updater import httpclient, redact

ACCEPT_MANIFEST = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)

# Compatibility mapping for legacy label-schema annotations (merged into the
# OCI annotation namespace without overwriting existing OCI values).
_LABEL_SCHEMA_COMPAT = {
    "org.label-schema.vcs-url": "org.opencontainers.image.source",
    "org.label-schema.vcs-ref": "org.opencontainers.image.revision",
    "org.label-schema.version": "org.opencontainers.image.version",
    "org.label-schema.url": "org.opencontainers.image.url",
    "org.label-schema.name": "org.opencontainers.image.title",
    "org.label-schema.build-date": "org.opencontainers.image.created",
}


class RegistryError(LookupError):
    """Generic registry lookup failure (fail closed; exit code 2)."""


class RegistryNotFound(RegistryError):
    """404 from the registry (unknown repo/tag/manifest/blob)."""


@dataclass(frozen=True)
class RegistryInfo:
    endpoint: str
    token_env: str | None
    labels: dict[str, str]
    digest: str


@dataclass
class RegistryClient:
    config: config_mod.Config = field(default_factory=config_mod.Config)
    http: httpclient.HttpClient = field(default_factory=httpclient.HttpClient)
    env: dict[str, str] | None = None
    arch: str | None = None
    _tag_cache: dict[str, list[str]] = field(default_factory=dict)
    _manifest_cache: dict[tuple[str, str, str], dict] = field(default_factory=dict)
    _info_cache: dict[tuple[str, str, str], RegistryInfo] = field(default_factory=dict)
    _auth_cache: dict[tuple[str, str], str] = field(default_factory=dict)

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _header(headers: dict[str, str], name: str) -> str:
        lower = name.lower()
        for key, value in (headers or {}).items():
            if key.lower() == lower:
                return value
        return ""

    def endpoint(self, registry: str) -> str:
        """Resolve the registry API endpoint (config alias/default)."""
        return self.config.registry_endpoint(registry)

    def _credential(self, registry: str) -> str | None:
        env_name = self.config.token_env(registry)
        if not env_name:
            return None
        source = os.environ if self.env is None else self.env
        value = (source.get(env_name) or "").strip()
        return value or None

    @staticmethod
    def _basic_header(value: str) -> str:
        # Either "user:pass" or a raw token used as the user-id with an empty
        # password, per the plan's token_env value semantics.
        pair = value if ":" in value else f"{value}:"
        encoded = base64.b64encode(pair.encode("utf-8")).decode("ascii")
        return f"Basic {encoded}"

    def _sleep(self, seconds: float) -> None:
        clock = getattr(self.http, "clock", None)
        if clock is not None and hasattr(clock, "sleep"):
            clock.sleep(seconds)
        else:  # pragma: no cover - default HttpClient always carries a clock
            time.sleep(seconds)

    def _pace(self, url: str) -> None:
        pace = getattr(self.http, "_pace", None)
        if pace is not None:
            pace(url)

    @staticmethod
    def _parse_challenge(header: str) -> tuple[str, dict[str, str]]:
        text = (header or "").strip()
        if not text:
            return "", {}
        scheme, _, rest = text.partition(" ")
        params: dict[str, str] = {}
        for match in re.finditer(
            r'([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^,\s]+))', rest
        ):
            key = match.group(1).lower()
            value = match.group(2) if match.group(2) is not None else match.group(3)
            params[key] = value or ""
        return scheme.lower(), params

    @staticmethod
    def _iter_link_values(header: str) -> Iterator[tuple[str, str]]:
        """Yield ``(target, params)`` pairs from an RFC 5988 Link header."""
        text = header or ""
        index = 0
        length = len(text)
        while index < length:
            start = text.find("<", index)
            if start == -1:
                return
            end = text.find(">", start + 1)
            if end == -1:
                return
            target = text[start + 1 : end].strip()
            cursor = end + 1
            in_quote = False
            while cursor < length:
                char = text[cursor]
                if char == '"':
                    in_quote = not in_quote
                elif char == "," and not in_quote:
                    break
                cursor += 1
            params = text[end + 1 : cursor].strip()
            yield target, params
            index = cursor + 1

    @classmethod
    def _next_link(cls, header: str, base_url: str) -> str | None:
        """Return the absolute URL of the ``rel="next"`` Link, if any."""
        if not header:
            return None
        for target, params in cls._iter_link_values(header):
            if not target:
                continue
            rel_tokens: list[str] = []
            for match in re.finditer(
                r'(?:^|;)\s*rel\s*=\s*(?:"([^"]*)"|([^;,\s]+))',
                params,
                re.IGNORECASE,
            ):
                raw_rel = (
                    match.group(1) if match.group(1) is not None else match.group(2)
                )
                rel_tokens.extend(str(raw_rel or "").lower().split())
            if "next" in rel_tokens:
                return urllib.parse.urljoin(base_url, target)
        return None

    # ------------------------------------------------------------------
    # authentication
    # ------------------------------------------------------------------
    def _token_request(
        self,
        registry: str,
        params: dict[str, str],
        scope: str,
    ) -> str:
        realm = params.get("realm")
        if not realm:
            raise httpclient.AuthError("Bearer challenge missing realm")
        query: dict[str, str] = {}
        if params.get("service"):
            query["service"] = params["service"]
        query["scope"] = params.get("scope") or scope
        parts = urllib.parse.urlsplit(realm)
        existing = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        merged = existing + list(query.items())
        token_url = urllib.parse.urlunsplit(
            (
                parts.scheme,
                parts.netloc,
                parts.path,
                urllib.parse.urlencode(merged),
                parts.fragment,
            )
        )
        headers = {"Accept": "application/json"}
        credential = self._credential(registry)
        if credential:
            headers["Authorization"] = self._basic_header(credential)
        try:
            raw, _ = self.http.get(token_url, headers=headers, timeout=30)
        except httpclient.HttpStatusError as exc:
            raise httpclient.AuthError(
                f"token endpoint HTTP {exc.status}"
            ) from None
        except httpclient.HttpError:
            raise httpclient.AuthError("token endpoint request failed") from None
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise httpclient.AuthError("invalid token endpoint response") from None
        if not isinstance(data, dict):
            raise httpclient.AuthError("invalid token endpoint response")
        token = data.get("token") or data.get("access_token")
        if not isinstance(token, str) or not token:
            raise httpclient.AuthError("token endpoint returned no token")
        return token

    def _authenticate(
        self,
        registry: str,
        scope: str,
        challenge_header: str,
    ) -> str:
        scheme, params = self._parse_challenge(challenge_header)
        if scheme == "bearer":
            token = self._token_request(registry, params, scope)
            return f"Bearer {token}"
        if scheme == "basic":
            credential = self._credential(registry)
            if not credential:
                raise httpclient.AuthError(
                    "registry requires Basic auth but no token_env credential is set"
                )
            return self._basic_header(credential)
        if not scheme:
            raise httpclient.AuthError("401 response without WWW-Authenticate challenge")
        raise httpclient.AuthUnsupported(
            f"unsupported registry auth scheme: {scheme}"
        )

    def _get(
        self,
        registry: str,
        scope: str,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: int = 30,
    ) -> tuple[bytes, dict[str, str]]:
        base_headers = dict(headers or {})
        cache_key = (registry, scope)
        cached = self._auth_cache.get(cache_key)
        if cached:
            request_headers = dict(base_headers)
            request_headers["Authorization"] = cached
            try:
                return self.http.get(url, headers=request_headers, timeout=timeout)
            except httpclient.HttpStatusError as exc:
                if exc.status == 401:
                    raise httpclient.AuthError("401 after authentication") from None
                raise
        try:
            return self.http.get(url, headers=base_headers, timeout=timeout)
        except httpclient.HttpStatusError as exc:
            if exc.status != 401:
                raise
            challenge = self._header(exc.headers, "WWW-Authenticate")
            auth_value = self._authenticate(registry, scope, challenge)
            self._auth_cache[cache_key] = auth_value
            request_headers = dict(base_headers)
            request_headers["Authorization"] = auth_value
            try:
                return self.http.get(url, headers=request_headers, timeout=timeout)
            except httpclient.HttpStatusError as retry_exc:
                if retry_exc.status == 401:
                    raise httpclient.AuthError("401 after authentication") from None
                raise

    # ------------------------------------------------------------------
    # tags
    # ------------------------------------------------------------------
    def tags(self, registry: str, repo: str) -> list[str]:
        key = f"{registry}/{repo}"
        if key in self._tag_cache:
            return self._tag_cache[key]
        endpoint = self.endpoint(registry)
        scope = f"repository:{repo}:pull"
        url = f"{endpoint}/v2/{repo}/tags/list?n=1000"
        max_pages = self.config.defaults.max_tag_pages
        tags: list[str] = []
        pages = 0
        while url:
            if pages >= max_pages:
                raise RegistryError(
                    f"tags pagination exceeded max_tag_pages ({max_pages})"
                )
            pages += 1
            try:
                raw, headers = self._get(registry, scope, url)
            except httpclient.AuthError:
                raise
            except httpclient.AuthUnsupported:
                raise
            except httpclient.HttpStatusError as exc:
                if exc.status == 404:
                    raise RegistryNotFound(f"repository not found: {repo}") from None
                raise RegistryError(f"tags lookup failed: {exc}") from None
            except httpclient.HttpError as exc:
                raise RegistryError(f"tags lookup failed: {exc}") from None
            except Exception as exc:
                raise RegistryError(
                    f"tags lookup failed: {redact.scrub(str(exc))}"
                ) from None
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise RegistryError("invalid tags response") from None
            if not isinstance(data, dict):
                raise RegistryError("invalid tags response")
            raw_tags = data.get("tags")
            if raw_tags is None:
                raw_tags = []
            if not isinstance(raw_tags, list):
                raise RegistryError("invalid tags response")
            tags.extend(str(tag) for tag in raw_tags if tag is not None)
            url = self._next_link(
                self._header(headers, "Link"), url
            )
        # Distribution spec only guarantees ASCIIbetical order; sort locally
        # and de-duplicate across pages.
        result = sorted(set(tags))
        self._tag_cache[key] = result
        return result

    # ------------------------------------------------------------------
    # manifests / labels / layers
    # ------------------------------------------------------------------
    def _fetch_json(
        self,
        registry: str,
        scope: str,
        url: str,
        accept: str | None = None,
    ) -> tuple[dict, dict[str, str], bytes]:
        headers = {"Accept": accept} if accept else None
        try:
            raw, resp_headers = self._get(registry, scope, url, headers=headers)
        except httpclient.AuthError:
            raise
        except httpclient.AuthUnsupported:
            raise
        except httpclient.HttpStatusError as exc:
            if exc.status == 404:
                raise RegistryNotFound("registry object not found") from None
            raise RegistryError(f"registry request failed: {exc}") from None
        except httpclient.HttpError as exc:
            raise RegistryError(f"registry request failed: {exc}") from None
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RegistryError("invalid JSON from registry") from None
        if not isinstance(data, dict):
            raise RegistryError("invalid JSON object from registry")
        return data, resp_headers, raw

    def manifest(self, registry: str, repo: str, tag: str) -> tuple[dict, str]:
        """Return ``(manifest, digest)``, resolving an index to ``arch``."""
        arch = self.arch or self.config.defaults.arch
        key = (f"{registry}/{repo}", tag, arch)
        if key in self._manifest_cache:
            entry = self._manifest_cache[key]
            return entry["manifest"], entry["digest"]
        endpoint = self.endpoint(registry)
        scope = f"repository:{repo}:pull"
        url = f"{endpoint}/v2/{repo}/manifests/{tag}"
        data, headers, raw = self._fetch_json(
            registry, scope, url, accept=ACCEPT_MANIFEST
        )
        digest = self._header(headers, "Docker-Content-Digest").strip().strip('"')
        if not digest:
            digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        manifests_field = data.get("manifests")
        if isinstance(manifests_field, list):
            chosen = None
            for child in manifests_field:
                if not isinstance(child, dict):
                    continue
                platform = child.get("platform") or {}
                if not isinstance(platform, dict):
                    continue
                if platform.get("architecture") != arch:
                    continue
                # Prefer a Linux child (omit/empty os is treated as Linux).
                if platform.get("os") not in (None, "", "linux"):
                    continue
                chosen = child
                break
            if chosen is None:
                raise RegistryError(f"no manifest for architecture {arch}")
            child_digest = chosen.get("digest")
            if not isinstance(child_digest, str) or not child_digest:
                raise RegistryError("index entry missing digest")
            child_digest = child_digest.strip().strip('"')
            child_url = f"{endpoint}/v2/{repo}/manifests/{child_digest}"
            data, headers, raw = self._fetch_json(
                registry, scope, child_url, accept=ACCEPT_MANIFEST
            )
            digest = child_digest
        self._manifest_cache[key] = {"manifest": data, "digest": digest}
        return data, digest

    def labels_for(self, registry: str, repo: str, tag: str) -> RegistryInfo:
        arch = self.arch or self.config.defaults.arch
        key = (f"{registry}/{repo}", tag, arch)
        if key in self._info_cache:
            return self._info_cache[key]
        endpoint = self.endpoint(registry)
        manifest, digest = self.manifest(registry, repo, tag)
        config_desc = manifest.get("config")
        if not isinstance(config_desc, dict):
            raise RegistryError("manifest missing config digest")
        config_digest = config_desc.get("digest")
        if not isinstance(config_digest, str) or not config_digest:
            raise RegistryError("manifest missing config digest")
        scope = f"repository:{repo}:pull"
        blob_url = f"{endpoint}/v2/{repo}/blobs/{config_digest.strip().strip('\"')}"
        data, _headers, _raw = self._fetch_json(registry, scope, blob_url)
        labels_raw = None
        inner = data.get("config")
        if isinstance(inner, dict):
            labels_raw = inner.get("Labels")
        if labels_raw is None:
            labels_raw = data.get("Labels")
        if labels_raw is None:
            labels_raw = data.get("labels")
        labels: dict[str, str] = {}
        if isinstance(labels_raw, dict):
            labels = {
                str(k): str(v) for k, v in labels_raw.items() if v is not None
            }
        for legacy, oci in _LABEL_SCHEMA_COMPAT.items():
            if oci not in labels and labels.get(legacy):
                labels[oci] = labels[legacy]
        info = RegistryInfo(
            endpoint=endpoint,
            token_env=self.config.token_env(registry),
            labels=labels,
            digest=digest,
        )
        self._info_cache[key] = info
        return info

    def layers(self, registry: str, repo: str, tag: str) -> list[dict]:
        manifest, _digest = self.manifest(registry, repo, tag)
        layers = manifest.get("layers")
        if not isinstance(layers, list):
            return []
        return [dict(layer) for layer in layers if isinstance(layer, dict)]

    # ------------------------------------------------------------------
    # blob access (streaming)
    # ------------------------------------------------------------------
    def _open_stream(
        self,
        registry: str,
        scope: str,
        url: str,
        timeout: int = 60,
        attempts: int = 3,
    ):
        """Open a registry blob response, handling challenge auth + retries."""
        cache_key = (registry, scope)
        auth_header = self._auth_cache.get(cache_key)
        challenged = False
        attempt = 0
        user_agent = getattr(self.http, "user_agent", httpclient.USER_AGENT)
        while True:
            headers = {"User-Agent": user_agent}
            if auth_header:
                headers["Authorization"] = auth_header
            req = urllib.request.Request(url, headers=headers, method="GET")
            self._pace(url)
            try:
                return urllib.request.urlopen(req, timeout=timeout)
            except urllib.error.HTTPError as exc:
                status = exc.code
                resp_headers = (
                    {k: v for k, v in exc.headers.items()} if exc.headers else {}
                )
                try:
                    exc.close()
                except Exception:
                    pass
                if status == 401:
                    if auth_header or challenged:
                        raise httpclient.AuthError(
                            "401 after authentication"
                        ) from None
                    challenge = self._header(resp_headers, "WWW-Authenticate")
                    auth_header = self._authenticate(registry, scope, challenge)
                    self._auth_cache[cache_key] = auth_header
                    challenged = True
                    continue
                if status == 404:
                    raise RegistryNotFound("blob not found") from None
                if status == 429 or 500 <= status <= 599:
                    if attempt + 1 >= attempts:
                        raise RegistryError(
                            f"blob fetch failed: HTTP {status}"
                        ) from None
                    self._sleep(2 * (attempt + 1))
                    attempt += 1
                    continue
                raise RegistryError(f"blob fetch failed: HTTP {status}") from None
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
                reason = getattr(exc, "reason", exc)
                if attempt + 1 >= attempts:
                    raise RegistryError(
                        f"blob fetch failed: {redact.scrub(str(reason))}"
                    ) from None
                self._sleep(2 * (attempt + 1))
                attempt += 1
                continue

    def stream_blob(
        self,
        registry: str,
        repo: str,
        digest: str,
        max_bytes: int | None = None,
        *,
        chunk_size: int = 65536,
        timeout: int = 60,
    ) -> Iterator[bytes]:
        """Yield a blob's bytes in chunks, enforcing the size guard.

        ``Content-Length`` is checked before any body bytes are read, and the
        running byte count is enforced while streaming so an oversized layer
        aborts without a full in-memory download.
        """
        if chunk_size < 1:
            raise ValueError("chunk_size must be positive")
        endpoint = self.endpoint(registry)
        scope = f"repository:{repo}:pull"
        blob_url = f"{endpoint}/v2/{repo}/blobs/{digest}"
        response = self._open_stream(registry, scope, blob_url, timeout=timeout)
        try:
            length_header = response.headers.get("Content-Length")
            if max_bytes is not None and length_header:
                try:
                    declared = int(length_header)
                except (TypeError, ValueError):
                    declared = None
                if declared is not None and declared > max_bytes:
                    raise RegistryError(
                        f"layer exceeds sbom_max_layer_mb guard "
                        f"({declared} bytes)"
                    )
            total = 0
            while True:
                chunk = response.read(chunk_size)
                if not chunk:
                    break
                total += len(chunk)
                if max_bytes is not None and total > max_bytes:
                    raise RegistryError(
                        f"layer exceeds sbom_max_layer_mb guard "
                        f"(>{max_bytes} bytes)"
                    )
                yield chunk
        finally:
            try:
                response.close()
            except Exception:
                pass

    def fetch_blob(
        self, registry: str, repo: str, digest: str, max_bytes: int
    ) -> bytes:
        """Download a blob into bytes via the streaming path + size guard."""
        chunks = list(
            self.stream_blob(registry, repo, digest, max_bytes=max_bytes)
        )
        return b"".join(chunks)
