"""Layered configuration: built-in defaults -> [defaults] -> [images] (M1).

TOML only (stdlib ``tomllib``), Python >= 3.11. Unknown keys and
credential-looking values are hard errors: a typo must never silently disable
a check, and configuration stores environment-variable *names* only — never
their values.
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from image_updater.discovery import SKIP_DIRS as _BUILTIN_SKIP_DIRS

# The single sanctioned transport-normalization constant: "docker.io" is the
# reference grammar's implicit default registry but is not a registry API host.
# Every other endpoint comes from configuration or from the image ref itself.
BUILTIN_REGISTRY_ENDPOINTS: dict[str, str] = {
    "docker.io": "https://registry-1.docker.io",
}

TRACK_CHOICES = ("major", "minor", "any")
SBOM_MODES = ("fallback", "always", "off")
CLI_SBOM_MODES = ("auto", "fallback", "always", "off", "require")

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_SECRET_WORD = (
    r"(?:api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token"
    r"|auth[_-]?token|session[_-]?token|client[_-]?secret|token|password"
    r"|passwd|secret)"
)
_SECRET_HINT_RE = re.compile(r"(?i)\b" + _SECRET_WORD + r"\s*[=:]")
_SECRET_PREFIX_RE = re.compile(
    r"(?i)^\s*(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|sk-[A-Za-z0-9_-]{20,}|akia[0-9a-z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|bearer\s|basic\s)"
)
_BLOB_RE = re.compile(r"^[A-Za-z0-9+/=_-]{40,}$")
_JWT_RE = re.compile(r"^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$")
_URL_USERINFO_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/\s@]+@")


class ConfigError(ValueError):
    """Invalid configuration (hard error; the CLI exits 2)."""


@dataclass(frozen=True)
class Defaults:
    track: str = "minor"
    sbom_mode: str = "fallback"
    max_tag_pages: int = 20
    max_cpe_pages: int = 10
    arch: str = "amd64"
    nvd_key_env: str = "NVD_API_KEY"
    skip_dirs: tuple[str, ...] = tuple(sorted(_BUILTIN_SKIP_DIRS))
    sbom_max_layer_mb: int = 600
    sbom_max_total_mb: int = 0
    allow_unverified: bool = False


@dataclass(frozen=True)
class RegistryConfig:
    endpoint: str | None = None
    token_env: str | None = None


@dataclass(frozen=True)
class ImageConfig:
    track: str | None = None
    sbom_mode: str | None = None
    nvd_cpe: tuple[str, ...] = ()
    osv_repo: str | None = None
    skip: bool = False
    allow_unverified: bool | None = None


@dataclass
class Config:
    defaults: Defaults = field(default_factory=Defaults)
    registries: dict[str, RegistryConfig] = field(default_factory=dict)
    images: dict[str, ImageConfig] = field(default_factory=dict)

    def registry(self, host: str) -> RegistryConfig:
        entry = self.registries.get(host)
        builtin_endpoint = BUILTIN_REGISTRY_ENDPOINTS.get(host)
        if entry is None:
            return RegistryConfig(endpoint=builtin_endpoint)
        if entry.endpoint is None and builtin_endpoint:
            return RegistryConfig(
                endpoint=builtin_endpoint, token_env=entry.token_env
            )
        return entry

    def registry_endpoint(self, host: str) -> str:
        entry = self.registry(host)
        if entry.endpoint:
            return entry.endpoint.rstrip("/")
        return f"https://{host}"

    def token_env(self, host: str) -> str | None:
        return self.registry(host).token_env

    def image_for(
        self, registry: str, repo: str, raw_ref: str | None = None
    ) -> ImageConfig:
        """Resolve an image table: registry/repo, then raw ref, then bare repo."""
        cfg = self.images.get(f"{registry}/{repo}")
        if cfg is not None:
            return cfg
        if raw_ref and raw_ref in self.images:
            return self.images[raw_ref]
        cfg = self.images.get(repo)
        if cfg is not None:
            return cfg
        return ImageConfig()

    def effective_track(self, image: ImageConfig) -> str:
        return image.track or self.defaults.track

    def effective_sbom_mode(self, image: ImageConfig, cli_mode: str = "auto") -> str:
        if cli_mode != "auto":
            if cli_mode not in CLI_SBOM_MODES:
                raise ConfigError(f"invalid --sbom mode: {cli_mode!r}")
            return cli_mode
        return image.sbom_mode or self.defaults.sbom_mode

    def effective_allow_unverified(self, image: ImageConfig) -> bool:
        if image.allow_unverified is not None:
            return image.allow_unverified
        return self.defaults.allow_unverified

    def skip_dirs(self) -> set[str]:
        """Configured skip directories; the built-in list is the base layer."""
        return set(self.defaults.skip_dirs)

    def nvd_api_key(self, env: dict[str, str] | None = None) -> str:
        """Read the API-key value from the environment at call time.

        The config file stores only the env-var *name*; the value is never
        logged or written back to disk.
        """
        source = os.environ if env is None else env
        return (source.get(self.defaults.nvd_key_env) or "").strip()


def _check_secret(value: str, where: str) -> None:
    if not isinstance(value, str):
        return
    if _URL_USERINFO_RE.search(value):
        raise ConfigError(
            f"credential-looking URL userinfo in {where}; "
            "store only env-var names"
        )
    if _SECRET_HINT_RE.search(value) or _SECRET_PREFIX_RE.search(value):
        raise ConfigError(
            f"credential-looking value in {where}; store only env-var names"
        )
    if _JWT_RE.match(value):
        raise ConfigError(
            f"credential-looking token in {where}; store only env-var names"
        )
    if (
        "://" not in value
        and not any(ch.isspace() for ch in value)
        and _BLOB_RE.match(value)
    ):
        raise ConfigError(
            f"credential-looking blob in {where}; store only env-var names"
        )


def _walk_strings(value: Any, where: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield where, value
    elif isinstance(value, dict):
        for key, item in value.items():
            child = f"{where}.{key}" if where else str(key)
            yield from _walk_strings(item, child)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk_strings(item, f"{where}[{index}]")


def _validate_secret_values(data: dict[str, Any]) -> None:
    """Reject credential-looking strings anywhere in the loaded TOML."""
    for where, value in _walk_strings(data, ""):
        _check_secret(value, where or "config")


def _check_env_name(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _ENV_NAME_RE.match(value):
        raise ConfigError(
            f"{where} must be an environment-variable NAME "
            "(letters, digits, underscore)"
        )
    _check_secret(value, where)
    return value


def _check_choice(value: Any, choices: tuple[str, ...], where: str) -> str:
    if not isinstance(value, str) or value not in choices:
        raise ConfigError(f"{where} must be one of {', '.join(choices)}")
    return value


def _parse_defaults(data: Any, base: Defaults) -> Defaults:
    if not isinstance(data, dict):
        raise ConfigError("[defaults] must be a table")
    allowed = {
        "track",
        "sbom_mode",
        "max_tag_pages",
        "max_cpe_pages",
        "arch",
        "nvd_key_env",
        "skip_dirs",
        "sbom_max_layer_mb",
        "sbom_max_total_mb",
        "allow_unverified",
    }
    unknown = set(data) - allowed
    if unknown:
        raise ConfigError(
            f"unknown key(s) in [defaults]: {', '.join(sorted(unknown))}"
        )
    values = {
        "track": base.track,
        "sbom_mode": base.sbom_mode,
        "max_tag_pages": base.max_tag_pages,
        "max_cpe_pages": base.max_cpe_pages,
        "arch": base.arch,
        "nvd_key_env": base.nvd_key_env,
        "skip_dirs": base.skip_dirs,
        "sbom_max_layer_mb": base.sbom_max_layer_mb,
        "sbom_max_total_mb": base.sbom_max_total_mb,
        "allow_unverified": base.allow_unverified,
    }
    if "track" in data:
        values["track"] = _check_choice(data["track"], TRACK_CHOICES, "defaults.track")
    if "sbom_mode" in data:
        values["sbom_mode"] = _check_choice(
            data["sbom_mode"], SBOM_MODES, "defaults.sbom_mode"
        )
    for key in ("max_tag_pages", "max_cpe_pages", "sbom_max_layer_mb"):
        if key in data:
            raw = data[key]
            if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
                raise ConfigError(f"defaults.{key} must be a positive integer")
            values[key] = raw
    if "sbom_max_total_mb" in data:
        raw = data["sbom_max_total_mb"]
        if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
            raise ConfigError(
                "defaults.sbom_max_total_mb must be a non-negative integer"
            )
        values["sbom_max_total_mb"] = raw
    if "arch" in data:
        raw_arch = data["arch"]
        if (
            not isinstance(raw_arch, str)
            or not raw_arch
            or raw_arch != raw_arch.strip()
            or any(ch.isspace() for ch in raw_arch)
        ):
            raise ConfigError("defaults.arch must be a non-empty architecture name")
        _check_secret(raw_arch, "defaults.arch")
        values["arch"] = raw_arch
    if "nvd_key_env" in data:
        values["nvd_key_env"] = _check_env_name(
            data["nvd_key_env"], "defaults.nvd_key_env"
        )
    if "skip_dirs" in data:
        raw_skip = data["skip_dirs"]
        if not isinstance(raw_skip, list) or not all(
            isinstance(item, str) and item for item in raw_skip
        ):
            raise ConfigError("defaults.skip_dirs must be a list of directory names")
        for item in raw_skip:
            if (
                item in (".", "..")
                or "/" in item
                or "\\" in item
                or any(ch.isspace() for ch in item)
            ):
                raise ConfigError(
                    "defaults.skip_dirs entries must be plain directory names"
                )
            _check_secret(item, "defaults.skip_dirs")
        values["skip_dirs"] = tuple(dict.fromkeys(base.skip_dirs + tuple(raw_skip)))
    if "allow_unverified" in data:
        if not isinstance(data["allow_unverified"], bool):
            raise ConfigError("defaults.allow_unverified must be a boolean")
        values["allow_unverified"] = data["allow_unverified"]
    return Defaults(**values)


def _parse_registries(data: Any) -> dict[str, RegistryConfig]:
    if not isinstance(data, dict):
        raise ConfigError("[registries] must be a table")
    out: dict[str, RegistryConfig] = {}
    for host, entry in data.items():
        if (
            not isinstance(host, str)
            or not host
            or host != host.strip()
            or any(ch.isspace() for ch in host)
            or any(ch in host for ch in "@/\\")
            or "://" in host
        ):
            raise ConfigError(
                "registries table keys must be plain registry host names"
            )
        _check_secret(host, f"registries.{host}")
        if not isinstance(entry, dict):
            raise ConfigError(f"registries.{host} must be a table")
        unknown = set(entry) - {"endpoint", "token_env"}
        if unknown:
            raise ConfigError(
                f"unknown key(s) in registries.{host}: "
                f"{', '.join(sorted(unknown))}"
            )
        endpoint = None
        token_env = None
        if "endpoint" in entry:
            endpoint = entry["endpoint"]
            if (
                not isinstance(endpoint, str)
                or not endpoint.startswith(("http://", "https://"))
                or any(ch.isspace() for ch in endpoint)
            ):
                raise ConfigError(
                    f"registries.{host}.endpoint must be an http(s) URL"
                )
            _check_secret(endpoint, f"registries.{host}.endpoint")
        if "token_env" in entry:
            token_env = _check_env_name(
                entry["token_env"], f"registries.{host}.token_env"
            )
        out[host] = RegistryConfig(endpoint=endpoint, token_env=token_env)
    return out


def _parse_images(data: Any) -> dict[str, ImageConfig]:
    if not isinstance(data, dict):
        raise ConfigError("[images] must be a table")
    out: dict[str, ImageConfig] = {}
    allowed = {
        "track",
        "sbom_mode",
        "nvd_cpe",
        "osv_repo",
        "skip",
        "allow_unverified",
    }
    for key, entry in data.items():
        if not isinstance(key, str) or not key or key != key.strip():
            raise ConfigError("images table keys must be non-empty image names")
        if not isinstance(entry, dict):
            raise ConfigError(f"images.{key} must be a table")
        unknown = set(entry) - allowed
        if unknown:
            raise ConfigError(
                f"unknown key(s) in images.{key}: {', '.join(sorted(unknown))}"
            )
        kwargs: dict[str, Any] = {}
        if "track" in entry:
            kwargs["track"] = _check_choice(
                entry["track"], TRACK_CHOICES, f"images.{key}.track"
            )
        if "sbom_mode" in entry:
            kwargs["sbom_mode"] = _check_choice(
                entry["sbom_mode"], SBOM_MODES, f"images.{key}.sbom_mode"
            )
        if "nvd_cpe" in entry:
            raw = entry["nvd_cpe"]
            if not isinstance(raw, list) or not all(
                isinstance(item, str)
                and item.startswith("cpe:2.3:")
                and len(item.split(":")) >= 5
                and not any(ch.isspace() for ch in item)
                for item in raw
            ):
                raise ConfigError(
                    f"images.{key}.nvd_cpe must be a list of CPE 2.3 prefixes"
                )
            for item in raw:
                _check_secret(item, f"images.{key}.nvd_cpe")
            kwargs["nvd_cpe"] = tuple(raw)
        if "osv_repo" in entry:
            raw_repo = entry["osv_repo"]
            if (
                not isinstance(raw_repo, str)
                or not raw_repo.strip()
                or raw_repo != raw_repo.strip()
            ):
                raise ConfigError(f"images.{key}.osv_repo must be a non-empty string")
            _check_secret(raw_repo, f"images.{key}.osv_repo")
            kwargs["osv_repo"] = raw_repo
        if "skip" in entry:
            if not isinstance(entry["skip"], bool):
                raise ConfigError(f"images.{key}.skip must be a boolean")
            kwargs["skip"] = entry["skip"]
        if "allow_unverified" in entry:
            if not isinstance(entry["allow_unverified"], bool):
                raise ConfigError(
                    f"images.{key}.allow_unverified must be a boolean"
                )
            kwargs["allow_unverified"] = entry["allow_unverified"]
        out[key] = ImageConfig(**kwargs)
    return out


def load_config(
    root: Path | None = None, config_path: Path | str | None = None
) -> Config:
    """Load config: explicit --config path, else <root>/image-updater.toml.

    With neither (or no file) the built-in defaults apply. ``.env`` files are
    never opened or consulted; only the config file is read.
    """
    path: Path | None = None
    if config_path is not None:
        path = Path(config_path)
    elif root is not None:
        candidate = Path(root) / "image-updater.toml"
        if candidate.is_file():
            path = candidate
    data: dict[str, Any] = {}
    if path is not None:
        try:
            with path.open("rb") as fh:
                data = tomllib.load(fh)
        except FileNotFoundError as exc:
            raise ConfigError(f"config file not found: {path.name}") from exc
        except IsADirectoryError as exc:
            raise ConfigError(f"config path is not a file: {path.name}") from exc
        except PermissionError as exc:
            raise ConfigError(f"cannot read config file: {path.name}") from exc
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"invalid TOML in {path.name}: {exc}") from exc
        except OSError as exc:
            raise ConfigError(
                f"cannot read config file {path.name}: {exc.strerror or exc}"
            ) from exc
    if not isinstance(data, dict):
        raise ConfigError("config root must be a TOML table")
    unknown = set(data) - {"defaults", "registries", "images"}
    if unknown:
        raise ConfigError(
            f"unknown config section(s): {', '.join(sorted(unknown))}"
        )
    _validate_secret_values(data)
    defaults = _parse_defaults(data.get("defaults", {}), Defaults())
    registries = {
        host: RegistryConfig(endpoint=endpoint)
        for host, endpoint in BUILTIN_REGISTRY_ENDPOINTS.items()
    }
    registries.update(_parse_registries(data.get("registries", {})))
    images = _parse_images(data.get("images", {}))
    return Config(defaults=defaults, registries=registries, images=images)
