"""Compose-file discovery and pinned image-ref parsing (M3a)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

IMAGE_LINE = re.compile(
    r'^(?P<prefix>\s*image:\s*)(?P<q1>["\']?)'
    r'(?P<ref>[^\s"\'#]+)(?P<q2>["\']?)'
    r'(?P<suffix>\s*(?:#.*)?)$'
)
SKIP_DIRS = {
    ".git",
    "data",
    "rendered",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
}
COMPOSE_GLOBS = (
    "compose*.yaml",
    "compose*.yml",
    "docker-compose*.yaml",
    "docker-compose*.yml",
)


@dataclass(frozen=True)
class ImageRef:
    file: str
    line: int
    registry: str
    repo: str
    tag: str
    raw: str

    @property
    def name(self) -> str:
        return f"{self.registry}/{self.repo}"

    @property
    def pinned(self) -> str:
        return f"{self.registry}/{self.repo}:{self.tag}"


@dataclass(frozen=True)
class DiscoveryWarning:
    file: str
    reason: str
    ref: str = ""
    line: int = 0


@dataclass
class DiscoveryResult:
    refs: list[ImageRef]
    warnings: list[DiscoveryWarning]


def compose_files(root: Path, skip_dirs: set[str] | tuple[str, ...] = ()) -> list[Path]:
    excluded = SKIP_DIRS | set(skip_dirs)
    found: set[Path] = set()
    root = Path(root)
    for pattern in COMPOSE_GLOBS:
        for path in root.rglob(pattern):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(root).parts
            if any(part in excluded or part.endswith(".env") for part in rel_parts):
                continue
            # Never inspect dotenv files or rendered/secret trees.
            if path.name == ".env" or path.name.startswith(".env."):
                continue
            found.add(path)
    return sorted(found)


def split_ref(ref: str) -> tuple[str, str, str] | None:
    """Split an image ref into (registry, repo, tag); None for digest/unpinned."""
    if "@" in ref:
        return None
    if ":" in ref.rsplit("/", 1)[-1]:
        name, tag = ref.rsplit(":", 1)
    else:
        return None
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry = first
        repo = rest
    else:
        registry = "docker.io"
        repo = name
        if "/" not in repo:
            repo = "library/" + repo
    return registry, repo, tag


def scan_tree(
    root: Path, skip_dirs: set[str] | tuple[str, ...] = ()
) -> DiscoveryResult:
    """Scan compose files; return deduplicated refs and WARN-level skips."""
    root = Path(root)
    files = compose_files(root, skip_dirs)
    refs: list[ImageRef] = []
    warnings: list[DiscoveryWarning] = []
    seen: set[str] = set()
    for path in files:
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            match = IMAGE_LINE.match(line)
            if not match or match.group("q1") != match.group("q2"):
                continue
            ref = match.group("ref")
            if "$" in ref:
                warnings.append(
                    DiscoveryWarning(
                        rel,
                        f"interpolated ref skipped: {ref}",
                        ref=ref,
                        line=lineno,
                    )
                )
                continue
            parts = split_ref(ref)
            if parts is None:
                warnings.append(
                    DiscoveryWarning(
                        rel,
                        f"skipping unpinned or digest image {ref}",
                        ref=ref,
                        line=lineno,
                    )
                )
                continue
            if ref in seen:
                continue
            seen.add(ref)
            registry, repo, tag = parts
            refs.append(
                ImageRef(
                    file=rel,
                    line=lineno,
                    registry=registry,
                    repo=repo,
                    tag=tag,
                    raw=ref,
                )
            )
    return DiscoveryResult(refs=refs, warnings=warnings)
