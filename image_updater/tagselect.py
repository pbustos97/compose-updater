"""Generic tag-scheme inference and newest-compatible selection (M5).

The scheme is inferred from the *current pin* only (v-prefix, flavour suffix,
numeric precision) plus the per-image/default track override. Selection is
fail-closed: an unparseable current tag, zero scheme-matching tags, or an
ambiguous tie between distinct tags all raise ``SelectionError``.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

# Normative grammar from the plan (M5 rule 1).  The version may have 1..3
# numeric components; the flavour suffix must start with a hyphen followed by
# an alphanumeric character and may contain [A-Za-z0-9._-].
TAG_RE = re.compile(
    r"^(?P<vp>v?)(?P<ver>\d+(?:\.\d+){0,2})"
    r"(?P<fl>-[A-Za-z0-9][A-Za-z0-9._-]*)?$"
)

TRACKS = ("major", "minor", "any")


class SelectionError(LookupError):
    """No matching tags, unparseable current tag, or ambiguous selection."""


@dataclass(frozen=True)
class TagScheme:
    vprefix: bool
    flavour: str
    parts: int
    track: str


def infer_scheme(tag: str, track: str = "minor") -> TagScheme | None:
    """Infer a tag scheme from the current pin; ``None`` if unparseable."""
    if not isinstance(tag, str):
        return None
    match = TAG_RE.fullmatch(tag)
    if not match:
        return None
    version = match.group("ver")
    return TagScheme(
        vprefix=match.group("vp") == "v",
        flavour=match.group("fl") or "",
        parts=len(version.split(".")),
        track=track,
    )


def parse_tag(tag: str, scheme: TagScheme) -> tuple[int, ...] | None:
    """Parse ``tag`` under ``scheme``; ``None`` if it does not match."""
    if not isinstance(tag, str):
        return None
    match = TAG_RE.fullmatch(tag)
    if not match:
        return None
    if (match.group("vp") == "v") != scheme.vprefix:
        return None
    if (match.group("fl") or "") != scheme.flavour:
        return None
    version = match.group("ver")
    parts = version.split(".")
    if len(parts) != scheme.parts:
        return None
    return tuple(int(part) for part in parts)


def _padded(values: tuple[int, ...], width: int) -> tuple[int, ...]:
    return values + (0,) * (width - len(values))


def _compatible(
    current: tuple[int, ...], candidate: tuple[int, ...], track: str
) -> bool:
    """Return whether ``candidate`` is allowed under ``track``.

    ``major`` keeps the first numeric component, ``minor`` keeps the first
    two, ``any`` allows any newer version in the same inferred scheme.  An
    unknown track fails closed.
    """
    width = max(3, len(current), len(candidate))
    cur = _padded(current, width)
    cand = _padded(candidate, width)
    if track == "any":
        return True
    if track == "major":
        return cand[0] == cur[0]
    if track == "minor":
        return cand[:2] == cur[:2]
    return False


def select_newest(
    current_tag: str, tags: list[str] | tuple[str, ...], scheme: TagScheme
) -> str:
    """Return the newest compatible matching tag.

    Returns ``current_tag`` when no matching candidate is newer (including
    when only older/equal tags exist).  Raises ``SelectionError`` when the
    current tag does not match the scheme, when zero tags match the scheme and
    track, or when distinct tags tie for the newest version (ambiguous; fail
    closed rather than picking arbitrarily).
    """
    cur_ver = parse_tag(current_tag, scheme)
    if cur_ver is None:
        raise SelectionError(f"cannot parse current tag {current_tag!r}")
    candidates: list[tuple[tuple[int, ...], str]] = []
    seen: set[str] = set()
    for tag in tags:
        if not isinstance(tag, str) or tag in seen:
            continue
        seen.add(tag)
        ver = parse_tag(tag, scheme)
        if ver is None:
            continue
        if not _compatible(cur_ver, ver, scheme.track):
            continue
        candidates.append((ver, tag))
    if not candidates:
        raise SelectionError(f"no matching tags (current {current_tag})")
    width = max(3, len(cur_ver), *(len(ver) for ver, _tag in candidates))
    ordered = sorted(
        ((_padded(ver, width), tag) for ver, tag in candidates),
        key=lambda item: (item[0], item[1]),
    )
    best_ver, best_tag = ordered[-1]
    # Fail closed on a tie between distinct tags with the same version tuple
    # (e.g. leading-zero spellings).  Identical tags were de-duplicated above.
    tied = [tag for ver, tag in ordered if ver == best_ver]
    if len(tied) > 1:
        raise SelectionError(
            f"ambiguous candidate tags for current {current_tag}: {', '.join(tied)}"
        )
    if best_ver <= _padded(cur_ver, width):
        return current_tag
    return best_tag


def tag_version(tag: str, scheme: TagScheme | None = None) -> tuple[str, str]:
    """Return ``(osv_version, nvd_version)`` for a tag.

    ``osv_version`` keeps a leading ``v``; ``nvd_version`` strips it.  The
    flavour suffix is removed in both.
    """
    core = tag
    if scheme is not None and scheme.flavour and core.endswith(scheme.flavour):
        core = core[: -len(scheme.flavour)]
    elif scheme is None:
        match = TAG_RE.fullmatch(tag)
        if match:
            core = match.group("vp") + match.group("ver")
    nvd_version = core[1:] if core.startswith("v") else core
    return core, nvd_version


def label_version_matches(
    tag: str, label_version: str, scheme: TagScheme
) -> bool:
    """Cross-check an OCI version label against the candidate tag.

    An empty/missing label is not drift (returns True).  Leading ``v`` and
    surrounding whitespace on the label are ignored, mirroring NVD version
    normalization.
    """
    if not label_version:
        return True
    _, nvd_tag = tag_version(tag, scheme)
    label = str(label_version).strip()
    if label.startswith("v"):
        label = label[1:]
    return label == nvd_tag
