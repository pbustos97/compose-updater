"""Human output grammar and JSON report rendering (M11b).

Every generated line passes through :func:`redact.scrub`; every JSON record is
recursively scrubbed before serialization. The human grammar is the stable
contract documented in ``docs/image-updater.md``.
"""

from __future__ import annotations

import json
from typing import Any, Iterable

from image_updater import redact

FINDINGS_DISPLAY_CAP = 5


def _scrub_line(line: str) -> str:
    return redact.scrub(line)


def _finding_parts(finding: Any) -> tuple[str, str]:
    if isinstance(finding, dict):
        return str(finding.get("id", "")), str(finding.get("source", ""))
    return str(getattr(finding, "id", "")), str(getattr(finding, "source", ""))


def ok_line(registry: str, repo: str, tag: str, track: str) -> str:
    return _scrub_line(f"ok    {registry}/{repo}:{tag} (track={track})")


def warning_line(relpath: str, reason: str) -> str:
    return _scrub_line(f"WARN  {relpath}: {reason}")


def error_line(registry: str, repo: str, message: str) -> str:
    return _scrub_line(f"ERROR {registry}/{repo}: {message}")


def blocked_findings_line(
    registry: str, repo: str, current: str, candidate: str, findings: Iterable[Any]
) -> str:
    items = list(findings)
    shown_parts: list[str] = []
    for finding in items[:FINDINGS_DISPLAY_CAP]:
        finding_id, source = _finding_parts(finding)
        shown_parts.append(f"{finding_id} [{source}]")
    shown = ", ".join(shown_parts)
    extra_count = max(0, len(items) - FINDINGS_DISPLAY_CAP)
    extra = f" (+{extra_count} more)" if extra_count else ""
    return _scrub_line(
        f"BLOCKED {registry}/{repo}: {current} -> {candidate} — "
        f"{len(items)} known vulnerability(ies): {shown}{extra}; not updated"
    )


def blocked_error_line(
    registry: str,
    repo: str,
    current: str,
    candidate: str,
    errors: Iterable[str],
) -> str:
    joined = "; ".join(str(error) for error in errors)
    return _scrub_line(
        f"BLOCKED {registry}/{repo}: {current} -> {candidate} — "
        f"vulnerability check failed ({joined}); not updated"
    )


def blocked_unverifiable_line(
    registry: str,
    repo: str,
    current: str,
    candidate: str,
    reason: str = "",
) -> str:
    """Stable matrix line.

    ``reason`` is accepted for callers that carry extra detail, but the human
    grammar stays exactly ``cannot verify: no vulnerability source``; richer
    detail belongs in the JSON decision record's ``notes``.
    """
    del reason
    return _scrub_line(
        f"BLOCKED {registry}/{repo}: {current} -> {candidate} — "
        "cannot verify: no vulnerability source; not updated"
    )


def vuln_ok_line(
    registry: str, repo: str, candidate: str, sources: Iterable[str]
) -> str:
    return _scrub_line(
        f"vuln-ok {registry}/{repo}:{candidate} — no known vulnerabilities "
        f"({', '.join(str(source) for source in sources)})"
    )


def unverified_warning_line(
    registry: str, repo: str, candidate: str, reason: str = ""
) -> str:
    detail = f": {reason}" if reason else ""
    return _scrub_line(
        f"WARN  unverified {registry}/{repo}:{candidate} — "
        f"no vulnerability source could verify it{detail}"
    )


def drift_warning_line(
    registry: str, repo: str, candidate: str, label_version: str
) -> str:
    return _scrub_line(
        f"WARN  {registry}/{repo}: label version drift: "
        f"tag {candidate} vs label {label_version}"
    )


def update_line(registry: str, repo: str, current: str, new: str, track: str) -> str:
    return _scrub_line(
        f"UPDATE {registry}/{repo}: {current} -> {new} (track={track})"
    )


def wrote_line(state: str, relpath: str, old: str, new: str) -> str:
    return _scrub_line(f"{state}  {relpath}: {old} -> {new}")


def summary_line(
    checked: int,
    updates: int,
    blocked: int,
    errors: int,
    mode: str,
) -> str:
    text = (
        f"summary: {checked} image refs checked, {updates} update(s), "
        f"{blocked} blocked"
    )
    if errors:
        text += f", {errors} error(s)"
    if mode:
        text += f", {mode}"
    return _scrub_line(text)


def discovery_note_line(text: str) -> str:
    return _scrub_line(f"cpe discovery: {text}")


def sbom_line(
    registry: str,
    repo: str,
    candidate: str,
    count: int,
    ecosystems: Iterable[str],
) -> str:
    return _scrub_line(
        f"sbom {registry}/{repo}:{candidate}: {count} package(s) from "
        f"{', '.join(str(ecosystem) for ecosystem in ecosystems)}"
    )


def render_json(records: list[dict[str, Any]]) -> str:
    return json.dumps(redact.scrub_obj(records), indent=2, sort_keys=False)
