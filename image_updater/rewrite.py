"""Atomic, byte-preserving in-place compose rewriting (M3b)."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from image_updater.discovery import IMAGE_LINE


def update_file(
    path: Path, ref_updates: dict[str, str], dry_run: bool
) -> list[tuple[str, str, str]]:
    """Rewrite image refs in one compose file; returns (old, new, line)."""
    path = Path(path)
    # newline="" preserves CRLF/CR line endings byte-for-byte on rewrite.
    with path.open("r", encoding="utf-8", newline="") as fh:
        text = fh.read()
    lines = text.splitlines(keepends=True)
    changed: list[tuple[str, str, str]] = []
    out: list[str] = []
    for line in lines:
        body = line.rstrip("\r\n")
        newline = line[len(body):]
        match = IMAGE_LINE.match(body)
        if match and match.group("q1") == match.group("q2"):
            ref = match.group("ref")
            # Interpolated refs can never be proven concrete: never rewrite.
            if "$" in ref:
                out.append(line)
                continue
            new_ref = ref_updates.get(ref)
            if new_ref and new_ref != ref:
                new_line = (
                    f"{match.group('prefix')}{match.group('q1')}{new_ref}"
                    f"{match.group('q2')}{match.group('suffix')}"
                )
                changed.append((ref, new_ref, body.strip()))
                out.append(new_line + newline)
                continue
        out.append(line)
    if changed and not dry_run:
        stat = path.stat()
        fd, tmp_name = tempfile.mkstemp(
            dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                fh.write("".join(out))
            os.chmod(tmp_name, stat.st_mode & 0o7777)
            os.replace(tmp_name, path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    return changed
