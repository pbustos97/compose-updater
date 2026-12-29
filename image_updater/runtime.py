"""Container-runtime abstraction (M9a): inspect/pull/create/export only.

Executing image entrypoints is deliberately not implemented: the gate must
never run untrusted image code before human review. ``run``/``exec``/
``start``/``attach`` invocations are rejected even if called internally.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from image_updater import redact

_FORBIDDEN_SUBCOMMANDS = frozenset({"run", "exec", "start", "attach"})


class RuntimeError(LookupError):
    pass


class ContainerRuntime:
    def __init__(self, binary: str | None = None, timeout: int = 300) -> None:
        # An explicit empty string disables runtime use (registry-only path).
        self.binary = self._detect() if binary is None else (binary or None)
        self.timeout = timeout

    @staticmethod
    def _detect() -> str | None:
        for name in ("docker", "podman"):
            found = shutil.which(name)
            if found:
                return found
        return None

    def available(self) -> bool:
        return bool(self.binary)

    def _run(self, args: list[str], capture: bool = True) -> subprocess.CompletedProcess:
        if not self.binary:
            raise RuntimeError("no container runtime available")
        # Defence in depth: never invoke image entrypoints.
        if any(arg in _FORBIDDEN_SUBCOMMANDS for arg in args[:3]):
            raise RuntimeError("refusing to execute image entrypoints")
        try:
            result = subprocess.run(
                [self.binary] + args,
                capture_output=capture,
                timeout=self.timeout,
                check=False,
                text=not capture,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(redact.scrub(str(exc))) from None
        if result.returncode != 0:
            stderr = result.stderr
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", "replace")
            raise RuntimeError(
                redact.scrub((stderr or "runtime command failed").strip())
            )
        return result

    def inspect_labels(self, ref: str) -> dict[str, str]:
        result = self._run(
            ["image", "inspect", "--format", "{{json .Config.Labels}}", ref]
        )
        text = result.stdout.decode("utf-8", "replace").strip()
        if not text or text == "null":
            return {}
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return {}
        if not isinstance(data, dict):
            return {}
        return {str(k): str(v) for k, v in data.items() if v is not None}

    def pull(self, ref: str) -> None:
        self._run(["pull", ref])

    def export_rootfs(self, ref: str) -> Path:
        fd, name = tempfile.mkstemp(prefix="image-updater-rootfs-", suffix=".tar")
        os.close(fd)
        path = Path(name)
        try:
            return self.export_rootfs_to(ref, path)
        except Exception:
            path.unlink(missing_ok=True)
            raise

    def export_rootfs_to(self, ref: str, dest: Path) -> Path:
        """Export a created container's rootfs tar to `dest`, then remove it."""
        if not self.binary:
            raise RuntimeError("no container runtime available")
        created = self._run(["create", ref])
        container_id = created.stdout.decode("utf-8", "replace").strip()
        if not container_id:
            raise RuntimeError("runtime create returned no container id")
        try:
            try:
                with Path(dest).open("wb") as fh:
                    try:
                        result = subprocess.run(
                            [self.binary, "export", container_id],
                            stdout=fh,
                            stderr=subprocess.PIPE,
                            timeout=self.timeout,
                            check=False,
                        )
                    except (OSError, subprocess.TimeoutExpired) as exc:
                        raise RuntimeError(redact.scrub(str(exc))) from None
            except OSError as exc:
                raise RuntimeError(redact.scrub(str(exc))) from None
            if result.returncode != 0:
                stderr = (result.stderr or b"").decode("utf-8", "replace")
                raise RuntimeError(
                    redact.scrub(stderr.strip() or "export failed")
                )
        except Exception:
            Path(dest).unlink(missing_ok=True)
            raise
        finally:
            try:
                self._run(["rm", container_id])
            except Exception:
                pass
        return Path(dest)
