"""SBOM/package extraction and ecosystem mapping (M9b).

The tier extracts installed packages from an image rootfs without ever
executing image entrypoints:

* external scanner passthrough (optional ``syft``/``trivy`` on PATH),
* stdlib parsing of dpkg status, apk installed DB, Python dist-info,
  top-level node_modules manifests and optional Go build info,
* runtime path: ``pull`` + ``create`` + ``export`` (never ``run``/``exec``),
* registry-layer path: fetch layer blobs and parse the layer tars.

Every honest coverage gap becomes a note in :class:`SbomReport`; the tier
status vocabulary is ``ok | findings | coverage-notes | unverifiable |
error | absent`` (``findings``/``error``/``absent`` are assigned by M10).
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from image_updater import redact, registry as registry_mod
from image_updater.osvclient import PackageRecord
from image_updater.runtime import ContainerRuntime

SBOM_TIER_STATUSES = (
    "ok",
    "findings",
    "coverage-notes",
    "unverifiable",
    "error",
    "absent",
)

_OS_RELEASE_MAX = 2 * 1024 * 1024
_DPKG_STATUS_MAX = 50 * 1024 * 1024
_APK_DB_MAX = 20 * 1024 * 1024
_PYTHON_META_MAX = 2 * 1024 * 1024
_NODE_MANIFEST_MAX = 2 * 1024 * 1024
_ELF_SECTION_TABLE_MAX = 16 * 1024 * 1024
_ELF_SHSTRTAB_MAX = 4 * 1024 * 1024
_GO_BUILDINFO_MAX = 16 * 1024 * 1024

_GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"

_RPMDB_PREFIXES = (
    "var/lib/rpm/",
    "usr/lib/sysimage/rpm/",
    "lib/sysimage/rpm/",
    "usr/lib/sysdb/",
)


@dataclass
class SbomReport:
    packages: list[PackageRecord] = field(default_factory=list)
    coverage_notes: list[str] = field(default_factory=list)
    verifiable: bool = False

    @property
    def status(self) -> str:
        """Tier status before M10 adds findings/error/absent outcomes."""
        if not self.verifiable:
            return "unverifiable"
        if self.coverage_notes:
            return "coverage-notes"
        return "ok"

    def tier_status(self, has_findings: bool = False) -> str:
        if has_findings:
            return "findings"
        return self.status


@dataclass
class _RawContents:
    os_release: str | None = None
    dpkg_status: str | None = None
    apk_installed: str | None = None
    python_metadata: dict[str, str] = field(default_factory=dict)
    node_manifests: dict[str, str] = field(default_factory=dict)
    go_buildinfo: dict[str, bytes] = field(default_factory=dict)
    go_stripped: int = 0
    rpmdb_present: bool = False
    read_notes: list[str] = field(default_factory=list)

    def merge(self, other: "_RawContents") -> None:
        # Layers are supplied base-first, so a later layer overrides earlier
        # file contents at the same path (e.g. an upgraded package manifest).
        if other.os_release is not None:
            self.os_release = other.os_release
        if other.dpkg_status is not None:
            self.dpkg_status = other.dpkg_status
        if other.apk_installed is not None:
            self.apk_installed = other.apk_installed
        self.python_metadata.update(other.python_metadata)
        self.node_manifests.update(other.node_manifests)
        self.go_buildinfo.update(other.go_buildinfo)
        self.go_stripped += other.go_stripped
        self.rpmdb_present = self.rpmdb_present or other.rpmdb_present
        self.read_notes.extend(other.read_notes)


def _normalize_member(name: str) -> str:
    value = name.lstrip("/")
    while value.startswith("./"):
        value = value[2:]
    return value


def _is_node_top_level(path: str) -> bool:
    if not path.endswith("package.json"):
        return False
    parts = path.split("/")
    if "node_modules" not in parts:
        return False
    if parts.count("node_modules") != 1:
        return False
    index = parts.index("node_modules")
    remainder = parts[index + 1 :]
    if len(remainder) == 2 and remainder[1] == "package.json":
        return True
    if (
        len(remainder) == 3
        and remainder[0].startswith("@")
        and remainder[2] == "package.json"
    ):
        return True
    return False


def path_is_dist_info(name: str) -> bool:
    parts = name.split("/")
    return (
        len(parts) >= 2
        and parts[-1] == "METADATA"
        and parts[-2].endswith(".dist-info")
    )


def _seek_read(stream: Any, offset: int, size: int) -> bytes:
    if size <= 0:
        return b""
    try:
        stream.seek(offset)
        data = stream.read(size)
    except (OSError, ValueError, AttributeError):
        return b""
    return data if isinstance(data, (bytes, bytearray)) else b""


def _probe_go_elf(stream: Any) -> tuple[str, Any]:
    """Inspect an ELF64 stream for Go build info.

    Returns ``(kind, payload)`` where kind is one of ``not-go``, ``stripped``
    (Go sections present but no build info), ``note`` (unreadable/oversized)
    or ``buildinfo`` (payload is the raw section bytes).
    """
    ident = _seek_read(stream, 0, 16)
    if len(ident) < 16 or ident[:4] != b"\x7fELF":
        return "not-go", None
    if ident[4] != 2:  # ELFCLASS32 is out of scope for the minimal reader.
        return "not-go", None
    if ident[5] == 1:
        endian = "<"
    elif ident[5] == 2:
        endian = ">"
    else:
        return "not-go", None
    header = _seek_read(stream, 0, 64)
    if len(header) < 64:
        return "not-go", None
    try:
        e_shoff = struct.unpack_from(endian + "Q", header, 40)[0]
        e_shentsize = struct.unpack_from(endian + "H", header, 58)[0]
        e_shnum = struct.unpack_from(endian + "H", header, 60)[0]
        e_shstrndx = struct.unpack_from(endian + "H", header, 62)[0]
    except struct.error:
        return "not-go", None
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        return "not-go", None
    table_size = e_shentsize * e_shnum
    if table_size > _ELF_SECTION_TABLE_MAX:
        return "note", "ELF section table exceeds size guard"
    table = _seek_read(stream, e_shoff, table_size)
    if len(table) < table_size:
        return "not-go", None
    sections: list[tuple[int, int, int, int]] = []
    for index in range(e_shnum):
        base = index * e_shentsize
        try:
            sh_name = struct.unpack_from(endian + "I", table, base)[0]
            sh_type = struct.unpack_from(endian + "I", table, base + 4)[0]
            sh_offset = struct.unpack_from(endian + "Q", table, base + 24)[0]
            sh_size = struct.unpack_from(endian + "Q", table, base + 32)[0]
        except struct.error:
            return "not-go", None
        sections.append((sh_name, sh_type, sh_offset, sh_size))
    if e_shstrndx >= len(sections):
        return "not-go", None
    _str_name, _str_type, str_offset, str_size = sections[e_shstrndx]
    if str_size == 0 or str_size > _ELF_SHSTRTAB_MAX:
        return "not-go", None
    shstrtab = _seek_read(stream, str_offset, str_size)
    if len(shstrtab) < str_size:
        return "not-go", None

    def section_name(offset: int) -> str:
        if offset >= len(shstrtab):
            return ""
        end = shstrtab.find(b"\0", offset)
        if end < 0:
            end = len(shstrtab)
        return shstrtab[offset:end].decode("utf-8", "replace")

    buildinfo_section = None
    has_gopclntab = False
    for section in sections:
        name = section_name(section[0])
        if name == ".go.buildinfo":
            buildinfo_section = section
        elif name == ".gopclntab":
            has_gopclntab = True
    if buildinfo_section is None:
        if has_gopclntab:
            return "stripped", None
        return "not-go", None
    _name_index, _type, offset, size = buildinfo_section
    if size == 0:
        return "note", "Go build info section is empty"
    if size > _GO_BUILDINFO_MAX:
        return "note", "Go build info section exceeds size guard"
    data = _seek_read(stream, offset, size)
    if len(data) < size:
        return "note", "Go build info section is truncated"
    return "buildinfo", data


def _read_text_member(
    tar: tarfile.TarFile,
    member: tarfile.TarInfo,
    limit: int,
    label: str,
    raw: _RawContents,
) -> str | None:
    if member.size > limit:
        raw.read_notes.append(f"{label} exceeds size guard")
        return None
    try:
        extracted = tar.extractfile(member)
    except (tarfile.TarError, OSError):
        return None
    if extracted is None:
        return None
    return extracted.read().decode("utf-8", "replace")


def _handle_member(
    tar: tarfile.TarFile, member: tarfile.TarInfo, raw: _RawContents
) -> None:
    name = _normalize_member(member.name)
    if not name:
        return
    lower = name.lower()
    if lower.startswith(_RPMDB_PREFIXES):
        raw.rpmdb_present = True
        return
    if lower in ("etc/os-release", "usr/lib/os-release"):
        text = _read_text_member(tar, member, _OS_RELEASE_MAX, "os-release", raw)
        if text is not None:
            raw.os_release = text
        return
    if lower == "var/lib/dpkg/status":
        text = _read_text_member(tar, member, _DPKG_STATUS_MAX, "dpkg status", raw)
        if text is not None:
            raw.dpkg_status = text
        return
    if lower in ("lib/apk/db/installed", "usr/lib/apk/db/installed"):
        text = _read_text_member(tar, member, _APK_DB_MAX, "apk installed DB", raw)
        if text is not None:
            raw.apk_installed = text
        return
    if path_is_dist_info(name):
        text = _read_text_member(
            tar, member, _PYTHON_META_MAX, "Python dist-info METADATA", raw
        )
        if text is not None:
            raw.python_metadata[name] = text
        return
    if _is_node_top_level(name):
        text = _read_text_member(
            tar, member, _NODE_MANIFEST_MAX, "node_modules package.json", raw
        )
        if text is not None:
            raw.node_manifests[name] = text
        return
    # Go build info lives in ELF executables; only executable-bit members are
    # probed so ordinary data files are not opened.
    if member.size >= 64 and (member.mode & 0o111):
        try:
            stream = tar.extractfile(member)
        except (tarfile.TarError, OSError):
            return
        if stream is None:
            return
        kind, payload = _probe_go_elf(stream)
        if kind == "buildinfo" and isinstance(payload, (bytes, bytearray)):
            raw.go_buildinfo[name] = bytes(payload)
        elif kind == "stripped":
            raw.go_stripped += 1
        elif kind == "note" and payload:
            raw.read_notes.append(str(payload))


def _read_tar(source: Any) -> _RawContents:
    raw = _RawContents()
    try:
        if isinstance(source, (bytes, bytearray)):
            tar_context = tarfile.open(fileobj=io.BytesIO(source), mode="r:*")
        elif isinstance(source, (str, Path)):
            tar_context = tarfile.open(name=str(source), mode="r:*")
        else:
            # A binary stream from the registry; rewind so callers can reuse it.
            try:
                source.seek(0)
            except (AttributeError, OSError):
                pass
            tar_context = tarfile.open(fileobj=source, mode="r:*")
        with tar_context as tar:
            for member in tar.getmembers():
                if not member.isfile():
                    continue
                try:
                    _handle_member(tar, member, raw)
                except (tarfile.TarError, OSError, EOFError, ValueError):
                    raw.read_notes.append("a layer member could not be read")
    except (tarfile.TarError, OSError, EOFError):
        raw.read_notes.append("a layer archive could not be read completely")
    return raw


def parse_os_release(text: str) -> tuple[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key.strip()] = value
    return values.get("ID", "").lower(), values.get("VERSION_ID", "").strip()


def ecosystem_for_distro(distro_id: str, version_id: str) -> str | None:
    """Map os-release ID/VERSION_ID to an OSV ecosystem name (R6).

    Unknown or malformed distro identities return None so the caller records
    a coverage note instead of querying an invented ecosystem.
    """
    distro = (distro_id or "").strip().lower()
    version = (version_id or "").strip()
    if distro == "alpine":
        match = re.match(r"^(\d+)\.(\d+)", version)
        if match:
            return f"Alpine:v{match.group(1)}.{match.group(2)}"
        return None
    if distro == "debian":
        match = re.match(r"^(\d+)", version)
        if match:
            return f"Debian:{match.group(1)}"
        return None
    if distro == "ubuntu":
        match = re.match(r"^(\d+\.\d+)", version)
        if match:
            return f"Ubuntu:{match.group(1)}"
        return None
    if distro == "rocky":
        match = re.match(r"^(\d+)", version)
        if match:
            return f"Rocky Linux:{match.group(1)}"
        return None
    if distro == "almalinux":
        match = re.match(r"^(\d+)", version)
        if match:
            return f"AlmaLinux:{match.group(1)}"
        return None
    if distro == "wolfi":
        return "Wolfi"
    if distro == "chainguard":
        return "Chainguard"
    return None


def parse_dpkg_status(text: str, ecosystem: str) -> list[PackageRecord]:
    records: list[PackageRecord] = []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    for stanza in re.split(r"\n\s*\n", normalized):
        fields: dict[str, str] = {}
        for line in stanza.splitlines():
            if not line or line[0].isspace() or ":" not in line:
                continue
            key, _, value = line.partition(":")
            fields[key.strip().lower()] = value.strip()
        name = fields.get("package")
        version = fields.get("version")
        if not name or not version:
            continue
        source_field = fields.get("source", "")
        source = source_field.split()[0] if source_field else ""
        query_name = source or name
        records.append(PackageRecord(ecosystem, query_name, version, "dpkg"))
    return records


def parse_apk_installed(text: str, ecosystem: str) -> list[PackageRecord]:
    records: list[PackageRecord] = []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    name = None
    version = None

    def _flush() -> None:
        nonlocal name, version
        if name and version:
            records.append(PackageRecord(ecosystem, name, version, "apk"))
        name = None
        version = None

    for line in normalized.splitlines():
        if not line.strip():
            _flush()
            continue
        if line.startswith("P:"):
            name = line[2:].strip()
        elif line.startswith("V:"):
            version = line[2:].strip()
    _flush()
    return records


def parse_python_metadata(text: str) -> PackageRecord | None:
    name = None
    version = None
    for line in text.splitlines():
        if not line.strip():
            break
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        if key == "name":
            name = value.strip()
        elif key == "version":
            version = value.strip()
        if name and version:
            break
    if name and version:
        return PackageRecord("PyPI", name, version, "python")
    return None


def parse_package_json(text: str) -> PackageRecord | None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    name = data.get("name")
    version = data.get("version")
    if (
        isinstance(name, str)
        and isinstance(version, str)
        and name.strip()
        and version.strip()
    ):
        return PackageRecord("npm", name.strip(), version.strip(), "npm")
    return None


@dataclass(frozen=True)
class GoBuildInfo:
    go_version: str
    modules: tuple[PackageRecord, ...] = ()
    note: str | None = None


def _read_uvarint(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(data) and shift < 64:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
    raise ValueError("invalid uvarint")


def parse_go_buildinfo(data: bytes) -> GoBuildInfo | None:
    """Parse an inline ``.go.buildinfo`` section payload (Go >= 1.18)."""
    if len(data) < 32 or not data.startswith(_GO_BUILDINFO_MAGIC):
        return None
    flags = data[15]
    if flags & 0x2 == 0:
        # Pre-1.18 format stores pointers into the image; resolving virtual
        # addresses is out of scope for the minimal reader.
        return GoBuildInfo(
            go_version="",
            modules=(),
            note="legacy Go buildinfo pointer format is not supported",
        )
    pos = 32
    try:
        version_len, pos = _read_uvarint(data, pos)
        if pos + version_len > len(data):
            return None
        version = data[pos : pos + version_len].decode("utf-8", "replace")
        pos += version_len
        mod_len, pos = _read_uvarint(data, pos)
        if pos + mod_len > len(data):
            return None
        modinfo = bytes(data[pos : pos + mod_len])
    except ValueError:
        return None
    # Go frames modinfo between 16-byte sentinels; strip when present.
    if len(modinfo) >= 33 and modinfo[-17] == 0x0A:
        modinfo = modinfo[16:-16]
    else:
        modinfo = b""
    modules: list[PackageRecord] = []
    for line in modinfo.decode("utf-8", "replace").splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0] == "dep":
            path = parts[1].strip()
            version_string = parts[2].strip()
            if path and version_string and version_string != "(devel)":
                modules.append(
                    PackageRecord("Go", path, version_string, "go-buildinfo")
                )
    return GoBuildInfo(go_version=version, modules=tuple(modules))


def _dedupe_notes(notes: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for note in notes:
        if note and note not in seen:
            seen.add(note)
            result.append(note)
    return result


def _report_from_merged(merged: _RawContents) -> SbomReport:
    report = SbomReport()
    report.coverage_notes.extend(merged.read_notes)

    ecosystem: str | None = None
    if merged.os_release:
        distro_id, version_id = parse_os_release(merged.os_release)
        ecosystem = ecosystem_for_distro(distro_id, version_id)
        if ecosystem is None:
            safe_id = re.sub(r"[^A-Za-z0-9._-]", "", distro_id)[:32] or "unknown"
            safe_ver = re.sub(r"[^A-Za-z0-9._-]", "", version_id)[:32] or "unknown"
            report.coverage_notes.append(
                f"unsupported distro for OSV mapping: {safe_id} {safe_ver}"
            )
    elif merged.dpkg_status or merged.apk_installed:
        report.coverage_notes.append(
            "os-release missing; distro packages cannot be mapped to an OSV ecosystem"
        )

    if merged.dpkg_status:
        if ecosystem and ecosystem.startswith(("Debian:", "Ubuntu:")):
            report.packages.extend(parse_dpkg_status(merged.dpkg_status, ecosystem))
        elif ecosystem:
            report.coverage_notes.append(
                f"dpkg packages not enumerated (ecosystem {ecosystem} is not Debian/Ubuntu)"
            )
        else:
            report.coverage_notes.append(
                "dpkg packages not enumerated (no OSV ecosystem)"
            )
    if merged.apk_installed:
        if ecosystem and ecosystem.startswith("Alpine:"):
            report.packages.extend(
                parse_apk_installed(merged.apk_installed, ecosystem)
            )
        elif ecosystem:
            report.coverage_notes.append(
                f"apk packages not enumerated (ecosystem {ecosystem} is not Alpine)"
            )
        else:
            report.coverage_notes.append(
                "apk packages not enumerated (no OSV ecosystem)"
            )

    for _path, text in merged.python_metadata.items():
        record = parse_python_metadata(text)
        if record is not None:
            report.packages.append(record)
    for _path, text in merged.node_manifests.items():
        record = parse_package_json(text)
        if record is not None:
            report.packages.append(record)
    for _path, payload in merged.go_buildinfo.items():
        info = parse_go_buildinfo(payload)
        if info is None:
            report.coverage_notes.append("Go build info could not be parsed")
            continue
        if info.note:
            report.coverage_notes.append(info.note)
        report.packages.extend(info.modules)
    if merged.go_stripped:
        report.coverage_notes.append(
            "Go build info missing in a Go binary (stripped?)"
        )
    if merged.rpmdb_present:
        report.coverage_notes.append("rpm packages not enumerated")

    unique: dict[tuple[str, str, str], PackageRecord] = {}
    for record in report.packages:
        unique[(record.ecosystem, record.name, record.version)] = record
    report.packages = list(unique.values())
    report.coverage_notes = _dedupe_notes(report.coverage_notes)
    if not report.packages:
        if not report.coverage_notes:
            report.coverage_notes.append("no packages found in image rootfs")
        report.verifiable = False
    else:
        report.verifiable = True
    return report


def _build_report(raw_contents: list[_RawContents]) -> SbomReport:
    merged = _RawContents()
    for item in raw_contents:
        merged.merge(item)
    return _report_from_merged(merged)


def extract_from_sources(sources: list[Any]) -> SbomReport:
    raw = [_read_tar(source) for source in sources]
    return _build_report(raw)


def extract_from_tar(source: Any) -> SbomReport:
    return extract_from_sources([source])


def extract_from_tar_bytes(data: bytes) -> SbomReport:
    return extract_from_tar(data)


# --- optional external scanners -------------------------------------------


@dataclass(frozen=True)
class _PurlParts:
    kind: str
    namespace: str
    name: str
    version: str
    qualifiers: dict[str, str]


def _parse_purl_parts(purl: str) -> _PurlParts | None:
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("#", 1)[0]
    main, _, query = body.partition("?")
    if "@" not in main:
        return None
    path_part, _, version = main.rpartition("@")
    if not version:
        return None
    path_part = unquote(path_part)
    version = unquote(version)
    kind, _, rest = path_part.partition("/")
    if not kind or not rest:
        return None
    segments = rest.split("/")
    name = segments[-1]
    namespace = "/".join(segments[:-1])
    qualifiers: dict[str, str] = {}
    for item in query.split("&"):
        if "=" not in item:
            continue
        key, value = item.split("=", 1)
        qualifiers[unquote(key).lower()] = unquote(value)
    return _PurlParts(
        kind=kind.lower(),
        namespace=namespace,
        name=name,
        version=version,
        qualifiers=qualifiers,
    )


def _ecosystem_from_purl(
    parts: _PurlParts, explicit_name: str | None = None
) -> tuple[str, str] | None:
    name = explicit_name or (
        f"{parts.namespace}/{parts.name}" if parts.namespace else parts.name
    )
    kind = parts.kind
    if kind == "pypi":
        return "PyPI", name
    if kind == "npm":
        return "npm", name
    if kind == "golang":
        return "Go", name
    if kind == "cargo":
        return "crates.io", name
    if kind == "gem":
        return "RubyGems", name
    if kind == "nuget":
        return "NuGet", name
    if kind == "maven":
        if parts.namespace and not explicit_name:
            name = f"{parts.namespace}:{parts.name}"
        return "Maven", name
    if kind == "composer":
        return "Packagist", name
    if kind == "hex":
        return "Hex", name
    if kind == "pub":
        return "Pub", name
    distro = (parts.qualifiers.get("distro") or "").strip().lower()
    if kind == "deb":
        if distro.startswith("debian-"):
            version = distro.split("-", 1)[1]
            match = re.match(r"^(\d+)", version)
            if match:
                return f"Debian:{match.group(1)}", name
        elif distro.startswith("ubuntu-"):
            version = distro.split("-", 1)[1]
            match = re.match(r"^(\d+\.\d+)", version)
            if match:
                return f"Ubuntu:{match.group(1)}", name
        return None
    if kind == "apk":
        if distro.startswith("alpine-"):
            version = distro.split("-", 1)[1]
            match = re.match(r"^(\d+)\.(\d+)", version)
            if match:
                return f"Alpine:v{match.group(1)}.{match.group(2)}", name
        return None
    return None


def _package_from_external(
    purl: str,
    name: str | None = None,
    version: str | None = None,
    origin: str = "external",
) -> PackageRecord | None:
    parts = _parse_purl_parts(purl)
    if parts is None:
        return None
    package_version = (version or parts.version or "").strip()
    package_name = (name or "").strip() or None
    mapped = _ecosystem_from_purl(parts, package_name)
    if mapped is None:
        return None
    ecosystem, mapped_name = mapped
    mapped_name = mapped_name.strip()
    if not mapped_name or not package_version:
        return None
    return PackageRecord(ecosystem, mapped_name, package_version, origin)


def _parse_syft_result(text: str) -> tuple[list[PackageRecord], int]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise json.JSONDecodeError("syft-json is not an object", text, 0)
    packages: list[PackageRecord] = []
    skipped = 0
    for artifact in data.get("artifacts") or []:
        if not isinstance(artifact, dict):
            continue
        purl = artifact.get("purl")
        if not isinstance(purl, str) or not purl:
            continue
        name = artifact.get("name")
        version = artifact.get("version")
        record = _package_from_external(
            purl,
            name if isinstance(name, str) else None,
            version if isinstance(version, str) else None,
            origin="syft",
        )
        if record is None:
            skipped += 1
        else:
            packages.append(record)
    return packages, skipped


def parse_syft_json(text: str) -> list[PackageRecord]:
    packages, _skipped = _parse_syft_result(text)
    return packages


def _parse_trivy_result(text: str) -> tuple[list[PackageRecord], int]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise json.JSONDecodeError("trivy output is not an object", text, 0)
    packages: list[PackageRecord] = []
    skipped = 0
    components: list[dict] = []
    if data.get("bomFormat") == "CycloneDX":
        components = [
            comp for comp in (data.get("components") or []) if isinstance(comp, dict)
        ]
    elif isinstance(data.get("spdxVersion"), str):
        for pkg in data.get("packages") or []:
            if not isinstance(pkg, dict):
                continue
            purl = ""
            for ref in pkg.get("externalRefs") or []:
                if (
                    isinstance(ref, dict)
                    and ref.get("referenceType") == "purl"
                    and isinstance(ref.get("referenceLocator"), str)
                ):
                    purl = ref["referenceLocator"]
                    break
            components.append(
                {
                    "purl": purl,
                    "name": pkg.get("name"),
                    "version": pkg.get("versionInfo"),
                }
            )
    else:
        # Trivy's vulnerability JSON reports only vulnerable packages, which
        # cannot prove a clean image; do not treat it as an SBOM.
        return [], 1
    for component in components:
        purl = component.get("purl")
        if not isinstance(purl, str) or not purl:
            skipped += 1
            continue
        name = component.get("name")
        version = component.get("version")
        record = _package_from_external(
            purl,
            name if isinstance(name, str) else None,
            version if isinstance(version, str) else None,
            origin="trivy",
        )
        if record is None:
            skipped += 1
        else:
            packages.append(record)
    return packages, skipped


def parse_trivy_json(text: str) -> list[PackageRecord]:
    packages, _skipped = _parse_trivy_result(text)
    return packages


def scan_external(
    ref: str,
    timeout: int = 300,
    *,
    which: Any = None,
    runner: Any = None,
) -> SbomReport | None:
    """Optional syft/trivy passthrough; returns None when neither exists.

    Both scanners are optional; failures are recorded as coverage notes and
    the caller falls back to stdlib parsing. Neither command executes the
    image's entrypoint.
    """
    which_fn = which or shutil.which
    run_fn = runner or subprocess.run
    notes: list[str] = []
    any_scanner = False
    commands: list[tuple[str, list[str]]] = []
    syft = which_fn("syft")
    if syft:
        any_scanner = True
        commands.append(("syft", [str(syft), ref, "-o", "syft-json", "-q"]))
    trivy = which_fn("trivy")
    if trivy:
        any_scanner = True
        commands.append(
            ("trivy", [str(trivy), "image", "--format", "cyclonedx", "--quiet", ref])
        )
    for name, argv in commands:
        try:
            result = run_fn(
                argv,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            notes.append(f"{name} scanner error: {redact.scrub(str(exc))}")
            continue
        if result.returncode != 0:
            stderr = result.stderr or b""
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", "replace")
            detail = redact.scrub((stderr or "").strip()[:120])
            notes.append(
                f"{name} scanner failed: {detail or f'exit {result.returncode}'}"
            )
            continue
        stdout = result.stdout or b""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", "replace")
        try:
            if name == "syft":
                packages, skipped = _parse_syft_result(stdout)
            else:
                packages, skipped = _parse_trivy_result(stdout)
        except json.JSONDecodeError:
            notes.append(f"{name} scanner output could not be parsed")
            continue
        if skipped:
            notes.append(
                f"{name} scanner: {skipped} package(s) not mapped to an OSV ecosystem"
            )
        if packages:
            return SbomReport(
                packages=packages,
                coverage_notes=_dedupe_notes(notes),
                verifiable=True,
            )
        notes.append(f"{name} scanner produced no mappable packages")
    if not any_scanner:
        return None
    return SbomReport(
        packages=[], coverage_notes=_dedupe_notes(notes), verifiable=False
    )


class SbomTier:
    """Collects packages from the candidate image for the SBOM tier."""

    def __init__(
        self,
        registry_client: registry_mod.RegistryClient | None,
        config: Any,
        runtime: Any = None,
        env: dict[str, str] | None = None,
    ) -> None:
        self.registry = registry_client
        self.config = config
        self.runtime = runtime
        self.env = env

    def _max_layer_bytes(self) -> int:
        defaults = getattr(self.config, "defaults", None)
        value = getattr(defaults, "sbom_max_layer_mb", 600)
        try:
            mb = int(value)
        except (TypeError, ValueError):
            mb = 600
        return max(0, mb) * 1024 * 1024

    def _max_total_bytes(self) -> int:
        """Optional cumulative layer cap; 0 (or unset) means no total cap."""
        defaults = getattr(self.config, "defaults", None)
        value = getattr(defaults, "sbom_max_total_mb", 0)
        try:
            mb = int(value)
        except (TypeError, ValueError):
            mb = 0
        return max(0, mb) * 1024 * 1024

    @staticmethod
    def _size_guard_report() -> SbomReport:
        return SbomReport(
            packages=[],
            coverage_notes=["layer exceeds sbom_max_layer_mb guard"],
            verifiable=False,
        )

    @staticmethod
    def _total_guard_report() -> SbomReport:
        return SbomReport(
            packages=[],
            coverage_notes=["layer total exceeds sbom_max_total_mb guard"],
            verifiable=False,
        )

    def collect(
        self,
        registry: str,
        repo: str,
        tag: str,
        labels: dict[str, str] | None = None,
    ) -> SbomReport:
        full_ref = f"{registry}/{repo}:{tag}"
        external = scan_external(full_ref)
        if external is not None and external.packages:
            return external

        errors: list[Exception] = []
        report: SbomReport | None = None
        runtime = self.runtime
        if (
            runtime is not None
            and runtime is not False
            and getattr(runtime, "available", lambda: True)()
        ):
            try:
                report = self._collect_via_runtime(runtime, full_ref)
            except Exception as exc:  # fall through to registry layers
                errors.append(exc)
                report = None
        if report is None and self.registry is not None:
            try:
                report = self._collect_via_registry(registry, repo, tag)
            except Exception as exc:
                errors.append(exc)
                report = None
        if report is None and self.runtime is None:
            detected = ContainerRuntime()
            if detected.available():
                try:
                    report = self._collect_via_runtime(detected, full_ref)
                except Exception as exc:
                    errors.append(exc)
                    report = None
        if report is None:
            if errors:
                raise errors[-1]
            return SbomReport(
                packages=[],
                coverage_notes=["no runtime or registry access to image rootfs"],
                verifiable=False,
            )
        if external is not None:
            report.coverage_notes.extend(external.coverage_notes)
            report.coverage_notes = _dedupe_notes(report.coverage_notes)
        return report

    def _collect_via_runtime(self, runtime: Any, full_ref: str) -> SbomReport:
        if not getattr(runtime, "available", lambda: True)():
            raise RuntimeError("no container runtime available")
        pull_error: Exception | None = None
        pull = getattr(runtime, "pull", None)
        if callable(pull):
            try:
                pull(full_ref)
            except Exception as exc:
                # A local image may still be exportable without pulling.
                pull_error = exc
        fd, tmp_name = tempfile.mkstemp(
            prefix="image-updater-rootfs-", suffix=".tar"
        )
        os.close(fd)
        path = Path(tmp_name)
        try:
            export_to = getattr(runtime, "export_rootfs_to", None)
            if callable(export_to):
                try:
                    export_to(full_ref, path)
                except Exception as exc:
                    if pull_error is not None:
                        raise RuntimeError(
                            "runtime pull failed "
                            f"({redact.scrub(str(pull_error))}); "
                            f"export failed ({redact.scrub(str(exc))})"
                        ) from None
                    raise
            else:
                exported = runtime.export_rootfs(full_ref)
                path = Path(exported)
            return extract_from_tar(path)
        finally:
            try:
                path.unlink()
            except OSError:
                pass

    def _collect_via_registry(
        self, registry: str, repo: str, tag: str
    ) -> SbomReport:
        max_layer_bytes = self._max_layer_bytes()
        max_total_bytes = self._max_total_bytes()
        layers = self.registry.layers(registry, repo, tag)
        if not layers:
            return SbomReport(
                packages=[],
                coverage_notes=["image manifest has no layers"],
                verifiable=False,
            )
        stream_blob = getattr(self.registry, "stream_blob", None)
        if max_total_bytes > 0:
            declared_total = sum(
                max(0, layer["size"])
                for layer in layers
                if layer.get("digest") and isinstance(layer.get("size"), int)
            )
            if declared_total > max_total_bytes:
                return self._total_guard_report()
        merged = _RawContents()
        processed = 0
        declared_total = 0
        downloaded_total = 0
        for layer in layers:
            digest = layer.get("digest")
            if not digest:
                continue
            size = layer.get("size")
            if (
                isinstance(size, int)
                and max_layer_bytes >= 0
                and size > max_layer_bytes
            ):
                return self._size_guard_report()
            if isinstance(size, int) and max_total_bytes > 0:
                declared_total += max(0, size)
                if declared_total > max_total_bytes:
                    return self._total_guard_report()
            if callable(stream_blob):
                # Spool one layer to a scratch temp file, parse and merge it,
                # then release it before fetching the next layer. Peak memory
                # stays bounded by the per-member guards, not total image size.
                with tempfile.TemporaryFile() as spool:
                    layer_bytes = 0
                    blob_iter = stream_blob(
                        registry, repo, str(digest), max_layer_bytes
                    )
                    try:
                        for chunk in blob_iter:
                            if not isinstance(chunk, (bytes, bytearray)):
                                continue
                            chunk_len = len(chunk)
                            layer_bytes += chunk_len
                            if (
                                max_layer_bytes >= 0
                                and layer_bytes > max_layer_bytes
                            ):
                                return self._size_guard_report()
                            downloaded_total += chunk_len
                            if (
                                max_total_bytes > 0
                                and downloaded_total > max_total_bytes
                            ):
                                return self._total_guard_report()
                            spool.write(chunk)
                    except Exception as exc:
                        if "sbom_max_layer_mb" in str(exc):
                            return self._size_guard_report()
                        raise
                    finally:
                        close = getattr(blob_iter, "close", None)
                        if callable(close):
                            close()
                    spool.seek(0)
                    layer_raw = _read_tar(spool)
            else:
                try:
                    blob = self.registry.fetch_blob(
                        registry, repo, str(digest), max_layer_bytes
                    )
                except Exception as exc:
                    if "sbom_max_layer_mb" in str(exc):
                        return self._size_guard_report()
                    raise
                if not isinstance(blob, (bytes, bytearray)):
                    continue
                if max_layer_bytes >= 0 and len(blob) > max_layer_bytes:
                    return self._size_guard_report()
                downloaded_total += len(blob)
                if (
                    max_total_bytes > 0
                    and downloaded_total > max_total_bytes
                ):
                    return self._total_guard_report()
                layer_raw = _read_tar(blob)
            merged.merge(layer_raw)
            processed += 1
        if processed == 0:
            return SbomReport(
                packages=[],
                coverage_notes=["image manifest has no layers"],
                verifiable=False,
            )
        return _report_from_merged(merged)
