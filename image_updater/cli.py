"""CLI entry point and orchestration loop (M12)."""

from __future__ import annotations

import sys
from pathlib import Path

if __package__ in (None, ""):
    _parent = str(Path(__file__).resolve().parent.parent)
    if _parent not in sys.path:
        sys.path.insert(0, _parent)

import argparse
import json
from typing import Any

from image_updater import __version__, config as config_mod, discovery, redact, report
from image_updater import httpclient, registry, rewrite, tagselect, vulngate


def build_parser(default_root: Path | None = None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Update pinned container image tags with a vulnerability gate."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=default_root,
        help="tree to scan (default: current directory)",
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="report changes without writing"
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit 1 when an update candidate exists",
    )
    parser.add_argument("--config", type=Path, help="explicit config file")
    parser.add_argument("--json", action="store_true", help="emit JSON report")
    parser.add_argument("--arch", help="architecture for multi-arch manifests")
    parser.add_argument(
        "--sbom",
        choices=config_mod.CLI_SBOM_MODES,
        default="auto",
        help="SBOM tier mode (default: auto = config-resolved)",
    )
    parser.add_argument(
        "--verbose", action="store_true", help="show CPE discovery details"
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    return parser


def _base_record(ref: discovery.ImageRef) -> dict[str, Any]:
    return {
        "ref": ref.raw,
        "file": ref.file,
        "line": ref.line,
        "current": ref.tag,
        "candidate": None,
        "candidate_digest": None,
        "decision": None,
        "scheme": None,
        "tiers": {},
        "findings": [],
        "notes": [],
    }


def _warning_record(warning: discovery.DiscoveryWarning) -> dict[str, Any]:
    return {
        "ref": warning.ref,
        "file": warning.file,
        "line": warning.line,
        "current": None,
        "candidate": None,
        "candidate_digest": None,
        "decision": "skipped",
        "scheme": None,
        "tiers": {},
        "findings": [],
        "notes": [warning.reason],
    }


def main(
    argv: list[str] | None = None, default_root: Path | None = None
) -> int:
    parser = build_parser(default_root)
    args = parser.parse_args(argv)
    root = (args.root or Path.cwd()).resolve()
    json_mode = bool(args.json)

    def emit(line: str) -> None:
        if not json_mode:
            print(line, flush=True)

    try:
        cfg = config_mod.load_config(root, args.config)
    except (config_mod.ConfigError, OSError) as exc:
        if json_mode:
            print(report.render_json([]))
        else:
            print(redact.scrub(f"ERROR config: {exc}"), flush=True)
        return 2

    try:
        files = discovery.compose_files(root, cfg.skip_dirs())
    except OSError as exc:
        if json_mode:
            print(report.render_json([]))
        else:
            print(redact.scrub(f"ERROR cannot scan tree: {exc}"), flush=True)
        return 2
    if not files:
        if json_mode:
            print(report.render_json([]))
        else:
            print("no compose files found under .", flush=True)
        return 2

    try:
        scan = discovery.scan_tree(root, cfg.skip_dirs())
    except (OSError, UnicodeDecodeError) as exc:
        if json_mode:
            print(report.render_json([]))
        else:
            print(redact.scrub(f"ERROR cannot scan tree: {exc}"), flush=True)
        return 2

    records: list[dict[str, Any]] = []
    for warning in scan.warnings:
        emit(report.warning_line(warning.file, warning.reason))
        records.append(_warning_record(warning))

    http = httpclient.HttpClient(nvd_key_env=cfg.defaults.nvd_key_env)
    registry_client = registry.RegistryClient(
        config=cfg,
        http=http,
        arch=args.arch or cfg.defaults.arch,
    )

    write = not (args.dry_run or args.check)
    updates: dict[str, str] = {}
    checked = 0
    blocked = 0
    errors = 0
    check_errors = 0
    gate: vulngate.VulnGate | None = None

    for ref in scan.refs:
        record = _base_record(ref)
        image_cfg = cfg.image_for(ref.registry, ref.repo, ref.raw)
        if image_cfg.skip:
            emit(
                report.warning_line(ref.file, f"skipped by config: {ref.raw}")
            )
            record["decision"] = "skipped"
            record["notes"].append("skipped by config")
            records.append(record)
            continue
        track = cfg.effective_track(image_cfg)
        scheme = tagselect.infer_scheme(ref.tag, track)
        if scheme is None:
            emit(report.warning_line(ref.file, f"no scheme for {ref.raw}"))
            record["decision"] = "skipped"
            record["notes"].append("no scheme for current tag")
            records.append(record)
            continue
        checked += 1
        record["scheme"] = {
            "vprefix": scheme.vprefix,
            "flavour": scheme.flavour,
            "parts": scheme.parts,
            "track": scheme.track,
        }
        try:
            tags = registry_client.tags(ref.registry, ref.repo)
            new_tag = tagselect.select_newest(ref.tag, tags, scheme)
        except Exception as exc:
            errors += 1
            message = redact.scrub(str(exc))
            emit(report.error_line(ref.registry, ref.repo, message))
            record["decision"] = "blocked-error"
            record["notes"].append(message)
            records.append(record)
            continue
        if new_tag == ref.tag:
            emit(
                report.ok_line(
                    ref.registry, ref.repo, ref.tag, scheme.track
                )
            )
            record["decision"] = "current"
            record["candidate"] = ref.tag
            records.append(record)
            continue
        try:
            info = registry_client.labels_for(ref.registry, ref.repo, new_tag)
        except Exception as exc:
            errors += 1
            message = redact.scrub(str(exc))
            emit(report.error_line(ref.registry, ref.repo, message))
            record["candidate"] = new_tag
            record["decision"] = "blocked-error"
            record["notes"].append(message)
            records.append(record)
            continue
        record["candidate"] = new_tag
        record["candidate_digest"] = info.digest
        label_version = info.labels.get("org.opencontainers.image.version") or ""
        if label_version and not tagselect.label_version_matches(
            new_tag, label_version, scheme
        ):
            emit(
                report.drift_warning_line(
                    ref.registry, ref.repo, new_tag, label_version
                )
            )
            record["notes"].append(
                f"label version drift: tag {new_tag} vs label {label_version}"
            )
        if gate is None:
            gate = vulngate.VulnGate(
                cfg, http=http, registry_client=registry_client
            )
        try:
            decision = gate.check(
                ref,
                new_tag,
                scheme,
                info.labels,
                sbom_cli=args.sbom,
            )
        except Exception as exc:
            check_errors += 1
            message = redact.scrub(str(exc))
            emit(report.error_line(ref.registry, ref.repo, message))
            record["decision"] = "blocked-error"
            record["notes"].append(message)
            records.append(record)
            continue
        record["decision"] = decision.decision
        record["tiers"] = dict(decision.tiers)
        record["findings"] = [
            {"source": finding.source, "id": finding.id}
            for finding in decision.findings
        ]
        record["notes"].extend(decision.notes)

        if decision.decision == "blocked-error":
            check_errors += 1
            emit(
                report.blocked_error_line(
                    ref.registry,
                    ref.repo,
                    ref.tag,
                    new_tag,
                    decision.errors,
                )
            )
        elif decision.decision == "blocked-unverifiable":
            check_errors += 1
            emit(
                report.blocked_unverifiable_line(
                    ref.registry,
                    ref.repo,
                    ref.tag,
                    new_tag,
                    decision.unverifiable_reason or "",
                )
            )
        elif decision.decision == "blocked-findings":
            blocked += 1
            emit(
                report.blocked_findings_line(
                    ref.registry,
                    ref.repo,
                    ref.tag,
                    new_tag,
                    decision.findings,
                )
            )
        elif decision.decision == "update":
            if decision.warning == "unverified":
                emit(
                    report.unverified_warning_line(
                        ref.registry,
                        ref.repo,
                        new_tag,
                        decision.unverifiable_reason or "",
                    )
                )
            else:
                emit(
                    report.vuln_ok_line(
                        ref.registry,
                        ref.repo,
                        new_tag,
                        decision.tiers_ok,
                    )
                )
            if (
                decision.tiers.get("sbom")
                in ("ok", "coverage-notes", "findings")
                and decision.sbom_packages
            ):
                emit(
                    report.sbom_line(
                        ref.registry,
                        ref.repo,
                        new_tag,
                        decision.sbom_packages,
                        decision.sbom_ecosystems,
                    )
                )
            updates[ref.raw] = f"{ref.raw.rsplit(':', 1)[0]}:{new_tag}"
            emit(
                report.update_line(
                    ref.registry, ref.repo, ref.tag, new_tag, scheme.track
                )
            )
        if args.verbose:
            if decision.cpe_status:
                emit(
                    report.discovery_note_line(
                        f"status={decision.cpe_status} keyword={decision.cpe_keyword} "
                        f"why={decision.cpe_why}"
                    )
                )
            for prefix, reason in decision.cpe_rejected:
                emit(
                    report.discovery_note_line(
                        f"rejected {prefix}: {reason}"
                    )
                )
            for note in decision.notes:
                if note.startswith("sbom coverage:"):
                    emit(redact.scrub(note))
        records.append(record)

    if updates:
        for path in files:
            rel = path.relative_to(root).as_posix()
            try:
                changed = rewrite.update_file(path, updates, dry_run=not write)
            except (OSError, UnicodeDecodeError) as exc:
                errors += 1
                emit(
                    redact.scrub(
                        f"ERROR rewrite {rel}: {exc}"
                    )
                )
                continue
            state = "wrote" if write else "would update"
            for old, new, _line in changed:
                emit(report.wrote_line(state, rel, old, new))

    error_total = errors + check_errors
    mode = "dry-run" if args.dry_run else ("" if write else "check")
    if json_mode:
        print(report.render_json(records), flush=True)
    else:
        print(
            report.summary_line(
                checked, len(updates), blocked, error_total, mode
            ),
            flush=True,
        )
    if error_total:
        return 2
    if args.check and (updates or blocked):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
