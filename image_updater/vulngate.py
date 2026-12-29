"""Tier orchestration and fail-closed decision matrix (M10)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from image_updater import config as config_mod
from image_updater import cpediscover, httpclient, nvd, osvclient, redact, tagselect
from image_updater.discovery import ImageRef
from image_updater.nvd import Finding


@dataclass
class CheckResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    tiers_ok: list[str] = field(default_factory=list)
    unverifiable_reason: str | None = None
    tiers: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    sbom_packages: int = 0
    sbom_ecosystems: list[str] = field(default_factory=list)
    cpe_status: str = ""
    cpe_rejected: tuple = ()
    cpe_why: str = ""
    cpe_keyword: str = ""
    cpe_prefixes: tuple = ()
    cpe_repo_url: str | None = None
    sbom_coverage_notes: list[str] = field(default_factory=list)


@dataclass
class GateDecision:
    decision: str
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    tiers_ok: list[str] = field(default_factory=list)
    unverifiable_reason: str | None = None
    tiers: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    warning: str | None = None
    sbom_packages: int = 0
    sbom_ecosystems: list[str] = field(default_factory=list)
    cpe_status: str = ""
    cpe_rejected: tuple = ()
    cpe_why: str = ""
    cpe_keyword: str = ""
    cpe_prefixes: tuple = ()

    @property
    def exit_code_effect(self) -> int:
        return 2 if self.decision in ("blocked-error", "blocked-unverifiable") else 0

    @property
    def blocked(self) -> bool:
        return self.decision.startswith("blocked-")


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    unique: dict[tuple[str, str], Finding] = {}
    for finding in findings:
        unique.setdefault((finding.source, finding.id), finding)
    return list(unique.values())


def decide(
    result: CheckResult,
    allow_unverified: bool = False,
) -> GateDecision:
    """Apply the fail-closed decision matrix to a tier result (M10)."""
    findings = dedupe_findings(list(result.findings))
    errors = [redact.scrub(error) for error in result.errors]
    reason = (
        redact.scrub(result.unverifiable_reason)
        if result.unverifiable_reason
        else None
    )
    if errors:
        decision = "blocked-error"
        warning = None
    elif findings:
        decision = "blocked-findings"
        warning = None
    elif not result.tiers_ok:
        if reason is None:
            reason = "no vulnerability source"
        if allow_unverified:
            decision = "update"
            warning = "unverified"
        else:
            decision = "blocked-unverifiable"
            warning = None
    else:
        decision = "update"
        warning = None
    return GateDecision(
        decision=decision,
        findings=findings,
        errors=errors,
        tiers_ok=list(result.tiers_ok),
        unverifiable_reason=reason,
        tiers=dict(result.tiers),
        notes=[redact.scrub(note) for note in result.notes],
        warning=warning,
        sbom_packages=result.sbom_packages,
        sbom_ecosystems=list(result.sbom_ecosystems),
        cpe_status=result.cpe_status,
        cpe_rejected=result.cpe_rejected,
        cpe_why=redact.scrub(result.cpe_why),
        cpe_keyword=result.cpe_keyword,
        cpe_prefixes=result.cpe_prefixes,
    )


class VulnGate:
    def __init__(
        self,
        config: config_mod.Config,
        http: httpclient.HttpClient | None = None,
        nvd_client: nvd.NvdClient | None = None,
        osv_client: Any = None,
        registry_client: Any = None,
        sbom_collector: Callable[..., Any] | None = None,
        discovery: cpediscover.CpeDiscovery | None = None,
        env: dict[str, str] | None = None,
    ) -> None:
        self.config = config
        self.env = env
        self.http = http or httpclient.HttpClient(
            nvd_key_env=config.defaults.nvd_key_env, env=env
        )
        self.nvd = nvd_client or nvd.NvdClient(
            self.http,
            key_env=config.defaults.nvd_key_env,
            env=env,
        )
        self.osv = osv_client or osvclient.OsvClient(self.http)
        self.registry = registry_client
        self.sbom_collector = sbom_collector
        if self.sbom_collector is None and registry_client is not None:
            from image_updater import sbom as sbom_mod

            self.sbom_collector = sbom_mod.SbomTier(
                registry_client, config, env=env
            ).collect
        self.discovery = discovery or cpediscover.CpeDiscovery(
            self.nvd, max_cpe_pages=config.defaults.max_cpe_pages
        )

    def check(
        self,
        image: ImageRef,
        candidate_tag: str,
        scheme: tagselect.TagScheme,
        labels: dict[str, str] | None = None,
        sbom_cli: str = "auto",
    ) -> GateDecision:
        labels = labels or {}
        image_cfg = self.config.image_for(
            image.registry, image.repo, image.raw
        )
        sbom_mode = self.config.effective_sbom_mode(image_cfg, sbom_cli)
        allow_unverified = self.config.effective_allow_unverified(image_cfg)
        osv_version, nvd_version = tagselect.tag_version(candidate_tag, scheme)

        result = CheckResult()
        discovery_failed = False
        if image_cfg.nvd_cpe:
            cpe_decision = cpediscover.CpeDecision(
                status="accepted",
                prefixes=tuple(image_cfg.nvd_cpe),
                repo_url=None,
                keyword="",
                rejected=(),
                why="config nvd_cpe replaces discovery",
            )
            result.notes.append(
                "cpe discovery: config nvd_cpe replaces discovery"
            )
        else:
            try:
                cpe_decision = self.discovery.discover(
                    image.repo, labels, None
                )
            except Exception as exc:
                message = redact.scrub(str(exc))
                result.errors.append(f"CPE discovery: {message}")
                result.cpe_status = "error"
                result.cpe_why = message
                result.tiers["nvd_cpe"] = "error"
                discovery_failed = True
                cpe_decision = cpediscover.CpeDecision(
                    status="no-match",
                    prefixes=(),
                    repo_url=None,
                    keyword="",
                    rejected=(),
                    why=message,
                )
            else:
                if cpe_decision.why:
                    result.notes.append(f"cpe discovery: {cpe_decision.why}")
                for prefix, reason in cpe_decision.rejected:
                    result.notes.append(f"rejected: {prefix} ({reason})")
        result.cpe_status = (
            "error" if discovery_failed else cpe_decision.status
        )
        result.cpe_rejected = cpe_decision.rejected
        result.cpe_why = cpe_decision.why
        result.cpe_keyword = cpe_decision.keyword
        result.cpe_prefixes = cpe_decision.prefixes
        result.cpe_repo_url = cpe_decision.repo_url

        repo_url = (
            image_cfg.osv_repo
            or labels.get("org.opencontainers.image.source")
            or labels.get("org.label-schema.vcs-url")
            or cpe_decision.repo_url
        )
        ran: set[str] = set()

        # Tier T1: OSV Git repository lookup.
        if repo_url:
            try:
                osv_findings = self.osv.query_git(repo_url, osv_version)
            except Exception as exc:
                message = redact.scrub(str(exc))
                result.errors.append(f"OSV: {message}")
                result.tiers["osv_git"] = "error"
            else:
                ran.add("OSV")
                result.findings.extend(osv_findings)
                result.tiers["osv_git"] = "findings" if osv_findings else "ok"
        else:
            result.tiers["osv_git"] = "absent"

        # Tier T2: NVD CPE lookup.
        if not discovery_failed:
            if cpe_decision.prefixes:
                try:
                    nvd_findings = self.nvd.check(
                        tuple(cpe_decision.prefixes), nvd_version
                    )
                except Exception as exc:
                    message = redact.scrub(str(exc))
                    result.errors.append(f"NVD: {message}")
                    result.tiers["nvd_cpe"] = "error"
                else:
                    ran.add("NVD")
                    result.findings.extend(nvd_findings)
                    result.tiers["nvd_cpe"] = (
                        "findings" if nvd_findings else "ok"
                    )
            elif cpe_decision.status in ("ambiguous", "no-match"):
                result.tiers["nvd_cpe"] = cpe_decision.status
            else:
                result.tiers["nvd_cpe"] = "absent"

        # Tier T3: SBOM/package fallback.
        should_run_sbom = (
            sbom_mode in ("always", "require")
            or (
                sbom_mode == "fallback"
                and not ran
                and not result.errors
            )
        )
        if not should_run_sbom:
            result.tiers["sbom"] = "absent"
        elif self.sbom_collector is None:
            self._mark_sbom_unverifiable(
                result, "SBOM tier unavailable", sbom_mode, ran
            )
        else:
            try:
                report = self.sbom_collector(
                    image.registry, image.repo, candidate_tag, labels
                )
            except Exception as exc:
                message = redact.scrub(str(exc))
                result.errors.append(f"SBOM: {message}")
                result.tiers["sbom"] = "error"
            else:
                if report is None:
                    self._mark_sbom_unverifiable(
                        result,
                        "SBOM tier returned no report",
                        sbom_mode,
                        ran,
                    )
                else:
                    result.sbom_coverage_notes.extend(report.coverage_notes)
                    for note in report.coverage_notes:
                        result.notes.append(f"sbom coverage: {note}")
                    result.sbom_packages = len(report.packages)
                    result.sbom_ecosystems = sorted(
                        {pkg.ecosystem for pkg in report.packages}
                    )
                    if report.verifiable and report.packages:
                        try:
                            sbom_findings = self.osv.query_packages(
                                list(report.packages)
                            )
                        except Exception as exc:
                            message = redact.scrub(str(exc))
                            result.errors.append(f"SBOM: {message}")
                            result.tiers["sbom"] = "error"
                        else:
                            ran.add("SBOM")
                            for finding in sbom_findings:
                                if finding.package:
                                    result.notes.append(
                                        f"sbom finding {finding.id} in {finding.package}"
                                    )
                            result.findings.extend(sbom_findings)
                            if sbom_findings:
                                result.tiers["sbom"] = "findings"
                            elif report.coverage_notes:
                                result.tiers["sbom"] = "coverage-notes"
                            else:
                                result.tiers["sbom"] = "ok"
                    else:
                        result.tiers["sbom"] = "unverifiable"
                        if sbom_mode == "require":
                            result.errors.append(
                                "SBOM: cannot verify (no verifiable packages)"
                            )
                        elif not ran and not result.errors:
                            result.unverifiable_reason = (
                                "SBOM found no verifiable packages"
                            )

        result.tiers_ok = [
            name for name in ("NVD", "OSV", "SBOM") if name in ran
        ]
        if not result.tiers_ok and not result.errors and not result.unverifiable_reason:
            result.unverifiable_reason = "no vulnerability source"
        return decide(result, allow_unverified=allow_unverified)

    @staticmethod
    def _mark_sbom_unverifiable(
        result: CheckResult,
        note: str,
        sbom_mode: str,
        ran: set[str],
    ) -> None:
        result.tiers["sbom"] = "unverifiable"
        result.sbom_coverage_notes.append(note)
        result.notes.append(f"sbom coverage: {note}")
        if sbom_mode == "require":
            result.errors.append("SBOM: cannot verify (no verifiable packages)")
        elif not ran and not result.errors:
            result.unverifiable_reason = "SBOM found no verifiable packages"
