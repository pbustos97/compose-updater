"""NVD CPE auto-discovery with strict identity and vendor rules (M6)."""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass
from typing import Any

from image_updater import httpclient
from image_updater.nvd import NvdClient

RESULTS_PER_PAGE = 2000


class DiscoveryError(LookupError):
    pass


@dataclass(frozen=True)
class CpeCandidate:
    part: str
    vendor: str
    product: str
    records: tuple[dict, ...]
    deprecated: bool
    deprecated_by: tuple[str, ...]
    runtime_bound: bool = False

    @property
    def prefix(self) -> str:
        return f"cpe:2.3:{self.part}:{self.vendor}:{self.product}"

    @property
    def short_prefix(self) -> str:
        return f"{self.part}:{self.vendor}:{self.product}"


@dataclass(frozen=True)
class CpeDecision:
    status: str
    prefixes: tuple[str, ...]
    repo_url: str | None
    keyword: str
    rejected: tuple[tuple[str, str], ...]
    why: str


def normalize(value: str) -> str:
    """Lowercase; map _, . and whitespace to '-'; collapse separators."""
    lowered = (value or "").strip().lower()
    mapped = re.sub(r"[\s_.]+", "-", lowered)
    collapsed = re.sub(r"-+", "-", mapped).strip("-")
    return collapsed


def parse_cpe_name(name: str) -> dict[str, str] | None:
    parts = str(name or "").split(":")
    if len(parts) < 5 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    padded = parts + ["*"] * (13 - len(parts))

    def _clean(value: str) -> str:
        return value.lower()

    return {
        "part": _clean(padded[2]),
        "vendor": _clean(padded[3]),
        "product": _clean(padded[4]),
        "version": padded[5],
        "update": padded[6],
        "edition": padded[7],
        "language": padded[8],
        "sw_edition": padded[9],
        "target_sw": padded[10],
        "target_hw": padded[11],
        "other": padded[12],
    }


def is_bound_component(value: str) -> bool:
    return value not in ("*", "-", "")


def record_is_bound(record: dict) -> bool:
    parsed = parse_cpe_name(record.get("cpeName", ""))
    if parsed is None:
        return False
    return is_bound_component(parsed["sw_edition"]) or is_bound_component(
        parsed["target_sw"]
    )


def target_name_is_clean(name: str) -> bool:
    parsed = parse_cpe_name(name)
    if parsed is None:
        return False
    return not (
        is_bound_component(parsed["sw_edition"])
        or is_bound_component(parsed["target_sw"])
    )


def parsed_cpe_name(parsed: dict[str, str]) -> str:
    return ":".join(
        [
            "cpe",
            "2.3",
            parsed["part"],
            parsed["vendor"],
            parsed["product"],
            parsed["version"],
            parsed["update"],
            parsed["edition"],
            parsed["language"],
            parsed["sw_edition"],
            parsed["target_sw"],
            parsed["target_hw"],
            parsed["other"],
        ]
    )


def _record_refs(record: dict) -> list[str]:
    refs: list[str] = []
    for entry in record.get("refs") or []:
        if isinstance(entry, str):
            refs.append(entry)
        elif isinstance(entry, dict):
            url = entry.get("ref") or entry.get("url")
            if isinstance(url, str):
                refs.append(url)
    return refs


def bare_repo_url(raw: str, vendor: str, product: str) -> tuple[tuple[str, str, str], str] | None:
    try:
        split = urllib.parse.urlsplit(raw)
    except ValueError:
        return None
    if split.scheme not in ("http", "https") or not split.netloc:
        return None
    segments = [seg for seg in split.path.split("/") if seg]
    if len(segments) != 2:
        return None
    org, repo = segments
    if org.lower() not in (vendor.lower(), product.lower()):
        return None
    key = (split.netloc.lower(), org.lower(), repo.lower())
    display = f"{split.scheme}://{split.netloc}/{org}/{repo}"
    return key, display


def derive_repo_url(accepted: list[tuple[CpeCandidate, tuple[dict, ...]]]) -> str | None:
    distinct: dict[tuple[str, str, str], str] = {}
    for candidate, records in accepted:
        for record in records:
            for raw in _record_refs(record):
                found = bare_repo_url(raw, candidate.vendor, candidate.product)
                if found is None:
                    continue
                key, display = found
                distinct.setdefault(key, display)
    if len(distinct) == 1:
        return next(iter(distinct.values()))
    return None


class CpeDiscovery:
    def __init__(self, nvd_client: NvdClient, max_cpe_pages: int = 10) -> None:
        self.nvd = nvd_client
        self.max_cpe_pages = max_cpe_pages

    def _paged(self, params: dict[str, Any], match_string: bool) -> tuple[list[dict], str | None]:
        """Fetch all pages; return (records, truncation_or_error_message)."""
        start = 0
        pages = 0
        records: list[dict] = []
        while True:
            page_params = dict(params)
            page_params["resultsPerPage"] = RESULTS_PER_PAGE
            page_params["startIndex"] = start
            try:
                data = self.nvd.cpe_page(page_params)
            except httpclient.HttpStatusError as exc:
                if exc.status == 404 and match_string and start == 0:
                    # Syntactically invalid match-string probe form: zero results.
                    return [], None
                raise DiscoveryError(f"CPE API HTTP {exc.status}") from None
            except Exception as exc:
                raise DiscoveryError(str(exc)) from None
            if not isinstance(data, dict):
                raise DiscoveryError("CPE API returned a non-object response")
            page_items = data.get("products") or []
            for item in page_items:
                if isinstance(item, dict):
                    cpe = item.get("cpe")
                    if isinstance(cpe, dict):
                        records.append(cpe)
                    elif "cpeName" in item:
                        records.append(item)
            pages += 1
            total = int(data.get("totalResults") or 0)
            start += len(page_items)
            if total <= start:
                return records, None
            if not page_items:
                return records, f"truncated at {start} of {total} records"
            if pages >= self.max_cpe_pages:
                return records, f"truncated at {start} of {total} records"

    def probe_keyword_records(self, keyword: str) -> list[dict]:
        """Run the three documented probes for one keyword; dedupe records."""
        probes: list[tuple[dict[str, Any], bool]] = [
            ({"cpeMatchString": f"cpe:2.3:a:*:{keyword}"}, True),
            ({"cpeMatchString": f"cpe:2.3:o:*:{keyword}"}, True),
            ({"keywordSearch": keyword}, False),
        ]
        merged: dict[str, dict] = {}
        for params, is_match in probes:
            records, error = self._paged(params, is_match)
            if error:
                raise DiscoveryError(error)
            for record in records:
                name = record.get("cpeName")
                if not name:
                    continue
                merged.setdefault(str(name), record)
        return list(merged.values())

    def probe_match_string(self, keyword: str, part: str) -> tuple[list[dict], str | None]:
        return self._paged(
            {"cpeMatchString": f"cpe:2.3:{part}:*:{keyword}"}, True
        )

    @staticmethod
    def keywords_for(repo: str, labels: dict[str, str]) -> list[str]:
        basename = repo.rsplit("/", 1)[-1]
        raw_title = labels.get("org.opencontainers.image.title") or ""
        keywords: list[str] = []

        def _add(value: str) -> None:
            if value and value not in keywords:
                keywords.append(value)

        if raw_title and not any(ch.isspace() for ch in raw_title):
            _add(normalize(raw_title))
        _add(basename)
        relaxed = normalize(basename).rsplit("-", 1)[0]
        _add(relaxed)
        return keywords

    @staticmethod
    def signals_for(
        keyword: str, repo: str, labels: dict[str, str]
    ) -> set[str]:
        title = (labels.get("org.opencontainers.image.title") or "").strip()
        source = (
            labels.get("org.opencontainers.image.source")
            or labels.get("org.label-schema.vcs-url")
            or ""
        )
        source_org = ""
        if source:
            try:
                path = urllib.parse.urlsplit(source).path
                segments = [seg for seg in path.split("/") if seg]
                if segments:
                    source_org = segments[0]
            except ValueError:
                source_org = ""
        segments = repo.split("/")
        repo_org = ""
        if len(segments) >= 2 and segments[0].lower() != "library":
            repo_org = segments[0]
        signals = {normalize(keyword)}
        for value in (title, source_org, repo_org):
            if value:
                signals.add(normalize(value))
        return signals

    def discover(
        self,
        repo: str,
        labels: dict[str, str] | None = None,
        nvd_cpe: tuple[str, ...] | list[str] | None = None,
    ) -> CpeDecision:
        labels = labels or {}
        if nvd_cpe:
            return CpeDecision(
                status="accepted",
                prefixes=tuple(nvd_cpe),
                repo_url=None,
                keyword="",
                rejected=(),
                why="config nvd_cpe replaces discovery",
            )
        keyword = ""
        try:
            records: list[dict] = []
            for candidate_keyword in self.keywords_for(repo, labels):
                keyword = candidate_keyword
                records = self.probe_keyword_records(keyword)
                if records:
                    break
            if not records:
                return CpeDecision(
                    status="no-match",
                    prefixes=(),
                    repo_url=None,
                    keyword=keyword,
                    rejected=(),
                    why="no CPE records found for keyword chain",
                )
            return self._decide(keyword, repo, labels, records)
        except DiscoveryError as exc:
            return CpeDecision(
                status="ambiguous",
                prefixes=(),
                repo_url=None,
                keyword=keyword,
                rejected=(),
                why=str(exc),
            )

    def _decide(
        self,
        keyword: str,
        repo: str,
        labels: dict[str, str],
        records: list[dict],
    ) -> CpeDecision:
        signals = self.signals_for(keyword, repo, labels)
        grouped: dict[tuple[str, str, str], list[dict]] = {}
        dropped_bound: dict[tuple[str, str, str], int] = {}
        for record in records:
            parsed = parse_cpe_name(record.get("cpeName", ""))
            if parsed is None:
                continue
            key = (parsed["part"], parsed["vendor"], parsed["product"])
            if record_is_bound(record):
                dropped_bound[key] = dropped_bound.get(key, 0) + 1
                continue
            grouped.setdefault(key, []).append(record)
        candidates: dict[tuple[str, str, str], CpeCandidate] = {}
        # Preserve first-seen order across survivors and eliminated candidates.
        seen_keys: list[tuple[str, str, str]] = []
        for record in records:
            parsed = parse_cpe_name(record.get("cpeName", ""))
            if parsed is None:
                continue
            key = (parsed["part"], parsed["vendor"], parsed["product"])
            if key not in seen_keys:
                seen_keys.append(key)
        for key in seen_keys:
            survivors = grouped.get(key, [])
            if not survivors:
                continue
            part, vendor, product = key
            deprecated_names: list[str] = []
            deprecated = False
            for record in survivors:
                if record.get("deprecated"):
                    deprecated = True
                    for target in record.get("deprecatedBy") or []:
                        if isinstance(target, dict):
                            target = target.get("cpeName") or target.get("name") or ""
                        if target:
                            deprecated_names.append(str(target))
            candidates[key] = CpeCandidate(
                part=part,
                vendor=vendor,
                product=product,
                records=tuple(survivors),
                deprecated=deprecated,
                deprecated_by=tuple(dict.fromkeys(deprecated_names)),
                runtime_bound=bool(dropped_bound.get(key)),
            )

        def _identity_pass(part: str, vendor: str, product: str) -> tuple[bool, str]:
            if part not in ("a", "o"):
                return False, "part rule"
            if normalize(product) != normalize(keyword):
                return False, "product-identity mismatch"
            if normalize(vendor) not in signals:
                return False, "vendor similarity mismatch"
            return True, ""

        def _successor_targets(candidate: CpeCandidate) -> list[dict[str, str]]:
            out: list[dict[str, str]] = []
            for name in candidate.deprecated_by:
                parsed = parse_cpe_name(name)
                if parsed is not None:
                    out.append(parsed)
            return out

        accepted_entries: dict[str, dict[str, Any]] = {}

        def _add_accepted(
            candidate: CpeCandidate, reason: str = "", explicit_vendor: str | None = None
        ) -> None:
            accepted_entries[candidate.prefix] = {
                "candidate": candidate,
                "explicit_vendor": explicit_vendor,
                "reason": reason,
            }

        # Pass 1: direct seeds (C1-C3) and aliases (C1-C2 + C4b).
        for key in seen_keys:
            candidate = candidates.get(key)
            if candidate is None:
                continue
            ok, _ = _identity_pass(candidate.part, candidate.vendor, candidate.product)
            if ok:
                _add_accepted(candidate, "direct")
                continue
            if not candidate.deprecated:
                continue
            # C4b alias: fails C3 but advances identity rules.
            if normalize(candidate.product) != normalize(keyword):
                continue
            if candidate.part not in ("a", "o"):
                continue
            if normalize(candidate.vendor) in signals:
                continue
            for target in _successor_targets(candidate):
                if not target_name_is_clean(parsed_cpe_name(target)):
                    continue
                if target["part"] not in ("a", "o"):
                    continue
                if normalize(target["product"]) != normalize(candidate.product):
                    continue
                target_key = (target["part"], target["vendor"], target["product"])
                succ_candidate = candidates.get(target_key)
                if succ_candidate is not None and not succ_candidate.records:
                    continue
                if succ_candidate is None and target_key in seen_keys:
                    # Every successor record was dropped by the rule-4 guard.
                    continue
                succ_ok, _ = _identity_pass(
                    target["part"], target["vendor"], target["product"]
                )
                if not succ_ok:
                    continue
                _add_accepted(candidate, "alias", explicit_vendor=target["vendor"])
                break

        # Pass 2: C4a rename seeds follow clean same-vendor successors (<=3 hops).
        seeds = list(accepted_entries.values())
        for entry in seeds:
            seed = entry["candidate"]
            if not seed.deprecated:
                continue
            frontier = [(seed, seed.vendor, seed.product, 0)]
            visited = {seed.prefix}
            while frontier:
                current, orig_vendor, _orig_product, hops = frontier.pop(0)
                if hops >= 3:
                    continue
                for target in _successor_targets(current):
                    target_key = (target["part"], target["vendor"], target["product"])
                    target_prefix = f"cpe:2.3:{target['part']}:{target['vendor']}:{target['product']}"
                    if target_prefix in visited:
                        continue
                    if target["part"] not in ("a", "o"):
                        continue
                    if normalize(target["vendor"]) != normalize(orig_vendor):
                        continue
                    if not target_name_is_clean(parsed_cpe_name(target)):
                        continue
                    succ_candidate = candidates.get(target_key)
                    if succ_candidate is not None and not succ_candidate.records:
                        continue
                    if succ_candidate is None and target_key in seen_keys:
                        # Every successor record was dropped by the rule-4 guard.
                        continue
                    visited.add(target_prefix)
                    if succ_candidate is not None:
                        _add_accepted(
                            succ_candidate,
                            "deprecatedBy successor",
                            explicit_vendor=target["vendor"],
                        )
                        frontier.append(
                            (succ_candidate, orig_vendor, target["product"], hops + 1)
                        )
                    else:
                        accepted_entries[target_prefix] = {
                            "candidate": None,
                            "target": target,
                            "explicit_vendor": target["vendor"],
                            "reason": "deprecatedBy successor (target only)",
                        }

        def _current_vendor(prefix: str, entry: dict[str, Any]) -> str:
            candidate = entry.get("candidate")
            if entry.get("explicit_vendor"):
                return normalize(entry["explicit_vendor"])
            if candidate is None:
                return normalize(entry["target"]["vendor"])
            cur = (candidate.part, candidate.vendor, candidate.product)
            seen = {cur}
            for _ in range(3):
                cand = candidates.get(cur)
                if cand is None or not cand.deprecated or not cand.deprecated_by:
                    break
                parsed_targets = [
                    parse_cpe_name(name)
                    for name in cand.deprecated_by
                ]
                parsed_targets = [t for t in parsed_targets if t is not None]
                if not parsed_targets:
                    break
                nxt = parsed_targets[0]
                nxt_key = (nxt["part"], nxt["vendor"], nxt["product"])
                if nxt_key == cur or nxt_key in seen:
                    cur = nxt_key
                    break
                seen.add(nxt_key)
                cur = nxt_key
            return normalize(cur[1])

        vendor_groups: dict[str, list[str]] = {}
        for prefix, entry in accepted_entries.items():
            vendor = _current_vendor(prefix, entry)
            vendor_groups.setdefault(vendor, []).append(prefix)

        rejected: list[tuple[str, str]] = []
        for key in seen_keys:
            candidate = candidates.get(key)
            if candidate is None:
                prefix = f"{key[0]}:{key[1]}:{key[2]}"
                rejected.append((prefix, "runtime/edition-bound records only"))
                continue
            if candidate.prefix in accepted_entries:
                continue
            ok, reason = _identity_pass(
                candidate.part, candidate.vendor, candidate.product
            )
            if not ok:
                rejected.append((candidate.short_prefix, reason))
            else:
                rejected.append(
                    (candidate.short_prefix, "vendor similarity mismatch")
                )

        if len(vendor_groups) >= 2:
            competing = sorted(vendor_groups)
            return CpeDecision(
                status="ambiguous",
                prefixes=(),
                repo_url=None,
                keyword=keyword,
                rejected=tuple(rejected),
                why=f"competing current vendors: {', '.join(competing)}",
            )
        if not vendor_groups:
            return CpeDecision(
                status="no-match",
                prefixes=(),
                repo_url=None,
                keyword=keyword,
                rejected=tuple(rejected),
                why="no CPE candidate passed identity and vendor filters",
            )
        accepted_candidates = [
            (entry["candidate"], entry["candidate"].records)
            for entry in accepted_entries.values()
            if entry.get("candidate") is not None
        ]
        repo_url = derive_repo_url(accepted_candidates)
        prefixes = tuple(accepted_entries.keys())
        return CpeDecision(
            status="accepted",
            prefixes=prefixes,
            repo_url=repo_url,
            keyword=keyword,
            rejected=tuple(rejected),
            why=f"accepted {len(prefixes)} prefix(es) from keyword {keyword!r}",
        )
