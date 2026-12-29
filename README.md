# Compose Updater

A generic, fail-closed container-image version updater for Compose-based
projects. It scans a project tree for pinned `image:` references, finds newer
compatible tags in the image registry, checks each candidate version against
official vulnerability sources (and, when necessary, the image's own packages
or dependencies), and rewrites the pins only when the candidate is safe.

Version 2.0.0 · Python ≥ 3.11 · standard library only.

## Usage

```sh
# From a project tree that contains scripts/update-images.py (default root = repo root)
python3 scripts/update-images.py --dry-run      # report candidates + gate results
python3 scripts/update-images.py                # apply only safe updates
python3 scripts/update-images.py --check        # exit 1 if any candidate exists
python3 scripts/update-images.py --root /path/to/project --json --dry-run

# Direct package entry points (package parent on PYTHONPATH)
PYTHONPATH=/path/to/scripts python3 -m image_updater --root /path/to/project --dry-run
python3 /path/to/scripts/image_updater/cli.py --root /path/to/project --dry-run
```

Key flags: `--root DIR`, `--dry-run`, `--check`, `--config PATH`, `--json`,
`--arch NAME`, `--sbom auto|fallback|always|off|require`, `--verbose`,
`--version`.

## Why create this

Compose Updater started as a small helper for a personal Storage VPS running
Nextcloud, OpenCloud, and a local Traefik stack, where every compose image was
pinned to an exact version and `latest` was deliberately avoided. The first
version knew each image by name and carried hand-written tag policies and
vulnerability mappings. That did not scale to other projects, so the tool was
rebuilt as a generic package:

### Why not use `latest`?

Floating references are mutable. In npm, publishing sets the `latest`
dist-tag and `npm dist-tag add` can move it later; an attacker who takes over
a maintainer account can publish a malicious version as `latest` and every
unpinned install picks it up. The March 2026 axios compromise (malicious
`1.14.1` tagged `latest`) and the June 2026 `@mastra` scope takeover (140+
poisoned packages tagged `latest`) are recent examples. The AUR is a
community build-recipe repository: packages can be adopted when orphaned or
updated by a maintainer account, letting a trusted package name run modified
PKGBUILD/install scripts — Arch Linux's June 2026 active malicious-package
incident and the "Atomic Arch" orphan-adoption campaign (hundreds of packages,
with later community counts above 1,500) show the same mutable-trust problem.
Container registry tags are mutable too: Docker's Compose trust model notes
that anyone with push access can silently overwrite a tag, which is why
digest pinning is recommended where integrity matters. Compose Updater
therefore never selects `latest` or pre-release tags, only exact versions
matching the current pin's scheme, gates each candidate through the
vulnerability tiers, and leaves digest-pinned references untouched.

- **Generic by design** — no hardcoded image names, vendors, CPE mappings,
  repository URLs, domains, secrets, or PII in the code. Everything is derived
  from the compose tree, the image's registry metadata/labels, NVD CPE data, or
  optional project configuration.
- **Official vulnerability sources** — candidate versions are checked against
  NIST NVD API 2.0 and OSV.dev (which covers GitHub Security Advisories and
  project-specific advisories such as Nextcloud's).
- **Dependency fallback** — if the image product itself cannot be found in
  those sources, the updater inspects the image's packages/dependencies
  (registry layers or a local container runtime export, never executing image
  code) and queries OSV for the packages that are found.
- **Fail closed** — a vulnerability finding, a lookup error, or an
  unverifiable candidate blocks the update. Nothing is rewritten unless a
  check actually verified the candidate.
- **Least privilege and privacy** — image entrypoints are never executed,
  `.env` files are never opened, configuration stores environment-variable
  names rather than values, and all output passes through a redaction layer.
- **Reusable** — the package is self-contained and stdlib-only. Copy or
  `git subtree` the `image_updater/` directory into another project and run
  it against that project's tree.

This repository contains the scripts package:

| Path | Purpose |
|---|---|
| `image_updater/` | The updater package (17 modules) |
| `update-images.py` | Argv-compatible CLI wrapper |
| `image-updater.example.toml` | Placeholder-only optional configuration template |
| `README.md` | This document |

## End-to-end flow

```
compose tree
   │
   ▼
[1] Discover pinned image refs
   │  compose*.yaml, compose*.yml, docker-compose*.yaml, docker-compose*.yml
   │  dedupe; WARN and skip digest/unpinned/interpolated ($) refs
   ▼
[2] Resolve per-project configuration
   │  built-in defaults < <root>/image-updater.toml (or --config) < per-image overrides
   │  validate keys; reject credential-looking values; env-var NAMES only
   ▼
[3] Ask the registry for tags + manifest metadata
   │  challenge-driven auth (Bearer / Basic), paginated tags, multi-arch manifest,
   │  config labels (org.opencontainers.image.source, title, version)
   ▼
[4] Infer the tag scheme and select a candidate
   │  v-prefix + precision + flavour suffix + track (major | minor | any)
   │  newest stable matching candidate; if none newer → `ok`
   ▼
[5] Vulnerability gate (candidate only; current pins are not re-validated)
   │
   ├─ T1  OSV.dev GIT query
   │      repo URL from config `osv_repo`, OCI source label,
   │      or CPE-derived org/repo reference
   │
   ├─ T2  NIST NVD API 2.0 CPE check
   │      explicit `nvd_cpe` or auto-discovered CPEs (vendor/product identity,
   │      runtime/edition record guard, deprecatedBy chains, ambiguity fence);
   │      fetch CVEs by CPE and evaluate version ranges locally
   │
   └─ T3  SBOM / dependency fallback
          when no image-level tier verified the candidate (or configured):
          extract packages from the image (syft/trivy if available, registry
          layers streamed with size caps, or docker/podman export — never
          run/exec), map distro/ecosystem names, query OSV /v1/querybatch
   │
   ▼
[6] Decide, fail closed
   │  any findings → BLOCKED (candidate not written)
   │  any lookup/parse error → BLOCKED (exit 2)
   │  no tier verified → BLOCKED (unless allow_unverified)
   │  all queried tiers clean → safe to update
   ▼
[7] Rewrite safely
   │  atomic replace (mkstemp + chmod + os.replace), preserving quoting,
   │  comments and line endings; `--dry-run` never writes; `--check` never writes
   ▼
[8] Operator applies the change
      pull new images and recreate the affected compose stack
```

### 1. Discovery

The tool recursively scans generic compose file names under `--root`. It
extracts each `image:` line by regex without parsing or rewriting YAML
wholesale, deduplicates identical references, and reports skipped references
as warnings (and as `decision: "skipped"` records in `--json` output):

- digest-pinned refs (`repo@sha256:...`) are never changed;
- refs with interpolated variables (`$` / `${VAR}`) are never changed;
- unpinned refs are warned about and skipped.

Built-in skipped directories are `.git`, `data`, `rendered`, `node_modules`,
`.venv`, `venv`, and `__pycache__`; `skip_dirs` can extend this list. The tool
never opens `.env` files.

### 2. Configuration

No configuration file is required: tag schemes are inferred and vulnerability
sources are discovered automatically. An optional `image-updater.toml` at the
project root (or passed via `--config`) supports:

- `[registries."<host>"]` — API endpoint override and `token_env` (the name of
  an environment variable holding a Basic credential; never the value);
- `[defaults]` — `track`, `sbom_mode`, pagination caps, architecture, NVD key
  env-var name, SBOM byte caps, `allow_unverified`, `skip_dirs`;
- `[images."<ref-or-repo>"]` — per-image overrides: `track`, `sbom_mode`,
  `nvd_cpe`, `osv_repo`, `skip`, `allow_unverified`.

Precedence is built-in defaults → `[defaults]` → `[images.*]`. Unknown keys,
unknown sections, and credential-looking values are hard errors (exit 2), so
a typo cannot silently disable a check. `NVD_API_KEY` is read from the process
environment only; requests are paced (6.2 s anonymously, 0.7 s keyed) to respect
NVD's documented limits (5 / 30 s public, 50 / 30 s keyed).

### 3. Registry and tag selection

The registry client speaks the OCI distribution / Docker Registry HTTP API:

- resolves the registry endpoint (Docker Hub gets the documented transport
  alias `docker.io → https://registry-1.docker.io`);
- handles `WWW-Authenticate` challenges: Bearer token realm exchange
  (anonymous or credentialed via `token_env`) and Basic challenges; unknown
  schemes fail closed;
- paginates `tags/list` via RFC 5988 `Link` headers with a page cap;
- selects the requested architecture from multi-arch indexes and reads the
  config blob for labels.

A candidate tag must match the scheme inferred from the **current** pin: the
same optional `v` prefix, same flavour suffix (for example `-apache`,
`-alpine`), and same numeric precision (1–3 components). Pre-release tags do
not match and are never selected. `track` limits upgrades to the same major
series (`major`), the same major.minor series (`minor`, the default), or any
newer version (`any`). If no newer matching tag exists, the pin is reported
`ok` and no vulnerability call is made.

### 4. Vulnerability gate

Only a **candidate** is gated; an already-current pin is not re-checked. The
gate is fail closed: a candidate is applied only when at least one tier ran
successfully and every tier that ran reported zero findings.

| Tier | Source | How the source is found | What is checked |
|---|---|---|---|
| T1 `osv_git` | OSV.dev `POST /v1/query`, ecosystem `GIT` | Explicit `osv_repo` config → OCI labels `org.opencontainers.image.source` / `org.label-schema.vcs-url` → repo URL derived from accepted NVD CPE `refs[]` (bare `org/repo`, exactly two path segments, org matches vendor/product) | Does OSV report advisories for the Git repository at the candidate version? |
| T2 `nvd_cpe` | NIST NVD CVE API 2.0 `virtualMatchString` + local CPE range evaluation | Explicit `nvd_cpe` list → auto-discovery from repo basename and image labels using `keywordSearch` / `cpeMatchString` probes, pagination, vendor/product identity rules, runtime/edition record guard, `deprecatedBy` closure, and a distinct-vendor ambiguity fence | Do any non-rejected CVEs have CPE configurations whose version ranges cover the candidate? Bare wildcard/unversioned CPE records are ignored. |
| T3 `sbom` | Packages extracted from the candidate image → OSV `POST /v1/querybatch` | `sbom_mode` / `--sbom` | Do any extracted packages (apt/dpkg, apk, Python dist-info, node_modules, Go buildinfo, or syft/trivy SBOM output) match OSV vulnerabilities? |

The fallback tier exists specifically for images that the official
vulnerability sites do not recognize at the product level. T3 runs by default
(`fallback`) only when neither T1 nor T2 produced a result. `always` runs it
unconditionally; `off` disables it; CLI `require` additionally makes an
unverifiable SBOM decisive (`BLOCKED`, exit 2). Package extraction is
read-only: registry layers are streamed one at a time under
`sbom_max_layer_mb` / `sbom_max_total_mb` guards, or a local `docker`/`podman`
runtime may `pull` (best effort), `create`, `export`, and `rm` the container.
`run`/`exec`/`start`/`attach` are refused, so untrusted image code never
executes. Optional `syft` and `trivy` outputs are parsed if those binaries are
present; trivy's vulnerability-only JSON is rejected because it cannot prove an
image clean.

Decision rules:

- **Any finding** in any queried tier → `BLOCKED` with the CVE/OSV IDs and
  source; the file is not changed. Findings block the candidate without
  turning the run into a tool error.
- **Any lookup/parse/timeout error** → `BLOCKED ... vulnerability check
  failed`; the run exits 2.
- **No tier could verify** → `BLOCKED ... cannot verify: no vulnerability
  source`; exit 2, unless `allow_unverified` is explicitly enabled.
- **Every tier that ran returned zero findings** → safe to update.

NVD `keywordSearch` is used only to discover CPE names, never to gate a
candidate directly. Failed lookups, truncated CPE pagination, and unknown auth
schemes always narrow or block rather than guess.

### 5. Output and rewrite

Human output uses a stable grammar:

```text
ok    docker.io/library/example:1.2.3 (track=minor)
vuln-ok docker.io/library/example:1.2.4 — no known vulnerabilities (NVD, OSV)
UPDATE docker.io/library/example: 1.2.3 -> 1.2.4 (track=minor)
wrote  app/compose.yaml: docker.io/library/example:1.2.3 -> docker.io/library/example:1.2.4
BLOCKED docker.io/library/example: 1.2.3 -> 1.2.4 — 1 known vulnerability(ies): CVE-0000-0000 [NVD]; not updated
summary: 1 image refs checked, 1 update(s), 0 blocked
```

`--json` emits one array of per-ref decision records (current/candidate,
decision, inferred scheme, tier statuses, findings, notes), including
`decision: "skipped"` records for discovery warnings. Findings are deduped by
`(source, id)` and displayed capped at five with a `(+K more)` suffix.

For approved candidates, `rewrite.py` replaces only the tag on the matching
`image:` lines using `mkstemp`, permission preservation, and `os.replace`, so
the file is byte-identical apart from the changed pins. Quoting, comments, and
line endings are preserved. `--dry-run` and `--check` never write files.
After applying updates, pull the new images and recreate the affected compose
services.

### 6. Exit codes

| Code | Meaning |
|---|---|
| `0` | Success: all refs current, or safe updates were applied (blocked findings are reported) |
| `1` | `--check`: at least one candidate exists (safe or blocked by findings); no writes |
| `2` | Registry/config/scan error, vulnerability lookup failure, `cannot verify` block under `--sbom require`, or no compose files found |

## Reusing in another project

The package has no third-party dependencies and no image-specific code:

```sh
cp -r /path/to/compose-updater/image_updater /path/to/your-project/scripts/
cp /path/to/compose-updater/update-images.py /path/to/your-project/scripts/
cp /path/to/compose-updater/image-updater.example.toml /path/to/your-project/image-updater.toml  # optional
python3 /path/to/your-project/scripts/update-images.py --root /path/to/your-project --dry-run
```

Or use `git subtree` to track the package inside a larger project. A fresh
project works with no configuration; use `image-updater.toml` only to pin
tracks/CPE/OSV sources or set safety preferences.

## Security and privacy model

- **No hardcoded images** — image-specific policy belongs in optional
  per-project configuration, never in package code.
- **No secret values in files** — config stores environment-variable names
  only; values are read at runtime and never logged. `.env` is never read.
- **Redacted output** — URL credentials, `Authorization`/`Bearer`/`Basic`
  values, token/password fields, known token prefixes, emails, and home paths
  are masked in human and JSON output; `sha256:` digests and CVE/GHSA IDs are
  preserved.
- **No code execution from images** — the SBOM path only inspects metadata,
  archives, and exported rootfs data; `run`/`exec` are refused.
- **Fail closed** — errors and ambiguity block updates rather than assuming
  safety.

## Limits and non-goals

- Only pinned tags are considered; digest pins, unpinned refs, and interpolated
  refs are skipped with a warning.
- Compose files are edited by line regex, not fully parsed/reserialized.
- A blocked candidate is not retried with an older tag; `track` limits major
  jumps.
- No CVE severity triage or exception list: the gate is pass/fail.
- No bundled rpm database parser (external `syft`/`trivy` can supply an SBOM);
  rpm-only images return an honest coverage note and fail closed if nothing
  is verifiable.
- PyPI/pip packaging is intentionally out of scope; reuse is by vendored copy
  or `git subtree`.

## References

- NIST NVD API 2.0: <https://nvd.nist.gov/developers/vulnerabilities> · rate
  limits: <https://nvd.nist.gov/developers/start-here>
- OSV.dev API: <https://google.github.io/osv.dev/post-v1-query/> and
  <https://google.github.io/osv.dev/post-v1-querybatch/>
- GitHub Advisory Database: <https://docs.github.com/rest/security-advisories/global-advisories>
- OCI image annotations: <https://github.com/opencontainers/image-spec/blob/main/annotations.md>
- OCI distribution spec: <https://github.com/opencontainers/distribution-spec/blob/main/spec.md>
- npm dist-tags (`latest` is mutable; publishing/`dist-tag add` moves it):
  <https://docs.npmjs.com/cli/dist-tag.html>
- npm supply-chain compromises where malicious releases were tagged `latest`:
  axios (March 2026), <https://securitylabs.datadoghq.com/articles/axios-npm-supply-chain-compromise>;
  @mastra scope takeover (June 2026), <https://www.microsoft.com/en-us/security/blog/2026/06/17/postinstall-payload-inside-mastra-npm-supply-chain-compromise/>
- Arch Linux AUR malicious-package incident (official news):
  <https://archlinux.org/news/active-aur-malicious-packages-incident>
- Atomic Arch orphan-adoption campaign against AUR packages:
  <https://www.sonatype.com/blog/atomic-arch-npm-campaign-adds-malicious-dependency>
- Docker Compose trust model (mutable tags vs immutable digests):
  <https://docs.docker.com/compose/trust-model>

The detailed implementation notes, configuration reference, and review
documents live in the upstream workspace (`docs/image-updater.md`,
`docs/vulnerability-checks.md`). The package version is reported by
`--version` (currently `2.0.0`).
