# Changelog

## v3.1.0 (2026-12-05) — IaC Expansion, High-Entropy Secrets & SBOM CVE Audit
- **Expanded IaC Auditing:** Added defensive checks for **Kubernetes** (`privileged`, `hostNetwork`, `runAsUser: 0`), **Terraform** (`publicly_accessible`, `encrypted = false`), and **GitHub Actions** (`permissions: write-all`, script injection).
- **Shannon Entropy Secret Detection:** Detects high-entropy secret literals in source code without printing secret values.
- **SBOM CVE Monitoring & Safe Backups:** Added `sbom-audit` to check previously released CycloneDX SBOMs against OSV.dev for new CVEs, plus `--backup` (`.amamn.bak`) on `fix --apply`.
- **Support Matrix:** Documented explicit Tier-1 stack & IaC support matrix in `README.md`.

## v3.0.0 (2026-12-05) — Release Gate & Passive Monitor Platform
- **Unified `ScanCoordinator` Facade:** Introduced `scan(ScanRequest) -> ScanResult` with deterministic finding ordering, bounded `--jobs` parallelism, per-file SHA-256 SAST caching in `XDG_CACHE_HOME`, and execution metrics (`cache_hits`, `cache_misses`, `files_scanned`).
- **Incremental Git Scans (`--changed <ref>`):** Scans only changed files and automatically falls back to full scan when lockfiles, Dockerfiles, OpenAPI specs, or `.amamn.yml` change.
- **Governed Suppressions (`--suppressions`):** Enforces `reason`, `owner`, `issue`, and `expires` dates; expired suppressions fail `--strict` release gates.
- **SBOM Diff & Post-Deploy Monitor:** Added `sbom-diff` to track dependency drift across releases and `monitor --allowlist` for passive post-deploy HTTP/TLS/CSP/CORS monitoring.

## v2.8.0 (2026-12-05) — Scanner Orchestration & Multi-Ecosystem SCA
- **Unified `ScanContext` & Telemetry:** Added single-walk `ScanContext` with symlink skipping and lazy file caching, plus fault-isolated `ScannerResult` telemetry (`status`, `duration_ms`, `error`) in `engine.py` and JSON reports.
- **Expanded SCA (`tomllib` + 9 Manifests + Monorepos):** Added stdlib `tomllib` parsing for `pyproject.toml`, `poetry.lock`, and `uv.lock`, plus parsers for `Pipfile.lock`, `yarn.lock`, `pnpm-lock.yaml`, and monorepo workspaces (`apps/*`, `packages/*`, `services/*`, `Modules/*`).
- **XDG Atomic Cache:** Moved OSV cache to `$XDG_CACHE_HOME/seven-tech-amamn/osv_cache.json` with atomic writes and `0600` permissions.
- **CI Wheel Smoke Test:** Added `init --with-ci` verification on the built wheel in `.github/workflows/ci.yml`.

## v2.7.0 (2026-12-05) — Deep Security Gate Hardening
- **SSRF Complete Closure:** Routed `/.well-known/security.txt` through the SSRF-safe opener and pinned validated IPs across HTTP/HTTPS/TLS connections to prevent DNS rebinding.
- **Zero-Leak UI Auth:** Removed token exposure from `GET /` HTML and export URLs; added `POST /api/auth/login` issuing `HttpOnly; SameSite=Strict` session cookies + `Origin` CSRF validation.
- **Pre-Commit NUL Paths:** Switched `git diff --cached` to `-z` (NUL-delimited) to prevent filename quoting/newline bypasses.
- **Strict SCA & Writable Cache:** Enabled `--strict-sca` in GitHub PR Gate templates, checked OSV batch response length mismatches, and moved OSV cache to `~/.seven_tech_amamn/osv_cache.json` (non-root Docker compatible).
- **Auto-Fix `O_NOFOLLOW`, Partial Results & ReDoS Guard:** Enforced kernel `O_NOFOLLOW` writes against TOCTOU, preserved source-code scan results when optional `--url` fails, included message evidence in baseline fingerprints, and blocked catastrophic nested quantifiers in custom regex rules.

## v2.6.0 (2026-12-05) — Security Hardening Release
- **VS Code Extension Security:** Enforced Workspace Trust (`untrustedWorkspaces.supported: false`) and restricted `amamn.cliCommand` to `application` scope only.
- **Auto-Fix Symlink Guard:** Blocked symlink traversal and out-of-root writes in both proposal generation and `--apply`.
- **Pre-Commit Index Verification:** Switched `pre-commit` to inspect actual staged Git blobs via `git show :path` instead of working-tree files.
- **Hardened SSRF Protection:** Added DNS resolution IP checks (blocking private RFC1918 & cloud metadata IPs) and re-validation on every HTTP redirect (`_SafeRedirectHandler`).
- **Authenticated Session-Scoped Web UI:** Enabled per-launch random API token auth by default with automatic `X-API-Key` + `X-Session-Id` headers in dashboard JS.
- **Fail-Safe SCA:** Defaulted unverified OSV advisories to `High`, added `--strict-sca`, and added `pyproject.toml` dependency parsing.
- **Baseline & ASVS Integrity:** Included severity in baseline fingerprints (preventing severity-escalation suppression) and changed ASVS to report `NOT_ASSESSED` when no relevant artifacts exist.
- **Packaging & CI:** Embedded PR gate template inside package data, fixed `frameworks_auditor` self-audit false positives (`100/100`), and upgraded CI to Python 3.10–3.12 matrix + wheel verification.

## v2.5.0 (2026-12-05)
- **Hardened Dockerfile:** Added non-root `python:3.12-slim` Dockerfile to run `seven-tech-amamn` in any CI environment.
- **Optional `tree-sitter` AST Extra:** Added `[project.optional-dependencies] ast` in `pyproject.toml` and `optional_tree_sitter` status in `doctor`.
- **GitHub Community Templates:** Added Issue templates (False Positive Report & New Rule Request) and Pull Request template.

## v2.4.0 (2026-12-05)
- **CycloneDX 1.5 SBOM Generator:** Added `seven-tech-amamn sbom` to export standardized JSON SBOMs with `purl` identifiers.
- **Git Pre-Commit Security Guard:** Added `install-hook` and `pre-commit` to block secrets and High/Critical issues on staged files before commit.
- **OpenAPI / Swagger Auditor:** Added `openapi` module checking insecure HTTP servers, missing `securitySchemes`, and unauthenticated mutations.
- **SVG Security Badge & Bilingual UI:** Added `--badge-out` SVG badge generation and live `AR / EN` toggle in the local dashboard.

## v2.3.0 (2026-12-05)
- **Open-Source Release (MIT License):** All 12 defensive modules, White-Label reports, ASVS sign-off, VS Code extension, and CI templates released free and open-source.
- **Passive TLS/SSL & `security.txt` Auditing:** Checks HTTPS certificate validity/expiry and RFC 9116 `/.well-known/security.txt`.
- **Dashboard UX:** Added SVG Security Score Trend Chart and live White-Label HTML/PDF export controls (`company`, `project`, `ar`/`en`).
- **Cross-File PHP Taint & Multi-Framework Support:** Added inter-procedural PHP taint tracking and scanners for Laravel, Next.js, Express.js, Django, and WordPress.
- **Developer Tooling:** Added `init`, `doctor`, `fix` (Auto-Fix Diff), `matrix`, `gen-tests`, `asvs`, `history`, `portfolio`, and `benchmark` (23 cases, `F1 = 1.0`).
