# Changelog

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
