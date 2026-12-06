# 🛡️ Seven Tech Amamn (`seven-tech-amamn`)

[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Dependencies: Zero](https://img.shields.io/badge/Dependencies-Zero%20External-brightgreen.svg)](#installation)
[![Version](https://img.shields.io/badge/Version-3.1.0-informational.svg)](CHANGELOG.md)

**Seven Tech Amamn** is a free, open-source, **privacy-first pre-release defensive security auditor** for web developers, security students, and engineering teams.

It runs **100% locally** using Python's standard library (zero external dependencies) — your source code never leaves your machine — and produces actionable reports in **HTML/PDF (Arabic & English)**, **SARIF 2.1.0**, **JSON**, and **GitHub Pull Request Markdown**.

---

## 🎯 Support Matrix (Declared Scope)

| Tier | Ecosystems & Technologies | Coverage |
| :--- | :--- | :--- |
| **Tier 1 (Deep)** | **Laravel / PHP**, **Python (AST / Django / FastAPI)**, **Node.js (Express / Next.js)**, **WordPress** | SAST, Taint (intra & cross-file), AuthZ Matrix & Test Generator, Framework Rules, Blade/HTML CSRF & SRI, 9 SCA Lockfiles |
| **Tier 1 (IaC & API)** | **Docker / Compose**, **Kubernetes**, **Terraform**, **GitHub Actions**, **OpenAPI / Swagger**, **Apache / Nginx** | Hardening, Least-Privilege, Encryption, Script Injection, Auth Schemes |
| **Tier 1 (Post-Deploy)** | **Passive HTTP/TLS Monitor** | Strict `--allowlist`, Security Headers, TLS Expiry, `security.txt`, SBOM CVE Drift (`sbom-audit` / `sbom-diff`) |

---

## ✨ Key Capabilities (12 Defensive Modules)

> 📖 For the complete, detailed inventory of all features in `v3.1.0`, see **[FEATURES.md](FEATURES.md)**.

| Module | What It Audits |
| :--- | :--- |
| **`http`** | Passive HTTP security headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), cookie flags (`HttpOnly`, `Secure`, `SameSite`), `CORS`, TLS/SSL certificate expiry, and `/.well-known/security.txt` (with SSRF protection). |
| **`sast`** | Static code analysis for PHP, Python (real AST), JS/TS with a structural comment/string lexer, context-aware severity, and inline `auditor-ignore` support. |
| **`taint`** | Intra-procedural and **Cross-File PHP Taint Analysis** (`Controller → Service`) tracking user inputs to SQL, command, file, and `unserialize` sinks. |
| **`laravel`** | Mass Assignment (`$guarded = []`), `config/session.php`, `config/cors.php`, API `throttle`, and unsafe file uploads (`getClientOriginalName`). |
| **`frameworks`** | Dedicated defensive checks for **Next.js**, **Express.js**, **Django**, and **WordPress**. |
| **`authz`** | Detects mutating controller methods (`update`, `destroy`, `delete`) missing explicit authorization/ownership checks (IDOR prevention). |
| **`frontend`** | Audits Blade/HTML templates for missing `@csrf` in `POST` forms and missing `integrity` (SRI) on external scripts. |
| **`sca`** | Dependency vulnerability auditing for `composer.lock`, `package-lock.json`, and `requirements.txt` via **OSV.dev** (with local 24-hour caching and fixed-version recommendations). |
| **`prod`** | Strict production readiness profile (`--profile production`) checking `.env.production`, `php.ini`, and `nginx.conf`. |
| **`hygiene`** | Checks `.gitignore`, `.env` secrets, and exposed sensitive files (`phpinfo.php`, SQL dumps). |
| **`git`** | Scans recent Git commit history for leaked `.env` files or API keys/private keys (redacting secret values in reports). |
| **`openapi`** | Audits `openapi.json` / `swagger.json` specs for unencrypted `http://` servers, missing `securitySchemes`, and unauthenticated mutating endpoints. |
| **`infra` & `custom`** | Audits `.htaccess`, `Dockerfile`, `docker-compose.yml`, plus team-defined custom policies in `.amamn.yml` / `.amamn.json`. |

---

## 🚀 Installation

Requires **Python 3.10+** (no third-party packages required):

```bash
git clone https://github.com/seventechsa/seven-tech-amamn.git
cd seven-tech-amamn
pip install -e .

# Or run via Docker (zero Python setup required)
docker build -t seven-tech-amamn .
docker run --rm -v "$PWD:/target" seven-tech-amamn scan --path /target --lang en
```

Verify your environment:

```bash
seven-tech-amamn doctor
```

---

## ⚡ Quick Start

### 1. Initialize a Project
Auto-detects your stack (Laravel, Next.js, Express, Django, WordPress, Python) and creates a starter `.amamn.yml` (plus optional GitHub PR workflow):

```bash
seven-tech-amamn init --path /path/to/your-project --with-ci
```

### 2. Run a Pre-Release Security Scan
```bash
seven-tech-amamn scan \
  --path /path/to/your-project \
  --url https://your-staging-site.example.com \
  --profile production \
  --company "Your Company" \
  --lang en \
  --include-asvs \
  --record-history \
  --html-out report.html \
  --sarif-out report.sarif \
  --pr-comment-out pr-comment.md
```

### 3. Launch the Local Web Dashboard
Starts a local-only (`127.0.0.1`) interactive dashboard with live filtering, SVG score trend chart, multi-project portfolio, OWASP ASVS sign-off checklist, Auto-Fix preview, and one-click HTML/PDF/SARIF/JSON exports:

```bash
seven-tech-amamn ui --port 8787
```

### 4. Preview & Apply Safe Auto-Fixes
Generates unified diffs for safe defensive hardening (`.htaccess` security headers & `Options -Indexes`, `.gitignore` `.env`, Blade `@csrf`, and `.env.production` `APP_DEBUG=false`):

```bash
# Preview unified diffs only (no files modified)
seven-tech-amamn fix --path /path/to/your-project

# Apply safe fixes
seven-tech-amamn fix --path /path/to/your-project --apply
```

---

## 🧰 Developer & Team Commands

```bash
# CI/CD Quality Gate with Baseline (fail only on NEW High/Critical issues)
seven-tech-amamn scan --path . --save-baseline .amamn-baseline.json
seven-tech-amamn scan --path . --baseline .amamn-baseline.json --fail-on High

# Fast PR feedback: delta SAST against the integration branch.
# The output is intentionally marked partial and cannot replace a baseline/history.
seven-tech-amamn scan --path . --changed origin/main --fail-on High

# Extract Laravel Route Access Control Matrix & generate PHPUnit security tests
seven-tech-amamn matrix --path /path/to/laravel-app
seven-tech-amamn gen-tests --path /path/to/laravel-app --out tests/Feature/AmamnSecurityAuthorizationTest.php

# Generate OWASP ASVS v4.0 Guided Pre-Release Checklist
seven-tech-amamn asvs --path /path/to/your-project

# View local SQLite scan history & multi-project portfolio (metadata only)
seven-tech-amamn history
seven-tech-amamn portfolio

# Generate CycloneDX 1.5 SBOM & SVG Security Score Badge
seven-tech-amamn sbom --path . --out sbom.cdx.json
seven-tech-amamn scan --path . --badge-out security-badge.svg

# Install fast Git Pre-Commit Security Guard (blocks secrets/High issues before commit)
seven-tech-amamn install-hook --path .

# Incremental Release Gate scan (only changed files vs origin/main, strict mode)
seven-tech-amamn scan --path . --changed origin/main --jobs 4 --strict --suppressions .amamn-suppressions.json

# Explain any finding with bilingual Vulnerable vs Secure code examples
seven-tech-amamn explain php-taint-sql-injection --lang en

# Compare two JSON scan reports between releases (introduced vs fixed)
seven-tech-amamn diff old-report.json new-report.json

# Initialize project with GitHub Actions, GitLab CI, or Bitbucket Pipelines gate
seven-tech-amamn init --path . --with-ci --ci-provider gitlab

# Compare two CycloneDX SBOMs between releases
seven-tech-amamn sbom-diff old.cdx.json new.cdx.json

# Post-Deploy Passive Monitor (strict allowlist, zero crawling/exploitation)
seven-tech-amamn monitor --url https://app.example.com --allowlist app.example.com --fail-on High

# Run built-in accuracy benchmark (Precision / Recall / F1-Score)
seven-tech-amamn benchmark
```

---

## ⚙️ Custom Policy Rules & Inline Suppression

Define repository-specific rules in `.amamn.yml`:

```yaml
rules:
  - id: forbid-debug-helper
    severity: Medium
    cwe: CWE-489
    extensions: [.php]
    pattern: \bdd\s*\(
    message: Debug helper dd() found in source code.
    recommendation: Remove dd() before deploying to production.
```

Suppress a verified false positive inline:

```php
$cacheKey = md5($slug); // auditor-ignore: weak-hash-algorithm
```

---

## 🔌 CI/CD & IDE Integrations

- **GitHub Actions PR Security Gate:** Copy [`templates/github-pr-gate.yml`](templates/github-pr-gate.yml) to `.github/workflows/` to automatically post/update PR security summaries and upload SARIF results to GitHub Code Scanning.
- **Slack / Discord / Webhook Alerts:** Pass `--webhook-url <URL>` to `scan` to send metadata-only summaries (source code is never sent).
- **VS Code Extension:** See [`vscode-extension/`](vscode-extension/) for inline editor diagnostics powered by `seven-tech-amamn`.

---

## 🧪 Running Tests

```bash
PYTHONPATH=src python3 -W error::ResourceWarning -m unittest discover -s tests -v
```

---

## ⚠️ Scope & Responsible Use

`seven-tech-amamn` is a **defensive pre-release auditing tool** intended to reduce common, automatically detectable security risks before deployment. No automated scanner can guarantee 100% security on its own; sensitive systems should always combine automated checks with manual security review and authorization testing. Only run HTTP checks against domains you own or have explicit permission to inspect.

## 🤝 Contributing & License

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).  
Released under the [MIT License](LICENSE).
