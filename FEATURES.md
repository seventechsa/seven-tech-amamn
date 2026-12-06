# 🛡️ Seven Tech Amamn (`v3.1.0`) — Complete Feature Inventory

**Seven Tech Amamn** is a free, open-source (**MIT License**), privacy-first **Pre-Release Defensive Security Gate & Post-Deploy Passive Monitor**. It runs **100% locally** using Python's standard library (zero mandatory external dependencies), ensuring source code never leaves your machine or CI runner.

---

## 1. Platform Architecture & Performance

- **Unified Coordinator Facade (`scan(ScanRequest) -> ScanResult`):** Clean, testable orchestration layer hiding caching, bounded parallelism, fault isolation, and deterministic result sorting.
- **Single-Walk `ProjectSnapshot` (`ScanContext`):** Indexes the project tree once with symlink rejection, ignored-directory filtering, file size caps, thread-safe lazy text caching, and reuse across SAST, PHP taint, cross-file taint, frontend, Laravel, AuthZ, multi-framework, IaC, and custom-policy scanners.
- **Incremental Git Scans (`--changed <ref>`):** Runs SAST only on files modified against a Git reference (e.g. `origin/main`) and automatically falls back to a full scan when lockfiles, `Dockerfile`, `OpenAPI` specs, or `.amamn.yml` change. Delta results are explicitly labelled partial and cannot overwrite a baseline or portfolio history.
- **Per-File SHA-256 SAST Cache:** Stores per-file scan results in `$XDG_CACHE_HOME/seven-tech-amamn/` using atomic writes (`0600` permissions) keyed by `(tool_version, rel_path, content_sha256)`.
- **Bounded Parallelism (`--jobs 1..8`):** Concurrent module execution with deterministic finding ordering so CI diffs never flake.
- **Fault Isolation & Telemetry:** Each scanner returns isolated `ScannerResult` telemetry (`status`, `duration_ms`, `findings_count`, `coverage`, `error`); optional URL failures produce partial results instead of aborting source-code analysis.
- **Coverage-Aware Release Gate (`--strict`):** Refuses a release decision when coverage is partial, a scanner fails, OSV cannot be verified, or a suppression has expired.

---

## 2. Static Code & Taint Analysis (SAST & Secrets)

- **Python Real AST Analyzer (`ast`):** Detects `eval`/`exec`, `os.system`, `subprocess.*(shell=True)`, `verify=False`, weak hashes (`hashlib.md5/sha1` with password context), and hardcoded secret assignments without comment/string false positives.
- **PHP / JS / TS Structural Lexer:** Masks single-line (`//`), multi-line (`/* ... */`), and string literals while preserving exact line numbers before matching dangerous calls.
- **Context-Aware Precision Rules:**
  - SQL interpolation inspection scoped strictly to raw SQL arguments (`DB::raw`, `whereRaw`, `mysqli_query`), ignoring safe `?` parameter bindings and `(int)`/`intval()` casts.
  - OS command execution checks ignoring constant commands and integer-cast variables.
  - Context-aware `md5`/`sha1` severity (elevated to `High` in password contexts, downgraded to `Info` in cache/etag contexts).
- **Intra-Procedural & Cross-File PHP Taint Analysis:**
  - Tracks `$request->input/get/post/query/all` and `$_GET/$_POST/$_REQUEST` within functions and **across files** (`Controller → Service`) to SQL, command, file, and `unserialize` sinks.
- **Secret & High-Entropy Detection:**
  - Regex secret patterns + **Shannon Entropy** analysis (`>= 4.2`) for suspicious token/key literals — secret values are always redacted and never printed.
- **Git History Secret Scanner:** Inspects recent Git commits for leaked `.env` files, AWS keys, GitHub tokens, `sk-...` API keys, and private keys (redacted in reports).
- **Custom Team Policy Rules (`.amamn.yml` / `.amamn.json`):** Zero-dependency custom regex rule loader with built-in ReDoS guards (pattern length cap, nested quantifier rejection, bounded line scanning).

---

## 3. Framework-Specific Defensive Auditors

- **Laravel / PHP:**
  - Mass Assignment protection (`$guarded = []`, `CWE-915`).
  - Session & CORS config checks (`config/session.php`, `config/cors.php`).
  - File upload filename safety (`getClientOriginalName()` in `storeAs`/`move`, `CWE-434`).
  - API rate limiting check (`throttle` in `routes/api.php`).
  - **Authorization Auditor (`authz`):** Flags mutating controller methods (`update`, `destroy`, `delete`) missing explicit `authorize()`, `Gate::`, ownership checks, or custom `FormRequest` (IDOR prevention).
  - **Access Control Matrix (`matrix`):** Extracts route inventory (HTTP method, URI, handler, middleware, mutating flag).
  - **Laravel Security Test Generator (`gen-tests`):** Generates ready-to-run PHPUnit Feature tests verifying guest rejection (`401/403/302/419`) plus an IDOR (`User A vs User B`) template.
- **Frontend Templates (Blade & HTML):**
  - Detects `POST` `<form>` blocks in `.blade.php` missing `@csrf` (`CWE-352`).
  - Detects external `<script src="http(s)://...">` missing Subresource Integrity (`integrity=`, `CWE-353`).
- **Next.js:** Detects `NEXT_PUBLIC_*` secret leakage to client bundles and `dangerouslyAllowSVG: true`.
- **Express.js:** Detects missing `helmet()` middleware and reflected XSS in `res.send(req.query/params/body)`.
- **Django:** Detects `DEBUG = True`, `ALLOWED_HOSTS = ['*']`, `CSRF_COOKIE_SECURE = False`, `SESSION_COOKIE_SECURE = False`, and `mark_safe()` XSS risks.
- **WordPress:** Detects `WP_DEBUG`, missing `DISALLOW_FILE_EDIT`, and unprepared `$wpdb` queries.

---

## 4. Supply Chain Security (SCA & CycloneDX SBOM)

- **9 Manifests & Lockfiles + Monorepos:**
  - PHP: `composer.lock`
  - JavaScript / Node: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`
  - Python: `requirements.txt`, `pyproject.toml` (via stdlib `tomllib`), `poetry.lock`, `uv.lock`, `Pipfile.lock`
  - Monorepo workspaces: `apps/*`, `packages/*`, `services/*`, `Modules/*`
- **OSV.dev Batch Vulnerability Auditing:**
  - Extracts real severity and nearest patched `fixed` version with atomic XDG caching (`0600` permissions).
  - Fail-safe severity default (`High` when details cannot be fetched) + response length integrity verification + `--strict-sca` fail-closed mode.
- **CycloneDX 1.5 SBOM Export (`sbom`):** Generates standard JSON SBOMs with `purl` identifiers.
- **SBOM Diff (`sbom-diff`):** Tracks added, removed, and upgraded dependencies between two releases.
- **Post-Release SBOM CVE Audit (`sbom-audit`):** Re-audits previously exported SBOMs against OSV.dev to alert on newly disclosed CVEs.

---

## 5. Infrastructure, Production & API Auditing (IaC & OpenAPI)

- **Production Readiness Profile (`--profile production`):** Audits `.env.production`/`.env` (`APP_DEBUG`, `APP_ENV`, `APP_URL` HTTPS, least-privilege `DB_USERNAME`, `SESSION_SECURE_COOKIE`), `php.ini` (`display_errors`, `expose_php`), and `nginx.conf` (legacy TLS protocols).
- **Apache `.htaccess`:** Checks `Options -Indexes` and hidden-file access restrictions.
- **Docker & Docker Compose:** Checks non-root `USER`, pinned base tags (no `:latest`), exposed DB ports, and hardcoded DB passwords.
- **Kubernetes Manifests:** Checks `privileged: true`, `hostNetwork: true`, and `runAsUser: 0`.
- **Terraform (`.tf`):** Checks `publicly_accessible = true` and disabled storage encryption (`encrypted = false`).
- **GitHub Actions Workflows:** Checks `permissions: write-all` and untrusted event script injection (`${{ github.event.pull_request.title/body }}`).
- **OpenAPI / Swagger Specs (`openapi`):** Checks unencrypted `http://` servers, missing `securitySchemes`, and unauthenticated mutating endpoints.

---

## 6. Passive HTTP/TLS Auditing & Post-Deploy Monitor

- **Hardened SSRF Protection:** Validates schemes (`http`/`https` only), resolves DNS and blocks private RFC1918, link-local, and cloud metadata IPs (`169.254.169.254`), pins the validated IP across HTTP/HTTPS/TLS connections (preventing DNS rebinding), and re-validates every HTTP redirect (max 3).
- **Passive Checks:** Audits `CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Server`/`X-Powered-By`, cookie flags (`HttpOnly`, `Secure`, `SameSite`), `CORS`, TLS/SSL certificate validity & expiry (`<= 30 days`), and `/.well-known/security.txt` (RFC 9116).
- **Post-Deploy Passive Monitor (`monitor --allowlist`):** Monitors only explicitly allowlisted production domains with zero crawling or active probing, plus optional metadata-only webhook alerts.

---

## 7. Governance, Auto-Fix & Reporting

- **Safe Auto-Fix (`fix --preview / --apply --backup`):**
  - Generates unified diffs for `.gitignore` (`.env`), `.htaccess` (`Options -Indexes`, hidden-file block, security headers), Blade `@csrf`, and `.env.production` (`APP_DEBUG=false`).
  - Kernel-enforced `O_NOFOLLOW` writes + symlink/root containment validation + optional `.amamn.bak` (`0600`) backups.
- **Git Pre-Commit Security Guard (`install-hook` / `pre-commit`):**
  - Uses `git diff --cached --name-only -z` (NUL-delimited) and reads actual staged blobs via `git show :path` to block `.env` commits and High/Critical issues before they enter Git history.
- **Baseline & Governed Suppressions:**
  - Deterministic baseline fingerprinting including severity and evidence message (`--save-baseline` / `--baseline`).
  - Governed `.amamn-suppressions.json` requiring `reason`, `owner`, `issue`, and `expires` (`YYYY-MM-DD`); expired suppressions fail `--strict` release gates.
  - Inline suppression comments (`// auditor-ignore: <rule-id>`).
- **OWASP ASVS v4.0 Guided Checklist (`asvs`):**
  - Differentiates `AUTO_PASS`, `AUTO_FAIL`, `NOT_ASSESSED` (when relevant artifacts are absent), and `MANUAL_REVIEW` with persistent human sign-off stored in SQLite and embedded in HTML/PDF reports.
- **Multi-Format Bilingual Reports (Arabic RTL & English LTR):**
  - White-Label HTML/PDF (`--company`, `--project-name`, `--logo-url`, `--lang ar|en`, `--include-asvs`)
  - **SARIF 2.1.0** (GitHub Code Scanning compatible)
  - **JSON** (with per-scanner telemetry & execution metrics)
  - **GitHub Pull Request Markdown Comment** (`--pr-comment-out`)
  - **SVG Security Score Badge** (`--badge-out`)
  - **Slack / Discord / Generic Webhook** notifications (`--webhook-url`, metadata only)

---

## 8. Local Web Dashboard, IDE & Developer Tooling

- **Bilingual Local Web UI (`seven-tech-amamn ui`):**
  - Bound strictly to `127.0.0.1` with terminal-only access token, `POST /api/auth/login` issuing `HttpOnly; SameSite=Strict` session cookies, `Origin` CSRF validation, and session-scoped scan state.
  - Full live **Arabic (RTL) / English (LTR)** toggle, search & severity/module filtering, SVG Security Score Trend Chart, Multi-Project Portfolio, OWASP ASVS Sign-Off panel, Auto-Fix Diff preview, and Benchmark runner.
- **VS Code Extension (`vscode-extension/`):** Enforces VS Code Workspace Trust (`untrustedWorkspaces.supported: false`) and `application`-scoped CLI configuration to show inline diagnostics in the Problems pane.
- **Turnkey Developer Commands:**
  - `init --with-ci`: Auto-detects stack and scaffolds `.amamn.yml` + GitHub PR Gate workflow.
  - `doctor`: Verifies Python version, Git, SQLite history DB, OSV connectivity, and built-in benchmark accuracy.
  - `benchmark`: Built-in 23-case accuracy suite (`Precision = 1.0`, `Recall = 1.0`, `F1 = 1.0`).
  - Hardened non-root `Dockerfile` (`python:3.12-slim`, `USER amamn`) and Python `3.10–3.12` CI matrix + wheel smoke test.
