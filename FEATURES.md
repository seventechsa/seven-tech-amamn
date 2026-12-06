# 🛡️ Seven Tech Amamn (`v4.1.0`) — Complete Feature Inventory

**Seven Tech Amamn** is a free, open-source (**MIT License**), privacy-first **Pre-Release Defensive Security Gate & Post-Deploy Passive Monitor**. It runs **100% locally** using Python's standard library (zero mandatory external dependencies), ensuring source code never leaves your machine or CI runner.

---

## 1. Platform Architecture & Performance

- **Unified Coordinator Facade (`scan(ScanRequest) -> ScanResult`):** Clean, testable orchestration layer hiding caching, bounded parallelism, fault isolation, and deterministic result sorting.
- **Single-Walk `ProjectSnapshot` (`ScanContext`):** Indexes the project tree once with symlink rejection, `.gitignore` + ignored-directory filtering, file size caps, thread-safe lazy text caching, and reuse across SAST, PHP taint, cross-file taint, frontend, Laravel, AuthZ, multi-framework, IaC, cloud/supply-chain, API/mobile/Go, and custom-policy scanners.
- **Optional Tree-sitter AST Extra (`[ast]`):** Stays zero-dependency by default, with optional `pip install seven-tech-amamn[ast]` detection in `doctor`.
- **Incremental Git Scans (`--changed <ref>`):** Runs SAST only on files modified against a Git reference (e.g. `origin/main`) and automatically falls back to a full scan when lockfiles, `Dockerfile`, `OpenAPI` specs, or `.amamn.yml` change. Delta results are explicitly labelled partial and cannot overwrite a baseline or portfolio history.
- **Per-File SHA-256 SAST Cache:** Stores per-file scan results in `$XDG_CACHE_HOME/seven-tech-amamn/` using atomic writes (`0600` permissions) keyed by `(tool_version, rel_path, content_sha256)`.
- **Bounded Parallelism (`--jobs 1..8`):** Concurrent module execution with deterministic finding ordering so CI diffs never flake.
- **Fault Isolation & Telemetry:** Each scanner returns isolated `ScannerResult` telemetry (`status`, `duration_ms`, `findings_count`, `coverage`, `error`); optional URL failures produce partial results instead of aborting source-code analysis.
- **Coverage-Aware Release Gate (`--strict`) & Policy-as-Code (`--policy`, `--preset`):** Refuses release when coverage is partial, a scanner fails, OSV cannot be verified, or a suppression has expired. Supports built-in presets (`laravel-release`, `agency-report`, `ci-pr`, `student-learning`) and custom YAML/JSON gate policies (`max_critical`, `max_high`, `min_score`, `blocked_checks`).
- **Formal `ScannerRegistry`, `Coverage Matrix`, Timeout & Cancellation:** Central registry (`scanners` CLI + `/api/scanners`) with per-scanner Coverage Matrix, `--timeout`, cancellation events, and progress callbacks.
- **Rich Finding Model:** Every finding includes a deterministic 16-char `fingerprint`, `confidence`, `evidence`, and `related_locations`.
- **Release Evidence Bundle (`--evidence-out`, `verify-bundle`):** Tamper-evident SHA-256-sealed bundle combining Pass/Fail gate decision, Coverage Matrix, Findings, CycloneDX SBOM, OpenVEX justifications, ASVS sign-offs, and human release approvals (`release-approve`).
- **Artifact Integrity Verifier (`attest`, `verify-artifact`):** SLSA-style local provenance attestation with SHA-256 artifact digests and optional HMAC-SHA256 signing.
- **OpenVEX (`--vex`), SBOM SHA-256 Hashes & Rule Pack Manager (`rule-pack`):** Formal VEX justification for non-affected CVEs, SHA-256 manifest hashes in CycloneDX 1.5 SBOMs, and signed/versioned custom rule packs with ReDoS verification.
- **Post-Deploy Drift Monitor (`monitor --detect-drift`):** Tracks baseline snapshots in SQLite, attributes drift to release versions, and deduplicates alerts (`should_alert`).
- **Finding Triage, SLA, Audit Log & RBAC (`triage`, `audit-log`, `/api/triage`, `/api/audit-log`):** Assign owners, statuses, and SLA due dates (with breach detection), immutable local Audit Log, and role-based permissions (`viewer`, `developer`, `security_reviewer`, `release_manager`, `admin`).
- **Issue Trackers & IDE Plugins:** HTTPS-only metadata connectors for **Jira**, **Linear**, and **Slack Block Kit**, plus security-hardened **VS Code** and **JetBrains** (PhpStorm/IntelliJ/PyCharm/WebStorm) plugins.

---

## 2. Static Code & Taint Analysis (SAST & Secrets)

- **Python Real AST & Data-Flow Taint Analyzer (`ast`):** Detects `eval`/`exec`, `os.system`, `subprocess.*(shell=True)`, `verify=False`, weak hashes, hardcoded secrets, AND intra-procedural AST data-flow taint from web request sources (`request.args/form/json/GET/POST`) into `cursor.execute()` (SQLi) and `open()` (Path Traversal) with source+sink `related_locations`.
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

- **Cloud, BaaS & Nginx (`cloud_supply_auditor.py`):**
  - Firebase `firestore.rules` / `storage.rules` (`allow read/write: if true`).
  - Supabase / PostgreSQL SQL migrations (missing `ENABLE ROW LEVEL SECURITY`, permissive `USING (true)` / `WITH CHECK (true)` policies).
  - Nginx (`autoindex on`, `server_tokens on`, deprecated `TLSv1`/`TLSv1.1`/`SSLv3`).
- **GraphQL, JWT, Go & Mobile/Frontend (`api_mobile_go_auditor.py`):**
  - GraphQL unconditional `introspection: true` and `playground`/`graphiql: true`.
  - JWT `alg: none` and disabled signature verification (`verify_signature=False` / `verify=False`).
  - Go SAST (`InsecureSkipVerify: true`, SQL concatenation / `fmt.Sprintf`, `exec.Command` shell invocation, `math/rand` in security contexts).
  - React (`dangerouslySetInnerHTML`), Vue (`v-html`), Angular (`bypassSecurityTrust*`), and `AndroidManifest.xml` (`debuggable`, `usesCleartextTraffic`, `allowBackup`).
- **Developer Tools (`explain`, `diff`) & Multi-CI Templates (`init --ci-provider`):**
  - `seven-tech-amamn explain <check-id>`: Bilingual AR/EN explanation with Vulnerable vs Secure code examples.
  - `seven-tech-amamn diff <old.json> <new.json>`: Compare two JSON scan reports (introduced vs fixed findings & score delta).
  - `init --with-ci --ci-provider github|gitlab|bitbucket`: Generates GitHub Actions, GitLab CI, or Bitbucket Pipelines release gates.

---

## 4. Supply Chain Security (SCA & CycloneDX SBOM)

- **10 Manifests & Lockfiles + Monorepos + Supply Chain Hardening:**
  - PHP: `composer.lock`
  - JavaScript / Node: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` (+ suspicious `preinstall`/`postinstall` script detection)
  - Python: `requirements.txt`, `pyproject.toml` (via stdlib `tomllib`), `poetry.lock`, `uv.lock`, `Pipfile.lock`
  - Go: `go.mod` (OSV `Go` ecosystem)
  - GitHub Actions: full 40-char commit SHA pinning (`gha-unpinned-action`) & `pull_request_target` head checkout detection
  - License Compliance: strong Copyleft (`GPL`/`AGPL`) detection in `package-lock.json` and `composer.lock`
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
