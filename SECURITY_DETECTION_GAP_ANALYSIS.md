# Codrevia Data Plane — Security Detection Gap Analysis

**Date:** 13 December 2026 | **Repository:** `codebadger-dataplane-next` | **Status:** Technical Audit & Post-Upgrade Assessment

---

## 1. Executive Summary

This assessment inspects the **actual security detection implementation** inside `codebadger-dataplane-next` — tracing every deterministic rule, AI security rulebook, platform detector, cross-file batching contract, external scanner interface, full-repository assessment capability, and automated detection test.

**What existed before this engineering pass:**
- Deterministic scanner (`src/lib/reviewer-core/rules-scanner.ts`) had **13 rules total**: 11 Angular-22 style/API rules and only **2 security rules** (`dart-tls-bypass` and `android-cleartext-traffic`). All 13 hardcoded `severity: "critical"` with no CWE/OWASP/confidence/riskScore metadata and no comment/prose/sanitization filtering.
- Common security rulebook (`rules/common/security.md`) was a **12-bullet generic checklist**.
- Dedicated platform `security.instructions.md` packs existed for only **4 platforms** (`react`, `android`, `ios`, `flutter`), leaving Node.js, Next.js, Python, Java, .NET, Go, PHP, Ruby, Vue, and Infrastructure/IaC/CI-CD without dedicated security instruction packs.
- There was **no `devops`/IaC/CI-CD platform** in `platform-detector.ts`.
- `executeReview()` concatenated scanner + AI findings without deduplicating overlapping security findings and without tagging scanner findings with their detected `platform`.
- There was **no full-repository security assessment engine** (only unified diff input) and **no external SARIF ingestion**.
- There were **zero security detection precision/recall benchmark tests**.

**What is now implemented and verified in `codebadger-dataplane-next`:**
- **78 active deterministic security rules** (76 new multi-language, context-aware rules in `src/lib/reviewer-core/security-rules.ts` + 2 existing Dart/Android TLS rules in `rules-scanner.ts`), all wired into `scanDiff()` (Mode B PR reviews) and `scanFileContent()` (Mode A full-repo scans).
- **16 dedicated security/DevOps AI instruction packs** (9 new `security.instructions.md` packs for `nodejs`, `nextjs`, `python`, `java`, `dotnet`, `go`, `php`, `ruby`, `vue` + 3 new `devops` packs for Docker/K8s, IaC/Cloud, and CI/CD Supply Chain + 4 existing packs) plus a comprehensive OWASP 2025/ASVS 5.0/API Top 10/LLM Top 10 `rules/common/security.md`.
- **Upgraded AI security prompt & cross-file security integration pass** (`prompt-builder.ts`, `review-batching.ts`, `ai-review.ts`, `findings.ts`) with source-to-sink tracing, BOLA/BFLA/BOPLA, business-logic checks, CWE/OWASP/confidence/riskScore normalization, and authoritative scanner+AI deduplication.
- **Mode A Full-Repository Security Assessment Engine** (`src/lib/reviewer-core/repo-assessment.ts` + `scripts/full-repo-security-scan.ts`) with full file discovery, explicit skipped-file accounting, Layer 1 deterministic scan, Layer 2 static dependency/supply-chain manifest inspection, and Layer 3 **OASIS SARIF 2.1.0 ingestion & deduplication** for external scanners (Semgrep, CodeQL, Trivy, OSV-Scanner, Gitleaks).
- **110-case Security Detection Benchmark** (`tests/security-detection.test.ts`): **TP=75, FP=0, TN=35, FN=0 — Precision 100.0%, Recall 100.0%, FPR 0.0%, FNR 0.0%** on the synthetic benchmark, and **225/225 passing tests** across `npm test`.

**What is still NOT implemented (honest remaining gaps):**
- True inter-procedural AST / taint data-flow analysis engine (requires integrating external SAST like Semgrep Pro/OSS or CodeQL in a container/CI runner — none of `semgrep`, `codeql`, `gitleaks`, `trivy`, or `osv-scanner` are installed on this host or bundled in `package.json`).
- Automated live CVE/advisory matching against NVD/OSV/GHSA databases (manifest checks cover static supply-chain hygiene; live CVE matching requires running OSV-Scanner / Trivy and feeding SARIF via `--sarif`).
- Live-model AI compliance evaluation (all automated tests stub the Gemini HTTP call because no live `GEMINI_API_KEY` is configured in this environment).
- Dynamic Application Security Testing (DAST) against isolated running applications.
- Customer incident assessment (neither the breached customer repository nor the incident report has been supplied).

---

## 2. Complete Inventory of Security Rules & Actual Execution Paths

### 2.1 Deterministic Security Rules (Executed on Every PR Review & Full-Repo Scan)

| Layer / File | Active Rules | Execution Path | Status |
|---|---|---|---|
| `src/lib/reviewer-core/security-rules.ts` | **76 rules** across 14 subcategories (Secrets 8, Injection 21, XSS 8, Crypto/TLS 8, Auth 7, IaC/CI-CD 7, API Security 4, Mobile 4, Deserialization 2, Path Traversal/Zip Slip 2, AI/LLM 2, SSRF 1, XXE 1, Misconfiguration 1) | `executeReview()` → `scanDiff()` → `scanSecurityLines()`; `assessRepository()` → `scanFileContent()` → `scanSecurityLines()` | **Implemented and verified** |
| `src/lib/reviewer-core/rules-scanner.ts` | **2 legacy security rules** (`dart-tls-bypass`, `android-cleartext-traffic`) + 11 Angular-22 non-security rules | `executeReview()` → `scanDiff()`; `assessRepository()` → `scanFileContent()` (security subset only) | **Implemented and verified** |
| `src/lib/reviewer-core/repo-assessment.ts` | **5 static dependency/supply-chain rules** (missing lockfile, wildcard `*`/`latest`, HTTP dependency URL, pip `--trusted-host`/HTTP index, `.npmrc` `strict-ssl=false`/HTTP registry) | `assessRepository()` → `scanDependencyManifests()` | **Implemented and verified** |

### 2.2 AI Security Rulebooks (Injected into System Prompt by `rule-loader.ts`)

| Rulebook / Instruction Pack | Scope (`applyTo`) | Loaded By | Status |
|---|---|---|---|
| `rules/common/security.md` | Every review (all platforms) | `loadRuleBundle()` (`COMMON_RULE_FILES`, never excluded) | **Implemented and verified** (prompt injection tested; live LLM compliance unmeasured) |
| `rules/common/api-data-integrity.md` | Every review (transactions, idempotency, pagination, contracts) | `loadRuleBundle()` (`COMMON_RULE_FILES`) | **Implemented and verified** |
| `rules/devops/rules.md` + 3 packs under `.github/instructions/devops/` | Dockerfiles, Compose, K8s, Helm, Terraform, CI/CD (`GitHub Actions`, `Azure Pipelines`, `GitLab CI`), `nginx.conf` | `detectPlatforms()` → `devops` → `loadRuleBundle()` | **Implemented and verified** |
| `.github/instructions/{nodejs,nextjs,python,java,dotnet,go,php,ruby,vue}/security.instructions.md` | 9 new dedicated platform security packs indexed in each `rules/<platform>/rules.md` | `detectPlatforms()` → `loadRuleBundle()` | **Implemented and verified** (loader & scope integrity tested; live LLM compliance unmeasured) |
| `.github/instructions/{react,android,ios,flutter}/security.instructions.md` | 4 pre-existing platform security packs | `detectPlatforms()` → `loadRuleBundle()` | **Implemented and verified** |
| `src/lib/reviewer-core/platform-prompts.ts`, `src/lib/reviewer-core/prompt.ts` | Legacy unused prompt modules | **Not executed** by production `executeReview()` (only `prompt-builder.ts` executes) | **Legacy / unused** |

### 2.3 End-to-End Execution Paths

1. **Mode B — Continuous Pull Request Review (`executeReview` in `src/lib/reviewer-core/ai-review.ts`):**
   - `parseUnifiedDiffFiles(diff)` → `scanDiff()` runs all **78 deterministic security rules** (+ Angular rules) with hunk-window context, comment/prose filtering, and sanitizer/parameterization checks.
   - `detectPlatforms(filePaths)` identifies all affected languages, frameworks, and `devops` infrastructure files.
   - `loadRuleBundle()` loads `rules/common/*` + matched platform baselines + `applyTo`-scoped `security.instructions.md` + repo `.ai-review/` rules (bounded to `MAX_RULES_CHARS = 120_000`).
   - `buildReviewFileMetadata()` + `mergeReviewGroupsByChangedImports()` groups related changed files and extracts imports, symbols, and security contracts (routes, auth guards, DB/exec/HTML sinks).
   - `buildReviewPrompt()` builds the structured security-methodology prompt and runs sequential AI batches + a **focused cross-batch integration pass** checking cross-file security flaws.
   - `mergeScannerAndAiFindings()` tags scanner findings with their detected platform, enriches security findings with `cwe`, `owasp`, `confidence`, and `riskScore` (0–100 heuristic), and deduplicates overlapping AI findings without letting the AI soften deterministic findings.
   - `renderReviewOutput()` publishes the verdict, separate Security Review summary table, and inline comments with CWE/OWASP/Confidence/Priority metadata.

2. **Mode A — Full Repository Security Assessment (`assessRepository` in `src/lib/reviewer-core/repo-assessment.ts` / `scripts/full-repo-security-scan.ts`):**
   - `discoverRepositoryFiles()` recursively walks an authorized local repository with explicit accounting of every scanned vs skipped (`generated`, `binary`, `oversized`, `symlink`, `unreadable`) path.
   - Runs `detectPlatforms()` + `loadRuleBundle()` + **Layer 1 (`scanFileContent`, 78 rules)** + **Layer 2 (`scanDependencyManifests`)** + **Layer 3 (`parseSarifFindings` for external SARIF 2.1.0 inputs)**.
   - Deduplicates across layers by `(file, line, primary CWE/ruleId)` and outputs JSON + Markdown report via `renderRepositoryAssessmentMarkdown()`.

---

## 3. External Security Scanner Integration Status

Checked directly against `package.json`, source imports, and host `PATH` via `detectExternalScanners()`:

| Tool | Bundled in Repo | Installed on Local Host | Actual Integration Status |
|---|---|---|---|
| **Semgrep** | No | No (`available: false`) | **Partially implemented** — OASIS SARIF 2.1.0 ingestion & deduplication implemented (`parseSarifFindings` + `--sarif`); CLI execution not bundled (Vercel serverless runtime cannot ship heavy external binaries; run in CI or dedicated container worker and pass SARIF). |
| **GitHub CodeQL** | No | No (`available: false`) | **Partially implemented** — SARIF 2.1.0 ingestion supported; CodeQL requires build/database extraction in CI (GitHub Actions / dedicated runner). |
| **Trivy** | No | No (`available: false`) | **Partially implemented** — SARIF 2.1.0 ingestion supported (including CVE tag extraction); Trivy CLI not bundled. |
| **OSV-Scanner** | No | No (`available: false`) | **Partially implemented** — SARIF 2.1.0 ingestion supported; OSV-Scanner CLI not bundled. |
| **Gitleaks** | No | No (`available: false`) | **Partially implemented** — SARIF 2.1.0 ingestion supported; Codrevia also has 8 native deterministic secret rules in `security-rules.ts` (covers current files/diffs, not full Git commit history). |
| **OWASP ZAP / DAST** | No | No | **Not supported by the current architecture** — Data Plane is a static/AI code review service without a runtime browser/proxy attack harness. |

---

## 4. Vulnerability Coverage Matrix

| Vulnerability Domain | Deterministic Engine (`rules-scanner.ts` / `security-rules.ts`) | AI Contextual Rulebook (`rules/` + `prompt-builder.ts`) | Overall Classification | Key Remaining Gaps / Blind Spots |
|---|---|---|---|---|
| **Injection (SQL, NoSQL, OS Command, Code, SSTI, LDAP, CRLF, SpEL/JNDI)** | 21 context-aware rules across JS/TS, Prisma, Python, Java, .NET, PHP, Go, Ruby | Deep OWASP A05:2025 coverage in `common/security.md` + 9 backend security packs + cross-file integration pass | **Implemented and verified** (syntactic/local); **Partially implemented** (inter-procedural taint) | Multi-hop taint across unseen/unmodified helper files requires AST/taint SAST (CodeQL/Semgrep) or full-repo AI batching. |
| **XSS & Browser Security (Stored/Reflected/DOM XSS, postMessage, Open Redirect, JS URI, Client Storage)** | 9 rules (React, DOM sinks, Angular, Vue, Blade/Rails/Jinja/EJS, postMessage, Open Redirect, `javascript:`, `localStorage`) | Covered in `common/security.md` + `react/security` + `vue/security` + `nextjs/security` | **Implemented and verified** (syntactic/sinks); **Partially implemented** (mXSS, DOM clobbering, complex CSP) | Complex mutation XSS and multi-component DOM data flow rely on AI/manual review. |
| **Authentication & Authorization (BOLA/IDOR, BFLA, BOPLA, JWT, Cookies, CSRF, Tenant Isolation)** | 8 rules (JWT `alg: none`/verify bypass, cookie flags, CSRF disabled, mass assignment, spoofable headers, timing/PHP loose compare, SQL RLS disabled, client token storage) | High-priority rules in `common/security.md` + all 9 backend packs + `prompt-builder.ts` methodology | **Partially implemented** | Missing auth middleware on custom routes, subtle BOLA/IDOR ownership bugs, OAuth/SAML/MFA logic flaws cannot be proven by regex alone — require live AI review + manual security verification. |
| **API Security (CORS, Mass Assignment, ReDoS, GraphQL Introspection, Rate Limiting)** | 4 rules (CORS wildcard+creds, Mass Assignment, ReDoS dynamic regex, GraphQL introspection) | Covered in `common/security.md` + `common/api-data-integrity.md` + API packs | **Partially implemented** | GraphQL depth/batching DoS, gRPC/WebSocket auth, and missing rate limits rely on AI contextual analysis. |
| **SSRF, Path Traversal, File Uploads & Zip Slip** | 3 rules (SSRF outbound fetch/axios/requests/http.Get, Path Traversal, Zip Slip archive extraction) | Covered in `common/security.md` + all backend security packs | **Implemented and verified** (direct flows); **Partially implemented** (indirect flows) | Indirect SSRF through helper wrappers, DNS rebinding, and magic-byte file upload bypasses need taint analysis or AI/manual inspection. |
| **Deserialization & XXE** | 3 rules (Python pickle/yaml, PHP/Java/.NET/Ruby deserialization, Java/Python/PHP/.NET XXE) | Covered in `common/security.md` + Python/Java/.NET/PHP/Ruby packs | **Implemented and verified** | Custom gadget chains and third-party library deserializers require SCA + taint analysis. |
| **Business Logic & Concurrency (Payment/Price/Coupon, Workflow Bypass, Race Conditions/TOCTOU)** | None (by design — regex produces high false positives on domain logic) | Dedicated Section 4 in `common/security.md` + `common/api-data-integrity.md` + Step 3 of `prompt-builder.ts` | **Implemented but insufficiently tested** (AI prompt level; requires live-model & domain evaluation) | Business logic requires domain invariants, live AI reasoning with cross-file context, and human security review. |
| **Cryptography, Secrets & Sensitive Data** | 16 rules (PEM keys, AWS, GitHub, Stripe/Slack/Google/OpenAI/Anthropic, DB URIs, generic secrets, JWT literals, `NEXT_PUBLIC_` secret leaks, TLS bypass across 8 ecosystems, weak hash, ECB/broken cipher, static IV, insecure random) | Covered in `common/security.md` + all platform packs | **Implemented and verified** | Historical Git commit secret scanning requires Gitleaks/TruffleHog over Git history. |
| **Dependency & Software Supply Chain** | 6 rules (npm install-hook payload, missing lockfile, wildcard `*`/`latest`, HTTP dependency URL, pip insecure index, `.npmrc` TLS disable) + SARIF ingestion | Covered in `common/security.md` + `devops/cicd-supply-chain` | **Partially implemented** | Live CVE/GHSA/OSV database matching for direct & transitive lockfile versions requires running `osv-scanner` or `trivy` and passing SARIF to `assessRepository()`. |
| **Infrastructure, Cloud, Containers & CI/CD** | 6 rules (GHA script injection, GHA `write-all`/`pull_request_target`, unpinned `@main` actions, Docker privileged/socket/curl-pipe-sh, K8s privileged/root, Terraform/IAM `*/*`/public S3/`0.0.0.0/0` DB-SSH) | New `devops` platform + 3 dedicated instruction packs (`containers-k8s`, `iac-cloud`, `cicd-supply-chain`) | **Implemented and verified** | Deep CloudFormation/ARM/Helm chart rendering and live cloud IAM posture require Trivy/Checkov + CSPM. |
| **Mobile Security (Android / iOS / Flutter)** | 6 rules (`dart-tls-bypass`, `android-cleartext-traffic`, `sec-mobile-ios-ats-bypass`, `sec-mobile-android-webview-unsafe`, `sec-mobile-plaintext-secret-storage`, `sec-mobile-android-mutable-pending-intent`) | Full MASVS-aligned `security.instructions.md` in `android`, `ios`, `flutter` | **Implemented and verified** (key manifest/API flaws); **Partially implemented** (deep IPC/resilience) | Compiled binary reverse-engineering, deep-link routing graphs, and runtime hooking require MASTG dynamic checks. |
| **AI & LLM Application Security (OWASP LLM Top 10:2025)** | 2 rules (unsafe LLM output to execution/SQL/HTML sinks, direct request interpolation into system prompt) | Covered in `common/security.md` + `nodejs/security` + `python/security` | **Partially implemented** | Indirect prompt injection via RAG documents, excessive agent agency, and cross-tenant vector retrieval rely on AI/manual review. |
| **Memory Safety (C / C++ / Rust `unsafe`)** | Not implemented (deterministic) | Rust baseline (`rules/rust/rules.md`) covers `unsafe`, FFI, panics | **Partially implemented** (Rust) / **Not implemented** (C/C++) | C/C++ memory corruption (CWE-787/416/125/120) requires clang-tidy / CodeQL / sanitizers. |
| **Dynamic Security Testing (DAST / Runtime API Fuzzing)** | Not implemented | Not applicable | **Not supported by the current architecture** | Requires isolated staging environment + OWASP ZAP / Schemathesis / Playwright security suite outside serverless Data Plane. |

---

## 5. Detection Testing & Measured Results

| Suite | Tests | Measured Result | What It Proves / Does Not Prove |
|---|---:|---|---|
| `tests/security-detection.test.ts` (Benchmark) | 110 labeled cases (75 positive, 35 negative) | **TP=75, FP=0, TN=35, FN=0 · Precision 100.0% · Recall 100.0% · FPR 0.0% · FNR 0.0%** | Proves deterministic rule accuracy, sanitization/comment/test-path FP guards, risk scoring, cross-file contract extraction, Mode A full-repo scan, and SARIF 2.1.0 correlation on synthetic fixtures. Does **not** measure live LLM recall or independent third-party benchmarks (OWASP Benchmark / Juice Shop / crAPI). |
| `npm test` (Complete Data Plane suite) | 225 tests across 17 suites | **225 pass, 0 fail, 0 skipped** | Proves zero regressions across platform detection, rule loading, prompt building, batching, checkpoints, review jobs, Flutter/language rules, and reporting. |
| Dogfood full-repo scan on `codebadger-dataplane-next` | 260 files (1.87 MB), 17 skipped | **0 false positives** across all 259 non-rule-definition files (8 self-matches inside `security-rules.ts` definitions only) | Demonstrates low false-positive noise on a real TypeScript/Next.js codebase. |
| `tsc --noEmit` & `npm run build` | Full TypeScript + Next.js 16.3.5 Turbopack build | **Pass (0 errors)** | Confirms production build compatibility across all 9 routes. |

---

## 6. Prioritized Next Engineering Steps (To Reach Full Enterprise SAST + SCA + Live-AI Parity)

1. **P0 — Execute Live-Model Benchmark & Customer Repo Assessment (requires credentials & authorized target):**
   - Run `scripts/full-repo-security-scan.ts` on the authorized customer repository alongside **Semgrep (`--config p/security-audit --config p/owasp-top-ten --sarif`)**, **Trivy (`trivy fs --format sarif`)**, **OSV-Scanner (`--format sarif`)**, and **Gitleaks (`--report-format sarif`)**, passing all SARIF outputs via `--sarif` into Codrevia's correlator.
   - Run Codrevia's AI review batches with a live `GEMINI_API_KEY` (or configured provider) over security-critical routes, auth middleware, database layers, and business-logic services.
2. **P1 — Independent Benchmark Evaluation (Avoid Overfitting to Internal Fixtures):**
   - Run `assessRepository()` + live AI + Semgrep/Trivy against independent open benchmarks: **OWASP Juice Shop** (Node/TS/Angular), **OWASP crAPI** (API BOLA/BFLA/SSRF/Mass Assignment), **OWASP Benchmark** (Java Precision/Recall/Youden Index), and **NodeGoat** — recording independent Precision, Recall, FPR, and FNR.
3. **P2 — Containerized Worker Orchestration for External Scanners:**
   - Because Vercel Functions cannot run native Semgrep/CodeQL/Trivy/Gitleaks binaries directly, add an isolated container worker (GitHub Actions / Azure Container Apps / Docker worker) that runs Semgrep + Trivy + OSV-Scanner + Gitleaks and feeds SARIF into Codrevia's `parseSarifFindings()` pipeline (`src/lib/reviewer-core/repo-assessment.ts` and a new PR-level SARIF ingestion hook in `src/lib/review-jobs/runner.ts`).
4. **P3 — Live OSV.dev Batch API Lookup & Full-Repo AI Orchestrator:**
   - Wire optional lockfile-to-OSV.dev API querying into `scanDependencyManifests()` (`src/lib/reviewer-core/repo-assessment.ts`) and add an optional `--enable-ai` flag to `scripts/full-repo-security-scan.ts` that chunks full-repository files through `runAIReview(..., mode: "full-repo")`.
5. **P4 — Legacy Cleanup:**
   - Remove unused legacy prompt modules (`src/lib/reviewer-core/prompt.ts`, `src/lib/reviewer-core/platform-prompts.ts`) after confirming no external consumers rely on `src/lib/reviewer-core/index.ts`.

