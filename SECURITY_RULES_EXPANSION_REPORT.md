# Codrevia Data Plane — Security Rules Expansion Report

**Date:** 13 December 2026 | **Repository:** `codebadger-dataplane-next`

---

## A. Executive Summary

- **What was inspected:** Every rule file (`rules/**`, `.github/instructions/**`), deterministic scanner (`src/lib/reviewer-core/rules-scanner.ts`), platform detector (`platform-detector.ts`), rule loader (`rule-loader.ts`), prompt builder (`prompt-builder.ts`), cross-file batching (`review-batching.ts`), review orchestrator (`ai-review.ts`, `findings.ts`, `review-runner.ts`), and all existing tests/fixtures.
- **How much the security ruleset expanded:**
  - **Deterministic security rules:** expanded from **2 rules** (`dart-tls-bypass`, `android-cleartext-traffic`) to **78 active rules** (+76 context-aware multi-language rules across 14 subcategories) — a **39x expansion** wired directly into `scanDiff()` (PR reviews) and `scanFileContent()` (full-repository assessments).
  - **Static dependency & supply-chain rules:** expanded from **0** to **5 manifest rules** + **OASIS SARIF 2.1.0 ingestion & cross-layer deduplication** for Semgrep, CodeQL, Trivy, OSV-Scanner, and Gitleaks.
  - **AI security instruction packs:** expanded from **4 packs** (`react`, `android`, `ios`, `flutter`) to **16 packs** (+9 dedicated platform `security.instructions.md` packs for `nodejs`, `nextjs`, `python`, `java`, `dotnet`, `go`, `php`, `ruby`, `vue` + 3 new `devops` security packs for Docker/K8s, IaC/Cloud, and CI/CD Supply Chain).
  - **Common security rulebook (`rules/common/security.md`):** expanded from 12 generic bullets to a 7-section standard aligned with **OWASP Top 10:2025, OWASP ASVS 5.0.0, OWASP API Security Top 10:2023, OWASP LLM Top 10:2025, and 2025 CWE Top 25**.
  - **Platform coverage:** added **`devops`** platform detection (19th non-generic platform) for Dockerfiles, Compose, Kubernetes, Helm, Terraform, Nginx, GitHub Actions, Azure Pipelines, and GitLab CI.
  - **Analysis modes:** added **Mode A — Full-Repository Security Assessment** (`src/lib/reviewer-core/repo-assessment.ts` + `scripts/full-repo-security-scan.ts`) alongside **Mode B — Continuous PR Security Review**.
- **Major remaining limitations:**
  - Deterministic rules are pattern + multi-line hunk-context analyzers, not an inter-procedural AST/taint engine (pair with Semgrep/CodeQL SARIF in CI/container workers).
  - Live CVE matching requires OSV-Scanner/Trivy SARIF correlation.
  - Live-model AI compliance was not run (no live AI provider API key in this environment; AI boundary is stubbed in integration tests).
  - Dynamic testing (DAST) is outside the static/AI Data Plane architecture.

---

## B. Existing Rules Assessment (Pre-Expansion Baseline)

| Area | Pre-Expansion State | Key Weaknesses Found |
|---|---|---|
| Deterministic scanner (`rules-scanner.ts`) | 13 rules total: 11 Angular-22 rules + 2 Flutter/Android TLS rules | Zero deterministic rules for secrets, SQLi, command/code/template injection, XSS, SSRF, path traversal, deserialization, XXE, JWT/CORS/CSRF/cookies, crypto, Docker/K8s/IaC/CI-CD, or AI/LLM. Hardcoded `severity: "critical"` on every rule; no CWE/OWASP/confidence/riskScore metadata; no comment or prose filtering. |
| Common security rulebook (`rules/common/security.md`) | 12 generic bullets (1.5 KB) | Missing explicit BOLA/IDOR, BFLA, BOPLA/mass assignment, multi-tenant isolation, business logic flaws (pricing/workflows/TOCTOU/race conditions), SSRF/cloud metadata, Zip Slip, prototype pollution, ReDoS, AI/LLM security, CI/CD supply-chain, and OWASP A10:2025 fail-open error handling. |
| Platform security packs | Only 4 ecosystems had `security.instructions.md` (`react`, `android`, `ios`, `flutter`) | Major backend/web stacks (`nodejs`, `nextjs`, `python`, `java`, `dotnet`, `go`, `php`, `ruby`, `vue`) lacked dedicated security instruction packs; Docker/K8s/Terraform/CI-CD had no platform detection at all and fell back to `generic`. |
| AI prompt & cross-file analysis | Generic 5-line severity guide; integration pass checked only functional incompatibilities | No structured Source → Sink / AuthZ / Business-Logic / Regression methodology; JSON schema omitted `confidence`, `cwe`, `owasp`, `remediation`; scanner + AI findings were concatenated without deduplication and scanner findings lacked `platform` tags. |

---

## C. New Deterministic Security Rules Catalog (76 New + 2 Existing = 78 Active Rules)

All 76 rules below live in `src/lib/reviewer-core/security-rules.ts` and execute automatically in both `scanDiff()` and `scanFileContent()`. Risk scores are computed by `computeSecurityRiskScore()` (`src/lib/reviewer-core/security-scoring.ts`) — a documented 0–100 **prioritization heuristic** (not an exploitation probability).

| Rule ID | Vulnerability Name | Subcategory | CWE | OWASP | Languages | Severity | Risk Score | Confidence |
|---|---|---|---|---|---|---|---:|---|
| `sec-secret-private-key` | Hardcoded Private Key Material | secrets | CWE-798, CWE-321 | A04:2025, ASVS-5.0-V11.1 | all | **CRITICAL** | 100/100 | high |
| `sec-secret-aws-access-key` | Hardcoded AWS Access Key ID | secrets | CWE-798 | A04:2025, A07:2025 | all | **CRITICAL** | 100/100 | high |
| `sec-secret-github-token` | Hardcoded GitHub Access Token | secrets | CWE-798 | A07:2025, A03:2025 | all | **CRITICAL** | 100/100 | high |
| `sec-secret-provider-api-key` | Hardcoded Third-Party Live API Key | secrets | CWE-798 | A04:2025, A07:2025 | all | **CRITICAL** | 100/100 | high |
| `sec-secret-db-connection-uri` | Hardcoded Database Connection String with Credentials | secrets | CWE-798, CWE-259 | A04:2025, A07:2025 | all | **CRITICAL** | 90/100 | high |
| `sec-secret-hardcoded-credential` | Hardcoded Secret, Password, or API Key Assignment | secrets | CWE-798, CWE-259 | A07:2025, A04:2025 | all | **HIGH** | 68/100 | medium |
| `sec-secret-jwt-hardcoded-key` | Hardcoded JWT Signing or Verification Secret | secrets | CWE-798, CWE-321 | A07:2025, ASVS-5.0-V9.1 | javascript, typescript, python | **CRITICAL** | 100/100 | high |
| `sec-nextjs-public-secret-env` | Secret Exposed to Browser Bundle via `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` Prefix | secrets | CWE-200, CWE-798 | A04:2025, A02:2025 | javascript, typescript, nextjs, react, vue | **CRITICAL** | 100/100 | high |
| `sec-sqli-js-template` | SQL Injection via Template Literal Interpolation (JS/TS) | injection | CWE-89 | A05:2025, ASVS-5.0-V1.2 | javascript, typescript | **CRITICAL** | 100/100 | high |
| `sec-sqli-js-concat` | SQL Injection via String Concatenation (JS/TS) | injection | CWE-89 | A05:2025, ASVS-5.0-V1.2 | javascript, typescript | **CRITICAL** | 100/100 | high |
| `sec-sqli-prisma-raw-unsafe` | Unsafe Raw Prisma Query (`$queryRawUnsafe` / `$executeRawUnsafe`) | injection | CWE-89 | A05:2025, ASVS-5.0-V1.2 | javascript, typescript | **HIGH** | 77/100 | high |
| `sec-sqli-python-format` | SQL Injection via String Formatting (Python) | injection | CWE-89 | A05:2025, ASVS-5.0-V1.2 | python | **CRITICAL** | 100/100 | high |
| `sec-sqli-java-concat` | SQL Injection via String Concatenation (Java) | injection | CWE-89 | A05:2025, ASVS-5.0-V1.2 | java | **CRITICAL** | 100/100 | high |
| `sec-sqli-dotnet-raw` | SQL Injection via Interpolated/Concatenated Raw SQL (.NET/C#) | injection | CWE-89 | A05:2025, ASVS-5.0-V1.2 | csharp, dotnet | **CRITICAL** | 100/100 | high |
| `sec-sqli-php-concat` | SQL Injection via Unbound Variable in Query (PHP) | injection | CWE-89 | A05:2025, ASVS-5.0-V1.2 | php | **CRITICAL** | 100/100 | high |
| `sec-sqli-go-fmt` | SQL Injection via `fmt.Sprintf` or Concatenation (Go) | injection | CWE-89 | A05:2025, ASVS-5.0-V1.2 | go | **CRITICAL** | 100/100 | high |
| `sec-sqli-ruby-interp` | SQL Injection via String Interpolation (Ruby/Rails) | injection | CWE-89 | A05:2025, ASVS-5.0-V1.2 | ruby | **CRITICAL** | 100/100 | high |
| `sec-nosqli-mongo-where` | NoSQL Injection (`$where` or Unvalidated Request Object in Query) | injection | CWE-943 | A05:2025, API8:2023 | javascript, typescript, python | **CRITICAL** | 100/100 | high |
| `sec-cmdi-js-exec` | OS Command Injection Risk in Node.js Child Process | injection | CWE-78 | A05:2025, ASVS-5.0-V1.2 | javascript, typescript | **CRITICAL** | 100/100 | high |
| `sec-cmdi-python-shell` | OS Command Injection via `shell=True` or `os.system` (Python) | injection | CWE-78 | A05:2025, ASVS-5.0-V1.2 | python | **CRITICAL** | 100/100 | high |
| `sec-cmdi-php-exec` | OS Command Injection Risk (PHP) | injection | CWE-78 | A05:2025, ASVS-5.0-V1.2 | php | **CRITICAL** | 100/100 | high |
| `sec-cmdi-go-java-ruby` | OS Command Injection via Shell Invocation (Go/Java/Ruby) | injection | CWE-78 | A05:2025, ASVS-5.0-V1.2 | go, java, ruby | **CRITICAL** | 100/100 | high |
| `sec-codei-js-eval` | Dynamic Code Injection (`eval` / `new Function` / `vm`) | injection | CWE-94, CWE-95 | A05:2025, ASVS-5.0-V1.2 | javascript, typescript | **CRITICAL** | 100/100 | high |
| `sec-codei-python-eval` | Dynamic Code Injection (`eval` / `exec`) in Python | injection | CWE-94, CWE-95 | A05:2025, ASVS-5.0-V1.2 | python | **CRITICAL** | 100/100 | high |
| `sec-ssti-template` | Server-Side Template Injection (SSTI) | injection | CWE-1336, CWE-94 | A05:2025, ASVS-5.0-V1.2 | python, javascript, typescript | **CRITICAL** | 100/100 | high |
| `sec-proto-pollution` | Prototype Pollution Risk via Unvalidated Object Key Assignment | injection | CWE-1321 | A05:2025, A08:2025 | javascript, typescript | **HIGH** | 78/100 | medium |
| `sec-injection-ldap` | LDAP Injection via Unescaped Filter Interpolation | injection | CWE-90 | A05:2025, ASVS-5.0-V1.2 | javascript, typescript, python, java, csharp, php | **HIGH** | 83/100 | high |
| `sec-injection-header-crlf` | HTTP Header / CRLF Injection from User Input | injection | CWE-113, CWE-93 | A05:2025, ASVS-5.0-V1.2 | javascript, typescript, python, php, java, go | **HIGH** | 78/100 | medium |
| `sec-injection-spring-spel-jndi` | Spring Expression Language (SpEL) or JNDI Lookup Injection (Java) | injection | CWE-917, CWE-74 | A05:2025, ASVS-5.0-V1.2 | java, kotlin | **CRITICAL** | 100/100 | high |
| `sec-xxe-xml-parser` | XML External Entity (XXE) Injection Risk | xxe | CWE-611 | A02:2025, A05:2025, ASVS-5.0-V1.2 | java, python, php, csharp | **HIGH** | 83/100 | high |
| `sec-xss-react-dangerous-html` | Cross-Site Scripting (XSS) via Unsanitized `dangerouslySetInnerHTML` | xss | CWE-79 | A05:2025, ASVS-5.0-V1.2 | javascript, typescript, react, nextjs | **HIGH** | 90/100 | high |
| `sec-xss-dom-sink` | DOM-Based XSS via Unsafe HTML Sink (`innerHTML` / `document.write`) | xss | CWE-79 | A05:2025, ASVS-5.0-V1.2 | javascript, typescript | **HIGH** | 90/100 | high |
| `sec-xss-angular-bypass` | Angular Built-In XSS Protection Bypassed (`bypassSecurityTrust*`) | xss | CWE-79 | A05:2025, ASVS-5.0-V1.2 | typescript, angular | **HIGH** | 90/100 | high |
| `sec-xss-vue-vhtml` | Cross-Site Scripting (XSS) via Unsanitized Vue `v-html` | xss | CWE-79 | A05:2025, ASVS-5.0-V1.2 | vue | **HIGH** | 90/100 | high |
| `sec-xss-template-raw` | Unescaped Template Output (Blade / Rails / Jinja / EJS) | xss | CWE-79 | A05:2025, ASVS-5.0-V1.2 | php, ruby, python, javascript | **HIGH** | 78/100 | medium |
| `sec-xss-postmessage-origin` | Insecure `postMessage` Listener Without Origin Verification | xss | CWE-345, CWE-346 | A01:2025, ASVS-5.0-V3.5 | javascript, typescript | **HIGH** | 78/100 | medium |
| `sec-open-redirect` | Unvalidated Open Redirect from User Input | xss | CWE-601 | A01:2025, ASVS-5.0-V2.2 | javascript, typescript, python, php, ruby, go | **MEDIUM** | 80/100 | high |
| `sec-xss-javascript-protocol-url` | Unsafe `javascript:` URI Scheme | xss | CWE-79 | A05:2025, ASVS-5.0-V1.2 | javascript, typescript, html, vue | **HIGH** | 90/100 | high |
| `sec-deser-python-pickle-yaml` | Unsafe Deserialization (`pickle` / `marshal` / `yaml.load`) in Python | deserialization | CWE-502 | A08:2025, ASVS-5.0-V15.2 | python | **CRITICAL** | 100/100 | high |
| `sec-deser-php-java-dotnet-ruby` | Unsafe Deserialization of Untrusted Data (PHP / Java / .NET / Ruby) | deserialization | CWE-502 | A08:2025, ASVS-5.0-V15.2 | php, java, csharp, ruby | **CRITICAL** | 100/100 | high |
| `sec-path-traversal` | Path Traversal via User-Controlled File Path | path-traversal | CWE-22 | A01:2025, ASVS-5.0-V5.3 | javascript, typescript, python, php, go, csharp, java | **CRITICAL** | 100/100 | high |
| `sec-file-zip-slip` | Archive Extraction Without Path Validation (Zip Slip) | path-traversal | CWE-22 | A01:2025, A08:2025, ASVS-5.0-V5.2 | python, javascript, typescript, java, csharp | **CRITICAL** | 87/100 | high |
| `sec-ssrf-outbound-request` | Server-Side Request Forgery (SSRF) via User-Controlled URL | ssrf | CWE-918 | A01:2025, API7:2023, ASVS-5.0-V1.3 | javascript, typescript, python, go, php, ruby | **CRITICAL** | 100/100 | high |
| `sec-jwt-verify-bypass` | JWT Signature Verification Disabled or `alg: none` Accepted | auth | CWE-347, CWE-287 | A07:2025, API2:2023, ASVS-5.0-V9.1 | javascript, typescript, python, java, php, go, ruby | **CRITICAL** | 100/100 | high |
| `sec-cookie-insecure-flags` | Session/Auth Cookie Missing `httpOnly` or `secure` Protection | auth | CWE-614, CWE-1004 | A07:2025, A02:2025, ASVS-5.0-V3.3 | javascript, typescript, python, php, csharp, java, ruby | **HIGH** | 83/100 | high |
| `sec-csrf-disabled` | CSRF Protection Explicitly Disabled | auth | CWE-352 | A01:2025, ASVS-5.0-V3.5 | java, python, ruby, csharp | **HIGH** | 78/100 | medium |
| `sec-auth-spoofable-identity-header` | Trusting Spoofable Client Identity Header Without Gateway Verification | auth | CWE-290, CWE-863 | A01:2025, A07:2025, API2:2023 | javascript, typescript, python, go, java, csharp, php | **HIGH** | 85/100 | medium |
| `sec-auth-timing-or-loose-secret-compare` | Non-Constant-Time Secret/Signature Comparison or PHP Loose Equality | auth | CWE-208, CWE-697 | A04:2025, A07:2025 | javascript, typescript, python, php, go | **MEDIUM** | 56/100 | medium |
| `sec-xss-client-token-storage` | Authentication Token Stored in Browser `localStorage` / `sessionStorage` | auth | CWE-922, CWE-522 | A07:2025, ASVS-5.0-V3.2 | javascript, typescript, react, vue, angular | **MEDIUM** | 73/100 | high |
| `sec-db-rls-disabled-or-public-grant` | Database Row-Level Security Disabled or `GRANT ALL TO PUBLIC` | auth | CWE-732, CWE-284 | A01:2025, A02:2025 | sql | **CRITICAL** | 90/100 | high |
| `sec-cors-wildcard-credentials` | Insecure CORS Policy Combining Wildcard/Reflected Origin with Credentials | api-security | CWE-942 | A02:2025, API8:2023, ASVS-5.0-V3.4 | javascript, typescript, python, java, csharp, go, php, ruby | **CRITICAL** | 100/100 | high |
| `sec-mass-assignment` | Mass Assignment / Broken Object Property Level Authorization (BOPLA) | api-security | CWE-915 | A01:2025, API3:2023, ASVS-5.0-V4.1 | javascript, typescript, php, ruby, python | **HIGH** | 84/100 | high |
| `sec-api-graphql-introspection` | GraphQL Introspection or Playground Unconditionally Enabled | api-security | CWE-200 | API8:2023, A02:2025 | javascript, typescript, python | **MEDIUM** | 75/100 | medium |
| `sec-redos-dynamic-regex` | Regular Expression Denial of Service (ReDoS) from Unescaped User Input | api-security | CWE-1333 | API4:2023, A10:2025 | javascript, typescript, python | **HIGH** | 90/100 | high |
| `sec-tls-node-disabled` | TLS Certificate Verification Disabled (Node.js) | crypto | CWE-295 | A04:2025, ASVS-5.0-V12.2 | javascript, typescript | **CRITICAL** | 93/100 | high |
| `sec-tls-python-disabled` | TLS Certificate Verification Disabled (Python) | crypto | CWE-295 | A04:2025, ASVS-5.0-V12.2 | python | **CRITICAL** | 93/100 | high |
| `sec-tls-go-disabled` | TLS Certificate Verification Disabled (`InsecureSkipVerify: true` in Go) | crypto | CWE-295 | A04:2025, ASVS-5.0-V12.2 | go | **CRITICAL** | 93/100 | high |
| `sec-tls-dotnet-php-disabled` | TLS Certificate Verification Disabled (.NET / PHP) | crypto | CWE-295 | A04:2025, ASVS-5.0-V12.2 | csharp, php | **CRITICAL** | 93/100 | high |
| `sec-crypto-weak-hash` | Weak Cryptographic Hash (MD5 / SHA-1) in Security Context | crypto | CWE-328, CWE-916 | A04:2025, ASVS-5.0-V11.4 | all | **HIGH** | 68/100 | medium |
| `sec-crypto-weak-cipher` | Broken Cipher or Insecure ECB Block Mode | crypto | CWE-327 | A04:2025, ASVS-5.0-V11.3 | all | **HIGH** | 73/100 | high |
| `sec-crypto-insecure-random` | Non-Cryptographic Randomness Used for Security-Sensitive Value | crypto | CWE-338 | A04:2025, ASVS-5.0-V11.5 | javascript, typescript, python, go, java, php | **HIGH** | 83/100 | high |
| `sec-crypto-hardcoded-iv` | Hardcoded Initialization Vector (IV) or Nonce in Encryption | crypto | CWE-329, CWE-1204 | A04:2025, ASVS-5.0-V11.3 | javascript, typescript, python, java, csharp | **HIGH** | 73/100 | high |
| `sec-info-stack-or-debug-exposure` | Stack Trace Leakage or Production Debug Mode Enabled | misconfiguration | CWE-209, CWE-489 | A02:2025, A10:2025, ASVS-5.0-V16.5 | javascript, typescript, python, java, php | **HIGH** | 90/100 | high |
| `sec-cicd-gha-script-injection` | GitHub Actions Script Injection via Untrusted Event Expression | iac-cicd | CWE-78, CWE-94 | A03:2025, CICD-SEC-4 | yaml, github-actions | **CRITICAL** | 100/100 | high |
| `sec-cicd-gha-permissions-or-prt` | Over-Privileged GitHub Actions Workflow (`write-all` / Unsafe `pull_request_target`) | iac-cicd | CWE-250, CWE-732 | A03:2025, CICD-SEC-2, CICD-SEC-4 | yaml, github-actions | **CRITICAL** | 93/100 | high |
| `sec-docker-insecure-config` | Insecure Container / Docker Configuration (Privileged, Socket Mount, or Pipe-to-Shell) | iac-cicd | CWE-250, CWE-494 | A02:2025, A03:2025 | dockerfile, yaml | **HIGH** | 73/100 | high |
| `sec-k8s-privileged-pod` | Privileged Kubernetes Pod / Container Security Context | iac-cicd | CWE-250 | A02:2025 | yaml, kubernetes | **CRITICAL** | 83/100 | high |
| `sec-iac-cloud-overpermissive` | Over-Permissive Cloud IAM Wildcard or Public Storage / Open Security Group (IaC) | iac-cicd | CWE-732, CWE-284 | A01:2025, A02:2025 | terraform, hcl, json, yaml | **CRITICAL** | 100/100 | high |
| `sec-supply-chain-npm-script` | Suspicious Package Install Hook Executing Remote/Obfuscated Payload | iac-cicd | CWE-829, CWE-506 | A03:2025, CICD-SEC-3 | json, javascript | **CRITICAL** | 90/100 | high |
| `sec-cicd-unpinned-third-party-action` | Unpinned Third-Party GitHub Action Referencing Mutable Branch (`@main` / `@master`) | iac-cicd | CWE-829, CWE-494 | A03:2025, CICD-SEC-8 | yaml, github-actions | **MEDIUM** | 63/100 | high |
| `sec-mobile-ios-ats-bypass` | iOS App Transport Security (ATS) Disabled Globally (`NSAllowsArbitraryLoads`) | mobile | CWE-319, CWE-295 | A04:2025, MASVS-NETWORK-1 | ios, swift, plist | **CRITICAL** | 93/100 | high |
| `sec-mobile-android-webview-unsafe` | Unsafe Android WebView File Access or JavaScript Bridge | mobile | CWE-749, CWE-200 | A02:2025, MASVS-PLATFORM-2 | android, kotlin, java | **HIGH** | 83/100 | high |
| `sec-mobile-plaintext-secret-storage` | Sensitive Credential Persisted in Plaintext Mobile Storage (`SharedPreferences` / `UserDefaults`) | mobile | CWE-312, CWE-922 | A04:2025, MASVS-STORAGE-1 | dart, kotlin, java, swift | **HIGH** | 69/100 | high |
| `sec-mobile-android-mutable-pending-intent` | Android `PendingIntent` Created Without `FLAG_IMMUTABLE` | mobile | CWE-927 | MASVS-PLATFORM-1, A01:2025 | kotlin, java, android | **HIGH** | 69/100 | high |
| `sec-llm-unsafe-output-execution` | Improper LLM Output Handling — Model Output Passed to Execution/Query/HTML Sink | ai-llm | CWE-94, CWE-78, CWE-89, CWE-79 | LLM05:2025, A05:2025 | javascript, typescript, python | **CRITICAL** | 100/100 | high |
| `sec-llm-system-prompt-injection` | Direct Untrusted Request Input Interpolated into LLM System Prompt | ai-llm | CWE-77, CWE-20 | LLM01:2025, LLM07:2025 | javascript, typescript, python | **HIGH** | 85/100 | medium |

*Plus the 2 existing deterministic security rules in `rules-scanner.ts` (`dart-tls-bypass` [CWE-295, Critical, 93/100], `android-cleartext-traffic` [CWE-319, Critical, 93/100]) — now also enriched with CWE, OWASP, confidence, and riskScore metadata.*

---

## D. Existing Engine & Rule Improvements

1. **Multi-language scanner enrichment (`rules-scanner.ts`):** Connected `scanSecurityLines()` to `scanDiff()` and added `scanFileContent()` for full-repository mode.
2. **Scanner + AI deduplication & platform tagging (`findings.ts`, `ai-review.ts`):** Added `mergeScannerAndAiFindings()` so deterministic scanner findings receive accurate `platform` tags, cannot be downgraded by AI output, and deduplicate overlapping AI findings on the same `(file, line, category)`.
3. **Structured AI security methodology & cross-file analysis (`prompt-builder.ts`, `review-batching.ts`, `ai-review.ts`):** Added 6-step security analysis instructions (Source-to-Sink, AuthZ/BOLA/BFLA/BOPLA, Business Logic, Security Regressions, AI/LLM & Supply Chain, False-Positive discipline), added `mode: "pr" | "full-repo"`, extracted security-relevant contracts (routes, auth guards, DB/exec/HTML sinks) into `changedContracts`, and instructed the cross-batch integration pass to flag cross-file security flaws.
4. **Comment metadata (`review-runner.ts`):** Security inline comments now display normalized `Confidence`, `Priority (0–100 heuristic)`, and non-clickable remediation guidance when supplied.

---

## E. Authoritative Research Sources Consulted

| Source | Publisher | Version / Date | How It Informed This Implementation |
|---|---|---|---|
| [OWASP Top 10:2025](https://top10.owasp.org/2025/) | OWASP Foundation | 2025 edition | Primary taxonomy (A01–A10:2025, including SSRF under A01, A03 Supply Chain, and new A10 Mishandling of Exceptional Conditions / fail-open). |
| [OWASP ASVS 5.0.0](https://asvs.owasp.org/) | OWASP Foundation | v5.0.0 (30 May 2025) | Verification control mappings (V1–V16) across encoding, validation, frontend, API, file handling, auth/JWT/OAuth, crypto, TLS, and logging. |
| [OWASP API Security Top 10:2023](https://api-security.owasp.org/editions/2023/en/0x00-toc/) | OWASP Foundation | 2023 edition | API1 BOLA, API2 Broken Auth, API3 BOPLA/Mass Assignment, API4 Resource Consumption/ReDoS, API5 BFLA, API7 SSRF, API8 Misconfiguration. |
| [2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html) | MITRE | 2025 (updated 15 Dec 2025) | Exact CWE IDs and prioritization of top exploited weaknesses (CWE-79, 89, 352, 862, 22, 78, 94, 434, 502, 863, 200, 306, 918, 639, 770). |
| [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/) | OWASP GenAI Project | 2025 (v2.0) | LLM01 Prompt Injection, LLM05 Improper Output Handling, LLM06 Excessive Agency, LLM07 System Prompt Leakage, LLM08 Vector/RAG Weaknesses, LLM10 Unbounded Consumption. |
| [OWASP MASVS v2.1.0](https://mas.owasp.org/) | OWASP MAS Project | v2.1.0 (18 Jan 2024) | Mobile controls (MASVS-STORAGE, NETWORK, PLATFORM) for Android, iOS, and Flutter rules. |
| [OWASP Top 10 CI/CD Security Risks](https://owasp.org/projects/top-10-cicd-security-risks) | OWASP Foundation | Current | CICD-SEC-1 through CICD-SEC-10 rules in `devops/cicd-supply-chain.instructions.md` and deterministic GitHub Actions rules. |
| [NIST SP 800-218 (SSDF 1.1)](https://csrc.nist.gov/pubs/sp/800/218/final) & [FIRST CVSS v4.0](https://www.first.org/cvss/v4.0/user-guide) | NIST / FIRST | Feb 2022 / v1.2 | Separation of technical severity, confidence, and business prioritization heuristic. |

---

## F. Measured Testing & Verification Results

All results below were executed locally — zero numbers were fabricated:

| Command / Check | Result |
|---|---|
| `node --test --test-reporter=spec tests/security-detection.test.ts` | **6/6 tests passed** · Benchmark: **110 labeled cases — TP=75, FP=0, TN=35, FN=0 · Precision=100.0% · Recall=100.0% · FPR=0.0% · FNR=0.0%** |
| `npm test` (all 17 suites in `tests/*.test.ts`) | **225/225 tests passed, 0 failed, 0 skipped** (including updated Flutter positive-fixture tests now catching 4 deterministic security issues instead of 2, and `mixed-web.diff` catching 5 deterministic security issues instead of 0, with 0 FPs on `clean-mixed.diff` and Flutter `negative.diff`) |
| `node scripts/full-repo-security-scan.ts . --probe-tools` | Scanned **260 files (1.87 MB)** in 404ms, skipped 17 generated/binary paths cleanly, **0 false positives** across all 259 non-rule-definition files (8 self-matches inside `security-rules.ts` definitions only) |
| `node_modules/.bin/tsc --noEmit --incremental false` | **Passed (0 TypeScript errors)** |
| `node_modules/.bin/eslint` on all 5 newly added TS files | **Passed (0 errors, 0 warnings)** |
| `NEXT_TELEMETRY_DISABLED=1 npm run build` | **Passed** (Next.js 16.3.5 Turbopack build, all 9 routes compiled) |

---

## G. Files Created & Modified in This Expansion

**Created (Security Detection Engine, Rulebooks, CLI & Benchmark):**
- `src/lib/reviewer-core/security-scoring.ts` — transparent 0–100 prioritization heuristic & CWE/OWASP/confidence normalizers.
- `src/lib/reviewer-core/security-rules.ts` — 76 context-aware multi-language deterministic security rules.
- `src/lib/reviewer-core/repo-assessment.ts` — Mode A Full-Repository Security Assessment Engine + dependency manifest inspection + OASIS SARIF 2.1.0 ingestion & deduplication + Markdown reporter.
- `scripts/full-repo-security-scan.ts` — local CLI entrypoint for running full-repository assessments (`--sarif`, `--out`, `--json`, `--probe-tools`).
- `rules/devops/rules.md` + `.github/instructions/devops/{containers-k8s,iac-cloud,cicd-supply-chain}.instructions.md` — new `devops` platform security rulebook.
- `.github/instructions/{nodejs,nextjs,python,java,dotnet,go,php,ruby,vue}/security.instructions.md` — 9 dedicated platform security instruction packs.
- `tests/security-detection.test.ts` — catalog integrity, 110-case precision/recall benchmark, risk scoring, cross-file security context, deduplication, Mode A full-repo scan, and SARIF 2.1.0 tests.
- `SECURITY_RULES_EXPANSION_REPORT.md` — this report.

**Modified (Execution Path, Rule Indexes, Prompts & Tests):**
- `src/lib/reviewer-core/rules-scanner.ts` — wired `scanSecurityLines()` into `scanDiff()` and added `scanFileContent()`.
- `src/lib/reviewer-core/platform-detector.ts` & `src/lib/reviewer-core/rule-loader.ts` — added `devops` platform signatures and config set membership.
- `src/lib/reviewer-core/prompt-builder.ts` — added structured security analysis methodology, independent severity/confidence guidance, CWE/OWASP/remediation JSON fields, and `mode: "pr" | "full-repo"`.
- `src/lib/reviewer-core/review-batching.ts` — expanded `extractChangedContracts()` to capture security-relevant route/auth/sink lines across files.
- `src/lib/reviewer-core/findings.ts` & `src/lib/reviewer-core/ai-review.ts` — added `mergeScannerAndAiFindings()`, security metadata enrichment, and cross-file security instructions on the cross-batch integration pass.
- `src/lib/reviewer-core/review-runner.ts` & `src/lib/reviewer-core/index.ts` — surfaced confidence/riskScore/remediation in security comments and exported new modules.
- `rules/common/security.md` — expanded from 12 bullets to comprehensive OWASP 2025/ASVS 5.0/API/LLM/Business-Logic security standard.
- `rules/{nodejs,nextjs,python,java,dotnet,go,php,ruby,vue}/rules.md` — registered new `security.instructions.md` files in each platform index.
- `tests/{language-rules,language-review-integration,flutter-rules,flutter-review-integration}.test.ts` — added `devops` library/detection checks and verified deterministic security catches on existing vulnerable fixtures.
- `SECURITY_DETECTION_GAP_ANALYSIS.md` — replaced partial placeholder with complete technical audit and coverage matrix.
