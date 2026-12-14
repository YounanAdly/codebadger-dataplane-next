# Codrevia Data Plane — Local Security Readiness & Vulnerability Coverage Report

- **Repository:** `codebadger-dataplane-next` (`/Users/yabakhitnetways.com/Documents/Projects/codebadger-dataplane-next`)
- **Date (UTC):** 2026-12-13
- **Scope:** Local engineering expansion, catalog freeze, sequential per-rule testing, and full local verification (no commits, pushes, deployments, external binary installs, or live LLM calls).
- **Companion Reports:** [SECURITY_RULES_SEQUENTIAL_TEST_REPORT.md](./SECURITY_RULES_SEQUENTIAL_TEST_REPORT.md) (per-rule table for all 189 active deterministic security checks in exact category order 1 → 16) · [SECURITY_QUALITY_REMEDIATION_REPORT.md](./SECURITY_QUALITY_REMEDIATION_REPORT.md) (full issue-by-issue quality remediation log).

---

## 1. Executive Summary & Local Readiness Verdict

| Dimension | Baseline (Before Security Expansion) | After Pass 1 | Post-Remediation Verified State (Current) |
| --- | ---: | ---: | ---: |
| Active deterministic security code/config rules | 2 (`dart-tls-bypass`, `android-cleartext-traffic`) | 78 (76 + 2 legacy) | **179** (`177` modular 16-domain rules + `2` legacy Dart/Android rules — +2 from splitting conflated K8s hostPath/automount and IaC encryption/public-DB checks) |
| Active Layer 2 static supply-chain manifest rules | 0 | 5 | **10** (npm, `.npmrc`, `requirements*.txt`, `pyproject.toml`, Composer, Gemfile, Maven, Cargo) — active in **BOTH Mode A & Mode B PR Review** |
| **Total active deterministic security checks** | **2** | **83** | **189** (**94.5×** over original baseline; **2.28×** over Pass 1) |
| Canonical security domains covered | 1 (mobile TLS) | 14 | **16 / 16** (Secrets → Memory Safety & System Security) |
| Supported platforms with AI security rulebooks | 4 (`android`, `ios`, `flutter`, `react`) | 19 (`+devops`, `+9` security packs) | **20 / 20** (`+cpp`, `+rust`, `+sql`, `+kotlin`, `+react-native`, `+angular` security packs) |
| Mode A full-repository security assessment CLI | Not implemented | Implemented | **Implemented & verified** (`scripts/full-repo-security-scan.ts`, **281 files** scanned in 942ms, **189 active checks**, **0 FPs** on all 277 non-rule-definition files) |
| Mode B PR diff security scanning | 2 mobile rules | 78 rules (added lines only) | **189 checks** (`179` code/config with **unchanged hunk-context preservation** + `10` manifest rules) wired into `scanDiff()` + `executeReview()` |
| Local Review (`/api/local-review`) security metadata | Stripped | Stripped | **Preserved end-to-end** (`scannerRuleId`, `confidence`, `riskScore`, `riskReason`, `cwe`, `owasp`, `capec`, `domain`, `remediation`, `verificationGuidance`, `ruleRef`) |
| OASIS SARIF 2.1.0 multi-scanner ingestion | Not implemented | Implemented | **Implemented & verified** (`parseSarifFindings` for Semgrep, CodeQL, Trivy, OSV-Scanner, Gitleaks) |
| Automated test suite (`npm test`) | 115 tests | 225 tests | **440 / 440 PASS** (0 fail, 0 skipped, 38 suites) |
| Sequential per-rule test suite (`tests/security-sequential.test.ts`) | None | None | **191 / 191 PASS** (`189/189` rules individually verified across **666** P/N/E cases in order 1 → 16 + 2 catalog-freeze checks) |
| PR Diff / Manifest / Local Review / Mode A integration (`tests/security-pr-integration.test.ts`) | None | None | **13 / 13 PASS** (all 8 PR hunk-context cases, real `executeReview()` manifest checks, real `POST /api/local-review`, Mode A `assessRepository`) |
| Adversarial benign-code FP re-test | None | — | **32 / 32 benign probes clean (0 FPs)** · **12 / 12 vulnerable counterparts caught (0 missed TPs)** |
| Synthetic security benchmark (`tests/security-detection.test.ts`) | None | 110 cases | **110 / 110 PASS** (synthetic fixture check only — not a real-world recall claim) |
| TypeScript check (`tsc --noEmit`) | — | 0 errors | **0 errors** |
| ESLint on all 11 security & local-review modules | — | 0 errors | **0 errors, 0 warnings** |
| Production build (`next build`, Next.js 16.3.5 Turbopack) | — | 9/9 routes | **9 / 9 routes compiled & built cleanly** |

### Honest Local Readiness Assessment

- **Ready for local deterministic auditing (Mode A & Mode B) right now:** Codrevia's deterministic security scanner (`187` active checks across 16 domains and 20 platforms) executes offline with sub-second to ~1.3s runtime, structured CWE/OWASP/CAPEC mappings, independent severity & confidence, a transparent 0–100 prioritization heuristic, concrete remediation + verification guidance, and zero false positives across all 273 non-rule-definition files in `codebadger-dataplane-next`.
- **What still requires external credentials or host tools before auditing a breached production repository:**
  1. **Live AI contextual pass (`GEMINI_API_KEY` / OpenAI / Anthropic / Azure OpenAI):** All 20 platform security rulebooks, cross-file security contract extraction (`review-batching.ts`), and scanner+AI deduplication (`findings.ts`) are implemented and integration-tested with stubbed HTTP responses, but **no live LLM API call was executed** in this local session because no API key is configured. Business-logic flaws, subtle cross-file BOLA/IDOR, and complex authentication-state bugs depend heavily on running the AI pass with a live key.
  2. **External SAST / SCA / Secret-History Binaries:** Host probing via `detectExternalScanners()` confirmed all 5 external engines are currently **not installed on this machine** (`semgrep: false`, `gitleaks: false`, `trivy: false`, `osv-scanner: false`, `codeql: false`). Codrevia's OASIS SARIF 2.1.0 ingestion and deduplication layer is ready to consume their `.sarif` outputs immediately once installed or run in CI/Docker.

---

## 2. Authoritative Global Security Research Basis (Phase 1)

Every rule, CWE/OWASP/CAPEC mapping, and AI instruction pack added during Phase 2 was grounded in current authoritative primary standards verified during Phase 1:

| Standard / Knowledge Base | Edition / Version Verified | How Applied in Codrevia |
| --- | --- | --- |
| **OWASP Top 10** | **2025** (`A01:2025`–`A10:2025`, incl. `A03` Supply Chain Failures & `A10` Mishandling of Exceptional Conditions) | Canonical OWASP tags on all 187 rules + `rules/common/security.md` |
| **OWASP ASVS** | **v5.0.0** (17 chapters V1–V17) | Validation, auth, session, access control, crypto, TLS, logging, and error-handling rules |
| **OWASP API Security Top 10** | **2023** (`API1:2023`–`API10:2023`) | BOLA/IDOR, BFLA, BOPLA/mass assignment, resource limits, GraphQL, SSRF, webhooks |
| **OWASP WSTG** | **v4.2** | Input validation (SQLi, LDAP, XPath, CRLF, SMTP), session fixation, clickjacking, business logic |
| **OWASP MASVS / Mobile Top 10** | **MASVS v2.1.0** / **M1–M10:2024** | iOS ATS & Keychain accessibility, Android WebView, PendingIntent, debug/backup, exported components, plaintext mobile storage, Flutter/Dart TLS |
| **OWASP Top 10 for LLM Applications** | **2025** (`LLM01:2025`–`LLM10:2025`) | Prompt injection, secret leakage in prompts, unsafe output execution, LLM-generated SQL, excessive agency tools, unscoped RAG vector retrieval |
| **OWASP Top 10 CI/CD Security Risks** | **CICD-SEC-1–10** | GitHub Actions script injection, `write-all` / `pull_request_target`, unpinned third-party actions, CI secret printing, `curl \| sh` |
| **MITRE CWE Top 25 & Taxonomy** | **2025 CWE Top 25** (CWE v4.19) | Authoritative `CWE-*` mapping verified via `normalizeCweList` on every rule |
| **MITRE CAPEC** | **v3.9** | Attack pattern tags (`CAPEC-66`, `CAPEC-88`, `CAPEC-86`, `CAPEC-126`, `CAPEC-221`, `CAPEC-586`, `CAPEC-664`, `CAPEC-100`, `CAPEC-135`, etc.) |
| **SEI CERT C/C++ Secure Coding** | Current (`STR31-C`, `FIO30-C`, `MEM30-C`, `INT30-C`, `ENV33-C`) | Domain 16 C/C++ deterministic checks + `rules/cpp/rules.md` + `.github/instructions/cpp/security.instructions.md` |
| **CISA KEV, FIRST EPSS, OSV.dev, NIST SSDF (SP 800-218)** | Current | Supply-chain prioritization model, SARIF ingestion workflow, and transparent non-probabilistic risk scoring |

---

## 3. Complete 16-Domain Security Checks Coverage Matrix (Frozen Catalog)

| # | Security Domain | Deterministic Checks | Detection Layer(s) | Supported Languages / Artifacts | What Is Detected Locally | Remaining Gaps / External Dependencies |
| ---: | --- | ---: | --- | --- | --- | --- |
| 1 | **Secrets & credentials** | **15** | Code/Config (`scanDiff` & `scanFileContent`) | All source, JSON, YAML, `.env*` | PEM keys, AWS `AKIA`/`ASIA`, GitHub tokens, Stripe/Slack/Google/OpenAI/Anthropic/SendGrid, npm/PyPI/GitLab/HF/Mailgun, Azure `AccountKey`/`SharedAccessKey`, GCP `service_account` JSON, DB URIs, Basic/Bearer headers & URLs, hardcoded vars, JWT literal secrets, `NEXT_PUBLIC_*`/`VITE_*` secrets, committed `.env`, sensitive logging, URL query tokens | Git history secrets & generic high-entropy unnamed strings (use **Gitleaks** SARIF) |
| 2 | **Injection** | **31** | Code/Config | JS/TS, Python, Java, Kotlin, C#/.NET, PHP, Go, Ruby, Rust | SQLi across 9 languages + Prisma `$queryRawUnsafe` + dynamic `ORDER BY`, MongoDB `$where`/raw req NoSQLi, OS CMDi across 7 languages, JS/Py/PHP/Ruby `eval`/`exec`/reflection + string `setTimeout`, SSTI, Prototype Pollution, LDAP, XPath, HTTP CRLF, Spring SpEL/JNDI, Log forging, SMTP header injection | Multi-hop inter-procedural taint flows across files (use **Semgrep** / **CodeQL** SARIF + live AI) |
| 3 | **XSS & browser security** | **15** | Code/Config | React, Next.js, Angular, Vue, JS/TS, Go, .NET Razor, Django, Blade/Rails/Jinja/EJS, Nginx | `dangerouslySetInnerHTML`, DOM sinks (`innerHTML`/`document.write`), Angular `bypassSecurityTrust*`, Vue `v-html`, Blade/Rails/Jinja/EJS raw output, Go `template.HTML`, .NET `@Html.Raw`, Django `mark_safe`/`format_html`, `postMessage` origin & wildcard secret leak, Open Redirect, `javascript:` URIs, weak CSP, Clickjacking disable, external `target="_blank"` | Complex mXSS & multi-component indirect DOM flows (use **CodeQL** + browser DAST) |
| 4 | **Authentication** | **13** | Code/Config | JS/TS, Python, Java, Go, PHP, Ruby, C# | JWT verify bypass / `alg: none`, missing `algorithms` allow-list, insecure cookie flags, disabled CSRF, spoofable identity headers (`x-user-role`/`x-tenant-id`), timing/PHP loose secret compare, `localStorage` auth tokens, OAuth missing `state`/PKCE, deprecated Implicit flow, plaintext password compare, predictable reset tokens, session fixation, SAML signature disabled | Custom multi-step MFA/OAuth state-machine flaws (requires live AI + manual/DAST testing) |
| 5 | **Authorization & tenant isolation** | **7** | Code/Config + AI rulebooks | JS/TS, Next.js, Python/DRF, Java/Kotlin Spring, .NET, Rails | Spring `permitAll` on `/admin`/`/actuator` & `anyRequest().permitAll()`, `.NET [AllowAnonymous]` on privileged actions, unscoped IDOR delete/update by `req.params.id`, client role/isAdmin override, DRF `AllowAny` on sensitive views, Next.js `x-middleware-subrequest`, Rails unscoped `skip_before_action` | Custom middleware chains & subtle multi-tenant BOLA/BFLA logic (requires **live AI contextual review** + integration tests) |
| 6 | **API security** | **10** | Code/Config | JS/TS, Python, Java, Go, PHP, Ruby, C#, Nginx | Wildcard/reflected CORS + credentials, Mass Assignment across 5 languages, GraphQL introspection & missing depth limits, ReDoS dynamic `RegExp`, stack trace / `DEBUG=True` exposure, unbounded body limits, excessive data exposure (`passwordHash`/`totpSecret`), unverified webhooks, JWT accepted from URL query params | External gateway rate limits & undocumented shadow endpoints (requires API fuzzing / DAST) |
| 7 | **SSRF & filesystem security** | **10** | Code/Config | JS/TS, Python, Go, PHP, Ruby, Java, C#, C/C++, Shell | Outbound HTTP SSRF, direct `169.254.169.254` metadata calls, Playwright/Puppeteer `page.goto` SSRF, Path Traversal, Zip Slip archive extraction, PHP LFI/RFI, `mktemp`, `chmod 777`/`0o777`, untrusted upload `originalname`, `express.static('.')` | Indirect multi-hop URL construction & DNS-rebinding runtime behavior (use **CodeQL** + runtime egress filtering) |
| 8 | **Deserialization & XML security** | **9** | Code/Config | Python, PHP, Java, Kotlin, .NET, Ruby, JS/TS | Python `pickle`/`yaml.load`, PHP `unserialize`, Java `ObjectInputStream`/`XMLDecoder`/`enableDefaultTyping`, .NET `BinaryFormatter`/`TypeNameHandling`/`SimpleTypeResolver`, Ruby `Marshal.load`/`YAML.load`, JS `node-serialize`/`DEFAULT_FULL_SCHEMA`, Java SnakeYAML/XStream, ML `torch.load`/`joblib.load`/`allow_pickle`, XXE, Python stdlib XML, unsafe XSLT | Custom binary protocol parsers & transitive gadget chains (use **Trivy** / **OSV-Scanner** + **CodeQL**) |
| 9 | **Business logic & concurrency** | **6** | Code/Config + AI rulebooks | JS/TS, Python, Java, PHP, Ruby | Client-trusted payment price/amount, fail-open auth `catch`/`except`, non-atomic TOCTOU balance check/deduct, `Object.assign(entity, req.body)`, unchecked negative/NaN money amounts, empty `catch`/`except` on security/payment paths | Domain-specific pricing/workflow/coupon invariants (requires **live AI** + threat modeling + concurrency tests) |
| 10 | **Cryptography & TLS** | **12** | Code/Config | JS/TS, Python, Go, .NET, PHP, Java, Ruby, Rust, Nginx | TLS verification disabled across 8 languages, weak TLS 1.0/1.1/SSLv3 protocols, MD5/SHA1 in auth/password context, DES/3DES/RC4/AES-ECB, insecure PRNG in security context, hardcoded IV/nonce (var & inline `createCipheriv`), weak RSA (<2048), low PBKDF2/bcrypt cost, cleartext `http://` auth/payment URLs | Custom cryptographic protocol design & dynamically loaded cipher configs |
| 11 | **Dependencies & supply chain** | **14** (`4` code + `10` manifest) | Code/Config + Layer 2 Static Manifests | `package.json`, `.npmrc`, `requirements*.txt`, `composer.json`, `Gemfile`, `pom.xml`, `Cargo.toml`, HTML, Dockerfile, Shell | Malicious npm lifecycle hooks, missing CDN SRI, `pip --trusted-host`/`http://`, `curl \| sh`, missing lockfiles, wildcard `*`/`latest`, HTTP dependency URLs, unpinned Python packages, `.npmrc strict-ssl=false`, Composer `secure-http: false`/`dev-master`, Gemfile `http://`, Maven `http://` repos, Cargo wildcard/HTTP git | Full transitive CVE/advisory resolution & SBOM matching (use **OSV-Scanner** / **Trivy** SARIF) |
| 12 | **Cloud, IaC, containers & CI/CD** | **17** | Code/Config | GitHub Actions, GitLab CI, Azure Pipelines, Dockerfile, Compose, K8s, Terraform, Bicep, Nginx | GHA script injection, `write-all` / `pull_request_target`, unpinned 3rd-party actions, CI secret printing, Dockerfile `USER root`/`:latest`/ENV secrets, Compose `privileged`/`docker.sock`/`host`, K8s privileged/capabilities (`SYS_ADMIN`/`NET_ADMIN`/`NET_RAW`/`ALL`)/RBAC wildcard/`hostPath` sensitive mount/`automountServiceAccountToken: true`, IaC public buckets/wildcard IAM/`0.0.0.0/0` DB-SSH/unencrypted storage/publicly accessible DB/S3 public access block/IMDSv1, Nginx `autoindex on` & `server_tokens on` | Rendered Helm templates, dynamic Terraform modules, live cloud IAM drift (use **Trivy config** / **Checkov** / CSPM) |
| 13 | **Database security** | **7** | Code/Config | SQL (Postgres, T-SQL, MySQL), Redis, DB configs | `DISABLE ROW LEVEL SECURITY` / `GRANT ALL TO PUBLIC` / `SUPERUSER`, PL/pgSQL & T-SQL dynamic `EXECUTE` SQLi, `SECURITY DEFINER` missing `SET search_path`, `sslmode=disable`, permissive RLS `USING (true)` on writes, MySQL `local_infile`, Redis `protected-mode no` & unauthenticated `bind 0.0.0.0` | Live database grants, unversioned manual DB changes, production RLS verification |
| 14 | **Mobile security** | **9** (`7` modular + `2` legacy) | Code/Config (`scanDiff` & `scanFileContent`) | iOS Swift/ObjC/`Info.plist`, Android Kotlin/Java/`AndroidManifest.xml`, Flutter/Dart, React Native | iOS `NSAllowsArbitraryLoads`, iOS weak Keychain `kSecAttrAccessibleAlways*`, Android WebView SSL proceed/file access/JS bridge, plaintext storage (`UserDefaults`/`SharedPreferences`/`AsyncStorage`), `PendingIntent` `FLAG_MUTABLE`/missing `FLAG_IMMUTABLE`, `android:debuggable`/`allowBackup`, exported Android non-launcher activities/services/receivers/providers without permission, Dart `badCertificateCallback => true`, Android `usesCleartextTraffic="true"` | Compiled native `.so`/SDK binaries, runtime Frida/hooking resilience, certificate pinning validation (use **MASTG** dynamic testing) |
| 15 | **AI / LLM security** | **6** | Code/Config + AI rulebooks | JS/TS, Python | LLM output into `eval`/`exec`/shell/`innerHTML`, user input interpolated into system prompts (`CWE-1427`/`CWE-74`), LLM-generated SQL directly executed, excessive agency (`allow_dangerous_code=True`, `ShellTool`, `PythonREPLTool`), env secrets embedded in prompts, RAG vector search missing tenant/ACL filter | Indirect prompt injection from external corpora & runtime jailbreak evaluation (requires red-teaming & guardrails) |
| 16 | **Memory safety & system security** | **8** | Code/Config | C, C++, Rust, Go | C/C++ `gets`/`strcpy`/`strcat`/`sprintf`, non-literal `printf`/`syslog` format strings, unbounded `scanf("%s")`, dynamic `system()`/`popen()`, unchecked `malloc(n * sizeof(...))` integer overflow, `free(ptr)` followed by immediate UAF/double-free (early-return safe), Rust `unsafe` `transmute`/`from_raw_parts`/`get_unchecked` without `// SAFETY:`, Go `reflect.SliceHeader` / `unsafe.Pointer(uintptr)` | Complex pointer aliasing, cross-function lifetime UAF, heap metadata corruption (use **ASan/UBSan**, **Clang Static Analyzer**, **CodeQL**, fuzzing) |
| **Total** | **16 / 16 Domains** | **189** | **Layer 1 + Layer 2 in BOTH Mode A & Mode B (+ Layer 3 SARIF ready)** | **20 Platforms** | **189 verified active checks** | External SAST/SCA/Secret-History/DAST + Live LLM pass |

---

## 4. Platform Detection & AI Security Rulebooks (20 / 20 Platforms)

All 20 platforms in `src/lib/reviewer-core/platform-detector.ts` and `src/lib/reviewer-core/rule-loader.ts` now have baseline rulebooks under `rules/<platform>/rules.md` AND dedicated indexed security instruction libraries under `.github/instructions/<platform>/` (verified by `tests/language-rules.test.ts` Level 1 index↔disk sync, YAML frontmatter, glob reachability, and the 5-platform `MAX_RULES_CHARS = 120,000` budget invariant):

- **Newly added in this pass:** `cpp` (`rules/cpp/rules.md` + `.github/instructions/cpp/security.instructions.md`), plus dedicated `security.instructions.md` packs for `rust`, `sql`, `kotlin`, `react-native`, and `angular`, and enriched `rules/common/security.md` covering SAML, Clickjacking/CSP, WebSockets/gRPC, HTTP Request Smuggling/Cache Poisoning, supply-chain dependency confusion/SRI, and C/C++ memory safety.
- **Previously added / existing:** `android`, `ios`, `flutter`, `react`, `nextjs`, `vue`, `nodejs`, `python`, `java`, `dotnet`, `go`, `php`, `ruby`, and `devops` (3 packs: `containers-k8s`, `iac-cloud`, `cicd-supply-chain`).

---

## 5. Architecture & Key Modified/Created Files

- **Modular 16-Domain Deterministic Engine:**
  - `src/lib/reviewer-core/security-rules/types.ts` — Canonical `SECURITY_DOMAIN_ORDER`, `SecurityDetectionRule` schema (including `capec`, `detectionMethod`, `verificationGuidance`, `falseNegativeLimitations`, `references`), and context/mitigation helpers.
  - `src/lib/reviewer-core/security-rules/secrets-injection-xss.ts` — Domains 1–3 (`61` rules).
  - `src/lib/reviewer-core/security-rules/auth-api-server.ts` — Domains 4–9 (`55` rules).
  - `src/lib/reviewer-core/security-rules/crypto-infra-mobile-ai-mem.ts` — Domains 10–16 (`59` rules).
  - `src/lib/reviewer-core/security-rules.ts` — Unified ordered barrel (`SECURITY_RULES`, `SECURITY_RULES_BY_DOMAIN`, `SECURITY_RULE_MAP`, `getSecurityCatalogSummary`, `scanSecurityLines`).
- **Scoring, Scanner Wiring & Full-Repo Assessment:**
  - `src/lib/reviewer-core/security-scoring.ts` — Transparent 0–100 prioritization heuristic + `normalizeOwaspList` (extended for OWASP Mobile Top 10 `M1–M10`).
  - `src/lib/reviewer-core/rules-scanner.ts` — Enriched legacy mobile rules (`dart-tls-bypass`, `android-cleartext-traffic`) and unified `scanDiff()` (Mode B) & `scanFileContent()` (Mode A) execution.
  - `src/lib/reviewer-core/repo-assessment.ts` — Expanded Layer 2 `scanDependencyManifests()` (`10` rules + `MANIFEST_SECURITY_RULES_CATALOG`), Layer 3 OASIS SARIF 2.1.0 parser (`parseSarifFindings`), host scanner probe (`detectExternalScanners`), and Markdown reporter.
  - `src/lib/reviewer-core/platform-detector.ts`, `rule-loader.ts`, `index.ts` — Added `cpp` platform (`20` platforms total) and catalog exports.
- **Sequential & Benchmark Test Suites:**
  - `tests/security-sequential.test.ts` + `tests/fixtures/sequential-cases/{types,domains-1-to-3,domains-4-to-9,domains-10-to-16}.ts` — Tests all `187` rules individually in exact 1 → 16 order.
  - `tests/security-detection.test.ts` & `tests/language-rules.test.ts` — Updated for full 20-platform detection, library integrity, and 110-case benchmark verification.

---

## 6. Phase 5 Local Verification Evidence (Actual Observed Results)

Every check below was executed locally on `/Users/yabakhitnetways.com/Documents/Projects/codebadger-dataplane-next` (Node.js `v22.22.3`, Next.js `16.3.5`):

| Verification Command | Observed Result | Duration |
| --- | --- | ---: |
| `node --test tests/security-sequential.test.ts` | **191 / 191 PASS** (`189/189` individual rules across 666 P/N/E cases + `2` catalog invariants, 0 fail, 0 skipped) | 331ms |
| `node --test tests/security-pr-integration.test.ts` | **13 / 13 PASS** (8 PR hunk-context cases, real `executeReview()` manifest checks, real `POST /api/local-review`, alias compatibility, Mode A `assessRepository`) | 662ms |
| `npm test` (full repository test suite) | **440 / 440 PASS** (38 suites, 0 fail, 0 skipped) | 1,109ms |
| Adversarial benign-code FP & TP re-test | **32 / 32 benign probes clean (0 FPs)** · **12 / 12 vulnerable counterparts detected (0 missed TPs)** | <100ms |
| `node_modules/.bin/tsc --noEmit --incremental false --pretty false` | **Exit 0** — 0 TypeScript errors | ~2s |
| `node_modules/.bin/eslint` on all 11 new/modified security & local-review modules | **Exit 0** — 0 errors, 0 warnings | ~1s |
| `NEXT_TELEMETRY_DISABLED=1 npm run build` | **Exit 0** — TypeScript clean, **9 / 9 routes** built (`/`, `/_not-found`, `/api/azure-webhook`, `/api/local-review`, `/api/review-worker`, `/api/webhook`, `/dashboard`, `/dashboard/access-denied`, `/dashboard/pr/[number]`) | ~3.5s |
| `node scripts/full-repo-security-scan.ts . --probe-tools` (dogfood scan of `codebadger-dataplane-next`) | **281 files scanned** (17 skipped: generated/binary), **189 active deterministic checks**, **0 false positives** across all **277 non-rule-definition files** (54 self-matches exclusively inside `src/lib/reviewer-core/security-rules/*.ts`) | 942ms |

### Host External Scanner Availability (`detectExternalScanners()`)

| External Scanner | Purpose | Local Host Status | Codrevia SARIF Ingestion Status |
| --- | --- | --- | --- |
| `semgrep` | AST/semantic & intraprocedural taint SAST | `available: false` (not installed) | Implemented & tested (`parseSarifFindings`) |
| `gitleaks` | Full Git commit-history & high-entropy secret scan | `available: false` (not installed) | Implemented & tested (`parseSarifFindings`) |
| `trivy` | SCA CVEs, containers, IaC misconfigurations | `available: false` (not installed) | Implemented & tested (`parseSarifFindings`) |
| `osv-scanner` | Lockfile & SBOM CVE matching against OSV.dev | `available: false` (not installed) | Implemented & tested (`parseSarifFindings`) |
| `codeql` | Deep inter-procedural data-flow & taint analysis | `available: false` (not installed) | Implemented & tested (`parseSarifFindings`) |

---

## 7. Recommended Local Audit Workflow for the Breached Customer Repository

When you are ready to run the authorized assessment on the breached customer project locally:

1. **Run Codrevia Mode A immediately (offline deterministic baseline):**
   ```bash
   node scripts/full-repo-security-scan.ts /path/to/customer-repo \
     --probe-tools \
     --out /path/to/codrevia-baseline-report.md \
     --json /path/to/codrevia-baseline-report.json
   ```
2. **Pair with external SAST / SCA / Secret-History SARIF runs** (in your authorized security workstation or CI container) and merge them into one deduplicated Codrevia assessment:
   ```bash
   # Example: after running semgrep / gitleaks / trivy / osv-scanner to produce .sarif files
   node scripts/full-repo-security-scan.ts /path/to/customer-repo \
     --sarif semgrep.sarif \
     --sarif trivy.sarif \
     --sarif gitleaks.sarif \
     --sarif osv.sarif \
     --out /path/to/codrevia-combined-report.md
   ```
3. **Run the live AI contextual security review** (with an authorized LLM API key configured) over high-risk auth, multi-tenant, billing, webhook, upload, and admin modules to uncover complex cross-file BOLA/BFLA and business-logic flaws that no static pattern scanner can detect alone.
4. **Prioritize remediation using evidence + risk tier:** Start with verified Critical/High findings (`secrets` → immediate credential rotation + Git history scrub, `injection`/`auth`/`authz`/`deserialization` → hotfix + regression test), then verify every fix against the rule's `verificationGuidance`.

## Update 2026-12-14 — local scanner layer delivered

External scanners are now installed in the local tool cache and driven by a real orchestrator:

- Trivy 0.77.0, Gitleaks 8.30.1, OSV-Scanner 2.7.1 installed under `.codrevia-tools/bin` (gitignored).
- Semgrep CE is wired but not installed; its batch reports `unavailable` and its coverage is listed as missing.
- Real runs on a safe fixture produced 4 native, 10 Trivy, 2 Gitleaks and 7 OSV findings (16 after dedupe).
- Every scanner is invoked with argument arrays, an allow-listed environment, a timeout and an output cap.
- Findings are normalized to one contract, re-anchored to the scanned checkout, and secrets are redacted.

Details: `LOCAL_SECURITY_TOOLS_MATRIX.md`, `LOCAL_CLI_SECURITY_ENGINE_ARCHITECTURE.md`.

## Update 2026-12-14 — Semgrep, AI layer, database sync

- Semgrep CE 1.136.0 installed and executing offline with a local rule pack; SARIF ingestion verified.
- Hybrid AI layer implemented (context index, staged analysis, evidence validation, consent gate); live Gemini remains unverified because no runtime key exists.
- CLI runs can be persisted to the Control Plane: run, plan, batch checkpoints, findings and timeline, idempotently. Proven against a local PostgreSQL instance.
- Frozen catalog re-verified: 177 modular + 13 legacy + 10 manifest = 200 deterministic checks; 144 instruction packs unchanged.
