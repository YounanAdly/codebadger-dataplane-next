# Codrevia Security Engine — Quality Remediation Report

- **Repository:** `/Users/yabakhitnetways.com/Documents/Projects/codebadger-dataplane-next`
- **Date (UTC):** 2026-12-13
- **Scope:** Local implementation and verification of all confirmed findings from the 5-point technical security engine audit (no commits, pushes, deployments, or external binary installs).
- **Companion Reports:** [SECURITY_LOCAL_READINESS_AND_COVERAGE_REPORT.md](./SECURITY_LOCAL_READINESS_AND_COVERAGE_REPORT.md) · [SECURITY_RULES_SEQUENTIAL_TEST_REPORT.md](./SECURITY_RULES_SEQUENTIAL_TEST_REPORT.md)

---

## 1. Before / After Validation Summary

| Metric / Check | Before Remediation (Baseline) | After Remediation (Verified) |
| --- | --- | --- |
| Active deterministic security checks | `187` (`175` code + `2` legacy + `10` manifest) | **`189`** (`177` code + `2` legacy + `10` manifest; +2 from splitting conflated K8s & IaC checks) |
| PR Diff unchanged hunk-context retention | **Broken** (`extractAddedLines` discarded unchanged `" "` lines) | **Fixed** (`extractDiffLinesWithContext` retains hunk context, excludes `-` deleted lines, attributes strictly to changed lines) |
| Manifest checks executed in PR Review (Mode B) | **0 / 10** (`scanDependencyManifests` ran in Mode A only) | **10 / 10** wired into `scanDiff()` & `executeReview()` (incl. `pyproject.toml`), added-line attributed, deduped |
| `/api/local-review` security metadata preserved | **0 / 11** security fields (`normalizeLocalFindings` stripped them) | **11 / 11** optional security fields preserved through `normalizeLocalFindings` and `POST /api/local-review` |
| Adversarial benign-code FP probes (`32` genuine benign cases) | **10+ false positives** across 10 rules | **0 / 32 false positives** (`12 / 12` vulnerable counterparts still detected) |
| Full `npm test` suite | `425 / 425` pass (34 suites) | **`440 / 440` pass (38 suites, 0 fail, 0 skipped)** |
| Sequential per-rule test suite (`tests/security-sequential.test.ts`) | `189 / 189` (187 rules, 1 P/N/E case each) | **`191 / 191`** (`189` rules across **666** P/N/E cases incl. multi-language & FP regressions) |
| PR / Local Review / Mode A integration suite (`tests/security-pr-integration.test.ts`) | None | **`13 / 13` pass** |
| TypeScript (`tsc --noEmit`) | 0 errors | **0 errors** |
| ESLint (11 security & local-review modules) | 0 errors | **0 errors, 0 warnings** |
| Production Next.js build (`npm run build`) | 9 / 9 routes | **9 / 9 routes built cleanly** |
| Live Mode A dogfood scan (`codebadger-dataplane-next`) | 277 files, 0 FPs on non-rule files, displayed `177` rules | **281 files, 0 FPs on all 277 non-rule files, accurately displays `189` active rules** |

---

## 2. Area-by-Area Issue Log (Root Cause, Exact Code Change, Regression Tests)

### Area 1 — PR Diff Context Handling (`Phase 1`)

- **Original Behavior & Root Cause:** `extractAddedLines()` in `src/lib/reviewer-core/rules-scanner.ts` stripped all unchanged `" "` context lines from unified diffs, passing only `+` lines to `scanSecurityLines()`. As a result, multi-line rules in Mode B PR reviews missed surrounding unchanged guards (`verifySignature`, `prisma.$transaction`, `IsDevelopment()`, `disallow-doctype-decl`) causing false positives, and missed multi-line vulnerabilities completed beneath an unchanged anchor (`<key>NSAllowsArbitraryLoads</key>` + `+<true/>`, `hostPath:` + `+ path: /etc`) causing false negatives.
- **Exact Code Changes:**
  - `src/lib/reviewer-core/security-rules/types.ts`: added `isAdded?: boolean` and `hunkIndex?: number` to `ScanLine`, `evidenceLines?: number[]` to `SecurityRuleMatch`, and hunk-bounded `windowText()` / `windowLines()` helpers so unrelated hunks never bleed into one another.
  - `src/lib/reviewer-core/rules-scanner.ts`: implemented `extractDiffLinesWithContext(diff)` retaining added (`isAdded: true`) and unchanged context (`isAdded: false`) lines with exact new-file line numbers and `hunkIndex` while excluding deleted (`-`) lines entirely.
  - `src/lib/reviewer-core/security-rules.ts`: updated `scanSecurityLines()` so PR diffs supply full hunk context to `nearbyLines` while emitting findings **only** when the matched trigger line or a multi-line rule's `evidenceLines` was added by the PR (unchanged pre-existing vulnerable code in context is never flagged).
  - Updated multi-line anchor rules (`sec-mobile-ios-ats-bypass`, `sec-secret-gcp-service-account`, `sec-cors-wildcard-credentials`, `sec-iac-cloud-overpermissive`, `sec-biz-non-atomic-balance-check`, `sec-mem-c-use-after-free-free-not-nulled`) to return `evidenceLines`.
- **Regression Tests Added:** All 8 required scenarios in `tests/security-pr-integration.test.ts` (`Phase 1 — PR Diff context-aware scanning`, 8/8 PASS).

### Area 2 — Manifest Security Checks Wired Into PR Review (`Phase 2`)

- **Original Behavior & Root Cause:** `scanDependencyManifests()` lived inside `src/lib/reviewer-core/repo-assessment.ts` and was invoked only in Mode A (`assessRepository`), never in Mode B (`scanDiff` / `executeReview`). `pyproject.toml` was also uncovered, and `assessRepository` reported `SECURITY_RULES.length + 2` (omitting the 10 manifest checks from the summary count).
- **Exact Code Changes:**
  - Created `src/lib/reviewer-core/manifest-scanner.ts` exporting `MANIFEST_SECURITY_RULES_CATALOG`, `scanDependencyManifests()` (Mode A), and `scanDiffManifests()` (Mode B) with support for `package.json`, `.npmrc`, `requirements*.txt`, `pyproject.toml`, `composer.json`, `Gemfile`, `pom.xml`, and `Cargo.toml`.
  - In Mode B, `scanDiffManifests()` inspects added lines (using hunk context for `pom.xml` `<repository>` tags), checks missing lockfiles only when a PR newly introduces `package.json` (`--- /dev/null`) without a lockfile, and never flags unchanged pre-existing manifest lines.
  - Wired `scanDiffManifests()` into `scanDiff()` (`src/lib/reviewer-core/rules-scanner.ts`) with manifest-vs-code deduplication (preserving distinct specialized code rules like `sec-llm-unsafe-output-execution` + `sec-codei-js-eval` on the same line) and removed `requirements*.txt` overlap from `sec-supply-chain-pip-insecure-index`.
  - Updated `src/lib/reviewer-core/repo-assessment.ts` to re-export from `./manifest-scanner.ts` and report exact `deterministicRulesActive`.
- **Regression Tests Added:** Real `executeReview()` PR integration test in `tests/security-pr-integration.test.ts` proving all 10 manifest rules fire on PR diffs, unchanged `.npmrc` lines are ignored, duplicates are eliminated, and scanner findings win over overlapping AI findings while preserving distinct AI findings.

### Area 3 — Local Review Security Metadata Preservation (`Phase 3`)

- **Original Behavior & Root Cause:** `normalizeLocalFindings()` in `src/lib/local-review-auth.ts` returned only 8 generic fields and silently dropped `scannerRuleId`, `confidence`, `riskScore`, `riskReason`, `cwe`, `owasp`, `capec`, `domain`, `remediation`, `verificationGuidance`, and `ruleRef`.
- **Downstream Contract Audit:** Verified `CodeBadger/src/lib/local-review-contract.ts`: top-level `localReviewResultSchema` is `.strict()` (preserved unchanged: `{ summary, verdict, findings }`), while per-item `findingSchema` is non-strict (accepts optional properties without error and strips unknown keys until Control Plane adds them).
- **Exact Code Changes:** Updated `LocalFinding` and `normalizeLocalFindings()` in `src/lib/local-review-auth.ts` to validate, bound, and preserve all 11 optional security fields whenever present.
- **Regression Tests Added:** Unit test on `normalizeLocalFindings` AND end-to-end HMAC-signed `POST /api/local-review` HTTP handler test in `tests/security-pr-integration.test.ts` (2/2 PASS).

### Area 4 — Rule Identity, Semantics, Detection Scope, False Positives & Remediation Accuracy (`Phases 4, 5, 6`)

#### A. Identity Fixes, Splits & Backward Compatibility
- **`sec-crypto-jwt-weak-alg-none-or-hs-pub` → `sec-tls-cleartext-http-auth-endpoint`** (`crypto-infra-mobile-ai-mem.ts`): Renamed to match its actual cleartext HTTP check (`CWE-319`). Legacy ID aliased in `SECURITY_RULE_ID_ALIASES` (`src/lib/reviewer-core/security-rules.ts`).
- **`sec-k8s-automount-sa-token` split into `sec-k8s-hostpath-sensitive-mount` + real `sec-k8s-automount-sa-token`** (`crypto-infra-mobile-ai-mem.ts`): Sensitive `hostPath` checks now live under `sec-k8s-hostpath-sensitive-mount`, while `sec-k8s-automount-sa-token` actually checks `automountServiceAccountToken: true`.
- **`sec-xss-client-token-storage` → `sec-auth-browser-token-storage`** (`auth-api-server.ts`): Aligned prefix with `domain: "auth"` and `CWE-922/CWE-522`. Legacy ID aliased in `SECURITY_RULE_ID_ALIASES` and resolved via `resolveSecurityRuleId()`.
- **`sec-iac-unencrypted-storage` split from `sec-iac-public-database-exposure`** (`crypto-infra-mobile-ai-mem.ts`): `sec-iac-unencrypted-storage` now checks encryption flags only (`CWE-311`), while `publicly_accessible = true` / `publicNetworkAccess: 'Enabled'` moved to `sec-iac-public-database-exposure` (`CWE-284`, `CWE-732`) with proper VPC/private-subnet remediation.

#### B. Completed Advertised Patterns & CWE/OWASP Corrections
| Rule ID | File | Fix Implemented |
| --- | --- | --- |
| `sec-secret-registry-messaging-token` | `secrets-injection-xss.ts` | Added Twilio `SK`/`AC` 32-hex key/SID check when Twilio context appears |
| `sec-sqli-order-by-dynamic` | `secrets-injection-xss.ts` | Added `GROUP BY` and `.group(` detection alongside `ORDER BY` / `.order(` |
| `sec-xss-go-text-template-html` | `secrets-injection-xss.ts` | Added `"text/template"` import detection in Go HTTP handler files (`net/http`, `http.ResponseWriter`, `gin.Context`, `echo.Context`) |
| `sec-xss-react-dangerous-html` | `secrets-injection-xss.ts` | Aligned `languages` to `["react", "nextjs", "jsx", "tsx"]` matching `filePattern` |
| `sec-auth-timing-or-loose-secret-compare` | `auth-api-server.ts` | Restored `CWE-697` alongside `CWE-208` |
| `sec-authz-nextjs-middleware-bypass` | `auth-api-server.ts` | Scoped title & description accurately to `x-middleware-subrequest` (CVE-2025-29927) |
| `sec-ssrf-headless-browser-url` | `auth-api-server.ts` | Added `page.setContent(req.*)`, `wkhtmltopdf(req.*)`, and `pdfkit.from_url(request.*)` |
| `sec-file-unsafe-temp-file` | `auth-api-server.ts` | Added Java `File.createTempFile(`, C `tmpnam`/`tempnam`, and Node hardcoded `/tmp/<fixed>` writes |
| `sec-deser-java-snakeyaml-xstream` | `auth-api-server.ts` | Added Kryo `setRegistrationRequired(false)` detection |
| `sec-deser-dotnet-json-typename` | `auth-api-server.ts` | Added `AssemblyNameHandling` and `DataContractResolver = new ...` detection with matching title |
| `sec-k8s-dangerous-capabilities` | `crypto-infra-mobile-ai-mem.ts` | Added `NET_ADMIN`, `NET_RAW`, `CAP_NET_ADMIN`, and `ALL` under `add:`/`cap_add:` (skipping `drop:`) |
| `sec-iac-nginx-server-tokens-or-autoindex` | `crypto-infra-mobile-ai-mem.ts` | Added `server_tokens on;` detection and aligned name |
| `sec-db-redis-no-auth-public-bind` | `crypto-infra-mobile-ai-mem.ts` | Added `bind 0.0.0.0` / `bind *` / `bind ::` detection when `requirepass`/`aclfile` is absent |
| `sec-mobile-android-exported-component` | `crypto-infra-mobile-ai-mem.ts` | Added non-launcher exported `<activity>` detection while keeping `MAIN`/`LAUNCHER` exempt |
| `sec-llm-system-prompt-injection` | `crypto-infra-mobile-ai-mem.ts` | Corrected CWE from `CWE-77` to `["CWE-1427", "CWE-74"]` |
| Domain 16 native memory rules (7 of 8) | `crypto-infra-mobile-ai-mem.ts` | Removed forced web `OWASP A06:2025` / `A05:2025` tags from pure C/C++/Rust/Go memory rules, retaining authoritative `CWE` + `SEI CERT` / Rustonomicon / Go references |

#### C. Confirmed False Positives Fixed (All 10+ Verified Benign Probes)
1. `sec-sqli-python-format`: Required actual SQL clause syntax (`SELECT ... FROM`, `INSERT INTO`, `UPDATE ... SET`, `DELETE FROM`) so ordinary English f-strings (`f"Please SELECT your plan for {user_name}"`) produce 0 FPs.
2. `sec-ssti-template`: Excluded Python standard library `string.Template` / `.safe_substitute()` while catching `render_template_string`, `jinja2.Template`, `mako.template.Template`, and bare `Template(...)` when a template engine is imported.
3. `sec-xss-postmessage-wildcard-target` & `sec-biz-empty-catch-security`: Changed `auth` match to `auth(?!or)` so `author`, `authorName`, and `authority` never trigger.
4. `sec-open-redirect`: Exempted fixed single-slash relative prefixes combined with `encodeURIComponent` (`res.redirect("/users/" + encodeURIComponent(req.params.id))`) while continuing to flag protocol-relative `//` and raw redirects.
5. `sec-xss-dom-sink`: Exempted pure static string literals (`el.innerHTML = "<svg></svg>";`) without variables, concatenation, or `${}` interpolation.
6. `sec-mem-c-use-after-free-free-not-nulled`: Stopped UAF lookahead when `free(ptr)` is followed by early-exit control flow (`return`, `goto`, `break`, `continue`, `exit`, `abort`) or closing branch brace `}`.
7. `sec-xxe-xml-parser` & `sec-xml-xslt-untrusted`: Widened Java parser hardening lookahead windows to 16 and 14 lines respectively.
8. `sec-k8s-rbac-wildcard-clusterrole`: Required RBAC manifest context (`kind: Role`/`ClusterRole`, `rbac.authorization.k8s.io`, or `apiGroups:`) so generic Helm `values.yaml` files do not false-positive.
9. `sec-jwt-verify-bypass`: Exempted bare `jwt.decode()` in pure client UI display paths (`src/ui/`, `components/`, `*.tsx`, `*.vue`) while keeping `verify_signature: False`, `alg: none`, and server-side `jwt.decode()` as Critical.
10. `sec-auth-timing-or-loose-secret-compare`: Excluded non-secret metadata fields (`apiKeyName`, `tokenType`, `signatureHeader`, `hmacAlgorithm`, etc.).
11. `sec-biz-unsafe-integer-money`: Widened guard lookback to 5 lines and recognized `.positive()`, `.gt(0)`, `.min(1)`.

#### D. Remediation Accuracy Fixes (`Phase 6`)
- `sec-crypto-hardcoded-iv`: Added Python (`os.urandom`), Java (`SecureRandom`), Go (`crypto/rand`), and .NET (`RandomNumberGenerator.Fill`) alongside Node.js `crypto.randomBytes`.
- `sec-auth-session-fixation`: Added Django (`request.session.cycle_key()`), Flask, and Spring Security (`sessionFixation().migrateSession()`) alongside Express and PHP, plus matching detection patterns for Python & Java.
- `sec-mem-c-unbounded-string-copy`: Prioritized `snprintf`/`fgets` (C) and `std::string`/`std::span` (C++) and explicitly warned against `strncpy`'s missing-NUL-termination pitfall.
- `sec-iac-unencrypted-storage` & `sec-iac-public-database-exposure`: Distinct encryption vs. public-network remediations.

---

## 3. Audit Probes That Were Confirmed True Positives (Not False Positives)

During adversarial re-verification, **6 patterns from the earlier 34-probe list were verified as legitimate security findings rather than false positives**, and were intentionally NOT suppressed:
1. `myClient.exec(\`SELECT * FROM ${tbl}\`)` (`sec-sqli-js-template`) — genuine SQL injection via template literal (while `regex.exec(input)` on line 1 produced 0 findings).
2. `if (apiKey === expectedApiKey)` (`sec-auth-timing-or-loose-secret-compare`) — genuine non-constant-time secret comparison (while `if (apiKey === "")` produced 0 findings).
3. `Object.assign(defaults, req.body)` (`sec-biz-prototype-unsafe-object-assign`) — genuine mass-assignment/prototype-pollution risk on a non-empty target object.
4. `req.headers["x-tenant-id"]` (`sec-auth-spoofable-identity-header`) — genuine warning whenever tenant identity is read from an unverified request header.
5. `z.object({ amount: z.number().int() })` without `.positive()` (`sec-biz-unsafe-integer-money`) — genuinely permits negative amounts (`-100`); adding `.positive()` or `.min(1)` now passes cleanly with 0 findings.
6. `new ApolloServer({ typeDefs, playground: ... })` without `validationRules` (`sec-api-graphql-no-depth-limit`) — genuinely omits query depth/complexity limits.

---

## 4. Remaining Limitations & Follow-Up Work

1. **Control Plane Local Review Schema (`CodeBadger` repository — outside Data Plane scope):** `CodeBadger/src/lib/local-review-contract.ts` defines a non-strict `findingSchema` that accepts Data Plane's expanded response without error, but Zod will strip the new optional fields on Control Plane ingest until `findingSchema` in `CodeBadger` is updated to declare those optional fields explicitly.
2. **Remaining multi-language test breadth:** Sequential tests were deepened from ~561 total cases to **666 cases** (adding multi-language fixtures across high-traffic rules and all FP regressions), but several multi-language rules can still benefit from additional framework-specific fixtures (e.g., Ruby/PHP/Go variants for every shared rule).
3. **External SAST/SCA/Secret-History scanners & Live AI pass:** `semgrep`, `gitleaks`, `trivy`, `osv-scanner`, and `codeql` remain `available: false` on this host, and no live LLM API key is configured locally (all `executeReview` / `/api/local-review` integration tests stub the Gemini HTTP boundary).
4. **Static syntactic boundary:** Pattern + localized hunk-context scanning cannot replace inter-procedural AST/taint analysis (CodeQL/Semgrep) or dynamic runtime security testing (DAST).
