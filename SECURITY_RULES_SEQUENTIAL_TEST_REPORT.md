# Codrevia Security Rules Sequential Test Report (Domains 1 → 16)

- **Generated (UTC):** 2026-12-13T00:55:30.328Z
- **Repository:** `/Users/yabakhitnetways.com/Documents/Projects/codebadger-dataplane-next`
- **Test Suite:** `tests/security-sequential.test.ts` (executed via `npm test`)
- **Active Deterministic Catalog:** **189 active deterministic security checks** (177 modular code/config rules + 2 legacy Dart/Android rules + 10 Layer 2 static dependency manifest rules — note: +2 over initial 187 due to Phase 4 splits separating `sec-k8s-hostpath-sensitive-mount` from `sec-k8s-automount-sa-token`, and `sec-iac-public-database-exposure` from `sec-iac-unencrypted-storage`)
- **Final Verified Sequential Result:** **189 / 189 PASS (0 FAIL)** covering **249 positive cases, 219 negative cases, and 198 edge/mitigation cases (666 total assertions)** across all 16 domains in exact canonical order 1 → 16
- **Companion Reports:** [SECURITY_LOCAL_READINESS_AND_COVERAGE_REPORT.md](./SECURITY_LOCAL_READINESS_AND_COVERAGE_REPORT.md) · [SECURITY_QUALITY_REMEDIATION_REPORT.md](./SECURITY_QUALITY_REMEDIATION_REPORT.md)

## 1. Domain-by-Domain Summary (Canonical Order 1 → 16)

| # | Security Domain | Rules Tested | Passed | Failed | Status |
| ---: | --- | ---: | ---: | ---: | --- |
| 1 | 1. Secrets and credentials | 15 | 15 | 0 | PASS |
| 2 | 2. Injection | 31 | 31 | 0 | PASS |
| 3 | 3. XSS and browser security | 15 | 15 | 0 | PASS |
| 4 | 4. Authentication | 13 | 13 | 0 | PASS |
| 5 | 5. Authorization and tenant isolation | 7 | 7 | 0 | PASS |
| 6 | 6. API security | 10 | 10 | 0 | PASS |
| 7 | 7. SSRF and filesystem security | 10 | 10 | 0 | PASS |
| 8 | 8. Deserialization and XML security | 9 | 9 | 0 | PASS |
| 9 | 9. Business logic and concurrency | 6 | 6 | 0 | PASS |
| 10 | 10. Cryptography and TLS | 12 | 12 | 0 | PASS |
| 11 | 11. Dependencies and software supply chain | 14 | 14 | 0 | PASS |
| 12 | 12. Cloud, infrastructure, containers, and CI/CD | 17 | 17 | 0 | PASS |
| 13 | 13. Database security | 7 | 7 | 0 | PASS |
| 14 | 14. Mobile security | 9 | 9 | 0 | PASS |
| 15 | 15. AI/LLM security | 6 | 6 | 0 | PASS |
| 16 | 16. Memory safety and system security | 8 | 8 | 0 | PASS |
| — | **Total** | **189** | **189** | **0** | **PASS** |

## 2. Complete Per-Rule Sequential Verification Table (189 Active Checks, Ordered 1 → 16)

Every rule below was verified individually for positive detection (exact rule ID, file/line, Mode B `scanDiff` + Mode A `scanFileContent` or Layer 2 manifest scanner), negative non-triggering on safe code (including adversarial benign-code FP regressions), edge/mitigation handling, CWE/OWASP (or SEI CERT references for native memory rules), severity, confidence, 0–100 prioritization score, and concrete remediation guidance.

### 1. Secrets and credentials (15/15 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-secret-private-key` | Hardcoded PEM private key | critical | CWE-798, CWE-321, A04:2025, ASVS-5.0-V11.1 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: PEM key inside comment still caught |
| `sec-secret-aws-access-key` | Hardcoded AWS Access Key ID | critical | CWE-798, A04:2025, A07:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: AWS documented EXAMPLE key ignored |
| `sec-secret-github-token` | Hardcoded GitHub PAT/OAuth token | critical | CWE-798, A07:2025, A03:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Placeholder token ignored |
| `sec-secret-provider-api-key` | Hardcoded live third-party API key | critical | CWE-798, A04:2025, A07:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Test fixture file skipped |
| `sec-secret-registry-messaging-token` | Hardcoded npm/PyPI/GitLab/HF/Mailgun token | critical | CWE-798, A03:2025, A07:2025 | 2/2/2 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Placeholder npm token ignored; Edge hit verified: GitLab glpat- token caught |
| `sec-secret-azure-connection-string` | Hardcoded Azure AccountKey/SharedAccessKey | critical | CWE-798, A04:2025, A07:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Azurite well-known local emulator key ignored |
| `sec-secret-gcp-service-account` | Committed GCP service_account JSON | critical | CWE-798, A04:2025, A07:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: type service_account without key fields |
| `sec-secret-db-connection-uri` | Hardcoded DB URI with credentials | critical | CWE-798, CWE-259, A04:2025, A07:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Localhost dev DB URI ignored |
| `sec-secret-basic-auth-header-or-url` | Hardcoded Authorization header / credentialed URL | high | CWE-798, CWE-522, A07:2025, A04:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Credentialed remote URL also caught |
| `sec-secret-hardcoded-credential` | Hardcoded secret/password variable assignment | high | CWE-798, CWE-259, A07:2025, A04:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Placeholder literal ignored |
| `sec-secret-jwt-hardcoded-key` | Hardcoded JWT signing secret | critical | CWE-798, CWE-321, A07:2025, ASVS-5.0-V9.1 | 2/2/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Commented jwt.sign ignored |
| `sec-nextjs-public-secret-env` | Server secret prefixed with NEXT_PUBLIC_/VITE_ | critical | CWE-200, CWE-798, A04:2025, A02:2025 | 2/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: VITE_JWT_SECRET also caught |
| `sec-secret-env-file-committed` | Real secret committed inside .env file | critical | CWE-798, CWE-312, A04:2025, A02:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Placeholder value in .env ignored |
| `sec-secret-sensitive-logging` | Sensitive token/password/auth header logged | high | CWE-532, A09:2025, A04:2025, ASVS-5.0-V16.4 | 3/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Logging password variable in console.log |
| `sec-secret-url-query-token` | Sensitive token/password passed in URL query string | medium | CWE-598, A04:2025, A07:2025, ASVS-5.0-V12.2 | 2/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Non-sensitive page query parameter |

### 2. Injection (31/31 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-sqli-js-template` | SQLi via JS/TS template literal | critical | CWE-89, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Safe Prisma tagged template skipped |
| `sec-sqli-js-concat` | SQLi via JS/TS string concatenation | critical | CWE-89, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Pure string literal concat ignored |
| `sec-sqli-prisma-raw-unsafe` | Prisma $queryRawUnsafe / $executeRawUnsafe | high | CWE-89, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: $executeRawUnsafe with template literal |
| `sec-sqli-python-format` | Python SQLi via f-string / format / % | critical | CWE-89, A05:2025, ASVS-5.0-V1.2 | 2/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Python % formatting SQL caught |
| `sec-sqli-java-concat` | Java JDBC/JPA SQLi via concatenation | critical | CWE-89, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: String.format SQL caught |
| `sec-sqli-kotlin-concat` | Kotlin SQLi via $var template interpolation | critical | CWE-89, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: execSQL with ${expr} interpolation |
| `sec-sqli-dotnet-raw` | .NET EF Core FromSqlRaw / SqlCommand SQLi | critical | CWE-89, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: SqlCommand concat caught |
| `sec-sqli-php-concat` | PHP SQLi via unbound $variable | critical | CWE-89, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Laravel DB::select concat caught |
| `sec-sqli-go-fmt` | Go database/sql SQLi via fmt.Sprintf | critical | CWE-89, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: String concat in ExecContext |
| `sec-sqli-ruby-interp` | Ruby ActiveRecord SQLi via #{} interpolation | critical | CWE-89, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Placeholder array safe |
| `sec-sqli-rust-format` | Rust SQLi via format! macro | critical | CWE-89, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Non-SQL format! string ignored |
| `sec-sqli-order-by-dynamic` | Dynamic ORDER BY clause from request input | high | CWE-89, A05:2025, ASVS-5.0-V1.2 | 2/1/2 | PASS | PASS | PASS | **PASS** | Edge hit verified: Rails .order(params[:sort]) caught; Edge hit verified: Rails .group(params[:col]) caught |
| `sec-nosqli-mongo-where` | MongoDB NoSQL injection ($where / raw req.body) | critical | CWE-943, A05:2025, API8:2023 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: $where operator also caught |
| `sec-cmdi-js-exec` | Node.js OS command injection (exec / shell: true) | critical | CWE-78, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: spawn with shell: true caught |
| `sec-cmdi-python-shell` | Python OS command injection (shell=True / os.system) | critical | CWE-78, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: os.system with dynamic var caught |
| `sec-cmdi-php-exec` | PHP OS command injection | critical | CWE-78, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: system($cmd) caught |
| `sec-cmdi-go-java-ruby` | OS command injection in Go / Java / Ruby | critical | CWE-78, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Java Runtime.exec concat caught |
| `sec-injection-dotnet-process-shell` | .NET Process.Start shell command injection | critical | CWE-78, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: UseShellExecute = true flagged |
| `sec-codei-js-eval` | JS/TS dynamic code evaluation (eval / new Function / vm) | critical | CWE-94, CWE-95, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: vm.runInNewContext caught |
| `sec-injection-js-settimeout-string` | String-evaluated setTimeout / setInterval | high | CWE-95, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: setInterval with string concat caught |
| `sec-codei-python-eval` | Python eval / exec code injection | critical | CWE-94, CWE-95, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: PyTorch model.eval() ignored |
| `sec-injection-php-eval-preg` | PHP eval / assert / create_function / preg_replace /e | critical | CWE-94, CWE-95, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: preg_replace /e modifier caught |
| `sec-injection-ruby-eval-send` | Ruby eval / unsafe send / constantize | critical | CWE-94, CWE-470, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: public_send(params[:action]) caught |
| `sec-ssti-template` | Server-Side Template Injection (SSTI) | critical | CWE-1336, CWE-94, A05:2025, ASVS-5.0-V1.2 | 2/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: EJS render with req.body caught |
| `sec-proto-pollution` | Prototype pollution via unvalidated deep merge | high | CWE-1321, A05:2025, A08:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: defaultsDeep with req.query caught |
| `sec-injection-ldap` | LDAP filter injection | high | CWE-90, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Python LDAP format filter caught |
| `sec-injection-xpath` | XPath injection | high | CWE-643, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: C# SelectNodes concat caught |
| `sec-injection-header-crlf` | HTTP response header / CRLF injection | high | CWE-113, CWE-93, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: PHP header() with $_GET caught |
| `sec-injection-spring-spel-jndi` | Java Spring SpEL / JNDI injection | critical | CWE-917, CWE-74, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Dynamic InitialContext.lookup caught |
| `sec-injection-log-forging` | Log injection / CRLF log forging | medium | CWE-117, A09:2025, ASVS-5.0-V16.4 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Python f-string logging with request.args caught |
| `sec-injection-smtp-header` | Email / SMTP header injection | medium | CWE-93, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: PHP mail() with $_POST caught |

### 3. XSS and browser security (15/15 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-xss-react-dangerous-html` | React unsanitized dangerouslySetInnerHTML | high | CWE-79, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Sanitized with DOMPurify skipped |
| `sec-xss-dom-sink` | DOM XSS via innerHTML / outerHTML / document.write | high | CWE-79, A05:2025, ASVS-5.0-V1.2 | 2/2/2 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Empty innerHTML clear ignored; Edge hit verified: document.write(html) caught |
| `sec-xss-angular-bypass` | Angular DomSanitizer.bypassSecurityTrust* | high | CWE-79, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: DOMPurify wrapped bypassSecurityTrustHtml skipped |
| `sec-xss-vue-vhtml` | Vue unsanitized v-html directive | high | CWE-79, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Sanitized v-html skipped |
| `sec-xss-template-raw` | Unescaped template output (Blade/Rails/Jinja/EJS) | high | CWE-79, A05:2025, ASVS-5.0-V1.2 | 3/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Laravel Blade {!! $bio !!} caught |
| `sec-xss-go-text-template-html` | Go text/template in HTTP handler or template.HTML escaping bypass | high | CWE-79, A05:2025, ASVS-5.0-V1.2 | 2/2/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Static literal template.HTML ignored |
| `sec-xss-dotnet-html-raw` | .NET Razor @Html.Raw / MarkupString XSS | high | CWE-79, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: HtmlSanitizer-guarded Html.Raw skipped |
| `sec-xss-django-mark-safe` | Django mark_safe / format_html(f'...') XSS | high | CWE-79, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: bleach.clean wrapped mark_safe skipped |
| `sec-xss-postmessage-origin` | postMessage listener without event.origin check | high | CWE-345, CWE-346, A01:2025, ASVS-5.0-V3.5 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Click listener unaffected |
| `sec-xss-postmessage-wildcard-target` | postMessage sending sensitive token to '*' origin | high | CWE-345, CWE-200, A04:2025, ASVS-5.0-V3.5 | 1/2/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Non-sensitive resize message to '*' ignored |
| `sec-open-redirect` | Unvalidated open redirect | medium | CWE-601, A01:2025, ASVS-5.0-V2.2 | 3/2/2 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Guarded with isSafeRedirect skipped; Edge hit verified: Protocol-relative // prefix still caught |
| `sec-xss-javascript-protocol-url` | javascript: URI scheme in href/src/window.open | high | CWE-79, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: window.open javascript: caught |
| `sec-xss-csp-unsafe` | Weak CSP allowing unsafe-inline + unsafe-eval or * | medium | CWE-693, CWE-79, A02:2025, ASVS-5.0-V3.4 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: script-src * wildcard caught |
| `sec-xss-clickjacking-frame` | Clickjacking protection disabled | medium | CWE-1021, A02:2025, ASVS-5.0-V3.4 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: X-Frame-Options ALLOWALL caught |
| `sec-xss-target-blank-noopener` | External target='_blank' missing rel='noopener noreferrer' | low | CWE-1022, A02:2025, ASVS-5.0-V3.5 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Internal relative path ignored |

### 4. Authentication (13/13 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-jwt-verify-bypass` | JWT signature verification bypassed / alg: none | critical | CWE-347, CWE-287, A07:2025, API2:2023 | 2/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: algorithms: ['none'] caught even in UI file |
| `sec-auth-jwt-missing-algorithms` | jwt.verify missing explicit algorithms allow-list | high | CWE-327, CWE-347, A07:2025, ASVS-5.0-V9.1 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: algorithms option on next line skipped |
| `sec-cookie-insecure-flags` | Auth/session cookie missing HttpOnly / Secure / SameSite | medium | CWE-614, CWE-1004, CWE-1275, A07:2025 | 2/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: sameSite: 'none' without secure caught |
| `sec-csrf-disabled` | Framework CSRF protection explicitly disabled | high | CWE-352, A01:2025, ASVS-5.0-V3.5 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Spring csrf().disable() caught |
| `sec-auth-spoofable-identity-header` | Identity/role trusted from spoofable HTTP header | critical | CWE-290, CWE-287, A01:2025, A07:2025 | 2/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Next headers.get('x-tenant-id') caught |
| `sec-auth-timing-or-loose-secret-compare` | Non-constant-time secret compare / PHP loose equality | medium | CWE-208, CWE-697, A07:2025, A04:2025 | 2/2/2 | PASS | PASS | PASS | **PASS** | Edge hit verified: PHP loose $token == compare caught; Mitigation/FP guard verified: Empty string presence check ignored |
| `sec-auth-browser-token-storage` | Auth token/JWT persisted in localStorage/sessionStorage | medium | CWE-922, CWE-522, A07:2025, ASVS-5.0-V3.3 | 2/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: sessionStorage jwt caught |
| `sec-auth-oauth-missing-state` | OAuth authorize URL missing state/PKCE parameter | high | CWE-352, CWE-287, A07:2025, ASVS-5.0-V10.1 | 2/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: state added on following line skipped |
| `sec-auth-oauth-implicit-flow` | Deprecated OAuth 2.0 Implicit Grant (response_type=token) | high | CWE-522, CWE-287, A07:2025, ASVS-5.0-V10.1 | 2/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Config object responseType: 'token' caught |
| `sec-auth-plaintext-password-compare` | Plaintext password comparison | critical | CWE-256, CWE-916, A07:2025, A04:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: account.password == password caught |
| `sec-auth-password-reset-weak-token` | Predictable password reset / OTP token | high | CWE-640, CWE-330, A07:2025, ASVS-5.0-V6.4 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Python uuid.uuid1() reset token caught |
| `sec-auth-session-fixation` | Session ID adopted from request query/body or fixation disabled | high | CWE-384, A07:2025, ASVS-5.0-V7.2 | 3/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Express req.sessionID override caught |
| `sec-auth-saml-signature-disabled` | SAML signature validation disabled | critical | CWE-347, CWE-287, A07:2025, ASVS-5.0-V10 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: skipSignatureValidation: true caught |

### 5. Authorization and tenant isolation (7/7 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-authz-permit-all-sensitive` | Sensitive admin/actuator endpoint marked permitAll / AllowAnonymous | critical | CWE-862, CWE-306, A01:2025, API5:2023 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: .NET [AllowAnonymous] on DeleteUser caught |
| `sec-authz-idor-unscoped-delete-update` | IDOR/BOLA unscoped delete/update by req.params.id | high | CWE-639, CWE-863, A01:2025, API1:2023 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Explicit checkOwnership guard nearby skipped |
| `sec-authz-client-role-override` | Privilege escalation via req.body.role / isAdmin | critical | CWE-269, CWE-915, A01:2025, API3:2023 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Admin-guarded role update skipped |
| `sec-authz-django-allowany-sensitive` | DRF AllowAny on sensitive Admin/Billing/User ViewSet | high | CWE-862, A01:2025, API5:2023 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Public HealthCheckView with AllowAny ignored |
| `sec-authz-nextjs-middleware-bypass` | Next.js x-middleware-subrequest bypass handling | critical | CWE-287, CWE-862, A01:2025, A07:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Explicitly stripping x-middleware-subrequest skipped |
| `sec-authz-rails-skip-auth` | Rails skip_before_action :authenticate_user! without only: | high | CWE-862, A01:2025, API5:2023 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: except: still flagged (not allow-listed) |
| `sec-authz-spring-security-permit-any` | Spring Security anyRequest().permitAll() | critical | CWE-862, CWE-276, A01:2025, A02:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Kotlin Spring DSL anyRequest().permitAll() caught |

### 6. API security (10/10 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-cors-wildcard-credentials` | Wildcard/reflected CORS origin with credentials=true | high | CWE-942, A01:2025, A02:2025, API8:2023 | 2/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Public wildcard CORS without credentials skipped |
| `sec-mass-assignment` | Mass assignment via unfiltered request payload | high | CWE-915, A01:2025, API3:2023, ASVS-5.0-V2.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Rails params.permit! caught |
| `sec-api-graphql-introspection` | Unconditional GraphQL introspection / playground | medium | CWE-200, API8:2023, API9:2023 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Python graphiql=True caught |
| `sec-api-graphql-no-depth-limit` | ApolloServer without query depth/complexity limits | medium | CWE-770, CWE-400, API4:2023, ASVS-5.0-V4 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: EnvelopArmor guard skipped |
| `sec-redos-dynamic-regex` | ReDoS via user-controlled RegExp construction | high | CWE-1333, CWE-400, API4:2023, A05:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Python re.compile(request.args['q']) caught |
| `sec-info-stack-or-debug-exposure` | Raw stack trace in HTTP response or unconditional DEBUG=True | medium | CWE-209, CWE-489, A02:2025, A10:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: IsDevelopment()-guarded UseDeveloperExceptionPage skipped |
| `sec-api-unbounded-body-limit` | Excessively large HTTP request body limit | medium | CWE-770, CWE-400, API4:2023, A02:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Nginx client_max_body_size 0 caught |
| `sec-api-sensitive-object-exposure` | Password hash / MFA secret serialized in API JSON response | high | CWE-200, CWE-213, API3:2023, A04:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: NextResponse.json exposing totpSecret caught |
| `sec-api-webhook-missing-sig-verify` | Webhook parses body without HMAC signature verification | high | CWE-345, A08:2025, API8:2023 | 1/1/2 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Non-webhook file unaffected; Mitigation/FP guard verified: Webhook with verifyGitLabToken guard skipped |
| `sec-api-jwt-query-param-accepted` | JWT / Bearer token accepted via URL query parameter | medium | CWE-598, API2:2023, A07:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: jwt.verify(req.query.token, key) caught |

### 7. SSRF and filesystem security (10/10 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-ssrf-outbound-request` | Outbound HTTP SSRF from request parameter | high | CWE-918, A01:2025, API7:2023, ASVS-5.0-V1.3 | 3/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Guarded by validateOutboundUrl skipped |
| `sec-ssrf-metadata-endpoint` | Direct plaintext call to cloud metadata service (169.254.169.254) | high | CWE-918, A01:2025, API7:2023 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Metadata IP inside SSRF blocklist skipped |
| `sec-ssrf-headless-browser-url` | Headless browser page.goto / page.setContent / wkhtmltopdf SSRF | high | CWE-918, CWE-200, A01:2025, API7:2023 | 3/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Guarded by isSafeUrl skipped |
| `sec-path-traversal` | Path traversal via unvalidated request filename | high | CWE-22, A01:2025, ASVS-5.0-V5.3 | 3/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Guarded by path.basename skipped |
| `sec-file-zip-slip` | Zip Slip unsafe archive extraction | high | CWE-22, A01:2025, A08:2025 | 1/1/2 | PASS | PASS | PASS | **PASS** | Edge hit verified: adm-zip extractAllTo() caught; Mitigation/FP guard verified: Non-archive spec.extract(data) ignored |
| `sec-file-php-lfi-rfi` | PHP Local / Remote File Inclusion | critical | CWE-98, CWE-22, A01:2025, A05:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: require_once $_POST['tpl'] caught |
| `sec-file-unsafe-temp-file` | Insecure temporary file creation (mktemp / File.createTempFile / fixed /tmp) | medium | CWE-377, CWE-379, A01:2025, ASVS-5.0-V5 | 3/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: C mktemp() caught |
| `sec-file-world-writable-chmod` | World-writable file permissions (chmod 777 / 0o777) | medium | CWE-732, A01:2025, A02:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Shell chmod -R 777 caught |
| `sec-file-upload-original-filename` | File upload persisted under untrusted client originalname | high | CWE-434, CWE-22, A01:2025, ASVS-5.0-V5.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: PHP move_uploaded_file with $_FILES['f']['name'] caught |
| `sec-file-express-static-root` | express.static serving project root / __dirname | high | CWE-538, CWE-552, A02:2025, A01:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: express.static(process.cwd()) caught |

### 8. Deserialization and XML security (9/9 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-deser-python-pickle-yaml` | Python unsafe pickle / yaml.load deserialization | critical | CWE-502, A08:2025, ASVS-5.0-V1.5 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: yaml.load with SafeLoader allowed |
| `sec-deser-php-java-dotnet-ruby` | Unsafe native deserialization (PHP/Java/.NET/Ruby) | critical | CWE-502, A08:2025, ASVS-5.0-V1.5 | 3/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: .NET TypeNameHandling.All caught |
| `sec-deser-js-unsafe-lib` | Unsafe JS deserialization (node-serialize / DEFAULT_FULL_SCHEMA) | critical | CWE-502, A08:2025, ASVS-5.0-V1.5 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: js-yaml DEFAULT_FULL_SCHEMA caught |
| `sec-deser-java-snakeyaml-xstream` | Java SnakeYAML / XStream / Kryo unsafe deserialization | critical | CWE-502, A08:2025, ASVS-5.0-V1.5 | 2/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: new XStream() without allowTypes caught |
| `sec-deser-python-torch-joblib` | Unsafe ML model deserialization (torch.load / joblib.load) | high | CWE-502, A08:2025, A03:2025, LLM03:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: numpy.load allow_pickle=True caught |
| `sec-xxe-xml-parser` | XML External Entity (XXE) injection | high | CWE-611, A05:2025, A02:2025, ASVS-5.0-V1.5 | 3/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Unconfigured Java DocumentBuilderFactory caught |
| `sec-xml-python-stdlib-parser` | Python stdlib xml.etree/minidom vulnerable to XXE/XML bomb | medium | CWE-611, CWE-776, A05:2025, A02:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: from xml.dom.minidom import parseString caught |
| `sec-xml-xslt-untrusted` | Unsafe XSLT transformation (script extensions / unsecured TransformerFactory) | high | CWE-611, CWE-91, A05:2025, ASVS-5.0-V1.5 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: .NET XsltSettings EnableScript = true caught |
| `sec-deser-dotnet-json-typename` | .NET SimpleTypeResolver / AssemblyNameHandling / DataContractResolver RCE | critical | CWE-502, A08:2025, ASVS-5.0-V1.5 | 2/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Commented SimpleTypeResolver ignored |

### 9. Business logic and concurrency (6/6 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-biz-client-trusted-price` | Client-supplied price/amount passed to payment charge | high | CWE-602, CWE-840, A06:2025, API6:2023 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: charges.create with req.body.price caught |
| `sec-biz-fail-open-auth-catch` | Fail-open catch/except block in auth/verification | high | CWE-636, CWE-755, A10:2025, A01:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Non-auth catch block ignored |
| `sec-biz-non-atomic-balance-check` | TOCTOU race condition in balance/credit deduction | high | CWE-362, CWE-367, A06:2025, API6:2023 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Read-only balance check without deduction ignored |
| `sec-biz-prototype-unsafe-object-assign` | Unvalidated Object.assign(entity, req.body) | high | CWE-915, CWE-1321, A06:2025, API3:2023 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Cloning into empty object skipped |
| `sec-biz-unsafe-integer-money` | Unchecked negative/NaN financial amount from req.body | medium | CWE-20, CWE-840, A06:2025, API6:2023 | 2/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: parseFloat(req.body.refundAmount) without guard caught |
| `sec-biz-empty-catch-security` | Swallowed empty catch/except after security/payment call | medium | CWE-390, CWE-755, A10:2025, A09:2025 | 2/2/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Empty catch on unrelated UI focus call ignored |

### 10. Cryptography and TLS (12/12 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-tls-node-disabled` | Node.js TLS certificate verification disabled | critical | CWE-295, A04:2025, ASVS-5.0-V12.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Localhost exception line skipped |
| `sec-tls-python-disabled` | Python TLS verification disabled (verify=False) | critical | CWE-295, A04:2025, ASVS-5.0-V12.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: ssl._create_unverified_context caught |
| `sec-tls-go-disabled` | Go TLS InsecureSkipVerify: true | critical | CWE-295, A04:2025, ASVS-5.0-V12.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Go *_test.go skipped |
| `sec-tls-dotnet-php-disabled` | .NET / PHP / Java / Ruby / Rust TLS verification disabled | critical | CWE-295, A04:2025, ASVS-5.0-V12.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: PHP CURLOPT_SSL_VERIFYPEER => false caught |
| `sec-tls-weak-protocol-version` | Deprecated SSLv3 / TLS 1.0 / TLS 1.1 allowed | high | CWE-327, CWE-757, A04:2025, ASVS-5.0-V12.1 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Go tls.VersionTLS10 caught |
| `sec-crypto-weak-hash` | Weak MD5/SHA1 hash in password/auth context | high | CWE-328, CWE-916, A04:2025, ASVS-5.0-V11.4 | 3/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Non-security MD5 ETag checksum skipped |
| `sec-crypto-weak-cipher` | Broken or ECB symmetric cipher (DES/3DES/RC4/AES-ECB) | high | CWE-327, A04:2025, ASVS-5.0-V11.3 | 3/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Java AES/ECB/PKCS5Padding caught |
| `sec-crypto-insecure-random` | Non-CSPRNG Math.random / random.* in security context | high | CWE-338, CWE-330, A04:2025, ASVS-5.0-V11.5 | 3/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Math.random for UI animation jitter skipped |
| `sec-crypto-hardcoded-iv` | Hardcoded / static IV, nonce, or salt | high | CWE-329, CWE-1204, A04:2025, ASVS-5.0-V11.3 | 4/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Zero-filled Buffer.alloc(16, 0) IV caught |
| `sec-crypto-weak-rsa-keysize` | Weak RSA key size (< 2048 bits) | high | CWE-326, A04:2025, ASVS-5.0-V11.3 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Python key_size=1024 caught |
| `sec-crypto-low-kdf-iterations` | Insufficient KDF work factor (low PBKDF2/bcrypt cost) | medium | CWE-916, A04:2025, A07:2025, ASVS-5.0-V11.4 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: bcrypt cost 4 caught |
| `sec-tls-cleartext-http-auth-endpoint` | Cleartext http:// used for auth/payment API endpoint | high | CWE-319, A04:2025, ASVS-5.0-V12.1 | 2/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Localhost http:// auth ignored |

### 11. Dependencies and software supply chain (14/14 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-supply-chain-npm-script` | Remote download-and-execute in package.json lifecycle script | critical | CWE-494, CWE-829, A03:2025, CICD-SEC-3 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: preinstall wget \| bash caught |
| `sec-supply-chain-sri-missing-cdn` | Third-party CDN script missing Subresource Integrity (integrity) | medium | CWE-353, CWE-829, A08:2025, A03:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Local script tag unaffected |
| `sec-supply-chain-pip-insecure-index` | pip --trusted-host or cleartext http:// index URL | high | CWE-494, CWE-319, A03:2025, A08:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: http:// --extra-index-url caught |
| `sec-supply-chain-curl-pipe-shell` | Remote script piped directly into shell (curl \| sh) | high | CWE-494, CWE-829, A03:2025, A08:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Shell script wget \| sudo sh caught |
| `dep-npm-missing-lockfile` | package.json without accompanying lockfile | medium | CWE-829, CWE-1357, A03:2025, CICD-SEC-3 | 1/1/1 | PASS | PASS | PASS | **PASS** | Guard verified: pnpm-lock.yaml satisfies lockfile check |
| `dep-unpinned-wildcard` | Wildcard * or latest dependency in package.json | medium | CWE-1104, A03:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: devDependencies latest caught |
| `dep-insecure-http-url` | Plaintext http:// package URL in package.json | high | CWE-494, CWE-319, A03:2025, A04:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: optionalDependencies http:// caught |
| `dep-pip-insecure-index` | requirements.txt / pyproject.toml http:// index or --trusted-host | high | CWE-494, CWE-319, A03:2025, A04:2025 | 2/2/1 | PASS | PASS | PASS | **PASS** | Guard verified: Commented http index ignored |
| `dep-pip-unpinned-package` | Unpinned package in requirements.txt / wildcard in pyproject.toml | medium | CWE-1104, CWE-829, A03:2025 | 2/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Extras without version pin caught |
| `dep-npmrc-insecure-tls` | .npmrc strict-ssl=false or http:// registry | critical | CWE-295, CWE-494, A03:2025, A04:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: registry=http:// caught |
| `dep-composer-insecure` | PHP composer.json secure-http: false or wildcard/dev-master | high | CWE-494, CWE-319, A03:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: dev-master dependency caught |
| `dep-gemfile-insecure-source` | Ruby Gemfile plaintext http:// source | high | CWE-494, CWE-319, A03:2025, A04:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Guard verified: Commented http source ignored |
| `dep-maven-http-repo` | Maven pom.xml plaintext http:// repository URL | high | CWE-494, CWE-319, A03:2025, A04:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Guard verified: Non-repository XML namespace http URL ignored |
| `dep-cargo-unpinned-wildcard` | Rust Cargo.toml wildcard * or http:// git dependency | medium | CWE-1104, A03:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: http:// git dependency caught |

### 12. Cloud, infrastructure, containers, and CI/CD (17/17 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-cicd-gha-script-injection` | GitHub Actions script injection via github.event.* | critical | CWE-78, CWE-94, A05:2025, A03:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: github.head_ref in run script caught |
| `sec-cicd-gha-permissions-or-prt` | GitHub Actions permissions: write-all or pull_request_target | high | CWE-250, CWE-269, A01:2025, A03:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: pull_request_target trigger flagged |
| `sec-cicd-unpinned-third-party-action` | Unpinned third-party GitHub Action ref | medium | CWE-829, CWE-494, A03:2025, A08:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Official actions/checkout@v4 allowed |
| `sec-cicd-gitlab-unsafe-script` | CI pipeline printing secrets or dumping env | high | CWE-532, CWE-200, A09:2025, CICD-SEC-6 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Bare - printenv in workflow caught |
| `sec-docker-insecure-config` | Insecure Dockerfile (USER root / :latest / secret in ENV) | high | CWE-250, CWE-798, A02:2025, A03:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: USER root caught |
| `sec-docker-compose-privileged` | Docker Compose privileged / docker.sock / host network | critical | CWE-250, A02:2025, A01:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: network_mode: host caught |
| `sec-k8s-privileged-pod` | Kubernetes privileged / hostNetwork / runAsUser: 0 pod | critical | CWE-250, A02:2025, A01:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: runAsUser: 0 caught |
| `sec-k8s-dangerous-capabilities` | Kubernetes container adding dangerous Linux capability (SYS_ADMIN/NET_ADMIN/NET_RAW/ALL) | critical | CWE-250, A02:2025, A01:2025 | 3/1/2 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Dropping SYS_ADMIN under drop: skipped; Edge hit verified: NET_RAW under add: caught |
| `sec-k8s-rbac-wildcard-clusterrole` | Kubernetes RBAC wildcard verbs/resources in Role/ClusterRole | high | CWE-269, CWE-732, A01:2025, A02:2025 | 1/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Role resources: ["*"] caught |
| `sec-k8s-hostpath-sensitive-mount` | Kubernetes hostPath mounting sensitive host root/etc | critical | CWE-250, CWE-732, A01:2025, A02:2025 | 1/2/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Ingress path: / without hostPath ignored |
| `sec-k8s-automount-sa-token` | Kubernetes workload enables automountServiceAccountToken: true | medium | CWE-250, CWE-284, A01:2025, A02:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Commented automountServiceAccountToken ignored |
| `sec-iac-cloud-overpermissive` | IaC wildcard IAM / public bucket / 0.0.0.0/0 DB/SSH ingress | high | CWE-732, CWE-284, A01:2025, A02:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: 0.0.0.0/0 on port 22 SSH caught |
| `sec-iac-unencrypted-storage` | IaC cloud storage/DB encryption explicitly disabled | high | CWE-311, A04:2025, A02:2025 | 2/2/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: EBS encrypted = false caught |
| `sec-iac-public-database-exposure` | Managed cloud database configured publicly accessible | high | CWE-284, CWE-732, A01:2025, A02:2025 | 2/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Azure publicNetworkAccess: 'Disabled' ignored |
| `sec-iac-s3-public-access-block-disabled` | AWS S3 public access block disabled | high | CWE-732, CWE-284, A01:2025, A02:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: restrict_public_buckets = false caught |
| `sec-iac-imdsv1-allowed` | AWS EC2 IMDSv1 allowed (http_tokens = optional) | high | CWE-918, CWE-287, A02:2025, A01:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: CloudFormation HttpTokens: optional caught |
| `sec-iac-nginx-server-tokens-or-autoindex` | Nginx autoindex on or server_tokens on | medium | CWE-548, CWE-200, A02:2025 | 2/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Commented autoindex on ignored |

### 13. Database security (7/7 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-db-rls-disabled-or-public-grant` | Database RLS disabled or GRANT ALL TO PUBLIC / SUPERUSER | critical | CWE-732, CWE-284, A01:2025, A02:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: GRANT ALL PRIVILEGES TO PUBLIC caught |
| `sec-db-sql-dynamic-exec` | SQL injection in PL/pgSQL EXECUTE or T-SQL EXEC | critical | CWE-89, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: T-SQL EXEC concat caught |
| `sec-db-security-definer-search-path` | PostgreSQL SECURITY DEFINER missing SET search_path | high | CWE-426, CWE-269, A01:2025, A02:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: SECURITY INVOKER ignored |
| `sec-db-sslmode-disable` | Database TLS explicitly disabled (sslmode=disable) | high | CWE-319, CWE-295, A04:2025, A02:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Localhost sslmode=disable skipped |
| `sec-db-rls-permissive-always-true` | Permissive RLS write policy USING (true) / WITH CHECK (true) | high | CWE-863, CWE-284, A01:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Read-only public catalog FOR SELECT USING (true) skipped |
| `sec-db-mysql-local-infile` | MySQL allowLoadLocalInfile / local_infile enabled | high | CWE-200, CWE-73, A02:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: my.cnf local_infile=1 caught |
| `sec-db-redis-no-auth-public-bind` | Redis protected-mode no or unauthenticated bind 0.0.0.0 | critical | CWE-306, CWE-284, A02:2025, A07:2025 | 2/2/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Commented protected-mode no ignored |

### 14. Mobile security (9/9 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-mobile-ios-ats-bypass` | iOS Info.plist NSAllowsArbitraryLoads = true | high | CWE-319, M5:2024, MASVS-NETWORK-1, A04:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Unrelated plist key ignored |
| `sec-mobile-android-webview-unsafe` | Android WebView SSL bypass / universal file access / JS bridge | high | CWE-749, CWE-295, M8:2024, MASVS-PLATFORM-2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: allowUniversalAccessFromFileURLs = true caught |
| `sec-mobile-plaintext-secret-storage` | Sensitive token saved in plaintext mobile storage | high | CWE-312, CWE-922, M9:2024, MASVS-STORAGE-1 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: UserDefaults.standard.set password caught |
| `sec-mobile-android-mutable-pending-intent` | Android PendingIntent FLAG_MUTABLE or missing FLAG_IMMUTABLE | high | CWE-927, M8:2024, MASVS-PLATFORM-1 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: PendingIntent.getBroadcast missing FLAG_IMMUTABLE caught |
| `sec-mobile-android-manifest-debug-backup` | AndroidManifest android:debuggable='true' / allowBackup='true' | high | CWE-489, CWE-530, M8:2024, MASVS-RESILIENCE-2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: android:allowBackup="true" caught |
| `sec-mobile-android-exported-component` | Exported Android non-launcher activity/service/receiver/provider missing android:permission | high | CWE-926, M8:2024, MASVS-PLATFORM-1 | 2/2/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Unexported receiver safe |
| `sec-mobile-ios-weak-keychain-accessibility` | iOS Keychain kSecAttrAccessibleAlways* | high | CWE-522, CWE-312, M9:2024, MASVS-STORAGE-1 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: kSecAttrAccessibleAlwaysThisDeviceOnly caught |
| `dart-tls-bypass` | Flutter/Dart badCertificateCallback => true TLS bypass | critical | CWE-295, A04:2025, MASVS-NETWORK-1 | 1/1/1 | PASS | PASS | PASS | **PASS** | Exemption verified: Dart unit test file exempt |
| `android-cleartext-traffic` | AndroidManifest android:usesCleartextTraffic='true' | critical | CWE-319, A04:2025, MASVS-NETWORK-1 | 1/1/1 | PASS | PASS | PASS | **PASS** | Exemption verified: Debug variant AndroidManifest exempt |

### 15. AI/LLM security (6/6 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-llm-unsafe-output-execution` | LLM output passed directly to eval/exec/shell/HTML sink | critical | CWE-94, CWE-78, CWE-79, LLM05:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: innerHTML = aiResponse caught |
| `sec-llm-system-prompt-injection` | User input interpolated directly into LLM system prompt | high | CWE-1427, CWE-74, LLM01:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Python systemPrompt f-string caught |
| `sec-llm-sql-output-execution` | LLM-generated SQL executed directly against DB | critical | CWE-89, LLM05:2025, LLM06:2025, A05:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: cursor.execute(generatedSql) caught |
| `sec-llm-excessive-agency-unrestricted-tool` | LLM agent granted unrestricted Shell/Python REPL tool | critical | CWE-250, CWE-78, LLM06:2025, A05:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: ShellTool() caught |
| `sec-llm-system-prompt-secret-leak` | Secret / API key / DB URL embedded in LLM prompt | high | CWE-200, CWE-522, LLM02:2025, LLM07:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: Python os.environ API_KEY in prompt caught |
| `sec-llm-rag-unscoped-vector-query` | RAG vector search missing tenant/ACL filter | high | CWE-863, CWE-200, LLM02:2025, LLM08:2025 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: TS similaritySearch without filter caught |

### 16. Memory safety and system security (8/8 PASS)

| Rule ID | Vulnerability | Severity | CWE / OWASP | Cases (P/N/E) | Positive | Negative | Edge Cases | Result | Notes |
| --- | --- | --- | --- | :---: | --- | --- | --- | --- | --- |
| `sec-mem-c-unbounded-string-copy` | C/C++ unbounded buffer copy (gets/strcpy/strcat/sprintf) | critical | CWE-120, CWE-787 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: gets(buf) caught |
| `sec-mem-c-format-string` | C/C++ non-literal format string (printf(var)) | critical | CWE-134 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: syslog(LOG_INFO, msg) caught |
| `sec-mem-c-scanf-unbounded` | C/C++ unbounded %s in scanf/sscanf/fscanf | high | CWE-120, CWE-787 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: scanf("%s", name) caught |
| `sec-mem-c-command-system-popen` | C/C++ OS command injection via system() / popen() | critical | CWE-78, A05:2025, ASVS-5.0-V1.2 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: popen(user_cmd, 'r') caught |
| `sec-mem-c-integer-overflow-alloc` | C/C++ unchecked integer overflow in malloc(n * sizeof(...)) | high | CWE-190, CWE-787 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: SIZE_MAX guard before malloc skipped |
| `sec-mem-c-use-after-free-free-not-nulled` | C/C++ Use-After-Free / Double-Free after free(ptr) | critical | CWE-416 | 1/2/2 | PASS | PASS | PASS | **PASS** | Edge hit verified: Double free(buf) caught; Mitigation/FP guard verified: Multi-line error block closing before use ignored |
| `sec-mem-rust-unsafe-raw-ptr` | Rust unsafe transmute / from_raw_parts without // SAFETY: | high | CWE-119, CWE-787 | 1/1/1 | PASS | PASS | PASS | **PASS** | Mitigation/FP guard verified: Documented // SAFETY: invariant skipped |
| `sec-mem-go-unsafe-pointer` | Go unsafe.Pointer(uintptr(...)) / reflect.SliceHeader | medium | CWE-119, CWE-787 | 1/1/1 | PASS | PASS | PASS | **PASS** | Edge hit verified: unsafe.Pointer(uintptr(addr)) caught |

## Update 2026-12-14 — frozen catalog re-verified

- Baseline manifest written to `SECURITY_RULES_BASELINE.json`: SHA-256 of the nine catalog/engine
  files plus the ordered list of 177 rule ids.
- `node scripts/verify-rule-baseline.ts` reports: `Rule baseline OK: 177 frozen rules, 9 files unchanged.`
- No rule definition was edited, renamed, deleted, re-scoped or re-severity-assigned.
- Five new rules were added in `src/lib/reviewer-core/additional-security-rules/` with distinct ids and
  are reachable only through the explicit composite catalog.
- Full suite: 473 tests pass, 0 fail (baseline before this work: 440 pass).

## Update 2026-12-14 — full validation

- `npm test`: 479 tests, 479 pass, 0 fail (baseline before this work: 440).
- `npx tsc --noEmit`: clean.
- `npm run build`: succeeds.
- `npx eslint` on the new code: 0 errors, 8 warnings (unused-export notices). Pre-existing repository files still report 10 errors (for example `src/app`); they are not caused by this work and were not touched.
- `node scripts/verify-rule-baseline.ts`: 177 modular + 13 legacy + 10 manifest = 200 checks; 5 engine files and 144 instruction packs unchanged.
- Test-count reconciliation: 440 -> 479 = **+39**. New tests: security-tools 17, additional rules 13, hybrid AI guard 3, AI analysis 6 (= 39). No existing expectation was changed to inflate the count.
