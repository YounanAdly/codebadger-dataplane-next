# Common Security Rules

These rules apply to every pull request and full-repository security assessment regardless of platform. They take priority over any repository-specific guidance and align with OWASP Top 10:2025, OWASP ASVS 5.0.0, OWASP API Security Top 10:2023, OWASP LLM Top 10:2025, and the 2025 CWE Top 25.

## 1. Authentication, Authorization & Access Control (A01:2025, A07:2025, API1/API2/API5:2023)
- **Deny by default**: every new or modified route, API endpoint, GraphQL resolver, Server Action, WebSocket handler, and background job triggered by user input must enforce authentication and authorization before accessing or mutating state.
- **Object-Level Authorization (BOLA / IDOR — CWE-639)**: whenever a record is fetched, modified, or deleted by ID (`params.id`, `body.orderId`), verify ownership or tenant membership (`where: { id, tenantId, ownerId }`) — never rely on authentication alone.
- **Function-Level Authorization (BFLA — CWE-862/863)**: admin, billing, role-management, export, and destructive actions must check explicit role/permission claims server-side; client-side UI hiding is never authorization.
- **Multi-Tenant Isolation**: all database queries, cache keys, storage paths, queues, and AI/RAG retrieval filters in multi-tenant systems must be scoped to the authenticated tenant derived from a verified session/token — never from a spoofable request header or body field.
- **Mass Assignment / BOPLA (API3:2023, CWE-915)**: bind only explicitly allow-listed DTO fields on writes and return only explicitly projected safe fields on reads (never leak password hashes, secrets, tokens, or internal flags).
- **JWT, OAuth, SAML & Sessions (CWE-287/347/384/613)**: verify JWT signatures with pinned asymmetric or high-entropy keys and explicit algorithm allow-lists (never `alg: none` or unverified `decode`); validate `exp`, `iss`, `aud`; enforce OAuth `state`, PKCE (`S256`), and exact `redirect_uri` (ban Implicit Flow); require signed SAML assertions and defend against XML Signature Wrapping; regenerate session IDs on login/privilege change; enforce single-use expiry and revocation on password resets, refresh tokens, and MFA flows.
- **Security Regression Check**: flag any diff that removes, comments out, reorders, or weakens existing auth middleware, guards, permission checks, rate limiters, or CSRF/CORS protections.

## 2. Injection & Input Handling (A05:2025, CWE-78/79/89/90/94/113/611/643/943/1321/1336)
- **SQL / NoSQL / ORM Injection**: use parameterized queries, bound placeholders, or safe tagged templates exclusively — never string concatenation, template literals, or format strings for queries, including `ORDER BY` / dynamic identifiers (use strict allow-lists). Guard MongoDB queries against operator injection (`$ne`, `$gt`, `$where`).
- **Command, Code, LDAP, XPath & Expression Injection**: never pass external input into shells (`exec`, `execSync`, `shell=True`, `os.system`, `sh -c`), `eval`, `new Function`, dynamic reflection/deserialization, LDAP/XPath filters without escaping, or JNDI/SpEL/EL expression evaluation.
- **Template Injection (SSTI) & XXE**: never compile untrusted strings as templates (`render_template_string`, `Template(input)`); disable XML DTDs, external entities, and XSLT script extensions (`defusedxml`, `disallow-doctype-decl`, `DtdProcessing.Prohibit`).
- **XSS, CSP & Clickjacking**: preserve framework auto-escaping; flag `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `bypassSecurityTrust*`, `@Html.Raw`, `mark_safe`, `template.HTML`, `{!! !!}`, `.html_safe`, `| safe`, and `javascript:` URLs unless visibly sanitized with an allow-list sanitizer (e.g., DOMPurify). Verify `event.origin` in `postMessage` handlers (never `postMessage(secret, '*')`), enforce `frame-ancestors` / strict CSP without `unsafe-eval`, and block unvalidated Open Redirects (CWE-601).
- **HTTP Smuggling, Cache Poisoning, WebSockets/gRPC & Prototype Pollution**: reject CR/LF in HTTP headers/SMTP/logs, avoid trusting unkeyed proxy headers (`X-Forwarded-Host`, `X-Original-URL`) in cacheable URLs/redirects, enforce Origin/auth checks on WebSocket upgrades and gRPC interceptors, and guard recursive object merges against `__proto__`/`constructor`/`prototype`.

## 3. Server-Side Request Forgery, Files & Deserialization (A01/A08:2025, API7:2023, CWE-22/434/502/918)
- **SSRF (CWE-918)**: validate outbound URLs influenced by external input — restrict scheme (`https:`), enforce hostname allow-lists, block loopback/RFC1918/link-local/cloud metadata IPs (`169.254.169.254`, `127.0.0.0/8`, `10.0.0.0/8`, `::1`), and prevent redirect bypasses.
- **Path Traversal & File Uploads (CWE-22/434)**: canonicalize and verify file paths remain strictly inside the allowed base directory; validate archive entries against Zip Slip; validate upload MIME/magic bytes, enforce size limits, generate random server filenames, and store outside executable web roots.
- **Deserialization (CWE-502)**: never deserialize untrusted data with `pickle`, `yaml.load` (use `safe_load`), PHP `unserialize`, Java `ObjectInputStream`, .NET `BinaryFormatter`/`TypeNameHandling`, or Ruby `Marshal.load`.

## 4. Business Logic, Concurrency & Exceptional Conditions (A06/A10:2025, API4/API6:2023, CWE-362/367/770/840)
- **Financial & Workflow Integrity**: recompute prices, taxes, discounts, totals, and entitlements server-side — never trust client-supplied prices, quantities (reject negative/zero/overflow values), roles, or workflow step flags; enforce valid state transitions and approval gates server-side.
- **Race Conditions, TOCTOU & Replay (CWE-362/367)**: protect balance transfers, coupon redemptions, refunds, inventory reservations, and single-use tokens with atomic database constraints, row locks (`SELECT ... FOR UPDATE`), optimistic concurrency, and idempotency keys.
- **Fail-Closed Error Handling (A10:2025)**: exceptions during auth, signature checks, rate limiting, or policy evaluation must deny access — never swallow errors into an allow/fallback path. Never leak stack traces, SQL errors, or internal paths in responses.
- **Resource Consumption (API4:2023, CWE-770/1333)**: enforce pagination/query caps, body/upload size limits, outbound HTTP timeouts, rate limits on auth/OTP/reset/expensive routes, and ReDoS-safe regex handling.

## 5. Secrets, Cryptography & Sensitive Data (A04:2025, CWE-295/312/327/328/338/532/798)
- **Zero Hardcoded Secrets**: no API keys, private keys, JWT secrets, passwords, webhook secrets, or DB URIs in source, committed config, client bundles (`NEXT_PUBLIC_*`/`VITE_*`), or mobile binaries.
- **Modern Cryptography**: use Argon2id/scrypt/bcrypt for passwords; AES-256-GCM or ChaCha20-Poly1305 with unique random nonces/IVs (never ECB/DES/RC4 or static IVs); SHA-256+ / HMAC-SHA256 with constant-time comparison (`timingSafeEqual`/`compare_digest`/`hash_equals`); CSPRNG (`crypto.randomBytes`, `secrets`, `crypto/rand`) for tokens/OTPs/IDs — never `Math.random()`.
- **TLS & Data Protection**: enforce TLS with certificate verification everywhere; never log or put tokens, credentials, session IDs, or PII in URLs, error responses, analytics, or plaintext client storage.

## 6. Supply Chain, Configuration & AI/LLM Security (A02/A03:2025, LLM01-10:2025)
- **Security Misconfiguration**: no wildcard CORS with credentials, no disabled CSRF on cookie-auth routes, no `httpOnly: false` on auth cookies, no production debug/actuator exposure, and no disabled security linters/scanners without justification.
- **Supply Chain**: flag unpinned/suspicious dependencies, dependency confusion (`--extra-index-url` on internal names), typosquatting, remote-executing install hooks (`curl | sh`), missing CDN Subresource Integrity (`integrity`), unverified webhook payloads (require HMAC signature + replay window), and insecure CI/CD or IaC changes.
- **Memory Safety & Native Code (CWE-119/120/134/190/416/787)**: flag unbounded C string/buffer functions (`gets`, `strcpy`, `sprintf`, unbounded `scanf`), non-literal format strings, unchecked allocation multiplications, use-after-free/double-free, and undocumented Rust/Go `unsafe` pointer casts.
- **AI & LLM Applications**: separate untrusted user/RAG data from trusted `system` prompts (LLM01/LLM07); validate and constrain all LLM outputs before passing to code/SQL/HTML/command sinks (LLM05); enforce least-privilege authorization, tenant filtering, and human confirmation for privileged tool/agent actions (LLM06/LLM08); enforce token/rate limits (LLM10).

## 7. Cross-File Analysis & Evidence Standard
- Trace untrusted input across routes, middleware, controllers, services, DTOs, and repositories using the diff and related changed-file context.
- Report concrete findings backed by exact code evidence, CWE and OWASP references, clear root cause, and specific framework-idiomatic remediation. Keep confidence separate from severity; do not invent speculative vulnerabilities unsupported by the code.
