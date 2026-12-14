---
description: "Use when a Node.js/TypeScript backend change touches security-relevant code: auth, queries, files, outbound HTTP, crypto, parsing, or AI/LLM SDKs."
applyTo: "**/*.js,**/*.ts,**/*.mjs,**/*.cjs"
---

# Node.js Security

## Scope
Applies to Node.js backend code (Express, Fastify, NestJS, Hono, Koa, standalone services). Complements `api-server.instructions.md` and `rules/common/security.md`.

## Hard rules
1. **NoSQL & SQL injection (CWE-89/943)**: reject `$where`, unvalidated `req.body`/`req.query` objects passed directly into MongoDB/Mongoose queries, and template-literal or `+` concatenated SQL (`pg`, `mysql2`, `knex.raw`, `prisma.$queryRawUnsafe`).
2. **Command & Code execution (CWE-78/94)**: never pass external input to `exec`/`execSync`, `spawn(..., { shell: true })`, `eval`, `new Function`, or `vm.runIn*Context` (`vm` is not a sandbox). Use `execFile`/`spawn` with `shell: false` and explicit argument arrays.
3. **Path traversal & SSRF (CWE-22/918)**: canonicalize and assert base-directory containment (`path.resolve` + `realpathSync` + `startsWith(base + path.sep)`) on file reads/writes/uploads; validate outbound `fetch`/`axios`/`got` URLs against a host allow-list and block private/metadata IP ranges (`169.254.169.254`, `127.0.0.0/8`, `10.0.0.0/8`, `::1`).
4. **JWT, Crypto & TLS (CWE-295/321/327/338/347)**: always call `jwt.verify()` with pinned `algorithms` (never `none` and never hardcoded string secrets); never set `NODE_TLS_REJECT_UNAUTHORIZED=0` or `rejectUnauthorized: false`; use `crypto.randomBytes`/`randomUUID` (never `Math.random()`) and `crypto.timingSafeEqual` for HMAC/secret comparisons.

## Review rules
- **Object & Function Authorization (API1/API5:2023)**: verify ownership/tenant scope (`where: { id, userId, tenantId }`) on every read/update/delete, not just presence of a logged-in user; check admin/role middleware on privileged routes.
- **Prototype Pollution (CWE-1321)**: guard recursive merge/clone/path-set (`_.merge`, `obj[k1][k2] = v`) against `__proto__`, `constructor`, and `prototype`; validate payloads with Zod/Joi stripping unknown keys.
- **ReDoS & Resource Exhaustion (CWE-1333/770)**: never construct `new RegExp(userInput)` without escaping; guard nested quantifiers, set Express/Fastify body limits, timeouts, and rate limits on auth/OTP/reset endpoints.
- **HTTP & Cookies**: enforce `httpOnly: true`, `secure: true`, `sameSite` on auth cookies; reject `origin: true`/`*` paired with `credentials: true`; verify webhook HMAC signatures on raw request bytes with timestamp replay checks.
- **AI / LLM Integrations (LLM01/LLM05/LLM06:2025)**: never interpolate untrusted input into `system` instructions, never pass model output into `eval`/SQL/shell/HTML sinks, and enforce caller authorization inside every AI tool handler.
