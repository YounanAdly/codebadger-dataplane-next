---
description: "Use when a Next.js change touches authentication, Server Actions, Route Handlers, Middleware/Proxy, RSC serialization, env vars, or redirects."
applyTo: "**/*.ts,**/*.tsx,**/*.js,**/*.jsx,**/*.mjs"
---

# Next.js Security

## Scope
Applies to Next.js App Router and Pages Router applications (Route Handlers, Server Actions, Middleware/Proxy, Server & Client Components, `next.config.*`).

## Hard rules
1. **Server Actions & Route Handlers enforce auth inside every handler (CWE-862/639)**: page-level redirects or middleware alone are NOT sufficient defense-in-depth (defense against middleware bypasses such as `x-middleware-subrequest`). Every Server Action (`"use server"`) and Route Handler must authenticate, authorize role + object/tenant ownership, and validate input schema before mutating or returning private data.
2. **Zero server secret leakage to clients (CWE-200/798)**: never give secrets/DB URLs/service keys a `NEXT_PUBLIC_` prefix; never pass raw ORM models containing secrets, password hashes, tokens, or other tenants' fields from Server Components to Client Components (use explicit DTO/select projections).
3. **XSS & Open Redirects (CWE-79/601)**: never pass unsanitized HTML to `dangerouslySetInnerHTML`; validate `redirect()` / `NextResponse.redirect()` targets derived from query params (`callbackUrl`, `next`, `returnTo`) to allow only relative single-slash internal paths (reject `//evil.com`, `https://...`, `javascript:`).
4. **SSRF & Image/Proxy boundaries (CWE-918)**: avoid wildcard `images.remotePatterns` (`hostname: '**'`) when serving sensitive internal networks; validate URLs fetched in Route Handlers/Server Actions against private/metadata IP ranges.

## Review rules
- **Cache poisoning & cross-user data leakage**: never cache authenticated or tenant-specific responses (`force-cache`, `revalidate`, `"use cache"`) without per-user/tenant isolation or dynamic rendering; set `Cache-Control: no-store` on sensitive API responses.
- **Server Action closure safety**: avoid capturing sensitive server-side secrets in bound Server Action arguments (arguments are serialized/encrypted and exposed in form payloads).
- **Security headers**: review `next.config.*` and middleware for CSP, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `X-Frame-Options` / `frame-ancestors`, and `Strict-Transport-Security`.
- **Client vs Server trust boundary**: mark server-only secret modules with `import "server-only"` where the project uses it; never trust client-submitted `userId`, `role`, `tenantId`, or `price`.
