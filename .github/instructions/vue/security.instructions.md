---
description: "Use when a Vue/Nuxt change touches rendering of untrusted content, runtime config secrets, Nitro API routes, redirects, or client storage."
applyTo: "**/*.vue,**/*.ts,**/*.js"
---

# Vue & Nuxt Security

## Scope
Applies to Vue 3 SFCs, composables, Pinia stores, and Nuxt client/server/Nitro code.

## Hard rules
1. **XSS & Template Injection (CWE-79)**: never bind untrusted/API HTML to `v-html` without `DOMPurify.sanitize()`; never compile user-supplied strings as Vue templates (`template:` option / runtime compiler); never bind user input to `href`/`src` without rejecting `javascript:` and `data:` schemes.
2. **Nuxt Runtime Config & Client Secret Leakage (CWE-200/798)**: never place API secrets, DB URLs, or private tokens under `runtimeConfig.public` or `NUXT_PUBLIC_*` — anything in `public` ships to every browser.
3. **Nuxt / Nitro Server Route Auth (CWE-862/639)**: every mutating `server/api/**` handler must verify session/token authentication, role authorization, and object/tenant ownership server-side — client route middleware (`definePageMeta`) is UX only.
4. **Client Token Storage & postMessage (CWE-922/346)**: avoid storing access/refresh tokens in `localStorage`/`sessionStorage` where HttpOnly cookies are available; verify `event.origin` in `window.addEventListener('message', ...)` handlers.

## Review rules
- **Open Redirects (CWE-601)**: validate `navigateTo(route.query.next)` / `sendRedirect()` targets to allow only relative internal paths (reject external origins and `//evil.com`).
- **SSR Cross-Request State Pollution**: never store per-user auth/session data in module-level singletons on the Nuxt server — use `useState()` or request-scoped `event.context`.
- **External Links**: use `rel="noopener noreferrer"` on `target="_blank"` links to untrusted destinations.
