---
description: "Angular security rules: DomSanitizer XSS protection, template injection, CSRF/XSRF, cookie auth, SSR isolation, and CSP."
applyTo: "src/app/**/*.ts,src/app/**/*.html"
---

# Angular Security Review Rules

Apply on Angular components, templates, services, guards, interceptors, and SSR entrypoints.

1. **XSS & `DomSanitizer` Discipline (`CWE-79`, OWASP A05:2025)**:
   - Never pass untrusted data to `bypassSecurityTrustHtml`, `bypassSecurityTrustScript`, `bypassSecurityTrustStyle`, `bypassSecurityTrustUrl`, or `bypassSecurityTrustResourceUrl` without first sanitizing via `DOMPurify.sanitize()` or validating the URL protocol (`https:` / `mailto:` only).
   - Avoid direct DOM manipulation (`elementRef.nativeElement.innerHTML = ...`, `document.write`) — use Angular template interpolation and `Renderer2`.
2. **Template & URL Injection (`CWE-79`, `CWE-601`)**:
   - Never dynamically compile user-controlled strings as Angular templates.
   - Validate `returnUrl` / redirect query parameters in route guards and login components to permit only relative in-app paths (`startsWith('/') && !startsWith('//')`).
3. **Authentication, Tokens & CSRF (`CWE-352`, `CWE-922`, OWASP A07:2025)**:
   - Prefer `HttpOnly; Secure; SameSite=Lax` cookies over storing bearer tokens in `localStorage`/`sessionStorage`.
   - Keep Angular's `withXsrfConfiguration()` enabled on `provideHttpClient()` and never forward auth cookies/tokens to untrusted third-party origins in HTTP interceptors.
4. **Route Guards & Authorization (`CWE-862`, OWASP A01:2025)**:
   - Client-side `CanActivate` / `CanMatch` guards are UX controls only — never rely on them as the sole authorization boundary; every backend API endpoint must independently enforce authentication and object/tenant ownership.
5. **Angular SSR & Secrets (`CWE-200`, `CWE-798`)**:
   - Never expose server-only secrets in `environment.ts` or serialized `TransferState` payloads, and never share mutable per-user state in module-level singletons during SSR (cross-request leakage).
