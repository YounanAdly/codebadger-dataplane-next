---
description: "Use when a .NET/C# change touches security-relevant code: ASP.NET Core auth, EF Core SQL, deserialization, XML, crypto, file paths, or redirects."
applyTo: "**/*.cs,**/*.razor"
---

# .NET & ASP.NET Core Security

## Scope
Applies to ASP.NET Core Web APIs, MVC/Razor apps, minimal APIs, EF Core data access, and .NET background services.

## Hard rules
1. **Authorization & Object Ownership (CWE-862/639)**: require `[Authorize]` / `RequireAuthorization()` on protected endpoints; never trust `[AllowAnonymous]` on sensitive actions; verify resource/tenant ownership (`IAuthorizationService` or `Where(x => x.Id == id && x.TenantId == tenantId)`).
2. **SQL & Command Injection (CWE-89/78)**: never use `FromSqlRaw($"...")` / `ExecuteSqlRaw($"...")` or string-concatenated `SqlCommand`; use `FromSqlInterpolated`, `FromSql`, or `SqlParameter`. Never pass untrusted input into `Process.Start` with `UseShellExecute = true` or shell `-c`/`/c`.
3. **Deserialization & XXE (CWE-502/611)**: never use `BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, or Newtonsoft `TypeNameHandling.All/Auto`; configure `XmlReaderSettings` with `DtdProcessing = DtdProcessing.Prohibit` and `XmlResolver = null`.
4. **TLS, Crypto & Secrets (CWE-295/327/798)**: never return `true` unconditionally in `ServerCertificateCustomValidationCallback` or use `DangerousAcceptAnyServerCertificateValidator`; use `RandomNumberGenerator` (not `System.Random`), AES-GCM, and Key Vault / User Secrets.

## Review rules
- **Overposting / Mass Assignment (CWE-915)**: bind dedicated request DTOs rather than EF entity classes directly.
- **XSS, CSRF & Open Redirect (CWE-79/352/601)**: avoid `@Html.Raw()` / `MarkupString` on untrusted data; keep `[ValidateAntiForgeryToken]` on cookie-auth forms; use `LocalRedirect()` instead of `Redirect(userUrl)`.
- **Path Traversal & SSRF (CWE-22/918)**: canonicalize with `Path.GetFullPath()` and verify `StartsWith(baseDir)` before file I/O; validate outbound `IHttpClientFactory` URLs against allow-lists and private/metadata IP ranges.
- **CORS & Errors**: reject `AllowAnyOrigin().AllowCredentials()`; use `ProblemDetails` without exposing `Exception.StackTrace` in production.
