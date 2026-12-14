---
description: "Kotlin backend & Android security rules: SQLi, Ktor/Spring authz, deserialization, secrets, WebView, and IPC safety."
applyTo: "**/*.{kt,kts}"
---

# Kotlin Security Review Rules

Apply on Kotlin backend (Spring Boot, Ktor, Exposed) and Android Kotlin source files.

1. **Injection & Raw SQL (`CWE-89`, `CWE-78`, `CWE-917`)**:
   - Never interpolate Kotlin `$var` / `${expr}` inside SQL strings passed to `rawQuery`, `execSQL`, `executeQuery`, `createNativeQuery`, or Exposed `exec`. Use Room `@Query` `:param` bindings, `PreparedStatement`, or Exposed DSL.
   - Never evaluate untrusted strings as Spring SpEL with `StandardEvaluationContext` or pass dynamic strings into `Runtime.getRuntime().exec()` / `ProcessBuilder("sh", "-c", ...)`.
2. **Authentication & Authorization (`CWE-862`, `CWE-639`, OWASP A01/A07:2025)**:
   - Never mark `/admin`, `/actuator`, or internal endpoints `permitAll()` or configure `.anyRequest().permitAll()` in Spring Security.
   - Enforce object-level ownership/tenant checks (`tenantId`, `userId`) inside service/repository methods (prevent IDOR/BOLA).
3. **Deserialization & XXE (`CWE-502`, `CWE-611`)**:
   - Avoid Java `ObjectInputStream`, `new Yaml()` without `SafeConstructor`, or Jackson `enableDefaultTyping()`. Prefer `kotlinx.serialization` with closed polymorphic hierarchies.
   - Disable DTDs (`disallow-doctype-decl`) on `DocumentBuilderFactory` / `SAXParserFactory`.
4. **Android IPC, WebView & Storage (`MASVS-PLATFORM`, `MASVS-STORAGE`)**:
   - Use `PendingIntent.FLAG_IMMUTABLE` on `PendingIntent` creation (`CWE-927`).
   - Never call `handler.proceed()` in `onReceivedSslError` or enable `allowUniversalAccessFromFileURLs = true` (`CWE-295`, `CWE-749`).
   - Never store tokens/secrets in plaintext `SharedPreferences`; use Android Keystore / `EncryptedSharedPreferences`.
5. **Cryptography & Logging (`CWE-327`, `CWE-532`)**:
   - Use `SecureRandom`, `AES/GCM/NoPadding`, Argon2/bcrypt for passwords, and redact credentials from `Log.*` / SLF4J calls.
