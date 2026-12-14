---
description: "Use when a Java change touches security-relevant code: Spring Security, SQL/JPA, XML parsing, deserialization, SpEL/JNDI, files, or crypto."
applyTo: "**/*.java,**/*.yml,**/*.properties"
---

# Java & Spring Security

## Scope
Applies to Java services, Spring Boot / Spring Security applications, Jakarta EE, and Spring configuration files.

## Hard rules
1. **Injection — SQL, Command, SpEL, JNDI & LDAP (CWE-89/78/90/917/74)**: use `PreparedStatement` or JPA named parameters (never `+` or `String.format` in SQL/JPQL); never pass dynamic input to `Runtime.exec`, SpEL `parseExpression` with `StandardEvaluationContext`, `InitialContext.lookup()`, or unescaped LDAP filters.
2. **Deserialization & XXE (CWE-502/611)**: never deserialize untrusted streams with `ObjectInputStream` without `ObjectInputFilter` or Jackson `enableDefaultTyping()`; configure `DocumentBuilderFactory`/`SAXParserFactory`/`XMLInputFactory` with `disallow-doctype-decl=true` and disable external entities.
3. **Spring Security & Access Control (CWE-862/639/352)**: enforce `@PreAuthorize` / `SecurityFilterChain` with object/tenant ownership checks; never blindly call `csrf().disable()` on cookie-based apps; never expose Spring Actuator (`management.endpoints.web.exposure.include: "*"`) publicly.
4. **Cryptography, TLS & Zip Slip (CWE-22/295/327/328)**: no custom `X509TrustManager` accepting all certificates; no MD5/SHA-1 for passwords (use `BCryptPasswordEncoder`/`Argon2PasswordEncoder`); no `AES/ECB` or static `IvParameterSpec`; validate canonical paths (`getCanonicalPath().startsWith(...)`) on file reads and `ZipInputStream` extraction.

## Review rules
- **Mass Assignment / Data Binding (CWE-915)**: use explicit DTO classes instead of binding JPA `@Entity` directly in `@RequestBody`, or configure `@InitBinder` `setAllowedFields`.
- **SSRF & Open Redirect (CWE-918/601)**: validate URLs passed to `RestTemplate`/`WebClient`/`HttpClient` against allow-lists and private IP ranges; validate redirect URLs.
- **Sensitive Data & Logging**: never log JWTs, passwords, or PII via SLF4J; never commit credentials in `application*.yml`/`.properties`; return generic errors via `@ControllerAdvice`.
