// src/lib/reviewer-core/security-rules/auth-api-server.ts
/**
 * Deterministic security checks for:
 *   Domain 4 — Authentication (13 rules)
 *   Domain 5 — Authorization and tenant isolation (7 rules)
 *   Domain 6 — API security (10 rules)
 *   Domain 7 — SSRF and filesystem security (10 rules)
 *   Domain 8 — Deserialization and XML security (9 rules)
 *   Domain 9 — Business logic and concurrency (6 rules)
 */

import {
  CODE_AND_CONFIG_FILES,
  DOTNET_FILES,
  JS_TS_FILES,
  JS_TS_SERVER_FILES,
  PHP_FILES,
  PY_FILES,
  RUBY_FILES,
  defineSecurityRules,
  hasPathContainmentGuard,
  hasSsrfGuard,
  windowLines,
  windowText,
} from "./types.ts";

const CLIENT_UI_DISPLAY_PATH = /(?:^|\/)(?:ui|components|views|pages|client)\/|\.(?:tsx|jsx|vue|svelte)$/i;
const SERVER_AUTH_PATH = /(?:^|\/)(?:api|server|backend|routes?|controllers?|middleware|auth|guards?)\//i;

export const AUTH_RULES = defineSecurityRules([
  {
    id: "sec-auth-dotnet-jwt-validation-disabled",
    name: "ASP.NET Core JWT Validation Flags Disabled (`TokenValidationParameters`)",
    domain: "auth",
    cwe: ["CWE-347", "CWE-287"],
    owasp: ["A07:2025", "API2:2023", "ASVS-5.0-V9.1"],
    capec: ["CAPEC-115"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["csharp", "dotnet"],
    filePattern: DOTNET_FILES,
    skipTests: true,
    ruleRef: "CWE-347 · OWASP A07:2025 · ASP.NET Core JWT Bearer validation",
    description: "A `TokenValidationParameters` setting disables signature, issuer, audience, or lifetime validation (`ValidateIssuerSigningKey = false`, `ValidateLifetime = false`, `RequireSignedTokens = false`). Attackers can forge or replay tokens.",
    remediation: "Keep `ValidateIssuerSigningKey`, `ValidateIssuer`, `ValidateAudience`, and `ValidateLifetime` enabled, set `RequireSignedTokens = true`, and configure explicit `ValidIssuer` / `ValidAudience` values and an approved signing algorithm allow-list.",
    falsePositiveNotes: "Triggers only on explicit boolean `false` assignments to JWT validation flags; does not flag validation helper classes that do not disable a flag.",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:ValidateIssuerSigningKey|ValidateIssuer|ValidateAudience|ValidateLifetime|RequireSignedTokens|ValidateTokenReplay)\s*=\s*false\b/i
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-auth-dotnet-readjwttoken-unvalidated",
    name: "JWT Parsed with `ReadJwtToken` / `ReadJsonWebToken` Without Signature Validation (.NET)",
    domain: "auth",
    cwe: ["CWE-347", "CWE-287"],
    owasp: ["A07:2025", "API2:2023", "ASVS-5.0-V9.1"],
    capec: ["CAPEC-115"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["csharp", "dotnet"],
    filePattern: DOTNET_FILES,
    skipTests: true,
    ruleRef: "CWE-347 · OWASP A07:2025 · Microsoft.IdentityModel token validation guidance",
    description: "`JwtSecurityTokenHandler.ReadJwtToken()` / `JsonWebTokenHandler.ReadJsonWebToken()` parses JWT claims without validating the signature. Using claims or `ClaimsPrincipal` from these calls as an authorization identity allows forged tokens.",
    remediation: "Validate incoming tokens with `ValidateToken(token, TokenValidationParameters, out validatedToken)` (or ASP.NET Core `[Authorize]` with JwtBearer authentication) and derive identity only from the validated principal.",
    falsePositiveNotes: "Flags explicit `ReadJwtToken` / `ReadJsonWebToken` calls; safe code that only inspects the header for diagnostics should be reviewed and kept off the authorization path.",
    match: ({ content }) => {
      const m = content.match(/\b(?:ReadJwtToken|ReadJsonWebToken)\s*\(/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-auth-dotnet-jwt-https-metadata-disabled",
    name: "ASP.NET Core JWT Bearer HTTPS Metadata Requirement Disabled",
    domain: "auth",
    cwe: ["CWE-319", "CWE-287"],
    owasp: ["A07:2025", "API2:2023", "ASVS-5.0-V9.1"],
    capec: ["CAPEC-217"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["csharp", "dotnet"],
    filePattern: DOTNET_FILES,
    skipTests: true,
    ruleRef: "CWE-319 · OWASP A02:2025/A07:2025 · ASP.NET Core JwtBearerOptions.RequireHttpsMetadata",
    description: "Setting `JwtBearerOptions.RequireHttpsMetadata = false` permits bearer tokens and OIDC metadata retrieval over plaintext HTTP, enabling token interception or metadata tampering on the network.",
    remediation: "Keep `RequireHttpsMetadata = true` (the default) and use HTTPS for authority/metadata endpoints. If local HTTP testing is required, restrict it to a development configuration that is excluded from production.",
    falsePositiveNotes: "Triggers only on an explicit `RequireHttpsMetadata = false` assignment. Review whether the code path is development-only before suppressing; production JWT bearer configuration should keep the requirement enabled.",
    match: ({ content }) => {
      const m = content.match(/\bRequireHttpsMetadata\s*=\s*false\b/i);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-config-dotnet-debug-errors-exposed",
    name: "ASP.NET Debug Compilation or Detailed Errors Enabled in Configuration",
    domain: "api-security",
    cwe: ["CWE-489", "CWE-209"],
    owasp: ["A05:2025", "ASVS-5.0-V14.3.1"],
    capec: ["CAPEC-121"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["csharp", "dotnet", "xml"],
    filePattern: /\.(?:config|cs)$/i,
    skipTests: true,
    ruleRef: "CWE-489 · CWE-209 · OWASP A05:2025 · ASP.NET configuration guidance",
    description: "`<compilation debug=\"true\">` or `<customErrors mode=\"Off\">` in ASP.NET configuration exposes stack traces, source paths, and detailed runtime errors to remote users.",
    remediation: "Set `debug=\"false\"` and `customErrors mode=\"RemoteOnly\"` (or `On`) in deployed Web.config files. Use ASP.NET Core production error handling that returns generic responses and logs details server-side only.",
    falsePositiveNotes: "Flags explicit debug=true compilation or customErrors mode=Off in .config/.cs files; the XML comment edge is ignored. Verify the file is not a non-deployed sample before suppressing.",
    match: ({ content }) => {
      const debug = content.match(/<compilation\b[^>]*\bdebug\s*=\s*["']true["']/i);
      if (debug) return { hit: debug[0].slice(0, 120) };
      const errors = content.match(/<customErrors\b[^>]*\bmode\s*=\s*["']Off["']/i);
      return errors ? { hit: errors[0].slice(0, 120) } : null;
    },
  },
  {
    id: "sec-fileupload-dotnet-client-filename",
    name: "ASP.NET Uploaded File Name Used Directly in Server File Path",
    domain: "ssrf-filesystem",
    cwe: ["CWE-22", "CWE-434"],
    owasp: ["A01:2025", "API1:2023", "ASVS-5.0-V5.3"],
    capec: ["CAPEC-126", "CAPEC-650"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["csharp", "dotnet"],
    filePattern: DOTNET_FILES,
    skipTests: true,
    ruleRef: "CWE-22 · CWE-434 · OWASP A01:2025 · ASP.NET Core file upload guidance",
    description: "Using the client-controlled `IFormFile.FileName` (directly or through a variable) in `Path.Combine`/`File.Create`/file-write sinks allows `../` path traversal, overwriting arbitrary files, and writing dangerous file types outside the upload directory.",
    remediation: "Generate a server-side random file name (for example `Guid.NewGuid().ToString(\"N\")` or `Path.GetRandomFileName()`), validate the extension against an allow-list, store files outside the web root, and verify the resolved path remains inside the upload directory.",
    falsePositiveNotes: "Flags a file-path sink line that uses `.FileName` or a variable assigned from `.FileName`. Does not flag safe server-generated names or code that only records the original name as metadata without using it in a path.",
    detectionMethod: "deterministic-multiline",
    match: ({ content, nearbyLines }) => {
      const sink = /\b(?:Path\.Combine|Path\.GetFullPath|File\.(?:Create|OpenWrite|WriteAllBytes|WriteAllText|Copy|Move|Delete)|new\s+FileStream|new\s+StreamWriter|new\s+FileInfo)\s*\(/i;
      if (!sink.test(content)) return null;
      const direct = content.match(/\.FileName\b/i);
      if (direct) return { hit: content.trim().slice(0, 140) };
      const allText = nearbyLines.map((line) => line.content).join("\n");
      const assignment = allText.match(/\b(?:string|var)\s+(\w+)\s*=\s*[^;\n]*\.FileName\b/i);
      if (assignment && new RegExp(`\\b${assignment[1]}\\b`).test(content)) {
        return { hit: `${content.trim().slice(0, 110)} (from ${assignment[1]} = .FileName)` };
      }
      return null;
    },
  },
  {
    id: "sec-jwt-verify-bypass",
    name: "JWT Signature Verification Bypassed or `alg: none` Permitted",
    domain: "auth",
    cwe: ["CWE-347", "CWE-287"],
    owasp: ["A07:2025", "API2:2023", "ASVS-5.0-V9.1"],
    capec: ["CAPEC-115"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "java", "go", "php"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|go|php)$/i,
    skipTests: true,
    ruleRef: "CWE-347 · OWASP A07:2025 · ASVS 5.0 V9",
    description: "Decoding a JWT without verifying its signature (`jwt.decode()`, `verify_signature: False`, `algorithms: ['none']`) allows attackers to forge arbitrary user identities and admin claims.",
    remediation: "Always verify JWT signatures server-side using `jwt.verify()` / `jwt.decode(..., verify=True)` with an explicit asymmetric/HMAC algorithm allow-list (never `none`), plus `iss`, `aud`, and `exp` validation.",
    falsePositiveNotes: "Triggers on explicit signature-skipping options (`verify_signature: False`, `alg: none`) anywhere, and on bare `jwt.decode(...)` in server/auth code (skips pure client UI paths decoding tokens solely for display/expiry countdowns).",
    match: ({ content, filePath }) => {
      const explicitBypass = content.match(
        /(?:verify_signature["']?\s*:\s*False|verify\s*=\s*False|algorithms\s*[:=]\s*\[[^\]]*["']none["']|JWT\.decode\s*\([^)]*,\s*nil\s*,\s*false)/i
      );
      if (explicitBypass) return { hit: explicitBypass[0].slice(0, 100) };
      const decodeCall = content.match(/\bjwt\.decode\s*\([^)]*(?:token|auth|bearer|req\.|header)/i);
      if (!decodeCall) return null;
      if (CLIENT_UI_DISPLAY_PATH.test(filePath) && !SERVER_AUTH_PATH.test(filePath)) return null;
      return { hit: decodeCall[0].slice(0, 100) };
    },
  },
  {
    id: "sec-auth-jwt-missing-algorithms",
    name: "JWT Verification Missing Explicit Algorithm Allow-List",
    domain: "auth",
    cwe: ["CWE-327", "CWE-347"],
    owasp: ["A07:2025", "ASVS-5.0-V9.1"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_SERVER_FILES,
    skipTests: true,
    ruleRef: "CWE-347 · OWASP ASVS 5.0 V9.1 · JWT Security Best Practices (RFC 8725)",
    description: "Calling `jwt.verify(token, secretOrKey)` without an options object specifying `algorithms: ['RS256']` (or `['HS256']`) can expose applications to algorithm confusion attacks (e.g., RS256 public key abused as HS256 HMAC secret).",
    remediation: "Always pass `{ algorithms: ['RS256'], issuer: ..., audience: ... }` as the third argument to `jwt.verify()`.",
    falsePositiveNotes: "Skips `jwt.verify` calls that already pass a third options argument or specify `algorithms` nearby.",
    match: (ctx) => {
      if (!/\bjwt\.verify\s*\(\s*[^,)]+,\s*[^,)]+\s*\)/.test(ctx.content)) return null;
      if (/\balgorithms\b/.test(windowText(ctx, 1, 2))) return null;
      return { hit: "jwt.verify(token, key) without explicit algorithms allow-list" };
    },
  },
  {
    id: "sec-cookie-insecure-flags",
    name: "Session/Auth Cookie Missing `HttpOnly`, `Secure`, or `SameSite` Protection",
    domain: "auth",
    cwe: ["CWE-614", "CWE-1004", "CWE-1275"],
    owasp: ["A07:2025", "ASVS-5.0-V3.3"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "java", "php", "ruby", "csharp"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|php|rb|cs|ya?ml)$/i,
    skipTests: true,
    ruleRef: "CWE-614 · CWE-1004 · OWASP ASVS 5.0 V3.3",
    description: "Explicitly setting `httpOnly: false`, `secure: false`, or `sameSite: 'none'` without `secure: true` exposes session cookies to theft via XSS, MITM, or CSRF.",
    remediation: "Set `httpOnly: true`, `secure: true` (in production), and `sameSite: 'lax'` or `'strict'` on all authentication and session cookies.",
    falsePositiveNotes: "Triggers only on explicit insecure cookie boolean assignments or `SameSite=None` without `Secure`.",
    match: (ctx) => {
      const m = ctx.content.match(/\b(?:httpOnly|httponly|HttpOnly|SESSION_COOKIE_HTTPONLY|SESSION_COOKIE_SECURE)\s*[:=]\s*(?:false|False)\b/);
      if (m) return { hit: m[0] };
      if (/\b(?:sameSite|SameSite)\s*[:=]\s*["']?none["']?/i.test(ctx.content)) {
        const nearby = windowText(ctx, 2, 3);
        if (!/\bsecure\s*[:=]\s*(?:true|True)\b|;\s*Secure\b/i.test(nearby)) {
          return { hit: "SameSite=None without Secure flag" };
        }
      }
      return null;
    },
  },
  {
    id: "sec-csrf-disabled",
    name: "CSRF Protection Explicitly Disabled",
    domain: "auth",
    cwe: ["CWE-352"],
    owasp: ["A01:2025", "ASVS-5.0-V3.5"],
    capec: ["CAPEC-62"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["java", "python", "ruby", "csharp", "php", "javascript", "typescript"],
    filePattern: /\.(?:java|kt|py|rb|cs|php|[cm]?[jt]sx?)$/i,
    skipTests: true,
    ruleRef: "CWE-352 · CAPEC-62 · OWASP ASVS 5.0 V3.5",
    description: "Framework CSRF protection is explicitly disabled (`csrf().disable()`, `@csrf_exempt`, `skip_before_action :verify_authenticity_token`, `[IgnoreAntiforgeryToken]`, `WTF_CSRF_ENABLED = False`).",
    remediation: "Keep framework CSRF protection enabled on cookie-authenticated state-changing endpoints; only exempt stateless Bearer-token APIs or signed webhooks.",
    falsePositiveNotes: "May be intentional on stateless Bearer-only APIs; confirm no cookie session auth is accepted on the route.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\bcsrf\s*\(\s*\)\s*\.disable\s*\(\)|AbstractHttpConfigurer::disable|@csrf_exempt\b|skip_before_action\s+:verify_authenticity_token|\[IgnoreAntiforgeryToken\]|WTF_CSRF_ENABLED\s*=\s*False|protect_from_forgery\s+with:\s*:null_session)/
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-auth-spoofable-identity-header",
    name: "Authentication/Authorization Derived from Spoofable Request Header",
    domain: "auth",
    cwe: ["CWE-290", "CWE-287"],
    owasp: ["A01:2025", "A07:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "go", "java", "php"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|go|java|php)$/i,
    skipTests: true,
    ruleRef: "CWE-290 · OWASP A07:2025 · rules/common/security.md",
    description: "Trusting client-supplied headers (`x-user-id`, `x-user-role`, `x-is-admin`, `x-tenant-id`, `x-forwarded-user`) directly as identity or privilege claims lets any attacker spoof another user or admin.",
    remediation: "Derive user identity, tenant, and roles exclusively from a cryptographically verified session cookie, signed JWT, or mTLS identity.",
    falsePositiveNotes: "Only triggers when identity/privilege headers are read directly from request headers without proxy verification.",
    match: ({ content }) => {
      const m = content.match(
        /(?:headers(?:\.get)?\s*[\[(]\s*["']x-(?:user-id|user-role|is-admin|admin|tenant-id|org-id|authenticated-user|forwarded-user)["']\s*[\])]|req\.headers\[["']x-(?:user-id|user-role|is-admin|tenant-id)["']\]|request\.META\[["']HTTP_X_(?:USER_ID|USER_ROLE|IS_ADMIN|TENANT_ID)["']\])/i
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-auth-timing-or-loose-secret-compare",
    name: "Non-Constant-Time Secret / Signature / Token Comparison or PHP Loose Equality",
    domain: "auth",
    cwe: ["CWE-208", "CWE-697"],
    owasp: ["A07:2025", "A04:2025"],
    severity: "medium",
    confidence: "high",
    exploitability: "high_complexity",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "go", "php"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|go|php)$/i,
    skipTests: true,
    ruleRef: "CWE-208 · CWE-697 · OWASP ASVS 5.0 V2 / V6",
    description: "Comparing HMAC signatures, webhook signatures, API keys, or reset tokens with `===`/`==`/`!=` leaks timing side channels (and PHP loose `==` permits type-juggling auth bypasses like `\"0e123\" == \"0e456\"`).",
    remediation: "Use constant-time comparison: `crypto.timingSafeEqual` (Node.js), `hmac.compare_digest` (Python), `subtle.ConstantTimeCompare` (Go), or `hash_equals` (PHP).",
    falsePositiveNotes: "Targets explicit `===`/`==` comparisons involving secret/signature/token values (plus PHP `$password/$token ==`), excluding null/empty checks and non-secret metadata fields like `apiKeyName`, `tokenType`, `signatureHeader`, or `hmacAlgorithm`.",
    match: ({ content, filePath }) => {
      if (/\.php$/i.test(filePath)) {
        const phpLoose = content.match(/\$(?:password|passwd|token|secret|hash|signature|hmac|apiKey|otp)(?!Type|Name|Header|Algorithm|Algo|Length|Id|Prefix)\w*\s*(?:==|!=)\s*(?!=)/i);
        if (phpLoose) return { hit: `${phpLoose[0].trim()} (PHP loose comparison)` };
      }
      const m = content.match(
        /\b([A-Za-z0-9_.]*(?:signature|hmac|digest|webhook[_-]?secret|api[_-]?key|reset[_-]?token|csrf[_-]?token|expected[_-]?sig)[A-Za-z0-9_.]*)\s*(?:===|!==|==|!=)\s*(?!null\b|undefined\b|None\b|nil\b|true\b|false\b|""|''|0\b)([A-Za-z0-9_.$\[\]]+)/i
      );
      if (!m) return null;
      const lhs = m[1];
      if (/(?:Name|Header|Type|Algorithm|Algo|Length|Count|Mode|Format|Prefix|Suffix|Id|Status|Version)$/i.test(lhs)) {
        return null;
      }
      return { hit: m[0].slice(0, 90) };
    },
  },
  {
    id: "sec-auth-browser-token-storage",
    name: "Auth Token / JWT / Session Secret Stored in Browser `localStorage` or `sessionStorage`",
    domain: "auth",
    cwe: ["CWE-922", "CWE-522"],
    owasp: ["A07:2025", "ASVS-5.0-V3.3"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript", "react", "nextjs", "vue", "angular"],
    filePattern: JS_TS_FILES,
    skipTests: true,
    ruleRef: "CWE-922 · OWASP ASVS 5.0 V3.3 · .github/instructions/react/security.instructions.md",
    description: "Storing bearer tokens, JWTs, or session credentials in `localStorage`/`sessionStorage` makes them directly readable by any XSS payload or compromised third-party script.",
    remediation: "Store session credentials in server-set `HttpOnly; Secure; SameSite=Lax` cookies rather than Web Storage.",
    falsePositiveNotes: "Only triggers when `localStorage.setItem`/`sessionStorage.setItem` stores keys explicitly named `token`, `jwt`, `auth`, `session`, `access_token`, or `refresh_token`. Replaces legacy ID `sec-xss-client-token-storage` (aliased in `SECURITY_RULE_ID_ALIASES`).",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:localStorage|sessionStorage)\.setItem\s*\(\s*["'`](?:[^"'`]*(?:token|jwt|auth(?!or)|session|access_token|refresh_token|id_token)[^"'`]*)["'`]/i
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-auth-oauth-missing-state",
    name: "OAuth 2.0 Authorization Redirect Missing `state` CSRF / PKCE Protection",
    domain: "auth",
    cwe: ["CWE-352", "CWE-287"],
    owasp: ["A07:2025", "ASVS-5.0-V10.1"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript", "python", "go", "php", "ruby"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|go|php|rb)$/i,
    skipTests: true,
    ruleRef: "CWE-352 · RFC 9700 (OAuth 2.0 Security BCP) · OWASP ASVS 5.0 V10",
    description: "Constructing an OAuth `/authorize` URL with `response_type=code` or `response_type=token` without an unpredictable `state` parameter or PKCE `code_challenge` allows Login CSRF and authorization code interception.",
    remediation: "Generate a cryptographically random `state` bound to the user session and enforce PKCE (`code_challenge` with `S256` + `code_verifier`).",
    falsePositiveNotes: "Inspects 5 lines around the authorization URL for `state` or `code_challenge` before flagging.",
    match: (ctx) => {
      if (!/response_type\s*=\s*(?:code|token)\b/i.test(ctx.content)) return null;
      const nearby = windowText(ctx, 3, 5);
      if (/\b(?:state|code_challenge|pkce)\b/i.test(nearby)) return null;
      return { hit: "OAuth authorize URL with response_type missing state/PKCE" };
    },
  },
  {
    id: "sec-auth-oauth-implicit-flow",
    name: "Deprecated OAuth 2.0 Implicit Grant (`response_type=token`)",
    domain: "auth",
    cwe: ["CWE-522", "CWE-287"],
    owasp: ["A07:2025", "ASVS-5.0-V10.1"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "go", "java", "php", "ruby"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|go|java|php|rb)$/i,
    skipTests: true,
    ruleRef: "RFC 9700 · OWASP ASVS 5.0 V10.1 · OAuth 2.1",
    description: "OAuth 2.0 Implicit Flow (`response_type=token`) returns access tokens directly in browser URL fragments, risking token leakage via Referer/history/XSS and lacking sender constraints.",
    remediation: "Migrate to Authorization Code Flow with PKCE (`response_type=code` + `S256`).",
    falsePositiveNotes: "Triggers strictly on explicit `response_type=token` or `responseType: 'token'`.",
    match: ({ content }) => {
      const m = content.match(/(?:response_type\s*=\s*token\b|response_?type["']?\s*[:=]\s*["']token["'])/i);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-auth-plaintext-password-compare",
    name: "Plaintext Password Comparison or Unhashed Password Storage",
    domain: "auth",
    cwe: ["CWE-256", "CWE-916"],
    owasp: ["A07:2025", "A04:2025", "ASVS-5.0-V11.4"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "java", "php", "ruby", "go", "csharp"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|php|rb|go|cs)$/i,
    skipTests: true,
    ruleRef: "CWE-256 · CWE-916 · OWASP Password Storage Cheat Sheet",
    description: "Comparing a stored user password (`user.password`, `account.password`) directly against incoming request credentials (`req.body.password`, `password`) indicates plaintext password storage.",
    remediation: "Hash passwords with Argon2id (preferred), scrypt, or bcrypt (`cost >= 12`) and verify using `argon2.verify` / `bcrypt.compare`.",
    falsePositiveNotes: "Requires direct equality between a stored `user/account.password` property and an input password variable.",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:user|account|member|admin|record)\.(?:password|passwd)\s*(?:===|==)\s*(?:req\.body\.password|input\.password|password|passwd|candidatePassword|submittedPassword)\b/i
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-auth-password-reset-weak-token",
    name: "Predictable / Non-Cryptographic Password Reset or Verification Token",
    domain: "auth",
    cwe: ["CWE-640", "CWE-330"],
    owasp: ["A07:2025", "ASVS-5.0-V6.4"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "php"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|php)$/i,
    skipTests: true,
    ruleRef: "CWE-640 · OWASP Forgot Password Cheat Sheet · ASVS 5.0 V6.4",
    description: "Generating password reset, email verification, or OTP tokens using timestamps (`Date.now()`), `Math.random()`, `uuid1`, or MD5 of email/time enables account takeover by guessing tokens.",
    remediation: "Generate at least 128–256 bits of CSPRNG entropy (`crypto.randomBytes(32).toString('hex')` / `secrets.token_urlsafe(32)`), hash it before DB storage, and expire it after single use (15–30 min).",
    falsePositiveNotes: "Triggers only when reset/otp/verify token variables are assigned from `Date.now()`, `time.time()`, `uuid1()`, or `uniqid()`.",
    match: ({ content }) => {
      const m = content.match(
        /\b[A-Za-z0-9_]*(?:reset|recovery|verify|verification|magic|otp)[A-Za-z0-9_]*(?:token|code|link)\b\s*[:=][^;\n]*(?:Date\.now\(\)|time\.time\(\)|uuid\.uuid1\(\)|uniqid\s*\(|Math\.random\(\))/i
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-auth-session-fixation",
    name: "Session Identifier Accepted from Request Query/Body (Session Fixation)",
    domain: "auth",
    cwe: ["CWE-384"],
    owasp: ["A07:2025", "ASVS-5.0-V7.2"],
    capec: ["CAPEC-61"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["php", "javascript", "typescript", "python", "java"],
    filePattern: /\.(?:php|[cm]?[jt]sx?|py|java)$/i,
    skipTests: true,
    ruleRef: "CWE-384 · CAPEC-61 · OWASP Session Management Cheat Sheet",
    description: "Explicitly adopting a client-supplied session ID (`session_id($_GET[...])`, `session.use_trans_sid = 1`, `req.sessionID = req.query.*`, `session.session_key = request.*`, or `session.setAttribute` from query) allows attackers to fixate a victim's session before login.",
    remediation: "Accept session IDs exclusively from `HttpOnly; Secure` cookies and regenerate the session ID immediately upon login and privilege changes: `req.session.regenerate(...)` (Express/Node), `session_regenerate_id(true)` (PHP), `request.session.cycle_key()` (Django), `session.clear()` + re-issue (Flask), or `sessionFixation().migrateSession()` / `request.changeSessionId()` (Java/Spring).",
    falsePositiveNotes: "Targets explicit PHP `session_id($_GET/$_POST)` / `use_trans_sid`, Express `req.sessionID` overrides, Python `session_key` request overrides, or Java `sessionFixation().none()`.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\bsession_id\s*\(\s*\$_(?:GET|POST|REQUEST)|session\.use_trans_sid["']?\s*[,=]\s*["']?(?:1|on|true)|session\.use_only_cookies["']?\s*[,=]\s*["']?(?:0|off|false)|req\.sessionID\s*=\s*req\.(?:query|body)|session_key\s*=\s*request\.(?:GET|POST|args)|sessionFixation\s*\(\s*\)\s*\.none\s*\(\s*\))/i
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-auth-saml-signature-disabled",
    name: "SAML Assertion / Response Signature Validation Disabled",
    domain: "auth",
    cwe: ["CWE-347", "CWE-287"],
    owasp: ["A07:2025", "ASVS-5.0-V10"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "java", "ruby", "php"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|rb|php|ya?ml)$/i,
    skipTests: true,
    ruleRef: "CWE-347 · OWASP SAML Security Cheat Sheet",
    description: "Disabling SAML response/assertion signature verification (`wantAssertionsSigned: false`, `wantResponseSigned: false`, `skipSignatureValidation: true`) lets attackers forge arbitrary SSO identities.",
    remediation: "Require signed SAML assertions/responses (`wantAssertionsSigned: true`), validate IdP certificates, enforce `InResponseTo`/`Audience`/`NotOnOrAfter`, and defend against XML Signature Wrapping (XSW).",
    falsePositiveNotes: "Triggers only on explicit boolean disablement of SAML signature flags.",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:wantAssertionsSigned|wantResponseSigned|wantMessagesSigned|validateSignature|verify_signature)\s*[:=]\s*(?:false|False)\b|\bskipSignatureValidation\s*[:=]\s*(?:true|True)\b/
      );
      return m ? { hit: m[0] } : null;
    },
  },
]);

export const AUTHZ_RULES = defineSecurityRules([
  {
    id: "sec-authz-permit-all-sensitive",
    name: "Sensitive Admin/Internal Endpoint Configured as Public (`permitAll` / `AllowAnonymous`)",
    domain: "authz",
    cwe: ["CWE-862", "CWE-306"],
    owasp: ["A01:2025", "API5:2023", "ASVS-5.0-V8.2"],
    capec: ["CAPEC-122"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["java", "kotlin", "csharp", "dotnet"],
    filePattern: /\.(?:java|kt|cs)$/i,
    skipTests: true,
    ruleRef: "CWE-862 · OWASP A01:2025 · API5:2023 (BFLA)",
    description: "An administrative, actuator, internal, or user-management route is explicitly marked `permitAll()` or `[AllowAnonymous]`, bypassing authentication and role checks.",
    remediation: "Restrict sensitive routes with explicit role/policy enforcement (`hasRole('ADMIN')`, `[Authorize(Roles = \"Admin\")]`) and deny by default.",
    falsePositiveNotes: "Triggers only when `permitAll()` targets `/admin`, `/actuator`, `/internal`, `/debug`, or `/api/users` or `[AllowAnonymous]` annotates an Admin/Delete/Export action.",
    match: (ctx) => {
      if (/["']\/(?:admin|actuator|internal|debug|management|api\/admin)[^"']*["'][^;]*\.permitAll\s*\(\)/i.test(ctx.content)) {
        return { hit: "Spring Security permitAll() on sensitive admin/actuator path" };
      }
      if (/\[AllowAnonymous\]/.test(ctx.content)) {
        const next = windowText(ctx, 0, 2);
        if (/\b(?:Admin|Delete|Remove|Export|Backup|Internal|Impersonate|GrantRole)\w*\s*\(/i.test(next)) {
          return { hit: "[AllowAnonymous] on privileged action" };
        }
      }
      return null;
    },
  },
  {
    id: "sec-authz-dotnet-client-supplied-tenant-id",
    name: "Tenant / Customer / Requester Identifier Taken from Request Input (.NET)",
    domain: "authz",
    cwe: ["CWE-639", "CWE-290", "CWE-863"],
    owasp: ["A01:2025", "API1:2023", "API5:2023"],
    capec: ["CAPEC-1"],
    severity: "high",
    confidence: "medium",
    exploitability: "trivial",
    exposure: "authenticated",
    detectionMethod: "deterministic-multiline",
    languages: ["csharp", "dotnet"],
    filePattern: DOTNET_FILES,
    skipTests: true,
    ruleRef: "CWE-639 · OWASP API1:2023 · OWASP A01:2025",
    description: "A tenant-scoping identifier (`requesterId`, `customerId`, `organizationId`, `orgId`, `tenantId`) is bound from query, body, route, or header input instead of the validated principal. Attackers can read or mutate another tenant's records (BOLA / cross-tenant IDOR).",
    remediation: "Derive `RequesterId`, `CustomerId`, and `OrganizationId` exclusively from validated `User` claims or a trusted server-side tenant resolver, and verify the resource belongs to that tenant before every query or mutation.",
    falsePositiveNotes: "Flags direct request collection/header access and `[FromQuery]`/`[FromBody]` binding of tenant-identifying names unless an explicit local tenant/customer/membership authorization guard appears in the surrounding hunk. A controller may still accept a target resource id, which must be checked against the principal's tenant.",
    falseNegativeLimitations: "Only recognizes direct request-binding expressions and local authorization/membership helper names near the changed line. It cannot prove tenant isolation across repositories, middleware, filters, or cross-file service calls; absence of a local guard is a review prompt, not proof of a vulnerability.",
    match: (ctx) => {
      const m = ctx.content.match(
        /(?:\[From(?:Query|Body|Form|Route)\]\s*(?:[A-Za-z0-9_<>?\[\].]+\s+)?(?:requesterId|customerId|organizationId|orgId|tenantId)\b|(?:Request|HttpContext\.Request)\.(?:Query|Form|Body|RouteValues)\s*(?:\[\s*"(?:requesterId|customerId|organizationId|orgId|tenantId)"\s*\]|\.(?:requesterId|customerId|organizationId|orgId|tenantId)\b)|(?:Request|HttpContext\.Request)\.Headers\s*\[\s*"(?:X-)?(?:Requester-Id|Customer-Id|Organization-Id|Org-Id|Tenant-Id)"\s*\])/i
      );
      if (!m) return null;
      const nearby = windowText(ctx, 4, 4);
      if (/(?:^|[^A-Za-z0-9_])(?:_?(?:Validate|Check|Ensure|Verify|Require|Authorize|IsMemberOf|Has)[A-Za-z0-9_]*(?:Tenant|Customer|Organization|Membership)[A-Za-z0-9_]*|_?(?:tenant|customer|organization|membership)Membership\.Validate[A-Za-z0-9_]*)/i.test(nearby)) {
        return null;
      }
      return { hit: m[0].slice(0, 120) };
    },
  },
  {
    id: "sec-authz-idor-unscoped-delete-update",
    name: "Potential IDOR/BOLA: Direct Object Delete/Update by Request Param Without Owner/Tenant Scope",
    domain: "authz",
    cwe: ["CWE-639", "CWE-863"],
    owasp: ["A01:2025", "API1:2023", "ASVS-5.0-V8.2"],
    capec: ["CAPEC-1"],
    severity: "high",
    confidence: "medium",
    exploitability: "trivial",
    exposure: "authenticated",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_SERVER_FILES,
    skipTests: true,
    ruleRef: "CWE-639 · OWASP API1:2023 (BOLA) · ASVS 5.0 V8.2",
    description: "A record is deleted or updated directly by `req.params.id` (`findByIdAndDelete(req.params.id)`, `delete({ where: { id: req.params.id } })`) without scoping the query by `userId`/`ownerId`/`tenantId`/`orgId`.",
    remediation: "Scope every query by the authenticated principal's identity and tenant (`where: { id, userId: session.userId, tenantId: session.tenantId }`) or enforce an explicit ownership check before mutating.",
    falsePositiveNotes: "Checks surrounding 5 lines for `userId`, `ownerId`, `tenantId`, `orgId`, `organizationId`, `isAdmin`, or `authorize`/`can(` before reporting.",
    match: (ctx) => {
      const m = ctx.content.match(
        /(?:\.(?:findByIdAndDelete|findByIdAndRemove|findByIdAndUpdate)\s*\(\s*req\.params\.\w+|\.(?:delete|update)\s*\(\s*\{\s*where\s*:\s*\{\s*id\s*:\s*(?:req\.params\.\w+|Number\(req\.params\.\w+\))\s*\})/
      );
      if (!m) return null;
      const nearby = windowText(ctx, 4, 4);
      if (/\b(?:userId|ownerId|tenantId|orgId|organizationId|createdBy|authorId|authorize|checkOwnership|isAdmin|requireAdmin|canDelete|canUpdate)\b/i.test(nearby)) {
        return null;
      }
      return { hit: m[0].slice(0, 100) };
    },
  },
  {
    id: "sec-authz-client-role-override",
    name: "Privilege Escalation: Role or Admin Status Taken Directly from Request Body/Query",
    domain: "authz",
    cwe: ["CWE-269", "CWE-915"],
    owasp: ["A01:2025", "API3:2023", "ASVS-5.0-V8.2"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "authenticated",
    languages: ["javascript", "typescript", "python", "php", "ruby"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|php|rb)$/i,
    skipTests: true,
    ruleRef: "CWE-269 · OWASP A01:2025 · API3:2023",
    description: "User role, admin status, or tenant/org membership (`role`, `isAdmin`, `permissions`, `tenantId`) is assigned directly from untrusted `req.body`/`req.query`/`request.json`, enabling vertical privilege escalation or cross-tenant takeover.",
    remediation: "Never accept `role`, `isAdmin`, `permissions`, or `tenantId` from self-service registration/profile payloads; derive them from verified server-side session/admin authorization flows.",
    falsePositiveNotes: "Skips lines when an explicit admin authorization guard (`requireAdmin`/`isAdmin`) appears within 4 lines.",
    match: (ctx) => {
      const m = ctx.content.match(
        /\b(?:role|isAdmin|is_admin|isSuperuser|is_superuser|permissions)\s*[:=]\s*(?:req\.(?:body|query)\.(?:role|isAdmin|is_admin|permissions)|request\.(?:json|data|form|POST)\[?["'](?:role|is_admin|is_superuser|permissions)["']\]?)/i
      );
      if (!m) return null;
      if (/\b(?:requireAdmin|assertAdmin|verifyAdmin|isSuperAdmin|hasRole\(['"]admin)/i.test(windowText(ctx, 5, 1))) return null;
      return { hit: m[0].slice(0, 100) };
    },
  },
  {
    id: "sec-authz-django-allowany-sensitive",
    name: "DRF `AllowAny` Permission on Destructive or Privileged ViewSet",
    domain: "authz",
    cwe: ["CWE-862"],
    owasp: ["A01:2025", "API5:2023"],
    severity: "high",
    confidence: "medium",
    exploitability: "trivial",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["python"],
    frameworks: ["django", "drf"],
    filePattern: PY_FILES,
    skipTests: true,
    ruleRef: "CWE-862 · OWASP API5:2023 · .github/instructions/python/security.instructions.md",
    description: "Assigning `permission_classes = [AllowAny]` on a ViewSet/APIView named `Admin`, `User`, `Billing`, `Order`, `Account`, or `Export` exposes sensitive endpoints without authentication.",
    remediation: "Use `[IsAuthenticated]` plus custom object-level `BasePermission` classes (or `[IsAdminUser]` for admin views) and set `DEFAULT_PERMISSION_CLASSES` to `IsAuthenticated`.",
    falsePositiveNotes: "Checks class name within 5 preceding lines to target sensitive ViewSets while allowing public login/health/register views.",
    match: (ctx) => {
      if (!/permission_classes\s*=\s*\[\s*AllowAny\s*\]/.test(ctx.content)) return null;
      const preceding = windowText(ctx, 5, 0);
      if (/class\s+\w*(?:Admin|User|Account|Billing|Invoice|Payment|Order|Export|Tenant|Org|Secret|Audit)\w*/i.test(preceding)) {
        return { hit: "permission_classes = [AllowAny] on sensitive DRF view" };
      }
      return null;
    },
  },
  {
    id: "sec-authz-nextjs-middleware-bypass",
    name: "Next.js Middleware Bypass Risk via Untrusted `x-middleware-subrequest` Header (CVE-2025-29927)",
    domain: "authz",
    cwe: ["CWE-287", "CWE-862"],
    owasp: ["A01:2025", "A07:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "nextjs"],
    frameworks: ["nextjs"],
    filePattern: JS_TS_SERVER_FILES,
    skipTests: true,
    ruleRef: "CVE-2025-29927 · CWE-862 · .github/instructions/nextjs/security.instructions.md",
    description: "Forwarding, setting, or trusting the internal `x-middleware-subrequest` header (CVE-2025-29927) enables attackers to bypass Next.js middleware-based authorization checks.",
    remediation: "Upgrade to a patched Next.js release, strip incoming `x-middleware-subrequest` headers at the edge/reverse proxy, and enforce authentication & authorization inside every Route Handler and Server Action (Data Access Layer).",
    falsePositiveNotes: "Matches explicit reading/forwarding of `x-middleware-subrequest` while allowing code that explicitly strips/rejects the header.",
    match: ({ content }) => {
      const m = content.match(/["']x-middleware-subrequest["']/i);
      if (!m) return null;
      if (/\b(?:delete|strip|reject|block|forbidden|403)\b/i.test(content)) return null;
      return { hit: "x-middleware-subrequest header handling" };
    },
  },
  {
    id: "sec-authz-rails-skip-auth",
    name: "Rails Controller Skips Authentication Globally Without Action Scoping",
    domain: "authz",
    cwe: ["CWE-862"],
    owasp: ["A01:2025", "API5:2023"],
    severity: "high",
    confidence: "medium",
    exploitability: "trivial",
    exposure: "public",
    languages: ["ruby"],
    frameworks: ["rails"],
    filePattern: RUBY_FILES,
    skipTests: true,
    ruleRef: "CWE-862 · OWASP A01:2025 · .github/instructions/ruby/security.instructions.md",
    description: "`skip_before_action :authenticate_user!` (or `:require_login`) without an explicit `only:` allow-list disables authentication across every action in the controller — including future destructive actions.",
    remediation: "Always scope authentication skips with `only: [:public_action]` rather than omitting `only:` or using `except:`.",
    falsePositiveNotes: "Triggers only when `skip_before_action` skips an auth callback without `only:`.",
    match: ({ content }) => {
      const m = content.match(/\bskip_before_action\s+:(?:authenticate_\w+!?|require_login|require_auth|authorize_\w+)\b(?![^#\n]*\bonly:)/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-authz-spring-security-permit-any",
    name: "Spring Security `anyRequest().permitAll()` Default-Allow Policy",
    domain: "authz",
    cwe: ["CWE-862", "CWE-276"],
    owasp: ["A01:2025", "A02:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["java", "kotlin"],
    frameworks: ["spring"],
    filePattern: /\.(?:java|kt)$/i,
    skipTests: true,
    ruleRef: "CWE-862 · OWASP A01:2025 · .github/instructions/java/security.instructions.md",
    description: "Configuring `.anyRequest().permitAll()` flips Spring Security from fail-closed to default-allow, exposing any unmapped or newly added endpoint to unauthenticated users.",
    remediation: "Always end `authorizeHttpRequests` chains with `.anyRequest().authenticated()` (or `.denyAll()`) and explicitly allow-list only public routes.",
    falsePositiveNotes: "Directly flags `.anyRequest().permitAll()`.",
    match: ({ content }) => {
      const m = content.match(/\.anyRequest\s*\(\s*\)\s*\.permitAll\s*\(\s*\)/);
      return m ? { hit: m[0] } : null;
    },
  },
]);

export const API_SECURITY_RULES = defineSecurityRules([
  {
    id: "sec-cors-wildcard-credentials",
    name: "Overly Permissive CORS Policy (`*` or Reflected Origin with Credentials)",
    domain: "api-security",
    cwe: ["CWE-942"],
    owasp: ["A01:2025", "A02:2025", "API8:2023"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript", "python", "java", "go", "php", "ruby", "csharp"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|go|php|rb|cs|ya?ml|json|conf)$/i,
    skipTests: true,
    ruleRef: "CWE-942 · OWASP A01:2025 · API8:2023",
    description: "Combining `origin: true` / `origin: '*'` / `Access-Control-Allow-Origin: *` with `credentials: true` lets any malicious site issue authenticated cross-origin API requests.",
    remediation: "Validate `Origin` against a strict allow-list of trusted origins before returning `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials: true`.",
    falsePositiveNotes: "Triggers only when wildcard/reflected origin is combined with credentials=true in nearby lines.",
    match: (ctx) => {
      const { content } = ctx;
      if (
        /(?:origin\s*:\s*(?:true|["']\*["'])|Access-Control-Allow-Origin["']?\s*[,:=]\s*["']?\*|allow_origins\s*=\s*\[\s*["']\*["']\s*\]|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|AllowAnyOrigin\s*\(\))/i.test(
          content
        )
      ) {
        const credLine = windowLines(ctx, 3, 4).find((l) =>
          /(?:credentials\s*:\s*true|allow_credentials\s*=\s*True|CORS_ALLOW_CREDENTIALS\s*=\s*True|Access-Control-Allow-Credentials["']?\s*[,:=]\s*["']?true|AllowCredentials\s*\(\))/i.test(
            l.content
          )
        );
        if (credLine) {
          return {
            hit: "Permissive CORS origin combined with credentials=true",
            evidenceLines: [credLine.lineNumber],
          };
        }
      }
      if (/Access-Control-Allow-Origin["']?\s*,\s*req\.headers\.origin/i.test(content)) {
        return { hit: "Reflected req.headers.origin in Access-Control-Allow-Origin" };
      }
      return null;
    },
  },
  {
    id: "sec-mass-assignment",
    name: "Mass Assignment / Unfiltered Request Body Passed to Persistence Layer",
    domain: "api-security",
    cwe: ["CWE-915"],
    owasp: ["A01:2025", "API3:2023", "ASVS-5.0-V2.2"],
    severity: "high",
    confidence: "medium",
    exploitability: "trivial",
    exposure: "authenticated",
    languages: ["javascript", "typescript", "ruby", "php", "python"],
    filePattern: /\.(?:[cm]?[jt]sx?|rb|php|py)$/i,
    skipTests: true,
    ruleRef: "CWE-915 · OWASP API3:2023 (BOPLA)",
    description: "Passing raw `req.body`, `params.permit!`, `$request->all()`, or `protected $guarded = []` directly into ORM create/update lets attackers overwrite privileged fields (`role`, `isAdmin`, `tenantId`, `balance`).",
    remediation: "Explicitly allow-list permitted fields via a strict schema (`Zod`, Rails `params.permit(:name, :email)`, Laravel `$request->validated()`, Pydantic schema).",
    falsePositiveNotes: "Targets raw unfiltered body/params passing directly to ORM persistence.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\.(?:create|update|upsert|updateOne|findByIdAndUpdate|findOneAndUpdate|insert)\s*\([^)]*(?:\bdata\s*:\s*req\.body\b|\breq\.body\b)|\.permit!(?!\w)|\$guarded\s*=\s*\[\s*\]|::(?:create|update|insert)\s*\(\s*\$request->all\s*\(\s*\)\s*\)|(?:objects\.create|Model)\s*\(\s*\*\*\s*request\.(?:data|POST|json)\s*\))/
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-api-graphql-introspection",
    name: "GraphQL Introspection or Playground Enabled Unconditionally",
    domain: "api-security",
    cwe: ["CWE-200"],
    owasp: ["API8:2023", "API9:2023"],
    severity: "medium",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "python"],
    frameworks: ["graphql", "apollo"],
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    skipTests: true,
    ruleRef: "CWE-200 · OWASP API8:2023 · OWASP GraphQL Cheat Sheet",
    description: "Unconditionally enabling GraphQL `introspection: true` or `playground: true` / `graphiql: true` in production exposes the entire internal schema, mutations, and hidden fields.",
    remediation: "Gate introspection/playground behind `process.env.NODE_ENV !== 'production'` and enforce query depth/complexity limits.",
    falsePositiveNotes: "Only triggers on unconditional literal `true` (not environment-gated expressions).",
    match: ({ content }) => {
      const m = content.match(/\b(?:introspection|playground|graphiql)\s*[:=]\s*(?:true|True)\b/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-api-graphql-no-depth-limit",
    name: "GraphQL Server Configured Without Query Depth / Complexity Limits",
    domain: "api-security",
    cwe: ["CWE-770", "CWE-400"],
    owasp: ["API4:2023", "ASVS-5.0-V4"],
    severity: "medium",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript"],
    frameworks: ["graphql", "apollo"],
    filePattern: JS_TS_SERVER_FILES,
    skipTests: true,
    ruleRef: "CWE-770 · OWASP API4:2023 · OWASP GraphQL Cheat Sheet",
    description: "Instantiating `new ApolloServer({ ... })` or `createYoga({ ... })` without `validationRules` / depth-limit / cost-analysis allows deeply nested circular queries to exhaust server CPU and memory.",
    remediation: "Add query depth limiting (`graphql-depth-limit`), complexity analysis, and alias/batching caps to `validationRules`.",
    falsePositiveNotes: "Inspects 10 surrounding lines for `validationRules`, `depthLimit`, `complexity`, or `armor` before flagging.",
    match: (ctx) => {
      if (!/\bnew\s+ApolloServer\s*\(/.test(ctx.content)) return null;
      const nearby = windowText(ctx, 1, 10);
      if (/\b(?:validationRules|depthLimit|complexityLimit|createComplexityLimitRule|EnvelopArmor|costLimit)\b/i.test(nearby)) {
        return null;
      }
      return { hit: "new ApolloServer(...) without validationRules / depthLimit" };
    },
  },
  {
    id: "sec-redos-dynamic-regex",
    name: "Potential ReDoS via User-Controlled Dynamic `RegExp` Construction",
    domain: "api-security",
    cwe: ["CWE-1333", "CWE-400"],
    owasp: ["API4:2023", "A05:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "python"],
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    skipTests: true,
    ruleRef: "CWE-1333 · OWASP API4:2023 · ReDoS Prevention",
    description: "Constructing a regular expression directly from request parameters (`new RegExp(req.query.q)` or `re.compile(request.args['q'])`) allows attackers to trigger catastrophic backtracking and freeze the worker process.",
    remediation: "Use literal substring search (`includes`/`indexOf`), escape regex metacharacters, enforce strict max length, or use a linear-time regex engine (`re2`).",
    falsePositiveNotes: "Skips lines where an explicit regex-escape helper (`escapeRegExp`/`re.escape`) is applied.",
    match: ({ content }) => {
      if (/\b(?:escapeRegExp|escapeRegex|re\.escape)\s*\(/i.test(content)) return null;
      const m = content.match(
        /(?:new\s+RegExp\s*\([^)]*req\.(?:query|body|params)|re\.(?:compile|search|match)\s*\([^)]*request\.(?:args|GET|POST|json))/
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-info-stack-or-debug-exposure",
    name: "Debug Mode Enabled or Raw Stack Trace Exposed to Clients",
    domain: "api-security",
    cwe: ["CWE-209", "CWE-489"],
    owasp: ["A02:2025", "A10:2025", "API8:2023"],
    severity: "medium",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["python", "javascript", "typescript", "php", "csharp"],
    filePattern: /\.(?:py|[cm]?[jt]sx?|php|cs|env|ini|ya?ml)$/i,
    skipTests: true,
    ruleRef: "CWE-209 · CWE-489 · OWASP A02:2025 · A10:2025",
    description: "Returning raw exception stacks (`err.stack`) in HTTP responses or leaving `DEBUG = True` / `app.run(debug=True)` / `APP_DEBUG=true` / `UseDeveloperExceptionPage()` unconditional leaks internal paths, SQL schemas, and secrets.",
    remediation: "Log detailed traces server-side with a correlation ID, return generic error responses to clients, and ensure debug flags default to `false`.",
    falsePositiveNotes: "Ignores `DEBUG` gated by environment expressions and `UseDeveloperExceptionPage` guarded by `IsDevelopment()`.",
    match: (ctx) => {
      const { content } = ctx;
      if (/\bapp\.run\s*\([^)]*debug\s*=\s*True\b/.test(content)) return { hit: "Flask app.run(debug=True)" };
      if (/^\s*(?:DEBUG\s*=\s*True|APP_DEBUG\s*=\s*true)\s*(?:#.*)?$/.test(content)) return { hit: content.trim() };
      if (/res\.(?:status\([^)]+\)\.)?(?:json|send)\s*\([^)]*(?:err|error)\.stack\b/.test(content)) {
        return { hit: "Raw error.stack returned in HTTP response" };
      }
      if (/\.UseDeveloperExceptionPage\s*\(\s*\)/.test(content)) {
        if (!/IsDevelopment\s*\(\s*\)/.test(windowText(ctx, 4, 0))) {
          return { hit: "Unconditional UseDeveloperExceptionPage()" };
        }
      }
      return null;
    },
  },
  {
    id: "sec-api-unbounded-body-limit",
    name: "Excessively Large HTTP Request Body Limit (API Resource Exhaustion)",
    domain: "api-security",
    cwe: ["CWE-770", "CWE-400"],
    owasp: ["API4:2023", "A02:2025"],
    severity: "medium",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "nginx"],
    filePattern: /\.(?:[cm]?[jt]sx?|conf|ya?ml)$/i,
    skipTests: true,
    ruleRef: "CWE-770 · OWASP API4:2023 (Unrestricted Resource Consumption)",
    description: "Setting JSON/urlencoded body limits to hundreds of megabytes/gigabytes (`limit: '500mb'`, `client_max_body_size 0`) allows single-request memory exhaustion DoS.",
    remediation: "Keep JSON/form body limits tight (e.g., `100kb`–`1mb`) and stream large binary uploads directly to object storage via pre-signed URLs with strict size limits.",
    falsePositiveNotes: "Triggers only on explicit body parser limits >= 50MB or `client_max_body_size 0`.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\blimit\s*:\s*["'](?:[5-9]\d|\d{3,})\s*mb["']|\blimit\s*:\s*["']\d+\s*gb["']|client_max_body_size\s+0\s*;)/i
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-api-sensitive-object-exposure",
    name: "Excessive Data Exposure: Full User Model Returned Including Password Hash / Secrets",
    domain: "api-security",
    cwe: ["CWE-200", "CWE-213"],
    owasp: ["API3:2023", "A04:2025"],
    severity: "high",
    confidence: "medium",
    exploitability: "trivial",
    exposure: "authenticated",
    languages: ["javascript", "typescript", "python"],
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    skipTests: true,
    ruleRef: "CWE-200 · OWASP API3:2023 (BOPLA)",
    description: "Explicitly selecting or returning `passwordHash`, `password_hash`, `mfaSecret`, `totpSecret`, or `refreshToken` in an HTTP JSON response leaks sensitive authentication material.",
    remediation: "Use explicit response DTOs / `select` projections that include only public fields and never return credential hashes or MFA secrets.",
    falsePositiveNotes: "Triggers only when an HTTP response helper directly serializes `passwordHash`/`mfaSecret`/`totpSecret`/`secretKey` fields.",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:res\.json|NextResponse\.json|jsonify)\s*\([^)]*\b(?:passwordHash|password_hash|hashedPassword|mfaSecret|totpSecret|twoFactorSecret)\b/i
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-api-webhook-missing-sig-verify",
    name: "Webhook Handler Parses Event Payload Without Cryptographic Signature Verification",
    domain: "api-security",
    cwe: ["CWE-345"],
    owasp: ["A08:2025", "API8:2023"],
    severity: "high",
    confidence: "medium",
    exploitability: "trivial",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript", "python"],
    filePattern: /(?:webhook|stripe|github-hook|hooks?).*\.(?:[cm]?[jt]sx?|py)$/i,
    skipTests: true,
    ruleRef: "CWE-345 · OWASP A08:2025 · Webhook Security Best Practices",
    description: "A webhook handler parses `req.body` directly via `JSON.parse` / `req.json()` without verifying an HMAC signature (`constructEvent`, `timingSafeEqual`, `createHmac`, `hmac.compare_digest`), letting attackers forge billing or deployment events.",
    remediation: "Read the raw unparsed request body, compute the provider HMAC signature with the webhook signing secret, verify it in constant time, and enforce replay timestamps.",
    falsePositiveNotes: "Scoped strictly to webhook-named files and inspects the surrounding 14 preceding lines for HMAC/token/signature verification helpers.",
    match: (ctx) => {
      if (!/(?:JSON\.parse\s*\(\s*(?:rawBody|body|req\.body)|await\s+req(?:uest)?\.json\s*\(\s*\)|json\.loads\s*\(\s*request\.(?:body|data))/.test(ctx.content)) {
        return null;
      }
      const nearby = windowText(ctx, 14, 6);
      if (/\b(?:constructEvent|createHmac|timingSafeEqual|verify\w*(?:Signature|Webhook|Token|Hmac|Auth)|compare_digest|stripe-signature|x-hub-signature|x-gitlab-token|svix)\b/i.test(nearby)) {
        return null;
      }
      return { hit: "Webhook payload parsed without visible HMAC signature verification" };
    },
  },
  {
    id: "sec-api-jwt-query-param-accepted",
    name: "Bearer / JWT Token Accepted from URL Query Parameter (`fromUrlQueryParameter`)",
    domain: "api-security",
    cwe: ["CWE-598"],
    owasp: ["API2:2023", "A07:2025"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "go"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|go)$/i,
    skipTests: true,
    ruleRef: "CWE-598 · RFC 6750 §2.3 · OWASP API2:2023",
    description: "Extracting authentication tokens from URL query parameters (`ExtractJwt.fromUrlQueryParameter`, `req.query.token`) leaks tokens into reverse-proxy logs, browser history, and Referer headers.",
    remediation: "Accept bearer tokens exclusively via the `Authorization: Bearer` header or `HttpOnly; Secure` cookies.",
    falsePositiveNotes: "Matches Passport `fromUrlQueryParameter` or direct `jwt.verify(req.query.*)` calls.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\bfromUrlQueryParameter\s*\(|\bjwt\.verify\s*\(\s*(?:req\.query\.|request\.args))/
      );
      return m ? { hit: m[0].slice(0, 90) } : null;
    },
  },
]);

export const SSRF_FILESYSTEM_RULES = defineSecurityRules([
  {
    id: "sec-ssrf-dotnet-httpclient",
    name: "ASP.NET Core SSRF via Request-Controlled `HttpClient` URL",
    domain: "ssrf-filesystem",
    cwe: ["CWE-918"],
    owasp: ["A01:2025", "API7:2023", "ASVS-5.0-V1.3"],
    capec: ["CAPEC-664"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["csharp", "dotnet"],
    filePattern: DOTNET_FILES,
    skipTests: true,
    ruleRef: "CWE-918 · CAPEC-664 · OWASP API7:2023 · ASP.NET Core HttpClient security",
    description: "An `HttpClient` request target (`GetStringAsync`, `GetAsync`, `PostAsync`, `SendAsync`) includes request input directly, allowing SSRF against internal services or the cloud metadata endpoint.",
    remediation: "Accept only an identifier or an allow-listed host, construct the absolute URL server-side, restrict the scheme to HTTPS, resolve DNS and reject private/loopback/link-local addresses, and disable unvalidated redirects.",
    falsePositiveNotes: "Skips lines when an allow-list/validation helper (`validateOutboundUrl`, `isSafeUrl`, `IsAllowedUri`, etc.) appears in the surrounding hunk.",
    match: (ctx) => {
      if (hasSsrfGuard(ctx) || /\b(?:IsAllowed(?:Uri|Url|Host)|Validate(?:Uri|Url)|Allowed(?:Hosts|Domains|Uris))\b/i.test(windowText(ctx, 6, 2))) return null;
      const m = ctx.content.match(
        /\.(?:Get|Post|Put|Delete|Patch|Send)(?:String|Stream|ByteArray|FromJson)?Async\s*\([^;\n]*(?:Request\.(?:Query|Form|Body|RouteValues)|HttpContext\.Request\.(?:Query|Form|Body|RouteValues|Headers))/i
      );
      return m ? { hit: m[0].slice(0, 120) } : null;
    },
  },
  {
    id: "sec-ssrf-outbound-request",
    name: "Potential Server-Side Request Forgery (SSRF) via User-Controlled URL",
    domain: "ssrf-filesystem",
    cwe: ["CWE-918"],
    owasp: ["A01:2025", "API7:2023", "ASVS-5.0-V1.3"],
    capec: ["CAPEC-664"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript", "python", "go", "php", "ruby", "java"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|go|php|rb|java)$/i,
    skipTests: true,
    ruleRef: "CWE-918 · CAPEC-664 · OWASP A01:2025 · API7:2023",
    description: "An outbound HTTP client (`fetch`, `axios`, `requests.get`, `httpx`, `http.Get`, `curl_exec`) receives a URL sourced directly from request input without hostname/IP validation, risking access to `169.254.169.254` or internal services.",
    remediation: "Validate the URL scheme (`https:` only), enforce an explicit host allow-list, resolve DNS and block private/loopback/link-local/metadata IP ranges, and disable unvalidated redirects.",
    falsePositiveNotes: "Skips lines when an SSRF allow-list or IP guard helper appears in the surrounding hunk.",
    match: (ctx) => {
      if (hasSsrfGuard(ctx)) return null;
      const m = ctx.content.match(
        /\b(?:fetch|axios(?:\.(?:get|post|put|request))?|got|requests\.(?:get|post|request)|httpx\.(?:get|post|AsyncClient)|urllib\.request\.urlopen|http\.(?:Get|Post)|file_get_contents)\s*\(\s*(?:req\.(?:body|query|params)\.\w+|request\.(?:args|GET|POST|json|form)\[|params\[|\$_(?:GET|POST)\[)/
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-ssrf-metadata-endpoint",
    name: "Direct Reference to Cloud Instance Metadata Service (`169.254.169.254` / `metadata.google.internal`)",
    domain: "ssrf-filesystem",
    cwe: ["CWE-918"],
    owasp: ["A01:2025", "API7:2023"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: true,
    ruleRef: "CWE-918 · OWASP SSRF Prevention Cheat Sheet",
    description: "Direct HTTP calls to cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`) without IMDSv2 session tokens (`X-aws-ec2-metadata-token`) or blocklist guards can expose cloud IAM credentials.",
    remediation: "Use official cloud SDK credential providers with IMDSv2 enforced (`HttpTokens=required`), and block link-local `169.254.0.0/16` in all outbound SSRF guards.",
    falsePositiveNotes: "Skips lines that are part of an SSRF IP blocklist/denylist/guard function.",
    match: (ctx) => {
      if (hasSsrfGuard(ctx) || /\b(?:block|deny|forbid|reject|isMetadata|isLinkLocal|blockedIps)\b/i.test(windowText(ctx, 2, 2))) {
        return null;
      }
      const m = ctx.content.match(/http:\/\/(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal)\b/i);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-ssrf-headless-browser-url",
    name: "SSRF / Local File Read via Headless Browser (`page.goto` / `wkhtmltopdf`) on User URL",
    domain: "ssrf-filesystem",
    cwe: ["CWE-918", "CWE-200"],
    owasp: ["A01:2025", "API7:2023"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "python"],
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    skipTests: true,
    ruleRef: "CWE-918 · OWASP SSRF Prevention Cheat Sheet",
    description: "Passing user-controlled URLs or HTML into Playwright/Puppeteer `page.goto()` / `page.setContent()` or `wkhtmltopdf` without network interception allows SSRF against internal networks and `file://` local file disclosure.",
    remediation: "Restrict navigation schemes to `https:`, intercept all subresource requests (`page.route`), pass `--disable-local-file-access` to `wkhtmltopdf`, and block private/loopback/metadata IP ranges.",
    falsePositiveNotes: "Skips calls guarded by an SSRF validator.",
    match: (ctx) => {
      if (hasSsrfGuard(ctx)) return null;
      const m = ctx.content.match(
        /(?:\bpage\.(?:goto|setContent)\s*\(\s*(?:req\.(?:body|query|params)\.\w+|request\.(?:args|json|form)\[)|\bwkhtmltopdf\s*\(\s*(?:req\.(?:body|query|params)\.\w+|request\.(?:args|json|form)\[)|pdfkit\.from_url\s*\(\s*request\.)/
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-path-traversal-dotnet-request-file",
    name: "ASP.NET Core Path Traversal via Request-Controlled File Path",
    domain: "ssrf-filesystem",
    cwe: ["CWE-22"],
    owasp: ["A01:2025", "ASVS-5.0-V5.3"],
    capec: ["CAPEC-126"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["csharp", "dotnet"],
    filePattern: DOTNET_FILES,
    skipTests: true,
    ruleRef: "CWE-22 · CAPEC-126 · OWASP ASVS 5.0 V5.3 · ASP.NET Core file handling",
    description: "A filesystem API (`File.ReadAllText`, `FileStream`, `PhysicalFile`, `Path.Combine`) receives request input directly without canonicalization and base-directory containment checks, enabling `../../` traversal.",
    remediation: "Accept only a generated file identifier or allow-listed filename, resolve `Path.GetFullPath(candidate)` and `Path.GetFullPath(root)`, verify the candidate starts with the root plus `Path.DirectorySeparatorChar`, and reject invalid filename characters.",
    falsePositiveNotes: "Skips lines when a containment guard (`GetFullPath`, `startsWith`, `basename`) appears in the surrounding hunk.",
    match: (ctx) => {
      if (hasPathContainmentGuard(ctx)) return null;
      const m = ctx.content.match(
        /\b(?:File\.(?:ReadAllText|ReadAllBytes|ReadAllLines|WriteAllText|WriteAllBytes|Delete|OpenRead|OpenWrite)|new\s+FileStream|PhysicalFile|FileStreamResult|Path\.Combine)\s*\([^;\n]*(?:Request\.(?:Query|Form|Body|RouteValues)|HttpContext\.Request\.(?:Query|Form|Body|RouteValues|Headers))/i
      );
      return m ? { hit: m[0].slice(0, 120) } : null;
    },
  },
  {
    id: "sec-path-traversal",
    name: "Path Traversal / Arbitrary File Access via Unvalidated Path Input",
    domain: "ssrf-filesystem",
    cwe: ["CWE-22"],
    owasp: ["A01:2025", "ASVS-5.0-V5.3"],
    capec: ["CAPEC-126"],
    severity: "high",
    confidence: "medium",
    exploitability: "trivial",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript", "python", "php", "go", "java", "ruby", "csharp"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|php|go|java|rb|cs)$/i,
    skipTests: true,
    ruleRef: "CWE-22 · CAPEC-126 · OWASP A01:2025 · ASVS 5.0 V5.3",
    description: "User-controlled request input is passed into a filesystem read/write/send/join API without canonicalization and base-directory containment checks, enabling `../../etc/passwd` traversal.",
    remediation: "Resolve the canonical path (`path.resolve` / `os.path.realpath` / `Path.GetFullPath`) and verify it starts with the canonical base directory plus separator before accessing disk.",
    falsePositiveNotes: "Skips lines when a containment guard (`basename`, `startsWith(baseDir)`, `realpath`, `is_relative_to`) appears nearby.",
    match: (ctx) => {
      if (hasPathContainmentGuard(ctx)) return null;
      const m = ctx.content.match(
        /\b(?:readFile(?:Sync)?|writeFile(?:Sync)?|createReadStream|sendFile|unlink(?:Sync)?|path\.join|path\.resolve|os\.path\.join|open|file_get_contents|ioutil\.ReadFile|os\.ReadFile|File\.ReadAllText)\s*\([^)]*(?:req\.(?:params|query|body)\.\w+|request\.(?:args|GET|POST|form)\[|\$_(?:GET|POST)\[|params\[)/
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-file-zip-slip",
    name: "Zip Slip / Arbitrary File Write During Archive Extraction",
    domain: "ssrf-filesystem",
    cwe: ["CWE-22"],
    owasp: ["A01:2025", "A08:2025"],
    capec: ["CAPEC-126"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "authenticated",
    detectionMethod: "deterministic-multiline",
    languages: ["python", "java", "javascript", "typescript", "go", "csharp"],
    filePattern: /\.(?:py|java|[cm]?[jt]sx?|go|cs)$/i,
    skipTests: true,
    ruleRef: "CWE-22 · Snyk Zip Slip · OWASP ASVS 5.0 V5.3",
    description: "Extracting untrusted tar/zip archives (`tarfile.extractall()`, `ZipFile.extractall()`, `ExtractToDirectory`) without validating every entry's canonical destination path allows `../` archive entries to overwrite arbitrary files on disk.",
    remediation: "Iterate over archive entries, reject absolute paths, symlinks, and `..` segments, and verify each resolved destination stays strictly inside the target extraction root (in Python 3.12+, pass `filter='data'`).",
    falsePositiveNotes: "Skips Python `extractall(..., filter='data')`, non-archive `.extract()` helpers, and blocks with visible path containment checks.",
    match: (ctx) => {
      if (hasPathContainmentGuard(ctx)) return null;
      if (/\.extractall\s*\([^)]*filter\s*=\s*["']data["']/.test(ctx.content)) return null;
      const m = ctx.content.match(
        /(?:\.(?:extractall|extractAllTo)\s*\(|\b(?:tar|tarfile|zip|zipfile|archive|unzipper|admZip)[A-Za-z0-9_]*\.extract\s*\(|ZipFile\.ExtractToDirectory\s*\(|unzipper\.Extract\s*\(|new\s+File\s*\([^,]+,\s*\w+\.getName\s*\(\s*\)\s*\))/i
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-file-php-lfi-rfi",
    name: "PHP Local / Remote File Inclusion (`include` / `require` with Request Input)",
    domain: "ssrf-filesystem",
    cwe: ["CWE-98", "CWE-22"],
    owasp: ["A01:2025", "A05:2025"],
    capec: ["CAPEC-252"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["php"],
    filePattern: PHP_FILES,
    skipTests: true,
    ruleRef: "CWE-98 · OWASP A05:2025 · .github/instructions/php/security.instructions.md",
    description: "Passing `$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE` into PHP `include`, `include_once`, `require`, or `require_once` allows arbitrary PHP code execution via Local or Remote File Inclusion.",
    remediation: "Map user keys through a strict static allow-list dictionary of template names (`$pages = ['home' => 'home.php']`) and never pass user input directly into `include`/`require`.",
    falsePositiveNotes: "Targets direct superglobal input inside PHP `include`/`require` statements.",
    match: ({ content }) => {
      const m = content.match(/\b(?:include|include_once|require|require_once)\s*\(?[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)/);
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-file-unsafe-temp-file",
    name: "Insecure Temporary File Creation (`mktemp` / Predictable `/tmp/` Path)",
    domain: "ssrf-filesystem",
    cwe: ["CWE-377", "CWE-379"],
    owasp: ["A01:2025", "ASVS-5.0-V5"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["python", "java", "c", "cpp", "javascript", "typescript"],
    filePattern: /\.(?:py|java|c|cc|cpp|[cm]?[jt]sx?)$/i,
    skipTests: true,
    ruleRef: "CWE-377 · OWASP ASVS 5.0 V5 · SEI CERT FIO21-C",
    description: "`tempfile.mktemp()`, `File.createTempFile()` (world-readable default dir), or writing to hardcoded `/tmp/<fixed>` paths is vulnerable to symlink/TOCTOU race attacks.",
    remediation: "Use `tempfile.NamedTemporaryFile` / `TemporaryDirectory` (Python), `Files.createTempFile` with owner-only `PosixFilePermissions` (Java), `mkstemp` (C), or `fs.mkdtempSync` (Node.js).",
    falsePositiveNotes: "Detects `tempfile.mktemp(` (Python), `mktemp(` / `tmpnam(` (C/C++), `File.createTempFile(` (Java — use `Files.createTempFile` with owner-only PosixFilePermissions), and hardcoded `/tmp/<fixed>` writes in Node.js (skips `mkdtemp`).",
    match: ({ content, filePath }) => {
      if (/\.py$/i.test(filePath)) {
        const m = content.match(/\btempfile\.mktemp\s*\(/);
        return m ? { hit: m[0] } : null;
      }
      if (/\.(?:c|cc|cpp|cxx|h|hpp)$/i.test(filePath)) {
        const m = content.match(/\b(?:std::)?(?:mktemp|tmpnam|tempnam)\s*\(/);
        return m ? { hit: m[0] } : null;
      }
      if (/\.java$/i.test(filePath)) {
        const m = content.match(/\bFile\.createTempFile\s*\(/);
        return m ? { hit: m[0] } : null;
      }
      if (/\.(?:[cm]?[jt]sx?)$/i.test(filePath)) {
        const m = content.match(/\b(?:writeFile(?:Sync)?|createWriteStream)\s*\(\s*["'`]\/tmp\/[A-Za-z0-9._-]+["'`]/);
        return m ? { hit: m[0] } : null;
      }
      return null;
    },
  },
  {
    id: "sec-file-world-writable-chmod",
    name: "Overly Permissive World-Writable File Permissions (`0777` / `0o777` / `chmod 777`)",
    domain: "ssrf-filesystem",
    cwe: ["CWE-732"],
    owasp: ["A01:2025", "A02:2025"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: true,
    ruleRef: "CWE-732 · OWASP A02:2025 · CIS Benchmarks",
    description: "Setting file or directory permissions to `0777` / `0o777` / `chmod 777` grants read, write, and execute rights to every local user and service on the host.",
    remediation: "Apply least-privilege permissions (`0o600` for secrets/keys, `0o640` for config files, `0o750` or `0o755` for directories/executables).",
    falsePositiveNotes: "Matches explicit `chmod`/`mkdir` with `777` or `0o777` / `0777`.",
    match: ({ content }) => {
      const m = content.match(/(?:\bchmod\s+(?:-[a-zA-Z]+\s+)*0?777\b|\.(?:chmod|chmodSync|mkdir|mkdirSync)\s*\([^)]*0o?777\b|\bos\.(?:chmod|Chmod|MkdirAll)\s*\([^)]*0o?777\b)/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-file-upload-original-filename",
    name: "Unrestricted File Upload Using Untrusted `originalname` / Unchecked MIME Extension",
    domain: "ssrf-filesystem",
    cwe: ["CWE-434", "CWE-22"],
    owasp: ["A01:2025", "ASVS-5.0-V5.2"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "authenticated",
    languages: ["javascript", "typescript", "python", "php"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|php)$/i,
    skipTests: true,
    ruleRef: "CWE-434 · OWASP File Upload Cheat Sheet · ASVS 5.0 V5.2",
    description: "Saving uploaded files directly under client-provided `file.originalname` / `$_FILES[...]['name']` without generating a random server filename and verifying magic bytes enables path traversal and stored XSS/webshell execution.",
    remediation: "Generate a server-side UUID filename, validate file size and magic-byte content type against an allow-list, store outside the webroot/object storage, and serve with `Content-Disposition: attachment`.",
    falsePositiveNotes: "Skips lines where `path.basename` / `secure_filename` / `uuid` is visibly applied.",
    match: (ctx) => {
      if (/\b(?:secure_filename|path\.basename|basename|randomUUID|uuidv4|crypto\.randomBytes)\b/i.test(windowText(ctx, 2, 2))) {
        return null;
      }
      const m = ctx.content.match(
        /(?:\bmove_uploaded_file\s*\([^,]+,\s*[^)]*\$_FILES\[[^\]]+\]\[["']name["']\]|\b(?:writeFile(?:Sync)?|cb)\s*\([^)]*(?:file|req\.file)\.originalname\b|\bfile\.save\s*\([^)]*file\.filename\b)/
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-file-express-static-root",
    name: "Express/Static Middleware Serving Root or Sensitive Directory (`express.static('.')`)",
    domain: "ssrf-filesystem",
    cwe: ["CWE-538", "CWE-552"],
    owasp: ["A02:2025", "A01:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_SERVER_FILES,
    skipTests: true,
    ruleRef: "CWE-538 · OWASP A02:2025 · .github/instructions/nodejs/security.instructions.md",
    description: "Mounting `express.static('.')`, `express.static(__dirname)`, or `express.static('/')` exposes `.env`, `.git`, `package.json`, and server source code directly over HTTP.",
    remediation: "Serve static assets exclusively from a dedicated `public/` or `dist/client/` directory with `{ dotfiles: 'deny' }`.",
    falsePositiveNotes: "Targets `express.static` called with `.`, `/`, `__dirname`, or `process.cwd()` without a safe subdirectory.",
    match: ({ content }) => {
      const m = content.match(/\bexpress\.static\s*\(\s*(?:["'](?:\.|\/|\.\/)["']|__dirname|process\.cwd\s*\(\s*\))\s*[,)]/);
      return m ? { hit: m[0] } : null;
    },
  },
]);

export const DESERIALIZATION_XML_RULES = defineSecurityRules([
  {
    id: "sec-deser-python-pickle-yaml",
    name: "Unsafe Deserialization (`pickle` / `marshal` / `shelve` / `yaml.load` in Python)",
    domain: "deserialization-xml",
    cwe: ["CWE-502"],
    owasp: ["A08:2025", "ASVS-5.0-V1.5"],
    capec: ["CAPEC-586"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["python"],
    filePattern: PY_FILES,
    skipTests: true,
    ruleRef: "CWE-502 · CAPEC-586 · OWASP A08:2025 · .github/instructions/python/security.instructions.md",
    description: "Deserializing untrusted data with `pickle`, `cPickle`, `dill`, `marshal`, `shelve`, or `yaml.load` without `SafeLoader` executes arbitrary Python code.",
    remediation: "Use `json.loads()` for structured data and `yaml.safe_load()` (or `Loader=yaml.SafeLoader`) for YAML.",
    falsePositiveNotes: "Allows `yaml.safe_load()` and `yaml.load(..., Loader=SafeLoader)`.",
    match: ({ content }) => {
      if (/\byaml\.load\s*\([^)]*Loader\s*=\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader|BaseLoader)\b/.test(content)) {
        return null;
      }
      const m = content.match(
        /\b(?:(?:c?[Pp]ickle|dill|cloudpickle|marshal)\.loads?|shelve\.open|yaml\.(?:load|unsafe_load))\s*\(/
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-deser-php-java-dotnet-ruby",
    name: "Unsafe Native Deserialization (PHP / Java / .NET / Ruby)",
    domain: "deserialization-xml",
    cwe: ["CWE-502"],
    owasp: ["A08:2025", "ASVS-5.0-V1.5"],
    capec: ["CAPEC-586"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["php", "java", "csharp", "ruby"],
    filePattern: /\.(?:php|java|cs|rb)$/i,
    skipTests: true,
    ruleRef: "CWE-502 · CAPEC-586 · OWASP A08:2025 · OWASP Deserialization Cheat Sheet",
    description: "Native object deserializers (`unserialize`, `ObjectInputStream.readObject`, `BinaryFormatter`, `TypeNameHandling.All`, `Marshal.load`, `YAML.load`) allow gadget-chain remote code execution.",
    remediation: "Use strict JSON serialization (`json_decode`, `System.Text.Json`, Jackson without default typing, `YAML.safe_load`). In PHP, pass `['allowed_classes' => false]` if unavoidable.",
    falsePositiveNotes: "Skips PHP `unserialize(..., ['allowed_classes' => false])`.",
    match: ({ content, filePath }) => {
      if (/\.php$/i.test(filePath)) {
        if (/allowed_classes["']\s*=>\s*false/i.test(content)) return null;
        const m = content.match(/\bunserialize\s*\(/);
        return m ? { hit: m[0] } : null;
      }
      if (/\.java$/i.test(filePath)) {
        const m = content.match(/(?:\bnew\s+ObjectInputStream\s*\(|\bXMLDecoder\s*\(|\benableDefaultTyping\s*\()/);
        return m ? { hit: m[0] } : null;
      }
      if (/\.cs$/i.test(filePath)) {
        const m = content.match(
          /(?:\bnew\s+(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter)\s*\(|TypeNameHandling\.(?:All|Auto|Objects|Arrays))/
        );
        return m ? { hit: m[0] } : null;
      }
      if (/\.rb$/i.test(filePath)) {
        const m = content.match(/\b(?:Marshal\.(?:load|restore)|YAML\.(?:load|unsafe_load))\s*\(/);
        return m ? { hit: m[0] } : null;
      }
      return null;
    },
  },
  {
    id: "sec-deser-js-unsafe-lib",
    name: "Unsafe JavaScript Deserialization (`node-serialize` / `serialize-javascript` eval / `js-yaml` unsafe load)",
    domain: "deserialization-xml",
    cwe: ["CWE-502"],
    owasp: ["A08:2025", "ASVS-5.0-V1.5"],
    capec: ["CAPEC-586"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_SERVER_FILES,
    skipTests: true,
    ruleRef: "CWE-502 · OWASP A08:2025 · .github/instructions/nodejs/security.instructions.md",
    description: "Using `node-serialize.unserialize()`, `funcster`, `js-yaml` `DEFAULT_FULL_SCHEMA` / `js-yaml.load` with `!!js/function`, or `cryo.parse` executes arbitrary JavaScript on untrusted payloads.",
    remediation: "Use `JSON.parse()` with strict schema validation (Zod/Ajv) and `js-yaml` v4 `yaml.load()` with `JSON_SCHEMA` or `CORE_SCHEMA`.",
    falsePositiveNotes: "Targets known RCE-prone JS deserialization APIs directly.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\brequire\s*\(\s*["']node-serialize["']\s*\)|\.unserialize\s*\(|\bDEFAULT_FULL_SCHEMA\b|schema\s*:\s*(?:yaml\.)?DEFAULT_FULL_SCHEMA|\bcryo\.parse\s*\()/
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-deser-java-snakeyaml-xstream",
    name: "Unsafe Java YAML / XStream / Kryo Deserialization",
    domain: "deserialization-xml",
    cwe: ["CWE-502"],
    owasp: ["A08:2025", "ASVS-5.0-V1.5"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["java", "kotlin"],
    filePattern: /\.(?:java|kt)$/i,
    skipTests: true,
    ruleRef: "CWE-502 · OWASP A08:2025 · .github/instructions/java/security.instructions.md",
    description: "Using SnakeYAML `new Yaml()` without `SafeConstructor`, `new XStream()` without `allowTypes`/`NoTypePermission`, or Kryo `setRegistrationRequired(false)` permits arbitrary class instantiation and RCE.",
    remediation: "Construct SnakeYAML with `new Yaml(new SafeConstructor(new LoaderOptions()))`, configure XStream with `XStream.setupDefaultSecurity` + explicit type allow-list, and keep Kryo `setRegistrationRequired(true)` with explicitly registered classes.",
    falsePositiveNotes: "Skips `new Yaml(new SafeConstructor(...))`, allow-listed XStream, and Kryo with registration required.",
    match: (ctx) => {
      if (/\bnew\s+Yaml\s*\(\s*\)/.test(ctx.content)) return { hit: "new Yaml() without SafeConstructor" };
      if (/\bsetRegistrationRequired\s*\(\s*false\s*\)/.test(ctx.content)) {
        return { hit: "Kryo setRegistrationRequired(false) allows arbitrary class deserialization" };
      }
      if (/\bnew\s+XStream\s*\(/.test(ctx.content)) {
        if (!/(?:allowTypes|NoTypePermission|setupDefaultSecurity)/.test(windowText(ctx, 0, 8))) {
          return { hit: "new XStream() without explicit type allow-list" };
        }
      }
      return null;
    },
  },
  {
    id: "sec-deser-python-torch-joblib",
    name: "Unsafe ML Model Deserialization (`torch.load` Without `weights_only=True` / `joblib.load`)",
    domain: "deserialization-xml",
    cwe: ["CWE-502"],
    owasp: ["A08:2025", "A03:2025", "LLM03:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["python"],
    filePattern: PY_FILES,
    skipTests: true,
    ruleRef: "CWE-502 · OWASP LLM03:2025 (Supply Chain) · PyTorch Security",
    description: "`torch.load()` defaults to Python `pickle` unless `weights_only=True` is set, and `joblib.load()` / `np.load(..., allow_pickle=True)` execute embedded pickle opcodes on untrusted model weights.",
    remediation: "Prefer `safetensors` format, pass `weights_only=True` to `torch.load()`, and keep `allow_pickle=False` in `numpy.load()`.",
    falsePositiveNotes: "Skips `torch.load(..., weights_only=True)`.",
    match: ({ content }) => {
      if (/\btorch\.load\s*\(/.test(content) && !/weights_only\s*=\s*True/.test(content)) {
        return { hit: "torch.load() without weights_only=True" };
      }
      const npPickle = content.match(/\b(?:np|numpy)\.load\s*\([^)]*allow_pickle\s*=\s*True/);
      if (npPickle) return { hit: npPickle[0] };
      const joblib = content.match(/\bjoblib\.load\s*\(/);
      return joblib ? { hit: joblib[0] } : null;
    },
  },
  {
    id: "sec-xxe-xml-parser",
    name: "XML External Entity (XXE) Injection Risk",
    domain: "deserialization-xml",
    cwe: ["CWE-611"],
    owasp: ["A05:2025", "A02:2025", "ASVS-5.0-V1.5"],
    capec: ["CAPEC-221"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["python", "java", "php", "javascript", "typescript", "csharp"],
    filePattern: /\.(?:py|java|php|[cm]?[jt]sx?|cs)$/i,
    skipTests: true,
    ruleRef: "CWE-611 · CAPEC-221 · OWASP XXE Prevention Cheat Sheet",
    description: "An XML parser is configured with external entity resolution enabled (`resolve_entities=True`, `noent: true`, `LIBXML_NOENT`, `DtdProcessing.Parse`, or `DocumentBuilderFactory.newInstance()` without disallowing DOCTYPE).",
    remediation: "Disable DTDs and external entities (`defusedxml` in Python, `disallow-doctype-decl` in Java, `DtdProcessing.Prohibit` in .NET, `noent: false` in Node.js, remove `LIBXML_NOENT` in PHP).",
    falsePositiveNotes: "Checks Java `DocumentBuilderFactory` hunks for `disallow-doctype-decl` before flagging.",
    match: (ctx) => {
      const { content } = ctx;
      const direct = content.match(
        /(?:\bresolve_entities\s*=\s*True\b|\bnoent\s*:\s*true\b|\bLIBXML_NOENT\b|\bDtdProcessing\.Parse\b|\bXmlResolver\s*=\s*new\s+XmlUrlResolver\b)/
      );
      if (direct) return { hit: direct[0] };
      if (/\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(/.test(content)) {
        const nearby = windowText(ctx, 2, 16);
        if (!/disallow-doctype-decl|IS_SUPPORTING_EXTERNAL_ENTITIES|SUPPORT_DTD|FEATURE_SECURE_PROCESSING/.test(nearby)) {
          return { hit: "Java XML parser without disallow-doctype-decl feature" };
        }
      }
      return null;
    },
  },
  {
    id: "sec-xml-python-stdlib-parser",
    name: "Python Standard Library `xml.etree` / `xml.dom` / `xml.sax` Vulnerable to XML Bomb / XXE",
    domain: "deserialization-xml",
    cwe: ["CWE-611", "CWE-776"],
    owasp: ["A05:2025", "A02:2025"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["python"],
    filePattern: PY_FILES,
    skipTests: true,
    ruleRef: "CWE-611 · CWE-776 · Python xml security documentation",
    description: "Python's built-in `xml.etree.ElementTree`, `xml.dom.minidom`, `xml.sax`, and `xml.dom.pulldom` parsers are vulnerable to billion-laughs entity expansion DoS and external entity issues on untrusted XML.",
    remediation: "Replace standard library XML parsing with `defusedxml` (`import defusedxml.ElementTree as ET`).",
    falsePositiveNotes: "Skips `defusedxml` imports.",
    match: ({ content }) => {
      if (/defusedxml/.test(content)) return null;
      const m = content.match(/(?:^|\s)(?:from\s+xml\.(?:etree\.ElementTree|dom\.minidom|dom\.pulldom|sax)\s+import|import\s+xml\.(?:etree\.ElementTree|dom\.minidom|sax))/);
      return m ? { hit: m[0].trim() } : null;
    },
  },
  {
    id: "sec-xml-xslt-untrusted",
    name: "Unsafe XSLT Transformation on Untrusted Stylesheet (RCE / XXE Risk)",
    domain: "deserialization-xml",
    cwe: ["CWE-611", "CWE-91"],
    owasp: ["A05:2025", "ASVS-5.0-V1.5"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["java", "csharp", "php", "python"],
    filePattern: /\.(?:java|cs|php|py)$/i,
    skipTests: true,
    ruleRef: "CWE-91 · CWE-611 · OWASP XSLT Security",
    description: "Executing XSLT stylesheets with script/PHP function extensions enabled (`EnableScript = true`, `registerPHPFunctions()`, or `TransformerFactory.newInstance()` without `FEATURE_SECURE_PROCESSING`) enables remote code execution.",
    remediation: "Never process user-supplied XSLT stylesheets, disable script/extension functions (`EnableScript = false`), and enable `XMLConstants.FEATURE_SECURE_PROCESSING`.",
    falsePositiveNotes: "Targets explicit script-enabling XSLT settings or unsecured `TransformerFactory.newInstance()`.",
    match: (ctx) => {
      const direct = ctx.content.match(/(?:\bEnableScript\s*=\s*true\b|->registerPHPFunctions\s*\()/);
      if (direct) return { hit: direct[0] };
      if (/\bTransformerFactory\.newInstance\s*\(/.test(ctx.content)) {
        if (!/FEATURE_SECURE_PROCESSING|ACCESS_EXTERNAL_DTD|ACCESS_EXTERNAL_STYLESHEET/.test(windowText(ctx, 2, 14))) {
          return { hit: "TransformerFactory.newInstance() without FEATURE_SECURE_PROCESSING" };
        }
      }
      return null;
    },
  },
  {
    id: "sec-deser-dotnet-json-typename",
    name: "Insecure .NET Polymorphic Deserializer (`SimpleTypeResolver` / `AssemblyNameHandling` / Custom `DataContractResolver`)",
    domain: "deserialization-xml",
    cwe: ["CWE-502"],
    owasp: ["A08:2025", "ASVS-5.0-V1.5"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["csharp", "dotnet"],
    filePattern: DOTNET_FILES,
    skipTests: true,
    ruleRef: "CWE-502 · .github/instructions/dotnet/security.instructions.md",
    description: "Using `SimpleTypeResolver` with `JavaScriptSerializer`, enabling `AssemblyNameHandling` / `TypeNameAssemblyFormatHandling`, or passing an unrestricted `DataContractResolver` allows untrusted payloads to instantiate arbitrary .NET types.",
    remediation: "Use `System.Text.Json.JsonSerializer` with strict compile-time DTO types and never pass `SimpleTypeResolver` or unrestricted dynamic type resolvers.",
    falsePositiveNotes: "Flags `new SimpleTypeResolver()`, `AssemblyNameHandling`, and `DataContractResolver =` assignments.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\bnew\s+SimpleTypeResolver\s*\(\s*\)|\bAssemblyNameHandling\s*=\s*[^;\n]*(?:Full|Simple)|\bDataContractResolver\s*=\s*new\b)/
      );
      return m ? { hit: m[0] } : null;
    },
  },
]);

export const BUSINESS_LOGIC_RULES = defineSecurityRules([
  {
    id: "sec-biz-client-trusted-price",
    name: "Client-Controlled Price / Amount / Discount Passed Directly to Payment or Order Creation",
    domain: "business-logic",
    cwe: ["CWE-602", "CWE-840"],
    owasp: ["A06:2025", "API6:2023", "ASVS-5.0-V2"],
    severity: "high",
    confidence: "medium",
    exploitability: "trivial",
    exposure: "authenticated",
    languages: ["javascript", "typescript", "python", "php", "ruby"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|php|rb)$/i,
    skipTests: true,
    ruleRef: "CWE-602 · CWE-840 · OWASP A06:2025 · API6:2023",
    description: "Passing `req.body.price`, `req.body.amount`, `req.body.total`, or `req.body.discount` directly into a payment/checkout/charge call lets attackers purchase items for `$0.01` or negative amounts.",
    remediation: "Look up authoritative product prices, tax rates, and coupon discounts server-side from the database using product IDs and validated positive integer quantities.",
    falsePositiveNotes: "Triggers only when `req.body.(price|amount|total|discount)` is passed directly into `paymentIntents.create`, `charges.create`, `checkout.sessions.create`, or `charge(`.",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:paymentIntents|charges|checkout\.sessions|payments|billing|orders)\.(?:create|charge)\s*\([^)]*(?:amount|price|unit_amount|total)\s*:\s*req\.body\.(?:amount|price|total|unitAmount|discount)\b/i
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-biz-fail-open-auth-catch",
    name: "Fail-Open Security Control Inside `catch` / `except` Block",
    domain: "business-logic",
    cwe: ["CWE-636", "CWE-755"],
    owasp: ["A10:2025", "A01:2025", "ASVS-5.0-V16"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript", "python"],
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    skipTests: true,
    ruleRef: "CWE-636 · OWASP A10:2025 (Mishandling of Exceptional Conditions)",
    description: "An authentication or authorization check returns `true` or calls `next()` inside a `catch` / `except` block, failing open whenever token verification or permission lookup throws an error.",
    remediation: "Always fail closed: on any verification or policy-engine exception, deny access (return `false` / HTTP 401/403) and log the error.",
    falsePositiveNotes: "Requires auth/permission verification context within 6 lines before a `catch`/`except` that calls `next()` without an error or returns `true`.",
    match: (ctx) => {
      if (!/(?:catch\s*(?:\([^)]*\))?\s*\{|except\b[^:]*:)/.test(ctx.content)) return null;
      const before = windowText(ctx, 6, 0);
      const after = windowText(ctx, 0, 3);
      if (
        /\b(?:verify|authenticate|authorize|checkPermission|hasRole|jwt\.|validateToken|verifySignature)\b/i.test(before) &&
        /(?:\breturn\s+(?:true|True)\b|\bnext\s*\(\s*\))/.test(after)
      ) {
        return { hit: "Auth/verification catch block fails open (returns true or calls next())" };
      }
      return null;
    },
  },
  {
    id: "sec-biz-non-atomic-balance-check",
    name: "Potential TOCTOU Race Condition in Balance/Credit Deduction Without Transaction Lock",
    domain: "business-logic",
    cwe: ["CWE-362", "CWE-367"],
    owasp: ["A06:2025", "API6:2023"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "authenticated",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript", "python"],
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    skipTests: true,
    ruleRef: "CWE-362 · CWE-367 · OWASP A06:2025 · API6:2023",
    description: "Checking `account.balance >= amount` in application code and then updating balance without a database transaction (`$transaction`, `SELECT ... FOR UPDATE`, or atomic `WHERE balance >= amount`) enables double-spend race attacks via concurrent requests.",
    remediation: "Perform balance/quota deductions atomically inside a DB transaction with row locking (`SELECT ... FOR UPDATE`) or conditional atomic `UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1`.",
    falsePositiveNotes: "Inspects 10 surrounding lines for `$transaction`, `FOR UPDATE`, `with_for_update`, `atomic`, or `serializable` before reporting.",
    match: (ctx) => {
      if (!/\b(?:balance|credits|wallet\.balance|quotaRemaining)\s*(?:>=|>|<|<=)\s*(?:amount|cost|price|withdraw)/i.test(ctx.content)) {
        return null;
      }
      const lines = windowLines(ctx, 5, 6);
      const nearby = lines.map((l) => l.content).join("\n");
      const deductLine = lines.find((l) =>
        /\b(?:balance|credits)\s*(?:-=|=[^=]*-\s*(?:amount|cost|price|withdraw)|:\s*\{\s*decrement\b)/i.test(l.content)
      );
      if (!deductLine) return null;
      if (/(?:^|[^\w$])(?:\$transaction|FOR UPDATE|with_for_update|select_for_update|transaction\.atomic|BEGIN\s+TRANSACTION|SERIALIZABLE)\b/i.test(nearby)) {
        return null;
      }
      return {
        hit: "Check-then-deduct balance/credits outside a DB transaction lock",
        evidenceLines: [deductLine.lineNumber],
      };
    },
  },
  {
    id: "sec-biz-prototype-unsafe-object-assign",
    name: "Unvalidated `Object.assign` on Target Model from Request Body",
    domain: "business-logic",
    cwe: ["CWE-915", "CWE-1321"],
    owasp: ["A06:2025", "API3:2023"],
    severity: "high",
    confidence: "medium",
    exploitability: "trivial",
    exposure: "authenticated",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_SERVER_FILES,
    skipTests: true,
    ruleRef: "CWE-915 · OWASP API3:2023 · .github/instructions/nodejs/security.instructions.md",
    description: "`Object.assign(entity, req.body)` copies every client-supplied property (including `role`, `status`, `approved`, `tenantId`, `__proto__`) directly onto a domain object.",
    remediation: "Destructure or validate an explicit allow-list of user-editable fields (`const { displayName, bio } = schema.parse(req.body)`).",
    falsePositiveNotes: "Flags `Object.assign(target, req.body)` where target is a domain variable rather than an empty object clone.",
    match: ({ content }) => {
      const m = content.match(/\bObject\.assign\s*\(\s*(?!\{\s*\})[A-Za-z_]\w*\s*,\s*req\.(?:body|query)\b/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-biz-unsafe-integer-money",
    name: "Unchecked Negative or NaN Amount/Quantity in Financial Operation",
    domain: "business-logic",
    cwe: ["CWE-20", "CWE-840"],
    owasp: ["A06:2025", "API6:2023"],
    severity: "medium",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "authenticated",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_SERVER_FILES,
    skipTests: true,
    ruleRef: "CWE-840 · OWASP A06:2025 · WSTG-BUSL",
    description: "Converting `Number(req.body.amount)` or `parseFloat(req.body.quantity)` directly for a transfer/refund/order without checking `> 0` and `Number.isFinite()` permits negative-value credit inflation or `NaN` corruption.",
    remediation: "Validate financial amounts with strict integer minor units (cents), `Number.isSafeInteger(amount) && amount > 0`, and upper bounds.",
    falsePositiveNotes: "Checks surrounding context (5 lines before, 4 after) for `> 0`, `<= 0`, `isFinite`, `isSafeInteger`, `.positive()`, `.gt(0)`, or `.min(1)` guards (intentionally flags bare `z.number().int()` without a positivity bound since negative integers remain allowed).",
    match: (ctx) => {
      const m = ctx.content.match(/\b(?:Number|parseFloat|parseInt)\s*\(\s*req\.body\.(?:amount|quantity|transferAmount|refundAmount)\b/);
      if (!m) return null;
      const nearby = windowText(ctx, 5, 4);
      if (/(?:<=?\s*0|>=?\s*1|>\s*0|isFinite|isSafeInteger|\.positive\s*\(|\.gt\s*\(\s*0\s*\)|\.min\s*\(\s*[1-9]\d*\s*\)|Math\.abs)/.test(nearby)) return null;
      return { hit: m[0] };
    },
  },
  {
    id: "sec-biz-empty-catch-security",
    name: "Silently Swallowed Exception in Security / Payment / Crypto Handler",
    domain: "business-logic",
    cwe: ["CWE-390", "CWE-755"],
    owasp: ["A10:2025", "A09:2025"],
    severity: "medium",
    confidence: "medium",
    exploitability: "conditional",
    exposure: "internal",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript", "python", "java"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java)$/i,
    skipTests: true,
    ruleRef: "CWE-390 · OWASP A10:2025 (Mishandling of Exceptional Conditions)",
    description: "An empty `catch {}` or `except: pass` swallows failures in an authentication, payment, signature, or encryption routine, hiding security errors and leaving state inconsistent.",
    remediation: "Handle security/financial exceptions explicitly: abort the operation, roll back partial state, and emit a structured error/audit log.",
    falsePositiveNotes: "Triggers only when an empty catch/except immediately follows a security, auth, signature, or payment operation (excludes unrelated identifiers like `author`, `authorName`, `authority`).",
    match: (ctx) => {
      if (!/(?:catch\s*(?:\([^)]*\))?\s*\{\s*\}|except[^:]*:\s*pass\b)/.test(ctx.content)) return null;
      const before = windowText(ctx, 5, 0);
      if (/[A-Za-z0-9_]*(?:verify|auth(?!or)|token|signature|decrypt|charge|transfer|refund|audit|permission|authorize)[A-Za-z0-9_]*/i.test(before)) {
        return { hit: "Empty catch/except swallowing security/payment exception" };
      }
      return null;
    },
  },
]);
