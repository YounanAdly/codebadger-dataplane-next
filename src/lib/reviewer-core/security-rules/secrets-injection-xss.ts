// src/lib/reviewer-core/security-rules/secrets-injection-xss.ts
/**
 * Deterministic security checks for:
 *   Domain 1 — Secrets and credentials (15 rules)
 *   Domain 2 — Injection (31 rules)
 *   Domain 3 — XSS and browser security (15 rules)
 */

import {
  CODE_AND_CONFIG_FILES,
  DOTNET_FILES,
  GO_FILES,
  JAVA_FILES,
  JS_TS_FILES,
  JS_TS_SERVER_FILES,
  PHP_FILES,
  PY_FILES,
  RUBY_FILES,
  RUST_FILES,
  defineSecurityRules,
  hasInlineSanitizer,
  isPlaceholderValue,
  windowLines,
  windowText,
} from "./types.ts";

export const SECRETS_RULES = defineSecurityRules([
  {
    id: "sec-secret-private-key",
    name: "Hardcoded Private Key Material",
    domain: "secrets",
    cwe: ["CWE-798", "CWE-321"],
    owasp: ["A04:2025", "ASVS-5.0-V11.1"],
    capec: ["CAPEC-37"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: false,
    scanComments: true,
    ruleRef: "CWE-798 · OWASP A04:2025 · rules/common/security.md",
    description:
      "A PEM-encoded private key header was committed directly into source or configuration. Anyone with repository or artifact access can impersonate the service or decrypt traffic.",
    remediation:
      "Immediately revoke and rotate the compromised key pair, scrub it from Git history, and load private keys at runtime from a secret manager (AWS Secrets Manager, Azure Key Vault, GCP Secret Manager, or Vault) or KMS.",
    falsePositiveNotes: "Only synthetic keys generated dynamically in memory at test runtime are safe; never commit static private keys.",
    match: ({ content }) => {
      const m = content.match(/-----BEGIN\s+(?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-secret-aws-access-key",
    name: "Hardcoded AWS Access Key ID",
    domain: "secrets",
    cwe: ["CWE-798"],
    owasp: ["A04:2025", "A07:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: false,
    scanComments: true,
    ruleRef: "CWE-798 · OWASP A07:2025 · rules/common/security.md",
    description: "An AWS Access Key ID (`AKIA...` / `ASIA...`) appears hardcoded in source or configuration, exposing cloud IAM credentials.",
    remediation:
      "Revoke the key in AWS IAM immediately, audit CloudTrail for unauthorized usage, and use short-lived IAM Roles / OIDC federation instead of static access keys.",
    falsePositiveNotes: "Excludes AWS's documented example key ending in `EXAMPLE`.",
    match: ({ content }) => {
      const m = content.match(/\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/);
      if (!m || /EXAMPLE$/i.test(m[1])) return null;
      return { hit: `${m[1].slice(0, 8)}... (redacted)` };
    },
  },
  {
    id: "sec-secret-github-token",
    name: "Hardcoded GitHub Access Token",
    domain: "secrets",
    cwe: ["CWE-798"],
    owasp: ["A07:2025", "A03:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: false,
    scanComments: true,
    ruleRef: "CWE-798 · OWASP A07:2025 · rules/common/security.md",
    description: "A GitHub PAT, OAuth token, or App installation token (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`) appears hardcoded in the change.",
    remediation: "Revoke the token in GitHub Settings immediately, review repository audit logs, and inject short-lived GitHub App tokens or CI secrets via environment variables.",
    falsePositiveNotes: "Requires at least 20 token characters following an official GitHub token prefix.",
    match: ({ content }) => {
      const m = content.match(/\b((?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}))\b/);
      if (!m || /example|dummy|placeholder|xxxx/i.test(m[1])) return null;
      return { hit: `${m[1].slice(0, 8)}... (redacted)` };
    },
  },
  {
    id: "sec-secret-provider-api-key",
    name: "Hardcoded Third-Party Live API Key (Stripe / Slack / Google / OpenAI / Anthropic / SendGrid)",
    domain: "secrets",
    cwe: ["CWE-798"],
    owasp: ["A04:2025", "A07:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: true,
    scanComments: true,
    ruleRef: "CWE-798 · OWASP A04:2025 · rules/common/security.md",
    description: "A recognizable third-party live API key (Stripe, Slack, Google/Firebase, OpenAI, Anthropic, or SendGrid) is embedded directly in code.",
    remediation: "Rotate the exposed key in the provider console and load it from server-side environment variables or a secret manager.",
    falsePositiveNotes: "Excludes test/fixture paths and placeholder strings.",
    match: ({ content }) => {
      const patterns = [
        /\b((?:sk|rk)_live_[0-9A-Za-z]{16,})\b/,
        /\b(sk-live-[0-9A-Za-z]{16,})\b/,
        /\b(xox[baprs]-[0-9A-Za-z-]{16,})\b/,
        /\b(AIza[0-9A-Za-z_-]{35})\b/,
        /\b(sk-(?:proj|ant-api\d*)-[0-9A-Za-z_-]{20,})\b/,
        /\b(SG\.[0-9A-Za-z_-]{20,}\.[0-9A-Za-z_-]{20,})\b/,
      ];
      for (const pat of patterns) {
        const m = content.match(pat);
        if (m && !/example|dummy|placeholder|xxxx/i.test(m[1])) {
          return { hit: `${m[1].slice(0, 10)}... (redacted)` };
        }
      }
      return null;
    },
  },
  {
    id: "sec-secret-registry-messaging-token",
    name: "Hardcoded Package Registry / GitLab / AI / Messaging Token (npm, PyPI, GitLab, HuggingFace, Twilio, Mailgun)",
    domain: "secrets",
    cwe: ["CWE-798"],
    owasp: ["A03:2025", "A07:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: true,
    scanComments: true,
    ruleRef: "CWE-798 · OWASP A03:2025 · OWASP Secrets Management Cheat Sheet",
    description: "A hardcoded npm, PyPI, GitLab (`glpat-`), HuggingFace (`hf_`), Twilio (`SK...`), or Mailgun (`key-...`) token is committed in source or configuration.",
    remediation: "Revoke the token immediately, audit publish/API logs for unauthorized actions, and move publishing/API credentials into CI OIDC trusted publishing or a secret manager.",
    falsePositiveNotes: "Requires exact official provider prefix + minimum realistic length (or Twilio SK... API key SID in credential context); skips placeholders and test fixtures.",
    match: ({ content }) => {
      const patterns = [
        /\b(npm_[A-Za-z0-9]{30,})\b/,
        /\b(pypi-AgEI[A-Za-z0-9_-]{30,})\b/,
        /\b(glpat-[A-Za-z0-9_-]{20,})\b/,
        /\b(hf_[A-Za-z0-9]{30,})\b/,
        /\b(key-[0-9a-f]{32})\b/,
      ];
      for (const pat of patterns) {
        const m = content.match(pat);
        if (m && !/example|dummy|placeholder|xxxx/i.test(m[1])) {
          return { hit: `${m[1].slice(0, 10)}... (redacted)` };
        }
      }
      if (/twilio/i.test(content)) {
        const twilio = content.match(/\b((?:SK|AC)[0-9a-f]{32})\b/);
        if (twilio && !/example|dummy|placeholder|0{16}/i.test(twilio[1])) {
          return { hit: `${twilio[1].slice(0, 8)}... Twilio SID/Key (redacted)` };
        }
      }
      return null;
    },
  },
  {
    id: "sec-secret-azure-connection-string",
    name: "Hardcoded Azure Storage / Service Bus / CosmosDB AccountKey or SharedAccessKey",
    domain: "secrets",
    cwe: ["CWE-798"],
    owasp: ["A04:2025", "A07:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: true,
    scanComments: true,
    ruleRef: "CWE-798 · OWASP A04:2025 · Azure Security Baseline",
    description: "An Azure connection string containing an embedded `AccountKey` or `SharedAccessKey` is hardcoded in code or configuration.",
    remediation: "Rotate the Azure key immediately, migrate to Microsoft Entra Managed Identities / RBAC (`DefaultAzureCredential`), or retrieve connection strings from Azure Key Vault.",
    falsePositiveNotes: "Skips placeholder values and Azurite well-known local emulator key (`Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==`).",
    match: ({ content }) => {
      const m = content.match(/\b(?:AccountKey|SharedAccessKey)\s*=\s*([A-Za-z0-9+/=]{24,})/);
      if (!m || m[1].startsWith("Eby8vdM02xNOcqFlq") || isPlaceholderValue(m[1])) return null;
      return { hit: "Azure AccountKey/SharedAccessKey connection string (redacted)" };
    },
  },
  {
    id: "sec-secret-gcp-service-account",
    name: "Hardcoded Google Cloud Service Account Key JSON",
    domain: "secrets",
    cwe: ["CWE-798"],
    owasp: ["A04:2025", "A07:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["json", "all"],
    filePattern: /\.json$/i,
    skipTests: true,
    ruleRef: "CWE-798 · OWASP A07:2025 · GCP IAM Best Practices",
    description: "A Google Cloud Service Account JSON credential file (`\"type\": \"service_account\"` with `private_key_id` or `private_key`) is committed to the repository.",
    remediation: "Disable and delete the service account key in GCP IAM immediately, and use Workload Identity Federation or attached GCE/Cloud Run service accounts instead of JSON keys.",
    falsePositiveNotes: "Requires `\"type\": \"service_account\"` paired with `private_key_id` or `client_email` in the same file.",
    match: (ctx) => {
      if (!/"type"\s*:\s*"service_account"/.test(ctx.content)) return null;
      const keyLine = windowLines(ctx, 2, 10).find((l) => /"private_key_id"\s*:|"client_email"\s*:/.test(l.content));
      if (keyLine) {
        return { hit: "GCP service_account credential JSON", evidenceLines: [keyLine.lineNumber] };
      }
      return null;
    },
  },
  {
    id: "sec-secret-db-connection-uri",
    name: "Hardcoded Database Connection String with Credentials",
    domain: "secrets",
    cwe: ["CWE-798", "CWE-259"],
    owasp: ["A04:2025", "A07:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "internal",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: true,
    ruleRef: "CWE-798 · OWASP A04:2025 · rules/common/security.md",
    description: "A database connection URI containing embedded username and password credentials is committed in code or configuration.",
    remediation: "Rotate the database password and inject `DATABASE_URL` through runtime environment configuration or IAM database authentication.",
    falsePositiveNotes: "Ignores localhost/127.0.0.1 URIs, env-var interpolations (`${...}`), and placeholder passwords.",
    match: ({ content }) => {
      const m = content.match(
        /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|mssql|amqp):\/\/)([^:\s"'`/@]+):([^\s"'`]+)@([A-Za-z0-9._-]+(?::\d+)?)/i
      );
      if (!m) return null;
      const [, proto, , pass, host] = m;
      if (/^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|db|postgres|mysql|mongo|redis)(?::\d+)?$/i.test(host)) return null;
      if (/\$|\{|\}|<|>/.test(pass) || isPlaceholderValue(pass)) return null;
      return { hit: `${proto}<user>:<redacted>@${host}` };
    },
  },
  {
    id: "sec-secret-basic-auth-header-or-url",
    name: "Hardcoded HTTP Basic/Bearer Authorization Header or Credentialed URL",
    domain: "secrets",
    cwe: ["CWE-798", "CWE-522"],
    owasp: ["A07:2025", "A04:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: true,
    ruleRef: "CWE-798 · CWE-522 · OWASP A07:2025",
    description: "A hardcoded `Authorization: Basic/Bearer <literal>` header or credentialed `https://user:pass@host` URL is embedded in code.",
    remediation: "Load authentication tokens and credentials from environment variables or a secret store at runtime.",
    falsePositiveNotes: "Skips interpolated templates (`${...}`, `{{...}}`), localhost URLs, and placeholder strings.",
    match: ({ content }) => {
      const authHdr = content.match(/["']?Authorization["']?\s*[:=]\s*["'](?:Bearer|Basic)\s+([A-Za-z0-9._+/=-]{20,})["']/i);
      if (authHdr && !/\$|\{|\}|<|>/.test(authHdr[1]) && !isPlaceholderValue(authHdr[1])) {
        return { hit: "Hardcoded Authorization Bearer/Basic literal header (redacted)" };
      }
      const urlCred = content.match(/\bhttps?:\/\/([^:\s"'`/@]+):([^\s"'`/]+)@([A-Za-z0-9._-]+(?::\d+)?)/i);
      if (urlCred) {
        const [, , pass, host] = urlCred;
        if (!/^(?:localhost|127\.0\.0\.1|example\.com)/i.test(host) && !/\$|\{|\}|<|>/.test(pass) && !isPlaceholderValue(pass)) {
          return { hit: `Credentialed URL https://<user>:<redacted>@${host}` };
        }
      }
      return null;
    },
  },
  {
    id: "sec-secret-hardcoded-credential",
    name: "Hardcoded Secret, Password, or API Key Assignment",
    domain: "secrets",
    cwe: ["CWE-798", "CWE-259"],
    owasp: ["A07:2025", "A04:2025"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: true,
    ruleRef: "CWE-798 · OWASP A07:2025 · rules/common/security.md",
    description: "A sensitive credential variable (password, secret, JWT secret, private key, client secret, or API key) appears assigned a hardcoded literal string.",
    remediation: "Move the credential to an environment variable (`process.env.*`, `os.environ[...]`, `Configuration[...]`) or secret manager and rotate the committed value.",
    falsePositiveNotes: "Filters placeholders, env-var references, and short strings (< 10 chars).",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:api[_-]?secret|client[_-]?secret|jwt[_-]?secret|signing[_-]?secret|encryption[_-]?key|master[_-]?key|db[_-]?password|database[_-]?password|admin[_-]?password|auth[_-]?secret|webhook[_-]?secret|private[_-]?api[_-]?key|secret[_-]?key)\b\s*[:=]\s*["'`]([^"'`\s]{10,})["'`]/i
      );
      if (!m || isPlaceholderValue(m[1])) return null;
      return { hit: "Hardcoded secret assignment (value redacted)" };
    },
  },
  {
    id: "sec-secret-jwt-hardcoded-key",
    name: "Hardcoded JWT Signing or Verification Secret",
    domain: "secrets",
    cwe: ["CWE-798", "CWE-321"],
    owasp: ["A07:2025", "ASVS-5.0-V9.1"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "python"],
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    skipTests: true,
    ruleRef: "CWE-321 · OWASP A07:2025 · ASVS 5.0 V9",
    description: "`jwt.sign` / `jwt.verify` / `jwt.encode` is called with a hardcoded string literal secret, enabling token forgery.",
    remediation: "Load a high-entropy signing key (or asymmetric RS256/ES256 key pair) from environment variables or a KMS, and fail startup if unset.",
    falsePositiveNotes: "Only triggers when the second argument is a quoted string literal.",
    match: ({ content }) => {
      const m = content.match(/\bjwt\.(?:sign|verify|encode|decode)\s*\([^,]+,\s*["'`]([^"'`]{3,})["'`]/);
      return m ? { hit: "jwt sign/verify with hardcoded string literal secret" } : null;
    },
  },
  {
    id: "sec-nextjs-public-secret-env",
    name: "Secret Exposed to Browser Bundle via `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` Prefix",
    domain: "secrets",
    cwe: ["CWE-200", "CWE-798"],
    owasp: ["A04:2025", "A02:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "nextjs", "react", "vue"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: true,
    ruleRef: "CWE-200 · OWASP A04:2025 · .github/instructions/nextjs/security.instructions.md",
    description: "Environment variables prefixed with `NEXT_PUBLIC_`, `VITE_`, `NUXT_PUBLIC_`, or `REACT_APP_` are statically inlined into browser JavaScript bundles.",
    remediation: "Remove the public prefix, access the secret exclusively in server-side routes/Server Actions/backend services, and rotate the exposed credential.",
    falsePositiveNotes: "Triggers only when a public bundler prefix is paired with a secret-class suffix.",
    match: ({ content }) => {
      const m = content.match(
        /\b((?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|PASSWORD|PASSWD|SERVICE_ROLE|DATABASE_URL|SIGNING_KEY|WEBHOOK_SECRET|ENCRYPTION_KEY|AUTH_SECRET|API_SECRET)[A-Z0-9_]*)\b/
      );
      return m ? { hit: m[1] } : null;
    },
  },
  {
    id: "sec-secret-env-file-committed",
    name: "Non-Example `.env` File Containing Real Secret Values",
    domain: "secrets",
    cwe: ["CWE-798", "CWE-312"],
    owasp: ["A04:2025", "A02:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "internal",
    languages: ["env", "all"],
    filePattern: /(?:^|\/)\.env(?:\.(?:local|prod|production|staging|dev|development))?$/i,
    skipTests: true,
    ruleRef: "CWE-798 · OWASP A04:2025 · rules/common/security.md",
    description: "A non-template `.env` file committed to source control contains a non-placeholder secret, password, token, or signing key.",
    remediation: "Add `.env*` (except `.env.example`) to `.gitignore`, rotate every committed value, and inject runtime secrets via deployment environment settings.",
    falsePositiveNotes: "Ignores `.env.example`/`.env.sample`/`.env.template` files and placeholder values.",
    match: ({ content, filePath }) => {
      if (/\.(?:example|sample|template)$/i.test(filePath)) return null;
      const m = content.match(/^\s*([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|PRIVATE_KEY|TOKEN|API_KEY|DATABASE_URL))\s*=\s*["']?([^"'\s#]{10,})["']?/);
      if (!m || isPlaceholderValue(m[2])) return null;
      return { hit: `${m[1]}=<redacted> in committed ${filePath}` };
    },
  },
  {
    id: "sec-secret-sensitive-logging",
    name: "Sensitive Credential or Authorization Token Logged",
    domain: "secrets",
    cwe: ["CWE-532"],
    owasp: ["A09:2025", "A04:2025", "ASVS-5.0-V16.4"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["javascript", "typescript", "python", "java", "go", "php", "ruby", "csharp"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|kt|go|php|rb|cs|dart|swift)$/i,
    skipTests: true,
    ruleRef: "CWE-532 · OWASP A09:2025 · ASVS 5.0 V16.4",
    description: "A logging statement directly writes a password, Authorization header, JWT, refresh/access token, or API secret to logs where operators and log aggregators can read it.",
    remediation: "Redact or omit sensitive fields before logging (log only opaque correlation IDs, user IDs, or boolean presence flags).",
    falsePositiveNotes: "Requires a direct logger call referencing an explicit credential variable or `headers.authorization` (ignores messages that merely mention words like 'password reset sent' without interpolating the credential variable).",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:console\.(?:log|info|debug|warn|error)|logger\.(?:info|debug|warn|error)|logging\.(?:info|debug|warning|error)|Log\.[divwe]|fmt\.Print(?:ln|f)?|print)\s*\([^)]*(?:req\.headers(?:\.authorization|\[["']authorization["']\])|(?:\$\{|\{|,\s*)(?:password|passwd|accessToken|refreshToken|apiSecret|clientSecret|privateKey|jwtSecret|creditCard|authToken)\b)/i
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-secret-url-query-token",
    name: "Sensitive Token or Password Passed in URL Query String",
    domain: "secrets",
    cwe: ["CWE-598"],
    owasp: ["A04:2025", "A07:2025", "ASVS-5.0-V12.2"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "go", "java", "php", "ruby", "dart", "swift"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|go|java|php|rb|dart|swift)$/i,
    skipTests: true,
    ruleRef: "CWE-598 · OWASP A04:2025 · ASVS 5.0 V12.2",
    description: "Passing `access_token`, `api_key`, `password`, or `client_secret` in a URL query string exposes the secret in browser history, server/proxy access logs, and `Referer` headers.",
    remediation: "Send credentials in `Authorization: Bearer` headers or encrypted POST request bodies over HTTPS — never in URL query parameters.",
    falsePositiveNotes: "Triggers only when a URL string directly embeds sensitive query parameter names with interpolated values.",
    match: ({ content }) => {
      const m = content.match(/[?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret|private[_-]?key)=(?:\$\{[^}]+\}|\{[^}]+\}|["']?\s*\+\s*[A-Za-z_])/i);
      return m ? { hit: m[0].slice(0, 90) } : null;
    },
  },
]);

export const INJECTION_RULES = defineSecurityRules([
  {
    id: "sec-sqli-js-template",
    name: "SQL Injection via Template Literal Interpolation (JS/TS)",
    domain: "injection",
    cwe: ["CWE-89"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-66"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_SERVER_FILES,
    skipTests: true,
    ruleRef: "CWE-89 · CAPEC-66 · OWASP A05:2025 · .github/instructions/nodejs/security.instructions.md",
    description: "A SQL statement is constructed using a JS/TS template literal (`${...}`) passed to a raw database execution method.",
    remediation: "Use parameterized placeholders (`$1, $2` in `pg`, `?` in `mysql2`/`sqlite3`, or Prisma tagged templates ``prisma.$queryRaw`SELECT ... WHERE id = ${id}` ``).",
    falsePositiveNotes: "Skips safe tagged templates (`prisma.$queryRaw\\`...\\``, `sql\\`...\\``) which automatically parameterize interpolated expressions.",
    match: ({ content }) => {
      if (/(?:^|[^\w$])(?:\$queryRaw|\$executeRaw|sql|Prisma\.sql)\s*`/.test(content)) return null;
      const m = content.match(
        /(?:^|[^\w$])(?:query|execute|run|all|get|exec|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*`[^`]*(?:\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE)\b)[^`]*\$\{[^}]+\}[^`]*`/i
      );
      return m ? { hit: m[0].trim().slice(0, 110) } : null;
    },
  },
  {
    id: "sec-sqli-js-concat",
    name: "SQL Injection via String Concatenation (JS/TS)",
    domain: "injection",
    cwe: ["CWE-89"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-66"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_SERVER_FILES,
    skipTests: true,
    ruleRef: "CWE-89 · CAPEC-66 · OWASP A05:2025 · .github/instructions/nodejs/security.instructions.md",
    description: "A SQL query is assembled via `+` string concatenation inside a database query call.",
    remediation: "Replace string concatenation with bound parameters (`db.query('SELECT * FROM users WHERE id = $1', [userId])`) or a typed ORM query builder.",
    falsePositiveNotes: "Separates double- and single-quoted strings so embedded SQL quotes don't break detection.",
    match: ({ content }) => {
      const m = content.match(
        /(?:^|[^\w$])(?:query|execute|run|all|get|exec|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\([^)]*(?:"[^"]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"]*"|'[^']*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^']*')\s*\+\s*(?!["'`])[A-Za-z_$]/i
      );
      return m ? { hit: m[0].trim().slice(0, 110) } : null;
    },
  },
  {
    id: "sec-sqli-prisma-raw-unsafe",
    name: "Unsafe Raw Prisma Query (`$queryRawUnsafe` / `$executeRawUnsafe`)",
    domain: "injection",
    cwe: ["CWE-89"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-66"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "authenticated",
    languages: ["javascript", "typescript"],
    frameworks: ["prisma"],
    filePattern: JS_TS_SERVER_FILES,
    skipTests: true,
    ruleRef: "CWE-89 · OWASP A05:2025 · Prisma Security Guidance",
    description: "`$queryRawUnsafe` or `$executeRawUnsafe` bypasses Prisma's tagged-template parameterization and is prone to SQL injection.",
    remediation: "Use Prisma's safe tagged template ``prisma.$queryRaw`SELECT ... WHERE id = ${id}` `` or typed Prisma Client methods.",
    falsePositiveNotes: "Skips pure static string literals passed with explicit positional parameter arguments.",
    match: ({ content }) => {
      const m = content.match(/\.\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(\s*(?:`[^`]*\$\{|[^"'`\s][^,)]*|["'][^"']*["']\s*\+)/);
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-sqli-python-format",
    name: "SQL Injection via String Formatting (Python)",
    domain: "injection",
    cwe: ["CWE-89"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-66"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["python"],
    filePattern: PY_FILES,
    skipTests: true,
    ruleRef: "CWE-89 · CAPEC-66 · OWASP A05:2025 · .github/instructions/python/security.instructions.md",
    description: "A SQL query is built with Python f-strings, `.format()`, `%` formatting, or `+` concatenation instead of DB-API parameter bindings.",
    remediation: "Pass parameters separately to `cursor.execute('SELECT * FROM orders WHERE user_id = %s', (user_id,))` or use SQLAlchemy `text('... :uid').bindparams(uid=user_id)` / Django ORM.",
    falsePositiveNotes: "Requires actual SQL clause structure (`SELECT ... FROM`, `INSERT INTO`, `UPDATE ... SET`, `DELETE FROM`) so ordinary English f-strings containing words like 'SELECT' never trigger; skips parameterized `cursor.execute('SELECT ... %s', (param,))`.",
    match: ({ content }) => {
      const sqlClause = "(?:\\bSELECT\\b[^\"']*?\\bFROM\\b|\\bINSERT\\s+INTO\\b|\\bUPDATE\\s+[A-Za-z_][\\w.]*\\s+SET\\b|\\bDELETE\\s+FROM\\b)";
      const fstringSql = content.match(
        new RegExp(`\\bf(?:"[^"]*${sqlClause}[^"]*\\{[^}]+\\}[^"]*"|'[^']*${sqlClause}[^']*\\{[^}]+\\}[^']*')`, "i")
      );
      if (fstringSql) return { hit: fstringSql[0].slice(0, 110) };
      const formatOrConcat = content.match(
        new RegExp(
          `\\b(?:execute|executemany|raw|text)\\s*\\(\\s*(?:"[^"]*${sqlClause}[^"]*"|'[^']*${sqlClause}[^']*')\\s*(?:\\.format\\s*\\(|%\\s*[(A-Za-z_]|\\+\\s*(?!["'])[A-Za-z_])`,
          "i"
        )
      );
      return formatOrConcat ? { hit: formatOrConcat[0].slice(0, 110) } : null;
    },
  },
  {
    id: "sec-sqli-java-concat",
    name: "SQL Injection via String Concatenation (Java)",
    domain: "injection",
    cwe: ["CWE-89"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-66"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["java"],
    filePattern: JAVA_FILES,
    skipTests: true,
    ruleRef: "CWE-89 · CAPEC-66 · OWASP A05:2025 · .github/instructions/java/security.instructions.md",
    description: "A JDBC/JPA SQL query is built using `+` string concatenation or `String.format`.",
    remediation: "Use `PreparedStatement` with `?` placeholders (`ps.setString(1, value)`) or Spring Data JPA named parameters (`@Param`).",
    falsePositiveNotes: "Only triggers when a SQL keyword is combined with string concatenation or `String.format` in a query call.",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:executeQuery|executeUpdate|execute|createNativeQuery|createQuery|queryForObject|queryForList)\s*\([^)]*(?:"[^"]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"]*"\s*\+\s*(?!")[A-Za-z_]|String\.format\s*\(\s*"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b)/i
      );
      return m ? { hit: m[0].slice(0, 110) } : null;
    },
  },
  {
    id: "sec-sqli-kotlin-concat",
    name: "SQL Injection via String Template Interpolation (Kotlin)",
    domain: "injection",
    cwe: ["CWE-89"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-66"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["kotlin"],
    filePattern: /\.kts?$/i,
    skipTests: true,
    ruleRef: "CWE-89 · CAPEC-66 · OWASP A05:2025 · .github/instructions/kotlin/security.instructions.md",
    description: "A Kotlin SQL query interpolates `$var` or `${expr}` directly inside a SQL string passed to JDBC, Room `rawQuery`, or Exposed `exec`.",
    remediation: "Use Room `@Query` with `:param` bindings, `PreparedStatement`, or Exposed parameterized DSL queries.",
    falsePositiveNotes: "Requires both a SQL DML verb and Kotlin `$` interpolation inside a query execution call.",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:rawQuery|execSQL|executeQuery|executeUpdate|exec|createNativeQuery)\s*\(\s*"[^"]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"]*\$(?:\{[^}]+\}|[A-Za-z_]\w*)[^"]*"/i
      );
      return m ? { hit: m[0].slice(0, 110) } : null;
    },
  },
  {
    id: "sec-sqli-dotnet-raw",
    name: "SQL Injection via Interpolated/Concatenated Raw SQL (.NET/C#)",
    domain: "injection",
    cwe: ["CWE-89"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-66"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["csharp", "dotnet"],
    filePattern: DOTNET_FILES,
    skipTests: true,
    ruleRef: "CWE-89 · CAPEC-66 · OWASP A05:2025 · .github/instructions/dotnet/security.instructions.md",
    description: 'EF Core `FromSqlRaw`/`ExecuteSqlRaw` or `SqlCommand` receives an interpolated (`$"..."`) or concatenated SQL string, bypassing automatic parameterization.',
    remediation: 'Use `FromSqlInterpolated($"SELECT ... WHERE Id = {id}")` / `ExecuteSqlInterpolatedAsync`, EF LINQ queries, or `SqlParameter` bindings.',
    falsePositiveNotes: "`FromSqlInterpolated` and `FromSql` (EF Core 7+) are safe and excluded.",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|SqlCommand)\s*\(\s*(?:\$@?"[^"]*\{[^}]+\}|"[^"]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"]*"\s*\+\s*(?!")[A-Za-z_])/i
      );
      return m ? { hit: m[0].slice(0, 110) } : null;
    },
  },
  {
    id: "sec-sqli-php-concat",
    name: "SQL Injection via Unbound Variable in Query (PHP)",
    domain: "injection",
    cwe: ["CWE-89"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-66"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["php"],
    filePattern: PHP_FILES,
    skipTests: true,
    ruleRef: "CWE-89 · CAPEC-66 · OWASP A05:2025 · .github/instructions/php/security.instructions.md",
    description: "A PHP database query interpolates or concatenates a `$variable` directly into SQL.",
    remediation: "Use PDO prepared statements (`$stmt = $pdo->prepare('SELECT ... WHERE id = ?'); $stmt->execute([$id]);`) or Laravel `DB::select('... WHERE id = ?', [$id])`.",
    falsePositiveNotes: "Requires both a SQL keyword and a PHP `$variable` interpolated/concatenated in the query string.",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:mysqli_query|DB::(?:select|insert|update|delete|statement|raw)|->(?:query|exec|whereRaw|selectRaw|orderByRaw))\s*\([^)]*(?:"[^"]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"]*\$[A-Za-z_]|(?:"[^"]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"]*"|'[^']*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^']*')\s*\.\s*\$)/i
      );
      return m ? { hit: m[0].slice(0, 110) } : null;
    },
  },
  {
    id: "sec-sqli-go-fmt",
    name: "SQL Injection via `fmt.Sprintf` or Concatenation (Go)",
    domain: "injection",
    cwe: ["CWE-89"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-66"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["go"],
    filePattern: GO_FILES,
    skipTests: true,
    ruleRef: "CWE-89 · CAPEC-66 · OWASP A05:2025 · .github/instructions/go/security.instructions.md",
    description: "A Go `database/sql` call formats or concatenates dynamic values into a SQL query string.",
    remediation: 'Pass arguments as bind parameters: `db.QueryContext(ctx, "SELECT * FROM users WHERE id = $1", id)`.',
    falsePositiveNotes: "Triggers only when `fmt.Sprintf` or `+` builds a SQL query inside `Query`/`Exec`/`QueryRow`.",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:Query|QueryContext|QueryRow|QueryRowContext|Exec|ExecContext)\s*\([^)]*(?:fmt\.Sprintf\s*\(\s*(?:"[^"]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b|`[^`]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b)|(?:"[^"]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"]*"|`[^`]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^`]*`)\s*\+\s*(?!["`])[A-Za-z_])/i
      );
      return m ? { hit: m[0].slice(0, 110) } : null;
    },
  },
  {
    id: "sec-sqli-ruby-interp",
    name: "SQL Injection via String Interpolation (Ruby/Rails)",
    domain: "injection",
    cwe: ["CWE-89"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-66"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["ruby"],
    filePattern: RUBY_FILES,
    skipTests: true,
    ruleRef: "CWE-89 · CAPEC-66 · OWASP A05:2025 · .github/instructions/ruby/security.instructions.md",
    description: "An ActiveRecord query method (`where`, `find_by_sql`, `order`, `having`, `select`, `execute`) interpolates dynamic input via `#{...}`.",
    remediation: "Use hash conditions (`User.where(email: params[:email])`) or placeholder arrays (`User.where('email = ?', params[:email])`).",
    falsePositiveNotes: "Requires `#{...}` interpolation directly inside an ActiveRecord query string.",
    match: ({ content }) => {
      const m = content.match(
        /\.(?:where|find_by_sql|order|having|group|execute|select|delete_by|update_all)\s*\(\s*"[^"]*#\{[^}]+\}[^"]*"/
      );
      return m ? { hit: m[0].slice(0, 110) } : null;
    },
  },
  {
    id: "sec-sqli-rust-format",
    name: "SQL Injection via `format!` Macro in Rust Database Query",
    domain: "injection",
    cwe: ["CWE-89"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-66"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["rust"],
    filePattern: RUST_FILES,
    skipTests: true,
    ruleRef: "CWE-89 · CAPEC-66 · OWASP A05:2025 · .github/instructions/rust/security.instructions.md",
    description: "A SQL statement is constructed using Rust's `format!(...)` macro instead of bound query parameters (SQLx `.bind()`, rusqlite `params![]`, Diesel DSL).",
    remediation: "Use parameterized queries: `sqlx::query(\"SELECT * FROM users WHERE id = $1\").bind(id)` or `conn.query_row(\"SELECT ... WHERE id = ?1\", [id], ...)`.",
    falsePositiveNotes: "Triggers only when `format!` contains a SQL DML verb and `{}` formatting.",
    match: ({ content }) => {
      const m = content.match(/\bformat!\s*\(\s*"[^"]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"]*\{[^}]*\}[^"]*"/i);
      return m ? { hit: m[0].slice(0, 110) } : null;
    },
  },
  {
    id: "sec-sqli-order-by-dynamic",
    name: "SQL Injection via Unvalidated Dynamic `ORDER BY` / `GROUP BY` Clause",
    domain: "injection",
    cwe: ["CWE-89"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-66"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "ruby", "php"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|rb|php)$/i,
    skipTests: true,
    ruleRef: "CWE-89 · OWASP A05:2025 · OWASP SQL Injection Prevention Cheat Sheet",
    description: "SQL identifiers in `ORDER BY` / `GROUP BY` cannot be bound as value parameters; interpolating request sort columns directly enables blind SQL injection.",
    remediation: "Map user sort parameters through a strict server-side allow-list dictionary (`const ALLOWED_SORT = { name: 'name', date: 'created_at' }`) before building `ORDER BY`.",
    falsePositiveNotes: "Triggers when `ORDER BY`, `GROUP BY`, `.order(`, or `.group(` directly receives `req.query`/`req.body`/`request.args`/`params[:`.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\b(?:ORDER|GROUP)\s+BY\s+(?:\$\{[^}]*req\.|\{[^}]*request\.|["']?\s*\+\s*req\.)|\.(?:order|group)\s*\(\s*(?:params\[|req\.(?:query|body)))/i
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-nosqli-mongo-where",
    name: "NoSQL Injection (`$where` or Unvalidated Request Object in Query)",
    domain: "injection",
    cwe: ["CWE-943"],
    owasp: ["A05:2025", "API8:2023"],
    capec: ["CAPEC-676"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "python"],
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    skipTests: true,
    ruleRef: "CWE-943 · OWASP A05:2025 · rules/common/security.md",
    description: "Using MongoDB `$where` executes arbitrary JS in the DB engine, and passing raw `req.body`/`req.query` objects into `.find()`/`.findOne()` allows operator injection (`$ne`, `$gt`, `$regex`).",
    remediation: "Remove `$where` and validate/coerce every query field explicitly to primitive types (e.g., Zod `z.string()`) before constructing MongoDB filters.",
    falsePositiveNotes: "Checks for explicit `$where` usage or direct `req.body`/`req.query` passed as the entire filter object.",
    match: ({ content }) => {
      if (/["']\$where["']\s*:/.test(content)) return { hit: "$where MongoDB JavaScript operator" };
      const rawReq = content.match(/\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|deleteOne|deleteMany|updateOne)\s*\(\s*req\.(?:body|query)\s*[,)]/);
      return rawReq ? { hit: rawReq[0] } : null;
    },
  },
  {
    id: "sec-cmdi-js-exec",
    name: "OS Command Injection Risk in Node.js Child Process",
    domain: "injection",
    cwe: ["CWE-78"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-88"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_SERVER_FILES,
    skipTests: true,
    ruleRef: "CWE-78 · CAPEC-88 · OWASP A05:2025 · .github/instructions/nodejs/security.instructions.md",
    description: "`exec` / `execSync` invokes a system shell; interpolating variables or passing `shell: true` to `spawn`/`execFile` allows shell metacharacters to execute arbitrary OS commands.",
    remediation: "Use `execFile` / `execFileSync` / `spawn` with a fixed executable path and explicit argument array (`shell: false`), validating dynamic arguments against a strict allow-list.",
    falsePositiveNotes: "Skips `RegExp.exec(` calls and always flags `shell: true` with `spawn`/`execFile`.",
    match: ({ content }) => {
      if (/\b(?:spawn|spawnSync|execFile|execFileSync)\s*\([^)]*shell\s*:\s*true/.test(content)) {
        return { hit: "spawn/execFile with shell: true" };
      }
      const m = content.match(
        /(?:^|[^\w.])(?:child_process\.)?(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|["'][^"']*["']\s*\+\s*(?!["'`])[A-Za-z_$])/
      );
      return m ? { hit: m[0].trim().slice(0, 100) } : null;
    },
  },
  {
    id: "sec-cmdi-python-shell",
    name: "OS Command Injection via `shell=True` or `os.system` (Python)",
    domain: "injection",
    cwe: ["CWE-78"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-88"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["python"],
    filePattern: PY_FILES,
    skipTests: true,
    ruleRef: "CWE-78 · CAPEC-88 · OWASP A05:2025 · .github/instructions/python/security.instructions.md",
    description: "Spawning commands via `subprocess.*(..., shell=True)`, `os.system()`, or `os.popen()` passes strings through a shell interpreter.",
    remediation: "Use `subprocess.run(['cmd', arg1, arg2], shell=False, check=True)` with an explicit argument list.",
    falsePositiveNotes: "Flags `shell=True` in subprocess calls and dynamic arguments to `os.system`/`os.popen`.",
    match: ({ content }) => {
      if (/\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^)]*shell\s*=\s*True\b/.test(content)) {
        return { hit: "subprocess with shell=True" };
      }
      const osExec = content.match(/\bos\.(?:system|popen)\s*\(\s*(?:f["']|[^)"']*\+|[^)"']*\.format\(|[A-Za-z_]\w*)/);
      return osExec ? { hit: osExec[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-cmdi-php-exec",
    name: "OS Command Injection Risk (PHP)",
    domain: "injection",
    cwe: ["CWE-78"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-88"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["php"],
    filePattern: PHP_FILES,
    skipTests: true,
    ruleRef: "CWE-78 · CAPEC-88 · OWASP A05:2025 · .github/instructions/php/security.instructions.md",
    description: "A PHP shell execution function (`exec`, `shell_exec`, `system`, `passthru`, `proc_open`, `popen`) receives a dynamic `$variable` without escaping.",
    remediation: "Use Symfony Process with an argument array (`new Process(['cmd', $arg])`) or escape every argument with `escapeshellarg()` and allow-list validation.",
    falsePositiveNotes: "Skips lines where `escapeshellarg(` is already applied.",
    match: ({ content }) => {
      if (/escapeshellarg\s*\(/.test(content)) return null;
      const m = content.match(/(?:^|[^>\w])(?:exec|shell_exec|system|passthru|proc_open|popen)\s*\([^)]*\$[A-Za-z_]/);
      return m ? { hit: m[0].trim().slice(0, 100) } : null;
    },
  },
  {
    id: "sec-cmdi-go-java-ruby",
    name: "OS Command Injection via Shell Invocation (Go / Java / Ruby)",
    domain: "injection",
    cwe: ["CWE-78"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-88"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["go", "java", "ruby"],
    filePattern: /\.(?:go|java|rb)$/i,
    skipTests: true,
    ruleRef: "CWE-78 · CAPEC-88 · OWASP A05:2025 · rules/common/security.md",
    description: "Executing a subshell (`sh -c`) or concatenating/interpolating variables into `Runtime.getRuntime().exec()` or Ruby `system()`/`exec()` enables command injection.",
    remediation: "Invoke the target binary directly with separate argument array elements without invoking a shell.",
    falsePositiveNotes: "Targets explicit shell flags (`-c`) or dynamic concatenation/interpolation in process execution.",
    match: ({ content, filePath }) => {
      if (/\.go$/i.test(filePath)) {
        const m = content.match(/\bexec\.Command(?:Context)?\s*\([^)]*["'](?:\/bin\/)?(?:ba)?sh["']\s*,\s*["']-c["']\s*,\s*(?!["'][^+]*["']\s*\))/);
        return m ? { hit: m[0].slice(0, 100) } : null;
      }
      if (/\.java$/i.test(filePath)) {
        const m = content.match(/Runtime\.getRuntime\(\)\.exec\s*\([^)]*\+\s*(?!")[A-Za-z_]/);
        return m ? { hit: m[0].slice(0, 100) } : null;
      }
      if (/\.rb$/i.test(filePath)) {
        const m = content.match(/\b(?:system|exec|Open3\.capture[23]|IO\.popen)\s*\(\s*"[^"]*#\{[^}]+\}/);
        return m ? { hit: m[0].slice(0, 100) } : null;
      }
      return null;
    },
  },
  {
    id: "sec-injection-dotnet-process-shell",
    name: "OS Command Injection via Shell Execution (.NET/C#)",
    domain: "injection",
    cwe: ["CWE-78"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-88"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["csharp", "dotnet"],
    filePattern: DOTNET_FILES,
    skipTests: true,
    ruleRef: "CWE-78 · OWASP A05:2025 · .github/instructions/dotnet/security.instructions.md",
    description: "Spawning `Process.Start` with `cmd.exe /c` / `/bin/sh -c` and dynamic arguments, request-controlled executable input, or `UseShellExecute = true` with dynamic `FileName`/`Arguments` allows shell command injection.",
    remediation: "Set `UseShellExecute = false`, pass a fixed executable in `FileName`, and populate `ProcessStartInfo.ArgumentList.Add(arg)` individually.",
    falsePositiveNotes: "A bare `UseShellExecute = true` on a fixed executable without dynamic arguments is not reported; flags shell interpolation, request-controlled executable input, and shell execution with dynamic `FileName`/`Arguments`.",
    match: (ctx) => {
      const { content } = ctx;
      const shell = content.match(
        /Process\.Start\s*\([^)]*(?:cmd(?:\.exe)?|\/bin\/(?:ba)?sh)[^)]*(?:\$"|\+\s*(?!")[A-Za-z_])/i
      );
      if (shell) return { hit: shell[0].slice(0, 100) };
      const dynamicStart = content.match(
        /Process\.Start\s*\([^)]*(?:Request\.(?:Query|Form|Body|RouteValues)|HttpContext\.Request\.(?:Query|Form|Body|RouteValues))/i
      );
      if (dynamicStart) return { hit: dynamicStart[0].slice(0, 100) };
      if (/\bUseShellExecute\s*=\s*true\b/i.test(content)) {
        const nearby = windowText(ctx, 4, 4);
        if (/(?:FileName|Arguments)\s*=\s*[^;\n]*(?:\$"|\+\s*(?!")[A-Za-z_]|Request\.|HttpContext\.Request\.)/i.test(nearby)) {
          return { hit: "UseShellExecute = true with dynamic FileName/Arguments" };
        }
      }
      return null;
    },
  },
  {
    id: "sec-codei-js-eval",
    name: "Dynamic Code Injection (`eval` / `new Function` / `vm`)",
    domain: "injection",
    cwe: ["CWE-94", "CWE-95"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-242"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_FILES,
    skipTests: true,
    ruleRef: "CWE-94 · CAPEC-242 · OWASP A05:2025 · rules/common/security.md",
    description: "`eval()`, `new Function()`, or `vm.runIn*Context()` executes strings as JavaScript code. Node.js `vm` is explicitly not a security sandbox.",
    remediation: "Replace `eval`/`new Function` with `JSON.parse()`, an explicit lookup map, or a safe non-executing expression parser.",
    falsePositiveNotes: "Skips comments, prose documentation, backtick mentions, and empty `eval()` citations.",
    match: ({ content }) => {
      const m = content.match(/(?:^|[^\w.`])(?:eval\s*\(\s*(?!\s*\))|new\s+Function\s*\(\s*(?!\s*\))|vm\.runIn(?:New|This)?Context\s*\()/);
      return m ? { hit: m[0].trim() } : null;
    },
  },
  {
    id: "sec-injection-js-settimeout-string",
    name: "Code Injection via String-Evaluated `setTimeout` / `setInterval`",
    domain: "injection",
    cwe: ["CWE-95"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-242"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_FILES,
    skipTests: true,
    ruleRef: "CWE-95 · OWASP A05:2025 · MDN setTimeout Security",
    description: "Passing a dynamic string (`setTimeout(\`...${x}\`, ms)`) evaluates it like `eval()`, enabling script/code injection.",
    remediation: "Always pass a function reference or arrow function (`setTimeout(() => handler(arg), ms)`) instead of a string.",
    falsePositiveNotes: "Triggers only when the first argument to `setTimeout`/`setInterval` is a template literal with interpolation or concatenated string.",
    match: ({ content }) => {
      const m = content.match(/\b(?:setTimeout|setInterval)\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|["'][^"']*["']\s*\+)/);
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-codei-python-eval",
    name: "Dynamic Code Injection (`eval` / `exec`) in Python",
    domain: "injection",
    cwe: ["CWE-94", "CWE-95"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-242"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["python"],
    filePattern: PY_FILES,
    skipTests: true,
    ruleRef: "CWE-94 · OWASP A05:2025 · .github/instructions/python/security.instructions.md",
    description: "Python `eval()` / `exec()` executes arbitrary Python bytecode and allows trivial sandbox escape to OS command execution.",
    remediation: "Use `ast.literal_eval()` for safe Python literal parsing, `json.loads()` for JSON, or a declarative dispatch dictionary.",
    falsePositiveNotes: "Excludes `ast.literal_eval(` and PyTorch `model.eval()`.",
    match: ({ content }) => {
      if (/\bast\.literal_eval\s*\(/.test(content) || /\.eval\s*\(/.test(content)) return null;
      const m = content.match(/(?:^|[^\w.])(?:eval|exec)\s*\(\s*(?!\s*\))/);
      return m ? { hit: m[0].trim() } : null;
    },
  },
  {
    id: "sec-injection-php-eval-preg",
    name: "Dynamic Code Injection (`eval` / `assert` / `create_function` / `preg_replace /e`) in PHP",
    domain: "injection",
    cwe: ["CWE-94", "CWE-95"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-242"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["php"],
    filePattern: PHP_FILES,
    skipTests: true,
    ruleRef: "CWE-94 · OWASP A05:2025 · .github/instructions/php/security.instructions.md",
    description: "Using PHP `eval()`, `create_function()`, `assert($var)`, or `preg_replace` with the `/e` modifier executes dynamic strings as PHP code.",
    remediation: "Replace dynamic evaluation with explicit function dispatch maps, closures (`preg_replace_callback`), or safe data parsers.",
    falsePositiveNotes: "Matches PHP dynamic code evaluation sinks with dynamic arguments.",
    match: ({ content }) => {
      const m = content.match(/(?:^|[^>\w])(?:eval\s*\([^)]*\$|create_function\s*\(|assert\s*\(\s*\$|preg_replace\s*\(\s*["']\/[^"']*\/[a-z]*e[a-z]*["'])/);
      return m ? { hit: m[0].trim().slice(0, 100) } : null;
    },
  },
  {
    id: "sec-injection-ruby-eval-send",
    name: "Code Injection / Unsafe Dynamic Dispatch (`eval` / `send` / `constantize`) in Ruby",
    domain: "injection",
    cwe: ["CWE-94", "CWE-470"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-242"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["ruby"],
    filePattern: RUBY_FILES,
    skipTests: true,
    ruleRef: "CWE-94 · CWE-470 · OWASP A05:2025 · .github/instructions/ruby/security.instructions.md",
    description: "Calling `eval`/`instance_eval`/`class_eval` on dynamic input or passing `params[...]` to `send`/`public_send`/`constantize` enables remote code execution.",
    remediation: "Use an explicit allow-list map from user keys to permitted Ruby classes or methods instead of dynamic reflection/eval.",
    falsePositiveNotes: "Targets dynamic `eval` and `params[...]` flowing into `send`/`constantize`.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\b(?:eval|instance_eval|class_eval|module_eval)\s*\(\s*(?!["'][^#]*["']\s*\))|\.(?:public_)?send\s*\(\s*params\[|params\[[^\]]+\]\.(?:safe_)?constantize\b)/
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-ssti-template",
    name: "Server-Side Template Injection (SSTI)",
    domain: "injection",
    cwe: ["CWE-1336", "CWE-94"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-242"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["python", "javascript", "typescript"],
    filePattern: /\.(?:py|[cm]?[jt]sx?)$/i,
    skipTests: true,
    ruleRef: "CWE-1336 · OWASP A05:2025 · rules/common/security.md",
    description: "Dynamic/user-controlled content is compiled directly as a template string (`render_template_string`, `jinja2.Template`, `ejs.render`, `pug.render`).",
    remediation: "Store templates in static files on disk and pass untrusted data exclusively as template context variables.",
    falsePositiveNotes: "Skips pure static template literals and Python's standard `string.Template` (non-executing placeholder substitution).",
    match: (ctx) => {
      const { content, filePath, fileLines } = ctx;
      if (/\.py$/i.test(filePath)) {
        if (/\bstring\.Template\s*\(|\.(?:safe_)?substitute\s*\(/.test(content)) return null;
        const usesStdlibStringTemplate = fileLines.some((l) => /\bfrom\s+string\s+import\b[^#\n]*\bTemplate\b/.test(l.content));
        if (usesStdlibStringTemplate && !/\b(?:render_template_string|jinja2\.Template|mako\.template\.Template|from_string)\s*\(/.test(content)) {
          return null;
        }
        const m = content.match(
          /\b(?:render_template_string|(?:jinja2|mako\.template)\.Template|from_string)\s*\(\s*(?:f["']|[^)"']*(?:\+|\.format\(|request\.|[A-Za-z_]\w*))/
        );
        if (m && !/\b(?:render_template_string|(?:jinja2|mako\.template)\.Template|from_string)\s*\(\s*["'][^"'{}]*["']\s*[,)]/.test(content)) {
          return { hit: m[0].slice(0, 100) };
        }
        // Bare Template(...) only when a template engine (jinja2/mako/django.template) is imported in file
        const importsTemplateEngine = fileLines.some((l) => /\b(?:jinja2|mako|django\.template)\b/.test(l.content));
        if (importsTemplateEngine) {
          const bare = content.match(/\bTemplate\s*\(\s*(?:f["']|[^)"']*(?:\+|\.format\(|request\.|[A-Za-z_]\w*))/);
          if (bare && !/\bTemplate\s*\(\s*["'][^"'{}]*["']\s*[,)]/.test(content)) {
            return { hit: bare[0].slice(0, 100) };
          }
        }
      } else {
        const m = content.match(/\b(?:ejs|pug|nunjucks|handlebars)\.(?:render|renderString|compile)\s*\([^)]*req\.(?:body|query|params)/);
        return m ? { hit: m[0].slice(0, 100) } : null;
      }
      return null;
    },
  },
  {
    id: "sec-proto-pollution",
    name: "Prototype Pollution Risk via Unvalidated Object Key Assignment",
    domain: "injection",
    cwe: ["CWE-1321"],
    owasp: ["A05:2025", "A08:2025"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_SERVER_FILES,
    skipTests: true,
    ruleRef: "CWE-1321 · OWASP Prototype Pollution Prevention",
    description: "Deep-merging unvalidated request objects (`_.merge(target, req.body)`) without blocking `__proto__`, `constructor`, and `prototype` can pollute `Object.prototype`.",
    remediation: "Validate input against an explicit schema (Zod/Valibot) stripping unknown keys, use `Object.create(null)` or `Map`, and reject `__proto__`/`constructor`/`prototype`.",
    falsePositiveNotes: "Flags direct `_.merge`/`merge`/`defaultsDeep` with `req.body`/`req.query`.",
    match: ({ content }) => {
      const m = content.match(/\b(?:_|lodash)?\.?(?:merge|mergeWith|defaultsDeep|set)\s*\([^,]+,\s*req\.(?:body|query)\b/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-injection-ldap",
    name: "LDAP Injection via Unescaped Filter Interpolation",
    domain: "injection",
    cwe: ["CWE-90"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-136"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "java", "csharp", "php"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|cs|php)$/i,
    skipTests: true,
    ruleRef: "CWE-90 · CAPEC-136 · OWASP A05:2025",
    description: "An LDAP search filter (`(uid=...)`, `(cn=...)`, `(sAMAccountName=...)`) is built by interpolating or concatenating dynamic variables without RFC 4515 escaping.",
    remediation: "Escape all dynamic values with an RFC 4515 LDAP filter escaper (`ldap.filter.escape_filter_chars`, Spring `LdapEncoder.filterEncode`).",
    falsePositiveNotes: "Skips lines where an LDAP escape helper is visible.",
    match: ({ content }) => {
      if (/escape_filter_chars|filterEncode|escapeLdap|ldapEscape/i.test(content)) return null;
      const m = content.match(
        /\(\s*(?:uid|cn|sAMAccountName|mail|userPrincipalName|objectClass)\s*=\s*(?:\$\{[^}]+\}|\{[^}]+\}|["']\s*\+\s*[A-Za-z_]|%s|\$[A-Za-z_])/i
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-injection-xpath",
    name: "XPath Injection via Dynamic Query Concatenation",
    domain: "injection",
    cwe: ["CWE-643"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-83"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "java", "csharp", "php"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|cs|php)$/i,
    skipTests: true,
    ruleRef: "CWE-643 · CAPEC-83 · OWASP WSTG-INPV-09",
    description: "An XPath expression is constructed via string concatenation/interpolation, allowing attackers to bypass XPath authentication checks or extract the full XML document.",
    remediation: "Use parameterized XPath variables (`XPathVariableResolver` in Java, `lxml` keyword variables `tree.xpath('//user[name=$n]', n=name)` in Python) or strictly allow-list input.",
    falsePositiveNotes: "Triggers only when an XPath evaluation method receives a dynamically interpolated/concatenated XPath string.",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:xpath|selectNodes|SelectNodes|selectSingleNode|SelectSingleNode|xpath\.evaluate)\s*\(\s*(?:`[^`]*\/\/[^`]*\$\{|f(?:"[^"]*\/\/[^"]*\{|'[^']*\/\/[^']*\{)|(?:"[^"]*\/\/[^"]*"|'[^']*\/\/[^']*')\s*(?:\+|\.format\())/i
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-injection-header-crlf",
    name: "HTTP Header / CRLF Injection from User Input",
    domain: "injection",
    cwe: ["CWE-113", "CWE-93"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-34"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "php", "java", "go"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|php|java|go)$/i,
    skipTests: true,
    ruleRef: "CWE-113 · CAPEC-34 · OWASP WSTG-INPV-15",
    description: "User-controlled request input is placed directly into an HTTP response header without validating against CR/LF characters or an allow-list.",
    remediation: "Validate header values against a strict allow-list or reject `\\r` and `\\n` control characters before calling `setHeader`/`header`.",
    falsePositiveNotes: "Triggers only when `req.query`/`req.params`/`req.body`/`$_GET`/`$_POST` flows directly into a header setter.",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:res\.(?:setHeader|header|set)|response\.setHeader|header)\s*\([^)]*(?:req\.(?:query|params|body)|request\.(?:args|GET|POST)|\$_(?:GET|POST|REQUEST))/
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-injection-spring-spel-jndi",
    name: "Spring Expression Language (SpEL) or JNDI Lookup Injection (Java)",
    domain: "injection",
    cwe: ["CWE-917", "CWE-74"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["java", "kotlin"],
    filePattern: /\.(?:java|kt)$/i,
    skipTests: true,
    ruleRef: "CWE-917 · CWE-74 · OWASP A05:2025 · .github/instructions/java/security.instructions.md",
    description: "Evaluating dynamic Spring SpEL expressions with `StandardEvaluationContext` or calling `InitialContext.lookup()` with untrusted input leads to remote code execution.",
    remediation: "Never evaluate user input as SpEL (use `SimpleEvaluationContext.forReadOnlyDataBinding()` if strictly necessary), and never pass untrusted names to `InitialContext.lookup()`.",
    falsePositiveNotes: "Skips `SimpleEvaluationContext` and static literal expressions.",
    match: (ctx) => {
      if (/\bInitialContext\b[\s\S]*\.lookup\s*\(\s*(?!")[A-Za-z_]/.test(ctx.content) || /\.lookup\s*\(\s*(?:req|request|input|param|user)/i.test(ctx.content)) {
        return { hit: "Dynamic JNDI lookup" };
      }
      if (/\.parseExpression\s*\(\s*(?!")[A-Za-z_]/.test(ctx.content)) {
        if (!/SimpleEvaluationContext/.test(windowText(ctx, 2, 4))) {
          return { hit: "SpEL parseExpression() with dynamic expression" };
        }
      }
      return null;
    },
  },
  {
    id: "sec-injection-log-forging",
    name: "Log Injection / CRLF Log Forging from Unsanitized Request Input",
    domain: "injection",
    cwe: ["CWE-117"],
    owasp: ["A09:2025", "ASVS-5.0-V16.4"],
    capec: ["CAPEC-93"],
    severity: "medium",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "java"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java)$/i,
    skipTests: true,
    ruleRef: "CWE-117 · CAPEC-93 · OWASP A09:2025",
    description: "Raw request parameters (`req.query`/`req.body`/`req.headers`/`request.args`) are formatted directly into plain-text log lines without stripping CR/LF characters, allowing forged log entries.",
    remediation: "Use structured JSON logging (`logger.info({ userId, path })`) or strip `\\r`/`\\n` control characters before writing untrusted strings to logs.",
    falsePositiveNotes: "Triggers only on string interpolation (`f\"...\"` or `` `...${req.*}` ``) inside logger calls; structured object logging is excluded.",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:logger|log|logging)\.(?:info|warn|warning|error|debug)\s*\(\s*(?:`[^`]*\$\{[^}]*req\.(?:query|body|headers|params)|f["'][^"']*\{[^}]*request\.(?:args|form|headers))/i
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-injection-smtp-header",
    name: "Email / SMTP Header Injection from Raw Request Input",
    domain: "injection",
    cwe: ["CWE-93"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    severity: "medium",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "php"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|php)$/i,
    skipTests: true,
    ruleRef: "CWE-93 · OWASP WSTG-INPV-10",
    description: "Passing raw request parameters directly into SMTP mail headers (`mail(`, `sendMail`) risks CRLF header injection (`Bcc:` spam relay or phishing).",
    remediation: "Validate email addresses strictly with an email parser, reject CR/LF characters in subject/reply-to fields, and use structured MIME libraries.",
    falsePositiveNotes: "Triggers on raw `mail($to, $_POST[...])` or `sendMail({ ..., subject: req.body.* })` without validation.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\bmail\s*\([^)]*\$_(?:GET|POST|REQUEST)|\bsendMail\s*\([^)]*(?:subject|from|replyTo|cc|bcc)\s*:\s*req\.(?:body|query))/i
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
]);

export const XSS_RULES = defineSecurityRules([
  {
    id: "sec-xss-react-dangerous-html",
    name: "Cross-Site Scripting (XSS) via Unsanitized `dangerouslySetInnerHTML`",
    domain: "xss",
    cwe: ["CWE-79"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-86"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["react", "nextjs", "jsx", "tsx"],
    filePattern: /\.(?:[jt]sx|js)$/i,
    skipTests: true,
    ruleRef: "CWE-79 · CAPEC-86 · OWASP A05:2025 · .github/instructions/react/security.instructions.md",
    description: "`dangerouslySetInnerHTML` bypasses React's built-in HTML escaping. Passing dynamic HTML without sanitization enables Stored/Reflected/DOM XSS.",
    remediation: "Render plain text via JSX `{value}` instead, or sanitize HTML explicitly with `DOMPurify.sanitize(html)` immediately before passing to `__html`.",
    falsePositiveNotes: "Skips lines where `DOMPurify.sanitize` or another sanitizer is visible nearby, or pure static literals.",
    match: (ctx) => {
      if (!/\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:/.test(ctx.content)) return null;
      if (hasInlineSanitizer(ctx)) return null;
      if (/dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*["'][^"'`$]*["']\s*\}\s*\}/.test(ctx.content)) return null;
      return { hit: "dangerouslySetInnerHTML without visible sanitization" };
    },
  },
  {
    id: "sec-xss-dom-sink",
    name: "DOM-Based XSS via Unsafe HTML Sink (`innerHTML` / `outerHTML` / `document.write`)",
    domain: "xss",
    cwe: ["CWE-79"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-588"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_FILES,
    skipTests: true,
    ruleRef: "CWE-79 · CAPEC-588 · OWASP A05:2025 · rules/common/security.md",
    description: "Assigning dynamic content to `innerHTML`, `outerHTML`, `insertAdjacentHTML()`, or `document.write()` parses raw HTML and executes injected scripts.",
    remediation: "Use `textContent`/`innerText` for text, create DOM nodes via `document.createElement`, or sanitize with `DOMPurify.sanitize()`.",
    falsePositiveNotes: "Skips empty-string clears (`innerHTML = \"\"`), pure static HTML literals with no variables/interpolation, and sanitized inputs.",
    match: (ctx) => {
      if (hasInlineSanitizer(ctx)) return null;
      if (/\.(?:innerHTML|outerHTML)\s*=\s*(?:"[^"]*"|'[^']*'|`[^`$]*`)\s*;?\s*$/.test(ctx.content)) return null;
      const assign = ctx.content.match(/\.(?:innerHTML|outerHTML)\s*(?:\+)?=\s*(.+)/);
      if (assign) return { hit: ".innerHTML/.outerHTML assignment" };
      const call = ctx.content.match(/\b(?:document\.write(?:ln)?|insertAdjacentHTML)\s*\(/);
      return call ? { hit: call[0] } : null;
    },
  },
  {
    id: "sec-xss-angular-bypass",
    name: "Angular Built-In XSS Protection Bypassed (`bypassSecurityTrust*`)",
    domain: "xss",
    cwe: ["CWE-79"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-86"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["typescript", "angular"],
    filePattern: /\.ts$/i,
    skipTests: true,
    ruleRef: "CWE-79 · OWASP A05:2025 · .github/instructions/angular/security.instructions.md",
    description: "`DomSanitizer.bypassSecurityTrust*()` disables Angular's built-in XSS sanitization.",
    remediation: "Let Angular bind and sanitize values natively, or sanitize untrusted HTML with DOMPurify and validate URL protocols (`https:` only) first.",
    falsePositiveNotes: "Skips calls guarded by a visible sanitizer.",
    match: (ctx) => {
      if (hasInlineSanitizer(ctx)) return null;
      const m = ctx.content.match(/\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-xss-vue-vhtml",
    name: "Cross-Site Scripting (XSS) via Unsanitized Vue `v-html`",
    domain: "xss",
    cwe: ["CWE-79"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-86"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["vue"],
    filePattern: /\.vue$/i,
    skipTests: true,
    ruleRef: "CWE-79 · OWASP A05:2025 · .github/instructions/vue/security.instructions.md",
    description: "`v-html` renders raw HTML directly into the DOM without escaping.",
    remediation: "Use text interpolation (`{{ value }}`) or sanitize through `DOMPurify.sanitize()` in a computed property.",
    falsePositiveNotes: "Skips lines with a visible sanitizer call.",
    match: (ctx) => {
      if (hasInlineSanitizer(ctx)) return null;
      const m = ctx.content.match(/\bv-html\s*=\s*["']([^"']+)["']/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-xss-template-raw",
    name: "Unescaped Template Output (Blade / Rails / Jinja / EJS)",
    domain: "xss",
    cwe: ["CWE-79"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-86"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "public",
    languages: ["php", "ruby", "python", "javascript"],
    filePattern: /\.(?:blade\.php|erb|rb|html?|jinja2?|j2|ejs)$/i,
    skipTests: true,
    ruleRef: "CWE-79 · OWASP A05:2025 · rules/common/security.md",
    description: "Output escaping is explicitly disabled (`{!! $var !!}`, `.html_safe`, `| safe`, `<%- var %>`).",
    remediation: "Use auto-escaped template output (`{{ $var }}`, `<%= var %>`) or sanitize rich HTML with an allow-list sanitizer first.",
    falsePositiveNotes: "Skips lines where a sanitizer is visibly applied.",
    match: (ctx) => {
      if (hasInlineSanitizer(ctx)) return null;
      const { content, filePath } = ctx;
      if (/\.blade\.php$/i.test(filePath)) {
        const m = content.match(/\{!!\s*\$[^!]+!!\}/);
        return m ? { hit: m[0].slice(0, 80) } : null;
      }
      if (/\.(?:erb|rb)$/i.test(filePath)) {
        const m = content.match(/(?:\.html_safe\b|<%=\s*raw\s*\()/);
        return m ? { hit: m[0] } : null;
      }
      if (/\.(?:html?|jinja2?|j2)$/i.test(filePath)) {
        const m = content.match(/\{\{[^}]*\|\s*safe\b[^}]*\}\}/);
        return m ? { hit: m[0].slice(0, 80) } : null;
      }
      if (/\.ejs$/i.test(filePath)) {
        const m = content.match(/<%-\s*(?!include\b)[^%]+%>/);
        return m ? { hit: m[0].slice(0, 80) } : null;
      }
      return null;
    },
  },
  {
    id: "sec-xss-go-text-template-html",
    name: "Unescaped HTML Template Output (`text/template` or `template.HTML` in Go)",
    domain: "xss",
    cwe: ["CWE-79"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-86"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["go"],
    filePattern: GO_FILES,
    skipTests: true,
    ruleRef: "CWE-79 · OWASP A05:2025 · .github/instructions/go/security.instructions.md",
    description: "Wrapping dynamic data in `template.HTML`/`template.JS`/`template.URL` disables `html/template` auto-escaping, and importing `text/template` in HTTP handlers skips HTML encoding.",
    remediation: "Use `html/template` and pass plain `string` values to template data so Go auto-escapes for the exact HTML/JS/URL context.",
    falsePositiveNotes: "Skips `template.HTML(\"static literal\")` without variables and only flags `text/template` import when the Go file handles HTTP responses (`net/http` / `http.ResponseWriter`).",
    match: ({ content, fileLines }) => {
      const m = content.match(/\btemplate\.(?:HTML|HTMLAttr|JS|JSStr|URL)\s*\(\s*(?!["`][^"`]*["`]\s*\))[^)]+\)/);
      if (m) return { hit: m[0].slice(0, 90) };
      if (/["']text\/template["']/.test(content)) {
        const isHttpHandler = fileLines.some((l) => /"net\/http"|\bhttp\.ResponseWriter\b|\bgin\.Context\b|\becho\.Context\b/.test(l.content));
        if (isHttpHandler) return { hit: 'import "text/template" in Go HTTP handler (use html/template)' };
      }
      return null;
    },
  },
  {
    id: "sec-xss-dotnet-html-raw",
    name: "Unescaped HTML Output (`@Html.Raw` / `MarkupString` in .NET)",
    domain: "xss",
    cwe: ["CWE-79"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-86"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["csharp", "dotnet"],
    filePattern: /\.(?:cshtml|razor|cs)$/i,
    skipTests: true,
    ruleRef: "CWE-79 · OWASP A05:2025 · .github/instructions/dotnet/security.instructions.md",
    description: "`@Html.Raw(...)` or `(MarkupString)` bypasses Razor's built-in HTML encoding, risking XSS if dynamic content reaches it.",
    remediation: "Render plain values via `@Model.Field`, or sanitize HTML with `Ganss.Xss.HtmlSanitizer` before calling `Html.Raw`.",
    falsePositiveNotes: "Skips lines where `HtmlSanitizer` is visibly used or pure static string literals.",
    match: (ctx) => {
      if (hasInlineSanitizer(ctx)) return null;
      const m = ctx.content.match(/(?:Html\.Raw\s*\(\s*(?!")[^)]+\)|\(MarkupString\)\s*(?!")[A-Za-z_])/);
      return m ? { hit: m[0].slice(0, 90) } : null;
    },
  },
  {
    id: "sec-xss-django-mark-safe",
    name: "Unescaped HTML Output (`mark_safe` / Formatted `format_html` in Python/Django)",
    domain: "xss",
    cwe: ["CWE-79"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-86"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["python"],
    frameworks: ["django"],
    filePattern: PY_FILES,
    skipTests: true,
    ruleRef: "CWE-79 · OWASP A05:2025 · .github/instructions/python/security.instructions.md",
    description: "Passing dynamic strings to `mark_safe()` or pre-formatting an f-string inside `format_html(f'...')` bypasses Django's auto-escaping and causes XSS.",
    remediation: "Pass unescaped data as separate arguments to `format_html('<p>{}</p>', user_text)` (never pre-formatted with f-strings) or sanitize with `nh3.clean()` / `bleach.clean()`.",
    falsePositiveNotes: "Skips `mark_safe` on pure static string literals and skips lines where `bleach.clean`/`nh3.clean` is applied.",
    match: (ctx) => {
      if (hasInlineSanitizer(ctx)) return null;
      const m = ctx.content.match(/(?:\bmark_safe\s*\(\s*(?:f["']|[^)"']*(?:\+|\.format\(|[A-Za-z_]\w*))|\bformat_html\s*\(\s*f["'])/);
      if (m && !/\bmark_safe\s*\(\s*["'][^"'{}]*["']\s*\)/.test(ctx.content)) {
        return { hit: m[0].slice(0, 100) };
      }
      return null;
    },
  },
  {
    id: "sec-xss-postmessage-origin",
    name: "Insecure `postMessage` Listener Without Origin Verification",
    domain: "xss",
    cwe: ["CWE-345", "CWE-346"],
    owasp: ["A01:2025", "ASVS-5.0-V3.5"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_FILES,
    skipTests: true,
    ruleRef: "CWE-346 · OWASP ASVS 5.0 V3 · .github/instructions/react/security.instructions.md",
    description: "A `window.addEventListener('message', ...)` handler was added without verifying `event.origin` against an exact trusted allow-list.",
    remediation: "Check `if (event.origin !== EXPECTED_ORIGIN) return;` as the first statement of the listener and validate the message schema.",
    falsePositiveNotes: "Inspects the following 8 lines of the hunk for an `.origin` check before reporting.",
    match: (ctx) => {
      if (!/addEventListener\s*\(\s*["']message["']/.test(ctx.content)) return null;
      if (/\.origin\b/.test(windowText(ctx, 0, 8))) return null;
      return { hit: "addEventListener('message', ...) without event.origin check" };
    },
  },
  {
    id: "sec-xss-postmessage-wildcard-target",
    name: "Sensitive Data Sent via `postMessage(..., '*')` Wildcard Target Origin",
    domain: "xss",
    cwe: ["CWE-345", "CWE-200"],
    owasp: ["A04:2025", "ASVS-5.0-V3.5"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript"],
    filePattern: JS_TS_FILES,
    skipTests: true,
    ruleRef: "CWE-345 · CWE-200 · OWASP ASVS 5.0 V3.5",
    description: "Calling `postMessage(payload, '*')` with token, secret, session, or auth data broadcasts sensitive data to any origin hosting or embedding the window.",
    remediation: "Specify the exact recipient origin (`targetWindow.postMessage(payload, 'https://trusted.example.com')`) instead of `'*'`.",
    falsePositiveNotes: "Triggers only when sensitive credential keywords appear in a `postMessage(..., '*')` call (excludes unrelated words like `author` / `authority`).",
    match: ({ content }) => {
      const m = content.match(
        /\.postMessage\s*\([^)]*[A-Za-z0-9_]*(?:token|secret|password|session|jwt|credential|cookie|auth(?!or))[A-Za-z0-9_]*[^)]*,\s*["']\*["']\s*\)/i
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-open-redirect",
    name: "Unvalidated Open Redirect from User Input",
    domain: "xss",
    cwe: ["CWE-601"],
    owasp: ["A01:2025", "ASVS-5.0-V2.2"],
    capec: ["CAPEC-194"],
    severity: "medium",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "php", "ruby", "go"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|php|rb|go)$/i,
    skipTests: true,
    ruleRef: "CWE-601 · CAPEC-194 · OWASP A01:2025",
    description: "An HTTP redirect directly uses a user-controlled query/body parameter, enabling phishing and OAuth token-leakage redirects.",
    remediation: "Allow only relative internal paths starting with a single `/` (and NOT `//` or `\\`) or validate the parsed hostname against a strict allow-list.",
    falsePositiveNotes: "Skips lines guarded by a safe-redirect validator or fixed single-slash relative prefixes with `encodeURIComponent` (e.g., `res.redirect('/users/' + encodeURIComponent(req.params.id))`).",
    match: (ctx) => {
      if (/\b(?:isSafeRedirect|allowedRedirect|validateRedirect|url_has_allowed_host|LocalRedirect)\b/i.test(windowText(ctx, 3, 1))) {
        return null;
      }
      // Safe fixed single-slash internal path prefix + encoded segment cannot pivot host/scheme.
      if (
        /\b(?:res\.redirect|NextResponse\.redirect|redirect|redirect_to|http\.Redirect)\s*\(\s*(?:["']\/(?!\/)[^"']*\/["']\s*\+\s*encodeURIComponent\s*\(|`\/(?!\/)[^`$]*\/\$\{\s*encodeURIComponent\s*\()/i.test(
          ctx.content
        )
      ) {
        return null;
      }
      const m = ctx.content.match(
        /\b(?:res\.redirect|NextResponse\.redirect|redirect|redirect_to|http\.Redirect)\s*\([^)]*(?:req\.(?:query|body|params)|request\.(?:args|GET|POST|query_params)|searchParams\.get|params\[)/
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-xss-javascript-protocol-url",
    name: "Unsafe `javascript:` URI Scheme",
    domain: "xss",
    cwe: ["CWE-79"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-86"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "html", "vue"],
    filePattern: /\.(?:[cm]?[jt]sx?|vue|html?|svelte)$/i,
    skipTests: true,
    ruleRef: "CWE-79 · OWASP A05:2025 · .github/instructions/react/security.instructions.md",
    description: "Using a `javascript:` URI in `href`, `src`, or `window.open` executes JavaScript directly.",
    remediation: "Use `<button type='button' onClick={...}>` for actions, and restrict dynamic URLs to `https:`, `http:`, or `mailto:` schemes.",
    falsePositiveNotes: "Matches literal `javascript:` inside `href`, `src`, `action`, or `window.open`.",
    match: ({ content }) => {
      const m = content.match(/(?:href|src|action)\s*=\s*["'`]\s*javascript:|window\.open\s*\(\s*["'`]\s*javascript:/i);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-xss-csp-unsafe",
    name: "Weak Content-Security-Policy Allowing `unsafe-inline` + `unsafe-eval` or Wildcard Scripts",
    domain: "xss",
    cwe: ["CWE-693", "CWE-79"],
    owasp: ["A02:2025", "ASVS-5.0-V3.4"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: true,
    ruleRef: "CWE-693 · OWASP A02:2025 · OWASP CSP Cheat Sheet",
    description: "A Content-Security-Policy directive allows both `'unsafe-inline'` and `'unsafe-eval'` in `script-src`, or allows `script-src *`, neutralizing CSP XSS protection.",
    remediation: "Remove `'unsafe-eval'` and `'unsafe-inline'` from `script-src` and adopt per-request cryptographic nonces (`'nonce-...'`) or hashes with `'strict-dynamic'`.",
    falsePositiveNotes: "Triggers only on explicit `script-src` directives with wildcard `*` or combined `unsafe-inline` + `unsafe-eval`.",
    match: ({ content }) => {
      const m = content.match(
        /script-src[^;"\n]*(?:'unsafe-inline'[^;"\n]*'unsafe-eval'|'unsafe-eval'[^;"\n]*'unsafe-inline'|\s\*(?:\s|;|["']|$))/i
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-xss-clickjacking-frame",
    name: "Clickjacking Protection Explicitly Disabled (`X-Frame-Options: ALLOWALL` / `frameguard: false`)",
    domain: "xss",
    cwe: ["CWE-1021"],
    owasp: ["A02:2025", "ASVS-5.0-V3.4"],
    capec: ["CAPEC-103"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript", "python", "java", "nginx"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|conf|ya?ml)$/i,
    skipTests: true,
    ruleRef: "CWE-1021 · CAPEC-103 · OWASP Clickjacking Defense Cheat Sheet",
    description: "Clickjacking defenses are disabled (`frameguard: false`, `X-Frame-Options: ALLOWALL`, `@xframe_options_exempt`, `frameOptions().disable()`), enabling UI redressing attacks.",
    remediation: "Enforce `Content-Security-Policy: frame-ancestors 'none'` (or an explicit allow-list of embedding origins) and `X-Frame-Options: DENY` / `SAMEORIGIN`.",
    falsePositiveNotes: "Triggers only on explicit disablement of frame protection.",
    match: ({ content }) => {
      const m = content.match(
        /(?:X-Frame-Options["']?\s*(?:[,:=]\s*|\s+)["']?ALLOWALL\b|\bframeguard\s*:\s*false\b|@xframe_options_exempt\b|frameOptions\s*\(\s*\)\s*\.disable\s*\(\)|frame-ancestors\s+\*)/i
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-xss-target-blank-noopener",
    name: "External `target=\"_blank\"` Link Missing `rel=\"noopener noreferrer\"`",
    domain: "xss",
    cwe: ["CWE-1022"],
    owasp: ["A02:2025", "ASVS-5.0-V3.5"],
    severity: "low",
    confidence: "high",
    exploitability: "conditional",
    exposure: "public",
    languages: ["html", "react", "vue", "angular"],
    filePattern: /\.(?:[jt]sx|vue|html?|erb|blade\.php)$/i,
    skipTests: true,
    ruleRef: "CWE-1022 · .github/instructions/react/security.instructions.md",
    description: "An anchor with `target=\"_blank\"` pointing to an external or dynamic URL omits `rel=\"noopener noreferrer\"`, leaking `window.opener` in legacy browsers and exposing the `Referer` header.",
    remediation: 'Add `rel="noopener noreferrer"` alongside `target="_blank"` on external links.',
    falsePositiveNotes: "Checks surrounding 3 lines for `noopener` and skips internal `#` or `/` hrefs.",
    match: (ctx) => {
      if (!/<a\b[^>]*\btarget\s*=\s*["']_blank["']/i.test(ctx.content)) return null;
      const nearby = windowText(ctx, 1, 2);
      if (/\bnoopener\b/i.test(nearby)) return null;
      if (/\bhref\s*=\s*["'](?:#|\/(?!\/))/.test(nearby)) return null;
      return { hit: '<a target="_blank"> missing rel="noopener noreferrer"' };
    },
  },
]);
