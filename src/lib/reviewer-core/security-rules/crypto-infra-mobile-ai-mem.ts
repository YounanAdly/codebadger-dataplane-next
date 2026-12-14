// src/lib/reviewer-core/security-rules/crypto-infra-mobile-ai-mem.ts
/**
 * Deterministic security checks for:
 *   Domain 10 — Cryptography and TLS (12 rules)
 *   Domain 11 — Dependencies and software supply chain (4 code/config rules; +9 manifest rules in repo-assessment.ts)
 *   Domain 12 — Cloud, infrastructure, containers, and CI/CD (15 rules)
 *   Domain 13 — Database security (7 rules)
 *   Domain 14 — Mobile security (7 rules; +2 legacy Dart/Android rules in rules-scanner.ts)
 *   Domain 15 — AI/LLM security (6 rules)
 *   Domain 16 — Memory safety and system security (8 rules)
 */

import {
  C_CPP_FILES,
  CODE_AND_CONFIG_FILES,
  GO_FILES,
  PY_FILES,
  RUST_FILES,
  defineSecurityRules,
  windowLines,
  windowText,
} from "./types.ts";

export const CRYPTO_TLS_RULES = defineSecurityRules([
  {
    id: "sec-tls-node-disabled",
    name: "TLS Certificate Verification Disabled (Node.js)",
    domain: "crypto-tls",
    cwe: ["CWE-295"],
    owasp: ["A04:2025", "ASVS-5.0-V12.2"],
    capec: ["CAPEC-94"],
    severity: "critical",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["javascript", "typescript"],
    filePattern: /\.(?:[cm]?[jt]sx?|env|ya?ml|json)$/i,
    skipTests: true,
    ruleRef: "CWE-295 · OWASP A04:2025 · .github/instructions/nodejs/security.instructions.md",
    description: "Setting `rejectUnauthorized: false` or `NODE_TLS_REJECT_UNAUTHORIZED=0` disables TLS certificate validation, exposing traffic to active MITM interception.",
    remediation: "Keep `rejectUnauthorized: true` (default) and add internal corporate CAs via `NODE_EXTRA_CA_CERTS` or `ca: [...]`.",
    falsePositiveNotes: "Skips explicit local-dev guard lines checking `localhost` or `127.0.0.1`.",
    match: ({ content }) => {
      if (/\b(?:localhost|127\.0\.0\.1)\b/.test(content)) return null;
      const m = content.match(/(?:\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*["']?0["']?)/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-tls-python-disabled",
    name: "TLS Certificate Verification Disabled (Python)",
    domain: "crypto-tls",
    cwe: ["CWE-295"],
    owasp: ["A04:2025", "ASVS-5.0-V12.2"],
    severity: "critical",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["python"],
    filePattern: PY_FILES,
    skipTests: true,
    ruleRef: "CWE-295 · OWASP A04:2025 · .github/instructions/python/security.instructions.md",
    description: "Passing `verify=False` to `requests`/`httpx` or using `ssl._create_unverified_context` / `ssl.CERT_NONE` disables TLS validation.",
    remediation: "Keep `verify=True` (default) or supply a pinned CA bundle path (`verify='/path/to/ca-bundle.pem'`).",
    falsePositiveNotes: "Targets explicit `verify=False`, `ssl.CERT_NONE`, and `_create_unverified_context`.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\b(?:requests|httpx|session)\.\w+\s*\([^)]*verify\s*=\s*False\b|\bssl\._create_unverified_context\b|\bCERT_NONE\b)/
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-tls-go-disabled",
    name: "TLS Certificate Verification Disabled (Go)",
    domain: "crypto-tls",
    cwe: ["CWE-295"],
    owasp: ["A04:2025", "ASVS-5.0-V12.2"],
    severity: "critical",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["go"],
    filePattern: GO_FILES,
    skipTests: true,
    ruleRef: "CWE-295 · OWASP A04:2025 · .github/instructions/go/security.instructions.md",
    description: "Setting `InsecureSkipVerify: true` on `tls.Config` accepts any self-signed or attacker-forged TLS certificate.",
    remediation: "Remove `InsecureSkipVerify: true` and configure `RootCAs` with trusted CA certificates and `MinVersion: tls.VersionTLS12`.",
    falsePositiveNotes: "Directly matches `InsecureSkipVerify: true`.",
    match: ({ content }) => {
      const m = content.match(/\bInsecureSkipVerify\s*:\s*true\b/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-tls-dotnet-php-disabled",
    name: "TLS Certificate Verification Disabled (.NET / PHP / Java / Ruby / Rust)",
    domain: "crypto-tls",
    cwe: ["CWE-295"],
    owasp: ["A04:2025", "ASVS-5.0-V12.2"],
    severity: "critical",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["csharp", "php", "java", "ruby", "rust"],
    filePattern: /\.(?:cs|php|java|kt|rb|rs)$/i,
    skipTests: true,
    ruleRef: "CWE-295 · OWASP A04:2025 · rules/common/security.md",
    description: "Certificate validation is explicitly bypassed (`DangerousAcceptAnyServerCertificateValidator`, `CURLOPT_SSL_VERIFYPEER => false`, `VERIFY_NONE`, `danger_accept_invalid_certs(true)`).",
    remediation: "Restore standard TLS certificate and hostname verification using the platform trust store or custom pinned CA roots.",
    falsePositiveNotes: "Targets explicit APIs that accept arbitrary untrusted certificates.",
    match: ({ content, filePath }) => {
      if (/\.php$/i.test(filePath) && /["']verify["']\s*=>\s*false\b/i.test(content)) {
        return { hit: "'verify' => false (PHP HTTP client TLS bypass)" };
      }
      const m = content.match(
        /(?:\bDangerousAcceptAnyServerCertificateValidator\b|ServerCertificateCustomValidationCallback\s*=\s*[^;\n]*=>\s*true\b|CURLOPT_SSL_VERIFYPEER\s*(?:=>|,)\s*(?:false|0)|CURLOPT_SSL_VERIFYHOST\s*(?:=>|,)\s*(?:false|0)|OpenSSL::SSL::VERIFY_NONE|danger_accept_invalid_certs\s*\(\s*true\s*\)|NoopHostnameVerifier\.INSTANCE)/
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-tls-weak-protocol-version",
    name: "Deprecated / Weak TLS Protocol Version Allowed (SSLv3 / TLS 1.0 / TLS 1.1)",
    domain: "crypto-tls",
    cwe: ["CWE-327", "CWE-757"],
    owasp: ["A04:2025", "ASVS-5.0-V12.1"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: true,
    ruleRef: "CWE-327 · RFC 8996 · OWASP TLS Cheat Sheet",
    description: "Configuring SSLv2, SSLv3, TLSv1.0, or TLSv1.1 allows protocol downgrade attacks (POODLE, BEAST) and fails modern compliance standards.",
    remediation: "Enforce TLS 1.2 as the strict minimum (`TLSv1.2`, `tls.VersionTLS12`, `SslProtocols.Tls12`) and prefer TLS 1.3.",
    falsePositiveNotes: "Matches explicit configuration of SSLv3/TLS 1.0/TLS 1.1 across Nginx, Node, Python, Go, Java, and .NET.",
    match: ({ content }) => {
      const m = content.match(
        /(?:ssl_protocols[^;\n]*\b(?:SSLv[23]|TLSv1(?:\.[01])?(?!\.\d))\b|minVersion\s*[:=]\s*["']TLSv1(?:\.[01])?(?!\.\d)["']|tls\.Version(?:SSL30|TLS10|TLS11)\b|SslProtocols\.(?:Ssl2|Ssl3|Tls|Tls11)\b|TLSVersion\.TLSv1(?:_1)?(?!_[23])\b|PROTOCOL_SSLv[23]\b|PROTOCOL_TLSv1(?:_1)?(?!_[23])\b)/
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-crypto-weak-hash",
    name: "Weak Cryptographic Hash (`MD5` / `SHA1`) Used in Security/Password Context",
    domain: "crypto-tls",
    cwe: ["CWE-328", "CWE-916"],
    owasp: ["A04:2025", "ASVS-5.0-V11.4"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "internal",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript", "python", "java", "go", "php", "csharp", "ruby"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|go|php|cs|rb)$/i,
    skipTests: true,
    ruleRef: "CWE-328 · CWE-916 · OWASP Password Storage Cheat Sheet",
    description: "`MD5` or `SHA-1` is invoked in a password, token, auth, or signature context. Both algorithms are collision-broken and fast-hash passwords are trivially cracked offline.",
    remediation: "Use `Argon2id` / `scrypt` / `bcrypt` for passwords, and `SHA-256` / `SHA-384` / `HMAC-SHA256` for signatures and integrity digests.",
    falsePositiveNotes: "Skips non-security MD5/SHA1 checksums (ETag/cache keys) unless password/token/auth/secret/sign appears within 3 lines.",
    match: (ctx) => {
      const m = ctx.content.match(
        /(?:createHash\s*\(\s*["'](?:md5|sha1)["']\s*\)|hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']\s*\)|\b(?:md5|sha1)\s*\(\s*\$|(?:MD5|SHA1)\.Create\s*\(\s*\))/i
      );
      if (!m) return null;
      const nearby = windowText(ctx, 2, 2);
      if (!/\b(?:pass|password|passwd|pwd|secret|token|auth|sign|hmac|key|cred|user|login|reset)\b/i.test(nearby)) {
        return null;
      }
      return { hit: m[0] };
    },
  },
  {
    id: "sec-crypto-weak-cipher",
    name: "Broken or Unauthenticated Symmetric Cipher (`DES` / `3DES` / `RC4` / `AES-ECB`)",
    domain: "crypto-tls",
    cwe: ["CWE-327"],
    owasp: ["A04:2025", "ASVS-5.0-V11.3"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["javascript", "typescript", "python", "java", "go", "php", "csharp"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|go|php|cs)$/i,
    skipTests: true,
    ruleRef: "CWE-327 · OWASP A04:2025 · ASVS 5.0 V11.3",
    description: "Using `DES`, `3DES`, `RC4`, `Blowfish`, `AES-ECB`, or deprecated `crypto.createCipher()` leaks plaintext structure and lacks ciphertext integrity.",
    remediation: "Use authenticated encryption (`AES-256-GCM` or `ChaCha20-Poly1305`) with a unique random 96-bit nonce per encryption (`crypto.createCipheriv`).",
    falsePositiveNotes: "Matches explicit insecure cipher mode strings and deprecated `createCipher(`.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\bcrypto\.createCipher\s*\(|["'](?:des|des-ede3|rc4|bf-ecb|aes-(?:128|192|256)-ecb|AES\/ECB\/[^"']+|DES\/[^"']+)["']|\bMODE_ECB\b|\bCipherMode\.ECB\b|\bdes\.NewCipher\b|\brc4\.NewCipher\b)/i
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-crypto-insecure-random",
    name: "Predictable Non-Cryptographic PRNG (`Math.random` / `random.*` / `math/rand`) in Security Context",
    domain: "crypto-tls",
    cwe: ["CWE-338", "CWE-330"],
    owasp: ["A04:2025", "ASVS-5.0-V11.5"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript", "python", "go", "java", "php"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|go|java|php)$/i,
    skipTests: true,
    ruleRef: "CWE-338 · OWASP A04:2025 · ASVS 5.0 V11.5",
    description: "A predictable PRNG (`Math.random()`, Python `random`, Go `math/rand`, Java `new Random()`, PHP `mt_rand`) is used to generate a token, secret, key, nonce, IV, OTP, or session ID.",
    remediation: "Use a CSPRNG (`crypto.randomBytes`/`crypto.randomUUID` in Node, `secrets.token_urlsafe` in Python, `crypto/rand` in Go, `SecureRandom` in Java, `random_bytes` in PHP).",
    falsePositiveNotes: "Triggers only when a security-sensitive identifier appears in the surrounding 3 lines.",
    match: (ctx) => {
      const prng = ctx.content.match(/(?:\bMath\.random\s*\(|\brandom\.(?:random|randint|choice|choices|randrange)\s*\(|\b(?:mt_rand|rand)\s*\(|\bnew\s+Random\s*\()/);
      if (!prng) return null;
      const nearby = windowText(ctx, 2, 1);
      if (/(?:token|secret|password|passwd|session|nonce|salt|otp|apikey|api_key|csrf|reset|verification|auth|iv|key)/i.test(nearby)) {
        return { hit: `${prng[0]} in security-sensitive context` };
      }
      return null;
    },
  },
  {
    id: "sec-crypto-hardcoded-iv",
    name: "Hardcoded / Static Cryptographic IV, Nonce, or Salt",
    domain: "crypto-tls",
    cwe: ["CWE-329", "CWE-1204"],
    owasp: ["A04:2025", "ASVS-5.0-V11.3"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["javascript", "typescript", "python", "java", "go", "csharp"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|go|cs)$/i,
    skipTests: true,
    ruleRef: "CWE-329 · OWASP A04:2025 · ASVS 5.0 V11.3",
    description: "Reusing a static/hardcoded Initialization Vector (`iv`), nonce, or salt breaks semantic security (and catastrophically breaks confidentiality/authenticity in AES-GCM / ChaCha20-Poly1305).",
    remediation: "Generate a fresh CSPRNG IV/nonce (12 bytes for AES-GCM, 16 for AES-CBC) and unique per-password salt on every operation: `crypto.randomBytes(12)` (Node.js), `os.urandom(12)` (Python), `SecureRandom.nextBytes(...)` (Java), `crypto/rand.Read(...)` (Go), or `RandomNumberGenerator.Fill(...)` (.NET).",
    falsePositiveNotes: "Flags static Buffer.from('...'), Buffer.alloc(16, 0), inline createCipheriv(..., 'literal'), Python static bytes iv/nonce, Go static byte slice iv, and Java IvParameterSpec(new byte[]{...}).",
    match: ({ content }) => {
      const m = content.match(
        /(?:\b(?:const|let|var)\s+(?:iv|nonce|salt)\s*=\s*(?:Buffer\.from\s*\(\s*["'`][^"'`]+["'`]|Buffer\.alloc\s*\(\s*\d+\s*,\s*0\s*\)|["'`][0-9a-fA-F]{16,}["'`])|\b(?:iv|nonce)\s*:?=\s*(?:b["'][^"']{8,}["']|\[\]byte\s*\(\s*["'][^"']{8,}["']\s*\))|\bcreateCipheriv\s*\([^,]+,[^,]+,\s*(?:["'`][^"'`]{8,}["'`]|Buffer\.from\s*\(\s*["'`][^"'`]+["'`]|Buffer\.alloc\s*\(\s*\d+\s*,\s*0\s*\))|new\s+IvParameterSpec\s*\(\s*(?:new\s+byte\s*\[|"[^"]+"\.getBytes))/i
      );
      return m ? { hit: m[0].slice(0, 95) } : null;
    },
  },
  {
    id: "sec-crypto-weak-rsa-keysize",
    name: "Weak Asymmetric RSA Key Size (< 2048 bits)",
    domain: "crypto-tls",
    cwe: ["CWE-326"],
    owasp: ["A04:2025", "ASVS-5.0-V11.3"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["javascript", "typescript", "python", "java", "go", "csharp"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|go|cs)$/i,
    skipTests: true,
    ruleRef: "CWE-326 · NIST SP 800-57 · OWASP ASVS 5.0 V11.3",
    description: "Generating RSA keys smaller than 2048 bits (`512` or `1024`) provides insufficient cryptographic strength against modern factorization.",
    remediation: "Use RSA >= 2048 bits (3072+ for long-lived keys) or migrate to Ed25519 / ECDSA P-256.",
    falsePositiveNotes: "Targets explicit 512/1024 key length arguments in RSA key generators.",
    match: ({ content }) => {
      const m = content.match(
        /(?:modulusLength\s*:\s*(?:512|1024)\b|key_size\s*=\s*(?:512|1024)\b|rsa\.GenerateKey\s*\([^,]+,\s*(?:512|1024)\b|KeyPairGenerator.*initialize\s*\(\s*(?:512|1024)\s*\)|RSA\.Create\s*\(\s*(?:512|1024)\s*\))/
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-crypto-low-kdf-iterations",
    name: "Insufficient Password KDF Work Factor (Low PBKDF2 / bcrypt Cost)",
    domain: "crypto-tls",
    cwe: ["CWE-916"],
    owasp: ["A04:2025", "A07:2025", "ASVS-5.0-V11.4"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["javascript", "typescript", "python", "java", "go"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|go)$/i,
    skipTests: true,
    ruleRef: "CWE-916 · OWASP Password Storage Cheat Sheet (PBKDF2 >= 600k SHA256, bcrypt >= 10)",
    description: "Using PBKDF2 with very few iterations (< 100,000) or bcrypt with a very low cost factor (< 10) enables rapid offline brute-force cracking of leaked password hashes.",
    remediation: "Use Argon2id (preferred), or bcrypt with cost >= 12, or PBKDF2-HMAC-SHA256 with >= 600,000 iterations.",
    falsePositiveNotes: "Targets literal PBKDF2 iteration counts under 10,000 or bcrypt salt rounds under 8.",
    match: ({ content }) => {
      const pbkdf2 = content.match(/\bpbkdf2(?:Sync|_hmac)?\s*\([^,]+,[^,]+,\s*(?:[1-9]\d{0,3})\s*,/i);
      if (pbkdf2) return { hit: pbkdf2[0] };
      const bcryptLow = content.match(/\bbcrypt\.(?:hash|hashSync|genSalt|genSaltSync)\s*\([^,]+,\s*([1-7])\s*\)/);
      return bcryptLow ? { hit: bcryptLow[0] } : null;
    },
  },
  {
    id: "sec-tls-cleartext-http-auth-endpoint",
    name: "Insecure Cleartext HTTP Used for Sensitive Auth / Payment API Endpoint",
    domain: "crypto-tls",
    cwe: ["CWE-319"],
    owasp: ["A04:2025", "ASVS-5.0-V12.1"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: true,
    ruleRef: "CWE-319 · OWASP A04:2025 · ASVS 5.0 V12.1",
    description: "A non-localhost `http://` URL targets an auth, login, token, oauth, payment, or billing API endpoint, transmitting credentials or financial data in cleartext.",
    remediation: "Upgrade the endpoint to `https://` and enforce HSTS (`Strict-Transport-Security`).",
    falsePositiveNotes: "Skips `localhost`, `127.0.0.1`, `0.0.0.0`, `example.com`, and XML namespace URIs (`http://www.w3.org`, `http://schemas.`). Replaces misnamed legacy ID `sec-crypto-jwt-weak-alg-none-or-hs-pub` (aliased in `SECURITY_RULE_ID_ALIASES`).",
    match: ({ content }) => {
      const m = content.match(
        /["'`]http:\/\/(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|example\.com|www\.w3\.org|schemas\.|xml\.org|apache\.org))[A-Za-z0-9.-]+\/(?:[^"'`\s]*\/)?(?:auth|login|oauth|token|signin|payment|billing|checkout|webhooks?)\b[^"'`\s]*["'`]/i
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
]);

export const SUPPLY_CHAIN_CODE_RULES = defineSecurityRules([
  {
    id: "sec-supply-chain-npm-script",
    name: "Suspicious Remote Download-and-Execute in Package Install Script",
    domain: "supply-chain",
    cwe: ["CWE-494", "CWE-829"],
    owasp: ["A03:2025", "CICD-SEC-3"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "internal",
    languages: ["json", "javascript", "shell"],
    filePattern: /(?:^|\/)package\.json$/i,
    skipTests: false,
    ruleRef: "CWE-494 · OWASP A03:2025 (Software Supply Chain Failures)",
    description: "A `package.json` lifecycle script (`preinstall`/`install`/`postinstall`) pipes a remote URL (`curl`/`wget`) into a shell or downloads remote code at install time — a primary supply-chain compromise vector.",
    remediation: "Remove remote download-and-execute commands from install hooks; vendor or pin dependencies with cryptographic integrity hashes and run CI with `--ignore-scripts` where possible.",
    falsePositiveNotes: "Only triggers on lifecycle scripts invoking `curl`/`wget` piped to `sh`/`bash`/`node`/`python`.",
    match: ({ content }) => {
      const m = content.match(
        /"(?:preinstall|install|postinstall|prepare)"\s*:\s*"[^"]*(?:\b(?:curl|wget)\b[^"]*\|\s*(?:ba)?sh|\beval\s*\(|\bnode\s+-e\b[^"]*https?:\/\/)/i
      );
      return m ? { hit: m[0].slice(0, 110) } : null;
    },
  },
  {
    id: "sec-supply-chain-sri-missing-cdn",
    name: "External Third-Party `<script>` Loaded from CDN Without Subresource Integrity (`integrity`)",
    domain: "supply-chain",
    cwe: ["CWE-353", "CWE-829"],
    owasp: ["A08:2025", "A03:2025", "ASVS-5.0-V3.6"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["html", "javascript", "typescript", "vue"],
    filePattern: /\.(?:html?|ejs|hbs|erb|blade\.php|vue|[jt]sx)$/i,
    skipTests: true,
    ruleRef: "CWE-353 · OWASP A08:2025 · ASVS 5.0 V3.6",
    description: "Loading JavaScript from a public CDN (`cdn.jsdelivr.net`, `unpkg.com`, `cdnjs.cloudflare.com`, `code.jquery.com`) without an `integrity=\"sha384-...\"` attribute exposes users to CDN/package-hijack XSS.",
    remediation: 'Add a SHA-384 Subresource Integrity hash and `crossorigin="anonymous"`, or bundle the pinned dependency locally.',
    falsePositiveNotes: "Targets well-known third-party script CDNs missing an `integrity=` attribute.",
    match: (ctx) => {
      if (!/<script\b[^>]*src\s*=\s*["']https?:\/\/(?:cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|code\.jquery\.com|stackpath\.bootstrapcdn\.com)\//i.test(ctx.content)) {
        return null;
      }
      if (/\bintegrity\s*=\s*["']sha(?:256|384|512)-/i.test(windowText(ctx, 0, 2))) return null;
      return { hit: "Third-party CDN <script> missing SRI integrity hash" };
    },
  },
  {
    id: "sec-supply-chain-pip-insecure-index",
    name: "Insecure Python Package Installation (`--trusted-host` or Cleartext `http://` Index)",
    domain: "supply-chain",
    cwe: ["CWE-494", "CWE-319"],
    owasp: ["A03:2025", "A08:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["shell", "docker", "yaml", "config"],
    filePattern: /(?:pip\.conf|Dockerfile(?:\.[^/]+)?|\.ya?ml|\.sh)$/i,
    skipTests: true,
    ruleRef: "CWE-494 · OWASP A03:2025 · Dependency Confusion & MITM",
    description: "Using `--trusted-host` or a cleartext `http://` `--index-url`/`--extra-index-url` in Dockerfiles, shell scripts, CI YAML, or `pip.conf` disables TLS verification for package downloads.",
    remediation: "Use HTTPS-only private registries with valid certificates, avoid `--extra-index-url` for internal namespaces (prefer `--index-url` proxy), and pin hashes (`--require-hashes`).",
    falsePositiveNotes: "Skips `localhost`/`127.0.0.1` index URLs; `requirements*.txt` and `pyproject.toml` are scanned by `dep-pip-insecure-index` to avoid duplicate findings.",
    match: ({ content }) => {
      const m = content.match(
        /(?:--trusted-host\s+(?!localhost|127\.0\.0\.1)\S+|(?:--index-url|--extra-index-url|index-url\s*=)\s*http:\/\/(?!localhost|127\.0\.0\.1)\S+)/i
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-supply-chain-curl-pipe-shell",
    name: "Remote Script Piped Directly into Shell (`curl ... | sh` / `wget ... | bash`)",
    domain: "supply-chain",
    cwe: ["CWE-494", "CWE-829"],
    owasp: ["A03:2025", "A08:2025", "CICD-SEC-3"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["shell", "docker", "yaml"],
    filePattern: /(?:Dockerfile(?:\.[^/]+)?|\.(?:sh|bash|zsh|ya?ml)|Makefile)$/i,
    skipTests: true,
    ruleRef: "CWE-494 · OWASP A08:2025 · CIS Docker Benchmark",
    description: "Piping `curl`/`wget` directly into `sh`/`bash`/`python` executes unverified remote code without checksum or signature verification.",
    remediation: "Download a pinned versioned artifact, verify its SHA-256 digest (`sha256sum -c`) or Cosign/GPG signature, and only then execute it.",
    falsePositiveNotes: "Matches `curl` or `wget` piped directly into `sh`, `bash`, `zsh`, or `sudo sh`.",
    match: ({ content }) => {
      const m = content.match(/\b(?:curl|wget)\s+[^\n|]*https?:\/\/[^\n|]*\|\s*(?:sudo\s+)?(?:\/bin\/)?(?:ba|z|da)?sh\b/i);
      return m ? { hit: m[0].slice(0, 105) } : null;
    },
  },
]);

export const CLOUD_IAC_CICD_RULES = defineSecurityRules([
  {
    id: "sec-cicd-gha-script-injection",
    name: "GitHub Actions Script Injection via Untrusted `${{ github.event.* }}` Expression",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-78", "CWE-94"],
    owasp: ["A05:2025", "A03:2025", "CICD-SEC-4"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["yaml", "devops"],
    filePattern: /\.github\/workflows\/[^/]+\.ya?ml$/i,
    skipTests: false,
    ruleRef: "CWE-78 · OWASP CICD-SEC-4 · .github/instructions/devops/ci-cd-security.instructions.md",
    description: "Interpolating attacker-controlled `github.event.*` values (PR title/body, issue title/body, comment body, head_ref, commit message) directly inside `run:` scripts allows arbitrary CI command execution and secret exfiltration.",
    remediation: "Pass the expression via an intermediate `env:` variable (`env: TITLE: ${{ github.event.pull_request.title }}`) and reference `\"$TITLE\"` quoted in bash.",
    falsePositiveNotes: "Applies specifically to `.github/workflows/*.yml` files referencing known untrusted event fields.",
    match: ({ content }) => {
      const m = content.match(
        /\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|review_comment|discussion|pages|head_commit|commits|workflow_run)\.(?:title|body|name|message|email|head_branch)|head_ref)\s*\}\}/
      );
      if (!m) return null;
      if (/^\s*[A-Z0-9_]+\s*:\s*\$\{\{/.test(content)) return null;
      return { hit: m[0] };
    },
  },
  {
    id: "sec-cicd-gha-permissions-or-prt",
    name: "Over-Privileged GitHub Actions Workflow (`write-all` or Unsafe `pull_request_target`)",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-250", "CWE-269"],
    owasp: ["A01:2025", "A03:2025", "CICD-SEC-4"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["yaml", "devops"],
    filePattern: /\.github\/workflows\/[^/]+\.ya?ml$/i,
    skipTests: false,
    ruleRef: "CWE-250 · OWASP CICD-SEC-4 · .github/instructions/devops/ci-cd-security.instructions.md",
    description: "Granting `permissions: write-all` or checking out untrusted PR head code inside `pull_request_target` gives forked PR code write access to repository secrets and `GITHUB_TOKEN`.",
    remediation: "Set `permissions: contents: read` at workflow level and grant minimal job-level permissions; never checkout PR head code inside `pull_request_target`.",
    falsePositiveNotes: "Triggers on `permissions: write-all` or `pull_request_target`.",
    match: ({ content }) => {
      const m = content.match(/(?:\bpermissions\s*:\s*write-all\b|\bpull_request_target\b)/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-cicd-unpinned-third-party-action",
    name: "Unpinned Third-Party GitHub Action Reference (Mutable Tag/Branch Instead of Full Commit SHA)",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-829", "CWE-494"],
    owasp: ["A03:2025", "A08:2025", "CICD-SEC-8"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["yaml", "devops"],
    filePattern: /\.github\/workflows\/[^/]+\.ya?ml$/i,
    skipTests: false,
    ruleRef: "CWE-829 · OWASP A03:2025 · CICD-SEC-8",
    description: "Referencing a third-party GitHub Action by a mutable tag or branch (`@main`, `@master`, `@v1`) lets an upstream tag hijack execute arbitrary code inside CI with access to repository secrets.",
    remediation: "Pin third-party GitHub Actions to an immutable 40-character commit SHA (`uses: org/action@<40-hex-sha> # v1.2.3`).",
    falsePositiveNotes: "Flags mutable @main/@master on any remote action, and mutable tags on third-party actions (allows official actions/* and github/* on version tags, local ./ actions, and 40-char commit SHAs).",
    match: ({ content }) => {
      const m = content.match(/\buses\s*:\s*(?!\.\/)([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?)@([^\s#]+)/);
      if (!m) return null;
      const [, action, ref] = m;
      if (/^[0-9a-f]{40}$/i.test(ref)) return null;
      if (/^(?:actions|github)\//i.test(action) && !/^(?:main|master)$/i.test(ref)) return null;
      return { hit: `uses: ${action}@${ref}` };
    },
  },
  {
    id: "sec-cicd-gitlab-unsafe-script",
    name: "GitLab CI / Azure Pipelines Secret Printed or Unverified Script Execution",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-532", "CWE-200"],
    owasp: ["A09:2025", "CICD-SEC-6"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "internal",
    languages: ["yaml", "devops"],
    filePattern: /(?:\.gitlab-ci\.ya?ml|azure-pipelines[^/]*\.ya?ml|\.github\/workflows\/[^/]+\.ya?ml)$/i,
    skipTests: false,
    ruleRef: "CWE-532 · OWASP CICD-SEC-6 · .github/instructions/devops/ci-cd-security.instructions.md",
    description: "Echoing/printing secret CI variables or dumping the full `env` / `printenv` inside CI build logs exposes masked/unmasked credentials to anyone with log read access.",
    remediation: "Remove `env`/`printenv`/`echo $SECRET` debug lines from CI pipelines and rotate any exposed CI secrets.",
    falsePositiveNotes: "Triggers on explicit `echo`/`printf` of secret/token/password env vars or bare `printenv` in CI YAML.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\b(?:echo|printf)\s+[^\n]*(?:\$\{\{?\s*secrets\.|\$(?:CI_JOB_TOKEN|NPM_TOKEN|AWS_SECRET_ACCESS_KEY|DATABASE_URL|API_SECRET|PRIVATE_KEY|GITHUB_TOKEN)\b)|-\s*(?:printenv|env)\s*$)/i
      );
      return m ? { hit: m[0].trim().slice(0, 100) } : null;
    },
  },
  {
    id: "sec-docker-insecure-config",
    name: "Insecure Dockerfile Practice (`USER root`, Unpinned `:latest`, or Secret in `ENV`/`ARG`)",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-250", "CWE-798"],
    owasp: ["A02:2025", "A03:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["docker", "devops"],
    filePattern: /(?:^|\/)Dockerfile(?:\.[^/]+)?$/i,
    skipTests: false,
    ruleRef: "CWE-250 · CIS Docker Benchmark · .github/instructions/devops/docker-kubernetes.instructions.md",
    description: "Dockerfile runs as `USER root`, builds from an unpinned `:latest` base image, or embeds a secret in `ENV`/`ARG` (which persists in image layers and `docker history`).",
    remediation: "Pin base images to an explicit version or `@sha256:` digest, run as a non-root `USER`, and pass build secrets via BuildKit `--mount=type=secret`.",
    falsePositiveNotes: "Skips placeholder env values and flags explicit `USER root` / `:latest` / hardcoded secrets in `ENV`/`ARG`.",
    match: ({ content }) => {
      if (/^\s*USER\s+(?:root|0)\s*$/i.test(content)) return { hit: content.trim() };
      if (/^\s*FROM\s+[^\s@]+:latest\b/i.test(content)) return { hit: content.trim() };
      const envSec = content.match(
        /^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*[=\s]\s*["']?([^\s"']{8,})["']?/i
      );
      if (envSec && !/^\$|example|placeholder|changeme/i.test(envSec[1])) {
        return { hit: "Secret value hardcoded in Dockerfile ENV/ARG" };
      }
      return null;
    },
  },
  {
    id: "sec-docker-compose-privileged",
    name: "Docker Compose Privileged Container or Host Docker Socket Mount",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-250"],
    owasp: ["A02:2025", "A01:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "internal",
    languages: ["yaml", "docker", "devops"],
    filePattern: /(?:^|\/)(?:docker-)?compose[^/]*\.ya?ml$/i,
    skipTests: false,
    ruleRef: "CWE-250 · CIS Docker Benchmark · .github/instructions/devops/docker-kubernetes.instructions.md",
    description: "Mounting `/var/run/docker.sock` or enabling `privileged: true` / `network_mode: host` gives a compromised container immediate host-root escape.",
    remediation: "Remove `privileged: true` and `/var/run/docker.sock` mounts, drop all Linux capabilities (`cap_drop: [ALL]`), and use `read_only: true`.",
    falsePositiveNotes: "Scoped exclusively to `docker-compose*.yml` / `compose*.yml` files.",
    match: ({ content }) => {
      const m = content.match(/(?:\bprivileged\s*:\s*true\b|\/var\/run\/docker\.sock\b|\bnetwork_mode\s*:\s*["']?host["']?\b)/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-k8s-privileged-pod",
    name: "Insecure Kubernetes Pod Security Context (`privileged` / `hostNetwork` / `runAsUser: 0`)",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-250"],
    owasp: ["A02:2025", "A01:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["yaml", "kubernetes", "devops"],
    filePattern: /\.(?:ya?ml)$/i,
    skipTests: false,
    ruleRef: "CWE-250 · Kubernetes Pod Security Standards · .github/instructions/devops/docker-kubernetes.instructions.md",
    description: "Kubernetes manifest enables `privileged: true`, `allowPrivilegeEscalation: true`, `hostPID: true`, `hostIPC: true`, `hostNetwork: true`, `runAsNonRoot: false`, `runAsUser: 0`, or mounts `/var/run/docker.sock`, enabling container breakout.",
    remediation: "Enforce the Kubernetes Restricted Pod Security Standard (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `readOnlyRootFilesystem: true`).",
    falsePositiveNotes: "Targets exact Kubernetes PodSecurityContext fields (skips docker-compose files, which are handled by sec-docker-compose-privileged).",
    match: ({ content, filePath }) => {
      if (/(?:^|\/)(?:docker-)?compose[^/]*\.ya?ml$/i.test(filePath)) return null;
      const m = content.match(
        /(?:\b(?:privileged|allowPrivilegeEscalation|hostPID|hostIPC|hostNetwork)\s*:\s*true\b|\brunAsNonRoot\s*:\s*false\b|\brunAsUser\s*:\s*0\b|path\s*:\s*["']?\/var\/run\/docker\.sock["']?)/
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-k8s-dangerous-capabilities",
    name: "Kubernetes / Container Grants Dangerous Linux Capabilities (`SYS_ADMIN` / `NET_ADMIN` / `NET_RAW` / `ALL`)",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-250"],
    owasp: ["A02:2025", "A01:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    detectionMethod: "deterministic-multiline",
    languages: ["yaml", "kubernetes", "devops"],
    filePattern: /\.(?:ya?ml)$/i,
    skipTests: false,
    ruleRef: "CWE-250 · Kubernetes Pod Security Standards · CIS Kubernetes Benchmark",
    description: "Adding `SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `DAC_OVERRIDE`, `NET_ADMIN`, `NET_RAW`, or `ALL` capabilities allows container escape or host network manipulation.",
    remediation: "Drop `ALL` capabilities and add only minimal required capabilities (e.g., `NET_BIND_SERVICE` if strictly required, or none).",
    falsePositiveNotes: "Triggers only when dangerous capabilities appear under an `add:` or `cap_add:` context (explicitly skips `drop:` / `cap_drop:` blocks).",
    match: (ctx) => {
      if (!/\b(?:SYS_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_OVERRIDE|NET_ADMIN|NET_RAW|CAP_SYS_ADMIN|CAP_NET_ADMIN|ALL)\b/.test(ctx.content)) {
        return null;
      }
      const prev = windowText(ctx, 2, 0);
      if (/\b(?:drop|cap_drop)\s*:/i.test(prev) && !/\b(?:add|cap_add)\s*:/i.test(ctx.content)) return null;
      if (/\bALL\b/.test(ctx.content) && !/\b(?:add|cap_add)\s*:/i.test(prev)) return null;
      return { hit: ctx.content.trim().slice(0, 90) };
    },
  },
  {
    id: "sec-k8s-rbac-wildcard-clusterrole",
    name: "Kubernetes RBAC Wildcard Role / ClusterRole (`verbs: ['*']` or `resources: ['*']`)",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-269", "CWE-732"],
    owasp: ["A01:2025", "A02:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    detectionMethod: "deterministic-multiline",
    languages: ["yaml", "kubernetes", "devops"],
    filePattern: /\.(?:ya?ml)$/i,
    skipTests: false,
    ruleRef: "CWE-269 · CIS Kubernetes Benchmark 5.1.3 · .github/instructions/devops/containers-k8s.instructions.md",
    description: "Granting wildcard RBAC permissions (`verbs: [\"*\"]` or `resources: [\"*\"]`) in a Kubernetes `Role` or `ClusterRole` violates least privilege and allows cluster-wide secret theft or pod execution.",
    remediation: "Enumerate exact `apiGroups`, `resources`, and minimum `verbs` (e.g., `get`, `list`, `watch`) in a namespaced `Role`.",
    falsePositiveNotes: "Requires Kubernetes RBAC manifest context (`kind: Role`, `kind: ClusterRole`, `apiGroups:`, or `rbac.authorization.k8s.io`) so generic YAML/Helm values files do not false-positive.",
    match: (ctx) => {
      const m = ctx.content.match(/\b(verbs|resources)\s*:\s*\[\s*["']\*["']\s*\]/);
      if (!m) return null;
      const isRbacFile = ctx.fileLines.some((l) =>
        /\bkind\s*:\s*(?:Cluster)?Role\b|rbac\.authorization\.k8s\.io|\bapiGroups\s*:/i.test(l.content)
      );
      if (!isRbacFile) return null;
      return { hit: m[0] };
    },
  },
  {
    id: "sec-k8s-hostpath-sensitive-mount",
    name: "Kubernetes Pod Mounts Sensitive Host Filesystem (`hostPath: /` or `/etc`)",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-250", "CWE-732"],
    owasp: ["A01:2025", "A02:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "internal",
    detectionMethod: "deterministic-multiline",
    languages: ["yaml", "kubernetes", "devops"],
    filePattern: /\.(?:ya?ml)$/i,
    skipTests: false,
    ruleRef: "CWE-250 · Kubernetes Pod Security Standards",
    description: "Mounting sensitive host paths (`/`, `/etc`, `/proc`, `/var/run`, `/root`, `/sys`) via `hostPath` lets a container read host credentials and escape to the node.",
    remediation: "Remove `hostPath` volumes and use `emptyDir`, `PersistentVolumeClaim`, or CSI drivers.",
    falsePositiveNotes: "Checks for `hostPath:` within 2 lines above `path: /` or `/etc`/`/proc`/`/root`/`/var/run`/`/sys` (skips non-sensitive subpaths like `/var/log/app` and Ingress `path: /`).",
    match: (ctx) => {
      if (!/^\s*path\s*:\s*["']?\/(?:etc|proc|root|var\/run|sys)?["']?\s*$/.test(ctx.content)) return null;
      if (/\bhostPath\s*:/.test(windowText(ctx, 2, 0))) {
        return { hit: `hostPath mounting sensitive host directory (${ctx.content.trim()})` };
      }
      return null;
    },
  },
  {
    id: "sec-k8s-automount-sa-token",
    name: "Kubernetes Workload Explicitly Enables `automountServiceAccountToken: true`",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-250", "CWE-284"],
    owasp: ["A01:2025", "A02:2025"],
    severity: "medium",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["yaml", "kubernetes", "devops"],
    filePattern: /\.(?:ya?ml)$/i,
    skipTests: false,
    ruleRef: "CWE-250 · CIS Kubernetes Benchmark 5.1.6 · .github/instructions/devops/containers-k8s.instructions.md",
    description: "Explicitly setting `automountServiceAccountToken: true` injects a bearer ServiceAccount JWT into `/var/run/secrets/kubernetes.io/serviceaccount/token`, increasing blast radius after container compromise.",
    remediation: "Set `automountServiceAccountToken: false` on ServiceAccounts and Pod specs unless the workload explicitly needs Kubernetes API access (and scope that ServiceAccount via minimal RBAC).",
    falsePositiveNotes: "Triggers only on explicit `automountServiceAccountToken: true` declarations in YAML manifests.",
    match: ({ content }) => {
      const m = content.match(/\bautomountServiceAccountToken\s*:\s*true\b/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-iac-cloud-overpermissive",
    name: "Over-Permissive Cloud IAM, Public Storage Bucket, or `0.0.0.0/0` Ingress (IaC)",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-732", "CWE-284"],
    owasp: ["A01:2025", "A02:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["terraform", "bicep", "yaml", "json", "devops"],
    filePattern: /\.(?:tf|tfvars|hcl|bicep|ya?ml|json)$/i,
    skipTests: true,
    ruleRef: "CWE-732 · OWASP A02:2025 · .github/instructions/devops/iac-cloud.instructions.md",
    description: "Infrastructure-as-Code exposes a public storage bucket (`public-read`/`public-read-write`), wildcard IAM policy (`Action: *` + `Resource: *`), or open `0.0.0.0/0` ingress on admin/DB ports (22, 3389, 5432, 3306, 6379, 27017).",
    remediation: "Restrict IAM actions and ARNs to least privilege, block public bucket ACLs, and limit admin/DB security group ingress to private CIDRs or SSM/bastion access.",
    falsePositiveNotes: "Only flags `0.0.0.0/0` when paired with sensitive DB/SSH/RDP ports in the same rule block.",
    match: (ctx) => {
      const { content } = ctx;
      if (/\bacl\s*=\s*["']public-read(?:-write)?["']/.test(content)) return { hit: content.trim() };
      if (/["']?(?:Action|actions)["']?\s*[:=]\s*\[?\s*["']\*["']/.test(content)) {
        const resLine = windowLines(ctx, 3, 4).find((l) => /["']?(?:Resource|resources)["']?\s*[:=]\s*\[?\s*["']\*["']/.test(l.content));
        if (resLine) {
          return {
            hit: 'Wildcard IAM policy ("Action": "*" on "Resource": "*")',
            evidenceLines: [resLine.lineNumber],
          };
        }
      }
      if (/0\.0\.0\.0\/0/.test(content)) {
        if (/\b(?:22|3389|5432|3306|6379|27017|9200|1433)\b/.test(windowText(ctx, 5, 4))) {
          return { hit: "0.0.0.0/0 ingress on administrative or database port" };
        }
      }
      return null;
    },
  },
  {
    id: "sec-iac-unencrypted-storage",
    name: "Cloud Storage / Database / Volume Encryption Explicitly Disabled (IaC)",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-311"],
    owasp: ["A04:2025", "A02:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["terraform", "bicep", "yaml", "devops"],
    filePattern: /\.(?:tf|hcl|bicep|ya?ml)$/i,
    skipTests: true,
    ruleRef: "CWE-311 · CIS Cloud Benchmarks · .github/instructions/devops/iac-cloud.instructions.md",
    description: "Infrastructure configuration explicitly sets `storage_encrypted = false`, `encrypted = false`, `enable_https_traffic_only = false`, or `supportsHttpsTrafficOnly: false`, leaving data at rest or in transit unencrypted.",
    remediation: "Set `storage_encrypted = true`, `encrypted = true`, and `enable_https_traffic_only = true` with KMS customer-managed keys where required.",
    falsePositiveNotes: "Matches explicit resource encryption attributes set to `false` (ignores Terraform `variable` default declarations).",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:storage_encrypted|encrypted|enable_https_traffic_only|supportsHttpsTrafficOnly)\s*[:=]\s*false\b/i
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-iac-public-database-exposure",
    name: "Managed Cloud Database Configured as Publicly Accessible (`publicly_accessible = true`)",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-284", "CWE-732"],
    owasp: ["A01:2025", "A02:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["terraform", "bicep", "yaml", "devops"],
    filePattern: /\.(?:tf|hcl|bicep|ya?ml)$/i,
    skipTests: true,
    ruleRef: "CWE-284 · CIS AWS/Azure Database Benchmarks · .github/instructions/devops/iac-cloud.instructions.md",
    description: "Setting `publicly_accessible = true` (AWS RDS) or `publicNetworkAccess: Enabled` (Azure SQL/Storage) exposes the database endpoint directly on the public internet.",
    remediation: "Set `publicly_accessible = false` / `publicNetworkAccess: Disabled`, place the database in private subnets, and restrict ingress via VPC Security Groups or Private Endpoints.",
    falsePositiveNotes: "Triggers only on explicit public-access enablement properties in IaC manifests.",
    match: ({ content }) => {
      const m = content.match(/(?:\bpublicly_accessible\s*[:=]\s*true\b|\bpublicNetworkAccess\s*[:=]\s*["']Enabled["'])/i);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-iac-s3-public-access-block-disabled",
    name: "AWS S3 Public Access Block Explicitly Disabled (IaC)",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-732", "CWE-284"],
    owasp: ["A01:2025", "A02:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["terraform", "yaml", "devops"],
    filePattern: /\.(?:tf|hcl|ya?ml)$/i,
    skipTests: true,
    ruleRef: "CWE-732 · CIS AWS Foundations Benchmark · .github/instructions/devops/iac-cloud-security.instructions.md",
    description: "Disabling S3 `block_public_acls`, `block_public_policy`, `ignore_public_acls`, or `restrict_public_buckets` exposes S3 bucket data to public internet access.",
    remediation: "Set all four S3 Public Access Block flags to `true` and serve public web assets via CloudFront with Origin Access Control (OAC).",
    falsePositiveNotes: "Matches explicit `= false` on S3 public access block attributes.",
    match: ({ content }) => {
      const m = content.match(/\b(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*[:=]\s*false\b/i);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-iac-imdsv1-allowed",
    name: "AWS EC2 IMDSv1 Enabled (`http_tokens = optional`), Facilitating SSRF Credential Theft",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-918", "CWE-287"],
    owasp: ["A02:2025", "A01:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["terraform", "yaml", "devops"],
    filePattern: /\.(?:tf|hcl|ya?ml)$/i,
    skipTests: true,
    ruleRef: "CWE-918 · AWS IMDSv2 Security Best Practices · .github/instructions/devops/iac-cloud-security.instructions.md",
    description: "Setting `http_tokens = \"optional\"` leaves EC2 Instance Metadata Service v1 active, allowing any simple GET SSRF vulnerability to steal EC2 IAM role credentials.",
    remediation: 'Enforce IMDSv2 by setting `http_tokens = "required"` and `http_put_response_hop_limit = 1`.',
    falsePositiveNotes: "Directly flags `http_tokens` set to `optional`.",
    match: ({ content }) => {
      const m = content.match(/\b(?:http_tokens|HttpTokens)\s*[:=]\s*["']optional["']/i);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-iac-nginx-server-tokens-or-autoindex",
    name: "Nginx Directory Listing (`autoindex on`) or Version Disclosure (`server_tokens on`)",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-548", "CWE-200"],
    owasp: ["A02:2025"],
    severity: "medium",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["nginx", "devops"],
    filePattern: /(?:nginx[^/]*\.conf|\.conf)$/i,
    skipTests: true,
    ruleRef: "CWE-548 · CWE-200 · OWASP A02:2025 · CIS Nginx Benchmark",
    description: "Enabling `autoindex on;` exposes directory listings of server files and backups, and `server_tokens on;` leaks exact Nginx build versions in headers and error pages.",
    remediation: "Set `autoindex off;` and `server_tokens off;` in Nginx server/http blocks.",
    falsePositiveNotes: "Scoped strictly to `.conf` files containing `autoindex on;` or `server_tokens on;`.",
    match: ({ content }) => {
      const m = content.match(/\b(?:autoindex|server_tokens)\s+on\s*;/i);
      return m ? { hit: m[0] } : null;
    },
  },
]);

export const DATABASE_RULES = defineSecurityRules([
  {
    id: "sec-db-rls-disabled-or-public-grant",
    name: "Database Row-Level Security Disabled or Overly Broad `GRANT ALL ... TO PUBLIC`",
    domain: "database",
    cwe: ["CWE-732", "CWE-284"],
    owasp: ["A01:2025", "A02:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "internal",
    languages: ["sql"],
    filePattern: /\.sql$/i,
    skipTests: true,
    ruleRef: "CWE-732 · OWASP A01:2025 · .github/instructions/sql/security.instructions.md",
    description: "Disabling PostgreSQL Row-Level Security (`DISABLE ROW LEVEL SECURITY`) or granting `ALL PRIVILEGES` / `SUPERUSER` to `PUBLIC` / `anon` removes tenant isolation and least-privilege controls.",
    remediation: "Keep `ENABLE ROW LEVEL SECURITY` / `FORCE ROW LEVEL SECURITY` active on multi-tenant tables and grant minimal schema/table privileges to dedicated application roles.",
    falsePositiveNotes: "Scoped strictly to `.sql` files.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b|\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\b[^;\n]*\bTO\s+(?:PUBLIC|anon)\b|\bALTER\s+(?:ROLE|USER)\s+\S+\s+(?:WITH\s+)?SUPERUSER\b)/i
      );
      return m ? { hit: m[0].slice(0, 100) } : null;
    },
  },
  {
    id: "sec-db-sql-dynamic-exec",
    name: "SQL Injection Inside Stored Procedure / PL-pgSQL (`EXECUTE` / `sp_executesql` with Concatenation)",
    domain: "database",
    cwe: ["CWE-89"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-66"],
    severity: "critical",
    confidence: "high",
    exploitability: "moderate",
    exposure: "authenticated",
    languages: ["sql"],
    filePattern: /\.sql$/i,
    skipTests: true,
    ruleRef: "CWE-89 · .github/instructions/sql/security.instructions.md",
    description: "Building dynamic SQL with `||` or `+` concatenation inside `EXECUTE` (PL/pgSQL) or `EXEC(...)` / `sp_executesql` (T-SQL) without `format(..., %I/%L)` or `USING` parameters introduces second-order SQL injection inside stored procedures.",
    remediation: "Use `EXECUTE 'SELECT ... WHERE id = $1' USING p_id;` or `format('SELECT ... FROM %I', tbl)` in PostgreSQL, and parameterized `sp_executesql` with `@param` definitions in SQL Server.",
    falsePositiveNotes: "Skips `EXECUTE format(...` using `%I`/`%L` safely.",
    match: ({ content }) => {
      if (/\bEXECUTE\s+format\s*\(/i.test(content)) return null;
      const m = content.match(
        /(?:\bEXECUTE\s+(?:IMMEDIATE\s+)?'[^']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*'\s*\|\|\s*[A-Za-z_]|\bEXEC\s*\(\s*'[^']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*'\s*\+\s*@[A-Za-z_])/i
      );
      return m ? { hit: m[0].slice(0, 105) } : null;
    },
  },
  {
    id: "sec-db-security-definer-search-path",
    name: "PostgreSQL `SECURITY DEFINER` Function Missing Safe `SET search_path`",
    domain: "database",
    cwe: ["CWE-426", "CWE-269"],
    owasp: ["A01:2025", "A02:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "authenticated",
    detectionMethod: "deterministic-multiline",
    languages: ["sql"],
    filePattern: /\.sql$/i,
    skipTests: true,
    ruleRef: "CWE-426 · PostgreSQL CREATE FUNCTION Security · .github/instructions/sql/security.instructions.md",
    description: "A `SECURITY DEFINER` function runs with the privileges of its creator (often a superuser/owner). Without an explicit `SET search_path = pg_catalog, public` (or empty), a caller can shadow functions/operators in a writable schema to escalate privileges.",
    remediation: "Always add `SET search_path = ''` (or `SET search_path = pg_catalog, pg_temp` with schema-qualified identifiers) on every `SECURITY DEFINER` function.",
    falsePositiveNotes: "Inspects 4 surrounding lines for `SET search_path` before flagging.",
    match: (ctx) => {
      if (!/\bSECURITY\s+DEFINER\b/i.test(ctx.content)) return null;
      if (/\bSET\s+search_path\b/i.test(windowText(ctx, 2, 4))) return null;
      return { hit: "SECURITY DEFINER without SET search_path" };
    },
  },
  {
    id: "sec-db-sslmode-disable",
    name: "Database Connection Explicitly Disables TLS (`sslmode=disable` / `encrypt=false`)",
    domain: "database",
    cwe: ["CWE-319", "CWE-295"],
    owasp: ["A04:2025", "A02:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: true,
    ruleRef: "CWE-319 · OWASP A04:2025 · .github/instructions/sql/security.instructions.md",
    description: "Configuring `sslmode=disable`, `tls=false`, or `TrustServerCertificate=True` (with `Encrypt=False`) on a non-local database connection sends queries, credentials, and PII over cleartext.",
    remediation: "Use `sslmode=verify-full` (or `require` with pinned CA) and `Encrypt=True;TrustServerCertificate=False` for all non-local database connections.",
    falsePositiveNotes: "Skips localhost / 127.0.0.1 / docker-local database URIs.",
    match: ({ content }) => {
      if (/\b(?:localhost|127\.0\.0\.1|host\.docker\.internal)\b/i.test(content)) return null;
      const m = content.match(/(?:[?&]sslmode=disable\b|\bEncrypt\s*=\s*False\b|\bssl\s*:\s*false\b(?=.*(?:postgres|mysql|pg|pool|database)))/i);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-db-rls-permissive-always-true",
    name: "Permissive Multi-Tenant RLS Policy (`USING (true)` / `WITH CHECK (true)`)",
    domain: "database",
    cwe: ["CWE-863", "CWE-284"],
    owasp: ["A01:2025"],
    severity: "high",
    confidence: "medium",
    exploitability: "trivial",
    exposure: "authenticated",
    languages: ["sql"],
    filePattern: /\.sql$/i,
    skipTests: true,
    ruleRef: "CWE-863 · OWASP A01:2025 · .github/instructions/sql/security.instructions.md",
    description: "A PostgreSQL Row-Level Security `CREATE POLICY` for `INSERT`/`UPDATE`/`DELETE`/`ALL` uses `USING (true)` or `WITH CHECK (true)`, effectively allowing any authenticated or anonymous role to read or mutate every tenant's rows.",
    remediation: "Bind the RLS policy expression to the authenticated tenant/user claim (`USING (tenant_id = current_setting('app.tenant_id')::uuid)` or `auth.uid() = user_id`).",
    falsePositiveNotes: "Skips read-only `FOR SELECT` policies on explicitly public tables unless `FOR ALL`/`UPDATE`/`DELETE` uses `(true)`.",
    match: (ctx) => {
      const text = ctx.content;
      const nearby = windowText(ctx, 2, 2);
      if (/\bCREATE\s+POLICY\b/i.test(nearby) && /\bFOR\s+(?:ALL|UPDATE|DELETE|INSERT)\b/i.test(nearby)) {
        const m = text.match(/\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i);
        if (m) return { hit: `Permissive RLS policy: ${m[0]}` };
      }
      return null;
    },
  },
  {
    id: "sec-db-mysql-local-infile",
    name: "MySQL `local_infile` / `allowLoadLocalInfile` Enabled (Arbitrary Client File Read)",
    domain: "database",
    cwe: ["CWE-200", "CWE-73"],
    owasp: ["A02:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["all"],
    filePattern: CODE_AND_CONFIG_FILES,
    skipTests: true,
    ruleRef: "CWE-73 · MySQL LOAD DATA LOCAL Security",
    description: "Enabling `allowLoadLocalInfile=true` / `local_infile=1` allows a rogue or compromised MySQL server to read arbitrary files from the application server host.",
    remediation: "Disable `local_infile` (`allowLoadLocalInfile=false`, `local_infile=0`) on both database clients and servers.",
    falsePositiveNotes: "Matches explicit `allowLoadLocalInfile` or `local_infile` enablement.",
    match: ({ content }) => {
      const m = content.match(/(?:\ballowLoadLocalInfile\s*[:=]\s*(?:true|1)\b|\blocal_infile\s*[:=]\s*(?:1|ON|true)\b|MYSQLI_OPT_LOCAL_INFILE)/i);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-db-redis-no-auth-public-bind",
    name: "Redis Configured Without Password or Bound Publicly (`bind 0.0.0.0` / `protected-mode no`)",
    domain: "database",
    cwe: ["CWE-306", "CWE-284"],
    owasp: ["A02:2025", "A07:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["config", "devops"],
    filePattern: /(?:redis[^/]*\.conf|\.conf)$/i,
    skipTests: true,
    ruleRef: "CWE-306 · Redis Security Best Practices",
    description: "Setting `protected-mode no` or binding Redis publicly (`bind 0.0.0.0` / `bind *`) without `requirepass` / ACL authentication exposes Redis to unauthenticated remote takeover and RCE.",
    remediation: "Keep `protected-mode yes`, bind to loopback or private interface (`bind 127.0.0.1 ::1`), enable TLS, and configure Redis ACLs or strong `requirepass`.",
    falsePositiveNotes: "Scoped strictly to `.conf` files; skips `bind 0.0.0.0` only if `requirepass` or `aclfile` is explicitly configured in the same file.",
    match: ({ content, fileLines }) => {
      const pm = content.match(/^\s*protected-mode\s+no\b/i);
      if (pm) return { hit: pm[0].trim() };
      const pubBind = content.match(/^\s*bind\s+(?:0\.0\.0\.0|\*(?:\s|$)|::(?:\s|$))/i);
      if (pubBind) {
        const hasAuth = fileLines.some((l) => /^\s*(?:requirepass|aclfile|user\s+\S+\s+on)\b/i.test(l.content));
        if (!hasAuth) return { hit: `${pubBind[0].trim()} without requirepass/ACL` };
      }
      return null;
    },
  },
]);

export const MOBILE_RULES = defineSecurityRules([
  {
    id: "sec-mobile-ios-ats-bypass",
    name: "iOS App Transport Security (ATS) Disabled Globally (`NSAllowsArbitraryLoads`)",
    domain: "mobile",
    cwe: ["CWE-319"],
    owasp: ["M5:2024", "MASVS-NETWORK-1", "A04:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["ios", "swift", "xml"],
    filePattern: /Info\.plist$/i,
    skipTests: false,
    ruleRef: "MASVS-NETWORK-1 · CWE-319 · .github/instructions/ios/security.instructions.md",
    description: "`NSAllowsArbitraryLoads` is set to `true` in `Info.plist`, permitting cleartext HTTP traffic across all domains.",
    remediation: "Remove `NSAllowsArbitraryLoads` and enforce HTTPS/TLS 1.2+ across all endpoints.",
    falsePositiveNotes: "Checks the next 2 lines after `<key>NSAllowsArbitraryLoads</key>` for `<true/>` and attributes PR diffs accurately when `<true/>` is added beneath an unchanged key.",
    match: (ctx) => {
      if (!/<key>\s*NSAllowsArbitraryLoads\s*<\/key>/i.test(ctx.content)) return null;
      const trueLine = windowLines(ctx, 0, 2).find((l) => /<true\s*\/>/i.test(l.content));
      if (trueLine) {
        return {
          hit: "NSAllowsArbitraryLoads = true in Info.plist",
          evidenceLines: [trueLine.lineNumber],
        };
      }
      return null;
    },
  },
  {
    id: "sec-mobile-android-webview-unsafe",
    name: "Insecure Android WebView Configuration (JavaScript Bridge / File Access / SSL Error Proceed)",
    domain: "mobile",
    cwe: ["CWE-749", "CWE-295"],
    owasp: ["M8:2024", "MASVS-PLATFORM-2", "A04:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    languages: ["kotlin", "java", "android"],
    filePattern: /\.(?:kt|java)$/i,
    skipTests: true,
    ruleRef: "MASVS-PLATFORM-2 · CWE-749 · .github/instructions/android/security.instructions.md",
    description: "Android WebView calls `handler.proceed()` inside `onReceivedSslError` (bypassing TLS), enables universal file URL access, or exposes `addJavascriptInterface`.",
    remediation: "Call `handler.cancel()` on SSL errors, disable `allowFileAccessFromFileURLs`/`allowUniversalAccessFromFileURLs`, and restrict WebView navigation to trusted HTTPS origins.",
    falsePositiveNotes: "Targets exact Android WebView unsafe APIs.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\b(?:allowUniversalAccessFromFileURLs|allowFileAccessFromFileURLs)\s*=\s*true\b|\bsetAllow(?:Universal)?AccessFromFileURLs\s*\(\s*true\s*\)|\b(?:sslErrorHandler|handler)\.proceed\s*\(\s*\)|\baddJavascriptInterface\s*\()/
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-mobile-plaintext-secret-storage",
    name: "Sensitive Credential Stored in Unencrypted Mobile Storage (`UserDefaults` / `SharedPreferences` / `AsyncStorage`)",
    domain: "mobile",
    cwe: ["CWE-312", "CWE-922"],
    owasp: ["M9:2024", "MASVS-STORAGE-1", "A04:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["swift", "kotlin", "java", "dart", "javascript", "typescript"],
    filePattern: /\.(?:swift|kt|java|dart|[jt]sx?)$/i,
    skipTests: true,
    ruleRef: "MASVS-STORAGE-1 · CWE-312 · .github/instructions/mobile",
    description: "Tokens, passwords, or private keys are written to plaintext mobile storage (`UserDefaults`, `SharedPreferences`, `AsyncStorage`) instead of hardware-backed Keychain / Android Keystore.",
    remediation: "Use iOS Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`), Android `EncryptedSharedPreferences`/Keystore, `flutter_secure_storage`, or `expo-secure-store`.",
    falsePositiveNotes: "Skips EncryptedSharedPreferences/Keychain/SecureStorage and triggers only on keys explicitly referencing token, password, secret, jwt, session, or apiKey.",
    match: (ctx) => {
      if (/EncryptedSharedPreferences|SecureStorage|Keychain/i.test(windowText(ctx, 2, 1))) return null;
      const m = ctx.content.match(
        /(?:UserDefaults\.standard\.set\s*\([^)]*(?:token|password|secret|jwt|api[_-]?key|session)|(?:SharedPreferences[^;\n]*|prefs|editor)\.putString\s*\(\s*["'][^"']*(?:token|password|secret|jwt|api[_-]?key|session)|AsyncStorage\.setItem\s*\(\s*["'`][^"'`]*(?:token|password|secret|jwt|api[_-]?key|session)|(?:prefs|sharedPreferences|preferences)\.setString\s*\(\s*["'][^"']*(?:token|password|secret|jwt|api[_-]?key|session))/i
      );
      return m ? { hit: m[0].slice(0, 105) } : null;
    },
  },
  {
    id: "sec-mobile-android-mutable-pending-intent",
    name: "Android `PendingIntent` Created with `FLAG_MUTABLE` or Missing `FLAG_IMMUTABLE`",
    domain: "mobile",
    cwe: ["CWE-927"],
    owasp: ["M8:2024", "MASVS-PLATFORM-1"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "local",
    detectionMethod: "deterministic-multiline",
    languages: ["kotlin", "java", "android"],
    filePattern: /\.(?:kt|java)$/i,
    skipTests: true,
    ruleRef: "MASVS-PLATFORM-1 · CWE-927 · Android PendingIntent Security",
    description: "Creating a `PendingIntent` with `FLAG_MUTABLE` or without `FLAG_IMMUTABLE` allows receiving components to alter the wrapped Intent action/extras/component, enabling privilege escalation.",
    remediation: "Use `PendingIntent.FLAG_IMMUTABLE` unless mutability is strictly required (e.g., inline notification reply), and always specify an explicit target Component/Package.",
    falsePositiveNotes: "Flags explicit `PendingIntent.FLAG_MUTABLE` or `PendingIntent.getActivity/Broadcast/Service(...)` missing `FLAG_IMMUTABLE`.",
    match: (ctx) => {
      const mut = ctx.content.match(/\bPendingIntent\.FLAG_MUTABLE\b/);
      if (mut) return { hit: mut[0] };
      if (!/\bPendingIntent\.get(?:Activity|Broadcast|Service|ForegroundService)\s*\(/.test(ctx.content)) return null;
      if (/FLAG_IMMUTABLE/.test(windowText(ctx, 0, 3))) return null;
      return { hit: "PendingIntent created without FLAG_IMMUTABLE" };
    },
  },
  {
    id: "sec-mobile-android-manifest-debug-backup",
    name: "Android Manifest Enables `android:debuggable=\"true\"` or `android:allowBackup=\"true\"`",
    domain: "mobile",
    cwe: ["CWE-489", "CWE-530"],
    owasp: ["M8:2024", "MASVS-RESILIENCE-2", "MASVS-STORAGE-2"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["xml", "android"],
    filePattern: /AndroidManifest\.xml$/i,
    skipTests: false,
    ruleRef: "MASVS-STORAGE-2 · CWE-489 · .github/instructions/android/security.instructions.md",
    description: "`android:debuggable=\"true\"` permits attaching a debugger and inspecting runtime memory/keys; `android:allowBackup=\"true\"` allows ADB/cloud extraction of app private data.",
    remediation: 'Remove `android:debuggable="true"` from manifests (let Gradle control debug builds) and set `android:allowBackup="false"` (or configure `android:dataExtractionRules`).',
    falsePositiveNotes: "Scoped exclusively to `AndroidManifest.xml`.",
    match: ({ content }) => {
      const m = content.match(/android:(?:debuggable|allowBackup)\s*=\s*["']true["']/);
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-mobile-android-exported-component",
    name: "Android Exported Non-Launcher Activity / Service / Receiver / Provider Missing `android:permission` Guard",
    domain: "mobile",
    cwe: ["CWE-926"],
    owasp: ["M8:2024", "MASVS-PLATFORM-1"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "internal",
    detectionMethod: "deterministic-multiline",
    languages: ["xml", "android"],
    filePattern: /AndroidManifest\.xml$/i,
    skipTests: false,
    ruleRef: "MASVS-PLATFORM-1 · CWE-926 · .github/instructions/android/security.instructions.md",
    description: "An exported `<service>`, `<receiver>`, `<provider>`, or non-launcher `<activity>` with `android:exported=\"true\"` and no `android:permission` attribute can be invoked or queried by any malicious app installed on the device.",
    remediation: 'Set `android:exported="false"` for internal components, or require a signature-level `android:permission` and validate caller UID/package.',
    falsePositiveNotes: "Flags exported `<service>`, `<receiver>`, `<provider>`, and non-launcher `<activity>` elements lacking `android:permission` (exempts launcher activities declaring `android.intent.action.MAIN` / `LAUNCHER`).",
    match: (ctx) => {
      if (!/android:exported\s*=\s*["']true["']/.test(ctx.content)) return null;
      const nearby = windowText(ctx, 3, 5);
      if (/android:permission\s*=/.test(nearby)) return null;
      if (/<(?:service|receiver|provider)\b/.test(windowText(ctx, 2, 2))) {
        return { hit: "Exported Android service/receiver/provider without android:permission" };
      }
      if (/<activity\b/.test(windowText(ctx, 2, 1))) {
        if (/android\.intent\.action\.MAIN|android\.intent\.category\.LAUNCHER/.test(nearby)) return null;
        return { hit: "Exported non-launcher Android <activity> without android:permission" };
      }
      return null;
    },
  },
  {
    id: "sec-mobile-ios-weak-keychain-accessibility",
    name: "iOS Keychain Item Uses Weak Accessibility (`kSecAttrAccessibleAlways*`)",
    domain: "mobile",
    cwe: ["CWE-522", "CWE-312"],
    owasp: ["M9:2024", "MASVS-STORAGE-1"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "internal",
    languages: ["swift", "ios"],
    filePattern: /\.(?:swift|m|mm)$/i,
    skipTests: true,
    ruleRef: "MASVS-STORAGE-1 · CWE-522 · .github/instructions/ios/security.instructions.md",
    description: "`kSecAttrAccessibleAlways` and `kSecAttrAccessibleAlwaysThisDeviceOnly` are deprecated and allow Keychain items to be read even when the device is locked.",
    remediation: "Use `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (or `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` for background tasks) with biometric access control where appropriate.",
    falsePositiveNotes: "Matches deprecated `kSecAttrAccessibleAlways*` constants directly.",
    match: ({ content }) => {
      const m = content.match(/\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b/);
      return m ? { hit: m[0] } : null;
    },
  },
]);

export const AI_LLM_RULES = defineSecurityRules([
  {
    id: "sec-llm-unsafe-output-execution",
    name: "Improper Output Handling: LLM Output Passed Directly to Code/Shell/HTML Sink",
    domain: "ai-llm",
    cwe: ["CWE-94", "CWE-78", "CWE-79"],
    owasp: ["LLM05:2025", "A05:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "python"],
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    skipTests: true,
    ruleRef: "OWASP LLM05:2025 (Improper Output Handling) · CWE-94 · rules/common/security.md",
    description: "Unvalidated LLM output is passed straight into `eval()`, `exec()`, `subprocess`, `innerHTML`, or `dangerouslySetInnerHTML`. Prompt injection can turn this directly into RCE or XSS.",
    remediation: "Treat all LLM output as untrusted input: parse against a strict JSON schema, never `eval`/`exec` model text, and HTML-escape/sanitize before rendering.",
    falsePositiveNotes: "Triggers when recognizable LLM completion variable names flow directly into dangerous sinks.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\b(?:eval|exec|execSync|os\.system|subprocess\.run)\s*\([^)]*(?:llm|ai|gpt|gemini|claude|model|assistant|completion|choices\[0\])[^)]*\)|(?:innerHTML\s*=|dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:)[^;\n]*(?:llm|aiResponse|completion|modelOutput|assistantMessage|choices\[0\]))/i
      );
      return m ? { hit: m[0].slice(0, 110) } : null;
    },
  },
  {
    id: "sec-llm-system-prompt-injection",
    name: "Direct Prompt Injection Risk: Unsanitized User Input Interpolated Into System Prompt",
    domain: "ai-llm",
    cwe: ["CWE-1427", "CWE-74"],
    owasp: ["LLM01:2025"],
    severity: "high",
    confidence: "medium",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "python"],
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    skipTests: true,
    ruleRef: "OWASP LLM01:2025 (Prompt Injection) · rules/common/security.md",
    description: "Request input is interpolated directly into a `role: 'system'` / `systemInstruction` message, allowing attackers to override system instructions and bypass guardrails.",
    remediation: "Keep system prompts static and separate; place untrusted user/RAG data in dedicated `user` messages wrapped in explicit untrusted-data delimiters, and enforce authorization outside the LLM.",
    falsePositiveNotes: "Flags direct interpolation of `req.body`/`req.query`/`userInput` inside `systemPrompt` / `role: 'system'` content.",
    match: ({ content }) => {
      const m = content.match(
        /(?:role\s*:\s*["']system["'][^;\n]*\$\{[^}]*(?:req\.|user|input|query|body|message)|system(?:Prompt|Instruction)\s*[:=]\s*(?:`[^`]*\$\{[^}]*(?:req\.|userInput|userQuery|body)|f["'][^"']*\{[^}]*(?:request\.|user_input|query)))/i
      );
      return m ? { hit: m[0].slice(0, 110) } : null;
    },
  },
  {
    id: "sec-llm-sql-output-execution",
    name: "Improper Output Handling: LLM-Generated SQL Executed Directly Against Database",
    domain: "ai-llm",
    cwe: ["CWE-89"],
    owasp: ["LLM05:2025", "LLM06:2025", "A05:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "authenticated",
    languages: ["javascript", "typescript", "python"],
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    skipTests: true,
    ruleRef: "OWASP LLM05:2025 · LLM06:2025 (Excessive Agency) · CWE-89",
    description: "Passing LLM-generated SQL (`generatedSql`, `llmSql`, `aiQuery`, `completion`) directly into `db.query` / `cursor.execute` / `$queryRawUnsafe` enables prompt-injected data exfiltration or destructive DDL/DML.",
    remediation: "Never execute raw LLM-generated SQL with write/broad permissions; use a structured tool/query DSL allow-list, read-only tenant-scoped DB roles, AST SQL validation, and row limits.",
    falsePositiveNotes: "Targets database execution sinks receiving variables explicitly named `llmSql`, `aiSql`, `generatedSql`, or `modelSql`.",
    match: ({ content }) => {
      const m = content.match(
        /(?:^|[^\w$])(?:query|execute|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:llm|ai|gpt|gemini|claude|model|generated)(?:Sql|Query)\b/i
      );
      return m ? { hit: m[0].trim() } : null;
    },
  },
  {
    id: "sec-llm-excessive-agency-unrestricted-tool",
    name: "Excessive Agency: LLM Agent Granted Unrestricted Shell/Python Execution Tool",
    domain: "ai-llm",
    cwe: ["CWE-250", "CWE-78"],
    owasp: ["LLM06:2025", "A05:2025"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "authenticated",
    languages: ["python", "javascript", "typescript"],
    filePattern: /\.(?:py|[cm]?[jt]sx?)$/i,
    skipTests: true,
    ruleRef: "OWASP LLM06:2025 (Excessive Agency) · CWE-250",
    description: "Enabling LangChain `allow_dangerous_code=True`, `allow_dangerous_requests=True`, `PythonREPLTool`, or `ShellTool` on an agent allows prompt injection to execute arbitrary code or OS commands on the host.",
    remediation: "Remove unrestricted shell/Python REPL tools from LLM agents, or isolate code execution inside an ephemeral sandbox container with zero network/secret access and explicit human-in-the-loop approval.",
    falsePositiveNotes: "Matches explicit dangerous agent opt-in flags and unrestricted execution tools.",
    match: ({ content }) => {
      const m = content.match(
        /(?:\ballow_dangerous_code\s*=\s*True\b|\ballow_dangerous_requests\s*=\s*True\b|\b(?:ShellTool|PythonREPLTool|PythonAstREPLTool|BashProcess)\s*\()/
      );
      return m ? { hit: m[0] } : null;
    },
  },
  {
    id: "sec-llm-system-prompt-secret-leak",
    name: "Sensitive Credential / API Key Embedded Directly in LLM Prompt",
    domain: "ai-llm",
    cwe: ["CWE-200", "CWE-522"],
    owasp: ["LLM02:2025", "LLM07:2025"],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["javascript", "typescript", "python"],
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    skipTests: true,
    ruleRef: "OWASP LLM02:2025 (Sensitive Information Disclosure) · LLM07:2025",
    description: "Interpolating secrets, API keys, DB URLs, or private passwords into an LLM prompt exposes them to prompt-extraction attacks and third-party model-provider logs.",
    remediation: "Never include secrets or raw credentials in prompts; keep credentials strictly inside server-side tool execution code.",
    falsePositiveNotes: "Flags explicit interpolation of `process.env.*SECRET/KEY/TOKEN/PASSWORD` or `os.environ[...SECRET/KEY/PASSWORD]` into prompt strings.",
    match: ({ content }) => {
      const m = content.match(
        /\b(?:systemPrompt|prompt|systemInstruction|messages)\b[^;\n]*(?:\$\{[^}]*(?:SECRET|API_KEY|PASSWORD|DATABASE_URL|PRIVATE_KEY)|os\.(?:environ|getenv)\s*[\[(]\s*["'][^"']*(?:SECRET|API_KEY|PASSWORD|DATABASE_URL|PRIVATE_KEY))/i
      );
      return m ? { hit: m[0].slice(0, 110) } : null;
    },
  },
  {
    id: "sec-llm-rag-unscoped-vector-query",
    name: "RAG Vector Search Missing Tenant/User Isolation Filter",
    domain: "ai-llm",
    cwe: ["CWE-863", "CWE-200"],
    owasp: ["LLM02:2025", "LLM08:2025", "A01:2025"],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "authenticated",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript", "python"],
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    skipTests: true,
    ruleRef: "OWASP LLM08:2025 (Vector and Embedding Weaknesses) · CWE-863",
    description: "Calling vector store retrieval (`similarity_search`, `similaritySearch`, `index.query`) without a `filter` / `namespace` scoping results to the caller's tenant or access ACL can leak cross-tenant confidential documents into LLM responses.",
    remediation: "Always pass a server-derived tenant/ACL `filter` or per-tenant `namespace` to every vector DB query before augmenting LLM prompts.",
    falsePositiveNotes: "Inspects 4 surrounding lines for `filter`, `namespace`, `tenant`, `org`, or `where` before flagging.",
    match: (ctx) => {
      const m = ctx.content.match(/\.(?:similarity_search|similaritySearch|similarity_search_with_score)\s*\(\s*[^,)]+\s*(?:,\s*(?:k\s*=\s*)?\d+\s*)?\)/);
      if (!m) return null;
      if (/\b(?:filter|namespace|tenant|org_id|tenantId|user_id|where)\b/i.test(windowText(ctx, 2, 3))) return null;
      return { hit: `${m[0].slice(0, 90)} without tenant/ACL filter` };
    },
  },
]);

export const MEMORY_SYSTEM_RULES = defineSecurityRules([
  {
    id: "sec-mem-c-unbounded-string-copy",
    name: "C/C++ Classic Buffer Overflow Function (`gets` / `strcpy` / `strcat` / `sprintf` / `vsprintf`)",
    domain: "memory-system",
    cwe: ["CWE-120", "CWE-787"],
    owasp: [],
    capec: ["CAPEC-100"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["c", "cpp"],
    filePattern: C_CPP_FILES,
    skipTests: true,
    ruleRef: "CWE-120 · CWE-787 · SEI CERT STR31-C · .github/instructions/cpp/security.instructions.md",
    references: ["SEI CERT STR31-C", "CWE-120", "CWE-787"],
    description: "`gets`, `strcpy`, `strcat`, `sprintf`, and `vsprintf` perform unbounded writes without checking destination buffer capacity, leading directly to stack/heap buffer overflow and RCE.",
    remediation: "In C, replace unbounded calls with `snprintf(dst, sizeof(dst), \"%s\", src)` (checking the return value for truncation) or `fgets()` for input; avoid relying on `strncpy()` without explicit NUL-termination and bounds checks (it does not NUL-terminate when `src` meets/exceeds `n`). In C++, use `std::string`, `std::string_view`, `std::span`, or `std::format`.",
    falsePositiveNotes: "Skips safe `snprintf`/`vsnprintf` and targets unbounded `gets`/`strcpy`/`strcat`/`sprintf`/`vsprintf`.",
    match: ({ content }) => {
      const m = content.match(/(?:^|[^\w.])(?:gets|strcpy|strcat|sprintf|vsprintf|wcscpy|wcscat)\s*\(/);
      return m ? { hit: m[0].trim() } : null;
    },
  },
  {
    id: "sec-mem-c-format-string",
    name: "C/C++ Format String Vulnerability (`printf(user_input)` / `syslog(prio, user_input)`)",
    domain: "memory-system",
    cwe: ["CWE-134"],
    owasp: [],
    capec: ["CAPEC-135"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["c", "cpp"],
    filePattern: C_CPP_FILES,
    skipTests: true,
    ruleRef: "CWE-134 · SEI CERT FIO30-C · .github/instructions/cpp/security.instructions.md",
    references: ["SEI CERT FIO30-C", "CWE-134"],
    description: "Passing a non-literal string variable as the format argument to `printf`, `fprintf`, `snprintf`, or `syslog` allows `%x`/`%s`/`%n` memory disclosure and arbitrary memory writes.",
    remediation: 'Always pass a compile-time constant format string literal (`printf("%s", user_str);`) and compile with `-Werror=format-security`.',
    falsePositiveNotes: "Triggers only when the format parameter is a variable rather than a quoted format literal.",
    match: ({ content }) => {
      const m = content.match(
        /(?:^|[^\w.])(?:printf\s*\(\s*(?!["']|L"|_T\()[A-Za-z_]\w*\s*\)|(?:fprintf|syslog)\s*\(\s*[^,]+,\s*(?!["']|L")[A-Za-z_]\w*\s*\)|snprintf\s*\(\s*[^,]+,\s*[^,]+,\s*(?!["']|L")[A-Za-z_]\w*\s*\))/
      );
      return m ? { hit: m[0].trim() } : null;
    },
  },
  {
    id: "sec-mem-c-scanf-unbounded",
    name: "C/C++ Unbounded `%s` Format Specifier in `scanf` / `sscanf` / `fscanf`",
    domain: "memory-system",
    cwe: ["CWE-120", "CWE-787"],
    owasp: [],
    severity: "high",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["c", "cpp"],
    filePattern: C_CPP_FILES,
    skipTests: true,
    ruleRef: "CWE-120 · SEI CERT STR31-C · .github/instructions/cpp/security.instructions.md",
    references: ["SEI CERT STR31-C", "CWE-120"],
    description: "Using `%s` without a maximum field width in `scanf`/`sscanf`/`fscanf` writes past the destination buffer when input exceeds buffer length.",
    remediation: 'Always specify an explicit maximum width (`scanf("%63s", buf)` for a 64-byte buffer) or read bounded lines with `fgets()`.',
    falsePositiveNotes: "Skips width-bounded specifiers like `%63s` and `%127s`.",
    match: ({ content }) => {
      const m = content.match(/\b(?:scanf|sscanf|fscanf)\s*\([^;]*%s\b/);
      return m ? { hit: m[0].slice(0, 95) } : null;
    },
  },
  {
    id: "sec-mem-c-command-system-popen",
    name: "C/C++ OS Command Injection via `system()` / `popen()` with Dynamic Argument",
    domain: "memory-system",
    cwe: ["CWE-78"],
    owasp: ["A05:2025", "ASVS-5.0-V1.2"],
    capec: ["CAPEC-88"],
    severity: "critical",
    confidence: "high",
    exploitability: "trivial",
    exposure: "public",
    languages: ["c", "cpp"],
    filePattern: C_CPP_FILES,
    skipTests: true,
    ruleRef: "CWE-78 · SEI CERT ENV33-C · .github/instructions/cpp/security.instructions.md",
    references: ["SEI CERT ENV33-C", "CWE-78"],
    description: "Passing a dynamic buffer/string to C `system()` or `popen()` invokes `/bin/sh -c`, enabling shell metacharacter injection.",
    remediation: "Use `posix_spawn()` or `fork()` + `execve()` with a fixed executable path and explicit `argv[]` array.",
    falsePositiveNotes: "Skips constant literal calls like `system(\"clear\")` and flags variable arguments.",
    match: ({ content }) => {
      const m = content.match(/(?:^|[^\w.])(?:std::)?(?:system|popen)\s*\(\s*(?!["'][^"']*["']\s*[,)])[A-Za-z_]/);
      return m ? { hit: m[0].trim() } : null;
    },
  },
  {
    id: "sec-mem-c-integer-overflow-alloc",
    name: "C/C++ Potential Integer Overflow in Heap Allocation (`malloc(n * sizeof(...))`)",
    domain: "memory-system",
    cwe: ["CWE-190", "CWE-787"],
    owasp: [],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["c", "cpp"],
    filePattern: C_CPP_FILES,
    skipTests: true,
    ruleRef: "CWE-190 · SEI CERT INT30-C · .github/instructions/cpp/security.instructions.md",
    references: ["SEI CERT INT30-C", "SEI CERT MEM35-C", "CWE-190"],
    description: "Multiplying a variable count inside `malloc(count * size)` or `realloc(ptr, count * size)` without an overflow check can wrap around to a tiny allocation, causing a heap buffer overflow on subsequent writes.",
    remediation: "Use `calloc(count, size)` (which checks multiplication overflow), check `count > SIZE_MAX / size` (or `__builtin_mul_overflow`), or use `std::vector<T>` in C++.",
    falsePositiveNotes: "Skips calls guarded by `SIZE_MAX`, `__builtin_mul_overflow`, or `checked_mul` within 3 preceding lines.",
    match: (ctx) => {
      const m = ctx.content.match(/\b(?:malloc|realloc)\s*\([^)]*[A-Za-z_]\w*\s*\*\s*(?:sizeof\s*\([^)]+\)|[A-Za-z_]\w*)/);
      if (!m) return null;
      if (/\b(?:SIZE_MAX|__builtin_mul_overflow|ckd_mul|checked_mul)\b/.test(windowText(ctx, 3, 0))) return null;
      return { hit: m[0].slice(0, 100) };
    },
  },
  {
    id: "sec-mem-c-use-after-free-free-not-nulled",
    name: "C/C++ Potential Use-After-Free (`free(ptr)` Followed by Immediate Dereference)",
    domain: "memory-system",
    cwe: ["CWE-416"],
    owasp: [],
    severity: "critical",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["c", "cpp"],
    filePattern: C_CPP_FILES,
    skipTests: true,
    ruleRef: "CWE-416 · SEI CERT MEM30-C · .github/instructions/cpp/security.instructions.md",
    references: ["SEI CERT MEM30-C", "CWE-416"],
    description: "A pointer is dereferenced (`ptr->...` or `*ptr`) or freed a second time immediately after `free(ptr)` without reassignment, creating a Use-After-Free or Double-Free vulnerability.",
    remediation: "Set pointers to `NULL` immediately after `free(ptr)`, avoid retaining aliased raw pointers, and prefer RAII smart pointers (`std::unique_ptr`) in C++.",
    falsePositiveNotes: "Checks the next 4 lines inside the same control-flow block for dereference/re-free of the freed identifier; stops tracking when `free(ptr)` is followed by an early exit (`return`, `goto`, `break`, `continue`, `exit`, `abort`) or closing branch brace `}`.",
    match: (ctx) => {
      const m = ctx.content.match(/\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)\s*;/);
      if (!m) return null;
      const ident = m[1];
      const afterOnSameLine = ctx.content.slice((m.index ?? 0) + m[0].length);
      // Early exit or closing branch on the same line (e.g. `if (err) { free(buf); return -1; }`)
      if (/\b(?:return|goto|break|continue|exit|abort|_exit)\b|\}/.test(afterOnSameLine)) return null;
      const currentHunk = ctx.nearbyLines[ctx.lineIndex]?.hunkIndex;
      const afterLines = ctx.nearbyLines
        .slice(ctx.lineIndex + 1, Math.min(ctx.nearbyLines.length, ctx.lineIndex + 5))
        .filter((l) => currentHunk === undefined || l.hunkIndex === currentHunk);
      for (const l of afterLines) {
        if (new RegExp(`\\b${ident}\\s*=`).test(l.content)) return null;
        if (new RegExp(`(?:\\b${ident}\\s*->|\\*\\s*${ident}\\b|\\bfree\\s*\\(\\s*${ident}\\s*\\))`).test(l.content)) {
          return {
            hit: `free(${ident}) followed by use/double-free on line ${l.lineNumber}`,
            evidenceLines: [l.lineNumber],
          };
        }
        if (/\b(?:return|goto|break|continue|exit|abort|_exit)\b|^\s*\}/.test(l.content)) return null;
      }
      return null;
    },
  },
  {
    id: "sec-mem-rust-unsafe-raw-ptr",
    name: "Rust `unsafe` Block Performing Raw Pointer Dereference / `transmute` Without Safety Invariant Comment",
    domain: "memory-system",
    cwe: ["CWE-119", "CWE-787"],
    owasp: [],
    severity: "high",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "internal",
    detectionMethod: "deterministic-multiline",
    languages: ["rust"],
    filePattern: RUST_FILES,
    skipTests: true,
    ruleRef: "CWE-119 · Rust Unsafe Code Guidelines · .github/instructions/rust/security.instructions.md",
    references: ["Rustonomicon Unsafe Guidelines", "CWE-119"],
    description: "Using `std::mem::transmute`, `from_raw_parts`, or `get_unchecked` inside `unsafe` without a documented `// SAFETY:` proof risks undefined behavior and memory corruption.",
    remediation: "Prefer safe Rust slices (`get`, `try_into`, `bytemuck`) and when `unsafe` is unavoidable, validate alignment/bounds/lifetimes and document the exact `// SAFETY:` invariant.",
    falsePositiveNotes: "Skips blocks that include a `// SAFETY:` justification comment within 3 preceding lines.",
    match: (ctx) => {
      const m = ctx.content.match(/\b(?:mem::transmute|slice::from_raw_parts(?:_mut)?|get_unchecked(?:_mut)?|set_len)\s*[<(]/);
      if (!m) return null;
      if (/\/\/\s*SAFETY\s*:/i.test(windowText(ctx, 4, 0))) return null;
      return { hit: `${m[0]} without // SAFETY: invariant` };
    },
  },
  {
    id: "sec-mem-go-unsafe-pointer",
    name: "Go `unsafe.Pointer` / `reflect.SliceHeader` Memory Conversion Without Bounds Guard",
    domain: "memory-system",
    cwe: ["CWE-119", "CWE-787"],
    owasp: [],
    severity: "medium",
    confidence: "medium",
    exploitability: "conditional",
    exposure: "internal",
    languages: ["go"],
    filePattern: GO_FILES,
    skipTests: true,
    ruleRef: "CWE-119 · .github/instructions/go/security.instructions.md",
    references: ["Go unsafe.Pointer Rules", "CWE-119"],
    description: "Manipulating `reflect.SliceHeader`/`reflect.StringHeader` or `unsafe.Pointer(uintptr(...))` bypasses Go's type and memory safety guarantees and can corrupt heap memory during GC compaction.",
    remediation: "Use safe standard library conversions (`unsafe.Slice` / `unsafe.String` only when strictly required and lifetime-pinned) and avoid deprecated `reflect.SliceHeader` pointer casting.",
    falsePositiveNotes: "Flags deprecated `reflect.SliceHeader` / `reflect.StringHeader` casts and direct `unsafe.Pointer(uintptr(...))` arithmetic.",
    match: ({ content }) => {
      const m = content.match(/(?:reflect\.(?:SliceHeader|StringHeader)|unsafe\.Pointer\s*\(\s*uintptr\s*\()/);
      return m ? { hit: m[0] } : null;
    },
  },
]);
