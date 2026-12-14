// src/lib/reviewer-core/security-rules/types.ts
/**
 * Shared types, canonical 16-domain ordering, and context-aware helpers for
 * Codrevia's deterministic security checks catalog.
 */

import type {
  ExploitabilityLevel,
  ExposureLevel,
  SecurityConfidence,
  SecuritySeverity,
} from "../security-scoring.ts";

/** Canonical 16-domain sequential order matching Codrevia's security test campaign. */
export const SECURITY_DOMAIN_ORDER = [
  "secrets",
  "injection",
  "xss",
  "auth",
  "authz",
  "api-security",
  "ssrf-filesystem",
  "deserialization-xml",
  "business-logic",
  "crypto-tls",
  "supply-chain",
  "cloud-iac-cicd",
  "database",
  "mobile",
  "ai-llm",
  "memory-system",
] as const;

export type SecurityDomain = (typeof SECURITY_DOMAIN_ORDER)[number];

export const SECURITY_DOMAIN_LABELS: Record<SecurityDomain, string> = {
  secrets: "1. Secrets and credentials",
  injection: "2. Injection",
  xss: "3. XSS and browser security",
  auth: "4. Authentication",
  authz: "5. Authorization and tenant isolation",
  "api-security": "6. API security",
  "ssrf-filesystem": "7. SSRF and filesystem security",
  "deserialization-xml": "8. Deserialization and XML security",
  "business-logic": "9. Business logic and concurrency",
  "crypto-tls": "10. Cryptography and TLS",
  "supply-chain": "11. Dependencies and software supply chain",
  "cloud-iac-cicd": "12. Cloud, infrastructure, containers, and CI/CD",
  database: "13. Database security",
  mobile: "14. Mobile security",
  "ai-llm": "15. AI/LLM security",
  "memory-system": "16. Memory safety and system security",
};

export type DetectionMethod =
  | "deterministic-pattern"
  | "deterministic-multiline"
  | "deterministic-manifest";

export interface ScanLine {
  lineNumber: number;
  content: string;
  /**
   * Present in Mode B PR unified-diff scans: `true` for added (`+`) lines,
   * `false` for unchanged (` `) hunk context lines. Undefined in Mode A full-file scans.
   */
  isAdded?: boolean;
  /** Unified-diff hunk index so surrounding context never bleeds across unrelated hunks. */
  hunkIndex?: number;
}

export interface SecurityScanContext {
  filePath: string;
  lineNumber: number;
  content: string;
  nearbyLines: ScanLine[];
  lineIndex: number;
  fileLines: ScanLine[];
}

export interface SecurityRuleMatch {
  hit: string;
  detail?: string;
  suggestion?: string;
  /**
   * Optional 1-based line numbers within the same hunk that directly participate
   * in a multi-line vulnerability (e.g., `<true/>` on the line after
   * `<key>NSAllowsArbitraryLoads</key>`). Used to attribute PR findings accurately
   * when the trigger anchor is unchanged context and the paired line is added.
   */
  evidenceLines?: number[];
}

export interface SecurityDetectionRule {
  id: string;
  name: string;
  category: "security";
  domain: SecurityDomain;
  /** Back-compatible alias for domain (preserved for existing consumers/reports). */
  subcategory: SecurityDomain;
  cwe: string[];
  owasp: string[];
  capec?: string[];
  severity: SecuritySeverity;
  confidence: SecurityConfidence;
  exploitability: ExploitabilityLevel;
  exposure: ExposureLevel;
  detectionMethod: DetectionMethod;
  languages: string[];
  frameworks?: string[];
  filePattern: RegExp;
  skipTests?: boolean;
  scanComments?: boolean;
  ruleRef: string;
  description: string;
  remediation: string;
  verificationGuidance: string;
  falsePositiveNotes: string;
  falseNegativeLimitations: string;
  references: string[];
  match: (ctx: SecurityScanContext) => SecurityRuleMatch | null;
}

export interface SecurityScannerFinding {
  file: string;
  line: number;
  severity: SecuritySeverity;
  confidence: SecurityConfidence;
  riskScore: number;
  riskReason: string;
  source: "scanner";
  scannerRuleId: string;
  category: "security";
  domain: SecurityDomain;
  subcategory: SecurityDomain;
  detectionMethod: DetectionMethod;
  cwe: string[];
  owasp: string[];
  capec?: string[];
  title: string;
  explanation: string;
  remediation: string;
  verificationGuidance: string;
  suggestion?: string;
  ruleRef: string;
}

export type SecurityRuleInput = Omit<
  SecurityDetectionRule,
  "category" | "subcategory" | "detectionMethod" | "verificationGuidance" | "falseNegativeLimitations" | "references"
> & {
  detectionMethod?: DetectionMethod;
  verificationGuidance?: string;
  falseNegativeLimitations?: string;
  references?: string[];
};

const DEFAULT_VERIFICATION: Record<SecurityDomain, string> = {
  secrets: "Rotate the credential, verify secret scanning passes with 0 findings on the revision, and assert runtime startup fails cleanly when the env var is absent.",
  injection: "Add a unit/integration regression test supplying metacharacters (quotes, semicolons, shell operators, or template braces) and assert they are treated strictly as literal data.",
  xss: "Add a DOM/component test injecting `<img src=x onerror=alert(1)>` or `javascript:` payloads and assert the rendered output is escaped/sanitized without executable markup.",
  auth: "Add an automated auth regression test attempting tampered/unsigned tokens, missing flags, or bypassed verification and asserting HTTP 401/403 denial.",
  authz: "Add an IDOR/BOLA/BFLA integration test where User A from Tenant 1 attempts to access or mutate User B / Tenant 2 resources and assert HTTP 403/404.",
  "api-security": "Add an API security integration test exercising disallowed origins, extra privileged properties, oversized bodies, or unverified webhooks and assert rejection.",
  "ssrf-filesystem": "Add regression tests supplying `../../etc/passwd`, archive `../` paths, and `http://169.254.169.254/` URLs and assert the guard blocks every attempt.",
  "deserialization-xml": "Add regression tests feeding untrusted YAML/serialized payloads or XML DOCTYPE entity definitions and assert the parser rejects them safely.",
  "business-logic": "Add integration tests attempting manipulated client prices, negative amounts, auth-error failures, or concurrent duplicate calls and assert invariants hold.",
  "crypto-tls": "Verify TLS certificate validation fails on self-signed/mismatched certs in test, and assert strong algorithms, random nonces/IVs, and CSPRNG usage.",
  "supply-chain": "Verify lockfile integrity (`npm ci` / `--require-hashes`), HTTPS-only package sources, and run SCA (OSV-Scanner / Trivy) in CI.",
  "cloud-iac-cicd": "Run IaC/workflow policy checks (`trivy config` / `checkov` / `actionlint`) in CI and verify least-privilege IAM, non-root containers, and safe env indirection.",
  database: "Verify RLS policies with non-owner database roles, verify TLS connection enforcement, and test parameterized queries/migrations on a staging database branch.",
  mobile: "Verify the compiled debug/release manifest, Keychain/Keystore storage encryption, and WebView/IPC restrictions against OWASP MASVS/MASTG test cases.",
  "ai-llm": "Add adversarial prompt-injection and tool-boundary tests asserting untrusted inputs cannot override system instructions, cross tenants, or invoke unapproved tools/sinks.",
  "memory-system": "Compile with AddressSanitizer/UBSan (`-fsanitize=address,undefined`) and `-Werror=format-security`, and add boundary/fuzz tests for buffer and FFI limits.",
};

const DEFAULT_FN_LIMIT: Record<SecurityDomain, string> = {
  secrets: "Pattern-based scanning may miss high-entropy generic tokens without recognizable names/prefixes or secrets split across variables or historical Git commits (pair with Gitleaks).",
  injection: "Local pattern matching may miss multi-hop inter-procedural taint flows across helper functions or files (pair with Semgrep/CodeQL + AI contextual review).",
  xss: "Cannot trace indirect DOM/HTML construction across multiple components or subtle mutation XSS (mXSS) browser parser quirks.",
  auth: "Cannot prove absence of logical authentication bypasses spread across custom middleware chains or OAuth/SAML state machines without contextual AI/manual review.",
  authz: "Static patterns cannot verify custom framework authorization middleware wired in separate files; full BOLA/BFLA coverage requires AI contextual review + integration tests.",
  "api-security": "Cannot verify external API gateway rate limits or global middleware registered in separate bootstrap modules.",
  "ssrf-filesystem": "Indirect URLs or paths constructed in helper functions outside the local hunk require inter-procedural taint analysis.",
  "deserialization-xml": "Custom parser wrappers or transitive library deserializers require AST/taint SAST and SCA.",
  "business-logic": "Domain-specific pricing, entitlement, and multi-step workflow invariants cannot be exhaustively detected by static patterns alone; pair with AI and manual review.",
  "crypto-tls": "Dynamic algorithm selection from external configuration or custom cryptographic protocol flaws require manual/cryptographic review.",
  "supply-chain": "Static manifest inspection does not resolve full transitive CVE trees; pair with OSV-Scanner or Trivy SARIF.",
  "cloud-iac-cicd": "Dynamic Terraform modules, Helm template expansions, and live cloud IAM drift require rendered IaC scanning (Trivy/Checkov) and CSPM.",
  database: "Runtime database role grants and external RLS definitions outside checked-in SQL files require live DB audit.",
  mobile: "Runtime hooking, dynamic reflection, and compiled native/third-party SDK behaviors require MASTG dynamic analysis.",
  "ai-llm": "Indirect prompt injection from external RAG corpora and subtle semantic tool misuse require red-teaming and runtime guardrails.",
  "memory-system": "Complex pointer aliasing, heap lifetime bugs, and cross-function integer overflows require compiler sanitizers, static analyzers (CodeQL/Clang), and fuzzing.",
};

export function defineSecurityRules(inputs: SecurityRuleInput[]): SecurityDetectionRule[] {
  return inputs.map((r) => ({
    ...r,
    category: "security",
    subcategory: r.domain,
    detectionMethod: r.detectionMethod ?? "deterministic-pattern",
    verificationGuidance: r.verificationGuidance ?? DEFAULT_VERIFICATION[r.domain],
    falseNegativeLimitations: r.falseNegativeLimitations ?? DEFAULT_FN_LIMIT[r.domain],
    references: r.references ?? [r.ruleRef],
  }));
}

// ── Shared path & context helpers ────────────────────────────────────────

export const JS_TS_FILES = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i;
export const JS_TS_SERVER_FILES = /\.(?:[cm]?[jt]sx?)$/i;
export const PY_FILES = /\.py$/i;
export const JAVA_FILES = /\.java$/i;
export const DOTNET_FILES = /\.cs$/i;
export const GO_FILES = /\.go$/i;
export const PHP_FILES = /\.php$/i;
export const RUBY_FILES = /\.(?:rb|erb)$/i;
export const C_CPP_FILES = /\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx)$/i;
export const RUST_FILES = /\.rs$/i;

export const CODE_AND_CONFIG_FILES =
  /\.(?:[cm]?[jt]sx?|vue|svelte|py|java|kt|kts|cs|razor|go|php|rb|erb|rs|c|cc|cpp|cxx|h|hpp|dart|swift|sql|ya?ml|json|toml|ini|env|properties|conf|cfg|cnf|xml|plist|tf|tfvars|hcl|bicep|sh|bash|zsh|gradle|blade\.php|ejs|hbs|pug|jinja2?|html?)$|(?:^|\/)(?:Dockerfile(?:\.[^/]+)?|\.env(?:\.[^/]+)?|Makefile|Gemfile|CMakeLists\.txt|nginx\.conf)$/i;

export const TEST_OR_FIXTURE_PATH =
  /(?:^|\/)(?:__tests__|__mocks__|test|tests|spec|specs|fixtures?|mocks?|testdata|examples?)\/|\.(?:test|spec)\.[^./]+$|_test\.(?:go|dart|py|rs)$|Test\.(?:java|kt|cs|swift)$/i;

export const DOC_OR_LOCK_PATH =
  /(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock|Gemfile\.lock|composer\.lock|pubspec\.lock|go\.sum)$|\.md$/i;

const PLACEHOLDER_SECRET_RE =
  /^(?:|your[_-]?|my[_-]?|example|sample|dummy|fake|mock|test|placeholder|changeme|change[_-]?me|replace[_-]?me|todo|fixme|redacted|masked|secret|password|passwd|token|apikey|api[_-]?key|none|null|undefined|true|false|empty|xxx+|000+|123456\w*|abc123\w*|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|%[a-z_]+%|\*+)$/i;

export function isCommentLine(content: string, filePath: string): boolean {
  const trimmed = content.trim();
  if (!trimmed) return true;
  if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("* ") || trimmed === "*" || trimmed === "*/") {
    return true;
  }
  if (trimmed.startsWith("<!--") || trimmed.startsWith("-->")) return true;
  if (/\.sql$/i.test(filePath) && trimmed.startsWith("--")) return true;
  if (
    /\.(?:py|rb|sh|bash|zsh|ya?ml|toml|ini|tf|tfvars|hcl|properties|env|conf|cfg)$|(?:^|\/)(?:Dockerfile|\.env|Gemfile|Makefile)/i.test(filePath) &&
    trimmed.startsWith("#")
  ) {
    return true;
  }
  return false;
}

export function isProseLiteralLine(content: string, filePath: string): boolean {
  if (!/\.(?:[cm]?[jt]sx?|py|java|kt|cs|go|php|rb|rs|dart|swift|c|cc|cpp|h|hpp)$/i.test(filePath)) return false;
  const trimmed = content.trim();
  if (/^(?:\d+\.\s+|- \*\*|#{1,6}\s+)/.test(trimmed)) return true;
  if (
    /^["'][A-Z][A-Za-z0-9`'"(),:;.\-_/\\ ]+[.?!]["'][,;]?$/.test(trimmed) &&
    /\s/.test(trimmed) &&
    !/[=<>]|\$\{/.test(trimmed.replace(/`[^`]*`/g, ""))
  ) {
    return true;
  }
  return false;
}

export function isTestOrFixturePath(filePath: string): boolean {
  return TEST_OR_FIXTURE_PATH.test(filePath);
}

export function windowText(ctx: SecurityScanContext, before = 3, after = 4): string {
  const currentHunk = ctx.nearbyLines[ctx.lineIndex]?.hunkIndex;
  const start = Math.max(0, ctx.lineIndex - before);
  const end = Math.min(ctx.nearbyLines.length, ctx.lineIndex + after + 1);
  return ctx.nearbyLines
    .slice(start, end)
    .filter((l) => currentHunk === undefined || l.hunkIndex === currentHunk)
    .map((l) => l.content)
    .join("\n");
}

export function windowLines(ctx: SecurityScanContext, before = 3, after = 4): ScanLine[] {
  const currentHunk = ctx.nearbyLines[ctx.lineIndex]?.hunkIndex;
  const start = Math.max(0, ctx.lineIndex - before);
  const end = Math.min(ctx.nearbyLines.length, ctx.lineIndex + after + 1);
  return ctx.nearbyLines
    .slice(start, end)
    .filter((l) => currentHunk === undefined || l.hunkIndex === currentHunk);
}

export function hasInlineSanitizer(ctx: SecurityScanContext): boolean {
  const text = windowText(ctx, 2, 1);
  return /\b(?:DOMPurify\.sanitize|sanitizeHtml|sanitizeMarkup|sanitizeUrl|purify\.sanitize|xss\s*\(|escapeHtml|bleach\.clean|nh3\.clean|PolicyFactory|HtmlSanitizer|Sanitize\.fragment)\b/i.test(
    text
  );
}

export function hasPathContainmentGuard(ctx: SecurityScanContext): boolean {
  const text = windowText(ctx, 4, 3);
  return /\b(?:path\.basename|basename\(|startsWith\s*\(\s*(?:base|root|safe|allowed|upload)|isInsideDirectory|realpathSync|GetFullPath|filepath\.Clean.*HasPrefix|os\.path\.commonpath|is_relative_to)\b/i.test(
    text
  );
}

export function hasSsrfGuard(ctx: SecurityScanContext): boolean {
  const text = windowText(ctx, 6, 2);
  return /\b(?:ALLOWED_HOSTS|ALLOWED_DOMAINS|allowlist|whitelist|isPrivateIp|isSafeUrl|validateOutboundUrl|ssrfFilter|safeFetch|assertAllowedHost)\b/i.test(
    text
  );
}

export function isPlaceholderValue(value: string): boolean {
  const cleaned = value.trim();
  if (cleaned.length < 8) return true;
  if (PLACEHOLDER_SECRET_RE.test(cleaned)) return true;
  if (/(?:example|placeholder|changeme|your[_-]|dummy|fake|sample|test[_-]?(?:key|secret|token|pass)|redacted|xxxx)/i.test(cleaned)) {
    return true;
  }
  if (/^\$\{.*\}$|^\{\{.*\}\}$|^<.*>$/.test(cleaned)) return true;
  return false;
}
