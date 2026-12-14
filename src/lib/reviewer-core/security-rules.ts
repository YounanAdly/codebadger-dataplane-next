// src/lib/reviewer-core/security-rules.ts
/**
 * Enterprise deterministic security detection catalog and scanner engine for
 * Codrevia Data Plane.
 *
 * Modularized across 16 canonical security domains (ordered 1 → 16):
 *   1. Secrets and credentials
 *   2. Injection (SQLi, NoSQLi, CMDi, Code Injection, SSTI, LDAP, XPath, SpEL/JNDI, CRLF, Log, SMTP, Prototype Pollution)
 *   3. XSS and browser security (React, DOM, Angular, Vue, Go, .NET, Django, Blade/Rails/EJS, postMessage, Redirect, CSP, Clickjacking)
 *   4. Authentication (JWT, cookies, CSRF, spoofable headers, timing compare, Web Storage, OAuth/PKCE, password hashing, reset tokens, SAML)
 *   5. Authorization and tenant isolation (IDOR/BOLA, BFLA, client role override, Spring/DRF/Next.js/Rails authz guards)
 *   6. API security (CORS, mass assignment, GraphQL introspection/depth, ReDoS, debug exposure, body limits, excessive data, webhooks)
 *   7. SSRF and filesystem security (outbound SSRF, IMDS, headless browsers, path traversal, Zip Slip, PHP LFI/RFI, temp files, chmod 777, uploads)
 *   8. Deserialization and XML security (pickle, YAML, PHP/Java/.NET/Ruby/JS/ML deserialization, XXE, stdlib XML, XSLT)
 *   9. Business logic and concurrency (client-trusted prices, fail-open catches, TOCTOU race conditions, Object.assign, negative money, swallowed errors)
 *  10. Cryptography and TLS (TLS verification bypasses, weak TLS protocols, MD5/SHA1, DES/3DES/RC4/ECB, PRNG, hardcoded IV, weak RSA, low KDF, HTTP auth)
 *  11. Dependencies and software supply chain (npm install hooks, missing SRI, pip insecure index, curl|sh + static manifest rules in repo-assessment.ts)
 *  12. Cloud, infrastructure, containers, and CI/CD (GitHub Actions, GitLab/Azure CI, Docker, Compose, K8s, RBAC, Terraform/IaC, S3, IMDSv1, Nginx)
 *  13. Database security (RLS disabled/permissive, dynamic stored-proc SQL, SECURITY DEFINER search_path, sslmode=disable, local_infile, Redis)
 *  14. Mobile security (iOS ATS/Keychain, Android WebView/PendingIntent/Manifest/exported components, plaintext mobile storage + legacy Dart/Android rules)
 *  15. AI/LLM security (unsafe output exec, system prompt injection, LLM SQL exec, excessive agency tools, prompt secret leak, unscoped RAG vector queries)
 *  16. Memory safety and system security (C/C++ buffer overflow, format string, scanf, system/popen, alloc integer overflow, UAF, Rust unsafe, Go unsafe)
 */

import { computeSecurityRiskScore } from "./security-scoring.ts";
import {
  DOC_OR_LOCK_PATH,
  SECURITY_DOMAIN_LABELS,
  SECURITY_DOMAIN_ORDER,
  isCommentLine,
  isProseLiteralLine,
  isTestOrFixturePath,
  type DetectionMethod,
  type ScanLine,
  type SecurityDetectionRule,
  type SecurityDomain,
  type SecurityRuleMatch,
  type SecurityScanContext,
  type SecurityScannerFinding,
} from "./security-rules/types.ts";
import {
  INJECTION_RULES,
  SECRETS_RULES,
  XSS_RULES,
} from "./security-rules/secrets-injection-xss.ts";
import {
  API_SECURITY_RULES,
  AUTHZ_RULES,
  AUTH_RULES,
  BUSINESS_LOGIC_RULES,
  DESERIALIZATION_XML_RULES,
  SSRF_FILESYSTEM_RULES,
} from "./security-rules/auth-api-server.ts";
import {
  AI_LLM_RULES,
  CLOUD_IAC_CICD_RULES,
  CRYPTO_TLS_RULES,
  DATABASE_RULES,
  MEMORY_SYSTEM_RULES,
  MOBILE_RULES,
  SUPPLY_CHAIN_CODE_RULES,
} from "./security-rules/crypto-infra-mobile-ai-mem.ts";

export {
  SECURITY_DOMAIN_LABELS,
  SECURITY_DOMAIN_ORDER,
  type DetectionMethod,
  type ScanLine,
  type SecurityDetectionRule,
  type SecurityDomain,
  type SecurityRuleMatch,
  type SecurityScanContext,
  type SecurityScannerFinding,
};

/** Back-compatible alias preserved for downstream imports. */
export type SecuritySubcategory = SecurityDomain;

/** Rules grouped in exact canonical 1 → 16 domain order. */
export const SECURITY_RULES_BY_DOMAIN: Record<SecurityDomain, SecurityDetectionRule[]> = {
  secrets: SECRETS_RULES,
  injection: INJECTION_RULES,
  xss: XSS_RULES,
  auth: AUTH_RULES,
  authz: AUTHZ_RULES,
  "api-security": API_SECURITY_RULES,
  "ssrf-filesystem": SSRF_FILESYSTEM_RULES,
  "deserialization-xml": DESERIALIZATION_XML_RULES,
  "business-logic": BUSINESS_LOGIC_RULES,
  "crypto-tls": CRYPTO_TLS_RULES,
  "supply-chain": SUPPLY_CHAIN_CODE_RULES,
  "cloud-iac-cicd": CLOUD_IAC_CICD_RULES,
  database: DATABASE_RULES,
  mobile: MOBILE_RULES,
  "ai-llm": AI_LLM_RULES,
  "memory-system": MEMORY_SYSTEM_RULES,
};

/** Flat ordered list of all deterministic code/config security rules (domains 1 → 16). */
export const SECURITY_RULES: SecurityDetectionRule[] = SECURITY_DOMAIN_ORDER.flatMap(
  (domain) => SECURITY_RULES_BY_DOMAIN[domain]
);

/** Fast lookup map by rule ID. */
export const SECURITY_RULE_MAP: ReadonlyMap<string, SecurityDetectionRule> = new Map(
  SECURITY_RULES.map((rule) => [rule.id, rule])
);

/**
 * Backward-compatibility alias map for migrated legacy rule IDs.
 * Allows stored findings, filters, and suppression configs using prior IDs to
 * resolve cleanly to the current canonical rule ID.
 */
export const SECURITY_RULE_ID_ALIASES: Readonly<Record<string, string>> = {
  "sec-xss-client-token-storage": "sec-auth-browser-token-storage",
  "sec-crypto-jwt-weak-alg-none-or-hs-pub": "sec-tls-cleartext-http-auth-endpoint",
};

export function resolveSecurityRuleId(id: string): string {
  return SECURITY_RULE_ID_ALIASES[id] ?? id;
}

export interface SecurityCatalogDomainSummary {
  order: number;
  domain: SecurityDomain;
  label: string;
  count: number;
  ruleIds: string[];
}

export function getSecurityCatalogSummary(): {
  totalCodeConfigRules: number;
  domains: SecurityCatalogDomainSummary[];
} {
  const domains = SECURITY_DOMAIN_ORDER.map((domain, idx) => {
    const rules = SECURITY_RULES_BY_DOMAIN[domain];
    return {
      order: idx + 1,
      domain,
      label: SECURITY_DOMAIN_LABELS[domain],
      count: rules.length,
      ruleIds: rules.map((r) => r.id),
    };
  });
  return {
    totalCodeConfigRules: SECURITY_RULES.length,
    domains,
  };
}

function buildRuleExplanation(rule: SecurityDetectionRule, match: SecurityRuleMatch): string {
  const parts = [rule.description, `Evidence: \`${match.hit}\`.`];
  if (match.detail) parts.push(match.detail);
  parts.push(`Remediation: ${rule.remediation}`);
  return parts.join(" ");
}

/**
 * Scan a list of extracted lines from one file with the complete 16-domain
 * deterministic security ruleset (or an optional rule subset for targeted testing).
 *
 * When lines carry `isAdded` flags (Mode B PR unified diffs):
 * - Unchanged hunk context lines (`isAdded: false`) remain available to `nearbyLines`
 *   so guards, mitigations, and multi-line anchors are understood accurately.
 * - Findings are ONLY emitted when attributable to code added/modified by the PR
 *   (either the matched line itself has `isAdded === true`, or a multi-line rule's
 *   `evidenceLines` includes an added line within the same hunk).
 * - Unchanged pre-existing vulnerable lines merely sitting in diff context are NOT reported.
 */
export function scanSecurityLines(
  filePath: string,
  lines: ScanLine[],
  options?: { ruleIds?: ReadonlySet<string> }
): SecurityScannerFinding[] {
  if (!filePath || DOC_OR_LOCK_PATH.test(filePath) || lines.length === 0) return [];
  const isTestFile = isTestOrFixturePath(filePath);
  const activeRules = options?.ruleIds
    ? SECURITY_RULES.filter((r) => options.ruleIds!.has(r.id))
    : SECURITY_RULES;

  const isPrDiffMode = lines.some((l) => l.isAdded !== undefined);
  const addedLineNumbers = isPrDiffMode
    ? new Set(lines.filter((l) => l.isAdded === true).map((l) => l.lineNumber))
    : null;
  const hunksWithAdditions = isPrDiffMode
    ? new Set(lines.filter((l) => l.isAdded === true).map((l) => l.hunkIndex ?? 0))
    : null;

  const findings: SecurityScannerFinding[] = [];
  const seen = new Set<string>();

  for (let i = 0; i < lines.length; i++) {
    const lineObj = lines[i];
    const { lineNumber, content } = lineObj;
    const lineIsAdded = !isPrDiffMode || lineObj.isAdded === true;
    const hunkHasAdded = !isPrDiffMode || hunksWithAdditions!.has(lineObj.hunkIndex ?? 0);
    if (isPrDiffMode && !hunkHasAdded) continue;

    const commented = isCommentLine(content, filePath);
    const prose = !commented && isProseLiteralLine(content, filePath);

    for (const rule of activeRules) {
      if (rule.skipTests !== false && isTestFile) continue;
      if (!rule.scanComments && (commented || prose)) continue;
      if (!rule.filePattern.test(filePath)) continue;

      // In PR diff mode, unchanged context lines are only evaluated for multi-line
      // rules whose completing vulnerable line may have been added inside the same hunk.
      if (isPrDiffMode && !lineIsAdded && rule.detectionMethod !== "deterministic-multiline") {
        continue;
      }

      const match = rule.match({
        filePath,
        lineNumber,
        content,
        nearbyLines: lines,
        lineIndex: i,
        fileLines: lines,
      });
      if (!match) continue;

      let reportLine = lineNumber;
      if (isPrDiffMode && !lineIsAdded) {
        const addedEvidence = (match.evidenceLines || []).find((ln) => addedLineNumbers!.has(ln));
        if (addedEvidence === undefined) {
          // Both anchor and paired lines were pre-existing unchanged context — do not report on PR.
          continue;
        }
        reportLine = addedEvidence;
      }

      const dedupeKey = `${rule.id}::${reportLine}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      const risk = computeSecurityRiskScore({
        severity: rule.severity,
        confidence: rule.confidence,
        exploitability: rule.exploitability,
        exposure: rule.exposure,
      });

      findings.push({
        file: filePath,
        line: reportLine,
        severity: rule.severity,
        confidence: rule.confidence,
        riskScore: risk.score,
        riskReason: risk.reason,
        source: "scanner",
        scannerRuleId: rule.id,
        category: "security",
        domain: rule.domain,
        subcategory: rule.subcategory,
        detectionMethod: rule.detectionMethod,
        cwe: rule.cwe,
        owasp: rule.owasp,
        capec: rule.capec,
        title: rule.name,
        explanation: buildRuleExplanation(rule, match),
        remediation: rule.remediation,
        verificationGuidance: rule.verificationGuidance,
        suggestion: match.suggestion,
        ruleRef: rule.ruleRef,
      });
    }
  }

  return findings;
}
