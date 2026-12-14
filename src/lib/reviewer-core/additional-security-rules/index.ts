// src/lib/reviewer-core/additional-security-rules/index.ts
/**
 * Additional Codrevia security rules — the additive catalog.
 *
 * Guarantees:
 * - no existing rule id appears here (checked by a unit test); a proposed
 *   Prisma `$queryRawUnsafe` rule was REJECTED because the frozen catalog
 *   already ships `sec-sqli-prisma-raw-unsafe`;
 * - the existing catalog (`SECURITY_RULES`, `SECURITY_RULES_BY_DOMAIN`) is NOT
 *   touched, so existing rule output stays byte-identical;
 * - the composite scanner below is the only place where both catalogs run
 *   together, and callers must opt in.
 */

import type {
  ScanLine,
  SecurityDetectionRule,
  SecurityDomain,
  SecurityRuleMatch,
  SecurityScannerFinding,
} from "../security-rules/types.ts";
import { DOC_OR_LOCK_PATH, SECURITY_DOMAIN_ORDER, isCommentLine, isProseLiteralLine, isTestOrFixturePath } from "../security-rules/types.ts";
import { SECURITY_RULES } from "../security-rules.ts";
import { computeSecurityRiskScore } from "../security-scoring.ts";
import { ADDITIONAL_AUTH_RULES } from "./additional-auth-rules.ts";
import { ADDITIONAL_API_RULES } from "./additional-api-rules.ts";
import { ADDITIONAL_CLOUD_RULES } from "./additional-cloud-rules.ts";

export const ADDITIONAL_SECURITY_RULES: SecurityDetectionRule[] = [
  ...ADDITIONAL_AUTH_RULES,
  ...ADDITIONAL_API_RULES,
  ...ADDITIONAL_CLOUD_RULES,
];

export const ADDITIONAL_RULE_IDS: ReadonlySet<string> = new Set(ADDITIONAL_SECURITY_RULES.map((rule) => rule.id));

export const ADDITIONAL_SECURITY_RULES_BY_DOMAIN: Partial<Record<SecurityDomain, SecurityDetectionRule[]>> =
  SECURITY_DOMAIN_ORDER.reduce<Partial<Record<SecurityDomain, SecurityDetectionRule[]>>>((acc, domain) => {
    const rules = ADDITIONAL_SECURITY_RULES.filter((rule) => rule.domain === domain);
    if (rules.length > 0) acc[domain] = rules;
    return acc;
  }, {});

/** Explicit composite: existing rules first (unchanged), then additions. */
export const SECURITY_RULES_COMPOSITE: SecurityDetectionRule[] = [...SECURITY_RULES, ...ADDITIONAL_SECURITY_RULES];

export function getCompositeCatalogSummary(): {
  existingRules: number;
  additionalRules: number;
  totalNativeChecks: number;
  additionalRuleIds: string[];
} {
  return {
    existingRules: SECURITY_RULES.length,
    additionalRules: ADDITIONAL_SECURITY_RULES.length,
    totalNativeChecks: SECURITY_RULES_COMPOSITE.length,
    additionalRuleIds: ADDITIONAL_SECURITY_RULES.map((rule) => rule.id),
  };
}

function buildExplanation(rule: SecurityDetectionRule, match: SecurityRuleMatch): string {
  const parts = [rule.description, `Evidence: \`${match.hit}\`.`];
  if (match.detail) parts.push(match.detail);
  parts.push(`Remediation: ${rule.remediation}`);
  return parts.join(" ");
}

/**
 * Full-file scan that runs the existing catalog plus the additive catalog.
 *
 * The matching loop mirrors `scanSecurityLines` (full-file mode) and is kept
 * separate so the existing engine stays untouched. Findings from additional
 * rules carry `detectionSource: "additional"` so reports can count them apart.
 */
export function scanSecurityLinesWithAdditions(filePath: string, lines: ScanLine[]): Array<SecurityScannerFinding & { detectionSource: "additional" | "existing" }> {
  if (!filePath || DOC_OR_LOCK_PATH.test(filePath) || lines.length === 0) return [];
  const isTestFile = isTestOrFixturePath(filePath);
  const findings: Array<SecurityScannerFinding & { detectionSource: "additional" | "existing" }> = [];
  const seen = new Set<string>();

  for (let i = 0; i < lines.length; i++) {
    const { lineNumber, content } = lines[i];
    const commented = isCommentLine(content, filePath);
    const prose = !commented && isProseLiteralLine(content, filePath);

    for (const rule of SECURITY_RULES_COMPOSITE) {
      if (rule.skipTests !== false && isTestFile) continue;
      if (!rule.scanComments && (commented || prose)) continue;
      if (!rule.filePattern.test(filePath)) continue;

      const match = rule.match({ filePath, lineNumber, content, nearbyLines: lines, lineIndex: i, fileLines: lines });
      if (!match) continue;

      const dedupeKey = `${rule.id}::${lineNumber}`;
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
        line: lineNumber,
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
        explanation: buildExplanation(rule, match),
        remediation: rule.remediation,
        verificationGuidance: rule.verificationGuidance,
        suggestion: match.suggestion,
        ruleRef: rule.ruleRef,
        detectionSource: ADDITIONAL_RULE_IDS.has(rule.id) ? "additional" : "existing",
      });
    }
  }
  return findings;
}
