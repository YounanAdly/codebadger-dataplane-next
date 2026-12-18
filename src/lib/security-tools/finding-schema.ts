// src/lib/security-tools/finding-schema.ts
/**
 * Unified finding schema v2 compatibility helpers.
 *
 * v2 is strictly additive: every v1 field, id and fingerprint is preserved.
 * Old journals, exports and sync payloads that contain v1 records are upgraded
 * on read without rewriting the durable files.
 */

import type { NormalizedFinding } from "./types.ts";
import { ENGINE_CONTENT_POLICY, getContentPolicy } from "./license-policy.ts";

export const FINDING_SCHEMA_VERSION = 2;

function provenanceFor(tool: string): NormalizedFinding["sourceProvenance"] {
  const contentId = tool === "codrevia-native" ? "codrevia-native" : ENGINE_CONTENT_POLICY[tool]?.rules ?? null;
  if (!contentId) return null;
  const record = getContentPolicy(contentId);
  if (!record) return null;
  return {
    contentId: record.id,
    license: record.license,
    classification: record.classification,
    sourceUrl: record.sourceUrl,
  };
}

export function isLegacyFinding(finding: NormalizedFinding): boolean {
  return finding.schemaVersion === undefined || finding.schemaVersion === 1;
}

/**
 * Upgrade a v1 (or partially-populated v2) record in memory. Never mutates the
 * input; never changes id/fingerprint. Unknown extra keys are preserved.
 */
export function upgradeLegacyFinding(finding: NormalizedFinding): NormalizedFinding {
  const primary = finding.provenance?.[0];
  const upgraded: NormalizedFinding = {
    ...finding,
    schemaVersion: 2,
    engineId: finding.engineId ?? primary?.tool ?? null,
    engineVersion: finding.engineVersion ?? primary?.toolVersion ?? null,
    originalRuleId: finding.originalRuleId ?? primary?.toolRuleId ?? finding.nativeRuleId ?? null,
    originalSeverity: finding.originalSeverity ?? null,
    originalConfidence: finding.originalConfidence ?? null,
    owasp: finding.owasp ?? [],
    capec: finding.capec ?? [],
    attack: finding.attack ?? [],
    ghsa: finding.ghsa ?? [],
    affectedRanges: finding.affectedRanges ?? [],
    detectionMethod: finding.detectionMethod ?? null,
    sourceProvenance: finding.sourceProvenance ?? (primary ? provenanceFor(primary.tool) : null),
    package: finding.package ?? null,
    packageIdentity: finding.packageIdentity ?? (finding.package
      ? {
          ecosystem: finding.package.ecosystem ?? null,
          name: finding.package.name,
          version: finding.package.version,
          purl: finding.package.purl ?? null,
        }
      : null),
    correlationKey: finding.correlationKey ?? null,
    evidenceRef: finding.evidenceRef ?? { file: finding.file, line: finding.line, ...(finding.endLine ? { endLine: finding.endLine } : {}) },
    kev: finding.kev ?? null,
  };
  return upgraded;
}

/** Parse an untrusted/legacy record into schema v2, or null when invalid. */
export function normalizeFindingRecord(raw: unknown): NormalizedFinding | null {
  if (!raw || typeof raw !== "object") return null;
  const value = raw as Record<string, unknown>;
  if (typeof value.id !== "string" || typeof value.fingerprint !== "string") return null;
  if (typeof value.file !== "string" || !value.file) return null;
  if (typeof value.line !== "number" || !Number.isFinite(value.line)) return null;
  if (!Array.isArray(value.provenance)) return null;
  const severity = String(value.severity ?? "");
  if (!["critical", "high", "medium", "low", "info"].includes(severity)) return null;
  const finding = value as unknown as NormalizedFinding;
  return upgradeLegacyFinding({
    ...finding,
    cwe: Array.isArray(finding.cwe) ? finding.cwe : [],
    cve: Array.isArray(finding.cve) ? finding.cve : [],
    references: Array.isArray(finding.references) ? finding.references : [],
    title: typeof finding.title === "string" ? finding.title : "",
    description: typeof finding.description === "string" ? finding.description : "",
    evidence: typeof finding.evidence === "string" ? finding.evidence : null,
    remediation: typeof finding.remediation === "string" ? finding.remediation : null,
    confidence: ["high", "medium", "low"].includes(String(finding.confidence)) ? finding.confidence : "medium",
    validation: ["confirmed", "high-confidence", "potential", "informational"].includes(String(finding.validation))
      ? finding.validation
      : "potential",
    source: ["native", "external-scanner", "ai"].includes(String(finding.source))
      ? finding.source
      : "external-scanner",
    nativeRuleId: typeof finding.nativeRuleId === "string" ? finding.nativeRuleId : null,
  });
}

/** Upgrade every finding in a list (legacy journals batch files). */
export function upgradeFindingList(findings: unknown): NormalizedFinding[] {
  if (!Array.isArray(findings)) return [];
  const out: NormalizedFinding[] = [];
  for (const raw of findings) {
    const finding = normalizeFindingRecord(raw);
    if (finding) out.push(finding);
  }
  return out;
}

/**
 * Additive fields accepted by the Control Plane scan-finding schema. Kept
 * compact and safe: no raw source snippets, only structured metadata.
 */
export function remoteAdditiveFields(finding: NormalizedFinding): Record<string, unknown> {
  const v2 = upgradeLegacyFinding(finding);
  return {
    schemaVersion: 2,
    engineId: v2.engineId ?? null,
    engineVersion: v2.engineVersion ?? null,
    originalRuleId: v2.originalRuleId ?? null,
    detectionMethod: v2.detectionMethod ?? null,
    owasp: (v2.owasp ?? []).length ? v2.owasp : null,
    capec: (v2.capec ?? []).length ? v2.capec : null,
    attack: (v2.attack ?? []).length ? v2.attack : null,
    ghsa: (v2.ghsa ?? []).length ? v2.ghsa : null,
    affectedRanges: (v2.affectedRanges ?? []).length ? v2.affectedRanges : null,
    packageEcosystem: v2.packageIdentity?.ecosystem ?? v2.package?.ecosystem ?? null,
    correlationKey: v2.correlationKey ?? null,
    knownExploited: v2.kev?.listed === true ? "listed" : null,
    kevCatalogVersion: v2.kev?.listed ? v2.kev.catalogVersion : null,
    sourceProvenance: v2.sourceProvenance ?? null,
  };
}
