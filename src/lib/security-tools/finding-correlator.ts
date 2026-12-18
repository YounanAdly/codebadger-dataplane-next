// src/lib/security-tools/finding-correlator.ts
/**
 * Correlation and de-duplication.
 *
 * Rules:
 * - exact fingerprint duplicates are always merged;
 * - dependency findings correlate by ecosystem + package + installed version +
 *   vulnerability id, so the same advisory from two tools merges while two
 *   different vulnerabilities on the same package stay separate;
 * - non-dependency findings merge on the same file/line only when they share a
 *   real CWE, or (when no CWE exists) the exact same rule id. A generic title
 *   alone is never enough to merge two findings;
 * - a merge NEVER drops provenance: every contributing tool is kept, the
 *   strongest severity/confidence/validation wins, and mappings are unioned.
 */

import type { NormalizedFinding } from "./types.ts";

const SEVERITY_RANK: Record<NormalizedFinding["severity"], number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

const CONFIDENCE_RANK: Record<NormalizedFinding["confidence"], number> = {
  high: 3,
  medium: 2,
  low: 1,
};

const VALIDATION_RANK: Record<NormalizedFinding["validation"], number> = {
  confirmed: 4,
  "high-confidence": 3,
  potential: 2,
  informational: 1,
};

export function rankSeverity(severity: NormalizedFinding["severity"]): number {
  return SEVERITY_RANK[severity] ?? 0;
}

export interface CorrelationGroup {
  file: string;
  line: number;
  cwe: string[];
  findingIds: string[];
  tools: string[];
}

export interface CorrelationResult {
  findings: NormalizedFinding[];
  groups: CorrelationGroup[];
  duplicateCount: number;
}

function sortedUnique(...lists: Array<Array<string | null | undefined> | undefined>): string[] {
  const out = new Set<string>();
  for (const list of lists) {
    for (const value of list ?? []) if (typeof value === "string" && value) out.add(value);
  }
  return [...out].sort();
}

function dependencyAdvisory(finding: NormalizedFinding): string[] {
  const advisories = sortedUnique(finding.cve ?? [], finding.ghsa ?? []);
  if (advisories.length > 0) return advisories;
  const rule = finding.originalRuleId
    ?? (finding.provenance ?? []).map((entry) => entry.toolRuleId).filter((value): value is string => typeof value === "string" && value.length > 0)[0]
    ?? null;
  return rule ? [rule] : [];
}

/** Dependency correlation includes ecosystem/package/vuln id/affected version. */
export function dependencyCorrelationKey(finding: NormalizedFinding): string | null {
  const identity = finding.packageIdentity
    ?? (finding.package
      ? { ecosystem: finding.package.ecosystem ?? null, name: finding.package.name, version: finding.package.version }
      : null);
  const hasAdvisory = (finding.cve ?? []).length > 0 || (finding.ghsa ?? []).length > 0;
  const isDependency = Boolean(finding.package || finding.packageIdentity || (hasAdvisory && finding.source !== "ai"));
  if (!isDependency) return null;
  const advisories = dependencyAdvisory(finding);
  if (advisories.length === 0) return null;
  return `dep|${identity?.ecosystem ?? "unknown"}|${identity?.name ?? "unknown"}|${identity?.version ?? "unknown"}|${advisories.join("+")}`;
}

/** Stable key for a finding's weakness/location family. */
export function weaknessKey(finding: NormalizedFinding): string {
  const dep = dependencyCorrelationKey(finding);
  if (dep) return dep;
  const cwe = sortedUnique(finding.cwe ?? []);
  const location = `loc|${finding.file}|${finding.line}`;
  if (cwe.length > 0) return `${location}|cwe|${cwe.join("+")}`;
  const ruleIds = sortedUnique(
    finding.originalRuleId ? [finding.originalRuleId] : [],
    (finding.provenance ?? []).map((entry) => entry.toolRuleId),
  );
  if (ruleIds.length > 0) return `${location}|rule|${ruleIds.join("+")}`;
  // No CWE and no rule id: never merge by a generic title/message.
  return `${location}|unique|${finding.fingerprint}`;
}

function mergeProvenance(target: NormalizedFinding, incoming: NormalizedFinding): void {
  let targetProvenance = target.provenance ?? (target.provenance = []);
  const seen = new Set(targetProvenance.map((entry) => `${entry.tool}\u0000${entry.toolVersion ?? ""}\u0000${entry.toolRuleId ?? ""}`));
  for (const entry of incoming.provenance ?? []) {
    const key = `${entry.tool}\u0000${entry.toolVersion ?? ""}\u0000${entry.toolRuleId ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    targetProvenance.push(entry);
  }
}

function mergeInto(target: NormalizedFinding, incoming: NormalizedFinding, key: string): void {
  mergeProvenance(target, incoming);
  if (rankSeverity(incoming.severity) > rankSeverity(target.severity)) {
    target.severity = incoming.severity;
  }
  if (CONFIDENCE_RANK[incoming.confidence] > CONFIDENCE_RANK[target.confidence]) {
    target.confidence = incoming.confidence;
  }
  if (VALIDATION_RANK[incoming.validation] > VALIDATION_RANK[target.validation]) {
    target.validation = incoming.validation;
  }
  if (!target.evidence && incoming.evidence) target.evidence = incoming.evidence;
  if (!target.remediation && incoming.remediation) target.remediation = incoming.remediation;
  target.cwe = sortedUnique(target.cwe, incoming.cwe);
  target.cve = sortedUnique(target.cve, incoming.cve);
  target.owasp = sortedUnique(target.owasp, incoming.owasp);
  target.capec = sortedUnique(target.capec, incoming.capec);
  target.attack = sortedUnique(target.attack, incoming.attack);
  target.ghsa = sortedUnique(target.ghsa, incoming.ghsa);
  target.affectedRanges = sortedUnique(target.affectedRanges, incoming.affectedRanges);
  target.references = sortedUnique(target.references, incoming.references).slice(0, 10);
  target.correlationKey = key;
  if (target.cvss == null) target.cvss = incoming.cvss ?? null;
  else if (typeof incoming.cvss === "number" && incoming.cvss > target.cvss) target.cvss = incoming.cvss;

  if (!target.package && incoming.package) {
    target.package = incoming.package;
  } else if (target.package && incoming.package) {
    target.package = {
      name: target.package.name || incoming.package.name,
      version: target.package.version ?? incoming.package.version,
      fixedVersion: target.package.fixedVersion ?? incoming.package.fixedVersion,
      ecosystem: target.package.ecosystem ?? incoming.package.ecosystem ?? null,
      purl: target.package.purl ?? incoming.package.purl ?? null,
    };
  }
  if (!target.packageIdentity && incoming.packageIdentity) {
    target.packageIdentity = incoming.packageIdentity;
  } else if (target.packageIdentity && incoming.packageIdentity) {
    target.packageIdentity = {
      ecosystem: target.packageIdentity.ecosystem ?? incoming.packageIdentity.ecosystem ?? null,
      name: target.packageIdentity.name || incoming.packageIdentity.name,
      version: target.packageIdentity.version ?? incoming.packageIdentity.version,
      purl: target.packageIdentity.purl ?? incoming.packageIdentity.purl ?? null,
    };
  }
  if (!target.sourceProvenance && incoming.sourceProvenance) target.sourceProvenance = incoming.sourceProvenance;
  if (!target.evidenceRef && incoming.evidenceRef) target.evidenceRef = incoming.evidenceRef;
  if (!target.engineId && incoming.engineId) target.engineId = incoming.engineId;
  if (!target.engineVersion && incoming.engineVersion) target.engineVersion = incoming.engineVersion;
  if (!target.originalRuleId && incoming.originalRuleId) target.originalRuleId = incoming.originalRuleId;
  if (!target.originalSeverity && incoming.originalSeverity) target.originalSeverity = incoming.originalSeverity;
  if (!target.originalConfidence && incoming.originalConfidence) target.originalConfidence = incoming.originalConfidence;
  if (!target.detectionMethod && incoming.detectionMethod) target.detectionMethod = incoming.detectionMethod;
  // KEV membership is a boolean fact: a listed record wins; never infer it.
  if (incoming.kev?.listed && !target.kev?.listed) target.kev = incoming.kev;
}

export function correlateFindings(input: NormalizedFinding[]): CorrelationResult {
  const byFingerprint = new Map<string, NormalizedFinding>();
  for (const finding of input) {
    const existing = byFingerprint.get(finding.fingerprint);
    if (existing) mergeInto(existing, finding, weaknessKey(existing));
    else byFingerprint.set(finding.fingerprint, { ...finding, provenance: [...(finding.provenance ?? [])] });
  }

  const byWeakness = new Map<string, NormalizedFinding>();
  const groups = new Map<string, CorrelationGroup>();
  let duplicateCount = 0;

  for (const finding of byFingerprint.values()) {
    const key = weaknessKey(finding);
    const existing = byWeakness.get(key);
    if (existing) {
      mergeInto(existing, finding, key);
      duplicateCount += 1;
    } else {
      finding.correlationKey = key;
      byWeakness.set(key, finding);
    }
  }

  for (const finding of byWeakness.values()) {
    const key = `${finding.file}:${finding.line}`;
    const group = groups.get(key) ?? { file: finding.file, line: finding.line, cwe: [], findingIds: [], tools: [] };
    group.findingIds.push(finding.id);
    group.cwe = [...new Set([...group.cwe, ...finding.cwe])].sort();
    group.tools = [...new Set([...group.tools, ...finding.provenance.map((entry) => entry.tool)])];
    groups.set(key, group);
  }

  const findings = [...byWeakness.values()].sort((a, b) => {
    const delta = rankSeverity(b.severity) - rankSeverity(a.severity);
    if (delta !== 0) return delta;
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    return a.line - b.line;
  });

  return { findings, groups: [...groups.values()], duplicateCount };
}

/** Simple aggregate used by reports. */
export function summarizeFindings(findings: NormalizedFinding[]): Record<NormalizedFinding["severity"], number> {
  const totals = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of findings) totals[finding.severity] += 1;
  return totals;
}
