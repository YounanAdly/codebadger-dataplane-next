// src/lib/security-tools/finding-correlator.ts
/**
 * Correlation and de-duplication.
 *
 * Two findings are only merged when they describe the same weakness at the same
 * location: identical fingerprint, or same file + line + CWE with the same
 * weakness family. Different weaknesses on the same line stay separate, and a
 * merge NEVER drops provenance — every contributing tool is kept in
 * `provenance`, and the strongest evidence/severity wins.
 */

import type { NormalizedFinding } from "./types.ts";

const SEVERITY_RANK: Record<NormalizedFinding["severity"], number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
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

function mergeInto(target: NormalizedFinding, incoming: NormalizedFinding): void {
  target.provenance = [...target.provenance, ...incoming.provenance];
  if (rankSeverity(incoming.severity) > rankSeverity(target.severity)) {
    target.severity = incoming.severity;
  }
  if (!target.evidence && incoming.evidence) target.evidence = incoming.evidence;
  if (target.validation !== "confirmed" && incoming.validation === "confirmed") {
    target.validation = incoming.validation;
  }
  target.cwe = [...new Set([...target.cwe, ...incoming.cwe])].sort();
  target.cve = [...new Set([...target.cve, ...incoming.cve])].sort();
  target.references = [...new Set([...target.references, ...incoming.references])].slice(0, 10);
  if (!target.remediation && incoming.remediation) target.remediation = incoming.remediation;
  if (!target.package && incoming.package) target.package = incoming.package;
}

function weaknessKey(finding: NormalizedFinding): string {
  const toolRule = finding.provenance.map((entry) => entry.toolRuleId ?? "").filter(Boolean).join(",");
  const cwe = finding.cwe.join(",");
  if (cwe) return `${finding.file}:${finding.line}:${cwe}`;
  return `${finding.file}:${finding.line}:${toolRule || finding.title.toLowerCase()}`;
}

export function correlateFindings(input: NormalizedFinding[]): CorrelationResult {
  const byFingerprint = new Map<string, NormalizedFinding>();
  for (const finding of input) {
    const existing = byFingerprint.get(finding.fingerprint);
    if (existing) mergeInto(existing, finding);
    else byFingerprint.set(finding.fingerprint, { ...finding, provenance: [...finding.provenance] });
  }

  const byWeakness = new Map<string, NormalizedFinding>();
  const groups = new Map<string, CorrelationGroup>();
  let duplicateCount = 0;

  for (const finding of byFingerprint.values()) {
    const key = weaknessKey(finding);
    const existing = byWeakness.get(key);
    if (existing) {
      mergeInto(existing, finding);
      duplicateCount += 1;
    } else {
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
