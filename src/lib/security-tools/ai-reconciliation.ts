// src/lib/security-tools/ai-reconciliation.ts
/**
 * Transparent reconciliation of AI investigation results with deterministic
 * findings. This module never removes a deterministic finding and never lets an
 * unsupported AI opinion overwrite confirmed deterministic evidence. Every AI
 * outcome gets an explicit disposition:
 *   new-ai-finding | enriched | duplicate-consolidated | conflict | rejected | unresolved
 */

import type { NormalizedFinding } from "./types.ts";

export type AiReconciliationEntryStatus =
  | "new-ai-finding"
  | "enriched"
  | "duplicate-consolidated"
  | "conflict"
  | "rejected"
  | "unresolved";

export interface AiReconciliationEntry {
  status: AiReconciliationEntryStatus;
  findingFingerprint: string | null;
  aiFingerprint: string | null;
  deterministicFingerprint: string | null;
  file: string | null;
  line: number | null;
  title: string | null;
  reason: string;
  tools: string[];
  preservedDeterministic: boolean;
}

export interface AiReconciliationConflict {
  deterministicFingerprint: string;
  file: string;
  line: number;
  title: string;
  deterministicStatus: string;
  deterministicValidation: string;
  aiStatus: string;
  aiReason: string;
  action: "deterministic-preserved";
}

export interface AiReconciliationResult {
  findings: NormalizedFinding[];
  entries: AiReconciliationEntry[];
  conflicts: AiReconciliationConflict[];
  rejected: Array<{ file: string; line: number; reason: string }>;
  unresolvedInvestigations: Array<{
    target: string;
    file: string | null;
    line: number | null;
    status: string;
    explanation: string;
    stageId: string;
  }>;
  counts: {
    deterministicOriginal: number;
    deterministicPreserved: number;
    aiOriginal: number;
    newAiFindings: number;
    enriched: number;
    duplicatesConsolidated: number;
    conflicts: number;
    rejected: number;
    unresolved: number;
    unaccounted: number;
  };
  deterministicPreserved: boolean;
  missingDeterministicFingerprints: string[];
}

export interface AiReconciliationInput {
  /** Deterministic findings that must survive reconciliation. */
  deterministicFindings: NormalizedFinding[];
  /** Final correlated findings (deterministic + correlated AI findings). */
  correlatedFindings: NormalizedFinding[];
  /** Original validated AI findings from runAiAnalysis. */
  aiFindings: NormalizedFinding[];
  /** AI assessments of existing findings. */
  assessments: Array<{
    fingerprint: string;
    file: string;
    line: number;
    assessment: string;
    status?: string;
    reason?: string;
    supportingEvidence?: string[];
    contradictingEvidence?: string[];
  }>;
  droppedFindings: Array<{ file: string; line: number; reason: string }>;
  investigations?: Array<{
    target: string;
    file: string | null;
    line: number | null;
    status: string;
    explanation: string;
    stageId: string;
  }>;
}

const CONFIRMED_STATUSES = new Set(["confirmed", "strong-evidence", "high-confidence"]);

function isAiProvenance(tool: string): boolean {
  return tool.startsWith("gemini:") || tool.startsWith("ai:");
}

function findingTools(finding: NormalizedFinding): string[] {
  return [...new Set((finding.provenance ?? []).map((entry) => entry.tool))].sort();
}

function isConflict(deterministicStatus: string, deterministicValidation: string, aiStatus: string): boolean {
  const deterministicStrong = CONFIRMED_STATUSES.has(deterministicStatus) || CONFIRMED_STATUSES.has(deterministicValidation);
  const aiContradicts = ["not-exploitable", "unresolved", "needs-manual-verification", "potential"].includes(aiStatus);
  if (deterministicStrong && aiContradicts) return true;
  if (deterministicStatus === "not-exploitable" && ["confirmed", "strong-evidence"].includes(aiStatus)) return true;
  return false;
}

export function reconcileAiFindings(input: AiReconciliationInput): AiReconciliationResult {
  const deterministicByFingerprint = new Map(input.deterministicFindings.map((finding) => [finding.fingerprint, finding]));
  const entries: AiReconciliationEntry[] = [];
  const conflicts: AiReconciliationConflict[] = [];
  const rejected: Array<{ file: string; line: number; reason: string }> = [];

  // Work on copies so callers keep their own correlated objects unchanged.
  const finalFindings: NormalizedFinding[] = input.correlatedFindings.map((finding) => ({
    ...finding,
    provenance: [...(finding.provenance ?? [])],
    relatedLocations: finding.relatedLocations ? finding.relatedLocations.map((entry) => ({ ...entry })) : undefined,
    analysis: finding.analysis
      ? { ...finding.analysis, path: [...finding.analysis.path], guards: [...finding.analysis.guards], sanitizers: [...finding.analysis.sanitizers], limitations: [...finding.analysis.limitations] }
      : undefined,
    aiAssessment: finding.aiAssessment ? { ...finding.aiAssessment } : null,
  }));

  for (const finding of finalFindings) {
    const deterministic = deterministicByFingerprint.get(finding.fingerprint);
    const hasDetProvenance = finding.source !== "ai" || finding.provenance.some((entry) => !isAiProvenance(entry.tool));
    const hasAiProvenance = finding.provenance.some((entry) => isAiProvenance(entry.tool));

    // Match an explicit assessment by fingerprint or exact file/line.
    const assessment = input.assessments.find((item) =>
      (item.fingerprint && item.fingerprint === finding.fingerprint) || (item.file === finding.file && item.line === finding.line),
    );
    if (assessment && (!finding.aiAssessment || !finding.aiAssessment.reason)) {
      finding.aiAssessment = {
        status: assessment.status ?? "needs-manual-verification",
        reason: assessment.reason ?? assessment.assessment,
        supportingEvidence: assessment.supportingEvidence ?? [],
        contradictingEvidence: assessment.contradictingEvidence ?? [],
      };
    }

    if (deterministic) {
      // Restore deterministic evidence fields. AI may enrich provenance, paths
      // and aiAssessment, but never downgrades or overwrites deterministic truth.
      finding.source = deterministic.source;
      finding.severity = deterministic.severity;
      finding.confidence = deterministic.confidence;
      finding.validation = deterministic.validation;
      if (deterministic.analysis && finding.analysis) {
        finding.analysis = {
          ...finding.analysis,
          engine: deterministic.analysis.engine,
          status: deterministic.analysis.status,
          endpoint: deterministic.analysis.endpoint ?? finding.analysis.endpoint,
          path: deterministic.analysis.path.length >= finding.analysis.path.length ? deterministic.analysis.path : finding.analysis.path,
          guards: [...deterministic.analysis.guards, ...finding.analysis.guards.filter((guard) => !deterministic.analysis!.guards.some((existing) => existing.file === guard.file && existing.line === guard.line && existing.evidence === guard.evidence))],
          sanitizers: [...deterministic.analysis.sanitizers, ...finding.analysis.sanitizers.filter((sanitizer) => !deterministic.analysis!.sanitizers.some((existing) => existing.file === sanitizer.file && existing.line === sanitizer.line && existing.evidence === sanitizer.evidence))],
          limitations: [...new Set([...deterministic.analysis.limitations, ...finding.analysis.limitations])],
        };
      }
      const deterministicStatus = deterministic.analysis?.status ?? deterministic.validation;
      const aiStatus = finding.aiAssessment?.status ?? null;
      if (aiStatus && isConflict(deterministicStatus, deterministic.validation, aiStatus)) {
        finding.aiAssessment = { ...finding.aiAssessment!, conflict: true, deterministicStatus };
        conflicts.push({
          deterministicFingerprint: deterministic.fingerprint,
          file: deterministic.file,
          line: deterministic.line,
          title: deterministic.title,
          deterministicStatus,
          deterministicValidation: deterministic.validation,
          aiStatus,
          aiReason: finding.aiAssessment?.reason ?? assessment?.reason ?? "",
          action: "deterministic-preserved",
        });
        entries.push({
          status: "conflict",
          findingFingerprint: finding.fingerprint,
          aiFingerprint: null,
          deterministicFingerprint: deterministic.fingerprint,
          file: finding.file,
          line: finding.line,
          title: finding.title,
          reason: `AI assessment ${aiStatus} disagrees with deterministic ${deterministicStatus}; deterministic finding preserved`,
          tools: findingTools(finding),
          preservedDeterministic: true,
        });
      } else if (finding.aiAssessment) {
        entries.push({
          status: "enriched",
          findingFingerprint: finding.fingerprint,
          aiFingerprint: null,
          deterministicFingerprint: deterministic.fingerprint,
          file: finding.file,
          line: finding.line,
          title: finding.title,
          reason: finding.aiAssessment.reason || "AI assessment attached as additive metadata",
          tools: findingTools(finding),
          preservedDeterministic: true,
        });
      }
    }

    if (hasAiProvenance && !hasDetProvenance) {
      entries.push({
        status: "new-ai-finding",
        findingFingerprint: finding.fingerprint,
        aiFingerprint: finding.fingerprint,
        deterministicFingerprint: null,
        file: finding.file,
        line: finding.line,
        title: finding.title,
        reason: "new AI finding with validated evidence",
        tools: findingTools(finding),
        preservedDeterministic: true,
      });
    }
  }

  // Classify every original AI finding exactly once.
  const newAiFingerprints = new Set(finalFindings.filter((finding) => finding.source === "ai" && finding.provenance.every((entry) => isAiProvenance(entry.tool))).map((finding) => finding.fingerprint));
  let duplicatesConsolidated = 0;
  let rejectedAi = 0;
  for (const aiFinding of input.aiFindings) {
    if (newAiFingerprints.has(aiFinding.fingerprint)) continue; // counted as new-ai-finding above
    const merged = finalFindings.find((finding) =>
      finding.provenance.some((entry) => isAiProvenance(entry.tool))
      && (finding.fingerprint === aiFinding.fingerprint
        || (finding.file === aiFinding.file && Math.abs(finding.line - aiFinding.line) <= 3)
        || (finding.file === aiFinding.file && finding.cwe.some((cwe) => aiFinding.cwe.includes(cwe)))),
    );
    if (merged) {
      duplicatesConsolidated += 1;
      entries.push({
        status: "duplicate-consolidated",
        findingFingerprint: merged.fingerprint,
        aiFingerprint: aiFinding.fingerprint,
        deterministicFingerprint: merged.source !== "ai" ? merged.fingerprint : null,
        file: aiFinding.file,
        line: aiFinding.line,
        title: aiFinding.title,
        reason: merged.source !== "ai"
          ? "AI finding matched a deterministic finding; provenance and evidence merged"
          : "AI claim consolidated with another AI finding for the same weakness",
        tools: findingTools(merged),
        preservedDeterministic: true,
      });
    } else {
      rejectedAi += 1;
      const reason = "AI finding was not present in reconciled findings (suppressed by deterministic guard evidence or duplicate consolidation)";
      rejected.push({ file: aiFinding.file, line: aiFinding.line, reason });
      entries.push({
        status: "rejected",
        findingFingerprint: null,
        aiFingerprint: aiFinding.fingerprint,
        deterministicFingerprint: null,
        file: aiFinding.file,
        line: aiFinding.line,
        title: aiFinding.title,
        reason,
        tools: findingTools(aiFinding),
        preservedDeterministic: true,
      });
    }
  }
  for (const dropped of input.droppedFindings) {
    rejected.push({ file: dropped.file, line: dropped.line, reason: dropped.reason });
    entries.push({
      status: "rejected",
      findingFingerprint: null,
      aiFingerprint: null,
      deterministicFingerprint: null,
      file: dropped.file,
      line: dropped.line,
      title: null,
      reason: dropped.reason || "invalid AI finding",
      tools: [],
      preservedDeterministic: true,
    });
  }

  const unresolvedInvestigations = (input.investigations ?? [])
    .filter((investigation) => ["unresolved", "needs-manual-verification", "uncertain"].includes(investigation.status))
    .map((investigation) => ({
      target: investigation.target,
      file: investigation.file,
      line: investigation.line,
      status: investigation.status,
      explanation: investigation.explanation,
      stageId: investigation.stageId,
    }));
  for (const investigation of unresolvedInvestigations) {
    entries.push({
      status: "unresolved",
      findingFingerprint: null,
      aiFingerprint: null,
      deterministicFingerprint: null,
      file: investigation.file,
      line: investigation.line,
      title: investigation.target,
      reason: `investigation status ${investigation.status}: ${investigation.explanation}`.slice(0, 400),
      tools: [],
      preservedDeterministic: true,
    });
  }

  const finalFingerprints = new Set(finalFindings.map((finding) => finding.fingerprint));
  const missingDeterministicFingerprints = input.deterministicFindings
    .map((finding) => finding.fingerprint)
    .filter((fingerprint) => !finalFingerprints.has(fingerprint));

  const counts = {
    deterministicOriginal: input.deterministicFindings.length,
    deterministicPreserved: input.deterministicFindings.length - missingDeterministicFingerprints.length,
    aiOriginal: input.aiFindings.length,
    newAiFindings: entries.filter((entry) => entry.status === "new-ai-finding").length,
    enriched: entries.filter((entry) => entry.status === "enriched").length,
    duplicatesConsolidated,
    conflicts: conflicts.length,
    rejected: rejected.length,
    unresolved: unresolvedInvestigations.length,
    unaccounted: Math.max(0, input.aiFindings.length - (newAiFingerprints.size + duplicatesConsolidated + rejectedAi)),
  };

  return {
    findings: finalFindings,
    entries,
    conflicts,
    rejected,
    unresolvedInvestigations,
    counts,
    deterministicPreserved: missingDeterministicFingerprints.length === 0,
    missingDeterministicFingerprints,
  };
}
