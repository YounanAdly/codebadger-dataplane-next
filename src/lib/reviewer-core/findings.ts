// src/lib/reviewer-core/findings.ts
/**
 * Finding normalization and cross-layer (scanner + AI) deduplication shared by
 * the review pipeline.
 */
import { isGeneratedFile, platformForFile, type DetectedPlatform } from "./platform-detector.ts";
import {
  computeSecurityRiskScore,
  normalizeCweList,
  normalizeOwaspList,
  normalizeSecurityConfidence,
  normalizeSecuritySeverity,
} from "./security-scoring.ts";

const SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);

function enrichSecurityMetadata(f: any, defaultConfidence: "high" | "medium" | "low" | "unverified"): any {
  const isSecurity = typeof f.category === "string" && f.category.trim().toLowerCase() === "security";
  if (!isSecurity) return f;

  const severity = normalizeSecuritySeverity(f.severity);
  const confidence = normalizeSecurityConfidence(f.confidence, defaultConfidence);
  const cwe = normalizeCweList(f.cwe);
  const owasp = normalizeOwaspList(f.owasp);
  const risk =
    typeof f.riskScore === "number" && Number.isFinite(f.riskScore) && f.riskScore >= 0 && f.riskScore <= 100
      ? { score: Math.round(f.riskScore), reason: typeof f.riskReason === "string" ? f.riskReason : undefined }
      : computeSecurityRiskScore({ severity, confidence });

  return {
    ...f,
    severity,
    confidence,
    ...(cwe.length > 0 ? { cwe } : {}),
    ...(owasp.length > 0 ? { owasp } : {}),
    riskScore: risk.score,
    ...(risk.reason ? { riskReason: risk.reason } : {}),
  };
}

/**
 * Validate and normalize AI findings: tag platform, drop generated files,
 * deduplicate identical findings (same underlying issue), clamp severity,
 * and enrich security findings with normalized CWE/OWASP/confidence/riskScore.
 */
export function normalizeFindings(findings: any[], detected: DetectedPlatform[]): any[] {
  const seen = new Set<string>();
  const out: any[] = [];
  for (const raw of findings) {
    if (!raw || !raw.file || !raw.title) continue;
    if (isGeneratedFile(raw.file)) continue;
    const f = { ...raw };
    if (!SEVERITIES.has(f.severity)) f.severity = "info";
    if (!f.platform) f.platform = platformForFile(f.file, detected) || detected[0]?.name || "generic";
    const key = `${f.file}::${f.line}::${f.title}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(enrichSecurityMetadata(f, "medium"));
  }
  return out;
}

/**
 * Merge deterministic scanner findings with AI findings:
 * - Tags scanner findings with their detected platform (matching AI findings).
 * - Preserves all scanner findings first (authoritative; AI cannot suppress or
 *   downgrade deterministic findings).
 * - Deduplicates AI findings that overlap a deterministic security finding on
 *   the same (file, line, category) triple so PR reviews don't post duplicates.
 */
export function mergeScannerAndAiFindings(
  scannerFindings: any[],
  aiFindings: any[],
  detected: DetectedPlatform[]
): { merged: any[]; scannerCount: number } {
  const normalizedScanner: any[] = [];
  const scannerKeys = new Set<string>();

  for (const raw of scannerFindings || []) {
    if (!raw) continue;
    const f = { ...raw, source: "scanner" };
    if (!f.platform && typeof f.file === "string" && !f.file.startsWith("(")) {
      f.platform = platformForFile(f.file, detected) || detected[0]?.name || "generic";
    }
    const enriched = enrichSecurityMetadata(f, "high");
    const cat = String(enriched.category || "rule").trim().toLowerCase();
    scannerKeys.add(`${enriched.file}::${enriched.line}::${cat}`);
    normalizedScanner.push(enriched);
  }

  const uniqueAi: any[] = [];
  for (const raw of aiFindings || []) {
    if (!raw) continue;
    const cat = String(raw.category || "rule").trim().toLowerCase();
    const key = `${raw.file}::${raw.line}::${cat}`;
    if (scannerKeys.has(key)) continue;
    uniqueAi.push(enrichSecurityMetadata({ ...raw, source: "ai" }, "medium"));
  }

  return {
    merged: [...normalizedScanner, ...uniqueAi],
    scannerCount: normalizedScanner.length,
  };
}
