import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import {
  normalizeCweList,
  normalizeOwaspList,
  normalizeSecurityConfidence,
  type SecurityConfidence,
} from "./reviewer-core/security-scoring.ts";

/** A browser/dashboard credential cannot authorize an AI review request. */
export function verifyLocalReviewSignature({ body, projectId, timestamp, signature, expectedProjectId, secret, now = Date.now(), label = "local-review" }: {
  body: string; projectId: string | null; timestamp: string | null; signature: string | null;
  expectedProjectId: string | undefined; secret: string | undefined; now?: number;
  /** Which Control Plane operation signed this body; a signature for one
   *  label cannot authorize another. */
  label?: string;
}): boolean {
  if (!expectedProjectId || !secret || projectId !== expectedProjectId || !timestamp || !/^\d+$/.test(timestamp) || !signature || !/^[a-f0-9]{64}$/.test(signature)) return false;
  if (Math.abs(Math.floor(now / 1000) - Number(timestamp)) > 60) return false;
  const digest = createHash("sha256").update(body).digest("hex");
  const expected = createHmac("sha256", secret).update(`${label}:${projectId}:${timestamp}:${digest}`).digest("hex");
  return timingSafeEqual(Buffer.from(signature, "hex"), Buffer.from(expected, "hex"));
}

export interface LocalFinding {
  severity: "critical" | "high" | "medium" | "low" | "info";
  source: "scanner" | "ai";
  title: string;
  category: string;
  file: string | null;
  line: number | null;
  explanation: string;
  suggestion: string | null;
  // Optional security metadata preserved end-to-end when present on findings.
  scannerRuleId?: string;
  confidence?: SecurityConfidence;
  riskScore?: number;
  riskReason?: string;
  cwe?: string[];
  owasp?: string[];
  capec?: string[];
  domain?: string;
  remediation?: string;
  verificationGuidance?: string;
  ruleRef?: string;
}

function normalizeCapecList(value: unknown): string[] {
  const items = Array.isArray(value) ? value : typeof value === "string" ? value.split(/[,;\s]+/) : [];
  const out = new Set<string>();
  for (const item of items) {
    const m = String(item ?? "").trim().match(/^CAPEC-(\d{1,5})$/i);
    if (m) out.add(`CAPEC-${m[1]}`);
  }
  return [...out];
}

/** Bound provider output and only keep locations in the submitted review, preserving security metadata. */
export function normalizeLocalFindings(raw: unknown[], files: string[]): LocalFinding[] {
  const severities = ["critical", "high", "medium", "low", "info"];
  const seen = new Set<string>();
  const findings: LocalFinding[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const f = item as Record<string, unknown>;
    if (typeof f.title !== "string" || !f.title.trim()) continue;
    if (typeof f.file === "string" && !files.includes(f.file)) continue;
    const file = typeof f.file === "string" ? f.file : null;
    const line = Number.isSafeInteger(f.line) && Number(f.line) > 0 ? Number(f.line) : null;
    const key = `${file}:${line}:${f.title}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const normalized: LocalFinding = {
      severity: (severities.includes(String(f.severity)) ? f.severity : "info") as LocalFinding["severity"],
      source: f.source === "scanner" || f.source === "dependency" ? "scanner" : "ai",
      title: f.title.trim().slice(0, 1000),
      category: typeof f.category === "string" ? f.category.slice(0, 100) : "review",
      file,
      line,
      explanation: typeof f.explanation === "string" ? f.explanation.slice(0, 8000) : "",
      suggestion: typeof f.suggestion === "string" ? f.suggestion.slice(0, 8000) : null,
    };

    const ruleId = typeof f.scannerRuleId === "string" && f.scannerRuleId.trim()
      ? f.scannerRuleId.trim()
      : typeof f.ruleId === "string" && f.ruleId.trim()
        ? f.ruleId.trim()
        : null;
    if (ruleId) normalized.scannerRuleId = ruleId.slice(0, 120);

    if (typeof f.confidence === "string" && f.confidence.trim()) {
      normalized.confidence = normalizeSecurityConfidence(f.confidence);
    }
    if (typeof f.riskScore === "number" && Number.isFinite(f.riskScore) && f.riskScore >= 0 && f.riskScore <= 100) {
      normalized.riskScore = Math.round(f.riskScore);
    }
    if (typeof f.riskReason === "string" && f.riskReason.trim()) {
      normalized.riskReason = f.riskReason.trim().slice(0, 500);
    }
    const cwe = normalizeCweList(f.cwe);
    if (cwe.length > 0) normalized.cwe = cwe;
    const owasp = normalizeOwaspList(f.owasp);
    if (owasp.length > 0) normalized.owasp = owasp;
    const capec = normalizeCapecList(f.capec);
    if (capec.length > 0) normalized.capec = capec;
    const domain = typeof f.domain === "string" && f.domain.trim()
      ? f.domain.trim()
      : typeof f.subcategory === "string" && f.subcategory.trim()
        ? f.subcategory.trim()
        : null;
    if (domain) normalized.domain = domain.slice(0, 80);
    if (typeof f.remediation === "string" && f.remediation.trim()) {
      normalized.remediation = f.remediation.trim().slice(0, 4000);
    }
    if (typeof f.verificationGuidance === "string" && f.verificationGuidance.trim()) {
      normalized.verificationGuidance = f.verificationGuidance.trim().slice(0, 2000);
    }
    if (typeof f.ruleRef === "string" && f.ruleRef.trim()) {
      normalized.ruleRef = f.ruleRef.trim().slice(0, 300);
    }

    findings.push(normalized);
  }
  if (findings.length > 500) throw new Error("Review returned more than 500 findings; narrow the scope.");
  return findings.sort((a, b) => severities.indexOf(a.severity) - severities.indexOf(b.severity));
}
