// src/lib/reviewer-core/security-scoring.ts
/**
 * Transparent, deterministic security prioritization heuristic (0–100).
 *
 * IMPORTANT: The 0–100 risk score is a documented prioritization heuristic
 * combining technical impact, exploitability, exposure, evidence strength,
 * and compensating controls. It is NOT a mathematically proven probability
 * of exploitation and must never be presented as one.
 *
 * Severity and confidence remain independent fields: a Critical vulnerability
 * with low confidence must not be treated as a confirmed finding.
 */

export type SecuritySeverity = "critical" | "high" | "medium" | "low" | "info";
export type SecurityConfidence = "high" | "medium" | "low" | "unverified";

export type ExploitabilityLevel = "trivial" | "moderate" | "conditional" | "high_complexity";
export type ExposureLevel = "public" | "authenticated" | "internal" | "local";

export interface RiskScoreInput {
  severity: SecuritySeverity;
  confidence: SecurityConfidence;
  exploitability?: ExploitabilityLevel;
  exposure?: ExposureLevel;
  /** Optional compensating-control reduction (0–20). */
  mitigationReduction?: number;
  /** Optional explicit override for impact points (0–40). */
  impactPoints?: number;
}

export interface RiskScoreResult {
  score: number;
  model: "codrevia-prioritization-heuristic-v1";
  factors: {
    impact: number;
    exploitability: number;
    exposure: number;
    evidenceWeight: number;
    mitigationReduction: number;
  };
  reason: string;
}

const IMPACT_POINTS: Record<SecuritySeverity, number> = {
  critical: 40,
  high: 30,
  medium: 20,
  low: 10,
  info: 4,
};

const EXPLOITABILITY_POINTS: Record<ExploitabilityLevel, number> = {
  trivial: 25,
  moderate: 18,
  conditional: 12,
  high_complexity: 6,
};

const EXPOSURE_POINTS: Record<ExposureLevel, number> = {
  public: 20,
  authenticated: 14,
  internal: 10,
  local: 6,
};

const EVIDENCE_POINTS: Record<SecurityConfidence, number> = {
  high: 15,
  medium: 10,
  low: 5,
  unverified: 3,
};

const DEFAULT_EXPLOITABILITY: Record<SecuritySeverity, ExploitabilityLevel> = {
  critical: "trivial",
  high: "moderate",
  medium: "conditional",
  low: "conditional",
  info: "high_complexity",
};

const DEFAULT_EXPOSURE: Record<SecuritySeverity, ExposureLevel> = {
  critical: "public",
  high: "authenticated",
  medium: "authenticated",
  low: "internal",
  info: "local",
};

export function normalizeSecuritySeverity(value: unknown): SecuritySeverity {
  const normalized = typeof value === "string" ? value.trim().toLowerCase() : "";
  if (
    normalized === "critical" ||
    normalized === "high" ||
    normalized === "medium" ||
    normalized === "low" ||
    normalized === "info"
  ) {
    return normalized;
  }
  return "info";
}

export function normalizeSecurityConfidence(value: unknown, fallback: SecurityConfidence = "unverified"): SecurityConfidence {
  const normalized = typeof value === "string" ? value.trim().toLowerCase() : "";
  if (
    normalized === "high" ||
    normalized === "medium" ||
    normalized === "low" ||
    normalized === "unverified"
  ) {
    return normalized;
  }
  return fallback;
}

export function normalizeCweList(value: unknown): string[] {
  const items = Array.isArray(value) ? value : typeof value === "string" ? value.split(/[,;\s]+/) : [];
  const out = new Set<string>();
  for (const item of items) {
    const match = String(item ?? "").trim().match(/^CWE-(\d{1,5})$/i);
    if (match) out.add(`CWE-${match[1]}`);
  }
  return [...out];
}

export function normalizeOwaspList(value: unknown): string[] {
  const items = Array.isArray(value) ? value : typeof value === "string" ? value.split(/[,;]+/) : [];
  const out = new Set<string>();
  for (const item of items) {
    const cleaned = String(item ?? "").trim();
    if (/^(?:A(?:0[1-9]|10):\d{4}|API(?:[1-9]|10):\d{4}|LLM(?:0[1-9]|10):\d{4}|M(?:[1-9]|10):\d{4}|ASVS-[\d.]+-V\d+(?:\.\d+)*|MASVS-[A-Z]+(?:-\d+)?|CICD-SEC-(?:[1-9]|10))$/i.test(cleaned)) {
      out.add(cleaned.toUpperCase());
    }
  }
  return [...out];
}

/**
 * Compute a transparent 0–100 prioritization score.
 * Formula: clamp(0, 100, impact(0-40) + exploitability(0-25) + exposure(0-20) + evidenceWeight(0-15) - mitigationReduction(0-20))
 */
export function computeSecurityRiskScore(input: RiskScoreInput): RiskScoreResult {
  const severity = normalizeSecuritySeverity(input.severity);
  const confidence = normalizeSecurityConfidence(input.confidence);
  const exploitabilityLevel = input.exploitability ?? DEFAULT_EXPLOITABILITY[severity];
  const exposureLevel = input.exposure ?? DEFAULT_EXPOSURE[severity];

  const impact = Math.max(0, Math.min(40, Math.round(input.impactPoints ?? IMPACT_POINTS[severity])));
  const exploitability = EXPLOITABILITY_POINTS[exploitabilityLevel];
  const exposure = EXPOSURE_POINTS[exposureLevel];
  const evidenceWeight = EVIDENCE_POINTS[confidence];
  const mitigationReduction = Math.max(0, Math.min(20, Math.round(input.mitigationReduction ?? 0)));

  const score = Math.max(
    0,
    Math.min(100, impact + exploitability + exposure + evidenceWeight - mitigationReduction)
  );

  const reason =
    `Prioritization heuristic (not exploitation probability): ` +
    `impact=${impact}/40 (${severity}), exploitability=${exploitability}/25 (${exploitabilityLevel}), ` +
    `exposure=${exposure}/20 (${exposureLevel}), evidence=${evidenceWeight}/15 (${confidence})` +
    (mitigationReduction > 0 ? `, mitigations=-${mitigationReduction}` : "") +
    ` => ${score}/100.`;

  return {
    score,
    model: "codrevia-prioritization-heuristic-v1",
    factors: { impact, exploitability, exposure, evidenceWeight, mitigationReduction },
    reason,
  };
}
