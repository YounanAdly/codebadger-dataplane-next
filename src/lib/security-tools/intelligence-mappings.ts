// src/lib/security-tools/intelligence-mappings.ts
/**
 * Curated, metadata-only mappings between Codrevia's normalised findings and
 * public security taxonomies (CWE, OWASP Top 10 2025, CAPEC, ATT&CK).
 *
 * Only identifiers and short Codrevia-authored labels are stored here. No
 * third-party taxonomy text, rule pack or restricted dataset is copied. A
 * mapping is emitted only when the source finding already carries a reliable
 * CWE (or a rule id with a curated, reviewed mapping); nothing is guessed.
 */

export interface TaxonomyMapping {
  cwe: string[];
  owasp: string[];
  capec: string[];
  attack: string[];
  /** CWE -> taxonomy identifiers. Curated and reviewed in this repository. */
  source: "codrevia-curated-index";
}

export interface CuratedMapping {
  owasp?: string[];
  capec?: string[];
  attack?: string[];
}

/** Reviewed mappings keyed by CWE identifier. */
export const CURATED_CWE_MAPPINGS: Readonly<Record<string, Readonly<CuratedMapping>>> = {
  "CWE-79": { owasp: ["A03:2025"], capec: ["CAPEC-18"] },
  "CWE-89": { owasp: ["A03:2025"], capec: ["CAPEC-66"], attack: ["T1190"] },
  "CWE-78": { owasp: ["A03:2025"], capec: ["CAPEC-88"], attack: ["T1059"] },
  "CWE-94": { owasp: ["A03:2025"], attack: ["T1059"] },
  "CWE-95": { owasp: ["A03:2025"], attack: ["T1059"] },
  "CWE-22": { owasp: ["A01:2025"], capec: ["CAPEC-126"] },
  "CWE-798": { owasp: ["A07:2025"], attack: ["T1552.001"] },
  "CWE-502": { owasp: ["A08:2025"], capec: ["CAPEC-586"] },
  "CWE-918": { owasp: ["A01:2025"], capec: ["CAPEC-664"] },
  "CWE-352": { owasp: ["A01:2025"] },
  "CWE-287": { owasp: ["A07:2025"] },
  "CWE-863": { owasp: ["A01:2025"] },
  "CWE-345": { owasp: ["A08:2025"] },
  "CWE-208": { owasp: ["A02:2025"] },
  "CWE-328": { owasp: ["A04:2025"] },
  "CWE-338": { owasp: ["A04:2025"] },
  "CWE-400": { owasp: ["A05:2025"] },
  "CWE-770": { owasp: ["A05:2025"] },
  "CWE-284": { owasp: ["A01:2025"] },
  "CWE-732": { owasp: ["A01:2025"] },
  "CWE-1333": { owasp: ["A05:2025"] },
};

/** Conservative rule-level mapping for eslint-plugin-security findings. */
export const ESLINT_SECURITY_RULE_MAPPINGS: Readonly<Record<string, Readonly<{ cwe: string[]; owasp: string[] }>>> = {
  "security/detect-eval-with-expression": { cwe: ["CWE-95"], owasp: ["A03:2025"] },
  "security/detect-child-process": { cwe: ["CWE-78"], owasp: ["A03:2025"] },
  "security/detect-unsafe-regex": { cwe: ["CWE-1333"], owasp: ["A05:2025"] },
  "security/detect-non-literal-regexp": { cwe: ["CWE-1333"], owasp: ["A05:2025"] },
  "security/detect-possible-timing-attacks": { cwe: ["CWE-208"], owasp: ["A02:2025"] },
  "security/detect-pseudoRandomBytes": { cwe: ["CWE-338"], owasp: ["A04:2025"] },
};

const CWE_RE = /^CWE-\d+$/;
const OWASP_RE = /^(?:A\d{2}:20\d{2}|API\d{1,2}:20\d{2})$/;
const CAPEC_RE = /^CAPEC-\d+$/;
const ATTACK_RE = /^T\d{4}(?:\.\d{3})?$/;

export function isValidTaxonomyId(kind: "cwe" | "owasp" | "capec" | "attack", value: string): boolean {
  const pattern = kind === "cwe" ? CWE_RE : kind === "owasp" ? OWASP_RE : kind === "capec" ? CAPEC_RE : ATTACK_RE;
  return pattern.test(value);
}

function uniqueSorted(values: Iterable<string>): string[] {
  return [...new Set(values)].sort();
}

/**
 * Return taxonomy labels implied by already-reliable CWE identifiers. Unknown
 * CWEs are simply left unmapped; they are never assigned from a guess.
 */
export function mappingForCwes(cwes: readonly string[]): TaxonomyMapping {
  const cwe = uniqueSorted(cwes.filter((value) => CWE_RE.test(value)));
  const owasp: string[] = [];
  const capec: string[] = [];
  const attack: string[] = [];
  for (const id of cwe) {
    const entry = CURATED_CWE_MAPPINGS[id];
    if (!entry) continue;
    for (const value of entry.owasp ?? []) if (OWASP_RE.test(value)) owasp.push(value);
    for (const value of entry.capec ?? []) if (CAPEC_RE.test(value)) capec.push(value);
    for (const value of entry.attack ?? []) if (ATTACK_RE.test(value)) attack.push(value);
  }
  return {
    cwe,
    owasp: uniqueSorted(owasp),
    capec: uniqueSorted(capec),
    attack: uniqueSorted(attack),
    source: "codrevia-curated-index",
  };
}

export function mappingForEslintRule(ruleId: string | null | undefined): { cwe: string[]; owasp: string[] } {
  if (!ruleId) return { cwe: [], owasp: [] };
  const entry = ESLINT_SECURITY_RULE_MAPPINGS[ruleId];
  if (!entry) return { cwe: [], owasp: [] };
  return { cwe: [...entry.cwe], owasp: [...entry.owasp] };
}

/**
 * Enrich a CWE list with curated OWASP/CAPEC/ATT&CK identifiers. Existing
 * mapper-supplied identifiers are preserved and merged; invalid ids are
 * dropped rather than claimed.
 */
export function enrichTaxonomy(input: {
  cwe?: readonly string[];
  owasp?: readonly string[];
  capec?: readonly string[];
  attack?: readonly string[];
}): { cwe: string[]; owasp: string[]; capec: string[]; attack: string[] } {
  const mapping = mappingForCwes(input.cwe ?? []);
  return {
    cwe: uniqueSorted([...mapping.cwe, ...(input.cwe ?? []).filter((value) => CWE_RE.test(value))]),
    owasp: uniqueSorted([
      ...mapping.owasp,
      ...(input.owasp ?? []).filter((value) => OWASP_RE.test(value)),
    ]),
    capec: uniqueSorted([
      ...mapping.capec,
      ...(input.capec ?? []).filter((value) => CAPEC_RE.test(value)),
    ]),
    attack: uniqueSorted([
      ...mapping.attack,
      ...(input.attack ?? []).filter((value) => ATTACK_RE.test(value)),
    ]),
  };
}
