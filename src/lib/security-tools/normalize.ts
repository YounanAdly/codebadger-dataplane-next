/* eslint-disable @typescript-eslint/no-explicit-any -- scanner/AI JSON is untrusted and validated at runtime */
// src/lib/security-tools/normalize.ts
/**
 * Normalization helpers shared by every scanner adapter.
 *
 * Adapter output is untrusted: paths may be absolute, relative, symlinked or
 * outside the scanned root. Every finding is re-anchored to the scanned
 * directory and its evidence re-read from the actual file so a scanner cannot
 * invent a location.
 */

import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { relative, resolve, sep } from "node:path";
import type {
  EvidenceConfidence,
  FindingPackageIdentity,
  FindingSourceProvenance,
  NormalizedFinding,
  ToolProvenance,
} from "./types.ts";
import { ENGINE_CONTENT_POLICY, getContentPolicy } from "./license-policy.ts";

export function fingerprintOf(...parts: Array<string | number | null | undefined>): string {
  const material = parts.map((part) => (part === null || part === undefined ? "" : String(part))).join("\u0000");
  return createHash("sha256").update(material).digest("hex").slice(0, 32);
}

/** Convert a scanner path to a repo-relative POSIX path, or null when outside the root. */
function canonicalPath(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return resolve(path);
  }
}

export function toRelativePath(targetDir: string, filePath: string): string | null {
  if (!filePath) return null;
  const root = resolve(targetDir);
  const absolute = resolve(root, filePath);
  const check = (base: string, candidate: string): string | null => {
    const rel = relative(base, candidate);
    if (!rel || rel.startsWith("..") || rel.includes(`..${sep}`)) return null;
    return rel.split(sep).join("/");
  };
  const direct = check(root, absolute);
  if (direct) return direct;
  // macOS /var -> /private/var and similar symlinked roots: compare canonical paths.
  const canonical = check(canonicalPath(root), canonicalPath(absolute));
  if (canonical) return canonical;
  // Paths already reported relative to the root are kept as-is only when safe.
  if (!filePath.startsWith("/") && !filePath.includes("..")) return filePath.split(sep).join("/");
  return null;
}

const SECRET_VALUE_PATTERNS = [
  /\b(AKIA|ASIA)[0-9A-Z]{12,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bsk-[A-Za-z0-9]{20,}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\b(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*["']?([^\s"',;]{4,})/gi,
];

/** Mask credential-looking values before any text leaves the scanner layer. */
export function redactSecrets(text: string): string {
  let out = text;
  for (const pattern of SECRET_VALUE_PATTERNS) {
    out = out.replace(pattern, (match) => {
      if (/^(password|passwd|secret|token|api)/i.test(match)) {
        const index = match.search(/[:=]/);
        return index >= 0 ? `${match.slice(0, index + 1)} [REDACTED]` : "[REDACTED]";
      }
      return "[REDACTED]";
    });
  }
  return out;
}

/** Read the cited source line and confirm the location is real. */
export function readEvidence(
  targetDir: string,
  relPath: string,
  line: number,
): { evidence: string | null; validation: EvidenceConfidence } {
  try {
    const absolute = resolve(targetDir, relPath);
    if (!existsSync(absolute)) return { evidence: null, validation: "potential" };
    if (statSync(absolute).size > 2_000_000) return { evidence: null, validation: "potential" };
    const content = readFileSync(absolute, "utf8").split(/\r?\n/);
    if (line < 1 || line > content.length) return { evidence: null, validation: "potential" };
    const text = (content[line - 1] ?? "").trim();
    if (!text) return { evidence: null, validation: "potential" };
    return { evidence: redactSecrets(text).slice(0, 500), validation: "confirmed" };
  } catch {
    return { evidence: null, validation: "potential" };
  }
}

export function normalizeSeverity(value: unknown): NormalizedFinding["severity"] {
  const text = String(value ?? "").trim().toUpperCase();
  if (["CRITICAL", "SEVERE", "BLOCKER"].includes(text)) return "critical";
  if (["HIGH", "ERROR", "IMPORTANT"].includes(text)) return "high";
  if (["MEDIUM", "MODERATE", "WARNING", "WARN", "MAJOR"].includes(text)) return "medium";
  if (["LOW", "MINOR", "NOTE"].includes(text)) return "low";
  return "info";
}

export function normalizeConfidence(value: unknown): NormalizedFinding["confidence"] {
  const text = String(value ?? "").trim().toUpperCase();
  if (["HIGH", "CERTAIN"].includes(text)) return "high";
  if (["MEDIUM", "MODERATE"].includes(text)) return "medium";
  if (["LOW"].includes(text)) return "low";
  return "medium";
}

/** Collect CWE identifiers from strings, arrays and nested metadata. */
export function collectCwes(...sources: unknown[]): string[] {
  const found = new Set<string>();
  const visit = (value: unknown) => {
    if (value === null || value === undefined) return;
    if (Array.isArray(value)) {
      for (const item of value) visit(item);
      return;
    }
    if (typeof value === "object") {
      for (const item of Object.values(value as Record<string, unknown>)) visit(item);
      return;
    }
    const text = String(value);
    for (const match of text.matchAll(/CWE[-_ ]?(\d+)/gi)) found.add(`CWE-${match[1]}`);
    if (/^cwe[-_ ]?\d+$/i.test(text)) return;
  };
  for (const source of sources) visit(source);
  return [...found].sort();
}

function sourceProvenanceFor(tool: string): FindingSourceProvenance | null {
  const contentId = tool === "codrevia-native"
    ? "codrevia-native"
    : ENGINE_CONTENT_POLICY[tool]?.rules ?? null;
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

export function buildFinding(input: {
  source: NormalizedFinding["source"];
  tool: string;
  toolVersion: string | null;
  toolRuleId: string | null;
  nativeRuleId?: string | null;
  targetDir: string;
  file: string;
  line: number;
  endLine?: number;
  severity: NormalizedFinding["severity"];
  confidence?: NormalizedFinding["confidence"];
  cwe?: string[];
  cve?: string[];
  cvss?: number | null;
  title: string;
  description: string;
  remediation?: string | null;
  references?: string[];
  package?: NormalizedFinding["package"];
  raw?: Record<string, unknown> | null;
  /** False when the scanner already redacted its own evidence (secrets). */
  readSourceEvidence?: boolean;
  evidenceOverride?: string | null;
  // Schema v2 additive inputs.
  engineId?: string | null;
  originalRuleId?: string | null;
  originalSeverity?: string | null;
  originalConfidence?: string | null;
  owasp?: string[];
  capec?: string[];
  attack?: string[];
  ghsa?: string[];
  affectedRanges?: string[];
  detectionMethod?: string | null;
  sourceProvenance?: FindingSourceProvenance | null;
  packageIdentity?: FindingPackageIdentity | null;
  correlationKey?: string | null;
  kev?: NormalizedFinding["kev"];
}): NormalizedFinding | null {
  const relPath = toRelativePath(input.targetDir, input.file);
  if (!relPath) return null;
  const line = Number.isFinite(input.line) && input.line > 0 ? Math.floor(input.line) : 1;
  const sourceEvidence =
    input.readSourceEvidence === false
      ? { evidence: input.evidenceOverride ?? null, validation: "confirmed" as EvidenceConfidence }
      : readEvidence(input.targetDir, relPath, line);
  const evidence = input.evidenceOverride ?? sourceEvidence.evidence;
  const fingerprint = fingerprintOf(input.tool, input.toolRuleId, relPath, line, input.title.toLowerCase());
  const provenance: ToolProvenance = {
    tool: input.tool,
    toolVersion: input.toolVersion,
    toolRuleId: input.toolRuleId,
    raw: input.raw ?? null,
  };
  const endLine = input.endLine && input.endLine >= line ? input.endLine : undefined;
  const cleanList = (values: string[] | undefined): string[] => [...new Set((values ?? []).map(String).filter(Boolean))];
  return {
    id: fingerprint,
    fingerprint,
    source: input.source,
    nativeRuleId: input.nativeRuleId ?? null,
    provenance: [provenance],
    file: relPath,
    line,
    endLine,
    severity: input.severity,
    confidence: input.confidence ?? "medium",
    cwe: input.cwe ?? [],
    cve: input.cve ?? [],
    cvss: input.cvss ?? null,
    title: input.title.slice(0, 300),
    description: input.description.slice(0, 2000),
    evidence,
    remediation: input.remediation ?? null,
    references: (input.references ?? []).slice(0, 10),
    validation: sourceEvidence.validation,
    schemaVersion: 2,
    engineId: input.engineId ?? input.tool,
    engineVersion: input.toolVersion,
    originalRuleId: input.originalRuleId ?? input.toolRuleId,
    originalSeverity: input.originalSeverity ?? null,
    originalConfidence: input.originalConfidence ?? null,
    owasp: cleanList(input.owasp),
    capec: cleanList(input.capec),
    attack: cleanList(input.attack),
    ghsa: cleanList(input.ghsa),
    affectedRanges: cleanList(input.affectedRanges),
    detectionMethod: input.detectionMethod ?? null,
    sourceProvenance: input.sourceProvenance ?? sourceProvenanceFor(input.tool),
    package: input.package ?? null,
    packageIdentity: input.packageIdentity ?? (input.package
      ? {
          ecosystem: input.package.ecosystem ?? null,
          name: input.package.name,
          version: input.package.version,
          purl: input.package.purl ?? null,
        }
      : null),
    correlationKey: input.correlationKey ?? null,
    evidenceRef: { file: relPath, line, ...(endLine ? { endLine } : {}) },
    kev: input.kev ?? null,
  };
}

export function safeJsonParse(text: string): any | null {
  if (!text || !text.trim()) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}
