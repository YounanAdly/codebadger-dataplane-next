// src/lib/security-tools/finding-correlator.ts
/**
 * Correlation and de-duplication.
 *
 * Rules:
 * - exact fingerprint duplicates are always merged;
 * - dependency findings correlate by ecosystem + package + installed version +
 *   vulnerability id, so the same advisory from two tools merges while two
 *   different vulnerabilities on the same package stay separate;
 * - non-dependency findings merge only when there is root-cause evidence:
 *     * the same weakness family AND the same semantic sink/location, or
 *     * a scanner location that lies on a traced source-to-sink path, or
 *     * closely located scanner evidence that shares a concrete evidence token
 *       (never adjacency or CWE alone), or
 *     * the exact same rule at the same location (duplicate scanner output).
 *   A shared CWE, same file, or adjacent lines are supporting facts only and
 *   are never sufficient on their own;
 * - a merge NEVER drops provenance or locations: every contributing tool is
 *   kept, the strongest severity/confidence/validation wins, mappings and all
 *   paths/endpoints are unioned, and every origin location is retained.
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

const ANALYSIS_STATUS_RANK: Record<string, number> = {
  confirmed: 6,
  "strong-evidence": 5,
  potential: 4,
  "needs-manual-verification": 3,
  unresolved: 2,
  "not-exploitable": 1,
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
  /** Every distinct origin location represented by findings in this group. */
  locations: Array<{ file: string; line: number; endLine?: number; toolRuleId?: string | null; source?: string }>;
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

function dependencyPackageTuple(finding: NormalizedFinding): string | null {
  const hasPackageEvidence = !!(finding.package || finding.packageIdentity);
  if (!hasPackageEvidence) return null;
  const identity = finding.packageIdentity
    ?? (finding.package
      ? { ecosystem: finding.package.ecosystem ?? null, name: finding.package.name, version: finding.package.version }
      : null);
  return `dep|${identity?.ecosystem ?? "unknown"}|${identity?.name ?? "unknown"}|${identity?.version ?? "unknown"}`;
}

/** Dependency correlation includes ecosystem/package/vuln id/affected version. */
export function dependencyCorrelationKey(finding: NormalizedFinding): string | null {
  // Only treat as a dependency finding when there is actual package dependency evidence.
  // A CVE or GHSA identifier alone is not sufficient - that could be any vulnerability.
  // Shared advisories without package context must never cause a merge.
  const pkgTuple = dependencyPackageTuple(finding);
  if (!pkgTuple) return null;
  const advisories = dependencyAdvisory(finding);
  if (advisories.length === 0) return null;
  return `${pkgTuple}|${advisories.join("+")}`;
}

function dependencyAdvisoryIds(finding: NormalizedFinding): string[] {
  return sortedUnique(finding.cve ?? [], finding.ghsa ?? []);
}

/** Stable legacy key for a finding's weakness/location family. */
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

function ruleIdsOf(finding: NormalizedFinding): string[] {
  return sortedUnique(
    finding.nativeRuleId ? [finding.nativeRuleId] : [],
    finding.originalRuleId ? [finding.originalRuleId] : [],
    (finding.provenance ?? []).map((entry) => entry.toolRuleId),
  );
}

function primaryRuleId(finding: NormalizedFinding): string | null {
  return finding.nativeRuleId ?? finding.originalRuleId
    ?? (finding.provenance ?? []).find((entry) => typeof entry.toolRuleId === "string")?.toolRuleId
    ?? null;
}

const FAMILY_PATTERNS: Array<{ family: string; patterns: RegExp[] }> = [
  {
    family: "sql-injection",
    patterns: [/sql[-_ ]?injection/i, /sqli/i, /raw[-_ ]?sql/i, /fromsqlraw/i, /fromsqlinterpolated/i, /sec-dataflow-dotnet-sql/i],
  },
  {
    family: "command-injection",
    patterns: [
      /command[-_ ]?injection/i,
      /process[-_ ]?shell/i,
      /os[-_ ]?command/i,
      /shell[-_ ]?(?:exec|command|string|injection)/i,
      /sec-injection-dotnet-process-shell/i,
      /sec-cmdi-/i,
      /child[-_ ]?process[-_ ]?shell/i,
    ],
  },
  {
    family: "file-upload",
    patterns: [/file[-_ ]?upload/i, /fileupload/i, /uploaded[-_ ]?file/i, /client[-_ ]?filename/i, /unsafe file upload/i],
  },
  {
    family: "path-traversal",
    patterns: [/path[-_ ]?traversal/i, /directory[-_ ]?traversal/i, /sec-dataflow-dotnet-path/i],
  },
  {
    family: "deserialization",
    patterns: [/deseriali[sz]/i, /sec-deser-/i, /native deserialization/i, /typenamehandling/i, /unsafe deserialization/i],
  },
  {
    family: "ssrf",
    patterns: [/\bssrf\b/i, /sec-ssrf-/i, /server[-_ ]?side[-_ ]?request/i],
  },
  {
    family: "xss",
    patterns: [/\bxss\b/i, /cross[-_ ]?site[-_ ]?scripting/i, /html[-_ ]?raw/i, /unescaped html/i],
  },
  {
    family: "open-redirect",
    patterns: [/open[-_ ]?redirect/i, /unvalidated[-_ ]?redirect/i],
  },
  {
    family: "idor-tenant",
    patterns: [
      /\bidor\b/i,
      /tenant[-_ ]?isolation/i,
      /client[-_ ]?supplied[-_ ]?tenant/i,
      /broken[-_ ]?object[-_ ]?level/i,
      /sec-authz-dotnet-client-supplied-tenant/i,
    ],
  },
  {
    family: "function-auth",
    patterns: [
      /broken[-_ ]?function[-_ ]?auth/i,
      /function[-_ ]?level[-_ ]?auth/i,
      /permit[-_ ]?all/i,
      /allowanonymous/i,
      /sec-authz-permit-all/i,
    ],
  },
];

const CWE_FAMILY_FALLBACK: Array<{ family: string; cwe: string }> = [
  { family: "sql-injection", cwe: "CWE-89" },
  { family: "command-injection", cwe: "CWE-78" },
  { family: "ssrf", cwe: "CWE-918" },
  { family: "deserialization", cwe: "CWE-502" },
  { family: "xss", cwe: "CWE-79" },
  { family: "open-redirect", cwe: "CWE-601" },
];

interface FamilyInfo {
  family: string;
  /** True when the family comes from a concrete rule id or title, not only a CWE number. */
  evidenceBacked: boolean;
}

function findingFamily(finding: NormalizedFinding): FamilyInfo | null {
  // Only assign a weakness family when there is an explicit rule identifier
  // (nativeRuleId, originalRuleId, or provenance toolRuleId). This ensures
  // that family matching is based on concrete scanner rule identities rather
  // than broad vulnerability category text in titles or descriptions.
  // Shared CWE, family, or proximity alone must never cause a merge.
  const ruleIds = ruleIdsOf(finding);
  if (ruleIds.length === 0) return null;

  const ruleText = ruleIds.join(" ");
  for (const entry of FAMILY_PATTERNS) {
    if (entry.patterns.some((pattern) => pattern.test(ruleText))) {
      return { family: entry.family, evidenceBacked: true };
    }
  }
  // Even if description or title contains family-related text, without an
  // explicit rule identifier we conservatively return null so the correlator
  // keeps findings separate when identity cannot be established.
  return null;
}

function cweCompatible(a: NormalizedFinding, b: NormalizedFinding): boolean {
  const left = sortedUnique(a.cwe);
  const right = sortedUnique(b.cwe);
  if (left.length === 0 || right.length === 0) return true;
  return left.some((cwe) => right.includes(cwe));
}

const EVIDENCE_STOPWORDS = new Set([
  "var", "val", "return", "using", "public", "private", "protected", "internal", "static", "readonly",
  "async", "await", "new", "this", "true", "false", "null", "void", "task", "string", "int", "long",
  "bool", "decimal", "double", "float", "guid", "datetime", "class", "interface", "const", "else",
  "for", "foreach", "while", "switch", "case", "break", "continue", "throw", "try", "catch", "finally",
  "if", "out", "ref", "params", "from", "where", "select", "insert", "update", "delete", "values",
  "into", "order", "by", "and", "not", "like", "set", "database", "execute", "executereader",
  "executescalar", "executesqlraw", "executesqlrawasync", "executesqlinterpolated", "executesqlinterpolatedasync",
  "fromsqlraw", "fromsqlinterpolated", "sqlquery", "sqlcommand", "commandtext", "command", "client",
  "getstringasync", "getasync", "postasync", "putasync", "deleteasync", "sendasync", "process",
  "start", "readalltext", "readallbytes", "readalllines", "writealltext", "writeallbytes", "open",
  "create", "copy", "system", "file", "files", "path", "combine", "getfullpath", "getfilename",
  "getcurrentdirectory", "stream", "content", "result", "html", "raw", "tostring", "json", "jsonconvert",
  "deserializeobject", "typenamehandling", "request", "query", "form", "route", "header",
  "method", "console", "writeline", "http", "https", "cmd", "sql", "queryasync", "tolistasync",
  "firstordefaultasync", "singleordefaultasync", "processstartinfo", "useshellexecute", "argumentlist",
  "arguments", "redirect", "ok", "forbid", "unauthorized", "notfound", "badrequest", "allowanonymous",
]);

function evidenceTokenSet(finding: NormalizedFinding): Set<string> {
  const parts: string[] = [];
  if (finding.evidence) parts.push(finding.evidence);
  if (finding.analysis) {
    for (const path of analysisPaths(finding)) {
      for (const step of path) parts.push(step.evidence ?? "");
    }
    for (const guard of finding.analysis.guards ?? []) parts.push(guard.evidence ?? "");
  }
  const out = new Set<string>();
  for (const part of parts) {
    for (const match of String(part).matchAll(/[A-Za-z_][A-Za-z0-9_]{2,}/g)) {
      const token = match[0].toLowerCase();
      if (EVIDENCE_STOPWORDS.has(token)) continue;
      out.add(token);
    }
  }
  return out;
}

function sharesEvidenceToken(a: NormalizedFinding, b: NormalizedFinding): boolean {
  const left = evidenceTokenSet(a);
  if (left.size === 0) return false;
  const right = evidenceTokenSet(b);
  if (right.size === 0) return false;
  for (const token of left) if (right.has(token)) return true;
  return false;
}

type AnalysisPath = Array<{ kind: string; file: string; line: number; method: string; evidence: string }>;

function pathKey(path: AnalysisPath): string {
  return path.map((step) => `${step.kind}|${step.file}|${step.line}|${step.method}`).join(">");
}

function clonePath(path: AnalysisPath): AnalysisPath {
  return path.map((step) => ({ ...step }));
}

function analysisPaths(finding: NormalizedFinding): AnalysisPath[] {
  const analysis = finding.analysis;
  if (!analysis) return [];
  const out: AnalysisPath[] = [];
  const seen = new Set<string>();
  const add = (path: AnalysisPath | undefined) => {
    if (!path || path.length === 0) return;
    const key = pathKey(path);
    if (seen.has(key)) return;
    seen.add(key);
    out.push(path);
  };
  for (const path of analysis.paths ?? []) add(path);
  add(analysis.path);
  return out;
}

function analysisSink(finding: NormalizedFinding): { file: string; line: number; method: string } | null {
  for (const path of analysisPaths(finding)) {
    for (let index = path.length - 1; index >= 0; index -= 1) {
      const step = path[index];
      if (step.kind === "sink") return { file: step.file, line: step.line, method: step.method };
    }
  }
  return null;
}

function semanticRootKey(finding: NormalizedFinding): string | null {
  const family = findingFamily(finding);
  if (!family) return null;
  if (finding.analysis) {
    const sink = analysisSink(finding);
    if (sink) return `root|${family.family}|${sink.file}|${sink.line}|${sink.method}`;
  }
  return `loc|${family.family}|${finding.file}|${finding.line}`;
}

function pathsTouchLocation(analysisFinding: NormalizedFinding, file: string, line: number, slack: number): { exact: boolean; near: boolean; analysisFileSpanHit: boolean } {
  let exact = false;
  let near = false;
  let analysisFileSpanHit = false;
  for (const path of analysisPaths(analysisFinding)) {
    const linesInFile = path.filter((step) => step.file === file).map((step) => step.line);
    if (linesInFile.length === 0) continue;
    if (linesInFile.includes(line)) exact = true;
    if (linesInFile.some((stepLine) => Math.abs(stepLine - line) <= slack)) near = true;
    const min = Math.min(...linesInFile);
    const max = Math.max(...linesInFile);
    if (line >= min - slack && line <= max + slack) analysisFileSpanHit = true;
  }
  const endpoint = analysisFinding.analysis?.endpoint;
  if (endpoint) {
    const match = endpoint.match(/^(.*):(\d+):([A-Za-z_][A-Za-z0-9_]*)$/);
    if (match && match[1] === file) {
      const endpointLine = Number(match[2]);
      if (endpointLine === line) exact = true;
      if (Math.abs(endpointLine - line) <= slack) near = true;
    }
  }
  return { exact, near, analysisFileSpanHit };
}

function directiveNames(finding: NormalizedFinding): Set<string> {
  const texts: string[] = [finding.evidence ?? "", finding.title ?? "", finding.description ?? ""];
  for (const path of analysisPaths(finding)) {
    for (const step of path) texts.push(step.evidence ?? "");
  }
  const out = new Set<string>();
  for (const text of texts) {
    for (const match of text.matchAll(/\[([A-Za-z_][A-Za-z0-9_.]*)/g)) {
      out.add(match[1].toLowerCase());
    }
  }
  return out;
}

function endpointRef(finding: NormalizedFinding): { file: string; line: number; method: string } | null {
  const endpoint = finding.analysis?.endpoint;
  if (!endpoint) return null;
  const match = endpoint.match(/^(.*):(\d+):([A-Za-z_][A-Za-z0-9_]*)$/);
  if (!match) return null;
  return { file: match[1], line: Number(match[2]), method: match[3] };
}

/**
 * A scanner finding on an annotation line directly above a traced endpoint
 * (for example `[AllowAnonymous]` on line 15 for the endpoint method on line
 * 16) shares the root cause only when both cite the same concrete directive.
 */
function sharesEndpointDirective(analysisFinding: NormalizedFinding, scannerFinding: NormalizedFinding): boolean {
  const endpoint = endpointRef(analysisFinding);
  if (!endpoint) {
    // Accept either side carrying the endpoint when comparing two findings.
    const reverse = endpointRef(scannerFinding);
    if (!reverse) return false;
    const analysisDirectives = directiveNames(analysisFinding);
    const scannerDirectives = directiveNames(scannerFinding);
    // Same endpoint method line + shared directive is root-cause evidence.
    if (analysisFinding.file !== reverse.file && scannerFinding.file !== reverse.file) return false;
    if (analysisFinding.line > reverse.line || reverse.line - analysisFinding.line > 2) return false;
    for (const directive of analysisDirectives) if (scannerDirectives.has(directive)) return true;
    return false;
  }
  if (analysisFinding === scannerFinding) return false;
  // When both findings already carry an endpoint they must be the same endpoint.
  const otherEndpoint = endpointRef(scannerFinding);
  if (otherEndpoint) {
    if (otherEndpoint.file !== endpoint.file || otherEndpoint.line !== endpoint.line || otherEndpoint.method !== endpoint.method) return false;
  } else {
    if (scannerFinding.file !== endpoint.file) return false;
    if (scannerFinding.line > endpoint.line || endpoint.line - scannerFinding.line > 2) return false;
  }
  const analysisDirectives = directiveNames(analysisFinding);
  if (analysisDirectives.size === 0) return false;
  const scannerDirectives = directiveNames(scannerFinding);
  for (const directive of analysisDirectives) {
    if (scannerDirectives.has(directive)) return true;
  }
  return false;
}

/**
 * Decide whether two findings describe the same root cause. Returns a score
 * (>0 means merge); 0 means independent weaknesses. Shared CWE or proximity
 * alone never returns a score.
 */
function semanticMatchScore(left: NormalizedFinding, right: NormalizedFinding): number {
  if (!cweCompatible(left, right)) return 0;
  const leftFamily = findingFamily(left);
  const rightFamily = findingFamily(right);
  const leftRules = ruleIdsOf(left);
  const rightRules = ruleIdsOf(right);
  const sameRule = leftRules.some((rule) => rightRules.includes(rule));
  const sameFile = left.file === right.file;
  const lineDelta = Math.abs(left.line - right.line);
  const sharedToken = sharesEvidenceToken(left, right);

  const familyMatch = Boolean(leftFamily && rightFamily && leftFamily.family === rightFamily.family);
  if (!familyMatch && !sameRule) return 0;
  if (!familyMatch && sameRule && !sharedToken && !(sameFile && left.line === right.line)) return 0;

  // Two traced analysis findings: same weakness family and same sink or
  // endpoint root cause are one vulnerability (all paths/endpoints are
  // merged). Different sinks in different methods stay independent even when
  // the CWE matches.
  if (left.analysis && right.analysis) {
    const leftSink = analysisSink(left);
    const rightSink = analysisSink(right);
    const leftEndpoint = endpointRef(left);
    const rightEndpoint = endpointRef(right);
    if (familyMatch) {
      if (leftSink && rightSink) {
        if (leftSink.file === rightSink.file && leftSink.line === rightSink.line && leftSink.method === rightSink.method) return 100;
        // Same vulnerable method/sink line even if one side reports the method line.
        if (leftSink.file === rightSink.file && Math.abs(leftSink.line - rightSink.line) <= 1 && leftSink.method === rightSink.method) return 90;
      }
      if (leftEndpoint && rightEndpoint) {
        if (leftEndpoint.file === rightEndpoint.file && leftEndpoint.line === rightEndpoint.line && leftEndpoint.method === rightEndpoint.method) return 95;
      }
    }
    if (sameRule && sameFile && left.line === right.line) return 80;
    if (sharesEndpointDirective(left, right) && (leftEndpoint?.file === rightEndpoint?.file || sameFile)) return 85;
    return 0;
  }

  // One traced dataflow finding and one scanner finding at its path.
  if (Boolean(left.analysis) !== Boolean(right.analysis)) {
    const analysisFinding = left.analysis ? left : right;
    const scannerFinding = left.analysis ? right : left;
    const analysisFamily = findingFamily(analysisFinding);
    const scannerFamily = findingFamily(scannerFinding);
    if (!analysisFamily || !scannerFamily || analysisFamily.family !== scannerFamily.family) return 0;
    const hit = pathsTouchLocation(analysisFinding, scannerFinding.file, scannerFinding.line, 3);
    if (hit.exact) return 100;
    if (hit.near && sharesEndpointDirective(analysisFinding, scannerFinding)) return 90;
    if (hit.near && sharedToken) return 75;
    if (hit.analysisFileSpanHit && sharedToken) return 60;
    return 0;
  }

  // Scanner/scanner: same exact location + same family is the same operation
  // (multiple rules may describe it). Same rule at same location is always a
  // duplicate. Different lines need concrete shared evidence, never proximity
  // or CWE alone.
  if (sameFile && left.line === right.line) {
    if (familyMatch && (leftFamily?.evidenceBacked || rightFamily?.evidenceBacked)) return 100;
    if (sameRule && (sharedToken || leftRules.length > 0)) return 90;
    return 0;
  }
  if (sameFile && lineDelta <= 3) {
    if (sameRule && sharedToken) return 70;
    if (familyMatch && sharedToken && (leftFamily?.evidenceBacked || rightFamily?.evidenceBacked)) return 65;
    return 0;
  }
  return 0;
}

function provenanceTool(finding: NormalizedFinding): string {
  return finding.provenance?.[0]?.tool ?? finding.source;
}

function findingLocationEntries(finding: NormalizedFinding): NonNullable<NormalizedFinding["relatedLocations"]> {
  return [
    {
      file: finding.file,
      line: finding.line,
      ...(finding.endLine && finding.endLine !== finding.line ? { endLine: finding.endLine } : {}),
      source: provenanceTool(finding),
      toolRuleId: primaryRuleId(finding),
      role: finding.analysis ? "dataflow" : "scanner",
    },
    ...(finding.relatedLocations ?? []),
  ];
}

function mergeLocations(target: NormalizedFinding, incoming: NormalizedFinding): void {
  const all = [...findingLocationEntries(target), ...findingLocationEntries(incoming)];
  const seen = new Set<string>();
  const out: NonNullable<NormalizedFinding["relatedLocations"]> = [];
  for (const entry of all) {
    const key = `${entry.file}|${entry.line}|${entry.endLine ?? ""}|${entry.toolRuleId ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ ...entry });
  }
  out.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || String(a.toolRuleId ?? "").localeCompare(String(b.toolRuleId ?? "")));
  target.relatedLocations = out;
}

function mergeProvenance(target: NormalizedFinding, incoming: NormalizedFinding): void {
  const targetProvenance = target.provenance ?? (target.provenance = []);
  const seen = new Set(targetProvenance.map((entry) => `${entry.tool}\u0000${entry.toolVersion ?? ""}\u0000${entry.toolRuleId ?? ""}`));
  for (const entry of incoming.provenance ?? []) {
    const key = `${entry.tool}\u0000${entry.toolVersion ?? ""}\u0000${entry.toolRuleId ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    targetProvenance.push(entry);
  }
}

function mergeAnalysis(target: NormalizedFinding, incoming: NormalizedFinding): void {
  if (!incoming.analysis) return;
  if (!target.analysis) {
    target.analysis = {
      ...incoming.analysis,
      path: clonePath(incoming.analysis.path),
      paths: analysisPaths(incoming).map(clonePath),
      guards: (incoming.analysis.guards ?? []).map((guard) => ({ ...guard })),
      sanitizers: (incoming.analysis.sanitizers ?? []).map((sanitizer) => ({ ...sanitizer })),
      limitations: [...(incoming.analysis.limitations ?? [])],
    };
    return;
  }
  const targetAnalysis = target.analysis;
  const incomingPaths = analysisPaths(incoming);
  const mergedPaths: AnalysisPath[] = [];
  const seenPaths = new Set<string>();
  for (const path of [...analysisPaths(target), ...incomingPaths]) {
    const key = pathKey(path);
    if (seenPaths.has(key)) continue;
    seenPaths.add(key);
    mergedPaths.push(clonePath(path));
  }
  // Keep the richer path as the primary `path` field while preserving all.
  if (incomingAnalysisPathLonger(targetAnalysis.path, incomingPaths)) {
    const best = [...incomingPaths].sort((a, b) => b.length - a.length)[0];
    if (best) targetAnalysis.path = clonePath(best);
  } else {
    targetAnalysis.path = clonePath(targetAnalysis.path);
  }
  targetAnalysis.paths = mergedPaths;
  const endpoints = sortedUnique(
    targetAnalysis.endpoints ?? [],
    targetAnalysis.endpoint ? [targetAnalysis.endpoint] : [],
    incoming.analysis.endpoints ?? [],
    incoming.analysis.endpoint ? [incoming.analysis.endpoint] : [],
  );
  targetAnalysis.endpoints = endpoints;
  if (!targetAnalysis.endpoint && incoming.analysis.endpoint) targetAnalysis.endpoint = incoming.analysis.endpoint;
  const dedupeSteps = <T extends { kind: string; file: string; line: number; method?: string; evidence?: string }>(left: T[], right: T[]): T[] => {
    const seen = new Set<string>();
    const out: T[] = [];
    for (const step of [...left, ...right]) {
      const key = `${step.kind}|${step.file}|${step.line}|${step.method ?? ""}|${String(step.evidence ?? "").slice(0, 80)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ ...step });
    }
    return out;
  };
  targetAnalysis.guards = dedupeSteps(targetAnalysis.guards ?? [], incoming.analysis.guards ?? []);
  targetAnalysis.sanitizers = dedupeSteps(targetAnalysis.sanitizers ?? [], incoming.analysis.sanitizers ?? []);
  targetAnalysis.limitations = sortedUnique(targetAnalysis.limitations ?? [], incoming.analysis.limitations ?? []);
  const targetRank = ANALYSIS_STATUS_RANK[targetAnalysis.status] ?? 0;
  const incomingRank = ANALYSIS_STATUS_RANK[incoming.analysis.status] ?? 0;
  if (incomingRank > targetRank) targetAnalysis.status = incoming.analysis.status;
  if (incoming.analysis.partial === false) targetAnalysis.partial = false;
  else if (targetAnalysis.partial == null && incoming.analysis.partial != null) targetAnalysis.partial = incoming.analysis.partial;
}

function incomingAnalysisPathLonger(current: AnalysisPath, incomingPaths: AnalysisPath[]): boolean {
  const longestIncoming = incomingPaths.reduce((max, path) => Math.max(max, path.length), 0);
  return longestIncoming > (current?.length ?? 0);
}

function mergeInto(target: NormalizedFinding, incoming: NormalizedFinding, key: string): void {
  mergeLocations(target, incoming);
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
  // Keep the richer structured analysis (source-to-sink path, guards, status)
  // when a native rule and a dataflow finding correlate on the same weakness.
  mergeAnalysis(target, incoming);
  if (incoming.aiAssessment && !target.aiAssessment) target.aiAssessment = incoming.aiAssessment;
  if (incoming.dependencyContext && !target.dependencyContext) target.dependencyContext = incoming.dependencyContext;
  if (!target.remediation && incoming.remediation) target.remediation = incoming.remediation;
  target.cwe = sortedUnique(target.cwe, incoming.cwe);
  target.cve = sortedUnique(target.cve, incoming.cve);
  target.owasp = sortedUnique(target.owasp, incoming.owasp);
  target.capec = sortedUnique(target.capec, incoming.capec);
  target.attack = sortedUnique(target.attack, incoming.attack);
  target.ghsa = sortedUnique(target.ghsa, incoming.ghsa);
  target.affectedRanges = sortedUnique(target.affectedRanges, incoming.affectedRanges);
  target.references = sortedUnique(target.references, incoming.references).slice(0, 10);
  if (key) target.correlationKey = key;
  else if (!target.correlationKey) target.correlationKey = weaknessKey(target);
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
  let duplicateCount = 0;
  for (const finding of input) {
    const existing = byFingerprint.get(finding.fingerprint);
    if (existing) {
      mergeInto(existing, finding, weaknessKey(existing));
      duplicateCount += 1;
    } else {
      byFingerprint.set(finding.fingerprint, {
        ...finding,
        provenance: [...(finding.provenance ?? [])],
        relatedLocations: finding.relatedLocations ? finding.relatedLocations.map((entry) => ({ ...entry })) : undefined,
      });
    }
  }

  const byRoot = new Map<string, NormalizedFinding>();
  const correlated: NormalizedFinding[] = [];
  const byDependency = new Map<string, NormalizedFinding>();
  const depsByPackage = new Map<string, NormalizedFinding[]>();

  for (const finding of byFingerprint.values()) {
    const depKey = dependencyCorrelationKey(finding);
    if (depKey) {
      const pkgTuple = dependencyPackageTuple(finding)!;
      const incomingAdvisories = dependencyAdvisoryIds(finding);
      let existing = byDependency.get(depKey);
      if (!existing && incomingAdvisories.length > 0) {
        const candidates = depsByPackage.get(pkgTuple) ?? [];
        existing = candidates.find((candidate) => {
          const existingAdvisories = dependencyAdvisoryIds(candidate);
          return existingAdvisories.some((id) => incomingAdvisories.includes(id));
        });
      }
      if (existing) {
        const mergedKey = dependencyCorrelationKey({
          ...existing,
          cve: sortedUnique(existing.cve, finding.cve),
          ghsa: sortedUnique(existing.ghsa, finding.ghsa),
        }) ?? depKey;
        mergeInto(existing, finding, mergedKey);
        byDependency.set(depKey, existing);
        byDependency.set(mergedKey, existing);
        byRoot.set(mergedKey, existing);
        duplicateCount += 1;
      } else {
        finding.correlationKey = depKey;
        byDependency.set(depKey, finding);
        byRoot.set(depKey, finding);
        const list = depsByPackage.get(pkgTuple) ?? [];
        list.push(finding);
        depsByPackage.set(pkgTuple, list);
        correlated.push(finding);
      }
      continue;
    }

    const rootKey = semanticRootKey(finding);
    let existing: NormalizedFinding | undefined = rootKey ? byRoot.get(rootKey) : undefined;
    let mergeKey = existing?.correlationKey ?? rootKey ?? undefined;
    let bestScore = existing ? 100 : 0;

    if (!existing) {
      for (const candidate of correlated) {
        if (dependencyCorrelationKey(candidate)) continue;
        const score = semanticMatchScore(candidate, finding);
        if (score > bestScore) {
          bestScore = score;
          existing = candidate;
          mergeKey = candidate.correlationKey ?? weaknessKey(candidate);
        }
      }
    }

    if (existing) {
      mergeInto(existing, finding, mergeKey ?? weaknessKey(existing));
      duplicateCount += 1;
    } else {
      finding.correlationKey = rootKey
        ? (finding.analysis ? rootKey : weaknessKey(finding))
        : weaknessKey(finding);
      // Keep the legacy location/CWE key as the primary correlation key when a
      // later scanner finding joins a single-location finding so existing
      // control-plane consumers keep a stable key format.
      if (!finding.analysis && finding.correlationKey && !finding.correlationKey.startsWith("loc|") && !finding.correlationKey.startsWith("dep|")) {
        finding.correlationKey = weaknessKey(finding);
      }
      if (rootKey) byRoot.set(rootKey, finding);
      correlated.push(finding);
    }
  }

  const groups = new Map<string, CorrelationGroup>();
  for (const finding of correlated) {
    const key = `${finding.file}:${finding.line}`;
    const group = groups.get(key) ?? { file: finding.file, line: finding.line, cwe: [], findingIds: [], tools: [], locations: [] };
    group.findingIds.push(finding.id);
    group.cwe = [...new Set([...group.cwe, ...finding.cwe])].sort();
    group.tools = [...new Set([...group.tools, ...finding.provenance.map((entry) => entry.tool)])];
    const locationSeen = new Set(group.locations.map((entry) => `${entry.file}|${entry.line}|${entry.toolRuleId ?? ""}`));
    for (const entry of findingLocationEntries(finding)) {
      const locationKey = `${entry.file}|${entry.line}|${entry.toolRuleId ?? ""}`;
      if (locationSeen.has(locationKey)) continue;
      locationSeen.add(locationKey);
      group.locations.push({ file: entry.file, line: entry.line, endLine: entry.endLine, toolRuleId: entry.toolRuleId, source: entry.source });
    }
    group.locations.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || String(a.toolRuleId ?? "").localeCompare(String(b.toolRuleId ?? "")));
    groups.set(key, group);
  }

  const findings = [...correlated].sort((a, b) => {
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
