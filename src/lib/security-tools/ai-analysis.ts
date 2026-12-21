/* eslint-disable @typescript-eslint/no-explicit-any -- scanner/AI JSON is untrusted and validated at runtime */
// src/lib/security-tools/ai-analysis.ts
/**
 * Hybrid AI security investigator (Gemini) on top of the local scanner layer.
 *
 * Stages:
 *   A/B  architecture + security map        (repository map + graph metadata, no raw code)
 *   C/F  module batches                     (redacted code, cross-file gap discovery)
 *   R    reconciliation                     (cross-module relationships, guards, hypotheses)
 *   D/E  scanner-finding investigation      (local findings + dataflow paths + related code)
 *
 * Hard rules enforced here:
 * - explicit authorization is required before any source text is sent;
 * - every transmitted file passes the context index exclusions + redaction;
 * - one transport call per stage (plus at most one bounded context retrieval follow-up);
 * - every AI finding must point at a real file and line, or it is dropped;
 * - a failed stage never removes locally produced scanner findings.
 */

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync, renameSync, appendFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { homedir } from "node:os";
import { DEFAULT_GEMINI_MODEL } from "../reviewer-core/gemini-model.ts";
import { sendProviderRequest } from "../reviewer-core/provider-transport.ts";
import { buildFinding, toRelativePath } from "./normalize.ts";
import type { NormalizedFinding } from "./types.ts";
import type { StageRecord } from "./local-journal.ts";
import { acquireRunLock, releaseRunLock } from "./run-lock.ts";
import { acquireFileLock, releaseFileLock } from "./local-journal.ts";
import { acquireRpmSlot, configureRpm } from "./gemini-rpm-limiter.ts";
import {
  buildRepositoryContextIndex,
  estimateContextTokens,
  planContextBatches,
  planContextCoverage,
  type ContextBatch,
  type ContextFileEntry,
  type ContextPlanCoverage,
  type RepositoryContextIndex,
} from "./ai-context.ts";
import { buildDotnetSecurityContext, relatedContextSnippets, type DotnetSecurityContext } from "./dotnet-context.ts";
import type { SemanticGraph } from "./semantic-graph.ts";
import type { DataflowResult } from "./taint-analysis.ts";
import type { NuGetDependencyGraph } from "./nuget.ts";

export type AiStage = "architecture" | "module" | "investigation" | "reconciliation";

export interface AiTransportRequest {
  system: string;
  user: string;
  stage: AiStage;
  /** Stable stage id (e.g. "ai:ai-module-3") for server-side execution. */
  stageId?: string;
  /** Optional override for provider max output tokens (bounded by caller budget). */
  maxOutputTokens?: number;
}

/** Provider-reported usage for one stage; never estimated. */
export interface AiStageUsage {
  reported: boolean;
  promptTokens: number | null;
  outputTokens: number | null;
  thoughtsTokens: number | null;
  totalTokens: number | null;
}

/**
 * One request in, one answer out. Implementations MUST NOT retry.
 * A transport may return plain text (local execution) or text plus the
 * provider/model/usage that actually ran the stage (server-side execution).
 */
export type AiTransportResult = string | {
  text: string;
  provider?: string | null;
  model?: string | null;
  usage?: AiStageUsage | null;
  requestId?: string | null;
};

export type AiTransport = (request: AiTransportRequest) => Promise<AiTransportResult>;

/** Version of the stage instructions; recorded so a resume can be audited. */
export const AI_PROMPT_VERSION = "codrevia-ai-stage-v4";

export interface AiStageResult {
  id: string;
  stage: AiStage;
  status: "completed" | "failed" | "skipped" | "pending" | "running" | "unknown";
  findings: number;
  error: string | null;
  files: string[];
}

export interface AiArchitecture {
  summary: string;
  trustBoundaries: string[];
  sensitiveOperations: string[];
}

export interface AiHypothesis {
  id: string;
  category: string;
  endpoint: string | null;
  source: string | null;
  sink: string | null;
  files: string[];
  requiredContext: string[];
  supportingEvidence: string[];
  missingEvidence: string[];
  status: string;
  stageId: string;
}

export interface AiInvestigation {
  target: string;
  file: string | null;
  line: number | null;
  status: string;
  supportingEvidence: string[];
  contradictingEvidence: string[];
  explanation: string;
  stageId: string;
}

export interface AiContextRetrieval {
  stageId: string;
  file: string;
  line: number;
  reason: string;
  lines: string[];
}

export interface AiAssessment {
  fingerprint: string;
  file: string;
  line: number;
  assessment: string;
  status?: string;
  reason?: string;
  supportingEvidence?: string[];
  contradictingEvidence?: string[];
}

export interface AiFindingContext {
  /** Files whose content/ranges entered this request's prompt. */
  suppliedFiles: Set<string>;
  /** Exact line ranges supplied for each file. */
  selectedRanges: Map<string, Array<{ start: number; end: number }>>;
}

export interface AiFileDisposition {
  file: string;
  status: "analyzed" | "included-in-completed-batch" | "pending" | "deferred" | "failed" | "excluded" | "unsupported";
  reason: string;
  bucket: "eligible" | "excluded" | "unsupported";
  batchId: string | null;
  includedInCompletedBatch: boolean;
}

export interface AiContextBatchRecord {
  batchId: string;
  contentKey: string;
  files: string[];
  ranges: Record<string, Array<{ start: number; end: number }>>;
  reasons: Record<string, string>;
  estimatedTokens: number;
  budgetTokens: number;
  truncated: boolean;
  status: "completed" | "failed" | "pending" | "running" | "unknown";
  attempts: number;
  provider: string | null;
  model: string | null;
  usage: AiStageUsage | null;
  error: string | null;
  contextHash: string | null;
}

function resolveJournalRoot(options: AiAnalysisOptions): string {
  return options.journalRoot ?? process.env.CODREVIA_JOURNAL_DIR ?? join(homedir(), ".codrevia", "runs");
}

export interface AiAnalysisOptions {
  targetDir: string;
  /** Must be true; the caller proves the operator authorized transmission. */
  consent: boolean;
  localFindings?: NormalizedFinding[];
  model?: string;
  transport?: AiTransport;
  /** Module batches processed per continuation cycle (default 64). */
  maxBatches?: number;
  /** Maximum numbered cycles in one run (default 16). Finite by design. */
  maxCycles?: number;
  /** Hard cap on AI transport requests for this run (default 1024). */
  maxRequests?: number;
  /** Wall-clock budget in milliseconds (default 30 minutes). */
  maxDurationMs?: number;
  /** Token budget in provider-reported tokens (default 2,000,000 when reported). */
  maxTokens?: number;
  /** Run ID for budget ledger persistence. */
  runId?: string;
  /** Journal root directory for budget ledger persistence. */
  journalRoot?: string;
  /** Cumulative input token budget for the entire run (default 12,000). */
  maxInputTokens?: number;
  /** Cumulative output token budget for the entire run (default 3,000). */
  maxOutputTokens?: number;
  /** Maximum requests per minute for Gemini API calls (0 = unlimited). */
  maxRpm?: number;
  /** Function to count input tokens before generation. */
  countInputTokens?: (system: string, user: string) => Promise<number>;
  /** Treat remaining eligible files as explicitly deferred by the user. */
  explicitDeferRemaining?: boolean;
  maxFilesPerBatch?: number;
  maxCharsPerBatch?: number;
  maxTotalFiles?: number;
  /** Model context window budget used for deterministic token budgeting. */
  maxContextTokens?: number;
  reservedOutputTokens?: number;
  promptOverheadTokens?: number;
  chunkOverlapLines?: number;
  onProgress?: (message: string) => void;
  /** Stage ids already completed and safe to reuse (resume). */
  resumeStageIds?: Iterable<string>;
  /**
   * The architecture context saved by a previous run. Required to rebuild the
   * module prompts on resume without repeating the architecture request.
   */
  resumedArchitecture?: AiArchitecture | null;
  /** Persist a stage record at each status transition. */
  persistStage?: (stage: StageRecord) => void;
  onStagePersist?: (stage: StageRecord) => void;
  stageRecorder?: (stage: StageRecord) => void;
  /** Compatibility inputs recorded into each stage record. */
  commitSha?: string | null;
  profile?: string | null;
  configHash?: string | null;
  /** Optional source-derived deep analysis artifacts provided to the investigator. */
  semanticGraph?: SemanticGraph | null;
  dataflow?: DataflowResult | null;
  dependencyGraph?: NuGetDependencyGraph | null;
  /** Use semantic/dataflow evidence to group connected files into AI module batches; default true. */
  useGraphForBatching?: boolean;
}

export interface AiCoverage {
  eligibleFiles: number;
  excludedFiles: number;
  plannedBatches: number;
  selectedFiles: number;
  analyzedFiles: string[];
  failedFiles: string[];
  /** Eligible files not yet processed because a continuation budget stopped the run. */
  pendingFiles: Array<{ file: string; reason: string }>;
  deferredFiles: Array<{ file: string; reason: string }>;
  coveragePercent: number;
  limits: ContextPlanCoverage["limits"];
  indexTruncated: boolean;
  /** Explicit disposition for every discovered path (eligible, excluded and unsupported). */
  dispositions: AiFileDisposition[];
  excludedFileReasons: Array<{ file: string; reason: string; bucket: "excluded" | "unsupported" }>;
  totals: {
    eligible: number;
    analyzed: number;
    includedInCompletedBatch: number;
    pending: number;
    deferred: number;
    failed: number;
    excluded: number;
    unsupported: number;
    unaccounted: number;
  };
  unaccountedFiles: number;
  truncatedFiles: string[];
  contextBudget: ContextPlanCoverage["budget"];
  deferredPlanFiles: Array<{ file: string; reason: string }>;
}

export interface AiAnalysisResult {
  status: "completed" | "partial" | "failed" | "skipped";
  model: string;
  architecture: AiArchitecture | null;
  findings: NormalizedFinding[];
  assessments: AiAssessment[];
  stages: AiStageResult[];
  transmitted: Array<{ file: string; bytes: number }>;
  droppedFindings: Array<{ file: string; line: number; reason: string }>;
  hypotheses: AiHypothesis[];
  contextRetrievals: AiContextRetrieval[];
  investigations: AiInvestigation[];
  error: string | null;
  coverage: AiCoverage;
  /** Complete per-batch context accounting (files, ranges, reasons, tokens, outcome). */
  context: {
    budget: ContextPlanCoverage["budget"];
    batches: AiContextBatchRecord[];
    excluded: Array<{ file: string; reason: string; bucket: "excluded" | "unsupported" }>;
    deferred: Array<{ file: string; reason: string }>;
    truncatedFiles: string[];
    unresolvedRelationships: Array<{ file: string; target: string; relation: string; reason: string }>;
  };
  budget: {
    maxBatchesPerCycle: number;
    maxCycles: number;
    cyclesRun: number;
    maxRequests: number;
    requestsUsed: number;
    maxDurationMs: number;
    elapsedMs: number;
    maxTokens: number;
    tokensUsed: number;
    tokensReported: boolean;
    exhaustedBy: string | null;
    maxInputTokens: number;
    maxOutputTokens: number;
    inputTokensUsed: number;
    outputTokensUsed: number;
    inputBudgetExhausted: boolean;
    outputBudgetExhausted: boolean;
  };
  dotnetContext: DotnetSecurityContext | null;
}

const SYSTEM_PROMPT = `You are Codrevia's application security investigator.
You receive source code that the operator explicitly authorized for analysis, plus source-derived relationship/guard metadata and the context manifest for this request.
Report only vulnerabilities supported by evidence contained in the supplied context. Never invent files, line numbers, source code, guards or method calls.
Every finding MUST cite a file path exactly as given and a line that exists. Every evidence string MUST appear on its cited line.
A method or attribute name alone is not proof of authorization or sanitization; require concrete evidence on the execution path.
If the supplied context contains only disconnected files or incomplete snippets, say so in missingContext and uncertainties. Do NOT claim a complete source-to-sink path.
Clearly mark each trace step: confirmed=true only when the step file/line/evidence appears in the supplied context.
Never output secrets you see.
Use honest verification statuses: confirmed, strong-evidence, potential, needs-manual-verification, not-exploitable, unresolved.
Return ONE JSON object and nothing else, with this shape:
{"findings":[{"file":"path/as/given","line":123,"title":"short title","description":"why it is exploitable","severity":"critical|high|medium|low","confidence":"high|medium|low","cwe":["CWE-89"],"remediation":"concrete fix","evidence":"the exact source line","status":"confirmed|strong-evidence|potential|needs-manual-verification|not-exploitable|unresolved","sourceEvidence":[{"file":"path","line":10,"evidence":"source line"}],"sinkEvidence":[{"file":"path","line":20,"evidence":"sink line"}],"crossFileTrace":[{"step":1,"file":"path","line":10,"evidence":"exact line","relationship":"endpoint-to-service|calls|binds-dto|returns-dto|uses-type|dataflow","method":"method name","confirmed":true}],"affectedFiles":[{"file":"path","line":10}],"transformations":["expression transformation"],"guards":["guard with file/line evidence or none"],"sanitizers":["sanitizer with file/line evidence or none"],"supportingEvidence":["..."],"contradictingEvidence":["..."],"exploitabilityConditions":["..."],"uncertainties":["..."],"missingContext":["..."]}],
"hypotheses":[{"category":"SQL Injection","endpoint":"...","source":"...","sink":"...","files":["src/..."],"requiredContext":["..."],"supportingEvidence":["..."],"missingEvidence":["..."]}],
"assessments":[{"file":"...","line":1,"status":"confirmed|strong-evidence|potential|needs-manual-verification|not-exploitable|unresolved","reason":"...","supportingEvidence":["..."],"contradictingEvidence":["..."]}],
"investigations":[{"target":"...","file":"...","line":1,"status":"...","supportingEvidence":["..."],"contradictingEvidence":["..."],"explanation":"..."}],
"contextRequests":[{"file":"path/to/source.cs","line":10,"reason":"need the authorization guard implementation"}],
"summary":"two sentences","notes":["optional"]}`;

const ALLOWED_AI_STATUS = ["confirmed", "strong-evidence", "potential", "needs-manual-verification", "not-exploitable", "unresolved"];

function fenceStripped(text: string): string {
  const trimmed = text.trim();
  const fenced = trimmed.match(/^```(?:json)?\s*([\s\S]*?)```$/);
  return fenced ? fenced[1].trim() : trimmed;
}

function parseJsonObject(text: string): any | null {
  try {
    return JSON.parse(fenceStripped(text));
  } catch {
    const start = text.indexOf("{");
    const end = text.lastIndexOf("}");
    if (start >= 0 && end > start) {
      try {
        return JSON.parse(text.slice(start, end + 1));
      } catch {
        return null;
      }
    }
    return null;
  }
}

function lineAt(targetDir: string, relPath: string, line: number): string | null {
  try {
    const lines = readFileSync(resolve(targetDir, relPath), "utf8").split(/\r?\n/);
    if (line < 1 || line > lines.length) return null;
    return lines[line - 1] ?? "";
  } catch {
    return null;
  }
}

function normalizeAiStatus(raw: unknown): string {
  const value = String(raw ?? "").trim().toLowerCase().replace(/[_ ]+/g, "-");
  if (ALLOWED_AI_STATUS.includes(value)) return value;
  if (value === "uncertain") return "needs-manual-verification";
  if (value === "false-positive") return "not-exploitable";
  if (value === "high-confidence") return "strong-evidence";
  return "needs-manual-verification";
}

function toStringList(value: unknown, limit = 8): string[] {
  return Array.isArray(value) ? value.map((item) => String(item).slice(0, 400)).filter(Boolean).slice(0, limit) : [];
}

const KNOWN_CWE = new Set([
  "CWE-20", "CWE-22", "CWE-23", "CWE-36", "CWE-77", "CWE-78", "CWE-79", "CWE-80", "CWE-83",
  "CWE-89", "CWE-90", "CWE-94", "CWE-95", "CWE-96", "CWE-97", "CWE-98", "CWE-100", "CWE-113",
  "CWE-114", "CWE-115", "CWE-116", "CWE-117", "CWE-134", "CWE-190", "CWE-191", "CWE-193", "CWE-194",
  "CWE-195", "CWE-200", "CWE-201", "CWE-203", "CWE-204", "CWE-209", "CWE-210", "CWE-213", "CWE-214",
  "CWE-215", "CWE-219", "CWE-220", "CWE-235", "CWE-248", "CWE-252", "CWE-256", "CWE-257", "CWE-259",
  "CWE-269", "CWE-270", "CWE-271", "CWE-272", "CWE-273", "CWE-274", "CWE-275", "CWE-276", "CWE-277",
  "CWE-278", "CWE-279", "CWE-280", "CWE-281", "CWE-282", "CWE-283", "CWE-284", "CWE-285", "CWE-286",
  "CWE-287", "CWE-288", "CWE-289", "CWE-290", "CWE-291", "CWE-292", "CWE-293", "CWE-294", "CWE-295",
  "CWE-296", "CWE-297", "CWE-306", "CWE-307", "CWE-311", "CWE-312", "CWE-319", "CWE-326", "CWE-327",
  "CWE-328", "CWE-330", "CWE-338", "CWE-347", "CWE-352", "CWE-384", "CWE-400", "CWE-434", "CWE-444",
  "CWE-451", "CWE-470", "CWE-476", "CWE-494", "CWE-502", "CWE-522", "CWE-532", "CWE-601", "CWE-602",
  "CWE-611", "CWE-639", "CWE-643", "CWE-693", "CWE-706", "CWE-732", "CWE-770", "CWE-776", "CWE-787",
  "CWE-798", "CWE-840", "CWE-862", "CWE-863", "CWE-917", "CWE-918", "CWE-1321", "CWE-1333",
]);

const CWE_HINTS: Array<{ pattern: RegExp; cwes: string[] }> = [
  { pattern: /\bsql\b|sql injection|sqli|query concatenat/i, cwes: ["CWE-89"] },
  { pattern: /command injection|os command|shell command/i, cwes: ["CWE-77", "CWE-78", "CWE-88"] },
  { pattern: /code injection|dynamic code|eval\(/i, cwes: ["CWE-94", "CWE-95", "CWE-96"] },
  { pattern: /ssrf|server.side request/i, cwes: ["CWE-918"] },
  { pattern: /path traversal|directory traversal|local file inclusion|\blfi\b/i, cwes: ["CWE-22", "CWE-23", "CWE-36"] },
  { pattern: /cross.site scripting|\bxss\b/i, cwes: ["CWE-79", "CWE-80", "CWE-83"] },
  { pattern: /deserializ/i, cwes: ["CWE-502"] },
  { pattern: /open redirect/i, cwes: ["CWE-601"] },
  { pattern: /idor|insecure direct object|tenant isolation|object level authorization/i, cwes: ["CWE-639", "CWE-862", "CWE-285"] },
  { pattern: /broken (?:function|access)|missing authoriz|authorization bypass|privilege escalation/i, cwes: ["CWE-862", "CWE-285", "CWE-863", "CWE-639"] },
  { pattern: /csrf|cross.site request forgery/i, cwes: ["CWE-352"] },
  { pattern: /tls|certificate|ssl verification/i, cwes: ["CWE-295", "CWE-297", "CWE-326", "CWE-327", "CWE-328"] },
  { pattern: /weak (?:crypto|cryptograph|hash|random)|hardcoded (?:key|secret|password)/i, cwes: ["CWE-259", "CWE-327", "CWE-328", "CWE-330", "CWE-798"] },
  { pattern: /hardcoded|secret|credential/i, cwes: ["CWE-259", "CWE-798", "CWE-522", "CWE-532"] },
  { pattern: /xxe|xml external entity/i, cwes: ["CWE-611"] },
];

function validateCweList(rawCwe: unknown, text: string): { cwe: string[]; reason: string | null } {
  if (rawCwe !== undefined && rawCwe !== null && !Array.isArray(rawCwe)) {
    return { cwe: [], reason: "malformed cwe list" };
  }
  const cwe: string[] = Array.isArray(rawCwe) ? rawCwe.map(String) : [];
  for (const value of cwe) {
    if (!/^CWE-\d+$/.test(value)) return { cwe: [], reason: `malformed CWE assignment: ${value}` };
    if (!KNOWN_CWE.has(value)) return { cwe: [], reason: `unsupported CWE assignment: ${value}` };
  }
  if (cwe.length > 0) {
    const matchedHints = CWE_HINTS.filter((hint) => hint.pattern.test(text));
    if (matchedHints.length > 0) {
      const allowed = new Set(matchedHints.flatMap((hint) => hint.cwes));
      if (!cwe.some((value) => allowed.has(value))) {
        return { cwe: [], reason: `unsupported CWE assignment ${cwe.join(",")} for the reported weakness` };
      }
    }
  }
  return { cwe, reason: null };
}

function rangeContains(ranges: Array<{ start: number; end: number }> | undefined, line: number): boolean {
  return (ranges ?? []).some((range) => line >= range.start && line <= range.end);
}

function evidenceMatchesLine(actual: string, evidence: string): boolean {
  const needle = evidence.trim().toLowerCase().slice(0, 120);
  if (!needle) return false;
  return actual.toLowerCase().includes(needle);
}

/**
 * Validate one AI finding against the real checkout and the supplied context.
 * A finding survives only when the file is inside the scan root, the cited line
 * exists, evidence matches the cited line, CWE assignments are supported, and
 * every cited trace/affected/guard reference is a real file and line. Cross-file
 * steps that were not supplied in the context are marked unverified instead of
 * being accepted as a confirmed source-to-sink path.
 */
export function validateAiFinding(
  raw: any,
  targetDir: string,
  model: string,
  context?: AiFindingContext,
): { finding: NormalizedFinding | null; reason: string | null } {
  const file = typeof raw?.file === "string" ? raw.file : "";
  const line = Number(raw?.line);
  if (!file) return { finding: null, reason: "missing file" };
  const relPath = toRelativePath(targetDir, file);
  if (!relPath) return { finding: null, reason: "path outside the repository" };
  if (!Number.isFinite(line) || line < 1) return { finding: null, reason: "missing line number" };
  const actual = lineAt(targetDir, relPath, line);
  if (actual === null) return { finding: null, reason: "line does not exist" };
  if (context) {
    const inSuppliedFile = context.suppliedFiles.has(relPath);
    const inSuppliedRange = rangeContains(context.selectedRanges.get(relPath), line);
    if (!inSuppliedFile || !inSuppliedRange) {
      return { finding: null, reason: "file/line was not part of the supplied investigation context" };
    }
  }

  const traceText = Array.isArray(raw?.crossFileTrace) ? JSON.stringify(raw.crossFileTrace) : "";
  const cweCheck = validateCweList(raw?.cwe, `${String(raw?.title ?? "")} ${String(raw?.description ?? "")} ${traceText}`.toLowerCase());
  if (cweCheck.reason) return { finding: null, reason: cweCheck.reason };

  const anchors: Array<{ file: string; line: number; actual: string; evidence: string; supplied: boolean }> = [];
  const addAnchor = (anchorFile: unknown, anchorLine: unknown, evidence: unknown): { ok: boolean; reason?: string } => {
    const rel = toRelativePath(targetDir, String(anchorFile ?? ""));
    if (!rel) return { ok: false, reason: "fabricated evidence file reference" };
    const n = Number(anchorLine);
    if (!Number.isFinite(n) || n < 1) return { ok: false, reason: "invalid evidence line number" };
    const text = lineAt(targetDir, rel, n);
    if (text === null) return { ok: false, reason: `fabricated evidence reference ${rel}:${n}` };
    const supplied = !context || (context.suppliedFiles.has(rel) && rangeContains(context.selectedRanges.get(rel), n));
    anchors.push({ file: rel, line: n, actual: text, evidence: String(evidence ?? ""), supplied });
    return { ok: true };
  };
  const cited = typeof raw?.evidence === "string" ? raw.evidence.trim() : "";
  if (cited) anchors.push({ file: relPath, line, actual, evidence: cited, supplied: true });
  for (const key of ["sourceEvidence", "sinkEvidence"] as const) {
    const entries = Array.isArray(raw?.[key]) ? raw[key] : [];
    for (const entry of entries.slice(0, 8)) {
      if (!entry || typeof entry !== "object") return { finding: null, reason: `malformed ${key} entry` };
      const checked = addAnchor(entry.file, entry.line, entry.evidence);
      if (!checked.ok) return { finding: null, reason: checked.reason ?? `invalid ${key} reference` };
    }
  }

  interface TraceStep {
    file: string;
    line: number;
    method: string;
    evidence: string;
    relationship: string | null;
    supplied: boolean;
    confirmed: boolean;
  }
  const traceSteps: TraceStep[] = [];
  const rawTrace = Array.isArray(raw?.crossFileTrace) ? raw.crossFileTrace : [];
  for (const step of rawTrace.slice(0, 16)) {
    if (!step || typeof step !== "object") return { finding: null, reason: "malformed crossFileTrace step" };
    const stepFile = toRelativePath(targetDir, String(step.file ?? ""));
    if (!stepFile) return { finding: null, reason: "fabricated cross-file trace reference" };
    const stepLine = Number(step.line);
    if (!Number.isFinite(stepLine) || stepLine < 1) return { finding: null, reason: "invalid cross-file trace line number" };
    const stepText = lineAt(targetDir, stepFile, stepLine);
    if (stepText === null) return { finding: null, reason: `fabricated cross-file trace reference ${stepFile}:${stepLine}` };
    const evidence = typeof step.evidence === "string" ? step.evidence.trim() : "";
    const supplied = !context || (context.suppliedFiles.has(stepFile) && rangeContains(context.selectedRanges.get(stepFile), stepLine));
    const confirmed = supplied && evidence.length > 0 && evidenceMatchesLine(stepText, evidence);
    traceSteps.push({
      file: stepFile,
      line: stepLine,
      method: String(step.method ?? step.function ?? raw?.title ?? "ai").slice(0, 160),
      evidence: evidence || stepText.trim().slice(0, 200),
      relationship: typeof step.relationship === "string" ? step.relationship.slice(0, 80) : null,
      supplied,
      confirmed,
    });
    if (evidence) anchors.push({ file: stepFile, line: stepLine, actual: stepText, evidence, supplied });
  }
  const legacySteps = traceSteps.length === 0 ? toStringList(raw?.sourceToSink, 8) : [];
  const evidenceMatched = anchors.some((anchor) => anchor.supplied && evidenceMatchesLine(anchor.actual, anchor.evidence));
  if (!evidenceMatched) {
    return { finding: null, reason: "evidence does not match any supplied source line" };
  }

  const affectedFiles: Array<{ file: string; line?: number }> = [];
  const rawAffected = Array.isArray(raw?.affectedFiles) ? raw.affectedFiles : [];
  for (const item of rawAffected.slice(0, 16)) {
    if (!item || typeof item !== "object") return { finding: null, reason: "malformed affectedFiles entry" };
    const rel = toRelativePath(targetDir, String(item.file ?? ""));
    if (!rel) return { finding: null, reason: "fabricated affected file reference" };
    const n = item.line === undefined ? undefined : Number(item.line);
    if (n !== undefined && (!Number.isFinite(n) || n < 1 || lineAt(targetDir, rel, n) === null)) {
      return { finding: null, reason: `fabricated affected file reference ${rel}:${String(item.line)}` };
    }
    affectedFiles.push({ file: rel, ...(n !== undefined ? { line: n } : {}) });
  }

  const guardSteps: Array<{ kind: string; file: string; line: number; method: string; evidence: string }> = [];
  const parseControlSteps = (key: "guards" | "sanitizers", kind: string) => {
    const list = Array.isArray(raw?.[key]) ? raw[key] : [];
    for (const entry of list.slice(0, 8)) {
      if (typeof entry === "string") {
        if (entry.trim()) guardSteps.push({ kind, file: relPath, line, method: String(raw?.title ?? "ai"), evidence: entry.trim().slice(0, 240) });
        continue;
      }
      if (!entry || typeof entry !== "object") return { ok: false, reason: `malformed ${key} entry` };
      const rel = toRelativePath(targetDir, String(entry.file ?? ""));
      const n = Number(entry.line);
      if (!rel || !Number.isFinite(n) || n < 1 || lineAt(targetDir, rel, n) === null) {
        return { ok: false, reason: `fabricated ${key} reference` };
      }
      guardSteps.push({ kind, file: rel, line: n, method: String(raw?.title ?? "ai"), evidence: String(entry.evidence ?? entry.description ?? entry.kind ?? key).slice(0, 240) });
    }
    return { ok: true };
  };
  for (const [key, kind] of [["guards", "guard"], ["sanitizers", "sanitizer"]] as const) {
    const checked = parseControlSteps(key, kind);
    if (!checked.ok) return { finding: null, reason: checked.reason ?? "invalid control reference" };
  }

  const severity = ["critical", "high", "medium", "low", "info"].includes(String(raw?.severity))
    ? (String(raw.severity) as NormalizedFinding["severity"])
    : "medium";
  const confidence = ["high", "medium", "low"].includes(String(raw?.confidence))
    ? (String(raw.confidence) as NormalizedFinding["confidence"])
    : "low";
  const finding = buildFinding({
    source: "ai",
    tool: `gemini:${model}`,
    toolVersion: null,
    toolRuleId: null,
    targetDir,
    file: relPath,
    line,
    severity,
    confidence,
    cwe: cweCheck.cwe,
    title: String(raw?.title ?? "AI security finding").slice(0, 200),
    description: String(raw?.description ?? "").slice(0, 2000),
    remediation: typeof raw?.remediation === "string" ? raw.remediation : null,
    raw: { model, evidenceMatches: true },
  });
  if (!finding) return { finding: null, reason: "normalization failed" };

  const rawStatus = normalizeAiStatus(raw?.status ?? (evidenceMatched ? "strong-evidence" : "needs-manual-verification"));
  const traceFiles = new Set(traceSteps.map((step) => step.file));
  const allTraceConfirmed = traceSteps.length > 0 && traceSteps.every((step) => step.confirmed);
  const unconfirmedTrace = traceSteps.length - traceSteps.filter((step) => step.confirmed).length;
  const crossFileClaim = traceFiles.size > 1;
  let status = rawStatus;
  let evidenceStatus: "confirmed" | "ai-inference" | "unverified-hypothesis" = "confirmed";
  let partial = false;
  if (traceSteps.length > 0) {
    if (!allTraceConfirmed) {
      evidenceStatus = unconfirmedTrace === traceSteps.length ? "unverified-hypothesis" : "ai-inference";
      partial = true;
      if (crossFileClaim && (status === "confirmed" || status === "strong-evidence")) status = "needs-manual-verification";
      else if (!crossFileClaim && status === "confirmed" && unconfirmedTrace > 0) status = "strong-evidence";
    }
  } else {
    partial = true;
    evidenceStatus = legacySteps.length > 0 ? "ai-inference" : "confirmed";
    if (legacySteps.length > 0 && status === "confirmed") status = "strong-evidence";
  }

  const path = traceSteps.length > 0
    ? traceSteps.map((step, index) => ({
        kind: index === 0 ? "source" : index === traceSteps.length - 1 ? "sink" : "propagation",
        file: step.file,
        line: step.line,
        method: step.method,
        evidence: `${step.relationship ? `[${step.relationship}] ` : ""}${step.confirmed ? "" : "[unverified] "}${step.evidence}`.slice(0, 300),
      }))
    : legacySteps.map((step, index) => ({
        kind: index === 0 ? "source" : index === legacySteps.length - 1 ? "sink" : "propagation",
        file: relPath,
        line,
        method: String(raw?.title ?? "ai"),
        evidence: step,
      }));

  const missingContext = [...toStringList(raw?.missingContext, 6), ...toStringList(raw?.uncertainties, 6)];
  const limitations = [
    "AI-proposed analysis; cited source lines and evidence are validated, but runtime exploitability is not proven.",
    ...(partial ? [crossFileClaim ? "cross-file source-to-sink path is not fully supported by the supplied context; unverified steps are marked" : "source-to-sink path is incomplete in the supplied context"] : []),
    ...(traceSteps.length > 0 && unconfirmedTrace > 0 ? [`${unconfirmedTrace} of ${traceSteps.length} trace step(s) were not confirmed in the supplied context`] : []),
    ...missingContext.map((item) => `Missing or uncertain context: ${item}`),
    ...toStringList(raw?.exploitabilityConditions, 4).map((item) => `Exploitability condition: ${item}`),
    ...toStringList(raw?.transformations, 4).map((item) => `Transformation: ${item}`),
  ];

  finding.analysis = {
    engine: `ai:${model}`,
    status,
    endpoint: typeof raw?.endpoint === "string" ? raw.endpoint.slice(0, 200) : null,
    path,
    guards: guardSteps.filter((step) => step.kind === "guard"),
    sanitizers: guardSteps.filter((step) => step.kind === "sanitizer"),
    limitations,
    partial,
    evidenceStatus,
    missingContext,
    confirmedTraceSteps: traceSteps.filter((step) => step.confirmed).length,
    totalTraceSteps: traceSteps.length,
  };
  const locations: Array<{ file: string; line: number; source: string; role: string }> = [];
  const seenLocations = new Set<string>();
  for (const item of [...traceSteps.map((step) => ({ file: step.file, line: step.line })), ...affectedFiles.filter((item): item is { file: string; line: number } => typeof item.line === "number")]) {
    const key = `${item.file}:${item.line}`;
    if (seenLocations.has(key)) continue;
    seenLocations.add(key);
    locations.push({ ...item, source: "ai-trace", role: "ai-trace" });
  }
  if (locations.length > 0) {
    const existing = finding.relatedLocations ?? [];
    const merged: Array<{ file: string; line: number; source?: string; role?: string }> = [...existing];
    for (const location of locations) {
      if (!merged.some((entry) => entry.file === location.file && entry.line === location.line)) merged.push(location);
    }
    finding.relatedLocations = merged;
  }
  return { finding, reason: null };
}

/** Default transport: one Gemini request through the existing provider transport. */
export function createGeminiTransport(): AiTransport {
  return async ({ system, user }) => {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) throw new Error("GEMINI_API_KEY is not set; hybrid AI analysis cannot run");
    const model = process.env.GEMINI_MODEL?.trim() || DEFAULT_GEMINI_MODEL;
    const result = await sendProviderRequest({
      provider: "gemini",
      model,
      system,
      user,
      phase: "review",
      signal: AbortSignal.timeout(180_000),
      idleTimeoutMs: 60_000,
      streaming: false,
    });
    return result.text;
  };
}

function architecturePrompt(
  index: RepositoryContextIndex,
  semanticGraph?: SemanticGraph | null,
  dataflow?: DataflowResult | null,
  dependencyGraph?: NuGetDependencyGraph | null,
): string {
  const graphLines = semanticGraph
    ? [
        "Source-derived project graph summary (metadata only, not runtime proof):",
        `projects: ${semanticGraph.projects.map((p) => `${p.path}${p.targetFrameworks.length ? ` [${p.targetFrameworks.join(",")}]` : ""}`).join(", ") || "none"}`,
        `types: ${semanticGraph.stats.types}, methods: ${semanticGraph.stats.methods}, endpoints: ${semanticGraph.stats.endpoints}, relationships: ${semanticGraph.stats.relationships} (resolved ${semanticGraph.stats.resolvedRelationships}, unresolved ${semanticGraph.stats.unresolvedRelationships})`,
        `endpoints: ${semanticGraph.endpoints.slice(0, 40).map((e) => `${e.httpMethod ?? ""} ${e.route ?? e.method} (${e.file}:${e.line}, auth=${e.effectiveAuthorization})`).join("; ") || "none"}`,
        `middleware: ${semanticGraph.middleware.slice(0, 20).map((m) => `${m.file}:${m.line} ${m.kind}`).join("; ") || "none"}`,
        `auth configuration: ${semanticGraph.authConfiguration.slice(0, 20).map((a) => `${a.file}:${a.line} [${a.kind}]`).join("; ") || "none"}`,
        `unresolved relationships: ${semanticGraph.unresolved.slice(0, 20).map((u) => `${u.relation}:${u.target} (${u.reason})`).join("; ") || "none"}`,
      ]
    : [];
  const dataflowLines = dataflow
    ? [
        `deterministic dataflow: ${dataflow.stats.pathsConfirmed} trace(s), ${dataflow.stats.guardsRecorded} guard(s), ${dataflow.stats.unresolvedCalls} unresolved call(s)`,
        ...dataflow.findings.slice(0, 20).map((f) => `- ${f.ruleId} ${f.file}:${f.line} status=${f.status}`),
        ...dataflow.assessments.slice(0, 10).map((a) => `- guard ${a.category} ${a.file}:${a.line} status=${a.status}`),
      ]
    : [];
  const dependencyLines = dependencyGraph
    ? [
        `dependencies: ${dependencyGraph.stats.distinctPackages} package(s), ${dependencyGraph.stats.transitivePackages} transitive, ${dependencyGraph.stats.packagesWithSourceReference} with source reference, ${dependencyGraph.stats.unresolved} unresolved`,
      ]
    : [];
  return [
    "Repository map (no source code yet):",
    `languages: ${index.languages.join(", ") || "unknown"}`,
    `frameworks: ${index.frameworks.join(", ") || "unknown"}`,
    `files indexed: ${index.totals.scanned}`,
    `entry points: ${index.entryPoints.slice(0, 60).join(", ") || "none detected"}`,
    `config files: ${index.configFiles.slice(0, 40).join(", ") || "none"}`,
    ...graphLines,
    ...dataflowLines,
    ...dependencyLines,
    "",
    "Describe the architecture and the security boundaries. Reply as JSON:",
    '{"summary":"...","trustBoundaries":["..."],"sensitiveOperations":["..."],"hypotheses":[]}',
  ].join("\n");
}

/** Related signatures only for files this batch points to (outgoing context), so a shared infrastructure file does not pull unrelated consumers into dependency hashes. */
function outgoingRelatedContext(
  context: DotnetSecurityContext | null,
  batchFiles: string[],
  semanticGraph?: SemanticGraph | null,
) {
  if (!context) return [];
  const fileSet = new Set(batchFiles);
  const outgoing = new Set<string>();
  const IGNORED = new Set(["contains-file", "project-reference", "route-to"]);
  for (const rel of semanticGraph?.relationships ?? []) {
    if (!rel.resolved || !rel.to || IGNORED.has(rel.type)) continue;
    if (rel.type === "injects" && /dbcontext/i.test(rel.to)) continue;
    if (fileSet.has(rel.from) && !fileSet.has(rel.to)) outgoing.add(rel.to);
  }
  for (const edge of context.edges) {
    if (!edge.to) continue;
    if (fileSet.has(edge.from) && !fileSet.has(edge.to)) outgoing.add(edge.to);
  }
  return relatedContextSnippets(context, batchFiles).filter((entry) => outgoing.has(entry.path));
}

function relatedPromptContext(
  context: DotnetSecurityContext | null,
  batchFiles: string[],
  semanticGraph?: SemanticGraph | null,
) {
  if (!context) return [];
  const fileSet = new Set(batchFiles);
  const outgoing = new Set<string>();
  const IGNORED = new Set(["contains-file", "project-reference", "route-to"]);
  for (const rel of semanticGraph?.relationships ?? []) {
    if (!rel.resolved || !rel.to || IGNORED.has(rel.type)) continue;
    if (rel.type === "injects" && /dbcontext/i.test(rel.to)) continue;
    if (fileSet.has(rel.from) && !fileSet.has(rel.to)) outgoing.add(rel.to);
    if (fileSet.has(rel.to) && !fileSet.has(rel.from)) outgoing.add(rel.from);
  }
  for (const edge of context.edges) {
    if (!edge.to) continue;
    if (fileSet.has(edge.from) && !fileSet.has(edge.to)) outgoing.add(edge.to);
    if (fileSet.has(edge.to) && !fileSet.has(edge.from)) outgoing.add(edge.from);
  }
  return relatedContextSnippets(context, batchFiles).filter((entry) => outgoing.has(entry.path));
}

function modulePrompt(
  batch: ContextBatch,
  architecture: AiArchitecture | null,
  context: DotnetSecurityContext | null,
  semanticGraph?: SemanticGraph | null,
  dataflow?: DataflowResult | null,
): string {
  const related = relatedPromptContext(context, batch.files, semanticGraph);
  const fileSet = new Set(batch.files);
  const graphRelations = (semanticGraph?.relationships ?? [])
    .filter((rel) => fileSet.has(rel.from) || (rel.to !== null && fileSet.has(rel.to)))
    .slice(0, 40)
    .map((rel) => `- ${rel.from} --${rel.type}--> ${rel.target}${rel.to ? ` (${rel.to})` : " (unresolved)"} [${rel.provenance.file}:${rel.provenance.line}] ${rel.provenance.evidence.slice(0, 160)}`);
  const endpointLines = (semanticGraph?.endpoints ?? [])
    .filter((endpoint) => fileSet.has(endpoint.file))
    .slice(0, 20)
    .map((endpoint) => `- ${endpoint.httpMethod ?? ""} ${endpoint.route ?? endpoint.method} ${endpoint.file}:${endpoint.line} auth=${endpoint.effectiveAuthorization}${endpoint.authEvidence.length ? ` (${endpoint.authEvidence.map((e) => e.evidence).join("; ").slice(0, 220)})` : ""}`);
  const dataflowLines = (dataflow?.findings ?? [])
    .filter((finding) => fileSet.has(finding.file))
    .slice(0, 20)
    .map((finding) => `- ${finding.ruleId} ${finding.file}:${finding.line} status=${finding.status}; path=${finding.path.map((step) => `${step.file}:${step.line}:${step.method}`).join(" -> ")}; guards=${finding.guards.map((g) => g.evidence).join("; ") || "none"}`);
  const relatedBlock = related.length > 0
    ? [
        "Related source-derived symbol signatures/contracts (not full source; use only as context):",
        ...related.flatMap((entry) => [`// related: ${entry.path}`, ...entry.lines]),
      ]
    : [];
  return [
    architecture ? `Architecture summary: ${architecture.summary}` : "Architecture summary: not available.",
    architecture ? `Trust boundaries: ${architecture.trustBoundaries.join("; ")}` : "",
    "Review this module for exploitable vulnerabilities, including cross-file risks you can infer from these files.",
    "Also report security gaps that deterministic rules usually miss: authorization checks, tenant isolation, business logic, and state changes without guard.",
    "A helper or attribute name does not prove authorization; require evidence of the check, user/resource identity, and ownership/tenant predicate.",
    "For each serious issue, state the source-to-sink path, guards checked, supporting and contradicting evidence, and an honest verification status.",
    "If you need another file or line to verify a hypothesis, add bounded contextRequests (max 4) to your JSON response; do not request whole files.",
    `Files: ${batch.files.join(", ")}`,
    "Investigation context manifest (exact files, line ranges and selection reasons):",
    ...batch.entries.map((entry) => `- ${entry.file} lines ${entry.ranges.map((range) => `${range.start}-${range.end}`).join(",")} [${entry.role}]${entry.truncated ? " [truncated]" : ""} why=${entry.reason}`),
    `Context groups: ${batch.groups.map((group) => `${group.kind}: ${group.reason}`).join(" | ") || "none"}`,
    `Estimated input tokens: ${batch.estimatedTokens}; context budget tokens: ${batch.budgetTokens}.`,
    "Only the listed ranges are supplied. If a cross-file step is not in the supplied ranges, mark it unconfirmed and report missingContext. Do not claim a complete source-to-sink path from disconnected snippets.",
    endpointLines.length > 0 ? `Endpoints in this batch:\n${endpointLines.join("\n")}` : "",
    graphRelations.length > 0 ? `Source-derived relationships touching this batch:\n${graphRelations.join("\n")}` : "",
    dataflowLines.length > 0 ? `Deterministic dataflow evidence touching this batch (verify, do not trust blindly):\n${dataflowLines.join("\n")}` : "",
    ...relatedBlock,
    "",
    batch.content,
  ].filter(Boolean).join("\n");
}

function investigationPrompt(
  localFindings: NormalizedFinding[],
  batch: ContextBatch,
  architecture: AiArchitecture | null,
  dataflow?: DataflowResult | null,
  hypotheses: AiHypothesis[] = [],
): string {
  const fileSet = new Set(batch.files);
  const relevantFindings = localFindings.filter((finding) => fileSet.has(finding.file));
  const list = (relevantFindings.length > 0 ? relevantFindings : localFindings).slice(0, 25).map((finding) => {
    const analysis = finding.analysis
      ? ` dataflowStatus=${finding.analysis.status} guards=${finding.analysis.guards.map((g) => g.evidence).join("; ") || "none"}`
      : "";
    return `- ${finding.provenance[0]?.tool ?? "scanner"} ${finding.file}:${finding.line} ${finding.title}${analysis}`;
  });
  const dfLines = (dataflow?.findings ?? [])
    .filter((finding) => fileSet.has(finding.file) || finding.path.some((step) => fileSet.has(step.file)))
    .slice(0, 20)
    .map((finding) => `- ${finding.ruleId} ${finding.file}:${finding.line} status=${finding.status} path=${finding.path.map((step) => `${step.file}:${step.line}:${step.method}`).join(" -> ")} guards=${finding.guards.map((g) => g.evidence).join("; ") || "none"}`);
  return [
    architecture ? `Architecture summary: ${architecture.summary}` : "",
    "Local scanners and deterministic dataflow reported these findings:",
    list.join("\n") || "- none",
    ...(dfLines.length ? ["Deterministic dataflow paths (verify against source, search for bypasses):", ...dfLines] : []),
    ...(hypotheses.length ? [`Open hypotheses: ${hypotheses.slice(0, 10).map((h) => `${h.category} (${h.endpoint ?? "unknown"})`).join("; ")}`] : []),
    "",
    "For each finding decide: confirmed, strong-evidence, potential, needs-manual-verification, not-exploitable, or unresolved, with concrete reason and supporting/contradicting evidence.",
    "Reject a scanner finding only when the shown full execution path proves an effective guard. A helper or attribute name alone is not proof.",
    "Also report any additional vulnerability in the same code path, with source-to-sink evidence.",
    'Reply as JSON: {"assessments":[{"file":"...","line":1,"status":"confirmed|strong-evidence|potential|needs-manual-verification|not-exploitable|unresolved","reason":"...","supportingEvidence":["..."],"contradictingEvidence":["..."]}],"findings":[...],"hypotheses":[...],"contextRequests":[]}',
    "",
    `Files: ${batch.files.join(", ")}`,
    "Investigation context manifest (exact files, line ranges and selection reasons):",
    ...batch.entries.map((entry) => `- ${entry.file} lines ${entry.ranges.map((range) => `${range.start}-${range.end}`).join(",")} [${entry.role}]${entry.truncated ? " [truncated]" : ""} why=${entry.reason}`),
    `Estimated input tokens: ${batch.estimatedTokens}; context budget tokens: ${batch.budgetTokens}.`,
    batch.content,
  ].filter(Boolean).join("\n");
}

function explicitDeferRemainingLabel(options: AiAnalysisOptions): boolean {
  return options.explicitDeferRemaining === true;
}

export async function runAiAnalysis(options: AiAnalysisOptions): Promise<AiAnalysisResult> {
  const model = options.model ?? process.env.GEMINI_MODEL?.trim() ?? DEFAULT_GEMINI_MODEL;
  // CRITICAL: Missing Run ID must fail closed before any countTokens or generation call.
  if (!options.runId || options.runId.trim() === "") {
    const failedResult: AiAnalysisResult = {
      status: "failed",
      model,
      architecture: null,
      findings: [],
      assessments: [],
      stages: [],
      transmitted: [],
      droppedFindings: [],
      hypotheses: [],
      contextRetrievals: [],
      investigations: [],
      error: "run ID is missing; AI generation blocked (fail-closed)",
      coverage: { eligibleFiles: 0, excludedFiles: 0, plannedBatches: 0, selectedFiles: 0, analyzedFiles: [], failedFiles: [], pendingFiles: [], deferredFiles: [], coveragePercent: 0, limits: { maxFilesPerBatch: 8, maxCharsPerBatch: 60_000, maxBatches: 64, maxTotalFiles: 10_000, maxContextTokens: 6_000, inputTokens: 4_096, reservedOutputTokens: 8_192, promptOverheadTokens: 4_096 }, indexTruncated: false, dispositions: [], excludedFileReasons: [], totals: { eligible: 0, analyzed: 0, includedInCompletedBatch: 0, pending: 0, deferred: 0, failed: 0, excluded: 0, unsupported: 0, unaccounted: 0 }, unaccountedFiles: 0, truncatedFiles: [], contextBudget: { maxContextTokens: 6_000, inputTokens: 4_096, reservedOutputTokens: 8_192, promptOverheadTokens: 4_096, maxCharsPerBatch: 60_000, charsPerToken: 4 }, deferredPlanFiles: [] },
      context: { budget: { maxContextTokens: 6_000, inputTokens: 4_096, reservedOutputTokens: 8_192, promptOverheadTokens: 4_096, maxCharsPerBatch: 60_000, charsPerToken: 4 }, batches: [], excluded: [], deferred: [], truncatedFiles: [], unresolvedRelationships: [] },
      budget: { maxBatchesPerCycle: 0, maxCycles: 0, cyclesRun: 0, maxRequests: 0, requestsUsed: 0, maxDurationMs: 0, elapsedMs: 0, maxTokens: 0, tokensUsed: 0, tokensReported: false, exhaustedBy: null, maxInputTokens: 0, maxOutputTokens: 0, inputTokensUsed: 0, outputTokensUsed: 0, inputBudgetExhausted: false, outputBudgetExhausted: false },
      dotnetContext: null,
    };
    return failedResult;
  }
  const result: AiAnalysisResult = {
    status: "skipped",
    model,
    architecture: null,
    findings: [],
    assessments: [],
    stages: [],
    transmitted: [],
    droppedFindings: [],
    hypotheses: [],
    contextRetrievals: [],
    investigations: [],
    error: null,
    coverage: {
      eligibleFiles: 0,
      excludedFiles: 0,
      plannedBatches: 0,
      selectedFiles: 0,
      analyzedFiles: [],
      failedFiles: [],
      pendingFiles: [],
      deferredFiles: [],
      coveragePercent: 0,
      limits: {
        maxFilesPerBatch: 8,
        maxCharsPerBatch: 60_000,
        maxBatches: 64,
        maxTotalFiles: 10_000,
        maxContextTokens: 128_000,
        inputTokens: 115_712,
        reservedOutputTokens: 8_192,
        promptOverheadTokens: 4_096,
      },
      indexTruncated: false,
      dispositions: [],
      excludedFileReasons: [],
      totals: { eligible: 0, analyzed: 0, includedInCompletedBatch: 0, pending: 0, deferred: 0, failed: 0, excluded: 0, unsupported: 0, unaccounted: 0 },
      unaccountedFiles: 0,
      truncatedFiles: [],
      contextBudget: {
        maxContextTokens: 128_000,
        inputTokens: 115_712,
        reservedOutputTokens: 8_192,
        promptOverheadTokens: 4_096,
        maxCharsPerBatch: 60_000,
        charsPerToken: 4,
      },
      deferredPlanFiles: [],
    },
    context: {
      budget: {
        maxContextTokens: 128_000,
        inputTokens: 115_712,
        reservedOutputTokens: 8_192,
        promptOverheadTokens: 4_096,
        maxCharsPerBatch: 60_000,
        charsPerToken: 4,
      },
      batches: [],
      excluded: [],
      deferred: [],
      truncatedFiles: [],
      unresolvedRelationships: [],
    },
    budget: {
      maxBatchesPerCycle: 64,
      maxCycles: 16,
      cyclesRun: 0,
      maxRequests: 1024,
      requestsUsed: 0,
      maxDurationMs: 30 * 60 * 1000,
      elapsedMs: 0,
      maxTokens: 2_000_000,
      tokensUsed: 0,
      tokensReported: false,
      exhaustedBy: null,
      maxInputTokens: 0,
      maxOutputTokens: 0,
      inputTokensUsed: 0,
      outputTokensUsed: 0,
      inputBudgetExhausted: false,
      outputBudgetExhausted: false,
    },
    dotnetContext: null,
  };
  if (!options.consent) {
    result.error = "AI analysis requires explicit authorization for source-code transmission";
    return result;
  }
  // Acquire cross-process lock for this Run ID
  let runLock: { pid: number; hostname: string; acquiredAt: string; runId: string } | null = null;
  if (options.runId) {
    try {
      runLock = acquireRunLock(options.runId, options.journalRoot);
    } catch (err) {
      result.status = "failed";
      result.error = err instanceof Error ? err.message : String(err);
      return result;
    }
  }
  try {
  // Restore budget from durable ledger if resuming
  const maxInputTokensVal = Math.max(1, Math.floor(options.maxInputTokens ?? 12_000));
  const maxOutputTokensVal = Math.max(1, Math.floor(options.maxOutputTokens ?? 3_000));
  // Configure RPM limiter from env or option. Do not hardcode; respect project's actual limit.
  const rpmFromEnv = process.env.GEMINI_RPM ? Number(process.env.GEMINI_RPM) : NaN;
  const rpmFromOption = (options as any).maxRpm;
  const rawRpm = Number.isFinite(rpmFromOption) ? rpmFromOption : (Number.isFinite(rpmFromEnv) ? rpmFromEnv : 0);
  const effectiveRpm = Math.max(0, Math.floor(Number.isFinite(rawRpm) ? rawRpm : 0));
  try { configureRpm(effectiveRpm); } catch { configureRpm(0); }
  let inputTokensUsedVal = 0;
  let outputTokensUsedVal = 0;
  let stageInputEstimates: Map<string, number> = new Map();
  let incompatibleEstimates = false;
  let inputBudgetExhaustedVal = false;
  let outputBudgetExhaustedVal = false;
  if (options.runId) {
    const ledgerPath = join(resolveJournalRoot(options), options.runId, "budget-ledger.json");
    if (existsSync(ledgerPath)) {
      try {
        const existing = JSON.parse(readFileSync(ledgerPath, "utf8"));
        // Allow monotonic increases. Reject decreases and malformed values.
        if (!Number.isInteger(maxInputTokensVal) || maxInputTokensVal <= 0 || !Number.isInteger(maxOutputTokensVal) || maxOutputTokensVal <= 0) {
          throw new Error("budget limit mismatch on resume: invalid limits");
        }
        if (maxInputTokensVal < (existing.configuredLimits.inputTokens ?? 0)) {
          throw new Error("budget limit mismatch on resume: input decrease rejected");
        }
        if (maxOutputTokensVal < (existing.configuredLimits.outputTokens ?? 0)) {
          throw new Error("budget limit mismatch on resume: output decrease rejected");
        }
        // Update configured limits if increased.
        if (maxInputTokensVal > (existing.configuredLimits.inputTokens ?? 0)) {
          existing.configuredLimits.inputTokens = maxInputTokensVal;
        }
        if (maxOutputTokensVal > (existing.configuredLimits.outputTokens ?? 0)) {
          existing.configuredLimits.outputTokens = maxOutputTokensVal;
        }
        // Budget usage belongs to the entire Run ID. Restore the complete historical
        // ledger. Never filter by currently reused stages and never refund tokens that
        // were consumed or reserved by invalidated or interrupted requests.
        const entries = Array.isArray(existing.entries) ? existing.entries : [];
        let ledgerInputUsed = 0;
        let ledgerOutputUsed = 0;
        for (const entry of entries) {
          ledgerInputUsed += typeof entry.countedInputTokens === "number" ? entry.countedInputTokens : 0;
          if (entry.status === "completed" && typeof entry.actualOutputTokens === "number") {
            ledgerOutputUsed += entry.actualOutputTokens;
          } else {
            ledgerOutputUsed += typeof entry.reservedOutputTokens === "number" ? entry.reservedOutputTokens : 0;
          }
        }
        inputTokensUsedVal = Math.max(existing.cumulativeInputUsed ?? 0, ledgerInputUsed);
        outputTokensUsedVal = Math.max(existing.cumulativeOutputUsed ?? 0, ledgerOutputUsed);
        inputBudgetExhaustedVal = inputTokensUsedVal >= maxInputTokensVal;
        outputBudgetExhaustedVal = outputTokensUsedVal >= maxOutputTokensVal;
        const currentEstimateKey = createHash("sha256").update(`${model}|${maxInputTokensVal}|${maxOutputTokensVal}|${options.configHash ?? ""}`).digest("hex");
        const ledgerKey = typeof existing.estimateCompatibilityKey === "string" ? existing.estimateCompatibilityKey : null;
        const compatible = !ledgerKey || ledgerKey === currentEstimateKey;
        if (!compatible) {
          incompatibleEstimates = true;
          stageInputEstimates = new Map();
        } else {
          if (!ledgerKey) {
            existing.estimateCompatibilityKey = currentEstimateKey;
            // Do not rewrite the ledger here; persistence happens through the locked restore path.
          }
          // Build per-stage input estimates from historical ledger entries.
          // Use the max counted input across all cycles for each stage ID.
          const estimates = new Map<string, number>();
          for (const entry of entries) {
            const sid = typeof entry.stageId === "string" ? entry.stageId : null;
            const counted = typeof entry.countedInputTokens === "number" ? entry.countedInputTokens : 0;
            if (sid && counted > 0) {
              const prev = estimates.get(sid);
              if (prev === undefined || counted > prev) estimates.set(sid, counted);
            }
          }
          // Also map the old context follow-up ID to the new one for estimation.
          const oldCtxId = "ai:ai-module-4:context";
          const newCtxId = "ai:ai-module-4-context";
          if (estimates.has(oldCtxId) && !estimates.has(newCtxId)) {
            estimates.set(newCtxId, estimates.get(oldCtxId)!);
          }
          stageInputEstimates = estimates;
        }
      } catch (err) {
        result.status = "failed";
        result.error = err instanceof Error ? err.message : String(err);
        return result;
      }
    }
  }
  const transport = options.transport ?? createGeminiTransport();
  const maxBatchesPerCycle = Math.max(1, Math.floor(options.maxBatches ?? 64));
  const maxCycles = Math.max(1, Math.floor(options.maxCycles ?? 16));
  const maxRequests = Math.max(1, Math.floor(options.maxRequests ?? 1024));
  const maxDurationMs = Math.max(1, Math.floor(options.maxDurationMs ?? 30 * 60 * 1000));
  const maxTokens = Math.max(1, Math.floor(options.maxTokens ?? 2_000_000));
  const runStartedMs = Date.now();
  let requestCount = 0;
  let tokensUsed = 0;
  let tokensReported = false;
  let budgetStopReason: string | null = null;
  let cycleLimitReached = false;
  const hasHistoricalEstimates = stageInputEstimates.size > 0;
  const stageEstimate = (stageId: string): number | undefined => {
    if (incompatibleEstimates) return -1;
    // Look up the historical estimate for this stage ID.
    const direct = stageInputEstimates.get(stageId);
    if (direct !== undefined) return direct;
    // Fail closed on resume when historical data exists but no estimate for this stage.
    if (hasHistoricalEstimates) return -1; // sentinel: will cause checkBudget to reject
    // Fresh run: no estimate available, allow dispatch (runTransport checks after counting).
    return undefined;
  };
  const checkBudget = (estimatedInput?: number): string | null => {
    if (budgetStopReason) return budgetStopReason;
    if (requestCount >= maxRequests) budgetStopReason = "request-budget";
    else if (Date.now() - runStartedMs >= maxDurationMs) budgetStopReason = "time-budget";
    else if (tokensReported && tokensUsed >= maxTokens) budgetStopReason = "token-budget";
    else if (estimatedInput !== undefined && estimatedInput !== null) {
      if (estimatedInput < 0) {
        // No safe estimate available on resume: fail closed.
        budgetStopReason = "input-token-budget";
        inputBudgetExhaustedVal = true;
      } else {
        // Projected usage check: do not dispatch if the stage cannot fit.
        if (inputTokensUsedVal + estimatedInput > maxInputTokensVal) {
          budgetStopReason = "input-token-budget";
          inputBudgetExhaustedVal = true;
        } else if (outputTokensUsedVal + 256 > maxOutputTokensVal) {
          budgetStopReason = "output-token-budget";
          outputBudgetExhaustedVal = true;
        }
      }
    }
    return budgetStopReason;
  };
  let lastExecution: {
    provider: string | null;
    model: string | null;
    usage: AiStageUsage | null;
    requestId: string | null;
  } | null = null;
  const runTransport = async (request: AiTransportRequest): Promise<string> => {
    requestCount += 1;
    // Budget gate: check remaining input budget
    const remainingInput = maxInputTokensVal - inputTokensUsedVal;
    if (remainingInput <= 0) {
      inputBudgetExhaustedVal = true;
      throw new Error("input-token-budget exhausted: no input tokens remain");
    }
    if (!options.countInputTokens) {
      throw new Error("input token counting is unavailable; generation blocked (fail-closed)");
    }
    // Acquire RPM slot for countTokens request.
    await acquireRpmSlot();
    let countedInput: number;
    try {
      countedInput = await options.countInputTokens(request.system, request.user);
    } catch (err) {
      throw new Error("input token counting failed; generation blocked (fail-closed): " + (err instanceof Error ? err.message : String(err)));
    }
    if (!Number.isFinite(countedInput) || countedInput < 0) {
      throw new Error("input token count is invalid; generation blocked (fail-closed)");
    }
    if (countedInput > remainingInput) {
      inputBudgetExhaustedVal = true;
      throw new Error("input token budget exceeded: request needs " + countedInput + " tokens, " + remainingInput + " remaining");
    }
    const remainingOutput = maxOutputTokensVal - outputTokensUsedVal;
    if (remainingOutput <= 0) {
      outputBudgetExhaustedVal = true;
      throw new Error("output-token-budget exhausted: no output tokens remain");
    }
    // Reserve input
    inputTokensUsedVal += countedInput;
    // Reserve a safe output allowance based on the actual request's configured
    // maximum output, capped at remaining output budget. This protects against
    // responses containing thousands of tokens.
    const requestedMaxOutput = request.maxOutputTokens ?? 256;
    const boundedMaxOutput = Math.min(remainingOutput, requestedMaxOutput);
    // Reserve output conservatively before dispatch. An interrupted request keeps this reservation.
    outputTokensUsedVal += boundedMaxOutput;
    const boundedRequest: AiTransportRequest = {
      ...request,
      maxOutputTokens: boundedMaxOutput,
    };
    // Acquire RPM slot for generateContent request.
    await acquireRpmSlot();
    // Ledger persistence (reservation before dispatch)
    if (options.runId) {
      mkdirSync(join(resolveJournalRoot(options), options.runId), { recursive: true });
      const lockPath2 = join(resolveJournalRoot(options), options.runId, "budget-ledger.lock");
      acquireFileLock(lockPath2);
      const ledgerPath = join(resolveJournalRoot(options), options.runId, "budget-ledger.json");
      let ledger: any = null;
      try {
        if (existsSync(ledgerPath)) {
          const existing = JSON.parse(readFileSync(ledgerPath, "utf8"));
          // Allow monotonic increases.
          if (maxInputTokensVal < (existing.configuredLimits.inputTokens ?? 0)) {
            throw new Error("budget limit mismatch on resume: input decrease");
          }
          if (maxOutputTokensVal < (existing.configuredLimits.outputTokens ?? 0)) {
            throw new Error("budget limit mismatch on resume: output decrease");
          }
          // Update limits if increased.
          if (maxInputTokensVal > (existing.configuredLimits.inputTokens ?? 0)) {
            existing.configuredLimits.inputTokens = maxInputTokensVal;
          }
          if (maxOutputTokensVal > (existing.configuredLimits.outputTokens ?? 0)) {
            existing.configuredLimits.outputTokens = maxOutputTokensVal;
          }
          ledger = existing;
        } else {
          ledger = {
            runId: options.runId,
            configuredLimits: { inputTokens: maxInputTokensVal, outputTokens: maxOutputTokensVal },
            cumulativeInputReserved: 0,
            cumulativeInputUsed: 0,
            cumulativeOutputReserved: 0,
            cumulativeOutputUsed: 0,
            inputBudgetExhausted: false,
            outputBudgetExhausted: false,
            entries: [],
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString(),
          };
        }
      } catch {
        ledger = null;
        releaseFileLock(lockPath2);
      }
      if (!ledger) {
        releaseFileLock(lockPath2);
        throw new Error("budget ledger unavailable; generation blocked (fail-closed)");
      }
      ledger.cumulativeInputReserved += countedInput;
      ledger.cumulativeInputUsed += countedInput;
      ledger.cumulativeOutputReserved += boundedMaxOutput;
      ledger.cumulativeOutputUsed += boundedMaxOutput;
      ledger.entries.push({
        requestId: "unknown",
        stageId: request.stageId ?? "unknown",
        countedInputTokens: countedInput,
        reservedOutputTokens: boundedMaxOutput,
        actualOutputTokens: null,
        status: "reserved",
        timestamp: new Date().toISOString(),
        completedAt: null,
      });
      mkdirSync(join(resolveJournalRoot(options), options.runId), { recursive: true });
      const tmpPath = ledgerPath + "." + process.pid + ".tmp";
      writeFileSync(tmpPath, JSON.stringify(ledger, null, 2) + "\n", "utf8");
      renameSync(tmpPath, ledgerPath);
      releaseFileLock(lockPath2);
    }
    const answer = await transport(boundedRequest);
    if (typeof answer === "string") {
      lastExecution = null;
      // Full reservation was already added before dispatch; keep it when usage metadata is absent.
      if (outputTokensUsedVal >= maxOutputTokensVal) outputBudgetExhaustedVal = true;
      // Settle ledger for string responses (retain full reservation; no authoritative usage metadata)
      if (options.runId) {
        mkdirSync(join(resolveJournalRoot(options), options.runId), { recursive: true });
        const lockPath2 = join(resolveJournalRoot(options), options.runId, "budget-ledger.lock");
        acquireFileLock(lockPath2);
        try {
        const ledgerPath2 = join(resolveJournalRoot(options), options.runId, "budget-ledger.json");
        if (existsSync(ledgerPath2)) {
          const ledger = JSON.parse(readFileSync(ledgerPath2, "utf8"));
          const lastEntry = ledger.entries[ledger.entries.length - 1];
          if (lastEntry) {
            lastEntry.actualOutputTokens = null;
            lastEntry.status = "completed";
            lastEntry.completedAt = new Date().toISOString();
          }
          mkdirSync(join(resolveJournalRoot(options), options.runId), { recursive: true });
          const tmpPath = ledgerPath2 + "." + process.pid + ".tmp";
          writeFileSync(tmpPath, JSON.stringify(ledger, null, 2) + "\n", "utf8");
          renameSync(tmpPath, ledgerPath2);
        }
        } finally { releaseFileLock(lockPath2); }
      }
      return answer;
    }
    lastExecution = {
      provider: answer.provider ?? null,
      model: answer.model ?? null,
      usage: answer.usage ?? null,
      requestId: answer.requestId ?? null,
    };
    const usage = answer.usage;
    const reportedTotal = usage?.reported && typeof usage.totalTokens === "number"
      && Number.isFinite(usage.totalTokens) && usage.totalTokens >= 0 && Number.isInteger(usage.totalTokens)
      ? usage.totalTokens
      : null;
    if (reportedTotal !== null) {
      tokensReported = true;
      tokensUsed += reportedTotal;
    }
    // Provider-reported output usage is authoritative only when it is complete and valid.
    // Missing, incomplete, invalid or uncertain metadata keeps the full reservation.
    const rawOutput = usage?.reported && typeof usage.outputTokens === "number" ? usage.outputTokens : null;
    const rawThoughts = usage?.thoughtsTokens;
    const thoughtsValid = rawThoughts === null || rawThoughts === undefined
      || (typeof rawThoughts === "number" && Number.isFinite(rawThoughts) && rawThoughts >= 0 && Number.isInteger(rawThoughts));
    const outputMetadataValid = rawOutput !== null
      && Number.isFinite(rawOutput) && rawOutput >= 0 && Number.isInteger(rawOutput)
      && thoughtsValid;
    const reportedOutputTokens = outputMetadataValid ? rawOutput + (rawThoughts ?? 0) : null;
    const settledOutput = reportedOutputTokens ?? boundedMaxOutput;
    // The conservative reservation was already added before dispatch. Adjust to the
    // provider-reported usage when available; keep the reservation when metadata is absent.
    outputTokensUsedVal += settledOutput - boundedMaxOutput;
    if (outputTokensUsedVal >= maxOutputTokensVal) outputBudgetExhaustedVal = true;
    // Settle ledger
    if (options.runId) {
      mkdirSync(join(resolveJournalRoot(options), options.runId), { recursive: true });
      const lockPath2 = join(resolveJournalRoot(options), options.runId, "budget-ledger.lock");
      acquireFileLock(lockPath2);
      try {
      const ledgerPath2 = join(resolveJournalRoot(options), options.runId, "budget-ledger.json");
      if (existsSync(ledgerPath2)) {
        const ledger = JSON.parse(readFileSync(ledgerPath2, "utf8"));
        const lastEntry = ledger.entries[ledger.entries.length - 1];
        if (lastEntry) {
          lastEntry.actualOutputTokens = reportedOutputTokens;
          lastEntry.status = "completed";
          lastEntry.completedAt = new Date().toISOString();
        }
        ledger.cumulativeOutputUsed += settledOutput - boundedMaxOutput;
        const tmpPath = ledgerPath2 + "." + process.pid + ".tmp";
        writeFileSync(tmpPath, JSON.stringify(ledger, null, 2) + "\n", "utf8");
        renameSync(tmpPath, ledgerPath2);
      }
      } finally { releaseFileLock(lockPath2); }
    }
    return answer.text;
  };
  const executionSnapshot = () => lastExecution;

  const index = buildRepositoryContextIndex(options.targetDir);
  const plan = planContextCoverage(index, {
    maxBatches: Math.max(1, index.files.length),
    maxFilesPerBatch: options.maxFilesPerBatch,
    maxCharsPerBatch: options.maxCharsPerBatch,
    maxTotalFiles: options.maxTotalFiles,
    semanticGraph: options.semanticGraph ?? null,
    dataflow: options.dataflow ?? null,
    useGraphForBatching: options.useGraphForBatching,
    localFindings: options.localFindings,
    maxContextTokens: options.maxContextTokens,
    reservedOutputTokens: options.reservedOutputTokens,
    promptOverheadTokens: options.promptOverheadTokens,
    chunkOverlapLines: options.chunkOverlapLines,
  });
  const batches = plan.batches;
  const contextBatchOrder: ContextBatch[] = [...batches];
  const contextBatchStageIds = new Map<ContextBatch, string>(batches.map((batch) => [batch, `ai:${batch.id}`]));
  const indexByPath = new Map(index.files.map((file) => [file.path, file]));
  const dotnetContext = buildDotnetSecurityContext(index.files.map((file) => ({ path: file.path, content: file.content })));
  result.dotnetContext = dotnetContext;
  result.coverage = {
    eligibleFiles: index.totals.scanned,
    excludedFiles: index.excluded.filter((entry) => entry.reason !== "excluded-dir").length,
    plannedBatches: batches.length,
    selectedFiles: plan.selectedCount,
    analyzedFiles: [],
    failedFiles: [],
    pendingFiles: [],
    deferredFiles: [...plan.deferredFiles],
    coveragePercent: 0,
    limits: {
      ...plan.limits,
      maxBatches: maxBatchesPerCycle,
    },
    indexTruncated: index.truncated,
    dispositions: [],
    excludedFileReasons: plan.excludedFiles,
    totals: { eligible: plan.totalEligible, analyzed: 0, includedInCompletedBatch: 0, pending: 0, deferred: 0, failed: 0, excluded: 0, unsupported: 0, unaccounted: 0 },
    unaccountedFiles: 0,
    truncatedFiles: plan.truncatedFiles,
    contextBudget: plan.budget,
    deferredPlanFiles: plan.deferredFiles,
  };
  result.context = {
    budget: plan.budget,
    batches: [],
    excluded: plan.excludedFiles,
    deferred: plan.deferredFiles,
    truncatedFiles: plan.truncatedFiles,
    unresolvedRelationships: plan.unresolvedRelationships,
  };
  const stageMeta = new Map<string, { provider: string | null; model: string | null; usage: AiStageUsage | null; contextHash: string | null }>();
  const buildFindingContext = (batch: ContextBatch): AiFindingContext => ({
    suppliedFiles: new Set(batch.files),
    selectedRanges: new Map(batch.entries.map((entry) => [entry.file, entry.ranges])),
  });
  const stageContextFields = (batch: ContextBatch, relatedPaths: string[]) => {
    const selectedRanges = Object.fromEntries(batch.entries.map((entry) => [entry.file, entry.ranges]));
    const selectedReasons = Object.fromEntries(batch.entries.map((entry) => [entry.file, entry.reason]));
    const contextFiles = [...new Set([...batch.files, ...relatedPaths])];
    const contextFileHashes = Object.fromEntries(contextFiles.map((file) => [file, indexByPath.get(file)?.sha256 ?? null]));
    const touchingDataflow = (options.dataflow?.findings ?? []).filter((finding) =>
      batch.files.includes(finding.file) || finding.path.some((step) => batch.files.includes(step.file)));
    const touchingRelations = (options.semanticGraph?.relationships ?? []).filter((rel) =>
      batch.files.includes(rel.from) || (rel.to !== null && batch.files.includes(rel.to)));
    const contextHash = createHash("sha256").update(JSON.stringify({
      promptVersion: AI_PROMPT_VERSION,
      entries: batch.entries.map((entry) => ({ file: entry.file, ranges: entry.ranges, role: entry.role })),
      contextFileHashes,
      semanticGraphFingerprint: options.semanticGraph?.fingerprint ?? null,
      relations: touchingRelations.map((rel) => `${rel.id}:${rel.type}:${rel.from}:${rel.to}:${rel.resolved}`),
      dataflow: touchingDataflow.map((finding) => `${finding.ruleId}:${finding.file}:${finding.line}:${finding.status}:${finding.path.map((step) => `${step.file}:${step.line}`).join("->")}`),
    })).digest("hex").slice(0, 32);
    return { selectedRanges, selectedReasons, contextFileHashes, contextHash };
  };
  const contextFingerprint = createHash("sha256").update(JSON.stringify({
    commitSha: options.commitSha ?? null,
    configHash: options.configHash ?? null,
    promptVersion: AI_PROMPT_VERSION,
    files: index.files.map((file) => `${file.path}:${file.sha256}`).sort(),
  })).digest("hex").slice(0, 32);

  const progress = options.onProgress ?? (() => {});
  const resumed = new Set(options.resumeStageIds ?? []);
  let stopAll = false;
  let currentCycle: number | null = null;
  const retrievedContextKeys = new Set<string>();
  const persistStage = options.persistStage ?? options.onStagePersist ?? options.stageRecorder;

  const makeStageRecord = (input: {
    id: string;
    type: AiStage;
    status: StageRecord["status"];
    files: string[];
    findings: NormalizedFinding[];
    startedAt: string | null;
    completedAt: string | null;
    error: string | null;
    errorClass: string | null;
    architecture?: AiArchitecture | null;
    cycle?: number | null;
    batch?: ContextBatch;
    relatedPaths?: string[];
  }): StageRecord => {
    const contextFields = input.batch ? stageContextFields(input.batch, input.relatedPaths ?? []) : null;
    return {
      id: input.id,
      type: input.type,
      status: input.status,
      // The model that actually ran the stage when the server reports it.
      model: lastExecution?.model ?? model,
      files: input.files,
      findings: input.findings,
      startedAt: input.startedAt,
      completedAt: input.completedAt,
      error: input.error,
      errorClass: input.errorClass,
      runId: null,
      targetDir: options.targetDir,
      commitSha: options.commitSha ?? null,
      profile: options.profile ?? null,
      configHash: options.configHash ?? null,
      architecture: input.architecture ?? null,
      provider: lastExecution?.provider ?? null,
      usage: lastExecution?.usage ?? null,
      requestId: lastExecution?.requestId ?? null,
      attempts: 1,
      contextFingerprint,
      fileHashes: Object.fromEntries(input.files.map((file) => [file, indexByPath.get(file)?.sha256 ?? null])),
      cycle: input.cycle ?? currentCycle ?? null,
      promptVersion: AI_PROMPT_VERSION,
      ...(input.batch
        ? {
            batchId: input.batch.id,
            contentKey: input.batch.contentKey,
            selectedRanges: contextFields?.selectedRanges ?? null,
            selectedReasons: contextFields?.selectedReasons ?? null,
            contextBudget: plan.budget,
            estimatedTokens: input.batch.estimatedTokens,
            contextTruncated: input.batch.truncated,
            contextHash: contextFields?.contextHash ?? null,
            contextFileHashes: contextFields?.contextFileHashes ?? null,
          }
        : {}),
    };
  };

  const classifyError = (error: unknown): { status: "failed" | "unknown"; errorClass: string | null; message: string; stop: boolean } => {
    const message = error instanceof Error ? error.message : String(error);
    const info = (error as any)?.info;
    const errorClass = info?.errorClass ?? null;
    if (errorClass === "quota_daily_exhausted" || errorClass === "quota_unallocated" || errorClass === "quota_exhausted") {
      return { status: "failed", errorClass, message, stop: true };
    }
    if (errorClass && /timeout|network|stream/i.test(errorClass)) {
      return { status: "unknown", errorClass, message, stop: true };
    }
    if (/timeout/i.test(message)) {
      return { status: "unknown", errorClass: "provider_request_timeout", message, stop: true };
    }
    if (/GEMINI_API_KEY|unauthorized|401|403/i.test(message)) {
      return { status: "failed", errorClass, message, stop: true };
    }
    return { status: "failed", errorClass, message, stop: false };
  };

  const recordTransmission = (files: string[]) => {
    for (const file of files) {
      const entry = index.files.find((candidate) => candidate.path === file);
      result.transmitted.push({ file, bytes: entry?.bytes ?? 0 });
    }
  };

  const captureStructured = (parsed: any, stageId: string, files: string[], localFindings: NormalizedFinding[]) => {
    const rawHypotheses = Array.isArray(parsed?.hypotheses) ? parsed.hypotheses : [];
    for (const raw of rawHypotheses) {
      result.hypotheses.push({
        id: `hyp-${result.hypotheses.length + 1}`,
        category: String(raw?.category ?? "unknown").slice(0, 120),
        endpoint: typeof raw?.endpoint === "string" ? raw.endpoint.slice(0, 200) : null,
        source: typeof raw?.source === "string" ? raw.source.slice(0, 200) : null,
        sink: typeof raw?.sink === "string" ? raw.sink.slice(0, 200) : null,
        files: Array.isArray(raw?.files) ? raw.files.map(String).slice(0, 20) : files.slice(0, 20),
        requiredContext: toStringList(raw?.requiredContext),
        supportingEvidence: toStringList(raw?.supportingEvidence),
        missingEvidence: toStringList(raw?.missingEvidence),
        status: normalizeAiStatus(raw?.status ?? "needs-manual-verification"),
        stageId,
      });
    }
    const rawInvestigations = Array.isArray(parsed?.investigations) ? parsed.investigations : [];
    for (const raw of rawInvestigations) {
      const file = typeof raw?.file === "string" ? toRelativePath(options.targetDir, raw.file) : null;
      result.investigations.push({
        target: String(raw?.target ?? raw?.title ?? "unknown").slice(0, 200),
        file,
        line: Number.isFinite(Number(raw?.line)) ? Number(raw.line) : null,
        status: normalizeAiStatus(raw?.status),
        supportingEvidence: toStringList(raw?.supportingEvidence),
        contradictingEvidence: toStringList(raw?.contradictingEvidence),
        explanation: String(raw?.explanation ?? raw?.reason ?? "").slice(0, 1000),
        stageId,
      });
    }
    const rawAssessments = Array.isArray(parsed?.assessments) ? parsed.assessments : [];
    for (const item of rawAssessments) {
      const file = toRelativePath(options.targetDir, String(item?.file ?? ""));
      if (!file) continue;
      const line = Number(item?.line ?? 0);
      const status = normalizeAiStatus(item?.status ?? item?.assessment);
      const reason = String(item?.reason ?? "").slice(0, 400);
      const itemFingerprint = typeof item?.fingerprint === "string" ? item.fingerprint : "";
      const sameFileFindings = localFindings.filter((finding) => finding.file === file);
      const matched = (itemFingerprint ? localFindings.find((finding) => finding.fingerprint === itemFingerprint) : undefined)
        ?? localFindings.find((finding) => finding.file === file && finding.line === line)
        ?? (sameFileFindings.length === 1 ? sameFileFindings[0] : undefined);
      const rawLabel = item?.status ?? item?.assessment ?? "unknown";
      result.assessments.push({
        fingerprint: matched?.fingerprint ?? "",
        file,
        line,
        assessment: `${String(rawLabel).slice(0, 40)}: ${reason.slice(0, 300)}`,
        status,
        reason,
        supportingEvidence: toStringList(item?.supportingEvidence),
        contradictingEvidence: toStringList(item?.contradictingEvidence),
      });
    }
  };

  progress(`architecture analysis over ${index.totals.scanned} indexed file(s)`);
  const architectureFiles: string[] = [];
  const archStartedAt = new Date().toISOString();
  if (resumed.has("ai:architecture")) {
    result.architecture = options.resumedArchitecture ?? null;
    result.stages.push({ id: "ai:architecture", stage: "architecture", status: "completed", findings: 0, error: null, files: architectureFiles });
  } else if (checkBudget(stageEstimate("ai:architecture"))) {
    stopAll = true;
    if (!result.error) result.error = (budgetStopReason ?? "input-token-budget") + " exhausted";
    result.stages.push({ id: "ai:architecture", stage: "architecture", status: "pending", findings: 0, error: null, files: architectureFiles });
    persistStage?.(makeStageRecord({ id: "ai:architecture", type: "architecture", status: "pending", files: architectureFiles, findings: [], startedAt: archStartedAt, completedAt: null, error: null, errorClass: null }));
  } else {
    persistStage?.(makeStageRecord({ id: "ai:architecture", type: "architecture", status: "running", files: architectureFiles, findings: [], startedAt: archStartedAt, completedAt: null, error: null, errorClass: null }));
    try {
      const text = await runTransport({
        system: SYSTEM_PROMPT,
        user: architecturePrompt(index, options.semanticGraph, options.dataflow, options.dependencyGraph),
        stage: "architecture",
        stageId: "ai:architecture",
      });
      const parsed = parseJsonObject(text);
      if (parsed) {
        captureStructured(parsed, "ai:architecture", [], options.localFindings ?? []);
        result.architecture = {
          summary: String(parsed.summary ?? "").slice(0, 2000),
          trustBoundaries: Array.isArray(parsed.trustBoundaries) ? parsed.trustBoundaries.map(String).slice(0, 20) : [],
          sensitiveOperations: Array.isArray(parsed.sensitiveOperations) ? parsed.sensitiveOperations.map(String).slice(0, 20) : [],
        };
        result.stages.push({ id: "ai:architecture", stage: "architecture", status: "completed", findings: 0, error: null, files: architectureFiles });
        persistStage?.(makeStageRecord({
          id: "ai:architecture",
          type: "architecture",
          status: "completed",
          files: architectureFiles,
          findings: [],
          startedAt: archStartedAt,
          completedAt: new Date().toISOString(),
          error: null,
          errorClass: null,
          // Durable context, so resume never has to repeat this request.
          architecture: result.architecture,
        }));
      } else {
        result.stages.push({ id: "ai:architecture", stage: "architecture", status: "failed", findings: 0, error: "response was not valid JSON", files: architectureFiles });
        persistStage?.(makeStageRecord({ id: "ai:architecture", type: "architecture", status: "failed", files: architectureFiles, findings: [], startedAt: archStartedAt, completedAt: new Date().toISOString(), error: "response was not valid JSON", errorClass: "unusable_output" }));
      }
    } catch (error) {
      const classified = classifyError(error);
      const message = classified.message;
      result.stages.push({ id: "ai:architecture", stage: "architecture", status: classified.status, findings: 0, error: message, files: architectureFiles });
      result.error = message;
      persistStage?.(makeStageRecord({ id: "ai:architecture", type: "architecture", status: classified.status, files: architectureFiles, findings: [], startedAt: archStartedAt, completedAt: new Date().toISOString(), error: message, errorClass: classified.errorClass }));
      if (classified.stop) {
        stopAll = true;
        result.status = "failed";
        if (/GEMINI_API_KEY|missing|unauthorized|401|403/i.test(message)) {
          return result;
        }
      }
    }
  }

  const localFindingsForCapture = () => options.localFindings ?? [];
  const collect = (parsed: any, stageId: string, stage: AiStage, files: string[], context?: AiFindingContext) => {
    captureStructured(parsed, stageId, files, localFindingsForCapture());
    const rawFindings = Array.isArray(parsed?.findings) ? parsed.findings : [];
    let accepted = 0;
    for (const raw of rawFindings) {
      const { finding, reason } = validateAiFinding(raw, options.targetDir, model, context);
      if (finding) {
        const supporting = toStringList(raw?.supportingEvidence);
        const contradicting = toStringList(raw?.contradictingEvidence);
        const traceEvidence = (finding.analysis?.path ?? []).map((step) => `${step.file}:${step.line} ${step.evidence}`).slice(0, 8);
        if (supporting.length || contradicting.length || traceEvidence.length) {
          finding.aiAssessment = {
            status: finding.analysis?.status ?? "needs-manual-verification",
            reason: `AI investigation: ${String(raw?.description ?? "").slice(0, 240)}`,
            supportingEvidence: supporting.length > 0 ? supporting : traceEvidence,
            contradictingEvidence: contradicting,
          };
        }
        result.findings.push(finding);
        accepted += 1;
        // Append-only cycle history (accepted).
        if (options.runId) {
          try {
            const historyPath = join(resolveJournalRoot(options), options.runId, "cycle-history.jsonl");
            mkdirSync(join(resolveJournalRoot(options), options.runId), { recursive: true });
            appendFileSync(historyPath, JSON.stringify({ cycle: currentCycle ?? null, timestamp: new Date().toISOString(), stageId, outcome: "accepted", file: finding.file, line: finding.line, title: finding.title }) + "\n", "utf8");
          } catch { /* ignore */ }
        }
      } else {
        result.droppedFindings.push({
          file: String(raw?.file ?? ""),
          line: Number(raw?.line ?? 0),
          reason: reason ?? "invalid",
        });
        // Append-only cycle history (dropped).
        if (options.runId) {
          try {
            const historyPath = join(resolveJournalRoot(options), options.runId, "cycle-history.jsonl");
            mkdirSync(join(resolveJournalRoot(options), options.runId), { recursive: true });
            appendFileSync(historyPath, JSON.stringify({ cycle: currentCycle ?? null, timestamp: new Date().toISOString(), stageId, outcome: "dropped", file: String(raw?.file ?? ""), line: Number(raw?.line ?? 0), reason: reason ?? "invalid" }) + "\n", "utf8");
          } catch { /* ignore */ }
        }
      }
    }
    result.stages.push({ id: stageId, stage, status: "completed", findings: accepted, error: null, files });
  };

  const reviewBatch = async (batch: ContextBatch, stage: AiStage, user: string, stageId: string, context?: AiFindingContext, relatedPaths: string[] = []) => {
    const startedAt = new Date().toISOString();
    const contextFields = stageContextFields(batch, relatedPaths);
    progress(`${stageId} (${batch.files.length} file(s))`);
    if (resumed.has(stageId)) {
      result.stages.push({ id: stageId, stage, status: "completed", findings: 0, error: null, files: batch.files });
      return;
    }
    persistStage?.(makeStageRecord({ id: stageId, type: stage, status: "running", files: batch.files, findings: [], startedAt, completedAt: null, error: null, errorClass: null, batch, relatedPaths }));
    try {
      let text = await runTransport({ system: SYSTEM_PROMPT, user, stage, stageId });
      recordTransmission(batch.files);
      let parsed = parseJsonObject(text);
      const firstParsed = parsed;
      if (parsed) {
        const requested = Array.isArray(parsed.contextRequests) ? parsed.contextRequests : [];
        const allowed = requested.filter((item: any) => typeof item?.file === "string").slice(0, 4);
        if (allowed.length > 0 && result.contextRetrievals.length < 32 && !stopAll && !checkBudget(stageEstimate(stageId))) {
          const blocks: string[] = [];
          for (const request of allowed) {
            const target = indexByPath.get(String(request.file));
            if (!target) continue;
            const center = Math.max(1, Number(request.line) || 1);
            const retrievalKey = `${target.path}:${Math.max(1, center - 8)}:24`;
            if (retrievedContextKeys.has(retrievalKey)) continue;
            retrievedContextKeys.add(retrievalKey);
            const lines = target.content.split(/\r?\n/);
            const start = Math.max(0, center - 8);
            const window = lines.slice(start, start + 24);
            result.contextRetrievals.push({
              stageId,
              file: target.path,
              line: center,
              reason: String(request.reason ?? "requested by investigator").slice(0, 200),
              lines: window.map((line, i) => `L${start + i + 1}: ${line.slice(0, 240)}`),
            });
            blocks.push(`// requested context: ${target.path} (around line ${center})\n${window.map((line, i) => `L${start + i + 1}: ${line.slice(0, 240)}`).join("\n")}`);
          }
          if (blocks.length > 0 && !stopAll && !checkBudget(stageEstimate(`${stageId}-context`))) {
            const followUser = `${user}\n\nRequested repository context (bounded, redacted, read-only):\n${blocks.join("\n\n")}\n\nNow return the final JSON result for this stage.`;
            text = await runTransport({ system: SYSTEM_PROMPT, user: followUser, stage, stageId: `${stageId}-context` });
            const followParsed = parseJsonObject(text);
            if (followParsed && firstParsed) {
              parsed = {
                ...firstParsed,
                ...followParsed,
                hypotheses: [...(Array.isArray(firstParsed.hypotheses) ? firstParsed.hypotheses : []), ...(Array.isArray(followParsed.hypotheses) ? followParsed.hypotheses : [])],
                investigations: [...(Array.isArray(firstParsed.investigations) ? firstParsed.investigations : []), ...(Array.isArray(followParsed.investigations) ? followParsed.investigations : [])],
                assessments: [...(Array.isArray(firstParsed.assessments) ? firstParsed.assessments : []), ...(Array.isArray(followParsed.assessments) ? followParsed.assessments : [])],
              };
            } else {
              parsed = followParsed;
            }
          }
        }
      }
      if (!parsed) {
        result.stages.push({ id: stageId, stage, status: "failed", findings: 0, error: "response was not valid JSON", files: batch.files });
        stageMeta.set(stageId, { provider: lastExecution?.provider ?? null, model: lastExecution?.model ?? model, usage: lastExecution?.usage ?? null, contextHash: contextFields.contextHash });
        persistStage?.(makeStageRecord({ id: stageId, type: stage, status: "failed", files: batch.files, findings: [], startedAt, completedAt: new Date().toISOString(), error: "response was not valid JSON", errorClass: "unusable_output", batch, relatedPaths }));
        return;
      }
      const before = result.findings.length;
      collect(parsed, stageId, stage, batch.files, context);
      const accepted = result.findings.length - before;
      const stageFindings = result.findings.slice(before);
      stageMeta.set(stageId, { provider: lastExecution?.provider ?? null, model: lastExecution?.model ?? model, usage: lastExecution?.usage ?? null, contextHash: contextFields.contextHash });
      persistStage?.(makeStageRecord({ id: stageId, type: stage, status: "completed", files: batch.files, findings: stageFindings, startedAt, completedAt: new Date().toISOString(), error: null, errorClass: null, batch, relatedPaths }));
      const last = result.stages[result.stages.length - 1];
      if (last && last.id === stageId) last.findings = accepted;
    } catch (error) {
      const classified = classifyError(error);
      result.stages.push({
        id: stageId,
        stage,
        status: classified.status,
        findings: 0,
        error: classified.message,
        files: batch.files,
      });
      stageMeta.set(stageId, { provider: lastExecution?.provider ?? null, model: lastExecution?.model ?? model, usage: lastExecution?.usage ?? null, contextHash: contextFields.contextHash });
      persistStage?.(makeStageRecord({ id: stageId, type: stage, status: classified.status, files: batch.files, findings: [], startedAt, completedAt: new Date().toISOString(), error: classified.message, errorClass: classified.errorClass, batch, relatedPaths }));
      if (classified.stop) stopAll = true;
    }
  };

  let cyclesRun = 0;
  for (let batchIndex = 0; batchIndex < batches.length; batchIndex += 1) {
    const batch = batches[batchIndex];
    const stageId = `ai:${batch.id}`;
    const cycle = Math.floor(batchIndex / maxBatchesPerCycle) + 1;
    if (resumed.has(stageId)) {
      result.stages.push({ id: stageId, stage: "module", status: "completed", findings: 0, error: null, files: batch.files });
      continue;
    }
    currentCycle = cycle;
    try {
      if (cycle > maxCycles) {
        cycleLimitReached = true;
        result.stages.push({ id: stageId, stage: "module", status: "pending", findings: 0, error: null, files: batch.files });
        persistStage?.(makeStageRecord({ id: stageId, type: "module", status: "pending", files: batch.files, findings: [], startedAt: null, completedAt: null, error: null, errorClass: null }));
        continue;
      }
      if (!stopAll && checkBudget(stageEstimate(stageId))) stopAll = true;
      if (stopAll || budgetStopReason) {
        if (budgetStopReason && !result.error) result.error = budgetStopReason + " exhausted";
        result.stages.push({ id: stageId, stage: "module", status: "pending", findings: 0, error: null, files: batch.files });
        persistStage?.(makeStageRecord({ id: stageId, type: "module", status: "pending", files: batch.files, findings: [], startedAt: null, completedAt: null, error: null, errorClass: null }));
        continue;
      }
      cyclesRun = Math.max(cyclesRun, cycle);
      const relatedPaths = outgoingRelatedContext(dotnetContext, batch.files, options.semanticGraph).map((entry) => entry.path);
      await reviewBatch(batch, "module", modulePrompt(batch, result.architecture, dotnetContext, options.semanticGraph, options.dataflow), stageId, buildFindingContext(batch), relatedPaths);
    } finally {
      currentCycle = null;
    }
  }
  result.budget.cyclesRun = cyclesRun;

  if (!stopAll && batches.length > 1) {
    const stageId = "ai:reconciliation";
    if (resumed.has(stageId)) {
      result.stages.push({ id: stageId, stage: "reconciliation", status: "completed", findings: 0, error: null, files: [] });
    } else if (checkBudget(stageEstimate("ai:reconciliation"))) {
      stopAll = true;
      if (!result.error) result.error = (budgetStopReason ?? "input-token-budget") + " exhausted";
      result.stages.push({ id: stageId, stage: "reconciliation", status: "pending", findings: 0, error: null, files: [] });
      persistStage?.(makeStageRecord({ id: stageId, type: "reconciliation", status: "pending", files: [], findings: [], startedAt: null, completedAt: null, error: null, errorClass: null }));
    } else {
      const startedAt = new Date().toISOString();
      persistStage?.(makeStageRecord({ id: stageId, type: "reconciliation", status: "running", files: [], findings: [], startedAt, completedAt: null, error: null, errorClass: null }));
      const edgeLines = dotnetContext.edges.slice(0, 80).map((edge) => `- ${edge.from} --${edge.relation}--> ${edge.target} (${edge.confidence})`);
      const controlLines = dotnetContext.authControls.slice(0, 40).map((control) => `- ${control.file}:${control.line} [${control.kind}] ${control.evidence}`);
      const findingLines = result.findings.slice(0, 80).map((finding) => `- ${finding.file}:${finding.line} ${finding.severity} ${finding.title}`);
      const reconcileRanges = new Map<string, Array<{ start: number; end: number }>>();
      for (const stage of result.stages) {
        if (stage.status !== "completed" || stage.stage !== "module") continue;
        const reviewed = batches.find((batch) => `ai:${batch.id}` === stage.id);
        if (!reviewed) continue;
        for (const entry of reviewed.entries) {
          const ranges = reconcileRanges.get(entry.file) ?? [];
          for (const range of entry.ranges) {
            if (!ranges.some((existing) => existing.start === range.start && existing.end === range.end)) ranges.push({ ...range });
          }
          reconcileRanges.set(entry.file, ranges);
        }
      }
      const reconcileContext: AiFindingContext = {
        suppliedFiles: new Set(reconcileRanges.keys()),
        selectedRanges: reconcileRanges,
      };
      const reconcileManifestLines = [...reconcileRanges.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([file, ranges]) => `- ${file} lines ${ranges.map((range) => `${range.start}-${range.end}`).join(",")}`);
      const user = [
        result.architecture ? `Architecture summary: ${result.architecture.summary}` : "",
        "Reconcile findings across all module batches. Connect findings in the same data/execution flow, look for security controls located in other files, and revise potential authorization/tenant findings only with concrete evidence.",
        "Do not treat a method name or attribute alone as proof. Keep uncertainty explicit when relationships are unresolved.",
        "Investigation context manifest (completed module batches only):",
        reconcileManifestLines.join("\n") || "- none",
        "Only the listed files and line ranges were supplied. Do not claim cross-file steps outside them as confirmed; report missingContext.",
        "Source-derived relationships:",
        edgeLines.join("\n") || "- none resolved",
        "Authorization/tenant controls found:",
        controlLines.join("\n") || "- none found",
        "Findings so far:",
        findingLines.join("\n") || "- none",
        ...((options.dataflow?.findings ?? []).length
          ? [
              "Deterministic dataflow paths (verify, seek bypasses and contradicting guard evidence):",
              ...(options.dataflow?.findings ?? []).slice(0, 40).map((finding) => `- ${finding.ruleId} ${finding.file}:${finding.line} status=${finding.status}; path=${finding.path.map((step) => `${step.file}:${step.line}:${step.method}`).join(" -> ")}; guards=${finding.guards.map((guard) => guard.evidence).join("; ") || "none"}`),
            ]
          : []),
        ...(result.hypotheses.length
          ? [
              "Open hypotheses:",
              ...result.hypotheses.slice(0, 20).map((hypothesis) => `- ${hypothesis.id} ${hypothesis.category} endpoint=${hypothesis.endpoint ?? "unknown"} files=${hypothesis.files.join(",")} missing=${hypothesis.missingEvidence.join("; ") || "none"}`),
            ]
          : []),
        ...((options.semanticGraph?.unresolved ?? []).length
          ? [
              "Unresolved source relationships (do not claim these as proven):",
              ...(options.semanticGraph?.unresolved ?? []).slice(0, 20).map((item) => `- ${item.file} ${item.relation} ${item.target}: ${item.reason}`),
            ]
          : []),
        'Reply as JSON: {"findings":[...],"hypotheses":[...],"assessments":[{"file":"...","line":1,"status":"confirmed|strong-evidence|potential|needs-manual-verification|not-exploitable|unresolved","reason":"...","supportingEvidence":["..."],"contradictingEvidence":["..."]}],"investigations":[...],"contextRequests":[...]}',
      ].filter(Boolean).join("\n");
      try {
        const text = await runTransport({ system: SYSTEM_PROMPT, user, stage: "reconciliation", stageId });
        const parsed = parseJsonObject(text);
        if (parsed) {
          const before = result.findings.length;
          collect(parsed, stageId, "reconciliation", [], reconcileContext);
          const stageFindings = result.findings.slice(before);
          persistStage?.(makeStageRecord({ id: stageId, type: "reconciliation", status: "completed", files: [], findings: stageFindings, startedAt, completedAt: new Date().toISOString(), error: null, errorClass: null }));
        } else {
          result.stages.push({ id: stageId, stage: "reconciliation", status: "failed", findings: 0, error: "response was not valid JSON", files: [] });
          persistStage?.(makeStageRecord({ id: stageId, type: "reconciliation", status: "failed", files: [], findings: [], startedAt, completedAt: new Date().toISOString(), error: "response was not valid JSON", errorClass: "unusable_output" }));
        }
      } catch (error) {
        const classified = classifyError(error);
        result.stages.push({ id: stageId, stage: "reconciliation", status: classified.status, findings: 0, error: classified.message, files: [] });
        persistStage?.(makeStageRecord({ id: stageId, type: "reconciliation", status: classified.status, files: [], findings: [], startedAt, completedAt: new Date().toISOString(), error: classified.message, errorClass: classified.errorClass }));
        if (classified.stop) stopAll = true;
      }
    }
  }

  const localFindings = (options.localFindings ?? []).filter((finding) => finding.source !== "ai");
  if (!stopAll && localFindings.length > 0) {
    const related = new Set(localFindings.map((finding) => finding.file));
    for (const rel of options.semanticGraph?.relationships ?? []) {
      if (!rel.resolved || !rel.to) continue;
      if (related.has(rel.from) || related.has(rel.to)) {
        if (indexByPath.has(rel.from)) related.add(rel.from);
        if (indexByPath.has(rel.to)) related.add(rel.to);
      }
    }
    for (const finding of options.dataflow?.findings ?? []) {
      const flowFiles = [finding.file, ...finding.path.map((step) => step.file)];
      if (flowFiles.some((file) => related.has(file))) {
        for (const file of flowFiles) if (indexByPath.has(file)) related.add(file);
      }
    }
    const investigationFiles = index.files.filter((file) => related.has(file.path));
    if (investigationFiles.length > 0) {
      const [plannedBatch] = planContextBatches(
        { ...index, files: investigationFiles },
        {
          maxFilesPerBatch: 8,
          maxCharsPerBatch: options.maxCharsPerBatch ?? 60_000,
          maxBatches: 2,
          semanticGraph: options.semanticGraph ?? null,
          dataflow: options.dataflow ?? null,
          localFindings,
          maxContextTokens: options.maxContextTokens,
          reservedOutputTokens: options.reservedOutputTokens,
          promptOverheadTokens: options.promptOverheadTokens,
          chunkOverlapLines: options.chunkOverlapLines,
        },
      );
      // Investigation is its own stage/batch identity; do not collide with module batch IDs.
      const batch = plannedBatch ? { ...plannedBatch, id: "investigation" } : plannedBatch;
      if (batch) {
        const stageId = "ai:investigation";
        contextBatchOrder.push(batch);
        contextBatchStageIds.set(batch, stageId);
        const investigationRelatedPaths = outgoingRelatedContext(dotnetContext, batch.files, options.semanticGraph).map((entry) => entry.path);
        const investigationContext = buildFindingContext(batch);
        const investigationContextFields = stageContextFields(batch, investigationRelatedPaths);
        if (resumed.has(stageId)) {
          result.stages.push({ id: stageId, stage: "investigation", status: "completed", findings: 0, error: null, files: batch.files });
        } else if (checkBudget(stageEstimate("ai:investigation"))) {
          stopAll = true;
          if (!result.error) result.error = (budgetStopReason ?? "input-token-budget") + " exhausted";
          result.stages.push({ id: stageId, stage: "investigation", status: "pending", findings: 0, error: null, files: batch.files });
          persistStage?.(makeStageRecord({ id: stageId, type: "investigation", status: "pending", files: batch.files, findings: [], startedAt: null, completedAt: null, error: null, errorClass: null, batch, relatedPaths: investigationRelatedPaths }));
        } else {
          const startedAt = new Date().toISOString();
          persistStage?.(makeStageRecord({ id: stageId, type: "investigation", status: "running", files: batch.files, findings: [], startedAt, completedAt: null, error: null, errorClass: null, batch, relatedPaths: investigationRelatedPaths }));
          try {
            const text = await runTransport({
              system: SYSTEM_PROMPT,
              user: investigationPrompt(localFindings, batch, result.architecture, options.dataflow, result.hypotheses),
              stage: "investigation",
              stageId: "ai:investigation",
            });
            recordTransmission(batch.files);
            const parsed = parseJsonObject(text);
            if (parsed) {
              const beforeInv = result.findings.length;
              collect(parsed, stageId, "investigation", batch.files, investigationContext);
              const invFindings = result.findings.slice(beforeInv);
              stageMeta.set(stageId, { provider: executionSnapshot()?.provider ?? null, model: executionSnapshot()?.model ?? model, usage: executionSnapshot()?.usage ?? null, contextHash: investigationContextFields.contextHash });
              persistStage?.(makeStageRecord({ id: stageId, type: "investigation", status: "completed", files: batch.files, findings: invFindings, startedAt, completedAt: new Date().toISOString(), error: null, errorClass: null, batch, relatedPaths: investigationRelatedPaths }));
            } else {
              result.stages.push({ id: stageId, stage: "investigation", status: "failed", findings: 0, error: "response was not valid JSON", files: batch.files });
              stageMeta.set(stageId, { provider: executionSnapshot()?.provider ?? null, model: executionSnapshot()?.model ?? model, usage: executionSnapshot()?.usage ?? null, contextHash: investigationContextFields.contextHash });
              persistStage?.(makeStageRecord({ id: stageId, type: "investigation", status: "failed", files: batch.files, findings: [], startedAt, completedAt: new Date().toISOString(), error: "response was not valid JSON", errorClass: "unusable_output", batch, relatedPaths: investigationRelatedPaths }));
            }
          } catch (error) {
            const classified = classifyError(error);
            result.stages.push({
              id: stageId,
              stage: "investigation",
              status: classified.status,
              findings: 0,
              error: classified.message,
              files: batch.files,
            });
            stageMeta.set(stageId, { provider: executionSnapshot()?.provider ?? null, model: executionSnapshot()?.model ?? model, usage: executionSnapshot()?.usage ?? null, contextHash: investigationContextFields.contextHash });
            persistStage?.(makeStageRecord({ id: stageId, type: "investigation", status: classified.status, files: batch.files, findings: [], startedAt, completedAt: new Date().toISOString(), error: classified.message, errorClass: classified.errorClass, batch, relatedPaths: investigationRelatedPaths }));
            if (classified.stop) stopAll = true;
          }
        }
      }
    }
  }

  const eligiblePaths = new Set(index.files.map((file) => file.path));
  const analyzed = new Set<string>();
  const failedFiles = new Set<string>();
  const pending = new Map<string, string>();
  const deferred = new Map<string, string>();
  const pendingReason = explicitDeferRemainingLabel(options)
    ? "user-deferred"
    : budgetStopReason ?? (cycleLimitReached ? "cycle-budget" : "cycle-budget");
  for (const stage of result.stages) {
    if (!["module", "investigation", "reconciliation"].includes(stage.stage)) continue;
    for (const file of stage.files) {
      if (!eligiblePaths.has(file)) continue;
      if (stage.status === "completed") analyzed.add(file);
      else if (stage.status === "failed" || stage.status === "unknown") failedFiles.add(file);
      else pending.set(file, stage.status === "pending" ? pendingReason : "stage-incomplete");
    }
  }
  for (const file of analyzed) {
    pending.delete(file);
    deferred.delete(file);
  }
  for (const file of failedFiles) {
    pending.delete(file);
    deferred.delete(file);
  }
  for (const entry of plan.deferredFiles) {
    if (analyzed.has(entry.file) || failedFiles.has(entry.file) || pending.has(entry.file)) continue;
    deferred.set(entry.file, options.explicitDeferRemaining ? "user-deferred" : entry.reason);
  }
  const pendingEntries: Array<{ file: string; reason: string }> = [];
  for (const [file, reason] of pending.entries()) {
    if (analyzed.has(file) || failedFiles.has(file)) continue;
    if (options.explicitDeferRemaining) deferred.set(file, "user-deferred");
    else pendingEntries.push({ file, reason });
  }
  for (const entry of pendingEntries) deferred.set(entry.file, entry.reason);

  result.coverage.analyzedFiles = [...analyzed].sort();
  result.coverage.failedFiles = [...failedFiles].sort();
  result.coverage.pendingFiles = pendingEntries.sort((a, b) => a.file.localeCompare(b.file));
  result.coverage.deferredFiles = [...deferred.entries()].map(([file, reason]) => ({ file, reason })).sort((a, b) => a.file.localeCompare(b.file));
  result.coverage.coveragePercent = result.coverage.eligibleFiles > 0 ? Math.round((analyzed.size / result.coverage.eligibleFiles) * 100) : 100;

  const batchIdByFile = new Map<string, string>();
  const stageErrorByFile = new Map<string, string>();
  for (const stage of result.stages) {
    if (stage.stage !== "module" && stage.stage !== "investigation") continue;
    for (const file of stage.files) {
      if (stage.status === "completed") batchIdByFile.set(file, stage.id);
      else if (!batchIdByFile.has(file)) {
        batchIdByFile.set(file, stage.id);
        if (stage.error) stageErrorByFile.set(file, stage.error);
      }
    }
  }
  const pendingMap = new Map(result.coverage.pendingFiles.map((entry) => [entry.file, entry.reason]));
  const deferredMap = new Map(result.coverage.deferredFiles.map((entry) => [entry.file, entry.reason]));
  const planDeferredMap = new Map(plan.deferredFiles.map((entry) => [entry.file, entry.reason]));
  const dispositions: AiFileDisposition[] = [];
  let unaccounted = 0;
  for (const file of index.files) {
    const filePath = file.path;
    if (analyzed.has(filePath)) {
      dispositions.push({ file: filePath, status: "analyzed", reason: "ai-stage-completed", bucket: "eligible", batchId: batchIdByFile.get(filePath) ?? null, includedInCompletedBatch: true });
    } else if (failedFiles.has(filePath)) {
      dispositions.push({ file: filePath, status: "failed", reason: stageErrorByFile.get(filePath) ?? "ai-stage-failed", bucket: "eligible", batchId: batchIdByFile.get(filePath) ?? null, includedInCompletedBatch: false });
    } else if (pendingMap.has(filePath)) {
      dispositions.push({ file: filePath, status: "pending", reason: pendingMap.get(filePath) ?? "pending", bucket: "eligible", batchId: batchIdByFile.get(filePath) ?? null, includedInCompletedBatch: false });
    } else if (deferredMap.has(filePath) || planDeferredMap.has(filePath)) {
      const reason = deferredMap.get(filePath) ?? planDeferredMap.get(filePath) ?? "deferred";
      dispositions.push({ file: filePath, status: "deferred", reason, bucket: "eligible", batchId: null, includedInCompletedBatch: false });
    } else {
      unaccounted += 1;
      dispositions.push({ file: filePath, status: "pending", reason: "unaccounted-eligible-file", bucket: "eligible", batchId: null, includedInCompletedBatch: false });
    }
  }
  for (const entry of plan.excludedFiles) {
    dispositions.push({
      file: entry.file,
      status: entry.bucket === "unsupported" ? "unsupported" : "excluded",
      reason: entry.reason,
      bucket: entry.bucket,
      batchId: null,
      includedInCompletedBatch: false,
    });
  }
  result.coverage.dispositions = dispositions.sort((a, b) => a.file.localeCompare(b.file));
  const eligibleDispositions = dispositions.filter((entry) => entry.bucket === "eligible");
  result.coverage.totals = {
    eligible: index.files.length,
    analyzed: eligibleDispositions.filter((entry) => entry.status === "analyzed").length,
    includedInCompletedBatch: eligibleDispositions.filter((entry) => entry.includedInCompletedBatch).length,
    pending: eligibleDispositions.filter((entry) => entry.status === "pending").length,
    deferred: eligibleDispositions.filter((entry) => entry.status === "deferred").length,
    failed: eligibleDispositions.filter((entry) => entry.status === "failed").length,
    excluded: dispositions.filter((entry) => entry.status === "excluded").length,
    unsupported: dispositions.filter((entry) => entry.status === "unsupported").length,
    unaccounted,
  };
  result.coverage.unaccountedFiles = unaccounted;
  result.coverage.truncatedFiles = plan.truncatedFiles;
  result.coverage.contextBudget = plan.budget;

  const batchRecords: AiContextBatchRecord[] = [];
  for (const batch of contextBatchOrder) {
    const reviewedStageId = contextBatchStageIds.get(batch) ?? `ai:${batch.id}`;
    const stage = result.stages.find((entry) => entry.id === reviewedStageId);
    const meta = stageMeta.get(reviewedStageId);
    const fallbackContextHash = stageContextFields(
      batch,
      outgoingRelatedContext(dotnetContext, batch.files, options.semanticGraph).map((entry) => entry.path),
    ).contextHash;
    const attempted = !resumed.has(reviewedStageId) && !!stage && ["completed", "failed", "unknown"].includes(stage.status);
    batchRecords.push({
      batchId: batch.id,
      contentKey: batch.contentKey,
      files: batch.files,
      ranges: Object.fromEntries(batch.entries.map((entry) => [entry.file, entry.ranges])),
      reasons: Object.fromEntries(batch.entries.map((entry) => [entry.file, entry.reason])),
      estimatedTokens: batch.estimatedTokens,
      budgetTokens: batch.budgetTokens,
      truncated: batch.truncated,
      status: (stage?.status ?? "unknown") as AiContextBatchRecord["status"],
      attempts: attempted ? 1 : 0,
      provider: meta?.provider ?? null,
      model: meta?.model ?? null,
      usage: meta?.usage ?? null,
      error: stage?.error ?? null,
      contextHash: meta?.contextHash ?? fallbackContextHash,
    });
  }
  result.context = {
    budget: plan.budget,
    batches: batchRecords,
    excluded: plan.excludedFiles,
    deferred: plan.deferredFiles,
    truncatedFiles: plan.truncatedFiles,
    unresolvedRelationships: plan.unresolvedRelationships,
  };
  result.budget = {
    maxBatchesPerCycle,
    maxCycles,
    cyclesRun: result.budget.cyclesRun,
    maxRequests,
    requestsUsed: requestCount,
    maxDurationMs,
    elapsedMs: Date.now() - runStartedMs,
    maxTokens,
    tokensUsed,
    tokensReported,
    exhaustedBy: budgetStopReason ?? (cycleLimitReached ? "cycle-budget" : null),
    maxInputTokens: maxInputTokensVal,
    maxOutputTokens: maxOutputTokensVal,
    inputTokensUsed: inputTokensUsedVal,
    outputTokensUsed: outputTokensUsedVal,
    inputBudgetExhausted: inputBudgetExhaustedVal,
    outputBudgetExhausted: outputBudgetExhaustedVal,
  };

  const failed = result.stages.filter((stage) => stage.status === "failed" || stage.status === "unknown");
  const completed = result.stages.filter((stage) => stage.status === "completed");
  result.status = completed.length === 0 ? "failed" : failed.length > 0 ? "partial" : "completed";
  const nonUserDeferred = result.coverage.deferredFiles.some((entry) => entry.reason !== "user-deferred");
  if (result.status === "completed" && (result.coverage.pendingFiles.length > 0 || nonUserDeferred)) result.status = "partial";
  if (failed.length > 0 && !result.error) result.error = failed[0].error;
  return result;
  } finally {
    if (runLock && options.runId) releaseRunLock(options.runId, runLock, options.journalRoot);
  }
}
