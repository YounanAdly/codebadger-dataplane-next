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
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { DEFAULT_GEMINI_MODEL } from "../reviewer-core/gemini-model.ts";
import { sendProviderRequest } from "../reviewer-core/provider-transport.ts";
import { buildFinding, toRelativePath } from "./normalize.ts";
import type { NormalizedFinding } from "./types.ts";
import type { StageRecord } from "./local-journal.ts";
import {
  buildRepositoryContextIndex,
  planContextBatches,
  planContextCoverage,
  type ContextBatch,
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
}

/** Provider-reported usage for one stage; never estimated. */
export interface AiStageUsage {
  reported: boolean;
  promptTokens: number | null;
  outputTokens: number | null;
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
export const AI_PROMPT_VERSION = "codrevia-ai-stage-v3";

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
  /** Treat remaining eligible files as explicitly deferred by the user. */
  explicitDeferRemaining?: boolean;
  maxFilesPerBatch?: number;
  maxCharsPerBatch?: number;
  maxTotalFiles?: number;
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
  };
  dotnetContext: DotnetSecurityContext | null;
}

const SYSTEM_PROMPT = `You are Codrevia's application security investigator.
You receive source code that the operator explicitly authorized for analysis, plus optional source-derived relationship/guard metadata.
Report only vulnerabilities supported by the shown evidence. Never invent files, line numbers, source code or guards.
Every finding MUST cite a file path exactly as given and a line that exists.
A method or attribute name alone is not proof of authorization or sanitization; require concrete evidence on the execution path.
Never output secrets you see.
Use honest verification statuses: confirmed, strong-evidence, potential, needs-manual-verification, not-exploitable, unresolved.
Return ONE JSON object and nothing else, with this shape:
{"findings":[{"file":"path/as/given","line":123,"title":"short title","description":"why it is exploitable, with the source-to-sink path","severity":"critical|high|medium|low","confidence":"high|medium|low","cwe":["CWE-89"],"remediation":"concrete fix","evidence":"the exact source line","status":"confirmed|strong-evidence|potential|needs-manual-verification|not-exploitable|unresolved","sourceToSink":["endpoint -> controller -> service -> sink"],"guards":["guard with file/line evidence or none"],"supportingEvidence":["..."],"contradictingEvidence":["..."],"exploitabilityConditions":["..."]}],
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

/**
 * Validate one AI finding against the real checkout.
 * A finding survives only when the file is inside the scan root and the cited
 * line exists. An evidence string that does not appear on that line downgrades
 * the result to `potential` instead of being trusted.
 */
export function validateAiFinding(
  raw: any,
  targetDir: string,
  model: string,
): { finding: NormalizedFinding | null; reason: string | null } {
  const file = typeof raw?.file === "string" ? raw.file : "";
  const line = Number(raw?.line);
  if (!file) return { finding: null, reason: "missing file" };
  const relPath = toRelativePath(targetDir, file);
  if (!relPath) return { finding: null, reason: "path outside the repository" };
  if (!Number.isFinite(line) || line < 1) return { finding: null, reason: "missing line number" };
  const actual = lineAt(targetDir, relPath, line);
  if (actual === null) return { finding: null, reason: "line does not exist" };

  const severity = ["critical", "high", "medium", "low", "info"].includes(String(raw?.severity))
    ? (String(raw.severity) as NormalizedFinding["severity"])
    : "medium";
  const confidence = ["high", "medium", "low"].includes(String(raw?.confidence))
    ? (String(raw.confidence) as NormalizedFinding["confidence"])
    : "low";

  const cited = typeof raw?.evidence === "string" ? raw.evidence.trim() : "";
  const evidenceMatches = cited.length > 0 && actual.toLowerCase().includes(cited.toLowerCase().slice(0, 80));

  const finding = buildFinding({
    source: "ai",
    tool: `gemini:${model}`,
    toolVersion: null,
    toolRuleId: null,
    targetDir,
    file: relPath,
    line,
    severity,
    confidence: evidenceMatches ? confidence : "low",
    cwe: Array.isArray(raw?.cwe) ? raw.cwe.map(String).filter((value: string) => /^CWE-\d+$/.test(value)) : [],
    title: String(raw?.title ?? "AI security finding").slice(0, 200),
    description: String(raw?.description ?? "").slice(0, 2000),
    remediation: typeof raw?.remediation === "string" ? raw.remediation : null,
    raw: { model, evidenceMatches },
  });
  if (!finding) return { finding: null, reason: "normalization failed" };
  if (!evidenceMatches) finding.validation = "potential";
  const status = normalizeAiStatus(raw?.status ?? (evidenceMatches ? "strong-evidence" : "needs-manual-verification"));
  const steps = toStringList(raw?.sourceToSink, 8);
  const path = steps.map((step, index) => ({
    kind: index === 0 ? "source" : index === steps.length - 1 ? "sink" : "propagation",
    file: relPath,
    line,
    method: String(raw?.title ?? "ai"),
    evidence: step,
  }));
  finding.analysis = {
    engine: `ai:${model}`,
    status,
    endpoint: typeof raw?.endpoint === "string" ? raw.endpoint.slice(0, 200) : null,
    path,
    guards: toStringList(raw?.guards, 8).map((guard) => ({ kind: "guard", file: relPath, line, method: String(raw?.title ?? "ai"), evidence: guard })),
    sanitizers: [],
    limitations: [
      "AI-proposed analysis; source line existence is validated, but runtime exploitability is not proven.",
      ...toStringList(raw?.exploitabilityConditions, 4).map((item) => `Exploitability condition: ${item}`),
    ],
  };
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

function modulePrompt(
  batch: ContextBatch,
  architecture: AiArchitecture | null,
  context: DotnetSecurityContext | null,
  semanticGraph?: SemanticGraph | null,
  dataflow?: DataflowResult | null,
): string {
  const related = context ? relatedContextSnippets(context, batch.files) : [];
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
  const list = localFindings.slice(0, 25).map((finding) => {
    const analysis = finding.analysis
      ? ` dataflowStatus=${finding.analysis.status} guards=${finding.analysis.guards.map((g) => g.evidence).join("; ") || "none"}`
      : "";
    return `- ${finding.provenance[0]?.tool ?? "scanner"} ${finding.file}:${finding.line} ${finding.title}${analysis}`;
  });
  const dfLines = (dataflow?.findings ?? [])
    .slice(0, 20)
    .map((finding) => `- ${finding.ruleId} ${finding.file}:${finding.line} status=${finding.status} guards=${finding.guards.map((g) => g.evidence).join("; ") || "none"}`);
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
    batch.content,
  ].filter(Boolean).join("\n");
}

function explicitDeferRemainingLabel(options: AiAnalysisOptions): boolean {
  return options.explicitDeferRemaining === true;
}

export async function runAiAnalysis(options: AiAnalysisOptions): Promise<AiAnalysisResult> {
  const model = options.model ?? process.env.GEMINI_MODEL?.trim() ?? DEFAULT_GEMINI_MODEL;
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
      limits: { maxFilesPerBatch: 8, maxCharsPerBatch: 60_000, maxBatches: 64, maxTotalFiles: 10_000 },
      indexTruncated: false,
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
    },
    dotnetContext: null,
  };
  if (!options.consent) {
    result.error = "AI analysis requires explicit authorization for source-code transmission";
    return result;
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
  const checkBudget = (): string | null => {
    if (budgetStopReason) return budgetStopReason;
    if (requestCount >= maxRequests) budgetStopReason = "request-budget";
    else if (Date.now() - runStartedMs >= maxDurationMs) budgetStopReason = "time-budget";
    else if (tokensReported && tokensUsed >= maxTokens) budgetStopReason = "token-budget";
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
    const answer = await transport(request);
    if (typeof answer === "string") {
      lastExecution = null;
      return answer;
    }
    lastExecution = {
      provider: answer.provider ?? null,
      model: answer.model ?? null,
      usage: answer.usage ?? null,
      requestId: answer.requestId ?? null,
    };
    const usage = answer.usage;
    if (usage?.reported && typeof usage.totalTokens === "number") {
      tokensReported = true;
      tokensUsed += Math.max(0, usage.totalTokens);
    }
    return answer.text;
  };

  const index = buildRepositoryContextIndex(options.targetDir);
  const plan = planContextCoverage(index, {
    maxBatches: Math.max(1, index.files.length),
    maxFilesPerBatch: options.maxFilesPerBatch,
    maxCharsPerBatch: options.maxCharsPerBatch,
    maxTotalFiles: options.maxTotalFiles,
  });
  const batches = plan.batches;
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
  }): StageRecord => ({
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
  });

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
      const matched = localFindings.find((finding) => finding.file === file && finding.line === line)
        ?? localFindings.find((finding) => finding.file === file);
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
  } else if (checkBudget()) {
    stopAll = true;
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
  const collect = (parsed: any, stageId: string, stage: AiStage, files: string[]) => {
    captureStructured(parsed, stageId, files, localFindingsForCapture());
    const rawFindings = Array.isArray(parsed?.findings) ? parsed.findings : [];
    let accepted = 0;
    for (const raw of rawFindings) {
      const { finding, reason } = validateAiFinding(raw, options.targetDir, model);
      if (finding) {
        const supporting = toStringList(raw?.supportingEvidence);
        const contradicting = toStringList(raw?.contradictingEvidence);
        if (supporting.length || contradicting.length) {
          finding.aiAssessment = {
            status: finding.analysis?.status ?? "needs-manual-verification",
            reason: `AI investigation: ${String(raw?.description ?? "").slice(0, 240)}`,
            supportingEvidence: supporting,
            contradictingEvidence: contradicting,
          };
        }
        result.findings.push(finding);
        accepted += 1;
      } else {
        result.droppedFindings.push({
          file: String(raw?.file ?? ""),
          line: Number(raw?.line ?? 0),
          reason: reason ?? "invalid",
        });
      }
    }
    result.stages.push({ id: stageId, stage, status: "completed", findings: accepted, error: null, files });
  };

  const reviewBatch = async (batch: ContextBatch, stage: AiStage, user: string, stageId: string) => {
    const startedAt = new Date().toISOString();
    progress(`${stageId} (${batch.files.length} file(s))`);
    if (resumed.has(stageId)) {
      result.stages.push({ id: stageId, stage, status: "completed", findings: 0, error: null, files: batch.files });
      return;
    }
    persistStage?.(makeStageRecord({ id: stageId, type: stage, status: "running", files: batch.files, findings: [], startedAt, completedAt: null, error: null, errorClass: null }));
    try {
      let text = await runTransport({ system: SYSTEM_PROMPT, user, stage, stageId });
      recordTransmission(batch.files);
      let parsed = parseJsonObject(text);
      const firstParsed = parsed;
      if (parsed) {
        const requested = Array.isArray(parsed.contextRequests) ? parsed.contextRequests : [];
        const allowed = requested.filter((item: any) => typeof item?.file === "string").slice(0, 4);
        if (allowed.length > 0 && result.contextRetrievals.length < 32 && !stopAll && !checkBudget()) {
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
          if (blocks.length > 0 && !stopAll && !checkBudget()) {
            const followUser = `${user}\n\nRequested repository context (bounded, redacted, read-only):\n${blocks.join("\n\n")}\n\nNow return the final JSON result for this stage.`;
            text = await runTransport({ system: SYSTEM_PROMPT, user: followUser, stage, stageId: `${stageId}:context` });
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
        persistStage?.(makeStageRecord({ id: stageId, type: stage, status: "failed", files: batch.files, findings: [], startedAt, completedAt: new Date().toISOString(), error: "response was not valid JSON", errorClass: "unusable_output" }));
        return;
      }
      const before = result.findings.length;
      collect(parsed, stageId, stage, batch.files);
      const accepted = result.findings.length - before;
      const stageFindings = result.findings.slice(before);
      persistStage?.(makeStageRecord({ id: stageId, type: stage, status: "completed", files: batch.files, findings: stageFindings, startedAt, completedAt: new Date().toISOString(), error: null, errorClass: null }));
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
      persistStage?.(makeStageRecord({ id: stageId, type: stage, status: classified.status, files: batch.files, findings: [], startedAt, completedAt: new Date().toISOString(), error: classified.message, errorClass: classified.errorClass }));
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
      if (!stopAll && checkBudget()) stopAll = true;
      if (stopAll || budgetStopReason) {
        result.stages.push({ id: stageId, stage: "module", status: "pending", findings: 0, error: null, files: batch.files });
        persistStage?.(makeStageRecord({ id: stageId, type: "module", status: "pending", files: batch.files, findings: [], startedAt: null, completedAt: null, error: null, errorClass: null }));
        continue;
      }
      cyclesRun = Math.max(cyclesRun, cycle);
      await reviewBatch(batch, "module", modulePrompt(batch, result.architecture, dotnetContext, options.semanticGraph, options.dataflow), stageId);
    } finally {
      currentCycle = null;
    }
  }
  result.budget.cyclesRun = cyclesRun;

  if (!stopAll && batches.length > 1) {
    const stageId = "ai:reconciliation";
    if (resumed.has(stageId)) {
      result.stages.push({ id: stageId, stage: "reconciliation", status: "completed", findings: 0, error: null, files: [] });
    } else if (checkBudget()) {
      stopAll = true;
      result.stages.push({ id: stageId, stage: "reconciliation", status: "pending", findings: 0, error: null, files: [] });
      persistStage?.(makeStageRecord({ id: stageId, type: "reconciliation", status: "pending", files: [], findings: [], startedAt: null, completedAt: null, error: null, errorClass: null }));
    } else {
      const startedAt = new Date().toISOString();
      persistStage?.(makeStageRecord({ id: stageId, type: "reconciliation", status: "running", files: [], findings: [], startedAt, completedAt: null, error: null, errorClass: null }));
      const edgeLines = dotnetContext.edges.slice(0, 80).map((edge) => `- ${edge.from} --${edge.relation}--> ${edge.target} (${edge.confidence})`);
      const controlLines = dotnetContext.authControls.slice(0, 40).map((control) => `- ${control.file}:${control.line} [${control.kind}] ${control.evidence}`);
      const findingLines = result.findings.slice(0, 80).map((finding) => `- ${finding.file}:${finding.line} ${finding.severity} ${finding.title}`);
      const user = [
        result.architecture ? `Architecture summary: ${result.architecture.summary}` : "",
        "Reconcile findings across all module batches. Connect findings in the same data/execution flow, look for security controls located in other files, and revise potential authorization/tenant findings only with concrete evidence.",
        "Do not treat a method name or attribute alone as proof. Keep uncertainty explicit when relationships are unresolved.",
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
          collect(parsed, stageId, "reconciliation", []);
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
    const investigationFiles = index.files.filter((file) => related.has(file.path));
    if (investigationFiles.length > 0) {
      const [batch] = planContextBatches(
        { ...index, files: investigationFiles },
        { maxFilesPerBatch: 8, maxCharsPerBatch: 60_000, maxBatches: 2 },
      );
      if (batch) {
        const stageId = "ai:investigation";
        if (resumed.has(stageId)) {
          result.stages.push({ id: stageId, stage: "investigation", status: "completed", findings: 0, error: null, files: batch.files });
        } else if (checkBudget()) {
          stopAll = true;
          result.stages.push({ id: stageId, stage: "investigation", status: "pending", findings: 0, error: null, files: batch.files });
          persistStage?.(makeStageRecord({ id: stageId, type: "investigation", status: "pending", files: batch.files, findings: [], startedAt: null, completedAt: null, error: null, errorClass: null }));
        } else {
          const startedAt = new Date().toISOString();
          persistStage?.(makeStageRecord({ id: stageId, type: "investigation", status: "running", files: batch.files, findings: [], startedAt, completedAt: null, error: null, errorClass: null }));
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
              collect(parsed, stageId, "investigation", batch.files);
              const invFindings = result.findings.slice(beforeInv);
              persistStage?.(makeStageRecord({ id: stageId, type: "investigation", status: "completed", files: batch.files, findings: invFindings, startedAt, completedAt: new Date().toISOString(), error: null, errorClass: null }));
            } else {
              result.stages.push({ id: stageId, stage: "investigation", status: "failed", findings: 0, error: "response was not valid JSON", files: batch.files });
              persistStage?.(makeStageRecord({ id: stageId, type: "investigation", status: "failed", files: batch.files, findings: [], startedAt, completedAt: new Date().toISOString(), error: "response was not valid JSON", errorClass: "unusable_output" }));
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
            persistStage?.(makeStageRecord({ id: stageId, type: "investigation", status: classified.status, files: batch.files, findings: [], startedAt, completedAt: new Date().toISOString(), error: classified.message, errorClass: classified.errorClass }));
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
  };

  const failed = result.stages.filter((stage) => stage.status === "failed" || stage.status === "unknown");
  const completed = result.stages.filter((stage) => stage.status === "completed");
  result.status = completed.length === 0 ? "failed" : failed.length > 0 ? "partial" : "completed";
  const nonUserDeferred = result.coverage.deferredFiles.some((entry) => entry.reason !== "user-deferred");
  if (result.status === "completed" && (result.coverage.pendingFiles.length > 0 || nonUserDeferred)) result.status = "partial";
  if (failed.length > 0 && !result.error) result.error = failed[0].error;
  return result;
}
