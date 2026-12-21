/* eslint-disable @typescript-eslint/no-explicit-any -- scanner/AI JSON is untrusted and validated at runtime */
// src/lib/security-tools/orchestrator.ts
/**
 * Local security scan orchestrator.
 *
 * One run = a batch plan executed with failure isolation:
 *   native:rules (+ deterministic cross-file dataflow) -> external:<tool>... -> ai:review -> correlation
 *
 * Every completed batch is written to the durable local journal before the next
 * one starts. A failure in one engine never discards another engine's results,
 * and a scanner that could not run is reported as `unavailable` / `skipped`,
 * never as a clean scan.
 */

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type {
  BatchRecord,
  NormalizedFinding,
  RunStatus,
  ScanFingerprint,
  ScanProfile,
  ScanRunSummary,
  ScannerResult,
  ToolId,
} from "./types.ts";
import { discoverTool, trivyDatabasePresent } from "./tool-discovery.ts";
import { TOOL_DESCRIPTORS, TOOL_VERSION_PROBES, runsHistoryScan } from "./registry.ts";
import { resolveEnginesForScan } from "./scan-planner.ts";
import { runSemgrep } from "./adapters/semgrep.ts";
import { runTrivy } from "./adapters/trivy.ts";
import { runGitleaks } from "./adapters/gitleaks.ts";
import { runOsvScanner } from "./adapters/osv-scanner.ts";
import { runBandit } from "./adapters/bandit.ts";
import { runGosec } from "./adapters/gosec.ts";
import { runEslintPluginSecurity } from "./adapters/eslint-plugin-security.ts";
import { runCheckov } from "./adapters/checkov.ts";
import { defaultKevCachePath, enrichFindingsWithKev, readKevCatalog } from "./kev-enrichment.ts";
import { correlateFindings } from "./finding-correlator.ts";
import { mapWithConcurrency, planConcurrency, snapshotResources } from "./resource-manager.ts";
import { LocalJournal, readJournal, checkResumeCompatibility, defaultJournalRoot, type StageArchitecture } from "./local-journal.ts";
import { AI_PROMPT_VERSION, type AiTransport, type AiAnalysisResult } from "./ai-analysis.ts";
import { reconcileAiFindings, type AiReconciliationResult } from "./ai-reconciliation.ts";
import { runProcess } from "./process-runner.ts";
import { buildFinding } from "./normalize.ts";
import { computeWorkspaceSnapshot, databaseRevisionFingerprint } from "./scan-snapshot.ts";
import { buildScanCoverageManifest, applyCoverageOutcome } from "./coverage.ts";
import { buildRepositoryContextIndex, type RepositoryContextIndex } from "./ai-context.ts";
import { buildSemanticProjectGraph, type SemanticGraph } from "./semantic-graph.ts";
import { analyzeDotnetDataflow, dataflowFindingsToNormalized, type DataflowAssessment, type DataflowResult } from "./taint-analysis.ts";
import { analyzeEcosystemDataflow, mergeDataflowResults } from "./ecosystem-dataflow.ts";
import { applyNuGetReachability, buildNuGetDependencyGraph, type NuGetDependencyGraph } from "./nuget.ts";
import { atomicWriteJson } from "./sync-receipt.ts";

const VERSION_PROBES: Record<ToolId, string[]> = TOOL_VERSION_PROBES;

export interface ScanOptions {
  targetDir: string;
  profile?: ScanProfile;
  /** Strict offline: no network use, no AI, database updates refused. */
  offline?: boolean;
  /** Request AI analysis. Refused together with `offline`. */
  ai?: boolean;
  /** Operator authorization for source-code transmission. Required for AI work. */
  aiConsent?: boolean;
  journalRoot?: string;
  runId?: string;
  resume?: boolean;
  semgrepRules?: string | null;
  /** Scan git history for secrets (deep profiles do this by default). */
  history?: boolean;
  /** Explicit engine selection (`auto`, `none` or a comma list). Omitted keeps profile defaults. */
  engines?: string | string[] | null;
  /** Optional local CISA KEV catalog cache; defaults to <toolRoot>/.codrevia-tools/cache/kev. Never downloaded here. */
  kevCatalogPath?: string | null;
  timeoutMs?: number;
  /** Cooperative cancellation signal forwarded to external scanner processes. */
  signal?: AbortSignal;
  concurrency?: number;
  /** Project root used to find `.codrevia-tools/bin` (defaults to cwd). */
  toolRoot?: string;
  /** Skip the native deterministic engine (external-only probing). */
  skipNative?: boolean;
  /**
   * Where AI stages run. The CLI passes a server-side transport so the project's
   * configured provider and credential are used and no local key is needed.
   * Omitted = the local provider transport.
   */
  aiTransport?: AiTransport;
  /** AI continuation budgets: batches per cycle, cycles, requests, time, tokens. */
  aiMaxBatches?: number;
  aiMaxCycles?: number;
  aiMaxRequests?: number;
  aiMaxDurationMs?: number;
  aiMaxTokens?: number;
  /** Explicit cumulative input token budget for AI evaluation (defaults to the general 2,000,000 default). */
  aiMaxInputTokens?: number;
  /** Explicit cumulative output token budget for AI evaluation (defaults to 3,000). */
  aiMaxOutputTokens?: number;
  /** Exact input token counter used before generation. Required when GEMINI_API_KEY is absent (fail-closed). */
  aiCountInputTokens?: (system: string, user: string) => Promise<number>;
  /** Model context budget for deterministic AI context construction. */
  aiMaxContextTokens?: number;
  aiReservedOutputTokens?: number;
  aiPromptOverheadTokens?: number;
  aiChunkOverlapLines?: number;
  /** Explicitly let the operator defer remaining eligible files at a budget stop. */
  aiDeferRemaining?: boolean;
  /** Accepted AI configuration identity persisted in the continuation ledger. */
  aiConfigRevision?: number | null;
  aiProvider?: string | null;
  aiModel?: string | null;
  onProgress?: (event: { batchId: string; status: string; message?: string }) => void;
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

function versionParts(version: string): [number, number, number] | null {
  const match = version.match(/^(\d+)\.(\d+)\.(\d+)/);
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function belowMinimumVersion(version: string | null, minVersion: string | null): boolean {
  if (!version || !minVersion) return false;
  const actual = versionParts(version);
  const minimum = versionParts(minVersion);
  if (!actual || !minimum) return false;
  for (let index = 0; index < 3; index++) {
    if (actual[index] !== minimum[index]) return actual[index] < minimum[index];
  }
  return false;
}

async function gitCommit(targetDir: string): Promise<string | null> {
  const result = await runProcess({ command: "/usr/bin/git", args: ["rev-parse", "HEAD"], cwd: targetDir, timeoutMs: 15_000, maxOutputBytes: 64 * 1024 });
  if (result.status !== "ok") return null;
  const sha = result.stdout.trim();
  return /^[0-9a-f]{7,40}$/.test(sha) ? sha : null;
}

async function ruleCatalogFingerprint(): Promise<string> {
  const { SECURITY_RULES } = await import("../reviewer-core/security-rules.ts");
  return sha256(SECURITY_RULES.map((rule) => rule.id).join(",")).slice(0, 32);
}

function emptyBatch(id: string, kind: BatchRecord["kind"], tool: ToolId | null): BatchRecord {
  return {
    id,
    kind,
    tool,
    status: "pending",
    startedAt: null,
    completedAt: null,
    durationMs: null,
    findings: 0,
    error: null,
    warnings: [],
  };
}

function nativeToNormalized(targetDir: string, nativeFindings: any[]): NormalizedFinding[] {
  const out: NormalizedFinding[] = [];
  for (const item of nativeFindings) {
    const finding = buildFinding({
      source: "native",
      tool: "codrevia-native",
      toolVersion: null,
      toolRuleId: item?.ruleId ?? null,
      nativeRuleId: item?.ruleId ?? null,
      targetDir,
      file: String(item?.file ?? ""),
      line: Number(item?.line ?? 1),
      endLine: Number(item?.endLine ?? 0) || undefined,
      severity: ["critical", "high", "medium", "low", "info"].includes(item?.severity) ? item.severity : "medium",
      confidence: ["high", "medium", "low"].includes(item?.confidence) ? item.confidence : "medium",
      cwe: Array.isArray(item?.cwe) ? item.cwe : [],
      cve: Array.isArray(item?.cve) ? item.cve : [],
      title: String(item?.title ?? item?.ruleId ?? "security finding"),
      description: String(item?.explanation ?? item?.title ?? ""),
      remediation: typeof item?.remediation === "string" ? item.remediation : null,
      references: Array.isArray(item?.references) ? item.references : [],
      raw: { source: item?.source ?? "scanner", subcategory: item?.subcategory ?? null },
    });
    if (finding) out.push(finding);
  }
  return out;
}

async function runNativeBatch(targetDir: string, toolRoot: string): Promise<{
  findings: NormalizedFinding[];
  warnings: string[];
  error: string | null;
  scannedFiles: number;
  nativeChecks: number;
  skippedFiles: Array<{ file: string; reason: string }>;
}> {
  const { assessRepository } = await import("../reviewer-core/repo-assessment.ts");
  const report = assessRepository({ targetDir, codreviaRoot: toolRoot, probeExternalScanners: false });
  const findings = nativeToNormalized(targetDir, report.findings ?? []);
  const warnings: string[] = [];
  const skipped = report?.inventory?.skippedFiles;
  if (Array.isArray(skipped) && skipped.length > 0) {
    warnings.push(`${skipped.length} file(s) skipped by the native engine (generated/binary/oversized)`);
  }
  const skippedFiles = Array.isArray(skipped)
    ? skipped
        .filter((entry: any) => entry && typeof entry.path === "string" && !entry.path.endsWith("/"))
        .map((entry: any) => ({ file: String(entry.path), reason: String(entry.reason ?? "skipped") }))
    : [];
  return {
    findings,
    warnings,
    error: null,
    scannedFiles: Number(report?.inventory?.scannedFiles ?? 0),
    nativeChecks: Number(report?.ruleBundle?.deterministicRulesActive ?? 0),
    skippedFiles,
  };
}

const DATAFLOW_CATEGORY_CWES: Record<string, string[]> = {
  "sql-injection": ["CWE-89"],
  ssrf: ["CWE-918"],
  "path-traversal": ["CWE-22", "CWE-23"],
  "file-upload-path": ["CWE-22", "CWE-434"],
  "command-injection": ["CWE-78"],
  "open-redirect": ["CWE-601"],
  xss: ["CWE-79"],
  "idor-tenant": ["CWE-290", "CWE-639", "CWE-863"],
  "broken-function-auth": ["CWE-862", "CWE-306"],
  deserialization: ["CWE-502"],
};

function actionLineRange(targetDir: string, file: string, methodName: string, methodLine: number): [number, number] | null {
  try {
    const lines = readFileSync(join(targetDir, file), "utf8").split(/\r?\n/);
    const startIndex = Math.max(0, methodLine - 3);
    let declarationIndex = -1;
    for (let i = startIndex; i < Math.min(lines.length, methodLine + 4); i += 1) {
      if (new RegExp(`\\b${methodName}\\s*\\(`).test(lines[i])) {
        declarationIndex = i;
        break;
      }
    }
    if (declarationIndex < 0) return [methodLine, methodLine];
    let depth = 0;
    let opened = false;
    for (let i = declarationIndex; i < lines.length; i += 1) {
      for (const char of lines[i]) {
        if (char === "{") {
          depth += 1;
          opened = true;
        } else if (char === "}") depth -= 1;
      }
      if (opened && depth <= 0) return [declarationIndex + 1, i + 1];
      if (!opened && /;\s*$/.test(lines[i])) return [declarationIndex + 1, i + 1];
    }
    return [declarationIndex + 1, lines.length];
  } catch {
    return null;
  }
}

function findingGuardedByAssessment(finding: NormalizedFinding, assessment: DataflowAssessment, targetDir: string): boolean {
  if (assessment.status !== "not-exploitable") return false;
  const cwes = DATAFLOW_CATEGORY_CWES[assessment.category] ?? [];
  if (!finding.cwe.some((cwe) => cwes.includes(cwe))) return false;
  if (finding.file === assessment.file && Math.abs(finding.line - assessment.line) <= 2) return true;
  if (typeof assessment.endpoint === "string") {
    const match = assessment.endpoint.match(/^(.*):(\d+):([A-Za-z_][A-Za-z0-9_]*)$/);
    if (match && match[1] === finding.file) {
      const range = actionLineRange(targetDir, match[1], match[3], Number(match[2]));
      if (range && finding.line >= range[0] && finding.line <= range[1]) return true;
    }
  }
  return false;
}

export async function runLocalScan(options: ScanOptions): Promise<ScanRunSummary> {
  const targetDir = resolve(options.targetDir);
  if (!existsSync(targetDir) || !statSync(targetDir).isDirectory()) {
    throw new Error(`target directory does not exist: ${targetDir}`);
  }
  const profile = options.profile ?? "standard";
  const offline = options.offline ?? false;
  const aiRequested = options.ai ?? false;
  if (offline && aiRequested) {
    throw new Error("offline mode cannot send source code to an AI provider; drop --ai or drop --offline");
  }
  const toolRoot = resolve(options.toolRoot ?? process.cwd());
  const startedAt = new Date().toISOString();
  const limitations: string[] = [];

  const commitSha = await gitCommit(targetDir);
  if (!commitSha) limitations.push("no git commit detected; resume is limited to the rule/tool and snapshot fingerprint");
  const workspaceSnapshot = computeWorkspaceSnapshot(targetDir);
  if (workspaceSnapshot.truncated) limitations.push("workspace snapshot reached its file-safety cap; resume may not detect every change");
  if (!workspaceSnapshot.gitStatusIncluded) limitations.push("git status could not be read; snapshot covers filesystem files only");
  const databaseRevisions = databaseRevisionFingerprint(toolRoot);

  // The exact deterministic configuration hash. An AI-only continuation may
  // activate AI only when the saved run used precisely this configuration.
  const aiDisabledConfigHash = sha256(JSON.stringify({ profile, offline, ai: false, semgrepRules: options.semgrepRules ?? null, engines: options.engines ?? null })).slice(0, 32);
  let preloadedJournal: ReturnType<typeof readJournal> = null;
  if (options.resume) {
    if (!options.runId) throw new Error("resume needs an explicit --run-id");
    preloadedJournal = readJournal(options.runId, options.journalRoot);
    if (!preloadedJournal) throw new Error(`no local journal found for run ${options.runId}`);
  }
  // Explicit AI-only continuation: the saved run is deterministic and the only
  // supported configuration change is enabling AI. Normal resume stays strict.
  const aiOnlyContinuation = !!preloadedJournal && aiRequested
    && (preloadedJournal.meta.fingerprint.configHash ?? null) === aiDisabledConfigHash;
  let savedSummary: any = null;
  if (aiOnlyContinuation) {
    if (!options.aiConsent) throw new Error("AI-only continuation requires explicit --ai-consent");
    if (resolve(preloadedJournal!.meta.targetDir) !== targetDir) {
      throw new Error(`AI-only continuation target changed: journal ${preloadedJournal!.meta.targetDir} vs current ${targetDir}`);
    }
    try {
      savedSummary = JSON.parse(readFileSync(join(preloadedJournal!.path, "summary.json"), "utf8"));
    } catch {
      savedSummary = null;
    }
  }

  let analysisIndex: RepositoryContextIndex | null = null;
  let semanticGraph: SemanticGraph | null = null;
  let dataflow: DataflowResult | null = null;
  let dependencyGraph: NuGetDependencyGraph | null = null;
  let dataflowFindings: NormalizedFinding[] = [];
  if (!aiOnlyContinuation) {
    try {
      analysisIndex = buildRepositoryContextIndex(targetDir);
      const graphFiles = analysisIndex.files.map((file) => ({ path: file.path, content: file.content }));
      semanticGraph = buildSemanticProjectGraph(graphFiles);
      const dotnetDataflow = analyzeDotnetDataflow(graphFiles);
      const ecosystemDataflow = analyzeEcosystemDataflow(graphFiles);
      // Normalize ecosystem dataflow endpoints into the semantic graph so that
      // architecture/module stages receive the real endpoint metadata (21 endpoints)
      // instead of the empty semantic-graph endpoint collection.
      if (semanticGraph && ecosystemDataflow.endpoints) {
        const existingKeys = new Set(semanticGraph.endpoints.map((e) => `${e.file}:${e.line}:${e.httpMethod}:${e.route}`));
        for (const ep of ecosystemDataflow.endpoints) {
          const key = `${ep.file}:${ep.line}:${ep.httpMethod}:${ep.route}`;
          if (existingKeys.has(key)) continue;
          existingKeys.add(key);
          semanticGraph.endpoints.push({
            id: `df:${ep.file}:${ep.line}`,
            file: ep.file,
            line: ep.line,
            method: ep.method,
            route: ep.route,
            httpMethod: ep.httpMethod,
            kind: ep.kind as any,
            language: ep.language === "csharp" ? "csharp" : ep.language === "python" ? "python" : ep.language === "javascript" ? "javascript" : "typescript",
            framework: ep.framework,
            attributes: [],
            inheritedAttributes: [],
            effectiveAuthorization: ep.effectiveAuthorization,
            authEvidence: [],
            parameters: [],
            project: null,
          });
        }
        semanticGraph.stats.endpoints = semanticGraph.endpoints.length;
      }
      dataflow = mergeDataflowResults(dotnetDataflow, ecosystemDataflow);
      dependencyGraph = buildNuGetDependencyGraph(graphFiles);
      dataflowFindings = dataflowFindingsToNormalized(targetDir, dataflow);
      if (semanticGraph.stats.unresolvedRelationships > 0) {
        limitations.push(`semantic project graph: ${semanticGraph.stats.relationships} relationship(s), ${semanticGraph.stats.resolvedRelationships} resolved, ${semanticGraph.stats.unresolvedRelationships} unresolved (kept explicit)`);
      }
      if (dataflow.findings.length > 0) {
        limitations.push(`deterministic dataflow: ${dataflow.findings.length} evidence-backed finding(s), ${dataflow.assessments.filter((a) => a.status === "not-exploitable").length} guarded path assessment(s); no runtime proof`);
      }
      if (dependencyGraph.stats.unresolved > 0) {
        limitations.push(`NuGet dependency graph: ${dependencyGraph.stats.unresolved} unresolved package/project reference(s); dependency presence does not prove exploitability`);
      }
    } catch (error) {
      limitations.push(`semantic analysis stage failed: ${error instanceof Error ? error.message : String(error)}; source-text graph/dataflow results are unavailable for this run`);
    }
  } else {
    // AI-only continuation reuses the deterministic evidence saved by the
    // original run. No graph, dataflow or scanner work is repeated.
    try {
      semanticGraph = JSON.parse(readFileSync(join(preloadedJournal!.path, "semantic-graph.json"), "utf8")) as SemanticGraph;
    } catch {
      if (preloadedJournal!.meta.fingerprint.semanticGraphFingerprint) {
        throw new Error("AI-only continuation blocked: saved semantic-graph.json is missing or unreadable");
      }
    }
    try {
      dataflow = JSON.parse(readFileSync(join(preloadedJournal!.path, "dataflow.json"), "utf8")) as DataflowResult;
    } catch {
      dataflow = null;
    }
    try {
      dependencyGraph = JSON.parse(readFileSync(join(preloadedJournal!.path, "dependencies.json"), "utf8")) as NuGetDependencyGraph;
    } catch {
      if (preloadedJournal!.meta.fingerprint.dependencyGraphFingerprint) {
        throw new Error("AI-only continuation blocked: saved dependencies.json is missing or unreadable");
      }
    }
    limitations.push("AI-only continuation: deterministic scanners reuse the saved run; only AI stages run");
  }

  const selection = resolveEnginesForScan({ targetDir, profile, engines: options.engines ?? null });
  const toolIds = selection.engines;
  if (selection.selectionMode === "auto") {
    limitations.push(`engine selection: auto → ${toolIds.join(", ") || "none"}`);
  } else if (selection.selectionMode === "explicit") {
    limitations.push(`engine selection: explicit → ${toolIds.join(", ") || "none"}`);
  } else if (selection.selectionMode === "none") {
    limitations.push("engine selection: none → external scanners disabled for this run");
  }

  const discoveries = await Promise.all(
    TOOL_DESCRIPTORS.filter((descriptor) => toolIds.includes(descriptor.id)).map((descriptor) =>
      discoverTool(descriptor, VERSION_PROBES[descriptor.id], { rootDir: toolRoot }),
    ),
  );
  const toolVersions: Record<string, string | null> = {};
  for (const descriptor of TOOL_DESCRIPTORS) toolVersions[descriptor.id] = null;
  for (const discovered of discoveries) toolVersions[discovered.descriptor.id] = discovered.version;
  for (const discovered of discoveries) {
    const pin = discovered.descriptor.pinnedVersion;
    const actual = discovered.version;
    if (pin && actual && actual !== pin) {
      limitations.push(`${discovered.descriptor.id} actual version ${actual} differs from registry pin ${pin} (selected ${discovered.path}; pin unchanged, not silently repinned)`);
    } else if (pin && !actual && discovered.path) {
      limitations.push(`${discovered.descriptor.id} version could not be probed for ${discovered.path}; registry pin ${pin}`);
    }
  }

  const fingerprint: ScanFingerprint = {
    commitSha,
    profile,
    ruleCatalog: await ruleCatalogFingerprint(),
    toolVersions,
    configHash: sha256(JSON.stringify({ profile, offline, ai: aiRequested, semgrepRules: options.semgrepRules ?? null, engines: options.engines ?? null })).slice(0, 32),
    snapshotId: workspaceSnapshot.snapshotId,
    databaseRevisions,
    aiPromptVersion: AI_PROMPT_VERSION,
    semanticGraphFingerprint: semanticGraph?.fingerprint ?? null,
    dependencyGraphFingerprint: dependencyGraph?.fingerprint ?? null,
  };

  const coverageManifest = buildScanCoverageManifest({
    targetDir,
    selectedEngines: toolIds,
    aiRequested,
    aiConsent: !!options.aiConsent,
    skipNative: !!options.skipNative,
  });
  coverageManifest.snapshotId = workspaceSnapshot.snapshotId;

  let resumedBatches = new Set<string>();
  let resumedBatchFindings: Record<string, NormalizedFinding[]> = {};
  let resumedStageIds = new Set<string>();
  let baselineAiFindings: NormalizedFinding[] = [];
  let resumedArchitecture: StageArchitecture | null = null;
  let aiResult: AiAnalysisResult | null = null;
  let journal: LocalJournal;

  if (options.resume) {
    if (!options.runId) throw new Error("resume needs an explicit --run-id");
    const loaded = preloadedJournal ?? readJournal(options.runId, options.journalRoot);
    if (!loaded) throw new Error(`no local journal found for run ${options.runId}`);
    if (aiOnlyContinuation) {
      if (!["completed", "completed_with_warnings"].includes(loaded.meta.status)) {
        throw new Error(`AI-only continuation requires a completed deterministic run; saved status is ${loaded.meta.status}`);
      }
      if (!options.skipNative && loaded.batches["native:rules"]?.status !== "completed") {
        throw new Error("AI-only continuation requires a completed deterministic run; native:rules batch is not completed");
      }
      if (!existsSync(join(loaded.path, "canonical-findings.json"))) {
        throw new Error("AI-only continuation requires the saved deterministic findings; canonical-findings.json is missing");
      }
    }
    const compatibility = checkResumeCompatibility(loaded, fingerprint, {
      allowSnapshotDrift: !aiOnlyContinuation,
      allowAiActivation: aiOnlyContinuation,
      aiDisabledConfigHash,
      strictScanIdentity: aiOnlyContinuation,
    });
    if (!compatibility.compatible) {
      throw new Error(`cannot resume run ${options.runId}: ${compatibility.reasons.join("; ")}`);
    }
    if (aiOnlyContinuation && !compatibility.aiOnlyActivation) {
      throw new Error(`cannot resume run ${options.runId}: the saved run is not a deterministic configuration that can receive AI-only continuation`);
    }
    resumedBatches = new Set(compatibility.completedBatchIds);
    resumedBatchFindings = loaded.findingsByBatch;
    resumedBatches.delete("ai:review");
    resumedBatches.delete("correlation:dedupe");
    const stages = loaded.stages ?? {};
    const completedStages = Object.values(stages).filter((stage) => stage.status === "completed");
    const currentIndex = buildRepositoryContextIndex(targetDir);
    const currentHashes = new Map(currentIndex.files.map((file) => [file.path, file.sha256]));
    const reusableStages = completedStages.filter((stage) => {
      if (!compatibility.snapshotChanged) return true;
      if (!stage.promptVersion || stage.promptVersion !== AI_PROMPT_VERSION) return false;
      if (stage.id === "ai:architecture") return false;
      if (stage.type !== "module" && stage.type !== "investigation") return false;
      if (!stage.fileHashes || Object.keys(stage.fileHashes).length !== stage.files.length) return false;
      if (!stage.files.every((file) => currentHashes.has(file) && currentHashes.get(file) === stage.fileHashes?.[file])) return false;
      if (stage.contextFileHashes) {
        for (const [file, hash] of Object.entries(stage.contextFileHashes)) {
          if (!currentHashes.has(file) || currentHashes.get(file) !== hash) return false;
        }
      }
      return true;
    });
    if (compatibility.snapshotChanged) {
      resumedBatches = new Set([...resumedBatches].filter((id) => !/^(?:native|external|correlation):/.test(id)));
      limitations.push("workspace snapshot changed: completed whole-tree scanner batches will rerun; unchanged AI module stages are reused by file hash");
    }
    if ((loaded.meta.fingerprint.semanticGraphFingerprint ?? null) !== (fingerprint.semanticGraphFingerprint ?? null)) {
      limitations.push("semantic project graph changed: graph-dependent analysis and affected AI stages are recomputed; unchanged AI module stages are reused by file hash");
    }
    if ((loaded.meta.fingerprint.dependencyGraphFingerprint ?? null) !== (fingerprint.dependencyGraphFingerprint ?? null)) {
      limitations.push("dependency graph changed: dependency reachability is recomputed; unrelated AI module stages are reused");
    }
    resumedStageIds = new Set(reusableStages.map((stage) => stage.id));
    baselineAiFindings = reusableStages.flatMap((stage) => stage.findings ?? []);
    const architectureStage = stages["ai:architecture"];
    if (resumedStageIds.has("ai:architecture") && architectureStage?.status === "completed") {
      resumedArchitecture = architectureStage.architecture ?? null;
    }
    if (!compatibility.snapshotChanged) {
      try {
        const transmissionPath = join(loaded.path, "ai-transmission.json");
        if (existsSync(transmissionPath)) {
          const transmission = JSON.parse(readFileSync(transmissionPath, "utf8"));
          const legacyStages = Array.isArray(transmission?.stages) ? transmission.stages : [];
          const legacyCompleted = legacyStages.filter((stage: any) => stage?.status === "completed" && typeof stage?.id === "string");
          for (const stage of legacyCompleted) {
            resumedStageIds.add(stage.id);
          }
          const aiBatchFindings = loaded.findingsByBatch["ai:review"] ?? [];
          if (Object.keys(stages).length === 0 || baselineAiFindings.length < aiBatchFindings.length) {
            const merged: NormalizedFinding[] = [];
            const seen = new Set<string>();
            for (const finding of [...aiBatchFindings, ...baselineAiFindings]) {
              if (seen.has(finding.fingerprint)) continue;
              seen.add(finding.fingerprint);
              merged.push(finding);
            }
            baselineAiFindings = merged;
          }
          if (Object.keys(stages).length === 0) {
            limitations.push(`legacy run: ${legacyCompleted.length} completed AI stage(s) reused, ${baselineAiFindings.length} baseline AI finding(s) preserved`);
          }
        }
      } catch {
        // ignore unreadable transmission file
      }
    }
    if (Object.keys(stages).length > 0 && completedStages.length > 0) {
      const invalidated = completedStages.length - reusableStages.length;
      limitations.push(`resumed AI stages: ${reusableStages.length} reused${invalidated > 0 ? `, ${invalidated} invalidated by content hash` : ""}, ${Object.values(stages).filter((s) => s.status !== "completed").length} pending/failed`);
    }
    if (resumedStageIds.has("ai:architecture") && !resumedArchitecture) {
      limitations.push("architecture context was not recorded by the earlier run; resumed AI stages continue without it");
    }
    journal = new LocalJournal(
      resolve(options.journalRoot ?? defaultJournalRoot()),
      {
        ...loaded.meta,
        profile,
        updatedAt: new Date().toISOString(),
        ...(aiOnlyContinuation ? { aiEnabled: aiRequested } : {}),
        ...(compatibility.snapshotChanged ? { fingerprint, commitSha } : {}),
      },
      loaded.events,
    );
    if (aiOnlyContinuation) {
      // Restore the original ledger when it exists; initialize it once with the
      // exact limits and accepted AI config identity when it is still absent.
              const { createHash } = await import("node:crypto");
        const compatKey = createHash("sha256").update(`${options.aiModel ?? ""}|${options.aiMaxInputTokens ?? 2_000_000}|${options.aiMaxOutputTokens ?? 3_000}|${options.aiConfigRevision ?? ""}`).digest("hex");
        journal.restoreBudgetLedger(
        journal.runId,
        options.aiMaxInputTokens ?? 2_000_000,
        options.aiMaxOutputTokens ?? 3_000,
        {
          configRevision: options.aiConfigRevision ?? null,
          provider: options.aiProvider ?? null,
          model: options.aiModel ?? null,
          estimateCompatibilityKey: compatKey,
        },
      );
    }
    journal.recordResume();
    limitations.push(`resumed run ${options.runId}: ${resumedBatches.size} completed batch(es) reused`);
  } else {
    journal = LocalJournal.start({
      runId: options.runId,
      root: options.journalRoot,
      targetDir,
      profile,
      offline,
      aiEnabled: aiRequested,
      commitSha,
      fingerprint,
    });
  }

  const batches: BatchRecord[] = [];
  const scanners: ScannerResult[] = [];
  const allFindings: NormalizedFinding[] = [];
  const completedFindings = new Map<string, NormalizedFinding[]>();
  const report = (batch: BatchRecord, message?: string) => options.onProgress?.({ batchId: batch.id, status: batch.status, message });

  const runBatch = async (
    id: string,
    kind: BatchRecord["kind"],
    tool: ToolId | null,
    execute: () => Promise<{ findings: NormalizedFinding[]; warnings?: string[]; error?: string | null }>,
    persistFindings = true,
    eventFindingsCount?: number,
  ) => {
    const batch = emptyBatch(id, kind, tool);
    batches.push(batch);
    if (aiOnlyContinuation && id !== "correlation:dedupe" && id !== "ai:review" && !resumedBatches.has(id)) {
      throw new Error(`AI-only continuation blocked: deterministic batch ${id} is not completed in the saved run`);
    }
    if (resumedBatches.has(id)) {
      const saved = resumedBatchFindings[id] ?? [];
      batch.status = "completed";
      batch.findings = saved.length;
      batch.completedAt = new Date().toISOString();
      batch.warnings = ["reused from the local journal"];
      allFindings.push(...saved);
      completedFindings.set(id, saved);
      report(batch, "reused");
      return;
    }
    batch.status = "running";
    batch.startedAt = new Date().toISOString();
    report(batch, "started");
    journal.append({
      eventId: `${journal.runId}:${id}:started:${batch.startedAt}`,
      at: batch.startedAt,
      type: "batch_started",
      batchId: id,
    });
    try {
      const result = await execute();
      batch.findings = result.findings.length;
      batch.warnings = result.warnings ?? [];
      batch.error = result.error ?? null;
      batch.status = "completed";
      batch.completedAt = new Date().toISOString();
      batch.durationMs = Date.parse(batch.completedAt) - Date.parse(batch.startedAt);
      allFindings.push(...result.findings);
      completedFindings.set(id, result.findings);
      journal.completeBatch(batch, persistFindings ? result.findings : [], eventFindingsCount ?? result.findings.length);
      report(batch, "completed");
    } catch (error) {
      batch.status = "failed";
      batch.error = error instanceof Error ? error.message : String(error);
      batch.completedAt = new Date().toISOString();
      batch.durationMs = batch.startedAt ? Date.parse(batch.completedAt) - Date.parse(batch.startedAt) : null;
      journal.failBatch(batch);
      limitations.push(`batch ${id} failed: ${batch.error}`);
      report(batch, "failed");
    }
  };

  let filesScanned = 0;
  let nativeChecks = 0;
  let nativeSkippedFiles: Array<{ file: string; reason: string }> = [];
  if (aiOnlyContinuation && savedSummary) {
    filesScanned = typeof savedSummary.filesScanned === "number" ? savedSummary.filesScanned : 0;
    nativeChecks = typeof savedSummary.nativeChecks === "number" ? savedSummary.nativeChecks : 0;
  }
  if (!options.skipNative) {
    await runBatch("native:rules", "native", null, async () => {
      const native = await runNativeBatch(targetDir, toolRoot);
      filesScanned = native.scannedFiles;
      nativeChecks = native.nativeChecks;
      nativeSkippedFiles = native.skippedFiles;
      const combined = [...native.findings, ...dataflowFindings];
      const warnings = [...native.warnings];
      if (dataflowFindings.length > 0) warnings.push(`deterministic cross-file dataflow added ${dataflowFindings.length} evidence-backed finding(s)`);
      if (dataflow && dataflow.findings.length > 0) warnings.push(`dataflow guard assessment: ${dataflow.assessments.length} guarded/not-exploitable path(s)`);
      return { findings: combined, warnings, error: native.error };
    });
  }

  const resources = snapshotResources(targetDir);
  const plan = planConcurrency(resources, options.concurrency);
  limitations.push(`concurrency: ${plan.reason}`);

  const tempDir = mkdtempSync(join(tmpdir(), "codrevia-scan-"));
  const trivyCache = process.env.CODREVIA_TRIVY_CACHE ?? join(toolRoot, ".codrevia-tools", "cache", "trivy");
  mkdirSync(trivyCache, { recursive: true });

  const versionRejected = new Set<ToolId>();
  for (const discovered of discoveries) {
    if (discovered.path && belowMinimumVersion(discovered.version, discovered.descriptor.minVersion)) {
      versionRejected.add(discovered.descriptor.id);
    }
  }
  const runnable = discoveries.filter((discovered) => discovered.path !== null && !versionRejected.has(discovered.descriptor.id));

  for (const discovered of discoveries) {
    if (!discovered.path) {
      const batch = emptyBatch(`external:${discovered.descriptor.id}`, "external", discovered.descriptor.id);
      batch.status = "skipped";
      batch.warnings = ["binary not found in the Codrevia tool cache or PATH"];
      batches.push(batch);
      scanners.push({
        tool: discovered.descriptor.id,
        status: "unavailable",
        version: null,
        exitCode: null,
        durationMs: 0,
        invocation: "(not run)",
        findings: [],
        error: "scanner binary is not installed",
        warnings: ["this engine did not run; its coverage is missing from the result"],
      });
      limitations.push(`${discovered.descriptor.id} is not installed; its coverage is missing`);
      report(batch, "unavailable");
    } else if (versionRejected.has(discovered.descriptor.id)) {
      const descriptor = discovered.descriptor;
      const message = `${descriptor.id} version ${discovered.version ?? "unknown"} is below the minimum supported version ${descriptor.minVersion}; engine not run`;
      const batch = emptyBatch(`external:${descriptor.id}`, "external", descriptor.id);
      batch.status = "failed";
      batch.completedAt = new Date().toISOString();
      batch.error = message;
      batch.warnings = [message];
      batches.push(batch);
      scanners.push({
        tool: descriptor.id,
        status: "failed",
        version: discovered.version,
        exitCode: null,
        durationMs: 0,
        invocation: "(not run)",
        findings: [],
        error: message,
        warnings: [message],
      });
      limitations.push(`${descriptor.id} failed: ${message}`);
      report(batch, "failed");
    }
  }

  const toRun = aiOnlyContinuation
    ? []
    : runnable.filter((discovered) => !resumedBatches.has(`external:${discovered.descriptor.id}`));
  const externalResults = await mapWithConcurrency(toRun, plan.serializeHeavy ? 1 : plan.limit, async (discovered) => {
    const id = discovered.descriptor.id;
    const batchId = `external:${id}`;
    let scannerResult: ScannerResult;
    const execute = async (): Promise<ScannerResult> => {
      const binary = discovered.path!;
      if (id === "semgrep") {
        return runSemgrep({
          binary,
          version: discovered.version,
          targetDir,
          offline,
          rulesPath: options.semgrepRules ?? null,
          timeoutMs: options.timeoutMs,
          signal: options.signal,
        });
      }
      if (id === "trivy") {
        return runTrivy({
          binary,
          version: discovered.version,
          targetDir,
          cacheDir: trivyCache,
          offline,
          timeoutMs: options.timeoutMs,
          signal: options.signal,
        });
      }
      if (id === "gitleaks") {
        return runGitleaks({
          binary,
          version: discovered.version,
          targetDir,
          reportPath: join(tempDir, `gitleaks-${Date.now()}.json`),
          history: options.history ?? runsHistoryScan(profile),
          timeoutMs: options.timeoutMs,
          signal: options.signal,
        });
      }
      if (id === "osv-scanner") {
        return runOsvScanner({
          binary,
          version: discovered.version,
          targetDir,
          reportPath: join(tempDir, `osv-${Date.now()}.json`),
          offline,
          timeoutMs: options.timeoutMs,
          signal: options.signal,
        });
      }
      if (id === "bandit") {
        return runBandit({ binary, version: discovered.version, targetDir, timeoutMs: options.timeoutMs, signal: options.signal });
      }
      if (id === "gosec") {
        return runGosec({ binary, version: discovered.version, targetDir, timeoutMs: options.timeoutMs, signal: options.signal });
      }
      if (id === "eslint-plugin-security") {
        return runEslintPluginSecurity({ binary, version: discovered.version, targetDir, timeoutMs: options.timeoutMs, signal: options.signal });
      }
      return runCheckov({ binary, version: discovered.version, targetDir, timeoutMs: options.timeoutMs, signal: options.signal });
    };
    try {
      scannerResult = await execute();
    } catch (error) {
      scannerResult = {
        tool: id,
        status: "failed",
        version: discovered.version,
        exitCode: null,
        durationMs: 0,
        invocation: "(not run)",
        findings: [],
        error: error instanceof Error ? error.message : String(error),
        warnings: [],
      };
    }
    return { batchId, scannerResult };
  });

  if (resumedBatches.size > 0) {
    for (const discovered of runnable) {
      const id = `external:${discovered.descriptor.id}`;
      if (!resumedBatches.has(id)) continue;
      const saved = resumedBatchFindings[id] ?? [];
      externalResults.push({
        batchId: id,
        scannerResult: {
          tool: discovered.descriptor.id,
          status: "ok",
          version: discovered.version,
          exitCode: 0,
          durationMs: 0,
          invocation: "(reused from local journal)",
          findings: saved,
          error: null,
          warnings: ["reused from the local journal"],
        },
      });
    }
  }
  if (aiOnlyContinuation) {
    // Never run an external scanner again. A tool that did not complete in the
    // deterministic run keeps its saved status from summary.json.
    for (const discovered of runnable) {
      const id = `external:${discovered.descriptor.id}`;
      if (resumedBatches.has(id)) continue;
      const savedScanner = Array.isArray(savedSummary?.scanners)
        ? savedSummary.scanners.find((entry: any) => entry?.tool === discovered.descriptor.id)
        : null;
      const status = savedScanner?.status === "ok" || savedScanner?.status === "no-findings"
        ? "ok"
        : savedScanner?.status === "failed"
          ? "failed"
          : "skipped";
      externalResults.push({
        batchId: id,
        scannerResult: {
          tool: discovered.descriptor.id,
          status,
          version: savedScanner?.version ?? discovered.version,
          exitCode: savedScanner?.exitCode ?? null,
          durationMs: savedScanner?.durationMs ?? 0,
          invocation: savedScanner?.invocation ?? "(reused from local journal)",
          findings: [],
          error: savedScanner?.error ?? null,
          warnings: savedScanner?.warnings ?? ["reused from the local journal"],
        },
      });
    }
  }

  for (const { batchId, scannerResult } of externalResults) {
    const batch = emptyBatch(batchId, "external", scannerResult.tool);
    batch.status = scannerResult.status === "ok" || scannerResult.status === "no-findings"
      ? "completed"
      : scannerResult.status === "skipped"
        ? "skipped"
        : "failed";
    batch.startedAt = null;
    batch.completedAt = new Date().toISOString();
    batch.durationMs = scannerResult.durationMs;
    batch.findings = scannerResult.findings.length;
    batch.error = scannerResult.error;
    batch.warnings = scannerResult.warnings;
    batches.push(batch);
    scanners.push(scannerResult);
    allFindings.push(...scannerResult.findings);
    if (!aiOnlyContinuation) {
      if (batch.status === "completed") journal.completeBatch(batch, scannerResult.findings);
      else journal.failBatch(batch);
    }
    if (batch.status === "failed") {
      limitations.push(`${scannerResult.tool} failed: ${scannerResult.error ?? "unknown error"}`);
      for (const warning of scannerResult.warnings ?? []) limitations.push(warning);
    }
    if (batch.status === "skipped") limitations.push(`${scannerResult.tool} skipped: ${scannerResult.warnings[0] ?? "not applicable"}`);
    report(batch, batch.status);
  }

  let offlineDatabaseIncomplete = false;
  for (const descriptor of TOOL_DESCRIPTORS) {
    if (!toolIds.includes(descriptor.id) || !descriptor.requiresDatabase) continue;
    if (descriptor.id === "trivy" && offline && !trivyDatabasePresent(toolRoot)) {
      offlineDatabaseIncomplete = true;
      limitations.push("trivy vulnerability database not found in the local cache; offline vulnerability results are incomplete");
    }
  }
  if (offline && toolIds.length === 0) limitations.push("no external engines selected; native checks only");

  let aiStagesIncomplete = false;
  if (aiRequested) {
    if (!options.aiConsent) {
      limitations.push("AI analysis requested without --ai-consent; no source code was transmitted");
    } else if (!options.aiTransport && !process.env.GEMINI_API_KEY) {
      limitations.push("AI analysis was authorized but GEMINI_API_KEY is not set and no server AI transport is available; no AI call was made");
    } else {
      await runBatch("ai:review", "ai", null, async () => {
        const { runAiAnalysis } = await import("./ai-analysis.ts");
        const ai = await runAiAnalysis({
          targetDir,
          runId: journal.runId,
          consent: true,
          localFindings: allFindings,
          model: undefined,
          resumeStageIds: resumedStageIds,
          resumedArchitecture,
          transport: options.aiTransport,
          maxInputTokens: options.aiMaxInputTokens ?? 2_000_000,
          maxOutputTokens: options.aiMaxOutputTokens ?? 3_000,
          countInputTokens: async (system: string, user: string) => {
            if (options.aiCountInputTokens) {
              return options.aiCountInputTokens(system, user);
            }
            if (options.aiTransport) {
              // An injected transport must supply an exact counter before dispatch.
              // Never authorize a request with a character-based estimate.
              throw new Error("input token counting is unavailable for the injected transport; generation blocked (fail-closed)");
            }
            if (!process.env.GEMINI_API_KEY?.trim()) {
              throw new Error("input token counting is unavailable without GEMINI_API_KEY; generation blocked (fail-closed)");
            }
            const { geminiCountTokens } = await import("../reviewer-core/provider-transport.ts");
            const model = process.env.GEMINI_MODEL?.trim() || (await import("../reviewer-core/gemini-model.ts")).DEFAULT_GEMINI_MODEL;
            const result = await geminiCountTokens({ model, system, user });
            return result.totalTokens;
          },
          maxBatches: options.aiMaxBatches,
          maxCycles: options.aiMaxCycles,
          maxRequests: options.aiMaxRequests,
          maxDurationMs: options.aiMaxDurationMs,
          maxTokens: options.aiMaxTokens,
          maxContextTokens: options.aiMaxContextTokens ?? 128_000,
          reservedOutputTokens: options.aiReservedOutputTokens,
          promptOverheadTokens: options.aiPromptOverheadTokens,
          chunkOverlapLines: options.aiChunkOverlapLines,
          explicitDeferRemaining: options.aiDeferRemaining,
          semanticGraph,
          dataflow,
          useGraphForBatching: false,
          dependencyGraph,
          commitSha,
          profile,
          configHash: aiOnlyContinuation ? preloadedJournal!.meta.fingerprint.configHash : fingerprint.configHash,
          journalRoot: options.journalRoot,
          persistStage: (stage) => journal.saveStage(stage),
          onProgress: (message) => options.onProgress?.({ batchId: "ai:review", status: "running", message }),
        });
        aiResult = ai;
        atomicWriteJson(join(journal.dir, "ai-transmission.json"), {
          model: ai.model,
          at: new Date().toISOString(),
          files: ai.transmitted,
          stages: ai.stages,
          droppedFindings: ai.droppedFindings,
        });
        for (const stage of ai.stages) {
          if (stage.status === "failed" || stage.status === "unknown" || stage.status === "pending" || stage.status === "running") {
            aiStagesIncomplete = true;
            limitations.push(`${stage.id} ${stage.status}: ${stage.error ?? ai.budget.exhaustedBy ?? "budget stop"}`);
          }
        }
        if (ai.coverage.pendingFiles.length > 0) {
          limitations.push(`AI deferred ${ai.coverage.pendingFiles.length} pending file(s): ${ai.budget.exhaustedBy ?? "cycle-budget"}`);
        }
        if (ai.droppedFindings.length > 0) {
          limitations.push(`${ai.droppedFindings.length} AI finding(s) dropped: the cited file/line is not in this commit`);
        }
        const merged: NormalizedFinding[] = [];
        const seen = new Set<string>();
        for (const finding of [...baselineAiFindings, ...ai.findings]) {
          if (seen.has(finding.fingerprint)) continue;
          seen.add(finding.fingerprint);
          merged.push(finding);
        }
        if (ai.status === "failed" && merged.length === 0 && baselineAiFindings.length === 0) {
          return { findings: [], warnings: ["AI analysis failed; local scanner findings are preserved"], error: ai.error ?? "AI analysis failed" };
        }
        return {
          findings: merged,
          warnings: ai.status === "partial" ? ["AI analysis partially completed"] : [],
          error: null,
        };
      });
    }
  }

  const kevPath = options.kevCatalogPath ?? defaultKevCachePath(toolRoot);
  let kevCatalog = null;
  if (existsSync(kevPath)) {
    kevCatalog = readKevCatalog(kevPath);
    if (!kevCatalog) limitations.push("local KEV catalog cache could not be validated; KEV enrichment skipped");
  } else if (options.kevCatalogPath) {
    limitations.push("requested KEV catalog cache was not found; KEV enrichment skipped");
  }
  const enrichLocally = (findings: NormalizedFinding[]): NormalizedFinding[] => {
    const result = enrichFindingsWithKev(findings, kevCatalog);
    return result.findings;
  };

  await runBatch(
    "correlation:dedupe",
    "correlation",
    null,
    async () => {
      const correlated = correlateFindings(allFindings);
      return {
        findings: enrichLocally(correlated.findings),
        warnings: correlated.duplicateCount > 0 ? [`${correlated.duplicateCount} duplicate finding(s) merged`] : [],
      };
    },
    // Derived from the other batches: never persisted, so readJournal cannot double count.
    false,
  );

  let correlated = enrichLocally(correlateFindings(allFindings).findings);
  if (dependencyGraph) correlated = applyNuGetReachability(correlated, dependencyGraph);
  if (dataflow && dataflow.assessments.length > 0) {
    const beforeGuard = correlated.length;
    correlated = correlated.filter((finding) => !dataflow!.assessments.some((assessment) => findingGuardedByAssessment(finding, assessment, targetDir)));
    const suppressed = beforeGuard - correlated.length;
    if (suppressed > 0) {
      limitations.push(`deterministic guard reconciliation suppressed ${suppressed} raw scanner finding(s) on guarded paths (retained as not-exploitable dataflow assessments)`);
    }
  }
  const finalAiResult = aiResult as AiAnalysisResult | null;
  if (finalAiResult) {
    for (const finding of correlated) {
      const assessment = finalAiResult.assessments.find((item) =>
        (item.fingerprint && item.fingerprint === finding.fingerprint) || (item.file === finding.file && item.line === finding.line),
      );
      if (!assessment) continue;
      finding.aiAssessment = {
        status: assessment.status ?? "needs-manual-verification",
        reason: assessment.reason ?? assessment.assessment,
        supportingEvidence: assessment.supportingEvidence ?? [],
        contradictingEvidence: assessment.contradictingEvidence ?? [],
      };
      // AI assessment is additive metadata only: deterministic validation is never downgraded.
    }
  }

  let aiReconciliation: AiReconciliationResult | null = null;
  if (finalAiResult) {
    // Deterministic-only pipeline result used to restore deterministic truth and
    // to prove that AI output did not discard or downgrade any deterministic finding.
    const deterministicRaw = allFindings.filter((finding) => finding.source !== "ai");
    let deterministicCorrelated = enrichLocally(correlateFindings(deterministicRaw).findings);
    if (dependencyGraph) deterministicCorrelated = applyNuGetReachability(deterministicCorrelated, dependencyGraph);
    if (dataflow && dataflow.assessments.length > 0) {
      deterministicCorrelated = deterministicCorrelated.filter((finding) =>
        !dataflow!.assessments.some((assessment) => findingGuardedByAssessment(finding, assessment, targetDir)));
    }
    aiReconciliation = reconcileAiFindings({
      deterministicFindings: deterministicCorrelated,
      correlatedFindings: correlated,
      aiFindings: finalAiResult.findings,
      assessments: finalAiResult.assessments,
      droppedFindings: finalAiResult.droppedFindings,
      investigations: finalAiResult.investigations,
    });
    correlated = aiReconciliation.findings;
    if (aiReconciliation.conflicts.length > 0) {
      limitations.push(`AI/deterministic disagreement: ${aiReconciliation.conflicts.length} conflict(s) recorded; deterministic findings were preserved`);
    }
    if (aiReconciliation.rejected.length > 0) {
      limitations.push(`${aiReconciliation.rejected.length} AI finding(s) rejected or consolidated; deterministic findings are unchanged`);
    }
  }

  try {
    // Persist canonical (correlated) findings as the authoritative result set.
    // Raw scanner findings remain in their individual batch files for diagnostics.
    atomicWriteJson(join(journal.dir, "canonical-findings.json"), correlated);
    if (semanticGraph) atomicWriteJson(join(journal.dir, "semantic-graph.json"), semanticGraph);
    if (dataflow) atomicWriteJson(join(journal.dir, "dataflow.json"), dataflow);
    if (dependencyGraph) atomicWriteJson(join(journal.dir, "dependencies.json"), dependencyGraph);
    if (finalAiResult) {
      atomicWriteJson(join(journal.dir, "ai-context-manifest.json"), {
        model: finalAiResult.model,
        at: new Date().toISOString(),
        budget: finalAiResult.context.budget,
        batches: finalAiResult.context.batches,
        excluded: finalAiResult.context.excluded,
        deferred: finalAiResult.context.deferred,
        truncatedFiles: finalAiResult.context.truncatedFiles,
        unresolvedRelationships: finalAiResult.context.unresolvedRelationships,
        coverage: {
          totals: finalAiResult.coverage.totals,
          unaccountedFiles: finalAiResult.coverage.unaccountedFiles,
          dispositions: finalAiResult.coverage.dispositions,
        },
      });
    }
    if (aiReconciliation) atomicWriteJson(join(journal.dir, "ai-reconciliation.json"), aiReconciliation);
  } catch {
    // Non-fatal: artifact export failed but run summary still carries them.
  }

  const kevMatched = correlated.filter((finding) => finding.kev?.listed === true).length;
  const intelligence = {
    kev: {
      status: kevCatalog ? ("loaded" as const) : ("not-loaded" as const),
      source: "CISA KEV",
      catalogVersion: kevCatalog?.catalogVersion ?? null,
      releasedAt: kevCatalog?.dateReleased ?? null,
      matchedFindings: kevMatched,
      cachePath: kevCatalog ? kevPath : null,
      error: null,
    },
  };

  const nativeBatch = batches.find((batch) => batch.id === "native:rules");
  const aiCoverage = finalAiResult?.coverage;
  const coverage = applyCoverageOutcome(coverageManifest, toolIds, {
    native: options.skipNative
      ? { status: "skipped" }
      : {
          status: nativeBatch?.status === "completed" ? "completed" : "failed",
          error: nativeBatch?.error ?? null,
          skippedFiles: nativeSkippedFiles,
        },
    engines: Object.fromEntries(toolIds.map((id) => {
      const scanner = scanners.find((entry) => entry.tool === id);
      return [id, scanner ? { status: scanner.status, reason: scanner.error ?? scanner.warnings[0] ?? null } : { status: "unavailable", reason: "no scanner result was produced" }];
    })),
    ai: {
      requested: aiRequested,
      consent: !!options.aiConsent,
      enabled: finalAiResult !== null,
      analyzedFiles: aiCoverage?.analyzedFiles ?? [],
      failedFiles: aiCoverage?.failedFiles ?? [],
      deferredFiles: aiCoverage?.deferredFiles ?? [],
      pendingFiles: aiCoverage?.pendingFiles ?? [],
    },
  });
  for (const limitation of coverage.limitations) limitations.push(limitation);
  if (aiRequested && coverage.layers.ai.deferred > 0) {
    limitations.push(`AI file coverage is partial: ${coverage.layers.ai.analyzed}/${coverage.layers.ai.eligible} eligible file(s) analyzed, ${coverage.layers.ai.deferred} deferred`);
  }
  if (coverage.layers.native.failed > 0) limitations.push(`native coverage has ${coverage.layers.native.failed} failed file(s)`);
  if (coverage.layers.native.deferred > 0) limitations.push(`native coverage is partial: ${coverage.layers.native.analyzed}/${coverage.layers.native.eligible} eligible file(s) analyzed, ${coverage.layers.native.deferred} deferred`);
  for (const [engineId, layer] of Object.entries(coverage.layers.engines)) {
    if (layer.deferred > 0 || layer.failed > 0) {
      limitations.push(`${engineId} coverage is incomplete: ${layer.analyzed}/${layer.eligible} analyzed, ${layer.deferred} deferred, ${layer.failed} failed`);
    }
  }
  atomicWriteJson(join(journal.dir, "coverage.json"), coverage);

  const substantive = batches.filter((batch) => batch.id !== "correlation:dedupe");
  const failed = substantive.filter((batch) => batch.status === "failed");
  const skipped = substantive.filter((batch) => batch.status === "skipped");
  const anyCompleted = substantive.some((batch) => batch.status === "completed");
  let status: RunStatus;
  if (!anyCompleted) status = "failed";
  else if (failed.length > 0) status = "partially_completed";
  else if (skipped.length > 0) status = "completed_with_warnings";
  else status = "completed";
  if (aiRequested) {
    const aiBatch = batches.find((batch) => batch.id === "ai:review");
    if (!aiBatch || aiBatch.status !== "completed" || aiStagesIncomplete) {
      if (status === "completed") status = "completed_with_warnings";
    }
  }
  if (status === "completed" && offlineDatabaseIncomplete) status = "completed_with_warnings";
  const hasIncompleteCoverage =
    (!options.skipNative && (coverage.layers.native.deferred > 0 || coverage.layers.native.failed > 0))
    || (aiRequested && coverage.layers.ai.deferred > 0)
    || coverage.layers.ai.failed > 0
    || Object.values(coverage.layers.engines).some((layer) => layer.deferred > 0 || layer.failed > 0);
  if (status === "completed" && hasIncompleteCoverage) status = "completed_with_warnings";

  try {
    rmSync(tempDir, { recursive: true, force: true });
  } catch {
    // ignore cleanup errors
  }
  journal.finish(status);

  return {
    runId: journal.runId,
    targetDir,
    startedAt,
    completedAt: new Date().toISOString(),
    status,
    profile,
    offline,
    aiEnabled: aiRequested,
    fingerprint: aiOnlyContinuation ? preloadedJournal!.meta.fingerprint : fingerprint,
    batches,
    scanners,
    filesScanned,
    nativeChecks,
    findings: correlated,
    limitations,
    journalPath: journal.dir,
    coverage,
    intelligence,
    ...(semanticGraph ? { semanticGraph } : {}),
    ...(dataflow ? { dataflow } : {}),
    ...(dependencyGraph ? { dependencyGraph } : {}),
    ...(finalAiResult
      ? {
          investigator: {
            hypotheses: finalAiResult.hypotheses as unknown as Array<Record<string, unknown>>,
            contextRetrievals: finalAiResult.contextRetrievals as unknown as Array<Record<string, unknown>>,
            investigations: finalAiResult.investigations as unknown as Array<Record<string, unknown>>,
            assessments: finalAiResult.assessments as unknown as Array<Record<string, unknown>>,
            coverage: finalAiResult.coverage as unknown as Record<string, unknown>,
            contextBatches: finalAiResult.context.batches as unknown as Array<Record<string, unknown>>,
          },
        }
      : {}),
    ...(aiReconciliation ? { aiReconciliation } : {}),
  };
}
