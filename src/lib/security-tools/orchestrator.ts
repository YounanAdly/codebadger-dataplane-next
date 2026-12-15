/* eslint-disable @typescript-eslint/no-explicit-any -- scanner/AI JSON is untrusted and validated at runtime */
// src/lib/security-tools/orchestrator.ts
/**
 * Local security scan orchestrator.
 *
 * One run = a batch plan executed with failure isolation:
 *   native:rules -> external:<tool>... -> correlation
 *
 * Every completed batch is written to the durable local journal before the next
 * one starts. A failure in one engine never discards another engine's results,
 * and a scanner that could not run is reported as `unavailable` / `skipped`,
 * never as a clean scan. AI is not invoked here: this layer is local-only and
 * refuses to transmit source code.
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
import { TOOL_DESCRIPTORS, descriptorFor, profileRequestsAi, runsHistoryScan, toolsForProfile } from "./registry.ts";
import { runSemgrep } from "./adapters/semgrep.ts";
import { runTrivy } from "./adapters/trivy.ts";
import { runGitleaks } from "./adapters/gitleaks.ts";
import { runOsvScanner } from "./adapters/osv-scanner.ts";
import { correlateFindings } from "./finding-correlator.ts";
import { mapWithConcurrency, planConcurrency, snapshotResources } from "./resource-manager.ts";
import { LocalJournal, readJournal, checkResumeCompatibility, type StageArchitecture } from "./local-journal.ts";
import type { AiTransport } from "./ai-analysis.ts";
import { runProcess } from "./process-runner.ts";
import { buildFinding } from "./normalize.ts";

const VERSION_PROBES: Record<ToolId, string[]> = {
  semgrep: ["--version"],
  trivy: ["--version"],
  gitleaks: ["version"],
  "osv-scanner": ["--version"],
};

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
  timeoutMs?: number;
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
  onProgress?: (event: { batchId: string; status: string; message?: string }) => void;
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

async function gitCommit(targetDir: string): Promise<string | null> {
  const result = await runProcess({ command: "/usr/bin/git", args: ["rev-parse", "HEAD"], cwd: targetDir, timeoutMs: 15_000, maxOutputBytes: 64 * 1024 });
  if (result.status !== "ok") return null;
  const sha = result.stdout.trim();
  return /^[0-9a-f]{7,40}$/.test(sha) ? sha : null;
}

async function ruleCatalogFingerprint(): Promise<string> {
  const { SECURITY_RULES } = await import("../reviewer-core/security-rules.ts");
  return sha256(SECURITY_RULES.map((rule: { id: string }) => rule.id).join(",")).slice(0, 32);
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

/** Convert native repository-assessment findings into the shared contract. */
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

async function runNativeBatch(targetDir: string, toolRoot: string): Promise<{ findings: NormalizedFinding[]; warnings: string[]; error: string | null; scannedFiles: number; nativeChecks: number }> {
  const { assessRepository } = await import("../reviewer-core/repo-assessment.ts");
  const report = assessRepository({ targetDir, codreviaRoot: toolRoot, probeExternalScanners: false });
  const findings = nativeToNormalized(targetDir, (report as any).findings ?? []);
  const warnings: string[] = [];
  const skipped = (report as any)?.inventory?.skippedFiles;
  if (Array.isArray(skipped) && skipped.length > 0) warnings.push(`${skipped.length} file(s) skipped by the native engine (generated/binary/oversized)`);
  return {
    findings,
    warnings,
    error: null,
    scannedFiles: Number((report as any)?.inventory?.scannedFiles ?? 0),
    nativeChecks: Number((report as any)?.ruleBundle?.deterministicRulesActive ?? 0),
  };
}

export async function runLocalScan(options: ScanOptions): Promise<ScanRunSummary> {
  const targetDir = resolve(options.targetDir);
  if (!existsSync(targetDir) || !statSync(targetDir).isDirectory()) {
    throw new Error(`target directory does not exist: ${targetDir}`);
  }
  const profile: ScanProfile = options.profile ?? "standard";
  const offline = options.offline ?? false;
  const aiRequested = options.ai ?? false;
  if (offline && aiRequested) {
    throw new Error("offline mode cannot send source code to an AI provider; drop --ai or drop --offline");
  }

  const toolRoot = resolve(options.toolRoot ?? process.cwd());
  const startedAt = new Date().toISOString();
  const limitations: string[] = [];
  const commitSha = await gitCommit(targetDir);
  if (!commitSha) limitations.push("no git commit detected; resume is limited to the rule/tool fingerprint");

  const toolIds = toolsForProfile(profile);
  const discoveries = await Promise.all(
    TOOL_DESCRIPTORS.filter((descriptor) => toolIds.includes(descriptor.id)).map((descriptor) =>
      discoverTool(descriptor, VERSION_PROBES[descriptor.id], { rootDir: toolRoot }),
    ),
  );
  const toolVersions: Record<string, string | null> = {};
  for (const descriptor of TOOL_DESCRIPTORS) toolVersions[descriptor.id] = null;
  for (const discovered of discoveries) toolVersions[discovered.descriptor.id] = discovered.version;

  const fingerprint: ScanFingerprint = {
    commitSha,
    profile,
    ruleCatalog: await ruleCatalogFingerprint(),
    toolVersions,
    configHash: sha256(JSON.stringify({ profile, offline, ai: aiRequested, semgrepRules: options.semgrepRules ?? null })).slice(0, 32),
  };

  // ── Resume ────────────────────────────────────────────────────────────────
  let resumedBatches = new Set<string>();
  let resumedBatchFindings: Record<string, NormalizedFinding[]> = {};
  let resumedStageIds = new Set<string>();
  let baselineAiFindings: NormalizedFinding[] = [];
  let resumedArchitecture: StageArchitecture | null = null;
  let journal: LocalJournal;
  if (options.resume) {
    if (!options.runId) throw new Error("resume needs an explicit --run-id");
    const loaded = readJournal(options.runId, options.journalRoot);
    if (!loaded) throw new Error(`no local journal found for run ${options.runId}`);
    const compatibility = checkResumeCompatibility(loaded, fingerprint);
    if (!compatibility.compatible) {
      throw new Error(`cannot resume run ${options.runId}: ${compatibility.reasons.join("; ")}`);
    }
    resumedBatches = new Set(compatibility.completedBatchIds);
    resumedBatchFindings = loaded.findingsByBatch;
    // AI is re-run at stage level on resume (completed stages are skipped internally).
    resumedBatches.delete("ai:review");
    resumedBatches.delete("correlation:dedupe");
    // Stage-level resume (new architecture).
    const stages = loaded.stages ?? {};
    const completedStages = Object.values(stages).filter((stage) => stage.status === "completed");
    resumedStageIds = new Set(completedStages.map((stage) => stage.id));
    baselineAiFindings = completedStages.flatMap((stage) => stage.findings ?? []);
    // Architecture is a dependency of every module stage. Restore the saved
    // structured context so resumed modules see the original view.
    const architectureStage = stages["ai:architecture"];
    if (architectureStage?.status === "completed") {
      resumedArchitecture = architectureStage.architecture ?? null;
    }
    // Legacy recovery: merge completed stage ids from ai-transmission.json so
    // that stages completed by an older run are never re-executed, even when
    // some newer stage records already exist.
    try {
      const transmissionPath = join(loaded.path, "ai-transmission.json");
      if (existsSync(transmissionPath)) {
        const transmission = JSON.parse(readFileSync(transmissionPath, "utf8"));
        const legacyStages = Array.isArray(transmission?.stages) ? transmission.stages : [];
        const legacyCompleted = legacyStages.filter((stage: any) => stage?.status === "completed" && typeof stage?.id === "string");
        for (const stage of legacyCompleted) {
          resumedStageIds.add(stage.id);
        }
        // Preserve the original AI findings as an immutable baseline when no
        // stage records exist yet, or when the legacy baseline is larger.
        const aiBatchFindings = loaded.findingsByBatch["ai:review"] ?? [];
        if (Object.keys(stages).length === 0 || baselineAiFindings.length < aiBatchFindings.length) {
          // Merge baseline findings without duplicates.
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
      // ignore unreadable transmission; fall through
    }
    if (Object.keys(stages).length > 0 && completedStages.length > 0) {
      limitations.push(`resumed AI stages: ${completedStages.length} completed, ${Object.values(stages).filter((s) => s.status !== "completed").length} pending/failed`);
    }
    // Never pretend the context is available when it was not recorded.
    if (resumedStageIds.has("ai:architecture") && !resumedArchitecture) {
      limitations.push("architecture context was not recorded by the earlier run; resumed AI stages continue without it");
    }
    journal = new LocalJournal(
      resolve(options.journalRoot ?? (await import("./local-journal.ts")).defaultJournalRoot()),
      { ...loaded.meta, profile, updatedAt: new Date().toISOString() },
      loaded.events,
    );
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
  ) => {
    const batch = emptyBatch(id, kind, tool);
    batches.push(batch);
    if (resumedBatches.has(id)) {
      // Reused batches keep their findings: a resumed run must return the same
      // result set as an uninterrupted run.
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
      journal.completeBatch(batch, persistFindings ? result.findings : []);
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

  // ── Native batch ──────────────────────────────────────────────────────────
  let filesScanned = 0;
  let nativeChecks = 0;
  if (!options.skipNative) {
    await runBatch("native:rules", "native", null, async () => {
      const native = await runNativeBatch(targetDir, toolRoot);
      filesScanned = native.scannedFiles;
      nativeChecks = native.nativeChecks;
      return { findings: native.findings, warnings: native.warnings, error: native.error };
    });
  }

  // ── External batches ──────────────────────────────────────────────────────
  const resources = snapshotResources(targetDir);
  const plan = planConcurrency(resources, options.concurrency);
  limitations.push(`concurrency: ${plan.reason}`);

  const tempDir = mkdtempSync(join(tmpdir(), "codrevia-scan-"));
  const trivyCache = process.env.CODREVIA_TRIVY_CACHE ?? join(toolRoot, ".codrevia-tools", "cache", "trivy");
  mkdirSync(trivyCache, { recursive: true });
  const runnable = discoveries.filter((discovered) => discovered.path !== null);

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
    }
  }

  const toRun = runnable.filter((discovered) => !resumedBatches.has(`external:${discovered.descriptor.id}`));
  const externalResults = await mapWithConcurrency(toRun, plan.serializeHeavy ? 1 : plan.limit, async (discovered) => {
    const id = discovered.descriptor.id;
    const batchId = `external:${id}`;
    let scannerResult: ScannerResult;
    const execute = async (): Promise<ScannerResult> => {
      if (id === "semgrep") {
        return runSemgrep({
          binary: discovered.path!,
          version: discovered.version,
          targetDir,
          offline,
          rulesPath: options.semgrepRules ?? null,
          timeoutMs: options.timeoutMs,
        });
      }
      if (id === "trivy") {
        return runTrivy({
          binary: discovered.path!,
          version: discovered.version,
          targetDir,
          cacheDir: trivyCache,
          offline,
          timeoutMs: options.timeoutMs,
        });
      }
      if (id === "gitleaks") {
        return runGitleaks({
          binary: discovered.path!,
          version: discovered.version,
          targetDir,
          reportPath: join(tempDir, `gitleaks-${Date.now()}.json`),
          history: options.history ?? runsHistoryScan(profile),
          timeoutMs: options.timeoutMs,
        });
      }
      return runOsvScanner({
        binary: discovered.path!,
        version: discovered.version,
        targetDir,
        reportPath: join(tempDir, `osv-${Date.now()}.json`),
        offline,
        timeoutMs: options.timeoutMs,
      });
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

  // Reused external scanners on resume (no re-execution).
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
        } as any,
      });
    }
  }

  for (const { batchId, scannerResult } of externalResults) {
    const batch = emptyBatch(batchId, "external", scannerResult.tool);
    batch.status = scannerResult.status === "ok" || scannerResult.status === "no-findings" ? "completed" : scannerResult.status === "skipped" ? "skipped" : "failed";
    batch.startedAt = null;
    batch.completedAt = new Date().toISOString();
    batch.durationMs = scannerResult.durationMs;
    batch.findings = scannerResult.findings.length;
    batch.error = scannerResult.error;
    batch.warnings = scannerResult.warnings;
    batches.push(batch);
    scanners.push(scannerResult);
    allFindings.push(...scannerResult.findings);
    if (batch.status === "completed") journal.completeBatch(batch, scannerResult.findings);
    else journal.failBatch(batch);
    if (batch.status === "failed") limitations.push(`${scannerResult.tool} failed: ${scannerResult.error ?? "unknown error"}`);
    if (batch.status === "skipped") limitations.push(`${scannerResult.tool} skipped: ${scannerResult.warnings[0] ?? "not applicable"}`);
    report(batch, batch.status);
  }

  // Offline database status is reported, never assumed.
  for (const descriptor of TOOL_DESCRIPTORS) {
    if (!toolIds.includes(descriptor.id) || !descriptor.requiresDatabase) continue;
    if (descriptor.id === "trivy" && offline && !trivyDatabasePresent(toolRoot)) {
      limitations.push("trivy vulnerability database not found in the local cache; offline vulnerability results are incomplete");
    }
  }
  if (offline && toolIds.length === 0) limitations.push("light profile runs native checks only");

  // ── Hybrid AI stage (explicit consent required) ───────────────────────────
  let aiStagesIncomplete = false;
  if (aiRequested) {
    if (!options.aiConsent) {
      limitations.push("AI analysis requested without --ai-consent; no source code was transmitted");
    } else if (!options.aiTransport && !process.env.GEMINI_API_KEY) {
      limitations.push("AI analysis was authorized but no AI transport is available in this runtime; no AI call was made");
    } else {
      await runBatch("ai:review", "ai", null, async () => {
        const { runAiAnalysis } = await import("./ai-analysis.ts");
        const { atomicWriteJson } = await import("./sync-receipt.ts");
        const ai = await runAiAnalysis({
          targetDir,
          consent: true,
          localFindings: allFindings,
          model: undefined,
          resumeStageIds: resumedStageIds,
          resumedArchitecture,
          transport: options.aiTransport,
          commitSha,
          profile,
          configHash: fingerprint.configHash,
          persistStage: (stage) => journal.saveStage(stage),
          onProgress: (message) => options.onProgress?.({ batchId: "ai:review", status: "running", message }),
        });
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
            limitations.push(`${stage.id} ${stage.status}: ${stage.error ?? "unknown"}`);
          }
        }
        if (ai.droppedFindings.length > 0) {
          limitations.push(`${ai.droppedFindings.length} AI finding(s) dropped: the cited file/line is not in this commit`);
        }
        // Merge newly generated findings with the preserved baseline (no double count by fingerprint).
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

  // ── Correlation ───────────────────────────────────────────────────────────
  await runBatch(
    "correlation:dedupe",
    "correlation",
    null,
    async () => {
      const correlated = correlateFindings(allFindings);
      return { findings: correlated.findings, warnings: correlated.duplicateCount > 0 ? [`${correlated.duplicateCount} duplicate finding(s) merged`] : [] };
    },
    // Derived from the other batches: never persisted, so readJournal cannot double count.
    false,
  );

  const correlated = correlateFindings(allFindings).findings;

  // ── Status ────────────────────────────────────────────────────────────────
  const failed = batches.filter((batch) => batch.status === "failed");
  const skipped = batches.filter((batch) => batch.status === "skipped");
  const anyCompleted = batches.some((batch) => batch.status === "completed");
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

  try {
    rmSync(tempDir, { recursive: true, force: true });
  } catch {
    // temp cleanup is best effort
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
    fingerprint,
    batches,
    scanners,
    filesScanned,
    nativeChecks,
    findings: correlated,
    limitations,
    journalPath: journal.dir,
  };
}
