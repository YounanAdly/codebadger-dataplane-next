// src/lib/security-tools/local-journal.ts
/**
 * Durable local run journal for offline / CLI assessments.
 *
 * Layout (default root: ~/.codrevia/runs):
 *   <runId>/meta.json          run identity + fingerprint (atomic writes)
 *   <runId>/events.jsonl       append-only, stable event ids (idempotent)
 *   <runId>/batches/<id>.json  normalized findings for one completed batch
 *
 * A batch only counts as complete when its findings file AND its
 * `batch_completed` event exist. Writes are atomic (tmp + rename), so a killed
 * process leaves a consistent state. This journal is LOCAL ONLY: it never
 * claims that the Control Plane database holds the results.
 */

import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync, openSync, closeSync, constants, unlinkSync } from "node:fs";
import { homedir, hostname } from "node:os";
import { join, resolve, dirname } from "node:path";
import type { BatchRecord, NormalizedFinding, ScanFingerprint, ScanProfile, RunStatus } from "./types.ts";
import { upgradeFindingList } from "./finding-schema.ts";

export interface JournalMeta {
  runId: string;
  targetDir: string;
  profile: ScanProfile;
  offline: boolean;
  aiEnabled: boolean;
  startedAt: string;
  updatedAt: string;
  status: RunStatus;
  commitSha: string | null;
  fingerprint: ScanFingerprint;
  /** Always "local" — the Control Plane has not been told about this run. */
  persistence: "local";
}

export interface JournalEvent {
  eventId: string;
  at: string;
  type: "run_created" | "batch_started" | "batch_completed" | "batch_failed" | "run_finished" | "run_resumed";
  batchId?: string;
  status?: string;
  findings?: number;
  detail?: string | null;
}

export interface BudgetLedgerEntry {
  requestId: string;
  stageId: string;
  countedInputTokens: number;
  reservedOutputTokens: number;
  actualOutputTokens: number | null;
  status: "reserved" | "completed" | "failed" | "uncertain";
  timestamp: string;
  completedAt: string | null;
}

export interface BudgetLedger {
  runId: string;
  configuredLimits: { inputTokens: number; outputTokens: number };
  /** Accepted AI configuration identity for an AI-only continuation (additive). */
  configRevision?: number | null;
  provider?: string | null;
  model?: string | null;
  /** Compatibility key for historical input estimates. */
  estimateCompatibilityKey?: string | null;
  cumulativeInputReserved: number;
  cumulativeInputUsed: number;
  cumulativeOutputReserved: number;
  cumulativeOutputUsed: number;
  inputBudgetExhausted: boolean;
  outputBudgetExhausted: boolean;
  entries: BudgetLedgerEntry[];
  createdAt: string;
  updatedAt: string;
}

/** Structured architecture context produced by the architecture stage. */
export interface StageArchitecture {
  summary: string;
  trustBoundaries: string[];
  sensitiveOperations: string[];
}

export interface StageRecord {
  /** Unique stage id (e.g. "ai:architecture", "ai:ai-module-1"). */
  id: string;
  /** Stage type: architecture | module | investigation. */
  type: string;
  status: "pending" | "running" | "completed" | "failed" | "unknown";
  model: string | null;
  files: string[];
  findings: NormalizedFinding[];
  startedAt: string | null;
  completedAt: string | null;
  error: string | null;
  /** Safe error classification (e.g. quota_daily_exhausted, provider_unavailable). */
  errorClass: string | null;
  /** Compatibility inputs used to decide whether a completed result may be reused. */
  runId: string | null;
  targetDir: string | null;
  commitSha: string | null;
  profile: string | null;
  configHash: string | null;
  /**
   * The architecture stage's real output, saved with the record so a resumed
   * module stage receives the original context instead of an empty summary.
   * Only the architecture stage carries this.
   */
  architecture?: StageArchitecture | null;
  /** Provider that actually ran the stage (server-side execution). */
  provider?: string | null;
  /** Provider-reported usage for this stage; null when not reported. */
  usage?: { reported: boolean; promptTokens: number | null; outputTokens: number | null; totalTokens: number | null } | null;
  /** Idempotency id used for this stage execution. */
  requestId?: string | null;
  /** Provider attempts spent on this stage (1 = no retry). */
  attempts?: number;
  /** Fingerprint of the analysed source set (commit + config + file list). */
  contextFingerprint?: string | null;
  /** Per-file content hashes covered by this stage (for granular resume/reuse). */
  fileHashes?: Record<string, string | null>;
  /** Continuation cycle number in which this module batch ran (1-based). */
  cycle?: number | null;
  /** Version of the stage instructions. */
  promptVersion?: string | null;
  /** Batch identifier and stable content key for this stage's input. */
  batchId?: string | null;
  contentKey?: string | null;
  /** Exact selected code ranges and why each file entered the batch. */
  selectedRanges?: Record<string, Array<{ start: number; end: number }>> | null;
  selectedReasons?: Record<string, string> | null;
  /** Files that were not included in this stage with an explicit reason. */
  excludedFiles?: Array<{ file: string; reason: string }> | null;
  deferredFiles?: Array<{ file: string; reason: string }> | null;
  /** Model context budget and deterministic estimate for this stage. */
  contextBudget?: {
    maxContextTokens: number;
    inputTokens: number;
    reservedOutputTokens: number;
    promptOverheadTokens: number;
    maxCharsPerBatch: number;
  } | null;
  estimatedTokens?: number | null;
  contextTruncated?: boolean;
  /** Fingerprint of the complete prompt context, including related files and graph/dataflow evidence. */
  contextHash?: string | null;
  /** Hashes of every file whose content/signature entered this stage's prompt. */
  contextFileHashes?: Record<string, string | null> | null;
}

export interface LoadedJournal {
  meta: JournalMeta;
  events: JournalEvent[];
  batches: Record<string, BatchRecord>;
  findings: NormalizedFinding[];
  /** Findings grouped by the batch that produced them (used on resume). */
  findingsByBatch: Record<string, NormalizedFinding[]>;
  /** Independently persisted AI stage records (empty for legacy runs). */
  stages: Record<string, StageRecord>;
  path: string;
}

export function defaultJournalRoot(): string {
  return process.env.CODREVIA_JOURNAL_DIR || join(homedir(), ".codrevia", "runs");
}

export function newRunId(): string {
  const stamp = new Date().toISOString().replace(/[-:.]/g, "").slice(0, 15);
  return `crv-${stamp}-${createHash("sha256").update(String(process.hrtime.bigint())).digest("hex").slice(0, 6)}`;
}

function atomicWrite(path: string, content: string): void {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, content, "utf8");
  renameSync(tmp, path);
}

/**
 * Simple file-based advisory lock for ledger operations.
 * Uses O_CREAT | O_EXCL for atomic acquisition.
 */
interface FileLockMetadata {
  pid: number;
  hostname: string;
  acquiredAt: string;
}

function isFileLockStale(meta: FileLockMetadata | null, lockPath: string): boolean {
  if (!meta) return true;
  // Same host: rely on PID liveness.
  if (meta.hostname === hostname()) {
    try {
      process.kill(meta.pid, 0);
      return false; // alive
    } catch {
      return true; // dead
    }
  }
  // Different host: time-based fence (5 minutes) to avoid indefinite lock.
  const age = Date.now() - new Date(meta.acquiredAt).getTime();
  return age > 5 * 60 * 1000;
}

export function acquireFileLock(lockPath: string): boolean {
  try { mkdirSync(dirname(lockPath), { recursive: true }); } catch { /* ignore */ }
  const maxWait = 30_000;
  const start = Date.now();
  const meta: FileLockMetadata = {
    pid: process.pid,
    hostname: hostname(),
    acquiredAt: new Date().toISOString(),
  };
  while (Date.now() - start < maxWait) {
    try {
      const fd = openSync(lockPath, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o644);
      writeFileSync(fd, JSON.stringify(meta));
      closeSync(fd);
      return true;
    } catch (err: any) {
      if (err.code !== "EEXIST") throw err;
      // Lock exists; inspect for staleness.
      let existing: FileLockMetadata | null = null;
      try {
        existing = JSON.parse(readFileSync(lockPath, "utf8")) as FileLockMetadata;
      } catch {
        existing = null;
      }
      if (isFileLockStale(existing, lockPath)) {
        try { unlinkSync(lockPath); } catch { /* ignore */ }
        continue;
      }
      // Wait briefly.
      const end = Date.now() + 20;
      while (Date.now() < end) { /* busy wait */ }
    }
  }
  throw new Error(`Failed to acquire file lock: ${lockPath}`);
}

export function releaseFileLock(lockPath: string): void {
  try {
    if (existsSync(lockPath)) unlinkSync(lockPath);
  } catch {
    // Ignore
  }
}

export class LocalJournal {
  readonly dir: string;
  readonly metaPath: string;
  readonly eventsPath: string;
  private readonly seenEventIds: Set<string>;
  private meta: JournalMeta;

  readonly stagesDir: string;

  constructor(root: string, meta: JournalMeta, existingEvents: JournalEvent[] = []) {
    this.dir = join(root, meta.runId);
    mkdirSync(join(this.dir, "batches"), { recursive: true });
    this.stagesDir = join(this.dir, "stages");
    mkdirSync(this.stagesDir, { recursive: true });
    this.metaPath = join(this.dir, "meta.json");
    this.eventsPath = join(this.dir, "events.jsonl");
    this.meta = meta;
    this.seenEventIds = new Set(existingEvents.map((event) => event.eventId));
    atomicWrite(this.metaPath, JSON.stringify(meta, null, 2) + "\n");
  }

  /** Sanitise a stage id into a safe file name. */
  private stageFileName(stageId: string): string {
    return `${stageId.replace(/[^a-zA-Z0-9._-]/g, "_")}.json`;
  }

  /** Persist one AI stage record atomically. */
  saveStage(stage: StageRecord): void {
    atomicWrite(join(this.stagesDir, this.stageFileName(stage.id)), JSON.stringify(stage, null, 2) + "\n");
  }

  /** Read all persisted stage records for this run. */
  readStages(): Record<string, StageRecord> {
    return readStagesFromDir(this.stagesDir);
  }

  /** Path to the budget ledger file. */
  get budgetLedgerPath(): string {
    return join(this.dir, "budget-ledger.json");
  }

  /** Load the budget ledger from disk. Returns null if not present or corrupt. */
  readBudgetLedger(): BudgetLedger | null {
    try {
      if (!existsSync(this.budgetLedgerPath)) return null;
      const parsed = JSON.parse(readFileSync(this.budgetLedgerPath, "utf8")) as BudgetLedger;
      if (!parsed || typeof parsed.runId !== "string" || !parsed.configuredLimits) return null;
      return parsed;
    } catch {
      return null;
    }
  }

  /** Persist the budget ledger atomically. Throws if write fails. */
  writeBudgetLedger(ledger: BudgetLedger): void {
    ledger.updatedAt = new Date().toISOString();
    atomicWrite(this.budgetLedgerPath, JSON.stringify(ledger, null, 2) + "\n");
  }

  /** Create a new budget ledger with the given limits. */
  createBudgetLedger(
    runId: string,
    inputTokens: number,
    outputTokens: number,
    aiConfig?: { configRevision?: number | null; provider?: string | null; model?: string | null; estimateCompatibilityKey?: string | null },
  ): BudgetLedger {
    const now = new Date().toISOString();
    const ledger: BudgetLedger = {
      runId,
      configuredLimits: { inputTokens, outputTokens },
      ...(aiConfig ? {
        configRevision: aiConfig.configRevision ?? null,
        provider: aiConfig.provider ?? null,
        model: aiConfig.model ?? null,
        estimateCompatibilityKey: aiConfig.estimateCompatibilityKey ?? null,
      } : {}),
      cumulativeInputReserved: 0,
      cumulativeInputUsed: 0,
      cumulativeOutputReserved: 0,
      cumulativeOutputUsed: 0,
      inputBudgetExhausted: false,
      outputBudgetExhausted: false,
      entries: [],
      createdAt: now,
      updatedAt: now,
    };
    this.writeBudgetLedger(ledger);
    return ledger;
  }

  /** Restore or create a budget ledger. Fails closed if corrupt. */
  restoreBudgetLedger(
    runId: string,
    inputTokens: number,
    outputTokens: number,
    aiConfig?: { configRevision?: number | null; provider?: string | null; model?: string | null; estimateCompatibilityKey?: string | null },
  ): BudgetLedger {
    // Acquire a file-based lock to serialize concurrent access.
    const lockPath = join(this.dir, "budget-ledger.lock");
    const lockAcquired = acquireFileLock(lockPath);
    try {
    const existing = this.readBudgetLedger();
    if (existing === null && existsSync(this.budgetLedgerPath)) {
      throw new Error("budget ledger is corrupt; cannot resume safely");
    }
    if (existing) {
      if (existing.runId !== runId) {
        throw new Error(`budget ledger run ID mismatch: ledger has ${existing.runId}, requested ${runId}`);
      }
      // Allow monotonic increases only. Reject decreases and malformed values.
      if (!Number.isInteger(inputTokens) || inputTokens <= 0) {
        throw new Error(`invalid input budget: ${inputTokens}`);
      }
      if (!Number.isInteger(outputTokens) || outputTokens <= 0) {
        throw new Error(`invalid output budget: ${outputTokens}`);
      }
      if (inputTokens < existing.configuredLimits.inputTokens) {
        throw new Error(`budget decrease rejected: requested ${inputTokens} < existing ${existing.configuredLimits.inputTokens}`);
      }
      if (outputTokens < existing.configuredLimits.outputTokens) {
        throw new Error(`budget decrease rejected: requested ${outputTokens} < existing ${existing.configuredLimits.outputTokens}`);
      }
      // Update configured limits if increased.
      if (inputTokens > existing.configuredLimits.inputTokens) {
        existing.configuredLimits.inputTokens = inputTokens;
      }
      if (outputTokens > existing.configuredLimits.outputTokens) {
        existing.configuredLimits.outputTokens = outputTokens;
      }
      if (aiConfig) {
        if (aiConfig.configRevision != null && existing.configRevision != null && existing.configRevision !== aiConfig.configRevision) {
          throw new Error(`AI configuration revision mismatch: ledger has ${existing.configRevision}, requested ${aiConfig.configRevision}`);
        }
        if (aiConfig.provider && existing.provider && existing.provider !== aiConfig.provider) {
          throw new Error(`AI provider mismatch: ledger has ${existing.provider}, requested ${aiConfig.provider}`);
        }
        if (aiConfig.model && existing.model && existing.model !== aiConfig.model) {
          throw new Error(`AI model mismatch: ledger has ${existing.model}, requested ${aiConfig.model}`);
        }
        if (aiConfig.estimateCompatibilityKey && existing.estimateCompatibilityKey && existing.estimateCompatibilityKey !== aiConfig.estimateCompatibilityKey) {
          throw new Error(`estimate compatibility key mismatch: ledger has ${existing.estimateCompatibilityKey}, requested ${aiConfig.estimateCompatibilityKey}`);
        }
        if (aiConfig.estimateCompatibilityKey && !existing.estimateCompatibilityKey) {
          existing.estimateCompatibilityKey = aiConfig.estimateCompatibilityKey;
        }
      }
      return existing;
    }
    return this.createBudgetLedger(runId, inputTokens, outputTokens, aiConfig);
    } finally {
      releaseFileLock(lockPath);
    }
  }

  static start(input: {
    runId?: string;
    root?: string;
    targetDir: string;
    profile: ScanProfile;
    offline: boolean;
    aiEnabled: boolean;
    commitSha: string | null;
    fingerprint: ScanFingerprint;
  }): LocalJournal {
    const root = resolve(input.root ?? defaultJournalRoot());
    const runId = input.runId ?? newRunId();
    const now = new Date().toISOString();
    const meta: JournalMeta = {
      runId,
      targetDir: input.targetDir,
      profile: input.profile,
      offline: input.offline,
      aiEnabled: input.aiEnabled,
      startedAt: now,
      updatedAt: now,
      status: "partially_completed",
      commitSha: input.commitSha,
      fingerprint: input.fingerprint,
      persistence: "local",
    };
    const journal = new LocalJournal(root, meta);
    journal.append({ eventId: `${runId}:run_created`, at: now, type: "run_created" });
    return journal;
  }

  get runId(): string {
    return this.meta.runId;
  }

  /** Append an event; duplicates by eventId are ignored (idempotent). */
  append(event: JournalEvent): boolean {
    if (this.seenEventIds.has(event.eventId)) return false;
    this.seenEventIds.add(event.eventId);
    appendFileSync(this.eventsPath, JSON.stringify(event) + "\n", "utf8");
    return true;
  }

  saveBatchFindings(batchId: string, findings: NormalizedFinding[]): void {
    atomicWrite(join(this.dir, "batches", `${batchId}.json`), JSON.stringify(findings, null, 2) + "\n");
  }

  completeBatch(batch: BatchRecord, findings: NormalizedFinding[], eventFindingsCount?: number): void {
    // Findings are durable BEFORE the completion event: a crash between the two
    // leaves the batch un-completed, never half-completed.
    this.saveBatchFindings(batch.id, findings);
    this.append({
      eventId: `${this.meta.runId}:${batch.id}:completed`,
      at: batch.completedAt ?? new Date().toISOString(),
      type: "batch_completed",
      batchId: batch.id,
      status: batch.status,
      findings: eventFindingsCount ?? findings.length,
    });
  }

  failBatch(batch: BatchRecord): void {
    this.append({
      eventId: `${this.meta.runId}:${batch.id}:failed`,
      at: batch.completedAt ?? new Date().toISOString(),
      type: "batch_failed",
      batchId: batch.id,
      status: batch.status,
      detail: batch.error,
    });
  }

  finish(status: RunStatus): void {
    this.meta = { ...this.meta, status, updatedAt: new Date().toISOString() };
    atomicWrite(this.metaPath, JSON.stringify(this.meta, null, 2) + "\n");
    this.append({
      eventId: `${this.meta.runId}:run_finished`,
      at: this.meta.updatedAt,
      type: "run_finished",
      status,
    });
  }

  recordResume(): void {
    this.append({
      eventId: `${this.meta.runId}:run_resumed:${new Date().toISOString()}`,
      at: new Date().toISOString(),
      type: "run_resumed",
    });
  }
}

function readStagesFromDir(stagesDir: string): Record<string, StageRecord> {
  const out: Record<string, StageRecord> = {};
  if (!existsSync(stagesDir)) return out;
  for (const name of readdirSync(stagesDir)) {
    if (!name.endsWith(".json")) continue;
    try {
      const parsed = JSON.parse(readFileSync(join(stagesDir, name), "utf8")) as StageRecord;
      if (parsed && typeof parsed.id === "string") out[parsed.id] = parsed;
    } catch {
      // ignore unreadable stage files
    }
  }
  return out;
}

/** Read persisted stage records for a run (empty if none). */
export function readStages(runId: string, root?: string): Record<string, StageRecord> {
  const dir = join(resolve(root ?? defaultJournalRoot()), runId, "stages");
  return readStagesFromDir(dir);
}

export function readJournal(runId: string, root?: string): LoadedJournal | null {
  const dir = join(resolve(root ?? defaultJournalRoot()), runId);
  const metaPath = join(dir, "meta.json");
  if (!existsSync(metaPath)) return null;
  const meta = JSON.parse(readFileSync(metaPath, "utf8")) as JournalMeta;

  const events: JournalEvent[] = [];
  const eventsPath = join(dir, "events.jsonl");
  if (existsSync(eventsPath)) {
    for (const line of readFileSync(eventsPath, "utf8").split("\n")) {
      if (!line.trim()) continue;
      try {
        events.push(JSON.parse(line) as JournalEvent);
      } catch {
        // A torn last line from a hard kill is ignored; the batch simply reruns.
      }
    }
  }

  const batches: Record<string, BatchRecord> = {};
  const findings: NormalizedFinding[] = [];
  const findingsByBatch: Record<string, NormalizedFinding[]> = {};
  const stages: Record<string, StageRecord> = {};
  const batchDir = join(dir, "batches");
  const completed = new Set(events.filter((event) => event.type === "batch_completed").map((event) => event.batchId));
  if (existsSync(batchDir)) {
    for (const name of readdirSync(batchDir)) {
      if (!name.endsWith(".json")) continue;
      const batchId = name.slice(0, -5);
      let parsed: NormalizedFinding[] = [];
      try {
        // Legacy v1 batch files are upgraded in memory only; ids/fingerprints are preserved.
        parsed = upgradeFindingList(JSON.parse(readFileSync(join(batchDir, name), "utf8")));
      } catch {
        continue;
      }
      // Findings without a completion event are not trusted as complete.
      if (!completed.has(batchId)) continue;
      batches[batchId] = {
        id: batchId,
        kind: batchId.startsWith("native") ? "native" : batchId.startsWith("correlation") ? "correlation" : "external",
        tool: (batchId.split(":")[1] as BatchRecord["tool"]) ?? null,
        status: "completed",
        startedAt: null,
        completedAt: events.find((event) => event.batchId === batchId && event.type === "batch_completed")?.at ?? null,
        durationMs: null,
        findings: parsed.length,
        error: null,
        warnings: [],
      };
      findings.push(...parsed);
      findingsByBatch[batchId] = parsed;
    }
  }

  // Load independently persisted stage records (empty for legacy runs).
  const stagesDir = join(dir, "stages");
  if (existsSync(stagesDir)) {
    Object.assign(stages, readStagesFromDir(stagesDir));
  }

  // Canonical findings: prefer an explicitly persisted canonical artifact over
  // raw batch aggregation. This keeps status/export/reporting consistent with
  // the correlated findings in summary.json without double-counting raw batches.
  const canonicalPath = join(dir, "canonical-findings.json");
  const summaryPath = join(dir, "summary.json");
  let canonicalFindings: NormalizedFinding[] | null = null;
  if (existsSync(canonicalPath)) {
    try {
      const parsed = JSON.parse(readFileSync(canonicalPath, "utf8"));
      if (Array.isArray(parsed)) canonicalFindings = upgradeFindingList(parsed);
    } catch {
      // ignore unreadable canonical artifact
    }
  }
  if (!canonicalFindings && existsSync(summaryPath)) {
    try {
      const summary = JSON.parse(readFileSync(summaryPath, "utf8"));
      if (Array.isArray(summary?.findings)) canonicalFindings = upgradeFindingList(summary.findings);
    } catch {
      // ignore unreadable summary
    }
  }
  if (canonicalFindings && canonicalFindings.length > 0) {
    // Replace the aggregated raw findings with canonical findings.
    // findingsByBatch is preserved for diagnostics/resume.
    findings.length = 0;
    findings.push(...canonicalFindings);
  }

  return { meta, events, batches, findings, findingsByBatch, stages, path: dir };
}

export interface ResumeCompatibility {
  compatible: boolean;
  reasons: string[];
  completedBatchIds: string[];
  snapshotChanged: boolean;
  /** True only when the one supported AI activation change was accepted. */
  aiOnlyActivation?: boolean;
}

/**
 * Resume is allowed for the same commit, profile and rule/tool fingerprint.
 * With `allowSnapshotDrift`, working-tree content changes are allowed: whole-tree
 * scanner batches rerun and AI stages are reused only when their file hashes
 * match the current files. Non-content drift (rules/tools/config/prompt/DB)
 * still invalidates the whole resume.
 */
export function checkResumeCompatibility(
  journal: LoadedJournal,
  current: ScanFingerprint,
  options: {
    allowSnapshotDrift?: boolean;
    /** Explicit AI-only continuation: accepts only the exact activation of AI on a deterministic run. */
    allowAiActivation?: boolean;
    /** Configuration hash of the same scan with AI disabled. */
    aiDisabledConfigHash?: string;
    /** Require graph fingerprints to match too (AI-only continuation). */
    strictScanIdentity?: boolean;
  } = {},
): ResumeCompatibility {
  const reasons: string[] = [];
  const saved = journal.meta.fingerprint;
  if (journal.meta.commitSha !== current.commitSha) {
    reasons.push(`commit changed: journal ${journal.meta.commitSha ?? "none"} vs current ${current.commitSha ?? "none"}`);
  }
  if (saved.ruleCatalog !== current.ruleCatalog) reasons.push("rule catalog fingerprint changed");
  if (saved.profile !== current.profile) reasons.push(`profile changed: ${saved.profile} vs current ${current.profile}`);
  let aiOnlyActivation = false;
  if ((saved.configHash ?? null) !== (current.configHash ?? null)) {
    // AI-only continuation accepts exactly one supported change: the saved run
    // used the deterministic configuration (AI disabled), and the current
    // configuration differs only by enabling AI.
    const activationAllowed = options.allowAiActivation === true
      && typeof options.aiDisabledConfigHash === "string"
      && saved.configHash === options.aiDisabledConfigHash
      && current.configHash !== options.aiDisabledConfigHash;
    if (activationAllowed) {
      aiOnlyActivation = true;
    } else {
      reasons.push("scan configuration fingerprint changed");
    }
  }
  const snapshotChanged = (saved.snapshotId ?? null) !== (current.snapshotId ?? null);
  if (snapshotChanged) {
    const message = `workspace snapshot changed: journal ${saved.snapshotId ? saved.snapshotId.slice(0, 12) : "none"} vs current ${current.snapshotId ? current.snapshotId.slice(0, 12) : "none"}`;
    if (!options.allowSnapshotDrift) reasons.push(message);
  }
  if ((saved.aiPromptVersion ?? null) !== (current.aiPromptVersion ?? null)) reasons.push("AI prompt/context version changed");
  if (options.strictScanIdentity) {
    if ((saved.semanticGraphFingerprint ?? null) !== (current.semanticGraphFingerprint ?? null)) reasons.push("semantic graph fingerprint changed");
    if ((saved.dependencyGraphFingerprint ?? null) !== (current.dependencyGraphFingerprint ?? null)) reasons.push("dependency graph fingerprint changed");
  }
  const savedDb = saved.databaseRevisions ?? {};
  const currentDb = current.databaseRevisions ?? {};
  for (const key of new Set([...Object.keys(savedDb), ...Object.keys(currentDb)])) {
    if ((savedDb[key] ?? null) !== (currentDb[key] ?? null)) reasons.push(`dependency database revision changed for ${key}`);
  }

  for (const [tool, version] of Object.entries(current.toolVersions)) {
    if ((saved.toolVersions?.[tool] ?? null) !== version) {
      reasons.push(`tool version changed for ${tool}: ${saved.toolVersions?.[tool] ?? "none"} vs ${version ?? "none"}`);
    }
  }
  return {
    compatible: reasons.length === 0,
    reasons,
    snapshotChanged,
    ...(aiOnlyActivation ? { aiOnlyActivation: true } : {}),
    completedBatchIds: Object.values(journal.batches)
      .filter((batch) => batch.status === "completed")
      .map((batch) => batch.id),
  };
}
