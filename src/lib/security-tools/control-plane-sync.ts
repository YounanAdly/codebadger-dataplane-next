/* eslint-disable @typescript-eslint/no-explicit-any -- scan JSON is untrusted and validated at runtime */
// src/lib/security-tools/control-plane-sync.ts
/**
 * Authenticated synchronisation of a local CLI scan into a Codrevia Control Plane.
 *
 * Auth model (no database credentials in the CLI):
 * - endpoint: `<CODREVIA_URL>/api/cli/projects/<slug>/scans`
 * - bearer: a Codrevia CLI token (`cb_cli_...`), the same credential the
 *   `codrevia auth login` flow issues. The server resolves the user, their
 *   project membership, and the project id itself; the client never sends a
 *   project id that the server trusts.
 *
 * Idempotency: every action is safe to repeat. `create` is keyed by the local
 * run id, `batch` upserts a checkpoint, findings use `(runId, fingerprint)`,
 * and `finalize` uses a stable key. A second sync therefore adds no rows.
 *
 * Failure policy: one attempt per action, no retry loop, no fallback provider.
 */

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { BatchRecord, NormalizedFinding, ScanRunSummary } from "./types.ts";
import { atomicWriteJson, type SyncReceipt } from "./sync-receipt.ts";
import { remoteAdditiveFields, upgradeLegacyFinding } from "./finding-schema.ts";

export interface SyncOptions {
  runId: string;
  journalRoot?: string;
  url: string;
  token: string;
  project: string;
  /** Live scan summary. When omitted, `<journal>/summary.json` is used if present. */
  summary?: ScanRunSummary | null;
  /**
   * Batches the server already accepted. They are not sent again, but their
   * original index is kept so a later batch cannot overwrite their checkpoint.
   */
  skipBatchIds?: string[];
  onProgress?: (message: string) => void;
}

export interface SyncResult {
  ok: boolean;
  remoteRunId: string | null;
  created: boolean;
  batchesSynced: number;
  findingsSynced: number;
  alreadySynced: boolean;
  errors: string[];
  /** Batch ids the server did not accept; everything else was uploaded. */
  batchesFailed: string[];
  /** True only when the server confirmed the finalize action. */
  finalized: boolean;
  /** True when the server already confirmed the exact final state. */
  finalizeSkipped: boolean;
}

interface Credentials {
  url: string;
  token: string;
}

export class SyncError extends Error {
  status: number | null;
  constructor(message: string, status: number | null = null) {
    super(message);
    this.name = "SyncError";
    this.status = status;
  }
}

function normalizeUrl(value: string): string {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new SyncError(`invalid Codrevia URL: ${value}`);
  }
  const local = ["127.0.0.1", "localhost", "[::1]"].includes(parsed.hostname);
  if (parsed.protocol !== "https:" && !(local && parsed.protocol === "http:")) {
    throw new SyncError("use an HTTPS Codrevia URL, or http://127.0.0.1 for local development");
  }
  return parsed.origin;
}

export function resolveCredentials(input: { url?: string | null; token?: string | null; project?: string | null }): Credentials & { project: string | null } {
  const url = input.url ?? process.env.CODREVIA_URL ?? process.env.CODEBADGER_URL ?? null;
  const token = input.token ?? process.env.CODREVIA_TOKEN ?? process.env.CODEBADGER_TOKEN ?? null;
  const project = input.project ?? process.env.CODREVIA_PROJECT ?? null;
  if (!url) throw new SyncError("no Codrevia URL: pass --url or set CODREVIA_URL");
  if (!token) throw new SyncError("no Codrevia token: pass --token-env or set CODREVIA_TOKEN (codrevia auth login)");
  if (!/^cb_cli_[A-Za-z0-9_-]{43}$/.test(token)) throw new SyncError("token is not a Codrevia CLI token (expected cb_cli_...)");
  return { url: normalizeUrl(url), token, project };
}

async function post(url: string, token: string, body: unknown): Promise<{ status: number; data: any }> {
  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}`, accept: "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(30_000),
      redirect: "error",
    });
  } catch (error) {
    throw new SyncError(`control plane unreachable: ${error instanceof Error ? error.message : String(error)}`);
  }
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const reason = typeof data?.error === "string" ? data.error : `HTTP ${response.status}`;
    throw new SyncError(`sync rejected: ${reason}`, response.status);
  }
  return { status: response.status, data };
}

function clip(value: string | null | undefined, max: number): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed ? trimmed.slice(0, max) : null;
}

/**
 * Map a normalized engine finding onto the Control Plane scan-finding schema.
 * Only real values are sent: an absent field stays absent, never guessed.
 */
export function toRemoteFinding(finding: NormalizedFinding): Record<string, unknown> {
  // Upgrade legacy v1 records in the payload without changing id/fingerprint.
  const upgraded = upgradeLegacyFinding(finding);
  const external = (upgraded.provenance ?? []).find((entry) => entry.tool !== "codrevia-native");
  const additive = remoteAdditiveFields(upgraded);
  return {
    fingerprint: upgraded.fingerprint,
    severity: upgraded.severity,
    category: "security",
    source: upgraded.source,
    ruleId: clip(upgraded.nativeRuleId ?? external?.toolRuleId ?? external?.tool ?? null, 160),
    title: upgraded.title.slice(0, 300),
    file: upgraded.file.slice(0, 500),
    line: upgraded.line,
    lineEnd: upgraded.endLine ?? null,
    tool: clip((upgraded.provenance ?? []).map((entry) => entry.tool).join(", "), 60),
    cwe: clip((upgraded.cwe ?? []).join(", "), 80),
    cve: clip((upgraded.cve ?? []).join(", "), 40),
    packageName: clip(upgraded.package?.name, 200),
    packageVersion: clip(upgraded.package?.version, 80),
    confidence: clip(upgraded.confidence, 40),
    validation: clip(upgraded.validation, 40),
    explanation: clip(upgraded.description, 8000),
    suggestion: clip(upgraded.remediation, 8000),
    evidence: clip(upgraded.evidence, 8000),
    references: (upgraded.references ?? []).slice(0, 20),
    schemaVersion: 2,
    engineId: upgraded.engineId ?? null,
    engineVersion: upgraded.engineVersion ?? null,
    originalRuleId: upgraded.originalRuleId ?? null,
    originalSeverity: upgraded.originalSeverity ?? null,
    originalConfidence: upgraded.originalConfidence ?? null,
    owasp: clip((upgraded.owasp ?? []).join(", "), 160) ?? null,
    capec: clip((upgraded.capec ?? []).join(", "), 160) ?? null,
    attack: clip((upgraded.attack ?? []).join(", "), 160) ?? null,
    ghsa: clip((upgraded.ghsa ?? []).join(", "), 160) ?? null,
    affectedRanges: (upgraded.affectedRanges ?? []).length ? upgraded.affectedRanges : null,
    detectionMethod: upgraded.detectionMethod ?? null,
    packageEcosystem: upgraded.packageIdentity?.ecosystem ?? upgraded.package?.ecosystem ?? null,
    correlationKey: upgraded.correlationKey ?? null,
    sourceProvenance: additive.sourceProvenance ?? null,
    kev: upgraded.kev ?? null,
    evidenceRef: upgraded.evidenceRef ?? null,
  };
}

function readStoredSummary(journalPath: string): ScanRunSummary | null {
  const file = join(journalPath, "summary.json");
  if (!existsSync(file)) return null;
  try {
    return JSON.parse(readFileSync(file, "utf8")) as ScanRunSummary;
  } catch {
    return null;
  }
}

function toolReport(summary: ScanRunSummary | null): {
  toolStatus: Record<string, "completed" | "failed" | "skipped">;
  skippedTools: string[];
  warnings: string[];
  durationMs: number | null;
} {
  const toolStatus: Record<string, "completed" | "failed" | "skipped"> = {};
  const skippedTools: string[] = [];
  if (summary) {
    for (const scanner of summary.scanners) {
      const status = scanner.status === "ok" || scanner.status === "no-findings"
        ? "completed"
        : scanner.status === "skipped" || scanner.status === "unavailable"
          ? "skipped"
          : "failed";
      toolStatus[scanner.tool] = status;
      if (status === "skipped") skippedTools.push(scanner.tool);
    }
  }
  return {
    toolStatus,
    skippedTools,
    warnings: (summary?.limitations ?? []).map((line) => line.slice(0, 500)).slice(0, 50),
    durationMs: summary?.completedAt ? Date.parse(summary.completedAt) - Date.parse(summary.startedAt) : null,
  };
}

function batchDuration(summary: ScanRunSummary | null, batchId: string): number | null {
  const batch: BatchRecord | undefined = summary?.batches.find((entry) => entry.id === batchId);
  return batch?.durationMs ?? null;
}

export async function syncRunToControlPlane(options: SyncOptions): Promise<SyncResult> {
  const { readJournal } = await import("./local-journal.ts");
  const journal = readJournal(options.runId, options.journalRoot);
  if (!journal) throw new SyncError(`no local journal for run ${options.runId}`);

  const summary = options.summary ?? readStoredSummary(journal.path);
  const report = toolReport(summary);
  const base = `${normalizeUrl(options.url)}/api/cli/projects/${encodeURIComponent(options.project)}/scans`;
  const progress = options.onProgress ?? (() => {});
  const errors: string[] = [];
  const batchIds = Object.keys(journal.findingsByBatch);
  const skip = new Set(options.skipBatchIds ?? []);

  progress(`creating run ${journal.meta.runId} on ${normalizeUrl(options.url)}`);
  const created = await post(base, options.token, {
    action: "create",
    requestId: journal.meta.runId,
    commitSha: journal.meta.commitSha,
    profile: journal.meta.profile,
    engine: "codrevia-cli",
    toolVersions: summary?.fingerprint.toolVersions ?? journal.meta.fingerprint.toolVersions,
    batchPlan: batchIds.length ? batchIds : Object.keys(journal.batches),
    startedAt: journal.meta.startedAt,
    toolStatus: report.toolStatus,
    skippedTools: report.skippedTools,
    warnings: report.warnings,
  });
  const remoteRunId: string = created.data?.runId;
  if (!remoteRunId) throw new SyncError("control plane did not return a run id");

  let batchesSynced = 0;
  let findingsSynced = 0;
  let finalized = false;
  let finalizeSkipped = false;
  const batchesFailed: string[] = [];
  const batchCount = Math.max(1, batchIds.length);

  for (let index = 0; index < batchIds.length; index++) {
    const batchId = batchIds[index];
    // Already accepted: keep its index, send nothing.
    if (skip.has(batchId)) continue;
    const findings = journal.findingsByBatch[batchId] ?? [];
    const record = journal.batches[batchId];
    try {
      const result = await post(base, options.token, {
        action: "batch",
        runId: remoteRunId,
        batchId,
        batchIndex: index,
        batchCount,
        status: record?.status === "failed" ? "failed" : "completed",
        findings: findings.map(toRemoteFinding),
        error: record?.error ?? null,
        durationMs: record?.durationMs ?? batchDuration(summary, batchId),
      });
      batchesSynced += 1;
      findingsSynced = Number(result.data?.findings ?? findingsSynced);
      progress(`synced batch ${batchId} (${findings.length} finding(s))`);
    } catch (error) {
      batchesFailed.push(batchId);
      errors.push(`${batchId}: ${error instanceof Error ? error.message : String(error)}`);
      progress(`batch ${batchId} failed to sync`);
    }
  }

  // Skip finalize only when the server itself reports the run is already
  // finalized AND every batch was already accepted AND nothing failed now.
  // Otherwise finalize is sent so the remote run is reconciled with the journal.
  const serverAlreadyFinalized = created.data?.created === false && created.data?.finalized === true;
  const allBatchesUploaded = skip.size === batchIds.length;
  if (serverAlreadyFinalized && allBatchesUploaded && batchesFailed.length === 0) {
    finalized = true;
    finalizeSkipped = true;
    progress("finalize already confirmed by the server; skipped");
  } else {
    try {
      await post(base, options.token, {
        action: "finalize",
        runId: remoteRunId,
        status: journal.meta.status,
        findingsCount: journal.findings.length,
        durationMs: report.durationMs,
        error: errors.length > 0 ? errors.join("; ").slice(0, 600) : null,
        batchesCompleted: Object.keys(journal.batches).length,
        batchesTotal: batchCount,
        toolStatus: report.toolStatus,
        skippedTools: report.skippedTools,
        warnings: report.warnings,
      });
      finalized = true;
    } catch (error) {
      errors.push(`finalize: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  const receipt: SyncReceipt = {
    schema: "codrevia.sync-receipt.v1",
    runId: journal.meta.runId,
    remoteRunId,
    url: normalizeUrl(options.url),
    project: options.project,
    syncedAt: new Date().toISOString(),
    batchesSynced,
    findingsSynced,
    created: created.data?.created === true,
    errors,
  };
  atomicWriteJson(`${journal.path}/sync.json`, receipt);

  return {
    ok: errors.length === 0,
    remoteRunId,
    created: created.data?.created === true,
    batchesSynced,
    findingsSynced,
    alreadySynced: created.data?.created === false,
    errors,
    batchesFailed,
    finalized,
    finalizeSkipped,
  };
}
