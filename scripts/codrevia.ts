#!/usr/bin/env node
/* eslint-disable @typescript-eslint/no-explicit-any -- scanner/AI JSON is untrusted and validated at runtime */
/**
 * Codrevia local security CLI.
 *
 * Commands:
 *   codrevia tools list
 *   codrevia tools doctor
 *   codrevia tools update-db
 *   codrevia scan <dir> [--profile light|standard|deep|hybrid|deep-hybrid]
 *                        [--offline] [--ai] [--json out.json] [--semgrep-rules PATH]
 *                        [--journal-dir DIR] [--run-id ID] [--concurrency N]
 *   codrevia scan resume <run-id> <dir> [...same flags]
 *   codrevia scan status <run-id>
 *   codrevia scan export <run-id> [--out file.json]
 *   codrevia scan-pr <dir> --base <ref> [--head <ref>] [--json out.json]
 *
 * This CLI is local-only. It never uploads findings and never sends source code
 * anywhere: `scan export` writes a local bundle that an operator can hand to an
 * authenticated synchronisation step later.
 */

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  TOOL_DESCRIPTORS,
  discoverTool,
  resolveToolBinary,
  trivyDatabasePresent,
  runLocalScan,
  readJournal,
  readStages,
  defaultJournalRoot,
  runProcess,
  planConcurrency,
  snapshotResources,
  runPrScan,
  updateVulnerabilityDatabases,
  osvDatabasePresent,
} from "../src/lib/security-tools/index.ts";
import type { ScanProfile, ToolId } from "../src/lib/security-tools/types.ts";

const VERSION_PROBES: Record<ToolId, string[]> = {
  semgrep: ["--version"],
  trivy: ["--version"],
  gitleaks: ["version"],
  "osv-scanner": ["--version"],
  bandit: ["--version"],
  gosec: ["-version"],
  "eslint-plugin-security": ["--version"],
  checkov: ["--version"],
};

interface ParsedArgs {
  positional: string[];
  flags: Record<string, string | boolean>;
}

function parseArgs(argv: string[]): ParsedArgs {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith("--")) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function boolFlag(flags: Record<string, string | boolean>, key: string): boolean {
  return flags[key] === true || flags[key] === "true";
}

function strFlag(flags: Record<string, string | boolean>, key: string): string | null {
  const value = flags[key];
  return typeof value === "string" ? value : null;
}

function printToolTable(rows: string[][]): void {
  const widths = rows[0].map((_, index) => Math.max(...rows.map((row) => (row[index] ?? "").length)));
  for (const row of rows) {
    console.log(row.map((cell, index) => (cell ?? "").padEnd(widths[index])).join("  ").trimEnd());
  }
}

async function cmdToolsList(): Promise<void> {
  const rows: string[][] = [["TOOL", "STATUS", "VERSION", "PATH", "SOURCE", "OFFLINE", "DATABASE"]];
  for (const descriptor of TOOL_DESCRIPTORS) {
    const discovered = await discoverTool(descriptor, VERSION_PROBES[descriptor.id]);
    rows.push([
      descriptor.id,
      discovered.path ? "available" : "missing",
      discovered.version ?? "-",
      discovered.path ?? "-",
      discovered.source,
      descriptor.offlineCapable ? "yes" : "no",
      descriptor.requiresDatabase ? (trivyDatabasePresent() ? "present" : "missing") : "n/a",
    ]);
  }
  printToolTable(rows);
}

async function cmdToolsDoctor(): Promise<void> {
  const resources = snapshotResources();
  console.log(`Host: ${resources.cpuCount} CPU core(s), ${(resources.totalMemBytes / 1024 ** 3).toFixed(1)} GB RAM, ${resources.freeDiskBytes ? (resources.freeDiskBytes / 1024 ** 3).toFixed(1) : "?"} GB free disk`);
  console.log(`Concurrency plan: ${planConcurrency(resources).reason}`);
  console.log(`Tool cache: ${resolve(".codrevia-tools", "bin")}`);
  console.log(`Journal root: ${defaultJournalRoot()}`);
  console.log("");
  for (const descriptor of TOOL_DESCRIPTORS) {
    const discovered = await discoverTool(descriptor, VERSION_PROBES[descriptor.id]);
    console.log(`${descriptor.displayName} (${descriptor.id})`);
    console.log(`  available: ${discovered.path ? "yes" : "no"}`);
    console.log(`  version: ${discovered.version ?? "unknown"}`);
    console.log(`  path: ${discovered.path ?? "-"}`);
    console.log(`  licence: ${descriptor.license}`);
    console.log(`  categories: ${descriptor.categories.join(", ")}`);
    console.log(`  languages: ${descriptor.languages.join(", ")}`);
    console.log(`  offline: ${descriptor.offlineCapable ? "supported" : "not supported"}`);
    const database = descriptor.id === "osv-scanner" ? osvDatabasePresent() : trivyDatabasePresent();
    console.log(`  database: ${descriptor.requiresDatabase ? (database ? "present" : "missing (run tools update-db)") : "not required"}`);
    console.log(`  executes project code: ${descriptor.executesProjectCode ? "yes" : "no"}`);
    console.log("");
  }
  const semgrep = resolveToolBinary("semgrep");
  if (!semgrep) console.log("Semgrep note: offline runs need --semgrep-rules <local rules dir>; `--config auto` requires network.");
}

async function cmdToolsUpdateDb(): Promise<void> {
  const result = await updateVulnerabilityDatabases({ toolRoot: process.cwd(), targetDir: process.cwd() });
  for (const line of result.lines) console.log(line);
}

function readFlagProfile(flags: Record<string, string | boolean>): ScanProfile {
  const raw = strFlag(flags, "profile") ?? "standard";
  const allowed: ScanProfile[] = ["light", "standard", "deep", "hybrid", "deep-hybrid"];
  if (!allowed.includes(raw as ScanProfile)) {
    throw new Error(`unknown profile "${raw}". Expected: ${allowed.join(" | ")}`);
  }
  return raw as ScanProfile;
}

async function cmdScan(target: string | undefined, flags: Record<string, string | boolean>): Promise<void> {
  if (!target) throw new Error("scan needs a target directory");
  const profile = readFlagProfile(flags);
  const summary = await runLocalScan({
    targetDir: target,
    profile,
    offline: boolFlag(flags, "offline"),
    ai: boolFlag(flags, "ai"),
    aiConsent: boolFlag(flags, "ai-consent"),
    semgrepRules: strFlag(flags, "semgrep-rules"),
    journalRoot: strFlag(flags, "journal-dir") ?? undefined,
    concurrency: Number(strFlag(flags, "concurrency")) || undefined,
    skipNative: boolFlag(flags, "no-native"),
    onProgress: (event) => console.log(`[batch] ${event.batchId}: ${event.status}${event.message ? ` (${event.message})` : ""}`),
  });
  const jsonPath = strFlag(flags, "json");
  if (jsonPath) writeFileSync(resolve(jsonPath), JSON.stringify(summary, null, 2) + "\n", "utf8");

  console.log("");
  console.log(`Run: ${summary.runId}`);
  console.log(`Target: ${summary.targetDir}`);
  console.log(`Commit: ${summary.fingerprint.commitSha ?? "(none)"}`);
  console.log(`Profile: ${summary.profile}${summary.offline ? " (offline)" : ""}`);
  console.log(`Status: ${summary.status}`);
  console.log(`Findings: ${summary.findings.length}`);
  const bySeverity = summary.findings.reduce<Record<string, number>>((acc, finding) => {
    acc[finding.severity] = (acc[finding.severity] ?? 0) + 1;
    return acc;
  }, {});
  console.log(`Severity: ${Object.entries(bySeverity).map(([key, value]) => `${key}=${value}`).join(" ") || "none"}`);
  console.log("");
  console.log("Batches:");
  for (const batch of summary.batches) {
    console.log(`  ${batch.id.padEnd(28)} ${batch.status.padEnd(10)} findings=${batch.findings}${batch.error ? ` error=${batch.error}` : ""}`);
  }
  if (summary.limitations.length > 0) {
    console.log("");
    console.log("Limitations:");
    for (const limitation of summary.limitations) console.log(`  - ${limitation}`);
  }
  console.log("");
  console.log(`Journal (local only, not uploaded): ${summary.journalPath}`);
  if (jsonPath) console.log(`JSON report: ${resolve(jsonPath)}`);
}

async function cmdResume(runId: string | undefined, target: string | undefined, flags: Record<string, string | boolean>): Promise<void> {
  if (!runId || !target) throw new Error("usage: codrevia scan resume <run-id> <dir>");
  const summary = await runLocalScan({
    targetDir: target,
    profile: readFlagProfile(flags),
    offline: boolFlag(flags, "offline"),
    ai: boolFlag(flags, "ai"),
    aiConsent: boolFlag(flags, "ai-consent"),
    semgrepRules: strFlag(flags, "semgrep-rules"),
    journalRoot: strFlag(flags, "journal-dir") ?? undefined,
    runId,
    resume: true,
    onProgress: (event) => console.log(`[batch] ${event.batchId}: ${event.status}${event.message ? ` (${event.message})` : ""}`),
  });
  console.log(`Resumed ${summary.runId}: ${summary.status}, ${summary.findings.length} finding(s).`);
}

function cmdPlan(runId: string | undefined, flags: Record<string, string | boolean>): void {
  if (!runId) throw new Error("usage: codrevia scan plan <run-id>");
  const root = strFlag(flags, "journal-dir") ?? undefined;
  const journal = readJournal(runId, root);
  if (!journal) throw new Error(`no local journal for run ${runId}`);
  console.log(`Run: ${journal.meta.runId}`);
  console.log(`Status: ${journal.meta.status}`);
  console.log(`Target: ${journal.meta.targetDir}`);
  console.log(`Commit: ${journal.meta.commitSha ?? "(none)"}`);
  console.log(`Profile: ${journal.meta.profile}`);
  console.log(`AI enabled: ${journal.meta.aiEnabled}`);
  console.log(`Findings (persisted): ${journal.findings.length}`);
  console.log("");
  // Stage statuses
  const persistedStages = readStages(runId, root);
  let stages: Array<{ id: string; status: string; findings: number; files: string[]; error: string | null }> = [];
  if (Object.keys(persistedStages).length > 0) {
    const byId = new Map(Object.values(persistedStages).map((s) => [s.id, s]));
    // Merge legacy transmission stages that are not yet persisted as records.
    const transmissionPath = join(journal.path, "ai-transmission.json");
    if (existsSync(transmissionPath)) {
      try {
        const t = JSON.parse(readFileSync(transmissionPath, "utf8"));
        for (const s of Array.isArray(t.stages) ? t.stages : []) {
          if (s && typeof s.id === "string" && !byId.has(s.id)) {
            byId.set(s.id, { id: s.id, type: s.stage ?? "module", status: s.status, model: t.model ?? null, files: s.files ?? [], findings: [], startedAt: null, completedAt: null, error: s.error ?? null, errorClass: null, runId: null, targetDir: null, commitSha: null, profile: null, configHash: null } as any);
          }
        }
      } catch { /* ignore */ }
    }
    stages = [...byId.values()].map((s: any) => ({
      id: s.id,
      status: s.status,
      findings: Array.isArray(s.findings) ? s.findings.length : 0,
      files: s.files ?? [],
      error: s.error ?? null,
    }));
  } else {
    // Legacy: derive from ai-transmission.json
    const transmissionPath = join(journal.path, "ai-transmission.json");
    if (existsSync(transmissionPath)) {
      try {
        const t = JSON.parse(readFileSync(transmissionPath, "utf8"));
        stages = (Array.isArray(t.stages) ? t.stages : []).map((s: any) => ({
          id: String(s.id),
          status: String(s.status),
          findings: Number(s.findings ?? 0),
          files: Array.isArray(s.files) ? s.files : [],
          error: s.error ?? null,
        }));
      } catch {
        // ignore
      }
    }
  }
  console.log("AI stages:");
  for (const stage of stages) {
    console.log(`  ${stage.id.padEnd(24)} ${stage.status.padEnd(10)} findings=${stage.findings}${stage.error ? ` error=${stage.error}` : ""}`);
  }
  const reusable = stages.filter((s) => s.status === "completed").map((s) => s.id);
  const eligible = stages.filter((s) => s.status === "failed" || s.status === "unknown" || s.status === "pending").map((s) => s.id);
  console.log("");
  console.log(`Reusable stages (${reusable.length}): ${reusable.join(", ") || "none"}`);
  console.log(`Eligible failed/pending stages (${eligible.length}): ${eligible.join(", ") || "none"}`);
  console.log("");
  console.log("Source batches for final aggregation:");
  for (const id of Object.keys(journal.batches)) console.log(`  - ${id} (${journal.batches[id].findings} finding(s))`);
  console.log("");
  console.log("Expected actions:");
  console.log(`  Reuse completed AI stages: ${reusable.length}`);
  console.log(`  Retry eligible AI stages: ${eligible.length}`);
  console.log(`  Rerun native rules: No`);
  console.log(`  Rerun Semgrep: No`);
  console.log(`  Rerun Trivy: No`);
  console.log(`  Rerun Gitleaks: No`);
  console.log(`  Rerun OSV Scanner: No`);
  console.log(`  Gemini API requests: 0 (planning only)`);
  console.log(`  Remote sync: 0 (planning only)`);
  console.log("");
  console.log("Unresolved compatibility issues: none (read-only plan)");
}

function cmdStatus(runId: string | undefined, flags: Record<string, string | boolean>): void {
  if (!runId) throw new Error("usage: codrevia scan status <run-id>");
  const journal = readJournal(runId, strFlag(flags, "journal-dir") ?? undefined);
  if (!journal) throw new Error(`no local journal for run ${runId}`);
  console.log(`Run: ${journal.meta.runId}`);
  console.log(`Status: ${journal.meta.status}`);
  console.log(`Target: ${journal.meta.targetDir}`);
  console.log(`Commit: ${journal.meta.commitSha ?? "(none)"}`);
  console.log(`Persistence: ${journal.meta.persistence} (the Control Plane database does NOT contain this run)`);
  console.log(`Completed batches: ${Object.keys(journal.batches).join(", ") || "none"}`);
  console.log(`Findings: ${journal.findings.length}`);
  console.log(`Journal: ${journal.path}`);
}

function cmdExport(runId: string | undefined, flags: Record<string, string | boolean>): void {
  if (!runId) throw new Error("usage: codrevia scan export <run-id> [--out file.json]");
  const journal = readJournal(runId, strFlag(flags, "journal-dir") ?? undefined);
  if (!journal) throw new Error(`no local journal for run ${runId}`);
  const bundle = {
    schema: "codrevia.local-run.v1",
    exportedAt: new Date().toISOString(),
    persistence: "local-only",
    uploaded: false,
    run: journal.meta,
    events: journal.events,
    batches: journal.batches,
    findings: journal.findings,
  };
  const out = strFlag(flags, "out") ?? `codrevia-${runId}.json`;
  writeFileSync(resolve(out), JSON.stringify(bundle, null, 2) + "\n", "utf8");
  console.log(`Wrote local bundle to ${resolve(out)}`);
  console.log("This bundle was NOT uploaded. Authenticated synchronisation is a separate, explicit step.");
}

async function cmdSync(runId: string | undefined, flags: Record<string, string | boolean>): Promise<void> {
  if (!runId) throw new Error("usage: codrevia scan sync <run-id> --url <url> --project <slug>");
  const { resolveCredentials, syncRunToControlPlane } = await import("../src/lib/security-tools/control-plane-sync.ts");
  const creds = resolveCredentials({
    url: strFlag(flags, "url"),
    token: strFlag(flags, "token-env") ? process.env[strFlag(flags, "token-env")!] ?? null : null,
    project: strFlag(flags, "project"),
  });
  if (!creds.project) throw new Error("pass --project <slug> or set CODREVIA_PROJECT");
  const result = await syncRunToControlPlane({
    runId,
    journalRoot: strFlag(flags, "journal-dir") ?? undefined,
    url: creds.url,
    token: creds.token,
    project: creds.project,
    onProgress: (line) => console.log(`[sync] ${line}`),
  });
  console.log(`remote run: ${result.remoteRunId} (${result.alreadySynced ? "already existed" : "created"})`);
  console.log(`batches: ${result.batchesSynced}  findings: ${result.findingsSynced}`);
  if (result.errors.length > 0) {
    console.log("sync errors:");
    for (const line of result.errors) console.log(`  - ${line}`);
  }
  console.log(result.ok ? "sync complete" : "sync incomplete (see errors)");
}

// ── scan-pr ────────────────────────────────────────────────────────────────

async function cmdScanPr(target: string | undefined, flags: Record<string, string | boolean>): Promise<void> {
  if (!target) throw new Error("scan-pr needs a repository path");
  const base = strFlag(flags, "base");
  if (!base) throw new Error("scan-pr needs --base <ref>");
  const summary = await runPrScan({
    targetDir: resolve(target),
    base,
    head: strFlag(flags, "head") ?? "HEAD",
  });
  const jsonPath = strFlag(flags, "json");
  if (jsonPath) writeFileSync(resolve(jsonPath), JSON.stringify(summary, null, 2) + "\n", "utf8");

  if (summary.changedFiles === 0) {
    console.log("No changed files in this range.");
    return;
  }
  console.log(`PR scan ${summary.base.slice(0, 8)}...${summary.head.slice(0, 8)} across ${summary.changedFiles} file(s)`);
  console.log(`Introduced: ${summary.introduced.length}  Fixed: ${summary.fixed.length}  Pre-existing (unchanged): ${summary.preExistingCount}`);
  for (const finding of summary.introduced.slice(0, 50)) {
    console.log(`  + ${finding.file}:${finding.line} [${finding.severity}] ${finding.scannerRuleId} — ${finding.title}`);
  }
  for (const finding of summary.fixed.slice(0, 20)) {
    console.log(`  - ${finding.file}:${finding.line} [${finding.severity}] ${finding.scannerRuleId}`);
  }
  console.log("Note: external scanners are not incremental; run a full scan for complete coverage.");
}


function usage(): void {
  console.log(`Codrevia local security CLI

  codrevia tools list
  codrevia tools doctor
  codrevia tools update-db
  codrevia scan <dir> [--profile <p>] [--offline] [--ai --ai-consent] [--json <out>] [--semgrep-rules <path>]
                      [--journal-dir <dir>] [--run-id <id>] [--concurrency <n>] [--no-native]
  codrevia scan resume <run-id> <dir> [--profile <p>] [--offline] [--semgrep-rules <path>]
  codrevia scan status <run-id>
  codrevia scan export <run-id> [--out <file>]
  codrevia scan sync <run-id> --url <url> --project <slug> [--journal-dir <dir>] [--token-env NAME]
  codrevia scan-pr <dir> --base <ref> [--head <ref>] [--json <out>]

Profiles: light | standard | deep | hybrid | deep-hybrid
`);
}

export async function main(argv: string[]): Promise<number> {
  const { positional, flags } = parseArgs(argv);
  const [group, action, extra] = positional;
  try {
    if (!group || group === "help" || group === "--help") {
      usage();
      return 0;
    }
    if (group === "tools") {
      if (action === "list") return await cmdToolsList(), 0;
      if (action === "doctor") return await cmdToolsDoctor(), 0;
      if (action === "update-db") return await cmdToolsUpdateDb(), 0;
      usage();
      return 1;
    }
    if (group === "scan") {
      if (action === "plan") return cmdPlan(positional[2], flags), 0;
      if (action === "resume") {
        if (boolFlag(flags, "dry-run")) {
          cmdPlan(extra, flags);
          return 0;
        }
        return await cmdResume(extra, positional[3], flags), 0;
      }
      if (action === "status") return cmdStatus(action === "status" ? positional[2] : undefined, flags), 0;
      if (action === "sync") return await cmdSync(positional[2], flags), 0;
      if (action === "export") return cmdExport(positional[2], flags), 0;
      return await cmdScan(action, flags), 0;
    }
    if (group === "scan" satisfies string) {
      // handled above
    }
    if (group === "scan-pr") return await cmdScanPr(action, flags), 0;
    usage();
    return 1;
  } catch (error) {
    console.error(`error: ${error instanceof Error ? error.message : String(error)}`);
    return 1;
  }
}

const invokedPath = process.argv[1] ?? "";
if (invokedPath.endsWith("codrevia.ts") || invokedPath.endsWith("codrevia.mjs")) {
  const code = await main(process.argv.slice(2));
  process.exit(code);
}
