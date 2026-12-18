/* eslint-disable @typescript-eslint/no-explicit-any -- rule findings are untyped JSON */
// src/lib/security-tools/pr-scan.ts
/**
 * Differential native PR scan used by `codrevia scan-pr`.
 *
 * The native deterministic catalog runs on both sides of the commit range, so
 * introduced / pre-existing / fixed are real comparisons, not line-diff
 * guesses. External scanners are never run here because they are not
 * incremental; callers must state that limitation.
 */

import { resolve } from "node:path";
import { runProcess } from "./process-runner.ts";

export interface PrScanOptions {
  targetDir: string;
  base: string;
  head?: string;
  /** Safety cap on the number of changed files scanned on both sides. */
  maxFiles?: number;
}

export interface PrScanSummary {
  schema: "codrevia.scan-pr.v2";
  base: string;
  head: string;
  changedFiles: number;
  introduced: any[];
  fixed: any[];
  preExistingCount: number;
  perFile: Array<{ file: string; introduced: number; fixed: number }>;
  limitations: string[];
}

async function git(args: string[], cwd: string): Promise<{ ok: boolean; out: string }> {
  const result = await runProcess({ command: "/usr/bin/git", args, cwd, timeoutMs: 60_000, maxOutputBytes: 20 * 1024 * 1024 });
  return { ok: result.status === "ok", out: result.stdout };
}

export async function runPrScan(options: PrScanOptions): Promise<PrScanSummary> {
  const dir = resolve(options.targetDir);
  const head = options.head ?? "HEAD";
  const { scanSecurityLinesWithAdditions } = await import("../reviewer-core/additional-security-rules/index.ts");

  const headSha = (await git(["rev-parse", head], dir)).out.trim();
  const baseSha = (await git(["rev-parse", options.base], dir)).out.trim();
  if (!headSha || !baseSha) throw new Error("could not resolve the base/head revisions");

  const changedRaw = await git(["diff", "--name-only", "--diff-filter=ACMR", `${baseSha}...${headSha}`], dir);
  const changedFiles = changedRaw.out.split("\n").map((line) => line.trim()).filter(Boolean);

  const keyOf = (finding: any, lineText: string) => `${finding.scannerRuleId}|${lineText.trim()}`;
  const scanSide = async (side: string, file: string): Promise<Array<{ key: string; finding: any }>> => {
    const shown = await git(["show", `${side}:${file}`], dir);
    if (!shown.ok || !shown.out) return [];
    const lines = shown.out.split(/\r?\n/).map((content, index) => ({ lineNumber: index + 1, content }));
    const findings = scanSecurityLinesWithAdditions(file, lines);
    return findings.map((finding: any) => ({ key: keyOf(finding, lines[finding.line - 1]?.content ?? ""), finding }));
  };

  const introduced: any[] = [];
  const fixed: any[] = [];
  let preExisting = 0;
  const perFile: Array<{ file: string; introduced: number; fixed: number }> = [];

  for (const file of changedFiles.slice(0, options.maxFiles ?? 2000)) {
    const headFindings = await scanSide(headSha, file);
    const baseFindings = await scanSide(baseSha, file);
    const baseKeys = new Set(baseFindings.map((entry) => entry.key));
    const headKeys = new Set(headFindings.map((entry) => entry.key));
    const legacyCompat = (finding: any) => ({
      ...finding,
      file,
      schemaVersion: 2,
      engineId: "codrevia-native",
      engineVersion: null,
      originalRuleId: finding.scannerRuleId ?? null,
      originalSeverity: finding.severity ?? null,
      originalConfidence: finding.confidence ?? null,
      detectionMethod: finding.detectionMethod ?? "deterministic-pattern",
      sourceProvenance: {
        contentId: "codrevia-native",
        license: "Codrevia proprietary/internal",
        classification: "internal-approved",
        sourceUrl: null,
      },
    });
    for (const entry of headFindings) {
      if (baseKeys.has(entry.key)) preExisting += 1;
      else introduced.push(legacyCompat(entry.finding));
    }
    for (const entry of baseFindings) if (!headKeys.has(entry.key)) fixed.push(legacyCompat(entry.finding));
    perFile.push({
      file,
      introduced: headFindings.filter((entry) => !baseKeys.has(entry.key)).length,
      fixed: baseFindings.filter((entry) => !headKeys.has(entry.key)).length,
    });
  }

  return {
    schema: "codrevia.scan-pr.v2",
    base: baseSha,
    head: headSha,
    changedFiles: changedFiles.length,
    introduced,
    fixed,
    preExistingCount: preExisting,
    perFile,
    limitations: [
      "native deterministic rules ran on both sides of the commit range (differential, not line-diff only)",
      "external scanners are not incremental; run `codrevia scan <dir> --profile deep` on the head checkout for full coverage",
    ],
  };
}
