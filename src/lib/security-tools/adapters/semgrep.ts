/* eslint-disable @typescript-eslint/no-explicit-any -- scanner/AI JSON is untrusted and validated at runtime */
// src/lib/security-tools/adapters/semgrep.ts
/**
 * Semgrep Community Edition adapter.
 *
 * Runs `semgrep scan --json`. Semgrep never executes the scanned project; it
 * parses source files only. Exit codes: 0 = clean, 1 = findings (or internal
 * error, disambiguated via the JSON `errors` array), >=2 = fatal.
 *
 * `--metrics=off` and `--disable-version-check` keep the run offline. In
 * offline mode a local rules path is REQUIRED — `--config auto` downloads
 * rules and is never used without network.
 */

import { existsSync } from "node:fs";
import { resolve } from "node:path";
import type { NormalizedFinding, ScannerResult } from "../types.ts";
import { runProcess } from "../process-runner.ts";
import { buildFinding, collectCwes, normalizeSeverity, safeJsonParse } from "../normalize.ts";

export interface SemgrepOptions {
  binary: string;
  version: string | null;
  targetDir: string;
  offline: boolean;
  rulesPath?: string | null;
  timeoutMs?: number;
  signal?: AbortSignal;
}

/**
 * Semgrep prefixes local config-file rule ids with the config path
 * (e.g. `Users.me.rules.codrevia-eval-dynamic-input`). Keep the stable rule id
 * so reports never expose an absolute developer path.
 */
function localRuleId(checkId: string): string {
  const marker = ".codrevia-";
  const index = checkId.lastIndexOf(marker);
  return index === -1 ? checkId : checkId.slice(index + 1);
}

export async function runSemgrep(options: SemgrepOptions): Promise<ScannerResult> {
  const startedAt = Date.now();
  // Resolve against the caller CWD: semgrep runs with the scanned repo as cwd.
  const config = options.rulesPath ? resolve(options.rulesPath) : null;
  if (options.offline && !config) {
    return {
      tool: "semgrep",
      status: "skipped",
      version: options.version,
      exitCode: null,
      durationMs: 0,
      invocation: "(not run)",
      findings: [],
      error: null,
      warnings: ["offline mode requires a local semgrep rules path (--semgrep-rules); `--config auto` needs network"],
    };
  }
  if (config && !existsSync(resolve(config))) {
    return {
      tool: "semgrep",
      status: "skipped",
      version: options.version,
      exitCode: null,
      durationMs: 0,
      invocation: "(not run)",
      findings: [],
      error: null,
      warnings: [`semgrep rules path does not exist: ${config}`],
    };
  }

  const args = [
    "scan",
    "--json",
    "--quiet",
    "--metrics=off",
    "--disable-version-check",
    "--timeout",
    "60",
    "--config",
    config ?? "auto",
    ".",
  ];

  const result = await runProcess({
    command: options.binary,
    args,
    cwd: options.targetDir,
    timeoutMs: options.timeoutMs ?? 10 * 60 * 1000,
    signal: options.signal,
  });

  const parsed = safeJsonParse(result.stdout);
  const fatal = result.status !== "ok" && result.status !== "exit-error";
  const semgrepErrors = Array.isArray(parsed?.errors) ? parsed.errors : [];
  const realErrors = semgrepErrors.filter((error: any) => {
    const level = String(error?.level ?? error?.type ?? "").toLowerCase();
    return level === "error" || level === "fatal";
  });

  if (fatal) {
    return {
      tool: "semgrep",
      status: result.status === "timeout" ? "timeout" : "failed",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: result.error ?? "semgrep did not produce a usable result",
      warnings: [],
    };
  }
  if (!parsed) {
    return {
      tool: "semgrep",
      status: "failed",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: `semgrep returned no parseable JSON (exit ${result.exitCode})${result.stderr ? `: ${result.stderr.slice(0, 300)}` : ""}`,
      warnings: [],
    };
  }

  const findings: NormalizedFinding[] = [];
  for (const item of Array.isArray(parsed?.results) ? parsed.results : []) {
    const metadata = item?.extra?.metadata ?? {};
    const line = Number(item?.start?.line ?? 0);
    const checkId = typeof item?.check_id === "string" ? localRuleId(item.check_id) : null;
    const finding = buildFinding({
      source: "external-scanner",
      tool: "semgrep",
      toolVersion: options.version,
      toolRuleId: checkId,
      targetDir: options.targetDir,
      file: String(item?.path ?? ""),
      line,
      endLine: Number(item?.end?.line ?? 0) || undefined,
      severity: normalizeSeverity(item?.extra?.severity),
      confidence: metadata?.confidence ? String(metadata.confidence).toLowerCase() as any : "medium",
      cwe: collectCwes(metadata?.cwe, metadata?.cwe2022_top25, item?.extra?.message),
      title: checkId ?? "semgrep finding",
      description: String(item?.extra?.message ?? item?.check_id ?? ""),
      remediation: typeof metadata?.fix === "string" ? metadata.fix : null,
      references: Array.isArray(metadata?.references) ? metadata.references.map(String) : [],
      raw: { check_id: checkId, severity: item?.extra?.severity ?? null },
    });
    if (finding) findings.push(finding);
  }

  const warnings: string[] = [];
  if (realErrors.length > 0) warnings.push(`semgrep reported ${realErrors.length} analysis error(s); coverage is incomplete`);
  const failed = realErrors.length > 0 || (result.exitCode === 1 && findings.length === 0);
  if (result.exitCode === 1 && findings.length === 0) {
    warnings.push("semgrep exited with 1 but produced no findings; treat the run as incomplete");
  }
  let error: string | null = null;
  if (realErrors.length > 0) {
    const first = realErrors[0] as any;
    error = `semgrep reported ${realErrors.length} analysis error(s): ${String(first?.message ?? first?.type ?? "analysis error").slice(0, 200)}`;
  } else if (result.exitCode === 1 && findings.length === 0) {
    error = "semgrep exited with 1 but produced no findings";
  }

  return {
    tool: "semgrep",
    status: failed ? "failed" : findings.length > 0 ? "ok" : "no-findings",
    version: options.version,
    exitCode: result.exitCode,
    durationMs: result.durationMs,
    invocation: result.invocation,
    findings,
    error,
    warnings,
  };
}
