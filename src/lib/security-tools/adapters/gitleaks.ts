/* eslint-disable @typescript-eslint/no-explicit-any -- scanner/AI JSON is untrusted and validated at runtime */
// src/lib/security-tools/adapters/gitleaks.ts
/**
 * Gitleaks adapter — working-tree secret scan and optional git-history scan.
 *
 * The report is written to a private temp file. `--redact` is always passed and
 * the match value is never copied into a finding, so secrets stay on the local
 * machine and out of logs and reports.
 */

import { readFileSync } from "node:fs";
import type { NormalizedFinding, ScannerResult } from "../types.ts";
import { runProcess } from "../process-runner.ts";
import { buildFinding, normalizeSeverity, safeJsonParse } from "../normalize.ts";

export interface GitleaksOptions {
  binary: string;
  version: string | null;
  targetDir: string;
  reportPath: string;
  /** Scan git history (`--no-git` omitted) instead of the working tree. */
  history?: boolean;
  timeoutMs?: number;
  signal?: AbortSignal;
}

function usesModernCli(version: string | null): boolean {
  const match = version?.match(/^(\d+)\.(\d+)/);
  if (!match) return false;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  return major > 8 || (major === 8 && minor >= 19);
}

export async function runGitleaks(options: GitleaksOptions): Promise<ScannerResult> {
  const common = [
    "--report-format",
    "json",
    "--report-path",
    options.reportPath,
    "--redact",
    "--exit-code",
    "0",
    "--log-level",
    "error",
  ];
  const modern = usesModernCli(options.version);
  // Gitleaks 8.19+ replaced `detect` with explicit `dir` and `git` commands.
  const modernArgs = options.history
    ? ["git", options.targetDir, ...common]
    : ["dir", options.targetDir, ...common];
  const legacyArgs = [
    "detect",
    "--source",
    options.targetDir,
    ...common,
    ...(options.history ? [] : ["--no-git"]),
  ];
  const run = (args: string[]) => runProcess({
    command: options.binary,
    args,
    // Gitleaks writes beside its report; never inside the scanned repository.
    cwd: options.targetDir,
    timeoutMs: options.timeoutMs ?? 10 * 60 * 1000,
    signal: options.signal,
  });
  let result = await run(modern ? modernArgs : legacyArgs);
  // Support binaries whose version probe did not match the command layout.
  if ((result.status !== "ok" || result.exitCode !== 0) && /unknown (?:command|flag)|Usage:/i.test(`${result.stderr}\n${result.stdout}`)) {
    result = await run(modern ? legacyArgs : modernArgs);
  }

  if (result.status === "timeout") {
    return {
      tool: "gitleaks",
      status: "timeout",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: result.error,
      warnings: [],
    };
  }

  let report: unknown = null;
  try {
    report = safeJsonParse(readFileSync(options.reportPath, "utf8"));
  } catch {
    report = null;
  }

  if (!Array.isArray(report)) {
    return {
      tool: "gitleaks",
      status: "failed",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: `gitleaks produced no readable report: ${(result.stderr || result.error || "").slice(0, 300)}`,
      warnings: [],
    };
  }

  const findings: NormalizedFinding[] = [];
  for (const item of report as any[]) {
    const file = String(item?.File ?? "");
    if (!file) continue;
    const finding = buildFinding({
      source: "external-scanner",
      tool: "gitleaks",
      toolVersion: options.version,
      toolRuleId: item?.RuleID ? String(item.RuleID) : null,
      targetDir: options.targetDir,
      file,
      line: Number(item?.StartLine ?? 1),
      endLine: Number(item?.EndLine ?? 0) || undefined,
      severity: item?.Severity ? normalizeSeverity(item.Severity) : "high",
      confidence: "high",
      cwe: ["CWE-798"],
      title: `${item?.RuleID ?? "secret"} detected`,
      description: `${item?.Description ?? "A secret was detected"}. The value is redacted and never stored.`,
      remediation: "Remove the secret from the commit, rotate the credential, and load it from a secret manager.",
      readSourceEvidence: false,
      evidenceOverride: "[REDACTED SECRET]",
      raw: { ruleId: item?.RuleID ?? null, commit: item?.Commit ?? null, author: item?.Author ?? null },
    });
    if (finding) findings.push(finding);
  }

  return {
    tool: "gitleaks",
    status: findings.length > 0 ? "ok" : "no-findings",
    version: options.version,
    exitCode: result.exitCode,
    durationMs: result.durationMs,
    invocation: result.invocation,
    findings,
    error: null,
    warnings: [],
  };
}
