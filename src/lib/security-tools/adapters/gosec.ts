/* eslint-disable @typescript-eslint/no-explicit-any -- scanner JSON is untrusted and validated at runtime */
// src/lib/security-tools/adapters/gosec.ts
/**
 * gosec adapter — Go static security analysis.
 *
 * gosec compiles/parses Go packages and does not execute project code. Its
 * JSON report is parsed from stdout; source snippets are never copied.
 */

import type { NormalizedFinding, ScannerResult } from "../types.ts";
import { runProcess } from "../process-runner.ts";
import { buildFinding, normalizeConfidence, normalizeSeverity, safeJsonParse } from "../normalize.ts";
import { enrichTaxonomy } from "../intelligence-mappings.ts";

export interface GosecOptions {
  binary: string;
  version: string | null;
  targetDir: string;
  timeoutMs?: number;
  signal?: AbortSignal;
}

function gosecCwe(issue: any): string[] {
  const raw = issue?.cwe;
  if (raw && typeof raw === "object" && raw.id != null) {
    const id = String(raw.id).replace(/[^0-9]/g, "");
    return id ? [`CWE-${id}`] : [];
  }
  const match = String(raw ?? "").match(/(\d+)/);
  return match ? [`CWE-${match[1]}`] : [];
}

/**
 * gosec 2.30 reports Go load failures under the key `"Golang errors"`, an
 * object map from package/file to an array of `{ line, column, error }`.
 * Older builds/tests used `GolangErrors` as an array; accept both shapes.
 */
export function collectGosecLoadErrors(parsed: any): string[] {
  const raw = parsed?.["Golang errors"] ?? parsed?.GolangErrors;
  if (!raw) return [];
  if (Array.isArray(raw)) {
    return raw.map((item: any) => (typeof item === "string" ? item : String(item?.error ?? item?.message ?? "Go load error")));
  }
  if (typeof raw === "object") {
    const out: string[] = [];
    for (const value of Object.values(raw)) {
      if (Array.isArray(value)) {
        for (const item of value) out.push(typeof item === "string" ? item : String((item as any)?.error ?? (item as any)?.message ?? "Go load error"));
      } else if (value && typeof value === "object") {
        out.push(String((value as any)?.error ?? (value as any)?.message ?? "Go load error"));
      } else if (value != null) {
        out.push(String(value));
      }
    }
    return out;
  }
  return [String(raw)];
}

export async function runGosec(options: GosecOptions): Promise<ScannerResult> {
  const result = await runProcess({
    command: options.binary,
    // Do not pass -quiet: gosec 2.30 suppresses JSON stdout on clean/failed
    // runs when quiet is set. Progress lines go to stderr, JSON stays on stdout.
    args: ["-fmt=json", "./..."],
    cwd: options.targetDir,
    timeoutMs: options.timeoutMs ?? 5 * 60 * 1000,
    signal: options.signal,
  });

  if (result.status === "timeout") {
    return {
      tool: "gosec",
      status: "timeout",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: result.error,
      warnings: ["gosec timed out; Go coverage is incomplete"],
    };
  }
  if (result.status === "spawn-error" || result.status === "output-overflow" || result.status === "cancelled") {
    return {
      tool: "gosec",
      status: "failed",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: result.error ?? "gosec did not produce a usable report",
      warnings: ["Go coverage is incomplete"],
    };
  }

  // A directory without Go packages makes gosec exit 1 with no JSON report and
  // "No packages found" on stderr. That is not a clean Go scan.
  if (!safeJsonParse(result.stdout) && result.exitCode !== 0 && /No packages found/i.test(result.stderr)) {
    return {
      tool: "gosec",
      status: "skipped",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: null,
      warnings: ["gosec found no Go packages to analyze; Go coverage is incomplete"],
    };
  }

  const parsed = safeJsonParse(result.stdout);
  if (!parsed || !Array.isArray(parsed?.Issues)) {
    return {
      tool: "gosec",
      status: "failed",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: `gosec produced no parseable JSON Issues (exit ${result.exitCode})${result.stderr ? `: ${result.stderr.slice(-300)}` : ""}`,
      warnings: ["Go coverage is incomplete"],
    };
  }

  const warnings: string[] = [];
  const loadErrors = collectGosecLoadErrors(parsed);
  if (loadErrors.length > 0) {
    warnings.push(`gosec reported ${loadErrors.length} Go load error(s); Go coverage is incomplete`);
  }
  const findings: NormalizedFinding[] = [];
  for (const issue of parsed.Issues as any[]) {
    const ruleId = issue?.rule_id ? String(issue.rule_id) : null;
    const severity = normalizeSeverity(issue?.severity);
    const confidence = normalizeConfidence(issue?.confidence);
    const taxonomy = enrichTaxonomy({ cwe: gosecCwe(issue) });
    const finding = buildFinding({
      source: "external-scanner",
      tool: "gosec",
      toolVersion: options.version,
      toolRuleId: ruleId,
      targetDir: options.targetDir,
      file: String(issue?.file ?? ""),
      line: Number(issue?.line ?? 1),
      endLine: Number(issue?.endLine ?? issue?.end_line ?? 0) || undefined,
      severity,
      confidence,
      cwe: taxonomy.cwe,
      owasp: taxonomy.owasp,
      capec: taxonomy.capec,
      attack: taxonomy.attack,
      title: `gosec ${ruleId ?? "check"}: ${String(issue?.details ?? "Go security issue").slice(0, 120)}`,
      description: String(issue?.details ?? "gosec reported a Go security issue.").slice(0, 2000),
      remediation: "Review the flagged Go code and apply the gosec rule remediation; verify the data flow before changing behaviour.",
      references: ruleId ? [`https://securego.io/docs/rules/${ruleId.toLowerCase()}.html`] : [],
      originalRuleId: ruleId,
      originalSeverity: issue?.severity != null ? String(issue.severity) : null,
      originalConfidence: issue?.confidence != null ? String(issue.confidence) : null,
      detectionMethod: "external-ast-dataflow",
      raw: {
        rule_id: ruleId,
        severity: issue?.severity ?? null,
        confidence: issue?.confidence ?? null,
        column: issue?.column ?? null,
        cwe: issue?.cwe?.id ?? issue?.cwe ?? null,
      },
    });
    if (finding) findings.push(finding);
  }

  // gosec exits 1 when findings are present; exit 0 with no issues is clean.
  // Any non-zero exit without findings, or any Go load error, means coverage
  // is incomplete and the engine must not be reported as a clean success.
  const nonFindingExit = result.exitCode !== 0 && result.exitCode !== 1;
  const exitWithoutFindings = result.exitCode === 1 && findings.length === 0;
  const failed = nonFindingExit || exitWithoutFindings || loadErrors.length > 0;
  if (nonFindingExit) warnings.push(`gosec exited with ${result.exitCode}; results may be incomplete`);
  if (exitWithoutFindings && loadErrors.length === 0) warnings.push("gosec exited with 1 but reported no findings; treat the Go run as incomplete");
  let error: string | null = null;
  if (nonFindingExit) error = `gosec exited with ${result.exitCode}`;
  else if (loadErrors.length > 0) error = `gosec could not load all Go packages: ${loadErrors[0].slice(0, 240)}`;
  else if (exitWithoutFindings) error = "gosec exited with 1 but reported no findings";
  return {
    tool: "gosec",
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
