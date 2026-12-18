/* eslint-disable @typescript-eslint/no-explicit-any -- scanner JSON is untrusted and validated at runtime */
// src/lib/security-tools/adapters/bandit.ts
/**
 * Bandit adapter — Python static security analysis.
 *
 * Bandit never imports or executes the scanned project; it parses Python
 * source files. Its JSON report is read from stdout and re-anchored to the
 * scanned repository. Snippet/code fields from the report are discarded and
 * evidence is re-read from the repository with secret redaction.
 */

import type { NormalizedFinding, ScannerResult } from "../types.ts";
import { runProcess } from "../process-runner.ts";
import { buildFinding, normalizeConfidence, normalizeSeverity, safeJsonParse } from "../normalize.ts";
import { enrichTaxonomy } from "../intelligence-mappings.ts";

export interface BanditOptions {
  binary: string;
  version: string | null;
  targetDir: string;
  timeoutMs?: number;
  signal?: AbortSignal;
}

function cwesFromIssue(issue: any): string[] {
  const id = issue?.issue_cwe?.id ?? issue?.issue_cwe;
  if (typeof id === "number" && Number.isFinite(id)) return [`CWE-${id}`];
  if (typeof id === "string" && /^\d+$/.test(id)) return [`CWE-${id}`];
  return [];
}

export async function runBandit(options: BanditOptions): Promise<ScannerResult> {
  const args = [
    "-f",
    "json",
    "-r",
    ".",
    "--exclude",
    ".git,node_modules,.venv,venv,dist,build,coverage,vendor",
  ];
  const result = await runProcess({
    command: options.binary,
    args,
    cwd: options.targetDir,
    timeoutMs: options.timeoutMs ?? 5 * 60 * 1000,
    signal: options.signal,
  });

  if (result.status === "timeout") {
    return {
      tool: "bandit",
      status: "timeout",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: result.error,
      warnings: ["Bandit timed out; Python coverage is incomplete"],
    };
  }
  if (result.status === "spawn-error" || result.status === "output-overflow" || result.status === "cancelled") {
    return {
      tool: "bandit",
      status: "failed",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: result.error ?? "Bandit did not produce a usable report",
      warnings: ["Python coverage is incomplete"],
    };
  }

  const parsed = safeJsonParse(result.stdout);
  if (!parsed || !Array.isArray(parsed?.results)) {
    return {
      tool: "bandit",
      status: "failed",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: `Bandit produced no parseable JSON results (exit ${result.exitCode})${result.stderr ? `: ${result.stderr.slice(0, 200)}` : ""}`,
      warnings: ["Python coverage is incomplete"],
    };
  }

  const warnings: string[] = [];
  if (Array.isArray(parsed.errors) && parsed.errors.length > 0) {
    warnings.push(`Bandit reported ${parsed.errors.length} file parse/read error(s); Python coverage is incomplete`);
  }
  const findings: NormalizedFinding[] = [];
  for (const issue of parsed.results as any[]) {
    const testId = issue?.test_id ? String(issue.test_id) : null;
    const testName = issue?.test_name ? String(issue.test_name) : testId ?? "bandit finding";
    const severity = normalizeSeverity(issue?.issue_severity);
    const confidence = normalizeConfidence(issue?.issue_confidence);
    const taxonomy = enrichTaxonomy({ cwe: cwesFromIssue(issue) });
    const moreInfo = typeof issue?.more_info === "string" && /^https:\/\//.test(issue.more_info) ? [issue.more_info] : [];
    const finding = buildFinding({
      source: "external-scanner",
      tool: "bandit",
      toolVersion: options.version,
      toolRuleId: testId,
      targetDir: options.targetDir,
      file: String(issue?.filename ?? ""),
      line: Number(issue?.line_number ?? 1),
      endLine: Number(issue?.end_line ?? 0) || undefined,
      severity,
      confidence,
      cwe: taxonomy.cwe,
      owasp: taxonomy.owasp,
      capec: taxonomy.capec,
      attack: taxonomy.attack,
      title: `Bandit ${testId ?? "check"}: ${testName}`.slice(0, 300),
      description: String(issue?.issue_text ?? testName).slice(0, 2000),
      remediation: "Review the flagged Python construct and apply the Bandit remediation guidance; validate the finding before changing behaviour.",
      references: moreInfo.slice(0, 5),
      originalRuleId: testId,
      originalSeverity: issue?.issue_severity != null ? String(issue.issue_severity) : null,
      originalConfidence: issue?.issue_confidence != null ? String(issue.issue_confidence) : null,
      detectionMethod: "external-sast-ast",
      raw: {
        test_id: testId,
        test_name: testName,
        issue_severity: issue?.issue_severity ?? null,
        issue_confidence: issue?.issue_confidence ?? null,
        issue_cwe: issue?.issue_cwe?.id ?? null,
      },
    });
    if (finding) findings.push(finding);
  }

  // Bandit uses exit 1 for findings, 0 for clean, >=2 for execution errors.
  const nonFindingExit = result.exitCode !== 0 && result.exitCode !== 1;
  const failed = nonFindingExit;
  if (failed) warnings.push(`Bandit exited with ${result.exitCode}; results may be incomplete`);

  return {
    tool: "bandit",
    status: failed ? "failed" : findings.length > 0 ? "ok" : "no-findings",
    version: options.version,
    exitCode: result.exitCode,
    durationMs: result.durationMs,
    invocation: result.invocation,
    findings,
    error: failed ? `Bandit exited with ${result.exitCode}` : null,
    warnings,
  };
}
