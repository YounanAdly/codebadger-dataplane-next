/* eslint-disable @typescript-eslint/no-explicit-any -- scanner JSON is untrusted and validated at runtime */
// src/lib/security-tools/adapters/checkov.ts
/**
 * Checkov adapter — IaC misconfiguration scanning for Terraform, Kubernetes
 * manifests and Dockerfiles.
 *
 * Checkov parses IaC definitions; it does not apply the infrastructure and
 * runs with `--skip-download` so scanning does not fetch external modules or
 * guides. Findings are re-anchored to the scanned repository and source
 * snippets from the report are never copied (evidence is re-read locally).
 */

import type { NormalizedFinding, ScannerResult } from "../types.ts";
import { runProcess } from "../process-runner.ts";
import { buildFinding, normalizeConfidence, normalizeSeverity, safeJsonParse } from "../normalize.ts";
import { enrichTaxonomy } from "../intelligence-mappings.ts";

export interface CheckovOptions {
  binary: string;
  version: string | null;
  targetDir: string;
  timeoutMs?: number;
  signal?: AbortSignal;
}

function parseCheckovJson(stdout: string): any | null {
  const direct = safeJsonParse(stdout);
  if (direct) return direct;
  const lines = stdout.split(/\r?\n/);
  for (let index = 0; index < lines.length; index++) {
    const trimmed = lines[index].trim();
    if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) continue;
    const candidate = safeJsonParse(lines.slice(index).join("\n"));
    if (candidate) return candidate;
  }
  return null;
}

function collectFailedChecks(parsed: any): Array<{ framework: string; check: any }> {
  const out: Array<{ framework: string; check: any }> = [];
  const visit = (value: any, framework: string) => {
    if (!value || typeof value !== "object") return;
    if (Array.isArray(value)) {
      for (const entry of value) visit(entry, framework);
      return;
    }
    const label = typeof value.check_type === "string" ? value.check_type : framework;
    if (value.results && Array.isArray(value.results.failed_checks)) {
      for (const check of value.results.failed_checks) out.push({ framework: label, check });
    }
    if (typeof value.check_id === "string" && typeof value.file_path === "string") {
      out.push({ framework: label, check: value });
    }
  };
  visit(parsed, "iac");
  // Deduplicate same check id + resource + file (multi-framework JSON arrays can repeat).
  const seen = new Set<string>();
  return out.filter((entry) => {
    const key = `${entry.framework}|${entry.check?.check_id}|${entry.check?.file_path}|${entry.check?.resource ?? ""}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function checkovLineRange(check: any): { line: number; endLine?: number } {
  const range = check?.file_line_range;
  if (Array.isArray(range) && range.length > 0) {
    const pool = Number(range[0]);
    const end = Number(range[1]);
    return {
      line: Number.isFinite(pool) && pool > 0 ? Math.floor(pool) : 1,
      ...(Number.isFinite(end) && end > pool ? { endLine: Math.floor(end) } : {}),
    };
  }
  const line = Number(check?.file_line ?? 1);
  return { line: Number.isFinite(line) && line > 0 ? Math.floor(line) : 1 };
}

function checkovSeverity(check: any): NormalizedFinding["severity"] {
  // Checkov OSS often reports no severity; unknown is medium (not high).
  if (check?.severity != null && String(check.severity).trim()) {
    const normalized = normalizeSeverity(check.severity);
    return normalized === "critical" ? "critical" : normalized;
  }
  return "medium";
}

export async function runCheckov(options: CheckovOptions): Promise<ScannerResult> {
  const result = await runProcess({
    command: options.binary,
    args: [
      "--directory",
      ".",
      "--framework",
      "terraform,kubernetes,dockerfile",
      "--output",
      "json",
      "--quiet",
      "--skip-download",
    ],
    cwd: options.targetDir,
    timeoutMs: options.timeoutMs ?? 10 * 60 * 1000,
    signal: options.signal,
  });

  if (result.status === "timeout") {
    return {
      tool: "checkov",
      status: "timeout",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: result.error,
      warnings: ["Checkov timed out; IaC coverage is incomplete"],
    };
  }
  if (result.status === "spawn-error" || result.status === "output-overflow" || result.status === "cancelled") {
    return {
      tool: "checkov",
      status: "failed",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: result.error ?? "Checkov did not produce a usable report",
      warnings: ["IaC coverage is incomplete"],
    };
  }

  const parsed = parseCheckovJson(result.stdout);
  if (!parsed) {
    return {
      tool: "checkov",
      status: "failed",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: `Checkov produced no parseable JSON report (exit ${result.exitCode})${result.stderr ? `: ${result.stderr.slice(0, 200)}` : ""}`,
      warnings: ["IaC coverage is incomplete"],
    };
  }

  const failed = collectFailedChecks(parsed);
  const findings: NormalizedFinding[] = [];
  const warnings: string[] = [];
  for (const { framework, check } of failed) {
    const ruleId = typeof check?.check_id === "string" ? check.check_id : null;
    if (!ruleId) continue;
    const file = String(check?.file_path ?? "").replace(/^\/+/, "");
    if (!file) continue;
    const { line, endLine } = checkovLineRange(check);
    const taxonomy = enrichTaxonomy({});
    const guide = typeof check?.guideline === "string" && /^https:\/\//.test(check.guideline) ? [check.guideline] : [];
    const finding = buildFinding({
      source: "external-scanner",
      tool: "checkov",
      toolVersion: options.version,
      toolRuleId: ruleId,
      targetDir: options.targetDir,
      file,
      line,
      endLine,
      severity: checkovSeverity(check),
      confidence: normalizeConfidence(check?.severity ?? "MEDIUM"),
      cwe: taxonomy.cwe,
      owasp: taxonomy.owasp,
      capec: taxonomy.capec,
      attack: taxonomy.attack,
      title: `Checkov ${ruleId}: ${String(check?.check_name ?? "IaC misconfiguration")}`.slice(0, 300),
      description: `${String(check?.check_name ?? "Checkov reported an IaC misconfiguration.")} (framework: ${framework}; resource: ${String(check?.resource ?? "unknown")}).`.slice(0, 2000),
      remediation: "Apply the Checkov policy remediation to the infrastructure-as-code definition and re-scan before deploying.",
      references: guide.slice(0, 5),
      originalRuleId: ruleId,
      originalSeverity: check?.severity != null ? String(check.severity) : null,
      detectionMethod: "external-iac-policy",
      raw: {
        check_id: ruleId,
        framework,
        resource: check?.resource ?? null,
        file_abs_path: null,
        file_line_range: Array.isArray(check?.file_line_range) ? check.file_line_range : null,
        bc_check_id: check?.bc_check_id ?? null,
      },
    });
    if (finding) findings.push(finding);
  }

  // Checkov returns 0 (clean or --soft-fail) or 1 (failed checks); other codes are errors.
  const nonFindingExit = result.exitCode !== 0 && result.exitCode !== 1;
  if (nonFindingExit) warnings.push(`Checkov exited with ${result.exitCode}; results may be incomplete`);
  return {
    tool: "checkov",
    status: nonFindingExit ? "failed" : findings.length > 0 ? "ok" : "no-findings",
    version: options.version,
    exitCode: result.exitCode,
    durationMs: result.durationMs,
    invocation: result.invocation,
    findings,
    error: nonFindingExit ? `Checkov exited with ${result.exitCode}` : null,
    warnings,
  };
}
