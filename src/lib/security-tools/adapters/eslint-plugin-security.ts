/* eslint-disable @typescript-eslint/no-explicit-any -- lint JSON is untrusted and validated at runtime */
// src/lib/security-tools/adapters/eslint-plugin-security.ts
/**
 * eslint-plugin-security adapter.
 *
 * The plugin is an ESLint plugin, not a standalone binary. Codrevia invokes a
 * managed executable named `eslint-plugin-security` (installed explicitly by
 * the operator into the isolated tool directory) that runs ESLint with the
 * pinned plugin and prints ESLint's JSON formatter output.
 *
 * Lint warnings are heuristics, never confirmed vulnerabilities: severity is
 * capped at medium and validation is always `potential`.
 */

import type { NormalizedFinding, ScannerResult } from "../types.ts";
import { runProcess } from "../process-runner.ts";
import { buildFinding, safeJsonParse } from "../normalize.ts";
import { enrichTaxonomy, mappingForEslintRule } from "../intelligence-mappings.ts";

export interface EslintSecurityOptions {
  binary: string;
  version: string | null;
  targetDir: string;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export async function runEslintPluginSecurity(options: EslintSecurityOptions): Promise<ScannerResult> {
  const result = await runProcess({
    command: options.binary,
    args: ["--format", "json", "--no-color", "."],
    cwd: options.targetDir,
    timeoutMs: options.timeoutMs ?? 5 * 60 * 1000,
    signal: options.signal,
  });

  if (result.status === "timeout") {
    return {
      tool: "eslint-plugin-security",
      status: "timeout",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: result.error,
      warnings: ["ESLint security lint timed out; JavaScript/TypeScript heuristic coverage is incomplete"],
    };
  }
  if (result.status === "spawn-error" || result.status === "output-overflow" || result.status === "cancelled") {
    return {
      tool: "eslint-plugin-security",
      status: "failed",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: result.error ?? "ESLint security lint did not produce a usable report",
      warnings: ["JavaScript/TypeScript heuristic coverage is incomplete"],
    };
  }

  const parsed = safeJsonParse(result.stdout);
  if (!Array.isArray(parsed)) {
    return {
      tool: "eslint-plugin-security",
      status: "failed",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: `ESLint security lint produced no parseable JSON array (exit ${result.exitCode})${result.stderr ? `: ${result.stderr.slice(0, 200)}` : ""}`,
      warnings: ["JavaScript/TypeScript heuristic coverage is incomplete"],
    };
  }

  const findings: NormalizedFinding[] = [];
  const warnings: string[] = [];
  let parseErrors = 0;
  for (const fileResult of parsed as any[]) {
    const filePath = String(fileResult?.filePath ?? fileResult?.file ?? "");
    if (!filePath) continue;
    for (const message of Array.isArray(fileResult?.messages) ? fileResult.messages : []) {
      if (message?.fatal === true) {
        parseErrors += 1;
        continue;
      }
      const ruleId = typeof message?.ruleId === "string" ? message.ruleId : null;
      // The managed runner is configured with the security plugin only; ignore
      // any unrelated rule defensively rather than mislabel it as security.
      if (!ruleId || (!ruleId.startsWith("security/") && !ruleId.includes("security"))) continue;
      const lintSeverity = Number(message?.severity ?? 1);
      // Conservative mapping: lint error -> medium, warning -> low; never high+.
      const severity: NormalizedFinding["severity"] = lintSeverity >= 2 ? "medium" : "low";
      const confidence: NormalizedFinding["confidence"] = "low";
      const ruleMapping = mappingForEslintRule(ruleId);
      const taxonomy = enrichTaxonomy({
        cwe: ruleMapping.cwe,
        owasp: ruleMapping.owasp,
      });
      const msg = String(message?.message ?? ruleId);
      const finding = buildFinding({
        source: "external-scanner",
        tool: "eslint-plugin-security",
        toolVersion: options.version,
        toolRuleId: ruleId,
        targetDir: options.targetDir,
        file: filePath,
        line: Number(message?.line ?? 1),
        endLine: Number(message?.endLine ?? 0) || undefined,
        severity,
        confidence,
        cwe: taxonomy.cwe,
        owasp: taxonomy.owasp,
        capec: taxonomy.capec,
        attack: taxonomy.attack,
        title: `Security lint heuristic (${ruleId}): ${msg}`.slice(0, 300),
        description: `${msg} — ESLint plugin heuristic, not a confirmed vulnerability; review the surrounding data flow.`,
        remediation: "Review the flagged JavaScript/TypeScript construct in context. Treat this lint warning as a starting point for manual validation, not as a proven exploit.",
        references: ["https://github.com/eslint-community/eslint-plugin-security"],
        originalRuleId: ruleId,
        originalSeverity: lintSeverity >= 2 ? "error" : "warning",
        originalConfidence: "low",
        detectionMethod: "external-lint-heuristic",
        raw: {
          ruleId,
          messageId: message?.messageId ?? null,
          lintSeverity,
          column: message?.column ?? null,
          fatal: false,
        },
      });
      if (finding) {
        // Lint output is never a confirmed vulnerability, even when the file/line exists.
        finding.validation = "potential";
        finding.confidence = confidence;
        findings.push(finding);
      }
    }
  }
  if (parseErrors > 0) warnings.push(`ESLint skipped ${parseErrors} unparseable file(s); heuristic coverage is incomplete`);
  // ESLint exits 0 (clean/warnings) or 1 (lint errors, still valid JSON).
  const nonFindingExit = result.exitCode !== 0 && result.exitCode !== 1;
  const exitWithoutFindings = result.exitCode === 1 && findings.length === 0;
  const failed = nonFindingExit || parseErrors > 0 || exitWithoutFindings;
  if (nonFindingExit) warnings.push(`ESLint exited with ${result.exitCode}; results may be incomplete`);
  if (exitWithoutFindings) warnings.push("ESLint exited with 1 but reported no findings; treat lint coverage as incomplete");
  let error: string | null = null;
  if (nonFindingExit) error = `ESLint security lint exited with ${result.exitCode}`;
  else if (parseErrors > 0) error = `ESLint could not parse ${parseErrors} file(s); heuristic coverage is incomplete`;
  else if (exitWithoutFindings) error = "ESLint security lint exited with 1 but reported no findings";
  return {
    tool: "eslint-plugin-security",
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
