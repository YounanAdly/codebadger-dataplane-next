/* eslint-disable @typescript-eslint/no-explicit-any -- scanner/AI JSON is untrusted and validated at runtime */
// src/lib/security-tools/adapters/trivy.ts
/**
 * Trivy adapter — filesystem mode covering vulnerabilities, secrets and
 * misconfigurations (IaC/container config).
 *
 * Trivy is pointed at the scanned directory with an explicit scanner set and a
 * private cache dir, so a target repository cannot silently disable scanning
 * through its own trivy.yaml: `--config-data` is never read from the target,
 * and the working directory is the Codrevia cache, not the repo.
 */

import type { NormalizedFinding, ScannerResult } from "../types.ts";
import { runProcess } from "../process-runner.ts";
import { buildFinding, collectCwes, normalizeSeverity, safeJsonParse } from "../normalize.ts";

export interface TrivyOptions {
  binary: string;
  version: string | null;
  targetDir: string;
  cacheDir: string;
  offline: boolean;
  scanners?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export async function runTrivy(options: TrivyOptions): Promise<ScannerResult> {
  const args = [
    "fs",
    "--format",
    "json",
    "--quiet",
    "--exit-code",
    "0",
    "--cache-dir",
    options.cacheDir,
    "--scanners",
    options.scanners ?? "vuln,secret,misconfig",
    "--skip-check-update",
  ];
  if (options.offline) args.push("--skip-db-update", "--skip-java-db-update");
  args.push(options.targetDir);

  const result = await runProcess({
    command: options.binary,
    args,
    // Run from the cache dir so a trivy.yaml inside the repo is not required.
    cwd: options.cacheDir,
    timeoutMs: options.timeoutMs ?? 15 * 60 * 1000,
    signal: options.signal,
  });

  if (result.status === "timeout") {
    return {
      tool: "trivy",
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
  const parsed = safeJsonParse(result.stdout);
  if (!parsed) {
    return {
      tool: "trivy",
      status: "failed",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: `trivy produced no parseable JSON: ${(result.stderr || result.error || "").slice(0, 300)}`,
      warnings: [],
    };
  }

  const findings: NormalizedFinding[] = [];
  const warnings: string[] = [];
  for (const section of Array.isArray(parsed?.Results) ? parsed.Results : []) {
    const target = String(section?.Target ?? "");
    const sectionType = String(section?.Class ?? section?.Type ?? "");

    for (const vuln of Array.isArray(section?.Vulnerabilities) ? section.Vulnerabilities : []) {
      const finding = buildFinding({
        source: "external-scanner",
        tool: "trivy",
        toolVersion: options.version,
        toolRuleId: vuln?.VulnerabilityID ? String(vuln.VulnerabilityID) : null,
        targetDir: options.targetDir,
        file: target,
        line: 1,
        severity: normalizeSeverity(vuln?.Severity),
        confidence: "high",
        cwe: collectCwes(vuln?.CweIDs),
        cve: vuln?.VulnerabilityID ? [String(vuln.VulnerabilityID)] : [],
        cvss: pickCvss(vuln?.CVSS),
        title: `${vuln?.PkgName ?? "dependency"} ${vuln?.InstalledVersion ?? ""}: ${vuln?.Title || vuln?.VulnerabilityID || "vulnerability"}`.trim(),
        description: String(vuln?.Description ?? vuln?.Title ?? ""),
        remediation: vuln?.FixedVersion ? `Upgrade ${vuln.PkgName} to ${vuln.FixedVersion}.` : "No fixed version published; review mitigation options.",
        references: Array.isArray(vuln?.References) ? vuln.References.map(String) : [],
        package: {
          name: String(vuln?.PkgName ?? ""),
          version: vuln?.InstalledVersion ? String(vuln.InstalledVersion) : null,
          fixedVersion: vuln?.FixedVersion ? String(vuln.FixedVersion) : null,
        },
        readSourceEvidence: false,
        evidenceOverride: `package ${vuln?.PkgName ?? "?"}@${vuln?.InstalledVersion ?? "?"} in ${target}`,
        raw: { id: vuln?.VulnerabilityID ?? null, class: sectionType },
      });
      if (finding) findings.push(finding);
    }

    for (const secret of Array.isArray(section?.Secrets) ? section.Secrets : []) {
      const finding = buildFinding({
        source: "external-scanner",
        tool: "trivy",
        toolVersion: options.version,
        toolRuleId: secret?.RuleID ? String(secret.RuleID) : null,
        targetDir: options.targetDir,
        file: String(secret?.Target ?? target),
        line: Number(secret?.StartLine ?? 1),
        endLine: Number(secret?.EndLine ?? 0) || undefined,
        severity: normalizeSeverity(secret?.Severity ?? "HIGH"),
        confidence: "high",
        cwe: ["CWE-798"],
        title: String(secret?.Title ?? "hardcoded secret"),
        description: "A credential-like value was detected in the repository. The value is not stored.",
        remediation: "Remove the secret from source, rotate it, and load it from a secret manager.",
        readSourceEvidence: false,
        evidenceOverride: "[REDACTED SECRET]",
        raw: { ruleId: secret?.RuleID ?? null },
      });
      if (finding) findings.push(finding);
    }

    for (const misconfig of Array.isArray(section?.Misconfigurations) ? section.Misconfigurations : []) {
      const startLine = Number(misconfig?.CauseMetadata?.StartLine ?? 1) || 1;
      const finding = buildFinding({
        source: "external-scanner",
        tool: "trivy",
        toolVersion: options.version,
        toolRuleId: misconfig?.ID ? String(misconfig.ID) : null,
        targetDir: options.targetDir,
        file: String(misconfig?.CauseMetadata?.Filename ?? target),
        line: startLine,
        endLine: Number(misconfig?.CauseMetadata?.EndLine ?? 0) || undefined,
        severity: normalizeSeverity(misconfig?.Severity),
        confidence: "high",
        cwe: collectCwes(misconfig?.CauseMetadata?.Metadata),
        title: String(misconfig?.Title ?? misconfig?.ID ?? "misconfiguration"),
        description: String(misconfig?.Description ?? misconfig?.Message ?? ""),
        remediation: typeof misconfig?.Resolution === "string" ? misconfig.Resolution : null,
        references: Array.isArray(misconfig?.References) ? misconfig.References.map(String) : [],
        raw: { id: misconfig?.ID ?? null, status: misconfig?.Status ?? null },
      });
      if (finding) findings.push(finding);
    }

    for (const license of Array.isArray(section?.Licenses) ? section.Licenses : []) {
      warnings.push(`license finding ignored: ${license?.Name ?? "unknown"}`);
    }
  }

  return {
    tool: "trivy",
    status: result.status === "ok" ? (findings.length > 0 ? "ok" : "no-findings") : "failed",
    version: options.version,
    exitCode: result.exitCode,
    durationMs: result.durationMs,
    invocation: result.invocation,
    findings,
    error: result.status === "ok" ? null : (result.error ?? `trivy exited with ${result.exitCode}`),
    warnings,
  };
}

function pickCvss(cvss: unknown): number | null {
  if (!cvss || typeof cvss !== "object") return null;
  const entries = Object.values(cvss as Record<string, any>);
  for (const entry of entries) {
    const score = Number(entry?.V3Score ?? entry?.V2Score ?? entry?.Score);
    if (Number.isFinite(score)) return score;
  }
  return null;
}
