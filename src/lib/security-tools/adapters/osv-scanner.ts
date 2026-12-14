// src/lib/security-tools/adapters/osv-scanner.ts
/**
 * OSV-Scanner adapter — lockfile/SBOM vulnerability matching.
 *
 * v2 syntax: `osv-scanner scan source -r --format json`.
 * Offline runs use `--offline --offline-vulnerabilities` against the cached OSV
 * database. When that database is absent the run is reported as incomplete
 * instead of a clean scan.
 */

import { readFileSync } from "node:fs";
import type { NormalizedFinding, ScannerResult } from "../types.ts";
import { runProcess } from "../process-runner.ts";
import { buildFinding, normalizeSeverity, safeJsonParse } from "../normalize.ts";

export interface OsvOptions {
  binary: string;
  version: string | null;
  targetDir: string;
  reportPath: string;
  offline: boolean;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export async function runOsvScanner(options: OsvOptions): Promise<ScannerResult> {
  const args = ["scan", "source", "--recursive", "--format", "json", options.targetDir];
  if (options.offline) args.push("--offline", "--offline-vulnerabilities");

  const result = await runProcess({
    command: options.binary,
    args,
    cwd: options.targetDir,
    timeoutMs: options.timeoutMs ?? 10 * 60 * 1000,
    signal: options.signal,
  });

  if (result.status === "timeout") {
    return {
      tool: "osv-scanner",
      status: "timeout",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: result.error,
      warnings: ["dependency scanning did not finish; SCA coverage is incomplete"],
    };
  }

  // v2 prints JSON to stdout; accept a report file too for older builds.
  let parsed = safeJsonParse(result.stdout);
  if (!parsed) {
    try {
      parsed = safeJsonParse(readFileSync(options.reportPath, "utf8"));
    } catch {
      parsed = null;
    }
  }

  const stderr = `${result.stderr}\n${result.stdout}`;
  if (/no offline version of the OSV database/i.test(stderr)) {
    return {
      tool: "osv-scanner",
      status: "skipped",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: null,
      warnings: ["no local OSV database for offline matching; dependency vulnerability coverage is incomplete (run one online scan to populate it)"],
    };
  }
  if (/no package sources found/i.test(stderr)) {
    return {
      tool: "osv-scanner",
      status: "skipped",
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error: null,
      warnings: ["no lockfile or SBOM found in the target; dependency vulnerability coverage is incomplete"],
    };
  }
  const offlineDbMissing = /no (?:local )?(?:osv )?database|could not load .*database|offline/i.test(stderr);

  if (!parsed) {
    const status = offlineDbMissing && options.offline ? "skipped" : "failed";
    return {
      tool: "osv-scanner",
      status,
      version: options.version,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      invocation: result.invocation,
      findings: [],
      error:
        status === "skipped"
          ? "offline OSV database is not available; dependency vulnerability coverage is incomplete"
          : `osv-scanner produced no parseable JSON (exit ${result.exitCode})`,
      warnings: ["SCA coverage is incomplete for this run"],
    };
  }

  const findings: NormalizedFinding[] = [];
  for (const source of Array.isArray(parsed?.results) ? parsed.results : []) {
    const sourcePath = String(source?.source?.path ?? "");
    for (const pkg of Array.isArray(source?.packages) ? source.packages : []) {
      const name = String(pkg?.package?.name ?? "");
      const version = pkg?.package?.version ? String(pkg.package.version) : null;
      for (const vuln of Array.isArray(pkg?.vulnerabilities) ? pkg.vulnerabilities : []) {
        const id = String(vuln?.id ?? "");
        const aliases: string[] = Array.isArray(vuln?.aliases) ? vuln.aliases.map(String) : [];
        const cves = [id, ...aliases].filter((value) => /^CVE-\d{4}-\d+$/.test(value));
        const finding = buildFinding({
          source: "external-scanner",
          tool: "osv-scanner",
          toolVersion: options.version,
          toolRuleId: id || null,
          targetDir: options.targetDir,
          file: sourcePath || "package.json",
          line: 1,
          severity: normalizeSeverity(vuln?.database_specific?.severity ?? "HIGH"),
          confidence: "high",
          cwe: [],
          cve: cves,
          title: `${name}@${version ?? "?"}: ${id}`,
          description: String(vuln?.summary ?? vuln?.details ?? id).slice(0, 1000),
          remediation: "Upgrade the dependency to a version outside the affected ranges.",
          references: aliases,
          package: { name, version, fixedVersion: null },
          readSourceEvidence: false,
          evidenceOverride: `dependency ${name}@${version ?? "?"} (${String(pkg?.package?.ecosystem ?? "")})`,
          raw: { id, modified: vuln?.modified ?? null },
        });
        if (finding) findings.push(finding);
      }
    }
  }

  const warnings: string[] = [];
  if (result.exitCode !== 0 && result.exitCode !== 1) {
    warnings.push(`osv-scanner exited with ${result.exitCode}; results may be incomplete`);
  }

  return {
    tool: "osv-scanner",
    status: result.exitCode !== 0 && result.exitCode !== 1 ? "failed" : findings.length > 0 ? "ok" : "no-findings",
    version: options.version,
    exitCode: result.exitCode,
    durationMs: result.durationMs,
    invocation: result.invocation,
    findings,
    error: warnings.length > 0 ? warnings[0] : null,
    warnings,
  };
}
