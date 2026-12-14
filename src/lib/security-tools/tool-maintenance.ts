// src/lib/security-tools/tool-maintenance.ts
/**
 * Vulnerability database updates for the local scanners.
 *
 * This is the only implementation of `tools update-db`. It downloads nothing
 * unless the tool itself is already installed, and it reports what happened
 * line by line instead of assuming success.
 */

import { resolve } from "node:path";
import { osvDatabasePresent, resolveToolBinary } from "./tool-discovery.ts";
import { runProcess } from "./process-runner.ts";

export interface ToolMaintenanceResult {
  lines: string[];
  trivy: "updated" | "failed" | "not-installed";
  osv: "prepared" | "failed" | "not-installed";
}

export async function updateVulnerabilityDatabases(options: { toolRoot?: string; targetDir?: string } = {}): Promise<ToolMaintenanceResult> {
  const toolRoot = resolve(options.toolRoot ?? process.cwd());
  // OSV downloads databases for the ecosystems it finds in this directory.
  const targetDir = resolve(options.targetDir ?? process.cwd());
  const lines: string[] = [];
  // Must match the cache the orchestrator passes to `trivy fs`.
  const trivyCache = process.env.CODREVIA_TRIVY_CACHE || resolve(toolRoot, ".codrevia-tools", "cache", "trivy");

  let trivy: ToolMaintenanceResult["trivy"] = "not-installed";
  const trivyBinary = resolveToolBinary("trivy", { rootDir: toolRoot });
  if (!trivyBinary) {
    lines.push("trivy is not installed; nothing to update.");
  } else {
    lines.push(`Updating the trivy vulnerability database into ${trivyCache} ...`);
    const result = await runProcess({
      command: trivyBinary.path,
      args: ["fs", "--download-db-only", "--cache-dir", trivyCache],
      cwd: toolRoot,
      timeoutMs: 15 * 60 * 1000,
    });
    trivy = result.status === "ok" ? "updated" : "failed";
    lines.push(trivy === "updated" ? "trivy database updated." : `trivy database update failed: ${result.error ?? result.stderr.slice(0, 300)}`);
  }

  let osv: ToolMaintenanceResult["osv"] = "not-installed";
  const osvBinary = resolveToolBinary("osv-scanner", { rootDir: toolRoot });
  if (!osvBinary) {
    lines.push("osv-scanner is not installed; nothing to update.");
  } else {
    lines.push(`Downloading the OSV offline database for ${targetDir} ...`);
    const result = await runProcess({
      command: osvBinary.path,
      args: ["scan", "source", "--recursive", "--offline", "--offline-vulnerabilities", "--download-offline-databases", "--format", "json", targetDir],
      cwd: targetDir,
      timeoutMs: 15 * 60 * 1000,
    });
    // The command exits 1 when it reports findings; readiness depends on the cache.
    osv = osvDatabasePresent() ? "prepared" : "failed";
    lines.push(osv === "prepared" ? "osv-scanner offline database prepared." : `osv-scanner database download failed: ${result.error ?? result.stderr.slice(-300)}`);
  }

  return { lines, trivy, osv };
}
