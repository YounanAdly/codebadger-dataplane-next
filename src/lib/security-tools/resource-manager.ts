// src/lib/security-tools/resource-manager.ts
/**
 * Local resource awareness.
 *
 * Scanners run on the operator's machine, so the orchestrator asks before it
 * floods the CPU: the plan accounts for core count and free RAM, and never runs
 * two memory-heavy engines (Trivy, OSV-Scanner) at the same time.
 */

import { statfsSync } from "node:fs";
import { cpus, freemem, totalmem } from "node:os";
import type { ToolId } from "./types.ts";

export interface ResourceSnapshot {
  cpuCount: number;
  freeMemBytes: number;
  totalMemBytes: number;
  freeDiskBytes: number | null;
}

export function snapshotResources(dir = process.cwd()): ResourceSnapshot {
  let freeDiskBytes: number | null = null;
  try {
    const stats = statfsSync(dir);
    freeDiskBytes = Number(stats.bavail) * Number(stats.bsize);
  } catch {
    freeDiskBytes = null;
  }
  return {
    cpuCount: cpus().length || 1,
    freeMemBytes: freemem(),
    totalMemBytes: totalmem(),
    freeDiskBytes,
  };
}

/** Tools that can hold a few hundred MB of parsed data at once. */
const HEAVY_TOOLS: ToolId[] = ["trivy", "osv-scanner"];

export interface ConcurrencyPlan {
  limit: number;
  reason: string;
  /** Heavy tools must run alone. */
  serializeHeavy: boolean;
}

export function planConcurrency(resources: ResourceSnapshot, requested?: number): ConcurrencyPlan {
  const freeGb = resources.freeMemBytes / (1024 ** 3);
  if (freeGb < 1.5) {
    return { limit: 1, reason: `only ${freeGb.toFixed(1)} GB RAM free; scanners run one at a time`, serializeHeavy: true };
  }
  const byCpu = Math.max(1, Math.min(4, Math.floor(resources.cpuCount / 2)));
  const byMem = freeGb >= 6 ? 3 : freeGb >= 3 ? 2 : 1;
  const limit = Math.max(1, Math.min(requested ?? Math.min(byCpu, byMem), 4));
  return {
    limit,
    reason: `${resources.cpuCount} CPU core(s), ${freeGb.toFixed(1)} GB RAM free -> ${limit} concurrent scanner(s)`,
    serializeHeavy: freeGb < 4,
  };
}

export function isHeavyTool(id: ToolId): boolean {
  return HEAVY_TOOLS.includes(id);
}

/** Fixed-size worker pool that preserves input order in the output. */
export async function mapWithConcurrency<T, R>(
  items: T[],
  limit: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;
  const runners = Array.from({ length: Math.max(1, Math.min(limit, items.length || 1)) }, async () => {
    while (true) {
      const index = cursor++;
      if (index >= items.length) return;
      results[index] = await worker(items[index], index);
    }
  });
  await Promise.all(runners);
  return results;
}
