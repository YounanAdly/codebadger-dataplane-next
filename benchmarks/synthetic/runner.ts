// benchmarks/synthetic/runner.ts
/**
 * Offline synthetic benchmark runner.
 *
 * Ground truth is category-level: each category has one vulnerable example and
 * one secure counterpart. A category is detected (TP) when the vulnerable file
 * yields at least one normalized finding; any finding in the secure file is a
 * category-level false positive (FP); an undetected vulnerable category is FN.
 * The benchmark intentionally does not reward finding volume.
 */

import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { runLocalScan } from "../../src/lib/security-tools/orchestrator.ts";
import { correlateFindings } from "../../src/lib/security-tools/finding-correlator.ts";
import type { NormalizedFinding } from "../../src/lib/security-tools/types.ts";

export const SYNTHETIC_CATEGORIES = [
  "python",
  "go",
  "js-ts",
  "dotnet",
  "terraform",
  "docker",
  "k8s",
] as const;

export interface SyntheticCategoryResult {
  category: string;
  findings: number;
  vulnerableFindings: number;
  secureFindings: number;
  tp: number;
  fp: number;
  fn: number;
  durationMs: number;
  status: string;
}

export interface SyntheticBenchmarkResult {
  schema: "codrevia.synthetic-benchmark.v1";
  categories: SyntheticCategoryResult[];
  totals: {
    categories: number;
    tp: number;
    fp: number;
    fn: number;
    precision: number;
    recall: number;
    falsePositiveRate: number;
    findings: number;
  };
  performance: {
    durationMs: number;
    cpuUserMs: number;
    cpuSystemMs: number;
    rssDeltaBytes: number;
    heapUsedDeltaBytes: number;
  };
  checks: {
    offline: boolean;
    normalization: boolean;
    correlation: boolean;
    failureHandling: boolean;
    correlationBefore: number;
    correlationAfter: number;
    failureStatus: string;
    failureScannerStatus: string;
  };
}

function isNormalizedFinding(finding: NormalizedFinding): boolean {
  return (
    finding.schemaVersion === 2 &&
    typeof finding.engineId === "string" &&
    typeof finding.file === "string" &&
    !finding.file.startsWith("/") &&
    !finding.file.includes("..") &&
    typeof finding.line === "number" &&
    finding.evidenceRef?.file === finding.file &&
    finding.evidenceRef?.line === finding.line &&
    !!finding.sourceProvenance?.contentId &&
    !!finding.sourceProvenance?.classification &&
    !!finding.validation
  );
}

export async function runSyntheticBenchmark(): Promise<SyntheticBenchmarkResult> {
  const base = resolve(import.meta.dirname);
  const allFindings: NormalizedFinding[] = [];
  let normalizationOk = true;
  let offlineOk = true;
  let totalFindings = 0;
  const categories: SyntheticCategoryResult[] = [];

  const heapBefore = process.memoryUsage().heapUsed;
  const rssBefore = process.memoryUsage().rss;
  const cpuStart = process.cpuUsage();
  const startedAt = performance.now();

  for (const category of SYNTHETIC_CATEGORIES) {
    const categoryStarted = performance.now();
    const journalRoot = mkdtempSync(join(tmpdir(), `codrevia-bench-${category}-`));
    try {
      const summary = await runLocalScan({
        targetDir: join(base, category),
        profile: "light",
        offline: true,
        engines: "none",
        journalRoot,
      });
      if (!summary.offline) offlineOk = false;
      for (const finding of summary.findings) {
        if (!isNormalizedFinding(finding)) normalizationOk = false;
      }
      allFindings.push(...summary.findings);
      totalFindings += summary.findings.length;
      const vulnerableFindings = summary.findings.filter((finding) => finding.file.startsWith("vulnerable/")).length;
      const secureFindings = summary.findings.filter((finding) => finding.file.startsWith("secure/")).length;
      const tp = vulnerableFindings > 0 ? 1 : 0;
      const fp = secureFindings > 0 ? 1 : 0;
      const fn = tp === 1 ? 0 : 1;
      categories.push({
        category,
        findings: summary.findings.length,
        vulnerableFindings,
        secureFindings,
        tp,
        fp,
        fn,
        durationMs: Number((performance.now() - categoryStarted).toFixed(3)),
        status: summary.status,
      });
    } finally {
      rmSync(journalRoot, { recursive: true, force: true });
    }
  }

  const performanceResult = {
    durationMs: Number((performance.now() - startedAt).toFixed(3)),
    cpuUserMs: 0,
    cpuSystemMs: 0,
    rssDeltaBytes: process.memoryUsage().rss - rssBefore,
    heapUsedDeltaBytes: process.memoryUsage().heapUsed - heapBefore,
  };
  const cpu = process.cpuUsage(cpuStart);
  performanceResult.cpuUserMs = Number((cpu.user / 1000).toFixed(3));
  performanceResult.cpuSystemMs = Number((cpu.system / 1000).toFixed(3));

  const correlated = correlateFindings(allFindings).findings;
  const uniqueFingerprints = new Set(allFindings.map((finding) => finding.fingerprint));
  const correlationOk = correlated.length <= allFindings.length && uniqueFingerprints.size === allFindings.length;

  // Failure check: a requested but missing engine must never look clean.
  const failureJournal = mkdtempSync(join(tmpdir(), "codrevia-bench-failure-"));
  const emptyTools = join(failureJournal, "tools");
  mkdirSync(join(emptyTools, "bin"), { recursive: true });
  const previousToolDir = process.env.CODREVIA_TOOL_DIR;
  const previousPath = process.env.PATH;
  process.env.CODREVIA_TOOL_DIR = join(emptyTools, "bin");
  process.env.PATH = join(emptyTools, "empty-path");
  let failureStatus = "unknown";
  let failureScannerStatus = "unknown";
  try {
    const failureSummary = await runLocalScan({
      targetDir: join(base, "python"),
      profile: "light",
      offline: true,
      engines: "bandit",
      skipNative: true,
      journalRoot: failureJournal,
    });
    failureStatus = failureSummary.status;
    failureScannerStatus = failureSummary.scanners[0]?.status ?? "missing";
  } finally {
    if (previousToolDir === undefined) delete process.env.CODREVIA_TOOL_DIR;
    else process.env.CODREVIA_TOOL_DIR = previousToolDir;
    if (previousPath === undefined) delete process.env.PATH;
    else process.env.PATH = previousPath;
    rmSync(failureJournal, { recursive: true, force: true });
  }
  const failureHandling = failureStatus !== "completed" && failureScannerStatus === "unavailable";

  const tp = categories.reduce((sum, entry) => sum + entry.tp, 0);
  const fp = categories.reduce((sum, entry) => sum + entry.fp, 0);
  const fn = categories.reduce((sum, entry) => sum + entry.fn, 0);
  return {
    schema: "codrevia.synthetic-benchmark.v1",
    categories,
    totals: {
      categories: categories.length,
      tp,
      fp,
      fn,
      precision: tp + fp > 0 ? tp / (tp + fp) : 0,
      recall: tp + fn > 0 ? tp / (tp + fn) : 0,
      falsePositiveRate: tp + fp > 0 ? fp / (tp + fp) : 0,
      findings: totalFindings,
    },
    performance: performanceResult,
    checks: {
      offline: offlineOk,
      normalization: normalizationOk,
      correlation: correlationOk,
      failureHandling,
      correlationBefore: allFindings.length,
      correlationAfter: correlated.length,
      failureStatus,
      failureScannerStatus,
    },
  };
}
