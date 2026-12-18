// scripts/real-engine-performance.ts
/**
 * Phase 3.1 performance benchmark orchestrator.
 *
 * For every benchmark configuration it performs:
 *  - COLD: `runs` independent fresh Node processes (`/usr/bin/time -l` wrapped),
 *    each loading modules and scanning with a fresh journal;
 *  - WARM: one fresh Node process running `runs` sequential scans with modules
 *    loaded once (no separate warm-up), wrapped with `/usr/bin/time -l`.
 *
 * External time metrics include the Node host and its scanner descendants
 * (verified on macOS: `time -l` user/sys aggregate waited children and
 * `maximum resident set size` is the peak single-process RSS in the tree).
 * Internal per-case metrics record runLocalScan wall time, Node CPU, RSS delta
 * and heap delta.
 */

import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { cpus, homedir, platform, release, tmpdir, totalmem } from "node:os";
import { dirname, join, resolve } from "node:path";
import { promisify } from "node:util";
import { REAL_ENGINE_BENCHMARK_CASES, type RealEngineBenchmarkCase } from "../benchmarks/real/expectations.ts";

process.env.CODREVIA_QUIET_LOGS ??= "1";

const execute = promisify(execFile);
const REPO_ROOT = resolve(import.meta.dirname, "..");
const BENCHMARK_SCRIPT = join(REPO_ROOT, "scripts", "real-engine-benchmark.ts");
const WARM_SCRIPT = join(REPO_ROOT, "scripts", "real-engine-warm.ts");
const TIME_BIN = "/usr/bin/time";

const args = process.argv.slice(2);
let runs = 5;
let out = join(REPO_ROOT, "benchmarks", "real", "results", "phase31-performance.json");
const selectedCases: string[] = [];
for (let index = 0; index < args.length; index++) {
  const arg = args[index];
  if (arg === "--runs") runs = Number(args[++index]);
  else if (arg === "--out") out = resolve(args[++index] ?? out);
  else if (arg === "--case") selectedCases.push(args[++index] ?? "");
  else if (arg === "--tool-root") process.env.CODREVIA_TOOL_ROOT = resolve(args[++index] ?? "");
  else throw new Error(`unknown argument: ${arg}`);
}
if (!Number.isInteger(runs) || runs < 5) throw new Error("--runs must be an integer >= 5");
const cases =
  selectedCases.length > 0
    ? REAL_ENGINE_BENCHMARK_CASES.filter((entry) => selectedCases.includes(entry.id))
    : REAL_ENGINE_BENCHMARK_CASES;
if (cases.length === 0) throw new Error("no benchmark cases selected");

interface TimeStats {
  realMs: number;
  userMs: number;
  systemMs: number;
  maxRssBytes: number;
}

function parseTimeOutput(stderr: string): TimeStats {
  // macOS `/usr/bin/time -l`:
  //   0.67 real         0.03 user         0.01 sys
  //        42303488  maximum resident set size
  // GNU `/usr/bin/time -v`:
  //   Elapsed (wall clock) time (h:mm:ss or m:ss): 0:00.67
  //   User time (seconds): 0.03
  //   System time (seconds): 0.01
  //   Maximum resident set size (kbytes): 42303
  const bsdLine = stderr.match(/^\s*([\d.]+)\s+real\s+([\d.]+)\s+user\s+([\d.]+)\s+sys/m);
  if (bsdLine) {
    const maxRss = stderr.match(/^\s*(\d+)\s+maximum resident set size/m);
    return {
      realMs: Number((Number(bsdLine[1]) * 1000).toFixed(3)),
      userMs: Number((Number(bsdLine[2]) * 1000).toFixed(3)),
      systemMs: Number((Number(bsdLine[3]) * 1000).toFixed(3)),
      maxRssBytes: maxRss ? Number(maxRss[1]) : 0,
    };
  }
  const elapsed = stderr.match(/Elapsed \(wall clock\) time.*?:\s*([0-9:.]+)/);
  const user = stderr.match(/User time \(seconds\):\s*([\d.]+)/);
  const sys = stderr.match(/System time \(seconds\):\s*([\d.]+)/);
  const maxKb = stderr.match(/Maximum resident set size \(kbytes\):\s*(\d+)/);
  const parseElapsed = (value: string): number => {
    const parts = value.split(":").map(Number);
    if (parts.length === 3) return parts[0] * 3600 + parts[1] * 60 + parts[2];
    if (parts.length === 2) return parts[0] * 60 + parts[1];
    return parts[0];
  };
  if (!elapsed) throw new Error(`could not parse time output:\n${stderr.slice(-500)}`);
  return {
    realMs: Number((parseElapsed(elapsed[1]) * 1000).toFixed(3)),
    userMs: user ? Number((Number(user[1]) * 1000).toFixed(3)) : 0,
    systemMs: sys ? Number((Number(sys[1]) * 1000).toFixed(3)) : 0,
    maxRssBytes: maxKb ? Number(maxKb[1]) * 1024 : 0,
  };
}

async function runTimed(command: string, commandArgs: string[]): Promise<{ stdout: string; time: TimeStats }> {
  if (existsSync(TIME_BIN) && process.platform !== "win32") {
    const result = await execute(TIME_BIN, ["-l", command, ...commandArgs], {
      cwd: REPO_ROOT,
      maxBuffer: 32 * 1024 * 1024,
      env: { ...process.env, CODREVIA_QUIET_LOGS: "1" },
    });
    return { stdout: result.stdout, time: parseTimeOutput(result.stderr) };
  }
  const result = await execute(command, commandArgs, {
    cwd: REPO_ROOT,
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, CODREVIA_QUIET_LOGS: "1" },
  });
  return { stdout: result.stdout, time: { realMs: 0, userMs: 0, systemMs: 0, maxRssBytes: 0 } };
}

interface ColdRun {
  index: number;
  ok: boolean;
  scanWallMs: number;
  scannerDurationMs: number | null;
  processWallMs: number;
  processUserMs: number;
  processSystemMs: number;
  processMaxRssBytes: number;
  nodeCpuUserMs: number;
  nodeCpuSystemMs: number;
  nodeMaxRssBytes: number;
  rssDeltaBytes: number;
  heapDeltaBytes: number;
  findings: number;
  tp: number;
  fp: number;
  fn: number;
  advisory: number;
  fixtureHashes: string[];
}

interface WarmRun {
  index: number;
  ok: boolean;
  scanWallMs: number;
  scannerDurationMs: number | null;
  nodeCpuUserMs: number;
  nodeCpuSystemMs: number;
  nodeMaxRssBytes: number;
  rssDeltaBytes: number;
  heapDeltaBytes: number;
  findings: number;
  tp: number;
  fp: number;
  fn: number;
  advisory: number;
}

function round(value: number, digits = 3): number {
  return Number(value.toFixed(digits));
}

function quantile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  if (sorted.length === 1) return sorted[0];
  const position = (sorted.length - 1) * p;
  const lower = Math.floor(position);
  const upper = Math.ceil(position);
  if (lower === upper) return sorted[lower];
  return sorted[lower] + (sorted[upper] - sorted[lower]) * (position - lower);
}

function summarize(values: number[]): { n: number; min: number; median: number; mean: number; p95: number; max: number } {
  const sorted = [...values].sort((a, b) => a - b);
  return {
    n: sorted.length,
    min: round(sorted[0] ?? 0),
    median: round(quantile(sorted, 0.5)),
    mean: round(sorted.reduce((sum, value) => sum + value, 0) / (sorted.length || 1)),
    p95: round(quantile(sorted, 0.95)),
    max: round(sorted[sorted.length - 1] ?? 0),
  };
}

function metricStats(runsInput: Array<Record<string, number>>, keys: string[]): Record<string, ReturnType<typeof summarize>> {
  const out: Record<string, ReturnType<typeof summarize>> = {};
  for (const key of keys) {
    out[key] = summarize(runsInput.map((run) => Number(run[key] ?? 0)));
  }
  return out;
}

function gitState(): { commit: string | null; dirty: boolean | null } {
  try {
    const commit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: REPO_ROOT, encoding: "utf8" });
    const status = execFileSync("git", ["status", "--porcelain"], { cwd: REPO_ROOT, encoding: "utf8" });
    return { commit: commit.trim(), dirty: status.trim().length > 0 };
  } catch {
    return { commit: null, dirty: null };
  }
}

interface ConfigResult {
  id: string;
  label: string;
  engine: string;
  expectedVersion: string | null;
  fixtureHashes: string[];
  fixtureFiles: number;
  expected: number;
  findings: number;
  cold: {
    runs: ColdRun[];
    summary: Record<string, ReturnType<typeof summarize>>;
  };
  warm: {
    runs: WarmRun[];
    batch: {
      processWallMs: number;
      processUserMs: number;
      processSystemMs: number;
      processMaxRssBytes: number;
      perRunUserMs: number;
      perRunSystemMs: number;
    };
    summary: Record<string, ReturnType<typeof summarize>>;
  };
  comparison: {
    scanWallMedianColdMs: number;
    scanWallMedianWarmMs: number;
    scanWallDeltaMs: number;
    scanWallDeltaPct: number;
  };
}

async function runCase(entry: RealEngineBenchmarkCase): Promise<ConfigResult> {
  const coldRuns: ColdRun[] = [];
  let caseMetadata: any = null;
  for (let index = 0; index < runs; index++) {
    const timed = await runTimed(process.execPath, [BENCHMARK_SCRIPT, "--case", entry.id, "--no-failure-matrix"]);
    const result = JSON.parse(timed.stdout);
    const caseResult = result.cases[0];
    if (!caseMetadata) caseMetadata = caseResult;
    const perf = caseResult.performance;
    coldRuns.push({
      index,
      ok: Boolean(caseResult.passed && caseResult.executionOk),
      scanWallMs: perf.wallMs,
      scannerDurationMs: perf.scannerReportedDurationMs,
      processWallMs: timed.time.realMs,
      processUserMs: timed.time.userMs,
      processSystemMs: timed.time.systemMs,
      processMaxRssBytes: timed.time.maxRssBytes,
      nodeCpuUserMs: perf.cpuUserMs,
      nodeCpuSystemMs: perf.cpuSystemMs,
      nodeMaxRssBytes: perf.maxRssBytes,
      rssDeltaBytes: perf.rssDeltaBytes,
      heapDeltaBytes: perf.heapDeltaBytes,
      findings: caseResult.findings,
      tp: caseResult.tp,
      fp: caseResult.fp,
      fn: caseResult.fn,
      advisory: caseResult.advisory,
      fixtureHashes: caseResult.fixtures.map((fixture: { fixtureHash: string }) => fixture.fixtureHash),
    });
  }

  const warmTimed = await runTimed(process.execPath, [WARM_SCRIPT, "--case", entry.id, "--runs", String(runs)]);
  const warmPayload = JSON.parse(warmTimed.stdout);
  const warmRuns: WarmRun[] = warmPayload.measured.map((run: any, index: number) => ({
    index,
    ok: Boolean(run.passed && run.executionOk),
    scanWallMs: run.performance.wallMs,
    scannerDurationMs: run.performance.scannerReportedDurationMs,
    nodeCpuUserMs: run.performance.cpuUserMs,
    nodeCpuSystemMs: run.performance.cpuSystemMs,
    nodeMaxRssBytes: run.performance.maxRssBytes,
    rssDeltaBytes: run.performance.rssDeltaBytes,
    heapDeltaBytes: run.performance.heapDeltaBytes,
    findings: run.findings,
    tp: run.tp,
    fp: run.fp,
    fn: run.fn,
    advisory: run.advisory,
  }));

  const coldSummary = metricStats(
    coldRuns.map((run) => ({
      scanWallMs: run.scanWallMs,
      scannerDurationMs: run.scannerDurationMs ?? 0,
      processWallMs: run.processWallMs,
      processUserMs: run.processUserMs,
      processSystemMs: run.processSystemMs,
      processMaxRssBytes: run.processMaxRssBytes,
      nodeCpuUserMs: run.nodeCpuUserMs,
      nodeCpuSystemMs: run.nodeCpuSystemMs,
      nodeMaxRssBytes: run.nodeMaxRssBytes,
      rssDeltaBytes: run.rssDeltaBytes,
      heapDeltaBytes: run.heapDeltaBytes,
    })),
    [
      "scanWallMs",
      "scannerDurationMs",
      "processWallMs",
      "processUserMs",
      "processSystemMs",
      "processMaxRssBytes",
      "nodeCpuUserMs",
      "nodeCpuSystemMs",
      "nodeMaxRssBytes",
      "rssDeltaBytes",
      "heapDeltaBytes",
    ],
  );
  const warmSummary = metricStats(
    warmRuns.map((run) => ({
      scanWallMs: run.scanWallMs,
      scannerDurationMs: run.scannerDurationMs ?? 0,
      nodeCpuUserMs: run.nodeCpuUserMs,
      nodeCpuSystemMs: run.nodeCpuSystemMs,
      nodeMaxRssBytes: run.nodeMaxRssBytes,
      rssDeltaBytes: run.rssDeltaBytes,
      heapDeltaBytes: run.heapDeltaBytes,
    })),
    [
      "scanWallMs",
      "scannerDurationMs",
      "nodeCpuUserMs",
      "nodeCpuSystemMs",
      "nodeMaxRssBytes",
      "rssDeltaBytes",
      "heapDeltaBytes",
    ],
  );
  const coldMedian = coldSummary.scanWallMs.median;
  const warmMedian = warmSummary.scanWallMs.median;
  return {
    id: entry.id,
    label: entry.label,
    engine: entry.engine,
    expectedVersion: entry.expectedVersion,
    fixtureHashes: caseMetadata.fixtures.map((fixture: { fixtureHash: string }) => fixture.fixtureHash),
    fixtureFiles: caseMetadata.fixtures.reduce((sum: number, fixture: { fixtureFiles: number }) => sum + fixture.fixtureFiles, 0),
    expected: caseMetadata.expected,
    findings: caseMetadata.findings,
    cold: { runs: coldRuns, summary: coldSummary },
    warm: {
      runs: warmRuns,
      batch: {
        processWallMs: warmTimed.time.realMs,
        processUserMs: warmTimed.time.userMs,
        processSystemMs: warmTimed.time.systemMs,
        processMaxRssBytes: warmTimed.time.maxRssBytes,
        perRunUserMs: round(warmTimed.time.userMs / warmRuns.length),
        perRunSystemMs: round(warmTimed.time.systemMs / warmRuns.length),
      },
      summary: warmSummary,
    },
    comparison: {
      scanWallMedianColdMs: coldMedian,
      scanWallMedianWarmMs: warmMedian,
      scanWallDeltaMs: round(warmMedian - coldMedian),
      scanWallDeltaPct: coldMedian > 0 ? round(((warmMedian - coldMedian) / coldMedian) * 100, 2) : 0,
    },
  };
}

const configs: ConfigResult[] = [];
for (const entry of cases) {
  process.stderr.write(`[perf] ${entry.id} (cold x${runs}, warm x${runs})...\n`);
  configs.push(await runCase(entry));
}

const allRunsOk = configs.every(
  (config) => config.cold.runs.every((run) => run.ok) && config.warm.runs.every((run) => run.ok),
);
const fixtureHashes = configs.flatMap((config) => config.fixtureHashes);
const fixtureDigest = createHash("sha256").update(fixtureHashes.join("\n")).digest("hex");
const git = gitState();
const toolRoot = resolve(process.env.CODREVIA_TOOL_ROOT ?? join(homedir(), ".codrevia", "tools-phase31"));

const payload = {
  schema: "codrevia.real-engine-performance.v1",
  generatedAt: new Date().toISOString(),
  environment: {
    platform: platform(),
    release: release(),
    arch: process.arch,
    node: process.version,
    cpuModel: cpus()[0]?.model ?? "unknown",
    cpuCount: cpus().length,
    totalMemoryBytes: totalmem(),
    tmpdir: tmpdir(),
    toolRoot,
    repoRoot: REPO_ROOT,
    dataplaneCommit: git.commit,
    dataplaneDirty: git.dirty,
  },
  method: {
    runsPerConfig: runs,
    cold: "fresh Node process per run wrapped with /usr/bin/time -l; fresh journal and temp staging",
    warm: "one fresh Node process running N sequential scans with modules loaded once (no separate warm-up), wrapped with /usr/bin/time -l",
    quantile: "linear interpolation between order statistics (R-7); with n=5 p95 sits just below max",
    externalTime: "/usr/bin/time -l user/sys aggregate Node and scanner descendants; maximum resident set size is peak single-process RSS in the process tree",
    commands: {
      cold: `/usr/bin/time -l node scripts/real-engine-benchmark.ts --case <id> --no-failure-matrix`,
      warm: `/usr/bin/time -l node scripts/real-engine-warm.ts --case <id> --runs ${runs}`,
    },
  },
  fixtureDigest,
  configs,
  checks: {
    allRunsOk,
    runsPerConfig: runs,
    configs: configs.length,
  },
};

mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, `${JSON.stringify(payload, null, 2)}\n`);
process.stderr.write(`[perf] wrote ${out}\n`);
if (!allRunsOk) process.exitCode = 1;
