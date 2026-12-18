// scripts/real-engine-benchmark.ts
/**
 * CLI entry for the Phase 3.1 real-engine benchmark.
 *
 * Usage:
 *   node scripts/real-engine-benchmark.ts [--case <id> ...] [--out <file>]
 *                                         [--no-failure-matrix] [--tool-root <dir>]
 */

import { writeFileSync } from "node:fs";
import { runRealEngineBenchmark } from "../benchmarks/real/runner.ts";

process.env.CODREVIA_QUIET_LOGS ??= "1";

const args = process.argv.slice(2);
const cases: string[] = [];
let out: string | null = null;
let includeFailureMatrix: boolean | undefined;
let toolRoot: string | undefined;

for (let index = 0; index < args.length; index++) {
  const arg = args[index];
  if (arg === "--case") {
    const value = args[++index];
    if (!value) throw new Error("--case requires a benchmark case id");
    cases.push(value);
  } else if (arg === "--out") {
    const value = args[++index];
    if (!value) throw new Error("--out requires a path");
    out = value;
  } else if (arg === "--no-failure-matrix") {
    includeFailureMatrix = false;
  } else if (arg === "--tool-root") {
    const value = args[++index];
    if (!value) throw new Error("--tool-root requires a path");
    toolRoot = value;
  } else {
    throw new Error(`unknown argument: ${arg}`);
  }
}

const result = await runRealEngineBenchmark({
  cases: cases.length > 0 ? cases : undefined,
  includeFailureMatrix,
  toolRoot,
});
const json = `${JSON.stringify(result, null, 2)}\n`;
if (out) writeFileSync(out, json);
else process.stdout.write(json);

const failedCases = result.cases.filter((entry) => !entry.passed);
const failedRows = (result.failureMatrix ?? []).filter((row) => !row.passed);
if (failedCases.length > 0 || failedRows.length > 0) {
  process.stderr.write(
    `benchmark failed: ${failedCases.length} case(s), ${failedRows.length} failure-matrix row(s)\n`,
  );
  process.exitCode = 1;
}
