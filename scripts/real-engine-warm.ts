// scripts/real-engine-warm.ts
/**
 * Warm-mode child for the Phase 3.1 performance benchmark.
 *
 * Runs one benchmark case N times sequentially in the same fresh Node process
 * (modules loaded once, no separate warm-up), returning per-run metrics. The
 * performance orchestrator wraps this process with `/usr/bin/time -l` to obtain
 * total CPU and peak RSS for the whole batch.
 */

import { writeFileSync } from "node:fs";
import { runRealEngineCase } from "../benchmarks/real/runner.ts";
import { benchmarkCaseFor } from "../benchmarks/real/expectations.ts";

process.env.CODREVIA_QUIET_LOGS ??= "1";

const args = process.argv.slice(2);
let caseId: string | null = null;
let runs = 5;
let out: string | null = null;
for (let index = 0; index < args.length; index++) {
  const arg = args[index];
  if (arg === "--case") caseId = args[++index] ?? null;
  else if (arg === "--runs") runs = Number(args[++index]);
  else if (arg === "--out") out = args[++index] ?? null;
  else throw new Error(`unknown argument: ${arg}`);
}
if (!caseId) throw new Error("--case is required");
if (!Number.isInteger(runs) || runs < 1) throw new Error("--runs must be a positive integer");
benchmarkCaseFor(caseId);

const measured = [];
for (let index = 0; index < runs; index++) {
  const result = await runRealEngineCase(caseId);
  measured.push({
    passed: result.passed,
    executionOk: result.executionOk,
    summaryStatus: result.summaryStatus,
    scannerStatus: result.scannerStatus,
    actualVersion: result.actualVersion,
    findings: result.findings,
    expected: result.expected,
    tp: result.tp,
    fp: result.fp,
    fn: result.fn,
    advisory: result.advisory,
    fixtureHashes: result.fixtures.map((fixture) => fixture.fixtureHash),
    performance: result.performance,
  });
}

const payload = {
  schema: "codrevia.real-engine-warm.v1",
  caseId,
  runs,
  measured,
};
const json = `${JSON.stringify(payload, null, 2)}\n`;
if (out) writeFileSync(out, json);
else process.stdout.write(json);

if (measured.some((run) => !run.passed || !run.executionOk)) process.exitCode = 1;
