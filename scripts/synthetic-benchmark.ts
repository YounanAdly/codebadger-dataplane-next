// scripts/synthetic-benchmark.ts
import { runSyntheticBenchmark } from "../benchmarks/synthetic/runner.ts";

const result = await runSyntheticBenchmark();
process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
if (!result.checks.offline || !result.checks.normalization || !result.checks.correlation || !result.checks.failureHandling) {
  process.exitCode = 1;
}
