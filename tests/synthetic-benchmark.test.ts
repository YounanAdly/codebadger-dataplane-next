import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { runSyntheticBenchmark, SYNTHETIC_CATEGORIES } from "../benchmarks/synthetic/runner.ts";

test("synthetic benchmark fixtures cover all seven categories with vulnerable and secure examples", () => {
  const base = join(import.meta.dirname, "..", "benchmarks", "synthetic");
  assert.deepEqual([...SYNTHETIC_CATEGORIES], ["python", "go", "js-ts", "dotnet", "terraform", "docker", "k8s"]);
  for (const category of SYNTHETIC_CATEGORIES) {
    for (const side of ["vulnerable", "secure"]) {
      const dir = join(base, category, side);
      assert.ok(existsSync(dir), `${category}/${side} exists`);
      assert.ok(readdirSync(dir).length >= 1, `${category}/${side} has fixture files`);
    }
  }
  assert.ok(existsSync(join(base, "README.md")));
});

test("offline synthetic benchmark reports precision/recall, timing, CPU/memory and failure checks", async (t) => {
  const result = await runSyntheticBenchmark();
  assert.equal(result.schema, "codrevia.synthetic-benchmark.v1");
  assert.equal(result.totals.categories, 7);
  assert.equal(result.totals.tp, 7);
  assert.equal(result.totals.fp, 0);
  assert.equal(result.totals.fn, 0);
  assert.equal(result.totals.precision, 1);
  assert.equal(result.totals.recall, 1);
  assert.equal(result.totals.falsePositiveRate, 0);
  assert.equal(result.checks.offline, true);
  assert.equal(result.checks.normalization, true);
  assert.equal(result.checks.correlation, true);
  assert.equal(result.checks.failureHandling, true);
  assert.equal(result.checks.correlationBefore, result.totals.findings);
  assert.equal(result.checks.correlationAfter <= result.checks.correlationBefore, true);
  assert.equal(result.checks.failureScannerStatus, "unavailable");
  assert.notEqual(result.checks.failureStatus, "completed");
  assert.ok(Number.isFinite(result.performance.durationMs) && result.performance.durationMs >= 0);
  assert.ok(Number.isFinite(result.performance.cpuUserMs) && result.performance.cpuUserMs >= 0);
  assert.ok(Number.isFinite(result.performance.cpuSystemMs) && result.performance.cpuSystemMs >= 0);
  assert.ok(Number.isFinite(result.performance.rssDeltaBytes));
  assert.ok(Number.isFinite(result.performance.heapUsedDeltaBytes));
  for (const category of result.categories) {
    assert.equal(category.tp, 1, `${category.category} vulnerable fixture detected`);
    assert.equal(category.fp, 0, `${category.category} secure fixture clean`);
    assert.equal(category.fn, 0);
    assert.equal(category.status, "completed");
    assert.ok(category.findings >= 1);
  }
  t.diagnostic(JSON.stringify(result));
});
