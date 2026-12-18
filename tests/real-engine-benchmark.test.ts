import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { REAL_ENGINE_BENCHMARK_CASES } from "../benchmarks/real/expectations.ts";
import { runFailureMatrix } from "../benchmarks/real/failure-matrix.ts";

const REPO_ROOT = resolve(import.meta.dirname, "..");

test("real-engine benchmark expectations exist on disk and are unambiguous", () => {
  const caseIds = new Set<string>();
  for (const benchmarkCase of REAL_ENGINE_BENCHMARK_CASES) {
    assert.ok(!caseIds.has(benchmarkCase.id), `duplicate benchmark case id ${benchmarkCase.id}`);
    caseIds.add(benchmarkCase.id);
    if (benchmarkCase.semgrepRules) {
      assert.ok(existsSync(join(REPO_ROOT, benchmarkCase.semgrepRules)), `${benchmarkCase.id} rules file exists`);
    }
    for (const sub of benchmarkCase.subfixtures) {
      const targetDir = join(REPO_ROOT, sub.target);
      assert.ok(existsSync(targetDir), `${benchmarkCase.id}/${sub.id} fixture directory exists`);
      const keys = new Set<string>();
      for (const expected of sub.expected) {
        assert.ok(expected.line > 0, "expected line must be positive");
        assert.ok(
          existsSync(join(targetDir, expected.file)),
          `${benchmarkCase.id}/${sub.id} expected file ${expected.file} exists`,
        );
        const key = `${expected.ruleId}|${expected.file}|${expected.line}|${expected.severity}`;
        assert.ok(!keys.has(key), `duplicate expected finding ${key}`);
        keys.add(key);
      }
      for (const advisory of sub.advisories ?? []) {
        assert.ok(advisory.reason.length > 0, "advisory must document its reason");
        assert.ok(
          existsSync(join(targetDir, advisory.file)),
          `${benchmarkCase.id}/${sub.id} advisory file ${advisory.file} exists`,
        );
        const key = `${advisory.ruleId}|${advisory.file}|${advisory.line}|${advisory.severity}`;
        assert.ok(!keys.has(key), `advisory must not duplicate an expectation: ${key}`);
        keys.add(key);
      }
      for (const secureFile of sub.secureFiles) {
        assert.ok(
          existsSync(join(targetDir, secureFile)),
          `${benchmarkCase.id}/${sub.id} secure fixture ${secureFile} exists`,
        );
      }
    }
  }
  assert.deepEqual(
    REAL_ENGINE_BENCHMARK_CASES.map((entry) => entry.id),
    [
      "native-rules",
      "bandit-python",
      "gosec-go",
      "eslint-plugin-security-js-ts",
      "checkov-terraform",
      "checkov-docker",
      "checkov-k8s",
      "semgrep-owned-rules",
    ],
  );
});

test("failure matrix covers every required failure condition and never reports success", async () => {
  const rows = await runFailureMatrix();
  const byId = new Map(rows.map((row) => [row.id, row]));
  const required = [
    "missing-binary",
    "wrong-version",
    "invalid-output",
    "timeout",
    "crash",
    "partial-output",
    "partial-engine-failure",
    "empty-output",
    "unavailable-dependency",
    "incompatible-project",
    "cancellation",
    "offline-ai-refusal",
    "offline-missing-database",
  ];
  for (const id of required) {
    const row = byId.get(id);
    assert.ok(row, `failure matrix row ${id} exists`);
    assert.equal(row.passed, true, `${id} handled correctly: ${row.runStatus}/${row.scannerStatus} ${row.error ?? ""}`);
    assert.notEqual(row.runStatus, "completed", `${id} must not be a clean completed run`);
  }
  assert.equal(rows.length, required.length);
});

test("recorded Phase 3.1 benchmark artifacts match the expected results", () => {
  const benchmark = JSON.parse(
    readFileSync(join(REPO_ROOT, "benchmarks", "real", "results", "phase31-real-engines-benchmark.json"), "utf8"),
  );
  assert.equal(benchmark.cases.length, 8);
  for (const entry of benchmark.cases) {
    assert.equal(entry.passed, true, `${entry.id} passed`);
    assert.equal(entry.correlationOk, true, `${entry.id} correlation`);
    assert.equal(entry.fp, 0, `${entry.id} false positives`);
    assert.equal(entry.fn, 0, `${entry.id} false negatives`);
  }
  assert.equal(benchmark.totals.passedCases, 8);
  assert.equal(benchmark.failureMatrix.length, 13);
  assert.ok(benchmark.failureMatrix.every((row: { passed: boolean }) => row.passed));
  const semgrep = benchmark.cases.find((entry: { id: string }) => entry.id === "semgrep-owned-rules");
  assert.ok(semgrep, "semgrep case exists");
  // 14 raw rule hits merge to 13 correlated findings; both CWE-78 rule IDs stay
  // reachable in provenance, so correlationOk is true and no hit is suppressed.
  assert.equal(semgrep.findings, 14);
  assert.equal(semgrep.correlatedFindings, 13);
  assert.equal(semgrep.correlationBefore, 14);
  assert.equal(semgrep.correlationAfter, 13);
  assert.equal(semgrep.tp, 14);
  assert.equal(semgrep.fp, 0);
  assert.equal(semgrep.fn, 0);

  const performance = JSON.parse(
    readFileSync(join(REPO_ROOT, "benchmarks", "real", "results", "phase31-performance.json"), "utf8"),
  );
  assert.equal(performance.checks.allRunsOk, true);
  assert.equal(performance.checks.runsPerConfig, 5);
  assert.equal(performance.checks.configs, 8);
  assert.equal(performance.configs.length, 8);
  for (const config of performance.configs) {
    assert.equal(config.cold.runs.length, 5, `${config.id} cold runs`);
    assert.equal(config.warm.runs.length, 5, `${config.id} warm runs`);
    assert.ok(config.cold.runs.every((run: { ok: boolean }) => run.ok), `${config.id} cold ok`);
    assert.ok(config.warm.runs.every((run: { ok: boolean }) => run.ok), `${config.id} warm ok`);
  }
});
