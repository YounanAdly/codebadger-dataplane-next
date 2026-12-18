// tests/dotnet-wave1.test.ts
/**
 * .NET Wave 1 regression checks:
 *  - every C# Semgrep rule has positive/negative fixtures;
 *  - when the pinned local Semgrep binary is available, run the real rule pack
 *    offline and assert each positive fires and each negative is clean.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

const repoRoot = resolve(import.meta.dirname, "..");
const fixtureDir = join(repoRoot, "rules", "semgrep", "csharp-tests");
const rulesPath = join(repoRoot, "rules", "semgrep", "codrevia-local.yml");
const semgrepBinary = process.env.CODREVIA_SEMGREP_BIN ?? join(homedir(), ".codrevia", "tools-phase31", "bin", "semgrep");

test("C# Semgrep rules have paired positive and negative .cs fixtures", () => {
  const files = readdirSync(fixtureDir);
  const positive = files.filter((file) => file.endsWith(".positive.cs")).map((file) => file.replace(".positive.cs", ""));
  const negative = files.filter((file) => file.endsWith(".negative.cs")).map((file) => file.replace(".negative.cs", ""));
  assert.ok(positive.length >= 7, "expected at least 7 C# positive fixtures");
  assert.deepEqual(positive.sort(), negative.sort());
  for (const id of positive) assert.match(id, /^codrevia-csharp-/);
});

test("C# Semgrep fixture calibration: positives fire, negatives stay clean", { skip: !existsSync(semgrepBinary) }, () => {
  const run = spawnSync(
    semgrepBinary,
    ["scan", "--json", "--quiet", "--metrics=off", "--disable-version-check", "--timeout", "60", "--config", rulesPath, fixtureDir],
    { cwd: repoRoot, encoding: "utf8", maxBuffer: 20 * 1024 * 1024 },
  );
  assert.equal(run.status, 0, run.stderr || run.stdout);
  const parsed = JSON.parse(run.stdout) as { results: Array<{ check_id: string; path: string }> };
  const hitFiles = new Set(parsed.results.map((hit) => hit.path.split("/").pop() ?? ""));
  const files = readdirSync(fixtureDir);
  for (const file of files.filter((name) => name.endsWith(".positive.cs"))) {
    assert.ok(hitFiles.has(file), `${file} did not trigger its C# Semgrep rule`);
  }
  for (const file of files.filter((name) => name.endsWith(".negative.cs"))) {
    assert.equal(hitFiles.has(file), false, `${file} produced a false positive`);
  }
});
