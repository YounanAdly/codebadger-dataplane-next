/* eslint-disable @typescript-eslint/no-explicit-any -- scanner/AI JSON is untrusted and validated at runtime */
// tests/ai-analysis.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRepositoryContextIndex, planContextBatches } from "../src/lib/security-tools/ai-context.ts";
import { runAiAnalysis, validateAiFinding } from "../src/lib/security-tools/ai-analysis.ts";

function repo(): string {
  const dir = mkdtempSync(join(tmpdir(), "codrevia-ai-"));
  mkdirSync(join(dir, "src"), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { next: "16.0.0", prisma: "5.0.0" } }));
  writeFileSync(join(dir, "src", "db.js"), "const tls = { rejectUnauthorized: false };\n");
  writeFileSync(join(dir, "src", "leak.js"), "const token = \"ghp_1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R\";\n");
  writeFileSync(join(dir, ".env"), "GEMINI_API_KEY=should-never-be-sent\n");
  writeFileSync(join(dir, "private.pem"), "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n");
  return dir;
}

test("context index excludes secret files and redacts credentials", () => {
  const dir = repo();
  try {
    const index = buildRepositoryContextIndex(dir);
    const paths = index.files.map((file) => file.path);
    assert.ok(!paths.includes(".env"), ".env must never enter AI context");
    assert.ok(!paths.some((path) => path.endsWith(".pem")), "private keys must never enter AI context");
    assert.ok(index.excluded.some((entry) => entry.reason === "secret-file"));
    const leak = index.files.find((file) => file.path === "src/leak.js");
    assert.ok(leak);
    assert.ok(!leak!.content.includes("ghp_1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R"), "secret value must be redacted");
    assert.ok(leak!.content.includes("[REDACTED]"));
    assert.deepEqual(index.frameworks.sort(), ["next", "prisma"]);
    assert.ok(index.languages.includes("javascript"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("context batches respect the file and character budget", () => {
  const dir = repo();
  try {
    const index = buildRepositoryContextIndex(dir);
    const batches = planContextBatches(index, { maxFilesPerBatch: 1, maxCharsPerBatch: 2000, maxBatches: 10 });
    assert.ok(batches.length >= 2);
    for (const batch of batches) {
      assert.ok(batch.files.length <= 1);
      assert.ok(batch.bytes <= 2000);
    }
    const covered = new Set(batches.flatMap((batch) => batch.files));
    assert.ok(covered.has("src/db.js"));
    assert.ok(![...covered].some((path) => path === ".env"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AI analysis refuses to run without explicit consent", async () => {
  const dir = repo();
  try {
    const result = await runAiAnalysis({ targetDir: dir,
      runId: "test-analysis-3-" + Date.now() + "-" + Math.random().toString(36).slice(2),
      consent: false, countInputTokens: async () => 5 });
    assert.equal(result.status, "skipped");
    assert.match(result.error ?? "", /explicit authorization/);
    assert.deepEqual(result.transmitted, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("validateAiFinding drops invented files and lines", () => {
  const dir = repo();
  try {
    assert.equal(validateAiFinding({ file: "/etc/passwd", line: 1, title: "x" }, dir, "m").finding, null);
    assert.match(validateAiFinding({ file: "src/missing.js", line: 1, title: "x" }, dir, "m").reason ?? "", /line does not exist/);
    assert.match(validateAiFinding({ file: "src/db.js", line: 99, title: "x" }, dir, "m").reason ?? "", /line does not exist/);

    const real = validateAiFinding(
      { file: "src/db.js", line: 1, title: "TLS verification disabled", description: "d", severity: "high", confidence: "high", cwe: ["CWE-295"], evidence: "rejectUnauthorized: false" },
      dir,
      "gemini-test",
    );
    assert.ok(real.finding);
    assert.equal(real.finding!.validation, "confirmed");
    assert.equal(real.finding!.source, "ai");
    assert.equal(real.finding!.file, "src/db.js");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("analysis keeps real findings and records dropped ones", async () => {
  const dir = repo();
  try {
    const calls: string[] = [];
    const transport = async (request: { stage: string }) => {
      calls.push(request.stage);
      if (request.stage === "architecture") {
        return {
          text: JSON.stringify({ summary: "nextjs app with prisma", trustBoundaries: ["http"], sensitiveOperations: ["db"] }),
          provider: "gemini",
          model: "gemini-test",
          usage: {
            reported: true,
            promptTokens: 10,
            outputTokens: 5,
            totalTokens: 15,
          },
          requestId: null,
        };
      }
      return {
        text: JSON.stringify({
          findings: [
            { file: "src/db.js", line: 1, title: "TLS disabled", description: "certificate validation off", severity: "high", confidence: "high", cwe: ["CWE-295"], evidence: "rejectUnauthorized: false" },
            { file: "src/invented.js", line: 4, title: "hallucination", description: "x", severity: "high" },
          ],
        }),
        provider: "gemini",
        model: "gemini-test",
        usage: {
          reported: true,
          promptTokens: 8,
          outputTokens: 3,
          totalTokens: 11,
        },
        requestId: null,
      };
    };
    const result = await runAiAnalysis({ targetDir: dir, runId: "test-analysis-5-" + Date.now() + "-" + Math.random().toString(36).slice(2), consent: true, transport: transport as any, maxBatches: 2, maxOutputTokens: 100000, countInputTokens: async () => 5 });
    assert.equal(result.status, "completed");
    assert.ok(result.findings.length >= 1);
    assert.ok(result.findings.every((finding) => finding.file === "src/db.js"));
    assert.ok(result.droppedFindings.some((entry) => entry.file === "src/invented.js"));
    assert.ok(result.transmitted.length > 0);
    assert.ok(!result.transmitted.some((entry) => entry.file === ".env"));
    assert.ok(calls.includes("architecture"));
    assert.ok(calls.includes("module"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a resumed architecture stage reuses its saved context without a request", async () => {
  const dir = repo();
  try {
    const calls: string[] = [];
    const transport = async (request: { stage: string }) => {
      calls.push(request.stage);
      return JSON.stringify({ findings: [], summary: "ok" });
    };
    const stages: any[] = [];
    const result = await runAiAnalysis({
      targetDir: dir,
      runId: "test-run-" + Date.now(),
      consent: true,
      transport: transport as any,
      maxBatches: 1,
      countInputTokens: async () => 5,
      resumeStageIds: ["ai:architecture"],
      resumedArchitecture: { summary: "saved view", trustBoundaries: ["http"], sensitiveOperations: ["db"] },
      persistStage: (stage: any) => stages.push(stage),
    });
    assert.deepEqual(calls, ["module"], "the architecture request is not repeated");
    assert.equal(result.architecture?.summary, "saved view");
    assert.ok(result.stages.some((stage) => stage.id === "ai:architecture" && stage.status === "completed"));
    // A missing saved context is reported as null, never invented.
    const without = await runAiAnalysis({ targetDir: dir, consent: true, transport: transport as any, maxBatches: 0, countInputTokens: async () => 5, resumeStageIds: ["ai:architecture"] });
    assert.equal(without.architecture, null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the architecture stage saves its structured context on the stage record", async () => {
  const dir = repo();
  try {
    const stages: any[] = [];
    const transport = async (request: { stage: string }) => request.stage === "architecture"
      ? JSON.stringify({ summary: "nextjs app", trustBoundaries: ["http"], sensitiveOperations: ["db"] })
      : JSON.stringify({ findings: [] });
    await runAiAnalysis({ targetDir: dir, runId: "test-analysis-7-" + Date.now(), consent: true, transport: transport as any, maxBatches: 1, countInputTokens: async () => 5, persistStage: (stage: any) => stages.push(stage) });
    const completed = stages.filter((stage) => stage.id === "ai:architecture" && stage.status === "completed");
    assert.equal(completed.length, 1);
    assert.equal(completed[0].architecture.summary, "nextjs app");
    assert.deepEqual(completed[0].architecture.trustBoundaries, ["http"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a failed AI stage is isolated and does not retry", async () => {
  const dir = repo();
  try {
    let calls = 0;
    const transport = async () => {
      calls += 1;
      throw new Error("provider exploded");
    };
    const result = await runAiAnalysis({ targetDir: dir, runId: "test-analysis-8-" + Date.now() + "-" + Math.random().toString(36).slice(2), consent: true, transport: transport as any, maxBatches: 1, countInputTokens: async () => 5 });
    assert.equal(result.status, "failed");
    assert.match(result.error ?? "", /provider exploded/);
    assert.equal(calls, 2, "one architecture attempt and one module attempt, no retry");
    assert.deepEqual(result.findings, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
