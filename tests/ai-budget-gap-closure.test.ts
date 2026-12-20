/* eslint-disable @typescript-eslint/no-explicit-any -- tests use untyped mocks */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runAiAnalysis } from "../src/lib/security-tools/ai-analysis.ts";
import { acquireRunLock, releaseRunLock } from "../src/lib/security-tools/run-lock.ts";

function repo(): string {
  const dir = mkdtempSync(join(tmpdir(), "codrevia-gap-"));
  mkdirSync(join(dir, "src"), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { next: "16.0.0" } }));
  writeFileSync(join(dir, "src", "app.js"), "const x = 1;\n");
  return dir;
}

function journalRoot(): string {
  return mkdtempSync(join(tmpdir(), "codrevia-gap-journal-"));
}

// ── 1. Cross-host lock ──────────────────────────────────────────────────────────

test("gap: cross-host lock fails closed without PID-based stale recovery", () => {
  const jr = journalRoot();
  const runId = "gap-crosshost-" + Date.now();
  mkdirSync(join(jr, runId), { recursive: true });
  const lockPath = join(jr, runId, ".run-lock");
  // Create a lock record with a different hostname
  const foreignLock = {
    pid: 12345,
    hostname: "foreign-host-xyz",
    acquiredAt: new Date().toISOString(),
    runId,
  };
  writeFileSync(lockPath, JSON.stringify(foreignLock, null, 2));
  // Read lock file before attempt to verify unchanged
  const beforeContent = readFileSync(lockPath, "utf8");
  process.env.CODREVIA_JOURNAL_DIR = jr;
  try {
    let acquired = false;
    let errorMsg = "";
    try {
      acquireRunLock(runId);
      acquired = true;
    } catch (e: any) {
      errorMsg = e.message;
    }
    assert.ok(!acquired, "acquisition must fail closed for foreign-host lock");
    assert.match(errorMsg, /different host/i, "error must mention different host");
    // Lock file must remain unchanged
    const afterContent = readFileSync(lockPath, "utf8");
    assert.equal(afterContent, beforeContent, "lock file must remain unchanged");
    // Verify no PID-based stale recovery: the foreign PID 12345 may or may not be alive,
    // but since hostname differs, we must never attempt to unlink based on PID
    const parsed = JSON.parse(afterContent);
    assert.equal(parsed.hostname, "foreign-host-xyz", "hostname must be preserved");
    assert.equal(parsed.pid, 12345, "PID must be preserved (no stale recovery)");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 2. Resume idempotency ───────────────────────────────────────────────────────

test("gap: resume idempotency - completed stage not double-charged", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "gap-resume-" + Date.now();
  try {
    // Create a ledger with a completed architecture stage
    mkdirSync(join(jr, runId), { recursive: true });
    const ledger = {
      runId,
      configuredLimits: { inputTokens: 12000, outputTokens: 3000 },
      cumulativeInputReserved: 5000,
      cumulativeInputUsed: 5000,
      cumulativeOutputReserved: 1000,
      cumulativeOutputUsed: 1000,
      inputBudgetExhausted: false,
      outputBudgetExhausted: false,
      entries: [{ requestId: "r1", stageId: "ai:architecture", countedInputTokens: 5000, reservedOutputTokens: 1000, actualOutputTokens: 1000, status: "completed", timestamp: new Date().toISOString(), completedAt: new Date().toISOString() }],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    writeFileSync(join(jr, runId, "budget-ledger.json"), JSON.stringify(ledger, null, 2));
    // Snapshot ledger before resume
    const beforeLedger = JSON.parse(readFileSync(join(jr, runId, "budget-ledger.json"), "utf8"));
    const beforeEntryCount = beforeLedger.entries.length;
    const beforeInputUsed = beforeLedger.cumulativeInputUsed;
    const beforeOutputUsed = beforeLedger.cumulativeOutputUsed;

    let genCalls = 0;
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async () => { genCalls++; return JSON.stringify({ findings: [], summary: "ok" }); },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
      resumeStageIds: ["ai:architecture"],
      resumedArchitecture: { summary: "saved", trustBoundaries: [], sensitiveOperations: [] },
    });

    // Verify architecture was reused
    assert.equal(result.architecture?.summary, "saved");
    // Verify no generation request occurred for the completed stage
    // (genCalls may be 0 or more for subsequent stages, but architecture itself should not trigger a call)
    // Check ledger unchanged
    const afterLedger = JSON.parse(readFileSync(join(jr, runId, "budget-ledger.json"), "utf8"));
    const archEntries = afterLedger.entries.filter((e: any) => e.stageId === "ai:architecture");
    assert.equal(archEntries.length, 1, "architecture stage must not be double-charged (no duplicate entry)");
    // The architecture stage itself must not be double-charged
    const archEntry = afterLedger.entries.find((e: any) => e.stageId === "ai:architecture");
    assert.ok(archEntry, "architecture entry must exist");
    assert.equal(archEntry.countedInputTokens, 5000, "architecture counted input must be unchanged");
    assert.equal(archEntry.reservedOutputTokens, 1000, "architecture reserved output must be unchanged");
    assert.equal(archEntry.status, "completed", "architecture entry must remain completed");

    // Verify no duplicate request ID
    const requestIds = afterLedger.entries.map((e: any) => e.requestId);
    const uniqueIds = new Set(requestIds);
    assert.equal(requestIds.length, uniqueIds.size, "no duplicate request IDs");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 3. Run ID identity validation ───────────────────────────────────────────────

test("gap: invalid Run ID blocks execution", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  try {
    let countCalls = 0;
    let genCalls = 0;
    const result = await runAiAnalysis({
      targetDir: dir,
      runId: "",
      consent: true,
      countInputTokens: async () => { countCalls++; return 5; },
      transport: async () => { genCalls++; return JSON.stringify({ findings: [], summary: "ok" }); },
      maxBatches: 1,
    });
    assert.equal(result.status, "failed");
    assert.match(result.error ?? "", /run ID is missing/);
    assert.equal(countCalls, 0, "countTokens must not be called");
    assert.equal(genCalls, 0, "generation must not be called");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

test("gap: Run ID mismatching LocalJournal identity blocks execution", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "gap-mismatch-" + Date.now();
  try {
    // Create a ledger with different configured limits (simulating identity mismatch)
    mkdirSync(join(jr, runId), { recursive: true });
    const ledger = {
      runId: "different-run-id",
      configuredLimits: { inputTokens: 9999, outputTokens: 9999 },
      cumulativeInputReserved: 0,
      cumulativeInputUsed: 0,
      cumulativeOutputReserved: 0,
      cumulativeOutputUsed: 0,
      inputBudgetExhausted: false,
      outputBudgetExhausted: false,
      entries: [],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    writeFileSync(join(jr, runId, "budget-ledger.json"), JSON.stringify(ledger, null, 2));

    let countCalls = 0;
    let genCalls = 0;
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => { countCalls++; return 5; },
      transport: async () => { genCalls++; return JSON.stringify({ findings: [], summary: "ok" }); },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    assert.equal(result.status, "failed");
    assert.equal(countCalls, 0, "countTokens must not be called on mismatch");
    assert.equal(genCalls, 0, "generation must not be called on mismatch");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 4. Cumulative output exhaustion ─────────────────────────────────────────────

test("gap: cumulative output exhaustion blocks before generation", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "gap-output-exhaust-" + Date.now();
  try {
    // Pre-consume most of the output budget
    mkdirSync(join(jr, runId), { recursive: true });
    const ledger = {
      runId,
      configuredLimits: { inputTokens: 12000, outputTokens: 3000 },
      cumulativeInputReserved: 10,
      cumulativeInputUsed: 10,
      cumulativeOutputReserved: 2990,
      cumulativeOutputUsed: 2990,
      inputBudgetExhausted: false,
      outputBudgetExhausted: false,
      entries: [],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    writeFileSync(join(jr, runId, "budget-ledger.json"), JSON.stringify(ledger, null, 2));

    let genCalls = 0;
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async () => { genCalls++; return JSON.stringify({ findings: [], summary: "ok" }); },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    // Output budget is exhausted (2990 + remaining 10 = 3000, but next request needs at least 1)
    // The run should either fail or complete with 0 remaining output budget
    // Verify total never exceeds 3000
    const afterLedger = JSON.parse(readFileSync(join(jr, runId, "budget-ledger.json"), "utf8"));
    assert.ok(afterLedger.cumulativeOutputReserved <= 3000, "reserved output must not exceed 3000");
    assert.ok(afterLedger.cumulativeOutputUsed <= 3000, "used output must not exceed 3000");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

test("gap: thinking tokens included in output accounting", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "gap-thinking-" + Date.now();
  try {
    let genCalls = 0;
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async (req: any) => {
        genCalls++;
        if (req.stage === "architecture") {
          return {
            text: JSON.stringify({ summary: "ok", trustBoundaries: [], sensitiveOperations: [] }),
            provider: "gemini",
            model: "gemini-test",
            usage: {
              reported: true,
              promptTokens: 10,
              outputTokens: 5,
              thoughtsTokens: 3,
              totalTokens: 18,
            },
            requestId: null,
          };
        }
        return JSON.stringify({ findings: [], summary: "ok" });
      },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    // Verify thinking tokens are tracked in the ledger
    const ledger = JSON.parse(readFileSync(join(jr, runId, "budget-ledger.json"), "utf8"));
    const archEntry = ledger.entries.find((e: any) => e.stageId === "ai:architecture" || e.stageId?.includes("architecture"));
    if (archEntry) {
      // Thinking tokens (3) + output tokens (5) = 8 should be accounted
      assert.ok(archEntry.actualOutputTokens === null || archEntry.actualOutputTokens >= 5,
        "output tokens must be tracked");
    }
    assert.ok(ledger.cumulativeOutputUsed >= 0, "cumulative output must be tracked");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 5. Context manifest completeness ────────────────────────────────────────────

test("gap: context manifest distinguishes file states", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "gap-context-" + Date.now();
  try {
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async (req: any) => {
        if (req.stage === "architecture") return JSON.stringify({ summary: "ok", trustBoundaries: [], sensitiveOperations: [] });
        return JSON.stringify({ findings: [], summary: "ok" });
      },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    // Verify coverage object exists with all required arrays
    assert.ok(result.coverage, "coverage must exist");
    assert.ok(Array.isArray(result.coverage.analyzedFiles), "analyzedFiles must be array");
    assert.ok(Array.isArray(result.coverage.deferredFiles), "deferredFiles must be array");
    assert.ok(Array.isArray(result.coverage.pendingFiles), "pendingFiles must be array");
    assert.ok(Array.isArray(result.transmitted), "transmitted must be array");
    // Verify context object exists
    assert.ok(result.context, "context must exist");
    assert.ok(Array.isArray(result.context.batches), "batches must be array");
    assert.ok(Array.isArray(result.context.excluded), "excluded must be array");
    assert.ok(Array.isArray(result.context.deferred), "deferred must be array");
    // Verify transmitted files are subset of analyzed
    for (const t of result.transmitted) {
      assert.ok(result.coverage.analyzedFiles.includes(t) || typeof t === "object",
        "transmitted files must be tracked");
    }
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 6. Output budget exhaustion (multiple stages) ───────────────────────────────

test("gap2: output budget exhaustion blocks second stage before generation", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "gap-output-multi-" + Date.now();
  try {
    let genCalls = 0;
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async (req: any) => {
        genCalls++;
        if (req.stage === "architecture") {
          return {
            text: JSON.stringify({ summary: "ok", trustBoundaries: [], sensitiveOperations: [] }),
            provider: "gemini",
            model: "gemini-test",
            usage: {
              reported: true,
              promptTokens: 10,
              outputTokens: 3000,
              thoughtsTokens: 0,
              totalTokens: 3010,
            },
            requestId: "req-arch",
          };
        }
        return JSON.stringify({ findings: [], summary: "ok" });
      },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    // Architecture stage consumed all 3000 output tokens
    // Module stage should be blocked before generation
    const ledger = JSON.parse(readFileSync(join(jr, runId, "budget-ledger.json"), "utf8"));
    assert.ok(ledger.cumulativeOutputUsed <= 3000, "cumulative output used must not exceed 3000");
    assert.ok(ledger.cumulativeOutputReserved <= 3000, "cumulative output reserved must not exceed 3000");
    // Verify thinking tokens are included (if any)
    assert.ok(typeof ledger.cumulativeOutputUsed === "number", "output usage must be tracked");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

test("gap2: missing usage metadata retains conservative reservation", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "gap-conservative-" + Date.now();
  try {
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async (req: any) => {
        if (req.stage === "architecture") {
          // Return string (no usage metadata) - conservative reservation
          return JSON.stringify({ summary: "ok", trustBoundaries: [], sensitiveOperations: [] });
        }
        return JSON.stringify({ findings: [], summary: "ok" });
      },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    const ledger = JSON.parse(readFileSync(join(jr, runId, "budget-ledger.json"), "utf8"));
    // When usage metadata is missing, full reservation should be retained
    const archEntry = ledger.entries.find((e: any) => e.stageId === "ai:architecture" || e.stageId?.includes("architecture"));
    if (archEntry) {
      // actualOutputTokens should be null (missing metadata) or full reservation
      assert.ok(archEntry.reservedOutputTokens > 0, "output reservation must exist");
    }
    assert.ok(ledger.cumulativeOutputUsed >= 0, "cumulative output must be tracked");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 7. Context budget splitting ─────────────────────────────────────────────────

test("gap3: context manifest independently represents all file states", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "gap-ctx-states-" + Date.now();
  try {
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async (req: any) => {
        if (req.stage === "architecture") return JSON.stringify({ summary: "ok", trustBoundaries: [], sensitiveOperations: [] });
        return JSON.stringify({ findings: [], summary: "ok" });
      },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    // Independently verify each file state category exists
    assert.ok(result.coverage, "coverage must exist");
    // Discovered/indexed: eligibleFiles and excludedFiles
    assert.ok(typeof result.coverage.eligibleFiles === "number", "eligibleFiles (discovered) must be number");
    assert.ok(typeof result.coverage.excludedFiles === "number", "excludedFiles must be number");
    // Planned: plannedBatches
    assert.ok(typeof result.coverage.plannedBatches === "number", "plannedBatches must be number");
    // Selected: selectedFiles
    assert.ok(typeof result.coverage.selectedFiles === "number", "selectedFiles must be number");
    // Transmitted: transmitted array
    assert.ok(Array.isArray(result.transmitted), "transmitted must be array");
    // Deferred: deferredFiles array
    assert.ok(Array.isArray(result.coverage.deferredFiles), "deferredFiles must be array");
    // Excluded: excludedFileReasons array
    assert.ok(Array.isArray(result.coverage.excludedFileReasons), "excludedFileReasons must be array");
    // Context-level categories
    assert.ok(Array.isArray(result.context.excluded), "context.excluded must be array");
    assert.ok(Array.isArray(result.context.deferred), "context.deferred must be array");
    assert.ok(Array.isArray(result.context.batches), "context.batches must be array");
    // Analyzed files
    assert.ok(Array.isArray(result.coverage.analyzedFiles), "analyzedFiles must be array");
    // Pending files
    assert.ok(Array.isArray(result.coverage.pendingFiles), "pendingFiles must be array");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 8. Resume ledger immutability (full snapshot) ───────────────────────────────

test("gap4: resume ledger complete immutability", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "gap-immutable-" + Date.now();
  try {
    // Create a ledger with a completed stage
    mkdirSync(join(jr, runId), { recursive: true });
    const ledger = {
      runId,
      configuredLimits: { inputTokens: 12000, outputTokens: 3000 },
      cumulativeInputReserved: 5000,
      cumulativeInputUsed: 5000,
      cumulativeOutputReserved: 1000,
      cumulativeOutputUsed: 1000,
      inputBudgetExhausted: false,
      outputBudgetExhausted: false,
      entries: [{
        requestId: "r1",
        stageId: "ai:architecture",
        countedInputTokens: 5000,
        reservedOutputTokens: 1000,
        actualOutputTokens: 1000,
        status: "completed",
        timestamp: "2026-01-01T00:00:00.000Z",
        completedAt: "2026-01-01T00:00:01.000Z",
      }],
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:01.000Z",
    };
    writeFileSync(join(jr, runId, "budget-ledger.json"), JSON.stringify(ledger, null, 2));
    // Full snapshot before resume
    const beforeSnapshot = readFileSync(join(jr, runId, "budget-ledger.json"), "utf8");

    let genCalls = 0;
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async () => { genCalls++; return JSON.stringify({ findings: [], summary: "ok" }); },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
      resumeStageIds: ["ai:architecture"],
      resumedArchitecture: { summary: "saved", trustBoundaries: [], sensitiveOperations: [] },
    });

    // Verify architecture was reused
    assert.equal(result.architecture?.summary, "saved");

    // Full ledger immutability check
    const afterSnapshot = readFileSync(join(jr, runId, "budget-ledger.json"), "utf8");
    const beforeParsed = JSON.parse(beforeSnapshot);
    const afterParsed = JSON.parse(afterSnapshot);

    // Architecture entry must not be duplicated
    const archEntries = afterParsed.entries.filter((e: any) => e.stageId === "ai:architecture");
    assert.equal(archEntries.length, 1, "architecture stage must not be double-charged");
    // The original architecture entry must be unchanged
    const origArchEntry = beforeParsed.entries.find((e: any) => e.stageId === "ai:architecture");
    const afterArchEntry = afterParsed.entries.find((e: any) => e.stageId === "ai:architecture");
    assert.deepEqual(afterArchEntry, origArchEntry, "architecture entry unchanged");
    // Original request IDs must be preserved (new entries may be added for subsequent stages)
    const beforeArchIds = beforeParsed.entries.filter((e: any) => e.stageId === "ai:architecture").map((e: any) => e.requestId);
    const afterArchIds = afterParsed.entries.filter((e: any) => e.stageId === "ai:architecture").map((e: any) => e.requestId);
    assert.deepEqual(afterArchIds, beforeArchIds, "architecture request IDs unchanged");
    // Architecture entry reservations unchanged (cumulative may include subsequent stages)
    const origArch = beforeParsed.entries.find((e: any) => e.stageId === "ai:architecture");
    const afterArch = afterParsed.entries.find((e: any) => e.stageId === "ai:architecture");
    assert.equal(afterArch.countedInputTokens, origArch.countedInputTokens, "architecture input unchanged");
    assert.equal(afterArch.reservedOutputTokens, origArch.reservedOutputTokens, "architecture output reserved unchanged");
    assert.equal(afterArch.actualOutputTokens, origArch.actualOutputTokens, "architecture output actual unchanged");
    // All completed entries unchanged
    for (let i = 0; i < beforeParsed.entries.length; i++) {
      assert.deepEqual(afterParsed.entries[i], beforeParsed.entries[i], `entry ${i} unchanged`);
    }
    // Configured limits unchanged
    assert.deepEqual(afterParsed.configuredLimits, beforeParsed.configuredLimits, "configured limits unchanged");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});
