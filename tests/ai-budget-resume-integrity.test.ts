/* eslint-disable @typescript-eslint/no-explicit-any -- tests use untyped mocks */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runAiAnalysis } from "../src/lib/security-tools/ai-analysis.ts";
import { runLocalScan } from "../src/lib/security-tools/orchestrator.ts";

function repo(): string {
  const dir = mkdtempSync(join(tmpdir(), "codrevia-resume-integrity-"));
  mkdirSync(join(dir, "src"), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { next: "16.0.0" } }));
  writeFileSync(join(dir, "src", "app.js"), "const x = 1;\n");
  return dir;
}

function journalRoot(): string {
  return mkdtempSync(join(tmpdir(), "codrevia-resume-integrity-journal-"));
}

function ledgerPath(jr: string, runId: string): string {
  return join(jr, runId, "budget-ledger.json");
}

function writeLedger(jr: string, runId: string, ledger: any): void {
  mkdirSync(join(jr, runId), { recursive: true });
  writeFileSync(ledgerPath(jr, runId), JSON.stringify(ledger, null, 2));
}

function readLedger(jr: string, runId: string): any {
  return JSON.parse(readFileSync(ledgerPath(jr, runId), "utf8"));
}

function baseLedger(runId: string, overrides: Record<string, any> = {}): any {
  return {
    runId,
    configuredLimits: { inputTokens: 12000, outputTokens: 3000 },
    cumulativeInputReserved: 0,
    cumulativeInputUsed: 0,
    cumulativeOutputReserved: 0,
    cumulativeOutputUsed: 0,
    inputBudgetExhausted: false,
    outputBudgetExhausted: false,
    entries: [],
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    ...overrides,
  };
}

function usageTransport(counter: { calls: string[]; outputTokens?: number }) {
  return async (request: any) => {
    counter.calls.push(request.stageId ?? request.stage);
    const outputTokens = counter.outputTokens ?? 10;
    if (request.stage === "architecture") {
      return {
        text: JSON.stringify({ summary: "synthetic", trustBoundaries: ["web"], sensitiveOperations: ["sql"] }),
        provider: "gemini", model: "gemini-test",
        usage: { reported: true, promptTokens: 10, outputTokens, thoughtsTokens: 0, totalTokens: 10 + outputTokens },
        requestId: null,
      };
    }
    return {
      text: JSON.stringify({ findings: [], assessments: [] }),
      provider: "gemini", model: "gemini-test",
      usage: { reported: true, promptTokens: 10, outputTokens, thoughtsTokens: 0, totalTokens: 10 + outputTokens },
      requestId: null,
    };
  };
}

const SIGNATURE = { summary: "saved", trustBoundaries: [], sensitiveOperations: [] };

// ── 1. Completed stage reused: no duplicate charge ─────────────────────────────

test("resume-integrity: completed stage reused is not charged again", async () => {
  const dir = repo();
  const jr = journalRoot();
  const runId = "ri-reused-" + Date.now();
  try {
    const archEntry = {
      requestId: "r-arch",
      stageId: "ai:architecture",
      countedInputTokens: 5000,
      reservedOutputTokens: 1000,
      actualOutputTokens: 1000,
      status: "completed",
      timestamp: "2026-01-01T00:00:00.000Z",
      completedAt: "2026-01-01T00:00:01.000Z",
    };
    writeLedger(jr, runId, baseLedger(runId, {
      cumulativeInputReserved: 5000,
      cumulativeInputUsed: 5000,
      cumulativeOutputReserved: 1000,
      cumulativeOutputUsed: 1000,
      entries: [archEntry],
    }));
    const counter = { calls: [] as string[] };
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      journalRoot: jr,
      consent: true,
      transport: usageTransport(counter),
      countInputTokens: async () => 10,
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
      resumeStageIds: ["ai:architecture"],
      resumedArchitecture: SIGNATURE,
    });
    assert.equal(result.architecture?.summary, "saved");
    assert.ok(!counter.calls.includes("ai:architecture"), "reused architecture must not call the transport");
    const after = readLedger(jr, runId);
    const archEntries = after.entries.filter((e: any) => e.stageId === "ai:architecture");
    assert.equal(archEntries.length, 1, "reused stage must not create a duplicate ledger entry");
    assert.deepEqual(archEntries[0], archEntry, "original completed entry must stay unchanged");
    assert.ok(after.cumulativeInputUsed >= 5000, "previous input charge must stay accounted");
    assert.ok(after.cumulativeOutputUsed >= 1000, "previous output charge must stay accounted");
    const sumInput = after.entries.reduce((sum: number, e: any) => sum + (e.countedInputTokens ?? 0), 0);
    assert.equal(after.cumulativeInputUsed, sumInput, "cumulative input must equal ledger entry sum");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 2. Invalidated stage rerun keeps old charge and adds a new charge ──────────

test("resume-integrity: invalidated stage rerun retains previous charge and adds a new charge", async () => {
  const dir = repo();
  const jr = journalRoot();
  const runId = "ri-invalidated-" + Date.now();
  try {
    const archEntry = {
      requestId: "r-arch",
      stageId: "ai:architecture",
      countedInputTokens: 5000,
      reservedOutputTokens: 1000,
      actualOutputTokens: 1000,
      status: "completed",
      timestamp: "2026-01-01T00:00:00.000Z",
      completedAt: "2026-01-01T00:00:01.000Z",
    };
    const oldModuleEntry = {
      requestId: "r-mod-old",
      stageId: "ai:ai-module-1",
      countedInputTokens: 100,
      reservedOutputTokens: 10,
      actualOutputTokens: 10,
      status: "completed",
      timestamp: "2026-01-01T00:00:02.000Z",
      completedAt: "2026-01-01T00:00:03.000Z",
    };
    writeLedger(jr, runId, baseLedger(runId, {
      cumulativeInputReserved: 5100,
      cumulativeInputUsed: 5100,
      cumulativeOutputReserved: 1010,
      cumulativeOutputUsed: 1010,
      entries: [archEntry, oldModuleEntry],
    }));
    const counter = { calls: [] as string[] };
    await runAiAnalysis({
      targetDir: dir,
      runId,
      journalRoot: jr,
      consent: true,
      transport: usageTransport(counter),
      countInputTokens: async () => 10,
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
      // Architecture is reused; the module stage is invalidated because it is absent here.
      resumeStageIds: ["ai:architecture"],
      resumedArchitecture: SIGNATURE,
    });
    assert.ok(counter.calls.includes("ai:ai-module-1"), "invalidated module must be executed again");
    const after = readLedger(jr, runId);
    assert.equal(after.entries.filter((e: any) => e.stageId === "ai:architecture").length, 1);
    const moduleEntries = after.entries.filter((e: any) => e.stageId === "ai:ai-module-1");
    assert.ok(moduleEntries.length >= 2, "rerun must create a new request entry");
    const retained = moduleEntries.find((e: any) => e.requestId === "r-mod-old");
    assert.ok(retained, "previous request entry must be retained");
    assert.deepEqual(retained, oldModuleEntry, "previous charge must stay unchanged");
    const newEntry = moduleEntries[moduleEntries.length - 1];
    assert.notEqual(newEntry.requestId, "r-mod-old");
    assert.equal(newEntry.countedInputTokens, 10, "new request is charged separately");
    assert.ok(after.cumulativeInputUsed >= 5100 + 10, "cumulative input retains old charge and adds new charge");
    assert.ok(after.cumulativeOutputUsed >= 1010 + 10, "cumulative output retains old charge and adds new charge");
    const sumInput = after.entries.reduce((sum: number, e: any) => sum + (e.countedInputTokens ?? 0), 0);
    assert.equal(after.cumulativeInputUsed, sumInput, "cumulative input must equal full historical ledger sum");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 3. Interrupted request reservation retained after resume ───────────────────

test("resume-integrity: interrupted request reservation is retained after resume", async () => {
  const dir = repo();
  const jr = journalRoot();
  const runId = "ri-interrupted-" + Date.now();
  try {
    const archEntry = {
      requestId: "r-arch",
      stageId: "ai:architecture",
      countedInputTokens: 30,
      reservedOutputTokens: 50,
      actualOutputTokens: 50,
      status: "completed",
      timestamp: "2026-01-01T00:00:00.000Z",
      completedAt: "2026-01-01T00:00:01.000Z",
    };
    const interruptedEntry = {
      requestId: "r-interrupted",
      stageId: "ai:ai-module-1",
      countedInputTokens: 20,
      reservedOutputTokens: 450,
      actualOutputTokens: null,
      status: "reserved",
      timestamp: "2026-01-01T00:00:02.000Z",
      completedAt: null,
    };
    // Simulate a ledger where the reservation was durable but the process stopped before
    // updating cumulativeOutputUsed. Restore must still count the reservation.
    writeLedger(jr, runId, baseLedger(runId, {
      configuredLimits: { inputTokens: 12000, outputTokens: 500 },
      cumulativeInputReserved: 50,
      cumulativeInputUsed: 50,
      cumulativeOutputReserved: 500,
      cumulativeOutputUsed: 0,
      entries: [archEntry, interruptedEntry],
    }));
    const before = readFileSync(ledgerPath(jr, runId), "utf8");
    const counter = { calls: [] as string[] };
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      journalRoot: jr,
      consent: true,
      transport: usageTransport(counter),
      countInputTokens: async () => 10,
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 500,
      resumeStageIds: ["ai:architecture"],
      resumedArchitecture: SIGNATURE,
    });
    assert.equal(counter.calls.length, 0, "exhausted output reservation must block generation");
    assert.ok(result.budget.outputTokensUsed >= 500, "restored usage must include interrupted reservation");
    assert.equal(result.budget.outputTokensUsed, 500);
    const after = readLedger(jr, runId);
    assert.equal(after.entries.length, 2, "blocked run must not add entries");
    assert.deepEqual(after.entries[1], interruptedEntry, "interrupted reservation entry must be retained unchanged");
    assert.equal(after.cumulativeOutputReserved, 500);
    assert.ok(after.cumulativeOutputUsed <= 500);
    // No new reservation was written; ledger stays byte-identical.
    assert.equal(readFileSync(ledgerPath(jr, runId), "utf8"), before, "blocked resume must not rewrite the ledger");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 4. Insufficient remaining budget blocks generation ────────────────────────

test("resume-integrity: insufficient remaining budget blocks the next request before generation", async () => {
  const dir = repo();
  const jr = journalRoot();
  const runId = "ri-insufficient-" + Date.now();
  try {
    writeLedger(jr, runId, baseLedger(runId, {
      cumulativeInputReserved: 11990,
      cumulativeInputUsed: 11990,
      cumulativeOutputReserved: 100,
      cumulativeOutputUsed: 100,
      entries: [{
        requestId: "r-prev",
        stageId: "ai:architecture",
        countedInputTokens: 11990,
        reservedOutputTokens: 100,
        actualOutputTokens: 100,
        status: "completed",
        timestamp: "2026-01-01T00:00:00.000Z",
        completedAt: "2026-01-01T00:00:01.000Z",
      }],
    }));
    const before = readFileSync(ledgerPath(jr, runId), "utf8");
    const counter = { calls: [] as string[] };
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      journalRoot: jr,
      consent: true,
      transport: usageTransport(counter),
      countInputTokens: async () => 100,
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    assert.equal(counter.calls.length, 0, "generation must be blocked when request exceeds remaining budget");
    assert.equal(result.budget.inputBudgetExhausted, true);
    assert.match(result.error ?? "", /input token budget exceeded|input-token-budget exhausted/i);
    assert.equal(readFileSync(ledgerPath(jr, runId), "utf8"), before, "blocked request must not change the ledger");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 5. New Run ID creates an independent fresh ledger ─────────────────────────

test("resume-integrity: a new Run ID creates an independent fresh ledger", async () => {
  const dir = repo();
  const jr = journalRoot();
  const runA = "ri-run-a-" + Date.now();
  const runB = "ri-run-b-" + Date.now();
  try {
    writeLedger(jr, runA, baseLedger(runA, {
      cumulativeInputReserved: 11990,
      cumulativeInputUsed: 11990,
      cumulativeOutputReserved: 2900,
      cumulativeOutputUsed: 2900,
      entries: [{
        requestId: "r-a",
        stageId: "ai:architecture",
        countedInputTokens: 11990,
        reservedOutputTokens: 2900,
        actualOutputTokens: 2900,
        status: "completed",
        timestamp: "2026-01-01T00:00:00.000Z",
        completedAt: "2026-01-01T00:00:01.000Z",
      }],
    }));
    const beforeA = readFileSync(ledgerPath(jr, runA), "utf8");
    const counter = { calls: [] as string[] };
    const result = await runAiAnalysis({
      targetDir: dir,
      runId: runB,
      journalRoot: jr,
      consent: true,
      transport: usageTransport(counter),
      countInputTokens: async () => 10,
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    assert.ok(counter.calls.length > 0, "new Run ID starts with a fresh budget and can generate");
    assert.ok(existsSync(ledgerPath(jr, runB)), "new Run ID must have its own ledger file");
    const ledgerB = readLedger(jr, runB);
    assert.equal(ledgerB.runId, runB);
    assert.deepEqual(ledgerB.configuredLimits, { inputTokens: 12000, outputTokens: 3000 });
    assert.ok(ledgerB.entries.every((e: any) => e.requestId !== "r-a"), "new ledger must not copy old entries");
    assert.ok(ledgerB.cumulativeInputUsed < 12000, "new Run ID starts with full fresh budget");
    assert.equal(result.budget.maxInputTokens, 12000);
    assert.equal(readFileSync(ledgerPath(jr, runA), "utf8"), beforeA, "old Run ID ledger must stay unchanged");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 6. Explicit evaluation limits (12,000 / 3,000) override general defaults ──

test("evaluation budget: explicit 12,000 input and 3,000 output limits are enforced", async () => {
  const dir = repo();
  const jr = journalRoot();
  const runId = "eval-limits-" + Date.now();
  try {
    const counter = { calls: [] as string[] };
    const result = await runLocalScan({
      targetDir: dir,
      profile: "light",
      engines: "none",
      ai: true,
      aiConsent: true,
      aiTransport: usageTransport(counter),
      aiCountInputTokens: async () => 10,
      aiMaxInputTokens: 12000,
      aiMaxOutputTokens: 3000,
      journalRoot: jr,
      runId,
    });
    assert.equal(result.status, "completed");
    const ledger = readLedger(jr, runId);
    assert.deepEqual(ledger.configuredLimits, { inputTokens: 12000, outputTokens: 3000 });
    assert.ok(ledger.cumulativeInputUsed <= 12000, "input budget must stay within 12,000");
    assert.ok(ledger.cumulativeOutputUsed <= 3000, "output budget must stay within 3,000");

    // Resume without explicit evaluation limits: general defaults (2,000,000 / 3,000)
    // must not override the explicit 12,000 input limit recorded in the ledger.
    const before = readFileSync(ledgerPath(jr, runId), "utf8");
    const resumeCounter = { calls: [] as string[] };
    const resumed = await runLocalScan({
      targetDir: dir,
      profile: "light",
      engines: "none",
      ai: true,
      aiConsent: true,
      aiTransport: usageTransport(resumeCounter),
      aiCountInputTokens: async () => 10,
      journalRoot: jr,
      runId,
      resume: true,
    });
    assert.equal(resumeCounter.calls.length, 0, "limit mismatch on resume must block generation");
    assert.equal(readFileSync(ledgerPath(jr, runId), "utf8"), before, "ledger must not change on limit mismatch");
    assert.ok(resumed.status !== "completed" || resumed.limitations.some((line) => /budget limit mismatch/.test(line)),
      "resume with general defaults must not override explicit evaluation limits");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 7. Missing key and missing counter fails closed (no approximate counting) ──

test("evaluation budget: missing GEMINI_API_KEY on local provider path never authorizes generation", async () => {
  const dir = repo();
  const jr = journalRoot();
  const runId = "eval-failclosed-" + Date.now();
  const savedKey = process.env.GEMINI_API_KEY;
  try {
    delete process.env.GEMINI_API_KEY;
    const result = await runLocalScan({
      targetDir: dir,
      profile: "light",
      engines: "none",
      ai: true,
      aiConsent: true,
      journalRoot: jr,
      runId,
    });
    assert.notEqual(result.status, "completed");
    assert.ok(result.limitations.some((line) => /GEMINI_API_KEY is not set/.test(line)),
      "local Gemini path must fail closed instead of using approximate counting");
  } finally {
    if (savedKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = savedKey;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 8. Count failure and invalid count fail closed ────────────────────────────

test("evaluation budget: failed token counting blocks generation before dispatch", async () => {
  const dir = repo();
  const jr = journalRoot();
  const runId = "eval-count-failed-" + Date.now();
  try {
    const counter = { calls: [] as string[] };
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      journalRoot: jr,
      consent: true,
      transport: usageTransport(counter),
      countInputTokens: async () => { throw new Error("count service down"); },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    assert.equal(result.status, "failed");
    assert.match(result.error ?? "", /input token counting failed; generation blocked \(fail-closed\)/);
    assert.equal(counter.calls.length, 0, "generation must not be dispatched when counting fails");
    assert.ok(!existsSync(ledgerPath(jr, runId)) || readLedger(jr, runId).entries.length === 0,
      "no request entry may be created when counting fails");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

test("evaluation budget: invalid token count value blocks generation before dispatch", async () => {
  const dir = repo();
  const jr = journalRoot();
  try {
    for (const [index, badValue] of [Number.NaN, -1, Number.POSITIVE_INFINITY].entries()) {
      const runId = `eval-count-invalid-${Date.now()}-${index}`;
      const counter = { calls: [] as string[] };
      const result = await runAiAnalysis({
        targetDir: dir,
        runId,
        journalRoot: jr,
        consent: true,
        transport: usageTransport(counter),
        countInputTokens: async () => badValue,
        maxBatches: 1,
        maxInputTokens: 12000,
        maxOutputTokens: 3000,
      });
      assert.equal(result.status, "failed");
      assert.match(result.error ?? "", /input token count is invalid; generation blocked \(fail-closed\)/);
      assert.equal(counter.calls.length, 0, "generation must not be dispatched for an invalid count");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

test("evaluation budget: injected transport without an exact counter fails closed", async () => {
  const dir = repo();
  const jr = journalRoot();
  const runId = "eval-injected-count-missing-" + Date.now();
  const savedKey = process.env.GEMINI_API_KEY;
  delete process.env.GEMINI_API_KEY;
  try {
    let dispatch = 0;
    const result = await runLocalScan({
      targetDir: dir,
      profile: "standard",
      skipNative: true,
      ai: true,
      aiConsent: true,
      runId,
      journalRoot: jr,
      aiMaxInputTokens: 12000,
      aiMaxOutputTokens: 3000,
      aiTransport: async () => { dispatch += 1; return JSON.stringify({ findings: [], summary: "x" }); },
    });
    assert.equal(dispatch, 0, "no generation may dispatch without an exact count");
    assert.ok(result.limitations.some((line) => /input token counting is unavailable/.test(line)));
    assert.equal(existsSync(ledgerPath(jr, runId)), false, "no ledger entry may be created before dispatch");
  } finally {
    if (savedKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = savedKey;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

test("output accounting: valid, missing, incomplete and invalid usage stay conservative", async () => {
  const cases: Array<{ name: string; usage: any; expectedActual: (entry: any) => number | null; stringOnly?: boolean }> = [
    { name: "valid", usage: { reported: true, promptTokens: 10, outputTokens: 2, thoughtsTokens: 1, totalTokens: 13 }, expectedActual: () => 3 },
    { name: "missing", usage: undefined, expectedActual: () => null },
    { name: "incomplete", usage: { reported: true, promptTokens: 10, totalTokens: 10 }, expectedActual: () => null },
    { name: "invalid", usage: { reported: true, promptTokens: 10, outputTokens: Number.NaN, thoughtsTokens: 1, totalTokens: Number.NaN }, expectedActual: () => null },
    { name: "string-only", usage: undefined, expectedActual: () => null, stringOnly: true },
  ];
  for (const [index, testCase] of cases.entries()) {
    const dir = repo();
    const jr = journalRoot();
    const runId = `eval-output-${testCase.name}-${Date.now()}-${index}`;
    try {
      const base = usageTransport({ calls: [] });
      const result = await runAiAnalysis({
        targetDir: dir,
        runId,
        journalRoot: jr,
        consent: true,
        countInputTokens: async () => 10,
        transport: async (request: any) => {
          if (testCase.stringOnly) return JSON.stringify({ summary: "ok", trustBoundaries: [], sensitiveOperations: [] });
          const baseAnswer = await base(request);
          return { ...baseAnswer, usage: testCase.usage };
        },
        maxBatches: 1,
        maxInputTokens: 12000,
        maxOutputTokens: 3000,
      });
      const ledger = readLedger(jr, runId);
      assert.ok(ledger.entries.length > 0, `${testCase.name}: ledger entries exist`);
      for (const entry of ledger.entries) {
        assert.equal(entry.actualOutputTokens, testCase.expectedActual(entry), `${testCase.name}: actual output accounting`);
      }
      if (testCase.name === "valid") {
        assert.equal(result.budget.outputTokensUsed, 3 * ledger.entries.length, "valid provider usage is authoritative");
      } else {
        const reserved = ledger.entries.reduce((sum: number, entry: any) => sum + entry.reservedOutputTokens, 0);
        assert.equal(result.budget.outputTokensUsed, reserved, `${testCase.name}: full reservation is retained`);
        assert.ok(ledger.entries.every((entry: any) => entry.actualOutputTokens === null), `${testCase.name}: no estimated output is recorded as actual`);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(jr, { recursive: true, force: true });
    }
  }
});

test("output accounting: cumulative output exhaustion never exceeds the configured budget", async () => {
  const dir = repo();
  const jr = journalRoot();
  const runId = "eval-output-exhaust-" + Date.now();
  try {
    const counter = { calls: [] as string[], outputTokens: 3000 };
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      journalRoot: jr,
      consent: true,
      transport: usageTransport(counter),
      countInputTokens: async () => 10,
      maxBatches: 4,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    assert.equal(counter.calls.length, 1, "no request dispatches after output exhaustion");
    assert.equal(result.budget.outputTokensUsed, 3000, "cumulative output equals the configured limit");
    assert.ok(result.budget.outputTokensUsed <= 3000, "cumulative output never exceeds 3000");
    assert.equal(result.budget.outputBudgetExhausted, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

test("evaluation budget: counted system and user content exactly match generation content", async () => {
  const dir = repo();
  const jr = journalRoot();
  const runId = "eval-count-content-" + Date.now();
  try {
    const order: string[] = [];
    const counted: Array<{ system: string; user: string }> = [];
    const dispatched: Array<{ system: string; user: string; maxOutputTokens?: number }> = [];
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      journalRoot: jr,
      consent: true,
      countInputTokens: async (system, user) => {
        order.push("count");
        counted.push({ system, user });
        return 37;
      },
      transport: async (request: any) => {
        order.push("generate");
        dispatched.push({ system: request.system, user: request.user, maxOutputTokens: request.maxOutputTokens });
        return usageTransport({ calls: [] })(request);
      },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    assert.equal(result.status, "completed");
    assert.ok(counted.length > 0 && dispatched.length > 0);
    assert.equal(counted.length, dispatched.length, "one exact count per dispatched request");
    for (let index = 0; index < dispatched.length; index++) {
      assert.deepEqual(counted[index], { system: dispatched[index].system, user: dispatched[index].user },
        "counted system/user content must exactly match generation content");
      assert.equal(order[index * 2], "count", "count must happen before dispatch");
      assert.equal(order[index * 2 + 1], "generate", "generation follows counting");
    }
    const ledger = readLedger(jr, runId);
    assert.equal(ledger.cumulativeInputUsed, 37 * dispatched.length, "only counted input is charged");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});
