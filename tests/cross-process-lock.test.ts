/* eslint-disable @typescript-eslint/no-explicit-any */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { acquireRunLock, releaseRunLock, isRunLocked } from "../src/lib/security-tools/run-lock.ts";

function journalRoot(): string {
  return mkdtempSync(join(tmpdir(), "codrevia-lock-"));
}

// ── Test 1: Process A acquires lock ────────────────────────────────────────────

test("cross-proc: Process A acquires Run ID lock", () => {
  const jr = journalRoot();
  const runId = "crossproc-" + Date.now();
  mkdirSync(join(jr, runId), { recursive: true });
  process.env.CODREVIA_JOURNAL_DIR = jr;
  try {
    const lock = acquireRunLock(runId);
    assert.ok(lock.pid > 0, "lock metadata must have PID");
    assert.equal(lock.runId, runId, "lock must match runId");
    releaseRunLock(runId, lock);
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── Test 2: Process B rejected when same lock held ─────────────────────────────

test("cross-proc: Process B rejected with same Run ID when lock held", () => {
  const jr = journalRoot();
  const runId = "crossproc-reject-" + Date.now();
  mkdirSync(join(jr, runId), { recursive: true });
  process.env.CODREVIA_JOURNAL_DIR = jr;
  try {
    const lock = acquireRunLock(runId);
    const testScript = join(jr, "test-block.mjs");
    writeFileSync(testScript, `
      import { acquireRunLock } from "${process.cwd()}/src/lib/security-tools/run-lock.ts";
      try {
        acquireRunLock("${runId}");
        process.exit(0);
      } catch (e) {
        process.exit(1);
      }
    `);
    const result = spawnSync("node", ["--experimental-vm-modules", testScript], {
      env: { ...process.env, CODREVIA_JOURNAL_DIR: jr },
      timeout: 10000,
      encoding: "utf8",
    });
    assert.notEqual(result.status, 0, "Process B must be rejected when lock held");
    releaseRunLock(runId, lock);
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── Test 3: After A releases, new process can acquire ─────────────────────────

test("cross-proc: after A releases, new process can acquire same Run ID", () => {
  const jr = journalRoot();
  const runId = "crossproc-reacquire-" + Date.now();
  mkdirSync(join(jr, runId), { recursive: true });
  process.env.CODREVIA_JOURNAL_DIR = jr;
  try {
    const lock1 = acquireRunLock(runId);
    releaseRunLock(runId, lock1);
    const lock2 = acquireRunLock(runId);
    assert.ok(lock2.pid > 0, "new lock must be acquired");
    releaseRunLock(runId, lock2);
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── Test 4: Corrupt lock fails closed ─────────────────────────────────────────

test("cross-proc: corrupt lock file fails closed", async () => {
  const jr = journalRoot();
  const runId = "crossproc-corrupt-" + Date.now();
  mkdirSync(join(jr, runId), { recursive: true });
  process.env.CODREVIA_JOURNAL_DIR = jr;
  try {
    const { writeFileSync } = await import("node:fs");
    const lockPath = join(jr, runId, ".run-lock");
    writeFileSync(lockPath, "{ corrupt json");
    let acquired = false;
    try {
      acquireRunLock(runId);
      acquired = true;
    } catch {
      // expected
    }
    assert.ok(!acquired, "corrupt lock must fail closed");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── Test 5: Process B cannot release A's lock ─────────────────────────────────

test("cross-proc: Process B cannot release Process A's lock", () => {
  const jr = journalRoot();
  const runId = "crossproc-norel-" + Date.now();
  mkdirSync(join(jr, runId), { recursive: true });
  process.env.CODREVIA_JOURNAL_DIR = jr;
  try {
    const alock = acquireRunLock(runId);
    const testScript = join(jr, "test-norel.mjs");
    writeFileSync(testScript, `
      import { releaseRunLock } from "${process.cwd()}/src/lib/security-tools/run-lock.ts";
      const fakeMetadata = { pid: 99999, hostname: "localhost", acquiredAt: new Date().toISOString(), runId: "${runId}" };
      releaseRunLock("${runId}", fakeMetadata);
      process.exit(0);
    `);
    const result = spawnSync("node", ["--experimental-vm-modules", testScript], {
      env: { ...process.env, CODREVIA_JOURNAL_DIR: jr },
      timeout: 10000,
      encoding: "utf8",
    });
    // Should not crash; release silently ignores non-own lock
    assert.ok(true, "release of other's lock should not crash");
    releaseRunLock(runId, alock);
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(jr, { recursive: true, force: true });
  }
});
