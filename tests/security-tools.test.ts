// tests/security-tools.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runProcess, assertExecutable } from "../src/lib/security-tools/process-runner.ts";
import { redactSecrets, toRelativePath, readEvidence, normalizeSeverity, collectCwes, buildFinding } from "../src/lib/security-tools/normalize.ts";
import { correlateFindings } from "../src/lib/security-tools/finding-correlator.ts";
import { LocalJournal, readJournal, checkResumeCompatibility } from "../src/lib/security-tools/local-journal.ts";
import { toolsForProfile, runsHistoryScan, profileRequestsAi } from "../src/lib/security-tools/registry.ts";
import { planConcurrency } from "../src/lib/security-tools/resource-manager.ts";
import type { NormalizedFinding, ScanFingerprint } from "../src/lib/security-tools/types.ts";

function tempDir(): string {
  return mkdtempSync(join(tmpdir(), "codrevia-test-"));
}

// ── process runner ─────────────────────────────────────────────────────────

test("process runner refuses a relative binary path", async () => {
  const result = await runProcess({ command: "echo", args: ["hi"], cwd: process.cwd() });
  assert.equal(result.status, "spawn-error");
  assert.match(result.error ?? "", /non-absolute/);
});

test("assertExecutable rejects a missing file", () => {
  assert.throws(() => assertExecutable("/nonexistent/scanner"), /missing or not executable/);
});

test("process runner captures stdout and exit code", async () => {
  const result = await runProcess({ command: "/bin/echo", args: ["hello", "world"], cwd: process.cwd(), timeoutMs: 5000 });
  assert.equal(result.status, "ok");
  assert.equal(result.stdout.trim(), "hello world");
  assert.equal(result.exitCode, 0);
});

test("process runner reports a non-zero exit as exit-error", async () => {
  const result = await runProcess({ command: "/bin/sh", args: ["-c", "exit 3"], cwd: process.cwd(), timeoutMs: 5000 });
  assert.equal(result.status, "exit-error");
  assert.equal(result.exitCode, 3);
});

test("process runner kills a process that exceeds its timeout", async () => {
  const result = await runProcess({ command: "/bin/sh", args: ["-c", "sleep 5"], cwd: process.cwd(), timeoutMs: 300 });
  assert.equal(result.status, "timeout");
  assert.ok(result.durationMs < 3000);
});

// ── normalization ──────────────────────────────────────────────────────────

test("redactSecrets masks credential values", () => {
  const redacted = redactSecrets('const token = "ghp_1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R";');
  assert.ok(!redacted.includes("ghp_1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R"));
  assert.ok(redacted.includes("[REDACTED]"));
});

test("toRelativePath rejects paths outside the root", () => {
  const root = "/tmp/root";
  assert.equal(toRelativePath(root, "/tmp/root/src/a.js"), "src/a.js");
  assert.equal(toRelativePath(root, "/etc/passwd"), null);
  assert.equal(toRelativePath(root, "../secret"), null);
});

test("readEvidence confirms real lines and rejects fake ones", () => {
  const dir = tempDir();
  try {
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "src", "a.js"), "line one\nconst password = 'hunter2';\n");
    const good = readEvidence(dir, "src/a.js", 2);
    assert.equal(good.validation, "confirmed");
    assert.ok(good.evidence?.includes("password"));
    assert.ok(!String(good.evidence).includes("hunter2"));
    assert.equal(readEvidence(dir, "src/a.js", 99).validation, "potential");
    assert.equal(readEvidence(dir, "src/missing.js", 1).validation, "potential");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("severity and CWE normalizers handle scanner dialects", () => {
  assert.equal(normalizeSeverity("ERROR"), "high");
  assert.equal(normalizeSeverity("MODERATE"), "medium");
  assert.equal(normalizeSeverity("unknown"), "info");
  assert.deepEqual(collectCwes(["CWE-79", "cwe-89"]), ["CWE-79", "CWE-89"]);
});

test("buildFinding drops a path outside the scanned root", () => {
  const dir = tempDir();
  try {
    const finding = buildFinding({
      source: "external-scanner",
      tool: "gitleaks",
      toolVersion: "1.0.0",
      toolRuleId: "generic-api-key",
      targetDir: dir,
      file: "/etc/passwd",
      line: 1,
      severity: "high",
      title: "secret",
      description: "secret",
    });
    assert.equal(finding, null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

function makeFinding(overrides: Partial<NormalizedFinding>): NormalizedFinding {
  const base: NormalizedFinding = {
    id: "id",
    fingerprint: "fp",
    source: "external-scanner",
    nativeRuleId: null,
    provenance: [{ tool: "trivy", toolVersion: "1", toolRuleId: "X" }],
    file: "src/a.js",
    line: 10,
    severity: "medium",
    confidence: "high",
    cwe: ["CWE-79"],
    cve: [],
    title: "t",
    description: "d",
    evidence: null,
    remediation: null,
    references: [],
    validation: "confirmed",
  };
  return { ...base, ...overrides };
}

// ── correlation ────────────────────────────────────────────────────────────

test("correlation merges the same weakness and keeps both tools", () => {
  const a = makeFinding({ id: "a", fingerprint: "a", severity: "medium", provenance: [{ tool: "trivy", toolVersion: "1", toolRuleId: "XSS-001" }] });
  const b = makeFinding({ id: "b", fingerprint: "b", severity: "high", provenance: [{ tool: "semgrep", toolVersion: "1", toolRuleId: "XSS-002" }] });
  const result = correlateFindings([a, b]);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].severity, "high");
  const tools = result.findings[0].provenance.map((entry) => entry.tool).sort();
  assert.deepEqual(tools, ["semgrep", "trivy"]);
  assert.equal(result.duplicateCount, 1);
});

test("correlation never merges different CWEs on the same line", () => {
  const a = makeFinding({ id: "a", fingerprint: "a", cwe: ["CWE-79"] });
  const b = makeFinding({ id: "b", fingerprint: "b", cwe: ["CWE-89"] });
  assert.equal(correlateFindings([a, b]).findings.length, 2);
});

// ── registry / resources ───────────────────────────────────────────────────

test("profiles map to the right engines", () => {
  assert.deepEqual(toolsForProfile("light"), []);
  assert.ok(toolsForProfile("standard").includes("trivy"));
  assert.equal(runsHistoryScan("deep"), true);
  assert.equal(runsHistoryScan("standard"), false);
  assert.equal(profileRequestsAi("hybrid"), true);
  assert.equal(profileRequestsAi("standard"), false);
});

test("low memory forces single-threaded scanning", () => {
  const plan = planConcurrency({ cpuCount: 8, freeMemBytes: 512 * 1024 ** 2, totalMemBytes: 16 * 1024 ** 3, freeDiskBytes: null });
  assert.equal(plan.limit, 1);
  assert.equal(plan.serializeHeavy, true);
});

// ── journal ────────────────────────────────────────────────────────────────

function fingerprint(overrides: Partial<ScanFingerprint> = {}): ScanFingerprint {
  return {
    commitSha: "abc123",
    profile: "standard",
    ruleCatalog: "rules-1",
    toolVersions: { trivy: "0.77.0" },
    configHash: "cfg",
    ...overrides,
  };
}

test("journal stores batches durably and is idempotent", () => {
  const root = tempDir();
  try {
    const journal = LocalJournal.start({
      root,
      targetDir: "/tmp/target",
      profile: "standard",
      offline: true,
      aiEnabled: false,
      commitSha: "abc123",
      fingerprint: fingerprint(),
    });
    const finding = makeFinding({ id: "f1", fingerprint: "f1" });
    journal.completeBatch(
      { id: "external:trivy", kind: "external", tool: "trivy", status: "completed", startedAt: null, completedAt: new Date().toISOString(), durationMs: 5, findings: 1, error: null, warnings: [] },
      [finding],
    );
    // Duplicate completion must not duplicate the event.
    assert.equal(journal.append({ eventId: `${journal.runId}:external:trivy:completed`, at: new Date().toISOString(), type: "batch_completed", batchId: "external:trivy" }), false);
    journal.finish("completed");

    const loaded = readJournal(journal.runId, root);
    assert.ok(loaded);
    assert.equal(loaded!.findings.length, 1);
    assert.equal(loaded!.meta.persistence, "local");
    assert.equal(loaded!.meta.status, "completed");
    assert.equal(loaded!.events.filter((event) => event.type === "batch_completed").length, 1);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("resume is refused when the commit or tool set changed", () => {
  const root = tempDir();
  try {
    const journal = LocalJournal.start({
      root,
      targetDir: "/tmp/target",
      profile: "standard",
      offline: true,
      aiEnabled: false,
      commitSha: "abc123",
      fingerprint: fingerprint(),
    });
    journal.completeBatch(
      { id: "native:rules", kind: "native", tool: null, status: "completed", startedAt: null, completedAt: new Date().toISOString(), durationMs: 1, findings: 0, error: null, warnings: [] },
      [],
    );
    const loaded = readJournal(journal.runId, root)!;
    assert.equal(checkResumeCompatibility(loaded, fingerprint()).compatible, true);
    const changedCommit = checkResumeCompatibility(loaded, fingerprint({ commitSha: "def456" }));
    assert.equal(changedCommit.compatible, false);
    assert.match(changedCommit.reasons[0], /commit changed/);
    const changedTool = checkResumeCompatibility(loaded, fingerprint({ toolVersions: { trivy: "0.78.0" } }));
    assert.equal(changedTool.compatible, false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("batch findings without a completion event are not trusted", () => {
  const root = tempDir();
  try {
    const journal = LocalJournal.start({
      root,
      targetDir: "/tmp/target",
      profile: "standard",
      offline: true,
      aiEnabled: false,
      commitSha: "abc123",
      fingerprint: fingerprint(),
    });
    journal.saveBatchFindings("external:trivy", [makeFinding({ id: "orphan", fingerprint: "orphan" })]);
    const loaded = readJournal(journal.runId, root)!;
    assert.equal(loaded.findings.length, 0);
    assert.deepEqual(Object.keys(loaded.batches), []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
